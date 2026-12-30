//! PUB-1 (#139) acP7 ratchet over this public repo's GitHub workflows.
//!
//! The control that keeps a fork PR's workflow off the owner's self-hosted
//! runner `framework` is that NO runner is registered on this repo; this lint
//! is the ratchet that stops us from re-adding one (or any other unsafe shape)
//! by mistake. It parses every `*.yml`/`*.yaml` under `.github/workflows/`
//! (comments are ignored by the YAML parser) and fails when:
//! - a job's `runs-on` is not exactly one of the hosted runner labels in
//!   `HOSTED_RUNNERS` (today: `ubuntu-24.04`): any other label, any list, any
//!   mapping (`labels:`/`group:`), and any `${{ }}` expression are rejected —
//!   each of those shapes could select a self-hosted or dynamic runner;
//! - any trigger key under `on:` is outside the acP5 allowlist
//!   (push, pull_request, workflow_dispatch, schedule) — `on` may be a
//!   string, a list or a mapping; serde_yaml may parse the bare key `on` as
//!   the string "on" or, under YAML 1.1 boolean rules, as the boolean `true`;
//!   both are handled;
//! - the top-level `permissions` is anything but exactly `contents: read`, or
//!   any permission value is `write`/`write-all` (a job may only add
//!   pull-requests/issues/actions/contents, each `read`);
//! - any mapping uses the YAML merge key `<<` (the parsed tree keeps `<<` as
//!   a plain key and rejects it; a raw scan of `<<:` outside comments is a
//!   second, fail-closed net — it also fires inside a `run: |` block body,
//!   except on lines whose first non-space character is `#`, which
//!   `strip_comment` drops);
//! - any value carries a YAML tag (`!x`): GitHub ignores unknown tags while
//!   the walks below would skip the tagged node;
//! - a job calls a reusable workflow (job-level `uses:`), or has no usable
//!   `runs-on` (missing, null or empty);
//! - a top-level key is outside the known workflow keys, or a job key is
//!   outside the known job keys (job keys are matched case-insensitively, so
//!   `Permissions:`/`Runs-On:` cannot slip past as ignored case variants);
//! - two keys of the same mapping (workflow root or a job) are equal ignoring
//!   ASCII case (`runs-on` + `Runs-On`): which one GitHub applies is then
//!   ambiguous, so the lint fails instead of reading the first match;
//! - a job's `environment` is not a plain string or a `name`/`url` mapping —
//!   it carries no runner choice, but its shape is still validated, never
//!   ignored.
//!
//! Every message cites "PUB-1 acP7".

use serde_yaml::{Mapping, Value};
use std::path::{Path, PathBuf};

/// acP5 trigger allowlist.
const ALLOWED_TRIGGERS: [&str; 4] = ["push", "pull_request", "workflow_dispatch", "schedule"];
/// Scopes a job may add on top of the top-level `contents: read`, read-only.
/// acP5 lists pull-requests/issues/actions; `contents` is allowed too because a
/// job-level mapping REPLACES the top-level one, so a job that needs any extra
/// scope must restate `contents: read` (only `read` values pass anyway).
const ALLOWED_JOB_PERMISSIONS: [&str; 4] = ["pull-requests", "issues", "actions", "contents"];
/// acP1a runner allowlist (PR-B r3): a job's `runs-on` must be exactly one of
/// these GitHub-hosted labels. Any other label, a list, a mapping
/// (`labels:`/`group:`) or a `${{ }}` expression can select a self-hosted or
/// dynamic runner, so only the plain allowed scalar passes.
const HOSTED_RUNNERS: [&str; 1] = ["ubuntu-24.04"];

/// Lint one workflow file's YAML text. Pure function: returns one message per
/// violation (empty = clean), each citing "PUB-1 acP7". A document that is not
/// a mapping (an empty file) has nothing executable and is clean.
fn lint(yaml_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    // Merge keys are caught twice: in the parsed tree (serde_yaml keeps `<<`
    // as a plain key) and in a comment-stripped raw scan, so a parser that
    // resolves merges cannot hide them.
    for line in yaml_text.lines() {
        if strip_comment(line).contains("<<:") {
            out.push(msg("YAML merge key `<<` is not allowed in a public workflow"));
        }
    }
    let doc: Value = match serde_yaml::from_str(yaml_text) {
        Ok(v) => v,
        Err(e) => {
            out.push(msg(&format!("workflow YAML does not parse: {e}")));
            return out;
        }
    };
    find_merge_keys(&doc, &mut out);
    // PR-B review F1: GitHub ignores unknown YAML tags, serde_yaml keeps them
    // as Value::Tagged and the walks below would skip them -> reject outright.
    if has_tag(&doc) {
        out.push(msg("tagged YAML values (`!tag`) are not allowed in a public workflow"));
        return out;
    }
    let Value::Mapping(root) = &doc else {
        return out;
    };
    // PR-B review r2 F3: unknown / case-variant root keys fail closed
    const ROOT_KEYS: [&str; 8] = ["name", "on", "run-name", "permissions", "env", "defaults", "concurrency", "jobs"];
    for k in root.keys() {
        let key = scalar_key(k);
        if k.as_bool() == Some(true) {
            continue; // `on` read as YAML 1.1 boolean, handled by lint_triggers
        }
        if !ROOT_KEYS.contains(&key.as_str()) {
            out.push(msg(&format!("unknown top-level key `{key}` (allowed: {})", ROOT_KEYS.join(", "))));
        }
    }
    // PR-B r4 red-team: two root keys equal ignoring ASCII case are ambiguous
    // (which one wins depends on the reader) — fail instead of guessing.
    lint_duplicate_keys("top level", root, &mut out);
    lint_triggers(root, &mut out);
    lint_top_permissions(root, &mut out);
    let jobs = match root.get("jobs") {
        None => None,
        Some(Value::Mapping(jobs)) => Some(jobs),
        Some(other) => {
            out.push(msg(&format!("`jobs` must be a mapping, got {}", type_name(other))));
            None
        }
    };
    if let Some(jobs) = jobs {
        for (name, job) in jobs {
            let name = scalar_key(name);
            let Some(job) = job.as_mapping() else {
                out.push(msg(&format!("job `{name}` is not a mapping")));
                continue;
            };
            // PR-B r3: job keys are matched case-insensitively and unknown
            // keys fail closed, so `Permissions: write-all` or `Runs-On:` at
            // job level cannot slip past as an ignored case variant.
            const JOB_KEYS: [&str; 20] = [
                "name", "runs-on", "permissions", "uses", "needs", "if", "steps",
                "env", "defaults", "timeout-minutes", "strategy", "matrix",
                "container", "services", "continue-on-error", "outputs",
                "secrets", "concurrency", "with", "environment",
            ];
            for k in job.keys() {
                let key = scalar_key(k);
                if !JOB_KEYS.iter().any(|allowed| allowed.eq_ignore_ascii_case(&key)) {
                    out.push(msg(&format!(
                        "job `{name}`: unknown job key `{key}` (allowed: {})",
                        JOB_KEYS.join(", ")
                    )));
                }
            }
            // PR-B r4 red-team: `job_get` reads the FIRST case-insensitive
            // match, so two job keys equal ignoring ASCII case (`runs-on` +
            // `Runs-On`) would silently pick one — fail on the duplicate.
            lint_duplicate_keys(&format!("job `{name}`"), job, &mut out);
            // PR-B r4: `environment` is a valid job key and carries no
            // runner choice, but its value is still validated fail-closed.
            lint_environment(&name, job_get(job, "environment"), &mut out);
            // PR-B review F2: a reusable-workflow call lets the callee pick the
            // runner; a job without runs-on is never checked -> both rejected.
            if job_get(job, "uses").is_some() {
                out.push(msg(&format!("job `{name}`: job-level `uses:` (reusable workflow) is not allowed in a public workflow")));
            } else if job_get(job, "runs-on").is_none() {
                out.push(msg(&format!("job `{name}`: missing `runs-on`")));
            }
            lint_runs_on(&name, job_get(job, "runs-on"), &mut out);
            lint_job_permissions(&name, job_get(job, "permissions"), &mut out);
        }
    }
    out
}

/// Case-insensitive job-key lookup: `Runs-On:` is `runs-on` (PR-B r3), never
/// an ignored variant.
fn job_get<'a>(job: &'a Mapping, key: &str) -> Option<&'a Value> {
    job.iter()
        .find(|(k, _)| scalar_key(k).eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// PR-B r4 red-team: two keys of the same mapping that are equal ignoring
/// ASCII case (`runs-on` + `Runs-On`) are ambiguous — parsers and readers
/// disagree on which one wins — so the lint fails instead of letting
/// `job_get` read the first match.
fn lint_duplicate_keys(scope: &str, m: &Mapping, out: &mut Vec<String>) {
    let keys: Vec<&Value> = m.keys().collect();
    for (i, k1) in keys.iter().enumerate() {
        for k2 in &keys[i + 1..] {
            let (a, b) = (scalar_key(k1), scalar_key(k2));
            if a.eq_ignore_ascii_case(&b) {
                out.push(msg(&format!(
                    "{scope}: duplicate key `{a}` — `{a}` and `{b}` differ only by ASCII case, so which one applies is ambiguous"
                )));
            }
        }
    }
}

/// PR-B r4: `environment` is a valid GitHub job key and carries no runner
/// choice, but its value is still validated fail-closed — a plain string
/// (environment name) or a mapping of only scalar `name`/`url` entries;
/// anything else is rejected, never ignored.
fn lint_environment(job: &str, env: Option<&Value>, out: &mut Vec<String>) {
    let Some(e) = env else { return };
    match e {
        Value::String(_) => {}
        Value::Mapping(m) => {
            for (k, v) in m {
                let key = scalar_key(k);
                if !key.eq_ignore_ascii_case("name") && !key.eq_ignore_ascii_case("url") {
                    out.push(msg(&format!(
                        "job `{job}`: `environment` mapping key `{key}` is not one of name/url"
                    )));
                }
                if !matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null) {
                    out.push(msg(&format!(
                        "job `{job}`: `environment.{key}` must be a scalar, got {}",
                        type_name(v)
                    )));
                }
            }
        }
        other => out.push(msg(&format!(
            "job `{job}`: `environment` must be a string or a name/url mapping, got {}",
            type_name(other)
        ))),
    }
}

fn msg(m: &str) -> String {
    format!("PUB-1 acP7: {m}")
}

fn lint_triggers(root: &Mapping, out: &mut Vec<String>) {
    for (key, val) in root {
        // serde_yaml may parse the bare key `on` as the string "on" or, under
        // YAML 1.1 boolean rules, as the boolean `true` — accept both.
        let is_on = match key {
            Value::String(s) => s.eq_ignore_ascii_case("on"),
            Value::Bool(b) => *b,
            _ => false,
        };
        if !is_on {
            continue;
        }
        match val {
            Value::String(s) => check_trigger(s, out),
            Value::Sequence(list) => {
                for t in list {
                    check_trigger(&scalar_key(t), out);
                }
            }
            Value::Mapping(m) => {
                for (t, _) in m {
                    check_trigger(&scalar_key(t), out);
                }
            }
            Value::Null => {}
            other => out.push(msg(&format!(
                "`on:` must be a string, a list or a mapping, got {}",
                type_name(other)
            ))),
        }
    }
}

fn check_trigger(trigger: &str, out: &mut Vec<String>) {
    let t = trigger.trim();
    if !ALLOWED_TRIGGERS.contains(&t) {
        out.push(msg(&format!(
            "trigger `{t}` is outside the acP5 allowlist (push, pull_request, workflow_dispatch, schedule)"
        )));
    }
}

fn lint_top_permissions(root: &Mapping, out: &mut Vec<String>) {
    match root.get("permissions") {
        None => out.push(msg(
            "top-level `permissions` is missing: it must be exactly `contents: read`",
        )),
        Some(Value::String(s)) => {
            if s == "write-all" {
                out.push(msg("top-level `permissions: write-all` is forbidden"));
            } else {
                out.push(msg(&format!(
                    "top-level `permissions` must be exactly `contents: read`, got `{s}`"
                )));
            }
        }
        Some(Value::Mapping(m)) => {
            let ok = m.len() == 1
                && m.get("contents")
                    .and_then(|v| v.as_str())
                    .map(|v| v.eq_ignore_ascii_case("read"))
                    .unwrap_or(false);
            if !ok {
                out.push(msg("top-level `permissions` must be exactly `contents: read`"));
            }
        }
        Some(other) => out.push(msg(&format!(
            "top-level `permissions` must be exactly `contents: read`, got {}",
            type_name(other)
        ))),
    }
}

fn lint_runs_on(job: &str, runs_on: Option<&Value>, out: &mut Vec<String>) {
    let Some(r) = runs_on else { return };
    let mut scalars = Vec::new();
    collect_strings(r, &mut scalars);
    if scalars.is_empty() {
        out.push(msg(&format!("job `{job}`: missing `runs-on`")));
        return;
    }
    // PR-B r3: `runs-on` is an ALLOWLIST, not a denylist — the job must run
    // on exactly one GitHub-hosted label. A list, a mapping (`labels:` /
    // `group:`) or a `${{ }}` expression can all select a self-hosted runner,
    // so only the plain allowed scalar passes.
    match r {
        Value::String(s) if HOSTED_RUNNERS.contains(&s.as_str()) => {}
        Value::String(s) => {
            if s.contains("${{") {
                out.push(msg(&format!(
                    "job `{job}`: runs-on `{s}` is a `${{ }}` expression — dynamic runner selection is forbidden on the public repo"
                )));
            } else if s.to_lowercase().contains("self-hosted") {
                out.push(msg(&format!(
                    "job `{job}`: runs-on `{s}` references `self-hosted` — no self-hosted runner may be used on the public repo"
                )));
            } else if s.split(',').any(|label| label.trim().to_lowercase().contains("framework")) {
                out.push(msg(&format!(
                    "job `{job}`: runs-on `{s}` names the owner's self-hosted runner `framework` — forbidden on the public repo"
                )));
            } else {
                out.push(msg(&format!(
                    "job `{job}`: runs-on `{s}` is not an allowed GitHub-hosted runner (allowed: {})",
                    HOSTED_RUNNERS.join(", ")
                )));
            }
        }
        other => out.push(msg(&format!(
            "job `{job}`: `runs-on` must be exactly the scalar `{}` — a list or mapping (`labels:`/`group:`) can select a self-hosted runner, got {}",
            HOSTED_RUNNERS.join(", "),
            type_name(other)
        ))),
    }
}

fn lint_job_permissions(job: &str, perms: Option<&Value>, out: &mut Vec<String>) {
    let Some(p) = perms else { return };
    match p {
        Value::Null => {}
        Value::String(s) => {
            if s == "write-all" {
                out.push(msg(&format!(
                    "job `{job}`: `permissions: write-all` is forbidden"
                )));
            } else {
                out.push(msg(&format!(
                    "job `{job}`: string `permissions: {s}` is not allowed — a job may only add pull-requests/issues/actions/contents: read"
                )));
            }
        }
        Value::Mapping(m) => {
            for (k, v) in m {
                let scope = scalar_key(k);
                let val = v.as_str().unwrap_or("");
                if !ALLOWED_JOB_PERMISSIONS.contains(&scope.as_str()) {
                    out.push(msg(&format!(
                        "job `{job}`: permission scope `{scope}` is not one of pull-requests/issues/actions/contents"
                    )));
                }
                if val == "write" || val == "write-all" {
                    out.push(msg(&format!(
                        "job `{job}`: `permissions: {scope}: {val}` — write access is forbidden on the public repo"
                    )));
                } else if !val.eq_ignore_ascii_case("read") {
                    out.push(msg(&format!(
                        "job `{job}`: `permissions: {scope}: {val}` — only `read` is allowed"
                    )));
                }
            }
        }
        other => out.push(msg(&format!(
            "job `{job}`: `permissions` must be a mapping, got {}",
            type_name(other)
        ))),
    }
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Sequence(seq) => {
            for item in seq {
                collect_strings(item, out);
            }
        }
        Value::Mapping(m) => {
            for (_, val) in m {
                collect_strings(val, out);
            }
        }
        _ => {}
    }
}

fn has_tag(v: &Value) -> bool {
    match v {
        Value::Tagged(_) => true,
        Value::Mapping(m) => m.iter().any(|(k, val)| has_tag(k) || has_tag(val)),
        Value::Sequence(seq) => seq.iter().any(has_tag),
        _ => false,
    }
}

fn find_merge_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Mapping(m) => {
            for (k, val) in m {
                if k.as_str() == Some("<<") {
                    out.push(msg("YAML merge key `<<` is not allowed in a public workflow"));
                }
                find_merge_keys(val, out);
            }
        }
        Value::Sequence(seq) => {
            for item in seq {
                find_merge_keys(item, out);
            }
        }
        _ => {}
    }
}

fn scalar_key(k: &Value) -> String {
    match k {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => format!("{other:?}"),
    }
}

/// Strip a trailing YAML comment (`#` at line start or preceded by
/// whitespace, outside quotes) so raw scans never match comment text.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Sequence(_) => "a list",
        Value::Mapping(_) => "a mapping",
        _ => "a tagged value",
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const BASE: &str = "name: fixture\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n";

/// Assert the fixture is rejected, and that every message cites the spec.
fn fails(yaml: &str) -> Vec<String> {
    let problems = lint(yaml);
    assert!(!problems.is_empty(), "fixture must be rejected by the lint:\n{yaml}");
    for p in &problems {
        assert!(p.contains("PUB-1 acP7"), "message must cite PUB-1 acP7: {p}");
    }
    problems
}

fn with_runs_on(runs_on: &str) -> String {
    BASE.replace("runs-on: ubuntu-24.04", &format!("runs-on: {runs_on}"))
}

fn with_on(on: &str) -> String {
    BASE.replace("on: [push, pull_request]", on)
}

#[test]
fn real_workflow_files_are_clean() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut files = Vec::new();
    collect_yaml_files(&dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no workflow files found under {}", dir.display());
    for f in &files {
        let text =
            std::fs::read_to_string(f).unwrap_or_else(|e| panic!("cannot read {}: {e}", f.display()));
        let problems = lint(&text);
        assert!(problems.is_empty(), "{}: {}", f.display(), problems.join(" | "));
    }
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read dir {}: {e}", dir.display()));
    for entry in entries {
        // PR-B r4 N3: a directory entry that cannot be read must fail the
        // ratchet, never be skipped — otherwise a workflow file could go
        // unlinted while the suite stays green.
        let entry = entry.unwrap_or_else(|e| panic!("cannot read entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files(&path, out);
        } else if matches!(
            path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref(),
            Some("yml") | Some("yaml")
        ) {
            out.push(path);
        }
    }
}

#[test]
fn baseline_fixture_is_clean() {
    assert!(lint(BASE).is_empty(), "{:?}", lint(BASE));
    // `on` as a plain string
    assert!(lint(&with_on("on: push")).is_empty());
    // `on` as a mapping, schedule + dispatch with config
    let m = with_on("on:\n  schedule:\n    - cron: '0 2 * * *'\n  workflow_dispatch:");
    assert!(lint(&m).is_empty(), "{:?}", lint(&m));
}

#[test]
fn on_key_parsed_as_boolean_true_is_handled() {
    // serde_yaml may resolve the bare key `on` under YAML 1.1 boolean rules
    // to `true`; the lint must treat it as the trigger section either way.
    let mut root = Mapping::new();
    root.insert(Value::Bool(true), Value::String("pull_request_target".into()));
    let mut out = Vec::new();
    lint_triggers(&root, &mut out);
    assert_eq!(out.len(), 1);
    assert!(out[0].contains("PUB-1 acP7"), "{out:?}");
}

#[test]
fn fixture_self_hosted_string_fails() {
    assert_any(&fails(&with_runs_on("self-hosted")), "self-hosted");
    // case variant still trips the specific message
    assert_any(&fails(&with_runs_on("Self-Hosted")), "self-hosted");
}

#[test]
fn fixture_self_hosted_list_fails() {
    // a list can mix a hosted label with a self-hosted one: rejected as a list
    assert_any(&fails(&with_runs_on("[self-hosted, linux, x64]")), "scalar");
}

#[test]
fn fixture_framework_label_fails() {
    assert_any(&fails(&with_runs_on("framework")), "framework");
    // list and mapping forms are rejected as non-scalar shapes outright
    assert_any(&fails(&with_runs_on("[ubuntu-24.04, framework]")), "scalar");
    assert_any(&fails(&with_runs_on("{labels: [ubuntu-24.04, framework]}")), "scalar");
    assert_any(&fails(&with_runs_on("{group: self-hosted-pool, labels: ubuntu-24.04}")), "scalar");
}

#[test]
fn fixture_runs_on_allowlist() {
    // the one allowed hosted label passes
    let ok = with_runs_on("ubuntu-24.04");
    assert!(lint(&ok).is_empty(), "{:?}", lint(&ok));
    // any other label is rejected, even plausible or case variants
    for label in ["linux", "Linux", "X64", "x64", "laptop", "ubuntu-latest", "ubuntu-24.04-arm"] {
        assert_any(&fails(&with_runs_on(label)), "not an allowed");
    }
    // a list is rejected even when every label looks hosted
    assert_any(&fails(&with_runs_on("[Linux, X64]")), "scalar");
    // a mapping (group or labels) is rejected
    assert_any(&fails(&with_runs_on("{group: Default}")), "scalar");
    assert_any(&fails(&with_runs_on("{labels: ubuntu-24.04}")), "scalar");
    // an expression is rejected
    assert_any(&fails(&with_runs_on("${{ matrix.os }}")), "expression");
}

#[test]
fn fixture_runs_on_expression_fails() {
    assert_any(&fails(&with_runs_on("${{ matrix.os }}")), "expression");
    assert_any(&fails(&with_runs_on("${{ github.runner_os }}")), "expression");
}

#[test]
fn fixture_case_variant_job_keys_fail() {
    // `Permissions:` at job level is recognised (case-insensitive) and rejected
    let y = BASE.replace("    steps:", "    Permissions: write-all\n    steps:");
    assert_any(&fails(&y), "write-all");
    // `Runs-On:` is recognised as runs-on, not ignored
    let y = BASE.replace("runs-on: ubuntu-24.04", "Runs-On: [self-hosted]");
    assert_any(&fails(&y), "runs-on");
    // an unknown job key fails closed
    let y = BASE.replace("    steps:", "    Bogus-Key: 1\n    steps:");
    assert_any(&fails(&y), "unknown job key");
}

#[test]
fn fixture_disallowed_triggers_fail() {
    for t in [
        "pull_request_target",
        "workflow_run",
        "issue_comment",
        "issues",
        "pull_request_review",
        "pull_request_review_comment",
        "discussion_comment",
    ] {
        // `on` as a plain string
        assert_any(&fails(&with_on(&format!("on: {t}"))), "allowlist");
        // `on` as a mapping
        assert_any(&fails(&with_on(&format!("on:\n  {t}:"))), "allowlist");
    }
    // `on` as a list containing one bad trigger
    assert_any(&fails(&with_on("on: [push, workflow_run]")), "allowlist");
}

#[test]
fn fixture_write_all_top_level_fails() {
    let p = fails(&BASE.replace("permissions:\n  contents: read", "permissions: write-all"));
    assert_any(&p, "write-all");
}

fn assert_any(problems: &[String], needle: &str) {
    assert!(problems.iter().any(|p| p.contains(needle)),
        "expected a message containing `{needle}`, got {problems:?}");
}

#[test]
fn fixture_tagged_values_fail() {
    assert_any(&fails("name: x\non: push\npermissions:\n  contents: read\njobs: !x { build: { runs-on: [self-hosted, framework], steps: [{ run: echo ok }] } }\n"), "tagged");
    assert_any(&fails(&with_runs_on("!x [self-hosted, framework]")), "tagged");
}

#[test]
fn fixture_reusable_workflow_job_fails() {
    let y = "name: x\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: someone/repo/.github/workflows/w.yml@main\n";
    assert_any(&fails(y), "reusable workflow");
}

#[test]
fn fixture_job_without_runs_on_fails() {
    let y = "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - run: echo ok\n";
    assert_any(&fails(y), "missing `runs-on`");
}

#[test]
fn fixture_duplicate_runs_on_fails() {
    // GitHub keeps the last value, the lint must never read a different one
    let y = BASE.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-24.04\n    runs-on: [self-hosted]");
    let p = fails(&y);
    // either the parser rejects the duplicate key or the lint rejects the list
    assert!(p.iter().any(|m| m.contains("does not parse") || m.contains("runs-on")), "{p:?}");
}

#[test]
fn fixture_case_variant_root_key_fails() {
    assert_any(&fails(&BASE.replace("jobs:", "Jobs:")), "unknown top-level key");
}

#[test]
fn fixture_empty_runs_on_fails() {
    assert_any(&fails(&with_runs_on("[]")), "missing `runs-on`");
    assert_any(&fails(&with_runs_on("")), "missing `runs-on`");
}

#[test]
fn fixture_multiple_documents_fail() {
    assert_any(&fails(&format!("{BASE}---\n{}", with_runs_on("self-hosted"))), "does not parse");
}

#[test]
fn fixture_job_contents_write_fails() {
    let y = BASE.replace(
        "    steps:",
        "    permissions:\n      contents: write\n    steps:",
    );
    let p = fails(&y);
    assert!(p.iter().any(|m| m.contains("contents: write")), "{p:?}");
}

#[test]
fn fixture_job_write_all_fails() {
    let y = BASE.replace(
        "    steps:",
        "    permissions:\n      pull-requests: write-all\n    steps:",
    );
    let p = fails(&y);
    assert!(p.iter().any(|m| m.contains("write-all")), "{p:?}");
}

#[test]
fn fixture_merge_key_fails() {
    // PR-B r4 N2: the merge key sits under the job's `defaults:` — an allowed
    // key whose value nothing else lints — so the ONLY messages this fixture
    // can produce are the two merge-key nets (raw `<<:` scan + parsed tree).
    // Delete both nets and this fixture is clean, which is exactly what the
    // all-messages assertion below proves.
    let y = "name: fixture\non: push\npermissions:\n  contents: read\ndefaults: &base\n  run:\n    shell: bash\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    defaults:\n      <<: *base\n    steps:\n      - run: echo ok\n";
    let p = fails(y);
    assert_any(&p, "YAML merge key");
    assert!(
        p.iter().all(|m| m.contains("YAML merge key")),
        "the fixture must fail BECAUSE of the merge key, got {p:?}"
    );
}

#[test]
fn fixture_duplicate_job_keys_differing_only_by_case_fail() {
    // `job_get` reads the first match, so without the duplicate check this
    // fixture would silently pass on the good `runs-on` and ignore `Runs-On`.
    let y = BASE.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-24.04\n    Runs-On: [self-hosted]");
    let p = fails(&y);
    assert_any(&p, "duplicate key `runs-on`");
}

#[test]
fn fixture_duplicate_root_keys_differing_only_by_case_fail() {
    let y = BASE.replace(
        "permissions:\n  contents: read",
        "permissions:\n  contents: read\nPermissions:\n  contents: read",
    );
    let p = fails(&y);
    assert_any(&p, "duplicate key `permissions`");
}

#[test]
fn fixture_environment_key_is_validated_fail_closed() {
    // valid shapes pass: a plain string, or a name/url mapping
    let y = BASE.replace("    steps:", "    environment: production\n    steps:");
    assert!(lint(&y).is_empty(), "{:?}", lint(&y));
    let y = BASE.replace(
        "    steps:",
        "    environment:\n      name: production\n      url: https://example.invalid\n    steps:",
    );
    assert!(lint(&y).is_empty(), "{:?}", lint(&y));
    // fail-closed on the value: a list, an unknown sub-key, a non-scalar sub-value
    let y = BASE.replace("    steps:", "    environment: [production]\n    steps:");
    assert_any(&fails(&y), "`environment` must be a string or a name/url mapping");
    let y = BASE.replace(
        "    steps:",
        "    environment:\n      name: production\n      bogus: 1\n    steps:",
    );
    assert_any(&fails(&y), "not one of name/url");
    let y = BASE.replace(
        "    steps:",
        "    environment:\n      name: [production]\n    steps:",
    );
    assert_any(&fails(&y), "must be a scalar");
}

#[test]
fn job_may_add_read_only_scopes() {
    let y = BASE.replace(
        "    steps:",
        "    permissions:\n      pull-requests: read\n      issues: read\n      actions: read\n      contents: read\n    steps:",
    );
    assert!(lint(&y).is_empty(), "{:?}", lint(&y));
}

#[test]
fn comment_mentioning_self_hosted_does_not_fail() {
    let y = "# runs-on: [self-hosted, framework] — a comment must NOT fail the lint\n# neither does a comment quoting PUB-1 acP7 or <<:\nname: fixture\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      # self-hosted in a step comment\n      - run: echo 'self-hosted'\n";
    assert!(lint(y).is_empty(), "{:?}", lint(y));
}
