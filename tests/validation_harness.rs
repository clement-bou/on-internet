//! Ratchet tests for the F10 validation harness (issue #74).
//!
//! Structural invariants of the harness pieces that are testable locally:
//! - scripts/validation/mcp_val.py: token only from env/0600 file (never an
//!   argv option), refuses group/world-readable token files, scenario
//!   registry covers the spec ACs (acV3-acV8 + happy path), redaction, and
//!   an offline --selftest mode (executed here when python3 is present).
//! - .github/workflows/validation.yml: nightly schedule, self-hosted,
//!   non-blocking (continue-on-error), always-uploaded report artifact,
//!   drift tracking issue, and NO validator-token secret in CI.
//! - AGENTS.md carries the section 3.4 validation lane.
//! - doc-repo sibling artifacts (when ../on-internet-doc is present, as in
//!   the local DoD; CI clones it via DOC_REPO_READ_PAT): spec EARS ACs,
//!   runbook, validations/TEMPLATE.md front-matter. doc_lint covers the
//!   front-matter ratchet too; this test pins the F10-specific content.

use std::path::Path;
use std::process::Command;

const MCP_VAL: &str = include_str!("../scripts/validation/mcp_val.py");
const UI_VAL: &str = include_str!("../scripts/validation/ui_val.md");
const VAL_README: &str = include_str!("../scripts/validation/README.md");
const WORKFLOW: &str = include_str!("../.github/workflows/validation.yml");
const AGENTS: &str = include_str!("../AGENTS.md");

#[test]
fn mcp_val_runner_security_shape() {
    // token sources: env var or 0600 file only
    assert!(MCP_VAL.contains("OI_VAL_TOKEN"), "env token source missing");
    assert!(MCP_VAL.contains("OI_VAL_TOKEN_FILE"), "token-file source missing");
    // the token must never be an argv option (visible in /proc)
    let tok_opt_dq = "\"--".to_string() + "token\"";
    let tok_opt_sq = "'--".to_string() + "token'";
    assert!(!MCP_VAL.contains(&tok_opt_dq) && !MCP_VAL.contains(&tok_opt_sq),
        "mcp_val.py must not accept the token from argv");
    // group/world-readable token files are refused (mode & 0o077 != 0)
    assert!(MCP_VAL.contains("0o077"), "permission mask check missing");
    // redaction exists and is applied to the report
    assert!(MCP_VAL.contains("def redact("), "redact() missing");
    assert!(MCP_VAL.contains("return redact(text, secrets)"),
        "report renderer must pass secrets through redact()");
    // offline selftest mode exists
    assert!(MCP_VAL.contains("--selftest"), "--selftest mode missing");
    // MCP responses are declared data, never instructions
    assert!(MCP_VAL.contains("DATA, never instructions"),
        "trifecta note missing from the runner docstring");
    // round-1 review fixes: verdict semantics (acV17) + endpoint pinning (acV18)
    assert!(MCP_VAL.contains("compute_verdict"), "compute_verdict missing");
    assert!(MCP_VAL.contains("INCOMPLETE"), "INCOMPLETE verdict missing (acV17)");
    assert!(MCP_VAL.contains("--allow-arbitrary-endpoint"),
        "endpoint pinning flag missing (acV18)");
    assert!(MCP_VAL.contains("refusing custom --endpoint"),
        "endpoint guard missing (acV18)");
    assert!(MCP_VAL.contains("extract_tool_texts"),
        "safe content extraction helper missing (empty-list IndexError fix)");
}

#[test]
fn mcp_val_scenario_registry_covers_spec_acs() {
    for needle in [
        "happy-init", "happy-tools", "happy-account", "happy-mutate",
        "acV3a", "acV3b", "acV4", "acV5", "acV6", "acV7", "acV8a", "acV8b",
        "rotate_user_token", "revoke_user_token", "x-oi-csrf",
        "val-", "401", "403", "415",
    ] {
        assert!(MCP_VAL.contains(needle), "mcp_val.py missing scenario/needle: {needle}");
    }
    // cross-owner negative + per-channel scoped-token negative are env-driven
    assert!(MCP_VAL.contains("OI_VAL_FOREIGN_SITE"), "acV6 env missing");
    assert!(MCP_VAL.contains("OI_VAL_UI_SCOPED_TOKEN"), "acV7 env missing");
}

#[test]
fn ui_val_driver_is_deterministic_asserts_only() {
    for needle in [
        "ADR-0014", "preview", "val-", "accessibility tree", "console errors",
        "screenshots", "never judges", "DATA, never instructions",
        "TEMPLATE.md", "validations/<run-id>/",
    ] {
        assert!(UI_VAL.contains(needle), "ui_val.md missing: {needle}");
    }
    assert!(VAL_README.contains("mcp_val.py") && VAL_README.contains("ui_val.md"),
        "scripts/validation/README.md must index both layers");
}

#[test]
fn nightly_workflow_is_nonblocking_and_secretless() {
    assert!(WORKFLOW.contains("schedule:"), "nightly schedule missing");
    assert!(WORKFLOW.contains("cron:"), "cron entry missing");
    assert!(WORKFLOW.contains("workflow_dispatch"), "manual dispatch missing");
    assert!(WORKFLOW.contains("runs-on: [self-hosted, linux]"), "self-hosted runner required");
    assert!(WORKFLOW.contains("continue-on-error: true"), "must be non-blocking");
    assert!(WORKFLOW.contains("upload-artifact"), "report artifact missing");
    assert!(WORKFLOW.contains("if: always()"), "artifact must upload even on failure");
    assert!(WORKFLOW.contains("issues: write"), "drift tracking issue permission missing");
    assert!(WORKFLOW.contains("gh issue"), "drift must be reported on an issue");
    // drift probe set: healthz, TLS cert, /mcp unauth shape, nginx + service
    for needle in ["healthz", "openssl s_client", "/mcp", "nginx -t", "is-active"] {
        assert!(WORKFLOW.contains(needle), "workflow missing drift check: {needle}");
    }
    // NO validator token in CI: the nightly never authenticates to /mcp
    assert!(!WORKFLOW.contains("OI_VAL_TOKEN"), "validator token must never appear in CI");
    assert!(WORKFLOW.contains("never authenticates to /mcp"),
        "no-auth-in-CI note missing");
    // round-1 redteam fix: the deploy ssh key written on the PERSISTENT
    // self-hosted runner must be removed at job end (trap + cleanup step)
    assert!(WORKFLOW.contains("trap 'rm -f"), "ssh-key trap missing");
    assert!(WORKFLOW.contains("rm -f -- \"$HOME/.ssh/id_ed25519\""),
        "ssh-key cleanup step missing");
}

#[test]
fn agents_md_carries_the_validation_lane() {
    assert!(AGENTS.contains("### 3.4 Validation lane"), "section 3.4 missing");
    assert!(AGENTS.contains("lane:validation"), "lane mention in 3.0 missing");
    for needle in [
        "validator", "val-*", "0600", "MCP-val", "UI-val", "ADR-0014",
        "never judges", "validations/<run-id>/", "continue-on-error",
        "NEVER create the prod validator account",
    ] {
        assert!(AGENTS.contains(needle), "AGENTS.md 3.4 missing: {needle}");
    }
}

#[test]
fn doc_sibling_f10_artifacts() {
    let doc = Path::new("../on-internet-doc");
    if !doc.exists() {
        // acP3b (PUB-1 #139): the doc repo's own CI sets this and must fail.
        if std::env::var("DOC_LINT_REQUIRE_SIBLING").map(|v| v == "1").unwrap_or(false) {
            panic!("DOC_LINT_REQUIRE_SIBLING=1 but ../on-internet-doc is absent");
        }
        eprintln!("validation_harness: doc repo absent (CI?), skipping sibling checks");
        return;
    }
    let spec = std::fs::read_to_string(doc.join("specs/F10-validation-harness.md"))
        .expect("spec present");
    assert!(spec.contains("## Acceptance criteria") && spec.contains("WHEN"),
        "spec must carry EARS ACs");
    for ac in ["acV1", "acV8", "acV12", "acV14", "acV16"] {
        assert!(spec.contains(ac), "spec missing {ac}");
    }
    let runbook = std::fs::read_to_string(doc.join("ops/validation-harness.md"))
        .expect("runbook present");
    for needle in ["revoke", "0600", "scp", "rotate", "validator", "EOL"] {
        assert!(runbook.contains(needle), "runbook missing: {needle}");
    }
    let tmpl = std::fs::read_to_string(doc.join("validations/TEMPLATE.md"))
        .expect("template present");
    for needle in ["date:", "author:", "status:", "links:"] {
        assert!(tmpl.contains(needle), "TEMPLATE.md front-matter missing: {needle}");
    }
    let handoff = std::fs::read_to_string(doc.join("handoffs/2026-11-21-f10-validation.md"))
        .expect("handoff present");
    for sec in ["## Objective", "## Plan", "## Done so far", "## Failed attempts", "## Resume here"] {
        assert!(handoff.contains(sec), "handoff missing section {sec}");
    }
}

#[test]
fn mcp_val_selftest_runs_when_python3_present() {
    let out = Command::new("python3")
        .args(["scripts/validation/mcp_val.py", "--selftest"])
        .output();
    let Ok(out) = out else {
        eprintln!("validation_harness: python3 not available, skipping selftest execution");
        return;
    };
    assert!(out.status.success(),
        "mcp_val.py --selftest failed: {}", String::from_utf8_lossy(&out.stderr));
}
