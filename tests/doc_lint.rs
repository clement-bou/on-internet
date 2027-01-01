//! doc_lint — front-matter & structure ratchet for the documentation set.
//!
//! Checks the files changed vs origin/main (per-file ratchet like
//! no_french.rs; whole file when new):
//! 1. Added .md artifacts in ../on-internet-doc (specs/, handoffs/, audits/,
//!    journal/, postmortems/, README, ROADMAP, HISTORY) must start with a
//!    YAML front-matter block containing date, author, status, links.
//! 2. ADR files under docs/adr/ must contain `status:`.
//! 3. handoffs/*.md must contain the 5 mandatory sections.
//! 4. specs/*.md must contain "## Acceptance criteria" and "WHEN".
//! 5. ROADMAP.md must NOT regrow history/ADR-list content (F6 guard).
//! 6. ROADMAP claims-table ratchet (F11, whole-table, current state) — ADVISORY
//!    since SPEC-117 (ac117-7): every finding is an eprintln, never a failure.
//!    The table is a queue, not a gate; a merge no longer turns in-flight PRs
//!    red. Findings: (a) a story key with both an open row (Released empty) and
//!    a DONE row; (b) an open row whose State cites a merged PR as `PR #N`
//!    (merged, never released); (c) out-of-range Since / Released stamps (e.g.
//!    month 13), day not valid for the month (2026-02-31), rows with too few
//!    cells, or Released earlier than Since; (d) DONE state with an empty
//!    Released. A State starting (case-insensitive, after `*`/`~`/spaces)
//!    with an open-state prefix — IN PROGRESS, AT REVIEW, INTERRUPTED,
//!    BLOCKED, CLAIMED — is never DONE ("round 1 DONE, round 2 pending" is
//!    prose).
//!    What still BLOCKS: check 1 (a ROADMAP or any other changed doc artifact
//!    with no valid front-matter) and the `claims_selftests`, the pure-function
//!    parse/rule tests with synthetic input. Only the verdict on the LIVE table
//!    is advisory, so do not read this item as "the registry is unvalidated".
//!    The findings go to stderr, so the suite runs with `-- --nocapture` in CI
//!    (libtest hides the output of a passing test).
//!    Convention: the State cell cites the row's OWN PR as `PR #N` (also
//!    "merged PR #N" — that is exactly the drift (b) catches). Only a cite
//!    right after the whole words "follow-up to" or "supersedes", with one
//!    optional "merged" in between ("follow-up to merged PR #75"), is
//!    context and is ignored by (b). If the owner ever wants a post-merge
//!    open window, it gets an explicit token (e.g. `DEPLOY PENDING`) that
//!    downgrades (b) to WARN — never ordinary prose. Merged set = `gh pr list --state
//!    merged` (15 s deadline) when gh is available and succeeds, joined with
//!    origin/main subjects ending in `(#N)` (silent fallback to subjects
//!    only; a warning if the gh list hits its --limit). The local
//!    origin/main may be stale (not fetched): (b) can then miss a merge,
//!    never invent one.
//!    WARN only (eprintln, never fail) on open claims > 24 h old.
//!    The parse + rules are pure functions with synthetic self-tests that run
//!    even in CI.
//!
//! When ../on-internet-doc does not exist (the public CI, PUB-1 #139), the
//! doc-repo checks (1, 3-6) skip cleanly — unless DOC_LINT_REQUIRE_SIBLING=1 is
//! set (the doc repo's own doc-lint.yml, acP13), in which case they FAIL, not
//! skip. The code-repo-only assertions (ADR `status:` under docs/adr/) live in
//! their own test, `code_repo_docs_lint` (acP3b): it needs no sibling and
//! FAILS when origin/main is missing, never skips.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const DOC_REPO: &str = "../on-internet-doc";

/// acP3b (PUB-1 #139): DOC_LINT_REQUIRE_SIBLING=1 (set by the doc repo's own
/// workflow, acP13) turns the doc-repo skips below into failures.
fn require_sibling() -> bool {
    std::env::var("DOC_LINT_REQUIRE_SIBLING").map(|v| v == "1").unwrap_or(false)
}

fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let ep = e.path();
            if ep.is_dir() { v.extend(walk(&ep)); }
            else if ep.extension().map(|x| x == "md").unwrap_or(false) { v.push(ep); }
        }
    }
    v
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        // Concurrent test binaries may run `git diff` in parallel; without
        // this the index refresh races on .git/index.lock (observed flake).
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() { return None; }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn baseline() -> Option<String> {
    if std::env::var("NO_FRENCH_BASELINE").is_ok() {
        return std::env::var("NO_FRENCH_BASELINE").ok();
    }
    git(&["rev-parse", "--verify", "--quiet", "origin/main"]).map(|_| "origin/main".to_string())
}

fn changed_lines(base: &str, path: &str) -> Vec<String> {
    let tracked = git(&["cat-file", "-e", &format!("{base}:{path}")]).is_some();
    if !tracked {
        return std::fs::read_to_string(path)
            .map(|s| s.lines().map(|l| l.to_string()).collect())
            .unwrap_or_default();
    }
    git(&["diff", "-U0", base, "--", path])
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| l[1..].to_string())
        .collect()
}

fn has_front_matter(s: &str) -> bool {
    let t = s.trim_start();
    if !t.starts_with("---") { return false; }
    let rest = &t[3..];
    let end = rest.find("\n---").unwrap_or(usize::MAX);
    let fm = &rest[..end.min(rest.len())];
    fm.contains("date:") && fm.contains("author:") && fm.contains("status:") && fm.contains("links:")
}

/// YYYY-MM-DD (UTC date)
fn is_utc_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-' && b[7] == b'-'
        && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// YYYY-MM-DD HH:MM (full UTC timestamp)
fn is_utc_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 16
        && b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':'
        && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || i == 10 || i == 13 || c.is_ascii_digit())
}

#[test]
fn doc_artifacts_carry_front_matter() {
    // acP3b (PUB-1 #139): the public CI has no ../on-internet-doc sibling by
    // design — doc-repo checks skip there, unless DOC_LINT_REQUIRE_SIBLING=1
    // (doc repo's own workflow, acP13) makes them fail.
    let doc = Path::new(DOC_REPO);
    if !doc.exists() {
        if require_sibling() {
            panic!("doc_lint: {DOC_REPO} absent with DOC_LINT_REQUIRE_SIBLING=1 — doc-repo checks fail, not skip (acP3b)");
        }
        eprintln!("doc_lint: doc repo absent (public CI), skipping doc-repo checks");
        return;
    }
    let Some(base) = baseline() else { eprintln!("doc_lint: no baseline, skipping"); return; };
    let mut problems: Vec<String> = Vec::new();

    // --- doc repo artifacts (whole current-file check for NEW files and
    // --- changed-line check flagging; front-matter is header-level = checked per file)
    for f in walk(doc) {
        let rel = f.strip_prefix(doc).unwrap().to_string_lossy().to_string();
        if !doc.join(&rel).exists() { continue; }
        let Ok(content) = std::fs::read_to_string(&f) else { continue };
        if !has_front_matter(&content) {
            problems.push(format!("{DOC_REPO}/{rel}: missing/incomplete front-matter (date/author/status/links)"));
        }
        if rel.starts_with("handoffs/") {
            for sec in ["## Objective", "## Plan", "## Done so far", "## Failed attempts", "## Resume here"] {
                if !content.contains(sec) {
                    problems.push(format!("{DOC_REPO}/handoffs/{rel}: missing section {sec}"));
                }
            }
        }
        if rel.starts_with("specs/") {
            if !content.contains("## Acceptance criteria") || !content.contains("WHEN") {
                problems.push(format!("{DOC_REPO}/specs/{rel}: EARS acceptance criteria missing"));
            }
        }
    }

    // --- ROADMAP regrowth guard (F6): no history/ADR-list re-growth in changed lines
    if Path::new(&format!("{DOC_REPO}/ROADMAP.md")).exists() {
        let rel = format!("{DOC_REPO}/ROADMAP.md");
        for l in changed_lines(&base, &rel) {
            let low = l.to_lowercase();
            if low.contains(" adr-00") && low.contains(" · ") {
                problems.push(format!("{rel}: looks like an ADR list (history belongs in HISTORY.md, decisions in docs/adr/)"));
            }
            if low.contains("2026-10-2") && low.contains("delivered") {
                problems.push(format!("{rel}: delivered-history content regrown (HISTORY.md is the home)"));
            }
        }
    }

    // --- claims-table structure (#59; redteam F7/R2-F7/R3-F3): STRICT parse
    // of the claims table in the "## Claims in progress" section.
    // R3-F3: the header line must EQUAL the expected header exactly (no raw
    // contains()); rows are the contiguous pipe-lines after the separator and
    // stop at the first blank/non-pipe line; any pipe line AFTER the table
    // ended = error (no silent skip); malformed rows (cell count, Since /
    // Released formats) = error. R2-F7: ROADMAP.md unreadable = error.
    let rel = format!("{DOC_REPO}/ROADMAP.md");
    const EXPECTED_HEADER: &str = "| Story | Claimed by | Since (UTC) | Released (UTC) | State / handoff |";
    match std::fs::read_to_string(&rel) {
        Err(e) => problems.push(format!("{rel}: unreadable ({e}) — claims-table check cannot run (redteam R2-F7)")),
        Ok(content) => {
            match content.find("## Claims in progress") {
                None => problems.push(format!("{rel}: '## Claims in progress' section missing")),
                Some(start) => {
                    let rest = &content[start..];
                    let end = rest.find("\n## ").map(|i| i + 1).unwrap_or(rest.len());
                    let section = &rest[..end];
                    // state: 0 = before header, 1 = expect separator, 2 = in rows, 3 = table ended
                    let mut state = 0u8;
                    for l in section.lines() {
                        let lt = l.trim();
                        match state {
                            0 => {
                                if lt == EXPECTED_HEADER {
                                    state = 1;
                                } else if l.starts_with('|') && l.contains("Since (UTC)") {
                                    problems.push(format!("{rel}: claims header must EQUAL '{EXPECTED_HEADER}' exactly, got '{}' (R3-F3)", &lt[..lt.len().min(100)]));
                                    state = 3;
                                }
                            }
                            1 => {
                                if l.starts_with('|') && l.chars().all(|c| c == '|' || c == '-' || c == ' ' || c == ':') {
                                    state = 2;
                                } else {
                                    problems.push(format!("{rel}: separator row missing/malformed after claims header: '{}'", &lt[..lt.len().min(80)]));
                                    state = 3;
                                }
                            }
                            2 => {
                                if l.starts_with('|') {
                                    let cells: Vec<&str> = l.split('|').map(|c| c.trim()).collect();
                                    // ['', story, claimed, since, released, state, '']
                                    if cells.len() < 6 {
                                        problems.push(format!("{rel}: claims row has {} cells, expected >= 6 (Story/Claimed/Since/Released/State)", cells.len()));
                                    } else {
                                        if !is_utc_datetime(cells[3]) {
                                            problems.push(format!("{rel}: claims row Since (UTC) must be 'YYYY-MM-DD HH:MM', got '{}'", cells[3]));
                                        }
                                        if !cells[4].is_empty() && !is_utc_date(cells[4]) && !is_utc_datetime(cells[4]) {
                                            problems.push(format!("{rel}: claims row Released (UTC) must be empty or a UTC date/datetime, got '{}'", cells[4]));
                                        }
                                    }
                                } else {
                                    // first blank or non-pipe line ends the table (R3-F3)
                                    state = 3;
                                }
                            }
                            _ => {
                                if l.starts_with('|') {
                                    problems.push(format!("{rel}: pipe line after the claims table ended — malformed or silently skipped row: '{}' (R3-F3)", &lt[..lt.len().min(80)]));
                                }
                            }
                        }
                    }
                    if state == 0 {
                        problems.push(format!("{rel}: claims table header not found — expected exactly '{EXPECTED_HEADER}' (R3-F3)"));
                    }
                }
            }
        }
    }

    assert!(problems.is_empty(), "doc_lint findings:\n{}", problems.join("\n"));
    let _ = changed_lines; // ratchet helper kept for the ROADMAP guard
}

/// acP3b (PUB-1 #139): the code-repo-only assertions — they read only THIS
/// repo, so they need no ../on-internet-doc sibling and still fail the public
/// CI (hosted runners, no doc clone). When origin/main — the ratchet
/// baseline — is missing the test FAILS, never skips: a shallow checkout must
/// not silently disable the gate.
#[test]
fn code_repo_docs_lint() {
    let Some(_base) = baseline() else {
        panic!("doc_lint: no baseline (origin/main missing) — code-repo checks fail, not skip (acP3b; the checkout needs fetch-depth: 0)");
    };
    let mut problems: Vec<String> = Vec::new();

    // --- ADRs in this repo (moved unchanged from doc_artifacts_carry_front_matter)
    if Path::new("docs/adr").exists() {
        for f in walk(Path::new("docs/adr")) {
            let Ok(content) = std::fs::read_to_string(&f) else { continue };
            let rel = f.to_string_lossy().to_string();
            if !content.contains("status:") {
                problems.push(format!("{rel}: ADR missing status:"));
            }
        }
    }

    assert!(problems.is_empty(), "doc_lint code-repo findings:\n{}", problems.join("\n"));
}

// ---------------------------------------------------------------------------

/// E7-S1a (ac287): ADR-0015 carries ONLY the amendment body — the spec revision
/// preamble and the SPLIT-OUT E7-LAKE collision-guard RULES must NOT leak into
/// the ADR. The amendment source of truth is target/vibe/adr-0015-amendment.md
/// when present: the appended body (heading to EOF) must equal it exactly.
#[test]
fn adr0015_amendment_content_only() {
    let adr_path = "docs/adr/0015-per-app-internal-networks.md";
    let adr = std::fs::read_to_string(adr_path).expect("ADR-0015 readable");
    // front-matter intact (doc_lint status: check also covers this file)
    assert!(adr.starts_with("---"), "ADR-0015 front-matter intact");
    let heading = "## Amendment 2026-12-31";
    let count = adr.matches(heading).count();
    assert_eq!(count, 1, "exactly one amendment heading in {adr_path}: {count}");
    let appended = &adr[adr.find(heading).unwrap()..];
    // The revision preamble of the spec is NOT part of the ADR.
    for marker in ["**Rev 10", "Revision 10"] {
        assert!(!adr.contains(marker), "{adr_path} must not carry the spec preamble marker {marker:?}");
    }
    // The SPLIT-OUT E7-LAKE collision-guard rules are NOT in the amendment:
    // no claimed-dir refusal rule, no -lake detection/listing rule, no
    // lake-dir rm -rf refusal rule. (The split-out NOTICE naming the
    // E7-LAKE story is allowed and expected.)
    for forbidden in [
        "claimed-dir",
        "another existing site claims",
        "REFUSES to `rm -rf` a lake dir",
        "`-lake` sites are DETECTED",
        "DETECTED and LISTED",
    ] {
        assert!(!appended.contains(forbidden), "appended amendment must not contain the split-out rule marker {forbidden:?}");
    }
    assert!(appended.contains("E7-LAKE collision guard"), "the split-out notice naming E7-LAKE is present");
}

// Check 6 — ROADMAP claims-table ratchet (F11). Pure functions on &str so the
// rules are self-tested on synthetic tables (these tests run even in CI).
// ---------------------------------------------------------------------------

const CLAIMS_SECTION: &str = "## Claims in progress";
/// State prefixes of a still-open claim: such a row is never DONE even when
/// its prose mentions DONE (matched case-insensitively).
const OPEN_STATE_PREFIXES: [&str; 5] = ["IN PROGRESS", "AT REVIEW", "INTERRUPTED", "BLOCKED", "CLAIMED"];
const CLAIMS_HEADER: &str = "| Story | Claimed by | Since (UTC) | Released (UTC) | State / handoff |";

#[derive(Debug, Clone, PartialEq)]
struct ClaimRow {
    line: usize,
    story_key: String,
    since: String,
    released: String,
    state: String,
}

impl ClaimRow {
    fn is_open(&self) -> bool { self.released.is_empty() }
    fn is_done(&self) -> bool {
        let stripped = self.state
            .trim_start_matches(|c: char| c == '*' || c == '~' || c.is_whitespace())
            .to_uppercase();
        contains_word(&self.state, "DONE") && !OPEN_STATE_PREFIXES.iter().any(|p| stripped.starts_with(p))
    }
    fn label(&self) -> String { format!("line {}: '{}'", self.line, self.story_key) }
}

/// Case-sensitive whole-word match (word chars = ASCII alphanumeric or '_').
fn contains_word(hay: &str, word: &str) -> bool {
    let is_w = |c: char| c.is_ascii_alphanumeric() || c == '_';
    hay.match_indices(word).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let after = hay[i + word.len()..].chars().next();
        !before.map(is_w).unwrap_or(false) && !after.map(is_w).unwrap_or(false)
    })
}

fn story_key(cell: &str) -> String {
    cell.replace("**", "").replace("~~", "").trim().to_string()
}

/// Rows of the claims table: from the exact header in the claims section,
/// after the separator, up to the first non-table line. Line numbers are
/// 1-based within `doc`. A missing trailing pipe is normalised. Returns the
/// rows plus row-shape errors the strict parse above does NOT report (it
/// only rejects < 6 raw split cells); a missing table yields no rows (the
/// strict parse reports that).
fn parse_claims(doc: &str) -> (Vec<ClaimRow>, Vec<String>) {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    let mut in_section = false;
    let mut state = 0u8; // 0 = before header, 1 = separator, 2 = rows
    for (i, l) in doc.lines().enumerate() {
        let lt = l.trim();
        if !in_section {
            if lt.starts_with(CLAIMS_SECTION) { in_section = true; }
            continue;
        }
        match state {
            0 => {
                if lt.starts_with("## ") { break; }
                if lt == CLAIMS_HEADER { state = 1; }
            }
            1 => { state = 2; }
            _ => {
                if !lt.starts_with('|') { break; }
                let raw: Vec<&str> = lt.split('|').map(|c| c.trim()).collect();
                // raw = ['', story, claimed, since, released, state..., ''?]
                let mut cells: Vec<&str> = raw[1..].to_vec();
                if lt.len() > 1 && lt.ends_with('|') { cells.pop(); }
                // cells = [story, claimed, since, released, state...]
                if cells.len() < 5 {
                    if raw.len() >= 6 { // < 6 raw cells: already reported by the strict parse
                        errors.push(format!("(c) line {}: claims row has {} cells, expected 5 (Story/Claimed/Since/Released/State)", i + 1, cells.len()));
                    }
                    continue;
                }
                let state_cell = cells[4..].join("|");
                rows.push(ClaimRow {
                    line: i + 1,
                    story_key: story_key(cells[0]),
                    since: cells[2].to_string(),
                    released: cells[3].to_string(),
                    state: state_cell,
                });
            }
        }
    }
    (rows, errors)
}

/// True when the text before a `PR #N` cite ends with the whole words
/// "follow-up to" or "supersedes", optionally followed by one "merged".
fn is_context_cite(before: &str) -> bool {
    let lower = before.to_lowercase();
    let mut words: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || c == '*' || c == '~')
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric() && c != '-'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.last() == Some(&"merged") { words.pop(); }
    words.ends_with(&["follow-up", "to"]) || words.ends_with(&["supersedes"])
}

/// The row's OWN PR numbers, cited as `PR #N` in a cell; context cites
/// (see `is_context_cite`) are skipped.
fn cited_prs(cell: &str) -> Vec<u32> {
    cell.match_indices("PR #")
        .filter_map(|(i, m)| {
            if is_context_cite(&cell[..i]) { return None; }
            let digits: String = cell[i + m.len()..].chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        })
        .collect()
}

/// PR numbers merged on main: commit subjects ending in `(#N)`.
fn merged_prs_from_subjects(log: &str) -> BTreeSet<u32> {
    log.lines()
        .filter_map(|l| {
            let l = l.trim_end();
            let inner = l.strip_suffix(')')?;
            let open = inner.rfind("(#")?;
            inner[open + 2..].parse().ok()
        })
        .collect()
}

/// Merged PR numbers from GitHub via gh; empty (silent fallback to the
/// subject heuristic) when gh is missing, unauthenticated or fails.
/// gh is bounded by a deadline (spawn + try_wait poll, kill on timeout).
fn merged_prs_from_gh() -> BTreeSet<u32> {
    use std::io::Read;
    use std::time::{Duration, Instant};
    const GH_LIMIT: usize = 500;
    const GH_DEADLINE: Duration = Duration::from_secs(15);
    let limit = GH_LIMIT.to_string();
    let Ok(mut child) = Command::new("gh")
        .args(["pr", "list", "-R", "clement-bou/on-internet", "--state", "merged",
               "--limit", limit.as_str(), "--json", "number", "-q", ".[].number"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else { return BTreeSet::new() };
    // drain stdout on a thread so a full pipe cannot stall the child
    let mut stdout = child.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        buf
    });
    let start = Instant::now();
    let ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if start.elapsed() < GH_DEADLINE => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    if !ok { return BTreeSet::new(); }
    let set: BTreeSet<u32> = out.lines().filter_map(|l| l.trim().parse().ok()).collect();
    if set.len() >= GH_LIMIT {
        eprintln!("doc_lint check 6 WARN: gh merged-PR list hit --limit {GH_LIMIT}, older merges may be missing (raise the limit)");
    }
    set
}

fn is_utc_stamp(s: &str) -> bool { is_utc_date(s) || is_utc_datetime(s) }

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Minutes since epoch for a UTC date (00:00) or datetime stamp; None when
/// the shape is wrong or a field is out of range (month 1-12, day valid for
/// the month incl. leap Februaries, hour < 24, minute < 60).
fn stamp_minutes(s: &str) -> Option<i64> {
    if !is_utc_stamp(s) { return None; }
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, mi) = if s.len() == 16 { (n(11..13)?, n(14..16)?) } else { (0, 0) };
    if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) || h >= 24 || mi >= 60 { return None; }
    Some(days_from_civil(y, m, d) * 1440 + h * 60 + mi)
}

/// Current UTC time in minutes since epoch (std only, no subprocess).
fn now_minutes() -> Option<i64> {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs / 60).ok()
}

/// Evaluate rules (a)-(d) -> violations, plus the stale-claim warnings
/// (open claim older than 24 h vs `now` in epoch minutes, skipped when None).
fn evaluate_claims(doc: &str, merged: &BTreeSet<u32>, now: Option<i64>) -> (Vec<String>, Vec<String>) {
    let (rows, mut v) = parse_claims(doc);
    let mut w = Vec::new();

    // (a) same story open AND done
    for r in rows.iter().filter(|r| r.is_open()) {
        if let Some(d) = rows.iter().find(|d| d.is_done() && d.line != r.line && d.story_key == r.story_key) {
            v.push(format!("(a) duplicate claim: {} is open while line {} marks the same story DONE", r.label(), d.line));
        }
    }
    for r in &rows {
        // (b) open row citing a PR already merged on main
        if r.is_open() {
            for n in cited_prs(&r.state).into_iter().filter(|n| merged.contains(n)) {
                v.push(format!("(b) {} cites PR #{n}, merged (origin/main subject or gh), but Released is empty — release the claim", r.label()));
            }
        }
        // (c) range + ordering (pure shape errors: strict parse above)
        for (col, val) in [("Since", &r.since), ("Released", &r.released)] {
            if is_utc_stamp(val) && stamp_minutes(val).is_none() {
                v.push(format!("(c) {}: {col} '{val}' is malformed (field out of range)", r.label()));
            }
        }
        if stamp_minutes(&r.since).is_some() && stamp_minutes(&r.released).is_some() {
            let n = r.since.len().min(r.released.len());
            if r.released[..n] < r.since[..n] {
                v.push(format!("(c) {}: Released '{}' is earlier than Since '{}'", r.label(), r.released, r.since));
            }
        }
        // (d) DONE without Released
        if r.is_done() && r.is_open() {
            v.push(format!("(d) {}: State says DONE but Released (UTC) is empty", r.label()));
        }
        // stale warning (never a failure: time-dependent)
        if let (true, Some(now_m), Some(since_m)) = (r.is_open(), now, stamp_minutes(&r.since)) {
            if now_m - since_m > 24 * 60 {
                w.push(format!("stale claim (> 24 h, reclaimable): {} since {}", r.label(), r.since));
            }
        }
    }
    (v, w)
}

#[test]
fn roadmap_claims_table_ratchet() {
    let rel = format!("{DOC_REPO}/ROADMAP.md");
    let Ok(doc) = std::fs::read_to_string(&rel) else {
        if require_sibling() {
            panic!("doc_lint check 6: {rel} absent with DOC_LINT_REQUIRE_SIBLING=1 — failing, not skipping (acP3b)");
        }
        eprintln!("doc_lint check 6: {rel} absent (public CI?), skipping");
        return;
    };
    let mut merged = match git(&["rev-parse", "--verify", "--quiet", "origin/main"]) {
        Some(_) => merged_prs_from_subjects(&git(&["log", "origin/main", "--format=%s"]).unwrap_or_default()),
        None => {
            eprintln!("doc_lint check 6: origin/main missing, subject heuristic skipped");
            BTreeSet::new()
        }
    };
    merged.extend(merged_prs_from_gh());
    let (violations, warnings) = evaluate_claims(&doc, &merged, now_minutes());
    for w in &warnings { eprintln!("doc_lint check 6 WARN: {rel}: {w}"); }
    // SPEC-117 ac117-7: advisory. A merge used to turn every in-flight PR red
    // here until someone released a claim — pure token burn on a registry.
    for v in &violations { eprintln!("doc_lint check 6 INFO (non-blocking): {rel}: {v}"); }
}

#[cfg(test)]
mod claims_selftests {
    use super::*;

    fn table(rows: &[&str]) -> String {
        format!("# ROADMAP\n\n## Claims in progress (push = claim)\n\nintro\n\n{CLAIMS_HEADER}\n|---|---|---|---|---|\n{}\n\nafter the table | not a row\n\n## Queue\n| x | y |\n", rows.join("\n"))
    }

    fn eval(rows: &[&str], merged: &[u32], now: Option<&str>) -> (Vec<String>, Vec<String>) {
        let now = now.map(|n| stamp_minutes(n).expect("valid test clock"));
        evaluate_claims(&table(rows), &merged.iter().copied().collect(), now)
    }

    const OPEN: &str = "| **S1 story** | a | 2026-11-26 10:00 | | IN PROGRESS — PR #90 |";
    const DONE: &str = "| ~~S2 story~~ | a | 2026-11-20 10:00 | 2026-11-21 | **DONE — merged PR #77** |";

    #[test]
    fn clean_table_passes() {
        let (v, w) = eval(&[OPEN, DONE], &[77], Some("2026-11-26 12:00"));
        assert!(v.is_empty(), "{v:?}");
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn parse_stops_at_table_end_and_strips_markup() {
        let (rows, errs) = parse_claims(&table(&[OPEN, DONE]));
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].story_key, "S1 story");
        assert_eq!(rows[1].story_key, "S2 story");
        assert!(rows[0].is_open() && !rows[0].is_done());
        assert!(rows[1].is_done() && !rows[1].is_open());
    }

    #[test]
    fn rule_a_open_and_done_duplicate() {
        let dup_done = "| ~~**S1 story**~~ | a | 2026-11-26 10:00 | 2026-11-26 11:00 | DONE |";
        let (v, _) = eval(&[OPEN, dup_done], &[], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(a)"), "{v:?}");
    }

    #[test]
    fn rule_b_open_row_cites_merged_pr() {
        let (v, _) = eval(&[OPEN], &[90], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(b)") && v[0].contains("PR #90"), "{v:?}");
        // not merged -> clean
        assert!(eval(&[OPEN], &[9, 900], None).0.is_empty());
    }

    #[test]
    fn rule_c_ranges_and_order() {
        // pure shape errors are the strict parse's job: no double report here
        let bad_since = "| S3 | a | yesterday | | IN PROGRESS |";
        let bad_released = "| S4 | a | 2026-11-20 10:00 | soon | IN PROGRESS |";
        let out_of_range = "| S9 | a | 2026-13-45 99:99 | | IN PROGRESS |";
        let bad_hour = "| S10 | a | 2026-11-20 10:00 | 2026-11-20 24:00 | DONE |";
        let reversed = "| S5 | a | 2026-11-20 10:00 | 2026-11-19 | DONE |";
        let reversed_time = "| S6 | a | 2026-11-20 10:00 | 2026-11-20 09:59 | DONE |";
        let same_day = "| S7 | a | 2026-11-20 10:00 | 2026-11-20 | DONE |";
        let (v, _) = eval(&[bad_since, bad_released, out_of_range, bad_hour, reversed, reversed_time, same_day], &[], None);
        assert_eq!(v.len(), 4, "{v:?}");
        assert!(v.iter().all(|m| m.starts_with("(c)")), "{v:?}");
        assert!(v.iter().any(|m| m.contains("'S9'") && m.contains("malformed")), "{v:?}");
        assert!(v.iter().any(|m| m.contains("'S10'") && m.contains("malformed")), "{v:?}");
        assert!(!v.iter().any(|m| m.contains("'S3'") || m.contains("'S4'") || m.contains("'S7'")), "{v:?}");
    }

    #[test]
    fn short_rows_reported_and_missing_trailing_pipe_normalised() {
        // no trailing pipe: still parsed, so rule (d) applies
        let no_trailing = "| S11 | a | 2026-11-26 10:00 | | DONE";
        let (v, _) = eval(&[no_trailing], &[], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(d)"), "{v:?}");
        // 4 data cells with trailing pipe: passes the strict >= 6 raw-cell
        // test, so check 6 reports it; < 6 raw cells is left to the strict parse
        let four = "| S12 | a | 2026-11-26 10:00 | |";
        let three = "| S13 | a | 2026-11-26 10:00";
        let (v, _) = eval(&[four, three], &[], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(c)") && v[0].contains("4 cells"), "{v:?}");
    }

    #[test]
    fn rule_d_done_without_released() {
        let row = "| S8 | a | 2026-11-20 10:00 | | core DONE — x |";
        let (v, _) = eval(&[row], &[], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(d)"), "{v:?}");
        // DONE is a case-sensitive whole word
        assert!(!contains_word("Done-ish UNDONE DONEX", "DONE"));
        assert!(contains_word("**DONE — x", "DONE"));
    }

    #[test]
    fn open_state_prefixes_case_insensitive() {
        let a = "| S19 | a | 2026-11-26 10:00 | | In progress — round 1 DONE |";
        let b = "| S20 | a | 2026-11-26 10:00 | | AT REVIEW — round 1 DONE, round 2 pending |";
        let c = "| S21 | a | 2026-11-26 10:00 | | ~~interrupted~~ — part DONE |";
        let d = "| S22 | a | 2026-11-26 10:00 | | **Blocked** — DONE except deploy |";
        let e = "| S23 | a | 2026-11-26 10:00 | | claimed; DONE nothing yet |";
        assert!(eval(&[a, b, c, d, e], &[], None).0.is_empty());
    }

    #[test]
    fn merged_own_pr_fires_rule_b() {
        for state in ["IN PROGRESS — merged PR #80, CD pending", "IN PROGRESS — **merged** PR #80",
                      "IN PROGRESS — unmerged PR #80", "IN PROGRESS — superseded PR #80"] {
            let row = format!("| S24 | a | 2026-11-26 10:00 | | {state} |");
            let (v, _) = eval(&[row.as_str()], &[80], None);
            assert_eq!(v.len(), 1, "{state}: {v:?}");
            assert!(v[0].starts_with("(b)") && v[0].contains("PR #80"), "{v:?}");
        }
        assert!(is_context_cite("x (follow-up to merged "));
        assert!(is_context_cite("**Supersedes** "));
        assert!(!is_context_cite("follow-up to merged merged "));
        assert!(!is_context_cite("xsupersedes "));
    }

    #[test]
    fn in_progress_state_is_never_done() {
        let prose = "| S14 | a | 2026-11-26 10:00 | | IN PROGRESS — round 1 DONE, round 2 pending |";
        let bold = "| S14 | a | 2026-11-20 10:00 | 2026-11-21 | **IN PROGRESS** — DONE soon |";
        let (v, _) = eval(&[prose, bold], &[], None);
        assert!(v.is_empty(), "{v:?}");
        // the real F0-F6 shape stays caught
        let core = "| S15 | a | 2026-11-18 16:50 | | F0-F6 core DONE — PR #48 end-to-end |";
        let (v, _) = eval(&[core], &[48], None);
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().any(|m| m.starts_with("(d)")) && v.iter().any(|m| m.starts_with("(b)")), "{v:?}");
    }

    #[test]
    fn context_citations_do_not_trigger_rule_b() {
        let row = "| S16 | a | 2026-11-26 10:00 | | IN PROGRESS — follow-up to merged PR #75; supersedes PR #70; follow-up to PR #71 |";
        assert!(eval(&[row], &[70, 71, 75], None).0.is_empty());
        // own PR cited next to context still fires
        let own = "| S17 | a | 2026-11-26 10:00 | | IN PROGRESS — PR #82 (follow-up to merged PR #75) |";
        let (v, _) = eval(&[own], &[75, 82], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("PR #82"), "{v:?}");
    }

    #[test]
    fn struck_through_row_with_empty_released_is_open() {
        let row = "| ~~S18~~ | a | 2026-11-26 10:00 | | ~~PR #75~~ |";
        let (rows, _) = parse_claims(&table(&[row]));
        assert!(rows[0].is_open());
        let (v, _) = eval(&[row], &[75], None);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("(b)"), "{v:?}");
    }

    #[test]
    fn stale_open_claim_only_warns() {
        let (v, w) = eval(&[OPEN], &[], Some("2026-11-27 10:01"));
        assert!(v.is_empty(), "{v:?}");
        assert_eq!(w.len(), 1, "{w:?}");
        // exactly 24 h is not stale; no clock -> no warning
        assert!(eval(&[OPEN], &[], Some("2026-11-27 10:00")).1.is_empty());
        assert!(eval(&[OPEN], &[], None).1.is_empty());
    }

    #[test]
    fn merged_subjects_parse() {
        let m = merged_prs_from_subjects("feat: x (#77)\nfix: y (#17) — ac69\ndocs: z\nci: w (#5)  \n");
        assert_eq!(m.into_iter().collect::<Vec<_>>(), vec![5, 77]);
        assert_eq!(cited_prs("merged PR #46 and PR #7, not #8; supersedes PR #9"), vec![46, 7]);
        assert_eq!(stamp_minutes("1970-01-02 00:01"), Some(1441));
        assert_eq!(stamp_minutes("2026-13-45 99:99"), None);
        assert_eq!(stamp_minutes("2026-02-31"), None);
        assert_eq!(stamp_minutes("2026-02-29"), None);
        assert_eq!(stamp_minutes("2026-04-31"), None);
        assert!(stamp_minutes("2028-02-29").is_some());
        assert_eq!(stamp_minutes("1900-02-29"), None);
        assert!(stamp_minutes("2000-02-29").is_some());
        assert!(stamp_minutes("2026-12-31 23:59").is_some());
        assert!(now_minutes().is_some());
    }
}
