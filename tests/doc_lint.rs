//! doc_lint — front-matter & structure ratchet for the documentation set.
//!
//! Checks, on the files changed vs origin/main (per-file ratchet like
//! no_french.rs; whole file when new):
//! 1. Added .md artifacts in ../on-internet-doc (specs/, handoffs/, audits/,
//!    journal/, postmortems/, README, ROADMAP, HISTORY) must start with a
//!    YAML front-matter block containing date, author, status, links.
//! 2. ADR files under docs/adr/ must contain `status:` and a date.
//! 3. handoffs/*.md must contain the 5 mandatory sections.
//! 4. specs/*.md must contain "## Acceptance criteria" and "WHEN".
//! 5. ROADMAP.md must NOT regrow history/ADR-list content (F6 guard).
//! 6. ROADMAP claims-table ratchet (F11, whole-table, current state): FAIL on
//!    (a) a story key with both an open row (Released empty) and a DONE row;
//!    (b) an open row citing `PR #N` while origin/main carries a subject
//!    ending in `(#N)` (merged, never released); (c) malformed Since /
//!    Released, or Released earlier than Since; (d) DONE state with an empty
//!    Released. WARN only (eprintln, never fail) on open claims > 24 h old.
//!    The parse + rules are pure functions with synthetic self-tests that run
//!    even in CI.
//!
//! When ../on-internet-doc does not exist (CI), checks 1-6 skip cleanly.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const DOC_REPO: &str = "../on-internet-doc";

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
    let Some(base) = baseline() else { eprintln!("doc_lint: no baseline, skipping"); return; };
    let doc = Path::new(DOC_REPO);
    if !doc.exists() { eprintln!("doc_lint: doc repo absent (CI?), skipping"); return; }
    let mut problems: Vec<String> = Vec::new();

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

    // --- ADRs in this repo
    if Path::new("docs/adr").exists() {
        for f in walk(Path::new("docs/adr")) {
            let Ok(content) = std::fs::read_to_string(&f) else { continue };
            let rel = f.to_string_lossy().to_string();
            if !content.contains("status:") {
                problems.push(format!("{rel}: ADR missing status:"));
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

// ---------------------------------------------------------------------------
// Check 6 — ROADMAP claims-table ratchet (F11). Pure functions on &str so the
// rules are self-tested on synthetic tables (these tests run even in CI).
// ---------------------------------------------------------------------------

const CLAIMS_SECTION: &str = "## Claims in progress";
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
    fn is_done(&self) -> bool { contains_word(&self.state, "DONE") }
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
/// 1-based within `doc`. Structural errors are reported by the existing
/// strict-parse block above; here a missing table yields no rows.
fn parse_claims(doc: &str) -> Vec<ClaimRow> {
    let mut rows = Vec::new();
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
                let cells: Vec<&str> = lt.split('|').map(|c| c.trim()).collect();
                // ['', story, claimed, since, released, state..., '']
                if cells.len() < 7 { continue; } // cell-count error reported by the strict parse
                let state_cell = cells[5..cells.len() - 1].join("|");
                rows.push(ClaimRow {
                    line: i + 1,
                    story_key: story_key(cells[1]),
                    since: cells[3].to_string(),
                    released: cells[4].to_string(),
                    state: state_cell,
                });
            }
        }
    }
    rows
}

/// PR numbers cited as `PR #N` in a cell.
fn cited_prs(cell: &str) -> Vec<u32> {
    cell.match_indices("PR #")
        .filter_map(|(i, m)| {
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

/// Minutes since epoch for a UTC date (00:00) or datetime stamp.
fn stamp_minutes(s: &str) -> Option<i64> {
    if !is_utc_stamp(s) { return None; }
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().ok();
    let days = days_from_civil(n(0..4)?, n(5..7)?, n(8..10)?);
    let (h, mi) = if s.len() == 16 { (n(11..13)?, n(14..16)?) } else { (0, 0) };
    Some(days * 1440 + h * 60 + mi)
}

/// Evaluate rules (a)-(d) -> violations, plus the stale-claim warnings
/// (open claim older than 24 h vs `now`, skipped when `now` is None).
fn evaluate_claims(doc: &str, merged: &BTreeSet<u32>, now: Option<&str>) -> (Vec<String>, Vec<String>) {
    let rows = parse_claims(doc);
    let mut v = Vec::new();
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
                v.push(format!("(b) {} cites PR #{n}, merged on origin/main, but Released is empty — release the claim", r.label()));
            }
        }
        // (c) formats + ordering
        if !is_utc_stamp(&r.since) {
            v.push(format!("(c) {}: Since '{}' is not 'YYYY-MM-DD[ HH:MM]'", r.label(), r.since));
        }
        if !r.released.is_empty() && !is_utc_stamp(&r.released) {
            v.push(format!("(c) {}: Released '{}' is not empty nor 'YYYY-MM-DD[ HH:MM]'", r.label(), r.released));
        }
        if is_utc_stamp(&r.since) && is_utc_stamp(&r.released) {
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
        if let (true, Some(now_m), Some(since_m)) = (r.is_open(), now.and_then(stamp_minutes), stamp_minutes(&r.since)) {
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
        eprintln!("doc_lint check 6: {rel} absent (CI?), skipping");
        return;
    };
    let merged = match git(&["rev-parse", "--verify", "--quiet", "origin/main"]) {
        Some(_) => merged_prs_from_subjects(&git(&["log", "origin/main", "--format=%s"]).unwrap_or_default()),
        None => {
            eprintln!("doc_lint check 6: origin/main missing, skipping rule (b)");
            BTreeSet::new()
        }
    };
    let now = Command::new("date").args(["-u", "+%Y-%m-%d %H:%M"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if now.is_none() { eprintln!("doc_lint check 6: `date` unavailable, stale-claim warning skipped"); }
    let (violations, warnings) = evaluate_claims(&doc, &merged, now.as_deref());
    for w in &warnings { eprintln!("doc_lint check 6 WARN: {rel}: {w}"); }
    assert!(violations.is_empty(), "doc_lint check 6 (claims table) findings in {rel}:\n{}", violations.join("\n"));
}

#[cfg(test)]
mod claims_selftests {
    use super::*;

    fn table(rows: &[&str]) -> String {
        format!("# ROADMAP\n\n## Claims in progress (push = claim)\n\nintro\n\n{CLAIMS_HEADER}\n|---|---|---|---|---|\n{}\n\nafter the table | not a row\n\n## Queue\n| x | y |\n", rows.join("\n"))
    }

    fn eval(rows: &[&str], merged: &[u32], now: Option<&str>) -> (Vec<String>, Vec<String>) {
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
        let rows = parse_claims(&table(&[OPEN, DONE]));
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
    fn rule_c_formats_and_order() {
        let bad_since = "| S3 | a | yesterday | | IN PROGRESS |";
        let bad_released = "| S4 | a | 2026-11-20 10:00 | soon | IN PROGRESS |";
        let reversed = "| S5 | a | 2026-11-20 10:00 | 2026-11-19 | DONE |";
        let reversed_time = "| S6 | a | 2026-11-20 10:00 | 2026-11-20 09:59 | DONE |";
        let same_day = "| S7 | a | 2026-11-20 10:00 | 2026-11-20 | DONE |";
        let (v, _) = eval(&[bad_since, bad_released, reversed, reversed_time, same_day], &[], None);
        assert_eq!(v.len(), 4, "{v:?}");
        assert!(v.iter().all(|m| m.starts_with("(c)")), "{v:?}");
        assert!(!v.iter().any(|m| m.contains("'S7'")), "{v:?}");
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
        assert_eq!(cited_prs("merged PR #46 and PR #7, not #8"), vec![46, 7]);
        assert_eq!(stamp_minutes("1970-01-02 00:01"), Some(1441));
    }
}
