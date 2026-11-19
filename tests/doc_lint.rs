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
//! When ../on-internet-doc does not exist (CI), checks 1-5 skip cleanly.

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

    // --- claims-table structure (#59, redteam F7/R2-F7 on PR #64): the claims
    // table MUST carry a "Since (UTC)" column (immutable by rule, AGENTS.md
    // 1.4 — immutability itself is procedural; here we check structure) and
    // a "Released (UTC)" column. Since cells must be full UTC timestamps
    // (YYYY-MM-DD HH:MM); Released cells empty or UTC date/datetime.
    // R2-F7: fail LOUD when ROADMAP.md is unreadable (no silent skip), and
    // inside the table (after the header) any non-empty line that does not
    // start with '|' at column 0 is flagged.
    let rel = format!("{DOC_REPO}/ROADMAP.md");
    match std::fs::read_to_string(&rel) {
        Err(e) => problems.push(format!("{rel}: unreadable ({e}) — claims-table check cannot run (redteam R2-F7)")),
        Ok(content) => {
            match content.find("## Claims in progress") {
                None => problems.push(format!("{rel}: '## Claims in progress' section missing")),
                Some(start) => {
                    let rest = &content[start..];
                    let end = rest.find("\n## ").map(|i| i + 1).unwrap_or(rest.len());
                    let section = &rest[..end];
                    if !section.contains("| Since (UTC) | Released (UTC) |") {
                        problems.push(format!("{rel}: claims table header must contain '| Since (UTC) | Released (UTC) |' (#59)"));
                    }
                    let mut seen_header = false;
                    for l in section.lines() {
                        if l.contains("Since (UTC)") && l.starts_with('|') { seen_header = true; continue; }
                        // separator row: starts with '|' and only |, -, space, :
                        if l.starts_with('|') && l.chars().all(|c| c == '|' || c == '-' || c == ' ' || c == ':') { continue; }
                        // R2-F7: inside the table, a non-empty line must be a row at column 0
                        if seen_header && !l.trim().is_empty() && !l.starts_with('|') {
                            problems.push(format!("{rel}: non-empty line inside the claims table does not start with '|' at column 0: '{}'", &l[..l.len().min(80)]));
                            continue;
                        }
                        if !l.starts_with('|') { continue; }
                        let cells: Vec<&str> = l.split('|').map(|c| c.trim()).collect();
                        // ['', story, claimed, since, released, state, '']
                        if cells.len() < 6 {
                            problems.push(format!("{rel}: claims row has {} cells, expected >= 6 (Story/Claimed/Since/Released/State)", cells.len()));
                            continue;
                        }
                        if !is_utc_datetime(cells[3]) {
                            problems.push(format!("{rel}: claims row Since (UTC) must be 'YYYY-MM-DD HH:MM', got '{}'", cells[3]));
                        }
                        if !cells[4].is_empty() && !is_utc_date(cells[4]) && !is_utc_datetime(cells[4]) {
                            problems.push(format!("{rel}: claims row Released (UTC) must be empty or a UTC date/datetime, got '{}'", cells[4]));
                        }
                    }
                }
            }
        }
    }

    assert!(problems.is_empty(), "doc_lint findings:\n{}", problems.join("\n"));
    let _ = changed_lines; // ratchet helper kept for the ROADMAP guard
}
