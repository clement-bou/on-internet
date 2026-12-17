//! Ratchet lint: no French in the repo except the UI language versions
//! (`ui/i18n-*.js`). Rule (AGENTS.md §7): English only, except UI language files.
//!
//! Scope: every line added/changed relative to `origin/main` (override with
//! env NO_FRENCH_BASELINE), plus the full content of new (untracked) files.
//! Legacy lines untouched since the baseline are grandfathered; the repo
//! converges to English as files are edited.
//!
//! Detection: accented Latin characters, plus a list of unambiguous French
//! words (word-boundary matched, ambiguous short words like "or"/"y"/"a"
//! excluded on purpose).

use std::path::Path;
use std::process::Command;

const ACCENTS: &str = "àâäéèêëîïôöùûüçœæÀÂÄÉÈÊËÎÏÔÖÙÛÜÇŒÆßñ";
// Unambiguous French words (no English common word shares these forms).
const FRENCH_WORDS: &[&str] = &[
    "le", "la", "les", "de", "des", "du", "un", "une", "est", "pas", "pour", "dans", "sur",
    "avec", "sans", "que", "qui", "son", "sa", "ses", "au", "aux", "ce", "cet", "cette",
    "être", "avoir", "tout", "tous", "ici", "où", "quand", "mais", "donc", "ne",
    "se", "leur", "leurs", "mon", "ma", "mes", "ton", "ta", "tes", "nos", "vos",
];

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        // Concurrent test binaries may run `git diff` in parallel; without
        // this the index refresh races on .git/index.lock (observed flake).
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn is_ui_language_version(path: &str) -> bool {
    path.starts_with("ui/i18n-") && path.ends_with(".js")
}

/// License files carry the copyright holder's legal name verbatim (#140):
/// an accented proper noun there is not French prose.
fn is_license_file(path: &str) -> bool {
    matches!(path, "LICENSE" | "LICENSE-MIT" | "LICENSE-APACHE")
}

fn contains_french(line: &str) -> bool {
    if line.chars().any(|c| ACCENTS.contains(c)) {
        return true;
    }
    let lower = line.to_lowercase();
    FRENCH_WORDS.iter().any(|w| {
        let pat = format!("\\b{w}\\b");
        regex_lite(&lower, &pat)
    })
}

// Tiny word-boundary matcher without pulling a regex crate: split on
// non-alphanumeric chars (underscore is PART of a token, else assert_ne
// reads as the French word "ne") and compare tokens.
fn regex_lite(haystack: &str, pat: &str) -> bool {
    let word = pat.trim_start_matches("\\b").trim_end_matches("\\b");
    haystack
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

fn added_lines(baseline: &str, path: &str) -> Vec<String> {
    let tracked = git(&["cat-file", "-e", &format!("{baseline}:{path}")]).is_some();
    if !tracked {
        // New file: scan everything.
        return std::fs::read_to_string(path)
            .map(|s| s.lines().map(|l| l.to_string()).collect())
            .unwrap_or_default();
    }
    let diff = git(&["diff", "-U0", baseline, "--", path]).unwrap_or_default();
    diff.lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| l[1..].to_string())
        .collect()
}

#[test]
fn no_french_outside_ui_language_versions() {
    let baseline = std::env::var("NO_FRENCH_BASELINE")
        .ok()
        .filter(|b| git(&["rev-parse", "--verify", "--quiet", b]).is_some())
        .or_else(|| {
            git(&["rev-parse", "--verify", "--quiet", "origin/main"]).map(|_| "origin/main".to_string())
        })
        .unwrap_or_else(|| "HEAD".to_string());

    let mut files: Vec<String> = git(&["diff", "--name-only", &baseline])
        .map(|s| s.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    if let Some(untracked) = git(&["ls-files", "--others", "--exclude-standard"]) {
        files.extend(untracked.lines().map(|l| l.to_string()));
    }

    let mut offenders: Vec<String> = Vec::new();
    for f in files {
        let p = Path::new(&f);
        if !p.exists() || p.is_dir() {
            continue;
        }
        if f.starts_with("target/") || f.starts_with(".git/") || is_ui_language_version(&f) || is_license_file(&f) {
            continue;
        }
        if f == "tests/no_french.rs" {
            continue; // this lint necessarily contains the French markers it looks for
        }
        let meta = std::fs::metadata(&f).unwrap();
        if meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        for line in added_lines(&baseline, &f) {
            if contains_french(&line) {
                offenders.push(format!("{f}: {}", line.trim()));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "French text outside ui/i18n-* (baseline {baseline}):\n{}",
        offenders.join("\n")
    );
}
