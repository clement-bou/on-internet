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
//! excluded on purpose). A line carrying an explicit `no_french: allow`
//! comment is exempt in both tests (legitimate cases, e.g. server-rendered
//! lang_fr branches or a test feeding French input on purpose).
//!
//! On top of that diff ratchet, a second test scans the WHOLE tracked tree:
//! French accented letters may not come back in comments or strings outside
//! `ui/i18n-*.js`, in any tracked .rs/.sh/.py/.html/.js/.conf/.yaml/.toml
//! file. Accented letters are a cheap, low-false-positive signal (unlike bare
//! words such as "le"/"de", which also occur in English when split on
//! punctuation). A line may opt out explicitly with a `no_french: allow`
//! comment, e.g. a test that feeds French input on purpose; each remaining
//! hit is reported as file:line.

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
            if !line.contains(ESCAPE_HATCH) && contains_french(&line) {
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

// --- Full-tree accent ratchet (PUB-3 pre-public ratchet) -------------------
//
// French accented letters in tracked source files outside ui/i18n-*.js.
// Extension test: any dot component of the file name, so config.yaml.example
// counts as .yaml and i18n-a.js counts as .js (then excluded by the ui rule).
const FRENCH_ACCENTS: &str = "àâäéèêëîïôöùûüçœæÀÂÄÉÈÊËÎÏÔÖÙÛÜÇŒÆ";
const SCANNED_EXTS: &[&str] = &["rs", "sh", "py", "html", "js", "conf", "yaml", "yml", "toml", "md", "css"];
const ESCAPE_HATCH: &str = "no_french: allow";

fn is_scanned_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut parts = name.split('.');
    parts.next(); // file stem
    parts.any(|ext| SCANNED_EXTS.contains(&ext))
}

fn has_french_accent(line: &str) -> bool {
    line.chars().any(|c| FRENCH_ACCENTS.contains(c))
}

#[test]
fn no_french_accents_anywhere_outside_ui_language_versions() {
    let listed = git(&["ls-files"]).unwrap_or_default();
    let mut offenders: Vec<String> = Vec::new();
    for f in listed.lines() {
        if f.starts_with("target/")
            || f.starts_with(".git/")
            || is_ui_language_version(f)
            || f == "tests/no_french.rs"
            || !is_scanned_file(f)
        {
            continue;
        }
        let content = match std::fs::read_to_string(f) {
            Ok(c) => c,
            Err(_) => continue, // not a text file we can read
        };
        if content.len() > 2 * 1024 * 1024 {
            continue;
        }
        for (idx, line) in content.lines().enumerate() {
            if line.contains(ESCAPE_HATCH) {
                continue;
            }
            if has_french_accent(line) {
                offenders.push(format!("{}:{}: {}", f, idx + 1, line.trim()));
            }
        }
    }
    offenders.sort();
    assert!(
        offenders.is_empty(),
        "French accented letters outside ui/i18n-*.js ({} hits; a legitimate line gets a `{ESCAPE_HATCH}` comment):\n{}",
        offenders.len(),
        offenders.join("\n")
    );
}
