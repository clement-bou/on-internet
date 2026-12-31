//! E5 increment 2 (#19, ADR-0026 §3): the per-app lake RUNTIME — the
//! host-side, pinned tooling a lake app container is built from.
//!
//! The runtime dir (`storage.lake_runtime_dir`, default
//! `/opt/on-internet/lake-runtime`, populated by deploy/install.sh) holds:
//!
//!   litestream              glibc build, sha256-pinned below (replication)
//!   duckdb                  glibc build, sha256-pinned below (first-init,
//!                           the ac242/ac243 query path)
//!   sqlite3                 glibc build, sha256-pinned below (the WAL flip
//!                           — `PRAGMA journal_mode=WAL` needs a real
//!                           sqlite client; the spike used python's, images
//!                           cannot be assumed to carry one)
//!   oi-lake-entrypoint.sh   the platform wrapper (LAKE_WRAPPER below — the
//!                           server rewrites it on every lake deploy)
//!   ext/v<duckdb>/<platform>/…duckdb_extension
//!                           the httpfs + ducklake extension cache: app
//!                           containers have NO egress (ADR-0015), so the
//!                           pinned duckdb must LOAD its extensions from
//!                           this read-only mount, never INSTALL them.
//!
//! The server verifies the three binary digests before mounting anything
//! and REFUSES the deploy with a clear error on mismatch or absence
//! (ac217, T10): a tampered runtime must never become an app's entrypoint.

use anyhow::{anyhow, Result};

/// sha256 of the pinned litestream binary (v0.5.21, official release —
/// 2026-12-31 security bump: CVE-2026-97044 fixed; go-jose
/// CVE-2026-116587 still open upstream, impact low here: litestream
/// only ever talks to the S3 endpoint). The coordinator sets the real
/// value; until then the placeholder below matches no file and every
/// lake deploy is refused. Keep identical to LITESTREAM_SHA256 in
/// deploy/install.sh.
pub const LITESTREAM_SHA256: &str = "acd166111abbe570617208bf6e5e5a18d41d804e4b29ad0608e8cf0c84430a58";

/// sha256 of the pinned duckdb CLI binary (v1.5.0, official release).
/// Stays on 1.5.0 on purpose (2026-12-31 audit): the 1.5.x patch line
/// ships a DuckLake extension that requires catalog format 1.0 and refuses
/// a 0.4 catalog without AUTOMATIC_MIGRATION — once migrated, an app still
/// on duckdb 1.5.0 can no longer read its own catalog. A bump needs its own
/// story (migration + app images in lockstep). Keep identical to
/// DUCKDB_SHA256 in deploy/install.sh.
pub const DUCKDB_SHA256: &str = "d4aedabf9277fc1be1d7502a2210d3a9582d9e703352aead50eb307162e4295d";

/// sha256 of the pinned sqlite3 binary used for the WAL flip. The
/// coordinator sets the real value.
pub const SQLITE3_SHA256: &str = "1c5616a73c25a0f934ac4c02c398bcf788992d98aa194505fba1ef02c9826eec";

/// The three pinned binaries, in the order the digest probe reports them.
const DIGEST_FILES: [&str; 3] = ["litestream", "duckdb", "sqlite3"];

/// Container-side path of the read-only runtime mounts (ac217).
pub const LAKE_BIN_DIR: &str = "/opt/oi-lake";
/// The catalog path every lake app gets as OI_LAKE_CATALOG (ac217).
pub const LAKE_CATALOG_PATH: &str = "/lake/catalog.ducklake";

/// The platform wrapper (ac217, ADR-0026 §3). POSIX /bin/sh, no bashisms;
/// the image contract is /bin/sh + glibc. Exact order per the spike:
/// restore (or first-init: create -> WAL) BEFORE litestream starts, then
/// `exec` the image's original entrypoint. A FAILED restore dies —
/// first-init only when restore exited 0 and no catalog exists (r1, bug
/// HIGH 1: an S3 error must never become a silent empty catalog pushed as
/// the latest generation). Credentials are read from the
/// /run/secrets files and reach ONLY the litestream and first-init
/// duckdb processes — they are never exported, never in an argv, never
/// in the litestream config file (which carries the endpoint only).
///
/// deploy/install.sh writes the same text by hand — keep the two in sync.
pub const LAKE_WRAPPER: &str = r#"#!/bin/sh
# oi-lake-entrypoint.sh - platform-owned lake runtime wrapper (E5, ADR-0026 s3).
# Runs INSIDE the app container as the image's own user, then execs the
# image's original entrypoint (passed as this script's arguments).
# Image contract (ac217): /bin/sh (POSIX) and a glibc base image.
set -eu

BIN=/opt/oi-lake
CATALOG="${OI_LAKE_CATALOG:-/lake/catalog.ducklake}"

die() { echo "oi-lake-entrypoint: $*" >&2; exit 1; }

[ -d /lake ] || die "no writable /lake dir mounted"
[ -r /run/secrets/LAKE_BUCKET ] || die "missing /run/secrets/LAKE_BUCKET (enable_lake, then redeploy)"
[ -x "$BIN/duckdb" ] || die "lake runtime not mounted at $BIN (enable_lake, then redeploy)"

# Fail fast when duckdb cannot run in this image (musl, stripped libc...).
"$BIN/duckdb" -c "SELECT 1" >/dev/null 2>&1 \
  || die "the pinned duckdb cannot run in this image (glibc base + /bin/sh required, see the enable_lake contract)"

# ADR-0026 s7 (ac243): /lake is GROUP-SHARED with the query uid (65534) -
# the agent's read-write duckdb opens the catalog and creates its
# -wal/-shm sidecars beside the app's. umask 007 (inherited by litestream
# AND by the exec'd app) keeps every new file group-writable for that uid.
# A non-root image that cannot chgrp warns loudly: the agent query path
# then fails with a clear error, never silently.
umask 007
if (chgrp 65534 /lake && chmod 2770 /lake) 2>/dev/null; then
  :
else
  echo "oi-lake-entrypoint: WARNING: cannot group-share /lake with the query uid 65534 (non-root image?) - agent lake queries will fail with a permission error" >&2
fi

BUCKET=$(cat /run/secrets/LAKE_BUCKET)
S3_ENDPOINT=$(cat /run/secrets/S3_ENDPOINT)
S3_ACCESS_KEY=$(cat /run/secrets/S3_ACCESS_KEY)
S3_SECRET_KEY=$(cat /run/secrets/S3_SECRET_KEY)
S3_REGION=$(cat /run/secrets/S3_REGION 2>/dev/null || echo garage)

# Single-quote an SQL string literal (a credential may hold a quote).
sqlq() { printf "'"; printf '%s' "$1" | sed "s/'/''/g"; printf "'"; }

# 0600 litestream config on tmpfs; NO credential lives in it - they reach
# litestream only as process env on its own command line below.
CFG=$(mktemp /dev/shm/oi-lake-litestream.XXXXXX)
cat >"$CFG" <<EOF
dbs:
  - path: $CATALOG
    replicas:
      - type: s3
        bucket: $BUCKET
        path: catalog-replica
        endpoint: $S3_ENDPOINT
        region: $S3_REGION
        force-path-style: true
        sync-interval: 1s
EOF
chmod 0600 "$CFG"

if [ ! -f "$CATALOG" ]; then
  # A FAILED restore (S3 error, bad endpoint, expired key) must never fall
  # through to first-init: that would push an EMPTY catalog as the latest
  # generation and silently lose the schema/rows. -if-replica-exists exits
  # 0 with NO file when the replica is absent (a genuine first init); any
  # non-zero exit dies here.
  rc=0
  AWS_ACCESS_KEY_ID="$S3_ACCESS_KEY" AWS_SECRET_ACCESS_KEY="$S3_SECRET_KEY" \
    "$BIN/litestream" restore -if-replica-exists -config "$CFG" "$CATALOG" || rc=$?
  if [ "$rc" != 0 ]; then
    die "litestream restore failed (exit $rc) - refusing to first-init over a possibly good replica (fix the S3 access, then restart the container)"
  fi
  if [ -f "$CATALOG" ]; then
    echo "oi-lake-entrypoint: catalog restored from the replica"
  fi
  if [ ! -f "$CATALOG" ]; then
    # First init, exact spike order: the pinned duckdb creates the DuckLake
    # catalog with DATA_PATH on the lake bucket, the pinned sqlite3 flips it
    # to WAL (persistent in the file header) BEFORE litestream starts -
    # litestream can only tail a live WAL.
    SQL=$(mktemp /dev/shm/oi-lake-init.XXXXXX)
    {
      printf 'SET extension_directory=%s;\n' "$(sqlq "$BIN/ext")"
      printf 'LOAD httpfs;\nLOAD ducklake;\n'
      # duckdb wants the endpoint as host:port and the scheme as USE_SSL
      EP=${S3_ENDPOINT%/}; SSL=true
      case $EP in
        http://*) EP=${EP#http://}; SSL=false ;;
        https://*) EP=${EP#https://} ;;
      esac
      printf 'CREATE SECRET __oi_lake (TYPE s3, KEY_ID %s, SECRET %s, REGION %s, ENDPOINT %s, USE_SSL %s, URL_STYLE %s);\n' \
        "$(sqlq "$S3_ACCESS_KEY")" "$(sqlq "$S3_SECRET_KEY")" "$(sqlq "$S3_REGION")" "$(sqlq "$EP")" "$SSL" "'path'"
      printf 'ATTACH %s AS lake (DATA_PATH %s);\n' \
        "$(sqlq "ducklake:sqlite:$CATALOG")" "$(sqlq "s3://$BUCKET/data/")"
    } >"$SQL"
    chmod 0600 "$SQL"
    if ! "$BIN/duckdb" <"$SQL"; then
      rm -f "$SQL"
      die "first-init of the lake catalog failed (lines above)"
    fi
    rm -f "$SQL"
    echo "oi-lake-entrypoint: lake catalog created ($CATALOG, data in s3://$BUCKET/data/)"
  fi
fi

# The catalog and any leftover sidecars stay group-writable for the query
# uid (ac243); umask 007 already covers everything created from here on,
# this repairs a restored or out-of-band catalog with foreign permissions.
chgrp 65534 "$CATALOG" 2>/dev/null && chmod 0660 "$CATALOG" 2>/dev/null || true
for side in "$CATALOG-wal" "$CATALOG-shm"; do
  if [ -e "$side" ]; then
    chgrp 65534 "$side" 2>/dev/null && chmod 0660 "$side" 2>/dev/null || true
  fi
done

# Idempotent WAL flip (a restored replica is already WAL; a first-init was
# flipped above - this also covers a catalog created out-of-band).
"$BIN/sqlite3" "$CATALOG" 'PRAGMA journal_mode=WAL;' \
  || die "could not switch the catalog to WAL mode (litestream requires it)"

# Replication stays in THIS container, in the background. Credentials sit
# on the litestream process env only - never exported, never in a file.
AWS_ACCESS_KEY_ID="$S3_ACCESS_KEY" AWS_SECRET_ACCESS_KEY="$S3_SECRET_KEY" \
  "$BIN/litestream" replicate -config "$CFG" &

[ "$#" -gt 0 ] || die "the image has no ENTRYPOINT/CMD for the wrapper to exec"
exec "$@"
"#;

/// Host dir holding the app's local catalog cache (the durable copy is
/// the litestream replica + the data files in the lake bucket). Lives
/// under apps_root, OUTSIDE the app sources dir: the files API lists the
/// sources dir and must never see the catalog. `-lake` (live) /
/// `-pv-lake` (preview), mirroring the `-pv` preview sources suffix.
pub fn lake_host_dir(apps_root: &str, user: &str, name: &str, preview: bool) -> String {
    let suffix = if preview { "-pv-lake" } else { "-lake" };
    format!("{}/{user}/{name}{suffix}", apps_root.trim_end_matches('/'))
}

/// Remote probe of the runtime dir: refuses (exit 3) when any pinned file
/// or the extension cache is missing, then reports the sha256 of the
/// three binaries (bare names — the probe `cd`s into the dir first).
pub fn runtime_probe_cmd(runtime_dir: &str) -> String {
    let d = crate::providers::vps::shq(runtime_dir);
    format!(
        "cd {d} || exit 3; for f in litestream duckdb sqlite3; do [ -f \"$f\" ] || {{ echo \"missing $f\" >&2; exit 3; }}; done; [ -d ext ] || {{ echo 'missing ext' >&2; exit 3; }}; sha256sum litestream duckdb sqlite3"
    )
}

/// The output lines of `sha256sum litestream duckdb sqlite3`, in order.
/// None when the output does not carry exactly three parseable lines.
pub fn parse_digests(out: &str) -> Option<Vec<(&str, String)>> {
    let lines: Vec<(&str, String)> = out
        .lines()
        .filter_map(|l| {
            let (h, name) = l.trim().split_once(' ')?;
            let name = name.trim();
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || !DIGEST_FILES.contains(&name)
            {
                return None;
            }
            Some((name, h.to_string()))
        })
        .collect();
    if lines.len() != DIGEST_FILES.len() {
        return None;
    }
    Some(lines)
}

/// Digest decision (ac217, T10): every pinned binary must match its
/// expected sha256; a mismatch or a missing file refuses the deploy with
/// a message that names the file and both digests.
pub fn digests_match(
    parsed: &[(&str, String)],
    runtime_dir: &str,
    litestream: &str,
    duckdb: &str,
    sqlite3: &str,
) -> Result<()> {
    let expected = [
        ("litestream", litestream),
        ("duckdb", duckdb),
        ("sqlite3", sqlite3),
    ];
    for (name, want) in expected {
        let got = parsed
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, h)| h.as_str())
            .ok_or_else(|| {
                anyhow!("lake runtime {runtime_dir}: digest of {name} not reported by the probe")
            })?;
        if got != want {
            return Err(anyhow!(
                "lake runtime digest mismatch for {name} in {runtime_dir}: expected {want}, found {got} — the pinned binaries must match src/lake_runtime.rs (deploy/install.sh installs the pinned versions)"
            ));
        }
    }
    Ok(())
}

/// `podman image inspect` format reading the image's ORIGINAL entrypoint
/// and cmd as JSON documents in one line, split by `|`. inc2 r1 (bug
/// MED 4): the USER matters too — /lake and the 0400 secret mounts are
/// owned by uid 0, so only a ROOT image can run the wrapper.
pub const IMAGE_ENTRYPOINT_FMT: &str = "{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.User}}";

/// Parse the image-inspect line into (entrypoint, cmd, user). `null` (or
/// an absent field) becomes an empty vector / empty string. The `|` split
/// respects JSON strings: a `|` inside an argument never splits documents.
pub fn parse_image_entrypoint(out: &str) -> Result<(Vec<String>, Vec<String>, String)> {
    let line = out.lines().next().unwrap_or_default().trim();
    let splits = json_top_level_splits(line);
    if splits.len() != 2 {
        return Err(anyhow!("unreadable podman image inspect output: {out:?}"));
    }
    let as_args = |doc: &str| -> Result<Vec<String>> {
        let v: serde_json::Value = serde_json::from_str(doc)
            .map_err(|e| anyhow!("image inspect: bad JSON {doc:?}: {e}"))?;
        match v {
            serde_json::Value::Null => Ok(Vec::new()),
            serde_json::Value::Array(a) => a
                .into_iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| anyhow!("image inspect: non-string argument in the image config"))
                })
                .collect(),
            _ => Err(anyhow!("image inspect: expected an array or null, got {doc:?}")),
        }
    };
    let as_user = |doc: &str| -> Result<String> {
        let v: serde_json::Value = serde_json::from_str(doc)
            .map_err(|e| anyhow!("image inspect: bad JSON {doc:?}: {e}"))?;
        match v {
            serde_json::Value::Null => Ok(String::new()),
            serde_json::Value::String(s) => Ok(s),
            _ => Err(anyhow!("image inspect: expected a string or null user, got {doc:?}")),
        }
    };
    Ok((
        as_args(&line[..splits[0]])?,
        as_args(&line[splits[0] + 1..splits[1]])?,
        as_user(&line[splits[1] + 1..])?,
    ))
}

/// inc2 r1 (bug MED 4): only a ROOT image may run the lake wrapper. The
/// supported case for now is root-in-container: /lake is prepared
/// `0:65534 2770` and the secret files mount 0400 for uid 0, so any other
/// USER would neither create the catalog nor read /run/secrets/LAKE_BUCKET
/// — a crash-loop after a deploy that reported success. No chown to
/// arbitrary uids: the deploy is refused instead (agent contract).
/// inc2 r2 (bug LOW 12): the UID part decides — `0:65534` and
/// `root:65534` are exactly the uid:gid /lake is prepared for, so only
/// the part before the optional `:gid` is checked against root.
pub fn image_user_is_root(user: &str) -> bool {
    let u = user.trim();
    if u.is_empty() {
        return true;
    }
    let uid = u.split(':').next().unwrap_or("").trim();
    uid == "root" || uid == "0"
}

/// Indices of every `|` that sits outside every JSON string literal.
fn json_top_level_splits(s: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' if !escaped => in_string = !in_string,
            '\\' if in_string => escaped = !escaped,
            '|' if !in_string => out.push(i),
            _ => escaped = false,
        }
    }
    out
}

/// The original entrypoint+cmd as trailing `podman run` argv — the wrapper
/// `exec`s them (ac217). Each argument is single-quoted for the remote
/// shell.
pub fn wrapper_run_args(entrypoint: &[String], cmd: &[String]) -> String {
    entrypoint
        .iter()
        .chain(cmd)
        .map(|a| crate::providers::vps::shq(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The lake half of a `podman run` before the image name (ac217): the
/// read-only bind mounts of the pinned binaries, the wrapper, the
/// extension cache, and the writable /lake dir (host dir per app/slot,
/// group-shared, created by the caller). E5 increment 2: `--init` makes
/// catatonit PID 1 — the wrapper `exec`s the app, which as PID 1 ignores
/// SIGTERM, so podman had to SIGKILL after its 10 s stop timeout; the
/// init process forwards the signal and reaps the app (clean stop).
pub fn lake_mount_flags(runtime_dir: &str, host_lake_dir: &str) -> String {
    let q = crate::providers::vps::shq;
    let ro = |file: &str| {
        format!(
            "-v {}:{}:ro",
            q(&format!("{runtime_dir}/{file}")),
            q(&format!("{LAKE_BIN_DIR}/{file}"))
        )
    };
    [
        "--init".to_string(),
        ro("litestream"),
        ro("duckdb"),
        ro("sqlite3"),
        ro("oi-lake-entrypoint.sh"),
        ro("ext"),
        format!("-v {}:/lake:Z", q(host_lake_dir)),
    ]
    .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lake_host_dir_is_slot_suffixed_and_outside_the_sources() {
        let root = "/srv/apps/";
        let live = lake_host_dir(root, "mia", "todo", false);
        let pv = lake_host_dir(root, "mia", "todo", true);
        assert_eq!(live, "/srv/apps/mia/todo-lake");
        assert_eq!(pv, "/srv/apps/mia/todo-pv-lake");
        // OUTSIDE the app sources dir (/srv/apps/mia/todo): the files API
        // must never list the catalog. A SIBLING with a suffix, same
        // convention as the `-pv` preview sources dir — never a subdir.
        assert!(!live.starts_with("/srv/apps/mia/todo/"));
        assert_ne!(live, "/srv/apps/mia/todo");
    }

    #[test]
    fn probe_cmd_refuses_missing_files_and_reports_digests() {
        let cmd = runtime_probe_cmd("/opt/o/lake-runtime");
        assert!(cmd.starts_with("cd '/opt/o/lake-runtime' || exit 3;"));
        assert!(cmd.contains("for f in litestream duckdb sqlite3"));
        assert!(cmd.contains("[ -d ext ] ||"));
        assert!(cmd.ends_with("sha256sum litestream duckdb sqlite3"));
    }

    #[test]
    fn digests_parse_and_match() {
        let h = |n: usize| format!("{n:064x}");
        let out = format!("{}  litestream\n{}  duckdb\n{}  sqlite3\n", h(1), h(2), h(3));
        let parsed = parse_digests(&out).expect("three lines parse");
        assert!(digests_match(&parsed, "/rt", &h(1), &h(2), &h(3)).is_ok());
        // one mismatch refuses, naming the file and both digests
        let err = digests_match(&parsed, "/rt", &h(1), &h(2), "deadbeef").unwrap_err().to_string();
        assert!(err.contains("sqlite3"), "names the file: {err}");
        assert!(err.contains("expected deadbeef"), "names the expected digest: {err}");
        assert!(err.contains(&h(3)), "names the found digest: {err}");
        // garbage output is a refusal, never a panic
        assert!(parse_digests("").is_none());
        assert!(parse_digests("x\ny\nz\n").is_none());
        assert!(parse_digests(&format!("{}  litestream\n", h(1))).is_none());
        // uppercase hex (sha256sum never emits it) is refused too — the
        // fixture must carry a-f letters or to_uppercase() is a no-op
        let letters = format!("{:064x}", 0xdeadbeef_u32);
        let upper = format!("{}  litestream\n{}  duckdb\n{}  sqlite3", letters.to_uppercase(), h(2), h(3));
        assert!(parse_digests(&upper).is_none());
    }

    #[test]
    fn image_entrypoint_parses_arrays_nulls_and_user() {
        let (ep, cmd, user) = parse_image_entrypoint(r#"["python3","-c","print(1)"]|["main.py"]|"root""#).unwrap();
        assert_eq!(ep, vec!["python3".to_string(), "-c".to_string(), "print(1)".to_string()]);
        assert_eq!(cmd, vec!["main.py".to_string()]);
        assert_eq!(user, "root");
        // no entrypoint (CMD-only image), empty user (the podman default)
        let (ep, cmd, user) = parse_image_entrypoint(r#"null|["sleep","infinity"]|"""#).unwrap();
        assert!(ep.is_empty());
        assert_eq!(cmd, vec!["sleep".to_string(), "infinity".to_string()]);
        assert_eq!(user, "");
        // a null user (absent field) reads as root (the empty default)
        let (_, _, user) = parse_image_entrypoint(r#"null|["x"]|null"#).unwrap();
        assert_eq!(user, "");
        // a `|` INSIDE an argument never splits the documents
        let (ep, _, _) = parse_image_entrypoint(r#"["sh","-c","a|b"]|["x"]|"0:0""#).unwrap();
        assert_eq!(ep, vec!["sh".to_string(), "-c".to_string(), "a|b".to_string()]);
        // garbage is a clear error
        assert!(parse_image_entrypoint("").is_err());
        assert!(parse_image_entrypoint("garbage").is_err());
        assert!(parse_image_entrypoint(r#"["x"]|["y"]"#).is_err(), "three documents are required");
        // a non-string element is refused (never silently dropped)
        assert!(parse_image_entrypoint(r#"[42]|["x"]|"""#).is_err());
        assert!(parse_image_entrypoint(r#"["x"]|["y"]|[42]"#).is_err(), "the user must be a string");
    }

    #[test]
    fn only_a_root_image_user_may_run_the_lake_wrapper() {
        // inc2 r1 (bug MED 4): root-in-container is the supported case —
        // /lake and the 0400 secret mounts are owned by uid 0.
        // inc2 r2 (bug LOW 12): any uid:gid whose UID part is root —
        // `0:65534`/`root:65534` are exactly what /lake is prepared for.
        for ok in ["", "  ", "root", "0", "root:root", "0:0", "0:65534", "root:65534", "0:1000"] {
            assert!(image_user_is_root(ok), "the image user {ok:?} is root");
        }
        // every other USER refuses the lake deploy (no chown to arbitrary
        // uids) — a root GID alone does not make the image root
        for refused in ["1000", "nobody", "node", "app:app", "1000:1000", "1000:0", "rootx"] {
            assert!(!image_user_is_root(refused), "the image user {refused:?} must be refused");
        }
    }

    #[test]
    fn wrapper_args_quote_and_preserve_order() {
        let args = wrapper_run_args(
            &["python3".to_string(), "-c".to_string()],
            &["print('hi')".to_string()],
        );
        // entrypoint first, then cmd; every argument shq-quoted for the
        // remote shell
        assert_eq!(args, r"'python3' '-c' 'print('\''hi'\'')'");
        // empty image config -> empty args (the wrapper dies with its own
        // clear message at run time)
        assert_eq!(wrapper_run_args(&[], &[]), "");
    }

    #[test]
    fn mounts_cover_binaries_wrapper_ext_and_lake_dir() {
        let flags = lake_mount_flags("/rt", "/srv/apps/mia/todo-lake");
        // --init first: catatonit is PID 1 and forwards SIGTERM to the
        // exec'd app (the wrapper leaves the app as PID 1 without it,
        // which ignores SIGTERM — podman SIGKILLs after its stop timeout)
        assert!(flags.starts_with("--init "), "the lake run starts catonit as PID 1: {flags}");
        assert!(flags.contains("-v '/rt/litestream':'/opt/oi-lake/litestream':ro"));
        assert!(flags.contains("-v '/rt/duckdb':'/opt/oi-lake/duckdb':ro"));
        assert!(flags.contains("-v '/rt/sqlite3':'/opt/oi-lake/sqlite3':ro"));
        assert!(flags.contains("-v '/rt/oi-lake-entrypoint.sh':'/opt/oi-lake/oi-lake-entrypoint.sh':ro"));
        assert!(flags.contains("-v '/rt/ext':'/opt/oi-lake/ext':ro"));
        assert!(flags.contains("-v '/srv/apps/mia/todo-lake':/lake"));
        // paths with shell metacharacters stay one quoted word on each
        // side (config-validated in practice, refused here rather than
        // injected)
        let q = lake_mount_flags("/rt x", "/dir'y");
        assert!(q.contains("-v '/rt x/litestream':"), "metacharacters are quoted: {q}");
        assert!(q.contains("/dir'\\''y':/lake"), "an embedded quote survives shq: {q}");
    }

    #[test]
    fn wrapper_script_pins_the_spike_order_and_contract() {
        // restore-or-first-init BEFORE litestream; WAL before replicate;
        // creds only on the tool processes; glibc fail-fast; exec "$@".
        let first_replicate = LAKE_WRAPPER.find("litestream\" restore").expect("restore step");
        let first_init = LAKE_WRAPPER.find("# First init").expect("init comment");
        let wal = LAKE_WRAPPER.find("PRAGMA journal_mode=WAL").expect("WAL flip");
        let replicate = LAKE_WRAPPER.rfind("litestream\" replicate").expect("replicate step");
        let exec = LAKE_WRAPPER.rfind("exec \"$@\"").expect("exec step");
        assert!(first_replicate < first_init, "restore runs before first-init");
        // r1 (bug HIGH 1): a FAILED restore dies — first-init happens only
        // when restore exited 0 AND the catalog is still absent (exit 0
        // with no file = no replica; any non-zero exit is an error, never
        // a silent first-init over a possibly good replica).
        let rc_capture = LAKE_WRAPPER.find("restore -if-replica-exists -config \"$CFG\" \"$CATALOG\" || rc=$?").expect("restore rc capture");
        let restore_die = LAKE_WRAPPER.find("refusing to first-init").expect("restore-failure die");
        assert!(rc_capture < restore_die, "the exit code is captured before the die");
        assert!(restore_die < first_init, "the restore-failure die precedes the first-init branch");
        assert!(LAKE_WRAPPER.contains("if [ \"$rc\" != 0 ]"), "a non-zero restore exit dies");
        assert!(
            LAKE_WRAPPER.contains("if [ -f \"$CATALOG\" ]; then\n    echo \"oi-lake-entrypoint: catalog restored from the replica\"\n  fi\n  if [ ! -f \"$CATALOG\" ]; then"),
            "first-init only when restore exited 0 and no catalog exists"
        );
        assert!(wal < replicate, "WAL before litestream replicate");
        assert!(replicate < exec, "replicate starts before the app is exec'd");
        // ac243 (ADR-0026 §7): the catalog dir is group-shared with the
        // query uid, and the umask lands BEFORE any file is created
        let umask = LAKE_WRAPPER.find("umask 007").expect("umask 007");
        assert!(umask < first_replicate, "umask 007 before the restore (restored files inherit it)");
        assert!(umask < exec, "umask 007 before the app is exec'd (its sidecars inherit it)");
        assert!(LAKE_WRAPPER.contains("chgrp 65534 /lake"), "the dir is group-shared with the query uid");
        assert!(LAKE_WRAPPER.contains("chmod 2770 /lake"), "setgid group-shared dir mode");
        assert!(LAKE_WRAPPER.contains("chgrp 65534 \"$CATALOG\""), "the catalog is group-shared");
        assert!(LAKE_WRAPPER.contains("chmod 0660 \"$CATALOG\""), "the catalog stays group-writable");
        // credentials: prefix-assignments only, never exported, never in the config
        assert!(LAKE_WRAPPER.contains("AWS_ACCESS_KEY_ID=\"$S3_ACCESS_KEY\" AWS_SECRET_ACCESS_KEY=\"$S3_SECRET_KEY\""));
        assert!(!LAKE_WRAPPER.contains("\nexport AWS"));
        assert!(!LAKE_WRAPPER.contains("access-key-id:"), "no credential field in the litestream config");
        // the DATA_PATH and replica path of the contract
        assert!(LAKE_WRAPPER.contains("s3://$BUCKET/data/"));
        assert!(LAKE_WRAPPER.contains("path: catalog-replica"));
        // no bashisms
        assert!(!LAKE_WRAPPER.contains("function "));
        assert!(!LAKE_WRAPPER.contains("[["));
        assert!(!LAKE_WRAPPER.contains("== "));
    }

    #[test]
    fn digest_pins_are_valid_or_marked_placeholders() {
        // Before the coordinator sets the real digests the constants carry
        // the COORDINATOR marker (and can never match a file, so every
        // lake deploy is refused); once they are set they must be exact
        // lowercase 64-hex sha256 values. Anything else is a typo in a
        // security pin.
        for p in [LITESTREAM_SHA256, DUCKDB_SHA256, SQLITE3_SHA256] {
            let real = p.len() == 64
                && p.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
            let placeholder = p.starts_with("COORDINATOR-SETS");
            assert!(
                real || placeholder,
                "a digest pin must be a 64-hex sha256 or a COORDINATOR placeholder: {p}"
            );
        }
    }

    #[test]
    fn wrapper_repo_file_matches_the_const() {
        // deploy/lake/oi-lake-entrypoint.sh is what deploy/install.sh
        // installs; the server rewrites the deployed copy with LAKE_WRAPPER
        // on every lake deploy — the two texts must be IDENTICAL or the
        // wrapper flip-flops between two versions.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/lake/oi-lake-entrypoint.sh");
        let disk = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
        assert_eq!(disk, LAKE_WRAPPER, "deploy/lake/oi-lake-entrypoint.sh drifted from LAKE_WRAPPER");
    }
}
