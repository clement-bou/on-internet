#!/usr/bin/env bash
# spikes/ducklake/spike.sh — E5 spike: DuckLake on a throwaway local Garage.
#
# Proves six facts the per-app database design depends on. Each app will keep
# a DuckLake database: Parquet data in its S3 bucket, a SQLite catalog local
# to the container, continuously replicated to the same bucket by Litestream
# and restored at start. Checks (each prints "PASS <name>" or
# "FAIL <name>: <reason>"; the script keeps going past a FAIL when later
# checks do not depend on it, and exits non-zero if any FAIL):
#
#   ducklake_rw           DuckLake data lives in S3; a fresh container reads
#                         the same rows from the catalog alone.
#   litestream_control    The CONTROL for litestream_roundtrip: the SAME
#                         single-container setup, but the database is a
#                         plain SQLite file written by python's sqlite3 (WAL
#                         mode, one row before litestream starts, a second
#                         row after, connection held open), replicated to
#                         s3://A/control/ and read back from a bare restore.
#                         Splits the failure space: litestream-on-garage vs
#                         the SQLite file DuckDB's bundled sqlite writes.
#   litestream_roundtrip  ONE container runs DuckDB (the app process) and
#                         Litestream, sharing the catalog file — the
#                         production shape. The catalog is switched to WAL
#                         mode before Litestream starts, and a long-lived
#                         DuckDB process holds it open while Litestream tails
#                         it; the change shows up in a copy restored from S3
#                         (delay reported). Then the local catalog is
#                         deleted, a bare restore into an empty dir + a
#                         fresh attach reads the latest rows.
#   second_writer          TWO DuckDB processes in ONE container share the
#                         WAL-mode catalog: A (the app, the container's
#                         long-lived process) inserts one row into lake.sw
#                         every 200ms for ~20s while B (the agent, started
#                         via podman exec) does a SELECT count, an INSERT
#                         of 50 rows, an UPDATE and a DELETE on the same
#                         catalog, each statement timed. Every statement
#                         runs on defaults first; a lock/busy/conflict error
#                         is retried (a busy-timeout attach option if this
#                         build exposes one, plus a bounded retry loop with
#                         re-attach) and both runs are reported. PASS needs
#                         both sides to succeed (possibly after retries),
#                         no rows lost from either side, a fresh attach +
#                         PRAGMA integrity_check ok via python sqlite3, and
#                         a litestream restore showing the final state.
#   readonly_key          A Garage read-only key reads the lake, but its
#                         INSERT (forced to S3 — DuckLake inlines small
#                         inserts into the catalog, so inlining is disabled
#                         on attach and the insert is too big to inline), a
#                         raw S3 PUT and any access to a second bucket all
#                         fail. A separate info line reports whether data
#                         inlining is on by default and its limits.
#   quota_live            A Garage size quota refuses writes live; raising it
#                         unblocks writes with nothing restarted.
#
# Choices pinned here (the run itself confirms them, see the summary):
#   - Garage docker.io/dxflrs/garage:v2.1.0, started and bootstrapped exactly
#     like scripts/dev-stack.sh (pinned image, v2 garage.toml keys, layout
#     assign/apply), but with its own container name, dir and data — nothing
#     of the dev stack is reused or touched.
#   - DuckDB and Litestream share ONE image, built multi-stage:
#     python:3.12-slim + pip duckdb==1.5.0 + the litestream binary COPY'd
#     from docker.io/litestream/litestream:0.5.20. Production runs the app
#     process (DuckDB) and Litestream in the SAME container sharing the
#     catalog file; the spike reproduces that, so DuckDB and Litestream never
#     lock a bind-mounted file from two different containers. The 1.5 release
#     line ships DuckLake 1.0 (the loaded extension version is printed at
#     runtime). boto3 rides along only for raw S3 PUT/List probes.
#   - The catalog goes WAL mode BEFORE Litestream starts — python sqlite3
#     "PRAGMA journal_mode=WAL" on the catalog (persistent in the sqlite file
#     header, so DuckDB's connection inherits it) — because DuckDB's sqlite
#     catalog may sit in rollback-journal mode after a clean close, and
#     Litestream can only tail a live WAL. A long-lived DuckDB process holds
#     the database open while Litestream tails it.
#   - Tool containers use --network host: Garage already publishes
#     127.0.0.1:3900 on the host loopback, so every container hits exactly
#     the endpoint shape a production app container would see, with no bridge
#     DNS plumbing. Loopback-only still holds: nothing binds a non-loopback
#     port. The garage container itself stays on the default bridge.
#   - Everything created (containers, image, buckets, keys, dirs) is
#     prefixed oi-spike-; an EXIT trap removes all of it on success AND on
#     failure. Containers carry the label oi-spike-ducklake=1 and nothing
#     without that label is ever touched.
#
# No tool runs on the host: DuckDB, boto3 and Litestream are all in
# containers. Credentials are synthetic, generated here, kept in 0600 files
# inside $SPIKE_DIR, passed to containers via --env-file, never printed.
#
# Usage: bash spikes/ducklake/spike.sh [SPIKE_DIR]
#   SPIKE_DIR defaults to a fresh mktemp -d; an explicit dir must be empty.

set -euo pipefail

GARAGE_IMAGE="docker.io/dxflrs/garage:v2.1.0"
LITESTREAM_IMAGE="docker.io/litestream/litestream:0.5.20"
DUCKDB_IMAGE="oi-spike-duckdb"
DUCKDB_PIN="duckdb==1.5.0"
LABEL="oi-spike-ducklake"
GARAGE_CTR="oi-spike-garage"
APP_CTR="oi-spike-app"           # the app container: DuckDB + litestream, one image
PORT_S3=3900
S3_ENDPOINT="127.0.0.1:$PORT_S3"
BUCKET_A="oi-spike-bucket-a"
BUCKET_B="oi-spike-bucket-b"
KEY_A_NAME="oi-spike-key-a"     # read+write on A
KEY_RO_NAME="oi-spike-key-ro"    # read only on A
SPIKE_DIR="${1:-${SPIKE_DIR:-}}"
WORK=""
ENV_DIR=""
DUCKDB_BUILT=0
REPL_SECS=""
CONTROL_SECS=""
SW_REPL_SECS=""
SW_RETRIES_LINE=""
QUOTA_CMD=""
QUOTA_ERR=""
VERSION_LINE=""
INLINE_LINE=""
FAILURES=0
SKIPPED=0
declare -A CHECK_OK=()

# Rootless podman needs the user runtime dir (same as scripts/dev-stack.sh).
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

die() { echo "spike: $*" >&2; exit 1; }
info() { echo "info: $*"; }

garage() { podman exec "$GARAGE_CTR" /garage -c /etc/garage/garage.toml "$@"; }

# ---------------------------------------------------------------- teardown --

cleanup() {
  local rc=$?
  # Remove only containers that carry this spike's label, then the image this
  # run built, then the dir this run owns. Everything is || true: cleanup must
  # never mask the original exit code.
  podman ps -aq --filter "label=$LABEL=1" 2>/dev/null \
    | xargs -r podman rm -f >/dev/null 2>&1 || true
  if [ "$DUCKDB_BUILT" = 1 ] && podman image exists "$DUCKDB_IMAGE" 2>/dev/null; then
    podman rmi -f "$DUCKDB_IMAGE" >/dev/null 2>&1 || true
  fi
  if [ -n "$SPIKE_DIR" ]; then
    rm -rf "$SPIKE_DIR" 2>/dev/null || true
  fi
  exit "$rc"
}

# ------------------------------------------------------------------ setup ---

prereqs() {
  command -v podman >/dev/null 2>&1 || die "podman is required (rootless)"
  podman info >/dev/null 2>&1 || die "rootless podman is not usable (is the user session active?)"
  command -v curl >/dev/null 2>&1 || die "curl is required (garage readiness probe)"
  command -v openssl >/dev/null 2>&1 || die "openssl is required (synthetic secrets)"
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT_S3") 2>/dev/null; then
    die "127.0.0.1:$PORT_S3 is already in use — stop the dev stack (scripts/dev-stack.sh stop) or free the port"
  fi
  # Sweep leftovers of a previously killed run — identified by our label only.
  podman ps -aq --filter "label=$LABEL=1" 2>/dev/null \
    | xargs -r podman rm -f >/dev/null 2>&1 || true
  local c
  for c in "$GARAGE_CTR" "$APP_CTR"; do
    if podman container exists "$c" 2>/dev/null; then
      die "container $c exists without this spike's label — refusing to touch it"
    fi
  done
}

prepare_spike_dir() {
  if [ -n "$SPIKE_DIR" ]; then
    mkdir -p "$SPIKE_DIR"
    SPIKE_DIR="$(cd "$SPIKE_DIR" && pwd)"
    # The trap rm -rf's this dir, so it must be empty to begin with.
    [ -z "$(ls -A "$SPIKE_DIR")" ] || die "SPIKE_DIR=$SPIKE_DIR is not empty — the trap would wipe it; use an empty dir"
  else
    SPIKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oi-spike-ducklake.XXXXXX")"
  fi
  WORK="$SPIKE_DIR/work"
  ENV_DIR="$SPIKE_DIR/env"
  mkdir -p "$WORK" "$ENV_DIR" "$SPIKE_DIR/garage/meta" "$SPIKE_DIR/garage/data" \
    "$SPIKE_DIR/ddb-ext" "$SPIKE_DIR/build"
  chmod 700 "$ENV_DIR"
  trap cleanup EXIT
  info "spike dir: $SPIKE_DIR (removed on exit, success or failure)"
}

write_garage_toml() {
  local rpc_secret admin_token
  rpc_secret="$(openssl rand -hex 32)"
  admin_token="$(openssl rand -hex 16)"
  cat > "$SPIKE_DIR/garage.toml" <<EOF
# Generated by spikes/ducklake/spike.sh — synthetic, disposable, loopback-only.
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
consistency_mode = "dangerous"
rpc_bind_addr = "0.0.0.0:3901"
rpc_secret = "$rpc_secret"

[s3_api]
# garage v2 renamed this key (the old bind_addr is silently ignored).
api_bind_addr = "0.0.0.0:3900"
s3_region = "garage"

[admin]
api_bind_addr = "0.0.0.0:3903"
admin_token = "$admin_token"
EOF
  chmod 600 "$SPIKE_DIR/garage.toml"
}

# Same start + bootstrap as scripts/dev-stack.sh start_garage, own names.
start_garage() {
  podman image exists "$GARAGE_IMAGE" 2>/dev/null || {
    info "pulling $GARAGE_IMAGE"
    podman pull "$GARAGE_IMAGE" >/dev/null || die "garage image pull failed"
  }
  podman run -d --name "$GARAGE_CTR" --network podman \
    --label "$LABEL=1" \
    -e GARAGE_CONFIG_FILE=/etc/garage/garage.toml \
    -v "$SPIKE_DIR/garage.toml:/etc/garage/garage.toml:ro,Z" \
    -v "$SPIKE_DIR/garage/meta:/var/lib/garage/meta:Z" \
    -v "$SPIKE_DIR/garage/data:/var/lib/garage/data:Z" \
    -p "127.0.0.1:$PORT_S3:3900" \
    "$GARAGE_IMAGE" >/dev/null || die "garage container failed to start"
  local i code=""
  for i in $(seq 1 30); do
    code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$PORT_S3/" || true)"
    # A fresh garage answers anonymous requests with 403; any HTTP answer
    # means the S3 API is up.
    if [ "$code" != "000" ]; then
      info "garage S3 up on 127.0.0.1:$PORT_S3 (anonymous probe: $code)"
      break
    fi
    sleep 1
  done
  [ "$code" != "000" ] || die "garage S3 never answered (podman logs $GARAGE_CTR)"
  # Empty-cluster bootstrap: assign the single node a role so buckets exist.
  local status node
  status="$(garage status 2>/dev/null || true)"
  if printf '%s' "$status" | grep -q "NO ROLE ASSIGNED"; then
    node="$(printf '%s' "$status" | grep -oE '^[0-9a-f]{16}' | head -1 || true)"
    [ -n "$node" ] || die "could not read the garage node id (status output)"
    garage layout assign "$node" -z dc1 -c 1G >/dev/null 2>&1 || die "garage layout assign failed"
    garage layout apply --version 1 >/dev/null 2>&1 || die "garage layout apply failed"
    info "garage layout bootstrapped (node $node, zone dc1, 1G)"
  fi
}

# garage key new prints the secret only once, at creation. Both parse forms
# cover the label shapes garage has used; the secret never reaches stdout.
new_key() { # <name> <env-file>
  local out k s
  out="$(garage key create "$1")" || die "garage key create failed for $1"
  k="$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*Key ID:[[:space:]]*//p' | head -1 | tr -d '[:space:]')"
  s="$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*Secret key:[[:space:]]*//p' | head -1 | tr -d '[:space:]')"
  if [ -z "$k" ] || [ -z "$s" ]; then
    k="$(printf '%s\n' "$out" | grep -iE 'key[[:space:]]*id' | head -1 | awk '{print $NF}')"
    s="$(printf '%s\n' "$out" | grep -i 'secret' | head -1 | awk '{print $NF}')"
  fi
  [ -n "$k" ] || die "could not parse garage key-new output (no 'Key ID:' line found)"
  [ -n "$s" ] || die "could not parse garage key-new output (no 'Secret key:' line found)"
  printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$k" "$s" > "$2"
  chmod 600 "$2"
}

setup_storage() {
  garage bucket create "$BUCKET_A" >/dev/null || die "garage bucket create $BUCKET_A failed"
  garage bucket create "$BUCKET_B" >/dev/null || die "garage bucket create $BUCKET_B failed"
  new_key "$KEY_A_NAME" "$ENV_DIR/ka.env"
  new_key "$KEY_RO_NAME" "$ENV_DIR/kr.env"
  garage bucket allow --read --write --key "$KEY_A_NAME" "$BUCKET_A" >/dev/null 2>&1 \
    || die "garage bucket allow (read+write) failed"
  garage bucket allow --read --key "$KEY_RO_NAME" "$BUCKET_A" >/dev/null 2>&1 \
    || die "garage bucket allow --read failed"
  info "buckets $BUCKET_A $BUCKET_B; keys $KEY_A_NAME (rw on A), $KEY_RO_NAME (read on A)"
}

build_duckdb_image() {
  # Multi-stage: ONE image holds both tools, the production shape — the app
  # process (DuckDB) and litestream in the same container sharing the catalog.
  cat > "$SPIKE_DIR/build/Containerfile" <<EOF
FROM $LITESTREAM_IMAGE AS litestream
FROM docker.io/python:3.12-slim
# Pin: $DUCKDB_PIN — the release line that ships DuckLake 1.0.
# boto3 is only for the raw S3 PUT/List probes, not a tool under test.
RUN pip install --no-cache-dir $DUCKDB_PIN boto3
# Static Go binary from the official image (litestream builds without CGO).
COPY --from=litestream /usr/local/bin/litestream /usr/local/bin/litestream
LABEL $LABEL="1"
WORKDIR /work
ENTRYPOINT ["python3"]
EOF
  info "building $DUCKDB_IMAGE (python:3.12-slim + $DUCKDB_PIN + litestream from $LITESTREAM_IMAGE)"
  podman build -t "$DUCKDB_IMAGE" "$SPIKE_DIR/build" >/dev/null \
    || die "duckdb image build failed (is the litestream binary at /usr/local/bin/litestream in $LITESTREAM_IMAGE?)"
  DUCKDB_BUILT=1
  # The copied binary must actually run on the debian base — verify, don't trust.
  podman run --rm --entrypoint /usr/local/bin/litestream "$DUCKDB_IMAGE" version >/dev/null \
    || die "litestream binary unusable inside the combined image"
}

pull_litestream() {
  if podman image exists "$LITESTREAM_IMAGE" 2>/dev/null; then return 0; fi
  info "pulling $LITESTREAM_IMAGE"
  podman pull "$LITESTREAM_IMAGE" >/dev/null || die "litestream image pull failed"
}

# ------------------------------------------------------- container helpers --

# Run a python script in the duckdb container. --network host is why the
# script can reach Garage at 127.0.0.1:3900 (see header). The ddb-ext mount
# caches downloaded DuckDB extensions between runs.
duck_run() { # <env-file or ""> <script> [args...]
  local envf="$1"; shift
  if [ -n "$envf" ]; then
    podman run --rm --network host --env-file "$envf" \
      -v "$WORK:/work:Z" -v "$SPIKE_DIR/ddb-ext:/root/.duckdb:Z" \
      "$DUCKDB_IMAGE" "$@"
  else
    podman run --rm --network host \
      -v "$WORK:/work:Z" -v "$SPIKE_DIR/ddb-ext:/root/.duckdb:Z" \
      "$DUCKDB_IMAGE" "$@"
  fi
}

# Run a one-shot litestream command (restore) from the COMBINED image — one
# image holds DuckDB and litestream. Credentials come from the AWS_* env
# file, never from the mounted config files.
litestream_run() { # <args...>
  podman run --rm --network host --env-file "$ENV_DIR/ka.env" \
    --entrypoint /usr/local/bin/litestream \
    -v "$WORK:/work:Z" \
    "$DUCKDB_IMAGE" "$@"
}

# ------------------------------------------------------ files for the tools --

write_litestream_yml() { # <file> <db-path> <replica-path (default: catalog)>
  cat > "$1" <<EOF
# Generated by spikes/ducklake/spike.sh — credentials come from AWS_* env vars.
dbs:
  - path: $2
    replicas:
      - type: s3
        bucket: $BUCKET_A
        path: ${3:-catalog}
        endpoint: http://$S3_ENDPOINT
        region: garage
        s3-force-path-style: true
        sync-interval: 1s
EOF
}

write_configs() {
  write_litestream_yml "$WORK/litestream-live.yml" /work/catalog.sqlite
  write_litestream_yml "$WORK/litestream-probe.yml" /work/probe/catalog.sqlite
  write_litestream_yml "$WORK/litestream-final.yml" /work/restored/catalog.sqlite
  write_litestream_yml "$WORK/litestream-control.yml" /work/control.sqlite control
  write_litestream_yml "$WORK/litestream-control-probe.yml" /work/control-probe/control.sqlite control
  write_litestream_yml "$WORK/litestream-sw-probe.yml" /work/sw-probe/catalog.sqlite
}

write_python_checks() {
  # Bucket names are injected from the bash constants; the rest is literal.
  cat > "$WORK/common.py" <<PYEOF
# Shared helpers for the spike check scripts (run inside the duckdb container).
BUCKET_A = "$BUCKET_A"
BUCKET_B = "$BUCKET_B"
DATA_PATH = "s3://%s/lake/" % BUCKET_A
CATALOG = "/work/catalog.sqlite"
REGION = "garage"
ENDPOINT = "127.0.0.1:3900"
PYEOF
  cat >> "$WORK/common.py" <<'PYEOF'
import os
import sys


def short(e):
    return " ".join(str(e).split())[:200]


def ok(name):
    print("PASS %s" % name)
    sys.exit(0)


def fail(name, reason):
    print("FAIL %s: %s" % (name, reason))
    sys.exit(1)


def connect(load_ducklake=True):
    # In-memory duckdb; extensions are cached on the mounted /root/.duckdb.
    import duckdb
    con = duckdb.connect(":memory:")
    con.execute("INSTALL httpfs; LOAD httpfs;")
    if load_ducklake:
        con.execute("INSTALL ducklake; LOAD ducklake;")
    key_id = os.environ["AWS_ACCESS_KEY_ID"]
    secret = os.environ["AWS_SECRET_ACCESS_KEY"]
    # Garage endpoint: path style, no SSL, region garage.
    con.execute("CREATE SECRET (TYPE S3, KEY_ID '%s', SECRET '%s',"
                " ENDPOINT '%s', URL_STYLE 'path', USE_SSL 'false',"
                " REGION '%s');" % (key_id, secret, ENDPOINT, REGION))
    return con


def attach(con, catalog=CATALOG, read_only=False, extra=""):
    opts = "DATA_PATH '%s'" % DATA_PATH
    if read_only:
        opts += ", READ_ONLY"
    if extra:
        opts += ", %s" % extra
    con.execute("ATTACH 'ducklake:sqlite:%s' AS lake (%s);" % (catalog, opts))


def s3client():
    # Raw S3 client for the PUT/List probes (path style, loopback endpoint).
    import boto3
    from botocore.config import Config
    return boto3.client(
        "s3", endpoint_url="http://%s" % ENDPOINT, region_name=REGION,
        aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
        config=Config(s3={"addressing_style": "path"},
                      retries={"max_attempts": 1}))


def client_error_detail(e):
    # "HTTP <status> <code> <msg>" for a botocore ClientError, else None.
    try:
        r = e.response
        return "HTTP %s %s %s" % (
            r["ResponseMetadata"]["HTTPStatusCode"],
            r["Error"]["Code"], short(r["Error"].get("Message", "")))
    except Exception:
        return None
PYEOF

  cat > "$WORK/c1_write.py" <<'PYEOF'
# ducklake_rw, part 1: create the lake, mutate it, read the exact rows back.
from common import BUCKET_A, attach, connect, fail, short

name = "ducklake_rw"
try:
    con = connect()
    attach(con)
    con.execute("CREATE TABLE lake.t (id INTEGER, name VARCHAR)")
    con.execute("INSERT INTO lake.t VALUES (1, 'one'), (2, 'two'), (3, 'three')")
    con.execute("UPDATE lake.t SET name = 'ONE' WHERE id = 1")
    con.execute("DELETE FROM lake.t WHERE id = 3")
    rows = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.execute("DETACH lake")
    con.close()
    if rows != [(1, "ONE"), (2, "two")]:
        fail(name, "read-back rows %r != expected [(1, 'ONE'), (2, 'two')]" % (rows,))
    print("info %s: create/insert/update/delete via DATA_PATH s3://%s/lake/ ok; rows %r"
          % (name, BUCKET_A, rows))
except Exception as e:
    fail(name, "DuckLake write phase failed: %s" % short(e))
PYEOF

  cat > "$WORK/c1_read.py" <<'PYEOF'
# ducklake_rw, part 2: a FRESH container reads the same rows from the catalog.
from common import attach, connect, fail, ok, short

name = "ducklake_rw"
try:
    con = connect()
    attach(con, read_only=True)
    rows = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.execute("DETACH lake")
    con.close()
    if rows == [(1, "ONE"), (2, "two")]:
        ok(name)
    fail(name, "fresh container read %r != expected [(1, 'ONE'), (2, 'two')]" % (rows,))
except Exception as e:
    fail(name, "fresh container read failed: %s" % short(e))
PYEOF

  cat > "$WORK/c2_hold.py" <<'PYEOF'
# litestream_roundtrip, in-container: the production shape — DuckDB (the app
# process) and litestream in ONE container sharing the catalog file.
# Order matters:
#   1. WAL mode BEFORE litestream starts. DuckDB's sqlite catalog can sit in
#      rollback-journal mode after a clean close; PRAGMA journal_mode=WAL via
#      python's sqlite3 flips it, and the mode is persistent in the file
#      header, so the DuckDB connection below inherits it.
#   2. litestream replicate in the background (same container, same files:
#      no cross-container locking on a bind-mounted file).
#   3. A long-lived DuckDB process writes the new row and then HOLDS the
#      database open, keeping the -wal/-shm files alive while litestream
#      tails them.
#   4. Stop cleanly when the host drops the stop-writer sentinel.
import os
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, "/work")
from common import CATALOG, attach, connect

NAME = "litestream_roundtrip"
STOP = "/work/stop-writer"
DONE = "/work/insert-done"
INFO = "/work/c2-info.txt"


def fail(msg):
    print("FAIL %s: %s" % (NAME, msg))
    sys.exit(1)


def sizes():
    # Sizes of the catalog and its WAL sidecars, for the before/after insert
    # info lines (-1 = file does not exist).
    parts = []
    for suffix in ("", "-wal", "-shm"):
        path = CATALOG + suffix
        parts.append("%s=%d" % (path, os.path.getsize(path)
                                if os.path.exists(path) else -1))
    return " ".join(parts)


def info_line(msg):
    # Diagnostic info lines go to /work/c2-info.txt too: container stdout is
    # block-buffered and dies with the container, the file is flushed now and
    # the host prints it as soon as the insert-done marker appears.
    print("info %s: %s" % (NAME, msg))
    with open(INFO, "a") as f:
        f.write("info %s: %s\n" % (NAME, msg))


open(INFO, "w").close()


# 1. WAL mode before litestream starts.
try:
    sc = sqlite3.connect(CATALOG)
    mode = sc.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    sc.close()
except Exception as e:
    fail("could not switch the catalog to WAL mode (python sqlite3): %s" % e)
if str(mode).lower() != "wal":
    fail("PRAGMA journal_mode=WAL returned %r" % (mode,))
print("info %s: catalog in WAL mode before litestream started"
      " (python sqlite3 PRAGMA journal_mode=WAL)" % NAME)

# 2. litestream replicates in the background, same container.
ls = subprocess.Popen(["litestream", "replicate", "-config", "/work/litestream-live.yml"])
time.sleep(2)  # let litestream take its initial snapshot before the write

# 3. Long-lived DuckDB process: write, then hold the database open.
try:
    con = connect()
    attach(con)
    before = sizes()
    con.execute("INSERT INTO lake.t VALUES (4, 'four')")
    after = sizes()
    # What does an independent sqlite3 connection see? If DuckDB's bundled
    # sqlite left the catalog in a state python's sqlite3 cannot even read,
    # that is exactly the fact this run needs on the table.
    try:
        sc = sqlite3.connect(CATALOG, timeout=5)
        jm = sc.execute("PRAGMA journal_mode;").fetchone()[0]
        sc.close()
        info_line("catalog journal_mode as seen by python sqlite3 after the insert: %s" % jm)
    except Exception as e:
        info_line("python sqlite3 could not read the catalog journal_mode after the insert: %s" % e)
    info_line("catalog sizes before the insert: %s" % before)
    info_line("catalog sizes after the insert: %s" % after)
    n = con.execute("SELECT count(*) FROM lake.t").fetchone()[0]
    with open(DONE, "w") as f:
        f.write("ok\n")
    print("info %s: DuckLake write ok — lake.t now holds %d rows (newest id=4)" % (NAME, n))
except Exception as e:
    ls.terminate()
    fail("DuckLake write failed: %s" % e)

# Hold the catalog open while litestream tails it; the host drops the
# stop-writer sentinel once the change is visible in a copy restored from
# S3 (or on timeout — never linger forever).
deadline = time.time() + 600
while not os.path.exists(STOP) and time.time() < deadline:
    if ls.poll() is not None:
        con.close()
        fail("litestream exited on its own while the writer held the database")
    time.sleep(0.5)

# 4. Clean close: stop litestream, then checkpoint and close the writer.
ls.terminate()
try:
    ls.wait(10)
except Exception:
    ls.kill()
con.execute("DETACH lake")
con.close()
print("info %s: writer stopped cleanly (litestream terminated, DuckDB closed)" % NAME)
PYEOF

  cat > "$WORK/c2_s3list.py" <<'PYEOF'
# litestream_roundtrip: lists the replica objects (keys + sizes) under
# s3://A/catalog/ — exec'd by the host INSIDE the app container (which
# carries the AWS env), 10s and 60s after the insert.
import sys

sys.path.insert(0, "/work")
from common import BUCKET_A, short, s3client

label = sys.argv[1] if len(sys.argv) > 1 else "now"
try:
    s3 = s3client()
    items = []
    tok = None
    while True:
        kw = {"Bucket": BUCKET_A, "Prefix": "catalog/"}
        if tok:
            kw["ContinuationToken"] = tok
        r = s3.list_objects_v2(**kw)
        for o in r.get("Contents", []):
            items.append("%s (%d bytes)" % (o["Key"], o["Size"]))
        tok = r.get("NextContinuationToken")
        if not tok:
            break
    if items:
        print("info litestream_roundtrip: s3://%s/catalog/ %s after the insert: %s"
              % (BUCKET_A, label, "; ".join(sorted(items))))
    else:
        print("info litestream_roundtrip: s3://%s/catalog/ %s after the insert: no objects"
              % (BUCKET_A, label))
except Exception as e:
    print("info litestream_roundtrip: listing s3://%s/catalog/ %s after the insert failed: %s"
          % (BUCKET_A, label, short(e)))
PYEOF

  cat > "$WORK/c2_probe.py" <<'PYEOF'
# litestream_roundtrip probe: runs INSIDE the app container (podman exec).
# Bare-restores the replica into /work/probe and exits 0 iff the newest row
# (id=4) is already visible in the restored copy. Plain attach (read-write,
# like the production app at start): a restored WAL-mode catalog must be
# able to create its -wal/-shm files.
import subprocess
import sys

sys.path.insert(0, "/work")
from common import attach, connect

r = subprocess.run(
    ["litestream", "restore", "-config", "/work/litestream-probe.yml", "/work/probe/catalog.sqlite"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if r.returncode != 0:
    sys.exit(1)
try:
    con = connect()
    attach(con, "/work/probe/catalog.sqlite")
    ids = [row[0] for row in con.execute("SELECT id FROM lake.t").fetchall()]
    sys.exit(0 if 4 in ids else 1)
except Exception:
    sys.exit(1)
PYEOF

  cat > "$WORK/c2_final.py" <<'PYEOF'
# litestream_roundtrip: a fresh attach of the RESTORED catalog reads the latest
# rows. Plain attach (read-write), like the production app at start: a restored
# WAL-mode catalog must be able to create its -wal/-shm files.
from common import attach, connect, fail, ok, short

name = "litestream_roundtrip"
expected = [(1, "ONE"), (2, "two"), (4, "four")]
try:
    con = connect()
    attach(con, "/work/restored/catalog.sqlite")
    rows = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.execute("DETACH lake")
    con.close()
    if rows == expected:
        ok(name)
    fail(name, "restored catalog rows %r != expected %r" % (rows, expected))
except Exception as e:
    fail(name, "attach/read of the restored catalog failed: %s" % short(e))
PYEOF

  cat > "$WORK/c_control_hold.py" <<'PYEOF'
# litestream_control, in-container: the CONTROL for litestream_roundtrip —
# the same single-container production shape (writer + litestream in ONE
# container, sharing the file), but the database is a plain SQLite file
# written by python's sqlite3. No DuckDB, no DuckLake. If this round-trips
# while litestream_roundtrip does not, litestream-on-garage is fine and the
# break is in the SQLite file DuckDB's bundled sqlite writes.
# Order: WAL mode + a table + the first row, then litestream replicate
# starts, then a second row with the connection still open, then hold until
# the host drops the stop-control sentinel.
import os
import sqlite3
import subprocess
import sys
import time

DB = "/work/control.sqlite"
NAME = "litestream_control"
STOP = "/work/stop-control"
DONE = "/work/control-insert-done"


def fail(msg):
    print("FAIL %s: %s" % (NAME, msg))
    sys.exit(1)


# 1. Plain SQLite written by python's sqlite3: WAL mode, a table, one row.
try:
    sc = sqlite3.connect(DB)
    mode = sc.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    if str(mode).lower() != "wal":
        fail("PRAGMA journal_mode=WAL returned %r" % (mode,))
    sc.execute("CREATE TABLE ctrl (id INTEGER, val VARCHAR)")
    sc.execute("INSERT INTO ctrl VALUES (1, 'before-litestream')")
    sc.commit()
except Exception as e:
    fail("plain sqlite setup failed: %s" % e)

# 2. litestream replicates in the background, same container, same binary.
ls = subprocess.Popen(["litestream", "replicate", "-config", "/work/litestream-control.yml"])
time.sleep(2)  # let litestream take its initial snapshot before the second row

# 3. Second row AFTER litestream started; the connection stays open.
try:
    sc.execute("INSERT INTO ctrl VALUES (2, 'after-litestream')")
    sc.commit()
    with open(DONE, "w") as f:
        f.write("ok\n")
    print("info %s: plain sqlite write ok — ctrl holds 2 rows"
          " (python sqlite3, WAL mode, connection open)" % NAME)
except Exception as e:
    ls.terminate()
    fail("plain sqlite insert failed: %s" % e)

# Hold the database open while litestream tails it.
deadline = time.time() + 600
while not os.path.exists(STOP) and time.time() < deadline:
    if ls.poll() is not None:
        sc.close()
        fail("litestream exited on its own while the sqlite connection held the database")
    time.sleep(0.5)

# 4. Clean close: stop litestream, then close the sqlite connection.
ls.terminate()
try:
    ls.wait(10)
except Exception:
    ls.kill()
sc.close()
print("info %s: writer stopped cleanly (litestream terminated, sqlite closed)" % NAME)
PYEOF

  cat > "$WORK/c_control_probe.py" <<'PYEOF'
# litestream_control probe: runs INSIDE the app container (podman exec).
# Bare-restores the control replica into an empty dir and reads both rows
# back with python's sqlite3 — no DuckDB anywhere. Exits 0 iff both rows
# (id 1, written before litestream started; id 2, written after) are visible
# in the restored copy.
import os
import sqlite3
import subprocess
import sys

RESTORE_DIR = "/work/control-probe"
DB = os.path.join(RESTORE_DIR, "control.sqlite")

os.makedirs(RESTORE_DIR, exist_ok=True)
for path in (DB, DB + "-wal", DB + "-shm"):
    if os.path.exists(path):
        os.remove(path)
r = subprocess.run(
    ["litestream", "restore", "-config", "/work/litestream-control-probe.yml", "/work/control-probe/control.sqlite"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if r.returncode != 0:
    sys.exit(1)
try:
    sc = sqlite3.connect(DB)
    ids = sorted(row[0] for row in sc.execute("SELECT id FROM ctrl").fetchall())
    sc.close()
    sys.exit(0 if ids == [1, 2] else 1)
except Exception:
    sys.exit(1)
PYEOF

  cat > "$WORK/c3_inline.py" <<'PYEOF'
# readonly_key preamble, info only (runs with the RW key): DuckLake's data
# inlining — small inserts can live ONLY in the catalog file, never in S3.
# Reports whether inlining is on by default and the default limits.
from common import BUCKET_A, attach, connect, s3client, short


def lake_objects(s3):
    # Every object under the lake prefix (data files live there).
    keys = set()
    tok = None
    while True:
        kw = {"Bucket": BUCKET_A, "Prefix": "lake/"}
        if tok:
            kw["ContinuationToken"] = tok
        r = s3.list_objects_v2(**kw)
        for o in r.get("Contents", []):
            keys.add(o["Key"])
        tok = r.get("NextContinuationToken")
        if not tok:
            return keys


try:
    con = connect()
    attach(con)
    # Default inline limits, as this ducklake build exposes them.
    try:
        settings = con.execute("SELECT name, value FROM duckdb_settings()"
                               " WHERE name ILIKE '%inline%' ORDER BY name").fetchall()
    except Exception:
        settings = []
    limits = ", ".join("%s=%s" % (n, v) for n, v in settings) \
        or "not exposed by duckdb_settings()"
    # Empirical: does a 1-row insert with short strings reach S3 at all?
    s3 = s3client()
    before = lake_objects(s3)
    con.execute("CREATE TABLE lake.oi_spike_inline_probe (id INTEGER, name VARCHAR)")
    con.execute("INSERT INTO lake.oi_spike_inline_probe VALUES (1, 'tiny')")
    after = lake_objects(s3)
    con.execute("DROP TABLE lake.oi_spike_inline_probe")
    con.execute("DETACH lake")
    con.close()
    new = sorted(after - before)
    if new:
        print("info inlining: on by default: no — even a 1-row insert with"
              " short strings wrote a Parquet object to S3 (%s); default"
              " limits: %s" % (new[0], limits))
    else:
        print("info inlining: on by default: yes — a 1-row insert with short"
              " strings wrote no Parquet object (the row lives only in the"
              " catalog file); default limits: %s" % limits)
except Exception as e:
    print("info inlining: probe failed: %s" % short(e))
PYEOF

  cat > "$WORK/c3_readonly.py" <<'PYEOF'
# readonly_key: the read-only key reads the lake; writes and bucket B fail.
# Attaches are plain (read-write) — the readonly-ness under test is the S3
# key, not the attach mode, and a WAL-mode catalog must create -wal/-shm.
from common import (BUCKET_A, BUCKET_B, attach, client_error_detail,
                    connect, fail, ok, s3client, short)

name = "readonly_key"
expected = [(1, "ONE"), (2, "two"), (4, "four")]

# 1. KR can read the lake rows.
try:
    con = connect()
    attach(con)
    rows = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.execute("DETACH lake")
    con.close()
    missing = [r for r in expected if r not in rows]
    if missing:
        fail(name, "read with KR is missing expected rows %r (got %r)" % (missing, rows))
    print("info %s: read-only key reads the lake rows ok" % name)
except Exception as e:
    fail(name, "read with KR failed: %s" % short(e))

# 2. An INSERT through KR must fail at the S3 layer. DuckLake inlines small
# inserts into the catalog — a local file, writable no matter which key the
# S3 credentials carry — so a small insert would never touch S3. Disable
# inlining for this attach if some option sticks, and insert rows far too
# big to inline either way, so the write must produce a Parquet file on S3.
insert_sql = ("INSERT INTO lake.t SELECT 5000 + i, repeat('kr-', 700)"
              " FROM range(2000) t(i)")
con = None
tried = []
data_inlining = None
for extra in ("DATA_INLINING_ROW_LIMIT 0",
              "INLINE_VARCHAR_SIZE 0, INLINE_BLOB_SIZE 0",
              "INLINE_ROW_LIMIT 0",
              "INLINE_SMALLER_THAN 0"):
    try:
        c = connect()
    except Exception as e:
        tried.append("connect: %s" % short(e))
        continue
    try:
        attach(c, extra=extra)
    except Exception as e:
        c.close()
        tried.append(short(e))
        if extra == "DATA_INLINING_ROW_LIMIT 0":
            data_inlining = "rejected on attach: %s" % short(e)
        continue
    con = c
    print("info %s: inlining disabled for this attach (%s)" % (name, extra))
    if extra == "DATA_INLINING_ROW_LIMIT 0":
        data_inlining = "accepted on attach"
    break
print("info %s: DATA_INLINING_ROW_LIMIT 0: %s"
      % (name, data_inlining or "not reached (connect failed before the attach)"))
if con is None:
    print("info %s: no inlining-disabling attach option accepted (%s) —"
          " relying on an insert too big to inline"
          % (name, "; ".join(tried) or "no candidate tried"))
    con = connect()
    attach(con)
try:
    con.execute(insert_sql)
    fail(name, "INSERT through KR unexpectedly succeeded")
except Exception as e:
    msg = short(e)
    low = msg.lower()
    if not any(h in low for h in ("403", "accessdenied", "access denied",
                                  "forbidden", "denied", "upload")):
        fail(name, "INSERT through KR refused, but not at the S3 layer: %s" % msg)
    print("info %s: INSERT through KR refused at the S3 layer: %s" % (name, msg))

# 3. A raw S3 PUT with KR must fail.
try:
    s3 = s3client()
    s3.put_object(Bucket=BUCKET_A, Key="kr-put-test", Body=b"x")
    fail(name, "raw S3 PUT with KR unexpectedly succeeded")
except Exception as e:
    detail = client_error_detail(e)
    if detail is None:
        fail(name, "raw S3 PUT with KR failed oddly: %s" % short(e))
    print("info %s: raw S3 PUT with KR refused: %s" % (name, detail))
    if not detail.startswith("HTTP 403"):
        fail(name, "raw S3 PUT refused with %s instead of HTTP 403" % detail)

# 4. KR must have no access at all to bucket B.
try:
    s3 = s3client()
    s3.list_objects_v2(Bucket=BUCKET_B)
    fail(name, "KR unexpectedly listed bucket B")
except Exception as e:
    detail = client_error_detail(e)
    if detail is None:
        fail(name, "list of bucket B with KR failed oddly: %s" % short(e))
    print("info %s: list of bucket B with KR refused: %s" % (name, detail))
    # 403 (denied) or 404 (hidden) both prove no read access.
    if not (detail.startswith("HTTP 403") or detail.startswith("HTTP 404")):
        fail(name, "list of bucket B gave %s, expected a denial" % detail)

# 5. The failed INSERT left no partial state behind.
try:
    con = connect()
    attach(con)
    ids = [r[0] for r in con.execute("SELECT id FROM lake.t").fetchall()]
    con.execute("DETACH lake")
    con.close()
    if ids != [1, 2, 4]:
        fail(name, "the failed INSERT left partial state behind — ids %r != [1, 2, 4]" % (ids,))
    print("info %s: failed INSERT left no partial state" % name)
    ok(name)
except Exception as e:
    fail(name, "post-INSERT recheck failed: %s" % short(e))
PYEOF

  cat > "$WORK/c4_fill.py" <<'PYEOF'
# quota_live, part 1: PUT 1MiB objects until the quota refuses one.
import sys

from common import BUCKET_A, client_error_detail, fail, s3client, short

name = "quota_live"
body = b"q" * (1024 * 1024)
accepted = 0
try:
    s3 = s3client()
    for i in range(1, 13):
        try:
            s3.put_object(Bucket=BUCKET_A, Key="quota/blob-%d" % i, Body=body)
            accepted += 1
        except Exception as e:
            detail = client_error_detail(e)
            if detail is None:
                detail = short(e)
            print("info %s: over-quota PUT refused after %d accepted 1MiB writes;"
                  " client sees: %s" % (name, accepted, detail))
            if accepted == 0:
                fail(name, "the first PUT was already refused — quota smaller than"
                           " the data already in the bucket (check the set-quotas size)")
            sys.exit(0)
    fail(name, "12 x 1MiB writes were all accepted — the quota never bit")
except Exception as e:
    fail(name, "quota fill loop crashed: %s" % short(e))
PYEOF

  cat > "$WORK/c4_after.py" <<'PYEOF'
# quota_live, part 2: after the raise, a write succeeds — nothing restarted.
from common import BUCKET_A, client_error_detail, fail, s3client, short

name = "quota_live"
try:
    s3 = s3client()
    s3.put_object(Bucket=BUCKET_A, Key="quota/after-raise", Body=b"q" * (1024 * 1024))
    print("info %s: 1MiB write accepted right after the quota raise, no restart" % name)
except Exception as e:
    detail = client_error_detail(e)
    fail(name, "write still refused after the quota raise: %s" % (detail or short(e)))
PYEOF

  cat > "$WORK/c5_app.py" <<'PYEOF'
# second_writer, side A (the "app"): the production shape of
# litestream_roundtrip — ONE container, this long-lived DuckDB process and
# litestream sharing the WAL-mode catalog — with a second writer (B, started
# by the host via podman exec) hitting the same catalog file while A runs.
# A inserts one row into lake.sw every 200ms for ~20s, counting successes
# and errors with their messages. A lock/busy/conflict-flavored error is
# retried: bounded loop, re-attach on the later attempts (a conflict means
# the catalog moved under A; a fresh attach is the snapshot refresh — the
# same mechanism c5_agent.py justifies for side B). The host drops the
# stop-sw-a sentinel once a restored copy shows the final state.
import json
import os
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, "/work")
from common import CATALOG, attach, connect, short

NAME = "second_writer"
STOP = "/work/stop-sw-a"
READY = "/work/sw-a-ready"
INFO = "/work/c5-a-info.txt"
RESULT = "/work/c5-a.json"
REASON = "/work/c5-a-reason.txt"
INSERT_INTERVAL = 0.2
RUN_SECS = 20.0
RETRY_MAX = 15
RETRY_SLEEP = 0.1
REATTACH_AT = (5, 10)
CONTENTION = ("lock", "busy", "conflict", "concurrent", "modified",
              "snapshot", "in use")


def is_contention(msg):
    return any(h in msg.lower() for h in CONTENTION)


def fail(msg):
    with open(REASON, "w") as f:
        f.write("%s\n" % msg)
    print("FAIL %s: %s" % (NAME, msg))
    sys.exit(1)


def info_line(msg):
    line = "info %s: %s" % (NAME, msg)
    print(line)
    with open(INFO, "a") as f:
        f.write("%s\n" % line)


def reattach(con):
    # DETACH + ATTACH: the snapshot refresh a reconnecting process gets.
    try:
        con.execute("DETACH lake")
    except Exception:
        pass
    try:
        attach(con)
        return True
    except Exception:
        return False


open(INFO, "w").close()

# 1. WAL mode before litestream starts (same reason as litestream_roundtrip).
try:
    sc = sqlite3.connect(CATALOG)
    mode = sc.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    sc.close()
except Exception as e:
    fail("could not switch the catalog to WAL mode: %s" % e)
if str(mode).lower() != "wal":
    fail("PRAGMA journal_mode=WAL returned %r" % (mode,))

# 2. litestream replicates in the background, same container, same config.
ls = subprocess.Popen(["litestream", "replicate", "-config", "/work/litestream-live.yml"])
time.sleep(2)  # let litestream take its initial snapshot before the traffic

# 3. The app's long-lived connection: the table, the ready marker, the loop.
try:
    con = connect()
    attach(con)
    con.execute("CREATE TABLE IF NOT EXISTS lake.sw (id INTEGER, who VARCHAR, name VARCHAR)")
except Exception as e:
    ls.terminate()
    fail("A could not attach/create lake.sw: %s" % short(e))
open(READY, "w").write("ok\n")

committed = []
errors = {}
n_retries = 0
n_reattaches = 0
failed = []
start = time.time()
next_at = start
aid = 0


def record_err(msg):
    errors[msg] = errors.get(msg, 0) + 1


while time.time() - start < RUN_SECS:
    aid += 1
    sql = "INSERT INTO lake.sw VALUES (%d, 'a', 'a-row-%d')" % (aid, aid)
    done = False
    last_err = None
    try:
        con.execute(sql)
        committed.append(aid)
        done = True
    except Exception as e:
        last_err = short(e)
        record_err(last_err)
        if is_contention(last_err):
            for attempt in range(1, RETRY_MAX + 1):
                time.sleep(RETRY_SLEEP)
                n_retries += 1
                if attempt in REATTACH_AT:
                    if reattach(con):
                        n_reattaches += 1
                    else:
                        continue
                try:
                    con.execute(sql)
                    committed.append(aid)
                    done = True
                    break
                except Exception as e3:
                    last_err = short(e3)
                    record_err(last_err)
                    if not is_contention(last_err):
                        break
    if not done:
        failed.append((aid, last_err))
    next_at += INSERT_INTERVAL
    delay = next_at - time.time()
    if delay > 0:
        time.sleep(delay)

# What does A's long-lived connection see once its loop is done?
final_count = None
count_err = None
try:
    final_count = con.execute("SELECT count(*) FROM lake.sw").fetchone()[0]
except Exception as e:
    count_err = short(e)

elapsed = time.time() - start
res = {
    "ok": not failed,
    "committed_ids": committed,
    "n_success": len(committed),
    "n_failed": len(failed),
    "errors": [{"msg": m, "count": c} for m, c in sorted(errors.items())],
    "n_retries": n_retries,
    "n_reattaches": n_reattaches,
    "attempted": aid,
    "final_count": final_count,
}
if failed:
    aid0, msg0 = failed[0]
    with open(REASON, "w") as f:
        f.write("insert id %d failed: %s\n" % (aid0, msg0))
err_bits = "; ".join("%s (x%d)" % (m, c) for m, c in sorted(errors.items())) or "none"
info_line("side A: %d of %d inserts committed, %d failed even after retries; errors seen: %s; %d retries, %d re-attach(es) over %.1fs"
          % (len(committed), aid, len(failed), err_bits, n_retries, n_reattaches, elapsed))
if final_count is not None:
    info_line("side A: its long-lived connection's final count(*) saw %d rows in lake.sw (A committed %d itself; B's net effect is 49)"
              % (final_count, len(committed)))
else:
    info_line("side A: final count(*) failed: %s" % count_err)
# The result json goes LAST, and appears atomically (write + rename): its
# presence means the info lines above are already flushed to the file the
# host cats, and the json is complete the instant the host can see it.
with open(RESULT + ".tmp", "w") as f:
    json.dump(res, f)
os.rename(RESULT + ".tmp", RESULT)

# Hold the catalog open while litestream tails it; the host drops the
# sentinel once the final state is visible in a restored copy.
deadline = time.time() + 600
while not os.path.exists(STOP) and time.time() < deadline:
    if ls.poll() is not None:
        con.close()
        fail("litestream exited on its own while A held the database")
    time.sleep(0.5)

ls.terminate()
try:
    ls.wait(10)
except Exception:
    ls.kill()
con.execute("DETACH lake")
con.close()
print("info %s: writer A stopped cleanly (litestream terminated, DuckDB closed)" % NAME)
PYEOF

  cat > "$WORK/c5_agent.py" <<'PYEOF'
# second_writer, side B (the "agent"): a SECOND DuckDB process in the SAME
# container as A (the host starts it with podman exec), attaching the same
# WAL-mode catalog while A inserts into it. Four statements in order —
# SELECT count, INSERT of 50 rows, UPDATE, DELETE — each timed, errors
# recorded. Every statement runs on defaults first; a lock/busy/conflict
# failure is retried: the busy-timeout attach option is probed (SQLite's
# busy_timeout is per-connection and DuckLake routes no PRAGMA to the
# catalog, so the ATTACH is the only place a knob could live — whichever
# candidate this build accepts is used for the retry run) plus a bounded
# retry loop that re-attaches on the later attempts (a conflict means the
# catalog moved under B; re-attaching is the snapshot refresh a production
# agent would get from reconnecting). Both runs are reported.
import json
import sys
import time

sys.path.insert(0, "/work")
from common import attach, connect, short

NAME = "second_writer"
RESULT = "/work/c5-b.json"
REASON = "/work/c5-b-reason.txt"
RETRY_MAX = 20
RETRY_SLEEP = 0.2
REATTACH_AT = (5, 10, 15, 20)
CONTENTION = ("lock", "busy", "conflict", "concurrent", "modified",
              "snapshot", "in use")
BUSY_CANDIDATES = ("BUSY_TIMEOUT '5000'", "BUSY_TIMEOUT 5000",
                   "CATALOG_BUSY_TIMEOUT '5000'", "SQLITE_BUSY_TIMEOUT '5000'")


def is_contention(msg):
    return any(h in msg.lower() for h in CONTENTION)


def info_line(msg):
    print("info %s: %s" % (NAME, msg))


def fatal(msg):
    with open(REASON, "w") as f:
        f.write("%s\n" % msg)
    info_line("side B: giving up: %s" % msg)
    sys.exit(1)


def reattach(con, extra):
    # DETACH + ATTACH: the snapshot refresh a reconnecting agent would get.
    try:
        con.execute("DETACH lake")
    except Exception:
        pass  # maybe not attached (an earlier attach failed); try anyway
    for _ in range(3):
        try:
            attach(con, extra=extra)
            return True
        except Exception:
            time.sleep(0.1)
    return False


steps = [
    ("select_count", "SELECT count(*) FROM lake.sw"),
    ("insert_50",
     "INSERT INTO lake.sw SELECT 10000 + i, 'b', 'b-row' FROM range(50) tbl(i)"),
    ("update_b", "UPDATE lake.sw SET name = 'b-updated' WHERE who = 'b'"),
    ("delete_one", "DELETE FROM lake.sw WHERE id = 10049"),
]

# Probe: does this ducklake build expose a busy-timeout knob on the attach?
busy_option = None
rejected = []
for cand in BUSY_CANDIDATES:
    c = None
    try:
        c = connect()
        attach(c, extra=cand)
        busy_option = cand
        break
    except Exception as e:
        rejected.append("%s: %s" % (cand.split()[0], short(e)))
    finally:
        try:
            if c is not None:
                c.close()
        except Exception:
            pass
if busy_option:
    info_line("side B: busy-timeout attach option accepted: %s — used for the retry runs" % busy_option)
else:
    info_line("side B: no busy-timeout attach option in this build (%s) — a bounded retry loop is the mechanism"
              % "; ".join(rejected))

# Attach on defaults; contention here is retried too (the attach itself is
# a step of B's run).
con = None
for attempt in range(1, 11):
    try:
        con = connect()
        attach(con)
        break
    except Exception as e:
        msg = short(e)
        try:
            if con is not None:
                con.close()
        except Exception:
            pass
        con = None
        if is_contention(msg):
            info_line("side B: attach attempt %d hit contention: %s" % (attempt, msg))
            time.sleep(0.2)
            continue
        fatal("could not attach the catalog while A holds it open: %s" % msg)
if con is None:
    fatal("could not attach the catalog: contention persisted through 10 attach attempts")
try:
    settings = con.execute("SELECT name, value FROM duckdb_settings()"
                           " WHERE name ILIKE '%busy%' OR name ILIKE '%lock%'"
                           " ORDER BY name").fetchall()
    info_line("side B: duckdb busy/lock settings: %s"
              % (", ".join("%s=%s" % (n, v) for n, v in settings) or "none"))
except Exception as e:
    info_line("side B: duckdb_settings scan failed: %s" % short(e))

results = []
fatal_step = None
count_first = None
for step, sql in steps:
    entry = {"step": step, "ok": False, "secs": None, "total_secs": None,
             "retries": 0, "reattached": False, "default_error": None,
             "final_error": None}
    if fatal_step:
        entry["skipped_after"] = fatal_step
        results.append(entry)
        continue
    t0 = time.time()
    try:
        rel = con.execute(sql)
        if step == "select_count":
            count_first = rel.fetchone()[0]
        entry["ok"] = True
        entry["secs"] = round(time.time() - t0, 3)
    except Exception as e:
        msg = short(e)
        entry["default_error"] = msg
        if is_contention(msg):
            for attempt in range(1, RETRY_MAX + 1):
                time.sleep(RETRY_SLEEP)
                entry["retries"] = attempt
                if attempt == 1 and busy_option:
                    if reattach(con, busy_option):
                        entry["reattached"] = True
                if attempt in REATTACH_AT:
                    if reattach(con, busy_option or ""):
                        entry["reattached"] = True
                t1 = time.time()
                try:
                    rel = con.execute(sql)
                    if step == "select_count":
                        count_first = rel.fetchone()[0]
                    entry["ok"] = True
                    entry["secs"] = round(time.time() - t1, 3)
                    break
                except Exception as e3:
                    msg3 = short(e3)
                    if not is_contention(msg3):
                        entry["final_error"] = msg3
                        break
        else:
            entry["final_error"] = msg
    entry["total_secs"] = round(time.time() - t0, 3)
    results.append(entry)
    if not entry["ok"] and fatal_step is None:
        fatal_step = step

ok_all = all(e["ok"] for e in results)
count_last = None
if ok_all:
    try:
        count_last = con.execute("SELECT count(*) FROM lake.sw").fetchone()[0]
    except Exception as e:
        info_line("side B: final count(*) failed: %s" % short(e))
if count_first is not None:
    info_line("side B: first SELECT count saw %d row(s) in lake.sw while A was inserting" % count_first)
if count_last is not None:
    info_line("side B: after its own ops its count(*) sees %d rows (A kept inserting meanwhile)" % count_last)
seen = []
for e in results:
    for k in ("default_error", "final_error"):
        if e.get(k) and e[k] not in seen:
            seen.append(e[k])
info_line("side B: errors seen: %s" % ("; ".join(seen) if seen else "none"))
for entry in results:
    if entry.get("skipped_after"):
        info_line("side B step %s: skipped — %s had failed permanently"
                  % (entry["step"], entry["skipped_after"]))
    elif entry["ok"] and not entry["retries"]:
        info_line("side B step %s: ok on defaults, %.3fs" % (entry["step"], entry["secs"]))
    elif entry["ok"]:
        info_line("side B step %s: errored on defaults (%s); succeeded on retry %d/%d (%s), statement %.3fs, step total %.3fs"
                  % (entry["step"], entry["default_error"], entry["retries"], RETRY_MAX,
                     "re-attached" if entry["reattached"] else "same connection",
                     entry["secs"], entry["total_secs"]))
    else:
        info_line("side B step %s: FAILED — on defaults: %s; final: %s"
                  % (entry["step"], entry["default_error"], entry["final_error"]))
times = [(e["step"], e["secs"]) for e in results if e["ok"]]
if times:
    worst = max(times, key=lambda x: x[1])
    info_line("side B: max statement time %.3fs (%s); statement times: %s"
              % (worst[1], worst[0], ", ".join("%s %.3fs" % (s, t) for s, t in times)))
retried = [e["step"] for e in results if e["retries"]]
info_line("retries needed: %s" % (("yes — %s" % ", ".join(retried)) if retried else "no"))
with open(RESULT, "w") as f:
    json.dump({"ok": ok_all, "steps": results, "busy_option": busy_option,
               "count_first": count_first, "count_last": count_last}, f)
try:
    con.execute("DETACH lake")
    con.close()
except Exception:
    pass
if not ok_all:
    bad = [e for e in results if not e["ok"] and not e.get("skipped_after")]
    e0 = bad[0]
    fatal("step %s did not succeed even after %d retries: %s"
          % (e0["step"], RETRY_MAX, e0["final_error"] or e0["default_error"]))
PYEOF

  cat > "$WORK/c5_probe.py" <<'PYEOF'
# second_writer probe: runs INSIDE the app container (podman exec) while A
# still holds the catalog open. Bare-restores the litestream replica into
# /work/sw-probe and exits 0 iff the restored copy holds the exact final
# state: every row A committed, B's 50 rows minus the delete with the
# update applied, and lake.t untouched. The expected A ids come from A's
# own result json (bind-mounted at /work/c5-a.json).
import json
import os
import subprocess
import sys

sys.path.insert(0, "/work")
from common import attach, connect

RESTORE_DIR = "/work/sw-probe"
CATALOG = os.path.join(RESTORE_DIR, "catalog.sqlite")

os.makedirs(RESTORE_DIR, exist_ok=True)
r = subprocess.run(
    ["litestream", "restore", "-config", "/work/litestream-sw-probe.yml", CATALOG],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if r.returncode != 0:
    sys.exit(1)
try:
    with open("/work/c5-a.json") as f:
        a_ids = json.load(f)["committed_ids"]
    con = connect()
    attach(con, CATALOG)
    sw = set(map(tuple, con.execute("SELECT id, who, name FROM lake.sw").fetchall()))
    t = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.close()
except Exception:
    sys.exit(1)
expected = set((i, "a", "a-row-%d" % i) for i in a_ids)
expected |= set((10000 + i, "b", "b-updated") for i in range(49))
sys.exit(0 if (sw == expected and t == [(1, "ONE"), (2, "two"), (4, "four")]) else 1)
PYEOF

  cat > "$WORK/c5_verify.py" <<'PYEOF'
# second_writer, final verification: A and B are done, nothing holds the
# catalog. A FRESH DuckDB process (this container) attaches the local
# catalog and lake.sw must hold exactly A's committed inserts plus B's net
# rows; python sqlite3 must open the catalog and PRAGMA integrity_check
# must return ok.
import json
import sqlite3
import sys

sys.path.insert(0, "/work")
from common import CATALOG, attach, connect, fail, ok, short

name = "second_writer"
with open("/work/c5-a.json") as f:
    a = json.load(f)

expected = set((i, "a", "a-row-%d" % i) for i in a["committed_ids"])
expected |= set((10000 + i, "b", "b-updated") for i in range(49))

try:
    con = connect()
    attach(con)
    sw = set(map(tuple, con.execute("SELECT id, who, name FROM lake.sw").fetchall()))
    t = con.execute("SELECT id, name FROM lake.t ORDER BY id").fetchall()
    con.execute("DETACH lake")
    con.close()
except Exception as e:
    fail(name, "fresh attach/read of the catalog failed: %s" % short(e))
missing = expected - sw
extra = sw - expected
if missing or extra:
    fail(name, "rows off: %d missing (%r...) %d extra (%r...)"
         % (len(missing), sorted(missing)[:3], len(extra), sorted(extra)[:3]))
if t != [(1, "ONE"), (2, "two"), (4, "four")]:
    fail(name, "lake.t was changed by the two writers: %r" % (t,))
try:
    sc = sqlite3.connect(CATALOG)
    checks = [row[0] for row in sc.execute("PRAGMA integrity_check;").fetchall()]
    sc.close()
except Exception as e:
    fail(name, "python sqlite3 could not open/integrity-check the catalog: %s" % short(e))
if checks != ["ok"]:
    fail(name, "PRAGMA integrity_check returned %r" % (checks,))
print("info %s: fresh attach ok; PRAGMA integrity_check ok; rows exact: all of A + 49 from B (50 inserted, 1 deleted, update applied); lake.t untouched"
      % name)
ok(name)
PYEOF

  cat > "$WORK/versions.py" <<'PYEOF'
# Prints the duckdb and ducklake versions actually loaded (no S3 access).
import re

import duckdb

con = duckdb.connect()
db = con.execute("SELECT version();").fetchone()[0]
lake = "unknown"
try:
    con.execute("INSTALL ducklake; LOAD ducklake;")
except Exception:
    pass
try:
    lake = con.execute("SELECT ducklake_version();").fetchone()[0]
except Exception:
    pass
if lake == "unknown":
    try:
        rows = con.execute("SELECT extension_version FROM duckdb_extensions()"
                           " WHERE extension_name = 'ducklake'").fetchall()
        if rows:
            lake = rows[0][0]
    except Exception:
        pass
warn = ""
m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(lake))
if m and tuple(int(g) for g in m.groups()) < (1, 0, 0):
    warn = " (WARNING: below the DuckLake 1.0 this spike pins)"
print("info versions: duckdb %s, ducklake %s%s" % (db, lake, warn))
PYEOF
}

# ------------------------------------------------------------------ checks --

run_check() { # <name> <comma-separated deps or ""> <function>
  local name="$1" deps="$2" fn="$3" d
  if [ -n "$deps" ]; then
    for d in ${deps//,/ }; do
      if [ "${CHECK_OK[$d]:-}" != "1" ]; then
        echo "SKIP $name: depends on $d, which did not pass"
        SKIPPED=$((SKIPPED + 1))
        return 0
      fi
    done
  fi
  if "$fn"; then
    CHECK_OK["$name"]=1
  else
    FAILURES=$((FAILURES + 1))
  fi
}

check_ducklake_rw() {
  duck_run "$ENV_DIR/ka.env" /work/c1_write.py || return 1
  local parq
  parq="$(find "$WORK" -maxdepth 1 -name '*.parquet' | wc -l)"
  info "ducklake_rw: parquet files on the local disk: $parq (expected 0 — data lives in S3)"
  duck_run "$ENV_DIR/ka.env" /work/c1_read.py || return 1
}

check_litestream_control() {
  local name="litestream_control" t0 now i
  # The control for litestream_roundtrip: the SAME single-container
  # production shape, but the database is a plain SQLite file written by
  # python's sqlite3 (c_control_hold.py: WAL mode, a table, one row before
  # litestream starts, a second row after, connection held open). If this
  # passes while litestream_roundtrip fails, litestream-on-garage works and
  # the problem is the SQLite file DuckDB's bundled sqlite writes.
  rm -f "$WORK/control.sqlite" "$WORK/control.sqlite-wal" "$WORK/control.sqlite-shm" \
        "$WORK/stop-control" "$WORK/control-insert-done"
  rm -rf "$WORK/control-probe"
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  podman run -d --name "$APP_CTR" --network host --label "$LABEL=1" \
    --env-file "$ENV_DIR/ka.env" \
    -v "$WORK:/work:Z" \
    "$DUCKDB_IMAGE" /work/c_control_hold.py >/dev/null \
    || { echo "FAIL $name: could not start the app container (python sqlite3 + litestream)"; return 1; }
  info "$name: one container: plain sqlite (python sqlite3, WAL mode) + litestream; second row inserted after litestream started"
  for i in $(seq 1 60); do
    if [ -f "$WORK/control-insert-done" ]; then break; fi
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" != "true" ]; then
      echo "FAIL $name: app container exited before the second insert: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    sleep 0.5
  done
  if [ ! -f "$WORK/control-insert-done" ]; then
    echo "FAIL $name: the second insert never completed within 30s: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
    podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
    return 1
  fi
  t0=$(date +%s)
  # Poll (1s): exec INSIDE the app container — a bare restore of the replica
  # into /work/control-probe + a sqlite3 read — until BOTH rows show up.
  while :; do
    now=$(date +%s)
    if [ $((now - t0)) -ge 90 ]; then
      echo "FAIL $name: change not visible in a restored copy within $((now - t0))s; container logs: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
      touch "$WORK/stop-control" 2>/dev/null || true
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    rm -rf "$WORK/control-probe"
    if podman exec "$APP_CTR" python3 /work/c_control_probe.py >/dev/null 2>&1; then
      CONTROL_SECS=$(( $(date +%s) - t0 ))
      echo "PASS $name: plain-sqlite change visible in a litestream restore after ${CONTROL_SECS}s (litestream + garage replication works without DuckDB)"
      break
    fi
    sleep 1
  done
  touch "$WORK/stop-control"
  for i in $(seq 1 30); do
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" = "false" ]; then break; fi
    sleep 1
  done
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  rm -f "$WORK/control.sqlite" "$WORK/control.sqlite-wal" "$WORK/control.sqlite-shm"
  rm -rf "$WORK/control-probe"
  return 0
}

# List the litestream replica objects (keys + sizes) under s3://A/catalog/,
# exec'd INSIDE the app container (it carries the AWS env); label is the
# elapsed time since the insert, e.g. 10s.
list_s3_catalog_objects() { # <label>
  local out
  if out="$(podman exec "$APP_CTR" python3 /work/c2_s3list.py "$1" 2>&1)"; then
    printf '%s\n' "$out"
  else
    info "litestream_roundtrip: s3://$BUCKET_A/catalog/ listing $1 after the insert skipped (exec into the app container failed)"
  fi
}

check_litestream_roundtrip() {
  local name="litestream_roundtrip" t0 now i listed10=0 listed60=0
  [ -f "$WORK/catalog.sqlite" ] || { echo "FAIL $name: $WORK/catalog.sqlite missing"; return 1; }
  # The production shape: ONE container runs the app (DuckDB) and litestream,
  # sharing /work/catalog.sqlite on the same filesystem. c2_hold.py, the
  # container's only process: (1) switches the catalog to WAL mode (python
  # sqlite3 PRAGMA journal_mode=WAL — DuckDB's clean close may have left it
  # in rollback-journal mode; the mode is persistent in the file header),
  # (2) starts litestream replicate, (3) keeps a long-lived DuckDB connection
  # holding the database open while litestream tails its WAL, and (4) stops
  # cleanly when the host drops the stop-writer sentinel.
  rm -f "$WORK/stop-writer" "$WORK/insert-done" "$WORK/c2-info.txt"
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  podman run -d --name "$APP_CTR" --network host --label "$LABEL=1" \
    --env-file "$ENV_DIR/ka.env" \
    -v "$WORK:/work:Z" -v "$SPIKE_DIR/ddb-ext:/root/.duckdb:Z" \
    "$DUCKDB_IMAGE" /work/c2_hold.py >/dev/null \
    || { echo "FAIL $name: could not start the app container (duckdb + litestream)"; return 1; }
  info "$name: one container: WAL mode set before litestream starts, then litestream tails the catalog while a long-lived DuckDB process holds it open"
  # Wait until the container has committed its insert (marker file), then
  # time the replication from that moment.
  for i in $(seq 1 60); do
    if [ -f "$WORK/insert-done" ]; then break; fi
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" != "true" ]; then
      echo "FAIL $name: app container exited before the insert: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    sleep 0.5
  done
  if [ ! -f "$WORK/insert-done" ]; then
    echo "FAIL $name: the insert never completed within 30s: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
    podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
    return 1
  fi
  # The writer drops its diagnostics (journal_mode as seen by python sqlite3,
  # catalog/-wal/-shm sizes before and after the insert) in /work/c2-info.txt
  # before the insert-done marker appears: print them now.
  cat "$WORK/c2-info.txt" 2>/dev/null || true
  t0=$(date +%s)
  # Poll (1s): exec INSIDE the app container — a bare restore of the replica
  # into /work/probe + a fresh attach — until the newest row (id=4) shows up.
  # Along the way, list the replica objects 10s and 60s after the insert.
  while :; do
    now=$(date +%s)
    if [ "$listed10" = 0 ] && [ $((now - t0)) -ge 10 ]; then
      list_s3_catalog_objects 10s
      listed10=1
    fi
    if [ "$listed60" = 0 ] && [ $((now - t0)) -ge 60 ]; then
      list_s3_catalog_objects 60s
      listed60=1
    fi
    if [ $((now - t0)) -ge 90 ]; then
      echo "FAIL $name: change not visible in a restored copy within $((now - t0))s; container logs: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
      touch "$WORK/stop-writer" 2>/dev/null || true
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    rm -rf "$WORK/probe"; mkdir -p "$WORK/probe"
    if podman exec "$APP_CTR" python3 /work/c2_probe.py >/dev/null 2>&1; then
      REPL_SECS=$(( $(date +%s) - t0 ))
      info "$name: replicated change visible after ${REPL_SECS}s (1s poll; restore + attach inside the app container)"
      break
    fi
    sleep 1
  done
  # The 10s/60s replica listings must still land at their times even when the
  # change became visible early — the writer keeps holding until then.
  if [ "$listed10" = 0 ]; then
    while [ $(( $(date +%s) - t0 )) -lt 10 ]; do sleep 1; done
    list_s3_catalog_objects 10s
  fi
  if [ "$listed60" = 0 ]; then
    while [ $(( $(date +%s) - t0 )) -lt 60 ]; do sleep 1; done
    list_s3_catalog_objects 60s
  fi
  # Replication proven: stop the writer (clean close: litestream terminated,
  # DuckDB detached), lose the local catalog, restore bare into an empty dir.
  touch "$WORK/stop-writer"
  for i in $(seq 1 30); do
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" = "false" ]; then break; fi
    sleep 1
  done
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  rm -f "$WORK/catalog.sqlite" "$WORK/catalog.sqlite-wal" "$WORK/catalog.sqlite-shm"
  info "$name: local catalog deleted; restoring from s3://$BUCKET_A/catalog/ into an empty dir"
  rm -rf "$WORK/restored"; mkdir -p "$WORK/restored"
  if ! litestream_run restore -config /work/litestream-final.yml /work/restored/catalog.sqlite; then
    echo "FAIL $name: litestream restore into the empty dir failed"
    return 1
  fi
  duck_run "$ENV_DIR/ka.env" /work/c2_final.py || return 1
  # Keep a usable catalog at the canonical path for check 3.
  cp "$WORK/restored/catalog.sqlite" "$WORK/catalog.sqlite"
  return 0
}

# second_writer: the production concurrency shape — the app keeps the lake
# attached (WAL-mode catalog, litestream replicating it, all in ONE
# container) while an agent's query runs as a SECOND DuckDB process in the
# SAME container (podman exec) on the same catalog file. A (c5_app.py, the
# container's long-lived process) inserts one row into lake.sw every 200ms
# for ~20s; while A runs, B (c5_agent.py, exec'd) does a SELECT count, an
# INSERT of 50 rows, an UPDATE and a DELETE, each timed, on defaults first
# and retried on lock/busy/conflict errors. PASS needs both sides to
# succeed (possibly after retries), no rows lost from either side, a fresh
# attach + PRAGMA integrity_check ok, and a litestream restore showing the
# final state.
check_second_writer() {
  local name="second_writer" i out b_rc=0 t0 now
  [ -f "$WORK/catalog.sqlite" ] || { echo "FAIL $name: $WORK/catalog.sqlite missing"; return 1; }
  rm -f "$WORK/stop-sw-a" "$WORK/sw-a-ready" "$WORK/c5-a-info.txt" "$WORK/c5-a.json" \
        "$WORK/c5-a-reason.txt" "$WORK/c5-b.json" "$WORK/c5-b-reason.txt"
  rm -rf "$WORK/sw-probe"
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  podman run -d --name "$APP_CTR" --network host --label "$LABEL=1" \
    --env-file "$ENV_DIR/ka.env" \
    -v "$WORK:/work:Z" -v "$SPIKE_DIR/ddb-ext:/root/.duckdb:Z" \
    "$DUCKDB_IMAGE" /work/c5_app.py >/dev/null \
    || { echo "FAIL $name: could not start the app container (duckdb + litestream)"; return 1; }
  info "$name: one container, two writers: A (the app, this container's duckdb) inserts one row into lake.sw every 200ms for ~20s while litestream replicates the catalog"
  # Wait until A is mid-loop (its ready marker: table created, loop started).
  for i in $(seq 1 60); do
    if [ -f "$WORK/sw-a-ready" ]; then break; fi
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" != "true" ]; then
      echo "FAIL $name: A exited before its insert loop started: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ') $(cat "$WORK/c5-a-reason.txt" 2>/dev/null || true)"
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    sleep 0.5
  done
  if [ ! -f "$WORK/sw-a-ready" ]; then
    echo "FAIL $name: A's ready marker never appeared within 30s: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
    podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
    return 1
  fi
  sleep 1  # let a few of A's inserts land before B attaches
  # Side B: a SECOND duckdb process in the SAME container, same catalog.
  info "$name: starting side B — podman exec, a second duckdb process in the same container on the same catalog file"
  if out="$(podman exec "$APP_CTR" python3 /work/c5_agent.py 2>&1)"; then
    printf '%s\n' "$out"
  else
    b_rc=$?
    printf '%s\n' "$out"
  fi
  SW_RETRIES_LINE="$(printf '%s\n' "$out" | grep '^info second_writer: retries needed:' | tail -1 | sed 's/^info second_writer: //' || true)"
  # A's loop runs ~20s from its ready marker; wait for its result json
  # (whose presence means A's info lines are already flushed to the file).
  for i in $(seq 1 90); do
    if [ -f "$WORK/c5-a.json" ]; then break; fi
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" != "true" ]; then
      echo "FAIL $name: A exited before its loop finished: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ') $(cat "$WORK/c5-a-reason.txt" 2>/dev/null || true)"
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    sleep 0.5
  done
  if [ ! -f "$WORK/c5-a.json" ]; then
    echo "FAIL $name: A's insert loop never finished within 45s: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
    podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
    return 1
  fi
  # A's own report: errors seen, retries, its final view of the table.
  cat "$WORK/c5-a-info.txt" 2>/dev/null || true
  if [ "$b_rc" != 0 ] || ! grep -q '"ok": true' "$WORK/c5-a.json" 2>/dev/null; then
    # A side did not succeed even after retries: stop A cleanly, then FAIL.
    touch "$WORK/stop-sw-a" 2>/dev/null || true
    for i in $(seq 1 30); do
      if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" = "false" ]; then break; fi
      sleep 1
    done
    podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
    echo "FAIL $name: a side did not succeed even after retries — A: $(cat "$WORK/c5-a-reason.txt" 2>/dev/null || echo 'see side A info lines'); B: $(cat "$WORK/c5-b-reason.txt" 2>/dev/null || echo "side B exited $b_rc")"
    return 1
  fi
  # Both sides succeeded: poll (1s) a bare restore of the replica, exec'd
  # INSIDE the app container, until the FINAL state is visible (A still
  # holds the catalog open, litestream tails it).
  t0=$(date +%s)
  while :; do
    now=$(date +%s)
    if [ $((now - t0)) -ge 90 ]; then
      echo "FAIL $name: final state not visible in a restored copy within $((now - t0))s; container logs: $(podman logs --tail 10 "$APP_CTR" 2>&1 | tr '\n' ' ')"
      touch "$WORK/stop-sw-a" 2>/dev/null || true
      podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
      return 1
    fi
    rm -rf "$WORK/sw-probe"
    if podman exec "$APP_CTR" python3 /work/c5_probe.py >/dev/null 2>&1; then
      SW_REPL_SECS=$(( $(date +%s) - t0 ))
      info "$name: a litestream restore showed the final state after ${SW_REPL_SECS}s (while A still held the catalog open)"
      break
    fi
    sleep 1
  done
  # Stop A cleanly (litestream terminated, duckdb closed), then verify:
  # fresh attach + exact rows + PRAGMA integrity_check (c5_verify.py prints
  # the PASS/FAIL).
  touch "$WORK/stop-sw-a"
  for i in $(seq 1 30); do
    if [ "$(podman inspect "$APP_CTR" --format '{{.State.Running}}' 2>/dev/null)" = "false" ]; then break; fi
    sleep 1
  done
  podman rm -f "$APP_CTR" >/dev/null 2>&1 || true
  duck_run "$ENV_DIR/ka.env" /work/c5_verify.py || return 1
  return 0
}

check_readonly_key() {
  if [ ! -f "$WORK/catalog.sqlite" ]; then
    echo "FAIL readonly_key: $WORK/catalog.sqlite missing — an earlier check removed it"
    return 1
  fi
  # Info only (runs with the RW key): whether DuckLake inlines small inserts
  # into the catalog by default, and the default limits — design-relevant,
  # since inlined rows live only in the catalog.
  INLINE_LINE="$(duck_run "$ENV_DIR/ka.env" /work/c3_inline.py 2>&1 | grep '^info inlining:' | tail -1 || true)"
  if [ -n "$INLINE_LINE" ]; then
    printf '%s\n' "$INLINE_LINE"
  fi
  duck_run "$ENV_DIR/kr.env" /work/c3_readonly.py || return 1
}

garage_set_quota() { # <size-with-suffix> <size-in-bytes>; sets QUOTA_CMD
  if garage bucket set-quotas "$BUCKET_A" --max-size "$1" >/dev/null 2>&1; then
    QUOTA_CMD="garage bucket set-quotas $BUCKET_A --max-size $1"
    return 0
  fi
  if garage bucket set-quotas "$BUCKET_A" --max-size "$2" >/dev/null 2>&1; then
    QUOTA_CMD="garage bucket set-quotas $BUCKET_A --max-size $2"
    info "quota_live: size suffix rejected, plain bytes accepted: $QUOTA_CMD"
    return 0
  fi
  return 1
}

check_quota_live() {
  local name="quota_live" out
  echo "info $name: command: garage bucket set-quotas $BUCKET_A --max-size 3MB"
  if ! garage_set_quota 3MB 3145728; then
    echo "FAIL $name: set-quotas rejected both '3MB' and plain bytes (check the v2 CLI syntax)"
    return 1
  fi
  if ! out="$(duck_run "$ENV_DIR/ka.env" /work/c4_fill.py 2>&1)"; then
    printf '%s\n' "$out"
    return 1
  fi
  printf '%s\n' "$out"
  QUOTA_ERR="$(printf '%s\n' "$out" | grep -o 'client sees: .*' | tail -1 | sed 's/^client sees: //')"
  # Raise the quota live — nothing is restarted here or in garage.
  echo "info $name: command: garage bucket set-quotas $BUCKET_A --max-size 100MB"
  if ! garage_set_quota 100MB 104857600; then
    echo "FAIL $name: raising the quota failed"
    return 1
  fi
  duck_run "$ENV_DIR/ka.env" /work/c4_after.py || return 1
  echo "PASS $name"
}

# ----------------------------------------------------------------- versions --

print_versions() {
  local gver lver vout
  gver="$(podman exec "$GARAGE_CTR" /garage --version 2>/dev/null | head -1 || true)"
  [ -n "$gver" ] || gver="$(garage status 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  [ -n "$gver" ] || gver="unknown (pinned $GARAGE_IMAGE)"
  vout="$(duck_run "" /work/versions.py 2>&1)" || true
  [ -n "$vout" ] || vout="info versions: duckdb unknown, ducklake unknown"
  echo "$vout"
  lver="$(podman run --rm "$LITESTREAM_IMAGE" version 2>/dev/null | head -1 || true)"
  [ -n "$lver" ] || lver="unknown (pinned $LITESTREAM_IMAGE)"
  VERSION_LINE="garage ${gver}; ${vout#info versions: }; litestream ${lver}"
  info "versions: $VERSION_LINE"
}

# ------------------------------------------------------------------ summary --

print_summary() {
  echo ""
  echo "Summary:"
  echo "- ducklake_rw: DuckLake kept all Parquet data in s3://$BUCKET_A/lake/ (only the SQLite catalog exists on disk); a fresh container read identical rows from the catalog alone — a per-app DB needs only the catalog file and S3 creds at start."
  echo "- litestream_control: a plain SQLite file (python sqlite3, WAL mode, one row before litestream started, a second row after, connection held open) replicated to s3://$BUCKET_A/control/, and both rows came back from a bare restore after ${CONTROL_SECS:-<n/a>}s — litestream-on-garage replicates a plain SQLite file on its own; a litestream_roundtrip failure would point at the SQLite file DuckDB's bundled sqlite writes."
  echo "- litestream_roundtrip: ONE container ran DuckDB and litestream sharing the catalog — switched to WAL mode before litestream started and held open by a long-lived DuckDB process — and it replicated to s3://$BUCKET_A/catalog/, the change was visible in a bare restore after ${REPL_SECS:-<n/a>}s; after the local catalog was deleted, a bare restore + a fresh attach read the latest rows — restart recovery needs no other local state."
  echo "- second_writer: a SECOND DuckDB process (podman exec) in the SAME container as the long-lived app writer hit the WAL-mode catalog with select/insert/update/delete while the app inserted every 200ms — ${SW_RETRIES_LINE:-retries needed: <n/a>}; no rows lost from either side, integrity_check ok via python sqlite3, and a litestream restore showed the final state after ${SW_REPL_SECS:-<n/a>}s — an agent can query beside the attached app process."
  echo "- readonly_key: a Garage read-only key (bucket allow --read) read the lake, while its INSERT (forced to S3 — DuckLake inlines small inserts into the catalog, so inlining was disabled on attach and the insert made too big to inline), a raw S3 PUT and any access to $BUCKET_B all failed — per-app least privilege holds at the S3 layer."
  echo "- Data inlining: ${INLINE_LINE:-<n/a>}"
  echo "- quota_live: ${QUOTA_CMD:-<set-quotas>} refused S3 writes live (client saw: ${QUOTA_ERR:-<n/a>}); raising it unblocked writes with nothing restarted — per-app storage caps work under a running app."
  echo "- Versions: $VERSION_LINE"
  echo "- Assumptions the run had to confirm: garage v2 CLI surface (key-new output labels, bucket allow, set-quotas size suffix), DuckLake 1.0 on $DUCKDB_PIN accepting the inlining-disable attach option (the bulk insert forces S3 either way), the sqlite catalog running in WAL mode while a DuckDB process holds it open (what makes Litestream tailing possible), litestream s3-force-path-style (Garage serves no vhost-style DNS here)."
}

# --------------------------------------------------------------------- main --

main() {
  prereqs
  prepare_spike_dir
  write_garage_toml
  start_garage
  setup_storage
  pull_litestream
  build_duckdb_image
  write_python_checks
  write_configs
  print_versions
  info "running the six checks"
  run_check "ducklake_rw" "" check_ducklake_rw
  run_check "litestream_control" "" check_litestream_control
  run_check "litestream_roundtrip" "ducklake_rw" check_litestream_roundtrip
  run_check "second_writer" "litestream_roundtrip" check_second_writer
  run_check "readonly_key" "ducklake_rw" check_readonly_key
  run_check "quota_live" "" check_quota_live
  print_summary
  if [ "$FAILURES" -gt 0 ] || [ "$SKIPPED" -gt 0 ]; then
    echo "spike: $FAILURES check(s) failed, $SKIPPED skipped" >&2
    exit 1
  fi
  info "spike: all six checks passed"
}

main
