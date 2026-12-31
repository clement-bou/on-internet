#!/bin/sh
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
