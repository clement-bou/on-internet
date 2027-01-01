#!/bin/sh
# install.sh — deploys the hardened on-internet assets on the VPS.
#
#   sudo ./install.sh
#
# - reads (or generates) auth_request_secret in /opt/on-internet/config.yaml
# - installs the nginx vhosts with the secret substituted (placeholder
#   __INTERNAL_AUTH_SECRET__ in deploy/nginx/*.conf)
# - installs the hardened systemd unit + logrotate
# - reloads nginx and restarts on-internet
set -eu

CONFIG=/opt/on-internet/config.yaml
SITES_AVAILABLE=/etc/nginx/sites-available
SITES_ENABLED=/etc/nginx/sites-enabled
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

[ "$(id -u)" = "0" ] || { echo "must run as root (sudo)" >&2; exit 1; }
[ -f "$CONFIG" ] || { echo "config not found: $CONFIG" >&2; exit 1; }

# --- 1. Secret shared between app and nginx (internal endpoint /auth/site-access) ---
SECRET=$(grep -E '^auth_request_secret: ' "$CONFIG" | head -1 | sed 's/^auth_request_secret: *//' | tr -d '"'"'"' \r')
if [ -z "$SECRET" ]; then
    SECRET=$(openssl rand -hex 32)
    printf '\nauth_request_secret: %s\n' "$SECRET" >> "$CONFIG"
    chmod 0600 "$CONFIG"
    echo "secret generated and added to $CONFIG (auth_request_secret)"
else
    echo "existing secret reused"
fi

# --- 1b. E7-S1a (#152): previews root + per-env isolation store (convenience) ---
# The SERVER creates <previews_root> and the env subdir itself at boot
# (0750, idempotent), so this step is only a convenience for the
# prod-upgrade path. The isolation file is created 0600 ONLY WHEN ABSENT
# — an existing isolation store is NEVER truncated (it is the boot-load
# mirror of the in-process snapshot; empty/unparsable loads as all flags
# false and boot does not abort).
VPS_USER=$(sed -n 's/^    user: *//p' "$CONFIG" | head -1 | tr -d "\"' \r")
[ -n "$VPS_USER" ] || VPS_USER=deploy
APPS_ROOT=$(sed -n 's/^    apps_root: *//p' "$CONFIG" | head -1 | tr -d "\"' \r")
[ -n "$APPS_ROOT" ] || APPS_ROOT=/var/lib/on-internet/apps
WEBROOT=$(sed -n 's/^    webroot: *//p' "$CONFIG" | head -1 | tr -d "\"' \r")
[ -n "$WEBROOT" ] || WEBROOT=/var/www/on-internet
PREVIEWS_ROOT="$APPS_ROOT/../previews"
install -d -o "$VPS_USER" -g "$VPS_USER" -m 0750 "$PREVIEWS_ROOT"
# env salt: FNV-1a 32 over the trimmed webroot, %08x — the exact salt of
# src/store.rs env_salt_u32 (same loop as scripts/dev-stack.sh webroot_salt).
_s="${WEBROOT%/}"; _h=2166136261
for _b in $(printf '%s' "$_s" | od -An -tu1); do
  _h=$(( ((_h ^ _b) * 16777619) & 0xFFFFFFFF ))
done
SALT=$(printf '%08x' "$_h")
install -d -o "$VPS_USER" -g "$VPS_USER" -m 0750 "$PREVIEWS_ROOT/$SALT"
ISO="$PREVIEWS_ROOT/$SALT/isolation.json"
if [ ! -e "$ISO" ]; then
  install -o "$VPS_USER" -g "$VPS_USER" -m 0600 /dev/null "$ISO"
  echo "created $ISO (0600) — an existing isolation file is never truncated"
else
  echo "existing isolation store kept: $ISO"
fi

# --- 2. Nginx vhosts (placeholder substitution, the secret is hex so sed-safe) ---
for v in apex api subdomains; do
    sed "s|__INTERNAL_AUTH_SECRET__|$SECRET|g" "$SRC_DIR/nginx/on-internet-$v.conf" > "$SITES_AVAILABLE/on-internet-$v"
    chmod 0644 "$SITES_AVAILABLE/on-internet-$v"
    ln -sf "$SITES_AVAILABLE/on-internet-$v" "$SITES_ENABLED/on-internet-$v"
done
mkdir -p /var/log/nginx/sites
chmod 0750 /var/log/nginx/sites
nginx -t
systemctl reload nginx

# --- 3. Unit systemd durcie ---
install -m 0644 "$SRC_DIR/on-internet.service" /etc/systemd/system/on-internet.service
systemctl daemon-reload

# --- 4. Logrotate: site logs at 0640 (LOW-10) ---
install -m 0644 "$SRC_DIR/logrotate-on-internet" /etc/logrotate.d/on-internet

# --- 5. Lake runtime (E5 #19, ac217): digest-pinned binaries + wrapper ---
# Installs the EXACT versions src/lake_runtime.rs pins; the server re-checks
# the sha256 of litestream/duckdb/sqlite3 at EVERY lake deploy and refuses
# the deploy on a mismatch (T10). The three SHA256 values below are
# placeholders on purpose: the coordinator sets them to the real digests,
# IDENTICAL to the constants in src/lake_runtime.rs, before running this
# script — the check below fails closed while they are placeholders.

LAKE_RUNTIME_DIR=$(sed -n 's/^  lake_runtime_dir: *//p' "$CONFIG" | head -1 | tr -d "\"' \r")
[ -n "$LAKE_RUNTIME_DIR" ] || LAKE_RUNTIME_DIR=/opt/on-internet/lake-runtime

# Two pins per tool: the downloaded archive (checked before unpacking) and
# the installed binary (the server checks these at every lake deploy; keep
# them equal to src/lake_runtime.rs).
LITESTREAM_URL=https://github.com/benbjohnson/litestream/releases/download/v0.5.21/litestream-0.5.21-linux-x86_64.tar.gz
LITESTREAM_ARCHIVE_SHA256=c6bf22d41d4d33a1b7bdcab72babba74f412d20b3404ac4079dd32902c914cb6
LITESTREAM_SHA256=acd166111abbe570617208bf6e5e5a18d41d804e4b29ad0608e8cf0c84430a58
DUCKDB_URL=https://github.com/duckdb/duckdb/releases/download/v1.5.0/duckdb_cli-linux-amd64.zip
DUCKDB_ARCHIVE_SHA256=179a481edf048dd1fef0f097d66933b4b5f5a5737d4034c645e415ec722c0292
DUCKDB_SHA256=d4aedabf9277fc1be1d7502a2210d3a9582d9e703352aead50eb307162e4295d
SQLITE_URL=https://www.sqlite.org/2026/sqlite-tools-linux-x64-3550000.zip
SQLITE_ARCHIVE_SHA256=77e83378033c617c880d5ee6973a4900118193d2ab5003992b7094e82f48aa59
SQLITE3_SHA256=1c5616a73c25a0f934ac4c02c398bcf788992d98aa194505fba1ef02c9826eec

for tool in curl unzip sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required (lake runtime install)" >&2; exit 1; }
done

# catatonit (inc2 r2, sec caveat): `podman run --init` — every lake app —
# needs an init process on the host to forward SIGTERM to the app (the
# wrapper execs it, and as PID 1 it ignores signals). podman looks for
# catatonit on PATH or in its helper dirs; fail HERE with the package to
# install instead of at the first lake deploy.
CATATONIT=
for c in "$(command -v catatonit 2>/dev/null || true)" \
         /usr/libexec/podman/catatonit \
         /usr/lib/podman/catatonit \
         /usr/local/libexec/podman/catatonit; do
    if [ -n "$c" ] && [ -x "$c" ]; then CATATONIT=$c; break; fi
done
[ -n "$CATATONIT" ] || {
    echo "catatonit is missing: podman --init (every lake app) needs it — install the package (Debian/Ubuntu: apt install catatonit; Fedora: dnf install catatonit) and re-run install.sh" >&2
    exit 1
}
echo "catatonit found: $CATATONIT"

lake_tmp=$(mktemp -d)
trap 'rm -rf "$lake_tmp"' EXIT

lake_fetch() { # <url> <dest>
    curl -fsSL -o "$2" "$1" || { echo "download failed: $1" >&2; exit 1; }
}
lake_verify() { # <file> <sha256>
    printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null \
        || { echo "sha256 mismatch for $1 (expected $2) — NOT installing it; update the pins in deploy/install.sh AND src/lake_runtime.rs together" >&2; exit 1; }
}

mkdir -p "$LAKE_RUNTIME_DIR"

# litestream v0.5.21 (linux amd64 tarball): the replication daemon.
lake_fetch "$LITESTREAM_URL" "$lake_tmp/litestream.tar.gz"
lake_verify "$lake_tmp/litestream.tar.gz" "$LITESTREAM_ARCHIVE_SHA256"
tar -xzf "$lake_tmp/litestream.tar.gz" -C "$lake_tmp"
install -o root -g root -m 0755 "$lake_tmp/litestream" "$LAKE_RUNTIME_DIR/litestream"

# duckdb v1.5.0 CLI (linux amd64 zip): first-init + the query path (ac242).
lake_fetch "$DUCKDB_URL" "$lake_tmp/duckdb.zip"
lake_verify "$lake_tmp/duckdb.zip" "$DUCKDB_ARCHIVE_SHA256"
unzip -oq "$lake_tmp/duckdb.zip" -d "$lake_tmp"
install -o root -g root -m 0755 "$lake_tmp/duckdb" "$LAKE_RUNTIME_DIR/duckdb"

# sqlite3 CLI: the WAL flip of the catalog (litestream only tails a WAL).
lake_fetch "$SQLITE_URL" "$lake_tmp/sqlite-tools.zip"
lake_verify "$lake_tmp/sqlite-tools.zip" "$SQLITE_ARCHIVE_SHA256"
unzip -oq "$lake_tmp/sqlite-tools.zip" -d "$lake_tmp"
install -o root -g root -m 0755 "$lake_tmp/sqlite3" "$LAKE_RUNTIME_DIR/sqlite3"

# The platform wrapper, from the repo (the server rewrites the deployed
# copy with the identical text on every lake deploy).
install -o root -g root -m 0755 "$SRC_DIR/lake/oi-lake-entrypoint.sh" "$LAKE_RUNTIME_DIR/oi-lake-entrypoint.sh"

# Extension cache (httpfs + ducklake) for the pinned duckdb: app containers
# have NO egress (ADR-0015), so the runtime dir must already carry them and
# the wrapper LOADs from this read-only mount instead of INSTALLing.
# This step needs egress ONCE, on the host, from extensions.duckdb.org.
"$LAKE_RUNTIME_DIR/duckdb" -c "SET extension_directory='$LAKE_RUNTIME_DIR/ext'; INSTALL httpfs; INSTALL ducklake; INSTALL sqlite;"
[ -d "$LAKE_RUNTIME_DIR/ext" ] || { echo "duckdb installed no extension cache into $LAKE_RUNTIME_DIR/ext" >&2; exit 1; }

# The installed binaries must match the pins the server checks.
lake_verify "$LAKE_RUNTIME_DIR/litestream" "$LITESTREAM_SHA256"
lake_verify "$LAKE_RUNTIME_DIR/duckdb" "$DUCKDB_SHA256"
lake_verify "$LAKE_RUNTIME_DIR/sqlite3" "$SQLITE3_SHA256"
cd "$LAKE_RUNTIME_DIR" && sha256sum litestream duckdb sqlite3
echo "OK — lake runtime installed in $LAKE_RUNTIME_DIR (pinned, root-owned 0755)."

systemctl restart on-internet
echo "OK — on-internet restarted (sandbox active), nginx reloaded."
