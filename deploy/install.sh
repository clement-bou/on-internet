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

systemctl restart on-internet
echo "OK — on-internet restarted (sandbox active), nginx reloaded."
