#!/bin/sh
# install.sh — déploie les assets durcis de on-internet sur le VPS.
#
#   sudo ./install.sh
#
# - lit (ou génère) auth_request_secret dans /opt/on-internet/config.yaml
# - installe les vhosts nginx avec le secret substitué (placeholder
#   __INTERNAL_AUTH_SECRET__ dans deploy/nginx/*.conf)
# - installe l'unit systemd durcie + logrotate
# - recharge nginx et redémarre on-internet
set -eu

CONFIG=/opt/on-internet/config.yaml
SITES_AVAILABLE=/etc/nginx/sites-available
SITES_ENABLED=/etc/nginx/sites-enabled
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

[ "$(id -u)" = "0" ] || { echo "à exécuter en root (sudo)" >&2; exit 1; }
[ -f "$CONFIG" ] || { echo "config introuvable: $CONFIG" >&2; exit 1; }

# --- 1. Secret partagé app <-> nginx (endpoint interne /auth/site-access) ---
SECRET=$(grep -E '^auth_request_secret: ' "$CONFIG" | head -1 | sed 's/^auth_request_secret: *//' | tr -d '"'"'"' \r')
if [ -z "$SECRET" ]; then
    SECRET=$(openssl rand -hex 32)
    printf '\nauth_request_secret: %s\n' "$SECRET" >> "$CONFIG"
    chmod 0600 "$CONFIG"
    echo "secret généré et ajouté à $CONFIG (auth_request_secret)"
else
    echo "secret existant réutilisé"
fi

# --- 2. Vhosts nginx (substitution du placeholder, secret = hex donc sûr pour sed) ---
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

# --- 4. Logrotate : logs de sites en 0640 (LOW-10) ---
install -m 0644 "$SRC_DIR/logrotate-on-internet" /etc/logrotate.d/on-internet

systemctl restart on-internet
echo "OK — on-internet redémarré (sandbox actif), nginx rechargé."
