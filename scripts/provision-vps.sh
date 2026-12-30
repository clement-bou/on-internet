#!/usr/bin/env bash
# Provisions the VPS for on-internet — run as root on the server.
# Usage: ./provision-vps.sh "<public SSH key of the machine hosting the API>"

set -euo pipefail

DEPLOY_PUBKEY="${1:?usage: provision-vps.sh \"<public SSH key>\"}"
WEBROOT="/var/www/on-internet"
DEPLOY_USER="deploy"

echo "==> Installing nginx"
apt-get update -qq
apt-get install -y -qq nginx

echo "==> User $DEPLOY_USER"
useradd -m -s /bin/bash "$DEPLOY_USER" || true
mkdir -p "/home/$DEPLOY_USER/.ssh"
echo "$DEPLOY_PUBKEY" > "/home/$DEPLOY_USER/.ssh/authorized_keys"
chmod 700 "/home/$DEPLOY_USER/.ssh"
chmod 600 "/home/$DEPLOY_USER/.ssh/authorized_keys"
chown -R "$DEPLOY_USER:$DEPLOY_USER" "/home/$DEPLOY_USER/.ssh"

echo "==> Webroot $WEBROOT"
mkdir -p "$WEBROOT"
chown "$DEPLOY_USER:$DEPLOY_USER" "$WEBROOT"

echo "==> Nginx configuration (path-based: http://<host>/<site>/)"
cat > /etc/nginx/sites-available/on-internet <<'NGINX'
server {
    listen 80;
    server_name _;

    # One site per directory: /var/www/on-internet/<name>/
    location / {
        root /var/www/on-internet;
        index index.html;
        try_files $uri $uri/ /$uri/index.html =404;
    }
}
NGINX
ln -sf /etc/nginx/sites-available/on-internet /etc/nginx/sites-enabled/on-internet
rm -f /etc/nginx/sites-enabled/default
nginx -t

echo "==> Starting nginx"
systemctl enable --now nginx
systemctl reload nginx

echo "OK — the VPS is ready."
echo "From the API machine: ssh $DEPLOY_USER@<ip> must work without a password."
