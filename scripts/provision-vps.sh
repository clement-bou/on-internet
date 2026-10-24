#!/usr/bin/env bash
# Provision du VPS pour on-internet — à lancer en root sur le serveur.
# Usage: ./provision-vps.sh "<clé publique SSH de la machine qui héberge l'API>"

set -euo pipefail

DEPLOY_PUBKEY="${1:?usage: provision-vps.sh \"<clé publique SSH>\"}"
WEBROOT="/var/www/on-internet"
DEPLOY_USER="deploy"

echo "==> Installation de nginx"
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

echo "==> Configuration nginx (path-based : http://<host>/<site>/)"
cat > /etc/nginx/sites-available/on-internet <<'NGINX'
server {
    listen 80;
    server_name _;

    # Un site par répertoire : /var/www/on-internet/<name>/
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

echo "==> Démarrage"
systemctl enable --now nginx
systemctl reload nginx

echo "OK — le VPS est prêt."
echo "Depuis la machine API : ssh $DEPLOY_USER@<ip> doit marcher sans mot de passe."
