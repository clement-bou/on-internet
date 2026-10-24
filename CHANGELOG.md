# Changelog

Tous les changements notables de deployman sont documentés ici.
Format basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versionnement [SemVer](https://semver.org/).

## [0.1.0] — 2026-10-24

Première version fonctionnelle de bout en bout : un agent MCP soumet un HTML, la plateforme le déploie et renvoie une URL live.

### Ajouté
- API REST `/sites` : création, liste, statut, mise à jour et suppression de sites statiques
  - Kubernetes : ConfigMap + Deployment nginx + Service par site
  - VPS/VM/bare-metal : déploiement par SSH (webroot nginx)
- Environnements multiples dans `config.yaml` (host-agnostic) : `kubernetes` et `vps`, avec `kubeconfig`/`context` par environnement (multi-cluster) et `subdomain_base` pour les URLs (`https://<site>.<domaine>`)
- Serveur MCP Streamable HTTP (`POST /mcp`, stateless, JSON-RPC 2.0) : tools `create_site`, `list_sites`, `get_site_status`, `delete_site`
- CLI IaC : `deployman apply -f manifest.yaml` avec `--dry-run` (plan) et `--prune` (suppression des sites orphelins)
- Authentification par tokens Bearer (hashs SHA-256 dans `config.yaml`), rôles `admin`/`user`
- UI admin embarquée (mobile-first) servie sur `GET /`
- Démarrage sans environnement kubernetes (instance VPS-only)

### Sécurité
- Durcissement de l'instance publique : ufw, sshd, fail2ban, rate limiting nginx (429), HSTS
- `config.yaml` (hashs de tokens) exclu du repo et de tout l'historique
- LICENSE (MIT) et SECURITY.md
