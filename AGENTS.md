# AGENTS.md — conventions pour les agents qui travaillent sur on-internet

## dépôts du projet

- `clement-bou/on-internet` (ce repo) : le cœur — API/MCP Rust, panel embarqué, providers de déploiement, ADR.
- `clement-bou/on-internet-doc` : la doc produit — `ROADMAP.md` (éditée à la main à chaque session) + notes datées (`YYYY-MM-DD-sujet.md`).
- `clement-bou/on-internet-sites` : versionning Git des pages déployées (miroir, ADR-0005/0006).

## plan du repo (ce repo)

- `src/` : `main.rs`, `api/` (REST + panel), `mcp.rs` (tools MCP), `domain.rs` (validation, kinds), `providers/` (`vps.rs`, k8s), `deploy.rs`, `access.rs`, `authx.rs`, `oauth.rs`, `storage.rs`, `git.rs`, `manifest.rs`, `feedback.rs`, `sessions.rs`, `store.rs`.
- `docs/adr/` : un fichier par décision, numéroté, **en anglais**, template Status / Context / Decision / Consequences + ligne dans `docs/adr/README.md`. Statut `Proposed` = frontloadé (écrit, pas implémenté).
- `ui/` : panel embarqué (servi par le binaire, i18n dans `ui/i18n-*.js`).
- `deploy/nginx/` : vhosts de référence (apex, admin, sous-domaines) — les placeholders `__INTERNAL_AUTH_SECRET__` sont remplacés par `install.sh`.
- `tests/` + `test/` : e2e (`cargo test` lance unit + conf_lint + e2e).
- `config.yaml.example` : contrat de config — ne jamais y mettre de secret.

## commits

- Conventional commits **en français**, avec le numéro d'issue quand il existe :
  `feat(apps): #36 — get_site_files + update partielle (partial:true)`
  `fix(ui): ...` / `docs(adr): 0019 ...` / `docs: roadmap ...`
- Un commit = un changement focalisé. Ne pas pousser sur `main` directement.

## règles produit incontournables

- **ADR-0013** : aucun token/secret dans une réponse MCP ; pas de readback de contenu stocké (anti prompt-injection). Les secrets ne sont révélés que dans le panel, une seule fois.
- Parité **UI user ≡ UI admin ≡ MCP** pour chaque feature.
- Privé par défaut (ADR-0008) ; partage par canaux `ui`/`api`/`mcp`.
- Le repo Git des sites est l'interface, pas le moteur (ADR-0005).

## tests & CI

- Local : `cargo test` (24 unit + 5 conf_lint + 23 e2e selon la roadmap).
- CI (`.github/workflows/ci.yml`, sur PR et main) : `cargo build --locked` + `cargo clippy` + `cargo test`.
- CD (`.github/workflows/cd.yml`, push sur `main` uniquement) : déploie le binaire sur le VPS perso — ne jamais déclencher de déploiement manuel.

## delivery (branche + PR)

- Branche dédiée : `git checkout -b vibe/<slug>-8e6b35`.
- Commit + `git push -u origin <branche>`, puis PR (draft) vers `main`.
- Ne jamais forcer/pousser sur une branche protégée ; ne jamais merger via force.

## sécurité

- Ne jamais imprimer, logger, committer ou retourner de secret (tokens, clés, mots de passe, `.env`). Voir `SECURITY.md`.
- Fichiers de config : permissions 0600 ; le token GitHub de `feedback` vient de `OI_GITHUB_TOKEN` ou de la config, jamais en clair dans le code.
- Les chemins de fichiers déployés sont validés (`domain::validate_project_files`) : pas de traversal, charset restreint.

## langues

- Code, commentaires, commits, UI : **français**.
- ADR : **anglais**.
