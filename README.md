# deployman

API standalone et config-based qui déploie des pages HTML statiques sur un
cluster Kubernetes ou un serveur VPS (SSH + nginx), de façon host-agnostic.
V0 du panel admin du projet MSSF (MCP Static Site Framework) :
l'objectif long terme est de permettre à un agent (via MCP) de soumettre un
artifact HTML et d'obtenir en retour une URL qui l'héberge, avec le versioning
Git et la CI/CD gérés en background.

## Principe

- **Config-based** : tout le comportement est piloté par `config.yaml`
  (namespace, image des sites, IP du node, limites).
- **Standalone** : un binaire unique, aucune dépendance externe hors du
  kubeconfig (ou d'un ServiceAccount in-cluster).
- **API-first** : le serveur MCP embarqué et l'UI React à venir ne sont que
  des wrappers de cette API.

## Endpoints

| Méthode | Route | Auth | Description |
|---|---|---|---|
| GET | `/` | non | UI admin (mobile-first, embarquée dans le binaire) |
| GET | `/healthz` | non | sonde de santé |
| GET | `/auth/whoami` | Bearer | identité du token (`{name, role}`) |
| POST | `/sites` | Bearer | crée un site : `{"name": "mon-site", "html": "<h1>...</h1>", "environment": "vps-ovh"}` (environment optionnel) → `{"name", "url", "environment"}` |
| GET | `/sites` | Bearer | liste les sites gérés |
| GET | `/sites/{name}` | Bearer | statut d'un site (répliques prêtes, URL) |
| DELETE | `/sites/{name}` | Bearer | supprime le site (idempotent) |
| GET | `/users` | admin | liste des utilisateurs |
| POST | `/users` | admin | crée un utilisateur : `{"name", "role": "user"\|"admin"}` → token affiché une seule fois |
| DELETE | `/users/{name}` | admin | révoque un utilisateur |

## Authentification

- Tokens Bearer (`Authorization: Bearer <token>`), générés par l'API (32 octets aléatoires).
- Seuls les **hashes SHA-256** sont persistés dans `config.yaml` (section `auth.users`).
- Deux rôles : `admin` (gestion users + sites) et `user` (sites uniquement).
- Au premier démarrage, si aucun utilisateur n'existe, un compte `admin` est
  créé et son token est affiché **une seule fois** dans les logs.
- Le serveur MCP s'authentifie avec ces mêmes tokens : un token par user/agent.

## Serveur MCP (Streamable HTTP)

L'API embarque un serveur MCP stateless accessible **par le réseau** (pas de
stdio, pas de client local) : `POST http://<host>:8180/mcp`.

- Transport : Streamable HTTP (spec MCP 2025-03-26 / 2025-06-18), JSON-RPC 2.0.
- Auth : même token Bearer que le panel (`Authorization: Bearer <token>`).
- Tools : `create_site {name, html, environment?}`, `list_sites`,
  `get_site_status {name}`, `delete_site {name}`.

Connexion d'un agent (ex. Vibe / Claude) :

```json
{
  "mcpServers": {
    "deployman": {
      "url": "http://192.168.68.114:8180/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

Test manuel :

```bash
curl -X POST http://localhost:8180/mcp \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"create_site","arguments":{"name":"demo","html":"<h1>Hi</h1>"}}}'
```

## Environnements (kubernetes / vps)

Les sites sont déployés sur un **environnement** défini dans la config :

```yaml
default_environment: k3s-local
environments:
  k3s-local:
    type: kubernetes          # ConfigMap + Deployment nginx + Service NodePort
  vps-ovh:
    type: vps                # SSH + nginx, un répertoire par site
    host: "51.x.x.x"
    user: deploy
    webroot: /var/www/deployman
    # URL d'un site : https://<site>.<subdomain_base>/ si subdomain_base est
    # défini, sinon <base_url>/<site>/ (défaut : http://<host>/<site>/)
    subdomain_base: "mon-domaine.fr"
    identity_file: ~/.ssh/id_ed25519    # optionnel
```

- L'API fusionne les sites de tous les environnements (`environment` dans chaque réponse).
- Adapter `vps` : l'API pousse le HTML par SSH (`ssh … "mkdir -p && cat > index.html"`),
  aucune dépendance côté serveur hors nginx. Provision : `scripts/provision-vps.sh`.
- Le tool MCP `create_site` accepte un paramètre `environment` optionnel.

## Mode IaC — manifest déclaratif

Pour un usage DevOps, l'état désiré se déclare dans un manifest versionné
dans Git, et l'outil converge le réel vers le désiré (pattern Terraform) :

```yaml
# sites.yaml
sites:
  - name: landing
    environment: k3s-local
    html_file: ./sites/landing.html   # Git-friendly : contenu dans un fichier
  - name: doc
    environment: vps-ovh
    html: "<h1>inline possible aussi</h1>"
```

```bash
deployman apply -f sites.yaml --dry-run   # plan : diff affiché, rien d'appliqué
deployman apply -f sites.yaml              # apply : crée / met à jour (sans recreate)
deployman apply -f sites.yaml --prune      # + supprime les sites devenus orphelins
```

Sémantique :
- **create** : site désiré absent du réel
- **update** : contenu différent → remplacement (ConfigMap k8s / fichier vps),
  sans recreation du pod ni changement d'URL
- **unchanged** : contenu identique, rien à faire (idempotent)
- **prune (opt-in)** : supprime les sites réels absents du manifest, **uniquement
  dans les environnements référencés par le manifest** — un manifest vide ne
  déclare aucun environnement géré et ne supprime donc rien

L'API expose aussi `PUT /sites/{name} {"html": ...}` (update), et le flow
s'intègre naturellement en CI/CD : `git push` → pipeline → `deployman apply`.

## Fonctionnement

`POST /sites` crée dans le namespace configuré (défaut : `mssf`) :

1. une **ConfigMap** `<name>-html` contenant l'`index.html` ;
2. un **Deployment** `<name>` (nginx:alpine) montant la ConfigMap ;
3. un **Service** NodePort `<name>` exposant le pod.

L'URL retournée est `http://<node_ip>:<node_port>/`.

Toutes les ressources créées portent les labels `deployman.io/managed-by=deployman`
et `deployman.io/site=<name>`, ce qui permet de les distinguer et de les nettoyer.

## Lancer en local

```bash
cargo run            # lit ./config.yaml et le kubeconfig par défaut
```

```bash
curl -X POST localhost:8180/sites \
  -H 'Content-Type: application/json' \
  -d '{"name":"demo","html":"<h1>Hello</h1>"}'
```

## Lancer en container (in-cluster)

```bash
docker build -t registry.local/deployman:0.1.0 .
# push vers un registry atteignable par le cluster, puis :
kubectl apply -f k8s/deployman.yaml
```

Le RBAC est limité : gestion des ConfigMaps/Services/Deployments dans le
namespace `mssf`, création/lecture de namespaces au niveau cluster.

## Configuration (`config.yaml`)

Le fichier de configuration est chargé depuis `./config.yaml` (ou le chemin
donné par `DEPLOYMAN_CONFIG`). Template sanitisé : `config.yaml.example`.
`config.yaml` contient les hashes des tokens : il est dans `.gitignore` et
n'est jamais commité.

```yaml
server:
  listen: "0.0.0.0:8180"
kubernetes:
  namespace: "mssf"        # namespace hébergeant les sites
  site_image: "nginx:alpine"
  node_ip: "192.168.68.114" # base des URLs retournées
  max_html_bytes: 900000
```

## Sécurité

- Auth par tokens Bearer : seuls des **hashes SHA-256** sont persistés
  (`config.yaml`, section `auth.users`) ; les tokens sont affichés une
  seule fois à leur création.
- `config.yaml` n'est jamais commité (voir `config.yaml.example`).
- Pour signaler une vulnérabilité : [SECURITY.md](SECURITY.md).
- Code sous licence [MIT](LICENSE).

## Roadmap

- [x] v0 : soumettre un HTML → pod → URL
- [x] auth tokens + rôles (admin/user) + UI admin embarquée
- [x] serveur MCP Streamable HTTP (http, stateless, token Bearer)
- [ ] container in-cluster (en attente d'un builder d'images sur la machine)
- [ ] Ingress + wildcard DNS (remplacer NodePort par `http://<name>.mssf.local`)
- [ ] versioning Git automatique + CI/CD (chaîne Gitea/Woodpecker)
- [ ] wrapper MCP (stdio) pour les agents
- [ ] environnements on-prem/cloud, quotas, ownership des sites par user
- [ ] provisioner DB par artifact
- [ ] UI React (l'UI actuelle consomme la même API REST)
