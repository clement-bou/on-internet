# Politique de sécurité

## Signalement responsable

Si vous découvrez une vulnérabilité dans deployman, merci de **ne pas ouvrir
d'issue publique**. Signalez-la de préférence via les
**GitHub Security Advisories** du repo (onglet `Security` → `Report a
vulnerability`), ou par email à **clementboulanger@icloud.com**.

Merci d'inclure :

- une description du problème et de son impact potentiel ;
- les étapes de reproduction ou un proof-of-concept ;
- la version / le commit concerné.

Nous nous engageons à accuser réception rapidement et à tenir informé de
l'avancement de la correction. Les signalements validés seront crédités si
souhaité.

## Modèle de sécurité de deployman

Points pertinents pour l'analyse d'une vulnérabilité :

- **Authentification par tokens Bearer** (`Authorization: Bearer <token>`)
  sur toutes les routes sensibles (API REST et serveur MCP), avec deux
  rôles : `admin` et `user`.
- **Aucun token n'est stocké en clair** : seuls des **hashes SHA-256** des
  tokens sont persistés dans la configuration.
- Le fichier de configuration `config.yaml` (qui contient ces hashes) est
  **exclu du dépôt Git** (`.gitignore`) et n'est jamais commité ; un
  template sanitisé est fourni via `config.yaml.example`.
