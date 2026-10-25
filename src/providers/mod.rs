//! Adapters d'hébergement : chaque type d'environnement a son module ici.
//! Contrat commun (dans l'esprit, pas encore un trait — les signatures
//! convergent au fil des providers) :
//!
//! - create / update / read / delete / list / status : cycle de vie d'un site
//! - host_metrics / site_activity : capacité et activité de l'hôte
//!
//! L'orchestrateur (`crate::deploy`) choisit le provider selon la config et
//! applique les règles transverses (admission, quotas, accès) ; l'API et le
//! MCP ne connaissent jamais un provider directement. Un nouveau type de cible
//! (S3, plateforme managée, autre hyperviseur) = un nouveau module ici + une
//! branche dans le dispatch, sans toucher au reste.

pub mod k8s;
pub mod vps;
