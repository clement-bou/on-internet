use anyhow::{anyhow, Result};
use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
use k8s_openapi::api::core::v1::{
    ConfigMap, ConfigMapVolumeSource, Container, KeyToPath, Namespace, PodSpec, PodTemplateSpec,
    Service, ServicePort, ServiceSpec, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::{api::Api, api::ListParams, api::ObjectMeta, Client};
use serde::Serialize;

use crate::config::KubernetesConfig;

pub const MANAGED_BY_LABEL: &str = "on-internet.cloud/managed-by";
pub const MANAGED_BY_VALUE: &str = "on-internet";
pub const SITE_LABEL: &str = "on-internet.cloud/site";
pub const OWNER_LABEL: &str = "on-internet.cloud/owner";

#[derive(Debug, Serialize)]
pub struct SiteInfo {
    pub name: String,
    pub url: String,
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Visibilité : false = réservé au owner/admin (non appliqué sur k8s).
    pub public: bool,
}

#[derive(Debug, Serialize)]
pub struct SiteStatus {
    pub name: String,
    pub url: String,
    pub environment: String,
    pub ready_replicas: i32,
    pub replicas: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    pub public: bool,
}

/// Valide un nom de site (DNS-1123 : minuscules, chiffres, tirets).
pub fn validate_name(name: &str) -> Result<()> {
    let ok_len = (1..=40).contains(&name.len());
    let ok_chars = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let ok_edges = name
        .chars()
        .next()
        .map(|c| c.is_ascii_alphanumeric())
        .unwrap_or(false)
        && name
            .chars()
            .last()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false);
    if ok_len && ok_chars && ok_edges {
        Ok(())
    } else {
        Err(anyhow!(
            "nom invalide : minuscules/chiffres/tirets, 1-40 caractères, bornes alphanumériques"
        ))
    }
}

/// Crée le namespace géré s'il n'existe pas.
pub async fn ensure_namespace(client: &Client, namespace: &str) -> Result<()> {
    let api: Api<Namespace> = Api::all(client.clone());
    match api.get_opt(namespace).await? {
        Some(_) => Ok(()),
        None => {
            let ns = Namespace {
                metadata: ObjectMeta {
                    name: Some(namespace.to_string()),
                    ..Default::default()
                },
                ..Default::default()
            };
            api.create(&kube::api::PostParams::default(), &ns).await?;
            Ok(())
        }
    }
}

fn config_map(cm_name: &str, site_name: &str, owner: Option<&str>, html: &str) -> ConfigMap {
    ConfigMap {
        metadata: ObjectMeta {
            name: Some(cm_name.to_string()),
            namespace: None,
            labels: Some(resource_labels(site_name, owner)),
            ..Default::default()
        },
        data: Some([("index.html".to_string(), html.to_string())].into()),
        ..Default::default()
    }
}

fn deployment(cfg: &KubernetesConfig, name: &str, owner: Option<&str>) -> Deployment {
    let cm_name = format!("{name}-html");
    Deployment {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            labels: Some(resource_labels(name, owner)),
            ..Default::default()
        },
        spec: Some(DeploymentSpec {
            replicas: Some(1),
            selector: LabelSelector {
                match_labels: Some(site_labels(name)),
                ..Default::default()
            },
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(site_labels(name)),
                    ..Default::default()
                }),
                spec: Some(PodSpec {
                    containers: vec![Container {
                        name: "site".to_string(),
                        image: Some(cfg.site_image.clone()),
                        image_pull_policy: Some("IfNotPresent".to_string()),
                        ports: Some(vec![k8s_openapi::api::core::v1::ContainerPort {
                            container_port: 80,
                            ..Default::default()
                        }]),
                        volume_mounts: Some(vec![VolumeMount {
                            name: "html".to_string(),
                            mount_path: "/usr/share/nginx/html".to_string(),
                            ..Default::default()
                        }]),
                        ..Default::default()
                    }],
                    volumes: Some(vec![Volume {
                        name: "html".to_string(),
                        config_map: Some(ConfigMapVolumeSource {
                            name: cm_name,
                            items: Some(vec![KeyToPath {
                                key: "index.html".to_string(),
                                path: "index.html".to_string(),
                                ..Default::default()
                            }]),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
            },
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn service(name: &str, owner: Option<&str>) -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            labels: Some(resource_labels(name, owner)),
            ..Default::default()
        },
        spec: Some(ServiceSpec {
            type_: Some("NodePort".to_string()),
            selector: Some(site_labels(name)),
            ports: Some(vec![ServicePort {
                port: 80,
                target_port: Some(IntOrString::Int(80)),
                protocol: Some("TCP".to_string()),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn site_labels(name: &str) -> std::collections::BTreeMap<String, String> {
    [
        (MANAGED_BY_LABEL.to_string(), MANAGED_BY_VALUE.to_string()),
        (SITE_LABEL.to_string(), name.to_string()),
    ]
    .into()
}

/// Labels de métadonnées : ceux du site + le propriétaire.
/// Jamais dans les sélecteurs (pods/selector restent sur site_labels).
fn resource_labels(name: &str, owner: Option<&str>) -> std::collections::BTreeMap<String, String> {
    let mut labels = site_labels(name);
    if let Some(owner) = owner {
        labels.insert(OWNER_LABEL.to_string(), owner.to_string());
    }
    labels
}

/// Crée les 3 ressources d'un site et retourne son URL.
pub async fn create_site(
    client: &Client,
    cfg: &KubernetesConfig,
    name: &str,
    owner: Option<&str>,
    html: &str,
) -> Result<SiteInfo> {
    validate_name(name)?;
    if html.len() > cfg.max_html_bytes {
        return Err(anyhow!("html trop volumineux (> {} octets)", cfg.max_html_bytes));
    }

    let ns = &cfg.namespace;
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
    let deps: Api<Deployment> = Api::namespaced(client.clone(), ns);
    let svcs: Api<Service> = Api::namespaced(client.clone(), ns);
    let cm_name = format!("{name}-html");

    if cms.get_opt(&cm_name).await?.is_some() {
        return Err(anyhow!("le site {name} existe déjà"));
    }

    cms.create(&kube::api::PostParams::default(), &config_map(&cm_name, name, owner, html)).await?;
    deps.create(&kube::api::PostParams::default(), &deployment(cfg, name, owner)).await?;
    let created = svcs.create(&kube::api::PostParams::default(), &service(name, owner)).await?;

    let node_port = created
        .spec
        .as_ref()
        .and_then(|s| s.ports.as_ref())
        .and_then(|ports| ports.first())
        .and_then(|p| p.node_port)
        .unwrap_or_else(|| panic!("NodePort non alloué pour {name}"));

    Ok(SiteInfo {
        name: name.to_string(),
        url: format!("http://{}:{}/", cfg.node_ip, node_port),
        environment: String::new(),
        owner: owner.map(str::to_string),
        created_at: None,
        public: true,
    })
}

/// Liste les sites gérés (noms dérivés des ConfigMaps labellisées).
pub async fn list_sites(client: &Client, cfg: &KubernetesConfig) -> Result<Vec<SiteInfo>> {
    let svcs: Api<Service> = Api::namespaced(client.clone(), &cfg.namespace);
    let lp = ListParams::default().labels(&format!("{MANAGED_BY_LABEL}={MANAGED_BY_VALUE}"));
    let mut sites = Vec::new();
    for svc in svcs.list(&lp).await? {
        let name = svc.metadata.name.unwrap_or_default();
        let node_port = svc
            .spec
            .as_ref()
            .and_then(|s| s.ports.as_ref())
            .and_then(|ports| ports.first())
            .and_then(|p| p.node_port)
            .unwrap_or(0);
        if node_port == 0 {
            continue;
        }
        let owner = svc
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(OWNER_LABEL).cloned());
        let created_at = svc
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| t.0.as_second());
        sites.push(SiteInfo {
            url: format!("http://{}:{}/", cfg.node_ip, node_port),
            name,
            environment: String::new(),
            owner,
            created_at,
            public: true,
        });
    }
    Ok(sites)
}

/// Statut détaillé d'un site.
pub async fn site_status(client: &Client, cfg: &KubernetesConfig, name: &str) -> Result<SiteStatus> {
    let deps: Api<Deployment> = Api::namespaced(client.clone(), &cfg.namespace);
    let svcs: Api<Service> = Api::namespaced(client.clone(), &cfg.namespace);

    let dep = deps
        .get_opt(name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    let node_port = svcs
        .get_opt(name)
        .await?
        .and_then(|s| s.spec)
        .and_then(|spec| spec.ports)
        .and_then(|ports| ports.first().cloned())
        .and_then(|p| p.node_port)
        .unwrap_or(0);

    let status = dep.status.unwrap_or_default();
    let owner = dep
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(OWNER_LABEL).cloned());
    let created_at = dep
        .metadata
        .creation_timestamp
        .as_ref()
        .map(|t| t.0.as_second());
    Ok(SiteStatus {
        name: name.to_string(),
        url: format!("http://{}:{}/", cfg.node_ip, node_port),
        environment: String::new(),
        ready_replicas: status.ready_replicas.unwrap_or(0),
        replicas: status.replicas.unwrap_or(0),
        owner,
        created_at,
        public: true,
    })
}

/// Retourne le HTML courant d'un site (None si absent).
pub async fn get_site_html(client: &Client, cfg: &KubernetesConfig, name: &str) -> Result<Option<String>> {
    let cm_name = format!("{name}-html");
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &cfg.namespace);
    Ok(cms
        .get_opt(&cm_name)
        .await?
        .and_then(|cm| cm.data)
        .and_then(|d| d.get("index.html").cloned()))
}

/// Met à jour le HTML d'un site existant (ConfigMap seule, sans recreate).
pub async fn update_site(client: &Client, cfg: &KubernetesConfig, name: &str, html: &str) -> Result<()> {
    let cm_name = format!("{name}-html");
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), &cfg.namespace);
    let mut cm = cms
        .get_opt(&cm_name)
        .await?
        .ok_or_else(|| anyhow!("site {name} introuvable"))?;
    cm.data = Some([("index.html".to_string(), html.to_string())].into());
    cms.replace(&cm_name, &kube::api::PostParams::default(), &cm).await?;
    Ok(())
}

/// Supprime les 3 ressources d'un site. Idempotent.
pub async fn delete_site(client: &Client, cfg: &KubernetesConfig, name: &str) -> Result<()> {
    let ns = &cfg.namespace;
    let cm_name = format!("{name}-html");
    let cms: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
    let deps: Api<Deployment> = Api::namespaced(client.clone(), ns);
    let svcs: Api<Service> = Api::namespaced(client.clone(), ns);
    let dp = kube::api::DeleteParams::default();

    for exists in [
        cms.get_opt(&cm_name).await?.is_some(),
        deps.get_opt(name).await?.is_some(),
        svcs.get_opt(name).await?.is_some(),
    ] {
        if exists {
            let _ = cms.delete(&cm_name, &dp).await;
            let _ = deps.delete(name, &dp).await;
            let _ = svcs.delete(name, &dp).await;
            break;
        }
    }
    Ok(())
}
