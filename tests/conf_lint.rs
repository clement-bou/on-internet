//! Lint de la conf nginx template (deploy/nginx/on-internet-subdomains.conf).
//!
//! Raison d'être : le bug du 2026-10-31 — deux régressions de la couche
//! nginx (Content-Length vide → 400 hyper ; include/pbloc proxy des apps
//! perdus) sont passées au travers de TOUTE la suite e2e parce qu'elle
//! teste la plateforme, jamais nginx. Ces assertions verrouillent les
//! invariants critiques du template au niveau du CI.

const CONF: &str = include_str!("../deploy/nginx/on-internet-subdomains.conf");

#[test]
fn no_empty_content_length_in_auth_subrequests() {
    // hyper (>= récent) rejette « Content-Length: » avec valeur vide par 400 :
    // la sous-requête d'auth échoue → TOUT est refusé (même public).
    assert!(
        !CONF.contains("proxy_set_header Content-Length \"\";"),
        "Content-Length vide interdit : utiliser \"0\""
    );
    assert_eq!(
        CONF.matches("proxy_set_header Content-Length \"0\";").count(),
        4,
        "4 sous-requêtes internes (_site_auth, _site_auth_bearer, _ns_auth, __oi_denied) attendues avec Content-Length \"0\""
    );
}

#[test]
fn apps_map_include_present() {
    // Sans cet include, $app_upstream est inconnu → nginx -t échoue, ou
    // (si retiré avec le bloc) les apps ne sont plus proxifiées.
    assert!(
        CONF.contains("include /etc/nginx/on-internet-apps.map;"),
        "l'include de la map des upstreams d'apps est requis"
    );
}

#[test]
fn app_proxy_block_present_in_root_location() {
    // Le bloc if($app_upstream) dans location / proxifie les kind=app.
    // 2e occurrence : le bloc :80 (redirect) précède celui du serveur 443.
    let root = CONF
        .split("location / {")
        .nth(2)
        .expect("location / du serveur 443 présent");
    let root = root.split("location = /__oi_denied").next().unwrap();
    assert!(
        root.contains("if ($app_upstream != \"\")"),
        "le bloc proxy des apps doit exister dans location /"
    );
    assert!(
        root.contains("proxy_pass http://$app_upstream;"),
        "proxy_pass vers l'upstream d'app requis"
    );
    assert!(
        root.contains("auth_request /_site_auth;"),
        "auth_request requis dans location /"
    );
    assert!(
        root.contains("error_page 403 = /__oi_denied;"),
        "error_page 403 → interstitial requis"
    );
}

#[test]
fn mcp_bearer_endpoint_wired() {
    // /<site>/mcp exige un bearer (ADR-0013) via _site_auth_bearer,
    // et le 401 est rendu en JSON (@mcp_401).
    assert!(CONF.contains("location = /_site_auth_bearer"));
    assert!(CONF.contains("auth_request /_site_auth_bearer;"));
    assert!(CONF.contains("location @mcp_401"));
    assert!(CONF.contains("location ~ ^/[a-z0-9-]+/mcp/?$"));
}

#[test]
fn internal_secret_placeholder() {
    // install.sh substitue le secret ; le template ne doit JAMAIS le
    // contenir en dur.
    assert!(CONF.contains("__INTERNAL_AUTH_SECRET__"));
    assert!(!CONF.contains("X-OI-Internal-Auth \"6929"));
}

#[test]
fn home_dashboard_root_wired() {
    // ADR-0016 (révisé 2026-11-01) : la racine du namespace sert le
    // DASHBOARD /home en page entière, guardé par /_ns_auth. Le panel à
    // onglets reste sur /panel (page de login + gestion user-scope).
    assert!(CONF.contains("location = / {\n        auth_request /_ns_auth;\n        error_page 403 = /__oi_denied;\n        proxy_pass http://127.0.0.1:8180/home?user=$ns_user;"));
    assert!(CONF.contains("location = /panel {"));
    assert!(CONF.contains("proxy_pass http://127.0.0.1:8180/panel?user=$ns_user;"));
    assert!(CONF.contains("location = /home {"));
    assert!(CONF.contains("proxy_pass http://127.0.0.1:8180/home?user=$ns_user;"));
    assert!(CONF.contains("location = /_ns_auth"));
    assert!(CONF.contains("/auth/ns-access?user=$ns_user"));
}

#[test]
fn apex_entry_wired() {
    // L'apex est la porte d'entrée publique : login (/ -> /panel), magic
    // links (/auth/), endpoint MCP canonique (/mcp) ; le reste -> admin.
    // E1 phase 3 (#53): the apex root now proxies to /vitrine — the public
    // vitrine for anonymous visitors, the user panel shell when logged in.
    let apex = include_str!("../deploy/nginx/on-internet-apex.conf");
    assert!(apex.contains("server_name on-internet.cloud www.on-internet.cloud;"));
    assert!(apex.contains("location = / {"));
    assert!(apex.contains("proxy_pass http://127.0.0.1:8180/vitrine;"));
    assert!(apex.contains("location /auth/ {"));
    assert!(apex.contains("location = /mcp {"));
    assert!(apex.contains("location = /.well-known/oauth-authorization-server {"));
    assert!(apex.contains("location = /mcp/.well-known/oauth-authorization-server {"));
    assert!(apex.contains("location /oauth/ {"));
    assert!(apex.contains("return 301 https://admin.on-internet.cloud$request_uri;"));
    assert!(!apex.contains("api.on-internet.cloud"), "plus de référence à l'hôte décommissionné");
}

#[test]
fn subdomains_oauth_discovery_wired() {
    // Apps MCP hébergées : le client découvre l'AS (apex) depuis le
    // sous-domaine user et déroule le même flow OAuth que la plateforme.
    assert!(CONF.contains("location = /.well-known/oauth-protected-resource {"));
    assert!(CONF.contains("proxy_pass http://127.0.0.1:8180/.well-known/oauth-protected-resource;"));
    assert!(CONF.contains("location = /.well-known/oauth-authorization-server {"));
}

/// #31 (incident prod 2026-11-01) : `podman network rm -f` sur le réseau
/// d'une app SIGTERM oi-garage s'il y est connecté (ensure_net le connecte
/// à chaque déploiement) → l'unité systemd le recrée SANS ses attachements
/// → S3 down pour toutes les apps. Invariant : tout `network rm -f` dans le
/// provider VPS est PRÉCÉDÉ d'un `network disconnect <net> oi-garage` sur
/// la même commande, et ensure_net self-heal Garage sur tous les réseaux.
const VPS_SRC: &str = include_str!("../src/providers/vps.rs");

#[test]
fn network_rm_always_disconnects_garage() {
    for line in VPS_SRC.lines().filter(|l| l.contains("network rm -f")) {
        assert!(
            line.contains("network disconnect") && line.contains("oi-garage"),
            "#31 : network rm -f sans débrancher Garage d'abord : {line}"
        );
    }
}

#[test]
fn ensure_net_self_heals_garage_on_all_app_networks() {
    assert!(
        VPS_SRC.contains("grep '^oi-net-'"),
        "#31 : ensure_net doit reconnecter Garage à tous les réseaux d'apps (self-heal)"
    );
}

/// Refonte panel admin (2026-11-03) : la navigation est une sidebar à 5
/// pages, plus d'onglets horizontaux. Verrouille la structure.
const INDEX_HTML: &str = include_str!("../ui/index.html");
const VITRINE_HTML: &str = include_str!("../ui/vitrine.html");

#[test]
fn admin_panel_sidebar_structure() {
    for id in ["id=\"nav\"", "id=\"page-sites\"", "id=\"page-users\"", "id=\"page-resources\"", "id=\"page-settings\"", "id=\"page-account\"", "id=\"nav-resources-btn\"", "id=\"nav-settings-btn\""] {
        assert!(INDEX_HTML.contains(id), "manque dans index.html: {id}");
    }
    assert!(!INDEX_HTML.contains("id=\"tabs\""), "plus d'onglets horizontaux");
    // le bouton reset mdp par user doit survivre à la restructure
    assert!(INDEX_HTML.contains("data-ureset"), "bouton reset password par user disparu");
    // placeholders « bientôt » dans les réglages
    assert!(INDEX_HTML.contains("setup_coming_soon"), "placeholders setup manquants");
}

const APEX_CONF: &str = include_str!("../deploy/nginx/on-internet-apex.conf");

/// E1 phase 3 (#53): the apex root proxies to the /vitrine route, the vitrine
/// page carries its key sections + substitutable placeholders, static assets
/// stay same-origin on the apex, and the panel pins skeletons + the onboarding
/// re-render on language switch (e2e ac48/ac50 pin the same markers).
#[test]
fn apex_vitrine_and_panel_phase3_structure() {
    assert!(APEX_CONF.contains("proxy_pass http://127.0.0.1:8180/vitrine;"), "apex / must proxy to /vitrine");
    assert!(APEX_CONF.contains("^/i18n-[abc]"), "i18n assets proxied same-origin on the apex");
    for id in ["id=\"vitrine\"", "id=\"vitrine-hero\"", "id=\"use-cases\"", "id=\"signin\""] {
        assert!(VITRINE_HTML.contains(id), "missing in vitrine.html: {id}");
    }
    assert!(VITRINE_HTML.contains("/*__API_BASE__*/") && VITRINE_HTML.contains("/*__CSRF__*/"), "vitrine placeholders must be substituted by the handler");
    assert!(!VITRINE_HTML.contains("/*__PANEL_KIND__*/"), "vitrine is not a panel shell");
    assert!(INDEX_HTML.contains("function skel("), "skeleton helper missing from the panel");
    assert!(INDEX_HTML.contains("skelOnce("), "list loaders must show skeletons while loading");
    assert!(INDEX_HTML.contains("ONBOARD.view === 'grid'"), "agent-grid step must re-render on language switch");
}

/// Les fichiers i18n sont des Object.assign/I18N mergés à la main : une
/// virgule oubliée casse TOUT le fichier (libellés bruts, bug 2026-11-04).
/// Verrouille l'équilibre des accolades + la présence des clés récentes.
#[test]
fn i18n_files_balanced_and_complete() {
    let files = [
        ("../ui/i18n-a.js", include_str!("../ui/i18n-a.js")),
        ("../ui/i18n-b.js", include_str!("../ui/i18n-b.js")),
        ("../ui/i18n-c.js", include_str!("../ui/i18n-c.js")),
    ];
    for (f, s) in files {
        assert_eq!(s.matches('{').count(), s.matches('}').count(), "accolades déséquilibrées dans {f}");
    }
    let c = include_str!("../ui/i18n-c.js");
    assert_eq!(c.matches("redeploy_btn").count(), 12, "redeploy_btn présent 12x dans i18n-c.js");
    let a = include_str!("../ui/i18n-a.js");
    assert_eq!(a.matches("nav_resources").count(), 12, "nav_resources présent 12x dans i18n-a.js");
    assert_eq!(a.matches("reset_done_title").count(), 12, "reset_done_title présent 12x dans i18n-a.js");
    assert_eq!(a.matches("continue_btn").count(), 12, "continue_btn présent 12x dans i18n-a.js");
}

/// Toute clé utilisée par l'UI (data-i18n="..." ou t('...')) doit exister
/// dans au moins un fichier i18n — sinon elle s'affiche brute (bug labels
/// non traduits sur /auth/accept, 2026-11-04). t() retombe sur I18N.en :
/// une clé absente du bloc en s'affiche BRUTE (nom de variable) pour toute
/// langue, fr excepté si la clé n'existe qu'en fr (bug 2026-11-04 :
/// 24 clés shares/defaults/username uniquement en fr). On exige donc que
/// chaque clé utilisée par index.html ET home.html existe dans un bloc en.
#[test]
fn i18n_keys_used_by_ui_exist() {
    fn ui_keys(html: &str) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        let mut rest = html;
        while let Some(p) = rest.find("data-i18n=\"") {
            let after = &rest[p + 11..];
            let end = after.find('"').expect("data-i18n sans fermeture");
            keys.push(after[..end].to_string());
            rest = &after[end + 1..];
        }
        // data-i18n-placeholder="…" (index.html) et data-i18n-ph="…" (home.html)
        for attr in ["data-i18n-placeholder=\"", "data-i18n-ph=\""] {
            let mut rest = html;
            while let Some(p) = rest.find(attr) {
                let after = &rest[p + attr.len()..];
                let end = after.find('"').expect("placeholder sans fermeture");
                keys.push(after[..end].to_string());
                rest = &after[end + 1..];
            }
        }
        let mut rest = html;
        while let Some(p) = rest.find("t('") {
            let prev = rest[..p].chars().next_back();
            let after = &rest[p + 3..];
            if let Some(end) = after.find('\'') {
                let key = &after[..end];
                let ok_prev = prev.map_or(true, |c| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'));
                if ok_prev && !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                    keys.push(key.to_string());
                }
            }
            rest = &after[1..];
        }
        keys.sort();
        keys.dedup();
        keys
    }
    // concatène le contenu de TOUS les blocs `en: { ... }` de chaque fichier
    // (accolades équilibrées par i18n_files_balanced_and_complete).
    fn en_blocks(files: &[&str]) -> String {
        let mut out = String::new();
        for &f in files {
            let mut rest: &str = f;
            // bloc en uniquement en tête de ligne ("\n  en: {") — sinon on
            // matcherait "token: {", "open: {"…
            while let Some(off) = rest.find("\n  en: {") {
                let start = off + 1;
                let sub = &rest[start..];
                let mut depth = 0i32;
                let mut end = sub.len();
                for (i, c) in sub.char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 { end = i + 1; break; }
                        }
                        _ => {}
                    }
                }
                out.push_str(&sub[..end]);
                out.push('\n');
                rest = &rest[start + end..];
            }
        }
        out
    }
    let a = include_str!("../ui/i18n-a.js");
    let b = include_str!("../ui/i18n-b.js");
    let c = include_str!("../ui/i18n-c.js");
    let en = en_blocks(&[a, b, c]);
    let mut keys = ui_keys(include_str!("../ui/index.html"));
    keys.extend(ui_keys(include_str!("../ui/home.html")));
    keys.extend(ui_keys(include_str!("../ui/vitrine.html"))); // E1 phase 3 (#53): the vitrine is scanned too
    keys.sort();
    keys.dedup();
    let mut missing: Vec<String> = keys
        .iter()
        .filter(|k| !en.contains(&format!("{k}:")))
        .cloned()
        .collect();
    missing.sort();
    assert!(missing.is_empty(), "clés utilisées par l'UI mais absentes du bloc en (affichage brut garanti): {missing:?}");
}

/// Parse guard for the hand-merged i18n files (goldfish review of PR #62, F1):
/// a duplicated top-level `const I18N_Cxx` is an early SyntaxError — the whole
/// file fails to parse and every page (index/home/vitrine) loses its language
/// menu. node --check is not available on every runner, so the invariant is
/// pinned here: unique block names per file, and every merge loop
/// `Object.entries(I18N_X)` references a block declared in the same file.
#[test]
fn i18n_blocks_unique_and_wired() {
    for rel in ["ui/i18n-a.js", "ui/i18n-b.js", "ui/i18n-c.js"] {
        let s = std::fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let mut decls: Vec<&str> = Vec::new();
        let mut rest = s.as_str();
        while let Some(p) = rest.find("const I18N_") {
            let after = &rest[p + "const I18N_".len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            decls.push(&after[..end]);
            rest = &after[end..];
        }
        let mut uniq = decls.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(
            decls.len(),
            uniq.len(),
            "{rel}: duplicate top-level i18n block declaration (early SyntaxError, whole file unparseable): {decls:?}"
        );
        let mut rest = s.as_str();
        while let Some(p) = rest.find("Object.entries(I18N_") {
            let after = &rest[p + "Object.entries(I18N_".len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = &after[..end];
            assert!(
                decls.contains(&name),
                "{rel}: merge loop references undeclared block I18N_{name}"
            );
            rest = &after[end..];
        }
    }
}
