//! Lint of the nginx config template (deploy/nginx/on-internet-subdomains.conf).
//!
//! Rationale: the 2026-10-31 bug — two nginx-layer regressions (empty
//! Content-Length → 400 hyper ; lost app proxy include/block) slipped
//! through the WHOLE e2e suite because it tests the platform, never
//! nginx. These assertions lock the template's critical invariants at
//! CI level.

const CONF: &str = include_str!("../deploy/nginx/on-internet-subdomains.conf");

#[test]
fn no_empty_content_length_in_auth_subrequests() {
    // hyper (>= recent) rejects « Content-Length: » with an empty value by 400:
    // the auth subrequest fails → EVERYTHING is refused (even public).
    assert!(
        !CONF.contains("proxy_set_header Content-Length \"\";"),
        "empty Content-Length forbidden: use \"0\""
    );
    assert_eq!(
        CONF.matches("proxy_set_header Content-Length \"0\";").count(),
        4,
        "4 internal subrequests (_site_auth, _site_auth_bearer, _ns_auth, __oi_denied) expected with Content-Length \"0\""
    );
}

#[test]
fn apps_map_include_present() {
    // Without this include, $app_upstream is unknown → nginx -t fails, or
    // (if removed with the block) the apps are no longer proxied.
    assert!(
        CONF.contains("include /etc/nginx/on-internet-apps.map;"),
        "the apps upstream map include is required"
    );
}

#[test]
fn app_proxy_block_present_in_root_location() {
    // The if($app_upstream) block in location / proxies kind=app.
    // 2nd occurrence: the :80 block (redirect) precedes the 443 server one.
    let root = CONF
        .split("location / {")
        .nth(2)
        .expect("location / of the 443 server present");
    let root = root.split("location = /__oi_denied").next().unwrap();
    assert!(
        root.contains("if ($app_upstream != \"\")"),
        "the apps proxy block must exist in location /"
    );
    assert!(
        root.contains("proxy_pass http://$app_upstream;"),
        "proxy_pass to the app upstream required"
    );
    assert!(
        root.contains("auth_request /_site_auth;"),
        "auth_request required in location /"
    );
    assert!(
        root.contains("error_page 403 = /__oi_denied;"),
        "error_page 403 → interstitial required"
    );
}

#[test]
fn mcp_bearer_endpoint_wired() {
    // /<site>/mcp requires a bearer (ADR-0013) via _site_auth_bearer,
    // and the 401 is rendered as JSON (@mcp_401).
    assert!(CONF.contains("location = /_site_auth_bearer"));
    assert!(CONF.contains("auth_request /_site_auth_bearer;"));
    assert!(CONF.contains("location @mcp_401"));
    assert!(CONF.contains("location ~ ^/[a-z0-9-]+/mcp/?$"));
}

#[test]
fn internal_secret_placeholder() {
    // install.sh substitutes the secret; the template must NEVER
    // contain it in plaintext.
    assert!(CONF.contains("__INTERNAL_AUTH_SECRET__"));
    assert!(!CONF.contains("X-OI-Internal-Auth \"6929"));
}

#[test]
fn home_dashboard_root_wired() {
    // ADR-0016 (revised 2026-11-01): the namespace root serves the
    // DASHBOARD /home as a full page, guarded by /_ns_auth. The tabbed
    // panel stays on /panel (login page + user-scope management).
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
    // The apex is the public entry point: login (/ -> /panel), magic
    // links (/auth/), canonical MCP endpoint (/mcp); the rest -> admin.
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
    assert!(!apex.contains("api.on-internet.cloud"), "no more reference to the decommissioned host");
}

#[test]
fn subdomains_oauth_discovery_wired() {
    // Hosted MCP apps: the client discovers the AS (apex) from the
    // user subdomain and runs the same OAuth flow as the platform.
    assert!(CONF.contains("location = /.well-known/oauth-protected-resource {"));
    assert!(CONF.contains("proxy_pass http://127.0.0.1:8180/.well-known/oauth-protected-resource;"));
    assert!(CONF.contains("location = /.well-known/oauth-authorization-server {"));
}

/// #31 (prod incident 2026-11-01): `podman network rm -f` on an app's network
/// SIGTERMs oi-garage if it is connected to it (ensure_net connects it
/// at every deploy) → the systemd unit recreates it WITHOUT its attachments
/// → S3 down for all apps. Invariant: every `network rm -f` in the
/// VPS provider is PRECEDED by a `network disconnect <net> oi-garage` in
/// the same command, and ensure_net self-heals Garage on all networks.
const VPS_SRC: &str = include_str!("../src/providers/vps.rs");

#[test]
fn network_rm_always_disconnects_garage() {
    // E7-S1a (ac282) tightens #31: a forced network removal DELETES the
    // containers attached to it, so the VPS provider never uses it at all
    // (check first, disconnect oi-garage, then a plain `network rm`).
    let forced = concat!("network rm", " -f");
    for line in VPS_SRC.lines().filter(|l| l.contains(forced)) {
        panic!("#31/ac282: forced network removal in the VPS provider: {line}");
    }
}

#[test]
fn ensure_net_self_heals_garage_on_all_app_networks() {
    assert!(
        VPS_SRC.contains("grep '^oi-net-'"),
        "#31: ensure_net must reconnect Garage to all app networks (self-heal)"
    );
}

/// Admin panel redesign (2026-11-03): navigation is a 5-page sidebar,
/// no more horizontal tabs. Locks the structure.
const INDEX_HTML: &str = include_str!("../ui/index.html");
const VITRINE_HTML: &str = include_str!("../ui/vitrine.html");

#[test]
fn admin_panel_sidebar_structure() {
    for id in ["id=\"nav\"", "id=\"page-sites\"", "id=\"page-users\"", "id=\"page-resources\"", "id=\"page-settings\"", "id=\"page-account\"", "id=\"nav-resources-btn\"", "id=\"nav-settings-btn\""] {
        assert!(INDEX_HTML.contains(id), "missing from index.html: {id}");
    }
    assert!(!INDEX_HTML.contains("id=\"tabs\""), "no more horizontal tabs");
    // the per-user password reset button must survive the restructure
    assert!(INDEX_HTML.contains("data-ureset"), "per-user password reset button disappeared");
    // "coming soon" placeholders in the settings
    assert!(INDEX_HTML.contains("setup_coming_soon"), "setup placeholders missing");
}

const APEX_CONF: &str = include_str!("../deploy/nginx/on-internet-apex.conf");

/// E1 phase 3 (#53): the apex root proxies to the /vitrine route, the vitrine
/// page carries its key sections + substitutable placeholders, static assets
/// stay same-origin on the apex, and the panel pins skeletons + the onboarding
/// re-render on language switch (e2e ac48/ac50 pin the same markers).
#[test]
fn apex_vitrine_and_panel_phase3_structure() {
    assert!(APEX_CONF.contains("proxy_pass http://127.0.0.1:8180/vitrine;"), "apex / must proxy to /vitrine");
    assert!(APEX_CONF.contains("^/i18n-[abcv]"), "i18n assets (incl. the vitrine dictionary i18n-v.js) proxied same-origin on the apex");
    assert!(APEX_CONF.contains("^/fonts/"), "vitrine webfonts proxied same-origin on the apex (PUB-4 #144)");
    assert!(CONF.contains("location ~ ^/fonts/"), "webfonts proxied same-origin on user subdomains: panel, home and vault share the vitrine look (PUB-6)");
    for id in ["id=\"vitrine\"", "id=\"vitrine-hero\"", "id=\"use-cases\"", "id=\"signin\""] {
        assert!(VITRINE_HTML.contains(id), "missing in vitrine.html: {id}");
    }
    assert!(VITRINE_HTML.contains("/*__API_BASE__*/") && VITRINE_HTML.contains("/*__CSRF__*/"), "vitrine placeholders must be substituted by the handler");
    assert!(!VITRINE_HTML.contains("/*__PANEL_KIND__*/"), "vitrine is not a panel shell");
    assert!(INDEX_HTML.contains("function skel("), "skeleton helper missing from the panel");
    assert!(INDEX_HTML.contains("skelOnce("), "list loaders must show skeletons while loading");
    assert!(INDEX_HTML.contains("ONBOARD.view === 'grid'"), "agent-grid step must re-render on language switch");
}

/// The i18n files are hand-merged Object.assign/I18N: one
/// forgotten comma breaks the WHOLE file (raw labels, bug 2026-11-04).
/// Locks brace balance + the presence of recent keys.
#[test]
fn i18n_files_balanced_and_complete() {
    let files = [
        ("../ui/i18n-a.js", include_str!("../ui/i18n-a.js")),
        ("../ui/i18n-b.js", include_str!("../ui/i18n-b.js")),
        ("../ui/i18n-c.js", include_str!("../ui/i18n-c.js")),
    ];
    for (f, s) in files {
        assert_eq!(s.matches('{').count(), s.matches('}').count(), "unbalanced braces in {f}");
    }
    let c = include_str!("../ui/i18n-c.js");
    assert_eq!(c.matches("redeploy_btn").count(), 12, "redeploy_btn present 12x in i18n-c.js");
    let a = include_str!("../ui/i18n-a.js");
    assert_eq!(a.matches("nav_resources").count(), 12, "nav_resources present 12x in i18n-a.js");
    assert_eq!(a.matches("reset_done_title").count(), 12, "reset_done_title present 12x in i18n-a.js");
    assert_eq!(a.matches("continue_btn").count(), 12, "continue_btn present 12x in i18n-a.js");
}

/// Every key used by the UI (data-i18n="..." or t('...')) must exist
/// in at least one i18n file — otherwise it renders raw (untranslated labels
/// bug on /auth/accept, 2026-11-04). t() falls back to I18N.en:
/// a key missing from the en block renders RAW (variable name) for every
/// language, except fr if the key only exists in fr (bug 2026-11-04:
/// 24 shares/defaults/username keys only in fr). We therefore require that
/// every key used by index.html AND home.html exists in an en block.
#[test]
fn i18n_keys_used_by_ui_exist() {
    fn ui_keys(html: &str) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        let mut rest = html;
        while let Some(p) = rest.find("data-i18n=\"") {
            let after = &rest[p + 11..];
            let end = after.find('"').expect("data-i18n without closing quote");
            keys.push(after[..end].to_string());
            rest = &after[end + 1..];
        }
        // data-i18n-placeholder="…" (index.html) and data-i18n-ph="…" (home.html)
        for attr in ["data-i18n-placeholder=\"", "data-i18n-ph=\""] {
            let mut rest = html;
            while let Some(p) = rest.find(attr) {
                let after = &rest[p + attr.len()..];
                let end = after.find('"').expect("placeholder without closing quote");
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
    // concatenates the content of ALL `en: { ... }` blocks of each file
    // (braces balanced by i18n_files_balanced_and_complete).
    fn en_blocks(files: &[&str]) -> String {
        let mut out = String::new();
        for &f in files {
            let mut rest: &str = f;
            // en block only at line start ("\n  en: {") — otherwise we
            // would match "token: {", "open: {"…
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
    assert!(missing.is_empty(), "keys used by the UI but missing from the en block (raw display guaranteed): {missing:?}");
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

// ---------- SEC-98 (#98): no platform credential to an app (ac131/ac132) ----------

/// One nginx directive: its words (quotes removed) and, for a block, its body.
struct Directive {
    words: Vec<String>,
    body: Option<Vec<Directive>>,
}

impl Directive {
    fn is(&self, words: &[&str]) -> bool {
        self.words == words
    }
    fn name(&self) -> &str {
        self.words.first().map_or("", String::as_str)
    }
}

/// Minimal nginx parser: comments, quotes, escapes, `${var}`, blocks.
fn parse_nginx(conf: &str) -> Result<Vec<Directive>, String> {
    let mut stack: Vec<(Vec<String>, Vec<Directive>)> = vec![(Vec::new(), Vec::new())];
    let (mut words, mut word): (Vec<String>, Option<String>) = (Vec::new(), None);
    let mut chars = conf.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // A quote opens a string only at the start of a word, like `#`.
            '"' | '\'' if word.is_none() => {
                let mut s = String::new();
                loop {
                    match chars.next().ok_or("unterminated string")? {
                        '\\' => s.extend(['\\', chars.next().ok_or("unterminated string")?]),
                        q if q == c => break,
                        o => s.push(o),
                    }
                }
                words.push(s);
            }
            '#' if word.is_none() => while chars.next_if(|&n| n != '\n').is_some() {},
            '\\' => word.get_or_insert_default().extend(['\\', chars.next().ok_or("trailing backslash")?]),
            '$' if chars.peek() == Some(&'{') => {
                let w = word.get_or_insert_default();
                w.push('$');
                loop {
                    let n = chars.next().ok_or("unterminated variable")?;
                    w.push(n);
                    if n == '}' {
                        break;
                    }
                }
            }
            ';' | '{' | '}' => {
                words.extend(word.take());
                match c {
                    ';' => {
                        let d = Directive { words: std::mem::take(&mut words), body: None };
                        stack.last_mut().unwrap().1.push(d);
                    }
                    '{' => stack.push((std::mem::take(&mut words), Vec::new())),
                    _ => {
                        let (head, body) = stack.pop().unwrap();
                        let parent = stack.last_mut().ok_or("unbalanced }")?;
                        if !words.is_empty() {
                            return Err(format!("missing ; after {words:?}"));
                        }
                        parent.1.push(Directive { words: head, body: Some(body) });
                    }
                }
            }
            c if c.is_whitespace() => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word.take());
    match stack.pop() {
        Some((_, top)) if stack.is_empty() && words.is_empty() => Ok(top),
        _ => Err("unbalanced block or missing ;".into()),
    }
}

/// The platform itself: exactly this address, optionally followed by `/path`.
fn is_platform(target: &str) -> bool {
    target
        .strip_prefix("http://127.0.0.1:8180")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// ac131 on one config file. Returns (violations, number of app proxy_pass).
fn lint_app_proxies(conf: &str) -> (Vec<String>, usize) {
    fn header_in_if(body: &[Directive], in_if: bool) -> bool {
        body.iter().any(|d| {
            (in_if && d.name() == "proxy_set_header")
                || d.body.as_ref().is_some_and(|b| header_in_if(b, in_if || d.name() == "if"))
        })
    }
    fn walk(body: &[Directive], location: Option<&Directive>, bad: &mut Vec<String>, apps: &mut usize) {
        for d in body {
            match d.name() {
                "fastcgi_pass" | "grpc_pass" | "uwsgi_pass" | "scgi_pass" => {
                    bad.push(format!("{} is not allowed", d.name()))
                }
                "proxy_pass" if !d.words.get(1).is_some_and(|t| is_platform(t)) => {
                    *apps += 1;
                    let at = location.map_or("no location".into(), |l| l.words.join(" "));
                    let direct = location.and_then(|l| l.body.as_deref()).unwrap_or(&[]);
                    for (name, value) in [("Cookie", "$oi_app_cookie"), ("Authorization", "")] {
                        // Any spelling counts: a second line would also be sent.
                        let set: Vec<_> = direct
                            .iter()
                            .filter(|h| h.name() == "proxy_set_header")
                            .filter(|h| h.words.get(1).is_some_and(|n| n.eq_ignore_ascii_case(name)))
                            .collect();
                        if set.len() != 1 || !set[0].is(&["proxy_set_header", name, value]) {
                            bad.push(format!("{at}: needs exactly one `proxy_set_header {name} \"{value}\";`"));
                        }
                    }
                    if header_in_if(direct, false) {
                        bad.push(format!("{at}: proxy_set_header inside an if"));
                    }
                }
                _ => {}
            }
            if let Some(b) = &d.body {
                walk(b, if d.name() == "location" { Some(d) } else { location }, bad, apps);
            }
        }
    }
    let top = match parse_nginx(conf) {
        Ok(top) => top,
        Err(e) => return (vec![format!("cannot parse: {e}")], 0),
    };
    let (mut bad, mut apps) = (Vec::new(), 0);
    walk(&top, None, &mut bad, &mut apps);
    if apps > 0 {
        let maps: Vec<_> = top
            .iter()
            .filter(|d| d.name() == "map" && d.words.last().is_some_and(|w| w == "$oi_app_cookie"))
            .filter_map(|d| d.body.as_ref())
            .collect();
        let defaults: Vec<_> =
            maps.iter().flat_map(|m| m.iter()).filter(|d| d.name() == "default").collect();
        if maps.len() != 1 || defaults.len() != 1 || !defaults[0].is(&["default", ""]) {
            bad.push("the $oi_app_cookie map must exist once, with `default \"\";`".into());
        }
    }
    (bad, apps)
}

/// ac131 on Rust source: no nginx route emitted outside the linted files.
fn emits_proxy_pass(src: &str) -> bool {
    src.lines().any(|l| l.contains("proxy_pass") && !l.trim_start().starts_with("//"))
}

fn files_under(dir: std::path::PathBuf, ext: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            out.extend(files_under(p, ext));
        } else if p.extension().is_some_and(|e| e == ext) {
            out.push(p);
        }
    }
    out
}

#[test]
fn ac131_apps_never_get_platform_credentials() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let confs = files_under(root.join("deploy/nginx"), "conf");
    assert!(confs.len() >= 3, "nginx templates not found");
    for path in confs {
        let (bad, _) = lint_app_proxies(&std::fs::read_to_string(&path).unwrap());
        assert!(bad.is_empty(), "{}: {bad:#?}", path.display());
    }
    let sources = files_under(root.join("src"), "rs");
    assert!(sources.len() >= 10, "sources not found");
    for path in sources {
        assert!(
            !emits_proxy_pass(&std::fs::read_to_string(&path).unwrap()),
            "{}: nginx routes live in deploy/nginx, where SEC-98 is checked",
            path.display()
        );
    }
}

#[test]
fn ac132_lint_rejects_bad_configs() {
    // The real file has the app routes the lint is about.
    assert!(lint_app_proxies(CONF).1 >= 2, "the two app locations must be seen");

    const MAP: &str = "map $oi_ck2 $oi_app_cookie { default \"\"; \"~^(?<c>a{2};.*)$\" $c; }\n";
    const COOKIE: &str = "proxy_set_header Cookie $oi_app_cookie;";
    const AUTH: &str = "proxy_set_header Authorization \"\";";
    let conf = |map: &str, body: &str| format!("{map}server {{ location / {{ {body} }} }}");
    let pass = "proxy_pass http://$app_upstream;";
    let in_if = "if ($app_upstream != \"\") { proxy_pass http://$app_upstream; }";

    for body in [
        format!("{COOKIE}\n{AUTH}\n{pass}"),
        format!("{COOKIE} {AUTH} {in_if}"),
        format!("# it's a {{ comment\n{COOKIE} {AUTH} {pass}"),
    ] {
        let got = lint_app_proxies(&conf(MAP, &body));
        assert!(got.0.is_empty() && got.1 == 1, "good config rejected: {body}: {got:?}");
    }
    for target in ["http://127.0.0.1:8180", "http://127.0.0.1:8180/panel?user=$ns_user"] {
        let got = lint_app_proxies(&conf("", &format!("proxy_pass {target};")));
        assert_eq!(got, (vec![], 0), "platform route rejected: {target}");
    }

    let strip = format!("{COOKIE} {AUTH}");
    let bad = [
        ("no strip", conf(MAP, pass)),
        ("no strip, in an if", conf(MAP, in_if)),
        ("cookie line only", conf(MAP, &format!("{COOKIE} {pass}"))),
        ("authorization line only", conf(MAP, &format!("{AUTH} {pass}"))),
        ("cookie line commented out", conf(MAP, &format!("# {COOKIE}\n{AUTH} {pass}"))),
        ("authorization line commented out", conf(MAP, &format!("{COOKIE}\n#{AUTH}\n{pass}"))),
        ("lines only in the if", conf(MAP, &format!("if ($a) {{ {strip} {pass} }}"))),
        ("one line also in an if", conf(MAP, &format!("{strip} if ($a) {{ {COOKIE} }} {pass}"))),
        ("other header in an if", conf(MAP, &format!("{strip} if ($a) {{ proxy_set_header X-A b; }} {pass}"))),
        ("other upstream variable", conf(MAP, "proxy_pass http://$other;")),
        ("quoted target", conf(MAP, "proxy_pass \"http://$app_upstream\";")),
        ("literal app address", conf(MAP, "proxy_pass http://127.0.0.2:30001;")),
        ("platform lookalike port", conf(MAP, "proxy_pass http://127.0.0.1:81800;")),
        ("platform address + variable", conf(MAP, "proxy_pass http://127.0.0.1:8180$x;")),
        ("platform address as userinfo", conf(MAP, "proxy_pass http://127.0.0.1:8180@127.0.0.2;")),
        ("raw cookie", conf(MAP, &format!("proxy_set_header Cookie $http_cookie; {AUTH} {pass}"))),
        ("raw authorization", conf(MAP, &format!("{COOKIE} proxy_set_header Authorization $http_authorization; {pass}"))),
        ("twice", conf(MAP, &format!("{strip} {COOKIE} {pass}"))),
        ("raw cookie added, odd case", conf(MAP, &format!("{strip} proxy_set_header cookie $http_cookie; {pass}"))),
        ("strip in the parent location", conf(MAP, &format!("{strip} location /x {{ {pass} }}"))),
        ("strip in another location", format!("{MAP}server {{ location /a {{ {strip} }} location /b {{ {pass} }} }}")),
        ("strip at server level", format!("{MAP}server {{ {strip} location / {{ {pass} }} }}")),
        ("new location next to a good one", format!("{MAP}server {{ location /a {{ {strip} {pass} }} location /b {{ {pass} }} }}")),
        ("no map", conf("", &format!("{strip} {pass}"))),
        ("map passes by default", conf(&MAP.replace("default \"\"", "default $oi_ck2"), &format!("{strip} {pass}"))),
        ("map without default", conf(&MAP.replace("default \"\";", ""), &format!("{strip} {pass}"))),
        ("map default commented out", conf(&MAP.replace("default", "\n#default\n"), &format!("{strip} {pass}"))),
        ("unbalanced", format!("{MAP}server {{ location / {{ {strip} {pass} }}")),
        ("fastcgi", conf(MAP, "fastcgi_pass 127.0.0.1:9000;")),
        ("grpc", conf(MAP, "grpc_pass 127.0.0.1:9000;")),
        ("uwsgi", conf(MAP, "uwsgi_pass 127.0.0.1:9000;")),
        ("scgi", conf(MAP, "scgi_pass 127.0.0.1:9000;")),
    ];
    for (label, conf) in bad {
        assert!(!lint_app_proxies(&conf).0.is_empty(), "bad config accepted: {label}\n{conf}");
    }

    assert!(emits_proxy_pass("    push(\"proxy_pass http://x;\");"));
    assert!(!emits_proxy_pass("    // proxy_pass is nginx business\n/// proxy_pass"));
}

// ---------- SEC-107 (#107): the page checked is the page served (ac175) ----------

fn lint_page_name(conf: &str) -> Vec<String> {
    let top = match parse_nginx(conf) {
        Ok(top) => top,
        Err(e) => return vec![format!("cannot parse: {e}")],
    };
    let mut bad = Vec::new();

    // `_` cannot be a site name (domain::validate_name).
    let maps: Vec<_> = top.iter().filter(|d| d.is(&["map", "$request_uri", "$path_site"])).collect();
    let want: [&[&str]; 3] =
        [&["~^/(?<s1>[a-z0-9-]+)(/|\\?|$)", "$s1"], &["~^/(\\?|$)", "index"], &["default", "_"]];
    let lines = maps.first().and_then(|m| m.body.as_deref()).unwrap_or(&[]);
    if maps.len() != 1 || lines.len() != 3 || !want.iter().all(|w| lines.iter().any(|l| l.is(w))) {
        bad.push("the $path_site map must be: plain first segment, bare root -> index, default _".into());
    }

    // The last server is the :443 one.
    let server = top.iter().filter(|d| d.is(&["server"])).next_back().and_then(|s| s.body.as_deref());
    let root = server.unwrap_or(&[]).iter().find(|d| d.is(&["location", "/"]));
    let guard = root.and_then(|l| l.body.as_deref()).unwrap_or(&[]).iter().any(|d| {
        d.is(&["if", "($path_site", "=", "_)"])
            && d.body.as_deref().is_some_and(|b| b.first().is_some_and(|r| r.is(&["return", "404"])))
    });
    if !guard {
        bad.push("location / must answer 404 when $path_site is _".into());
    }
    bad
}

#[test]
fn ac175_no_access_check_under_a_fallback_name() {
    assert_eq!(lint_page_name(CONF), Vec::<String>::new());

    for (from, to) in [
        ("    default _;", "    default index;"),
        ("    default _;", "    default other;"),
        ("    default _;", ""),
        ("    default _;", "    #default _;"),
        ("    default _;", "    default _;\n    ~^/ index;"),
        ("    ~^/(\\?|$) index;", "    ~^/ index;"),
        ("if ($path_site = _) {\n            return 404;\n        }", ""),
        ("if ($path_site = _) {", "if ($path_site = index) {"),
        ("if ($path_site = _) {\n            return 404;", "if ($path_site = _) {\n            #return 404;"),
    ] {
        assert_eq!(CONF.matches(from).count(), 1, "template changed, adapt this test: {from}");
        assert!(!lint_page_name(&CONF.replace(from, to)).is_empty(), "accepted: {from:?} -> {to:?}");
    }
}

/// ac124 (SEC-88): the vault stays off user origins. Every location of the
/// subdomain vhost that proxies to the backend is matched against the vault
/// paths, with `grep -P` standing in for the nginx regex engine.
#[test]
fn subdomain_vhost_never_routes_the_vault() {
    fn vault_routes(conf: &str) -> Vec<String> {
        let mut hits = Vec::new();
        for block in conf.split("location ").skip(1) {
            let head = block.split('{').next().unwrap().trim();
            let code: Vec<&str> = block.lines().map(str::trim).filter(|l| !l.starts_with('#')).collect();
            for pass in code.iter().filter(|l| l.contains("proxy_pass ") && l.contains("127.0.0.1:8180")) {
                let uri = pass.split("127.0.0.1:8180").nth(1).unwrap().trim_end_matches(';');
                let (modifier, pat) = head.split_once(' ').unwrap_or(("", head));
                for p in ["/secrets", "/secrets/", "/secrets/API_KEY/fill", "/panel/secrets", "/panel/secrets/"] {
                    let hit = match modifier {
                        "=" => pat == p,
                        "~" | "~*" => {
                            use std::io::Write;
                            let flag = if modifier == "~*" { "-qiP" } else { "-qP" };
                            let mut c = std::process::Command::new("grep").args([flag, "--", pat])
                                .stdin(std::process::Stdio::piped()).spawn().unwrap();
                            c.stdin.take().unwrap().write_all(p.as_bytes()).unwrap();
                            let code = c.wait().unwrap().code();
                            assert!(matches!(code, Some(0) | Some(1)), "grep cannot read {pat}");
                            code == Some(0)
                        }
                        _ => p.starts_with(pat),
                    };
                    if hit {
                        hits.push(format!("{head} -> {p}"));
                    }
                }
                // a rewritten or variable URI could reach the vault under another path
                if uri.contains("secrets") || (!uri.is_empty() && modifier != "=") {
                    hits.push(format!("{head} rewrites to {uri}"));
                }
            }
        }
        hits
    }
    assert!(CONF.matches("proxy_pass http://127.0.0.1:8180").count() > 5, "the lint reads the real vhost");
    assert_eq!(vault_routes(CONF), Vec::<String>::new(), "ac124: the vault must not be served on user subdomains");
    // the lint itself catches each way of opening a route
    for bad in [
        "location = /panel/secrets { proxy_pass http://127.0.0.1:8180; }",
        "location /panel { proxy_pass http://127.0.0.1:8180; }",
        "location ~ ^/(auth|secrets)(/|$) { proxy_pass http://127.0.0.1:8180; }",
        "location = /x { proxy_pass http://127.0.0.1:8180/secrets; }",
        "location /x/ { proxy_pass http://127.0.0.1:8180/; }",
    ] {
        assert!(!vault_routes(bad).is_empty(), "lint misses: {bad}");
    }
}
