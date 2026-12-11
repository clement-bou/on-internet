//! SEC-98 (#98): hosted apps must not receive platform credentials.
//!
//! Runs the versioned nginx template in a real nginx (rootless podman, host
//! network) between a test client and two local stubs, "app" and "platform",
//! that record the headers they get. Local only: no VPS, no SSH, no real
//! credential. The CI runner is a shared machine: ports are picked free, the
//! container name is unique, and the container is removed on drop (`--timeout`
//! stops it even if the test process is killed).
//!
//! Spec: on-internet-doc/specs/SEC-98-app-credentials.md (ac125-ac130).
//! Also SEC-107 (#107, specs/SEC-107-private-pages.md): ac170, ac171.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONF: &str = include_str!("../deploy/nginx/on-internet-subdomains.conf");
/// Same minor version as production, pinned by digest: the test runs with host
/// networking on the CI runner that holds the deploy key, so a floating tag
/// must not pick the binary (PR #102 review). Digest from
/// `podman image inspect nginx:1.28-alpine --format '{{.Digest}}'`; it matches
/// the published amd64 manifest digest of tag `1.28-alpine` on Docker Hub
/// (pushed 2026-03-25, still current on 2026-12-09). To re-pin:
/// `podman pull docker.io/library/nginx:1.28-alpine && podman image inspect \
///   nginx:1.28-alpine --format '{{.Digest}}'`.
const IMAGE: &str =
    "docker.io/library/nginx:1.28-alpine@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3";
const HOST: &str = "alice.on-internet.cloud";
const COOKIE_STRIP: &str = "proxy_set_header Cookie $oi_app_cookie;";
const AUTH_STRIP: &str = "proxy_set_header Authorization \"\";";

const SESSION: &str = "on-internet_session";
const DUMMY_COOKIE: &str = "dummycookie98";
const DUMMY_AUTH: &str = "dummyauth98";

/// Fixture pages under /var/www/on-internet/alice (SEC-107). "priv" is the one
/// private name: the platform stub refuses it unless `x-test-grant` is sent.
const FILES: &[(&str, &str)] = &[
    ("priv/index.html", "private-file"),
    ("priv/page.html", "private-file"),
    ("index/index.html", "public-file"),
    ("pub/index.html", "public-file"),
    ("pub/page.html", "public-file"),
    ("pub/a b.html", "public-file"),
    ("pub/\u{e9}.html", "public-file"),
];

/// Every route that ends in an app (ac125).
const APP_PATHS: &[&str] = &[
    "/demo/",
    "/demo/page?q=1",
    "/demo-pv/",
    "/demo/mcp",
    "/demo/mcp/",
    "/demo-pv/mcp",
    "/demo/mcp/sub",
];

static SEQ: AtomicU32 = AtomicU32::new(0);

// ---------- Stub HTTP server ----------

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    /// Names lowercased; values decoded byte for byte (latin-1).
    headers: Vec<(String, String)>,
}

impl Seen {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }
}

struct Stub {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Stub {
    /// Answers 200 + `tag`, after recording the request. With `x-test-deny` on
    /// an auth path it answers that status instead (the platform refusing).
    fn start(tag: &'static str) -> Stub {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || serve(conn, tag, &log));
            }
        });
        Stub { addr, seen }
    }

    fn by_id(&self, id: &str) -> Vec<Seen> {
        let seen = self.seen.lock().unwrap();
        seen.iter().filter(|s| s.all("x-test-id") == [id]).cloned().collect()
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn serve(mut conn: TcpStream, tag: &str, log: &Mutex<Vec<Seen>>) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    let text = latin1(&buf);
    let mut lines = text.split("\r\n\r\n").next().unwrap().split("\r\n");
    let path = lines.next().and_then(|l| l.split(' ').nth(1)).unwrap_or("").to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim_matches([' ', '\t']).to_string()))
        .collect();
    let seen = Seen { path, headers };
    let status = match seen.all("x-test-deny").first() {
        Some(s) if is_auth_subrequest(&seen.path) => s.to_string(),
        None if is_auth_subrequest(&seen.path)
            && seen.path.ends_with("&site=priv")
            && seen.all("x-test-grant").is_empty() =>
        {
            "403".to_string()
        }
        _ => "200".to_string(),
    };
    log.lock().unwrap().push(seen);
    let _ = conn.write_all(
        format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}", tag.len())
            .as_bytes(),
    );
}

fn is_auth_subrequest(path: &str) -> bool {
    ["/auth/site-access?", "/auth/site-access-bearer?", "/auth/ns-access?"]
        .iter()
        .any(|p| path.starts_with(p))
}

// ---------- nginx in podman ----------

struct Rig {
    port: u16,
    name: String,
    podman: String,
    child: Child,
    dir: PathBuf,
    app: Stub,
    platform: Stub,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = Command::new(&self.podman)
            .args(["rm", "-f", "-i", "-t", "0", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Replaces `from`, which must occur exactly `count` times.
fn swap(conf: &str, from: &str, to: &str, count: usize) -> String {
    assert_eq!(conf.matches(from).count(), count, "template changed, adapt this test: {from}");
    conf.replace(from, to)
}

/// The template, minus what only exists on the VPS (TLS, ports, log dir).
fn localize(conf: &str, port: u16, platform: SocketAddr) -> String {
    let c = swap(conf, "listen 80;", "listen unix:/tmp/redirect.sock;", 1);
    let c = swap(&c, "listen 443 ssl;", &format!("listen 127.0.0.1:{port};"), 1);
    let c = swap(&c, "    ssl_certificate /", "    #", 1);
    let c = swap(&c, "    ssl_certificate_key /", "    #", 1);
    let c = swap(&c, "access_log /var/log/nginx/sites/$ns_user.$path_site.access.log;", "access_log off;", 1);
    // Every platform address goes to the stub, however many there are.
    let n = c.matches("proxy_pass http://127.0.0.1:8180").count();
    assert!(n > 0);
    let c = swap(&c, "127.0.0.1:8180", &platform.to_string(), n);
    assert_eq!(c.matches("include ").count(), 1, "unexpected include in the template");
    format!(
        "pid /tmp/nginx.pid;\nerror_log stderr warn;\nevents {{}}\nhttp {{\naccess_log off;\n{c}\n}}\n"
    )
}

impl Rig {
    fn new(conf: &str) -> Rig {
        // No skip without podman: a silent skip would hide a leak (ac130).
        Rig::start("podman", conf).unwrap_or_else(|e| panic!("nginx in podman is required: {e}"))
    }

    fn start(podman: &str, conf: &str) -> Result<Rig, String> {
        let mut last = String::new();
        // Another process may take the free port before nginx does: retry.
        for _ in 0..3 {
            match Rig::try_start(podman, conf) {
                Ok(rig) => return Ok(rig),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn try_start(podman: &str, conf: &str) -> Result<Rig, String> {
        let (app, platform) = (Stub::start("app-stub"), Stub::start("platform-stub"));
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let name = format!("oi-sec98-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(&name);
        let _ = std::fs::remove_dir_all(&dir); // leftover of a killed run
        std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("nginx.conf"), localize(conf, port, platform.addr)).unwrap();
        let map = format!(
            "map \"$host|$path_site\" $app_upstream {{\n default \"\";\n \"{HOST}|demo\" {a};\n \"{HOST}|demo-pv\" {a};\n}}\n",
            a = app.addr
        );
        std::fs::write(dir.join("apps.map"), map).unwrap();
        for (file, text) in FILES {
            let path = dir.join("www").join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let mount = |file: &str, to: &str| format!("{}:{to}:ro", dir.join(file).display());
        let child = Command::new(podman)
            .args(["run", "--rm", "--name", &name, "--network", "host", "--timeout", "300"])
            .args(["--security-opt", "label=disable"])
            .args(["-v", &mount("nginx.conf", "/etc/nginx/nginx.conf")])
            .args(["-v", &mount("apps.map", "/etc/nginx/on-internet-apps.map")])
            .args(["-v", &mount("www", "/var/www/on-internet/alice")])
            .args(["--entrypoint", "nginx", IMAGE, "-g", "daemon off;"])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn();
        let child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("cannot run {podman}: {e}"));
            }
        };
        let mut rig = Rig { port, name, podman: podman.into(), child, dir, app, platform };
        // Generous: the first run may pull the image.
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            // Ready once OUR platform stub got the probe through it.
            if let Ok(res) = rig.try_send("/healthz", &[]) {
                if !rig.platform.by_id(&res.id).is_empty() {
                    return Ok(rig);
                }
            }
            let exited = !matches!(rig.child.try_wait(), Ok(None));
            if exited || Instant::now() > deadline {
                let log = std::fs::read_to_string(rig.dir.join("log")).unwrap_or_default();
                return Err(format!("nginx did not start (exited: {exited}): {log}"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn try_send(&self, path: &str, headers: &[(&str, &str)]) -> std::io::Result<Res> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed).to_string();
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nX-Test-Id: {id}\r\n");
        for (n, v) in headers {
            req.push_str(&format!("{n}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut conn = TcpStream::connect(("127.0.0.1", self.port))?;
        conn.set_read_timeout(Some(Duration::from_secs(15)))?;
        conn.write_all(req.as_bytes())?;
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw)?;
        let text = latin1(&raw);
        let status = text.split(' ').nth(1).unwrap_or("").to_string();
        Ok(Res { id, status, text })
    }

    fn send(&self, path: &str, headers: &[(&str, &str)]) -> Res {
        self.try_send(path, headers).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// Sends a request that must reach the app; returns what the app got.
    fn via_app(&self, path: &str, headers: &[(&str, &str)]) -> Seen {
        let res = self.send(path, headers);
        assert!(
            res.status == "200" && res.text.ends_with("app-stub"),
            "{path} {headers:?} did not reach the app: {}",
            res.text
        );
        let mut seen = self.app.by_id(&res.id);
        assert_eq!(seen.len(), 1, "{path}: exactly one app request expected");
        seen.remove(0)
    }
}

struct Res {
    id: String,
    status: String,
    text: String,
}

// ---------- Cases ----------

type Headers = Vec<(&'static str, String)>;

fn refs(h: &Headers) -> Vec<(&str, &str)> {
    h.iter().map(|(n, v)| (*n, v.as_str())).collect()
}

/// (label, headers): the session cookie in every position and spelling (ac125).
fn cookie_cases() -> Vec<(&'static str, Headers)> {
    let s = format!("{SESSION}={DUMMY_COOKIE}");
    let ck = |v: String| vec![("Cookie", v)];
    let big = "v".repeat(6500);
    vec![
        ("alone", ck(s.clone())),
        ("first", ck(format!("{s}; a=1; b=2"))),
        ("middle", ck(format!("a=1; {s}; b=2"))),
        ("last", ck(format!("a=1; b=2; {s}"))),
        ("trailing separator", ck(format!("a=1; {s};"))),
        ("twice", ck(format!("{s}; a=1; {s}"))),
        ("twice in a row", ck(format!("a=1; {s}; {s}"))),
        ("three times", ck(format!("{s}; a=1; {s}; b=2; {s}"))),
        ("four times", ck(format!("{s}; {s}; {s}; {s}"))),
        ("two headers", vec![("Cookie", "a=1".into()), ("Cookie", s.clone())]),
        ("three headers", vec![("Cookie", s.clone()), ("cookie", s.clone()), ("COOKIE", "a=1".into())]),
        ("no spaces", ck(format!("a=1;{s};b=2"))),
        ("extra spaces", ck(format!("a=1;   {SESSION}  =  {DUMMY_COOKIE}  ; b=2"))),
        ("tabs", ck(format!("a=1;\t{SESSION}\t=\t{DUMMY_COOKIE}\t; b=2"))),
        ("empty parts", ck(format!(";; ;{s};; ;"))),
        ("upper case", ck(format!("a=1; ON-INTERNET_SESSION={DUMMY_COOKIE}"))),
        ("mixed case", ck(format!("On-Internet_Session={DUMMY_COOKIE}; a=1"))),
        ("quoted session value", ck(format!("a=1; {SESSION}=\"{DUMMY_COOKIE}\"; b=2"))),
        ("inside a quoted value", ck(format!("a=\"x; {s}; y\"; b=2"))),
        ("starting a quoted value", ck(format!("a=\"{s}\"; b=2"))),
        ("inside another value", ck(format!("a={s}; b=2"))),
        ("suffix of another name", ck(format!("x{s}; b=2"))),
        ("prefix of another name", ck(format!("{SESSION}2={DUMMY_COOKIE}; b=2"))),
        ("large, last", ck(format!("a={big}; {s}"))),
        ("large, first", ck(format!("{s}; a={big}"))),
        ("non-ASCII", ck(format!("a=\u{e9}\u{4e2d}; {s}; b=\u{1f600}"))),
    ]
}

fn auth_cases() -> Vec<(&'static str, Headers)> {
    let one = |v: String| vec![("Authorization", v)];
    vec![
        ("bearer", one(format!("Bearer {DUMMY_AUTH}"))),
        ("lower case bearer", vec![("authorization", format!("bearer {DUMMY_AUTH}"))]),
        ("basic", one(format!("Basic {DUMMY_AUTH}"))),
        ("unknown scheme", one(format!("X-Custom {DUMMY_AUTH}"))),
        ("no scheme", one(DUMMY_AUTH.into())),
    ]
}

/// ac125 oracle: what leaked into any header the app received.
fn cookie_leak(seen: &Seen) -> bool {
    seen.headers.iter().any(|(n, v)| {
        let h = format!("{n}: {v}").to_ascii_lowercase();
        h.contains(SESSION) || h.contains(DUMMY_COOKIE)
    })
}

/// ac128 oracle.
fn auth_leak(seen: &Seen) -> bool {
    !seen.all("authorization").is_empty() || seen.headers.iter().any(|(_, v)| v.contains(DUMMY_AUTH))
}

/// Runs every case on every app path; returns the ones that leak.
fn leaks(rig: &Rig, cases: &[(&'static str, Headers)], oracle: fn(&Seen) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for path in APP_PATHS {
        for (label, headers) in cases {
            if oracle(&rig.via_app(path, &refs(headers))) {
                out.push(format!("{path} ({label})"));
            }
        }
    }
    out
}

fn cookie_pairs(v: &str) -> Vec<&str> {
    v.split(';').map(|p| p.trim()).filter(|p| !p.is_empty()).collect()
}

// ---------- Acceptance criteria ----------

#[test]
fn ac125_session_cookie_never_reaches_an_app() {
    let rig = Rig::new(CONF);
    let bad = leaks(&rig, &cookie_cases(), cookie_leak);
    assert!(bad.is_empty(), "session cookie reached the app: {bad:#?}");
}

#[test]
fn ac126_app_cookies_are_kept() {
    let rig = Rig::new(CONF);
    let s = format!("{SESSION}={DUMMY_COOKIE}");
    let mut bad = Vec::new();
    for path in APP_PATHS {
        // At most two session cookies: the app's own cookies survive, in order.
        for (sent, want) in [
            (format!("{s}; a=1; b=\"q r\""), vec!["a=1", "b=\"q r\""]),
            (format!("a=1; {s}; b=2"), vec!["a=1", "b=2"]),
            (format!("a=1; b=2; {s}"), vec!["a=1", "b=2"]),
            (format!("{s}; a=1; {s}; b=2=x"), vec!["a=1", "b=2=x"]),
            (format!("b=2;{s};{s};a=1;flag"), vec!["b=2", "a=1", "flag"]),
            (format!("a=1; ON-INTERNET_SESSION = {DUMMY_COOKIE}; a=1"), vec!["a=1", "a=1"]),
        ] {
            let seen = rig.via_app(path, &[("Cookie", &sent)]);
            let got = seen.all("cookie");
            if got.len() != 1 || cookie_pairs(got[0]) != want {
                bad.push(format!("{path} sent [{sent}] got {got:?}"));
            }
        }
        // Split headers: nothing lost either.
        let seen = rig.via_app(path, &[("Cookie", "a=1"), ("Cookie", &s), ("Cookie", "b=2")]);
        if cookie_pairs(&seen.all("cookie").join(";")) != ["a=1", "b=2"] {
            bad.push(format!("{path} split headers got {:?}", seen.all("cookie")));
        }
        // No session cookie: byte for byte the same.
        let big = format!("big={}", "v".repeat(7000));
        for sent in ["a=1; b=2", "a=1;b=2;", "oi_theme=dark", "a=\"x; y\";  b = 2", "session=1", big.as_str()] {
            let seen = rig.via_app(path, &[("Cookie", sent)]);
            if seen.all("cookie") != [sent] {
                bad.push(format!("{path} sent [{sent}] got {:?}", seen.all("cookie")));
            }
        }
        // No cookie at all: no header invented.
        if !rig.via_app(path, &[]).all("cookie").is_empty() {
            bad.push(format!("{path}: Cookie header out of nowhere"));
        }
    }
    assert!(bad.is_empty(), "app cookies altered: {bad:#?}");
}

#[test]
fn ac127_three_session_cookies_drop_all_cookies() {
    let rig = Rig::new(CONF);
    let s = format!("{SESSION}={DUMMY_COOKIE}");
    for path in APP_PATHS {
        for sent in [format!("a=1; {s}; {s}; {s}; b=2"), format!("a=1; {s}; {s}; x{s}")] {
            // via_app: the request itself is still served.
            let seen = rig.via_app(path, &[("Cookie", &sent)]);
            assert!(seen.all("cookie").is_empty(), "{path}: {:?}", seen.all("cookie"));
        }
    }
}

#[test]
fn ac128_authorization_never_reaches_an_app() {
    let rig = Rig::new(CONF);
    let bad = leaks(&rig, &auth_cases(), auth_leak);
    assert!(bad.is_empty(), "Authorization reached the app: {bad:#?}");
}

#[test]
fn ac129_access_control_still_gets_the_credentials() {
    let rig = Rig::new(CONF);
    let cookie = format!("a=1; {SESSION}={DUMMY_COOKIE}; b=2");
    let auth = format!("Bearer {DUMMY_AUTH}");
    let creds = [("Cookie", cookie.as_str()), ("Authorization", auth.as_str())];
    let platform_got = |id: &str, prefix: &str| {
        let seen: Vec<Seen> =
            rig.platform.by_id(id).into_iter().filter(|s| s.path.starts_with(prefix)).collect();
        assert_eq!(seen.len(), 1, "one platform request on {prefix} expected");
        assert_eq!(seen[0].all("cookie"), [cookie.as_str()], "{prefix}");
        assert_eq!(seen[0].all("authorization"), [auth.as_str()], "{prefix}");
    };

    // Platform locations.
    for path in ["/panel", "/auth/me", "/auth/sessions", "/users", "/home", "/"] {
        let res = rig.send(path, &creds);
        assert!(res.text.ends_with("platform-stub"), "{path}: {}", res.text);
        platform_got(&res.id, if path == "/" { "/home" } else { path });
    }

    for path in APP_PATHS {
        // The auth subrequest, when access is granted...
        let bearer_gate = ["/mcp", "/mcp/"].iter().any(|e| path.ends_with(e));
        let gate = if bearer_gate { "/auth/site-access-bearer?" } else { "/auth/site-access?" };
        let res = rig.send(path, &creds);
        assert!(res.text.ends_with("app-stub"), "{path}: {}", res.text);
        platform_got(&res.id, gate);

        // ...and when it is refused: the app sees nothing.
        for deny in ["401", "403"] {
            let mut headers = creds.to_vec();
            headers.push(("X-Test-Deny", deny));
            let res = rig.send(path, &headers);
            assert!(!res.text.contains("app-stub"), "{path} {deny}: {}", res.text);
            platform_got(&res.id, gate);
            assert!(rig.app.by_id(&res.id).is_empty(), "{path} {deny}: the app was called");
        }
    }
}

#[test]
fn ac130_the_test_can_see_a_leak() {
    // Same requests, strip lines removed: every one must be caught.
    let conf = swap(CONF, COOKIE_STRIP, "", 2);
    let conf = swap(&conf, AUTH_STRIP, "", 2);
    let rig = Rig::new(&conf);
    for (cases, oracle) in [
        (cookie_cases(), cookie_leak as fn(&Seen) -> bool),
        (auth_cases(), auth_leak),
    ] {
        let found = leaks(&rig, &cases, oracle);
        assert_eq!(found.len(), APP_PATHS.len() * cases.len(), "leaks missed, only saw: {found:#?}");
    }
    // And the dummy values really arrive.
    for path in APP_PATHS {
        let cookie = format!("{SESSION}={DUMMY_COOKIE}");
        let seen = rig.via_app(path, &[("Cookie", &cookie), ("Authorization", DUMMY_AUTH)]);
        let got: HashMap<_, _> = seen.headers.into_iter().collect();
        assert!(got["cookie"].contains(DUMMY_COOKIE) && got["authorization"].contains(DUMMY_AUTH));
    }
}

#[test]
fn ac130_no_podman_is_a_failure_not_a_skip() {
    assert!(Rig::start("/nonexistent/podman", CONF).is_err());
}

// ---------- SEC-107 (#107): the page checked is the page served ----------

const GRANT: (&str, &str) = ("X-Test-Grant", "1");

/// What a request reached: hosted files by their text, apps by their stub.
fn served(rig: &Rig, res: &Res) -> bool {
    res.text.contains("private-file") || res.text.contains("public-file") || !rig.app.by_id(&res.id).is_empty()
}

/// `seg` with the characters selected by each bit mask percent-encoded.
fn encodings(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    for mask in 1..1u32 << seg.len() {
        let enc = |upper: bool| -> String {
            seg.bytes()
                .enumerate()
                .map(|(i, b)| match (mask >> i & 1, upper) {
                    (0, _) => (b as char).to_string(),
                    (_, true) => format!("%{b:02X}"),
                    _ => format!("%{b:02x}"),
                })
                .collect()
        };
        out.extend([enc(false), enc(true)]);
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn ac170_an_unclear_page_name_is_refused() {
    let rig = Rig::new(CONF);
    // Control: the private files and the app are there, and the stub guards them.
    for path in ["/priv/", "/priv/page.html"] {
        assert!(rig.send(path, &[GRANT]).text.ends_with("private-file"), "{path} with access");
        assert!(!served(&rig, &rig.send(path, &[])), "{path} without access");
    }
    rig.via_app("/demo/", &[]);

    let mut paths = Vec::new();
    for (seg, rests) in [
        ("priv", &["/", "/page.html", "/index.html", "", "/page.html?q=1"][..]),
        ("demo", &["/", "/mcp", "/mcp/", "/page?q=1"][..]),
    ] {
        let firsts = encodings(seg).into_iter().chain(
            ["%2f", "%2F", "./", "../", "%2e/", "%2E%2e/", "/", "//", "%2f%2e%2e%2f"].map(|p| format!("{p}{seg}")),
        );
        for first in firsts {
            paths.extend(rests.iter().map(|rest| format!("/{first}{rest}")));
        }
        for sep in ["%2f", "%2F", "%5c", "#/", "#"] {
            paths.push(format!("/{seg}{sep}"));
            paths.push(format!("/{seg}{sep}page.html"));
        }
        paths.push(format!("/_/../{seg}/page.html"));
        paths.push(format!("/%2e%2e/_/%2e%2e/{seg}/page.html"));
    }
    let mut bad = Vec::new();
    for path in &paths {
        // Even a caller with access to the page: the name is refused as such.
        for headers in [&[][..], &[GRANT][..]] {
            let res = rig.send(path, headers);
            if served(&rig, &res) || res.status.starts_with('3') {
                bad.push(format!("{path} {headers:?}: {}", res.status));
            }
        }
    }
    assert!(bad.is_empty(), "{} of {} requests were served: {bad:#?}", bad.len(), 2 * paths.len());
}

#[test]
fn ac171_a_plain_page_name_is_served_as_today() {
    let rig = Rig::new(CONF);
    let checked = |res: &Res, want: &str| {
        let seen = rig.platform.by_id(&res.id);
        let sites: Vec<_> = seen
            .iter()
            .filter(|s| s.path.starts_with("/auth/site-access"))
            .filter_map(|s| s.path.split("&site=").nth(1))
            .collect();
        // Index files make nginx check again after its internal redirect.
        assert!(!sites.is_empty() && sites.iter().all(|s| *s == want), "{want}: {sites:?}");
    };
    for path in [
        "/pub/",
        "/pub/?q=1",
        "/pub/page.html",
        "/pub/p%61ge.html",
        "/pub/a%20b.html",
        "/pub/%C3%A9.html",
        "/pub/page.html?q=%41&r=a/b",
        "/pub/page.html?/priv/",
    ] {
        let res = rig.send(path, &[]);
        assert!(res.status == "200" && res.text.ends_with("public-file"), "{path}: {}", res.text);
        checked(&res, "pub");
    }
    // No trailing slash: nginx's usual redirect to the directory.
    for path in ["/pub", "/pub?q=1"] {
        let res = rig.send(path, &[]);
        assert_eq!(res.status, "301", "{path}");
        checked(&res, "pub");
    }
    for (path, site) in [("/demo/p%61ge?q=%41", "demo"), ("/demo-pv/", "demo-pv"), ("/demo/mcp", "demo")] {
        let res = rig.send(path, &[]);
        assert!(res.text.ends_with("app-stub"), "{path}: {}", res.text);
        checked(&res, site);
    }
    // The bare root stays the dashboard, named "index" when it is refused.
    for path in ["/", "/?q=1"] {
        let res = rig.send(path, &[]);
        assert!(rig.platform.by_id(&res.id).iter().any(|s| s.path.starts_with("/home?")), "{path}");
        let res = rig.send(path, &[("X-Test-Deny", "403")]);
        let seen = rig.platform.by_id(&res.id);
        assert!(seen.iter().any(|s| s.path == "/auth/private-landing?user=alice&site=index"), "{path}: {seen:?}");
    }
    // Platform-owned locations are not pages.
    for path in ["/favicon.ico", "/favicon.svg", "/.well-known/oauth-protected-resource"] {
        assert!(rig.send(path, &[]).text.ends_with("platform-stub"), "{path}");
    }
}
