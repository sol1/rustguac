//! Every route is either deliberately public or refuses bad credentials.
//!
//! Three checks against the real binary (audit 2027-01, route matrix):
//!
//! 1. Every `.route("...")` in src/main.rs is listed below as public or
//!    protected. A new route fails this test until someone decides which it
//!    is.
//! 2. Every protected route, with every method, refuses requests that carry
//!    no credential or a bad one (garbage, unknown, empty, disabled or expired
//!    key, unknown cookie). At least one method of each answers 401/403, which
//!    shows the path was matched and the auth layer ran; none answers 2xx or
//!    3xx.
//! 3. Odd spellings of protected paths (trailing slash, doubled slash, upper
//!    case, encoded slash, dot segment) never answer 2xx.
//!
//! It spawns the binary, so it lives in tests/ (see CLAUDE.md on
//! CARGO_BIN_EXE_). Plain HTTP over a TcpStream, so request lines go out
//! exactly as written.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Reachable without credentials on purpose. Each has its own check in the
/// code (a share token, a ticket, a page that logs in) or is harmless.
const PUBLIC: &[&str] = &[
    "/api/health",
    "/api/sessions/{id}/banner",
    "/api/sessions/{id}/print-job",
    "/client/{session_id}",
    "/ws/{session_id}",
    "/api/connect",
    "/",
    "/index.html",
    "/login",
    "/connections.html",
    "/addressbook.html",
    "/sessions.html",
    "/recordings.html",
    "/reports.html",
    "/admin.html",
    "/tokens.html",
    "/docs.html",
    "/api/auth/status",
    "/api/locales/{code}",
    "/theme-assets/{theme_id}/{*path}",
    "/auth/login",
    "/auth/callback",
    "/auth/logout",
];

const UUID: &str = "3f2b6c1e-8a4d-4f7e-9b1a-2c3d4e5f6a7b";

fn concrete(path: &str) -> String {
    path.replace("{id}", UUID)
        .replace("{session_id}", UUID)
        .replace("{email}", "nobody@example.com")
        .replace("{name}", "x.guac")
        .replace("{code}", "en")
        .replace("{scope}", "shared")
        .replace("{folder}", "f")
        .replace("{entry}", "e")
        .replace("{theme_id}", "x")
        .replace("{*path}", "y.css")
}

/// Route paths from src/main.rs, outside its test module.
fn routes_in_main() -> Vec<String> {
    let src = include_str!("../src/main.rs");
    let src = &src[..src.find("#[cfg(test)]\nmod tests").unwrap_or(src.len())];
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find(".route(") {
        rest = &rest[i + ".route(".len()..];
        let trimmed = rest.trim_start();
        if let Some(body) = trimmed.strip_prefix('"') {
            if let Some(end) = body.find('"') {
                out.push(body[..end].to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

struct Server {
    child: Child,
    port: u16,
    dir: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn rustguac(dir: &std::path::Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rustguac"));
    c.current_dir(dir).args(["--config", "config.toml"]);
    c
}

fn add_admin(dir: &std::path::Path, name: &str) -> String {
    let out = rustguac(dir)
        .args(["add-admin", "--name", name])
        .output()
        .expect("run add-admin");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("API Key:"))
        .map(|k| k.trim().to_string())
        .unwrap_or_else(|| panic!("no key in {stdout}"))
}

fn start(name: &str) -> (Server, Keys) {
    let dir =
        std::env::temp_dir().join(format!("rustguac-route-auth-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("rec")).unwrap();
    std::fs::create_dir_all(dir.join("none")).unwrap();
    let port = free_port();
    let static_path = concat!(env!("CARGO_MANIFEST_DIR"), "/static");
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "listen_addr = \"127.0.0.1:{port}\"\n\
             guacd_addr = \"127.0.0.1:{guacd}\"\n\
             recording_path = \"./rec\"\n\
             static_path = \"{static_path}\"\n\
             db_path = \"./rustguac.db\"\n\
             login_scripts_dir = \"./none\"\n\
             pre_connect_scripts_dir = \"./none\"\n",
            guacd = free_port(),
        ),
    )
    .unwrap();

    let valid = add_admin(&dir, "valid");
    let disabled = add_admin(&dir, "disabled");
    let expired = add_admin(&dir, "expired");
    assert!(rustguac(&dir)
        .args(["disable-admin", "--name", "disabled"])
        .output()
        .unwrap()
        .status
        .success());
    rusqlite::Connection::open(dir.join("rustguac.db"))
        .unwrap()
        .execute(
            "UPDATE admins SET expires_at = '2000-01-01T00:00:00Z' WHERE name = 'expired'",
            [],
        )
        .unwrap();

    let child = rustguac(&dir)
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let server = Server { child, port, dir };
    let deadline = Instant::now() + Duration::from_secs(30);
    while request(port, "GET", "/api/health", &[]).0 != 200 {
        assert!(Instant::now() < deadline, "server did not come up");
        std::thread::sleep(Duration::from_millis(100));
    }
    (
        server,
        Keys {
            valid,
            disabled,
            expired,
        },
    )
}

struct Keys {
    valid: String,
    disabled: String,
    expired: String,
}

/// One HTTP/1.1 request, written exactly as given. Returns (status, body).
fn request(port: u16, method: &str, path: &str, headers: &[(&str, String)]) -> (u16, String) {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return (0, String::new());
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = if matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        "{}"
    } else {
        ""
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    if s.write_all(req.as_bytes()).is_err() {
        return (0, String::new());
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// Whether an answer came from a route's handler: not 401 (auth), 405 (no
/// such method on the route) or a failed request, and a 404 only with the
/// JSON error body handlers send, never the empty one of the static-file
/// fallback that answers paths no route matches.
fn reached_handler(status: u16, body: &str) -> bool {
    match status {
        0 | 401 | 405 => false,
        404 => body.trim_start().starts_with('{'),
        _ => true,
    }
}

#[test]
fn reached_handler_needs_more_than_a_non_401() {
    assert!(!reached_handler(404, ""));
    assert!(!reached_handler(405, ""));
    assert!(!reached_handler(401, "{\"error\":\"x\"}"));
    assert!(reached_handler(404, "{\"error\":\"session not found\"}"));
    assert!(reached_handler(400, ""));
    assert!(reached_handler(200, ""));
}

#[test]
fn every_route_is_classified() {
    let unclassified: Vec<String> = routes_in_main()
        .into_iter()
        .filter(|r| !PUBLIC.contains(&r.as_str()))
        .filter(|r| !r.starts_with("/api/"))
        .collect();
    // Everything outside /api/ must be listed as public; a page or asset
    // route that needs a login belongs under /api/ or in this list with a
    // note on its own check.
    assert!(
        unclassified.is_empty(),
        "routes outside /api/ that are not in PUBLIC: {unclassified:?}"
    );
    for p in PUBLIC {
        assert!(
            routes_in_main().iter().any(|r| r == p),
            "PUBLIC lists {p}, which src/main.rs no longer routes"
        );
    }
}

#[test]
fn protected_routes_refuse_bad_credentials() {
    let (server, keys) = start("creds");
    let port = server.port;
    let bad: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("none", vec![]),
        ("garbage", vec![("Authorization", "Bearer garbage".into())]),
        (
            "hex64",
            vec![("Authorization", format!("Bearer {}", "ab".repeat(32)))],
        ),
        (
            "unknown user token",
            vec![("Authorization", format!("Bearer rgu_{}", "cd".repeat(32)))],
        ),
        ("empty bearer", vec![("Authorization", "Bearer ".into())]),
        ("empty X-API-Key", vec![("X-API-Key", String::new())]),
        (
            "disabled key",
            vec![("Authorization", format!("Bearer {}", keys.disabled))],
        ),
        (
            "disabled key, X-API-Key",
            vec![("X-API-Key", keys.disabled.clone())],
        ),
        (
            "expired key",
            vec![("Authorization", format!("Bearer {}", keys.expired))],
        ),
        (
            "garbage cookie",
            vec![("Cookie", "rustguac_session=zzz".into())],
        ),
        (
            "unknown cookie",
            vec![("Cookie", format!("rustguac_session={}", "ef".repeat(32)))],
        ),
    ];
    let protected: Vec<String> = routes_in_main()
        .into_iter()
        .filter(|r| !PUBLIC.contains(&r.as_str()))
        .collect();
    assert!(protected.len() > 50, "found only {protected:?}");

    let mut failures = Vec::new();
    let mut refusal_bodies = std::collections::BTreeSet::new();
    for route in &protected {
        let path = concrete(route);
        for (label, headers) in &bad {
            let mut refused = false;
            for method in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
                let (status, body) = request(port, method, &path, headers);
                if (200..400).contains(&status) || status == 0 {
                    failures.push(format!("{method} {path} [{label}] -> {status}"));
                }
                if status == 401 || status == 403 {
                    refused = true;
                }
                if status == 401 {
                    refusal_bodies.insert(body);
                }
            }
            if !refused {
                failures.push(format!("{path} [{label}]: no method answered 401/403"));
            }
        }
        // The valid key must reach the handler on some method, or the sweep
        // above proved nothing about this path. 401 is the auth layer, 405
        // the router refusing the method, and a 404 can be the router not
        // matching the path (the static-file fallback), so none of those
        // counts (audit 2027-01, review of the route matrix).
        let auth = vec![("Authorization", format!("Bearer {}", keys.valid))];
        let answers: Vec<(&str, u16, String)> = ["GET", "POST", "PUT", "DELETE", "PATCH"]
            .iter()
            .map(|m| {
                let (status, body) = request(port, m, &path, &auth);
                (*m, status, body)
            })
            .collect();
        // A handler may itself answer 401 (a route for signed-in users
        // that an API key cannot use); that is told from the auth layer by
        // its body.
        let handler_401 = |status: u16, body: &String| {
            status == 401 && !body.is_empty() && !refusal_bodies.contains(body)
        };
        if !answers
            .iter()
            .any(|(_, status, body)| reached_handler(*status, body) || handler_401(*status, body))
        {
            failures.push(format!(
                "{path}: a valid admin key never reached a handler: {:?}",
                answers
                    .iter()
                    .map(|(m, s, _)| format!("{m} {s}"))
                    .collect::<Vec<_>>()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    // The 401 bodies still differ by credential kind (audit 2027-01 A-5,
    // Low, planned for 1.18). Once they are one body, assert
    // refusal_bodies.len() == 1 here.
    let _ = refusal_bodies;
}

#[test]
fn odd_spellings_of_protected_paths_are_not_served() {
    let (server, _keys) = start("paths");
    let port = server.port;
    let mut failures = Vec::new();
    for route in routes_in_main()
        .into_iter()
        .filter(|r| !PUBLIC.contains(&r.as_str()))
    {
        let path = concrete(&route);
        let variants = [
            format!("{path}/"),
            format!("/{path}"),
            path.to_uppercase(),
            path.replacen("/api/", "/api%2f", 1),
            path.replacen("/api/", "/%61pi/", 1),
            path.replacen("/api/", "/api/./", 1),
        ];
        for v in variants {
            for method in ["GET", "POST"] {
                let (status, _) = request(port, method, &v, &[]);
                if (200..300).contains(&status) {
                    failures.push(format!("{method} {v} -> {status}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
