//! `http_header_timeout_secs`: connections that never finish a request head
//! are closed, while WebSocket sessions live on (audit 2027-01, P21).
//! `http_body_timeout_secs` and the HTTP/2 idle limit: a trickled request
//! body, or an HTTP/2 connection left idle, is closed too, while a body that
//! arrives in time and a request in progress are not (review of P21).
//!
//! Before the fix neither listener timed the request head, so an idle or
//! trickling connection held a task and a file descriptor for as long as the
//! client liked, and enough of them ran rustguac out of descriptors. This
//! runs the real binary, since the listener setup lives in `serve`.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Scratch directory and the server running in it, both cleaned up on drop
/// so a failing test leaves nothing behind.
struct Server {
    dir: std::path::PathBuf,
    child: Child,
    addr: String,
    key: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start(guacd_port: u16) -> Server {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rustguac-header-timeout-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let static_path = concat!(env!("CARGO_MANIFEST_DIR"), "/static");
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "listen_addr = \"{addr}\"\n\
             guacd_addr = \"127.0.0.1:{guacd_port}\"\n\
             db_path = \"./rustguac.db\"\n\
             recording_path = \"./recordings\"\n\
             static_path = \"{static_path}\"\n\
             http_header_timeout_secs = 1\n\
             http_body_timeout_secs = 2\n\
             ssh_allowed_networks = [\"127.0.0.0/8\"]\n\
             [recording]\n\
             enabled = false\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_rustguac");
    let out = Command::new(bin)
        .current_dir(&dir)
        .args(["--config", "config.toml", "add-admin", "--name", "t"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let key = stdout
        .lines()
        .find_map(|l| l.strip_prefix("API Key: "))
        .unwrap_or_else(|| panic!("no key in: {stdout}"))
        .trim()
        .to_string();

    let log = std::fs::File::create(dir.join("serve.log")).unwrap();
    let child = Command::new(bin)
        .current_dir(&dir)
        .args(["--config", "config.toml", "serve"])
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let server = Server {
        dir,
        child,
        addr,
        key,
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(resp) = request(&server.addr, "GET /api/health HTTP/1.0\r\n\r\n") {
            if resp.starts_with("HTTP/1.0 200") || resp.starts_with("HTTP/1.1 200") {
                return server;
            }
        }
        assert!(Instant::now() < deadline, "rustguac did not come up");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Sends one raw request and returns everything the server says before it
/// closes.
fn request(addr: &str, raw: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(raw.as_bytes())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// How long the server takes to close `s`, or None if it is still open
/// after `limit`. Bytes the server sends first (an error status) are read
/// and ignored.
fn closed_within(s: &mut TcpStream, limit: Duration) -> Option<Duration> {
    let start = Instant::now();
    let mut buf = [0u8; 1024];
    loop {
        let left = limit.checked_sub(start.elapsed())?;
        if left.is_zero() {
            return None;
        }
        s.set_read_timeout(Some(left)).unwrap();
        match s.read(&mut buf) {
            Ok(0) => return Some(start.elapsed()),
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None
            }
            Err(_) => return Some(start.elapsed()),
        }
    }
}

/// A guacd stand-in: completes the handshake for one connection, then says
/// nothing and keeps the connection open, as guacd does for an idle session.
fn fake_guacd() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { return };
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let mut stage = 0;
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    if stage == 0 && text.contains(';') {
                        let _ = s.write_all(b"4.args,13.VERSION_1_5_0,8.hostname;");
                        stage = 1;
                    }
                    if stage == 1 {
                        if let Some(i) = text.find("7.connect,") {
                            if text[i..].contains(';') {
                                let _ = s.write_all(b"5.ready,5.$fake;");
                                stage = 2;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[test]
fn unfinished_request_heads_are_closed_and_websockets_are_not() {
    let guacd = fake_guacd();
    let server = start(guacd);
    let timeout = Duration::from_secs(1);
    let limit = Duration::from_secs(5);

    // A connection that sends nothing.
    let mut idle = TcpStream::connect(&server.addr).unwrap();
    let took = closed_within(&mut idle, limit).expect("an idle connection stayed open");
    assert!(took >= timeout / 2, "closed too early: {took:?}");

    // A connection that trickles a header that never ends.
    let mut slow = TcpStream::connect(&server.addr).unwrap();
    slow.write_all(b"GET /api/health HTTP/1.1\r\nHost: x\r\n")
        .unwrap();
    let mut writer = slow.try_clone().unwrap();
    std::thread::spawn(move || {
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(200));
            if writer.write_all(b"X-Slow: y\r\n").is_err() {
                return;
            }
        }
    });
    closed_within(&mut slow, limit).expect("a trickling request head stayed open");

    // An ordinary request is unaffected.
    let resp = request(&server.addr, "GET /api/health HTTP/1.0\r\n\r\n").unwrap();
    assert!(resp.contains(" 200 "), "health: {resp}");

    // A WebSocket stays open well past the header timeout.
    let body =
        r#"{"session_type":"ssh","hostname":"127.0.0.1","port":22,"username":"u","password":"p"}"#;
    let resp = request(
        &server.addr,
        &format!(
            "POST /api/sessions HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            server.key,
            body.len()
        ),
    )
    .unwrap();
    assert!(resp.contains(" 201 "), "session create: {resp}");
    let id_at = resp.find("\"session_id\":\"").expect("session id") + 14;
    let id = &resp[id_at..id_at + 36];

    let mut ws = TcpStream::connect(&server.addr).unwrap();
    ws.write_all(
        format!(
            "GET /ws/{id} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: guacamole\r\nAuthorization: Bearer {}\r\n\r\n",
            server.key
        )
        .as_bytes(),
    )
    .unwrap();
    ws.set_read_timeout(Some(limit)).unwrap();
    let mut head = [0u8; 512];
    let n = ws.read(&mut head).unwrap();
    let head = String::from_utf8_lossy(&head[..n]);
    assert!(head.starts_with("HTTP/1.1 101"), "upgrade: {head}");
    assert_eq!(
        closed_within(&mut ws, timeout * 3),
        None,
        "the WebSocket was closed"
    );
}

/// A POST to `path` whose body is sent in `chunks` pieces `gap` apart;
/// returns the response (or what the server said before closing).
fn post_in_pieces(server: &Server, path: &str, body: &str, chunks: usize, gap: Duration) -> String {
    let mut s = TcpStream::connect(&server.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(
        format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            server.key,
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let step = body.len().div_ceil(chunks);
    for piece in body.as_bytes().chunks(step) {
        std::thread::sleep(gap);
        s.write_all(piece).unwrap();
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// A session-create body padded with JSON whitespace to about `size` bytes.
fn padded_session_body(size: usize) -> String {
    let body =
        r#"{"session_type":"ssh","hostname":"127.0.0.1","port":22,"username":"u","password":"p"}"#;
    format!("{}{}", " ".repeat(size.saturating_sub(body.len())), body)
}

// audit 2027-01, review of P21
#[test]
fn trickled_request_bodies_are_closed_and_timely_ones_are_not() {
    let server = start(fake_guacd());
    let limit = Duration::from_secs(6);

    // A public route, a large Content-Length, and a body that trickles.
    let mut slow = TcpStream::connect(&server.addr).unwrap();
    slow.write_all(
        format!(
            "POST /api/sessions/{}/print-job HTTP/1.1\r\nHost: x\r\n\
             Content-Type: application/json\r\nContent-Length: 60000\r\n\r\n{{",
            "00000000-0000-4000-8000-000000000000"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut writer = slow.try_clone().unwrap();
    std::thread::spawn(move || {
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(200));
            if writer.write_all(b" ").is_err() {
                return;
            }
        }
    });
    let took = closed_within(&mut slow, limit).expect("a trickled body stayed open");
    assert!(took >= Duration::from_secs(1), "closed too early: {took:?}");

    // A 60 KB body sent over about 1.5 s, past the header timeout but
    // within the body timeout, is taken.
    let resp = post_in_pieces(
        &server,
        "/api/sessions",
        &padded_session_body(60_000),
        6,
        Duration::from_millis(250),
    );
    assert!(resp.contains(" 201 "), "slow upload: {resp}");
    // And an ordinary one at full speed.
    let resp = post_in_pieces(
        &server,
        "/api/sessions",
        &padded_session_body(60_000),
        1,
        Duration::ZERO,
    );
    assert!(resp.contains(" 201 "), "upload: {resp}");
}

// audit 2027-01, review of P21
#[tokio::test(flavor = "multi_thread")]
async fn idle_http2_connections_are_closed_and_busy_ones_are_not() {
    let server = tokio::task::spawn_blocking(|| start(fake_guacd()))
        .await
        .unwrap();
    let addr = server.addr.clone();

    // h2c with prior knowledge: one request, then silence.
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    let closed = tokio::spawn(async move {
        let _ = conn.await;
        Instant::now()
    });
    let req = http::Request::get(format!("http://{addr}/api/health"))
        .body(())
        .unwrap();
    let (resp, _) = client.send_request(req, true).unwrap();
    let resp = resp.await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    while let Some(chunk) = body.data().await {
        chunk.unwrap();
    }
    let done = Instant::now();
    let at = tokio::time::timeout(Duration::from_secs(6), closed)
        .await
        .expect("an idle HTTP/2 connection stayed open")
        .unwrap();
    assert!(
        at - done >= Duration::from_millis(500),
        "closed too early: {:?}",
        at - done
    );
    drop(client);

    // A request whose body takes longer than the idle limit (1 s) but less
    // than the body limit (2 s) is in progress the whole time: it is
    // answered, on the same connection.
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let body = padded_session_body(30_000);
    let req = http::Request::post(format!("http://{addr}/api/sessions"))
        .header("authorization", format!("Bearer {}", server.key))
        .header("content-type", "application/json")
        .header("content-length", body.len())
        .body(())
        .unwrap();
    let (resp, mut send) = client.send_request(req, false).unwrap();
    let bytes = bytes_of(&body);
    let step = bytes.len().div_ceil(6);
    for (i, piece) in bytes.chunks(step).enumerate() {
        tokio::time::sleep(Duration::from_millis(250)).await;
        send.reserve_capacity(piece.len());
        send.send_data(piece.to_vec().into(), i + 1 == bytes.len().div_ceil(step))
            .unwrap();
    }
    let resp = tokio::time::timeout(Duration::from_secs(10), resp)
        .await
        .expect("no response")
        .unwrap();
    assert_eq!(resp.status(), 201);
}

fn bytes_of(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// Creates an SSH session (against the fake guacd) and returns its id.
fn create_session(server: &Server) -> String {
    let body =
        r#"{"session_type":"ssh","hostname":"127.0.0.1","port":22,"username":"u","password":"p"}"#;
    let resp = post_in_pieces(server, "/api/sessions", body, 1, Duration::ZERO);
    assert!(resp.contains(" 201 "), "session create: {resp}");
    let id_at = resp.find("\"session_id\":\"").expect("session id") + 14;
    resp[id_at..id_at + 36].to_string()
}

// audit 2027-01, review (F-H2WS): the plain listener offers WebSockets over
// HTTP/2 (RFC 8441) to h2c reverse proxies, and such a session is not closed
// by the HTTP/2 idle limit.
#[tokio::test(flavor = "multi_thread")]
async fn websockets_over_h2c_open_and_outlive_the_idle_limit() {
    let server = tokio::task::spawn_blocking(|| start(fake_guacd()))
        .await
        .unwrap();
    let addr = server.addr.clone();
    let key = server.key.clone();
    let (server, id) = tokio::task::spawn_blocking(move || {
        let id = create_session(&server);
        (server, id)
    })
    .await
    .unwrap();

    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let (client, conn) = h2::client::handshake(tcp).await.unwrap();
    let closed = tokio::spawn(conn);
    let mut client = client.ready().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !client.is_extended_connect_protocol_enabled() {
        assert!(
            Instant::now() < deadline,
            "the h2c listener does not offer extended CONNECT"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ws_request = |origin: String| {
        http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("http://{addr}/ws/{id}"))
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", "guacamole")
            .header("authorization", format!("Bearer {key}"))
            .header("origin", origin)
            .extension(h2::ext::Protocol::from_static("websocket"))
            .body(())
            .unwrap()
    };
    // HTTP/2 has no Host header: the Origin check compares with the
    // authority, so another site's page is still refused.
    let (resp, _) = client
        .send_request(ws_request("http://evil.example".into()), true)
        .unwrap();
    assert_eq!(resp.await.unwrap().status(), 403, "cross-origin accepted");
    let (resp, _send) = client
        .send_request(ws_request(format!("http://{addr}")), false)
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), resp)
        .await
        .expect("no answer to the WebSocket CONNECT")
        .unwrap();
    assert_eq!(resp.status(), 200, "WebSocket over h2c refused");

    // Three times the idle limit (1 s): the stream and connection stay up.
    let mut body = resp.into_body();
    let until = Instant::now() + Duration::from_secs(3);
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match tokio::time::timeout(left, body.data()).await {
            Err(_) => break,
            Ok(Some(Ok(chunk))) => {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            Ok(Some(Err(e))) => panic!("WebSocket stream failed: {e}"),
            Ok(None) => panic!("the WebSocket stream was closed"),
        }
    }
    assert!(!closed.is_finished(), "the connection was closed");
    // Not even a GOAWAY: the connection still takes new requests.
    let req = http::Request::get(format!("http://{addr}/api/health"))
        .body(())
        .unwrap();
    let (resp, _) = client
        .send_request(req, true)
        .expect("the connection stopped taking requests");
    assert_eq!(resp.await.unwrap().status(), 200);
    drop(server);
}
