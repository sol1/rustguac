//! `http_header_timeout_secs`: connections that never finish a request head
//! are closed, while WebSocket sessions live on (audit 2027-01, P21).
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
    let dir = std::env::temp_dir().join(format!("rustguac-header-timeout-{}", std::process::id()));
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
