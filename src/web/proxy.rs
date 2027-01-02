//! The filtering HTTP proxy for container web sessions.
//!
//! Each session's container has no network. Its browser is pointed at a
//! loopback port inside the container, which relays to `proxy.sock` in the
//! session's directory, which is served here. Which socket a connection
//! arrived on says which session it belongs to, so the rules applied are
//! that entry's: `allowed_domains`, then `web_allowed_networks` on the
//! resolved address, then SSH tunnel routing or an upstream proxy.
//!
//! HTTP (absolute-form) and CONNECT only. Anything else is refused.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipnetwork::IpNetwork;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener};
use tokio_util::sync::CancellationToken;

/// Longest request head we read before giving up.
const MAX_HEAD: usize = 16 * 1024;
/// How long a client gets to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a connection to a target or upstream may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Concurrent connections per session.
const MAX_CONNS: usize = 256;

/// One session's rules.
#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    pub session_id: String,
    /// false: relay every byte to `upstream` untouched (the upstream filters).
    pub filter: bool,
    /// Hosts the entry allows; empty = any host (networks still apply).
    pub allowed_domains: Vec<String>,
    /// `web_allowed_networks`, parsed.
    pub allowed_networks: Vec<IpNetwork>,
    /// Addresses never dialled whatever the networks say (guacd, rustguac).
    pub denied_addrs: Vec<SocketAddr>,
    /// Upstream HTTP proxy, `host:port`.
    pub upstream: Option<String>,
    /// Target `(host, port)` -> local SSH tunnel endpoint.
    pub tunnels: HashMap<(String, u16), SocketAddr>,
}

impl ProxyPolicy {
    /// Does the entry allow `host`? A listed `example.com` allows it and its
    /// subdomains; `*.example.com` allows subdomains only (the host-mode
    /// `--host-rules` meaning).
    pub fn domain_allowed(&self, host: &str) -> bool {
        if self.allowed_domains.is_empty() {
            return true;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.allowed_domains.iter().any(|d| {
            let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                return false;
            }
            if let Some(base) = d.strip_prefix("*.") {
                host.ends_with(&format!(".{}", base))
            } else {
                host == d || host.ends_with(&format!(".{}", d))
            }
        })
    }

    fn ip_allowed(&self, ip: IpAddr, port: u16) -> bool {
        // Compared canonically, so `::ffff:127.0.0.1` is 127.0.0.1.
        let ip = ip.to_canonical();
        if self.denied_addrs.contains(&SocketAddr::new(ip, port)) {
            return false;
        }
        // The shared allowlist rules (crate::allowlist): never 127.0.0.2
        // (other sessions' browsers and tunnels), and no loopback or
        // link-local through a catch-all entry (audit 2027-01, P10).
        crate::allowlist::ip_allowed(ip, &self.allowed_networks)
    }
}

/// Why a request was refused, shown to the user.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    BadRequest(&'static str),
    Domain(String),
    Network(String),
    Resolve(String),
    Upstream(String),
    Connect(String),
}

impl Refusal {
    fn status(&self) -> &'static str {
        match self {
            Refusal::BadRequest(_) => "400 Bad Request",
            Refusal::Domain(_) | Refusal::Network(_) => "403 Forbidden",
            Refusal::Resolve(_) | Refusal::Upstream(_) | Refusal::Connect(_) => "502 Bad Gateway",
        }
    }

    fn message(&self) -> String {
        match self {
            Refusal::BadRequest(m) => format!("Bad request: {}", m),
            Refusal::Domain(h) => format!("{} is not one of this connection's allowed domains.", h),
            Refusal::Network(h) => format!("{} is outside the networks this server allows.", h),
            Refusal::Resolve(h) => format!("{} could not be resolved.", h),
            Refusal::Upstream(m) => format!("The upstream proxy refused or failed: {}", m),
            Refusal::Connect(h) => format!("Could not connect to {}.", h),
        }
    }
}

/// A parsed request head.
#[derive(Debug, PartialEq)]
pub struct Head {
    pub method: String,
    /// CONNECT: `host:port`. Otherwise the absolute URL.
    pub target: String,
    pub host: String,
    pub port: u16,
    /// For plain HTTP: the head rewritten for the origin server.
    pub origin_head: Option<Vec<u8>>,
    /// The head as received, minus proxy credentials, for an upstream.
    pub proxy_head: Vec<u8>,
}

fn strip_brackets(h: &str) -> &str {
    h.strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h)
}

/// Parse a request head (everything up to and including the blank line).
pub fn parse_head(raw: &[u8]) -> Result<Head, Refusal> {
    let text = std::str::from_utf8(raw).map_err(|_| Refusal::BadRequest("not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(Refusal::BadRequest("empty"))?;
    let mut parts = first.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) if !m.is_empty() && !t.is_empty() => (m, t, v),
        _ => return Err(Refusal::BadRequest("malformed request line")),
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Refusal::BadRequest("HTTP/1.x only"));
    }
    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
    let keep = |l: &&&str| {
        let name = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        name != "proxy-authorization" && name != "proxy-connection"
    };
    let mut proxy_head = format!("{}\r\n", first);
    for h in headers.iter().filter(keep) {
        proxy_head.push_str(h);
        proxy_head.push_str("\r\n");
    }
    proxy_head.push_str("\r\n");

    if method == "CONNECT" {
        let (host, port) = crate::web::split_host_port(target)
            .ok_or(Refusal::BadRequest("CONNECT target is not host:port"))?;
        return Ok(Head {
            method: method.into(),
            target: target.into(),
            host,
            port,
            origin_head: None,
            proxy_head: proxy_head.into_bytes(),
        });
    }

    let url = url::Url::parse(target).map_err(|_| Refusal::BadRequest("not an absolute URL"))?;
    if url.scheme() != "http" {
        return Err(Refusal::BadRequest("only http:// without CONNECT"));
    }
    let host = url
        .host_str()
        .ok_or(Refusal::BadRequest("URL has no host"))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let mut origin = format!("{} {} {}\r\n", method, path, version);
    for h in headers.iter().filter(keep) {
        let name = h
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if name == "connection" {
            continue;
        }
        origin.push_str(h);
        origin.push_str("\r\n");
    }
    // One request per connection to the origin: the browser's next request
    // may be for another host and must come back through the checks.
    origin.push_str("Connection: close\r\n\r\n");
    Ok(Head {
        method: method.into(),
        target: target.into(),
        host: strip_brackets(&host).to_string(),
        port,
        origin_head: Some(origin.into_bytes()),
        proxy_head: proxy_head.into_bytes(),
    })
}

/// Read up to the end of the request head. Returns the head and any bytes
/// that arrived after it.
async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Result<(Vec<u8>, Vec<u8>), Refusal> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = r
            .read(&mut chunk)
            .await
            .map_err(|_| Refusal::BadRequest("read failed"))?;
        if n == 0 {
            return Err(Refusal::BadRequest("closed before the request head"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(Refusal::BadRequest("request head too large"));
        }
    }
}

async fn dial(addr: SocketAddr) -> Result<TcpStream, Refusal> {
    dial_any(&[addr]).await
}

/// How long one address gets when more are left to try.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_secs(3);

/// Dial the addresses in order until one answers, as a browser would: a
/// name with one unreachable address among several still loads. Each but
/// the last gets `NEXT_ADDRESS_AFTER`; the last gets `CONNECT_TIMEOUT`.
async fn dial_any(addrs: &[SocketAddr]) -> Result<TcpStream, Refusal> {
    for (i, addr) in addrs.iter().enumerate() {
        let limit = if i + 1 < addrs.len() {
            NEXT_ADDRESS_AFTER
        } else {
            CONNECT_TIMEOUT
        };
        if let Ok(Ok(s)) = tokio::time::timeout(limit, TcpStream::connect(addr)).await {
            return Ok(s);
        }
    }
    Err(Refusal::Connect(
        addrs.first().map(|a| a.to_string()).unwrap_or_default(),
    ))
}

/// Where a request is sent once it has passed the checks.
#[derive(Debug, PartialEq)]
pub enum Route {
    /// Straight to one of these addresses, in order (each checked; pinned).
    Direct(Vec<SocketAddr>),
    /// Through the session's SSH tunnel.
    Tunnel(SocketAddr),
    /// Through the upstream proxy at `host:port`.
    Upstream(String),
}

/// Apply the session's rules to one target.
pub async fn decide(policy: &ProxyPolicy, host: &str, port: u16) -> Result<Route, Refusal> {
    let host = strip_brackets(host);
    if !policy.domain_allowed(host) {
        return Err(Refusal::Domain(host.to_string()));
    }
    if let Some(addr) = policy.tunnels.get(&(host.to_ascii_lowercase(), port)) {
        return Ok(Route::Tunnel(*addr));
    }
    if let Some(up) = &policy.upstream {
        // The upstream resolves and reaches the target; its own rules cover
        // destinations. A literal address is still checked here.
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !policy.ip_allowed(ip, port) {
                return Err(Refusal::Network(host.to_string()));
            }
        }
        return Ok(Route::Upstream(up.clone()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if policy.ip_allowed(ip, port) {
            Ok(Route::Direct(vec![SocketAddr::new(ip, port)]))
        } else {
            Err(Refusal::Network(host.to_string()))
        };
    }
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(a)) => a.collect(),
            _ => return Err(Refusal::Resolve(host.to_string())),
        };
    if addrs.is_empty() {
        return Err(Refusal::Resolve(host.to_string()));
    }
    // Dial addresses that passed the check, never the name again: a name
    // whose DNS the page controls could answer differently the second time.
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| policy.ip_allowed(a.ip(), port))
        .collect();
    if allowed.is_empty() {
        return Err(Refusal::Network(host.to_string()));
    }
    Ok(Route::Direct(allowed))
}

async fn refuse<W: AsyncWrite + Unpin>(w: &mut W, r: &Refusal) {
    let msg = r.message();
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Blocked</title>\
         <body style=\"font-family:sans-serif;margin:3em\"><h1>Blocked by rustguac</h1><p>{}</p>",
        html_escape(&msg)
    );
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        r.status(),
        body.len(),
        body
    );
    let _ = w.write_all(resp.as_bytes()).await;
    let _ = w.shutdown().await;
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Open a CONNECT tunnel through an upstream proxy.
async fn upstream_connect(up: &str, target: &str) -> Result<TcpStream, Refusal> {
    let addr = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(up))
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|mut a| a.next())
        .ok_or_else(|| Refusal::Upstream(format!("{} does not resolve", up)))?;
    let mut s = dial(addr)
        .await
        .map_err(|_| Refusal::Upstream(format!("{} unreachable", up)))?;
    let req = format!("CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n", t = target);
    s.write_all(req.as_bytes())
        .await
        .map_err(|_| Refusal::Upstream("write failed".into()))?;
    let (head, rest) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut s))
        .await
        .map_err(|_| Refusal::Upstream("no answer".into()))?
        .map_err(|_| Refusal::Upstream("bad answer".into()))?;
    let line = String::from_utf8_lossy(&head);
    let ok = line
        .split(' ')
        .nth(1)
        .map(|c| c.starts_with('2'))
        .unwrap_or(false);
    if !ok || !rest.is_empty() {
        let status = line.lines().next().unwrap_or("").to_string();
        return Err(Refusal::Upstream(status));
    }
    Ok(s)
}

async fn upstream_dial(up: &str) -> Result<TcpStream, Refusal> {
    let addr = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(up))
        .await
        .ok()
        .and_then(|r| r.ok())
        .and_then(|mut a| a.next())
        .ok_or_else(|| Refusal::Upstream(format!("{} does not resolve", up)))?;
    dial(addr)
        .await
        .map_err(|_| Refusal::Upstream(format!("{} unreachable", up)))
}

/// Handle one connection from the container.
async fn handle<S>(mut client: S, policy: &ProxyPolicy) -> Result<(), Refusal>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !policy.filter {
        let up = policy
            .upstream
            .as_deref()
            .ok_or(Refusal::Upstream("no upstream configured".into()))?;
        let mut server = upstream_dial(up).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        return Ok(());
    }

    let (raw, rest) = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await {
        Ok(Ok(x)) => x,
        Ok(Err(r)) => return Err(r),
        Err(_) => return Err(Refusal::BadRequest("timed out")),
    };
    let head = match parse_head(&raw) {
        Ok(h) => h,
        Err(r) => {
            refuse(&mut client, &r).await;
            return Err(r);
        }
    };
    let route = match decide(policy, &head.host, head.port).await {
        Ok(r) => r,
        Err(r) => {
            tracing::info!(
                session_id = %policy.session_id,
                target = %format!("{}:{}", head.host, head.port),
                "Web proxy refused a request"
            );
            refuse(&mut client, &r).await;
            return Err(r);
        }
    };
    tracing::debug!(session_id = %policy.session_id, method = %head.method,
        target = %format!("{}:{}", head.host, head.port), route = ?route, "Web proxy");

    let connect = head.method == "CONNECT";
    let opened = match &route {
        Route::Direct(a) => dial_any(a).await,
        Route::Tunnel(a) => dial(*a).await,
        Route::Upstream(up) if connect => upstream_connect(up, &head.target).await,
        Route::Upstream(up) => upstream_dial(up).await,
    };
    let mut server = match opened {
        Ok(s) => s,
        Err(r) => {
            tracing::info!(session_id = %policy.session_id, error = %r.message(),
                "Web proxy could not connect");
            refuse(&mut client, &r).await;
            return Err(r);
        }
    };

    if connect {
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .map_err(|_| Refusal::Connect("client went away".into()))?;
    } else {
        let out = match &route {
            Route::Upstream(_) => &head.proxy_head,
            _ => head
                .origin_head
                .as_ref()
                .expect("plain HTTP has an origin head"),
        };
        server
            .write_all(out)
            .await
            .map_err(|_| Refusal::Connect("write failed".into()))?;
    }
    if !rest.is_empty() {
        server
            .write_all(&rest)
            .await
            .map_err(|_| Refusal::Connect("write failed".into()))?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    Ok(())
}

/// Serve one session's proxy socket until `cancel` fires.
pub async fn serve(listener: UnixListener, policy: Arc<ProxyPolicy>, cancel: CancellationToken) {
    let live = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            a = listener.accept() => a,
        };
        let stream = match accepted {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(session_id = %policy.session_id, error = %e, "Web proxy accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if live.load(Ordering::Relaxed) >= MAX_CONNS {
            tracing::warn!(session_id = %policy.session_id, "Web proxy connection limit reached");
            drop(stream);
            continue;
        }
        live.fetch_add(1, Ordering::Relaxed);
        let policy = Arc::clone(&policy);
        let cancel = cancel.clone();
        let live = Arc::clone(&live);
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = handle(stream, &policy) => {}
            }
            live.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ProxyPolicy {
        ProxyPolicy {
            session_id: "t".into(),
            filter: true,
            allowed_domains: vec![],
            allowed_networks: vec!["127.0.0.0/8".parse().unwrap()],
            denied_addrs: vec![],
            upstream: None,
            tunnels: HashMap::new(),
        }
    }

    #[test]
    fn domain_rule_matches_host_mode() {
        let mut p = policy();
        assert!(p.domain_allowed("anything.test"));
        p.allowed_domains = vec!["example.com".into(), "*.corp.test".into()];
        assert!(p.domain_allowed("example.com"));
        assert!(p.domain_allowed("WWW.Example.com."));
        assert!(!p.domain_allowed("badexample.com"));
        assert!(!p.domain_allowed("example.com.evil.test"));
        assert!(p.domain_allowed("a.corp.test"));
        assert!(!p.domain_allowed("corp.test"));
    }

    #[test]
    fn parses_connect_and_plain_http() {
        let h = parse_head(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: x\r\n\r\n").unwrap();
        assert_eq!((h.host.as_str(), h.port), ("example.com", 443));
        assert!(!String::from_utf8(h.proxy_head)
            .unwrap()
            .contains("Proxy-Authorization"));

        let h = parse_head(b"GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
        assert_eq!((h.host.as_str(), h.port), ("example.com", 8080));
        let o = String::from_utf8(h.origin_head.unwrap()).unwrap();
        assert!(o.starts_with("GET /a?b=1 HTTP/1.1\r\n"));
        assert!(o.ends_with("Connection: close\r\n\r\n"));
        assert!(!o.contains("keep-alive"));

        let h = parse_head(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(h.host, "::1");
    }

    #[test]
    fn refuses_bad_heads() {
        assert!(parse_head(b"GET /relative HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"GET https://x/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"CONNECT nohost HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"GET http://x/ HTTP/2\r\n\r\n").is_err());
        assert!(parse_head(b"GET  http://x/ HTTP/1.1\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn decisions() {
        let mut p = policy();
        assert_eq!(
            decide(&p, "127.0.0.1", 80).await,
            Ok(Route::Direct(vec!["127.0.0.1:80".parse().unwrap()]))
        );
        assert_eq!(
            decide(&p, "10.1.2.3", 80).await,
            Err(Refusal::Network("10.1.2.3".into()))
        );
        p.denied_addrs = crate::web::own_addrs("127.0.0.1:4822", "0.0.0.0:8089");
        assert!(decide(&p, "127.0.0.1", 4822).await.is_err());
        assert!(decide(&p, "127.0.0.1", 8089).await.is_err());
        assert!(decide(&p, "127.0.0.1", 8090).await.is_ok());

        // rustguac's own loopback address (other sessions' browsers and
        // tunnels) is refused on every port, also through an upstream.
        for host in ["127.0.0.2", "::ffff:127.0.0.2"] {
            assert!(decide(&p, host, 9222).await.is_err(), "{host}");
        }
        p.allowed_networks = vec!["0.0.0.0/0".parse().unwrap()];
        assert!(decide(&p, "127.0.0.2", 80).await.is_err());
        // audit 2027-01, P10: a catch-all entry does not admit loopback,
        // link-local (cloud metadata) or unspecified addresses, in any
        // spelling; an explicit entry is needed for those.
        for host in [
            "127.0.0.1",
            "127.1",
            "localhost",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "0.0.0.0",
        ] {
            assert!(
                matches!(decide(&p, host, 80).await, Err(Refusal::Network(_))),
                "{host}"
            );
        }
        assert!(decide(&p, "10.1.2.3", 80).await.is_ok());
        p.allowed_networks = vec!["::/0".parse().unwrap()];
        assert!(decide(&p, "::ffff:10.1.2.3", 80).await.is_err());
        p.allowed_networks = vec!["0.0.0.0/0".parse().unwrap()];
        p.upstream = Some("127.0.0.1:3128".into());
        assert!(decide(&p, "127.0.0.2", 80).await.is_err());
        p.upstream = None;
        p.allowed_networks = vec!["127.0.0.0/8".parse().unwrap()];

        p.allowed_domains = vec!["intranet.test".into()];
        assert_eq!(
            decide(&p, "other.test", 443).await,
            Err(Refusal::Domain("other.test".into()))
        );
        p.tunnels.insert(
            ("intranet.test".into(), 443),
            "127.0.0.2:40000".parse().unwrap(),
        );
        assert_eq!(
            decide(&p, "Intranet.test", 443).await,
            Ok(Route::Tunnel("127.0.0.2:40000".parse().unwrap()))
        );

        p.allowed_domains.clear();
        p.upstream = Some("127.0.0.1:3128".into());
        assert_eq!(
            decide(&p, "somewhere.test", 443).await,
            Ok(Route::Upstream("127.0.0.1:3128".into()))
        );
        assert!(decide(&p, "10.9.9.9", 443).await.is_err());
    }

    #[tokio::test]
    async fn end_to_end_connect_and_refusal() {
        use tokio::net::{TcpListener, UnixStream};
        // A target that answers "pong" to anything.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taddr = target.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = target.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    let _ = s.read(&mut b).await;
                    let _ = s.write_all(b"pong").await;
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("rg-proxy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("proxy.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let mut p = policy();
        p.allowed_domains = vec!["127.0.0.1".into()];
        let cancel = CancellationToken::new();
        tokio::spawn(serve(listener, Arc::new(p), cancel.clone()));

        let mut c = UnixStream::connect(&sock).await.unwrap();
        c.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\nping", taddr).as_bytes())
            .await
            .unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(got.starts_with("HTTP/1.1 200"), "{}", got);
        assert!(got.ends_with("pong"), "{}", got);

        let mut c = UnixStream::connect(&sock).await.unwrap();
        c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8_lossy(&got);
        assert!(got.starts_with("HTTP/1.1 403"), "{}", got);
        assert!(got.contains("allowed domains"));
        cancel.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dial_any_skips_an_unreachable_address() {
        // A port bound but not listening refuses at once; the next address
        // answers. The socket stays open for the whole test, so a test
        // running alongside can't take the port (dropping a listener to get
        // a closed port let one do that, and the dial then succeeded).
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        let open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open.local_addr().unwrap();
        assert!(dial_any(&[closed_addr, open_addr]).await.is_ok());
        assert!(dial_any(&[closed_addr]).await.is_err());
        drop(closed);
    }
}
