//! Web sessions (#365): where the browser runs and how its traffic leaves.
//!
//! Two modes sit behind one manager:
//! - **container** (default): a container per session with no network at
//!   all. Its only way out is a Unix socket to rustguac's filtering proxy;
//!   its screen comes back over a second Unix socket.
//! - **host**: Xvnc and Chromium as the rustguac user on this host, as
//!   before 1.16 (`crate::browser`).
//!
//! The site picks the default mode and whether host mode is allowed; an
//! entry can pick its mode, browser and proxy route.

pub mod container;
pub mod policy;
pub mod proxy;

use std::path::Path;
use std::sync::Arc;

use serde::Serialize;

use crate::browser::{BrowserError, BrowserManager, BrowserSession};
use crate::config::{WebBrowser, WebConfig, WebMode};

/// Split `host:port` (or `[v6]:port`). None if it isn't one.
pub fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let host = if let Some(inner) = host.strip_prefix('[') {
        inner.strip_suffix(']')?
    } else {
        if host.contains(':') {
            return None;
        }
        host
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// Addresses a container session's proxy must never dial: guacd (which
/// would connect anywhere it is told) and rustguac itself. An unspecified
/// listen address is expanded to loopback and every interface address.
pub fn own_addrs(guacd_addr: &str, listen_addr: &str) -> Vec<std::net::SocketAddr> {
    use std::net::{SocketAddr, ToSocketAddrs};
    let mut out = Vec::new();
    for a in [guacd_addr, listen_addr] {
        let Ok(addrs) = a.to_socket_addrs() else {
            continue;
        };
        for sa in addrs {
            if sa.ip().is_unspecified() {
                for ip in local_ips() {
                    out.push(SocketAddr::new(ip, sa.port()));
                }
            } else {
                out.push(sa);
            }
        }
    }
    out
}

/// Every address that reaches a host-mode Chromium's DevTools server:
/// 127.0.0.1 (also as IPv4-mapped IPv6) and ::1 on each port of the
/// DevTools range. A container-mode
/// browser's proxy refuses them (audit 2027-01, P18): the DevTools server
/// trusts pages it serves itself, so loading it from another session's
/// browser took that browser over.
pub fn host_cdp_addrs(start: u16, end: u16) -> Vec<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let (start, end) = (start.min(end), start.max(end));
    (start..=end)
        .flat_map(|port| {
            [
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            ]
        })
        .collect()
}

/// Whether a VNC server answers on `port` of rustguac's own loopback address
/// (the RFB greeting).
async fn vnc_answers(port: u16) -> bool {
    use tokio::io::AsyncReadExt;
    let probe = async {
        let mut s = tokio::net::TcpStream::connect((crate::internal_addr::INTERNAL_IP, port))
            .await
            .ok()?;
        let mut greet = [0u8; 4];
        s.read_exact(&mut greet).await.ok()?;
        Some(&greet == b"RFB ")
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), probe).await,
        Ok(Some(true))
    )
}

/// Loopback plus every address on this host's interfaces.
fn local_ips() -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut ips = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    // SAFETY: getifaddrs fills a linked list that freeifaddrs releases; each
    // ifa_addr is checked for null and read according to its family.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return ips;
        }
        let mut cur = head;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match (*addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sin = &*(addr as *const libc::sockaddr_in);
                        ips.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                            sin.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(addr as *const libc::sockaddr_in6);
                        ips.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(head);
    }
    ips.sort();
    ips.dedup();
    ips
}

/// Where a container session's proxy sends traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRoute {
    /// rustguac's proxy connects to the target itself.
    Direct,
    /// Through a named upstream HTTP proxy (e.g. a local Squid).
    Upstream { name: String, addr: String },
}

/// What an entry (or the site default) asks for. All optional: unset
/// follows the site.
#[derive(Debug, Clone, Default)]
pub struct WebRequest<'a> {
    pub mode: Option<&'a str>,
    pub browser: Option<&'a str>,
    pub proxy: Option<&'a str>,
    pub proxy_filter: Option<bool>,
}

/// The settled choice for one session.
#[derive(Debug, Clone, PartialEq)]
pub struct WebChoice {
    pub mode: WebMode,
    pub browser: WebBrowser,
    pub route: ProxyRoute,
    /// Whether rustguac's proxy enforces allowed_domains and
    /// web_allowed_networks. false = raw relay to the upstream.
    pub filter: bool,
}

/// Settle mode, browser and proxy for a session from the entry's fields and
/// the site config. Errors are user-facing.
pub fn resolve(cfg: &WebConfig, req: &WebRequest<'_>) -> Result<WebChoice, String> {
    let mode = match req.mode.filter(|s| !s.is_empty()) {
        None => cfg.default_mode,
        Some(s) => WebMode::parse(s).ok_or_else(|| format!("unknown web mode {:?}", s))?,
    };
    if mode == WebMode::Host && !cfg.allow_host_mode {
        return Err("host mode is turned off on this server ([web] allow_host_mode)".into());
    }
    let browser = match req.browser.filter(|s| !s.is_empty()) {
        None => cfg.default_browser,
        Some(s) => WebBrowser::parse(s).ok_or_else(|| format!("unknown browser {:?}", s))?,
    };
    if mode == WebMode::Host && browser != WebBrowser::Chromium {
        return Err("host mode runs Chromium only; use container mode for Firefox".into());
    }
    let proxy = req
        .proxy
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.proxy.as_str());
    let route = if proxy == "direct" {
        ProxyRoute::Direct
    } else {
        let addr = cfg
            .upstreams
            .get(proxy)
            .ok_or_else(|| format!("proxy {:?} is not defined in [web.upstreams]", proxy))?;
        ProxyRoute::Upstream {
            name: proxy.to_string(),
            addr: addr.clone(),
        }
    };
    let filter = req.proxy_filter.unwrap_or(cfg.proxy_filter);
    if !filter && route == ProxyRoute::Direct {
        return Err("turning rustguac's filtering off needs an upstream proxy to filter".into());
    }
    Ok(WebChoice {
        mode,
        browser,
        route,
        filter,
    })
}

/// A running web session's browser, in either mode.
pub enum WebSession {
    Host(Box<BrowserSession>),
    Container(container::ContainerSession),
}

impl WebSession {
    /// Local TCP port guacd connects to for VNC.
    pub fn vnc_port(&self) -> u16 {
        match self {
            WebSession::Host(b) => b.vnc_port,
            WebSession::Container(c) => c.vnc_port,
        }
    }

    pub fn mode(&self) -> WebMode {
        match self {
            WebSession::Host(_) => WebMode::Host,
            WebSession::Container(_) => WebMode::Container,
        }
    }

    /// Local TCP port of the browser's DevTools endpoint, if one was asked for.
    pub fn cdp_port(&self) -> Option<u16> {
        match self {
            WebSession::Host(b) => b.cdp_port,
            WebSession::Container(c) => c.cdp_port,
        }
    }

    /// Address of the DevTools endpoint: Chromium's own on 127.0.0.1 in host
    /// mode (it binds nowhere else unless headless), the relay on rustguac's
    /// own loopback address in container mode.
    pub fn cdp_host(&self) -> &'static str {
        match self {
            WebSession::Host(_) => "127.0.0.1",
            WebSession::Container(_) => crate::internal_addr::INTERNAL_HOST,
        }
    }

    /// X display number for login scripts (host mode only; 0 otherwise).
    pub fn display(&self) -> u32 {
        match self {
            WebSession::Host(b) => b.display,
            WebSession::Container(_) => 0,
        }
    }
}

/// What a browser needs to start, whichever mode runs it.
pub struct SpawnSpec<'a> {
    pub session_id: &'a str,
    pub url: &'a str,
    pub width: u32,
    pub height: u32,
    pub need_cdp: bool,
    pub autofill: Option<&'a [(String, String, String)]>,
    pub allowed_domains: Option<&'a [String]>,
    /// Container mode: the entry's browser settings.
    pub policy: Option<&'a policy::WebEntryPolicy>,
    /// Container mode: target `(host, port)` -> local SSH tunnel endpoint.
    pub tunnels: std::collections::HashMap<(String, u16), std::net::SocketAddr>,
    /// Host mode: the local end of the session's jump-host tunnel, which the
    /// URL was rewritten to.
    pub host_tunnel: Option<std::net::SocketAddr>,
}

/// Starts and stops web session browsers in either mode.
pub struct WebManager {
    cfg: WebConfig,
    host: Arc<BrowserManager>,
    container: container::ContainerDriver,
    xvnc_path: String,
    chromium_path: String,
    /// Browsers kept after their viewer disconnected, by `keep_key`.
    kept: tokio::sync::Mutex<std::collections::HashMap<String, KeptBrowser>>,
}

/// A web session's browser kept for a reconnect, with what it needs to run.
pub struct KeptBrowser {
    pub session: WebSession,
    /// The session that ended and left it here.
    pub from_session: String,
    /// SSH tunnels the browser's traffic goes through.
    pub tunnels: Vec<crate::tunnel::SshTunnel>,
    /// `CreateSessionRequest::reuse_fingerprint` of the request that made it:
    /// a reconnect gets it back only with the same target, credentials and
    /// settings.
    pub fingerprint: String,
    pub width: u32,
    pub height: u32,
    /// When the browser first started (max session duration counts from here).
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub kept_at: std::time::Instant,
}

/// The key a kept browser is filed under: one per user, entry and protocol.
/// `None` (ad-hoc sessions) means never kept.
pub fn keep_key(user: &str, entry: Option<&str>, protocol: Option<&str>) -> Option<String> {
    let entry = entry.filter(|e| !e.is_empty())?;
    Some(format!("{}\n{}\n{}", user, entry, protocol.unwrap_or("")))
}

impl WebManager {
    pub fn new(
        cfg: WebConfig,
        host: Arc<BrowserManager>,
        xvnc_path: String,
        chromium_path: String,
    ) -> Self {
        let container = container::ContainerDriver::new(cfg.clone());
        Self {
            cfg,
            host,
            container,
            xvnc_path,
            chromium_path,
            kept: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// How long browsers are kept after a disconnect; `None` when off.
    pub fn keep_for(&self) -> Option<std::time::Duration> {
        (self.cfg.idle_timeout_mins > 0)
            .then(|| std::time::Duration::from_secs(self.cfg.idle_timeout_mins * 60))
    }

    /// Keep a browser for a reconnect. One per key: an older one under the
    /// same key is shut down.
    pub async fn keep(&self, key: String, mut kept: KeptBrowser, session_id: &str) {
        let Some(limit) = self.keep_for() else {
            self.discard(&mut kept).await;
            return;
        };
        tracing::info!(
            session_id,
            minutes = limit.as_secs() / 60,
            "Web session ended by disconnect; browser kept for a reconnect"
        );
        let old = self.kept.lock().await.insert(key, kept);
        if let Some(mut old) = old {
            self.discard(&mut old).await;
        }
    }

    /// The kept browser for `key`, if there is one made from the same
    /// request and it still runs. Anything else under the key is shut down.
    pub async fn take_kept(&self, key: &str, fingerprint: &str) -> Option<KeptBrowser> {
        let mut kept = self.kept.lock().await.remove(key)?;
        if kept.fingerprint != fingerprint {
            tracing::info!("Kept browser not reused: the entry or its credentials changed");
            self.discard(&mut kept).await;
            return None;
        }
        if !vnc_answers(kept.session.vnc_port()).await {
            tracing::info!("Kept browser not reused: it is no longer running");
            self.discard(&mut kept).await;
            return None;
        }
        Some(kept)
    }

    /// Shut down kept browsers past the idle timeout. Returns how many.
    pub async fn reap_kept(&self) -> usize {
        let limit = self.keep_for().unwrap_or_default();
        let expired: Vec<KeptBrowser> = {
            let mut map = self.kept.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, k)| k.kept_at.elapsed() >= limit)
                .map(|(key, _)| key.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        let n = expired.len();
        for mut k in expired {
            self.discard(&mut k).await;
        }
        if n > 0 {
            tracing::info!(
                count = n,
                "Kept web browsers shut down after the idle timeout"
            );
        }
        n
    }

    /// Check for expired kept browsers every 30 s, for as long as rustguac runs.
    pub fn spawn_keep_reaper(self: &Arc<Self>) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                me.reap_kept().await;
            }
        });
    }

    /// Shut down the browser `session_id` left kept, if it is still waiting.
    /// The session owner ending it on purpose.
    pub async fn discard_kept_from(&self, session_id: &str) -> bool {
        let found = {
            let mut map = self.kept.lock().await;
            let key = map
                .iter()
                .find(|(_, k)| k.from_session == session_id)
                .map(|(key, _)| key.clone());
            key.and_then(|k| map.remove(&k))
        };
        match found {
            Some(mut k) => {
                tracing::info!(
                    session_id,
                    "Kept browser shut down: session ended by its user"
                );
                self.discard(&mut k).await;
                true
            }
            None => false,
        }
    }

    /// Kept browsers by the session that left them, with when each will be
    /// shut down.
    pub async fn kept_until(
        &self,
    ) -> std::collections::HashMap<String, chrono::DateTime<chrono::Utc>> {
        let limit = self.keep_for().unwrap_or_default();
        let now = chrono::Utc::now();
        self.kept
            .lock()
            .await
            .values()
            .map(|k| {
                let left = limit.saturating_sub(k.kept_at.elapsed());
                let left = chrono::Duration::from_std(left).unwrap_or_default();
                (k.from_session.clone(), now + left)
            })
            .collect()
    }

    pub async fn kept_count(&self) -> usize {
        self.kept.lock().await.len()
    }

    async fn discard(&self, kept: &mut KeptBrowser) {
        self.kill(&mut kept.session).await;
        crate::tunnel::shutdown_chain(&kept.tunnels);
        kept.tunnels.clear();
    }

    pub fn container_driver(&self) -> &container::ContainerDriver {
        &self.container
    }

    pub async fn spawn(
        &self,
        choice: &WebChoice,
        spec: &SpawnSpec<'_>,
    ) -> Result<WebSession, String> {
        match choice.mode {
            WebMode::Host => self
                .host
                .spawn(
                    spec.url,
                    spec.width,
                    spec.height,
                    spec.need_cdp,
                    spec.autofill,
                    spec.allowed_domains,
                    spec.host_tunnel,
                )
                .await
                .map(|b| WebSession::Host(Box::new(b)))
                .map_err(|e: BrowserError| e.to_string()),
            WebMode::Container => self
                .container
                .spawn(choice, spec)
                .await
                .map(WebSession::Container),
        }
    }

    pub async fn kill(&self, session: &mut WebSession) {
        match session {
            WebSession::Host(b) => self.host.kill(b).await,
            WebSession::Container(c) => self.container.kill(c).await,
        }
    }

    pub fn host_manager(&self) -> &BrowserManager {
        &self.host
    }

    /// Pull the default browser's image at startup when web sessions run in
    /// containers by default.
    pub async fn prepull(&self) {
        if self.cfg.default_mode == WebMode::Container {
            self.container.prepull(self.cfg.default_browser).await;
        }
    }

    /// Check for newer copies of the browser images on this host now and
    /// every `[web] image_refresh_hours` after, for as long as rustguac runs.
    pub fn spawn_image_refresh(self: &Arc<Self>) {
        let hours = self.cfg.image_refresh_hours;
        if hours == 0 || !self.cfg.pull_images {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            // Capped at a year, which also keeps the interval from overflowing.
            let secs = hours.min(24 * 365) * 3600;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                me.container.refresh_images().await;
            }
        });
    }

    /// Log which modes can run, with a warning for the default mode when it
    /// can't.
    pub async fn log_status(&self) {
        let st = self.status().await;
        let c = &st.container;
        match (&c.runtime, &c.error) {
            (Some(rt), _) => {
                let missing: Vec<&str> = c
                    .images
                    .iter()
                    .filter(|i| !i.present)
                    .map(|i| i.image.as_str())
                    .collect();
                tracing::info!(runtime = %rt, missing_images = ?missing,
                    pull = self.cfg.pull_images, "Web sessions: container mode available");
            }
            (None, Some(e)) if st.default_mode == WebMode::Container => tracing::warn!(
                "Web sessions run in containers by default, but {}. Web sessions will fail \
                 until the runtime is reachable, or set [web] default_mode = \"host\".",
                e
            ),
            (None, e) => tracing::info!(error = ?e, "Web sessions: container mode not available"),
        }
        if st.host.ready {
            tracing::info!(
                allowed = st.allow_host_mode,
                "Web sessions: host mode available"
            );
        } else if st.default_mode == WebMode::Host {
            tracing::warn!(xvnc = %st.host.xvnc.path, xvnc_found = st.host.xvnc.found,
                chromium = %st.host.chromium.path, chromium_found = st.host.chromium.found,
                "Web sessions run on this host by default, but Xvnc or Chromium is missing");
        }
    }

    /// Which modes can run here right now, for the UI and the startup log.
    pub async fn status(&self) -> WebStatus {
        let host = HostStatus::probe(&self.xvnc_path, &self.chromium_path);
        let container = self.container.status().await;
        WebStatus {
            configured: self.cfg.section_present,
            default_mode: self.cfg.default_mode,
            allow_host_mode: self.cfg.allow_host_mode,
            default_browser: self.cfg.default_browser,
            default_proxy: self.cfg.proxy.clone(),
            proxy_filter: self.cfg.proxy_filter,
            upstreams: self.cfg.upstreams.keys().cloned().collect(),
            idle_timeout_mins: self.cfg.idle_timeout_mins,
            kept: self.kept_count().await,
            host,
            container,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WebStatus {
    /// Whether config.toml has a `[web]` section.
    pub configured: bool,
    pub default_mode: WebMode,
    pub allow_host_mode: bool,
    pub default_browser: WebBrowser,
    pub default_proxy: String,
    pub proxy_filter: bool,
    pub upstreams: Vec<String>,
    /// Minutes browsers are kept after a disconnect (0 = not kept).
    pub idle_timeout_mins: u64,
    /// Browsers kept right now.
    pub kept: usize,
    pub host: HostStatus,
    pub container: container::ContainerStatus,
}

#[derive(Debug, Serialize)]
pub struct HostStatus {
    pub ready: bool,
    pub xvnc: ProgramStatus,
    pub chromium: ProgramStatus,
}

#[derive(Debug, Serialize)]
pub struct ProgramStatus {
    pub path: String,
    pub found: bool,
}

impl HostStatus {
    pub fn probe(xvnc: &str, chromium: &str) -> Self {
        let xvnc = ProgramStatus {
            path: xvnc.to_string(),
            found: program_exists(xvnc),
        };
        let chromium = ProgramStatus {
            path: chromium.to_string(),
            found: program_exists(chromium),
        };
        Self {
            ready: xvnc.found && chromium.found,
            xvnc,
            chromium,
        }
    }
}

/// An executable file at `name`, or on PATH when `name` has no slash.
fn program_exists(name: &str) -> bool {
    fn executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    if name.contains('/') {
        return executable(Path::new(name));
    }
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| executable(&d.join(name))))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit 2027-01, P18: a container-mode browser's proxy refuses the
    /// host-mode DevTools range on the loopback host, by address or by name,
    /// and nothing else there.
    #[tokio::test]
    async fn the_proxy_refuses_host_mode_devtools_ports() {
        let policy = proxy::ProxyPolicy {
            session_id: "t".into(),
            filter: true,
            allowed_domains: vec![],
            allowed_networks: vec!["127.0.0.0/8".parse().unwrap(), "::/0".parse().unwrap()],
            denied_addrs: host_cdp_addrs(9200, 9299),
            upstream: None,
            tunnels: std::collections::HashMap::new(),
        };
        for (host, port) in [
            ("127.0.0.1", 9200),
            ("127.0.0.1", 9299),
            ("localhost", 9222),
            ("::1", 9250),
            ("::ffff:127.0.0.1", 9200),
        ] {
            assert!(
                proxy::decide(&policy, host, port).await.is_err(),
                "{host}:{port}"
            );
        }
        for port in [9199, 9300, 8080] {
            assert!(
                proxy::decide(&policy, "127.0.0.1", port).await.is_ok(),
                "{port}"
            );
        }
    }

    #[test]
    fn keep_key_needs_an_entry() {
        assert_eq!(keep_key("alice", None, None), None);
        assert_eq!(keep_key("alice", Some(""), None), None);
        let a = keep_key("alice", Some("shared/f/e"), None).unwrap();
        assert_ne!(Some(a.clone()), keep_key("bob", Some("shared/f/e"), None));
        assert_ne!(
            Some(a.clone()),
            keep_key("alice", Some("shared/f/e"), Some("web-2"))
        );
        assert_eq!(Some(a), keep_key("alice", Some("shared/f/e"), None));
    }

    /// Keep, reconnect, refuse a changed entry and reap, with real
    /// containers. Run with RG_WEB_TEST_CHROMIUM=<image> (see container.rs).
    #[tokio::test]
    #[ignore]
    async fn kept_browser_lifecycle() {
        let Ok(image) = std::env::var("RG_WEB_TEST_CHROMIUM") else {
            eprintln!("RG_WEB_TEST_CHROMIUM not set, skipping");
            return;
        };
        let mut cfg = WebConfig {
            socket_dir: std::path::PathBuf::from("/tmp/rgw-test"),
            pull_images: false,
            apparmor_profile: std::env::var("RG_WEB_TEST_APPARMOR").ok(),
            idle_timeout_mins: 10,
            ..Default::default()
        };
        cfg.images.chromium = image;
        let host = Arc::new(BrowserManager::new(
            "Xvnc".into(),
            "chromium".into(),
            100,
            101,
            9300,
            9301,
            "/nonexistent".into(),
            10,
        ));
        let web = WebManager::new(cfg.clone(), host, "Xvnc".into(), "chromium".into());
        web.container_driver().set_rules(container::NetworkRules {
            allowed_networks: vec!["127.0.0.0/8".parse().unwrap()],
            denied_addrs: vec![],
        });
        let choice = resolve(&cfg, &WebRequest::default()).unwrap();
        let spawn = || async {
            let sid = uuid::Uuid::new_v4().to_string();
            web.spawn(
                &choice,
                &SpawnSpec {
                    session_id: &sid,
                    url: "http://127.0.0.1:9/",
                    width: 1024,
                    height: 768,
                    need_cdp: false,
                    autofill: None,
                    allowed_domains: None,
                    policy: None,
                    tunnels: std::collections::HashMap::new(),
                    host_tunnel: None,
                },
            )
            .await
            .expect("spawn")
        };
        let kept = |session: WebSession| KeptBrowser {
            session,
            from_session: "s1".into(),
            tunnels: Vec::new(),
            fingerprint: "fp1".into(),
            width: 1024,
            height: 768,
            started_at: chrono::Utc::now(),
            kept_at: std::time::Instant::now(),
        };
        let key = keep_key("alice", Some("shared/f/e"), None).unwrap();

        // Kept, then reconnected with the same request: same browser, running.
        let port = {
            let s = spawn().await;
            let p = s.vnc_port();
            web.keep(key.clone(), kept(s), "t1").await;
            p
        };
        assert_eq!(web.kept_count().await, 1);
        let back = web.take_kept(&key, "fp1").await.expect("reused");
        assert_eq!(back.session.vnc_port(), port);
        assert!(vnc_answers(port).await);
        assert_eq!(web.kept_count().await, 0);

        // A changed request gets nothing, and the kept browser is shut down.
        web.keep(key.clone(), back, "t2").await;
        assert!(web.take_kept(&key, "fp2").await.is_none());
        assert_eq!(web.kept_count().await, 0);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!vnc_answers(port).await);

        // Expired ones are reaped.
        let mut old = kept(spawn().await);
        old.kept_at -= std::time::Duration::from_secs(11 * 60);
        let old_port = old.session.vnc_port();
        web.keep(key.clone(), old, "t3").await;
        assert_eq!(web.reap_kept().await, 1);
        assert_eq!(web.kept_count().await, 0);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!vnc_answers(old_port).await);

        // Ended on purpose after the disconnect: shut down at once.
        let s = spawn().await;
        let p = s.vnc_port();
        web.keep(key.clone(), kept(s), "s1").await;
        assert!(web.kept_until().await.contains_key("s1"));
        assert!(!web.discard_kept_from("other").await);
        assert!(web.discard_kept_from("s1").await);
        assert_eq!(web.kept_count().await, 0);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!vnc_answers(p).await);
    }

    fn cfg() -> WebConfig {
        let mut c = WebConfig::default();
        c.upstreams.insert("squid".into(), "127.0.0.1:3128".into());
        c
    }

    #[test]
    fn own_addrs_expand_unspecified() {
        let a = own_addrs("127.0.0.1:4822", "0.0.0.0:8089");
        assert!(a.contains(&"127.0.0.1:4822".parse().unwrap()));
        assert!(a.contains(&"127.0.0.1:8089".parse().unwrap()));
        assert!(a.contains(&"[::1]:8089".parse().unwrap()));
        assert!(!a.iter().any(|s| s.ip().is_unspecified()));
    }

    #[test]
    fn host_port_split() {
        assert_eq!(
            split_host_port("127.0.0.1:3128"),
            Some(("127.0.0.1".into(), 3128))
        );
        assert_eq!(split_host_port("[::1]:3128"), Some(("::1".into(), 3128)));
        assert_eq!(
            split_host_port("squid.lan:8080"),
            Some(("squid.lan".into(), 8080))
        );
        assert_eq!(split_host_port("::1:3128"), None);
        assert_eq!(split_host_port("squid"), None);
        assert_eq!(split_host_port(":3128"), None);
        assert_eq!(split_host_port("squid:0"), None);
    }

    #[test]
    fn defaults_are_container_chromium_direct_filtered() {
        let c = resolve(&cfg(), &WebRequest::default()).unwrap();
        assert_eq!(c.mode, WebMode::Container);
        assert_eq!(c.browser, WebBrowser::Chromium);
        assert_eq!(c.route, ProxyRoute::Direct);
        assert!(c.filter);
    }

    #[test]
    fn entry_overrides_the_site() {
        let req = WebRequest {
            mode: Some("container"),
            browser: Some("firefox"),
            proxy: Some("squid"),
            proxy_filter: Some(false),
        };
        let c = resolve(&cfg(), &req).unwrap();
        assert_eq!(c.browser, WebBrowser::Firefox);
        assert_eq!(
            c.route,
            ProxyRoute::Upstream {
                name: "squid".into(),
                addr: "127.0.0.1:3128".into()
            }
        );
        assert!(!c.filter);
    }

    #[test]
    fn empty_strings_follow_the_site() {
        let req = WebRequest {
            mode: Some(""),
            browser: Some(""),
            proxy: Some(""),
            proxy_filter: None,
        };
        assert_eq!(
            resolve(&cfg(), &req).unwrap(),
            resolve(&cfg(), &WebRequest::default()).unwrap()
        );
    }

    #[test]
    fn host_mode_rules() {
        let mut c = cfg();
        let host = WebRequest {
            mode: Some("host"),
            ..Default::default()
        };
        assert_eq!(resolve(&c, &host).unwrap().mode, WebMode::Host);
        let firefox = WebRequest {
            mode: Some("host"),
            browser: Some("firefox"),
            ..Default::default()
        };
        assert!(resolve(&c, &firefox).is_err());
        c.allow_host_mode = false;
        assert!(resolve(&c, &host).is_err());
    }

    #[test]
    fn unfiltered_needs_an_upstream_and_names_must_exist() {
        let unfiltered = WebRequest {
            proxy_filter: Some(false),
            ..Default::default()
        };
        assert!(resolve(&cfg(), &unfiltered).is_err());
        let unknown = WebRequest {
            proxy: Some("nope"),
            ..Default::default()
        };
        assert!(resolve(&cfg(), &unknown).is_err());
        let bad_mode = WebRequest {
            mode: Some("vm"),
            ..Default::default()
        };
        assert!(resolve(&cfg(), &bad_mode).is_err());
    }

    #[test]
    fn config_validation() {
        let mut c = cfg();
        assert!(c.validate().is_ok());
        c.proxy = "nope".into();
        assert!(c.validate().is_err());
        c.proxy = "direct".into();
        c.proxy_filter = false;
        assert!(c.validate().is_err());
        c.proxy = "squid".into();
        assert!(c.validate().is_ok());
        c.upstreams.insert("bad".into(), "nohost".into());
        assert!(c.validate().is_err());
        c.upstreams.remove("bad");
        c.socket_dir = std::path::PathBuf::from(format!("/{}", "x".repeat(70)));
        assert!(c.validate().is_err());
        let h = WebConfig {
            default_mode: WebMode::Host,
            allow_host_mode: false,
            ..Default::default()
        };
        assert!(h.validate().is_err());
    }

    #[test]
    fn web_section_parses_from_toml() {
        let c: crate::config::Config = toml::from_str(
            r#"
[web]
default_mode = "host"
proxy = "squid"
proxy_filter = false
[web.upstreams]
squid = "127.0.0.1:3128"
[web.images]
firefox = "local/ff:1"
"#,
        )
        .unwrap();
        assert_eq!(c.web.default_mode, WebMode::Host);
        assert_eq!(c.web.images.firefox, "local/ff:1");
        assert!(c
            .web
            .images
            .chromium
            .starts_with("sol1/rustguac-web-chromium:"));
        assert!(c.web.validate().is_ok());
        let f: crate::config::Config =
            toml::from_str("[web]\ndefault_browser = \"firefox\"\n").unwrap();
        assert_eq!(f.web.default_browser, WebBrowser::Firefox);
        let mut bad = f.web.clone();
        bad.default_mode = WebMode::Host;
        assert!(bad.validate().is_err());
        let d: crate::config::Config = toml::from_str("").unwrap();
        assert_eq!(d.web.default_mode, WebMode::Container);
        assert!(crate::config::web_section_present(
            "[web]\nproxy = \"direct\"\n"
        ));
        assert!(crate::config::web_section_present(
            "[web.upstreams]\nsquid = \"127.0.0.1:3128\"\n"
        ));
        assert!(!crate::config::web_section_present(
            "listen_addr = \"127.0.0.1:8089\"\n[vdi]\n"
        ));
    }
}
