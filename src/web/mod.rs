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
}

/// Starts and stops web session browsers in either mode.
pub struct WebManager {
    cfg: WebConfig,
    host: Arc<BrowserManager>,
    container: container::ContainerDriver,
    xvnc_path: String,
    chromium_path: String,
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
        }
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
