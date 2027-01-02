//! Container mode for web sessions: one container per session, no network.
//!
//! The session directory (`[web] socket_dir/<session id>`, mode 0700) is
//! bind-mounted at `/run/rg` and holds:
//! - `proxy.sock`: rustguac's filtering proxy for this session;
//! - `vnc.sock`: the container's Xvnc, relayed to a loopback port for guacd;
//! - `cdp.sock`: Chromium DevTools when a login script needs it;
//! - `policy.json`, `url` and `seed/` (profile files such as autofill),
//!   written by rustguac before the container starts.
//!
//! The container runs as rustguac's own uid and gid, so nothing in the
//! directory needs to be readable by anyone else.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptions, InspectImageOptions, ListContainersOptions,
    ListImagesOptions, LogsOptions, RemoveContainerOptions, RemoveImageOptions,
    StartContainerOptions,
};
use bollard::Docker;
use futures_util::StreamExt;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use super::proxy::{self, ProxyPolicy};
use super::{policy, ProxyRoute, SpawnSpec, WebChoice};
use crate::config::{WebBrowser, WebConfig};

/// Seccomp profile: Moby's default plus `clone`, `unshare`, `setns` and
/// `chroot`, which Chromium's and Firefox's own sandboxes need. Without it
/// the browsers refuse to start, and `--no-sandbox` is not an option.
const SECCOMP_PROFILE: &str = include_str!("seccomp.json");

/// Label on every web session container (VDI uses `rustguac.managed`).
const LABEL_WEB: &str = "rustguac.web";
const LABEL_SESSION: &str = "rustguac.web.session";
/// Label every browser image carries (see contrib/web-images).
const IMAGE_LABEL_BROWSER: &str = "org.rustguac.web.browser";

/// A running container session.
pub struct ContainerSession {
    pub container_id: String,
    pub dir: PathBuf,
    /// Loopback port guacd dials; relayed to `vnc.sock`.
    pub vnc_port: u16,
    /// Loopback port relayed to `cdp.sock`, when asked for.
    pub cdp_port: Option<u16>,
    /// Stops the proxy and the relays.
    cancel: CancellationToken,
}

#[derive(Debug, Serialize, Default)]
pub struct ContainerStatus {
    pub ready: bool,
    /// e.g. "Docker 29.3.1" or "Podman 5.4.0".
    pub runtime: Option<String>,
    pub error: Option<String>,
    pub images: Vec<ImageStatus>,
}

#[derive(Debug, Serialize)]
pub struct ImageStatus {
    pub browser: WebBrowser,
    pub image: String,
    pub present: bool,
}

/// Network rules every container session's proxy applies.
#[derive(Debug, Clone, Default)]
pub struct NetworkRules {
    pub allowed_networks: Vec<ipnetwork::IpNetwork>,
    pub denied_addrs: Vec<SocketAddr>,
}

pub struct ContainerDriver {
    cfg: WebConfig,
    client: Result<Docker, String>,
    rules: std::sync::RwLock<NetworkRules>,
    /// The AppArmor setting to use, settled on first start (see
    /// [`ContainerDriver::apparmor`]). None = the runtime's default.
    apparmor: tokio::sync::OnceCell<Option<String>>,
    /// What the runtime needs told differently, settled once it has said
    /// what it is (see [`ContainerDriver::runtime_opts`]).
    runtime: tokio::sync::OnceCell<RuntimeOpts>,
}

/// Per-runtime container options: Docker and Podman, rootful or rootless
/// Podman, take some settings differently.
#[derive(Clone, Debug)]
struct RuntimeOpts {
    /// The `seccomp=` security option.
    seccomp: String,
    /// `keep-id` for rootless Podman, so the container's user is rustguac's
    /// own uid on the host and can use the 0700 session directory.
    userns_mode: Option<String>,
}

fn connect(socket: &str) -> Result<Docker, String> {
    if socket == "/var/run/docker.sock" {
        Docker::connect_with_socket_defaults()
    } else {
        Docker::connect_with_socket(socket, 120, bollard::API_DEFAULT_VERSION)
    }
    .map_err(|e| format!("cannot use container socket {}: {}", socket, e))
}

impl ContainerDriver {
    pub fn new(cfg: WebConfig) -> Self {
        let client = connect(&cfg.docker_socket);
        Self {
            cfg,
            client,
            rules: Default::default(),
            apparmor: tokio::sync::OnceCell::new(),
            runtime: tokio::sync::OnceCell::new(),
        }
    }

    /// Set the site-wide network rules (from `web_allowed_networks`, guacd
    /// and rustguac's own addresses).
    pub fn set_rules(&self, rules: NetworkRules) {
        *self.rules.write().unwrap() = rules;
    }

    /// Security options every browser container gets.
    fn security_opt(seccomp: &str, apparmor: Option<&str>) -> Vec<String> {
        let mut opts = vec!["no-new-privileges:true".into(), seccomp.to_string()];
        if let Some(p) = apparmor {
            opts.push(format!("apparmor={}", p));
        }
        opts
    }

    /// How to tell this runtime the session's security options. Docker
    /// takes the seccomp profile inline; Podman's Docker-compatible API reads
    /// it as a path on its side, so for Podman it is written to
    /// `socket_dir/seccomp.json`. Rootless Podman maps users, so containers
    /// get `keep-id`; rootless Docker has no equivalent and is refused. Not
    /// settled while the runtime can't be asked. Asked once per process, so
    /// only the first session pays for it.
    async fn runtime_opts(&self, client: &Docker) -> Result<RuntimeOpts, String> {
        self.runtime
            .get_or_try_init(|| async {
                // Asked together: Podman takes over a second for each.
                let (v, info) = tokio::join!(client.version(), client.info());
                let v =
                    v.map_err(|e| format!("cannot ask the container runtime its version: {}", e))?;
                let info = info
                    .map_err(|e| format!("cannot ask the container runtime about itself: {}", e))?;
                let rootless = info
                    .security_options
                    .unwrap_or_default()
                    .iter()
                    .any(|o| o.split(',').any(|kv| kv == "name=rootless"));
                runtime_opts_for(
                    crate::vdi::docker::version_is_podman(&v),
                    rootless,
                    &self.cfg.socket_dir,
                )
            })
            .await
            .cloned()
    }

    /// Which AppArmor profile browser containers run under. The configured
    /// one if set; otherwise the runtime's default if a probe container can
    /// create a user namespace under it, else none (with a warning).
    async fn apparmor(&self, client: &Docker, image: &str, rt: &RuntimeOpts) -> Option<String> {
        if let Some(p) = self.cfg.apparmor_profile.as_ref().filter(|p| !p.is_empty()) {
            return Some(p.clone());
        }
        self.apparmor
            .get_or_init(|| async {
                match userns_probe(client, image, rt, None).await {
                    Ok(true) => None,
                    Ok(false) => match userns_probe(client, image, rt, Some("unconfined")).await {
                        Ok(true) => {
                            tracing::warn!(
                                "The container runtime's default AppArmor profile blocks the user \
                                 namespaces Chromium's and Firefox's sandboxes need (Docker before \
                                 29.10 on AppArmor 4), so web session containers run without \
                                 AppArmor. Seccomp, dropped capabilities, no network and a \
                                 read-only root still apply. To keep AppArmor, load \
                                 /opt/rustguac/share/apparmor-rustguac-web (as \
                                 /etc/apparmor.d/rustguac-web) and set \
                                 [web] apparmor_profile = \"rustguac-web\"."
                            );
                            Some("unconfined".to_string())
                        }
                        _ => {
                            tracing::warn!(
                                "Browser containers cannot create the user namespaces Chromium's \
                                 and Firefox's sandboxes need, with or without AppArmor (Ubuntu \
                                 23.10 and later restrict them for unconfined programs). Web \
                                 sessions in containers will fail until you load \
                                 /opt/rustguac/share/apparmor-rustguac-web (as \
                                 /etc/apparmor.d/rustguac-web) and set \
                                 [web] apparmor_profile = \"rustguac-web\"."
                            );
                            None
                        }
                    },
                    Err(e) => {
                        tracing::warn!(error = %e, "Could not probe user namespaces in containers");
                        None
                    }
                }
            })
            .await
            .clone()
    }

    fn client(&self) -> Result<&Docker, String> {
        self.client.as_ref().map_err(|e| e.clone())
    }

    pub async fn status(&self) -> ContainerStatus {
        let mut st = ContainerStatus::default();
        let client = match self.client() {
            Ok(c) => c,
            Err(e) => {
                st.error = Some(e);
                return st;
            }
        };
        match tokio::time::timeout(Duration::from_secs(5), client.version()).await {
            Ok(Ok(v)) => {
                let name = if crate::vdi::docker::version_is_podman(&v) {
                    "Podman"
                } else {
                    "Docker"
                };
                st.runtime = Some(format!("{} {}", name, v.version.unwrap_or_default()));
            }
            Ok(Err(e)) => {
                st.error = Some(format!(
                    "cannot reach the container runtime at {}: {}",
                    self.cfg.docker_socket, e
                ));
                return st;
            }
            Err(_) => {
                st.error = Some(format!(
                    "the container runtime at {} did not answer",
                    self.cfg.docker_socket
                ));
                return st;
            }
        }
        for browser in [WebBrowser::Chromium, WebBrowser::Firefox] {
            let image = self.cfg.images.for_browser(browser).to_string();
            let present = client
                .inspect_image(&image, None::<InspectImageOptions>)
                .await
                .is_ok();
            st.images.push(ImageStatus {
                browser,
                image,
                present,
            });
        }
        // Ready when the runtime answers; a missing image is pulled on first
        // use when pull_images is on, so it only blocks when that is off.
        st.ready = self.cfg.pull_images || st.images.iter().all(|i| i.present);
        st
    }

    /// Remove containers and session directories left by a crash.
    pub async fn sweep(&self) {
        if let Ok(client) = self.client() {
            let mut filters = HashMap::new();
            filters.insert("label".to_string(), vec![format!("{}=true", LABEL_WEB)]);
            let opts = ListContainersOptions {
                all: true,
                filters: Some(filters),
                ..Default::default()
            };
            if let Ok(list) = client.list_containers(Some(opts)).await {
                for c in list {
                    if let Some(id) = c.id {
                        tracing::info!(container_id = %id, "Removing leftover web session container");
                        let _ = remove(client, &id).await;
                    }
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(&self.cfg.socket_dir) {
            for e in rd.flatten() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    async fn ensure_image(&self, client: &Docker, image: &str) -> Result<(), String> {
        if client
            .inspect_image(image, None::<InspectImageOptions>)
            .await
            .is_ok()
        {
            return Ok(());
        }
        if !self.cfg.pull_images {
            return Err(format!(
                "web session image {} is not on this host (pull it, or set [web] pull_images = true)",
                image
            ));
        }
        tracing::info!(image = %image, "Pulling web session image");
        pull(client, image).await
    }

    /// Fetch a newer copy of each browser image already on this host, so an
    /// image republished with browser fixes reaches new sessions without a
    /// rustguac upgrade. Sessions already running keep the copy they started
    /// with. An image not here yet is left for its first session to pull.
    pub async fn refresh_images(&self) {
        if !self.cfg.pull_images {
            return;
        }
        let Ok(client) = self.client() else { return };
        let mut images: Vec<String> = [WebBrowser::Chromium, WebBrowser::Firefox]
            .into_iter()
            .map(|b| self.cfg.images.for_browser(b).to_string())
            .collect();
        images.dedup();
        for image in &images {
            let image = image.clone();
            let Ok(before) = client
                .inspect_image(&image, None::<InspectImageOptions>)
                .await
            else {
                continue;
            };
            if let Err(e) = pull(client, &image).await {
                tracing::warn!(image = %image, error = %e,
                    "Could not check for a newer web session image; trying again later");
                continue;
            }
            let after = client
                .inspect_image(&image, None::<InspectImageOptions>)
                .await
                .ok()
                .and_then(|i| i.id);
            if after.is_some() && after != before.id {
                tracing::info!(image = %image, "Updated web session image; new sessions use it");
            }
        }
        remove_unconfigured_images(client, &images).await;
        remove_replaced_images(client).await;
    }

    /// Pull a browser's image now if it is missing, so the first session
    /// after an upgrade doesn't wait for it (or outlast a reverse proxy's
    /// timeout while it downloads). Called at startup; failures are logged
    /// and the first session tries again.
    pub async fn prepull(&self, browser: WebBrowser) {
        if !self.cfg.pull_images {
            return;
        }
        let Ok(client) = self.client() else { return };
        let image = self.cfg.images.for_browser(browser).to_string();
        let started = std::time::Instant::now();
        match self.ensure_image(client, &image).await {
            Ok(()) if started.elapsed() > Duration::from_secs(1) => {
                tracing::info!(image = %image, secs = started.elapsed().as_secs(), "Pulled web session image")
            }
            Ok(()) => {}
            Err(e) => tracing::warn!(image = %image, error = %e,
                "Could not pull the web session image at startup; the first web session will try again"),
        }
    }

    pub async fn spawn(
        &self,
        choice: &WebChoice,
        spec: &SpawnSpec<'_>,
    ) -> Result<ContainerSession, String> {
        let client = self.client()?;
        let image = self.cfg.images.for_browser(choice.browser).to_string();
        self.ensure_image(client, &image).await?;

        let dir = self.cfg.socket_dir.join(spec.session_id);
        prepare_dir(&self.cfg.socket_dir, &dir)?;
        let cancel = CancellationToken::new();
        match self
            .start(client, &image, &dir, choice, spec, &cancel)
            .await
        {
            Ok(s) => Ok(s),
            Err((e, id)) => {
                cancel.cancel();
                if let Some(id) = id {
                    let _ = remove(client, &id).await;
                }
                let _ = std::fs::remove_dir_all(&dir);
                Err(e)
            }
        }
    }

    async fn start(
        &self,
        client: &Docker,
        image: &str,
        dir: &Path,
        choice: &WebChoice,
        spec: &SpawnSpec<'_>,
        cancel: &CancellationToken,
    ) -> Result<ContainerSession, (String, Option<String>)> {
        let fail = |e: String| (e, None::<String>);

        // Files the container reads at start.
        let entry = spec.policy.cloned().unwrap_or_default();
        let input = self.policy_input(&entry, spec.need_cdp).map_err(fail)?;
        let (pol, ignored) = policy::build(choice.browser, &input);
        if !ignored.is_empty() {
            tracing::warn!(session_id = %spec.session_id, keys = ?ignored,
                "Entry's extra browser policy sets keys rustguac controls; those were ignored");
        }
        write_private(&dir.join("policy.json"), pol.to_string().as_bytes()).map_err(fail)?;
        let ca_files = policy::ca_files(&input);
        if !ca_files.is_empty() {
            let ca_dir = dir.join("ca");
            std::fs::create_dir(&ca_dir).map_err(|e| fail(e.to_string()))?;
            for (name, pem) in &ca_files {
                write_private(&ca_dir.join(name), pem.as_bytes()).map_err(fail)?;
            }
        }
        write_private(&dir.join("url"), spec.url.as_bytes()).map_err(fail)?;
        if let (Some(creds), WebBrowser::Chromium) = (spec.autofill, choice.browser) {
            let seed = dir.join("seed");
            std::fs::create_dir_all(&seed).map_err(|e| fail(e.to_string()))?;
            if let Err(e) = crate::browser::populate_login_data(&seed, creds) {
                tracing::warn!(session_id = %spec.session_id, error = %e,
                    "Could not prepare autofill (session continues without it)");
            }
        }

        // The proxy listens before the container exists.
        let rules = self.rules.read().unwrap().clone();
        let policy = ProxyPolicy {
            session_id: spec.session_id.to_string(),
            filter: choice.filter,
            allowed_domains: spec.allowed_domains.map(|d| d.to_vec()).unwrap_or_default(),
            allowed_networks: rules.allowed_networks,
            denied_addrs: rules.denied_addrs,
            upstream: match &choice.route {
                ProxyRoute::Direct => None,
                ProxyRoute::Upstream { addr, .. } => Some(addr.clone()),
            },
            tunnels: spec.tunnels.clone(),
        };
        let listener = UnixListener::bind(dir.join("proxy.sock"))
            .map_err(|e| fail(format!("cannot create the proxy socket: {}", e)))?;
        tokio::spawn(proxy::serve(listener, Arc::new(policy), cancel.clone()));

        let rt = self.runtime_opts(client).await.map_err(fail)?;
        let apparmor = self.apparmor(client, image, &rt).await;

        // The container runs as rustguac's own user, so the 0700 directory
        // and its sockets need no wider permissions. Running rustguac as
        // root is the exception: browsers refuse root without --no-sandbox,
        // so the container gets nobody, and the directory goes to it.
        let (uid, gid) = container_user();
        if unsafe { libc::geteuid() } == 0 {
            chown_tree(dir, uid, gid).map_err(fail)?;
        }
        let mut labels = HashMap::new();
        labels.insert(LABEL_WEB.to_string(), "true".to_string());
        labels.insert(LABEL_SESSION.to_string(), spec.session_id.to_string());
        let mut tmpfs = HashMap::new();
        tmpfs.insert(
            "/tmp".to_string(),
            "rw,nosuid,nodev,size=512m,mode=1777".to_string(),
        );
        tmpfs.insert(
            "/home/browser".to_string(),
            "rw,nosuid,nodev,size=2g,mode=1777".to_string(),
        );
        let host_config = HostConfig {
            network_mode: Some("none".into()),
            binds: Some(vec![format!("{}:/run/rg:rw", dir.display())]),
            tmpfs: Some(tmpfs),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(Self::security_opt(&rt.seccomp, apparmor.as_deref())),
            userns_mode: rt.userns_mode.clone(),
            init: Some(true),
            pids_limit: Some(self.cfg.pids_limit),
            memory: (self.cfg.memory_limit_mb > 0)
                .then(|| (self.cfg.memory_limit_mb * 1024 * 1024) as i64),
            nano_cpus: (self.cfg.cpu_limit > 0.0)
                .then_some((self.cfg.cpu_limit * 1_000_000_000.0) as i64),
            shm_size: Some((self.cfg.shm_size_mb * 1024 * 1024) as i64),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            user: Some(format!("{}:{}", uid, gid)),
            env: Some(
                vec![
                    "HOME=/home/browser".into(),
                    format!("RG_WIDTH={}", spec.width),
                    format!("RG_HEIGHT={}", spec.height),
                    format!("RG_CDP={}", if spec.need_cdp { 1 } else { 0 }),
                    format!("RG_KIOSK={}", if entry.kiosk() { 1 } else { 0 }),
                ]
                .into_iter()
                // The browser shows times the way it did in host mode (a
                // container is otherwise in UTC).
                .chain(crate::timezone::host().map(|tz| format!("TZ={}", tz)))
                .collect(),
            ),
            labels: Some(labels),
            host_config: Some(host_config),
            ..Default::default()
        };
        let name = format!("rustguac-web-{}", spec.session_id);
        let created = client
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(name.clone()),
                    ..Default::default()
                }),
                body,
            )
            .await
            .map_err(|e| fail(format!("could not create the browser container: {}", e)))?;
        let id = created.id;
        let with_id = |e: String| (e, Some(id.clone()));
        client
            .start_container(&id, None::<StartContainerOptions>)
            .await
            .map_err(|e| with_id(format!("could not start the browser container: {}", e)))?;

        let vnc_sock = dir.join("vnc.sock");
        let ready = Duration::from_secs(self.cfg.ready_timeout_secs);
        if let Err(e) = wait_for_vnc(&vnc_sock, ready).await {
            let logs = tail_logs(client, &id).await;
            tracing::error!(session_id = %spec.session_id, container = %name, logs = %logs,
                "Browser container did not become ready");
            return Err(with_id(format!(
                "the browser container did not become ready: {}{}",
                e,
                if logs.is_empty() {
                    String::new()
                } else {
                    format!(" (container output: {})", logs)
                }
            )));
        }

        let vnc_port = relay(vnc_sock, cancel.clone())
            .await
            .map_err(|e| with_id(format!("cannot open the VNC relay: {}", e)))?;
        let cdp_port = if spec.need_cdp {
            Some(
                relay(dir.join("cdp.sock"), cancel.clone())
                    .await
                    .map_err(|e| with_id(format!("cannot open the DevTools relay: {}", e)))?,
            )
        } else {
            None
        };
        // Chromium opens DevTools before its first tab. A login script that
        // connects in that gap finds no page, opens its own and drives that
        // one while the user watches the session's tab, so wait for the tab.
        if let Some(port) = cdp_port {
            if let Err(e) = wait_for_cdp_page(port, ready).await {
                tracing::warn!(session_id = %spec.session_id, error = %e,
                    "Browser tab not visible over DevTools yet; starting the login script anyway");
            }
        }

        tracing::info!(session_id = %spec.session_id, container = %name,
            browser = choice.browser.as_str(), vnc_port, filter = choice.filter,
            "Browser container ready");
        Ok(ContainerSession {
            container_id: id,
            dir: dir.to_path_buf(),
            vnc_port,
            cdp_port,
            cancel: cancel.clone(),
        })
    }

    /// Policy inputs from the site's CA files and the entry's settings.
    fn policy_input(
        &self,
        entry: &policy::WebEntryPolicy,
        need_cdp: bool,
    ) -> Result<policy::PolicyInput, String> {
        let mut ca_der = Vec::new();
        for path in &self.cfg.ca_certs {
            let pem = std::fs::read_to_string(path)
                .map_err(|e| format!("[web] ca_certs: cannot read {}: {}", path.display(), e))?;
            ca_der.extend(policy::parse_pem_certs(
                &pem,
                &format!("[web] ca_certs {}", path.display()),
            )?);
        }
        if let Some(pem) = entry.ca_certs.as_deref() {
            ca_der.extend(policy::parse_pem_certs(pem, "the entry's CA certificates")?);
        }
        Ok(policy::PolicyInput {
            need_cdp,
            url_blocklist: entry.url_blocklist.clone(),
            url_allowlist: entry.url_allowlist.clone(),
            ca_der,
            extra: entry.extra()?,
        })
    }

    pub async fn kill(&self, s: &mut ContainerSession) {
        s.cancel.cancel();
        if let Ok(client) = self.client() {
            if let Err(e) = remove(client, &s.container_id).await {
                tracing::warn!(container_id = %s.container_id, error = %e,
                    "Could not remove web session container");
            }
        }
        let dir = s.dir.clone();
        tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(&dir);
        });
        tracing::info!(container_id = %s.container_id, "Web session container removed");
    }
}

/// Can a container (same hardening as a session) create a user namespace
/// under this AppArmor setting? Runs `unshare -U -r true` in the image.
async fn userns_probe(
    client: &Docker,
    image: &str,
    rt: &RuntimeOpts,
    apparmor: Option<&str>,
) -> Result<bool, String> {
    let (uid, gid) = container_user();
    let body = ContainerCreateBody {
        image: Some(image.to_string()),
        user: Some(format!("{}:{}", uid, gid)),
        entrypoint: Some(vec![
            "unshare".into(),
            "-U".into(),
            "-r".into(),
            "true".into(),
        ]),
        labels: Some(HashMap::from([(LABEL_WEB.to_string(), "true".to_string())])),
        host_config: Some(HostConfig {
            network_mode: Some("none".into()),
            readonly_rootfs: Some(true),
            cap_drop: Some(vec!["ALL".into()]),
            security_opt: Some(ContainerDriver::security_opt(&rt.seccomp, apparmor)),
            userns_mode: rt.userns_mode.clone(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let id = client
        .create_container(None::<CreateContainerOptions>, body)
        .await
        .map_err(|e| e.to_string())?
        .id;
    let result = async {
        client
            .start_container(&id, None::<StartContainerOptions>)
            .await
            .map_err(|e| e.to_string())?;
        let mut wait =
            client.wait_container(&id, None::<bollard::query_parameters::WaitContainerOptions>);
        match tokio::time::timeout(Duration::from_secs(20), wait.next()).await {
            Ok(Some(Ok(r))) => Ok(r.status_code == 0),
            // bollard reports a non-zero exit as an error.
            Ok(Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. }))) => {
                Ok(code == 0)
            }
            Ok(Some(Err(e))) => Err(e.to_string()),
            _ => Err("probe container did not finish".into()),
        }
    }
    .await;
    let _ = remove(client, &id).await;
    result
}

async fn remove(client: &Docker, id: &str) -> Result<(), bollard::errors::Error> {
    client
        .remove_container(
            id,
            Some(RemoveContainerOptions {
                force: true,
                v: true,
                ..Default::default()
            }),
        )
        .await
}

/// The uid:gid a browser container runs as.
fn container_user() -> (u32, u32) {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        (65534, 65534)
    } else {
        (uid, gid)
    }
}

/// Hand a session directory (and what's in it) to the container's user.
fn chown_tree(dir: &Path, uid: u32, gid: u32) -> Result<(), String> {
    fn walk(p: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
        std::os::unix::fs::lchown(p, Some(uid), Some(gid))?;
        if p.is_dir() && !p.is_symlink() {
            for e in std::fs::read_dir(p)? {
                walk(&e?.path(), uid, gid)?;
            }
        }
        Ok(())
    }
    walk(dir, uid, gid)
        .map_err(|e| format!("cannot hand {} to the container: {}", dir.display(), e))
}

/// Create the socket directory and this session's directory, both 0700.
fn prepare_dir(base: &Path, dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|e| format!("cannot create {}: {}", base.display(), e))?;
    let _ = std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {}", dir.display(), e))
}

/// The options for a runtime: see [`ContainerDriver::runtime_opts`].
fn runtime_opts_for(
    podman: bool,
    rootless: bool,
    socket_dir: &Path,
) -> Result<RuntimeOpts, String> {
    if !podman {
        if rootless {
            return Err(
                "rootless Docker can't run browser containers: it maps rustguac's \
                        user to root inside them, and the browsers won't run as root. Use \
                        Docker, rootless or rootful Podman, or [web] default_mode = \"host\""
                    .into(),
            );
        }
        return Ok(RuntimeOpts {
            seccomp: format!("seccomp={}", SECCOMP_PROFILE),
            userns_mode: None,
        });
    }
    let path = write_seccomp_file(socket_dir)?;
    Ok(RuntimeOpts {
        seccomp: format!("seccomp={}", path.display()),
        userns_mode: rootless.then(|| "keep-id".to_string()),
    })
}

/// Write the seccomp profile as `base/seccomp.json` for Podman, which reads
/// it by path. Replaced atomically, so a container being created never sees
/// half a file.
fn write_seccomp_file(base: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|e| format!("cannot create {}: {}", base.display(), e))?;
    let path = base.join("seccomp.json");
    let tmp = base.join(".seccomp.json.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, SECCOMP_PROFILE.as_bytes())?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    Ok(path)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|e| format!("cannot write {}: {}", path.display(), e))
}

/// Wait until Xvnc answers on its socket with the RFB greeting.
async fn wait_for_vnc(sock: &Path, limit: Duration) -> Result<(), String> {
    let attempt = async {
        loop {
            if let Ok(mut s) = UnixStream::connect(sock).await {
                let mut greet = [0u8; 4];
                if s.read_exact(&mut greet).await.is_ok() && &greet == b"RFB " {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(limit, attempt)
        .await
        .map_err(|_| format!("no VNC display after {} s", limit.as_secs()))
}

/// Wait until DevTools on `port` lists a page with a web URL (the session's
/// first tab).
async fn wait_for_cdp_page(port: u16, limit: Duration) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!(
        "http://{}:{}/json/list",
        crate::internal_addr::INTERNAL_HOST,
        port
    );
    let attempt = async {
        loop {
            if let Ok(resp) = client.get(&url).send().await {
                if let Ok(targets) = resp.json::<Vec<serde_json::Value>>().await {
                    if targets.iter().any(cdp_target_is_tab) {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(limit, attempt)
        .await
        .map_err(|_| format!("no tab after {} s", limit.as_secs()))
}

fn cdp_target_is_tab(t: &serde_json::Value) -> bool {
    t["type"] == "page"
        && t["url"]
            .as_str()
            .is_some_and(|u| u.starts_with("http://") || u.starts_with("https://"))
}

/// Relay a fresh port on rustguac's own loopback address to a Unix socket
/// until `cancel` fires.
async fn relay(sock: PathBuf, cancel: CancellationToken) -> std::io::Result<u16> {
    let listener = TcpListener::bind(crate::internal_addr::INTERNAL_ANY_PORT).await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                a = listener.accept() => a,
            };
            let Ok((mut tcp, _)) = accepted else {
                continue;
            };
            let sock = sock.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let Ok(mut unix) = UnixStream::connect(&sock).await else {
                    return;
                };
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix) => {}
                }
            });
        }
    });
    Ok(port)
}

/// The last lines a container printed, for error messages.
async fn tail_logs(client: &Docker, id: &str) -> String {
    let opts = LogsOptions {
        stdout: true,
        stderr: true,
        tail: "20".into(),
        ..Default::default()
    };
    let mut out = String::new();
    let mut stream = client.logs(id, Some(opts));
    while let Some(Ok(chunk)) = stream.next().await {
        out.push_str(&chunk.to_string());
        if out.len() > 2000 {
            out.truncate(2000);
            break;
        }
    }
    out.trim().replace('\n', " | ")
}

/// Pull `image`, waiting for the runtime to finish. Only changed layers are
/// downloaded, so pulling an image that is already current costs one check
/// with the registry.
async fn pull(client: &Docker, image: &str) -> Result<(), String> {
    let opts = CreateImageOptions {
        from_image: Some(image.to_string()),
        ..Default::default()
    };
    let mut stream = client.create_image(Some(opts), None, None);
    while let Some(item) = stream.next().await {
        if let Err(e) = item {
            return Err(format!("could not pull {}: {}", image, e));
        }
    }
    Ok(())
}

/// Remove browser images (those built from contrib/web-images, which carry
/// the browser label) that `[web.images]` no longer names, such as the
/// previous rustguac version's. They are removed by tag; an image a
/// container still uses keeps its tag and goes on a later pass.
async fn remove_unconfigured_images(client: &Docker, configured: &[String]) {
    let mut keep = Vec::new();
    for image in configured {
        if let Ok(Some(id)) = client
            .inspect_image(image, None::<InspectImageOptions>)
            .await
            .map(|i| i.id)
        {
            keep.push(id);
        }
    }
    // Nothing to compare against (the runtime is failing, or no configured
    // image is here yet): leave everything alone.
    if keep.is_empty() {
        return;
    }
    let mut filters = HashMap::new();
    filters.insert("label".to_string(), vec![IMAGE_LABEL_BROWSER.to_string()]);
    let opts = ListImagesOptions {
        filters: Some(filters),
        ..Default::default()
    };
    let Ok(list) = client.list_images(Some(opts)).await else {
        return;
    };
    let images: Vec<(String, Vec<String>)> =
        list.into_iter().map(|i| (i.id, i.repo_tags)).collect();
    for tag in unconfigured_tags(&images, &keep) {
        match client
            .remove_image(&tag, None::<RemoveImageOptions>, None)
            .await
        {
            Ok(_) => {
                tracing::info!(image = %tag, "Removed a web session image [web.images] no longer names")
            }
            Err(e) => tracing::debug!(image = %tag, error = %e,
                "Old web session image still in use; removing it later"),
        }
    }
}

/// The tags of the images whose id is not in `keep`. Untagged images are
/// left to `remove_replaced_images`.
fn unconfigured_tags(images: &[(String, Vec<String>)], keep: &[String]) -> Vec<String> {
    images
        .iter()
        .filter(|(id, _)| !keep.contains(id))
        .flat_map(|(_, tags)| tags.iter())
        .filter(|t| !t.is_empty() && t.as_str() != "<none>:<none>")
        .cloned()
        .collect()
}

/// Remove browser images a pull left untagged. One a container still uses
/// (a running or kept session) can't be removed yet and goes next time.
async fn remove_replaced_images(client: &Docker) {
    let mut filters = HashMap::new();
    filters.insert("dangling".to_string(), vec!["true".to_string()]);
    filters.insert("label".to_string(), vec![IMAGE_LABEL_BROWSER.to_string()]);
    let opts = ListImagesOptions {
        filters: Some(filters),
        ..Default::default()
    };
    let Ok(list) = client.list_images(Some(opts)).await else {
        return;
    };
    for img in list {
        match client
            .remove_image(&img.id, None::<RemoveImageOptions>, None)
            .await
        {
            Ok(_) => tracing::info!(image_id = %img.id, "Removed a replaced web session image"),
            Err(e) => tracing::debug!(image_id = %img.id, error = %e,
                "Replaced web session image still in use; removing it later"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn only_images_the_config_no_longer_names_are_removed() {
        let images = vec![
            (
                "sha256:new".to_string(),
                vec!["sol1/rustguac-web-chromium:1.17.1".to_string()],
            ),
            (
                "sha256:old".to_string(),
                vec![
                    "sol1/rustguac-web-chromium:1.17.0".to_string(),
                    "docker.io/sol1/rustguac-web-chromium:1.17.0-20261229".to_string(),
                ],
            ),
            (
                "sha256:ff".to_string(),
                vec!["sol1/rustguac-web-firefox:1.17.1".to_string()],
            ),
            (
                "sha256:dangling".to_string(),
                vec!["<none>:<none>".to_string()],
            ),
            ("sha256:untagged".to_string(), vec![]),
        ];
        let keep = vec!["sha256:new".to_string(), "sha256:ff".to_string()];
        assert_eq!(
            unconfigured_tags(&images, &keep),
            [
                "sol1/rustguac-web-chromium:1.17.0",
                "docker.io/sol1/rustguac-web-chromium:1.17.0-20261229"
            ]
        );
    }

    /// Needs a container runtime and locally built images:
    ///   RG_WEB_TEST_CHROMIUM=zz-rgweb-chromium:dev RG_WEB_TEST_FIREFOX=zz-rgweb-firefox:dev \
    ///     cargo test web::container -- --ignored --nocapture
    /// `RG_WEB_TEST_SOCKET` names another runtime's socket (Podman's).
    /// Docker gets the seccomp profile inline; Podman by path (its compat
    /// API reads `seccomp=` as a file), plus keep-id when rootless; rootless
    /// Docker is refused.
    #[test]
    fn runtime_options_per_runtime() {
        let dir = std::env::temp_dir().join(format!("rgw-rt-{}", std::process::id()));
        let docker = runtime_opts_for(false, false, &dir).unwrap();
        assert!(docker.seccomp.starts_with("seccomp={"));
        assert_eq!(docker.userns_mode, None);
        assert!(!dir.join("seccomp.json").exists());

        let err = runtime_opts_for(false, true, &dir).unwrap_err();
        assert!(err.contains("rootless Docker"), "{err}");

        let podman = runtime_opts_for(true, false, &dir).unwrap();
        let path = dir.join("seccomp.json");
        assert_eq!(podman.seccomp, format!("seccomp={}", path.display()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SECCOMP_PROFILE);
        assert_eq!(podman.userns_mode, None);

        let rootless = runtime_opts_for(true, true, &dir).unwrap();
        assert_eq!(rootless.userns_mode.as_deref(), Some("keep-id"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cdp_tab_detection() {
        use serde_json::json;
        assert!(cdp_target_is_tab(
            &json!({"type": "page", "url": "https://x.test/"})
        ));
        assert!(!cdp_target_is_tab(
            &json!({"type": "page", "url": "chrome://omnibox-popup.top-chrome/"})
        ));
        assert!(!cdp_target_is_tab(
            &json!({"type": "page", "url": "about:blank"})
        ));
        assert!(!cdp_target_is_tab(
            &json!({"type": "service_worker", "url": "https://x.test/sw.js"})
        ));
    }

    #[tokio::test]
    #[ignore]
    async fn container_session_end_to_end() {
        for (browser, var) in [
            (WebBrowser::Chromium, "RG_WEB_TEST_CHROMIUM"),
            (WebBrowser::Firefox, "RG_WEB_TEST_FIREFOX"),
        ] {
            let Ok(image) = std::env::var(var) else {
                eprintln!("{} not set, skipping {:?}", var, browser);
                continue;
            };
            // A page on host loopback; reaching it proves the browser's
            // traffic went container -> proxy.sock -> proxy -> host.
            let page = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let page_addr = page.local_addr().unwrap();
            let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<String>(8);
            tokio::spawn(async move {
                while let Ok((mut s, _)) = page.accept().await {
                    let tx = hit_tx.clone();
                    tokio::spawn(async move {
                        let mut b = vec![0u8; 4096];
                        let n = s.read(&mut b).await.unwrap_or(0);
                        let _ = tx.send(String::from_utf8_lossy(&b[..n]).to_string()).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    });
                }
            });

            let mut cfg = WebConfig {
                socket_dir: PathBuf::from("/tmp/rgw-test"),
                pull_images: false,
                apparmor_profile: std::env::var("RG_WEB_TEST_APPARMOR").ok(),
                ..Default::default()
            };
            // Another runtime's Docker-compatible socket, such as Podman's.
            if let Ok(socket) = std::env::var("RG_WEB_TEST_SOCKET") {
                cfg.docker_socket = socket;
            }
            match browser {
                WebBrowser::Chromium => cfg.images.chromium = image,
                WebBrowser::Firefox => cfg.images.firefox = image,
            }
            let driver = ContainerDriver::new(cfg.clone());
            driver.set_rules(NetworkRules {
                allowed_networks: vec!["127.0.0.0/8".parse().unwrap()],
                denied_addrs: vec![],
            });
            let st = driver.status().await;
            assert!(st.runtime.is_some(), "{:?}", st.error);

            let choice = super::super::resolve(
                &cfg,
                &super::super::WebRequest {
                    browser: Some(browser.as_str()),
                    ..Default::default()
                },
            )
            .unwrap();
            let sid = uuid::Uuid::new_v4().to_string();
            let url = format!("http://{}/hello", page_addr);
            let started = std::time::Instant::now();
            let mut s = driver
                .spawn(
                    &choice,
                    &SpawnSpec {
                        session_id: &sid,
                        url: &url,
                        width: 1024,
                        height: 768,
                        need_cdp: false,
                        autofill: None,
                        allowed_domains: None,
                        policy: None,
                        tunnels: HashMap::new(),
                        host_tunnel: None,
                    },
                )
                .await
                .expect("spawn");
            eprintln!("{:?}: ready in {:?}", browser, started.elapsed());

            let mut vnc =
                tokio::net::TcpStream::connect((crate::internal_addr::INTERNAL_IP, s.vnc_port))
                    .await
                    .unwrap();
            let mut greet = [0u8; 12];
            vnc.read_exact(&mut greet).await.unwrap();
            assert_eq!(&greet[..4], b"RFB ");

            let hit = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let req = hit_rx.recv().await.unwrap();
                    if req.starts_with("GET /hello") {
                        return req;
                    }
                }
            })
            .await
            .expect("the browser never reached the page through the proxy");
            assert!(hit.contains("Connection: close"));
            eprintln!("{:?}: page reached through the proxy", browser);

            let id = s.container_id.clone();
            let dir = s.dir.clone();
            driver.kill(&mut s).await;
            let client = driver.client().unwrap();
            assert!(client
                .inspect_container(
                    &id,
                    None::<bollard::query_parameters::InspectContainerOptions>
                )
                .await
                .is_err());
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!dir.exists());
        }
    }
}
