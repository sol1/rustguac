//! Docker-based VDI driver using bollard (unix socket).

use super::{ContainerInfo, ContainerSpec, VdiDriver, VdiError};
use bollard::exec::CreateExecOptions;
use bollard::models::{ContainerCreateBody, HostConfig, PortBinding};
use bollard::query_parameters::{
    CreateContainerOptions, ListContainersOptions, RemoveContainerOptions, StartContainerOptions,
    StopContainerOptions,
};
use bollard::Docker;
use std::collections::HashMap;
use std::time::Duration;
use tokio::process::Command;

/// Docker-based VDI driver. Connects to the local Docker daemon via unix socket.
pub struct DockerDriver {
    client: Docker,
    ready_timeout: Duration,
    host_port_range: Option<(u16, u16)>,
    container_hook_script: Option<String>,
    container_hook_timeout: Duration,
    /// Whether the socket is Podman's rather than Docker's, asked once.
    podman: tokio::sync::OnceCell<bool>,
    /// Whether the warning about an unprotected `home_base` has been logged.
    warned_home_base: std::sync::atomic::AtomicBool,
}

/// The bind mount for a persistent VDI home (#366). Podman takes
/// `nosuid,nodev` on the bind itself. Docker's bind syntax has no such
/// options (it refuses the mount with "invalid mode"), so on Docker the
/// protection has to come from how `home_base` is mounted on the host; see
/// [`mount_is_nosuid_nodev`].
fn home_bind(host_path: &std::path::Path, username: &str, podman: bool) -> String {
    if podman {
        format!("{}:/home/{}:nosuid,nodev", host_path.display(), username)
    } else {
        format!("{}:/home/{}", host_path.display(), username)
    }
}

/// Whether the file system holding `path` is mounted `nosuid` and `nodev`,
/// so a set-user-ID file or device node a VDI user leaves in their home is
/// inert on the host. `None` when it cannot be read.
fn mount_is_nosuid_nodev(path: &std::path::Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `st` a valid out-pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let flags = st.f_flag;
    Some(flags & libc::ST_NOSUID != 0 && flags & libc::ST_NODEV != 0)
}

/// Whether a `/version` answer comes from Podman (its compat API names its
/// engine component "Podman Engine").
pub(crate) fn version_is_podman(v: &bollard::models::SystemVersion) -> bool {
    v.components
        .iter()
        .flatten()
        .any(|c| c.name.to_ascii_lowercase().contains("podman"))
        || v.platform
            .as_ref()
            .is_some_and(|p| p.name.to_ascii_lowercase().contains("podman"))
}

impl DockerDriver {
    /// Connect to the Docker daemon.
    pub fn new(socket_path: &str) -> Result<Self, VdiError> {
        let client = if socket_path == "/var/run/docker.sock" {
            Docker::connect_with_socket_defaults()
        } else {
            Docker::connect_with_socket(socket_path, 120, bollard::API_DEFAULT_VERSION)
        }
        .map_err(|e| VdiError::Docker(format!("failed to connect to Docker socket: {}", e)))?;

        Ok(Self {
            client,
            ready_timeout: Duration::from_secs(30),
            host_port_range: None,
            container_hook_script: None,
            container_hook_timeout: Duration::from_secs(10),
            podman: tokio::sync::OnceCell::new(),
            warned_home_base: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Whether the socket is Podman's. Asked once; if the question fails,
    /// Docker is assumed, whose plain bind also works on Podman.
    async fn is_podman(&self) -> bool {
        *self
            .podman
            .get_or_init(|| async {
                match self.client.version().await {
                    Ok(v) => version_is_podman(&v),
                    Err(e) => {
                        tracing::warn!("Could not ask the container runtime its version: {}", e);
                        false
                    }
                }
            })
            .await
    }

    /// Set the timeout for waiting for xrdp readiness.
    pub fn with_ready_timeout(mut self, secs: u64) -> Self {
        self.ready_timeout = Duration::from_secs(secs);
        self
    }

    /// Restrict Docker's published host port for RDP to an inclusive range.
    pub fn with_host_port_range(mut self, start: u16, end: u16) -> Result<Self, VdiError> {
        if start == 0 || start > end {
            return Err(VdiError::Docker(format!(
                "invalid VDI port range: {}-{}",
                start, end
            )));
        }
        self.host_port_range = Some((start, end));
        Ok(self)
    }

    /// Configure an external VDI container hook script.
    pub fn with_container_hook(mut self, script: Option<String>, timeout_secs: u64) -> Self {
        self.container_hook_script = script.filter(|s| !s.trim().is_empty());
        self.container_hook_timeout = Duration::from_secs(timeout_secs.max(1));
        self
    }

    /// Sanitize user-controlled text into a valid Docker container name suffix.
    fn sanitize_name_suffix(value: &str) -> String {
        value
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    }

    fn entry_name(entry_key: Option<&str>) -> Option<String> {
        entry_key.and_then(|key| {
            key.rsplit('/')
                .next()
                .map(Self::sanitize_name_suffix)
                .filter(|name| !name.is_empty())
        })
    }

    /// Container name for a VDI session.
    fn container_name(spec: &ContainerSpec) -> String {
        let username = Self::sanitize_name_suffix(&spec.username);
        match Self::entry_name(spec.entry_key.as_deref()) {
            Some(entry_name) => format!("rustguac-vdi-{}-{}", username, entry_name),
            None => format!("rustguac-vdi-{}", username),
        }
    }

    /// Candidate host ports to ask Docker to bind. Without a configured range,
    /// `0` preserves Docker's default random-port allocation.
    fn host_port_candidates(host_port_range: Option<(u16, u16)>, username: &str) -> Vec<String> {
        let Some((start, end)) = host_port_range else {
            return vec!["0".into()];
        };

        let len = end as u32 - start as u32 + 1;
        let hash = username.bytes().fold(0xcbf29ce484222325_u64, |hash, b| {
            hash.wrapping_mul(0x100000001b3) ^ b as u64
        });
        let offset = (hash % len as u64) as u32;

        (0..len)
            .map(|i| {
                let port = start as u32 + ((offset + i) % len);
                port.to_string()
            })
            .collect()
    }

    fn port_in_configured_range(&self, port: u16) -> bool {
        match self.host_port_range {
            Some((start, end)) => (start..=end).contains(&port),
            None => true,
        }
    }

    fn extract_container_name(
        inspect: &bollard::models::ContainerInspectResponse,
        fallback: &str,
    ) -> String {
        inspect
            .name
            .as_deref()
            .unwrap_or(fallback)
            .trim_start_matches('/')
            .to_string()
    }

    async fn run_container_hook(
        &self,
        action: &str,
        port: u16,
        container_id: &str,
        container_name: &str,
    ) -> Result<(), VdiError> {
        let Some(script) = self.container_hook_script.as_deref() else {
            return Ok(());
        };

        let mut child = Command::new(script);
        child
            .arg(action)
            .arg(port.to_string())
            .arg(container_id)
            .arg(container_name)
            .env("RUSTGUAC_VDI_HOOK_ACTION", action)
            .env("RUSTGUAC_VDI_PORT", port.to_string())
            .env("RUSTGUAC_VDI_CONTAINER_ID", container_id)
            .env("RUSTGUAC_VDI_CONTAINER_NAME", container_name);

        let output = tokio::time::timeout(self.container_hook_timeout, child.output())
            .await
            .map_err(|_| {
                VdiError::Timeout(format!(
                    "VDI container hook '{}' timed out after {}s",
                    script,
                    self.container_hook_timeout.as_secs()
                ))
            })?
            .map_err(|e| {
                VdiError::Docker(format!(
                    "failed to run VDI container hook '{}': {}",
                    script, e
                ))
            })?;

        if output.status.success() {
            tracing::info!(
                hook = %script,
                action,
                port,
                container = %container_name,
                "VDI container hook completed"
            );
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(VdiError::Docker(format!(
            "VDI container hook '{}' failed for action '{}' with status {}{}{}",
            script,
            action,
            output.status,
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!("; stdout: {}", stdout.trim())
            },
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!("; stderr: {}", stderr.trim())
            }
        )))
    }

    async fn prepare_rdp_endpoint(
        &self,
        port: u16,
        container_id: &str,
        container_name: &str,
    ) -> Result<(), VdiError> {
        self.run_container_hook("up", port, container_id, container_name)
            .await?;
        self.wait_for_ready("127.0.0.1", port).await
    }

    /// Extract the host-mapped port for container port 3389/tcp from inspect data.
    fn extract_mapped_port(
        inspect: &bollard::models::ContainerInspectResponse,
    ) -> Result<u16, VdiError> {
        let network = inspect
            .network_settings
            .as_ref()
            .and_then(|ns| ns.ports.as_ref())
            .and_then(|ports| ports.get("3389/tcp"))
            .and_then(|bindings| bindings.as_ref())
            .and_then(|bindings| bindings.first())
            .and_then(|b| b.host_port.as_ref())
            .ok_or_else(|| VdiError::Docker("no port mapping found for 3389/tcp".into()))?;

        network
            .parse::<u16>()
            .map_err(|e| VdiError::Docker(format!("invalid mapped port '{}': {}", network, e)))
    }

    /// Poll until xrdp is accepting connections.
    /// After TCP connect succeeds, waits a few seconds for xrdp to finish
    /// loading TLS certs and complete initialization.
    async fn wait_for_ready(&self, host: &str, port: u16) -> Result<(), VdiError> {
        let deadline = tokio::time::Instant::now() + self.ready_timeout;
        let addr = format!("{}:{}", host, port);

        loop {
            if tokio::time::Instant::now() > deadline {
                return Err(VdiError::Timeout(format!(
                    "xrdp not ready on {} after {}s",
                    addr,
                    self.ready_timeout.as_secs()
                )));
            }
            match tokio::net::TcpStream::connect(&addr).await {
                Ok(_) => {
                    // xrdp binds the port before fully initializing —
                    // give it time to load TLS certs and start the listener loop
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    return Ok(());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
    }
}

impl VdiDriver for DockerDriver {
    fn start_or_reuse<'a>(
        &'a self,
        spec: &'a ContainerSpec,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerInfo, VdiError>> + Send + 'a>,
    > {
        Box::pin(self.do_start_or_reuse(spec))
    }

    fn stop_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), VdiError>> + Send + 'a>>
    {
        Box::pin(self.do_stop_container(container_id))
    }

    fn health_check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), VdiError>> + Send + '_>>
    {
        Box::pin(self.do_health_check())
    }

    fn list_managed_containers(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<String>, VdiError>> + Send + '_>,
    > {
        Box::pin(self.do_list_managed_containers())
    }

    fn list_managed_containers_detail(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<super::ManagedContainer>, VdiError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(self.do_list_managed_containers_detail())
    }
}

impl DockerDriver {
    /// Update the user password inside a running container via `chpasswd`.
    /// Update user password inside a running container.
    async fn update_container_password(
        &self,
        container: &str,
        username: &str,
        password: &str,
    ) -> Result<(), VdiError> {
        // Defence in depth: reject anything that could break the shell command.
        // Username is pre-sanitized to [a-z0-9_] and password is hex-only,
        // but validate here as a safety net.
        if !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(VdiError::Docker("invalid characters in username".into()));
        }
        if !password.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(VdiError::Docker("invalid characters in password".into()));
        }
        let exec = self
            .client
            .create_exec(
                container,
                CreateExecOptions {
                    cmd: Some(vec![
                        "sh",
                        "-c",
                        &format!("printf '%s:%s' '{}' '{}' | chpasswd", username, password),
                    ]),
                    attach_stdout: Some(false),
                    attach_stderr: Some(false),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| VdiError::Docker(format!("failed to create exec for chpasswd: {}", e)))?;

        self.client
            .start_exec(&exec.id, None)
            .await
            .map_err(|e| VdiError::Docker(format!("failed to exec chpasswd: {}", e)))?;

        Ok(())
    }

    async fn do_start_or_reuse(&self, spec: &ContainerSpec) -> Result<ContainerInfo, VdiError> {
        let name = Self::container_name(spec);

        // Check if container already exists
        match self.client.inspect_container(&name, None).await {
            Ok(inspect) => {
                // Only the owner may use, replace or start the container:
                // names come from account names, and a name can be reached
                // from more than one account (`a_b` and `a-b` both name
                // `rustguac-vdi-a-b`, and so do user `a` on entry `b` and
                // user `a_b`). Nothing else is done to someone else's.
                let labels = inspect.config.as_ref().and_then(|c| c.labels.as_ref());
                if let Err(why) =
                    super::may_reuse(labels, &spec.owner, &spec.username, spec.adopt_unlabeled)
                {
                    tracing::warn!(
                        container = %name,
                        owner = %spec.owner,
                        "Refusing to use an existing VDI container: {}",
                        why
                    );
                    return Err(VdiError::Docker(format!(
                        "VDI container {} exists and {}",
                        name, why
                    )));
                }

                // Check if the image changed — if so, replace the container
                let existing_image = inspect
                    .config
                    .as_ref()
                    .and_then(|c| c.image.as_deref())
                    .unwrap_or("");
                if existing_image != spec.image {
                    tracing::info!(
                        container = %name,
                        old_image = %existing_image,
                        new_image = %spec.image,
                        "VDI image changed — replacing container"
                    );
                    let cid = inspect.id.as_deref().unwrap_or(&name);
                    let _ = self.do_stop_container(cid).await;
                    // Container removed — recurse to create fresh
                    return Box::pin(self.do_start_or_reuse(spec)).await;
                }

                let running = inspect
                    .state
                    .as_ref()
                    .and_then(|s| s.running)
                    .unwrap_or(false);

                if running {
                    // Container is running — reuse it, but update password
                    let port = Self::extract_mapped_port(&inspect)?;
                    let container_id = inspect.id.as_deref().unwrap_or(&name).to_string();
                    let container_name = Self::extract_container_name(&inspect, &name);
                    if !self.port_in_configured_range(port) {
                        tracing::info!(
                            container = %name,
                            port,
                            "VDI container port is outside configured range — replacing container"
                        );
                        let cid = inspect.id.as_deref().unwrap_or(&name);
                        let _ = self.do_stop_container(cid).await;
                        return Box::pin(self.do_start_or_reuse(spec)).await;
                    }
                    self.update_container_password(&name, &spec.username, &spec.password)
                        .await?;
                    tracing::info!(
                        container = %name,
                        port,
                        "Reusing existing VDI container"
                    );
                    if let Err(e) = self
                        .prepare_rdp_endpoint(port, &container_id, &container_name)
                        .await
                    {
                        if self.host_port_range.is_some() {
                            tracing::warn!(
                                container = %name,
                                port,
                                "Reused VDI container endpoint failed; replacing container: {}",
                                e
                            );
                            let _ = self.do_stop_container(&container_id).await;
                            return Box::pin(self.do_start_or_reuse(spec)).await;
                        }
                        return Err(e);
                    }
                    return Ok(ContainerInfo {
                        container_id,
                        container_name,
                        rdp_host: "127.0.0.1".into(),
                        rdp_port: port,
                        reused: true,
                    });
                }

                // Container exists but stopped — start it
                let port = Self::extract_mapped_port(&inspect)?;
                let container_id = inspect.id.as_deref().unwrap_or(&name).to_string();
                let container_name = Self::extract_container_name(&inspect, &name);
                if !self.port_in_configured_range(port) {
                    tracing::info!(
                        container = %name,
                        port,
                        "Stopped VDI container port is outside configured range — replacing container"
                    );
                    let cid = inspect.id.as_deref().unwrap_or(&name);
                    let _ = self.do_stop_container(cid).await;
                    return Box::pin(self.do_start_or_reuse(spec)).await;
                }

                // Container exists but stopped with an acceptable port — start it
                tracing::info!(container = %name, "Starting stopped VDI container");
                if let Err(e) = self
                    .client
                    .start_container(&name, None::<StartContainerOptions>)
                    .await
                {
                    if self.host_port_range.is_some() {
                        tracing::warn!(
                            container = %name,
                            port,
                            "Stopped VDI container failed to start; replacing container: {}",
                            e
                        );
                        let _ = self.do_stop_container(&container_id).await;
                        return Box::pin(self.do_start_or_reuse(spec)).await;
                    }
                    return Err(VdiError::Docker(format!(
                        "failed to start container: {}",
                        e
                    )));
                }

                if let Err(e) = self
                    .prepare_rdp_endpoint(port, &container_id, &container_name)
                    .await
                {
                    if self.host_port_range.is_some() {
                        tracing::warn!(
                            container = %name,
                            port,
                            "Started VDI container endpoint failed; replacing container: {}",
                            e
                        );
                        let _ = self.do_stop_container(&container_id).await;
                        return Box::pin(self.do_start_or_reuse(spec)).await;
                    }
                    return Err(e);
                }
                self.update_container_password(&name, &spec.username, &spec.password)
                    .await?;

                Ok(ContainerInfo {
                    container_id,
                    container_name,
                    rdp_host: "127.0.0.1".into(),
                    rdp_port: port,
                    reused: true,
                })
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                // Container doesn't exist — create it
                tracing::info!(
                    container = %name,
                    image = %spec.image,
                    "Creating new VDI container"
                );

                // Build environment variables
                let mut env_vec: Vec<String> = vec![
                    format!("VDI_USERNAME={}", spec.username),
                    format!("VDI_PASSWORD={}", spec.password),
                ];
                for (k, v) in &spec.env {
                    // Validate env var names (alphanumeric + underscore only)
                    if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        return Err(VdiError::Docker(format!(
                            "invalid environment variable name: {}",
                            k
                        )));
                    }
                    // Reject values with newlines (could inject additional env vars)
                    if v.contains('\n') || v.contains('\r') {
                        return Err(VdiError::Docker(format!(
                            "environment variable '{}' contains newline",
                            k
                        )));
                    }
                    env_vec.push(format!("{}={}", k, v));
                }

                // Labels
                let mut labels = HashMap::new();
                labels.insert("rustguac.managed".to_string(), "true".to_string());
                labels.insert("rustguac.username".to_string(), spec.username.clone());
                labels.insert(super::OWNER_LABEL.to_string(), spec.owner.clone());
                if let Some(ref entry_key) = spec.entry_key {
                    labels.insert("rustguac.entry".to_string(), entry_key.clone());
                }
                if let Some(timeout) = spec.idle_timeout_mins {
                    labels.insert(
                        "rustguac.idle_timeout_mins".to_string(),
                        timeout.to_string(),
                    );
                }
                labels.insert("rustguac.image".to_string(), spec.image.clone());

                // Resource limits
                let nano_cpus = if spec.cpu_limit > 0.0 {
                    Some((spec.cpu_limit * 1_000_000_000.0) as i64)
                } else {
                    None
                };
                let memory = if spec.memory_limit > 0 {
                    Some(spec.memory_limit as i64)
                } else {
                    None
                };

                // Persistent home directory bind mount
                let binds = if let Some(ref base) = spec.home_base {
                    let base_path = std::path::Path::new(base);
                    // The username is validated where the session is made;
                    // this is the second line of defence. A plain name has
                    // exactly one normal path component, so `..`, `/` and an
                    // absolute path never get this far.
                    let mut parts = std::path::Path::new(&spec.username).components();
                    if !matches!(
                        (parts.next(), parts.next()),
                        (Some(std::path::Component::Normal(_)), None)
                    ) {
                        return Err(VdiError::Docker(
                            "invalid VDI username for home_base".into(),
                        ));
                    }
                    let host_path = base_path.join(&spec.username);
                    if let Err(e) = std::fs::create_dir_all(&host_path) {
                        tracing::warn!(path = ?host_path, "Failed to create VDI home dir: {}", e);
                    }
                    // And compare real paths, so a symlink inside home_base
                    // cannot point the mount somewhere else either.
                    match (base_path.canonicalize(), host_path.canonicalize()) {
                        (Ok(b), Ok(h)) if h.starts_with(&b) && h != b => {}
                        _ => {
                            return Err(VdiError::Docker(
                                "VDI home directory is outside home_base".into(),
                            ))
                        }
                    }
                    let podman = self.is_podman().await;
                    if !podman
                        && mount_is_nosuid_nodev(&host_path) == Some(false)
                        && !self
                            .warned_home_base
                            .swap(true, std::sync::atomic::Ordering::Relaxed)
                    {
                        tracing::warn!(
                            home_base = %base,
                            "VDI home_base is not on a nosuid,nodev mount: a set-user-ID file or \
                             device node left in a VDI home would work on this host. Docker cannot \
                             set these options on the bind, so mount home_base with them (see \
                             docs/vdi.md, Persistent home directories)"
                        );
                    }
                    let mount = home_bind(&host_path, &spec.username, podman);
                    tracing::info!(mount = %mount, podman, "VDI home directory bind mount");
                    Some(vec![mount])
                } else {
                    None
                };

                let mut last_error = None;
                for host_port in Self::host_port_candidates(self.host_port_range, &spec.username) {
                    // Port binding: 3389/tcp → selected localhost host port.
                    // A configured range uses explicit ports; no range uses
                    // Docker's random allocation via host port 0.
                    let mut port_bindings = HashMap::new();
                    port_bindings.insert(
                        "3389/tcp".to_string(),
                        Some(vec![PortBinding {
                            host_ip: Some("127.0.0.1".into()),
                            host_port: Some(host_port.clone()),
                        }]),
                    );

                    let host_config = HostConfig {
                        port_bindings: Some(port_bindings),
                        nano_cpus,
                        memory,
                        binds: binds.clone(),
                        ..Default::default()
                    };

                    let config = ContainerCreateBody {
                        image: Some(spec.image.clone()),
                        env: Some(env_vec.clone()),
                        labels: Some(labels.clone()),
                        host_config: Some(host_config),
                        ..Default::default()
                    };

                    let opts = CreateContainerOptions {
                        name: Some(name.clone()),
                        ..Default::default()
                    };

                    let created = match self.client.create_container(Some(opts), config).await {
                        Ok(created) => created,
                        Err(e) => {
                            last_error = Some(format!("failed to create container: {}", e));
                            break;
                        }
                    };

                    if let Err(e) = self
                        .client
                        .start_container(&name, None::<StartContainerOptions>)
                        .await
                    {
                        last_error = Some(format!(
                            "failed to start container with host port {}: {}",
                            host_port, e
                        ));
                        let _ = self.do_stop_container(&created.id).await;
                        if self.host_port_range.is_some() {
                            continue;
                        }
                        break;
                    }

                    // Inspect to get the mapped port
                    let inspect =
                        self.client
                            .inspect_container(&name, None)
                            .await
                            .map_err(|e| {
                                VdiError::Docker(format!("failed to inspect after create: {}", e))
                            })?;
                    let port = Self::extract_mapped_port(&inspect)?;
                    let container_name = Self::extract_container_name(&inspect, &name);
                    if let Err(e) = self
                        .prepare_rdp_endpoint(port, &created.id, &container_name)
                        .await
                    {
                        last_error = Some(format!(
                            "failed to prepare VDI endpoint with host port {}: {}",
                            port, e
                        ));
                        let _ = self.do_stop_container(&created.id).await;
                        if self.host_port_range.is_some() {
                            continue;
                        }
                        break;
                    }

                    tracing::info!(
                        container = %name,
                        container_id = %created.id,
                        port,
                        "VDI container ready"
                    );

                    return Ok(ContainerInfo {
                        container_id: created.id,
                        container_name,
                        rdp_host: "127.0.0.1".into(),
                        rdp_port: port,
                        reused: false,
                    });
                }

                Err(VdiError::Docker(last_error.unwrap_or_else(|| {
                    "failed to allocate a VDI host port".into()
                })))
            }
            Err(e) => Err(VdiError::Docker(format!(
                "failed to inspect container: {}",
                e
            ))),
        }
    }

    async fn do_stop_container(&self, container_id: &str) -> Result<(), VdiError> {
        let hook_info = match self.client.inspect_container(container_id, None).await {
            Ok(inspect) => {
                let port = Self::extract_mapped_port(&inspect).ok();
                let name = Self::extract_container_name(&inspect, container_id);
                port.map(|port| (port, name))
            }
            Err(e) => {
                tracing::debug!(
                    container_id,
                    "Skipping VDI container hook teardown; inspect failed: {}",
                    e
                );
                None
            }
        };

        if let Some((port, name)) = hook_info {
            if let Err(e) = self
                .run_container_hook("down", port, container_id, &name)
                .await
            {
                tracing::warn!(
                    container_id,
                    container = %name,
                    port,
                    "VDI container hook teardown failed: {}",
                    e
                );
            }
        }

        // Stop with 5s grace period
        let _ = self
            .client
            .stop_container(
                container_id,
                Some(StopContainerOptions {
                    t: Some(5),
                    signal: Default::default(),
                }),
            )
            .await;

        // Force remove
        self.client
            .remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| VdiError::Docker(format!("failed to remove container: {}", e)))?;

        Ok(())
    }

    #[allow(dead_code)]
    async fn do_health_check(&self) -> Result<(), VdiError> {
        self.client
            .ping()
            .await
            .map_err(|e| VdiError::Docker(format!("Docker ping failed: {}", e)))?;
        Ok(())
    }

    #[allow(dead_code)]
    async fn do_list_managed_containers(&self) -> Result<Vec<String>, VdiError> {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec!["rustguac.managed=true".to_string()],
        );

        let opts = ListContainersOptions {
            all: true,
            filters: Some(filters),
            ..Default::default()
        };

        let containers = self
            .client
            .list_containers(Some(opts))
            .await
            .map_err(|e| VdiError::Docker(format!("failed to list containers: {}", e)))?;

        Ok(containers.into_iter().filter_map(|c| c.id).collect())
    }

    async fn do_list_managed_containers_detail(
        &self,
    ) -> Result<Vec<super::ManagedContainer>, VdiError> {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec!["rustguac.managed=true".to_string()],
        );

        let opts = ListContainersOptions {
            all: false, // only running containers
            filters: Some(filters),
            ..Default::default()
        };

        let containers = self
            .client
            .list_containers(Some(opts))
            .await
            .map_err(|e| VdiError::Docker(format!("failed to list containers: {}", e)))?;

        Ok(containers
            .into_iter()
            .map(|c| {
                let labels = c.labels.unwrap_or_default();
                let names = c.names.unwrap_or_default();
                let container_name = names
                    .first()
                    .map(|n| n.trim_start_matches('/').to_string())
                    .unwrap_or_default();
                super::ManagedContainer {
                    container_id: c.id.unwrap_or_default(),
                    container_name,
                    username: labels.get("rustguac.username").cloned().unwrap_or_default(),
                    image: labels
                        .get("rustguac.image")
                        .cloned()
                        .or_else(|| c.image.clone())
                        .unwrap_or_default(),
                    entry_key: labels.get("rustguac.entry").cloned(),
                    thumbnail_url: None,       // populated by API layer
                    has_active_session: false, // populated by API layer
                    idle_timeout_mins: labels
                        .get("rustguac.idle_timeout_mins")
                        .and_then(|v| v.parse().ok()),
                    owner: labels.get(super::OWNER_LABEL).cloned(),
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // #366: Docker refuses a bind with nosuid,nodev ("invalid mode"), so a
    // persistent home only gets them on Podman.
    #[test]
    fn home_bind_has_nosuid_nodev_only_on_podman() {
        let p = std::path::Path::new("/vdi-homes/alice");
        assert_eq!(home_bind(p, "alice", false), "/vdi-homes/alice:/home/alice");
        assert_eq!(
            home_bind(p, "alice", true),
            "/vdi-homes/alice:/home/alice:nosuid,nodev"
        );
    }

    #[test]
    fn podman_is_told_from_docker_by_its_version_answer() {
        let v = |json: serde_json::Value| -> bollard::models::SystemVersion {
            serde_json::from_value(json).unwrap()
        };
        // Trimmed from real /version answers.
        let docker = v(serde_json::json!({
            "Platform": {"Name": "Docker Engine - Community"},
            "Components": [{"Name": "Engine", "Version": "29.7.1"},
                           {"Name": "containerd", "Version": "2.1.4"}],
            "Version": "29.7.1"
        }));
        let podman = v(serde_json::json!({
            "Platform": {"Name": "linux/amd64/debian-13"},
            "Components": [{"Name": "Podman Engine", "Version": "5.4.2"}],
            "Version": "5.4.2"
        }));
        assert!(!version_is_podman(&docker));
        assert!(version_is_podman(&podman));
        assert!(!version_is_podman(&v(serde_json::json!({}))));
    }

    #[test]
    fn mount_flags_are_read_from_the_file_system() {
        // /proc is mounted nosuid,nodev on Linux; a missing path is unknown.
        assert_eq!(
            mount_is_nosuid_nodev(std::path::Path::new("/proc")),
            Some(true)
        );
        assert_eq!(
            mount_is_nosuid_nodev(std::path::Path::new("/nonexistent/rustguac-test")),
            None
        );
    }

    // Sanitization invariants: output must be safe for use as a Docker
    // container-name suffix (Docker requires `[a-zA-Z0-9_.-]` and must not
    // start/end with `-`). A hostile OIDC IdP should not be able to collide
    // one user's container with another, escape the name prefix, or
    // inject a separator.

    fn san(s: &str) -> String {
        DockerDriver::sanitize_name_suffix(s)
    }

    fn spec(username: &str, entry_key: Option<&str>) -> ContainerSpec {
        ContainerSpec {
            image: "example:latest".into(),
            username: username.into(),
            password: "secret".into(),
            cpu_limit: 0.0,
            memory_limit: 0,
            env: std::collections::HashMap::new(),
            home_base: None,
            entry_key: entry_key.map(str::to_string),
            idle_timeout_mins: None,
            owner: crate::vdi::user_owner("someone@example.com"),
            adopt_unlabeled: false,
        }
    }

    #[test]
    fn sanitize_username_lowercases() {
        assert_eq!(san("Alice"), "alice");
        assert_eq!(san("BOB"), "bob");
    }

    #[test]
    fn sanitize_username_replaces_specials_with_dash() {
        // Each non-alphanumeric char maps 1:1 to '-' (no collapsing).
        // That's still Docker-safe — interior `--` is legal; only leading/
        // trailing dashes are disallowed and those are trimmed below.
        assert_eq!(san("alice.bob"), "alice-bob");
        assert_eq!(san("alice@corp"), "alice-corp");
        assert_eq!(san("a b"), "a-b");
        assert_eq!(san("a$b"), "a-b");
        assert_eq!(san("a/b"), "a-b");
        assert_eq!(san("a\\b"), "a-b");
        // Two consecutive specials → two dashes (no collapse).
        assert_eq!(san("a..b"), "a--b");
        assert_eq!(san("a@@b"), "a--b");
    }

    #[test]
    fn sanitize_username_strips_leading_trailing_dashes() {
        // Leading/trailing specials collapse then trim — required because
        // Docker rejects names starting with `-`.
        assert_eq!(san("--alice--"), "alice");
        assert_eq!(san("@alice@"), "alice");
        assert_eq!(san(".alice."), "alice");
    }

    #[test]
    fn sanitize_username_drops_unicode() {
        // `is_ascii_alphanumeric` is strict — unicode homoglyphs collapse.
        assert_eq!(san("café"), "caf");
        // Cyrillic 'а' → non-ASCII, becomes dash then trimmed.
        assert_eq!(san("аlice"), "lice");
    }

    #[test]
    fn sanitize_username_collapses_to_empty() {
        // Pathological input: nothing ascii-alphanumeric. Output is empty
        // (which would produce `rustguac-vdi-` — an invalid Docker name).
        // Documented here so the caller knows to reject empty output if it
        // ever matters (currently login requires a non-empty OIDC `sub`).
        assert_eq!(san("@@@"), "");
        assert_eq!(san(""), "");
        assert_eq!(san("___"), "");
    }

    #[test]
    fn sanitize_username_collision_resistant_on_ascii() {
        // Two different ascii-alphanumeric usernames must not collide.
        assert_ne!(san("alice"), san("bob"));
        assert_ne!(san("alice1"), san("alice2"));
    }

    #[test]
    fn sanitize_username_preserves_digits_and_underscore_dropped() {
        // Digits survive; underscore is NOT alphanumeric per the map() and
        // becomes a dash (so `a_b` and `a-b` both collapse to `a-b`).
        assert_eq!(san("bench001"), "bench001");
        assert_eq!(san("a_b"), "a-b");
        assert_eq!(san("a-b"), "a-b");
    }

    #[test]
    fn container_name_prefix_enforced() {
        // Container name must always start with the fixed prefix so a
        // hostile username can't pretend to be someone else's container.
        assert!(DockerDriver::container_name(&spec("alice", None)).starts_with("rustguac-vdi-"));
        assert!(DockerDriver::container_name(&spec("@@@", None)).starts_with("rustguac-vdi-"));
        assert_eq!(
            DockerDriver::container_name(&spec("alice", None)),
            "rustguac-vdi-alice"
        );
    }

    #[test]
    fn container_name_appends_sanitized_entry_name() {
        assert_eq!(
            DockerDriver::container_name(&spec("user", Some("shared/desktops/Dev Desktop"))),
            "rustguac-vdi-user-dev-desktop"
        );
        assert_eq!(
            DockerDriver::container_name(&spec("user", Some("shared/desktops/accounting_vdi"))),
            "rustguac-vdi-user-accounting-vdi"
        );
    }

    #[test]
    fn container_name_uses_final_entry_key_segment() {
        assert_eq!(
            DockerDriver::container_name(&spec("user", Some("team-a/folder/vdi.one"))),
            "rustguac-vdi-user-vdi-one"
        );
    }

    #[test]
    fn container_name_no_newlines_or_shell_metachars() {
        // Output must not contain any character a shell or Docker CLI would
        // treat specially if the name were ever concatenated into a command.
        for input in [
            "alice\nroot",
            "alice;rm",
            "alice`id`",
            "alice$(id)",
            "alice\"quoted\"",
            "alice'quoted'",
            "alice|pipe",
            "alice&bg",
        ] {
            let name = DockerDriver::container_name(&spec(input, Some("entry;name")));
            for bad in ['\n', ';', '`', '$', '\"', '\'', '|', '&', ' ', '/', '\\'] {
                assert!(
                    !name.contains(bad),
                    "container name `{}` contains {:?} for input {:?}",
                    name,
                    bad,
                    input
                );
            }
        }
    }

    fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // The same name can be reached from different accounts, so a container
    // is reused, replaced or started only for the owner on its label.
    #[test]
    fn a_container_is_reused_only_by_its_owner() {
        use crate::vdi::may_reuse;
        let alice = crate::vdi::user_owner("Alice@corp.com");
        let mine = labels(&[("rustguac.owner", "user:alice@corp.com")]);
        assert_eq!(may_reuse(Some(&mine), &alice, "alice", false), Ok(()));
        let theirs = labels(&[
            ("rustguac.owner", "user:alice@gmail.com"),
            ("rustguac.username", "alice"),
        ]);
        assert!(may_reuse(Some(&theirs), &alice, "alice", true).is_err());
        let shared = labels(&[("rustguac.owner", "account:alice")]);
        assert!(may_reuse(Some(&shared), &alice, "alice", true).is_err());
        assert_eq!(
            may_reuse(
                Some(&shared),
                &crate::vdi::account_owner("alice"),
                "alice",
                false
            ),
            Ok(())
        );
    }

    // A container from an older version has only `rustguac.username`.
    #[test]
    fn an_unlabelled_container_is_reused_only_by_its_upgraded_account() {
        use crate::vdi::may_reuse;
        let owner = crate::vdi::user_owner("a_b@x");
        let old = labels(&[("rustguac.managed", "true"), ("rustguac.username", "a_b")]);
        assert_eq!(may_reuse(Some(&old), &owner, "a_b", true), Ok(()));
        assert!(may_reuse(Some(&old), &owner, "a_b", false).is_err());
        // `a-b` and `a_b` name the same container, but it was made for `a_b`.
        assert!(may_reuse(Some(&old), &owner, "a-b", true).is_err());
        assert!(may_reuse(None, &owner, "a_b", true).is_err());
    }

    #[test]
    fn a_listed_container_belongs_to_its_owner() {
        let c = |owner: Option<&str>, username: &str| crate::vdi::ManagedContainer {
            container_id: "id".into(),
            container_name: "rustguac-vdi-bob-smith".into(),
            username: username.into(),
            image: "img".into(),
            entry_key: None,
            thumbnail_url: None,
            has_active_session: false,
            idle_timeout_mins: None,
            owner: owner.map(str::to_string),
        };
        let bob = crate::vdi::user_owner("bob@x");
        let bob_smith = c(Some("user:bob_smith@x"), "bob_smith");
        assert!(!bob_smith.belongs_to(&bob, Some("bob")));
        assert!(bob_smith.belongs_to(&crate::vdi::user_owner("bob_smith@x"), None));
        let old = c(None, "bob_smith");
        assert!(!old.belongs_to(&bob, Some("bob")));
        assert!(!old.belongs_to(&bob, None));
        assert!(old.belongs_to(&crate::vdi::user_owner("bob_smith@x"), Some("bob_smith")));
    }

    #[test]
    fn host_port_candidates_defaults_to_docker_random() {
        assert_eq!(
            DockerDriver::host_port_candidates(None, "alice"),
            vec!["0".to_string()]
        );
    }

    #[test]
    fn host_port_candidates_stay_within_configured_range() {
        let ports = DockerDriver::host_port_candidates(Some((39000, 39003)), "alice");
        assert_eq!(ports.len(), 4);
        for port in ports {
            let port = port.parse::<u16>().unwrap();
            assert!((39000..=39003).contains(&port));
        }
    }

    #[test]
    fn host_port_candidates_try_each_port_once() {
        let mut ports = DockerDriver::host_port_candidates(Some((39000, 39003)), "alice");
        ports.sort();
        assert_eq!(
            ports,
            vec![
                "39000".to_string(),
                "39001".to_string(),
                "39002".to_string(),
                "39003".to_string()
            ]
        );
    }
}
