use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Deserialize, Clone)]
pub struct TlsConfig {
    /// Path to server TLS certificate (PEM). Required for HTTPS serving.
    pub cert_path: Option<PathBuf>,
    /// Path to server TLS private key (PEM). Required for HTTPS serving.
    pub key_path: Option<PathBuf>,
    /// Path to guacd's TLS certificate (PEM). When set, rustguac connects to guacd over TLS.
    /// This is independent of server HTTPS — you can use guacd TLS without serving HTTPS.
    pub guacd_cert_path: Option<PathBuf>,
}

#[derive(Deserialize, Clone)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    /// OIDC client secret. May be set in config.toml or via the
    /// `OIDC_CLIENT_SECRET` environment variable; the env var wins when
    /// both are present. `serve` validates it is non-empty when `[oidc]`
    /// is configured (see Config::validate_oidc_secret); admin CLI
    /// subcommands do not require it.
    #[serde(default)]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    #[serde(default = "default_oidc_default_role")]
    pub default_role: String,
    /// Reset an unmatched user's direct role to default_role on login.
    /// Matching groups always grant the union of their mapped roles.
    #[serde(default)]
    pub sync_role_on_login: bool,
    /// Create a user account on first OIDC login (default: true). When false,
    /// only users already in the database (pre-provisioned with `add-user`,
    /// `POST /api/users` or the Admin page) can log in.
    #[serde(default = "default_true")]
    pub auto_create_users: bool,
    /// Let a login through when the provider marks the email unverified
    /// (`email_verified: false`). Default false. For providers that send
    /// false for every user, like authentik's default `email` mapping;
    /// logins are then matched on the recorded subject as usual.
    #[serde(default)]
    pub allow_unverified_email: bool,
    /// Name of the OIDC claim containing group memberships (default: "groups").
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Extra OIDC scopes to request beyond openid/email/profile (e.g. ["groups"]).
    #[serde(default)]
    pub extra_scopes: Vec<String>,
    /// Skip TLS certificate verification for OIDC provider connections.
    /// WARNING: Only use this for debugging — disabling verification exposes
    /// client_secret and tokens to MITM attacks.
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Redirect unauthenticated visitors directly to the OIDC provider
    /// instead of waiting for them to click the SSO button. Default false.
    #[serde(default)]
    pub auto_login: bool,
    /// Path to a custom CA certificate (PEM) for verifying the OIDC provider.
    /// Use this when your identity provider uses a private or internal CA.
    pub ca_cert: Option<String>,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("default_role", &self.default_role)
            .field("sync_role_on_login", &self.sync_role_on_login)
            .field("auto_create_users", &self.auto_create_users)
            .field("allow_unverified_email", &self.allow_unverified_email)
            .field("groups_claim", &self.groups_claim)
            .field("extra_scopes", &self.extra_scopes)
            .field("tls_skip_verify", &self.tls_skip_verify)
            .field("auto_login", &self.auto_login)
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

fn default_oidc_default_role() -> String {
    "operator".into()
}

fn default_groups_claim() -> String {
    "groups".into()
}

#[derive(Deserialize, Clone)]
pub struct VaultConfig {
    pub addr: String,
    #[serde(default = "default_vault_mount")]
    pub mount: String,
    #[serde(default = "default_vault_base_path")]
    pub base_path: String,
    #[serde(default)]
    pub role_id: String,
    /// Workload JWT login; when configured, never fall back to AppRole.
    pub jwt_auth: Option<VaultJwtAuth>,
    /// An existing short-lived token managed by Vault/OpenBao Agent. Reopened
    /// for each request; rustguac never renews this externally owned token.
    pub token_file: Option<PathBuf>,
    pub namespace: Option<String>,
    /// Instance name for instance-scoped address book entries.
    /// Entries under `<base_path>/shared/` are visible to all instances.
    /// Entries under `<base_path>/instance/<instance_name>/` are specific to this instance.
    /// If not set, only shared entries are used.
    pub instance_name: Option<String>,
    /// Skip TLS certificate verification for the Vault connection.
    /// Only use this for development with self-signed certificates.
    #[serde(default)]
    pub tls_skip_verify: bool,
    /// Path to a custom CA certificate (PEM) for verifying the Vault server.
    /// Use this when Vault/OpenBao uses a private or self-signed CA.
    pub ca_cert: Option<String>,
    /// Path to a client certificate (PEM) for mTLS authentication to Vault.
    pub client_cert: Option<String>,
    /// Path to the client private key (PEM) for mTLS authentication to Vault.
    pub client_key: Option<String>,
}

impl std::fmt::Debug for VaultConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultConfig")
            .field("addr", &self.addr)
            .field("mount", &self.mount)
            .field("base_path", &self.base_path)
            .field("role_id", &"[REDACTED]")
            .field("token_file", &self.token_file)
            .field("namespace", &self.namespace)
            .field("instance_name", &self.instance_name)
            .field("tls_skip_verify", &self.tls_skip_verify)
            .field("ca_cert", &self.ca_cert)
            .field("client_cert", &self.client_cert)
            .field(
                "client_key",
                &self.client_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// `[vault.jwt_auth]` (or under `[vault_shared]` / `[vault_local]`): log in
/// with a workload identity JWT instead of AppRole. The JWT is fetched again
/// at every login, so a rotated token is always the one used. Exactly one of
/// `path` and `token_command` gives it.
#[derive(Debug, Deserialize, Clone)]
pub struct VaultJwtAuth {
    /// The JWT auth method's mount, e.g. `jwt` or `kubernetes-jwt`.
    pub mount: String,
    /// The role on that mount.
    pub role: String,
    /// A file holding the JWT: a Kubernetes projected service-account token,
    /// a Nomad workload identity file, or one written by spiffe-helper.
    #[serde(default)]
    pub path: Option<String>,
    /// A command that prints the JWT, and nothing else, on stdout: a program
    /// and its arguments, run directly (never through a shell), e.g. a
    /// script that asks a cloud metadata service for the VM's identity
    /// token. Its output is never logged.
    #[serde(default)]
    pub token_command: Option<Vec<String>>,
    /// Seconds `token_command` may run before it is killed. Default 10.
    #[serde(default = "default_jwt_command_timeout")]
    pub token_command_timeout_secs: u64,
}

fn default_jwt_command_timeout() -> u64 {
    10
}

impl VaultJwtAuth {
    /// Check the settings before any login is tried.
    pub fn validate(&self) -> Result<(), String> {
        // The mount goes into the login URL path: plain segments only.
        let mount_ok = !self.mount.is_empty()
            && self.mount.split('/').all(|seg| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            });
        if !mount_ok {
            return Err(
                "jwt_auth.mount must be a Vault mount path such as `jwt` or `auth-k8s/jwt`".into(),
            );
        }
        if self.role.trim().is_empty() {
            return Err("jwt_auth.role is required".into());
        }
        let has_path = self.path.as_deref().is_some_and(|p| !p.trim().is_empty());
        let has_command = self
            .token_command
            .as_ref()
            .is_some_and(|c| !c.is_empty() && !c[0].trim().is_empty());
        match (has_path, has_command) {
            (true, false) | (false, true) => Ok(()),
            (true, true) => Err("jwt_auth takes either path or token_command, not both".into()),
            (false, false) => Err("jwt_auth needs path or token_command".into()),
        }
    }
}

impl VaultConfig {
    /// The AppRole secret ID to log in with, from the environment variable
    /// `env_name`, or an empty string for JWT or externally managed token-file
    /// authentication, which need none. The error says what is missing.
    pub fn login_secret(&self, env_name: &str) -> Result<String, String> {
        if let Some(ref path) = self.token_file {
            if path.as_os_str().is_empty()
                || self.jwt_auth.is_some()
                || !self.role_id.trim().is_empty()
            {
                return Err("token_file requires a nonempty path and cannot be combined with JWT or AppRole".into());
            }
            return Ok(String::new());
        }
        if let Some(ref jwt) = self.jwt_auth {
            jwt.validate()?;
            return Ok(String::new());
        }
        match std::env::var(env_name) {
            Ok(s) if !s.is_empty() => Ok(s),
            _ => Err(format!(
                "{env_name} is required (or configure jwt_auth for workload identity login)"
            )),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct DriveConfig {
    /// Enable drive/file transfer for sessions. Default: false.
    #[serde(default)]
    pub enabled: bool,
    /// Base directory for per-session drive storage (RDP) or mount point for LUKS.
    /// Each RDP session gets a subdirectory: `<drive_path>/<session_id>/`.
    #[serde(default = "default_drive_path")]
    pub drive_path: PathBuf,
    /// Display name shown in the remote session's file browser.
    #[serde(default = "default_drive_name")]
    pub drive_name: String,
    /// Allow file download from the remote session. Default: true.
    #[serde(default = "default_true")]
    pub allow_download: bool,
    /// Allow file upload to the remote session. Default: true.
    #[serde(default = "default_true")]
    pub allow_upload: bool,
    /// Auto-delete session drive directories after session ends. Default: true.
    #[serde(default = "default_true")]
    pub cleanup_on_close: bool,
    /// Delay in seconds before cleaning up drive dirs (0 = immediate). Default: 0.
    #[serde(default)]
    pub retention_secs: u64,
    /// LUKS container device/file path (e.g. "/opt/rustguac/drives.luks").
    /// When set (along with luks_key_path), rustguac manages LUKS open/close lifecycle.
    pub luks_device: Option<PathBuf>,
    /// Device-mapper name for the LUKS volume. Default: "rustguac-drives".
    #[serde(default = "default_luks_name")]
    pub luks_name: String,
    /// Vault KV path for the LUKS encryption key (e.g. "rustguac/luks-key").
    /// The secret must have a "key" field containing the passphrase.
    pub luks_key_path: Option<String>,
}

fn default_drive_path() -> PathBuf {
    PathBuf::from("./drives")
}

fn default_drive_name() -> String {
    "Shared Drive".into()
}

fn default_true() -> bool {
    true
}

fn default_luks_name() -> String {
    "rustguac-drives".into()
}

impl Default for DriveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            drive_path: default_drive_path(),
            drive_name: default_drive_name(),
            allow_download: true,
            allow_upload: true,
            cleanup_on_close: true,
            retention_secs: 0,
            luks_device: None,
            luks_name: default_luks_name(),
            luks_key_path: None,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct RecordingConfig {
    /// Path for recording files. Overrides top-level `recording_path`.
    #[serde(default = "default_recording_path")]
    pub path: PathBuf,
    /// Whether recording is enabled globally. Default: true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Delete oldest recordings when disk usage exceeds this percent. 0 = disabled.
    #[serde(default = "default_max_disk_percent")]
    pub max_disk_percent: u8,
    /// Keep at most this many recordings globally. 0 = unlimited.
    #[serde(default)]
    pub max_recordings: u32,
    /// How often (in seconds) to run the rotation check. Default: 300 (5 min).
    #[serde(default = "default_rotation_interval_secs")]
    pub rotation_interval_secs: u64,
    /// Directory guacd writes SSH typescript (raw terminal text) files to
    /// (#159). When unset, no typescript is recorded. This is a guacd-side
    /// path: the guacd process must be able to write here. Applies to all
    /// SSH sessions, independent of the graphical (.guac) recording above.
    #[serde(default)]
    pub typescript_path: Option<PathBuf>,
    /// Base filename template for the typescript. guacd itself does NOT
    /// substitute tokens in this name (it uses it verbatim and appends a
    /// numeric suffix to avoid collisions), so rustguac expands its own
    /// brace tokens before passing it on: `{user}`, `{connection}`
    /// (address-book entry name, falls back to hostname), `{host}`,
    /// `{date}` (UTC YYYYMMDD), `{time}` (UTC HHMMSS), `{session}` (short
    /// session id). Substituted values are sanitised to `[A-Za-z0-9_-]`.
    /// Defaults to `{connection}-{user}-{date}-{time}` when unset.
    #[serde(default)]
    pub typescript_name: Option<String>,
    /// Ask guacd to create `typescript_path` if it doesn't already exist.
    #[serde(default)]
    pub create_typescript_path: bool,
    /// Offer recordings as MP4 downloads, converted on request with guacenc
    /// (#241). Default: true. Has no effect when guacenc is not installed.
    #[serde(default = "default_true")]
    pub mp4_enabled: bool,
    /// The guacenc binary. Default: /opt/rustguac/bin/guacenc.
    #[serde(default = "default_guacenc_path")]
    pub guacenc_path: PathBuf,
    /// Where converted MP4s are kept. Default: `mp4-cache` inside the
    /// recording directory. Emptied first when rotation needs disk space.
    #[serde(default)]
    pub mp4_cache_path: Option<PathBuf>,
    /// Remove a converted MP4 this many hours after it was made. Default: 24.
    #[serde(default = "default_mp4_cache_hours")]
    pub mp4_cache_hours: u64,
    /// Conversions run at once; more wait their turn. Default: 1.
    #[serde(default = "default_mp4_max_jobs")]
    pub mp4_max_jobs: u32,
    /// Give up on a conversion after this many seconds. Default: 1800.
    #[serde(default = "default_mp4_timeout_secs")]
    pub mp4_timeout_secs: u64,
    /// Video bitrate in bits per second. Default: 2000000.
    #[serde(default = "default_mp4_bitrate")]
    pub mp4_bitrate: u32,
    /// Largest video size; bigger recordings are scaled down to fit, keeping
    /// their shape. Default: 1920 x 1080.
    #[serde(default = "default_mp4_max_width")]
    pub mp4_max_width: u32,
    #[serde(default = "default_mp4_max_height")]
    pub mp4_max_height: u32,
}

fn default_guacenc_path() -> PathBuf {
    PathBuf::from("/opt/rustguac/bin/guacenc")
}

fn default_mp4_cache_hours() -> u64 {
    24
}

fn default_mp4_max_jobs() -> u32 {
    1
}

fn default_mp4_timeout_secs() -> u64 {
    1800
}

fn default_mp4_bitrate() -> u32 {
    2_000_000
}

fn default_mp4_max_width() -> u32 {
    1920
}

fn default_mp4_max_height() -> u32 {
    1080
}

fn default_max_disk_percent() -> u8 {
    80
}

fn default_rotation_interval_secs() -> u64 {
    300
}

impl Default for RecordingConfig {
    fn default() -> Self {
        Self {
            path: default_recording_path(),
            enabled: true,
            max_disk_percent: default_max_disk_percent(),
            max_recordings: 0,
            rotation_interval_secs: default_rotation_interval_secs(),
            typescript_path: None,
            typescript_name: None,
            create_typescript_path: false,
            mp4_enabled: true,
            guacenc_path: default_guacenc_path(),
            mp4_cache_path: None,
            mp4_cache_hours: default_mp4_cache_hours(),
            mp4_max_jobs: default_mp4_max_jobs(),
            mp4_timeout_secs: default_mp4_timeout_secs(),
            mp4_bitrate: default_mp4_bitrate(),
            mp4_max_width: default_mp4_max_width(),
            mp4_max_height: default_mp4_max_height(),
        }
    }
}

/// VDI (Docker container) configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct VdiConfig {
    /// Enable VDI sessions. Default: false.
    #[serde(default)]
    pub enabled: bool,
    /// Docker socket path. Default: "/var/run/docker.sock".
    #[serde(default = "default_docker_socket")]
    pub docker_socket: String,
    /// Default CPU limit for containers (fractional cores, e.g. 2.0). 0 = no limit.
    #[serde(default)]
    pub default_cpu_limit: f64,
    /// Default memory limit for containers in MB. 0 = no limit.
    #[serde(default)]
    pub default_memory_limit: u64,
    /// Seconds to wait for xrdp to become ready in a new container. Default: 30.
    #[serde(default = "default_ready_timeout_secs")]
    pub ready_timeout_secs: u64,
    /// First localhost port Docker may bind VDI RDP to. Unset = Docker chooses any random port.
    #[serde(default)]
    pub port_range_start: Option<u16>,
    /// Last localhost port Docker may bind VDI RDP to. Unset = Docker chooses any random port.
    #[serde(default)]
    pub port_range_end: Option<u16>,
    /// Optional script called when a VDI container's mapped RDP port should be
    /// prepared or torn down. Called as:
    ///   <script> up <port> <container_id> <container_name>
    ///   <script> down <port> <container_id> <container_name>
    #[serde(default)]
    pub container_hook_script: Option<String>,
    /// Seconds to wait for the VDI container hook script. Default: 10.
    #[serde(default = "default_container_hook_timeout_secs")]
    pub container_hook_timeout_secs: u64,
    /// Minutes a container persists after last session disconnect. Default: 60.
    /// Containers are kept running for reconnection. Set to 0 for immediate removal.
    #[serde(default = "default_idle_timeout_mins")]
    pub idle_timeout_mins: u64,
    /// Allowed Docker images (exact match). Empty = allow all for entries
    /// and admins. A non-admin ad-hoc session may pick only an image from
    /// this list, or gets `default_image`.
    #[serde(default)]
    pub allowed_images: Vec<String>,
    /// The image for an ad-hoc VDI session that names none from
    /// `allowed_images`, and for an entry without `container_image`.
    /// Unset = non-admin ad-hoc VDI needs `allowed_images` (audit 2027-01,
    /// P16).
    #[serde(default)]
    pub default_image: Option<String>,
    /// Maximum number of processes and threads in a VDI container.
    /// Default: 4096. 0 = no limit.
    #[serde(default = "default_vdi_pids_limit")]
    pub pids_limit: i64,
    /// Start VDI containers with `no-new-privileges`, so a set-user-ID
    /// program (such as `sudo`) cannot gain privileges inside. Default: true.
    /// Set false for an image whose desktop users need `sudo`.
    #[serde(default = "default_true")]
    pub no_new_privileges: bool,
    /// Extra Linux capabilities for VDI containers, on top of the small set
    /// an xrdp desktop needs (see docs/vdi.md, Container hardening).
    #[serde(default)]
    pub cap_add: Vec<String>,
    /// Base directory for persistent user home directories.
    /// Each user gets `{home_base}/{username}` mounted as `/home/{username}` in the container.
    /// Unset = no persistent storage (ephemeral home dirs).
    #[serde(default)]
    pub home_base: Option<String>,
}

fn default_docker_socket() -> String {
    "/var/run/docker.sock".into()
}

fn default_ready_timeout_secs() -> u64 {
    30
}

fn default_vdi_pids_limit() -> i64 {
    4096
}

fn default_container_hook_timeout_secs() -> u64 {
    10
}

fn default_idle_timeout_mins() -> u64 {
    60
}

fn default_web_idle_timeout_mins() -> u64 {
    3
}

fn default_vault_mount() -> String {
    "secret".into()
}

fn default_user_credentials_scope() -> String {
    "local".into()
}

fn default_vault_base_path() -> String {
    "rustguac".into()
}

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,

    #[serde(default = "default_guacd_addr")]
    pub guacd_addr: String,

    #[serde(default = "default_recording_path")]
    pub recording_path: PathBuf,

    #[serde(default = "default_static_path")]
    pub static_path: PathBuf,

    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,

    #[serde(default = "default_session_timeout_secs")]
    pub session_pending_timeout_secs: u64,

    /// Seconds a new connection may take to send its first complete request
    /// head, and a keep-alive connection its next one, before it is closed.
    /// Bounds idle and half-sent connections, which otherwise each held a
    /// file descriptor forever (audit 2027-01, P21). Upgraded connections
    /// (WebSockets) are not affected. Default 30; 0 is treated as 1.
    #[serde(default = "default_http_header_timeout_secs")]
    pub http_header_timeout_secs: u64,

    /// Seconds a request body may take to arrive in full, counted from its
    /// request head. Bounds a body trickled to hold a connection open
    /// (audit 2027-01, review of P21). Bodies are at most 256 KB, so the
    /// default of 60 allows links down to about 4 KB/s. Response bodies
    /// (downloads) and WebSockets are not affected. 0 is treated as 1.
    #[serde(default = "default_http_body_timeout_secs")]
    pub http_body_timeout_secs: u64,

    /// Maximum duration for active sessions in seconds. Default: 8 hours.
    /// Sessions exceeding this duration are automatically terminated.
    #[serde(default = "default_session_max_duration_secs")]
    pub session_max_duration_secs: u64,

    /// OIDC auth session TTL in seconds. Default: 86400 (24 hours).
    /// After this period, users must re-authenticate via OIDC.
    #[serde(default = "default_auth_session_ttl_secs")]
    pub auth_session_ttl_secs: u64,

    /// Session history retention in days. Default: 90. Set to 0 to keep forever.
    #[serde(default = "default_session_history_retention_days")]
    pub session_history_retention_days: u32,

    #[serde(default = "default_xvnc_path")]
    pub xvnc_path: String,

    #[serde(default = "default_chromium_path")]
    pub chromium_path: String,

    #[serde(default = "default_display_range_start")]
    pub display_range_start: u32,

    #[serde(default = "default_display_range_end")]
    pub display_range_end: u32,

    #[serde(default = "default_cdp_port_range_start")]
    pub cdp_port_range_start: u16,

    #[serde(default = "default_cdp_port_range_end")]
    pub cdp_port_range_end: u16,

    #[serde(default = "default_login_script_timeout_secs")]
    pub login_script_timeout_secs: u64,

    #[serde(default = "default_login_scripts_dir")]
    pub login_scripts_dir: String,

    /// Where pre-connect scripts live (#329). An entry names one; only
    /// executables in this directory can run.
    #[serde(default = "default_pre_connect_scripts_dir")]
    pub pre_connect_scripts_dir: String,

    /// How long a pre-connect script may run before the connection fails.
    #[serde(default = "default_pre_connect_timeout_secs")]
    pub pre_connect_timeout_secs: u64,

    #[serde(default = "default_site_title")]
    pub site_title: String,

    /// CIDR allowlist for SSH session targets. Default: localhost only.
    #[serde(default = "default_localhost_networks")]
    pub ssh_allowed_networks: Vec<String>,

    /// CIDR allowlist for RDP session targets. Default: localhost only.
    #[serde(default = "default_localhost_networks")]
    pub rdp_allowed_networks: Vec<String>,

    /// CIDR allowlist for VNC session targets. Default: localhost only.
    #[serde(default = "default_localhost_networks")]
    pub vnc_allowed_networks: Vec<String>,

    /// CIDR allowlist for web session URL hosts. Default: localhost only.
    #[serde(default = "default_localhost_networks")]
    pub web_allowed_networks: Vec<String>,

    /// Maximum concurrent sessions (all types). Default: 500. Set to 0 for unlimited.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,

    /// Maximum concurrent sessions per user. Default: 50. Set to 0 for unlimited.
    #[serde(default = "default_max_sessions_per_user")]
    pub max_sessions_per_user: usize,

    /// Seconds to keep completed/error/expired sessions in memory before cleanup.
    /// Default: 300 (5 minutes). The session history in SQLite is not affected.
    #[serde(default = "default_session_cleanup_delay_secs")]
    pub session_cleanup_delay_secs: u64,

    /// Enable API rate limiting. Default: false.
    /// When behind a reverse proxy (HAProxy, nginx) or access gateway (KnockNoc),
    /// rate limiting is typically handled upstream and not needed here.
    #[serde(default)]
    pub rate_limit: bool,

    /// Trusted proxy CIDRs. When the connecting IP matches one of these,
    /// X-Forwarded-For is read from the right and the first address that
    /// is not itself a trusted proxy is used as the real client IP.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,

    /// Default scope for a NEW per-user credential variable when more than one
    /// Vault backend is configured: "local" (default — stays on this instance's
    /// Vault, survives a central outage) or "shared" (propagates fleet-wide via
    /// `[vault_shared]`). Ignored in a single-Vault deployment: with one store
    /// the shared/local distinction is meaningless and the UI hides the toggle.
    #[serde(default = "default_user_credentials_scope")]
    pub user_credentials_default_scope: String,

    pub tls: Option<TlsConfig>,
    pub oidc: Option<OidcConfig>,
    /// Primary/default Vault backend. Serves any address-book scope that does
    /// not have a dedicated backend below, and is the home of unscoped secrets
    /// (the LUKS key). A bare `[vault]` with no overrides behaves exactly as a
    /// single-Vault deployment always has.
    pub vault: Option<VaultConfig>,
    /// Optional dedicated backend for the `shared` scope (e.g. a central,
    /// fleet-wide Vault). When set, shared-scope folders/entries route here
    /// instead of `[vault]`. Secret ID via `VAULT_SHARED_SECRET_ID`.
    pub vault_shared: Option<VaultConfig>,
    /// Optional dedicated backend for the `instance` (local) scope (e.g. a
    /// per-host Vault that stays reachable during a central outage). When set,
    /// instance-scope folders/entries route here. Secret ID via
    /// `VAULT_LOCAL_SECRET_ID`.
    pub vault_local: Option<VaultConfig>,
    pub drive: Option<DriveConfig>,
    pub theme: Option<ThemeConfig>,
    pub i18n: Option<I18nConfig>,
    pub recording: Option<RecordingConfig>,
    pub vdi: Option<VdiConfig>,
    pub rdp: Option<RdpConfig>,
    /// How rustguac trusts Proxmox VE API certificates.
    #[serde(default)]
    pub proxmox: ProxmoxConfig,
    /// Web sessions (#365): container or host mode, images, proxy.
    /// Missing section = all defaults (container mode).
    #[serde(default)]
    pub web: WebConfig,
}

/// Where a web session's browser runs.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebMode {
    /// A container per session with no network; traffic goes through
    /// rustguac's filtering proxy.
    #[default]
    Container,
    /// Xvnc and Chromium as the rustguac user on this host (before 1.16).
    Host,
}

impl WebMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WebMode::Container => "container",
            WebMode::Host => "host",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "container" => Some(WebMode::Container),
            "host" => Some(WebMode::Host),
            _ => None,
        }
    }
}

/// The browser a web session runs.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebBrowser {
    #[default]
    Chromium,
    Firefox,
}

impl WebBrowser {
    pub fn as_str(self) -> &'static str {
        match self {
            WebBrowser::Chromium => "chromium",
            WebBrowser::Firefox => "firefox",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "chromium" => Some(WebBrowser::Chromium),
            "firefox" => Some(WebBrowser::Firefox),
            _ => None,
        }
    }
}

/// Images for container mode, one per browser.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct WebImages {
    #[serde(default = "default_web_image_chromium")]
    pub chromium: String,
    #[serde(default = "default_web_image_firefox")]
    pub firefox: String,
}

impl Default for WebImages {
    fn default() -> Self {
        Self {
            chromium: default_web_image_chromium(),
            firefox: default_web_image_firefox(),
        }
    }
}

impl WebImages {
    pub fn for_browser(&self, browser: WebBrowser) -> &str {
        match browser {
            WebBrowser::Chromium => &self.chromium,
            WebBrowser::Firefox => &self.firefox,
        }
    }
}

/// `[web]`: how web sessions run.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct WebConfig {
    /// Mode for entries that don't choose one, and for ad-hoc sessions.
    #[serde(default)]
    pub default_mode: WebMode,
    /// Whether entries may choose host mode. Default: true.
    #[serde(default = "default_true")]
    pub allow_host_mode: bool,
    /// Browser for entries that don't choose one.
    #[serde(default)]
    pub default_browser: WebBrowser,
    /// Container runtime API socket (Docker or Podman).
    #[serde(default = "default_docker_socket")]
    pub docker_socket: String,
    #[serde(default)]
    pub images: WebImages,
    /// Pull a missing image: the default browser's at startup, others on
    /// first use. Default: true.
    #[serde(default = "default_true")]
    pub pull_images: bool,
    /// Hours between checks for a newer copy of each browser image already
    /// on this host, so a republished image (the published ones are rebuilt
    /// when Debian ships browser fixes) reaches new sessions without an
    /// upgrade. Needs `pull_images`. 0 = never. Default: 24.
    #[serde(default = "default_web_image_refresh_hours")]
    pub image_refresh_hours: u64,
    /// Per-session socket directories live here. Keep it short: a Unix
    /// socket path must fit in 108 bytes.
    #[serde(default = "default_web_socket_dir")]
    pub socket_dir: PathBuf,
    /// Memory limit per browser container, MB.
    #[serde(default = "default_web_memory_limit_mb")]
    pub memory_limit_mb: u64,
    /// CPU limit per browser container (cores). 0 = no limit.
    #[serde(default = "default_web_cpu_limit")]
    pub cpu_limit: f64,
    /// Process limit per browser container.
    #[serde(default = "default_web_pids_limit")]
    pub pids_limit: i64,
    /// /dev/shm size per browser container, MB.
    #[serde(default = "default_web_shm_size_mb")]
    pub shm_size_mb: u64,
    /// Seconds to wait for a new container's display.
    #[serde(default = "default_web_ready_timeout_secs")]
    pub ready_timeout_secs: u64,
    /// Default proxy route for container sessions: "direct" (rustguac's
    /// proxy connects out itself) or the name of an `[web.upstreams]` entry.
    #[serde(default = "default_web_proxy")]
    pub proxy: String,
    /// Whether rustguac's proxy applies the entry's rules (allowed_domains,
    /// web_allowed_networks). false relays everything to the upstream
    /// untouched, so the upstream (e.g. Squid) does all the filtering.
    #[serde(default = "default_true")]
    pub proxy_filter: bool,
    /// AppArmor profile for browser containers. Unset: the runtime's
    /// default, unless it blocks the user namespaces the browsers' sandboxes
    /// need (Docker before 29.10 on AppArmor 4), in which case containers run
    /// without AppArmor and the log says so. Set it to a profile you load
    /// (/opt/rustguac/share/apparmor-rustguac-web) to keep AppArmor.
    #[serde(default)]
    pub apparmor_profile: Option<String>,
    /// Minutes a web session's browser is kept after the viewer disconnects,
    /// so reconnecting to the same entry gets it back as it was. 0 = never.
    #[serde(default = "default_web_idle_timeout_mins")]
    pub idle_timeout_mins: u64,
    /// PEM files of CA certificates every container web session trusts, on
    /// top of the browser's own roots (#323). Read at each session start.
    #[serde(default)]
    pub ca_certs: Vec<PathBuf>,
    /// Named upstream HTTP proxies, `name = "host:port"`.
    #[serde(default)]
    pub upstreams: std::collections::BTreeMap<String, String>,
    /// Whether config.toml has a `[web]` section at all. Without one an
    /// upgraded install may not know web sessions moved to containers, so
    /// the admin page says so.
    #[serde(skip)]
    pub section_present: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            default_mode: WebMode::default(),
            allow_host_mode: true,
            default_browser: WebBrowser::default(),
            docker_socket: default_docker_socket(),
            images: WebImages::default(),
            pull_images: true,
            image_refresh_hours: default_web_image_refresh_hours(),
            socket_dir: default_web_socket_dir(),
            memory_limit_mb: default_web_memory_limit_mb(),
            cpu_limit: default_web_cpu_limit(),
            pids_limit: default_web_pids_limit(),
            shm_size_mb: default_web_shm_size_mb(),
            ready_timeout_secs: default_web_ready_timeout_secs(),
            proxy: default_web_proxy(),
            proxy_filter: true,
            apparmor_profile: None,
            idle_timeout_mins: default_web_idle_timeout_mins(),
            ca_certs: Vec::new(),
            upstreams: Default::default(),
            section_present: false,
        }
    }
}

impl WebConfig {
    /// Check the section hangs together. Returns operator-facing text.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_mode == WebMode::Host && !self.allow_host_mode {
            return Err("[web] default_mode = \"host\" needs allow_host_mode = true".into());
        }
        if self.default_mode == WebMode::Host && self.default_browser != WebBrowser::Chromium {
            return Err(
                "[web] host mode runs Chromium only; default_browser must be chromium".into(),
            );
        }
        for (name, addr) in &self.upstreams {
            if name == "direct" || name.is_empty() {
                return Err(format!("[web.upstreams] cannot use the name {:?}", name));
            }
            if crate::web::split_host_port(addr).is_none() {
                return Err(format!(
                    "[web.upstreams] {} = {:?} is not host:port",
                    name, addr
                ));
            }
        }
        if self.proxy != "direct" && !self.upstreams.contains_key(&self.proxy) {
            return Err(format!(
                "[web] proxy = {:?} is not \"direct\" or an [web.upstreams] name",
                self.proxy
            ));
        }
        if !self.proxy_filter && self.proxy == "direct" {
            return Err(
                "[web] proxy_filter = false needs proxy set to an [web.upstreams] name".into(),
            );
        }
        // Room for "/<36-char uuid>/proxy.sock" inside the 108-byte limit.
        if self.socket_dir.as_os_str().len() > 60 {
            return Err(format!(
                "[web] socket_dir {} is too long for Unix socket paths (60 bytes at most)",
                self.socket_dir.display()
            ));
        }
        Ok(())
    }
}

fn default_web_image_chromium() -> String {
    format!("sol1/rustguac-web-chromium:{}", env!("CARGO_PKG_VERSION"))
}

fn default_web_image_firefox() -> String {
    format!("sol1/rustguac-web-firefox:{}", env!("CARGO_PKG_VERSION"))
}

fn default_web_socket_dir() -> PathBuf {
    PathBuf::from("/run/rustguac/web")
}

fn default_web_memory_limit_mb() -> u64 {
    2048
}

fn default_web_cpu_limit() -> f64 {
    2.0
}

fn default_web_image_refresh_hours() -> u64 {
    24
}

fn default_web_pids_limit() -> i64 {
    4096
}

fn default_web_shm_size_mb() -> u64 {
    256
}

fn default_web_ready_timeout_secs() -> u64 {
    20
}

fn default_web_proxy() -> String {
    "direct".into()
}

/// RDP-wide defaults applied when an address book entry (or ad-hoc
/// connect request) leaves a field unset.
///
/// `default_auth_pkg` picks the NLA/CredSSP authentication package
/// FreeRDP uses. Rustguac defaults to `"ntlm"` because Kerberos
/// requires a working KDC reachable via DNS, which most deployments
/// don't have, and the failure mode is a silent hang. Override here
/// with `"kerberos"` or `"negotiate"` if your environment actually
/// supports it.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct RdpConfig {
    pub default_auth_pkg: Option<String>,
    /// Allow RDP printer redirection. Default: false, since print jobs can
    /// carry remote data to the browser even when file downloads are disabled.
    #[serde(default)]
    pub allow_printing: bool,
    /// How the browser receives redirected print jobs. `download` saves the
    /// PDF as a file; `trigger_print` opens the browser's local print dialog.
    /// Default: download.
    #[serde(default)]
    pub printing_method: RdpPrintingMethod,
}

/// `[proxmox]`: how the PVE API certificate is checked when an entry or
/// session verifies it (`proxmox_verify_tls`, on unless set to false).
/// Proxmox ships a self-signed cluster CA, so a site trusts it here:
///
/// - `ca_file`: PEM file of CA certificates to trust besides the system's,
///   e.g. a copy of a node's `/etc/pve/pve-root-ca.pem`. The certificate
///   must still match the host name in `proxmox_url`.
/// - `tls_fingerprints`: SHA-256 fingerprints of API certificates that are
///   accepted as they are, whatever their issuer or names (hex, colons
///   optional).
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct ProxmoxConfig {
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub tls_fingerprints: Vec<String>,
}

/// Browser delivery behavior for RDP print jobs.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RdpPrintingMethod {
    #[default]
    Download,
    TriggerPrint,
}

/// Fully-resolved theme palette with all 26 color fields.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ThemeColors {
    pub primary: String,
    pub primary_hover: String,
    pub accent: String,
    pub accent_hover: String,
    pub bg: String,
    pub surface: String,
    pub input: String,
    pub text: String,
    pub text_muted: String,
    pub border: String,
    pub text_dim: String,
    pub text_on_primary: String,
    pub btn_disabled: String,
    pub status_pending: String,
    pub status_active: String,
    pub status_completed: String,
    pub status_error: String,
    pub status_expired: String,
    pub type_ssh_bg: String,
    pub type_ssh_fg: String,
    pub type_rdp_bg: String,
    pub type_rdp_fg: String,
    pub type_vnc_bg: String,
    pub type_vnc_fg: String,
    pub type_web_bg: String,
    pub type_web_fg: String,
    pub type_vdi_bg: String,
    pub type_vdi_fg: String,
    pub hop_bg: String,
    pub hop_fg: String,
    /// CSS background-image value (gradient, pattern, or "none").
    #[serde(default = "default_bg_pattern")]
    pub bg_pattern: String,
}

fn default_bg_pattern() -> String {
    "none".into()
}

/// Returns all 6 built-in theme presets.
pub fn builtin_presets() -> Vec<(&'static str, ThemeColors)> {
    vec![
        (
            "dark",
            ThemeColors {
                primary: "#e94560".into(),
                primary_hover: "#c73652".into(),
                accent: "#5bc0be".into(),
                accent_hover: "#4aa3a1".into(),
                bg: "#1a1a2e".into(),
                surface: "#16213e".into(),
                input: "#0f3460".into(),
                text: "#e0e0e0".into(),
                text_muted: "#aaa".into(),
                border: "#333".into(),
                text_dim: "#666".into(),
                text_on_primary: "#fff".into(),
                btn_disabled: "#555".into(),
                status_pending: "#f0c040".into(),
                status_active: "#5bc0be".into(),
                status_completed: "#888".into(),
                status_error: "#e94560".into(),
                status_expired: "#666".into(),
                type_ssh_bg: "#1b4332".into(),
                type_ssh_fg: "#52b788".into(),
                type_rdp_bg: "#3d1f00".into(),
                type_rdp_fg: "#f0a050".into(),
                type_vnc_bg: "#2d1b4e".into(),
                type_vnc_fg: "#b07ff0".into(),
                type_web_bg: "#1a1a4e".into(),
                type_web_fg: "#7b8ff0".into(),
                type_vdi_bg: "#0e2a2a".into(),
                type_vdi_fg: "#2dd4bf".into(),
                hop_bg: "#1b4332".into(),
                hop_fg: "#52b788".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "light",
            ThemeColors {
                primary: "#2563eb".into(),
                primary_hover: "#1d4ed8".into(),
                accent: "#0d9488".into(),
                accent_hover: "#0f766e".into(),
                bg: "#f8fafc".into(),
                surface: "#fff".into(),
                input: "#f1f5f9".into(),
                text: "#1e293b".into(),
                text_muted: "#64748b".into(),
                border: "#e2e8f0".into(),
                text_dim: "#94a3b8".into(),
                text_on_primary: "#fff".into(),
                btn_disabled: "#cbd5e1".into(),
                status_pending: "#d97706".into(),
                status_active: "#0d9488".into(),
                status_completed: "#94a3b8".into(),
                status_error: "#dc2626".into(),
                status_expired: "#cbd5e1".into(),
                type_ssh_bg: "#dcfce7".into(),
                type_ssh_fg: "#166534".into(),
                type_rdp_bg: "#ffedd5".into(),
                type_rdp_fg: "#9a3412".into(),
                type_vnc_bg: "#f3e8ff".into(),
                type_vnc_fg: "#6b21a8".into(),
                type_web_bg: "#dbeafe".into(),
                type_web_fg: "#1e40af".into(),
                type_vdi_bg: "#ccfbf1".into(),
                type_vdi_fg: "#0f766e".into(),
                hop_bg: "#dcfce7".into(),
                hop_fg: "#166534".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "high-contrast",
            ThemeColors {
                primary: "#ff6b6b".into(),
                primary_hover: "#ff4444".into(),
                accent: "#00ffcc".into(),
                accent_hover: "#00ddaa".into(),
                bg: "#000".into(),
                surface: "#111".into(),
                input: "#1a1a1a".into(),
                text: "#fff".into(),
                text_muted: "#ccc".into(),
                border: "#555".into(),
                text_dim: "#999".into(),
                text_on_primary: "#000".into(),
                btn_disabled: "#444".into(),
                status_pending: "#ffdd00".into(),
                status_active: "#00ffcc".into(),
                status_completed: "#999".into(),
                status_error: "#ff4444".into(),
                status_expired: "#666".into(),
                type_ssh_bg: "#003300".into(),
                type_ssh_fg: "#00ff66".into(),
                type_rdp_bg: "#332200".into(),
                type_rdp_fg: "#ffaa00".into(),
                type_vnc_bg: "#220033".into(),
                type_vnc_fg: "#cc66ff".into(),
                type_web_bg: "#000033".into(),
                type_web_fg: "#6699ff".into(),
                type_vdi_bg: "#003333".into(),
                type_vdi_fg: "#00ffcc".into(),
                hop_bg: "#003300".into(),
                hop_fg: "#00ff66".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "terminal",
            ThemeColors {
                primary: "#f59e0b".into(),
                primary_hover: "#d97706".into(),
                accent: "#22c55e".into(),
                accent_hover: "#16a34a".into(),
                bg: "#0a0a0a".into(),
                surface: "#141414".into(),
                input: "#1e1e1e".into(),
                text: "#33ff33".into(),
                text_muted: "#22aa22".into(),
                border: "#2a2a2a".into(),
                text_dim: "#186818".into(),
                text_on_primary: "#000".into(),
                btn_disabled: "#333".into(),
                status_pending: "#f59e0b".into(),
                status_active: "#33ff33".into(),
                status_completed: "#22aa22".into(),
                status_error: "#ff3333".into(),
                status_expired: "#186818".into(),
                type_ssh_bg: "#0a200a".into(),
                type_ssh_fg: "#33ff33".into(),
                type_rdp_bg: "#201a0a".into(),
                type_rdp_fg: "#f59e0b".into(),
                type_vnc_bg: "#1a0a20".into(),
                type_vnc_fg: "#cc66ff".into(),
                type_web_bg: "#0a0a20".into(),
                type_web_fg: "#6699ff".into(),
                type_vdi_bg: "#0a2020".into(),
                type_vdi_fg: "#33ffcc".into(),
                hop_bg: "#0a200a".into(),
                hop_fg: "#33ff33".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "nord",
            ThemeColors {
                primary: "#88c0d0".into(),
                primary_hover: "#81a1c1".into(),
                accent: "#a3be8c".into(),
                accent_hover: "#8fbcbb".into(),
                bg: "#2e3440".into(),
                surface: "#3b4252".into(),
                input: "#434c5e".into(),
                text: "#eceff4".into(),
                text_muted: "#d8dee9".into(),
                border: "#4c566a".into(),
                text_dim: "#7b88a1".into(),
                text_on_primary: "#2e3440".into(),
                btn_disabled: "#4c566a".into(),
                status_pending: "#ebcb8b".into(),
                status_active: "#a3be8c".into(),
                status_completed: "#7b88a1".into(),
                status_error: "#bf616a".into(),
                status_expired: "#4c566a".into(),
                type_ssh_bg: "#384838".into(),
                type_ssh_fg: "#a3be8c".into(),
                type_rdp_bg: "#483e38".into(),
                type_rdp_fg: "#ebcb8b".into(),
                type_vnc_bg: "#3e3848".into(),
                type_vnc_fg: "#b48ead".into(),
                type_web_bg: "#384048".into(),
                type_web_fg: "#88c0d0".into(),
                type_vdi_bg: "#2e4040".into(),
                type_vdi_fg: "#8fbcbb".into(),
                hop_bg: "#384838".into(),
                hop_fg: "#a3be8c".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "corporate",
            ThemeColors {
                primary: "#3b82f6".into(),
                primary_hover: "#2563eb".into(),
                accent: "#f97316".into(),
                accent_hover: "#ea580c".into(),
                bg: "#0f172a".into(),
                surface: "#1e293b".into(),
                input: "#334155".into(),
                text: "#f1f5f9".into(),
                text_muted: "#94a3b8".into(),
                border: "#475569".into(),
                text_dim: "#64748b".into(),
                text_on_primary: "#fff".into(),
                btn_disabled: "#475569".into(),
                status_pending: "#fbbf24".into(),
                status_active: "#34d399".into(),
                status_completed: "#64748b".into(),
                status_error: "#ef4444".into(),
                status_expired: "#475569".into(),
                type_ssh_bg: "#14532d".into(),
                type_ssh_fg: "#4ade80".into(),
                type_rdp_bg: "#431407".into(),
                type_rdp_fg: "#fb923c".into(),
                type_vnc_bg: "#3b0764".into(),
                type_vnc_fg: "#c084fc".into(),
                type_web_bg: "#172554".into(),
                type_web_fg: "#60a5fa".into(),
                type_vdi_bg: "#042f2e".into(),
                type_vdi_fg: "#2dd4bf".into(),
                hop_bg: "#14532d".into(),
                hop_fg: "#4ade80".into(),
                bg_pattern: "none".into(),
            },
        ),
        (
            "jaguar",
            ThemeColors {
                primary: "#d4a853".into(),
                primary_hover: "#b89040".into(),
                accent: "#50c878".into(),
                accent_hover: "#3dab60".into(),
                bg: "#0a100e".into(),
                surface: "#121c18".into(),
                input: "#1a2c26".into(),
                text: "#dce4e0".into(),
                text_muted: "#8a9e96".into(),
                border: "#243830".into(),
                text_dim: "#4a6058".into(),
                text_on_primary: "#0a100e".into(),
                btn_disabled: "#2a3e36".into(),
                status_pending: "#d4a853".into(),
                status_active: "#50c878".into(),
                status_completed: "#5a7068".into(),
                status_error: "#e05050".into(),
                status_expired: "#2a3e36".into(),
                type_ssh_bg: "#0e1e16".into(),
                type_ssh_fg: "#50c878".into(),
                type_rdp_bg: "#1e1a0e".into(),
                type_rdp_fg: "#d4a853".into(),
                type_vnc_bg: "#1a142a".into(),
                type_vnc_fg: "#a080d0".into(),
                type_web_bg: "#0e1a2a".into(),
                type_web_fg: "#6098d0".into(),
                type_vdi_bg: "#0e2420".into(),
                type_vdi_fg: "#50c8a0".into(),
                hop_bg: "#0e1e16".into(),
                hop_fg: "#50c878".into(),
                bg_pattern: "radial-gradient(ellipse at 20% 80%, rgba(80, 200, 120, 0.08) 0%, transparent 50%), radial-gradient(ellipse at 80% 10%, rgba(212, 168, 83, 0.06) 0%, transparent 45%)".into(),
            },
        ),
        (
            "aurora",
            ThemeColors {
                primary: "#3b82f6".into(),
                primary_hover: "#2563eb".into(),
                accent: "#22d3ee".into(),
                accent_hover: "#06b6d4".into(),
                bg: "#0b1120".into(),
                surface: "#111827".into(),
                input: "#1e293b".into(),
                text: "#e2e8f0".into(),
                text_muted: "#94a3b8".into(),
                border: "#1e3a5f".into(),
                text_dim: "#64748b".into(),
                text_on_primary: "#fff".into(),
                btn_disabled: "#334155".into(),
                status_pending: "#f59e0b".into(),
                status_active: "#22d3ee".into(),
                status_completed: "#64748b".into(),
                status_error: "#ef4444".into(),
                status_expired: "#334155".into(),
                type_ssh_bg: "#0d2818".into(),
                type_ssh_fg: "#34d399".into(),
                type_rdp_bg: "#1e1b4b".into(),
                type_rdp_fg: "#818cf8".into(),
                type_vnc_bg: "#2a1f0e".into(),
                type_vnc_fg: "#fbbf24".into(),
                type_web_bg: "#0c2340".into(),
                type_web_fg: "#60a5fa".into(),
                type_vdi_bg: "#042f2e".into(),
                type_vdi_fg: "#2dd4bf".into(),
                hop_bg: "#0d2818".into(),
                hop_fg: "#34d399".into(),
                bg_pattern: "radial-gradient(ellipse at 15% 0%, rgba(59, 130, 246, 0.15) 0%, transparent 50%), radial-gradient(ellipse at 85% 100%, rgba(34, 211, 238, 0.10) 0%, transparent 50%), radial-gradient(ellipse at 50% 50%, rgba(30, 58, 138, 0.12) 0%, transparent 70%)".into(),
            },
        ),
    ]
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ThemeConfig {
    /// Built-in preset name: aurora (default), dark, light, high-contrast,
    /// terminal, nord, corporate, jaguar.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_hover: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent_hover: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_muted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub border_color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_dim: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_on_primary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btn_disabled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_pending: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_active: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_completed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_expired: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_ssh_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_ssh_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_rdp_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_rdp_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_vnc_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_vnc_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_web_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_web_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_vdi_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_vdi_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_fg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    /// Optional external directory with flat `<id>.toml` files or `<id>/theme.toml` plugins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub themes_dir: Option<PathBuf>,
    /// When non-empty, restricts `/api/auth/status` presets and the Settings picker to these ids.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_presets: Option<Vec<String>>,
    /// Global override for visually hiding `.brand-row h1` (for SVG wordmark logos).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_title: Option<bool>,
}

impl ThemeConfig {
    /// Resolve config into a full ThemeColors palette using only the Rust
    /// built-in presets. Convenience wrapper over [`Self::resolve_with`] for
    /// Production code in `main.rs` calls [`load_theme_definitions`] +
    /// [`Self::resolve_with`] so user-added themes are honoured.
    #[allow(dead_code)]
    pub fn resolve(&self) -> (String, ThemeColors) {
        let themes: Vec<(String, ThemeColors)> = builtin_presets()
            .into_iter()
            .map(|(n, c)| (n.to_string(), c))
            .collect();
        self.resolve_with(&themes)
    }

    /// Same as [`resolve`], but the preset name is looked up in the supplied
    /// theme set (built-in + disk-loaded). When the `[theme]` config block is
    /// missing or its `preset` field is unset, falls back to `"aurora"`. If
    /// the requested preset is not in the set, the first theme in the set is
    /// used (matches the previous behaviour of `resolve` with `builtin_presets`).
    pub fn resolve_with(&self, themes: &[(String, ThemeColors)]) -> (String, ThemeColors) {
        let preset_name = self.preset.as_deref().unwrap_or("aurora");
        let mut colors = themes
            .iter()
            .find(|(name, _)| name == preset_name)
            .map(|(_, c)| c.clone())
            .unwrap_or_else(|| {
                themes
                    .first()
                    .map(|(_, c)| c.clone())
                    .unwrap_or_else(|| builtin_presets()[0].1.clone())
            });

        // Apply per-field overrides (same as resolve()).
        macro_rules! apply {
            ($field:ident, $src:ident) => {
                if let Some(ref v) = self.$src {
                    colors.$field = v.clone();
                }
            };
            ($field:ident) => {
                if let Some(ref v) = self.$field {
                    colors.$field = v.clone();
                }
            };
        }
        apply!(primary, primary_color);
        apply!(primary_hover);
        apply!(accent, accent_color);
        apply!(accent_hover);
        apply!(bg, bg_color);
        apply!(surface, surface_color);
        apply!(input, input_color);
        apply!(text, text_color);
        apply!(text_muted);
        apply!(border, border_color);
        apply!(text_dim);
        apply!(text_on_primary);
        apply!(btn_disabled);
        apply!(status_pending);
        apply!(status_active);
        apply!(status_completed);
        apply!(status_error);
        apply!(status_expired);
        apply!(type_ssh_bg);
        apply!(type_ssh_fg);
        apply!(type_rdp_bg);
        apply!(type_rdp_fg);
        apply!(type_vnc_bg);
        apply!(type_vnc_fg);
        apply!(type_web_bg);
        apply!(type_web_fg);
        apply!(type_vdi_bg);
        apply!(type_vdi_fg);
        apply!(hop_bg);
        apply!(hop_fg);
        apply!(bg_pattern);

        (preset_name.to_string(), colors)
    }
}

/// Maximum size for a served theme asset file (16 MiB).
pub const MAX_THEME_ASSET_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum length for a CSS token value in `[tokens]`.
const MAX_CSS_TOKEN_LEN: usize = 256;

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ColorScheme {
    Dark,
    Light,
}

/// Optional CSS design token overrides declared under `[tokens]` in `theme.toml`.
#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ThemeTokens {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_ui: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_mono: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius_sm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius_lg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctl_sm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctl_md: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctl_lg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fz_xs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fz_sm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fz_md: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fz_lg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fz_xl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus_ring: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidebar_width: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidebar_max_width: Option<String>,
}

impl ThemeTokens {
    pub fn is_empty(&self) -> bool {
        self.font_ui.is_none()
            && self.font_mono.is_none()
            && self.radius_sm.is_none()
            && self.radius.is_none()
            && self.radius_lg.is_none()
            && self.ctl_sm.is_none()
            && self.ctl_md.is_none()
            && self.ctl_lg.is_none()
            && self.fz_xs.is_none()
            && self.fz_sm.is_none()
            && self.fz_md.is_none()
            && self.fz_lg.is_none()
            && self.fz_xl.is_none()
            && self.focus_ring.is_none()
            && self.sidebar_width.is_none()
            && self.sidebar_max_width.is_none()
    }

    /// Overlay `self` onto `base`, keeping base values where `self` is `None`.
    pub fn merge_over(&self, base: &ThemeTokens) -> ThemeTokens {
        macro_rules! pick {
            ($field:ident) => {
                self.$field.clone().or_else(|| base.$field.clone())
            };
        }
        ThemeTokens {
            font_ui: pick!(font_ui),
            font_mono: pick!(font_mono),
            radius_sm: pick!(radius_sm),
            radius: pick!(radius),
            radius_lg: pick!(radius_lg),
            ctl_sm: pick!(ctl_sm),
            ctl_md: pick!(ctl_md),
            ctl_lg: pick!(ctl_lg),
            fz_xs: pick!(fz_xs),
            fz_sm: pick!(fz_sm),
            fz_md: pick!(fz_md),
            fz_lg: pick!(fz_lg),
            fz_xl: pick!(fz_xl),
            focus_ring: pick!(focus_ring),
            sidebar_width: pick!(sidebar_width),
            sidebar_max_width: pick!(sidebar_max_width),
        }
    }

    /// Drop any token value that fails `validate_css_value`.
    pub fn sanitize(&mut self, theme_id: &str) {
        macro_rules! check {
            ($field:ident) => {
                if let Some(ref val) = self.$field {
                    if !validate_css_value(val) {
                        tracing::warn!(
                            theme = %theme_id,
                            token = stringify!($field),
                            "skipping unsafe CSS token value"
                        );
                        self.$field = None;
                    }
                }
            };
        }
        check!(font_ui);
        check!(font_mono);
        check!(radius_sm);
        check!(radius);
        check!(radius_lg);
        check!(ctl_sm);
        check!(ctl_md);
        check!(ctl_lg);
        check!(fz_xs);
        check!(fz_sm);
        check!(fz_md);
        check!(fz_lg);
        check!(fz_xl);
        check!(focus_ring);
        check!(sidebar_width);
        check!(sidebar_max_width);
    }
}

/// Reject CSS token values that could break out of a property declaration or load external resources.
pub fn validate_css_value(val: &str) -> bool {
    if val.is_empty() || val.len() > MAX_CSS_TOKEN_LEN {
        return false;
    }
    if val
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '{' | '}' | '<' | '>' | '\\'))
    {
        return false;
    }
    let normalized: String = val
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    !(normalized.contains("url(")
        || normalized.contains("expression(")
        || normalized.contains("@import"))
}

#[derive(Debug, Default, Deserialize, Clone)]
struct PartialThemeColors {
    primary: Option<String>,
    primary_hover: Option<String>,
    accent: Option<String>,
    accent_hover: Option<String>,
    bg: Option<String>,
    surface: Option<String>,
    input: Option<String>,
    text: Option<String>,
    text_muted: Option<String>,
    border: Option<String>,
    text_dim: Option<String>,
    text_on_primary: Option<String>,
    btn_disabled: Option<String>,
    status_pending: Option<String>,
    status_active: Option<String>,
    status_completed: Option<String>,
    status_error: Option<String>,
    status_expired: Option<String>,
    type_ssh_bg: Option<String>,
    type_ssh_fg: Option<String>,
    type_rdp_bg: Option<String>,
    type_rdp_fg: Option<String>,
    type_vnc_bg: Option<String>,
    type_vnc_fg: Option<String>,
    type_web_bg: Option<String>,
    type_web_fg: Option<String>,
    type_vdi_bg: Option<String>,
    type_vdi_fg: Option<String>,
    hop_bg: Option<String>,
    hop_fg: Option<String>,
    bg_pattern: Option<String>,
}

impl PartialThemeColors {
    fn apply_to(&self, base: &ThemeColors) -> ThemeColors {
        let mut out = base.clone();
        macro_rules! set {
            ($field:ident) => {
                if let Some(ref v) = self.$field {
                    out.$field = v.clone();
                }
            };
        }
        set!(primary);
        set!(primary_hover);
        set!(accent);
        set!(accent_hover);
        set!(bg);
        set!(surface);
        set!(input);
        set!(text);
        set!(text_muted);
        set!(border);
        set!(text_dim);
        set!(text_on_primary);
        set!(btn_disabled);
        set!(status_pending);
        set!(status_active);
        set!(status_completed);
        set!(status_error);
        set!(status_expired);
        set!(type_ssh_bg);
        set!(type_ssh_fg);
        set!(type_rdp_bg);
        set!(type_rdp_fg);
        set!(type_vnc_bg);
        set!(type_vnc_fg);
        set!(type_web_bg);
        set!(type_web_fg);
        set!(type_vdi_bg);
        set!(type_vdi_fg);
        set!(hop_bg);
        set!(hop_fg);
        set!(bg_pattern);
        out
    }
}

/// A validated plugin asset with its startup content-hashed URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeAsset {
    pub rel_path: String,
    pub hash: String,
    pub url: String,
}

/// Pre-validated, pre-hashed theme asset registered at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredThemeAsset {
    pub canonical_path: PathBuf,
    pub content_type: &'static str,
    pub hash: String,
}

/// Resolved theme definition covering built-ins, flat `.toml` files, and directory plugins.
#[derive(Debug, Clone)]
pub struct ThemeDefinition {
    pub id: String,
    pub colors: ThemeColors,
    pub name: Option<String>,
    pub description: Option<String>,
    pub color_scheme: Option<ColorScheme>,
    pub hide_title: bool,
    pub tokens: ThemeTokens,
    pub stylesheet: Option<ThemeAsset>,
    pub logo: Option<ThemeAsset>,
    pub favicon: Option<ThemeAsset>,
    /// Pre-validated, pre-hashed assets for directory plugins.
    pub assets: std::collections::HashMap<String, RegisteredThemeAsset>,
}

impl ThemeDefinition {
    fn from_builtin(id: &str, colors: ThemeColors) -> Self {
        Self {
            id: id.to_string(),
            colors,
            name: None,
            description: None,
            color_scheme: None,
            hide_title: false,
            tokens: ThemeTokens::default(),
            stylesheet: None,
            logo: None,
            favicon: None,
            assets: std::collections::HashMap::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawThemeManifest {
    name: Option<String>,
    description: Option<String>,
    color_scheme: Option<ColorScheme>,
    extends: Option<String>,
    hide_title: Option<bool>,
    colors: Option<PartialThemeColors>,
    tokens: Option<ThemeTokens>,
    stylesheet: Option<String>,
    logo: Option<String>,
    favicon: Option<String>,
}

#[derive(Debug, Clone)]
struct DirectoryThemeCandidate {
    id: String,
    name: Option<String>,
    description: Option<String>,
    color_scheme: Option<ColorScheme>,
    extends: Option<String>,
    hide_title: Option<bool>,
    flat_colors: Option<ThemeColors>,
    partial_colors: Option<PartialThemeColors>,
    tokens: ThemeTokens,
    stylesheet: Option<ThemeAsset>,
    logo: Option<ThemeAsset>,
    favicon: Option<ThemeAsset>,
    assets: std::collections::HashMap<String, RegisteredThemeAsset>,
}

#[derive(Debug, Clone)]
enum ThemeCandidate {
    Flat {
        id: String,
        colors: Box<ThemeColors>,
    },
    Directory(Box<DirectoryThemeCandidate>),
}

/// Allowlist for files served under `/theme-assets/{theme_id}/{*path}`.
pub fn is_allowed_theme_asset_ext(path: &std::path::Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "css" => Some("text/css; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "webp" => Some("image/webp"),
        "ico" => Some("image/x-icon"),
        "woff2" => Some("font/woff2"),
        "woff" => Some("font/woff"),
        _ => None,
    }
}

/// Validate a relative plugin asset path syntax and extension allowlist.
pub fn validate_theme_asset_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    is_allowed_theme_asset_ext(std::path::Path::new(rel)).is_some()
}

fn hash_file_short_sha256(path: &std::path::Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize())[..8].to_string())
}

const MAX_THEME_ASSET_SCAN_DEPTH: usize = 16;

/// What one theme's asset scan may look at, so a theme directory with a huge
/// tree (a mistakenly copied `node_modules`, say) cannot hold up startup.
const MAX_THEME_ASSET_SCAN_ENTRIES: usize = 4096;
/// Bytes hashed per theme at startup.
const MAX_THEME_ASSET_SCAN_BYTES: u64 = 256 * 1024 * 1024;

struct ScanBudget {
    entries: usize,
    bytes: u64,
    warned: bool,
}

impl ScanBudget {
    fn new() -> Self {
        Self {
            entries: MAX_THEME_ASSET_SCAN_ENTRIES,
            bytes: MAX_THEME_ASSET_SCAN_BYTES,
            warned: false,
        }
    }

    fn exhausted(&mut self, theme_id: &str) -> bool {
        let out = self.entries == 0;
        if out && !self.warned {
            self.warned = true;
            tracing::warn!(
                theme = %theme_id,
                max_entries = MAX_THEME_ASSET_SCAN_ENTRIES,
                max_bytes = MAX_THEME_ASSET_SCAN_BYTES,
                "theme asset scan stopped: theme directory too large, remaining files are not served"
            );
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_theme_assets_recursive(
    theme_id: &str,
    canonical_root: &std::path::Path,
    dir: &std::path::Path,
    rel_prefix: &str,
    depth: usize,
    visited_dirs: &mut std::collections::HashSet<PathBuf>,
    budget: &mut ScanBudget,
    out: &mut std::collections::HashMap<String, RegisteredThemeAsset>,
) {
    if depth > MAX_THEME_ASSET_SCAN_DEPTH {
        tracing::warn!(
            theme = %theme_id,
            path = %dir.display(),
            "skipping theme asset directory: max recursion depth exceeded"
        );
        return;
    }
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canon_dir.starts_with(canonical_root) || !visited_dirs.insert(canon_dir) {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(theme = %theme_id, path = %dir.display(), error = %e, "skipping theme asset directory: read failed");
            return;
        }
    };

    for entry in entries.filter_map(|e| e.ok()) {
        if budget.exhausted(theme_id) {
            return;
        }
        budget.entries -= 1;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let canon = match std::fs::canonicalize(&path) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if !canon.starts_with(canonical_root) {
            tracing::warn!(
                theme = %theme_id,
                asset = %rel,
                "skipping theme asset: symlink escapes theme root"
            );
            continue;
        }
        let meta = match std::fs::metadata(&canon) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            scan_theme_assets_recursive(
                theme_id,
                canonical_root,
                &canon,
                &rel,
                depth + 1,
                visited_dirs,
                budget,
                out,
            );
        } else if meta.is_file() {
            let Some(content_type) = is_allowed_theme_asset_ext(std::path::Path::new(&rel)) else {
                continue;
            };
            if meta.len() > MAX_THEME_ASSET_BYTES {
                tracing::warn!(
                    theme = %theme_id,
                    asset = %rel,
                    bytes = meta.len(),
                    "skipping theme asset: exceeds size limit"
                );
                continue;
            }
            if meta.len() > budget.bytes {
                budget.entries = 0;
                budget.exhausted(theme_id);
                return;
            }
            budget.bytes -= meta.len();
            match hash_file_short_sha256(&canon) {
                Ok(hash) => {
                    out.insert(
                        rel,
                        RegisteredThemeAsset {
                            canonical_path: canon,
                            content_type,
                            hash,
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(theme = %theme_id, asset = %rel, error = %e, "skipping theme asset: read failed");
                }
            }
        }
    }
}

fn scan_theme_assets(
    theme_id: &str,
    canonical_root: &std::path::Path,
) -> std::collections::HashMap<String, RegisteredThemeAsset> {
    let mut visited_dirs = std::collections::HashSet::new();
    let mut out = std::collections::HashMap::new();
    scan_theme_assets_recursive(
        theme_id,
        canonical_root,
        canonical_root,
        "",
        0,
        &mut visited_dirs,
        &mut ScanBudget::new(),
        &mut out,
    );
    out
}

fn load_manifest_asset(
    theme_id: &str,
    assets: &std::collections::HashMap<String, RegisteredThemeAsset>,
    rel: &str,
    allowed_exts: &[&str],
    field: &str,
) -> Option<ThemeAsset> {
    if !validate_theme_asset_rel_path(rel) {
        tracing::warn!(
            theme = %theme_id,
            field,
            asset = %rel,
            "skipping theme asset: invalid path or disallowed extension"
        );
        return None;
    }
    let ext = std::path::Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !allowed_exts.iter().any(|allowed| *allowed == ext) {
        tracing::warn!(
            theme = %theme_id,
            field,
            asset = %rel,
            "skipping theme asset: extension not allowed for this field"
        );
        return None;
    }
    let Some(registered) = assets.get(rel) else {
        tracing::warn!(
            theme = %theme_id,
            field,
            asset = %rel,
            "skipping theme asset: missing, exceeds size limit, or outside theme root"
        );
        return None;
    };
    let url = format!("/theme-assets/{theme_id}/{rel}?v={}", registered.hash);
    Some(ThemeAsset {
        rel_path: rel.to_string(),
        hash: registered.hash.clone(),
        url,
    })
}

fn sanitize_manifest_label(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_string();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed)
}

fn scan_theme_dir(
    dir: &std::path::Path,
    candidates: &mut std::collections::HashMap<String, Vec<ThemeCandidate>>,
    order: &mut Vec<String>,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "skipping themes directory: read failed");
            return;
        }
    };

    let mut flat_files: Vec<(String, PathBuf)> = Vec::new();
    let mut plugin_dirs: Vec<(String, PathBuf, PathBuf)> = Vec::new();

    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_file() {
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if !stem.is_empty() {
                        flat_files.push((stem.to_string(), path));
                    }
                }
            }
        } else if path.is_dir() {
            let manifest = path.join("theme.toml");
            if manifest.is_file() {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if !name.is_empty() {
                        plugin_dirs.push((name.to_string(), path, manifest));
                    }
                }
            }
        }
    }

    flat_files.sort_by(|a, b| a.0.cmp(&b.0));
    plugin_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    // Flat `<id>.toml` files load first so `<id>/theme.toml` in the same dir wins.
    for (id, path) in flat_files {
        if !is_valid_theme_name(&id) {
            tracing::warn!(
                theme = %id,
                "skipping theme: name must be 1-64 chars of [a-zA-Z0-9_-]"
            );
            continue;
        }
        let data = match std::fs::read_to_string(&path) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(theme = %id, error = %e, "skipping theme: read failed");
                continue;
            }
        };
        let colors: ThemeColors = match toml::from_str(&data) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(theme = %id, error = %e, "skipping theme: parse failed");
                continue;
            }
        };
        if !candidates.contains_key(&id) {
            order.push(id.clone());
        }
        candidates
            .entry(id.clone())
            .or_default()
            .push(ThemeCandidate::Flat {
                id,
                colors: Box::new(colors),
            });
    }

    for (id, root, manifest_path) in plugin_dirs {
        if !is_valid_theme_name(&id) {
            tracing::warn!(
                theme = %id,
                "skipping theme plugin: name must be 1-64 chars of [a-zA-Z0-9_-]"
            );
            continue;
        }
        let canonical_root = match std::fs::canonicalize(&root) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(theme = %id, error = %e, "skipping theme plugin: canonicalize failed");
                continue;
            }
        };
        let data = match std::fs::read_to_string(&manifest_path) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(theme = %id, error = %e, "skipping theme plugin: read failed");
                continue;
            }
        };
        let manifest: RawThemeManifest = match toml::from_str(&data) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(theme = %id, error = %e, "skipping theme plugin: parse failed");
                continue;
            }
        };
        let flat_colors = if manifest.colors.is_none() && manifest.extends.is_none() {
            toml::from_str::<ThemeColors>(&data).ok()
        } else {
            None
        };
        let mut tokens = manifest.tokens.unwrap_or_default();
        tokens.sanitize(&id);
        let assets = scan_theme_assets(&id, &canonical_root);
        let stylesheet = manifest
            .stylesheet
            .as_deref()
            .and_then(|rel| load_manifest_asset(&id, &assets, rel, &["css"], "stylesheet"));
        let logo = manifest.logo.as_deref().and_then(|rel| {
            load_manifest_asset(&id, &assets, rel, &["svg", "png", "webp"], "logo")
        });
        let favicon = manifest.favicon.as_deref().and_then(|rel| {
            load_manifest_asset(&id, &assets, rel, &["ico", "svg", "png", "webp"], "favicon")
        });
        if !candidates.contains_key(&id) {
            order.push(id.clone());
        }
        candidates
            .entry(id.clone())
            .or_default()
            .push(ThemeCandidate::Directory(Box::new(
                DirectoryThemeCandidate {
                    id,
                    name: sanitize_manifest_label(manifest.name),
                    description: sanitize_manifest_label(manifest.description),
                    color_scheme: manifest.color_scheme,
                    extends: manifest.extends,
                    hide_title: manifest.hide_title,
                    flat_colors,
                    partial_colors: manifest.colors,
                    tokens,
                    stylesheet,
                    logo,
                    favicon,
                    assets,
                },
            )));
    }
}

fn resolve_candidate(
    id: &str,
    candidates: &std::collections::HashMap<String, Vec<ThemeCandidate>>,
    builtins: &std::collections::HashMap<String, ThemeColors>,
    resolved: &mut std::collections::HashMap<String, ThemeDefinition>,
    visiting: &mut std::collections::HashSet<String>,
) -> Option<ThemeDefinition> {
    if let Some(done) = resolved.get(id) {
        return Some(done.clone());
    }
    let depth = candidates.get(id)?.len();
    let def = resolve_stack(id, depth, candidates, builtins, resolved, visiting)?;
    resolved.insert(def.id.clone(), def.clone());
    Some(def)
}

/// Resolve `id` from the lowest `depth` candidates of its stack. A theme
/// that extends its own id (`dark/theme.toml` with `extends = "dark"`) builds
/// on the next candidate down, such as the built-in it replaces. `visiting`
/// holds `id#depth` so that is not taken for a cycle.
fn resolve_stack(
    id: &str,
    depth: usize,
    candidates: &std::collections::HashMap<String, Vec<ThemeCandidate>>,
    builtins: &std::collections::HashMap<String, ThemeColors>,
    resolved: &mut std::collections::HashMap<String, ThemeDefinition>,
    visiting: &mut std::collections::HashSet<String>,
) -> Option<ThemeDefinition> {
    let stack = candidates.get(id)?;
    let full = |name: &str| format!("{name}#{}", candidates.get(name).map_or(0, Vec::len));

    // Try highest-precedence candidate first; fall back down the stack on resolution failure.
    for (index, candidate) in stack[..depth.min(stack.len())].iter().enumerate().rev() {
        let def = match candidate {
            ThemeCandidate::Flat { id, colors } => {
                ThemeDefinition::from_builtin(id, (**colors).clone())
            }
            ThemeCandidate::Directory(dir) => {
                let DirectoryThemeCandidate {
                    id,
                    name,
                    description,
                    color_scheme,
                    extends,
                    hide_title,
                    flat_colors,
                    partial_colors,
                    tokens,
                    stylesheet,
                    logo,
                    favicon,
                    assets,
                } = dir.as_ref();
                let key = format!("{id}#{}", index + 1);
                if !visiting.insert(key.clone()) {
                    tracing::warn!(theme = %id, "skipping theme plugin: cyclic extends");
                    continue;
                }
                let base = if let Some(ref base_id) = extends {
                    if !is_valid_theme_name(base_id) {
                        tracing::warn!(theme = %id, extends = %base_id, "skipping theme plugin: invalid extends name");
                        visiting.remove(&key);
                        continue;
                    }
                    let own = base_id == id;
                    if !own && visiting.contains(&full(base_id)) {
                        tracing::warn!(theme = %id, extends = %base_id, "skipping theme plugin: cyclic extends");
                        visiting.remove(&key);
                        continue;
                    }
                    let found = if own {
                        resolve_stack(id, index, candidates, builtins, resolved, visiting)
                    } else {
                        resolve_candidate(base_id, candidates, builtins, resolved, visiting)
                    };
                    match found {
                        Some(b) => Some(b),
                        None => {
                            tracing::warn!(theme = %id, extends = %base_id, "skipping theme plugin: unknown or invalid base theme");
                            visiting.remove(&key);
                            continue;
                        }
                    }
                } else {
                    None
                };
                visiting.remove(&key);

                let base_colors = if let Some(ref b) = base {
                    b.colors.clone()
                } else if let Some(ref flat) = flat_colors {
                    flat.clone()
                } else {
                    builtins
                        .get("aurora")
                        .cloned()
                        .unwrap_or_else(|| builtin_presets()[0].1.clone())
                };
                let colors = match partial_colors {
                    Some(ref overrides) => overrides.apply_to(&base_colors),
                    None => base_colors,
                };
                let merged_tokens = match base {
                    Some(ref b) => tokens.merge_over(&b.tokens),
                    None => tokens.clone(),
                };
                ThemeDefinition {
                    id: id.clone(),
                    colors,
                    name: name.clone(),
                    description: description.clone(),
                    color_scheme: color_scheme
                        .or_else(|| base.as_ref().and_then(|b| b.color_scheme)),
                    hide_title: hide_title
                        .unwrap_or_else(|| base.as_ref().is_some_and(|b| b.hide_title)),
                    tokens: merged_tokens,
                    stylesheet: stylesheet
                        .clone()
                        .or_else(|| base.as_ref().and_then(|b| b.stylesheet.clone())),
                    logo: logo
                        .clone()
                        .or_else(|| base.as_ref().and_then(|b| b.logo.clone())),
                    favicon: favicon
                        .clone()
                        .or_else(|| base.as_ref().and_then(|b| b.favicon.clone())),
                    assets: assets.clone(),
                }
            }
        };
        return Some(def);
    }

    None
}

/// Strict allowlist for theme ids (alphanumeric + `_` + `-`, 1-64 chars).
pub fn is_valid_theme_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Load built-ins, legacy flat `<id>.toml` themes, and `<id>/theme.toml` plugins.
///
/// Precedence (lowest to highest):
/// 1. Built-in presets
/// 2. `<static_path>/themes/*.toml`
/// 3. `<static_path>/themes/<id>/theme.toml`
/// 4. `<themes_dir>/*.toml`
/// 5. `<themes_dir>/<id>/theme.toml`
pub fn load_theme_definitions(
    static_path: &std::path::Path,
    themes_dir: Option<&std::path::Path>,
) -> Vec<ThemeDefinition> {
    let mut order: Vec<String> = Vec::new();
    let mut builtins = std::collections::HashMap::new();
    let mut candidates: std::collections::HashMap<String, Vec<ThemeCandidate>> =
        std::collections::HashMap::new();

    for (name, colors) in builtin_presets() {
        let id = name.to_string();
        order.push(id.clone());
        builtins.insert(id.clone(), colors.clone());
        candidates
            .entry(id.clone())
            .or_default()
            .push(ThemeCandidate::Flat {
                id,
                colors: Box::new(colors),
            });
    }

    scan_theme_dir(&static_path.join("themes"), &mut candidates, &mut order);

    if let Some(ext_dir) = themes_dir {
        if !ext_dir.exists() {
            tracing::warn!(
                path = %ext_dir.display(),
                "configured [theme].themes_dir does not exist"
            );
        } else {
            scan_theme_dir(ext_dir, &mut candidates, &mut order);
        }
    }

    let mut resolved = std::collections::HashMap::new();
    let mut visiting = std::collections::HashSet::new();
    let mut output = Vec::with_capacity(order.len());

    for id in order {
        if let Some(def) =
            resolve_candidate(&id, &candidates, &builtins, &mut resolved, &mut visiting)
        {
            output.push(def);
        }
    }

    output
}

// Internationalization ([i18n])

fn default_detect_browser() -> bool {
    true
}

/// Optional `[i18n]` section in `config.toml`.
#[derive(Debug, Deserialize, Clone)]
pub struct I18nConfig {
    /// Default locale code for visitors without a browser preference (default: `"en"`).
    #[serde(default)]
    pub default_locale: Option<String>,
    /// Optional external directory containing `<lang>.json` or `<lang>/locale.json` packs.
    #[serde(default)]
    pub locales_dir: Option<PathBuf>,
    /// Honor the browser's `Accept-Language` / `navigator.languages` when no explicit choice is saved.
    #[serde(default = "default_detect_browser")]
    pub detect_browser: bool,
}

impl Default for I18nConfig {
    fn default() -> Self {
        Self {
            default_locale: None,
            locales_dir: None,
            detect_browser: true,
        }
    }
}

fn default_listen_addr() -> String {
    "127.0.0.1:8089".into()
}

fn default_guacd_addr() -> String {
    "127.0.0.1:4822".into()
}

fn default_recording_path() -> PathBuf {
    PathBuf::from("./recordings")
}

fn default_static_path() -> PathBuf {
    PathBuf::from("./static")
}

fn default_db_path() -> PathBuf {
    PathBuf::from("./rustguac.db")
}

fn default_session_timeout_secs() -> u64 {
    60
}

fn default_http_header_timeout_secs() -> u64 {
    30
}

fn default_http_body_timeout_secs() -> u64 {
    60
}

fn default_session_max_duration_secs() -> u64 {
    8 * 3600 // 8 hours
}

fn default_max_sessions() -> usize {
    500
}

fn default_max_sessions_per_user() -> usize {
    50
}

fn default_session_cleanup_delay_secs() -> u64 {
    300 // 5 minutes
}

fn default_auth_session_ttl_secs() -> u64 {
    86400 // 24 hours
}

fn default_session_history_retention_days() -> u32 {
    90
}

fn default_xvnc_path() -> String {
    "Xvnc".into()
}

fn default_chromium_path() -> String {
    "chromium".into()
}

fn default_display_range_start() -> u32 {
    100
}

fn default_display_range_end() -> u32 {
    199
}

fn default_cdp_port_range_start() -> u16 {
    9200
}

fn default_cdp_port_range_end() -> u16 {
    9299
}

fn default_login_script_timeout_secs() -> u64 {
    120
}

fn default_login_scripts_dir() -> String {
    "/opt/rustguac/scripts".into()
}

fn default_pre_connect_scripts_dir() -> String {
    "/opt/rustguac/pre-connect".into()
}

fn default_pre_connect_timeout_secs() -> u64 {
    120
}

fn default_site_title() -> String {
    "rustguac".into()
}

fn default_localhost_networks() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1/128".into()]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            guacd_addr: default_guacd_addr(),
            recording_path: default_recording_path(),
            static_path: default_static_path(),
            db_path: default_db_path(),
            session_pending_timeout_secs: default_session_timeout_secs(),
            http_header_timeout_secs: default_http_header_timeout_secs(),
            http_body_timeout_secs: default_http_body_timeout_secs(),
            session_max_duration_secs: default_session_max_duration_secs(),
            auth_session_ttl_secs: default_auth_session_ttl_secs(),
            xvnc_path: default_xvnc_path(),
            chromium_path: default_chromium_path(),
            display_range_start: default_display_range_start(),
            display_range_end: default_display_range_end(),
            cdp_port_range_start: default_cdp_port_range_start(),
            cdp_port_range_end: default_cdp_port_range_end(),
            login_script_timeout_secs: default_login_script_timeout_secs(),
            login_scripts_dir: default_login_scripts_dir(),
            pre_connect_scripts_dir: default_pre_connect_scripts_dir(),
            pre_connect_timeout_secs: default_pre_connect_timeout_secs(),
            site_title: default_site_title(),
            ssh_allowed_networks: default_localhost_networks(),
            rdp_allowed_networks: default_localhost_networks(),
            vnc_allowed_networks: default_localhost_networks(),
            web_allowed_networks: default_localhost_networks(),
            session_history_retention_days: default_session_history_retention_days(),
            max_sessions: default_max_sessions(),
            max_sessions_per_user: default_max_sessions_per_user(),
            session_cleanup_delay_secs: default_session_cleanup_delay_secs(),
            rate_limit: false,
            trusted_proxies: Vec::new(),
            user_credentials_default_scope: default_user_credentials_scope(),
            tls: None,
            oidc: None,
            vault: None,
            vault_shared: None,
            vault_local: None,
            drive: None,
            theme: None,
            i18n: None,
            recording: None,
            vdi: None,
            rdp: None,
            proxmox: ProxmoxConfig::default(),
            web: WebConfig::default(),
        }
    }
}

/// Read and parse a TOML config file, returning a rich error message on failure.
/// The toml crate's Display impl already includes a line:column snippet with a
/// caret pointing at the broken token; we prepend the file path so the message
/// is unambiguous when multiple paths are searched.
fn load_from_file(path: &str) -> Result<Config, String> {
    let contents = std::fs::read_to_string(path).map_err(|e| format!("  {}: {}", path, e))?;
    let mut config = toml::from_str::<Config>(&contents).map_err(|e| format!("{}", e))?;
    config.web.section_present = web_section_present(&contents);
    Ok(config)
}

/// Does this TOML have a `[web]` table (or any `[web.*]` sub-table)?
pub(crate) fn web_section_present(contents: &str) -> bool {
    toml::from_str::<toml::Table>(contents)
        .map(|t| t.contains_key("web"))
        .unwrap_or(false)
}

impl Config {
    pub fn load(path: Option<&str>) -> Self {
        // Note: tracing is initialised later (in run_server), so config-load
        // diagnostics go to stderr directly. Misconfigurations are fatal when
        // the operator pointed us at a specific file — silently falling back
        // to defaults would leave them debugging a "working" server that ignored
        // everything they configured.
        let (path, required) = if let Some(p) = path {
            (Some(p.to_string()), true)
        } else if std::path::Path::new("/opt/rustguac/config.toml").exists() {
            (Some("/opt/rustguac/config.toml".to_string()), true)
        } else {
            (None, false)
        };

        let mut config = match path.as_deref() {
            Some(p) => match load_from_file(p) {
                Ok(c) => {
                    eprintln!("[config] Loaded config from {}", p);
                    c
                }
                Err(msg) => {
                    eprintln!("[config] ERROR: failed to load {}:\n{}", p, msg);
                    if required {
                        std::process::exit(1);
                    }
                    Self::default()
                }
            },
            None => {
                eprintln!("[config] No config file found; using built-in defaults");
                Self::default()
            }
        };

        // OIDC client_secret resolution. The env var wins over whatever
        // is in the config file, and is the documented way to keep the
        // secret out of TOML on disk. Only the override happens here:
        // whether a secret is *required* depends on the subcommand, so
        // the presence check lives in `validate_oidc_secret` and is run
        // by `serve` alone. Admin CLI subcommands (add-admin, map-group,
        // ...) only touch the SQLite database and must work from an
        // interactive shell where the systemd EnvironmentFile has not
        // been sourced.
        if let Some(ref mut oidc) = config.oidc {
            if let Ok(secret) = std::env::var("OIDC_CLIENT_SECRET") {
                if !secret.is_empty() {
                    oidc.client_secret = Some(secret);
                }
            }
        }

        config
    }

    pub fn validate_oidc_role(&self, database: &crate::db::Db) -> Result<(), String> {
        if let Some(ref oidc) = self.oidc {
            if !crate::roles::role_exists(database, &oidc.default_role)
                .map_err(|error| error.to_string())?
            {
                return Err(
                    "[oidc].default_role must name an existing built-in or custom role".into(),
                );
            }
        }
        Ok(())
    }

    /// Check that `[oidc]`, when present, has a usable client secret from
    /// either config.toml or `OIDC_CLIENT_SECRET` (already merged by
    /// `Config::load`). Returns the operator-facing error text on failure.
    /// Only the server needs this; see the note in `Config::load`. Bug #121
    /// was that the field was non-Optional in serde, so omitting it from
    /// config.toml failed parsing before the env var could fill it in.
    pub fn validate_oidc_secret(&self) -> Result<(), String> {
        let Some(ref oidc) = self.oidc else {
            return Ok(());
        };
        let has_secret = oidc
            .client_secret
            .as_ref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if has_secret {
            Ok(())
        } else {
            Err("[oidc] is configured but no client_secret was provided.\n\
                 [config]        Set `client_secret = \"...\"` in config.toml, or export\n\
                 [config]        OIDC_CLIENT_SECRET in the rustguac environment\n\
                 [config]        (e.g. /opt/rustguac/env)."
                .to_string())
        }
    }

    /// Effective recording path: `[recording].path` overrides top-level `recording_path`.
    pub fn effective_recording_path(&self) -> &std::path::Path {
        if let Some(ref rec) = self.recording {
            &rec.path
        } else {
            &self.recording_path
        }
    }

    /// SSH typescript recording settings (#159), if `[recording]
    /// typescript_path` is configured. Returns `(path, name, create)`
    /// ready to hand to guacd; `None` means no typescript.
    pub fn ssh_typescript(&self) -> Option<(String, Option<String>, bool)> {
        let rec = self.recording.as_ref()?;
        let path = rec.typescript_path.as_ref()?;
        Some((
            path.to_string_lossy().into_owned(),
            rec.typescript_name.clone(),
            rec.create_typescript_path,
        ))
    }

    /// Whether recording is globally enabled. Defaults to true.
    pub fn recording_enabled(&self) -> bool {
        self.recording.as_ref().is_none_or(|r| r.enabled)
    }

    /// Get recording config (or synthesized default that respects legacy `recording_path`).
    pub fn recording_config(&self) -> RecordingConfig {
        match self.recording.clone() {
            Some(r) => r,
            None => RecordingConfig {
                path: self.recording_path.clone(),
                ..RecordingConfig::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_presets_exist() {
        let presets = builtin_presets();
        assert!(presets.len() >= 6, "expected at least 6 presets");
        let names: Vec<&str> = presets.iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"dark"));
        assert!(names.contains(&"light"));
        assert!(names.contains(&"high-contrast"));
        assert!(names.contains(&"terminal"));
        assert!(names.contains(&"nord"));
        assert!(names.contains(&"corporate"));
    }

    #[test]
    fn web_images_are_refreshed_daily_by_default() {
        assert_eq!(WebConfig::default().image_refresh_hours, 24);
        let cfg: WebConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.image_refresh_hours, 24);
        let cfg: WebConfig = toml::from_str("image_refresh_hours = 0").unwrap();
        assert_eq!(cfg.image_refresh_hours, 0);
    }

    #[test]
    fn printer_redirection_is_disabled_by_default() {
        assert!(!RdpConfig::default().allow_printing);
        assert_eq!(
            RdpConfig::default().printing_method,
            RdpPrintingMethod::Download
        );
    }

    #[test]
    fn test_builtin_presets_no_empty_colors() {
        for (name, colors) in builtin_presets() {
            assert!(!colors.primary.is_empty(), "{} has empty primary", name);
            assert!(!colors.bg.is_empty(), "{} has empty bg", name);
            assert!(!colors.text.is_empty(), "{} has empty text", name);
        }
    }

    #[test]
    fn test_theme_resolve_default_preset() {
        let cfg: ThemeConfig = toml::from_str("").unwrap();
        let (name, colors) = cfg.resolve();
        assert_eq!(name, "aurora");
        assert!(!colors.primary.is_empty());
    }

    #[test]
    fn test_theme_resolve_from_default_struct_is_aurora() {
        // When config.toml has no [theme] section at all, main.rs resolves
        // via ThemeConfig::default(). This must produce aurora, not dark or
        // whatever happens to be first in builtin_presets().
        let (name, colors) = ThemeConfig::default().resolve();
        assert_eq!(name, "aurora");
        let aurora = builtin_presets()
            .into_iter()
            .find(|(n, _)| *n == "aurora")
            .map(|(_, c)| c)
            .expect("aurora preset should exist");
        assert_eq!(colors.primary, aurora.primary);
        assert_eq!(colors.bg, aurora.bg);
    }

    #[test]
    fn test_theme_resolve_named_preset() {
        let cfg: ThemeConfig = toml::from_str(r#"preset = "light""#).unwrap();
        let (name, _) = cfg.resolve();
        assert_eq!(name, "light");
    }

    #[test]
    fn test_theme_resolve_override() {
        let cfg: ThemeConfig =
            toml::from_str("preset = \"dark\"\nprimary_color = \"#ff0000\"").unwrap();
        let (_, colors) = cfg.resolve();
        assert_eq!(colors.primary, "#ff0000");
    }

    #[test]
    fn test_theme_resolve_unknown_preset_falls_back() {
        let cfg: ThemeConfig = toml::from_str(r#"preset = "nonexistent""#).unwrap();
        let (name, colors) = cfg.resolve();
        assert_eq!(name, "nonexistent");
        // Falls back to first preset (dark)
        let dark = &builtin_presets()[0].1;
        assert_eq!(colors.primary, dark.primary);
    }

    #[test]
    fn test_config_defaults() {
        assert_eq!(default_listen_addr(), "127.0.0.1:8089");
        assert_eq!(default_guacd_addr(), "127.0.0.1:4822");
        assert_eq!(default_display_range_start(), 100);
        assert_eq!(default_display_range_end(), 199);
        assert_eq!(default_cdp_port_range_start(), 9200);
        assert_eq!(default_cdp_port_range_end(), 9299);
    }

    #[test]
    fn test_vault_config_deserialize_minimal() {
        let toml_str = r#"
            addr = "https://vault:8200"
            role_id = "test"
        "#;
        let config: VaultConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.addr, "https://vault:8200");
        assert_eq!(config.mount, "secret");
        assert_eq!(config.base_path, "rustguac");
        assert!(!config.tls_skip_verify);
        assert!(config.ca_cert.is_none());
    }

    #[test]
    fn workload_jwt_config_needs_no_approle_id() {
        let config: VaultConfig = toml::from_str(
            r#"
            addr = "https://secrets.example.com"
            [jwt_auth]
            mount = "workload-jwt"
            role = "rustguac"
            path = "/var/run/secrets/vault/token"
        "#,
        )
        .unwrap();
        assert!(config.role_id.is_empty());
        assert!(config.jwt_auth.is_some());
    }

    #[test]
    fn test_single_vault_is_sufficient() {
        // Quick-start invariant: a lone [vault] block is all anyone needs; the
        // optional multi-Vault backends default to absent, so a single local
        // Vault "just works" with no extra config or env vars.
        let toml_str = r#"
            [vault]
            addr = "https://127.0.0.1:8200"
            role_id = "quickstart"
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.vault.is_some());
        assert!(
            config.vault_shared.is_none(),
            "[vault_shared] must be optional"
        );
        assert!(
            config.vault_local.is_none(),
            "[vault_local] must be optional"
        );
    }

    #[test]
    fn oidc_config_parses_without_client_secret() {
        // Regression for #121: omitting client_secret from config.toml used
        // to fail TOML parsing before OIDC_CLIENT_SECRET could fill it in.
        // Now it's optional at parse time and validated at startup.
        let toml_str = r#"
            issuer_url = "https://idp.example.com/"
            client_id = "rustguac"
            redirect_uri = "https://console.example.com/oidc/callback"
        "#;
        let config: OidcConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.client_id, "rustguac");
        assert!(config.client_secret.is_none());
    }

    #[test]
    fn oidc_config_parses_with_client_secret() {
        let toml_str = r#"
            issuer_url = "https://idp.example.com/"
            client_id = "rustguac"
            client_secret = "from-config"
            redirect_uri = "https://console.example.com/oidc/callback"
        "#;
        let config: OidcConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.client_secret.as_deref(), Some("from-config"));
    }

    #[test]
    fn validate_oidc_secret_passes_without_oidc_section() {
        let config = Config::default();
        assert!(config.oidc.is_none());
        assert!(config.validate_oidc_secret().is_ok());
    }

    #[test]
    fn validate_oidc_secret_rejects_missing_secret() {
        // The [oidc] block parses fine without a secret (see #121); the
        // presence check is a separate, serve-only step so that admin CLI
        // subcommands run from a shell that hasn't sourced /opt/rustguac/env.
        let oidc: OidcConfig = toml::from_str(
            r#"
            issuer_url = "https://idp.example.com/"
            client_id = "rustguac"
            redirect_uri = "https://console.example.com/oidc/callback"
        "#,
        )
        .unwrap();
        let config = Config {
            oidc: Some(oidc),
            ..Config::default()
        };
        let err = config.validate_oidc_secret().unwrap_err();
        assert!(err.contains("no client_secret was provided"), "{err}");
        assert!(err.contains("OIDC_CLIENT_SECRET"), "{err}");
    }

    #[test]
    fn validate_oidc_secret_rejects_empty_secret() {
        let oidc: OidcConfig = toml::from_str(
            r#"
            issuer_url = "https://idp.example.com/"
            client_id = "rustguac"
            client_secret = ""
            redirect_uri = "https://console.example.com/oidc/callback"
        "#,
        )
        .unwrap();
        let config = Config {
            oidc: Some(oidc),
            ..Config::default()
        };
        assert!(config.validate_oidc_secret().is_err());
    }

    #[test]
    fn validate_oidc_secret_accepts_config_secret() {
        let oidc: OidcConfig = toml::from_str(
            r#"
            issuer_url = "https://idp.example.com/"
            client_id = "rustguac"
            client_secret = "from-config"
            redirect_uri = "https://console.example.com/oidc/callback"
        "#,
        )
        .unwrap();
        let config = Config {
            oidc: Some(oidc),
            ..Config::default()
        };
        assert!(config.validate_oidc_secret().is_ok());
    }

    #[test]
    fn oidc_config_debug_redacts_client_secret() {
        let config = OidcConfig {
            issuer_url: "https://idp.example.com/".into(),
            client_id: "rustguac".into(),
            client_secret: Some("sensitive-value".into()),
            redirect_uri: "https://console.example.com/oidc/callback".into(),
            default_role: default_oidc_default_role(),
            sync_role_on_login: false,
            auto_create_users: true,
            allow_unverified_email: false,
            groups_claim: default_groups_claim(),
            extra_scopes: vec![],
            tls_skip_verify: false,
            auto_login: false,
            ca_cert: None,
        };
        let dbg = format!("{:?}", config);
        assert!(!dbg.contains("sensitive-value"), "got: {}", dbg);
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn config_file_rejects_unknown_oidc_default_role() {
        let path =
            std::env::temp_dir().join(format!("rustguac-role-{}.toml", uuid::Uuid::new_v4()));
        let db = crate::db::init_db(std::path::Path::new(":memory:")).unwrap();
        crate::roles::create_custom_role(&db, "auditor", "Auditor", "", Default::default())
            .unwrap();
        for sync in [false, true] {
            for role in [
                "admin",
                "poweruser",
                "operator",
                "viewer",
                "auditor",
                "operatr",
                "",
            ] {
                std::fs::write(
                    &path,
                    format!(
                        r#"
                [oidc]
                issuer_url = "https://idp.example.com"
                client_id = "console"
                redirect_uri = "https://console.example.com/auth/callback"
                default_role = "{role}"
                sync_role_on_login = {sync}
            "#
                    ),
                )
                .unwrap();
                let result = super::load_from_file(path.to_str().unwrap())
                    .unwrap()
                    .validate_oidc_role(&db);
                assert_eq!(
                    result.is_ok(),
                    ["admin", "poweruser", "operator", "viewer", "auditor"].contains(&role)
                );
                if let Err(error) = result {
                    assert!(error.contains("default_role"));
                }
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn oidc_role_sync_is_opt_in() {
        let minimal = r#"
            issuer_url = "https://idp.example.com"
            client_id = "console"
            redirect_uri = "https://console.example.com/auth/callback"
        "#;
        let config: OidcConfig = toml::from_str(minimal).unwrap();
        assert!(!config.sync_role_on_login);
        let config: OidcConfig =
            toml::from_str(&format!("{minimal}\nsync_role_on_login = true")).unwrap();
        assert!(config.sync_role_on_login);
    }

    // ── Theme TOML loader (v1.7.1) ──

    /// Helper: write the minimal set of fields required for ThemeColors to
    /// deserialise. Returns a TOML string that can be written to a file.
    fn theme_toml(primary: &str) -> String {
        let mut s = String::new();
        for f in [
            "primary",
            "primary_hover",
            "accent",
            "accent_hover",
            "bg",
            "surface",
            "input",
            "text",
            "text_muted",
            "border",
            "text_dim",
            "text_on_primary",
            "btn_disabled",
            "status_pending",
            "status_active",
            "status_completed",
            "status_error",
            "status_expired",
            "type_ssh_bg",
            "type_ssh_fg",
            "type_rdp_bg",
            "type_rdp_fg",
            "type_vnc_bg",
            "type_vnc_fg",
            "type_web_bg",
            "type_web_fg",
            "type_vdi_bg",
            "type_vdi_fg",
            "hop_bg",
            "hop_fg",
        ] {
            // primary gets a caller-controlled value so tests can verify
            // which theme the resolver picked; everything else is filler.
            let v = if f == "primary" { primary } else { "#000000" };
            s.push_str(&format!("{f} = \"{v}\"\n"));
        }
        s
    }

    #[test]
    fn load_themes_returns_builtins_when_no_themes_dir() {
        // Backward-compat: a static_path with no themes/ subdir loads
        // exactly the Rust-baked built-ins (8 of them, in their defined
        // order). Existing deployments upgrading to 1.7.1 see no change.
        let tmp = std::env::temp_dir().join(format!("rustguac-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let themes = load_theme_definitions(&tmp, None);
        assert_eq!(themes.len(), builtin_presets().len());
        let names: Vec<&str> = themes.iter().map(|d| d.id.as_str()).collect();
        let builtin_names: Vec<&str> = builtin_presets().iter().map(|(n, _)| *n).collect();
        assert_eq!(names, builtin_names);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_themes_adds_new_disk_theme() {
        // A new .toml in the themes dir is appended after the built-ins.
        let tmp = std::env::temp_dir().join(format!("rustguac-test-{}-add", std::process::id()));
        let themes_dir = tmp.join("themes");
        std::fs::create_dir_all(&themes_dir).unwrap();
        std::fs::write(themes_dir.join("custom-brand.toml"), theme_toml("#ff00ff")).unwrap();
        let themes = load_theme_definitions(&tmp, None);
        let custom = themes.iter().find(|d| d.id == "custom-brand").unwrap();
        assert_eq!(custom.colors.primary, "#ff00ff");
        // All built-ins still present and unchanged.
        assert_eq!(themes.len(), builtin_presets().len() + 1);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_themes_disk_overrides_builtin_with_same_name() {
        // A .toml named after a built-in (e.g. aurora.toml) replaces the
        // built-in. Operators re-brand by editing the file, not the Rust code.
        let tmp = std::env::temp_dir().join(format!("rustguac-test-{}-ovr", std::process::id()));
        let themes_dir = tmp.join("themes");
        std::fs::create_dir_all(&themes_dir).unwrap();
        std::fs::write(themes_dir.join("aurora.toml"), theme_toml("#abcdef")).unwrap();
        let themes = load_theme_definitions(&tmp, None);
        let aurora = themes.iter().find(|d| d.id == "aurora").unwrap();
        assert_eq!(aurora.colors.primary, "#abcdef");
        // Count is unchanged (override, not addition).
        assert_eq!(themes.len(), builtin_presets().len());
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_themes_skips_invalid_filename() {
        // Security: theme names must match [a-zA-Z0-9_-]{1,64}. Anything else
        // is skipped with a log warning, not loaded. Protects the frontend
        // picker, log lines, and config-file matching from injection or
        // homoglyph confusion via crafted filenames.
        let tmp = std::env::temp_dir().join(format!("rustguac-test-{}-bad", std::process::id()));
        let themes_dir = tmp.join("themes");
        std::fs::create_dir_all(&themes_dir).unwrap();
        // Whitespace, HTML, traversal-ish, and overlong all rejected.
        for bad in [
            "with space.toml",
            "<script>.toml",
            "..hidden.toml",
            &format!("{}.toml", "x".repeat(65)),
        ] {
            std::fs::write(themes_dir.join(bad), theme_toml("#111111")).unwrap();
        }
        // One valid sentinel to confirm the loader is otherwise working.
        std::fs::write(themes_dir.join("ok-theme.toml"), theme_toml("#222222")).unwrap();
        let themes = load_theme_definitions(&tmp, None);
        assert!(themes.iter().any(|d| d.id == "ok-theme"));
        for bad_name in ["with space", "<script>", "..hidden", &"x".repeat(65)] {
            assert!(
                !themes.iter().any(|d| d.id == bad_name),
                "invalid name should be rejected: {bad_name}"
            );
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_themes_skips_malformed_toml() {
        // A garbage .toml in the themes dir is skipped with a warning, not
        // fatal. The rest of the directory continues to load.
        let tmp =
            std::env::temp_dir().join(format!("rustguac-test-{}-bad-toml", std::process::id()));
        let themes_dir = tmp.join("themes");
        std::fs::create_dir_all(&themes_dir).unwrap();
        std::fs::write(themes_dir.join("bad.toml"), "this is = not\nvalid toml [[[").unwrap();
        std::fs::write(themes_dir.join("good.toml"), theme_toml("#333333")).unwrap();
        let themes = load_theme_definitions(&tmp, None);
        assert!(themes.iter().any(|d| d.id == "good"));
        assert!(!themes.iter().any(|d| d.id == "bad"));
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn resolve_with_existing_preset_keeps_backward_compat() {
        // The classic case: user has [theme] preset = "aurora", overrides
        // nothing. After the refactor, resolve_with against the merged
        // builtins-only set must produce the same colors that the old
        // resolve() did.
        let cfg = ThemeConfig {
            preset: Some("aurora".into()),
            ..Default::default()
        };
        let builtins: Vec<(String, ThemeColors)> = builtin_presets()
            .into_iter()
            .map(|(n, c)| (n.to_string(), c))
            .collect();
        let (name, colors) = cfg.resolve_with(&builtins);
        let (legacy_name, legacy_colors) = cfg.resolve();
        assert_eq!(name, legacy_name);
        assert_eq!(name, "aurora");
        assert_eq!(colors.primary, legacy_colors.primary);
    }

    #[test]
    fn resolve_with_field_override_still_applies() {
        // Per-field overrides remain functional under resolve_with.
        let cfg = ThemeConfig {
            preset: Some("dark".into()),
            primary_color: Some("#ff0000".into()),
            ..Default::default()
        };
        let builtins: Vec<(String, ThemeColors)> = builtin_presets()
            .into_iter()
            .map(|(n, c)| (n.to_string(), c))
            .collect();
        let (_, colors) = cfg.resolve_with(&builtins);
        assert_eq!(colors.primary, "#ff0000");
    }

    #[test]
    fn existing_user_config_with_theme_section_keeps_working_after_upgrade() {
        // Backward-compat: a config.toml that already has a [theme] section
        // from a 1.7.0-or-earlier install must produce the exact same
        // resolved colors after the v1.7.1 refactor. This test loads three
        // realistic shapes of existing [theme] configs as if from
        // config.toml, then runs each through resolve() and resolve_with()
        // against the merged themes list and asserts they match.
        //
        // resolve() is now a thin wrapper over resolve_with(builtins), so
        // this also verifies the wrapper preserves the legacy contract.
        let cases = [
            // Common: preset only.
            r##"preset = "dark""##,
            // Power user: preset + per-field overrides.
            r##"
                preset = "light"
                primary_color = "#003366"
                accent_color = "#FF6600"
            "##,
            // Overrides without a preset (the implicit-aurora case).
            r##"
                primary_color = "#abcdef"
                bg_color = "#102030"
            "##,
            // Empty section — same as no [theme] block: defaults to aurora.
            "",
            // Typo'd preset name: falls back to the first built-in (dark).
            r##"preset = "this-does-not-exist""##,
        ];
        let merged: Vec<(String, ThemeColors)> = builtin_presets()
            .into_iter()
            .map(|(n, c)| (n.to_string(), c))
            .collect();
        for src in cases {
            let cfg: ThemeConfig = toml::from_str(src).expect("valid theme TOML");
            let (legacy_name, legacy_colors) = cfg.resolve();
            let (new_name, new_colors) = cfg.resolve_with(&merged);
            assert_eq!(legacy_name, new_name, "preset name diverged for: {src}");
            // Every field must match, byte for byte.
            assert_eq!(
                legacy_colors.primary, new_colors.primary,
                "primary diverged for: {src}"
            );
            assert_eq!(legacy_colors.bg, new_colors.bg, "bg diverged for: {src}");
            assert_eq!(
                legacy_colors.accent, new_colors.accent,
                "accent diverged for: {src}"
            );
            assert_eq!(
                legacy_colors.text, new_colors.text,
                "text diverged for: {src}"
            );
            assert_eq!(
                legacy_colors.bg_pattern, new_colors.bg_pattern,
                "bg_pattern diverged for: {src}"
            );
        }
    }

    #[test]
    fn is_valid_theme_name_rules() {
        assert!(is_valid_theme_name("aurora"));
        assert!(is_valid_theme_name("catppuccin-macchiato"));
        assert!(is_valid_theme_name("corp_brand_v2"));
        assert!(is_valid_theme_name("a"));
        assert!(!is_valid_theme_name(""));
        assert!(!is_valid_theme_name("with space"));
        assert!(!is_valid_theme_name("with/slash"));
        assert!(!is_valid_theme_name("with.dot"));
        assert!(!is_valid_theme_name("with!bang"));
        assert!(!is_valid_theme_name(&"x".repeat(65)));
        assert!(is_valid_theme_name(&"x".repeat(64)));
    }

    #[test]
    fn i18n_config_toml_defaults_and_overrides() {
        let bare: Config = toml::from_str("").unwrap();
        assert!(bare.i18n.is_none());
        assert!(I18nConfig::default().detect_browser);

        let empty_section: Config = toml::from_str("[i18n]\n").unwrap();
        let cfg = empty_section.i18n.unwrap();
        assert!(cfg.detect_browser);
        assert!(cfg.default_locale.is_none());
        assert!(cfg.locales_dir.is_none());

        let disabled: Config = toml::from_str("[i18n]\ndetect_browser = false\n").unwrap();
        assert!(!disabled.i18n.unwrap().detect_browser);

        let full: Config = toml::from_str(
            r#"
            [i18n]
            default_locale = "ru"
            locales_dir = "/etc/rustguac/locales"
            detect_browser = true
            "#,
        )
        .unwrap();
        let full_cfg = full.i18n.unwrap();
        assert_eq!(full_cfg.default_locale.as_deref(), Some("ru"));
        assert_eq!(
            full_cfg.locales_dir.as_deref(),
            Some(std::path::Path::new("/etc/rustguac/locales"))
        );
        assert!(full_cfg.detect_browser);
    }

    #[test]
    fn validate_css_value_rules() {
        for ok in [
            "system-ui, -apple-system, \"Segoe UI\", sans-serif",
            "monospace",
            "6px",
            "12px",
            "rgba(14, 165, 233, 0.35)",
            "calc(var(--sidebar-width) + 40px)",
        ] {
            assert!(validate_css_value(ok), "expected valid CSS value: {ok}");
        }
        for bad in [
            "",
            "6px; background: red",
            "6px } body { color: red",
            "<script>",
            "6px\nbackground: red",
            "6px\rbackground: red",
            "url(https://evil.example/a.png)",
            "URL (https://evil.example/a.png)",
            "expression(alert(1))",
            "@import 'evil.css'",
            r"\75rl(https://evil.example/x)",
            r"foo\bar",
        ] {
            assert!(
                !validate_css_value(bad),
                "expected invalid CSS value: {bad}"
            );
        }
        assert!(!validate_css_value(&"a".repeat(MAX_CSS_TOKEN_LEN + 1)));
    }

    fn temp_theme_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rustguac-theme-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_theme_definitions_precedence_and_inheritance() {
        let static_dir = temp_theme_dir("prec-static");
        let ext_dir = temp_theme_dir("prec-ext");
        std::fs::create_dir_all(static_dir.join("themes/brand")).unwrap();
        std::fs::create_dir_all(ext_dir.join("brand")).unwrap();
        std::fs::create_dir_all(ext_dir.join("brand-child")).unwrap();

        // 1. Flat file in static/themes/
        std::fs::write(static_dir.join("themes/brand.toml"), theme_toml("#111111")).unwrap();
        let d1 = load_theme_definitions(&static_dir, None);
        assert_eq!(
            d1.iter().find(|t| t.id == "brand").unwrap().colors.primary,
            "#111111"
        );

        // 2. Directory plugin in static/themes/ overrides flat file.
        std::fs::write(
            static_dir.join("themes/brand/theme.toml"),
            r##"
            name = "Brand Static Dir"
            extends = "dark"
            [colors]
            primary = "#222222"
            "##,
        )
        .unwrap();
        let d2 = load_theme_definitions(&static_dir, None);
        let b2 = d2.iter().find(|t| t.id == "brand").unwrap();
        assert_eq!(b2.colors.primary, "#222222");
        assert_eq!(b2.colors.bg, "#1a1a2e");
        assert_eq!(b2.name.as_deref(), Some("Brand Static Dir"));

        // 3. Flat file in external themes_dir overrides static directory plugin.
        std::fs::write(ext_dir.join("brand.toml"), theme_toml("#333333")).unwrap();
        let d3 = load_theme_definitions(&static_dir, Some(&ext_dir));
        assert_eq!(
            d3.iter().find(|t| t.id == "brand").unwrap().colors.primary,
            "#333333"
        );

        // 4. Directory plugin in external themes_dir wins over all lower layers.
        std::fs::write(ext_dir.join("brand/override.css"), "body { margin: 0; }").unwrap();
        std::fs::write(
            ext_dir.join("brand/logo.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("brand/theme.toml"),
            r##"
            name = "Brand External"
            description = "Corporate dark theme"
            color_scheme = "dark"
            extends = "dark"
            hide_title = true
            stylesheet = "override.css"
            logo = "logo.svg"
            [colors]
            primary = "#2563eb"
            [tokens]
            font_ui = "system-ui, sans-serif"
            radius_sm = "6px"
            "##,
        )
        .unwrap();
        // Child inherits tokens, assets, and hide_title from brand.
        std::fs::write(
            ext_dir.join("brand-child/theme.toml"),
            r##"
            name = "Brand Child"
            extends = "brand"
            [colors]
            accent = "#0ea5e9"
            "##,
        )
        .unwrap();

        let d4 = load_theme_definitions(&static_dir, Some(&ext_dir));
        let brand = d4.iter().find(|t| t.id == "brand").unwrap();
        assert_eq!(brand.colors.primary, "#2563eb");
        assert_eq!(brand.colors.bg, "#1a1a2e");
        assert_eq!(brand.name.as_deref(), Some("Brand External"));
        assert_eq!(brand.description.as_deref(), Some("Corporate dark theme"));
        assert_eq!(brand.color_scheme, Some(ColorScheme::Dark));
        assert!(brand.hide_title);
        assert_eq!(
            brand.tokens.font_ui.as_deref(),
            Some("system-ui, sans-serif")
        );
        assert!(brand
            .stylesheet
            .as_ref()
            .unwrap()
            .url
            .starts_with("/theme-assets/brand/override.css?v="));
        assert!(brand
            .logo
            .as_ref()
            .unwrap()
            .url
            .starts_with("/theme-assets/brand/logo.svg?v="));

        let child = d4.iter().find(|t| t.id == "brand-child").unwrap();
        assert_eq!(child.colors.primary, "#2563eb");
        assert_eq!(child.colors.accent, "#0ea5e9");
        assert!(child.hide_title);
        assert_eq!(child.tokens.radius_sm.as_deref(), Some("6px"));
        assert_eq!(
            child.stylesheet.as_ref().unwrap().url,
            brand.stylesheet.as_ref().unwrap().url
        );

        std::fs::remove_dir_all(&static_dir).ok();
        std::fs::remove_dir_all(&ext_dir).ok();
    }

    #[test]
    fn load_theme_definitions_rejects_cycles_unknown_extends_and_unsafe_tokens() {
        let tmp = temp_theme_dir("reject");
        let outside = temp_theme_dir("outside");
        let themes = tmp.join("themes");
        std::fs::create_dir_all(themes.join("self-cycle")).unwrap();
        std::fs::create_dir_all(themes.join("cyc-a")).unwrap();
        std::fs::create_dir_all(themes.join("cyc-b")).unwrap();
        std::fs::create_dir_all(themes.join("unknown-base")).unwrap();
        std::fs::create_dir_all(themes.join("aurora")).unwrap();
        std::fs::create_dir_all(themes.join("sanitized")).unwrap();

        std::fs::write(
            themes.join("self-cycle/theme.toml"),
            r#"extends = "self-cycle""#,
        )
        .unwrap();
        std::fs::write(themes.join("cyc-a/theme.toml"), r#"extends = "cyc-b""#).unwrap();
        std::fs::write(themes.join("cyc-b/theme.toml"), r#"extends = "cyc-a""#).unwrap();
        std::fs::write(
            themes.join("unknown-base/theme.toml"),
            r#"extends = "does-not-exist""#,
        )
        .unwrap();
        // Broken override of built-in aurora must preserve built-in aurora.
        std::fs::write(themes.join("aurora/theme.toml"), r#"extends = "missing""#).unwrap();

        std::fs::write(outside.join("secret.css"), "body{}").unwrap();
        std::fs::write(themes.join("sanitized/evil.js"), "alert(1)").unwrap();
        std::fs::write(themes.join("sanitized/ok.css"), "body{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.join("secret.css"),
            themes.join("sanitized/escape.css"),
        )
        .unwrap();
        std::fs::write(
            themes.join("sanitized/theme.toml"),
            r##"
            extends = "dark"
            stylesheet = "evil.js"
            logo = "../secret.svg"
            favicon = "escape.css"
            [tokens]
            font_ui = "system-ui"
            radius_sm = "6px; color: red"
            focus_ring = "url(https://evil.example/x)"
            "##,
        )
        .unwrap();

        let defs = load_theme_definitions(&tmp, None);
        assert!(defs.iter().all(|t| t.id != "self-cycle"));
        assert!(defs.iter().all(|t| t.id != "cyc-a"));
        assert!(defs.iter().all(|t| t.id != "cyc-b"));
        assert!(defs.iter().all(|t| t.id != "unknown-base"));
        assert!(defs.iter().any(|t| t.id == "aurora"));

        let sanitized = defs.iter().find(|t| t.id == "sanitized").unwrap();
        assert_eq!(sanitized.tokens.font_ui.as_deref(), Some("system-ui"));
        assert!(sanitized.tokens.radius_sm.is_none());
        assert!(sanitized.tokens.focus_ring.is_none());
        assert!(sanitized.stylesheet.is_none());
        assert!(sanitized.logo.is_none());
        assert!(sanitized.favicon.is_none());

        std::fs::remove_dir_all(&tmp).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    /// A plugin may extend the built-in it replaces: `dark/theme.toml` with
    /// `extends = "dark"` builds on the built-in dark, and a second layer in
    /// `themes_dir` builds on that one.
    #[test]
    fn a_theme_plugin_can_extend_the_theme_it_replaces() {
        let tmp = temp_theme_dir("self-extend");
        let extra = temp_theme_dir("self-extend-extra");
        let builtin_dark = builtin_presets()
            .into_iter()
            .find(|(n, _)| *n == "dark")
            .unwrap()
            .1;
        std::fs::create_dir_all(tmp.join("themes/dark")).unwrap();
        std::fs::write(
            tmp.join("themes/dark/theme.toml"),
            "extends = \"dark\"\nname = \"Brand dark\"\n[colors]\nprimary = \"#123456\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(extra.join("dark")).unwrap();
        std::fs::write(
            extra.join("dark/theme.toml"),
            "extends = \"dark\"\n[colors]\naccent = \"#654321\"\n",
        )
        .unwrap();

        let defs = load_theme_definitions(&tmp, None);
        let dark = defs.iter().find(|t| t.id == "dark").unwrap();
        assert_eq!(dark.colors.primary, "#123456");
        assert_eq!(
            dark.colors.bg, builtin_dark.bg,
            "the rest comes from the built-in"
        );
        assert_eq!(dark.name.as_deref(), Some("Brand dark"));

        let defs = load_theme_definitions(&tmp, Some(&extra));
        let dark = defs.iter().find(|t| t.id == "dark").unwrap();
        assert_eq!(dark.colors.accent, "#654321");
        assert_eq!(dark.colors.primary, "#123456", "builds on the layer below");
        assert_eq!(dark.colors.bg, builtin_dark.bg);

        std::fs::remove_dir_all(&tmp).ok();
        std::fs::remove_dir_all(&extra).ok();
    }

    #[test]
    fn theme_asset_scan_stops_at_its_entry_budget() {
        let tmp = temp_theme_dir("budget");
        let root = tmp.join("big");
        std::fs::create_dir_all(&root).unwrap();
        for i in 0..MAX_THEME_ASSET_SCAN_ENTRIES + 50 {
            std::fs::write(root.join(format!("f{i}.css")), "a{}").unwrap();
        }
        let canon = std::fs::canonicalize(&root).unwrap();
        let assets = scan_theme_assets("big", &canon);
        assert_eq!(assets.len(), MAX_THEME_ASSET_SCAN_ENTRIES);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_theme_definitions_backward_compat_catppuccin() {
        let defs = load_theme_definitions(std::path::Path::new("static"), None);
        let cat = defs
            .iter()
            .find(|t| t.id == "catppuccin-macchiato")
            .expect("shipped catppuccin-macchiato.toml must load");
        assert_eq!(cat.colors.primary, "#b7bdf8");

        let cfg: ThemeConfig = toml::from_str(
            r##"
            preset = "catppuccin-macchiato"
            primary_color = "#123456"
            logo_url = "/custom.svg"
            themes_dir = "/etc/rustguac/themes"
            allowed_presets = ["catppuccin-macchiato", "aurora"]
            hide_title = true
            "##,
        )
        .unwrap();
        assert_eq!(
            cfg.themes_dir.as_deref(),
            Some(std::path::Path::new("/etc/rustguac/themes"))
        );
        assert_eq!(cfg.hide_title, Some(true));
        assert_eq!(
            cfg.allowed_presets.as_deref(),
            Some(&["catppuccin-macchiato".to_string(), "aurora".to_string()][..])
        );
        let pairs: Vec<(String, ThemeColors)> = defs
            .iter()
            .map(|d| (d.id.clone(), d.colors.clone()))
            .collect();
        let (preset, colors) = cfg.resolve_with(&pairs);
        assert_eq!(preset, "catppuccin-macchiato");
        assert_eq!(colors.primary, "#123456");
    }

    #[test]
    fn load_theme_definitions_falls_back_to_lower_disk_theme_on_resolution_failure() {
        let static_dir = temp_theme_dir("fallback-static");
        let ext_dir = temp_theme_dir("fallback-ext");
        std::fs::create_dir_all(static_dir.join("themes")).unwrap();
        std::fs::create_dir_all(ext_dir.join("acme")).unwrap();
        std::fs::create_dir_all(ext_dir.join("self-ovr")).unwrap();

        std::fs::write(static_dir.join("themes/acme.toml"), theme_toml("#112233")).unwrap();
        std::fs::write(ext_dir.join("acme/theme.toml"), r#"extends = "missing""#).unwrap();

        std::fs::write(
            static_dir.join("themes/self-ovr.toml"),
            theme_toml("#445566"),
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("self-ovr/theme.toml"),
            r#"extends = "self-ovr""#,
        )
        .unwrap();

        let defs = load_theme_definitions(&static_dir, Some(&ext_dir));
        let acme = defs.iter().find(|d| d.id == "acme").unwrap();
        assert_eq!(acme.colors.primary, "#112233");
        let self_ovr = defs.iter().find(|d| d.id == "self-ovr").unwrap();
        assert_eq!(self_ovr.colors.primary, "#445566");

        std::fs::remove_dir_all(&static_dir).ok();
        std::fs::remove_dir_all(&ext_dir).ok();
    }
}
