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
    #[allow(dead_code)]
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
    /// Allowed Docker images (exact match). Empty = allow all.
    #[serde(default)]
    pub allowed_images: Vec<String>,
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
}

impl ThemeConfig {
    /// Resolve config into a full ThemeColors palette using only the Rust
    /// built-in presets. Convenience wrapper over [`Self::resolve_with`] for
    /// callers that don't have a static_path to load disk themes from
    /// (notably tests). Production code in `main.rs` calls
    /// [`load_themes`] + [`Self::resolve_with`] so user-added `*.toml` files
    /// are honoured.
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

/// Load all themes from disk, merged with the Rust-baked built-ins.
///
/// Built-ins (the eight `aurora`/`dark`/`light`/... presets in [`builtin_presets`])
/// are always returned even if `<static_path>/themes/` is absent, so a fresh
/// install or a misconfigured static_path can never leave rustguac without
/// any themes. Operators add a new theme by dropping a `<name>.toml` file
/// into `<static_path>/themes/`; the filename (minus extension) is the theme
/// id. A disk theme with the same id as a built-in **overrides** the built-in,
/// so operators can re-brand `aurora` simply by editing `aurora.toml`.
///
/// Malformed or unreadable `.toml` files are skipped with a warning. The
/// returned vector preserves built-in order, with disk-only themes appended
/// in filename order.
/// Strict allowlist for theme names. Mirrors the rules we use for Vault
/// entry names (alphanumeric + `_` + `-`, 1-64 chars). Theme names end up
/// in JSON sent to the frontend picker, in log lines, and as match keys
/// for `[theme] preset = "..."`; this keeps them safe to render unescaped
/// and free of path-traversal / control-character / homoglyph mischief.
fn is_valid_theme_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn load_themes(static_path: &std::path::Path) -> Vec<(String, ThemeColors)> {
    // Seed with built-ins (always available, in their defined order).
    let mut themes: Vec<(String, ThemeColors)> = builtin_presets()
        .into_iter()
        .map(|(n, c)| (n.to_string(), c))
        .collect();
    let mut index: std::collections::HashMap<String, usize> = themes
        .iter()
        .enumerate()
        .map(|(i, (n, _))| (n.clone(), i))
        .collect();

    let themes_dir = static_path.join("themes");
    let entries = match std::fs::read_dir(&themes_dir) {
        Ok(e) => e,
        Err(_) => {
            // No themes dir; built-ins are still the answer. Not an error.
            return themes;
        }
    };

    // Collect + sort filenames so disk-added themes appear in deterministic order.
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();

    for path in files {
        let name = match path.file_stem().and_then(|s| s.to_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        if !is_valid_theme_name(&name) {
            tracing::warn!(
                theme = %name,
                "skipping theme: name must be 1-64 chars of [a-zA-Z0-9_-]"
            );
            continue;
        }
        let data = match std::fs::read_to_string(&path) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(theme = %name, error = %e, "skipping theme: read failed");
                continue;
            }
        };
        let colors: ThemeColors = match toml::from_str(&data) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(theme = %name, error = %e, "skipping theme: parse failed");
                continue;
            }
        };
        match index.get(&name) {
            Some(&i) => themes[i] = (name.clone(), colors), // override built-in
            None => {
                index.insert(name.clone(), themes.len());
                themes.push((name, colors));
            }
        }
    }

    themes
}

// Internationalization ([i18n])

/// Maximum size of a single locale JSON file (4 MiB).
const MAX_LOCALE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Allowed CLDR plural category keys inside plural translation objects.
const VALID_PLURAL_KEYS: &[&str] = &["zero", "one", "two", "few", "many", "other"];

/// Optional `[i18n]` section in `config.toml`.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct I18nConfig {
    /// Default locale code for visitors without a browser preference (default: `"en"`).
    #[serde(default)]
    pub default_locale: Option<String>,
    /// Optional external directory containing `<lang>.json` or `<lang>/locale.json` packs.
    #[serde(default)]
    pub locales_dir: Option<PathBuf>,
    /// Honor the browser's `Accept-Language` / `navigator.languages` when no explicit choice is saved.
    #[serde(default)]
    pub detect_browser: bool,
}

impl I18nConfig {
    /// Resolve the configured default locale against the loaded locale list.
    ///
    /// Falls back to `"en"` (logging a warning when an explicit value cannot be used).
    pub fn resolve_default(&self, locales: &[LocaleEntry]) -> String {
        let Some(ref raw) = self.default_locale else {
            return "en".to_string();
        };
        if raw.is_empty() {
            return "en".to_string();
        }
        if !is_valid_locale_code(raw) {
            tracing::warn!(
                locale = %raw,
                "invalid [i18n].default_locale; falling back to \"en\""
            );
            return "en".to_string();
        }
        if locales.iter().any(|entry| entry.meta.code == *raw) {
            raw.clone()
        } else {
            tracing::warn!(
                locale = %raw,
                "configured [i18n].default_locale is not installed; falling back to \"en\""
            );
            "en".to_string()
        }
    }
}

/// Text direction for a locale pack.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TextDir {
    #[default]
    Ltr,
    Rtl,
}

/// A single translation value: either a plain string or CLDR plural forms.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum LocaleString {
    Simple(String),
    Plural(std::collections::BTreeMap<String, String>),
}

/// Public locale metadata advertised on `GET /api/auth/status`.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct LocaleMeta {
    pub code: String,
    pub name: String,
    pub english_name: String,
    pub dir: TextDir,
    /// 8-hex SHA-256 of the canonical catalog JSON, or empty for built-in `en`.
    pub hash: String,
}

/// A loaded locale definition with metadata and canonical JSON payload.
#[derive(Debug, Clone)]
pub struct LocaleEntry {
    pub meta: LocaleMeta,
    pub catalog_json: String,
}

#[derive(Debug, Deserialize)]
struct RawLocaleFile {
    #[serde(rename = "_meta", default)]
    meta: Option<RawLocaleMeta>,
    strings: std::collections::BTreeMap<String, LocaleString>,
}

#[derive(Debug, Deserialize, Default)]
struct RawLocaleMeta {
    code: Option<String>,
    name: Option<String>,
    english_name: Option<String>,
    #[serde(default)]
    dir: TextDir,
}

#[derive(Debug, Serialize)]
struct WireLocaleMeta<'a> {
    code: &'a str,
    name: &'a str,
    english_name: &'a str,
    dir: TextDir,
}

#[derive(Debug, Serialize)]
struct WireLocaleCatalog<'a> {
    #[serde(rename = "_meta")]
    meta: WireLocaleMeta<'a>,
    strings: &'a std::collections::BTreeMap<String, LocaleString>,
}

/// Strict BCP-47 subset validator: `^[a-z]{2,3}(-[a-zA-Z0-9]{2,8})*$`, max 32 chars.
pub fn is_valid_locale_code(code: &str) -> bool {
    if code.is_empty() || code.len() > 32 || !code.is_ascii() {
        return false;
    }
    let mut parts = code.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    parts.all(|part| {
        (2..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn validate_label(raw: Option<String>, fallback: &str) -> Result<String, &'static str> {
    match raw {
        None => Ok(fallback.to_string()),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("label must not be empty");
            }
            if trimmed.chars().any(char::is_control) {
                return Err("label must not contain control characters");
            }
            Ok(trimmed.to_string())
        }
    }
}

fn load_locale_file(expected_code: &str, path: &std::path::Path) -> Option<LocaleEntry> {
    use sha2::{Digest, Sha256};

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: stat failed");
            return None;
        }
    };
    if !meta.is_file() {
        return None;
    }
    if meta.len() > MAX_LOCALE_FILE_BYTES {
        tracing::warn!(
            locale = %expected_code,
            path = %path.display(),
            bytes = meta.len(),
            max_bytes = MAX_LOCALE_FILE_BYTES,
            "skipping locale: file exceeds maximum allowed size"
        );
        return None;
    }
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: read failed");
            return None;
        }
    };
    let raw: RawLocaleFile = match serde_json::from_str(&data) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: invalid JSON");
            return None;
        }
    };
    let raw_meta = raw.meta.unwrap_or_default();
    if let Some(ref declared_code) = raw_meta.code {
        if declared_code != expected_code {
            tracing::warn!(
                locale = %expected_code,
                declared = %declared_code,
                path = %path.display(),
                "skipping locale: _meta.code does not match filename or directory name"
            );
            return None;
        }
    }
    let name = match validate_label(raw_meta.name, expected_code) {
        Ok(n) => n,
        Err(reason) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), reason, "skipping locale: invalid _meta.name");
            return None;
        }
    };
    let english_name = match validate_label(raw_meta.english_name, &name) {
        Ok(n) => n,
        Err(reason) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), reason, "skipping locale: invalid _meta.english_name");
            return None;
        }
    };
    for (key, value) in &raw.strings {
        if let LocaleString::Plural(forms) = value {
            if forms.is_empty() || !forms.contains_key("other") {
                tracing::warn!(
                    locale = %expected_code,
                    key = %key,
                    path = %path.display(),
                    "skipping locale: plural entry must include \"other\""
                );
                return None;
            }
            if let Some(bad_key) = forms
                .keys()
                .find(|k| !VALID_PLURAL_KEYS.contains(&k.as_str()))
            {
                tracing::warn!(
                    locale = %expected_code,
                    key = %key,
                    form = %bad_key,
                    path = %path.display(),
                    "skipping locale: unknown CLDR plural category"
                );
                return None;
            }
        }
    }

    let wire = WireLocaleCatalog {
        meta: WireLocaleMeta {
            code: expected_code,
            name: &name,
            english_name: &english_name,
            dir: raw_meta.dir,
        },
        strings: &raw.strings,
    };
    let catalog_json = match serde_json::to_string(&wire) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(locale = %expected_code, path = %path.display(), error = %e, "skipping locale: serialization failed");
            return None;
        }
    };
    let hash = hex::encode(Sha256::digest(catalog_json.as_bytes()))[..8].to_string();

    Some(LocaleEntry {
        meta: LocaleMeta {
            code: expected_code.to_string(),
            name,
            english_name,
            dir: raw_meta.dir,
            hash,
        },
        catalog_json,
    })
}

fn upsert_locale(
    locales: &mut Vec<LocaleEntry>,
    index: &mut std::collections::HashMap<String, usize>,
    entry: LocaleEntry,
) {
    match index.get(&entry.meta.code) {
        Some(&i) => locales[i] = entry,
        None => {
            index.insert(entry.meta.code.clone(), locales.len());
            locales.push(entry);
        }
    }
}

fn scan_locales_dir(
    dir: &std::path::Path,
    locales: &mut Vec<LocaleEntry>,
    index: &mut std::collections::HashMap<String, usize>,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "skipping locales directory: read_dir failed");
            return;
        }
    };

    let mut flat_files: Vec<(String, PathBuf)> = Vec::new();
    let mut pack_dirs: Vec<(String, PathBuf)> = Vec::new();

    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        let file_name = match path.file_name().and_then(|s| s.to_str()) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        if path.is_file() {
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    flat_files.push((stem.to_string(), path));
                }
            }
        } else if path.is_dir() {
            let manifest = path.join("locale.json");
            if manifest.is_file() {
                pack_dirs.push((file_name.to_string(), manifest));
            }
        }
    }

    flat_files.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    // Flat `<lang>.json` files load first; `<lang>/locale.json` packs override them.
    for (code, path) in flat_files.into_iter().chain(pack_dirs) {
        if !is_valid_locale_code(&code) {
            tracing::warn!(
                locale = %code,
                path = %path.display(),
                "skipping locale: code must match ^[a-z]{{2,3}}(-[a-zA-Z0-9]{{2,8}})*$ (max 32 chars)"
            );
            continue;
        }
        if let Some(loaded) = load_locale_file(&code, &path) {
            upsert_locale(locales, index, loaded);
        }
    }
}

/// Discover locale packs from `<static_path>/locales/` and optional `[i18n].locales_dir`.
///
/// Precedence (lowest to highest):
/// 1. Built-in `"en"` (empty catalog, `hash = ""`)
/// 2. `<static_path>/locales/*.json`
/// 3. `<static_path>/locales/<lang>/locale.json`
/// 4. `<locales_dir>/*.json`
/// 5. `<locales_dir>/<lang>/locale.json`
pub fn load_locales(
    static_path: &std::path::Path,
    locales_dir: Option<&std::path::Path>,
) -> Vec<LocaleEntry> {
    let empty_strings: std::collections::BTreeMap<String, LocaleString> =
        std::collections::BTreeMap::new();
    let en_json = serde_json::to_string(&WireLocaleCatalog {
        meta: WireLocaleMeta {
            code: "en",
            name: "English",
            english_name: "English",
            dir: TextDir::Ltr,
        },
        strings: &empty_strings,
    })
    .expect("built-in en locale serialization cannot fail");

    let mut locales = vec![LocaleEntry {
        meta: LocaleMeta {
            code: "en".to_string(),
            name: "English".to_string(),
            english_name: "English".to_string(),
            dir: TextDir::Ltr,
            hash: String::new(),
        },
        catalog_json: en_json,
    }];
    let mut index = std::collections::HashMap::new();
    index.insert("en".to_string(), 0usize);

    scan_locales_dir(&static_path.join("locales"), &mut locales, &mut index);

    if let Some(ext_dir) = locales_dir {
        if !ext_dir.exists() {
            tracing::warn!(
                path = %ext_dir.display(),
                "configured [i18n].locales_dir does not exist"
            );
        } else {
            scan_locales_dir(ext_dir, &mut locales, &mut index);
        }
    }

    locales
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
        let themes = load_themes(&tmp);
        assert_eq!(themes.len(), builtin_presets().len());
        let names: Vec<&str> = themes.iter().map(|(n, _)| n.as_str()).collect();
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
        let themes = load_themes(&tmp);
        let custom = themes.iter().find(|(n, _)| n == "custom-brand").unwrap();
        assert_eq!(custom.1.primary, "#ff00ff");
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
        let themes = load_themes(&tmp);
        let aurora = themes.iter().find(|(n, _)| n == "aurora").unwrap();
        assert_eq!(aurora.1.primary, "#abcdef");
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
        let themes = load_themes(&tmp);
        assert!(themes.iter().any(|(n, _)| n == "ok-theme"));
        for bad_name in ["with space", "<script>", "..hidden", &"x".repeat(65)] {
            assert!(
                !themes.iter().any(|(n, _)| n == bad_name),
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
        let themes = load_themes(&tmp);
        assert!(themes.iter().any(|(n, _)| n == "good"));
        assert!(!themes.iter().any(|(n, _)| n == "bad"));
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

    fn temp_test_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rustguac-i18n-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn is_valid_locale_code_rules() {
        for valid in [
            "en",
            "ru",
            "pt-BR",
            "zh-Hans",
            "zh-Hans-CN",
            "fil",
            "sr-Latn-RS",
            "ar",
        ] {
            assert!(is_valid_locale_code(valid), "expected valid: {valid}");
        }
        for invalid in [
            "",
            "a",
            "abcd",
            "EN",
            "en-",
            "en--US",
            "en-x",
            "en.US",
            "../ru",
            "ru/foo",
            "ru\\bar",
            "en-123456789",
            "ру",
        ] {
            assert!(
                !is_valid_locale_code(invalid),
                "expected invalid: {invalid}"
            );
        }
        assert!(!is_valid_locale_code(&format!("en-{}", "a".repeat(30))));
    }

    #[test]
    fn load_locales_returns_builtin_en_when_absent() {
        let tmp = temp_test_dir("empty");
        let locales = load_locales(&tmp, None);
        assert_eq!(locales.len(), 1);
        assert_eq!(locales[0].meta.code, "en");
        assert_eq!(locales[0].meta.name, "English");
        assert_eq!(locales[0].meta.dir, TextDir::Ltr);
        assert_eq!(locales[0].meta.hash, "");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&locales[0].catalog_json).unwrap()["strings"],
            serde_json::json!({})
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn load_locales_enforces_five_level_precedence() {
        let static_dir = temp_test_dir("prec-static");
        let ext_dir = temp_test_dir("prec-ext");
        let static_locales = static_dir.join("locales");
        std::fs::create_dir_all(static_locales.join("ru")).unwrap();
        std::fs::create_dir_all(ext_dir.join("ru")).unwrap();

        // 1. Flat shipped file
        std::fs::write(
            static_locales.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"StaticFlat"},"strings":{"k":"static-flat"}}"#,
        )
        .unwrap();
        let l1 = load_locales(&static_dir, None);
        assert_eq!(l1[1].meta.name, "StaticFlat");

        // 2. Directory shipped pack overrides flat shipped file
        std::fs::write(
            static_locales.join("ru/locale.json"),
            r#"{"_meta":{"code":"ru","name":"StaticDir"},"strings":{"k":"static-dir"}}"#,
        )
        .unwrap();
        let l2 = load_locales(&static_dir, None);
        assert_eq!(l2[1].meta.name, "StaticDir");

        // 3. External flat overrides shipped dir pack
        std::fs::write(
            ext_dir.join("ru.json"),
            r#"{"_meta":{"code":"ru","name":"ExtFlat"},"strings":{"k":"ext-flat"}}"#,
        )
        .unwrap();
        let l3 = load_locales(&static_dir, Some(&ext_dir));
        assert_eq!(l3[1].meta.name, "ExtFlat");

        // 4. External dir pack overrides external flat
        std::fs::write(
            ext_dir.join("ru/locale.json"),
            r#"{"_meta":{"code":"ru","name":"ExtDir"},"strings":{"k":"ext-dir"}}"#,
        )
        .unwrap();
        // 5. External flat can also override built-in en (keeping index 0)
        std::fs::write(
            ext_dir.join("en.json"),
            r#"{"_meta":{"code":"en","name":"English (Custom)"},"strings":{"hello":"Hi"}}"#,
        )
        .unwrap();
        let l4 = load_locales(&static_dir, Some(&ext_dir));
        assert_eq!(l4[0].meta.code, "en");
        assert_eq!(l4[0].meta.name, "English (Custom)");
        assert_eq!(l4[0].meta.hash.len(), 8);
        assert_eq!(l4[1].meta.code, "ru");
        assert_eq!(l4[1].meta.name, "ExtDir");
        assert!(l4[1].catalog_json.contains("ext-dir"));

        std::fs::remove_dir_all(&static_dir).ok();
        std::fs::remove_dir_all(&ext_dir).ok();
    }

    #[test]
    fn load_locales_skips_invalid_entries_and_keeps_valid() {
        let tmp = temp_test_dir("invalid");
        let dir = tmp.join("locales");
        std::fs::create_dir_all(&dir).unwrap();

        // Valid RTL locale with plural forms
        std::fs::write(
            dir.join("ar.json"),
            r#"{"_meta":{"code":"ar","name":"العربية","english_name":"Arabic","dir":"rtl"},"strings":{"n":{"one":"{count} واحد","other":"{count} آخر"}}}"#,
        )
        .unwrap();
        // Invalid code
        std::fs::write(dir.join("en.US.json"), r#"{"strings":{"a":"b"}}"#).unwrap();
        // _meta.code mismatch
        std::fs::write(
            dir.join("fr.json"),
            r#"{"_meta":{"code":"de"},"strings":{"a":"b"}}"#,
        )
        .unwrap();
        // Malformed JSON
        std::fs::write(dir.join("es.json"), r#"{not json"#).unwrap();
        // Invalid dir value
        std::fs::write(
            dir.join("it.json"),
            r#"{"_meta":{"dir":"diagonal"},"strings":{"a":"b"}}"#,
        )
        .unwrap();
        // Plural missing "other"
        std::fs::write(
            dir.join("pl.json"),
            r#"{"strings":{"c":{"one":"{count}"}}}"#,
        )
        .unwrap();
        // Plural with unknown CLDR category
        std::fs::write(
            dir.join("uk.json"),
            r#"{"strings":{"c":{"several":"{count}","other":"{count}"}}}"#,
        )
        .unwrap();

        let locales = load_locales(&tmp, None);
        let codes: Vec<&str> = locales.iter().map(|l| l.meta.code.as_str()).collect();
        assert_eq!(codes, vec!["en", "ar"]);
        assert_eq!(locales[1].meta.dir, TextDir::Rtl);
        assert_eq!(locales[1].meta.english_name, "Arabic");
        assert_eq!(locales[1].meta.hash.len(), 8);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn i18n_config_toml_and_default_resolution() {
        let bare: Config = toml::from_str("").unwrap();
        assert!(bare.i18n.is_none());

        let partial: Config = toml::from_str("[i18n]\ndetect_browser = true\n").unwrap();
        let cfg = partial.i18n.unwrap();
        assert!(cfg.detect_browser);
        assert!(cfg.default_locale.is_none());
        assert!(cfg.locales_dir.is_none());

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

        let tmp = temp_test_dir("resolve");
        std::fs::create_dir_all(tmp.join("locales")).unwrap();
        std::fs::write(
            tmp.join("locales/ru.json"),
            r#"{"_meta":{"code":"ru","name":"Русский"},"strings":{}}"#,
        )
        .unwrap();
        let locales = load_locales(&tmp, None);
        assert_eq!(full_cfg.resolve_default(&locales), "ru");

        let unknown = I18nConfig {
            default_locale: Some("de".to_string()),
            locales_dir: None,
            detect_browser: false,
        };
        assert_eq!(unknown.resolve_default(&locales), "en");

        let invalid = I18nConfig {
            default_locale: Some("../ru".to_string()),
            locales_dir: None,
            detect_browser: false,
        };
        assert_eq!(invalid.resolve_default(&locales), "en");
        std::fs::remove_dir_all(&tmp).ok();
    }
}
