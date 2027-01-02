//! Virtual Desktop Infrastructure (VDI) — ephemeral container sessions.
//!
//! The `VdiDriver` trait abstracts container backends. rustguac ships a Docker
//! driver; downstream forks (JumpboxVDI) can add Nomad, Proxmox, etc.

pub mod docker;

pub use docker::DockerDriver;

use std::collections::HashMap;

/// Specification for creating/reusing a container.
pub struct ContainerSpec {
    /// Docker image (e.g. "myregistry/desktop:latest").
    pub image: String,
    /// Username for the container (used in container name and VDI_USERNAME env).
    pub username: String,
    /// Generated password for RDP login (VDI_PASSWORD env).
    pub password: String,
    /// CPU limit in fractional cores (e.g. 2.0). 0 = no limit.
    pub cpu_limit: f64,
    /// Memory limit in bytes. 0 = no limit.
    pub memory_limit: u64,
    /// Extra environment variables (merged with VDI_USERNAME/VDI_PASSWORD).
    pub env: HashMap<String, String>,
    /// Host path for persistent home directory (bind mount).
    /// When set, `{home_base}/{username}` is mounted as `/home/{username}`.
    pub home_base: Option<String>,
    /// Address book entry key (e.g. "shared/folder/entry") for reconnect and
    /// deterministic container naming.
    pub entry_key: Option<String>,
    /// Per-entry idle timeout in minutes (overrides global config).
    pub idle_timeout_mins: Option<u64>,
    /// Who the container belongs to (`user_owner` or `account_owner`),
    /// stored as the `rustguac.owner` label. A container is only reused for
    /// the owner it was made for.
    pub owner: String,
    /// Whether a container under this name without an owner label (made by
    /// an older version) may be taken as this owner's, when it was made for
    /// the same `username`. See `may_reuse`.
    pub adopt_unlabeled: bool,
}

/// The label naming a VDI container's owner.
pub const OWNER_LABEL: &str = "rustguac.owner";

/// System accounts and groups of common Linux desktop images. A VDI account
/// of one of these names would be set up by the image's entrypoint as
/// that account: `root` gets the caller's password, `daemon` or `xrdp` a
/// login (audit 2027-01, P15).
const RESERVED_ACCOUNTS: &[&str] = &[
    "root",
    // Ubuntu's sudoers gives the admin group root (`%admin ALL=(ALL) ALL`).
    "admin",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "nogroup",
    "messagebus",
    "sshd",
    "xrdp",
    "polkitd",
    "avahi",
    "colord",
    "pulse",
    "rtkit",
    "lightdm",
    "gdm",
    "sddm",
    "halt",
    "shutdown",
    "operator",
    "adm",
    "ftp",
    "tss",
    "uuidd",
    "tcpdump",
    "dnsmasq",
    "usbmux",
    "geoclue",
    "saned",
    "sudo",
    "wheel",
    "users",
    "staff",
    "disk",
    "tty",
    "kmem",
    "dialout",
    "shadow",
    "utmp",
    "video",
    "audio",
    "plugdev",
    "netdev",
    "input",
    "render",
    "kvm",
    "docker",
    "dbus",
    "postfix",
    "ntp",
    "chrony",
    "statd",
    "syslog",
    "cups",
    "lpadmin",
    "_apt",
    "_rpc",
    "_chrony",
    "_flatpak",
];

/// Whether a VDI account name is a system account or group name, which no
/// VDI session may log in as: the names in `RESERVED_ACCOUNTS`, and every
/// name starting with `systemd-`. Compared without regard to ASCII case.
/// Also every all-digit name: tools such as chown, id and su take one for
/// a numeric id, so `0` is root's (audit 2027-01, F-P15).
pub fn is_reserved_account(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("systemd-")
        || RESERVED_ACCOUNTS.contains(&name.as_str())
        || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}

/// The owner of a container whose account is derived from the session
/// creator: their login email (or API key name), ignoring case.
#[cfg(test)]
pub fn user_owner(created_by: &str) -> String {
    owner_label(&crate::db::vdi_owner_key(created_by))
}

/// The owner label for an owner key from `db::identity_owner`, which
/// tells a user who reused a deleted identity apart from that deleted user
/// (audit 2027-01, P14).
pub fn owner_label(owner_key: &str) -> String {
    format!("user:{}", owner_key)
}

/// The owner of a container whose account an entry or admin fixed with
/// `container_username`: everyone connecting with that account shares it.
pub fn account_owner(username: &str) -> String {
    format!("account:{}", username)
}

/// Whether an existing container may be used for `owner` running as
/// `username`. One with an owner label only by that owner. One without
/// (made before containers were labelled) only when `adopt_unlabeled` says
/// this owner held this account name then, and the container was made for
/// that account name. The reason for a refusal is returned.
pub fn may_reuse(
    labels: Option<&HashMap<String, String>>,
    owner: &str,
    username: &str,
    adopt_unlabeled: bool,
) -> Result<(), &'static str> {
    let label = |k: &str| labels.and_then(|l| l.get(k)).map(String::as_str);
    match label(OWNER_LABEL) {
        Some(o) if o == owner => Ok(()),
        Some(_) => Err("it belongs to someone else"),
        None if adopt_unlabeled && label("rustguac.username") == Some(username) => Ok(()),
        None => Err("it was made by an older version and its owner is not known"),
    }
}

/// Info about a managed VDI container (for the active desktops list).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ManagedContainer {
    pub container_id: String,
    pub container_name: String,
    pub username: String,
    pub image: String,
    /// Address book entry key for reconnecting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_key: Option<String>,
    /// URL to the container's thumbnail (if captured before disconnect).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    /// Whether this container has an active session right now.
    pub has_active_session: bool,
    /// Per-container idle timeout in minutes (from address book entry, via label).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout_mins: Option<u64>,
    /// The `rustguac.owner` label; `None` on a container made before
    /// containers were labelled.
    #[serde(skip)]
    pub owner: Option<String>,
}

impl ManagedContainer {
    /// Whether this container is `owner`'s, by the rule `may_reuse` uses:
    /// its owner label, or for an unlabelled container from an older
    /// version, the account name `legacy_account` the owner held then.
    pub fn belongs_to(&self, owner: &str, legacy_account: Option<&str>) -> bool {
        match &self.owner {
            Some(o) => o == owner,
            None => legacy_account.is_some_and(|a| a == self.username),
        }
    }
}

/// Result of a successfully started/reused container.
pub struct ContainerInfo {
    /// Docker container ID.
    pub container_id: String,
    /// Docker container name.
    pub container_name: String,
    /// RDP host (always "127.0.0.1" for local Docker).
    pub rdp_host: String,
    /// Mapped host port for 3389/tcp.
    pub rdp_port: u16,
    /// True if an existing running container was reused.
    pub reused: bool,
}

/// Errors specific to VDI operations.
#[derive(Debug)]
#[allow(dead_code)]
pub enum VdiError {
    /// Docker API or communication error.
    Docker(String),
    /// Container started but xrdp never became ready.
    Timeout(String),
    /// Image not in the allowed list.
    ImageNotAllowed(String),
    /// VDI feature not enabled.
    NotEnabled,
}

impl std::fmt::Display for VdiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Docker(msg) => write!(f, "VDI Docker error: {}", msg),
            Self::Timeout(msg) => write!(f, "VDI ready timeout: {}", msg),
            Self::ImageNotAllowed(img) => write!(f, "VDI image not allowed: {}", img),
            Self::NotEnabled => write!(f, "VDI feature is not enabled"),
        }
    }
}

/// Trait for VDI container drivers.
///
/// The default implementation uses local Docker via bollard.
/// JumpboxVDI can implement this for Nomad, Proxmox, etc.
///
/// Uses boxed futures for dyn-compatibility (trait object dispatch).
pub trait VdiDriver: Send + Sync {
    /// Start a new container or reuse an existing one for this user.
    fn start_or_reuse<'a>(
        &'a self,
        spec: &'a ContainerSpec,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerInfo, VdiError>> + Send + 'a>,
    >;

    /// Stop and remove a container by ID.
    fn stop_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), VdiError>> + Send + 'a>>;

    /// Check if the driver backend is reachable (e.g. Docker socket exists).
    #[allow(dead_code)]
    fn health_check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), VdiError>> + Send + '_>>;

    /// List container IDs managed by rustguac (label `rustguac.managed=true`).
    #[allow(dead_code)]
    fn list_managed_containers(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<String>, VdiError>> + Send + '_>,
    >;

    /// List managed containers with full metadata (for active desktops UI).
    fn list_managed_containers_detail(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, VdiError>> + Send + '_>,
    >;

    /// The managed container of this name, running or not, to check who
    /// owns it. The default looks through `list_managed_containers_detail`
    /// (running containers only); a driver can ask for the one container.
    fn find_managed_container<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<ManagedContainer>, VdiError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(self
                .list_managed_containers_detail()
                .await?
                .into_iter()
                .find(|c| c.container_name == name))
        })
    }
}
