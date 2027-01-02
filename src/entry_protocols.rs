//! Multi-protocol connection entries (#296).
//!
//! An entry describes one host. Its top-level fields are the host's
//! defaults, and `protocols` lists the ways to connect to it, each a session
//! type plus the fields it overrides:
//!
//! ```json
//! {
//!   "hostname": "10.0.0.10",
//!   "display_name": "server01.example.com",
//!   "username": "Administrator",
//!   "protocols": [
//!     { "type": "rdp", "port": 3389 },
//!     { "type": "ssh", "port": 22, "username": "admin" },
//!     { "type": "web", "url": "https://10.0.0.10/", "hostname": "" }
//!   ]
//! }
//! ```
//!
//! A protocol inherits every host field it does not set, and clears one by
//! setting it empty (`""` or `[]`). `port` is the exception: it is never
//! inherited, so a protocol without one connects on its type's standard
//! port. The first protocol is the primary, the one Connect uses.
//!
//! `AddressBookEntry::effective` resolves the host and one protocol into a
//! plain single-type entry, which is what the connect path, folder defaults
//! and credential variables have always worked on, so they are unchanged.
//!
//! An entry stored before this existed has a top-level `type` and no
//! `protocols`. It is read as a one-protocol entry ([`split`]): the host
//! keeps the fields that describe the machine (see [`HOST_KEYS`]) and the
//! protocol gets everything else, credentials included, so a protocol added
//! later does not silently inherit them. Its effective entry is the stored
//! entry exactly. Nothing is rewritten on upgrade, and an entry that can be
//! written in the old form without losing anything is still written that
//! way ([`compact`]), so instances that do not know about `protocols` keep
//! reading it.
//!
//! [`split`]: AddressBookEntry::split
//! [`compact`]: AddressBookEntry::compact

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::vault::{AddressBookEntry, FolderSubject};

/// Session types a protocol may have.
pub const PROTOCOL_TYPES: &[&str] = &["ssh", "rdp", "vnc", "spice", "proxmox", "web", "vdi"];

/// Fields an entry in the old single-protocol form keeps on the host when it
/// is read as a one-protocol entry: what describes the machine rather than
/// how to connect to it, and whether to prompt for credentials (a policy
/// for the host, which the NetBox webhook sets there). Everything else,
/// credentials included, moves to the protocol.
pub const HOST_KEYS: &[&str] = &[
    "hostname",
    "display_name",
    "external_id",
    "banner",
    "prompt_credentials",
    "wol_send_packet",
    "wol_mac_addr",
    "wol_broadcast_addr",
    "wol_udp_port",
    "wol_wait_time",
    "allowed_groups",
    "allowed_users",
];

/// Fields that hold a secret. They are kept on update when the request
/// omits them, and never sent to a browser.
pub const SECRET_KEYS: &[&str] = &[
    "password",
    "private_key",
    "gateway_password",
    "container_password",
    "proxmox_token_secret",
];

/// Most protocols one entry may have.
pub const MAX_PROTOCOLS: usize = 16;

/// One way to connect to an entry's host: a session type and the host
/// fields it overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(from = "ProtocolEntryBody")]
pub struct ProtocolEntry {
    #[serde(rename = "type")]
    pub session_type: String,
    /// Tells two protocols of the same type apart (`ssh` and `ssh-2222`).
    /// Defaults to the type; unique within the entry. The connect API, access
    /// rules, updates and sessions refer to a protocol by it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Write-only, in an update: the name this protocol had before, so its
    /// stored secrets and access rule follow it to the new name. Never
    /// stored or returned.
    #[serde(skip_serializing)]
    pub renamed_from: Option<String>,
    /// Who may use this protocol. Unset inherits the host's rule; set (even
    /// empty) replaces it, and an empty rule admits everyone who can open
    /// the folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_users: Option<Vec<String>>,
    /// Write-only, in an update: the request set `allowed_groups` or
    /// `allowed_users` to `null`, so the protocol drops its own rule and
    /// follows the host's again. An update that leaves both out keeps the
    /// stored rule instead. Never stored or returned.
    #[serde(skip_serializing)]
    pub rule_reset: bool,
    /// Every other field, as stored: any entry field, overriding the host's.
    #[serde(flatten)]
    pub settings: Map<String, Value>,
}

/// A protocol as a request or the store sends it. Only here to tell an
/// access rule set to `null` from one left out, which `Option` cannot.
#[derive(Deserialize)]
struct ProtocolEntryBody {
    #[serde(rename = "type")]
    session_type: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    renamed_from: Option<String>,
    #[serde(default, deserialize_with = "present")]
    allowed_groups: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    allowed_users: Option<Option<Vec<String>>>,
    #[serde(flatten)]
    settings: Map<String, Value>,
}

/// `Some(None)` for a field sent as `null`; a field left out stays `None`
/// through `#[serde(default)]`.
fn present<'de, D>(d: D) -> Result<Option<Option<Vec<String>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Vec<String>>::deserialize(d).map(Some)
}

impl From<ProtocolEntryBody> for ProtocolEntry {
    fn from(b: ProtocolEntryBody) -> Self {
        let rule_reset =
            matches!(b.allowed_groups, Some(None)) || matches!(b.allowed_users, Some(None));
        ProtocolEntry {
            session_type: b.session_type,
            name: b.name,
            renamed_from: b.renamed_from,
            allowed_groups: if rule_reset {
                None
            } else {
                b.allowed_groups.flatten()
            },
            allowed_users: if rule_reset {
                None
            } else {
                b.allowed_users.flatten()
            },
            rule_reset,
            // Only real entry fields, as the old flat form keeps: an unknown
            // key (a misspelled secret, an editor's has_password flag echoed
            // back) would otherwise be stored and shown to editors as it is.
            settings: b
                .settings
                .into_iter()
                .filter(|(k, _)| entry_fields().contains(&k.as_str()))
                .collect(),
        }
    }
}

/// The fields of an [`AddressBookEntry`], as its `Deserialize` names them.
/// Read once from serde: a deserializer that only records the field list
/// it is asked for.
fn entry_fields() -> &'static [&'static str] {
    use serde::de::{Error as _, Visitor};
    use std::sync::OnceLock;
    static FIELDS: OnceLock<&'static [&'static str]> = OnceLock::new();
    struct Fields<'a>(&'a mut &'static [&'static str]);
    impl<'de> serde::Deserializer<'de> for Fields<'_> {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(Self::Error::custom("field list only"))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            Err(Self::Error::custom("field list only"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }
    FIELDS.get_or_init(|| {
        let mut fields: &'static [&'static str] = &[];
        let _ = AddressBookEntry::deserialize(Fields(&mut fields));
        fields
    })
}

impl ProtocolEntry {
    /// The protocol's name: `name` when set, else its type.
    pub fn name(&self) -> &str {
        self.name
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.session_type)
    }

    /// Whether the protocol has an access rule of its own.
    pub fn has_own_rule(&self) -> bool {
        self.allowed_groups.is_some() || self.allowed_users.is_some()
    }
}

/// Whether `rule` (groups and users, as in a folder `.config`) admits `who`.
fn rule_grants(groups: &[String], users: &[String], who: FolderSubject<'_>) -> bool {
    if groups.iter().any(|g| who.groups.iter().any(|ug| ug == g)) {
        return true;
    }
    match who.email.map(str::trim) {
        Some(email) if !email.is_empty() => users.iter().any(|u| crate::identity::same(u, email)),
        _ => false,
    }
}

fn slice(v: &Option<Vec<String>>) -> &[String] {
    v.as_deref().unwrap_or(&[])
}

/// Whether `who` may use `protocol` of an entry whose host is `host`. The
/// caller has already checked the folder, which stays the boundary: these
/// rules only narrow it.
///
/// The protocol's own rule wins when it has one; otherwise the host's rule
/// applies when it has one; otherwise everyone who can open the folder may.
/// `who` is `None` for a connection editor (`connections.edit`), who may
/// use everything.
pub fn protocol_allowed(
    host: &AddressBookEntry,
    protocol: &ProtocolEntry,
    who: Option<FolderSubject<'_>>,
) -> bool {
    let Some(who) = who else { return true };
    if protocol.has_own_rule() {
        let (g, u) = (
            slice(&protocol.allowed_groups),
            slice(&protocol.allowed_users),
        );
        return (g.is_empty() && u.is_empty()) || rule_grants(g, u, who);
    }
    let (g, u) = (slice(&host.allowed_groups), slice(&host.allowed_users));
    if g.is_empty() && u.is_empty() {
        return true;
    }
    rule_grants(g, u, who)
}

/// Drop JSON nulls: an absent field and a null one mean the same (inherit).
fn non_null(map: Map<String, Value>) -> Map<String, Value> {
    map.into_iter().filter(|(_, v)| !v.is_null()).collect()
}

fn to_map(e: &AddressBookEntry) -> Map<String, Value> {
    match serde_json::to_value(e) {
        Ok(Value::Object(m)) => non_null(m),
        _ => Map::new(),
    }
}

/// Why an entry body was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryShapeError(pub String);

impl std::fmt::Display for EntryShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A protocol name: what an entry name may be (it appears in links).
fn valid_protocol_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

impl AddressBookEntry {
    /// Whether the entry lists its protocols (the multi-protocol form) rather
    /// than having a single top-level `type`.
    pub fn has_protocol_list(&self) -> bool {
        self.protocols.as_ref().is_some_and(|p| !p.is_empty())
    }

    /// The host and its protocols. An entry in the old single-protocol form
    /// becomes one protocol: the host keeps [`HOST_KEYS`], the protocol gets
    /// every other field it has.
    pub fn split(&self) -> (AddressBookEntry, Vec<ProtocolEntry>) {
        if self.has_protocol_list() {
            let mut host = self.clone();
            let protocols = host.protocols.take().unwrap_or_default();
            host.session_type = String::new();
            return (host, protocols);
        }
        let mut flat = self.clone();
        flat.protocols = None;
        flat.normalize_jump_hosts();
        let mut host = Map::new();
        let mut settings = Map::new();
        for (k, v) in to_map(&flat) {
            if k == "type" {
                continue;
            }
            if HOST_KEYS.contains(&k.as_str()) {
                host.insert(k, v);
            } else {
                settings.insert(k, v);
            }
        }
        let host: AddressBookEntry =
            serde_json::from_value(Value::Object(host)).unwrap_or_default();
        let protocol = ProtocolEntry {
            session_type: self.session_type.clone(),
            settings,
            ..Default::default()
        };
        (host, vec![protocol])
    }

    /// The protocols in order, the primary first.
    pub fn protocol_list(&self) -> Vec<ProtocolEntry> {
        self.split().1
    }

    /// The single-type entry for one protocol: the host's fields with the
    /// protocol's on top. `None` picks the primary. An unknown name, or a
    /// protocol whose fields do not form a valid entry, is `None`.
    #[cfg(test)]
    pub fn effective(&self, protocol: Option<&str>) -> Option<AddressBookEntry> {
        let (host, protocols) = self.split();
        let p = match protocol {
            None => protocols.first(),
            Some(name) => protocols.iter().find(|p| p.name() == name),
        }?;
        effective_of(&host, p).ok()
    }

    /// Write in the old single-protocol form when nothing would be lost by
    /// it: one protocol, without a name of its own or any access rule, whose
    /// fields and the host's fall exactly where [`split`] would put them back.
    /// Such an entry stays readable by instances that predate `protocols`.
    /// Anything else is returned as it is.
    ///
    /// [`split`]: AddressBookEntry::split
    pub fn compact(self) -> AddressBookEntry {
        let Some(protocols) = self.protocols.as_ref() else {
            return self;
        };
        let [p] = protocols.as_slice() else {
            return self;
        };
        if p.name
            .as_deref()
            .is_some_and(|n| !n.is_empty() && n != p.session_type)
            || p.has_own_rule()
            || self.allowed_groups.is_some()
            || self.allowed_users.is_some()
            || p.session_type.is_empty()
        {
            return self;
        }
        let mut host = self.clone();
        host.protocols = None;
        host.session_type = String::new();
        let mut flat = to_map(&host);
        if flat.keys().any(|k| !HOST_KEYS.contains(&k.as_str())) {
            return self;
        }
        for (k, v) in non_null(p.settings.clone()) {
            if HOST_KEYS.contains(&k.as_str()) || k == "type" || k == "protocols" {
                return self;
            }
            flat.insert(k, v);
        }
        flat.insert("type".into(), Value::String(p.session_type.clone()));
        match serde_json::from_value::<AddressBookEntry>(Value::Object(flat)) {
            Ok(mut e) => {
                e.normalize_jump_hosts();
                e
            }
            Err(_) => self,
        }
    }

    /// Check an entry body. The old single-protocol form needs a `type`; the
    /// multi-protocol form needs `protocols` and no top-level `type`, each
    /// protocol of a known type, with a unique name, and fields that make a
    /// valid entry. `port` is set per protocol, never on the host.
    pub fn check_shape(&self) -> Result<(), EntryShapeError> {
        let err = |m: String| Err(EntryShapeError(m));
        let Some(protocols) = self.protocols.as_ref() else {
            if self.session_type.trim().is_empty() {
                return err("type is required (or a protocols list)".into());
            }
            // Only the known types: the type is shown in the UI and in the
            // connect page, so free text here was a stored XSS.
            if !PROTOCOL_TYPES.contains(&self.session_type.as_str()) {
                return err(format!(
                    "unknown type {:?} (use one of {})",
                    self.session_type,
                    PROTOCOL_TYPES.join(", ")
                ));
            }
            // Each value becomes a host-mode browser rule (audit 2027-01,
            // review of P18).
            crate::domain_pattern::check_all(self.allowed_domains.as_deref())
                .map_err(EntryShapeError)?;
            return Ok(());
        };
        if protocols.is_empty() {
            return err("protocols must list at least one protocol".into());
        }
        if protocols.len() > MAX_PROTOCOLS {
            return err(format!("at most {MAX_PROTOCOLS} protocols per entry"));
        }
        if !self.session_type.is_empty() {
            return err(
                "an entry with protocols has no top-level type: set type on each protocol".into(),
            );
        }
        if self.port.is_some() {
            return err("port is set per protocol, not on the host".into());
        }
        let (host, _) = self.split();
        let mut seen: Vec<&str> = Vec::new();
        for (i, p) in protocols.iter().enumerate() {
            if !PROTOCOL_TYPES.contains(&p.session_type.as_str()) {
                return err(format!(
                    "protocols[{i}]: unknown type {:?} (use one of {})",
                    p.session_type,
                    PROTOCOL_TYPES.join(", ")
                ));
            }
            for (field, n) in [("name", &p.name), ("renamed_from", &p.renamed_from)] {
                if n.as_deref().is_some_and(|n| !valid_protocol_name(n)) {
                    return err(format!(
                        "protocols[{i}]: {field} must be 1-64 letters, digits, '-', '_' or '.'"
                    ));
                }
            }
            // A link picks a protocol by name, then by type: a protocol named
            // after another type ("ssh" on an RDP protocol) would answer a
            // link that asks for that type with the wrong one.
            if PROTOCOL_TYPES.contains(&p.name()) && p.name() != p.session_type {
                return err(format!(
                    "protocols[{i}]: a {} protocol cannot be named {:?}, which is another protocol type",
                    p.session_type,
                    p.name()
                ));
            }
            if seen.contains(&p.name()) {
                return err(format!(
                    "protocols[{i}]: two protocols are named {:?}; give one a name",
                    p.name()
                ));
            }
            seen.push(p.name());
            if p.settings.contains_key("protocols") {
                return err(format!("protocols[{i}]: a protocol cannot list protocols"));
            }
            match effective_of(&host, p) {
                Err(e) => return err(format!("protocols[{i}]: {e}")),
                Ok(eff) => {
                    if let Err(e) = crate::domain_pattern::check_all(eff.allowed_domains.as_deref())
                    {
                        return err(format!("protocols[{i}]: {e}"));
                    }
                }
            }
        }
        Ok(())
    }

    /// The protocol `who` should get for `requested` (`None` for the first
    /// they may use, which is the primary unless it is closed to them): the
    /// protocol's name and its effective entry. A name that matches no
    /// protocol is tried as a type, so a link that names the type of a
    /// single-protocol entry (`&protocol=rdp`) keeps working. A protocol
    /// `who` may not use is reported as missing, so it does not show.
    pub fn pick_protocol(
        &self,
        requested: Option<&str>,
        who: Option<FolderSubject<'_>>,
    ) -> Option<(String, AddressBookEntry)> {
        let (host, protocols) = self.split();
        let allowed = |p: &&ProtocolEntry| protocol_allowed(&host, p, who);
        let p = match requested.map(str::trim).filter(|r| !r.is_empty()) {
            None => protocols.iter().find(allowed),
            // A protocol `who` may not use is skipped, as if it were not
            // there: `&protocol=ssh` falls back to the first ssh protocol
            // they may use, not to one they may not.
            Some(r) => protocols
                .iter()
                .filter(allowed)
                .find(|p| p.name() == r)
                .or_else(|| {
                    protocols
                        .iter()
                        .filter(allowed)
                        .find(|p| p.session_type == r)
                }),
        }?;
        let eff = effective_of(&host, p).ok()?;
        Some((p.name().to_string(), eff))
    }

    /// The protocols `who` may use, with their effective entries, in order.
    pub fn visible_protocols(
        &self,
        who: Option<FolderSubject<'_>>,
    ) -> Vec<(ProtocolEntry, AddressBookEntry)> {
        let (host, protocols) = self.split();
        protocols
            .into_iter()
            .filter(|p| protocol_allowed(&host, p, who))
            .filter_map(|p| effective_of(&host, &p).ok().map(|e| (p, e)))
            .collect()
    }

    /// The session types of the entry's protocols, in order (for audit).
    pub fn protocol_types(&self) -> Vec<String> {
        self.protocol_list()
            .into_iter()
            .map(|p| p.session_type)
            .collect()
    }
}

/// The effective single-type entry of `protocol` on `host`: the host's
/// fields, less `port` (never inherited), with every field the protocol sets
/// on top, an empty one included (that is how a protocol clears one).
pub fn effective_of(
    host: &AddressBookEntry,
    protocol: &ProtocolEntry,
) -> Result<AddressBookEntry, String> {
    let mut m = to_map(host);
    for k in [
        "protocols",
        "allowed_groups",
        "allowed_users",
        "type",
        "port",
    ] {
        m.remove(k);
    }
    for (k, v) in &protocol.settings {
        if v.is_null() || k == "protocols" {
            continue;
        }
        m.insert(k.clone(), v.clone());
    }
    m.insert("type".into(), Value::String(protocol.session_type.clone()));
    let mut e: AddressBookEntry =
        serde_json::from_value(Value::Object(m)).map_err(|e| e.to_string())?;
    e.normalize_jump_hosts();
    e.protocols = None;
    e.allowed_groups = None;
    e.allowed_users = None;
    Ok(e)
}

/// Keep the stored secrets an update omits, in one protocol's or the host's
/// fields: a secret the request leaves out is kept, one it sends (even
/// empty, to clear it) wins. Jump host credentials and host keys are kept
/// per hop by position, as for the host.
pub fn keep_secrets(new: &mut Map<String, Value>, old: &Map<String, Value>) {
    for k in SECRET_KEYS {
        let absent = new.get(*k).is_none_or(Value::is_null);
        if absent {
            if let Some(v) = old.get(*k).filter(|v| !v.is_null()) {
                new.insert((*k).to_string(), v.clone());
            }
        }
    }
    if let (Some(Value::Array(new_hops)), Some(Value::Array(old_hops))) =
        (new.get_mut("jump_hosts"), old.get("jump_hosts"))
    {
        for (i, hop) in new_hops.iter_mut().enumerate() {
            let (Some(hop), Some(Value::Object(old_hop))) = (hop.as_object_mut(), old_hops.get(i))
            else {
                continue;
            };
            for k in ["password", "private_key", "host_key"] {
                if hop.get(k).is_none_or(Value::is_null) {
                    if let Some(v) = old_hop.get(k).filter(|v| !v.is_null()) {
                        hop.insert(k.to_string(), v.clone());
                    }
                }
            }
        }
    }
}

/// Where one protocol of an entry sends or uses its stored secrets: the
/// fields that decide it (normalised, see [`target_of`]) and its jump hops.
/// A stored secret belongs to the target it was entered for: when this
/// changes, an update that leaves the secrets out does not carry them to
/// the new target (see [`forget_secrets_on_retarget`]).
#[derive(Debug, Clone, PartialEq)]
struct Target {
    fields: Map<String, Value>,
    hops: Vec<Hop>,
}

/// Watched fields whose removal sends the secrets nowhere new: no login
/// script types them, no site gets them filled in, and the browser runs
/// with rustguac's own policy and the system's CA certificates. Dropping
/// one is not a new target (the editor leaves out a login script it can't
/// list, for one); setting or changing one is.
const DROPPING_NARROWS: &[&str] = &[
    "login_script",
    "autofill",
    "web_policy.extra_json",
    "web_policy.ca_certs",
];

/// A jump hop as a target: its address, and the host key it is pinned to.
#[derive(Debug, Clone, PartialEq)]
struct Hop {
    host: String,
    port: u16,
    /// `None` in an update leaves the stored key in place (the merge keeps
    /// it); stored `None` accepts any key the hop presents (TOFU).
    host_key: Option<String>,
}

impl Target {
    /// Whether `self` (from an update) points where `old` (stored) did.
    /// The fields must be equal. Each hop must keep its address, and its
    /// host key unless the update leaves it out or the stored hop pinned
    /// none (pinning a key where any was accepted narrows the target).
    fn within(&self, old: &Target) -> bool {
        let fields_within = old.fields.keys().chain(self.fields.keys()).all(|k| {
            match (self.fields.get(k), old.fields.get(k)) {
                (None, Some(_)) if DROPPING_NARROWS.contains(&k.as_str()) => true,
                (new, old) => new == old,
            }
        });
        fields_within
            && self.hops.len() == old.hops.len()
            && self.hops.iter().zip(&old.hops).all(|(n, o)| n.same_hop(o))
    }
}

impl Hop {
    fn same_hop(&self, old: &Hop) -> bool {
        self.host == old.host
            && self.port == old.port
            && match (&self.host_key, &old.host_key) {
                (Some(new), Some(old)) => new.trim() == old.trim(),
                _ => true,
            }
    }
}

/// A host name as a target: DNS names are case-insensitive, and a trailing
/// dot names the same host. Empty is no host.
fn norm_host(v: Option<&str>) -> Option<String> {
    let h = v?.trim().trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty()).then_some(h)
}

/// Free text as a target: surrounding space doesn't count, and empty is the
/// same as unset (the editor leaves empty fields out).
fn norm_text(v: Option<&str>) -> Option<String> {
    let t = v?.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// `norm_text`, ignoring ASCII case (Windows domain names, auth packages,
/// RDP security modes).
fn norm_lower(v: Option<&str>) -> Option<String> {
    norm_text(v).map(|t| t.to_ascii_lowercase())
}

/// The URLs an `autofill` value fills credentials on, sorted. A value that
/// doesn't parse counts as itself.
fn autofill_urls(v: Option<&str>) -> Option<Value> {
    let raw = norm_text(v)?;
    let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(&raw) else {
        return Some(Value::String(raw));
    };
    let mut urls: Vec<String> = rows
        .iter()
        .filter_map(|r| norm_text(r.get("url").and_then(Value::as_str)))
        .collect();
    urls.sort();
    urls.dedup();
    // No URL fills nothing, as no autofill does (the editor leaves an empty
    // list out).
    (!urls.is_empty()).then(|| serde_json::json!(urls))
}

/// Where the effective single-type entry `e` sends or uses its stored
/// secrets, per session type (audit 2027-01, P6 and its review S4). A
/// field is watched when an editor changing it could have the secrets
/// sent to, or used with, somewhere else: another host, another account
/// realm, or a peer that no longer has to prove who it is. Values are
/// normalised so that an unchanged entry saved again from the editor is
/// the same target: a port left out is the type's standard port, host
/// names ignore case, empty text is unset, and a flag left out is its
/// default.
fn target_of(e: &AddressBookEntry) -> Target {
    let mut t = Map::new();
    let mut put = |k: &str, v: Option<Value>| {
        if let Some(v) = v.filter(|v| !v.is_null()) {
            t.insert(k.to_string(), v);
        }
    };
    let text = |v: &Option<String>| norm_text(v.as_deref()).map(Value::String);
    let lower = |v: &Option<String>| norm_lower(v.as_deref()).map(Value::String);
    let host = |v: &Option<String>| norm_host(v.as_deref()).map(Value::String);
    let ty = e.session_type.as_str();
    // The type decides how everything else is used.
    put("type", Some(Value::String(ty.to_string())));
    // Host and port: where the connection, and its password or key, goes.
    // A port left out is the type's standard one, as when connecting, so an
    // entry stored without a port and saved from the editor (which always
    // sends one) is the same target.
    let host_and_port = |put: &mut dyn FnMut(&str, Option<Value>)| {
        put("hostname", host(&e.hostname));
        put(
            "port",
            e.port
                .or(crate::preconnect::standard_port(ty))
                .map(Value::from),
        );
    };
    match ty {
        "ssh" | "vnc" => host_and_port(&mut put),
        "rdp" => {
            host_and_port(&mut put);
            // The account realm the password is for. With Kerberos
            // (auth_pkg), a new domain makes rustguac ask that realm's KDC
            // for a ticket with the stored password: an attacker's realm
            // gets crackable pre-authentication data. The KDC URL is where
            // that request goes.
            put("domain", lower(&e.domain));
            put("auth_pkg", lower(&e.auth_pkg));
            put("kdc_url", text(&e.kdc_url));
            // The RD Gateway gets the gateway password (and, with the same
            // account, often the main one).
            let gateway = norm_host(e.gateway_hostname.as_deref());
            if let Some(g) = gateway {
                put("gateway_hostname", Some(Value::String(g)));
                put(
                    "gateway_port",
                    Some(Value::from(e.gateway_port.unwrap_or(443))),
                );
            }
            put("gateway_domain", lower(&e.gateway_domain));
            // Security mode and certificate checking decide whether the
            // server must prove it is the one named; without them anyone
            // in the path can take the password.
            put("security", lower(&e.security));
            put(
                "ignore_cert",
                Some(Value::Bool(e.ignore_cert.unwrap_or(false))),
            );
        }
        "spice" => {
            host_and_port(&mut put);
            // With TLS the password goes to the TLS port (the plain port
            // when none is set), checked against the CA and subject given;
            // without it, in the clear.
            let tls = e.spice_tls.unwrap_or(false);
            put("spice_tls", Some(Value::Bool(tls)));
            if tls {
                put(
                    "spice_tls_port",
                    e.spice_tls_port
                        .or(e.port)
                        .or(crate::preconnect::standard_port(ty))
                        .map(Value::from),
                );
            }
            put(
                "ignore_cert",
                Some(Value::Bool(e.ignore_cert.unwrap_or(false))),
            );
            put("spice_ca_cert", text(&e.spice_ca_cert));
            put("spice_cert_subject", text(&e.spice_cert_subject));
            // The proxy the connection (password included) goes through.
            put("spice_proxy", text(&e.spice_proxy));
        }
        "proxmox" => {
            // The API token goes to this URL; node and VM choose the
            // console it opens with it. Certificate checking decides
            // whether the URL's host must prove who it is.
            put("proxmox_url", text(&e.proxmox_url));
            put("proxmox_node", text(&e.proxmox_node));
            put("proxmox_vmid", e.proxmox_vmid.map(Value::from));
            put(
                "proxmox_verify_tls",
                Some(Value::Bool(e.proxmox_verify_tls.unwrap_or(true))),
            );
        }
        "web" => {
            // The page the browser opens.
            put("url", text(&e.url));
            // The sites the browser fills the username and password in on.
            put("autofill", autofill_urls(e.autofill.as_deref()));
            // The sites the browser may reach: with more of them, a page
            // the login script or autofill visits can send the
            // credentials on.
            let mut domains: Vec<String> = e
                .allowed_domains
                .iter()
                .flatten()
                .filter_map(|d| norm_host(Some(d)))
                .collect();
            domains.sort();
            domains.dedup();
            if !domains.is_empty() {
                put("allowed_domains", Some(serde_json::json!(domains)));
            }
            // Extra browser policy can send traffic through a proxy of
            // its own or change password handling; CA certificates make
            // the browser trust another server as the site.
            if let Some(p) = &e.web_policy {
                put("web_policy.extra_json", text(&p.extra_json));
                put("web_policy.ca_certs", text(&p.ca_certs));
            }
            // The script that types the credentials into the page.
            put("login_script", text(&e.login_script));
            // Where the browser's traffic goes (an upstream proxy, or
            // direct), whether rustguac's filter enforces allowed_domains
            // on it, and whether the browser runs in a container behind
            // that proxy or on the host.
            put("web_proxy", text(&e.web_proxy));
            put("web_proxy_filter", e.web_proxy_filter.map(Value::Bool));
            put("web_mode", lower(&e.web_mode));
        }
        // The image the container password is used in. Changing the
        // image or its environment needs a full admin anyway
        // (audit 2027-01, F-P6).
        "vdi" => put("container_image", text(&e.container_image)),
        // A type this version doesn't know: everything that could be an
        // address.
        _ => {
            host_and_port(&mut put);
            put("url", text(&e.url));
        }
    }
    let hops = e
        .jump_hosts
        .iter()
        .flatten()
        .map(|h| Hop {
            host: norm_host(Some(&h.hostname)).unwrap_or_default(),
            port: h.port,
            host_key: norm_text(h.host_key.as_deref()),
        })
        .collect();
    Target { fields: t, hops }
}

/// Where each protocol of `e` sends its secrets, with what it inherits
/// from the host resolved. `None` for a protocol whose fields don't
/// resolve, which is a target of its own.
fn targets(e: &AddressBookEntry) -> Vec<Option<Target>> {
    let (host, protocols) = e.split();
    protocols
        .iter()
        .map(|p| effective_of(&host, p).ok().map(|eff| target_of(&eff)))
        .collect()
}

/// Whether `new` sends secrets anywhere `old` did not: a protocol whose
/// target (see [`target_of`]) is not one of the stored entry's.
pub fn retargets(new: &AddressBookEntry, old: &AddressBookEntry) -> bool {
    let before: Vec<Target> = targets(old).into_iter().flatten().collect();
    targets(new).iter().any(|t| match t {
        Some(t) => !before.iter().any(|o| t.within(o)),
        None => true,
    })
}

/// A jump hop's stored address and host key from its JSON.
fn hop_of(v: &Value) -> Hop {
    Hop {
        host: norm_host(v.get("hostname").and_then(Value::as_str)).unwrap_or_default(),
        port: v
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(22),
        host_key: norm_text(v.get("host_key").and_then(Value::as_str)),
    }
}

/// `old` without the secrets an update of it to `new` must not keep,
/// because `new` points somewhere else (audit 2027-01, P6): otherwise
/// someone who may edit entries, but not see their secrets, could repoint
/// an entry at a host they run and collect its password. Every host and
/// protocol secret goes; a jump hop keeps its credentials and host key only
/// where the hop at the same position is still the same hop (address, and
/// host key if the update sends one).
///
/// Fails closed: an entry that can't be rebuilt without its secrets is an
/// error, never `old` with them (audit 2027-01, S4).
pub fn forget_secrets_on_retarget(
    new: &AddressBookEntry,
    old: &AddressBookEntry,
) -> Result<AddressBookEntry, String> {
    let mut stored = Value::Object(to_map(old));
    let fresh = Value::Object(to_map(new));
    fn strip(level: &mut Map<String, Value>, new_level: Option<&Map<String, Value>>) {
        for k in SECRET_KEYS {
            level.remove(*k);
        }
        let new_hops: Vec<Hop> = match new_level.and_then(|n| n.get("jump_hosts")) {
            Some(Value::Array(hops)) => hops.iter().map(hop_of).collect(),
            _ => Vec::new(),
        };
        if let Some(Value::Array(hops)) = level.get_mut("jump_hosts") {
            for (i, hop) in hops.iter_mut().enumerate() {
                let same = new_hops.get(i).is_some_and(|n| n.same_hop(&hop_of(hop)));
                if let (false, Some(hop)) = (same, hop.as_object_mut()) {
                    for k in ["password", "private_key", "host_key"] {
                        hop.remove(k);
                    }
                }
            }
        }
        level.remove("jump_password");
        level.remove("jump_private_key");
    }
    let new_protocols: Vec<Map<String, Value>> = match fresh.get("protocols") {
        Some(Value::Array(ps)) => ps.iter().filter_map(|p| p.as_object().cloned()).collect(),
        _ => Vec::new(),
    };
    if let Value::Object(top) = &mut stored {
        strip(top, fresh.as_object());
        if let Some(Value::Array(ps)) = top.get_mut("protocols") {
            for p in ps.iter_mut().filter_map(Value::as_object_mut) {
                let name = p.get("name").or_else(|| p.get("type")).cloned();
                let counterpart = new_protocols
                    .iter()
                    .find(|n| n.get("name").or_else(|| n.get("type")).cloned() == name);
                strip(p, counterpart);
            }
        }
    }
    serde_json::from_value(stored).map_err(|e| e.to_string())
}

/// The image and environment of each VDI protocol of `e`, with what it
/// inherits from the host resolved: (image, environment), either `None`
/// when unset or empty. A protocol whose fields don't resolve is
/// `Err`, which no other setup matches.
#[allow(clippy::type_complexity)]
fn container_setups(
    e: &AddressBookEntry,
) -> Vec<
    Result<
        (
            Option<String>,
            Option<std::collections::BTreeMap<String, String>>,
        ),
        (),
    >,
> {
    let (host, protocols) = e.split();
    protocols
        .iter()
        .filter_map(|p| match effective_of(&host, p) {
            Ok(eff) if eff.session_type == "vdi" => Some(Ok((
                norm_text(eff.container_image.as_deref()),
                eff.container_env
                    .filter(|m| !m.is_empty())
                    .map(|m| m.into_iter().collect()),
            ))),
            Ok(_) => None,
            Err(_) => (p.session_type == "vdi").then_some(Err(())),
        })
        .collect()
}

/// Whether `new` sets a VDI protocol's `container_image` or
/// `container_env` to something `old` (the stored entry, if any) does not
/// have. The image is what runs, and the environment goes into a container
/// whose entrypoint runs as root (`BASH_ENV` alone runs a command): either
/// is root in the desktop of everyone who uses the entry, with their home
/// directory mounted. Connection editors are not admin-equivalent, so only
/// a full admin may set or change them (audit 2027-01, F-P6).
///
/// Unchanged values pass, so an editor can save an entry again, rename or
/// add a protocol with the same setup, or drop the image or environment
/// (the site's default image and no extra environment are the admin's
/// own). A VDI protocol passes when some stored VDI protocol has its image
/// (or it has none) and its environment (or it has none).
pub fn changes_container_setup(new: &AddressBookEntry, old: Option<&AddressBookEntry>) -> bool {
    let before: Vec<_> = old
        .map(container_setups)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect();
    container_setups(new).into_iter().any(|setup| match setup {
        Ok((None, None)) => false,
        Ok((image, env)) => !before.iter().any(|(old_image, old_env)| {
            (image.is_none() || image == *old_image) && (env.is_none() || env == *old_env)
        }),
        Err(()) => true,
    })
}

/// Whether `e` sets a VDI protocol's image or environment at all.
pub fn sets_container_setup(e: &AddressBookEntry) -> bool {
    changes_container_setup(e, None)
}

/// Whether `e` stores a working secret anywhere: a [`SECRET_KEYS`] field of
/// the host or of a protocol, or a jump hop's password or private key. A
/// `$variable` reference is not one: it is filled in from the connecting
/// user's own credentials, so it carries nothing to whoever can use the
/// entry. Relocating an entry that stores secrets into a folder with a
/// different audience needs folders.manage_access (audit 2027-01, P4).
pub fn has_stored_secrets(e: &AddressBookEntry) -> bool {
    fn secret(v: Option<&Value>) -> bool {
        v.and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty() && !crate::vault::is_credential_variable(s))
    }
    fn level(m: &Map<String, Value>) -> bool {
        SECRET_KEYS.iter().any(|k| secret(m.get(*k)))
            || secret(m.get("jump_password"))
            || secret(m.get("jump_private_key"))
            || m.get("jump_hosts")
                .and_then(Value::as_array)
                .is_some_and(|hops| {
                    hops.iter()
                        .any(|h| secret(h.get("password")) || secret(h.get("private_key")))
                })
    }
    let top = to_map(e);
    level(&top)
        || top
            .get("protocols")
            .and_then(Value::as_array)
            .is_some_and(|ps| ps.iter().filter_map(Value::as_object).any(level))
}

/// One level's own fields (the host's, or a protocol's overrides) as an
/// admin's editor may see them: every secret replaced by a `has_<field>`
/// flag (an empty one, which clears an inherited secret, is kept as it is),
/// jump hosts without their credentials and with the host key as its
/// fingerprint. For connection editors only.
pub fn editor_settings(settings: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in settings {
        if v.is_null() {
            continue;
        }
        if SECRET_KEYS.contains(&k.as_str()) {
            match v.as_str() {
                Some("") => {
                    out.insert(k.clone(), Value::String(String::new()));
                }
                _ => {
                    out.insert(format!("has_{k}"), Value::Bool(true));
                }
            }
            continue;
        }
        if k == "jump_hosts" {
            let hops: Vec<Value> = v
                .as_array()
                .map(|hops| {
                    hops.iter()
                        .map(|h| {
                            let mut o = Map::new();
                            for f in ["hostname", "port", "username"] {
                                if let Some(x) = h.get(f) {
                                    o.insert(f.into(), x.clone());
                                }
                            }
                            if let Some(fp) = h
                                .get("host_key")
                                .and_then(Value::as_str)
                                .and_then(|k| crate::tunnel::fingerprint_openssh_key(k).ok())
                            {
                                o.insert("host_key_fingerprint".into(), Value::String(fp));
                            }
                            for f in ["password", "private_key"] {
                                if h.get(f)
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.is_empty())
                                {
                                    o.insert(format!("has_{f}"), Value::Bool(true));
                                }
                            }
                            Value::Object(o)
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.insert(k.clone(), Value::Array(hops));
            continue;
        }
        // Legacy single jump host fields never reach here (normalised), but
        // their secrets must not either.
        if k == "jump_password" || k == "jump_private_key" {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    Value::Object(out)
}

/// The host's own fields, for [`editor_settings`].
pub fn host_settings(host: &AddressBookEntry) -> Map<String, Value> {
    let mut m = to_map(host);
    for k in ["protocols", "type", "allowed_groups", "allowed_users"] {
        m.remove(k);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(v: Value) -> AddressBookEntry {
        serde_json::from_value(v).unwrap()
    }

    fn who<'a>(email: Option<&'a str>, groups: &'a [String]) -> FolderSubject<'a> {
        FolderSubject { email, groups }
    }

    /// An entry in the old single-protocol form with every kind of field.
    fn legacy_rdp() -> Value {
        json!({
            "type": "rdp", "hostname": "10.0.0.10", "port": 3390,
            "username": "Administrator", "password": "pw", "domain": "CORP",
            "security": "nla", "ignore_cert": true, "display_name": "server01",
            "prompt_credentials": false, "banner": "Authorised use only",
            "enable_recording": true, "max_recordings": 5,
            "jump_hosts": [{"hostname": "bastion", "port": 22, "username": "j", "password": "jp"}],
            "wol_send_packet": true, "wol_mac_addr": "00:11:22:33:44:55",
            "external_id": "netbox:device:7", "allow_sharing": true,
            "fullscreen_on_connect": true, "disable_copy": true
        })
    }

    #[test]
    fn a_legacy_entry_reads_as_one_protocol_with_its_credentials() {
        let e = entry(legacy_rdp());
        let (host, protocols) = e.split();
        assert_eq!(protocols.len(), 1);
        let p = &protocols[0];
        assert_eq!(p.session_type, "rdp");
        assert_eq!(p.name(), "rdp");
        assert_eq!(p.settings["port"], json!(3390));
        assert_eq!(p.settings["password"], json!("pw"));
        assert_eq!(p.settings["username"], json!("Administrator"));
        assert!(p.settings.get("hostname").is_none());
        assert_eq!(host.hostname.as_deref(), Some("10.0.0.10"));
        assert_eq!(host.display_name.as_deref(), Some("server01"));
        assert_eq!(host.external_id.as_deref(), Some("netbox:device:7"));
        assert_eq!(host.banner.as_deref(), Some("Authorised use only"));
        assert_eq!(host.wol_send_packet, Some(true));
        assert_eq!(host.password, None, "credentials stay with the protocol");
        assert_eq!(host.username, None);
    }

    #[test]
    fn a_legacy_entry_resolves_to_exactly_itself() {
        // Back-compat: the effective entry of item 0 of a stored flat entry
        // is the stored entry, field for field.
        for v in [
            legacy_rdp(),
            json!({"type": "ssh", "hostname": "h", "port": 22}),
            json!({"type": "web", "url": "https://x/", "allowed_domains": []}),
            json!({"type": "ssh", "hostname": "h", "jump_host": "b", "jump_password": "x"}),
            json!({"type": "vdi", "container_image": "img", "container_env": {"A": "1"}}),
        ] {
            let mut stored = entry(v.clone());
            stored.normalize_jump_hosts();
            let eff = stored.effective(None).unwrap();
            assert_eq!(
                serde_json::to_value(&eff).unwrap(),
                serde_json::to_value(&stored).unwrap(),
                "{v}"
            );
            assert!(stored.effective(Some(&stored.session_type)).is_some());
        }
    }

    #[test]
    fn a_legacy_entry_round_trips_through_compact_unchanged() {
        let stored = entry(legacy_rdp());
        let (host, protocols) = stored.split();
        let mut rebuilt = host;
        rebuilt.protocols = Some(protocols);
        let compacted = rebuilt.compact();
        assert!(compacted.protocols.is_none(), "written in the old form");
        let mut expect = stored.clone();
        expect.normalize_jump_hosts();
        assert_eq!(
            serde_json::to_value(&compacted).unwrap(),
            serde_json::to_value(&expect).unwrap()
        );
    }

    #[test]
    fn compact_keeps_the_new_form_when_the_old_one_would_lose_something() {
        // Two protocols.
        let two = entry(json!({"hostname": "h", "protocols": [{"type": "ssh"}, {"type": "rdp"}]}));
        assert!(two.compact().has_protocol_list());
        // A host default the old form would move into the protocol.
        let host_user =
            entry(json!({"hostname": "h", "username": "u", "protocols": [{"type": "ssh"}]}));
        assert!(host_user.compact().has_protocol_list());
        // A protocol override of a host field.
        let cleared =
            entry(json!({"hostname": "h", "protocols": [{"type": "web", "hostname": ""}]}));
        assert!(cleared.compact().has_protocol_list());
        // Access rules, which an older instance would ignore.
        let acl = entry(
            json!({"hostname": "h", "allowed_groups": ["ops"], "protocols": [{"type": "ssh"}]}),
        );
        assert!(acl.compact().has_protocol_list());
        let pacl =
            entry(json!({"hostname": "h", "protocols": [{"type": "ssh", "allowed_users": []}]}));
        assert!(pacl.compact().has_protocol_list());
        // A name of its own.
        let named =
            entry(json!({"hostname": "h", "protocols": [{"type": "ssh", "name": "ssh-alt"}]}));
        assert!(named.compact().has_protocol_list());
        // But a plain single protocol is written the old way.
        let plain = entry(json!({"hostname": "h", "display_name": "d",
            "protocols": [{"type": "ssh", "port": 2222, "username": "u", "name": "ssh"}]}))
        .compact();
        assert!(!plain.has_protocol_list());
        assert_eq!(plain.session_type, "ssh");
        assert_eq!(plain.port, Some(2222));
        assert_eq!(plain.username.as_deref(), Some("u"));
        assert_eq!(plain.hostname.as_deref(), Some("h"));
    }

    #[test]
    fn protocols_inherit_override_and_clear_host_fields() {
        let e = entry(json!({
            "hostname": "10.0.0.10", "username": "Administrator", "display_name": "server01",
            "password": "host-pw",
            "protocols": [
                {"type": "rdp", "port": 3389},
                {"type": "ssh", "port": 22, "username": "admin"},
                {"type": "web", "url": "https://10.0.0.10/", "hostname": "", "password": ""}
            ]
        }));
        let rdp = e.effective(None).unwrap();
        assert_eq!(rdp.session_type, "rdp");
        assert_eq!(rdp.hostname.as_deref(), Some("10.0.0.10"));
        assert_eq!(rdp.username.as_deref(), Some("Administrator"));
        assert_eq!(rdp.password.as_deref(), Some("host-pw"));
        assert_eq!(rdp.port, Some(3389));
        let ssh = e.effective(Some("ssh")).unwrap();
        assert_eq!(ssh.username.as_deref(), Some("admin"));
        assert_eq!(ssh.password.as_deref(), Some("host-pw"));
        assert_eq!(ssh.display_name.as_deref(), Some("server01"));
        let web = e.effective(Some("web")).unwrap();
        assert_eq!(web.hostname.as_deref(), Some(""));
        assert_eq!(web.password.as_deref(), Some(""));
        assert!(!crate::vault::entry_has_own_credentials(&web));
        assert_eq!(web.url.as_deref(), Some("https://10.0.0.10/"));
        assert!(e.effective(Some("vnc")).is_none());
    }

    #[test]
    fn port_is_never_inherited_so_a_protocol_gets_its_standard_port() {
        // A host-level port is refused on write, but even if one is stored
        // it never reaches a protocol: an SSH protocol without a port must
        // not dial the RDP port.
        let e = entry(json!({"hostname": "h", "port": 3389,
            "protocols": [{"type": "rdp", "port": 3390}, {"type": "ssh"}]}));
        assert_eq!(e.effective(Some("rdp")).unwrap().port, Some(3390));
        assert_eq!(
            e.effective(Some("ssh")).unwrap().port,
            None,
            "session default: 22"
        );
        assert!(e.check_shape().is_err());
    }

    #[test]
    fn check_shape_accepts_both_forms_and_refuses_a_muddle() {
        assert!(entry(legacy_rdp()).check_shape().is_ok());
        assert!(entry(json!({"hostname": "h", "protocols": [{"type": "ssh"}, {"type": "ssh", "name": "ssh-2222", "port": 2222}]}))
            .check_shape()
            .is_ok());
        for bad in [
            json!({"hostname": "h"}),
            json!({"hostname": "h", "protocols": []}),
            json!({"type": "ssh", "protocols": [{"type": "ssh"}]}),
            json!({"protocols": [{"type": "telnet"}]}),
            json!({"protocols": [{"type": "ssh"}, {"type": "ssh"}]}),
            json!({"protocols": [{"type": "ssh", "name": "has space"}]}),
            json!({"protocols": [{"type": "ssh", "port": "twenty-two"}]}),
            json!({"protocols": [{"type": "ssh", "protocols": []}]}),
            json!({"hostname": "h", "type": "telnet"}),
            json!({"hostname": "h", "type": "ssh\"><img src=x onerror=alert(1)>"}),
        ] {
            assert!(entry(bad.clone()).check_shape().is_err(), "{bad}");
        }
        for t in PROTOCOL_TYPES {
            assert!(
                entry(json!({"hostname": "h", "type": t}))
                    .check_shape()
                    .is_ok(),
                "{t}"
            );
        }
    }

    /// Audit 2027-01, review of P18: allowed_domains values become host-mode
    /// browser rules, so a save refuses any that is not a domain name, in
    /// the flat form, on the host and on a protocol.
    #[test]
    fn check_shape_refuses_allowed_domains_that_are_not_domains() {
        let url = "https://x.test/";
        for good in [
            json!({"type": "web", "url": url, "allowed_domains": ["x.test", "*.corp.test", ""]}),
            json!({"url": url, "allowed_domains": ["x.test"], "protocols": [{"type": "web"}]}),
            json!({"url": url, "protocols": [{"type": "web", "allowed_domains": ["10.0.0.5"]}]}),
        ] {
            assert!(entry(good.clone()).check_shape().is_ok(), "{good}");
        }
        for d in ["*", "127.0.0.?", "a.com, EXCLUDE *"] {
            for bad in [
                json!({"type": "web", "url": url, "allowed_domains": ["x.test", d]}),
                json!({"url": url, "allowed_domains": [d], "protocols": [{"type": "web"}]}),
                json!({"url": url, "protocols": [{"type": "web"}, {"type": "web", "name": "w2", "allowed_domains": [d]}]}),
            ] {
                let err = entry(bad.clone()).check_shape().unwrap_err().to_string();
                assert!(err.contains("allowed_domains"), "{bad}: {err}");
            }
        }
    }

    /// Matt's table on #296: a host rule and a protocol rule, each allowing
    /// or denying the user. The entry also has a protocol without a rule of
    /// its own, which follows the host. The host is visible when any
    /// protocol is.
    #[test]
    fn host_and_protocol_rules_follow_the_table() {
        let groups = vec!["ops".to_string()];
        let me = who(Some("me@example.com"), &groups);
        let rule = |allow: bool| {
            if allow {
                json!(["ops"])
            } else {
                json!(["finance"])
            }
        };
        for (host_allow, proto_allow, host_visible, proto_visible) in [
            (true, true, true, true),
            (true, false, true, false),
            (false, true, true, true),
            (false, false, false, false),
        ] {
            let e = entry(json!({
                "hostname": "h", "allowed_groups": rule(host_allow),
                "protocols": [
                    {"type": "ssh", "allowed_groups": rule(proto_allow)},
                    {"type": "rdp"}
                ]
            }));
            let visible: Vec<String> = e
                .visible_protocols(Some(me))
                .into_iter()
                .map(|(p, _)| p.name().to_string())
                .collect();
            let case = format!("host {host_allow} proto {proto_allow}");
            assert_eq!(!visible.is_empty(), host_visible, "host visible: {case}");
            assert_eq!(
                visible.contains(&"ssh".to_string()),
                proto_visible,
                "{case}"
            );
            assert_eq!(
                visible.contains(&"rdp".to_string()),
                host_allow,
                "inherits: {case}"
            );
            assert_eq!(
                e.pick_protocol(Some("ssh"), Some(me)).is_some(),
                proto_visible,
                "{case}"
            );
            // A connection editor sees and may use everything.
            assert_eq!(e.visible_protocols(None).len(), 2);
            assert!(e.pick_protocol(Some("ssh"), None).is_some());
        }
    }

    #[test]
    fn rules_inherit_from_the_host_and_then_the_folder() {
        let none: Vec<String> = vec![];
        let ops = vec!["ops".to_string()];
        let alice = who(Some("Alice@Example.com"), &none);
        let bob = who(Some("bob@example.com"), &ops);
        // No rule anywhere: everyone who can open the folder.
        let open = entry(json!({"hostname": "h", "protocols": [{"type": "ssh"}]}));
        assert_eq!(open.visible_protocols(Some(alice)).len(), 1);
        // Host rule by user, matched without regard to case; protocols inherit it.
        let host_rule = entry(
            json!({"hostname": "h", "allowed_users": ["alice@example.com"],
            "protocols": [{"type": "ssh"}, {"type": "rdp"}]}),
        );
        assert_eq!(host_rule.visible_protocols(Some(alice)).len(), 2);
        assert_eq!(host_rule.visible_protocols(Some(bob)).len(), 0);
        // An empty rule of its own opens a protocol to the whole folder.
        let reopened = entry(
            json!({"hostname": "h", "allowed_users": ["alice@example.com"],
            "protocols": [{"type": "ssh"}, {"type": "web", "allowed_groups": [], "allowed_users": []}]}),
        );
        let bob_sees: Vec<String> = reopened
            .visible_protocols(Some(bob))
            .into_iter()
            .map(|(p, _)| p.name().to_string())
            .collect();
        assert_eq!(bob_sees, ["web"]);
        // The primary is the first protocol the user may use.
        let (name, eff) = reopened.pick_protocol(None, Some(bob)).unwrap();
        assert_eq!((name.as_str(), eff.session_type.as_str()), ("web", "web"));
        let (name, _) = reopened.pick_protocol(None, Some(alice)).unwrap();
        assert_eq!(name, "ssh");
        // A legacy entry has no rules: unchanged access.
        assert!(entry(legacy_rdp()).pick_protocol(None, Some(bob)).is_some());
    }

    #[test]
    fn pick_protocol_falls_back_from_name_to_type() {
        let e = entry(json!({"hostname": "h", "protocols": [
            {"type": "ssh", "name": "ssh-2222", "port": 2222}, {"type": "rdp"}]}));
        assert_eq!(
            e.pick_protocol(Some("ssh-2222"), None).unwrap().0,
            "ssh-2222"
        );
        assert_eq!(e.pick_protocol(Some("ssh"), None).unwrap().0, "ssh-2222");
        assert_eq!(e.pick_protocol(Some("rdp"), None).unwrap().0, "rdp");
        assert_eq!(e.pick_protocol(Some(""), None).unwrap().0, "ssh-2222");
        assert!(e.pick_protocol(Some("vnc"), None).is_none());
        // The fallback skips a protocol the user may not use.
        let groups = vec!["ops".to_string()];
        let me = who(Some("me@example.com"), &groups);
        let ruled = entry(json!({"hostname": "h", "protocols": [
            {"type": "ssh", "name": "ssh-a", "allowed_groups": ["finance"]},
            {"type": "ssh", "name": "ssh-b", "allowed_groups": ["ops"]}]}));
        assert_eq!(
            ruled.pick_protocol(Some("ssh"), Some(me)).unwrap().0,
            "ssh-b"
        );
        assert!(ruled.pick_protocol(Some("ssh-a"), Some(me)).is_none());
        // An old quick link naming the type of a single-protocol entry.
        assert_eq!(
            entry(legacy_rdp())
                .pick_protocol(Some("rdp"), None)
                .unwrap()
                .0,
            "rdp"
        );
    }

    #[test]
    fn keep_secrets_keeps_what_the_update_omits() {
        let old = json!({"password": "p", "private_key": "k", "proxmox_token_secret": "t",
            "jump_hosts": [{"hostname": "b", "username": "j", "password": "jp", "host_key": "hk"}]});
        let mut new = json!({"username": "u", "private_key": "",
            "jump_hosts": [{"hostname": "b", "username": "j"}]});
        keep_secrets(new.as_object_mut().unwrap(), old.as_object().unwrap());
        assert_eq!(new["password"], json!("p"));
        assert_eq!(new["private_key"], json!(""), "an empty one clears");
        assert_eq!(new["proxmox_token_secret"], json!("t"));
        assert_eq!(new["jump_hosts"][0]["password"], json!("jp"));
        assert_eq!(new["jump_hosts"][0]["host_key"], json!("hk"));
    }

    #[test]
    fn a_protocol_cannot_be_named_after_another_type() {
        let bad = entry(json!({
            "hostname": "h",
            "protocols": [{"type": "rdp", "name": "ssh"}]
        }));
        assert!(bad
            .check_shape()
            .unwrap_err()
            .0
            .contains("another protocol type"));
        let fine = entry(json!({
            "hostname": "h",
            "protocols": [{"type": "ssh", "name": "ssh"}, {"type": "ssh", "name": "ssh-2222", "port": 2222}]
        }));
        assert!(fine.check_shape().is_ok());
    }

    #[test]
    fn a_protocol_keeps_only_real_entry_fields() {
        let e = entry(json!({
            "hostname": "h",
            "protocols": [{
                "type": "ssh",
                "username": "root",
                "ignore_cert": false,
                "passwd": "typo-secret",
                "has_password": true
            }]
        }));
        let p = &e.protocol_list()[0];
        assert_eq!(p.settings["username"], json!("root"));
        assert_eq!(
            p.settings["ignore_cert"],
            json!(false),
            "a false override is a real field"
        );
        assert!(
            p.settings.get("passwd").is_none(),
            "an unknown key is not kept"
        );
        assert!(
            p.settings.get("has_password").is_none(),
            "an echoed flag is not kept"
        );
        for f in [
            "hostname",
            "password",
            "gateway_password",
            "jump_hosts",
            "protocols",
        ] {
            assert!(entry_fields().contains(&f), "{f} is an entry field");
        }
    }

    #[test]
    fn editor_settings_never_carry_a_secret() {
        let s = json!({"username": "u", "password": "p", "private_key": "", "container_password": "c",
            "jump_hosts": [{"hostname": "b", "port": 22, "username": "j", "password": "jp", "private_key": "k"}]});
        let out = editor_settings(s.as_object().unwrap());
        let text = out.to_string();
        for secret in ["\"p\"", "\"c\"", "jp", "\"k\""] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert_eq!(out["has_password"], json!(true));
        assert_eq!(out["has_container_password"], json!(true));
        assert_eq!(
            out["private_key"],
            json!(""),
            "a cleared secret shows as cleared"
        );
        assert_eq!(out["jump_hosts"][0]["has_password"], json!(true));
        assert_eq!(out["username"], json!("u"));
    }

    /// `base` with `change` merged over its top level (a `null` removes a
    /// field).
    fn with(base: &Value, change: Value) -> AddressBookEntry {
        let mut v = base.clone();
        for (k, x) in change.as_object().unwrap() {
            if x.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = x.clone();
            }
        }
        entry(v)
    }

    // audit 2027-01, S4(a): the editor always sends a port (its field
    // defaults to the type's standard one) and may spell the host in
    // another case. An entry stored without a port, saved again unchanged,
    // is not a new target and keeps its password.
    #[test]
    fn a_plain_resave_is_not_a_new_target() {
        for (ty, port) in [("ssh", 22), ("rdp", 3389), ("vnc", 5900), ("spice", 5900)] {
            let stored = entry(json!({"type": ty, "hostname": "Web01.Corp.", "password": "pw"}));
            let resaved = entry(json!({"type": ty, "hostname": "web01.corp", "port": port}));
            assert!(!retargets(&resaved, &stored), "{ty}");
            let moved = entry(json!({"type": ty, "hostname": "web01.corp", "port": port + 1}));
            assert!(retargets(&moved, &stored), "{ty}");
            let elsewhere = entry(json!({"type": ty, "hostname": "evil.corp", "port": port}));
            assert!(retargets(&elsewhere, &stored), "{ty}");
        }
        // The same in the multi-protocol form: a protocol never inherits a
        // port, so none means the standard one there too.
        let stored = entry(json!({
            "hostname": "h", "password": "pw",
            "protocols": [{"type": "rdp"}, {"type": "ssh", "name": "ssh-2222", "port": 2222}]
        }));
        let resaved = entry(json!({
            "hostname": "H",
            "protocols": [{"type": "rdp", "port": 3389}, {"type": "ssh", "name": "ssh-2222", "port": 2222}]
        }));
        assert!(!retargets(&resaved, &stored));
    }

    // audit 2027-01, S4(b): every field that decides where a type sends or
    // uses its stored secrets is watched. For each: the stored entry saved
    // as the editor would send it is not a new target, and each change is.
    #[test]
    fn every_watched_field_is_a_new_target() {
        struct Case {
            base: Value,
            same: Vec<Value>,
            changed: Vec<Value>,
        }
        let cases = [
            Case {
                base: json!({"type": "ssh", "hostname": "h", "port": 22,
                    "jump_hosts": [{"hostname": "jump", "port": 22, "username": "u",
                                    "password": "jpw", "host_key": "ssh-ed25519 AAAA1"}]}),
                same: vec![
                    json!({"hostname": "H"}),
                    json!({"port": null}),
                    // The editor never sends the pinned key: the merge keeps it.
                    json!({"jump_hosts": [{"hostname": "JUMP", "username": "u"}]}),
                ],
                changed: vec![
                    json!({"hostname": "h2"}),
                    json!({"port": 2222}),
                    json!({"jump_hosts": [{"hostname": "jump2", "port": 22, "username": "u"}]}),
                    json!({"jump_hosts": [{"hostname": "jump", "port": 2222, "username": "u"}]}),
                    json!({"jump_hosts": [{"hostname": "jump", "username": "u",
                                           "host_key": "ssh-ed25519 EVIL"}]}),
                    json!({"jump_hosts": []}),
                ],
            },
            Case {
                base: json!({"type": "vnc", "hostname": "h"}),
                same: vec![json!({"port": 5900})],
                changed: vec![json!({"hostname": "h2"}), json!({"port": 5901})],
            },
            Case {
                base: json!({"type": "rdp", "hostname": "h", "domain": "CORP",
                    "auth_pkg": "kerberos", "kdc_url": "https://dc.corp/KdcProxy",
                    "gateway_hostname": "gw.corp", "gateway_domain": "CORP",
                    "security": "nla"}),
                same: vec![
                    json!({"domain": " corp "}),
                    json!({"gateway_port": 443, "gateway_hostname": "GW.corp"}),
                    json!({"ignore_cert": false, "port": 3389}),
                    json!({"gateway_username": "other", "username": "other"}),
                ],
                changed: vec![
                    json!({"domain": "EVIL.TEST"}),
                    json!({"domain": null}),
                    json!({"auth_pkg": "ntlm"}),
                    json!({"auth_pkg": null}),
                    json!({"kdc_url": "https://evil.test/KdcProxy"}),
                    json!({"gateway_hostname": "evil.test"}),
                    json!({"gateway_hostname": null}),
                    json!({"gateway_port": 4443}),
                    json!({"gateway_domain": "EVIL"}),
                    json!({"security": "rdp"}),
                    json!({"ignore_cert": true}),
                ],
            },
            Case {
                base: json!({"type": "spice", "hostname": "h", "spice_tls": true,
                    "spice_ca_cert": "-----BEGIN CERTIFICATE-----A",
                    "spice_cert_subject": "CN=h", "spice_proxy": "http://p:3128"}),
                same: vec![
                    json!({"spice_tls_port": 5900, "ignore_cert": false}),
                    json!({"spice_cert_subject": "CN=h "}),
                ],
                changed: vec![
                    json!({"spice_tls": false}),
                    json!({"spice_tls_port": 5901}),
                    json!({"ignore_cert": true}),
                    json!({"spice_ca_cert": "-----BEGIN CERTIFICATE-----B"}),
                    json!({"spice_ca_cert": null}),
                    json!({"spice_cert_subject": "CN=evil"}),
                    json!({"spice_proxy": "http://evil:3128"}),
                    json!({"spice_proxy": null}),
                ],
            },
            Case {
                base: json!({"type": "proxmox", "proxmox_url": "https://pve:8006",
                    "proxmox_node": "n1", "proxmox_vmid": 100}),
                same: vec![
                    json!({"proxmox_verify_tls": true, "proxmox_url": " https://pve:8006 "}),
                ],
                changed: vec![
                    json!({"proxmox_url": "https://evil:8006"}),
                    json!({"proxmox_node": "n2"}),
                    json!({"proxmox_vmid": 101}),
                    json!({"proxmox_verify_tls": false}),
                ],
            },
            Case {
                base: json!({"type": "web", "url": "https://app.corp/",
                    "autofill": "[{\"url\":\"https://app.corp/login\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"},{\"url\":\"https://sso.corp/\"}]",
                    "allowed_domains": ["app.corp", "sso.corp"],
                    "web_policy": {"kiosk": true, "ca_certs": "PEM-A", "extra_json": "{\"a\":1}"},
                    "login_script": "login.sh", "web_proxy": "corp-proxy",
                    "web_proxy_filter": true, "web_mode": "container"}),
                same: vec![
                    // Other autofill fields and order, domain case and order,
                    // kiosk and URL lists.
                    json!({"autofill": "[{\"url\":\"https://sso.corp/\"},{\"url\":\"https://app.corp/login\",\"username\":\"$PASSWORD\"}]"}),
                    json!({"allowed_domains": ["SSO.corp", "app.corp", " app.corp"]}),
                    json!({"web_policy": {"kiosk": false, "url_blocklist": ["x"],
                                          "ca_certs": "PEM-A\n", "extra_json": "{\"a\":1}"}}),
                    json!({"browser": "firefox"}),
                    // Dropping what fills or types the credentials, or the
                    // extra policy and CAs, sends them nowhere new.
                    json!({"login_script": null, "autofill": null, "web_policy": null}),
                ],
                changed: vec![
                    json!({"url": "https://evil.test/"}),
                    json!({"autofill": "[{\"url\":\"https://evil.test/\",\"password\":\"$PASSWORD\"}]"}),
                    json!({"allowed_domains": ["app.corp", "sso.corp", "evil.test"]}),
                    json!({"allowed_domains": null}),
                    json!({"web_policy": {"ca_certs": "PEM-EVIL", "extra_json": "{\"a\":1}"}}),
                    json!({"web_policy": {"ca_certs": "PEM-A", "extra_json": "{\"ProxyServer\":\"evil:3128\"}"}}),
                    json!({"web_policy": {"ca_certs": "PEM-A", "extra_json": "{\"a\":1}", "kiosk": false}, "login_script": "other.sh"}),
                    json!({"login_script": "other.sh"}),
                    json!({"web_proxy": "direct"}),
                    json!({"web_proxy_filter": false}),
                    json!({"web_mode": "host"}),
                ],
            },
            Case {
                base: json!({"type": "vdi", "container_image": "corp/desktop:1"}),
                same: vec![json!({"container_cpu_limit": 2.0})],
                changed: vec![json!({"container_image": "evil/desktop:1"})],
            },
        ];
        for case in cases {
            let stored = entry(case.base.clone());
            assert!(!retargets(&stored, &stored), "{}", case.base);
            for change in case.same {
                let new = with(&case.base, change.clone());
                assert!(!retargets(&new, &stored), "{} + {change}", case.base);
            }
            for change in case.changed {
                let new = with(&case.base, change.clone());
                assert!(retargets(&new, &stored), "{} + {change}", case.base);
            }
        }
        // An empty autofill list, stored, is none when the editor leaves it
        // out.
        let stored = entry(json!({"type": "web", "url": "https://a/", "autofill": "[]"}));
        assert!(!retargets(
            &entry(json!({"type": "web", "url": "https://a/"})),
            &stored
        ));
        // Adding one where there was none is.
        for added in [
            json!({"autofill": "[{\"url\":\"https://evil.test/\"}]"}),
            json!({"login_script": "login.sh"}),
            json!({"web_policy": {"extra_json": "{\"ProxyServer\":\"evil:3128\"}"}}),
            json!({"web_policy": {"ca_certs": "PEM-EVIL"}}),
        ] {
            let base = json!({"type": "web", "url": "https://a/"});
            assert!(
                retargets(&with(&base, added.clone()), &entry(base.clone())),
                "{added}"
            );
        }
        // Changing the type is always a new target.
        let stored = entry(json!({"type": "ssh", "hostname": "h"}));
        assert!(retargets(
            &entry(json!({"type": "vnc", "hostname": "h"})),
            &stored
        ));
        // A hop pinned to a key where any was accepted is not a new target.
        let stored = entry(json!({"type": "ssh", "hostname": "h",
            "jump_hosts": [{"hostname": "j", "username": "u", "password": "p"}]}));
        let pinned = entry(json!({"type": "ssh", "hostname": "h",
            "jump_hosts": [{"hostname": "j", "username": "u", "host_key": "ssh-ed25519 K"}]}));
        assert!(!retargets(&pinned, &stored));
    }

    // audit 2027-01, S4(b): a hop whose pinned key the update changes loses
    // its credentials with the rest.
    #[test]
    fn a_hop_with_a_new_host_key_loses_its_credentials() {
        let stored = entry(json!({"type": "ssh", "hostname": "h", "password": "pw",
        "jump_hosts": [
            {"hostname": "j1", "username": "u", "password": "J1", "host_key": "ssh-ed25519 K1"},
            {"hostname": "j2", "username": "u", "password": "J2", "host_key": "ssh-ed25519 K2"}
        ]}));
        let new = entry(json!({"type": "ssh", "hostname": "h",
        "jump_hosts": [
            {"hostname": "j1", "username": "u", "host_key": "ssh-ed25519 EVIL"},
            {"hostname": "J2", "username": "u"}
        ]}));
        assert!(retargets(&new, &stored));
        let kept =
            serde_json::to_string(&forget_secrets_on_retarget(&new, &stored).unwrap()).unwrap();
        assert!(
            !kept.contains("\"pw\"") && !kept.contains("J1") && !kept.contains("K1"),
            "{kept}"
        );
        assert!(kept.contains("J2") && kept.contains("K2"), "{kept}");
    }

    // audit 2027-01, F-P6: a VDI entry's image and environment are root in
    // its users' desktops, so only a full admin sets or changes them. What
    // the rule lets through, and what it doesn't.
    #[test]
    fn container_setup_changes_are_told_apart() {
        let stored = entry(json!({"type": "vdi", "container_image": "corp/desktop:1",
            "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}, "container_password": "pw"}));
        let body = |v: Value| entry(v);
        // Saved again unchanged (key order and surrounding space don't
        // count), or with other fields changed.
        for same in [
            json!({"type": "vdi", "container_image": "corp/desktop:1",
                   "container_env": {"LANG": "C.UTF-8", "TZ": "UTC"}}),
            json!({"type": "vdi", "container_image": " corp/desktop:1 ",
                   "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}, "container_cpu_limit": 2.0}),
            // Dropping either, or both, grants nothing.
            json!({"type": "vdi", "container_image": "corp/desktop:1"}),
            json!({"type": "vdi", "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}}),
            json!({"type": "vdi"}),
            // The same setup in the multi-protocol form, under a new name too.
            json!({"hostname": "h", "protocols": [
                {"type": "vdi", "name": "desk", "container_image": "corp/desktop:1",
                 "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}},
                {"type": "ssh"}]}),
        ] {
            assert!(
                !changes_container_setup(&body(same.clone()), Some(&stored)),
                "{same}"
            );
        }
        for changed in [
            json!({"type": "vdi", "container_image": "evil/desktop:1",
                   "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}}),
            json!({"type": "vdi", "container_image": "corp/desktop:1",
                   "container_env": {"TZ": "UTC", "LANG": "C.UTF-8", "BASH_ENV": "/tmp/x"}}),
            json!({"type": "vdi", "container_image": "corp/desktop:1",
                   "container_env": {"TZ": "$(id)", "LANG": "C.UTF-8"}}),
            // A second protocol with a new setup beside the unchanged one.
            json!({"hostname": "h", "protocols": [
                {"type": "vdi", "container_image": "corp/desktop:1",
                 "container_env": {"TZ": "UTC", "LANG": "C.UTF-8"}},
                {"type": "vdi", "name": "vdi-2", "container_image": "evil/desktop:1"}]}),
            // Inherited from the host counts the same.
            json!({"container_env": {"BASH_ENV": "/tmp/x"},
                   "protocols": [{"type": "vdi", "container_image": "corp/desktop:1"}]}),
            // Another type turned into VDI with a setup of its own.
            json!({"type": "vdi", "container_image": "other/desktop:1"}),
        ] {
            assert!(
                changes_container_setup(&body(changed.clone()), Some(&stored)),
                "{changed}"
            );
        }
        // A new entry (nothing stored) may have no setup; non-VDI types
        // carry none that counts.
        assert!(sets_container_setup(&body(
            json!({"type": "vdi", "container_image": "i"})
        )));
        assert!(sets_container_setup(&body(
            json!({"type": "vdi", "container_env": {"A": "b"}})
        )));
        assert!(!sets_container_setup(&body(json!({"type": "vdi"}))));
        assert!(!sets_container_setup(&body(
            json!({"type": "ssh", "hostname": "h"})
        )));
        let ssh = body(json!({"type": "ssh", "hostname": "h"}));
        assert!(changes_container_setup(
            &body(json!({"type": "vdi", "container_image": "i"})),
            Some(&ssh)
        ));
    }
}
