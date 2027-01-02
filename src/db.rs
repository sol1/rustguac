//! SQLite database layer for admin/API key management.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use rand::RngExt;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub type Db = Arc<Mutex<Connection>>;

/// Admin record (safe to display — no key material).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AdminInfo {
    pub id: i64,
    pub name: String,
    pub allowed_ips: Option<String>,
    pub expires_at: Option<String>,
    pub disabled: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// The role whose permissions the key holds. None: every permission.
    pub role: Option<String>,
}

/// User record from OIDC login.
#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub oidc_subject: Option<String>,
    pub role: String,
    pub disabled: bool,
    pub created_at: String,
    pub last_login_at: Option<String>,
    /// OIDC group memberships (updated on each login), as stored: a JSON
    /// array, or the comma-separated form written before #400. Read it with
    /// `groups_vec`.
    pub oidc_groups: String,
}

impl User {
    /// The user's OIDC groups. A group name may contain commas (an LDAP DN
    /// such as `cn=Support,ou=Groups,dc=example,dc=com`, #400), so they are
    /// stored as a JSON array; a row from before that is comma-separated
    /// until the user's next login rewrites it.
    pub fn groups_vec(&self) -> Vec<String> {
        decode_groups(&self.oidc_groups)
    }
}

/// Store a login's groups: a JSON array, so commas inside names survive.
pub fn encode_groups(groups: &[String]) -> String {
    if groups.is_empty() {
        String::new()
    } else {
        serde_json::to_string(groups).unwrap_or_default()
    }
}

/// Read `users.oidc_groups`: a JSON array, or the older comma-separated form.
pub fn decode_groups(stored: &str) -> Vec<String> {
    if stored.is_empty() {
        return Vec::new();
    }
    if stored.starts_with('[') {
        if let Ok(groups) = serde_json::from_str::<Vec<String>>(stored) {
            return groups;
        }
    }
    stored.split(',').map(|s| s.to_string()).collect()
}

/// The API shape is unchanged, plus `groups`: `oidc_groups` stays a
/// comma-joined string for existing readers, and `groups` is the exact list.
impl serde::Serialize for User {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let groups = self.groups_vec();
        let mut st = serializer.serialize_struct("User", 10)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("email", &self.email)?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("oidc_subject", &self.oidc_subject)?;
        st.serialize_field("role", &self.role)?;
        st.serialize_field("disabled", &self.disabled)?;
        st.serialize_field("created_at", &self.created_at)?;
        st.serialize_field("last_login_at", &self.last_login_at)?;
        st.serialize_field("oidc_groups", &groups.join(","))?;
        st.serialize_field("groups", &groups)?;
        st.end()
    }
}

/// User API token record (safe to display — no key material).
#[derive(Debug, Clone, serde::Serialize)]
pub struct UserApiToken {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub max_role: Option<String>,
    pub expires_at: Option<String>,
    pub disabled: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// Who made the token, when it wasn't its owner (see [`Minter`]). Not
    /// shown to the owner: it can name an admin API key.
    #[serde(skip)]
    pub minted_by: Option<String>,
}

/// Who made a user API token for someone else. Stored in
/// `user_api_tokens.minted_by` as `user:<email>`, `key:<name>` or `unknown:`;
/// NULL means the owner made it. Such a token works only while its owner
/// holds nothing its maker doesn't (`auth::minter_allows`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Minter {
    User(String),
    Key(String),
    /// Made before makers were recorded, after user managers could make
    /// tokens for others, with its audit entry gone: never accepted.
    Unknown,
}

impl Minter {
    pub fn encode(&self) -> String {
        match self {
            Minter::User(email) => format!("user:{email}"),
            Minter::Key(name) => format!("key:{name}"),
            Minter::Unknown => "unknown:".to_string(),
        }
    }

    pub fn parse(s: &str) -> Option<Minter> {
        if let Some(email) = s.strip_prefix("user:") {
            Some(Minter::User(email.to_string()))
        } else if let Some(name) = s.strip_prefix("key:") {
            Some(Minter::Key(name.to_string()))
        } else {
            (s == "unknown:").then_some(Minter::Unknown)
        }
    }

    /// The user's email or the key's name, as the admin listing shows it.
    pub fn name(&self) -> &str {
        match self {
            Minter::User(n) | Minter::Key(n) => n,
            Minter::Unknown => "(unknown)",
        }
    }
}

/// Token audit log entry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenAuditEntry {
    pub id: i64,
    pub token_id: Option<i64>,
    pub token_name: Option<String>,
    pub user_email: String,
    pub action: String,
    pub ip_addr: Option<String>,
    pub details: Option<String>,
    pub created_at: String,
}

/// Connections (address book) audit log entry. Persisted in SQLite, never in
/// Vault, so only headline metadata goes here: action name, target path, and
/// small counts. Entry field values (passwords, keys, usernames) must never
/// be written to `details` — see feedback_audit_log_scope.md.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AddressbookAuditEntry {
    pub id: i64,
    pub user_email: String,
    pub action: String,
    pub scope: String,
    pub folder_path: String,
    pub entry_name: Option<String>,
    pub ip_addr: Option<String>,
    pub details: Option<String>,
    pub created_at: String,
}

/// If we're running as root and the db's parent directory is owned by a non-root
/// user (the typical `/opt/rustguac/data` owned by `rustguac:rustguac` case),
/// chown the db file and any `-wal` / `-shm` sidecars to match the parent dir.
///
/// Why: CLI commands like `add-admin` are often run under `sudo`, which would
/// otherwise create a root-owned db that the systemd service (running as the
/// unprivileged `rustguac` user) can't write to — surfacing later as
/// "attempt to write a readonly database" on the first OIDC login.
fn repair_db_ownership(path: &Path) {
    use std::os::unix::fs::MetadataExt;

    // Only act when running as root — otherwise chown(2) would fail anyway.
    // SAFETY: geteuid is always safe, takes no args.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }

    let Some(parent) = path.parent() else { return };
    let Ok(parent_meta) = std::fs::metadata(parent) else {
        return;
    };
    let target_uid = parent_meta.uid();
    let target_gid = parent_meta.gid();
    if target_uid == 0 && target_gid == 0 {
        return;
    }

    let stem = path.as_os_str().to_os_string();
    let mut wal = stem.clone();
    wal.push("-wal");
    let mut shm = stem.clone();
    shm.push("-shm");

    for candidate in [path.as_os_str(), wal.as_os_str(), shm.as_os_str()] {
        let p = Path::new(candidate);
        let Ok(meta) = std::fs::metadata(p) else {
            continue;
        };
        if meta.uid() == target_uid && meta.gid() == target_gid {
            continue;
        }
        let c_path = match std::ffi::CString::new(candidate.as_encoded_bytes()) {
            Ok(s) => s,
            Err(_) => continue,
        };
        // SAFETY: c_path is a valid NUL-terminated C string pointing to an existing file.
        let rc = unsafe { libc::chown(c_path.as_ptr(), target_uid, target_gid) };
        if rc != 0 {
            eprintln!(
                "warning: failed to chown {} to {}:{}: {}",
                p.display(),
                target_uid,
                target_gid,
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Open (or create) the database and run migrations.
pub fn init_db(path: &Path) -> rusqlite::Result<Db> {
    let conn = Connection::open(path)?;
    register_identity_key(&conn)?;
    repair_db_ownership(path);
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS admins (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT NOT NULL UNIQUE,
            api_key_hash  TEXT NOT NULL,
            allowed_ips   TEXT,
            expires_at    TEXT,
            disabled      INTEGER NOT NULL DEFAULT 0,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            last_used_at  TEXT
        );

        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            email         TEXT NOT NULL UNIQUE,
            name          TEXT NOT NULL DEFAULT '',
            oidc_subject  TEXT,
            role          TEXT NOT NULL DEFAULT 'viewer',
            disabled      INTEGER NOT NULL DEFAULT 0,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            last_login_at TEXT
        );

        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash    TEXT PRIMARY KEY,
            user_id       INTEGER NOT NULL REFERENCES users(id),
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS group_role_mappings (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            oidc_group TEXT NOT NULL UNIQUE,
            role       TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS seen_groups (
            name       TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen  TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS user_api_tokens (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id       INTEGER NOT NULL REFERENCES users(id),
            name          TEXT NOT NULL,
            token_hash    TEXT NOT NULL UNIQUE,
            max_role      TEXT,
            expires_at    TEXT,
            disabled      INTEGER NOT NULL DEFAULT 0,
            created_at    TEXT NOT NULL DEFAULT (datetime('now')),
            last_used_at  TEXT,
            minted_by     TEXT,
            UNIQUE(user_id, name)
        );

        CREATE TABLE IF NOT EXISTS token_audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            token_id   INTEGER,
            token_name TEXT,
            user_email TEXT NOT NULL,
            action     TEXT NOT NULL,
            ip_addr    TEXT,
            details    TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS session_history (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id         TEXT NOT NULL,
            session_type       TEXT NOT NULL,
            hostname           TEXT NOT NULL,
            port               INTEGER,
            username           TEXT NOT NULL DEFAULT '',
            created_by         TEXT NOT NULL,
            address_book_entry TEXT,
            address_book_folder TEXT,
            entry_display_name TEXT,
            started_at         TEXT NOT NULL DEFAULT (datetime('now')),
            ended_at           TEXT,
            duration_secs      INTEGER,
            recording_file     TEXT,
            status             TEXT NOT NULL DEFAULT 'active'
        );
        CREATE INDEX IF NOT EXISTS idx_sh_created_by ON session_history(created_by);
        CREATE INDEX IF NOT EXISTS idx_sh_entry ON session_history(address_book_entry);
        CREATE INDEX IF NOT EXISTS idx_sh_started ON session_history(started_at);
        CREATE INDEX IF NOT EXISTS idx_sh_type_creator ON session_history(session_type, created_by);

        CREATE TABLE IF NOT EXISTS addressbook_audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_email  TEXT NOT NULL,
            action      TEXT NOT NULL,
            scope       TEXT NOT NULL,
            folder_path TEXT NOT NULL,
            entry_name  TEXT,
            ip_addr     TEXT,
            details     TEXT,
            created_at  TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_ab_audit_created ON addressbook_audit_log(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_ab_audit_user ON addressbook_audit_log(user_email);

        CREATE TABLE IF NOT EXISTS cli_audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            os_user    TEXT NOT NULL,
            action     TEXT NOT NULL,
            target     TEXT,
            details    TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_cli_audit_created ON cli_audit_log(created_at DESC);

        -- Custom roles (#294). Built-in roles are defined in code, never here.
        CREATE TABLE IF NOT EXISTS roles (
            name         TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            description  TEXT NOT NULL DEFAULT '',
            created_at   TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS role_permissions (
            role       TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
            permission TEXT NOT NULL,
            PRIMARY KEY (role, permission)
        );

        -- Role, user and mapping changes made through the API (#294).
        CREATE TABLE IF NOT EXISTS admin_audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            actor      TEXT NOT NULL,
            action     TEXT NOT NULL,
            target     TEXT NOT NULL,
            details    TEXT,
            ip_addr    TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at DESC);

        -- Each user's favourite connection entries (#335).
        CREATE TABLE IF NOT EXISTS user_favourites (
            user_email TEXT NOT NULL,
            scope      TEXT NOT NULL,
            folder     TEXT NOT NULL,
            entry      TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (user_email, scope, folder, entry)
        );

        -- One-off data fixes that need the config, run once by name.
        CREATE TABLE IF NOT EXISTS migrations (
            name       TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        -- Identities of deleted users (identity::key). Creating a user with
        -- one again needs an explicit reuse by a full admin (audit 2027-01,
        -- P14).
        CREATE TABLE IF NOT EXISTS deleted_identities (
            identity_key TEXT PRIMARY KEY,
            email        TEXT NOT NULL,
            deleted_at   TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )?;

    // Migration: a user created by reusing a deleted identity gets a suffix
    // on everything derived from their identity (VDI account and container
    // owner, credential variable key), so nothing of the deleted user's is
    // theirs. NULL for everyone else.
    // Migration: how many share-link or shadow joiners a session had
    // (audit 2027-01, P19).
    let has_joiners: bool = conn
        .prepare("SELECT joiners FROM session_history LIMIT 0")
        .is_ok();
    if !has_joiners {
        conn.execute_batch(
            "ALTER TABLE session_history ADD COLUMN joiners INTEGER NOT NULL DEFAULT 0",
        )?;
    }

    let has_identity_suffix: bool = conn
        .prepare("SELECT identity_suffix FROM users LIMIT 0")
        .is_ok();
    if !has_identity_suffix {
        conn.execute_batch("ALTER TABLE users ADD COLUMN identity_suffix TEXT")?;
    }

    // Migration: add oidc_groups column if it doesn't exist
    let has_oidc_groups: bool = conn
        .prepare("SELECT oidc_groups FROM users LIMIT 0")
        .is_ok();
    if !has_oidc_groups {
        conn.execute_batch("ALTER TABLE users ADD COLUMN oidc_groups TEXT NOT NULL DEFAULT ''")?;
    }

    // Migration: a role per admin API key. NULL keeps a key a full admin.
    let has_admin_role: bool = conn.prepare("SELECT role FROM admins LIMIT 0").is_ok();
    if !has_admin_role {
        conn.execute_batch("ALTER TABLE admins ADD COLUMN role TEXT")?;
    }

    // Migration: record who made each user API token. Tokens made before this
    // column existed get their maker from the token audit log, which names
    // whoever made a token for someone else (GHSA-f5p9-6mhh-6567,
    // GHSA-j7p8-7357-m73h).
    let has_minted_by: bool = conn
        .prepare("SELECT minted_by FROM user_api_tokens LIMIT 0")
        .is_ok();
    if !has_minted_by {
        conn.execute_batch("ALTER TABLE user_api_tokens ADD COLUMN minted_by TEXT")?;
        backfill_token_makers(&conn)?;
    }

    // Migration: record who the users were when credential variables moved
    // off the old Vault key, which several emails could share
    // (`vault::legacy_user_key`). Only a user recorded here may take over the
    // data stored under their old key, and only if no other recorded user had
    // the same old key. Recorded old keys are reserved: a later plain email
    // that would get one as its key is given the escaped key instead
    // (`api::user_credential_key`). Taken once, when the table is first made,
    // and never changed afterwards (not even when a user is deleted), as
    // every user's key depends on it.
    let has_legacy_cred_keys = conn
        .prepare("SELECT user_id FROM legacy_cred_keys LIMIT 0")
        .is_ok();
    if !has_legacy_cred_keys {
        record_legacy_cred_keys(&conn)?;
    }

    // Migration: auth_sessions token → token_hash (v1.0.0 security hardening)
    let has_old_token_col: bool = conn
        .prepare("SELECT token FROM auth_sessions LIMIT 0")
        .is_ok();
    if has_old_token_col {
        conn.execute_batch(
            "DROP TABLE auth_sessions;
             CREATE TABLE auth_sessions (
                 token_hash    TEXT PRIMARY KEY,
                 user_id       INTEGER NOT NULL REFERENCES users(id),
                 created_at    TEXT NOT NULL DEFAULT (datetime('now')),
                 expires_at    TEXT NOT NULL
             );",
        )?;
    }

    // Migration: VDI account names recorded per user. Before this table a
    // VDI account was derived from the email's local part alone, so two
    // identities could share a desktop and a home directory. The users and
    // VDI sessions known at upgrade keep their old name where it is theirs
    // alone; see `backfill_vdi_accounts`.
    let has_vdi_accounts: bool = conn
        .prepare("SELECT account FROM vdi_accounts LIMIT 0")
        .is_ok();
    if !has_vdi_accounts {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE vdi_accounts (
                 account    TEXT PRIMARY KEY,
                 owner      TEXT NOT NULL UNIQUE,
                 legacy     INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )?;
        backfill_vdi_accounts(&tx)?;
        tx.commit()?;
    }
    rekey_identities(&conn)?;
    tombstone_earlier_deletions(&conn)?;

    Ok(Arc::new(Mutex::new(conn)))
}

/// Make `identity_key(text)` (`identity::key`) available to SQL, so users
/// are looked up by the same key everywhere. SQLite's own `lower()` folds
/// ASCII only, which let a lookalike email (Kelvin sign for `k`) be a new
/// user to the database and the same identity to VDI (audit 2027-01, P13).
fn register_identity_key(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "identity_key",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let v: Option<String> = ctx.get(0)?;
            Ok(v.map(|s| crate::identity::key(&s)))
        },
    )
}

/// Re-key `vdi_accounts` rows recorded under an older owner key (Unicode
/// lower case without NFKC) to `identity::key`, so their owners keep their
/// accounts. Run at every start; a row already keyed is left alone, and one
/// whose new key another row holds is left for an admin with a warning.
/// Also warns about users who share an identity key, which could only be
/// created before keys were compared this way.
fn rekey_identities(conn: &Connection) -> rusqlite::Result<()> {
    let owners: Vec<String> = {
        let mut stmt = conn.prepare("SELECT owner FROM vdi_accounts")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for owner in owners {
        let key = crate::identity::key(&owner);
        if key == owner {
            continue;
        }
        let taken = conn
            .query_row(
                "SELECT 1 FROM vdi_accounts WHERE owner = ?1",
                params![key],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if taken {
            // stderr, not tracing: the database is opened before logging
            // is set up, so a tracing event here went nowhere.
            eprintln!(
                "[startup] warning: two VDI accounts belong to one identity ({owner}); the \
                 older-style one is left as it is (see docs/vdi.md, Account names)"
            );
        } else {
            conn.execute(
                "UPDATE vdi_accounts SET owner = ?1 WHERE owner = ?2",
                params![key, owner],
            )?;
        }
    }
    for (a, b) in shared_identities(conn)? {
        eprintln!(
            "[startup] warning: users {a} and {b} have emails that are the same identity \
             (they differ only in case or in lookalike characters). rustguac treats them as \
             one person for VDI, folder access and sessions; delete or disable the one that \
             should not exist"
        );
    }
    Ok(())
}

/// Pairs of users whose emails share an identity key, as (first, later) in
/// id order: each later user paired with the first of their key. One pass
/// over the users keyed in Rust, as this runs at every start and CLI
/// command; a self-join on `identity_key` was quadratic and took minutes
/// with a few thousand users (audit 2027-01, S3).
fn shared_identities(conn: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare("SELECT email FROM users ORDER BY id")?;
    let emails = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut first: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut pairs = Vec::new();
    for email in emails {
        let email = email?;
        match first.entry(crate::identity::key(&email)) {
            std::collections::hash_map::Entry::Occupied(o) => {
                pairs.push((o.get().clone(), email));
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(email);
            }
        }
    }
    Ok(pairs)
}

/// The `migrations` name of `tombstone_earlier_deletions`.
const TOMBSTONE_EARLIER_DELETIONS: &str = "tombstone-earlier-deletions";

/// Once, on upgrade: record as deleted every email whose deletion the audit
/// logs kept (the admin audit log's `user.delete`, from the Admin page and
/// `DELETE /api/users/:email`; the CLI audit log's `delete_user`, from
/// `rustguac delete-user`) and that no user has now. Their VDI desktop,
/// home directory and credential variables are still there, and a user
/// created with the same email would have been given them (audit 2027-01,
/// P14).
///
/// Only real deletions count. An email with a VDI account or kept sessions
/// but no user row is not necessarily a deleted user: `POST /api/sessions`
/// with `owner` opens sessions (VDI ones included) for people who never
/// signed in, and they must keep their desktop (audit 2027-01, S2).
///
/// A deletion the logs don't have leaves no tombstone: one made through the
/// API before 1.14.0 or the CLI before 1.10.0 (neither was logged then), or
/// one older than the logs' 90-day retention. Such an email is treated as
/// never deleted, as it was before this migration: a user created with it
/// again gets what is still keyed on it. docs/roles-and-access-control.md
/// (Deleting users) tells admins to check for those.
fn tombstone_earlier_deletions(conn: &Connection) -> rusqlite::Result<()> {
    let done = conn
        .query_row(
            "SELECT 1 FROM migrations WHERE name = ?1",
            params![TOMBSTONE_EARLIER_DELETIONS],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if done {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO deleted_identities (identity_key, email, deleted_at)
         SELECT identity_key(who), min(who), max(at) FROM (
             SELECT target AS who, created_at AS at FROM admin_audit_log
              WHERE action = 'user.delete'
             UNION ALL
             SELECT target, created_at FROM cli_audit_log WHERE action = 'delete_user'
         )
         WHERE who IS NOT NULL AND who <> ''
           AND identity_key(who) NOT IN (SELECT identity_key(email) FROM users)
         GROUP BY identity_key(who)",
        [],
    )?;
    tx.execute(
        "INSERT INTO migrations (name) VALUES (?1)",
        params![TOMBSTONE_EARLIER_DELETIONS],
    )?;
    tx.commit()
}

fn is_tombstoned(conn: &Connection, email: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM deleted_identities WHERE identity_key = identity_key(?1)",
            params![email],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// What everything derived from `created_by`'s identity is keyed on: their
/// identity key, plus `#<suffix>` for a user created by reusing a deleted
/// identity (`users.identity_suffix`), so the deleted user's VDI account,
/// container and credential variables are never theirs.
pub fn identity_owner(db: &Db, created_by: &str) -> rusqlite::Result<String> {
    let conn = db.lock().unwrap();
    owner_of(&conn, created_by)
}

/// Whether the identity key of `identity` ends the way a reused identity's
/// owner key does (`<key>#r<digits>`, see `owner_of`). Such a name as an
/// identity of its own would share the reused user's VDI account,
/// container and home directory, so it is refused wherever a new identity
/// comes in: a new user's email, an OIDC login creating one, and the
/// `owner` of a session (audit 2027-01, F-P14a).
pub fn looks_like_reused_owner(identity: &str) -> bool {
    let key = crate::identity::key(identity);
    key.rsplit_once("#r").is_some_and(|(head, digits)| {
        !head.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Whether `email`'s identity is recorded as a deleted user's
/// (`deleted_identities`).
pub fn identity_deleted(db: &Db, email: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    is_tombstoned(&conn, email)
}

fn owner_of(conn: &Connection, created_by: &str) -> rusqlite::Result<String> {
    let key = crate::identity::key(created_by);
    Ok(match identity_suffix_of(conn, created_by)? {
        Some(suffix) => format!("{key}#{suffix}"),
        None => key,
    })
}

/// The `identity_suffix` of the user `email` names (exact email first, then
/// by identity key), if any.
fn identity_suffix_of(conn: &Connection, email: &str) -> rusqlite::Result<Option<String>> {
    let id = match find_user_for_email(conn, email)? {
        EmailMatch::One(id, _) => id,
        _ => return Ok(None),
    };
    conn.query_row(
        "SELECT identity_suffix FROM users WHERE id = ?1",
        params![id],
        |row| row.get::<_, Option<String>>(0),
    )
    .map(|s| s.filter(|s| !s.is_empty()))
}

/// The `identity_suffix` of the user `email` names, if any.
pub fn identity_suffix(db: &Db, email: &str) -> rusqlite::Result<Option<String>> {
    let conn = db.lock().unwrap();
    identity_suffix_of(&conn, email)
}

/// Create `legacy_cred_keys` holding every current user's id and old
/// credential-variable key, in one transaction so it is never half made.
fn record_legacy_cred_keys(conn: &Connection) -> rusqlite::Result<()> {
    let users: Vec<(i64, String)> = {
        let mut stmt = conn.prepare("SELECT id, email FROM users")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    conn.execute_batch("BEGIN")?;
    let made = (|| {
        conn.execute_batch(
            "CREATE TABLE legacy_cred_keys (
                 user_id    INTEGER PRIMARY KEY,
                 legacy_key TEXT NOT NULL
             )",
        )?;
        for (id, email) in &users {
            conn.execute(
                "INSERT INTO legacy_cred_keys (user_id, legacy_key) VALUES (?1, ?2)",
                params![id, crate::vault::legacy_user_key(email)],
            )?;
        }
        Ok(())
    })();
    match made {
        Ok(()) => conn.execute_batch("COMMIT"),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Give every identity known when `vdi_accounts` is created (users, and
/// whoever started a VDI session in the kept history) the VDI account name
/// older versions derived for them, when no other known identity derives
/// the same name. Those rows are marked `legacy`, which lets their owner
/// keep using a container made by an older version (it has no owner label).
/// A name several identities derive is given to none of them: the home
/// directory under it could be any of theirs, so an admin has to decide.
fn backfill_vdi_accounts(conn: &Connection) -> rusqlite::Result<()> {
    let mut by_name: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for owner in known_vdi_owners(conn)? {
        let name = legacy_vdi_account(&owner);
        if !name.is_empty() {
            by_name.entry(name).or_default().push(owner);
        }
    }
    for (name, owners) in by_name {
        if crate::vdi::is_reserved_account(&name) {
            continue;
        }
        if let [owner] = owners.as_slice() {
            conn.execute(
                "INSERT INTO vdi_accounts (account, owner, legacy) VALUES (?1, ?2, 1)",
                params![name, owner],
            )?;
        } else {
            tracing::warn!(
                account = %name,
                owners = %owners.join(", "),
                "Several users had the same VDI account name. None of them keeps it, so none \
                 gets the home directory of that name under home_base; move it to the right \
                 user's new account directory (see docs/vdi.md, Account names)"
            );
        }
    }
    Ok(())
}

/// Every identity the database knows that could own a VDI account, as
/// owner keys (`vdi_owner_key`): users and VDI session creators.
fn known_vdi_owners(conn: &Connection) -> rusqlite::Result<std::collections::BTreeSet<String>> {
    let mut stmt = conn.prepare(
        "SELECT email FROM users
         UNION SELECT created_by FROM session_history WHERE session_type = 'vdi'",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut owners = std::collections::BTreeSet::new();
    for r in rows {
        owners.insert(vdi_owner_key(&r?));
    }
    Ok(owners)
}

/// Fill `user_api_tokens.minted_by` from the "created" audit entries, whose
/// details name the maker (`created_by`) when it wasn't the owner. A maker
/// that is no longer a user or an API key is recorded as a user, which then
/// can't be found, so the token stops working: nobody holds what it needs.
/// A self-made token's entry has no `created_by` and stays the owner's.
fn backfill_token_makers(conn: &Connection) -> rusqlite::Result<()> {
    let made: Vec<(i64, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT t.id, u.email, a.details
             FROM user_api_tokens t
             JOIN users u ON u.id = t.user_id
             JOIN token_audit_log a ON a.token_id = t.id AND a.action = 'created'
             WHERE a.details IS NOT NULL
             ORDER BY a.id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (token_id, owner, details) in made {
        let Some(maker) = serde_json::from_str::<serde_json::Value>(&details)
            .ok()
            .and_then(|d| d.get("created_by")?.as_str().map(str::to_string))
        else {
            continue;
        };
        if maker == owner {
            continue;
        }
        let exists = |sql: &str| -> rusqlite::Result<bool> {
            conn.query_row(sql, params![maker], |_| Ok(()))
                .optional()
                .map(|r| r.is_some())
        };
        let minter = if !exists("SELECT 1 FROM users WHERE email = ?1")?
            && exists("SELECT 1 FROM admins WHERE name = ?1")?
        {
            Minter::Key(maker)
        } else {
            Minter::User(maker)
        };
        conn.execute(
            "UPDATE user_api_tokens SET minted_by = ?1 WHERE id = ?2 AND minted_by IS NULL",
            params![minter.encode(), token_id],
        )?;
    }
    // No audit entry left (it is kept 90 days): from v1.14.0, when custom
    // roles let user managers make tokens for others, the maker can't be
    // known, so the token is refused and has to be made again. Before that
    // only admins could, and they hold everything.
    conn.execute(
        "UPDATE user_api_tokens SET minted_by = ?1
         WHERE minted_by IS NULL
           AND created_at >= ?2
           AND NOT EXISTS (SELECT 1 FROM token_audit_log a
                           WHERE a.token_id = user_api_tokens.id AND a.action = 'created')",
        params![Minter::Unknown.encode(), V1_14_0_RELEASED],
    )?;
    Ok(())
}

/// When v1.14.0 (custom roles) was released, as `datetime('now')` writes it.
const V1_14_0_RELEASED: &str = "2026-11-11 02:34:29";

/// Hash an API key with SHA-256 and return hex.
fn hash_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generate a 256-bit random API key as hex (64 chars).
fn generate_key() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// Create a new admin. Returns the plaintext API key (shown once).
/// Parse a stored `expires_at` value for expiry enforcement.
///
/// Accepts RFC 3339 (with offset), ISO without a zone and SQLite
/// `datetime('now')` format (both treated as UTC), and a bare `YYYY-MM-DD`
/// date (treated as end-of-day UTC). Returns `None` for anything unparseable
/// so callers can **fail closed** (treat an unparseable expiry as expired)
/// rather than the previous behaviour of silently ignoring it, which let a
/// malformed value authenticate forever.
pub(crate) fn parse_expires_at(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(Utc.from_utc_datetime(&ndt));
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(Utc.from_utc_datetime(&nd.and_hms_opt(23, 59, 59)?));
    }
    None
}

/// Create a full admin API key.
#[cfg(test)]
pub fn add_admin(
    db: &Db,
    name: &str,
    allowed_ips: Option<&str>,
    expires_at: Option<&str>,
) -> rusqlite::Result<String> {
    add_admin_with_role(db, name, allowed_ips, expires_at, None)
}

/// Create an admin API key holding `role`'s permissions, or every
/// permission when `role` is None. The caller checks the role exists.
pub fn add_admin_with_role(
    db: &Db,
    name: &str,
    allowed_ips: Option<&str>,
    expires_at: Option<&str>,
    role: Option<&str>,
) -> rusqlite::Result<String> {
    let key = generate_key();
    add_admin_with_key(db, name, allowed_ips, expires_at, role, &key)?;
    Ok(key)
}

/// Shortest key [`validate_provided_key`] accepts. A key someone picks has no
/// guaranteed entropy, so at least rule out short ones.
const MIN_PROVIDED_KEY_LEN: usize = 32;

/// Check an API key made outside rustguac. It must be long enough, and
/// plain visible ASCII so it can be sent in an `Authorization` header.
pub fn validate_provided_key(key: &str) -> Result<(), String> {
    if key.len() < MIN_PROVIDED_KEY_LEN {
        return Err(format!(
            "the key must be at least {MIN_PROVIDED_KEY_LEN} characters long"
        ));
    }
    if !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the key may only contain visible ASCII characters, no spaces".into());
    }
    Ok(())
}

/// [`add_admin_with_role`] with a key made elsewhere, such as in a secret
/// store. Check it with [`validate_provided_key`] first.
pub fn add_admin_with_key(
    db: &Db,
    name: &str,
    allowed_ips: Option<&str>,
    expires_at: Option<&str>,
    role: Option<&str>,
    key: &str,
) -> rusqlite::Result<()> {
    let key_hash = hash_key(key);
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO admins (name, api_key_hash, allowed_ips, expires_at, role) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![name, key_hash, allowed_ips, expires_at, role],
    )?;
    Ok(())
}

/// List all admins (no key material).
pub fn list_admins(db: &Db) -> rusqlite::Result<Vec<AdminInfo>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id, name, allowed_ips, expires_at, disabled, created_at, last_used_at, role FROM admins ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(AdminInfo {
            id: row.get(0)?,
            name: row.get(1)?,
            allowed_ips: row.get(2)?,
            expires_at: row.get(3)?,
            disabled: row.get::<_, i32>(4)? != 0,
            created_at: row.get(5)?,
            last_used_at: row.get(6)?,
            role: row.get(7)?,
        })
    })?;
    rows.collect()
}

/// An admin API key by name, if it exists.
pub fn get_admin_by_name(db: &Db, name: &str) -> rusqlite::Result<Option<AdminInfo>> {
    Ok(list_admins(db)?.into_iter().find(|a| a.name == name))
}

/// Whether an admin key may still be used: not disabled and not expired. An
/// expiry that doesn't parse counts as expired, as in [`validate_api_key`].
pub fn admin_key_current(admin: &AdminInfo) -> bool {
    !admin.disabled
        && admin
            .expires_at
            .as_deref()
            .is_none_or(|exp| parse_expires_at(exp).is_some_and(|e| Utc::now() <= e))
}

/// Validate an API key against the database.
/// Checks: exists, not disabled, not expired, IP allowed.
/// On success, updates last_used_at and returns the admin info.
/// Uses constant-time hash comparison (defence-in-depth against timing attacks).
pub fn validate_api_key(
    db: &Db,
    key: &str,
    client_ip: Option<IpAddr>,
) -> Result<AdminInfo, AuthError> {
    use subtle::ConstantTimeEq;

    let key_hash = hash_key(key);
    let conn = db.lock().unwrap();

    // Fetch all admins and compare hashes in constant time
    let mut stmt = conn
        .prepare(
            "SELECT id, name, allowed_ips, expires_at, disabled, created_at, last_used_at, api_key_hash, role
             FROM admins",
        )
        .map_err(|_| AuthError::InvalidKey)?;
    let admin = stmt
        .query_map([], |row| {
            let stored_hash: String = row.get(7)?;
            Ok((
                AdminInfo {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    allowed_ips: row.get(2)?,
                    expires_at: row.get(3)?,
                    disabled: row.get::<_, i32>(4)? != 0,
                    created_at: row.get(5)?,
                    last_used_at: row.get(6)?,
                    role: row.get(8)?,
                },
                stored_hash,
            ))
        })
        .map_err(|_| AuthError::InvalidKey)?
        .filter_map(|r| r.ok())
        .find(|(_, stored_hash)| key_hash.as_bytes().ct_eq(stored_hash.as_bytes()).into())
        .map(|(admin, _)| admin)
        .ok_or(AuthError::InvalidKey)?;

    if admin.disabled {
        return Err(AuthError::Disabled);
    }

    if let Some(ref exp) = admin.expires_at {
        // Fail closed: an unparseable expiry is treated as expired rather than
        // ignored, so a malformed value cannot authenticate indefinitely.
        match parse_expires_at(exp) {
            Some(expires) if Utc::now() <= expires => {}
            _ => return Err(AuthError::Expired),
        }
    }

    if let (Some(ref cidrs), Some(ip)) = (&admin.allowed_ips, client_ip) {
        let allowed = cidrs.split(',').any(|cidr| {
            cidr.trim()
                .parse::<ipnetwork::IpNetwork>()
                .map(|net| net.contains(ip))
                .unwrap_or(false)
        });
        if !allowed {
            return Err(AuthError::IpNotAllowed);
        }
    }

    // Update last_used_at
    let _ = conn.execute(
        "UPDATE admins SET last_used_at = datetime('now') WHERE id = ?1",
        params![admin.id],
    );

    Ok(admin)
}

/// Disable an admin by name.
pub fn disable_admin(db: &Db, name: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE admins SET disabled = 1 WHERE name = ?1",
        params![name],
    )?;
    Ok(changed > 0)
}

/// Enable an admin by name.
pub fn enable_admin(db: &Db, name: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE admins SET disabled = 0 WHERE name = ?1",
        params![name],
    )?;
    Ok(changed > 0)
}

/// Delete an admin by name.
pub fn delete_admin(db: &Db, name: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute("DELETE FROM admins WHERE name = ?1", params![name])?;
    Ok(changed > 0)
}

/// Rotate an admin's API key. Returns the new plaintext key.
pub fn rotate_key(db: &Db, name: &str) -> rusqlite::Result<Option<String>> {
    let key = generate_key();
    let key_hash = hash_key(&key);
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE admins SET api_key_hash = ?1 WHERE name = ?2",
        params![key_hash, name],
    )?;
    if changed > 0 {
        Ok(Some(key))
    } else {
        Ok(None)
    }
}

#[derive(Debug)]
pub enum AuthError {
    InvalidKey,
    Disabled,
    Expired,
    IpNotAllowed,
    InvalidSession,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidKey => write!(f, "invalid API key"),
            Self::Disabled => write!(f, "admin account is disabled"),
            Self::Expired => write!(f, "API key has expired"),
            Self::IpNotAllowed => write!(f, "client IP not in allowed list"),
            Self::InvalidSession => write!(f, "invalid or expired session"),
        }
    }
}

// ── User management ──

/// Check an email an admin gives for a new user: what an identity provider
/// could send, not just anything. Returns the reason it is refused.
pub fn check_user_email(email: &str) -> Result<(), &'static str> {
    if email.is_empty() {
        return Err("email is required");
    }
    if email.len() > 254 {
        return Err("email is longer than 254 characters");
    }
    if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("email must not contain spaces or control characters");
    }
    if !email.contains('@') {
        return Err("email must contain @");
    }
    if looks_like_reused_owner(email) {
        return Err("email must not end in #r followed by digits");
    }
    Ok(())
}

/// Check a display name an admin gives for a new user.
pub fn check_user_name(name: &str) -> Result<(), &'static str> {
    if name.chars().count() > 200 {
        return Err("name is longer than 200 characters");
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("name must not contain control characters");
    }
    Ok(())
}

/// How an OIDC login matched the users table (`upsert_user`).
#[derive(Debug)]
pub enum OidcLogin {
    /// Logged in: the user's profile and last_login_at were updated, or the
    /// user was created.
    User(User),
    /// No user has this email, and creating one was not allowed
    /// (`auto_create_users = false`).
    NoAccount,
    /// The user with this email is bound to a different OIDC subject. Their
    /// identity provider account is not the one that logged in before, so
    /// the login is refused; `rustguac reset-oidc-subject` releases the
    /// binding after a provider migration.
    SubjectMismatch,
    /// More than one user has this email in a different case, so it is not
    /// clear who is logging in. Nothing was changed.
    Ambiguous,
    /// No user has this email, and its identity belongs to a deleted user,
    /// so it is not created on login: an admin has to re-create it
    /// (audit 2027-01, P14).
    Deleted,
    /// The only user this email matches has a lookalike of it (the same
    /// identity key, but not the same email in ASCII case, such as a Kelvin
    /// sign for `k`) and has not logged in yet, so no subject proves the
    /// login is theirs. Nothing was changed (audit 2027-01, P13). Also a
    /// new user whose email ends like a reused identity's owner key
    /// (`looks_like_reused_owner`), which is someone else's too.
    Lookalike,
}

/// Which user an email names (`find_user_for_email`).
enum EmailMatch {
    /// One user: their id and recorded OIDC subject.
    One(i64, Option<String>),
    None,
    /// Several users match ignoring case and none exactly.
    Ambiguous,
}

/// The user an email names: an exact match, or else the one user whose email
/// matches ignoring case (providers and admins do not always agree on case).
fn find_user_for_email(conn: &Connection, email: &str) -> rusqlite::Result<EmailMatch> {
    let exact = conn.query_row(
        "SELECT id, oidc_subject FROM users WHERE email = ?1",
        params![email],
        |row| Ok(EmailMatch::One(row.get(0)?, row.get(1)?)),
    );
    match exact {
        Ok(found) => return Ok(found),
        Err(rusqlite::Error::QueryReturnedNoRows) => {}
        Err(e) => return Err(e),
    }
    let mut stmt = conn.prepare(
        "SELECT id, oidc_subject FROM users WHERE identity_key(email) = identity_key(?1)",
    )?;
    let mut rows: Vec<EmailMatch> = stmt
        .query_map(params![email], |row| {
            Ok(EmailMatch::One(row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(match rows.len() {
        0 => EmailMatch::None,
        1 => rows.remove(0),
        _ => EmailMatch::Ambiguous,
    })
}

fn user_by_id(conn: &Connection, id: i64) -> rusqlite::Result<User> {
    conn.query_row(
        "SELECT id, email, name, oidc_subject, role, disabled, created_at, last_login_at, oidc_groups
         FROM users WHERE id = ?1",
        params![id],
        |row| {
            Ok(User {
                id: row.get(0)?,
                email: row.get(1)?,
                name: row.get(2)?,
                oidc_subject: row.get(3)?,
                role: row.get(4)?,
                disabled: row.get::<_, i32>(5)? != 0,
                created_at: row.get(6)?,
                last_login_at: row.get(7)?,
                oidc_groups: row.get(8)?,
            })
        },
    )
}

/// Record an OIDC login.
///
/// The user is found by email, ignoring case. A user who has logged in before
/// is bound to the OIDC subject (`sub`) their provider sent then: a login
/// with the same email but a different subject is refused
/// (`SubjectMismatch`), because the email alone is not proof of identity (a
/// provider may let people set it). A user who has not logged in yet, such
/// as one an admin added, takes the subject of their first login, but only
/// a login whose email is theirs exactly or in another ASCII case: a
/// lookalike (the same identity key through Unicode folding) is refused
/// (`Lookalike`), or it could claim a pre-provisioned row, admin role and
/// all.
///
/// A user not in the table is created with `default_role` when
/// `create_if_missing` is set; otherwise `NoAccount` and nothing is written
/// (OIDC `auto_create_users = false`).
pub fn upsert_user(
    db: &Db,
    email: &str,
    name: &str,
    oidc_subject: Option<&str>,
    default_role: &str,
    groups: &[String],
    create_if_missing: bool,
) -> rusqlite::Result<OidcLogin> {
    let groups_str = encode_groups(groups);
    let conn = db.lock().unwrap();
    let id = match find_user_for_email(&conn, email)? {
        EmailMatch::Ambiguous => return Ok(OidcLogin::Ambiguous),
        EmailMatch::One(id, recorded) => {
            if let (Some(recorded), Some(subject)) = (recorded.as_deref(), oidc_subject) {
                if recorded != subject {
                    return Ok(OidcLogin::SubjectMismatch);
                }
            }
            if recorded.is_none() {
                // Nothing binds this row to a provider account yet, so the
                // email is the only claim to it (audit 2027-01, P13).
                let stored: String = conn.query_row(
                    "SELECT email FROM users WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )?;
                if !stored.eq_ignore_ascii_case(email) {
                    return Ok(OidcLogin::Lookalike);
                }
            }
            conn.execute(
                "UPDATE users SET
                     name = ?2,
                     oidc_subject = COALESCE(?3, oidc_subject),
                     oidc_groups = ?4,
                     last_login_at = datetime('now')
                 WHERE id = ?1",
                params![id, name, oidc_subject, groups_str],
            )?;
            id
        }
        EmailMatch::None if create_if_missing && is_tombstoned(&conn, email)? => {
            return Ok(OidcLogin::Deleted);
        }
        // A new user whose email reads as a reused identity's owner key
        // would share that user's VDI desktop (audit 2027-01, F-P14a).
        EmailMatch::None if create_if_missing && looks_like_reused_owner(email) => {
            return Ok(OidcLogin::Lookalike);
        }
        EmailMatch::None if create_if_missing => {
            conn.execute(
                "INSERT INTO users (email, name, oidc_subject, role, oidc_groups, last_login_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
                params![email, name, oidc_subject, default_role, groups_str],
            )?;
            conn.last_insert_rowid()
        }
        EmailMatch::None => return Ok(OidcLogin::NoAccount),
    };
    user_by_id(&conn, id).map(OidcLogin::User)
}

/// Why `create_user` did not add a user.
#[derive(Debug)]
pub enum CreateUserError {
    /// A user with this email already exists, in any case.
    Exists,
    /// The email's identity belongs to a deleted user; creating it again
    /// needs `reuse_deleted` (audit 2027-01, P14).
    Deleted,
    Db(rusqlite::Error),
}

impl From<rusqlite::Error> for CreateUserError {
    fn from(e: rusqlite::Error) -> Self {
        CreateUserError::Db(e)
    }
}

impl std::fmt::Display for CreateUserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CreateUserError::Exists => write!(f, "a user with that email already exists"),
            CreateUserError::Deleted => write!(f, "a user with that email was deleted"),
            CreateUserError::Db(e) => write!(f, "{e}"),
        }
    }
}

/// Pre-provision a user so they can log in via OIDC when automatic account
/// creation is disabled. The OIDC subject, name and groups are filled in on
/// first login. Refused if a user with the same email exists in any case,
/// since logins match email ignoring case.
#[cfg(test)]
pub fn create_user(db: &Db, email: &str, name: &str, role: &str) -> Result<User, CreateUserError> {
    create_user_reusing(db, email, name, role, false).map(|(user, _)| user)
}

/// `create_user`, for an email whose identity may belong to a deleted user
/// (`deleted_identities`). Without `reuse_deleted` that is refused
/// (`Deleted`). With it the user is created as a new identity: they get an
/// `identity_suffix` (`r<id>`), so the deleted user's VDI account,
/// container and credential variables are not theirs, and the identity is
/// no longer recorded as deleted. Returns the user and whether a deleted
/// identity was reused.
pub fn create_user_reusing(
    db: &Db,
    email: &str,
    name: &str,
    role: &str,
    reuse_deleted: bool,
) -> Result<(User, bool), CreateUserError> {
    let conn = db.lock().unwrap();
    let taken: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE identity_key(email) = identity_key(?1)",
        params![email],
        |row| row.get(0),
    )?;
    if taken > 0 {
        return Err(CreateUserError::Exists);
    }
    let deleted = is_tombstoned(&conn, email)?;
    if deleted && !reuse_deleted {
        return Err(CreateUserError::Deleted);
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO users (email, name, role) VALUES (?1, ?2, ?3)",
        params![email, name, role],
    )?;
    let id = tx.last_insert_rowid();
    if deleted {
        tx.execute(
            "UPDATE users SET identity_suffix = ?2 WHERE id = ?1",
            params![id, format!("r{id}")],
        )?;
        tx.execute(
            "DELETE FROM deleted_identities WHERE identity_key = identity_key(?1)",
            params![email],
        )?;
    }
    tx.commit()?;
    Ok((user_by_id(&conn, id)?, deleted))
}

/// Forget the OIDC subject a user is bound to, so their next login binds to
/// whatever subject it brings. For moving to a different identity provider,
/// where every user's subject changes. Returns the user's stored email, or
/// `None` when no user (or, ignoring case, more than one) has this email.
pub fn reset_oidc_subject(db: &Db, email: &str) -> rusqlite::Result<Option<String>> {
    let conn = db.lock().unwrap();
    match find_user_for_email(&conn, email)? {
        EmailMatch::One(id, _) => {
            conn.execute(
                "UPDATE users SET oidc_subject = NULL WHERE id = ?1",
                params![id],
            )?;
            Ok(Some(user_by_id(&conn, id)?.email))
        }
        _ => Ok(None),
    }
}

/// Create an auth session for a user. Returns the plaintext session token
/// (256-bit hex). Only the SHA-256 hash is stored in the database.
pub fn create_auth_session(db: &Db, user_id: i64, ttl_secs: u64) -> rusqlite::Result<String> {
    let token = generate_key();
    let token_hash = hash_key(&token);
    let conn = db.lock().unwrap();
    let ttl_modifier = format!("+{} seconds", ttl_secs);
    conn.execute(
        "INSERT INTO auth_sessions (token_hash, user_id, expires_at)
         VALUES (?1, ?2, datetime('now', ?3))",
        params![token_hash, user_id, ttl_modifier],
    )?;
    Ok(token)
}

/// Delete all auth sessions for a user (force logout).
pub fn delete_user_sessions(db: &Db, user_id: i64) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    conn.execute(
        "DELETE FROM auth_sessions WHERE user_id = ?1",
        params![user_id],
    )
}

/// Every user whose email matches ignoring case.
pub fn users_matching_email(db: &Db, email: &str) -> rusqlite::Result<Vec<User>> {
    let conn = db.lock().unwrap();
    let ids: Vec<i64> = {
        let mut stmt =
            conn.prepare("SELECT id FROM users WHERE identity_key(email) = identity_key(?1)")?;
        let rows = stmt.query_map(params![email], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    ids.into_iter().map(|id| user_by_id(&conn, id)).collect()
}

/// Look up a user by email.
pub fn get_user_by_email(db: &Db, email: &str) -> rusqlite::Result<User> {
    let conn = db.lock().unwrap();
    conn.query_row(
        "SELECT id, email, name, oidc_subject, role, disabled, created_at, last_login_at, oidc_groups
         FROM users WHERE email = ?1",
        params![email],
        |row| {
            Ok(User {
                id: row.get(0)?,
                email: row.get(1)?,
                name: row.get(2)?,
                oidc_subject: row.get(3)?,
                role: row.get(4)?,
                disabled: row.get::<_, i32>(5)? != 0,
                created_at: row.get(6)?,
                last_login_at: row.get(7)?,
                oidc_groups: row.get(8)?,
            })
        },
    )
}

/// Validate an auth session token. Returns the user if valid and not expired/disabled.
/// The token is hashed before lookup — only hashes are stored in the database.
pub fn validate_auth_session(db: &Db, token: &str) -> Result<User, AuthError> {
    let token_hash = hash_key(token);
    let conn = db.lock().unwrap();
    conn.query_row(
        "SELECT u.id, u.email, u.name, u.oidc_subject, u.role, u.disabled, u.created_at, u.last_login_at, u.oidc_groups
         FROM auth_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?1 AND s.expires_at > datetime('now')",
        params![token_hash],
        |row| {
            Ok(User {
                id: row.get(0)?,
                email: row.get(1)?,
                name: row.get(2)?,
                oidc_subject: row.get(3)?,
                role: row.get(4)?,
                disabled: row.get::<_, i32>(5)? != 0,
                created_at: row.get(6)?,
                last_login_at: row.get(7)?,
                oidc_groups: row.get(8)?,
            })
        },
    )
    .map_err(|_| AuthError::InvalidSession)
    .and_then(|user| {
        if user.disabled {
            Err(AuthError::Disabled)
        } else {
            Ok(user)
        }
    })
}

/// Delete an auth session (logout). Token is hashed before lookup.
pub fn delete_auth_session(db: &Db, token: &str) -> rusqlite::Result<bool> {
    let token_hash = hash_key(token);
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "DELETE FROM auth_sessions WHERE token_hash = ?1",
        params![token_hash],
    )?;
    Ok(changed > 0)
}

/// Clean up expired auth sessions.
pub fn cleanup_expired_sessions(db: &Db) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    conn.execute(
        "DELETE FROM auth_sessions WHERE expires_at <= datetime('now')",
        [],
    )
}

/// List all users.
pub fn list_users(db: &Db) -> rusqlite::Result<Vec<User>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id, email, name, oidc_subject, role, disabled, created_at, last_login_at, oidc_groups
         FROM users ORDER BY id",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(User {
            id: row.get(0)?,
            email: row.get(1)?,
            name: row.get(2)?,
            oidc_subject: row.get(3)?,
            role: row.get(4)?,
            disabled: row.get::<_, i32>(5)? != 0,
            created_at: row.get(6)?,
            last_login_at: row.get(7)?,
            oidc_groups: row.get(8)?,
        })
    })?;
    rows.collect()
}

/// Every user's id and stored email.
pub fn user_ids_and_emails(db: &Db) -> rusqlite::Result<Vec<(i64, String)>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id, email FROM users ORDER BY id")?;
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

/// The users there were when credential variables moved off the old Vault
/// key, as (user id, old key). See `init_db`.
pub fn legacy_cred_keys(db: &Db) -> rusqlite::Result<Vec<(i64, String)>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT user_id, legacy_key FROM legacy_cred_keys")?;
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

/// Set a user's role by email.
pub fn set_user_role(db: &Db, email: &str, role: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE users SET role = ?1 WHERE email = ?2",
        params![role, email],
    )?;
    Ok(changed > 0)
}

/// Disable a user by email.
pub fn disable_user(db: &Db, email: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE users SET disabled = 1 WHERE email = ?1",
        params![email],
    )?;
    Ok(changed > 0)
}

/// Enable a user by email.
pub fn enable_user(db: &Db, email: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE users SET disabled = 0 WHERE email = ?1",
        params![email],
    )?;
    Ok(changed > 0)
}

/// Delete a user by email (also deletes their auth sessions and API tokens).
pub fn delete_user(db: &Db, email: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    // Delete auth sessions first
    conn.execute(
        "DELETE FROM auth_sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?1)",
        params![email],
    )?;
    // Delete user API tokens
    conn.execute(
        "DELETE FROM user_api_tokens WHERE user_id IN (SELECT id FROM users WHERE email = ?1)",
        params![email],
    )?;
    conn.execute(
        "DELETE FROM user_favourites WHERE identity_key(user_email) = identity_key(?1)",
        params![email],
    )?;
    let changed = conn.execute("DELETE FROM users WHERE email = ?1", params![email])?;
    if changed > 0 {
        // audit 2027-01, P14: the identity is recorded as deleted, so it is
        // not created again (by an admin, the CLI or an OIDC login) without
        // a full admin choosing to reuse it, which starts it fresh.
        conn.execute(
            "INSERT OR REPLACE INTO deleted_identities (identity_key, email)
             VALUES (identity_key(?1), ?1)",
            params![email],
        )?;
    }
    Ok(changed > 0)
}

// ── Favourites (#335) ──

/// Most favourites one user may have.
pub const MAX_FAVOURITES: usize = 500;

/// One favourite: the entry it names, as (scope, folder path, entry name).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Favourite {
    pub scope: String,
    pub folder: String,
    pub entry: String,
}

/// A user's favourites, oldest first. Emails are compared ignoring case.
pub fn list_favourites(db: &Db, email: &str) -> rusqlite::Result<Vec<Favourite>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT scope, folder, entry FROM user_favourites WHERE identity_key(user_email) = identity_key(?1)
         ORDER BY created_at, rowid",
    )?;
    let rows = stmt.query_map(params![email], |r| {
        Ok(Favourite {
            scope: r.get(0)?,
            folder: r.get(1)?,
            entry: r.get(2)?,
        })
    })?;
    rows.collect()
}

/// Add a favourite. Returns false if the user already has `MAX_FAVOURITES`.
/// Adding one that exists is a no-op.
pub fn add_favourite(db: &Db, email: &str, fav: &Favourite) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM user_favourites WHERE identity_key(user_email) = identity_key(?1)",
        params![email],
        |r| r.get(0),
    )?;
    if count as usize >= MAX_FAVOURITES {
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM user_favourites WHERE identity_key(user_email) = identity_key(?1) AND scope = ?2 AND folder = ?3 AND entry = ?4",
                params![email, fav.scope, fav.folder, fav.entry],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        return Ok(exists);
    }
    conn.execute(
        "INSERT OR IGNORE INTO user_favourites (user_email, scope, folder, entry)
         VALUES (identity_key(?1), ?2, ?3, ?4)",
        params![email, fav.scope, fav.folder, fav.entry],
    )?;
    Ok(true)
}

pub fn remove_favourite(db: &Db, email: &str, fav: &Favourite) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "DELETE FROM user_favourites WHERE identity_key(user_email) = identity_key(?1) AND scope = ?2 AND folder = ?3 AND entry = ?4",
        params![email, fav.scope, fav.folder, fav.entry],
    )?;
    Ok(())
}

/// Point every user's favourites in `folder` and below at the folder's new
/// path, after a folder move (#372). Returns how many were moved. A star the
/// user already had at the new path (a leftover from a folder of the same
/// name deleted earlier) is replaced rather than duplicated.
pub fn move_favourites(
    db: &Db,
    scope: &str,
    folder: &str,
    new_scope: &str,
    new_folder: &str,
) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    // A prefix compare, not LIKE: folder names may contain `_`.
    conn.execute(
        "UPDATE OR REPLACE user_favourites
            SET scope = ?3,
                folder = ?4 || substr(folder, length(?2) + 1)
          WHERE scope = ?1
            AND (folder = ?2 OR substr(folder, 1, length(?2) + 1) = ?2 || '/')",
        params![scope, folder, new_scope, new_folder],
    )
}

// ── Group-to-role mappings ──

/// A mapping from an OIDC group name to a role.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupRoleMapping {
    pub id: i64,
    pub oidc_group: String,
    pub role: String,
    pub created_at: String,
}

/// List all group-to-role mappings.
pub fn list_group_mappings(db: &Db) -> rusqlite::Result<Vec<GroupRoleMapping>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, oidc_group, role, created_at FROM group_role_mappings ORDER BY id")?;
    let rows = stmt.query_map([], |row| {
        Ok(GroupRoleMapping {
            id: row.get(0)?,
            oidc_group: row.get(1)?,
            role: row.get(2)?,
            created_at: row.get(3)?,
        })
    })?;
    rows.collect()
}

/// Create a group-to-role mapping. Returns the new mapping.
pub fn create_group_mapping(
    db: &Db,
    oidc_group: &str,
    role: &str,
) -> rusqlite::Result<GroupRoleMapping> {
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO group_role_mappings (oidc_group, role) VALUES (?1, ?2)",
        params![oidc_group, role],
    )?;
    let id = conn.last_insert_rowid();
    conn.query_row(
        "SELECT id, oidc_group, role, created_at FROM group_role_mappings WHERE id = ?1",
        params![id],
        |row| {
            Ok(GroupRoleMapping {
                id: row.get(0)?,
                oidc_group: row.get(1)?,
                role: row.get(2)?,
                created_at: row.get(3)?,
            })
        },
    )
}

/// Update a group-to-role mapping by id.
pub fn update_group_mapping(
    db: &Db,
    id: i64,
    oidc_group: &str,
    role: &str,
) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "UPDATE group_role_mappings SET oidc_group = ?1, role = ?2 WHERE id = ?3",
        params![oidc_group, role, id],
    )?;
    Ok(changed > 0)
}

/// Delete a group-to-role mapping by id.
pub fn delete_group_mapping(db: &Db, id: i64) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute("DELETE FROM group_role_mappings WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

/// Upsert OIDC groups observed in a login token, updating last_seen.
pub fn upsert_seen_groups(db: &Db, groups: &[String]) -> rusqlite::Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    let mut conn = db.lock().unwrap();
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO seen_groups (name) VALUES (?1)
             ON CONFLICT(name) DO UPDATE SET last_seen = datetime('now')",
        )?;
        for g in groups {
            let trimmed = g.trim();
            if !trimmed.is_empty() {
                stmt.execute(params![trimmed])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// List all known OIDC groups — union of configured role-mappings and groups
/// ever seen in a user's login claims. Sorted case-insensitively.
pub fn list_known_groups(db: &Db) -> rusqlite::Result<Vec<String>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT g FROM (
            SELECT oidc_group AS g FROM group_role_mappings
            UNION
            SELECT name AS g FROM seen_groups
         )
         WHERE g IS NOT NULL AND g <> ''
         ORDER BY g COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    rows.collect()
}

// ── User API tokens ──

/// Create a user API token. Returns the plaintext token (shown once).
/// The token is prefixed with `rgu_` to distinguish from admin keys.
/// `minted_by` is who made it when that isn't the owner.
pub fn create_user_token(
    db: &Db,
    user_id: i64,
    name: &str,
    max_role: Option<&str>,
    expires_at: Option<&str>,
    minted_by: Option<&Minter>,
) -> rusqlite::Result<(i64, String)> {
    let raw_key = generate_key();
    let token = format!("rgu_{}", raw_key);
    let token_hash = hash_key(&token);
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO user_api_tokens (user_id, name, token_hash, max_role, expires_at, minted_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            user_id,
            name,
            token_hash,
            max_role,
            expires_at,
            minted_by.map(Minter::encode)
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok((id, token))
}

/// List all tokens for a specific user (no key material).
pub fn list_user_tokens(db: &Db, user_id: i64) -> rusqlite::Result<Vec<UserApiToken>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id, user_id, name, max_role, expires_at, disabled, created_at, last_used_at, minted_by
         FROM user_api_tokens WHERE user_id = ?1 ORDER BY id",
    )?;
    let rows = stmt.query_map(params![user_id], |row| {
        Ok(UserApiToken {
            id: row.get(0)?,
            user_id: row.get(1)?,
            name: row.get(2)?,
            max_role: row.get(3)?,
            expires_at: row.get(4)?,
            disabled: row.get::<_, i32>(5)? != 0,
            created_at: row.get(6)?,
            last_used_at: row.get(7)?,
            minted_by: row.get(8)?,
        })
    })?;
    rows.collect()
}

/// Admin view: list all user tokens with the user's email.
pub fn list_all_user_tokens(db: &Db) -> rusqlite::Result<Vec<(UserApiToken, String)>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT t.id, t.user_id, t.name, t.max_role, t.expires_at, t.disabled, t.created_at, t.last_used_at, u.email, t.minted_by
         FROM user_api_tokens t
         JOIN users u ON u.id = t.user_id
         ORDER BY t.id",
    )?;
    let rows = stmt.query_map([], |row| {
        let token = UserApiToken {
            id: row.get(0)?,
            user_id: row.get(1)?,
            name: row.get(2)?,
            max_role: row.get(3)?,
            expires_at: row.get(4)?,
            disabled: row.get::<_, i32>(5)? != 0,
            created_at: row.get(6)?,
            last_used_at: row.get(7)?,
            minted_by: row.get(9)?,
        };
        let email: String = row.get(8)?;
        Ok((token, email))
    })?;
    rows.collect()
}

/// Validate a user API token. Returns the user and token metadata.
/// Checks: exists, not disabled, not expired, user not disabled. The caller
/// checks who made it, then records the use (`auth::authenticate_user_token`).
/// Uses constant-time hash comparison (defence-in-depth against timing attacks).
pub fn validate_user_token(db: &Db, token: &str) -> Result<(User, UserApiToken), AuthError> {
    use subtle::ConstantTimeEq;

    let token_hash = hash_key(token);
    let conn = db.lock().unwrap();

    // Fetch all tokens with their users and compare hashes in constant time
    let mut stmt = conn
        .prepare(
            "SELECT t.id, t.user_id, t.name, t.max_role, t.expires_at, t.disabled, t.created_at, t.last_used_at,
                    u.id, u.email, u.name, u.oidc_subject, u.role, u.disabled, u.created_at, u.last_login_at, u.oidc_groups,
                    t.token_hash, t.minted_by
             FROM user_api_tokens t
             JOIN users u ON u.id = t.user_id",
        )
        .map_err(|_| AuthError::InvalidKey)?;
    let (user, token_info) = stmt
        .query_map([], |row| {
            let stored_hash: String = row.get(17)?;
            let token_info = UserApiToken {
                id: row.get(0)?,
                user_id: row.get(1)?,
                name: row.get(2)?,
                max_role: row.get(3)?,
                expires_at: row.get(4)?,
                disabled: row.get::<_, i32>(5)? != 0,
                created_at: row.get(6)?,
                last_used_at: row.get(7)?,
                minted_by: row.get(18)?,
            };
            let user = User {
                id: row.get(8)?,
                email: row.get(9)?,
                name: row.get(10)?,
                oidc_subject: row.get(11)?,
                role: row.get(12)?,
                disabled: row.get::<_, i32>(13)? != 0,
                created_at: row.get(14)?,
                last_login_at: row.get(15)?,
                oidc_groups: row.get(16)?,
            };
            Ok((user, token_info, stored_hash))
        })
        .map_err(|_| AuthError::InvalidKey)?
        .filter_map(|r| r.ok())
        .find(|(_, _, stored_hash)| token_hash.as_bytes().ct_eq(stored_hash.as_bytes()).into())
        .map(|(user, token_info, _)| (user, token_info))
        .ok_or(AuthError::InvalidKey)?;

    if token_info.disabled {
        return Err(AuthError::Disabled);
    }

    if user.disabled {
        return Err(AuthError::Disabled);
    }

    if let Some(ref exp) = token_info.expires_at {
        // Fail closed: an unparseable expiry is treated as expired rather than
        // ignored, so a malformed value cannot authenticate indefinitely.
        match parse_expires_at(exp) {
            Some(expires) if Utc::now() <= expires => {}
            _ => return Err(AuthError::Expired),
        }
    }

    Ok((user, token_info))
}

/// Record that a token was just used.
pub fn touch_user_token(db: &Db, token_id: i64) {
    let conn = db.lock().unwrap();
    let _ = conn.execute(
        "UPDATE user_api_tokens SET last_used_at = datetime('now') WHERE id = ?1",
        params![token_id],
    );
}

/// Revoke (delete) a specific token. Ownership check: user_id must match.
pub fn revoke_user_token(db: &Db, user_id: i64, token_id: i64) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "DELETE FROM user_api_tokens WHERE id = ?1 AND user_id = ?2",
        params![token_id, user_id],
    )?;
    Ok(changed > 0)
}

/// Admin: revoke any user's token by ID (no ownership check).
/// The email of the user owning token `token_id`, if it exists.
pub fn user_token_owner(db: &Db, token_id: i64) -> rusqlite::Result<Option<String>> {
    let conn = db.lock().unwrap();
    conn.query_row(
        "SELECT u.email FROM user_api_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ?1",
        params![token_id],
        |row| row.get(0),
    )
    .optional()
}

pub fn admin_revoke_user_token(db: &Db, token_id: i64) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    let changed = conn.execute(
        "DELETE FROM user_api_tokens WHERE id = ?1",
        params![token_id],
    )?;
    Ok(changed > 0)
}

/// Clean up expired user API tokens.
pub fn cleanup_expired_user_tokens(db: &Db) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    conn.execute(
        "DELETE FROM user_api_tokens WHERE expires_at IS NOT NULL AND expires_at <= datetime('now')",
        [],
    )
}

// ── Token audit log ──

/// Log a token lifecycle event.
pub fn log_token_event(
    db: &Db,
    token_id: Option<i64>,
    token_name: Option<&str>,
    user_email: &str,
    action: &str,
    ip_addr: Option<&str>,
    details: Option<&str>,
) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO token_audit_log (token_id, token_name, user_email, action, ip_addr, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![token_id, token_name, user_email, action, ip_addr, details],
    )?;
    Ok(())
}

/// List token audit log entries, most recent first, with optional limit.
pub fn list_token_audit_log(
    db: &Db,
    limit: u32,
    user_email: Option<&str>,
) -> rusqlite::Result<Vec<TokenAuditEntry>> {
    let conn = db.lock().unwrap();
    let (sql, params_vec): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) =
        if let Some(email) = user_email {
            (
                "SELECT id, token_id, token_name, user_email, action, ip_addr, details, created_at
             FROM token_audit_log WHERE user_email = ?1 ORDER BY id DESC LIMIT ?2",
                vec![Box::new(email.to_string()), Box::new(limit)],
            )
        } else {
            (
                "SELECT id, token_id, token_name, user_email, action, ip_addr, details, created_at
             FROM token_audit_log ORDER BY id DESC LIMIT ?1",
                vec![Box::new(limit)],
            )
        };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
        Ok(TokenAuditEntry {
            id: row.get(0)?,
            token_id: row.get(1)?,
            token_name: row.get(2)?,
            user_email: row.get(3)?,
            action: row.get(4)?,
            ip_addr: row.get(5)?,
            details: row.get(6)?,
            created_at: row.get(7)?,
        })
    })?;
    rows.collect()
}

/// Clean up old audit log entries (retain last N days).
pub fn cleanup_old_audit_log(db: &Db, retain_days: u32) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    let modifier = format!("-{} days", retain_days);
    let tok = conn.execute(
        "DELETE FROM token_audit_log WHERE created_at < datetime('now', ?1)",
        params![&modifier],
    )?;
    let ab = conn.execute(
        "DELETE FROM addressbook_audit_log WHERE created_at < datetime('now', ?1)",
        params![&modifier],
    )?;
    let cli = conn.execute(
        "DELETE FROM cli_audit_log WHERE created_at < datetime('now', ?1)",
        params![&modifier],
    )?;
    let admin = conn.execute(
        "DELETE FROM admin_audit_log WHERE created_at < datetime('now', ?1)",
        params![&modifier],
    )?;
    Ok(tok + ab + cli + admin)
}

// ── Connections (address book) audit log ──

/// Log a destructive or mutating connections action. Persisted in SQLite.
///
/// `details` is a free-form text blob (callers typically write JSON) but must
/// never contain entry field values or full request bodies (see
/// feedback_audit_log_scope.md). Counts, booleans, field-name lists are fine.
#[allow(clippy::too_many_arguments)]
pub fn log_addressbook_event(
    db: &Db,
    user_email: &str,
    action: &str,
    scope: &str,
    folder_path: &str,
    entry_name: Option<&str>,
    ip_addr: Option<&str>,
    details: Option<&str>,
) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO addressbook_audit_log
            (user_email, action, scope, folder_path, entry_name, ip_addr, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user_email,
            action,
            scope,
            folder_path,
            entry_name,
            ip_addr,
            details
        ],
    )?;
    Ok(())
}

// ── CLI audit log ──

/// Record an administrative action performed through the CLI.
///
/// CLI commands run locally with direct database access, so they bypass the
/// API's authenticated audit trail entirely; without this a role grant or an
/// account deletion made from a shell leaves no record at all.
///
/// `target` names what was acted on (an admin name, a user email, an OIDC
/// group). `details` is free-form and, like the other audit logs, must stay a
/// headline: never API keys, passwords, or full field values (see
/// feedback_audit_log_scope.md).
pub fn log_cli_event(
    db: &Db,
    os_user: &str,
    action: &str,
    target: Option<&str>,
    details: Option<&str>,
) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO cli_audit_log (os_user, action, target, details)
         VALUES (?1, ?2, ?3, ?4)",
        params![os_user, action, target, details],
    )?;
    Ok(())
}

/// List connections audit log entries, most recent first, with optional
/// filters for limit and user_email.
pub fn list_addressbook_audit_log(
    db: &Db,
    limit: u32,
    user_email: Option<&str>,
) -> rusqlite::Result<Vec<AddressbookAuditEntry>> {
    let conn = db.lock().unwrap();
    let (sql, params_vec): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) =
        if let Some(email) = user_email {
            (
                "SELECT id, user_email, action, scope, folder_path, entry_name,
                        ip_addr, details, created_at
                 FROM addressbook_audit_log WHERE user_email = ?1
                 ORDER BY id DESC LIMIT ?2",
                vec![Box::new(email.to_string()), Box::new(limit)],
            )
        } else {
            (
                "SELECT id, user_email, action, scope, folder_path, entry_name,
                        ip_addr, details, created_at
                 FROM addressbook_audit_log ORDER BY id DESC LIMIT ?1",
                vec![Box::new(limit)],
            )
        };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
        Ok(AddressbookAuditEntry {
            id: row.get(0)?,
            user_email: row.get(1)?,
            action: row.get(2)?,
            scope: row.get(3)?,
            folder_path: row.get(4)?,
            entry_name: row.get(5)?,
            ip_addr: row.get(6)?,
            details: row.get(7)?,
            created_at: row.get(8)?,
        })
    })?;
    rows.collect()
}

// ── Session history ──

/// Record a new session in the history table.
#[allow(clippy::too_many_arguments)]
pub fn insert_session_history(
    db: &Db,
    session_id: &str,
    session_type: &str,
    hostname: &str,
    port: Option<u16>,
    username: &str,
    created_by: &str,
    address_book_entry: Option<&str>,
    address_book_folder: Option<&str>,
    entry_display_name: Option<&str>,
) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "INSERT INTO session_history
         (session_id, session_type, hostname, port, username, created_by,
          address_book_entry, address_book_folder, entry_display_name)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            session_id,
            session_type,
            hostname,
            port.map(|p| p as i64),
            username,
            created_by,
            address_book_entry,
            address_book_folder,
            entry_display_name,
        ],
    )?;
    Ok(())
}

/// Mark every history row still `active` as `interrupted`. At startup (after a
/// crash or kill) nothing from the previous process is live, but when it ended
/// is unknown, so `ended_at` stays empty; during a clean shutdown it is now.
/// Returns how many rows changed.
pub fn mark_interrupted_sessions(db: &Db, ended_now: bool) -> rusqlite::Result<usize> {
    let conn = db.lock().unwrap();
    if ended_now {
        conn.execute(
            "UPDATE session_history
             SET status = 'interrupted', ended_at = datetime('now'),
                 duration_secs = MAX(0, CAST(strftime('%s','now') - strftime('%s', started_at) AS INTEGER))
             WHERE status = 'active'",
            [],
        )
    } else {
        conn.execute(
            "UPDATE session_history SET status = 'interrupted' WHERE status = 'active'",
            [],
        )
    }
}

/// Mark a session as ended in the history table.
pub fn end_session_history(
    db: &Db,
    session_id: &str,
    status: &str,
    duration_secs: u64,
    recording_file: Option<&str>,
) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "UPDATE session_history
         SET ended_at = datetime('now'), duration_secs = ?2, status = ?3, recording_file = ?4
         WHERE session_id = ?1 AND ended_at IS NULL",
        params![session_id, duration_secs as i64, status, recording_file],
    )?;
    Ok(())
}

/// Count one more joiner (share link or shadow) in a live session's row.
pub fn note_session_joiner(db: &Db, session_id: &str) -> rusqlite::Result<()> {
    let conn = db.lock().unwrap();
    conn.execute(
        "UPDATE session_history SET joiners = joiners + 1
         WHERE session_id = ?1 AND ended_at IS NULL",
        params![session_id],
    )?;
    Ok(())
}

/// Query session history with optional filters. Returns JSON-ready rows.
#[allow(clippy::too_many_arguments)]
pub fn query_session_history(
    db: &Db,
    user: Option<&str>,
    entry: Option<&str>,
    session_type: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
    limit: u32,
    offset: u32,
) -> rusqlite::Result<(Vec<serde_json::Value>, u32)> {
    let conn = db.lock().unwrap();
    let mut conditions = vec!["1=1".to_string()];
    let mut params_vec: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    let mut idx = 1;

    if let Some(u) = user {
        conditions.push(format!("created_by LIKE ?{}", idx));
        params_vec.push(Box::new(format!("%{}%", u)));
        idx += 1;
    }
    if let Some(e) = entry {
        conditions.push(format!(
            "(address_book_entry LIKE ?{} OR entry_display_name LIKE ?{})",
            idx, idx
        ));
        params_vec.push(Box::new(format!("%{}%", e)));
        idx += 1;
    }
    if let Some(t) = session_type {
        conditions.push(format!("session_type = ?{}", idx));
        params_vec.push(Box::new(t.to_string()));
        idx += 1;
    }
    if let Some(f) = from {
        conditions.push(format!("started_at >= ?{}", idx));
        params_vec.push(Box::new(f.to_string()));
        idx += 1;
    }
    if let Some(t) = to {
        conditions.push(format!("started_at <= ?{}", idx));
        params_vec.push(Box::new(t.to_string()));
        idx += 1;
    }

    let where_clause = conditions.join(" AND ");

    // Count total matching rows
    let count_sql = format!(
        "SELECT COUNT(*) FROM session_history WHERE {}",
        where_clause
    );
    let total: u32 = {
        let mut stmt = conn.prepare(&count_sql)?;
        stmt.query_row(rusqlite::params_from_iter(params_vec.iter()), |row| {
            row.get(0)
        })?
    };

    // Fetch page
    let query_sql = format!(
        "SELECT session_id, session_type, hostname, port, username, created_by,
                address_book_entry, address_book_folder, entry_display_name,
                started_at, ended_at, duration_secs, recording_file, status, joiners
         FROM session_history WHERE {} ORDER BY started_at DESC LIMIT ?{} OFFSET ?{}",
        where_clause,
        idx,
        idx + 1
    );
    params_vec.push(Box::new(limit));
    params_vec.push(Box::new(offset));

    let mut stmt = conn.prepare(&query_sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
            Ok(serde_json::json!({
                "session_id": row.get::<_, String>(0)?,
                "session_type": row.get::<_, String>(1)?,
                "hostname": row.get::<_, String>(2)?,
                "port": row.get::<_, Option<i64>>(3)?,
                "username": row.get::<_, String>(4)?,
                "created_by": row.get::<_, String>(5)?,
                "address_book_entry": row.get::<_, Option<String>>(6)?,
                "address_book_folder": row.get::<_, Option<String>>(7)?,
                "entry_display_name": row.get::<_, Option<String>>(8)?,
                "started_at": row.get::<_, String>(9)?,
                "ended_at": row.get::<_, Option<String>>(10)?,
                "duration_secs": row.get::<_, Option<i64>>(11)?,
                "recording_file": row.get::<_, Option<String>>(12)?,
                "status": row.get::<_, String>(13)?,
                "joiners": row.get::<_, i64>(14)?,
            }))
        })?
        .filter_map(|r| r.ok())
        .collect();

    Ok((rows, total))
}

/// Top connections by session count and total hours.
pub fn top_connections(db: &Db, limit: u32) -> rusqlite::Result<Vec<serde_json::Value>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT COALESCE(entry_display_name, hostname) AS name,
                address_book_entry, address_book_folder, session_type,
                COUNT(*) AS session_count,
                COALESCE(SUM(duration_secs), 0) AS total_secs
         FROM session_history
         GROUP BY COALESCE(address_book_entry, hostname || ':' || COALESCE(port, 0))
         ORDER BY session_count DESC
         LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |row| {
            Ok(serde_json::json!({
                "name": row.get::<_, String>(0)?,
                "address_book_entry": row.get::<_, Option<String>>(1)?,
                "folder": row.get::<_, Option<String>>(2)?,
                "session_type": row.get::<_, Option<String>>(3)?,
                "session_count": row.get::<_, i64>(4)?,
                "total_hours": row.get::<_, i64>(5)? as f64 / 3600.0,
            }))
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// Top users by session count and total hours.
pub fn top_users(db: &Db, limit: u32) -> rusqlite::Result<Vec<serde_json::Value>> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT created_by,
                COUNT(*) AS session_count,
                COALESCE(SUM(duration_secs), 0) AS total_secs,
                MAX(started_at) AS last_session
         FROM session_history
         GROUP BY created_by
         ORDER BY session_count DESC
         LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |row| {
            Ok(serde_json::json!({
                "user": row.get::<_, String>(0)?,
                "session_count": row.get::<_, i64>(1)?,
                "total_hours": row.get::<_, i64>(2)? as f64 / 3600.0,
                "last_session": row.get::<_, String>(3)?,
            }))
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// Summary statistics.
pub fn session_summary(db: &Db) -> rusqlite::Result<serde_json::Value> {
    let conn = db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT COUNT(*) AS total_sessions,
                COALESCE(SUM(duration_secs), 0) AS total_secs,
                COUNT(DISTINCT created_by) AS unique_users,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_now
         FROM session_history",
    )?;
    stmt.query_row([], |row| {
        Ok(serde_json::json!({
            "total_sessions": row.get::<_, i64>(0)?,
            "total_hours": row.get::<_, i64>(1)? as f64 / 3600.0,
            "unique_users": row.get::<_, i64>(2)?,
            "active_now": row.get::<_, i64>(3)?,
        }))
    })
}

/// Clean up old session history entries (retain last N days). Returns rows deleted.
pub fn cleanup_session_history(db: &Db, retain_days: u32) -> rusqlite::Result<usize> {
    if retain_days == 0 {
        return Ok(0); // 0 = keep forever
    }
    let conn = db.lock().unwrap();
    let modifier = format!("-{} days", retain_days);
    conn.execute(
        "DELETE FROM session_history WHERE started_at < datetime('now', ?1)",
        params![modifier],
    )
}

// ── VDI accounts ──

/// The key a VDI account is recorded under: the session creator's login
/// email (or admin API key name) as an identity key (`identity::key`).
pub fn vdi_owner_key(created_by: &str) -> String {
    crate::identity::key(created_by)
}

/// The VDI account name versions before `vdi_accounts` derived from an
/// identity: the email's local part, lower case, with everything but ASCII
/// letters and digits turned into `_`. Many identities map to one name.
pub fn legacy_vdi_account(owner: &str) -> String {
    let owner = vdi_owner_key(owner);
    owner
        .split('@')
        .next()
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// An account name for `owner` that does not depend on the other users:
/// the old-style name cut short, `_`, and `hex_len` hex digits of the
/// SHA-256 of the owner key. At most 32 characters, the Linux limit.
pub fn hashed_vdi_account(owner: &str, hex_len: usize) -> String {
    let key = vdi_owner_key(owner);
    let digest = hex::encode(Sha256::digest(key.as_bytes()));
    let mut base = legacy_vdi_account(&key);
    if base.is_empty() {
        base = "user".into();
    }
    base.truncate(32 - 1 - hex_len);
    format!("{}_{}", base, &digest[..hex_len])
}

/// A user's VDI account (`vdi_account`).
#[derive(Debug, Clone, PartialEq)]
pub struct VdiAccount {
    /// The account name inside the container, which also names the
    /// container and the home directory under `home_base`.
    pub name: String,
    /// Recorded on upgrade from an older version, under the name that
    /// version used: a container that version made under this name (it has
    /// no owner label) may be taken as this user's.
    pub legacy: bool,
    /// The old-style name this user was not given although a home directory
    /// of that name exists: it may be theirs, and an admin has to decide.
    pub legacy_home_left: Option<String>,
}

/// The VDI account of `created_by`, recorded the first time it is asked
/// for and the same from then on.
///
/// A new account takes the old-style name (`legacy_vdi_account`) when no
/// account has it, no other known identity derives it, and `home_taken`
/// says no home directory of that name exists (one that does belongs to
/// someone older: a deleted user, or an entry's fixed `container_username`).
/// Otherwise it gets `hashed_vdi_account`, which is unique to the owner.
/// Names and owners are unique, so two identities never get the same one,
/// and a name once recorded is never given to anyone else.
pub fn vdi_account(
    db: &Db,
    created_by: &str,
    home_taken: impl Fn(&str) -> bool,
) -> rusqlite::Result<VdiAccount> {
    let conn = db.lock().unwrap();
    let owner = owner_of(&conn, created_by)?;
    if let Some(found) = recorded_vdi_account(&conn, &owner)? {
        if !crate::vdi::is_reserved_account(&found.name) {
            return Ok(found);
        }
        // Recorded by an older version for an email such as root@..., whose
        // desktop then logged in as the container's root. The owner gets
        // a hashed name instead; the old home directory is left for an
        // admin (audit 2027-01, P15).
        conn.execute("DELETE FROM vdi_accounts WHERE owner = ?1", params![owner])?;
        tracing::warn!(
            user = %owner,
            account = %found.name,
            "This user's VDI account name is a system account, so they get a new one; move \
             the contents of the old home directory if they need them (see docs/vdi.md, \
             Account names)"
        );
    }
    let taken = |name: &str| account_recorded(&conn, name);

    let legacy = legacy_vdi_account(&owner);
    let mut legacy_home_left = None;
    if !legacy.is_empty() && !crate::vdi::is_reserved_account(&legacy) && !taken(&legacy)? {
        let shared = known_vdi_owners(&conn)?
            .iter()
            .any(|o| *o != owner && legacy_vdi_account(o) == legacy);
        let home = home_taken(&legacy);
        if !shared && !home {
            conn.execute(
                "INSERT INTO vdi_accounts (account, owner) VALUES (?1, ?2)",
                params![legacy, owner],
            )?;
            return Ok(VdiAccount {
                name: legacy,
                legacy: false,
                legacy_home_left: None,
            });
        }
        if home {
            legacy_home_left = Some(legacy);
        }
    }
    for hex_len in [8, 16] {
        let name = hashed_vdi_account(&owner, hex_len);
        if taken(&name)? || home_taken(&name) {
            continue;
        }
        conn.execute(
            "INSERT INTO vdi_accounts (account, owner) VALUES (?1, ?2)",
            params![name, owner],
        )?;
        return Ok(VdiAccount {
            name,
            legacy: false,
            legacy_home_left,
        });
    }
    // Only reachable by someone made to collide on 64 bits of SHA-256.
    Err(rusqlite::Error::QueryReturnedNoRows)
}

fn recorded_vdi_account(conn: &Connection, owner: &str) -> rusqlite::Result<Option<VdiAccount>> {
    conn.query_row(
        "SELECT account, legacy FROM vdi_accounts WHERE owner = ?1",
        params![owner],
        |row| {
            Ok(VdiAccount {
                name: row.get(0)?,
                legacy: row.get::<_, i64>(1)? != 0,
                legacy_home_left: None,
            })
        },
    )
    .optional()
}

fn account_recorded(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM vdi_accounts WHERE account = ?1",
            params![name],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The VDI account recorded for `created_by`, without recording one.
pub fn find_vdi_account(db: &Db, created_by: &str) -> rusqlite::Result<Option<VdiAccount>> {
    let conn = db.lock().unwrap();
    let owner = owner_of(&conn, created_by)?;
    recorded_vdi_account(&conn, &owner)
}

/// The account name recorded on upgrade for the identity `owner_key`
/// (no suffix) as its old-style name, if any: the account its containers
/// made before containers were labelled run as.
pub fn legacy_vdi_account_of(db: &Db, owner_key: &str) -> rusqlite::Result<Option<String>> {
    let conn = db.lock().unwrap();
    Ok(recorded_vdi_account(&conn, owner_key)?
        .filter(|a| a.legacy)
        .map(|a| a.name))
}

/// Whether a user may own a VDI account of this name: one is recorded
/// under it, or a known identity derives it the old way (and may have a
/// home directory and an older container under it).
pub fn vdi_account_name_in_use(db: &Db, name: &str) -> rusqlite::Result<bool> {
    let conn = db.lock().unwrap();
    Ok(account_recorded(&conn, name)?
        || known_vdi_owners(&conn)?
            .iter()
            .any(|o| legacy_vdi_account(o) == name))
}

/// The `migrations` name of `forget_recorded_mapped_roles`.
const FORGET_MAPPED_ROLES: &str = "forget-recorded-mapped-roles";

/// What `forget_recorded_mapped_roles` did.
#[derive(Debug, Default)]
pub struct MappedRoleFix {
    /// Own roles replaced, as (email, from, to).
    pub changed: Vec<(String, String, String)>,
    /// Users whose own role looks recorded from a mapping but was kept,
    /// because both the audited direct role (if any) and `default_role`
    /// would grant more, as (email, role). For an admin to review.
    pub review: Vec<(String, String)>,
}

/// Releases before this one wrote the role a group mapping gave into
/// `users.role` at every login. When the mapping later stopped applying (the
/// user left the group, or the mapping was deleted) the user fell back to
/// `users.role` and so kept the mapped role. Logins no longer write it; this
/// clears what they wrote, once, at the first start with `[oidc]`
/// configured.
///
/// A user's role is taken to come from a mapping when their recorded groups
/// still match mappings and their role is the one a login would have
/// written for them (`roles::login_role_for`). It is never replaced by a
/// role granting anything the recorded one doesn't:
///
/// - the role the audit logs show last being set on them directly (Admin
///   page, API or CLI, followed through role deletions that reassigned it)
///   is restored, when there is one and it grants no more: that is their
///   own role, and a login wrote over it;
/// - otherwise `default_role` is used, when it grants no more;
/// - otherwise the recorded role is kept and the user is listed for review.
///
/// Nothing changes for them while the mapping applies. A role written by a
/// mapping that no longer matches can't be told apart from a direct one and
/// is kept. Does nothing, and leaves itself to run later, when
/// `default_role` isn't a role.
pub fn forget_recorded_mapped_roles(
    db: &Db,
    default_role: &str,
) -> rusqlite::Result<MappedRoleFix> {
    let mut fix = MappedRoleFix::default();
    if !crate::roles::role_exists(db, default_role)? {
        return Ok(fix);
    }
    let mut conn = db.lock().unwrap();
    let done = conn
        .query_row(
            "SELECT 1 FROM migrations WHERE name = ?1",
            params![FORGET_MAPPED_ROLES],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if done {
        return Ok(fix);
    }
    let tx = conn.transaction()?;
    let mappings: Vec<(String, String)> = {
        let mut stmt = tx.prepare("SELECT oidc_group, role FROM group_role_mappings")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let users: Vec<(String, String, String)> = {
        let mut stmt = tx.prepare("SELECT email, role, oidc_groups FROM users ORDER BY id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let default_perms = crate::roles::perms_of(&tx, default_role)?;
    for (email, role, groups) in users {
        let groups = decode_groups(&groups);
        let matched: Vec<String> = mappings
            .iter()
            .filter(|(g, _)| groups.iter().any(|ug| ug == g))
            .map(|(_, r)| r.clone())
            .collect();
        if crate::roles::login_role_for(&matched).as_deref() != Some(role.as_str()) {
            continue;
        }
        let recorded = crate::roles::perms_of(&tx, &role)?;
        let direct = match last_direct_role(&tx, &email)? {
            Some(d) if crate::roles::perms_of(&tx, &d)?.is_subset(recorded) => Some(d),
            _ => None,
        };
        let to = match direct {
            Some(direct) => direct,
            None if role == default_role => continue,
            None if default_perms.is_subset(recorded) => default_role.to_string(),
            None => {
                tx.execute(
                    "INSERT INTO admin_audit_log (actor, action, target, details)
                     VALUES ('upgrade', 'user.role.review', ?1, ?2)",
                    params![
                        email,
                        format!(
                            "kept {role}: it looks recorded from a group mapping, \
                             and replacing it would grant more"
                        )
                    ],
                )?;
                fix.review.push((email, role));
                continue;
            }
        };
        if to == role {
            continue;
        }
        tx.execute(
            "UPDATE users SET role = ?2 WHERE email = ?1",
            params![email, to],
        )?;
        tx.execute(
            "INSERT INTO admin_audit_log (actor, action, target, details)
             VALUES ('upgrade', 'user.role', ?1, ?2)",
            params![
                email,
                format!("{role} -> {to} (role recorded from a group mapping)")
            ],
        )?;
        fix.changed.push((email, role, to));
    }
    tx.execute(
        "INSERT INTO migrations (name) VALUES (?1)",
        params![FORGET_MAPPED_ROLES],
    )?;
    tx.commit()?;
    Ok(fix)
}

/// The role most recently set on `email` directly, as the admin audit log
/// (Admin page and API) or the CLI audit log records it, if either still
/// has an entry. A role since deleted is followed to the role it was
/// reassigned to; one deleted without a recorded reassignment doesn't count.
fn last_direct_role(conn: &Connection, email: &str) -> rusqlite::Result<Option<String>> {
    let details: Option<String> = conn
        .query_row(
            "SELECT details FROM (
                 SELECT details, created_at, 0 AS src, id FROM admin_audit_log
                  WHERE target = ?1 AND action IN ('user.role', 'user.create')
                 UNION ALL
                 SELECT details, created_at, 1 AS src, id FROM cli_audit_log
                  WHERE target = ?1 AND action IN ('set_user_role', 'add_user')
             ) ORDER BY created_at DESC, src DESC, id DESC LIMIT 1",
            params![email],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let Some(mut role) = details.and_then(|d| {
        d.strip_prefix("role=")
            .map(str::to_string)
            .or_else(|| d.rsplit_once(" -> ").map(|(_, new)| new.to_string()))
    }) else {
        return Ok(None);
    };
    for _ in 0..8 {
        let exists = crate::roles::is_builtin(&role)
            || conn
                .query_row("SELECT 1 FROM roles WHERE name = ?1", params![role], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();
        if exists {
            return Ok(Some(role));
        }
        let reassigned: Option<String> = conn
            .query_row(
                "SELECT details FROM (
                     SELECT details, created_at, 0 AS src, id FROM admin_audit_log
                      WHERE target = ?1 AND action = 'role.delete'
                     UNION ALL
                     SELECT details, created_at, 1 AS src, id FROM cli_audit_log
                      WHERE target = ?1 AND action = 'delete_role'
                 ) ORDER BY created_at DESC, src DESC, id DESC LIMIT 1",
                params![role],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        match reassigned.and_then(|d| d.strip_prefix("reassigned to ").map(str::to_string)) {
            Some(to) => role = to,
            None => return Ok(None),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The users there are at the upgrade are recorded with their old
    /// credential key, once; users added afterwards never are.
    #[test]
    fn legacy_cred_keys_are_recorded_once_at_upgrade() {
        let path =
            std::env::temp_dir().join(format!("rustguac-legacy-keys-{}.db", uuid::Uuid::new_v4()));
        let db = init_db(&path).unwrap();
        // A fresh database starts with nobody recorded.
        assert!(legacy_cred_keys(&db).unwrap().is_empty());
        let before = create_user(&db, "bob+x@d.com", "", "operator").unwrap();
        // Pretend this database predates the table.
        db.lock()
            .unwrap()
            .execute_batch("DROP TABLE legacy_cred_keys")
            .unwrap();
        drop(db);

        let db = init_db(&path).unwrap();
        assert_eq!(
            legacy_cred_keys(&db).unwrap(),
            vec![(before.id, "bobx_at_d.com".to_string())]
        );
        create_user(&db, "bobx@d.com", "", "operator").unwrap();
        drop(db);
        let db = init_db(&path).unwrap();
        assert_eq!(legacy_cred_keys(&db).unwrap().len(), 1);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_hash_key_sha256() {
        let hash = hash_key("test-api-key");
        assert_eq!(hash.len(), 64); // SHA-256 = 64 hex chars
                                    // Deterministic
        assert_eq!(hash, hash_key("test-api-key"));
    }

    #[test]
    fn test_hash_key_different_inputs() {
        assert_ne!(hash_key("key-a"), hash_key("key-b"));
    }

    #[test]
    fn test_generate_key_format() {
        let key = generate_key();
        assert_eq!(key.len(), 64); // 32 bytes = 64 hex chars
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_generate_key_unique() {
        let a = generate_key();
        let b = generate_key();
        assert_ne!(a, b);
    }

    #[test]
    fn test_user_groups_vec() {
        let user = User {
            id: 1,
            oidc_subject: None,
            created_at: "2025-01-01".into(),
            last_login_at: None,
            email: "test@test.com".into(),
            name: "test".into(),
            role: "viewer".into(),
            disabled: false,
            oidc_groups: "admins,developers,ops".into(),
        };
        assert_eq!(user.groups_vec(), vec!["admins", "developers", "ops"]);
    }

    #[test]
    fn test_user_groups_vec_empty() {
        let user = User {
            id: 1,
            oidc_subject: None,
            created_at: "2025-01-01".into(),
            last_login_at: None,
            email: "test@test.com".into(),
            name: "test".into(),
            role: "viewer".into(),
            disabled: false,
            oidc_groups: String::new(),
        };
        assert!(user.groups_vec().is_empty());
    }

    #[test]
    fn test_user_groups_vec_single() {
        let user = User {
            id: 1,
            oidc_subject: None,
            created_at: "2025-01-01".into(),
            last_login_at: None,
            email: "test@test.com".into(),
            name: "test".into(),
            role: "viewer".into(),
            disabled: false,
            oidc_groups: "solo-group".into(),
        };
        assert_eq!(user.groups_vec(), vec!["solo-group"]);
    }

    fn test_db() -> Db {
        init_db(std::path::Path::new(":memory:")).unwrap()
    }

    #[test]
    fn favourites_belong_to_a_user_and_are_capped() {
        let db = test_db();
        let fav = |e: &str| Favourite {
            scope: "shared".into(),
            folder: "ops/linux".into(),
            entry: e.into(),
        };
        assert!(add_favourite(&db, "Jon@Example.com", &fav("web01")).unwrap());
        assert!(
            add_favourite(&db, "jon@example.com", &fav("web01")).unwrap(),
            "adding twice is fine"
        );
        assert!(add_favourite(&db, "jon@example.com", &fav("web02")).unwrap());
        assert_eq!(
            list_favourites(&db, "JON@example.com").unwrap(),
            [fav("web01"), fav("web02")]
        );
        assert!(list_favourites(&db, "someone@example.com")
            .unwrap()
            .is_empty());

        remove_favourite(&db, "jon@example.com", &fav("web01")).unwrap();
        assert_eq!(
            list_favourites(&db, "jon@example.com").unwrap(),
            [fav("web02")]
        );

        for i in 0..MAX_FAVOURITES {
            add_favourite(&db, "max@example.com", &fav(&format!("e{i}"))).unwrap();
        }
        assert!(!add_favourite(&db, "max@example.com", &fav("one-more")).unwrap());
        assert!(
            add_favourite(&db, "max@example.com", &fav("e0")).unwrap(),
            "an existing one is still fine"
        );

        // Deleting the user deletes their favourites.
        create_user(&db, "jon@example.com", "", "operator").unwrap();
        delete_user(&db, "jon@example.com").unwrap();
        assert!(list_favourites(&db, "jon@example.com").unwrap().is_empty());
    }

    #[test]
    fn favourites_follow_a_folder_move() {
        let db = test_db();
        let fav = |s: &str, f: &str, e: &str| Favourite {
            scope: s.into(),
            folder: f.into(),
            entry: e.into(),
        };
        for f in [
            fav("shared", "Eng/Soft", "git01"),
            fav("shared", "Eng/Soft/Build", "ci01"),
            // A sibling that starts the same, a folder whose name has the
            // LIKE wildcard, and the same path in the other scope stay.
            fav("shared", "Eng/Software", "web01"),
            fav("shared", "Eng/So_t", "x"),
            fav("instance", "Eng/Soft", "y"),
            // A leftover at the new path is replaced, not duplicated.
            fav("shared", "DevOps/Soft", "git01"),
        ] {
            add_favourite(&db, "jon@example.com", &f).unwrap();
        }
        assert_eq!(
            move_favourites(&db, "shared", "Eng/Soft", "shared", "DevOps/Soft").unwrap(),
            2
        );
        let mut got = list_favourites(&db, "jon@example.com").unwrap();
        got.sort_by(|a, b| (&a.scope, &a.folder, &a.entry).cmp(&(&b.scope, &b.folder, &b.entry)));
        assert_eq!(
            got,
            [
                fav("instance", "Eng/Soft", "y"),
                fav("shared", "DevOps/Soft", "git01"),
                fav("shared", "DevOps/Soft/Build", "ci01"),
                fav("shared", "Eng/So_t", "x"),
                fav("shared", "Eng/Software", "web01"),
            ]
        );
    }

    #[test]
    fn test_session_history_insert_and_query() {
        let db = test_db();
        insert_session_history(
            &db,
            "sess-1",
            "rdp",
            "10.0.0.1",
            Some(3389),
            "bench01",
            "dave@sol1.com.au",
            Some("shared/prod/rdp-host-1"),
            Some("prod"),
            Some("RDP Host 1"),
        )
        .unwrap();
        insert_session_history(
            &db,
            "sess-2",
            "ssh",
            "10.0.0.2",
            Some(22),
            "bench02",
            "andy@sol1.com.au",
            None,
            None,
            None,
        )
        .unwrap();

        let (rows, total) =
            query_session_history(&db, None, None, None, None, None, 100, 0).unwrap();
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);
        // Most recent first
        assert_eq!(rows[0]["session_id"], "sess-2");
        assert_eq!(rows[1]["session_id"], "sess-1");
    }

    #[test]
    fn test_session_history_filter_by_user() {
        let db = test_db();
        insert_session_history(
            &db,
            "s1",
            "rdp",
            "h1",
            None,
            "",
            "dave@sol1.com.au",
            None,
            None,
            None,
        )
        .unwrap();
        insert_session_history(
            &db,
            "s2",
            "ssh",
            "h2",
            None,
            "",
            "andy@sol1.com.au",
            None,
            None,
            None,
        )
        .unwrap();

        let (rows, total) =
            query_session_history(&db, Some("dave"), None, None, None, None, 100, 0).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0]["created_by"], "dave@sol1.com.au");
    }

    #[test]
    fn test_session_history_filter_by_type() {
        let db = test_db();
        insert_session_history(&db, "s1", "rdp", "h1", None, "", "user1", None, None, None)
            .unwrap();
        insert_session_history(&db, "s2", "ssh", "h2", None, "", "user2", None, None, None)
            .unwrap();

        let (rows, total) =
            query_session_history(&db, None, None, Some("ssh"), None, None, 100, 0).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0]["session_type"], "ssh");
    }

    #[test]
    fn interrupted_marks_only_active_rows() {
        let db = test_db();
        for id in ["done", "live", "pending"] {
            insert_session_history(&db, id, "ssh", "h", None, "", "u", None, None, None).unwrap();
        }
        end_session_history(&db, "done", "completed", 60, None).unwrap();
        // Startup sweep: end time unknown.
        assert_eq!(mark_interrupted_sessions(&db, false).unwrap(), 2);
        let (rows, _) = query_session_history(&db, None, None, None, None, None, 100, 0).unwrap();
        for r in &rows {
            let want = if r["session_id"] == "done" {
                "completed"
            } else {
                "interrupted"
            };
            assert_eq!(r["status"], want);
        }
        assert!(rows
            .iter()
            .filter(|r| r["status"] == "interrupted")
            .all(|r| r["ended_at"].is_null()));
        // Nothing left to mark.
        assert_eq!(mark_interrupted_sessions(&db, true).unwrap(), 0);

        insert_session_history(&db, "shut", "ssh", "h", None, "", "u", None, None, None).unwrap();
        assert_eq!(mark_interrupted_sessions(&db, true).unwrap(), 1);
        let (rows, _) = query_session_history(&db, None, None, None, None, None, 100, 0).unwrap();
        let shut = rows.iter().find(|r| r["session_id"] == "shut").unwrap();
        assert_eq!(shut["status"], "interrupted");
        assert!(!shut["ended_at"].is_null(), "clean shutdown records when");
    }

    #[test]
    fn test_session_history_end() {
        let db = test_db();
        insert_session_history(&db, "s1", "rdp", "h1", None, "", "user1", None, None, None)
            .unwrap();
        end_session_history(&db, "s1", "completed", 3600, Some("s1.guac")).unwrap();

        let (rows, _) = query_session_history(&db, None, None, None, None, None, 100, 0).unwrap();
        assert_eq!(rows[0]["status"], "completed");
        assert_eq!(rows[0]["duration_secs"], 3600);
        assert_eq!(rows[0]["recording_file"], "s1.guac");
    }

    #[test]
    fn test_top_connections() {
        let db = test_db();
        for i in 0..5 {
            insert_session_history(
                &db,
                &format!("s{}", i),
                "rdp",
                "host-a",
                None,
                "",
                "user1",
                Some("shared/prod/host-a"),
                Some("prod"),
                Some("Host A"),
            )
            .unwrap();
            end_session_history(&db, &format!("s{}", i), "completed", 600, None).unwrap();
        }
        for i in 5..7 {
            insert_session_history(
                &db,
                &format!("s{}", i),
                "ssh",
                "host-b",
                None,
                "",
                "user2",
                Some("shared/dev/host-b"),
                Some("dev"),
                Some("Host B"),
            )
            .unwrap();
            end_session_history(&db, &format!("s{}", i), "completed", 300, None).unwrap();
        }

        let top = top_connections(&db, 10).unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["name"], "Host A");
        assert_eq!(top[0]["session_count"], 5);
        assert_eq!(top[1]["name"], "Host B");
        assert_eq!(top[1]["session_count"], 2);
    }

    #[test]
    fn test_top_users() {
        let db = test_db();
        for i in 0..3 {
            insert_session_history(
                &db,
                &format!("s{}", i),
                "rdp",
                "h",
                None,
                "",
                "alice@co.com",
                None,
                None,
                None,
            )
            .unwrap();
            end_session_history(&db, &format!("s{}", i), "completed", 1800, None).unwrap();
        }
        insert_session_history(
            &db,
            "s9",
            "ssh",
            "h",
            None,
            "",
            "bob@co.com",
            None,
            None,
            None,
        )
        .unwrap();
        end_session_history(&db, "s9", "completed", 3600, None).unwrap();

        let top = top_users(&db, 10).unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["user"], "alice@co.com");
        assert_eq!(top[0]["session_count"], 3);
        assert_eq!(top[1]["user"], "bob@co.com");
        assert_eq!(top[1]["session_count"], 1);
    }

    #[test]
    fn test_session_summary() {
        let db = test_db();
        insert_session_history(&db, "s1", "rdp", "h", None, "", "alice", None, None, None).unwrap();
        end_session_history(&db, "s1", "completed", 7200, None).unwrap();
        insert_session_history(&db, "s2", "ssh", "h", None, "", "bob", None, None, None).unwrap();
        // s2 still active

        let summary = session_summary(&db).unwrap();
        assert_eq!(summary["total_sessions"], 2);
        assert_eq!(summary["unique_users"], 2);
        assert_eq!(summary["active_now"], 1);
        assert_eq!(summary["total_hours"], 7200.0 / 3600.0);
    }

    #[test]
    fn test_cleanup_session_history_zero_keeps_all() {
        let db = test_db();
        insert_session_history(&db, "s1", "rdp", "h", None, "", "u", None, None, None).unwrap();
        let deleted = cleanup_session_history(&db, 0).unwrap();
        assert_eq!(deleted, 0);
        let (_, total) = query_session_history(&db, None, None, None, None, None, 100, 0).unwrap();
        assert_eq!(total, 1);
    }

    #[test]
    fn test_session_history_pagination() {
        let db = test_db();
        for i in 0..25 {
            insert_session_history(
                &db,
                &format!("s{:02}", i),
                "rdp",
                "h",
                None,
                "",
                "u",
                None,
                None,
                None,
            )
            .unwrap();
        }

        let (rows, total) =
            query_session_history(&db, None, None, None, None, None, 10, 0).unwrap();
        assert_eq!(total, 25);
        assert_eq!(rows.len(), 10);

        let (rows2, _) = query_session_history(&db, None, None, None, None, None, 10, 10).unwrap();
        assert_eq!(rows2.len(), 10);

        let (rows3, _) = query_session_history(&db, None, None, None, None, None, 10, 20).unwrap();
        assert_eq!(rows3.len(), 5);
    }

    // ── OIDC groups bounds (end-to-end) ─────────────────────────────────
    // Verifies the pipeline: a large input list passes through
    // upsert_seen_groups into the DB without growing unbounded. The
    // front-end cap lives in oidc::extract_groups_from_jwt; this test
    // covers the DB side — it must accept any input without blowing up
    // and de-duplicate on repeat logins.

    #[test]
    fn seen_groups_upsert_deduplicates() {
        let db = test_db();
        upsert_seen_groups(&db, &["admins".into(), "ops".into(), "admins".into()]).unwrap();
        // Second login with overlapping groups.
        upsert_seen_groups(&db, &["admins".into(), "new".into()]).unwrap();
        let groups = list_known_groups(&db).unwrap();
        assert!(groups.contains(&"admins".into()));
        assert!(groups.contains(&"ops".into()));
        assert!(groups.contains(&"new".into()));
        // No duplicates.
        let mut sorted = groups.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(groups.len(), sorted.len());
    }

    #[test]
    fn seen_groups_upsert_skips_empty() {
        let db = test_db();
        upsert_seen_groups(&db, &["".into(), " ".into(), "\t".into(), "valid".into()]).unwrap();
        let groups = list_known_groups(&db).unwrap();
        assert_eq!(groups, vec!["valid".to_string()]);
    }

    #[test]
    fn seen_groups_upsert_accepts_large_batch_without_panic() {
        // The OIDC layer caps arrays at 64 entries, but the DB must accept
        // whatever is passed without integer/row overflow.
        let db = test_db();
        let many: Vec<String> = (0..500).map(|i| format!("group-{i:04}")).collect();
        upsert_seen_groups(&db, &many).unwrap();
        let groups = list_known_groups(&db).unwrap();
        assert_eq!(groups.len(), 500);
    }

    #[test]
    fn seen_groups_tolerates_special_characters() {
        // Group names from arbitrary IdPs may contain `'`, spaces, etc.
        // Parameterised query must bind them safely (regression test vs
        // any future refactor that concatenates names into SQL).
        let db = test_db();
        let names = vec![
            "DROP TABLE seen_groups;--".into(),
            "ops; SELECT * FROM users".into(),
            "alice's-group".into(),
            "Domain Admins".into(),
        ];
        upsert_seen_groups(&db, &names).unwrap();
        let got = list_known_groups(&db).unwrap();
        for n in &names {
            assert!(got.contains(n), "missing: {n:?}");
        }
    }

    #[test]
    fn parse_expires_at_accepts_expected_formats() {
        assert!(parse_expires_at("2030-01-01T00:00:00Z").is_some()); // RFC 3339
        assert!(parse_expires_at("2030-01-01 00:00:00").is_some()); // SQLite datetime
        assert!(parse_expires_at("2030-01-01T00:00:00").is_some()); // ISO, no zone
        assert!(parse_expires_at("2030-12-31").is_some()); // bare date
                                                           // Garbage / empty must be None so the caller fails closed.
        assert!(parse_expires_at("not-a-date").is_none());
        assert!(parse_expires_at("").is_none());
        assert!(parse_expires_at("2026-13-40").is_none());
        // Bare date resolves to end-of-day UTC, not midnight.
        assert_eq!(
            parse_expires_at("2030-06-15").unwrap(),
            Utc.with_ymd_and_hms(2030, 6, 15, 23, 59, 59).unwrap()
        );
    }

    #[test]
    fn provided_admin_key_authenticates_with_its_role() {
        let db = test_db();
        let key = "0123456789abcdef0123456789abcdef";
        add_admin_with_key(&db, "backend", None, None, Some("poweruser"), key).unwrap();
        let admin = validate_api_key(&db, key, None).unwrap();
        assert_eq!(admin.name, "backend");
        assert_eq!(admin.role.as_deref(), Some("poweruser"));
        assert!(validate_api_key(&db, "0123456789abcdef0123456789abcdeg", None).is_err());
    }

    #[test]
    fn provided_key_must_be_long_visible_ascii() {
        assert!(validate_provided_key(&"k".repeat(32)).is_ok());
        assert!(validate_provided_key("").is_err());
        assert!(validate_provided_key(&"k".repeat(31)).is_err());
        assert!(validate_provided_key(&format!("{} {}", "k".repeat(20), "k".repeat(20))).is_err());
        assert!(validate_provided_key(&format!("{}\n", "k".repeat(40))).is_err());
        assert!(validate_provided_key(&"\u{e9}".repeat(40)).is_err());
    }

    #[test]
    fn admin_key_expiry_fails_closed() {
        let db = test_db();
        // Past expiry -> expired.
        let k = add_admin(&db, "past", None, Some("2000-01-01T00:00:00Z")).unwrap();
        assert!(matches!(
            validate_api_key(&db, &k, None),
            Err(AuthError::Expired)
        ));
        // Malformed expiry -> expired (fail closed; previously authenticated forever).
        let k = add_admin(&db, "garbage", None, Some("whenever")).unwrap();
        assert!(matches!(
            validate_api_key(&db, &k, None),
            Err(AuthError::Expired)
        ));
        // Future expiry and no expiry -> valid.
        let k = add_admin(&db, "future", None, Some("2999-01-01T00:00:00Z")).unwrap();
        assert!(validate_api_key(&db, &k, None).is_ok());
        let k = add_admin(&db, "none", None, None).unwrap();
        assert!(validate_api_key(&db, &k, None).is_ok());
    }

    #[test]
    fn test_upsert_user_creates_when_allowed() {
        let db = test_db();
        let groups = vec!["ops".to_string()];
        let user = upsert_user(
            &db,
            "a@example.com",
            "A",
            Some("sub-a"),
            "operator",
            &groups,
            true,
        )
        .unwrap();
        let user = logged_in(user);
        assert_eq!(user.role, "operator");
        assert_eq!(user.oidc_subject.as_deref(), Some("sub-a"));
    }

    #[test]
    fn test_upsert_user_without_create_rejects_unknown() {
        let db = test_db();
        let res = upsert_user(
            &db,
            "x@example.com",
            "X",
            Some("sub-x"),
            "admin",
            &[],
            false,
        )
        .unwrap();
        assert!(matches!(res, OidcLogin::NoAccount));
        assert!(get_user_by_email(&db, "x@example.com").is_err());
    }

    /// #400: a group name with commas (an LDAP DN) comes back whole, and a
    /// row written before the fix still reads.
    #[test]
    fn oidc_groups_keep_commas_inside_names() {
        let db = test_db();
        let groups = vec![
            "cn=Support,ou=Groups,dc=example,dc=com".to_string(),
            "plain".to_string(),
        ];
        let user = upsert_user(
            &db,
            "dn@example.com",
            "DN",
            Some("sub-dn"),
            "viewer",
            &groups,
            true,
        )
        .unwrap();
        assert_eq!(logged_in(user).groups_vec(), groups);
        let user = get_user_by_email(&db, "dn@example.com").unwrap();
        assert_eq!(user.groups_vec(), groups);
        // The API keeps `oidc_groups` a string and adds the exact list.
        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json["groups"], serde_json::json!(groups));
        assert!(json["oidc_groups"].is_string());

        assert_eq!(decode_groups("a,b"), vec!["a", "b"]);
        assert_eq!(decode_groups(""), Vec::<String>::new());
        assert_eq!(encode_groups(&[]), "");
        // A legacy value that merely starts with '[' is still comma-split.
        assert_eq!(decode_groups("[x,y"), vec!["[x", "y"]);
    }

    #[test]
    fn test_upsert_user_without_create_logs_in_provisioned() {
        let db = test_db();
        create_user(&db, "p@example.com", "", "viewer").unwrap();
        let groups = vec!["devs".to_string()];
        let user = upsert_user(
            &db,
            "p@example.com",
            "P",
            Some("sub-p"),
            "admin",
            &groups,
            false,
        )
        .unwrap();
        let user = logged_in(user);
        // Pre-provisioned role is kept, default_role is not applied.
        assert_eq!(user.role, "viewer");
        assert_eq!(user.name, "P");
        assert_eq!(user.oidc_subject.as_deref(), Some("sub-p"));
        assert_eq!(user.groups_vec(), vec!["devs".to_string()]);
        assert!(user.last_login_at.is_some());
    }

    #[test]
    fn test_create_user_duplicate_fails() {
        let db = test_db();
        create_user(&db, "d@example.com", "", "viewer").unwrap();
        let err = create_user(&db, "d@example.com", "", "admin").unwrap_err();
        assert!(matches!(err, CreateUserError::Exists));
        // Logins match email ignoring case, so a different case is the same user.
        let err = create_user(&db, "D@Example.com", "", "admin").unwrap_err();
        assert!(matches!(err, CreateUserError::Exists));
    }

    fn logged_in(o: OidcLogin) -> User {
        match o {
            OidcLogin::User(u) => u,
            other => panic!("expected a login, got {other:?}"),
        }
    }

    fn login(db: &Db, email: &str, sub: &str, create: bool) -> OidcLogin {
        upsert_user(db, email, "N", Some(sub), "viewer", &[], create).unwrap()
    }

    #[test]
    fn oidc_login_is_bound_to_the_first_subject() {
        // An admin-added user takes the subject of their first login...
        let db = test_db();
        create_user(&db, "alice@corp.example", "", "admin").unwrap();
        logged_in(login(&db, "alice@corp.example", "sub-alice", false));
        logged_in(login(&db, "alice@corp.example", "sub-alice", false));
        // ...and someone else's provider account carrying the same email is
        // refused, with auto-create on or off, and nothing is changed.
        for create in [false, true] {
            assert!(matches!(
                login(&db, "alice@corp.example", "sub-mallory", create),
                OidcLogin::SubjectMismatch
            ));
        }
        let alice = get_user_by_email(&db, "alice@corp.example").unwrap();
        assert_eq!(alice.oidc_subject.as_deref(), Some("sub-alice"));
        assert_eq!(alice.role, "admin");
    }

    #[test]
    fn reset_oidc_subject_lets_the_next_login_bind_again() {
        // A move to a different identity provider gives everyone a new
        // subject; the admin releases the old binding and the next login
        // records the new one.
        let db = test_db();
        logged_in(login(&db, "bob@corp.example", "old-idp-bob", true));
        assert!(matches!(
            login(&db, "bob@corp.example", "new-idp-bob", true),
            OidcLogin::SubjectMismatch
        ));
        assert_eq!(
            reset_oidc_subject(&db, "BOB@corp.example")
                .unwrap()
                .as_deref(),
            Some("bob@corp.example")
        );
        let bob = logged_in(login(&db, "bob@corp.example", "new-idp-bob", true));
        assert_eq!(bob.oidc_subject.as_deref(), Some("new-idp-bob"));
        assert_eq!(
            reset_oidc_subject(&db, "nobody@corp.example").unwrap(),
            None
        );
    }

    #[test]
    fn oidc_login_matches_email_ignoring_case() {
        // The admin typed the email in one case and the provider sends
        // another: the same user logs in, with the role the admin chose, and
        // no second account appears.
        let db = test_db();
        create_user(&db, "JSmith@Example.com", "", "operator").unwrap();
        let u = logged_in(login(&db, "jsmith@example.com", "sub-j", false));
        assert_eq!(u.role, "operator");
        let u = logged_in(login(&db, "jsmith@example.com", "sub-j", true));
        assert_eq!(u.role, "operator");
        assert_eq!(list_users(&db).unwrap().len(), 1);
    }

    #[test]
    fn oidc_login_refuses_an_ambiguous_email() {
        // Two users already differ only in case (created before logins
        // ignored case): refuse rather than guess, and change nothing.
        let db = test_db();
        {
            let conn = db.lock().unwrap();
            conn.execute(
                "INSERT INTO users (email, role) VALUES ('Ann@x.example', 'viewer')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (email, role) VALUES ('ANN@x.example', 'admin')",
                [],
            )
            .unwrap();
        }
        assert!(matches!(
            login(&db, "ann@x.example", "sub-ann", true),
            OidcLogin::Ambiguous
        ));
        assert_eq!(list_users(&db).unwrap().len(), 2);
        // An exact match is never ambiguous.
        logged_in(login(&db, "Ann@x.example", "sub-ann", false));
    }

    /// Upgrading fills in who made each existing token from the audit log:
    /// a user, an API key, nobody (the owner), or a maker since deleted.
    #[test]
    fn upgrade_records_who_made_existing_tokens() {
        let path = std::env::temp_dir().join(format!("rustguac-mint-{}.db", uuid::Uuid::new_v4()));
        let db = init_db(&path).unwrap();
        let owner = create_user(&db, "owner@example.com", "", "viewer").unwrap();
        create_user(&db, "mgr@example.com", "", "admin").unwrap();
        add_admin(&db, "ops", None, None).unwrap();
        let made = |name: &str, by: Option<&str>| {
            let (id, _) = create_user_token(&db, owner.id, name, None, None, None).unwrap();
            let details = match by {
                Some(by) => serde_json::json!({"created_by": by, "for_user": "owner@example.com"}),
                None => serde_json::json!({"max_role": null}),
            };
            log_token_event(
                &db,
                Some(id),
                Some(name),
                "owner@example.com",
                "created",
                None,
                Some(&details.to_string()),
            )
            .unwrap();
            id
        };
        let by_mgr = made("by-mgr", Some("mgr@example.com"));
        let by_key = made("by-key", Some("ops"));
        let own = made("own", None);
        let own_admin_page = made("own-admin-page", Some("owner@example.com"));
        let by_gone = made("by-gone", Some("gone@example.com"));
        // Audit entries gone (kept 90 days): from v1.14.0 the maker can't be
        // known; before it, only admins made tokens for others.
        let (lost_new, _) = create_user_token(&db, owner.id, "lost-new", None, None, None).unwrap();
        let (lost_old, _) = create_user_token(&db, owner.id, "lost-old", None, None, None).unwrap();
        db.lock()
            .unwrap()
            .execute(
                "UPDATE user_api_tokens SET created_at = '2026-10-01 00:00:00' WHERE id = ?1",
                params![lost_old],
            )
            .unwrap();
        db.lock()
            .unwrap()
            .execute_batch("ALTER TABLE user_api_tokens DROP COLUMN minted_by")
            .unwrap();
        drop(db);

        let db = init_db(&path).unwrap();
        let minted: std::collections::HashMap<i64, Option<String>> =
            list_user_tokens(&db, owner.id)
                .unwrap()
                .into_iter()
                .map(|t| (t.id, t.minted_by))
                .collect();
        assert_eq!(minted[&by_mgr].as_deref(), Some("user:mgr@example.com"));
        assert_eq!(minted[&by_key].as_deref(), Some("key:ops"));
        assert_eq!(minted[&own], None);
        assert_eq!(minted[&own_admin_page], None);
        assert_eq!(minted[&by_gone].as_deref(), Some("user:gone@example.com"));
        assert_eq!(minted[&lost_new].as_deref(), Some("unknown:"));
        assert_eq!(minted[&lost_old], None);
        let owner = get_user_by_email(&db, "owner@example.com").unwrap();
        let allowed = |id: i64| {
            let token = list_user_tokens(&db, owner.id)
                .unwrap()
                .into_iter()
                .find(|t| t.id == id)
                .unwrap();
            crate::auth::minter_allows(&db, &owner, &token)
        };
        assert!(allowed(by_mgr));
        assert!(allowed(by_key));
        assert!(allowed(own));
        assert!(allowed(lost_old));
        assert!(!allowed(by_gone));
        assert!(!allowed(lost_new));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_and_hashed_vdi_account_names() {
        assert_eq!(legacy_vdi_account("Alice.Smith@Corp.com"), "alice_smith");
        assert_eq!(legacy_vdi_account("a_smith@x"), "a_smith");
        assert_eq!(legacy_vdi_account("ci-bot"), "ci_bot");
        let h = hashed_vdi_account("alice@gmail.com", 8);
        assert!(
            h.starts_with("alice_") && h.len() == "alice_".len() + 8,
            "{h}"
        );
        assert_eq!(h, hashed_vdi_account(" ALICE@gmail.com", 8));
        assert_ne!(h, hashed_vdi_account("alice@corp.com", 8));
        let long = hashed_vdi_account(&format!("{}@x", "a".repeat(60)), 16);
        assert_eq!(long.len(), 32);
        assert!(hashed_vdi_account("@x", 8).starts_with("user_"));
        for name in [h, long] {
            assert!(crate::session::valid_vdi_username(&name), "{name}");
        }
    }

    // audit 2027-01, P13: SQLite's lower() folds ASCII only, so a Kelvin
    // sign (U+212A) or a non-ASCII case variant made a second user, whom VDI
    // (Unicode to_lowercase) took for the first.
    #[test]
    fn lookalike_emails_are_one_identity() {
        let db = test_db();
        let kate = create_user(&db, "kate@corp.com", "", "admin").unwrap();
        for e in [
            "\u{212A}ate@corp.com",
            "KATE@corp.com",
            "Kate@corp.com",
            "kate@corp.com\u{00a0}",
            "\u{FF4B}ate@corp.com",
        ] {
            assert!(
                matches!(
                    create_user(&db, e, "", "operator"),
                    Err(CreateUserError::Exists)
                ),
                "{e:?}"
            );
        }
        create_user(&db, "zoë@corp.com", "", "operator").unwrap();
        assert!(create_user(&db, "ZOË@corp.com", "", "operator").is_err());
        assert!(create_user(&db, "zoe\u{0308}@corp.com", "", "operator").is_err());
        // OIDC: a lookalike never makes a new row, and never claims a user
        // nobody has logged in as: that row (an admin here) would be bound
        // to whoever sent the lookalike (audit 2027-01, P13).
        let kelvin = |sub: &str| {
            upsert_user(
                &db,
                "\u{212A}ate@corp.com",
                "",
                Some(sub),
                "viewer",
                &[],
                true,
            )
            .unwrap()
        };
        assert!(matches!(kelvin("sub-mallory"), OidcLogin::Lookalike));
        let stored = get_user_by_email(&db, "kate@corp.com").unwrap();
        assert_eq!(stored.oidc_subject, None);
        assert!(stored.last_login_at.is_none());
        assert_eq!(list_users(&db).unwrap().len(), 2);
        // ASCII case is the same email: that binds.
        match upsert_user(&db, "KATE@corp.com", "", Some("sub-k"), "viewer", &[], true).unwrap() {
            OidcLogin::User(u) => assert_eq!(u.id, kate.id),
            other => panic!("{other:?}"),
        }
        // Once bound, the subject decides, whatever the spelling.
        match kelvin("sub-k") {
            OidcLogin::User(u) => assert_eq!(u.id, kate.id),
            other => panic!("{other:?}"),
        }
        assert!(matches!(kelvin("sub-mallory"), OidcLogin::SubjectMismatch));
        // Unicode case alone is a lookalike too (only ASCII case binds).
        assert!(matches!(
            upsert_user(&db, "ZOË@corp.com", "", Some("z"), "viewer", &[], true).unwrap(),
            OidcLogin::Lookalike
        ));
        assert_eq!(list_users(&db).unwrap().len(), 2);
        assert_eq!(
            users_matching_email(&db, "\u{212A}ATE@corp.com")
                .unwrap()
                .len(),
            1
        );
        // Favourites follow the identity too.
        let fav = Favourite {
            scope: "shared".into(),
            folder: "ops".into(),
            entry: "web01".into(),
        };
        assert!(add_favourite(&db, "kate@corp.com", &fav).unwrap());
        assert_eq!(
            list_favourites(&db, "\u{212A}ate@corp.com").unwrap().len(),
            1
        );
    }

    // audit 2027-01, P14: a re-created email (by an admin, or a recycled
    // address logging in over OIDC with auto_create_users) inherited the
    // deleted user's VDI desktop and credential variables.
    #[test]
    fn recreated_email_is_a_new_identity() {
        let db = test_db();
        create_user(&db, "boss@corp.com", "", "admin").unwrap();
        assert_eq!(
            vdi_account(&db, "boss@corp.com", |_| false).unwrap().name,
            "boss"
        );
        assert!(delete_user(&db, "boss@corp.com").unwrap());

        assert!(matches!(
            create_user(&db, "boss@corp.com", "", "operator"),
            Err(CreateUserError::Deleted)
        ));
        assert!(matches!(
            upsert_user(
                &db,
                "Boss@corp.com",
                "",
                Some("sub-new"),
                "viewer",
                &[],
                true
            )
            .unwrap(),
            OidcLogin::Deleted
        ));
        // Without auto-create it is just no account.
        assert!(matches!(
            upsert_user(
                &db,
                "boss@corp.com",
                "",
                Some("sub-new"),
                "viewer",
                &[],
                false
            )
            .unwrap(),
            OidcLogin::NoAccount
        ));
        assert!(list_users(&db).unwrap().is_empty());

        let (first, reused) =
            create_user_reusing(&db, "boss@corp.com", "", "operator", true).unwrap();
        assert!(reused);
        let owner1 = identity_owner(&db, "boss@corp.com").unwrap();
        assert_ne!(owner1, "boss@corp.com");
        let vdi1 = vdi_account(&db, "boss@corp.com", |_| false).unwrap();
        assert_ne!(vdi1.name, "boss");
        // The identity is live again: a lookalike is refused as existing.
        assert!(matches!(
            create_user(&db, "BOSS@corp.com", "", "operator"),
            Err(CreateUserError::Exists)
        ));

        // Deleted and reused again: a third identity.
        assert!(delete_user(&db, "boss@corp.com").unwrap());
        let (second, _) = create_user_reusing(&db, "boss@corp.com", "", "operator", true).unwrap();
        assert_ne!(first.id, second.id);
        assert_ne!(identity_owner(&db, "boss@corp.com").unwrap(), owner1);
        assert_ne!(
            vdi_account(&db, "boss@corp.com", |_| false).unwrap().name,
            vdi1.name
        );

        // Reuse on an email nobody deleted is an ordinary create.
        let (_, reused) = create_user_reusing(&db, "new@corp.com", "", "viewer", true).unwrap();
        assert!(!reused);
        assert_eq!(identity_owner(&db, "new@corp.com").unwrap(), "new@corp.com");
    }

    // audit 2027-01, P14 and S2: tombstones on upgrade come from the
    // deletions the audit logs recorded, never from an email that merely
    // has a VDI account or sessions but no user.
    #[test]
    fn deletions_before_tombstones_are_recorded_on_upgrade() {
        let path = std::env::temp_dir().join(format!(
            "rustguac-tomb-{}-{:?}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let db = init_db(&path).unwrap();
            create_user(&db, "alive@corp.com", "", "viewer").unwrap();
            create_user(&db, "back@corp.com", "", "viewer").unwrap();
            let conn = db.lock().unwrap();
            // As v1.17.3 left them: deletions in the audit logs and no
            // tombstones. `back` was deleted and then created again.
            conn.execute_batch(
                "INSERT INTO admin_audit_log (actor, action, target)
                     VALUES ('admin@corp.com', 'user.delete', 'Gone@Corp.com');
                 INSERT INTO cli_audit_log (os_user, action, target)
                     VALUES ('root', 'delete_user', 'left@corp.com');
                 INSERT INTO admin_audit_log (actor, action, target)
                     VALUES ('admin@corp.com', 'user.delete', 'back@corp.com');
                 INSERT INTO admin_audit_log (actor, action, target)
                     VALUES ('admin@corp.com', 'user.create', 'made@corp.com');
                 INSERT INTO cli_audit_log (os_user, action, target)
                     VALUES ('root', 'delete_admin', 'key@corp.com');
                 DELETE FROM migrations WHERE name = 'tombstone-earlier-deletions';
                 DELETE FROM deleted_identities;",
            )
            .unwrap();
            // Someone a backend opened sessions for with `owner`, who never
            // signed in: a VDI account and sessions, no user row, never
            // deleted.
            conn.execute_batch(
                "INSERT INTO vdi_accounts (account, owner) VALUES ('kiosk', 'kiosk@corp.com');
                 INSERT INTO session_history (session_id, session_type, hostname, created_by, started_at)
                     VALUES ('s1', 'vdi', 'h', 'kiosk@corp.com', datetime('now'));
                 INSERT INTO session_history (session_id, session_type, hostname, created_by, started_at)
                     VALUES ('s2', 'ssh', 'h', 'headless@corp.com', datetime('now'));",
            )
            .unwrap();
        }
        let db = init_db(&path).unwrap();
        for gone in ["gone@corp.com", "left@corp.com"] {
            assert!(
                matches!(
                    create_user(&db, gone, "", "viewer"),
                    Err(CreateUserError::Deleted)
                ),
                "{gone}"
            );
        }
        // Never deleted: sessions and a VDI account alone are not a
        // deletion, nor are other actions.
        for kept in [
            "kiosk@corp.com",
            "headless@corp.com",
            "made@corp.com",
            "key@corp.com",
        ] {
            assert!(!is_tombstoned(&db.lock().unwrap(), kept).unwrap(), "{kept}");
        }
        // The headless owner keeps their desktop.
        assert_eq!(
            find_vdi_account(&db, "kiosk@corp.com")
                .unwrap()
                .unwrap()
                .name,
            "kiosk"
        );
        // A user there now is not deleted.
        assert!(!is_tombstoned(&db.lock().unwrap(), "back@corp.com").unwrap());
        assert!(matches!(
            create_user(&db, "alive@corp.com", "", "viewer"),
            Err(CreateUserError::Exists)
        ));
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    // audit 2027-01, S3: the startup check for users sharing an identity
    // runs at every start and CLI command, so it must stay linear. The
    // old self-join on identity_key took over a minute here.
    #[test]
    fn shared_identity_check_is_linear() {
        let db = test_db();
        let conn = db.lock().unwrap();
        conn.execute_batch("BEGIN").unwrap();
        for i in 0..4000 {
            conn.execute(
                "INSERT INTO users (email, role) VALUES (?1, 'viewer')",
                params![format!("user{i}@corp.com")],
            )
            .unwrap();
        }
        for e in ["Kate@corp.com", "kate@corp.com", "\u{212A}ate@corp.com"] {
            conn.execute(
                "INSERT INTO users (email, role) VALUES (?1, 'viewer')",
                params![e],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        let started = std::time::Instant::now();
        rekey_identities(&conn).unwrap();
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
        assert_eq!(
            shared_identities(&conn).unwrap(),
            vec![
                ("Kate@corp.com".to_string(), "kate@corp.com".to_string()),
                (
                    "Kate@corp.com".to_string(),
                    "\u{212A}ate@corp.com".to_string()
                ),
            ]
        );
    }

    #[test]
    fn no_two_users_share_a_vdi_owner_key() {
        let db = test_db();
        for e in [
            "kate@corp.com",
            "\u{212A}ate@corp.com",
            "Kate@Corp.com",
            "zoë@x",
            "ZOË@x",
        ] {
            let _ = create_user(&db, e, "", "operator");
        }
        let users = list_users(&db).unwrap();
        assert_eq!(users.len(), 2);
        let keys: std::collections::BTreeSet<_> =
            users.iter().map(|u| vdi_owner_key(&u.email)).collect();
        assert_eq!(keys.len(), users.len());
    }

    #[test]
    fn vdi_accounts_are_rekeyed_to_the_identity_key() {
        // Recorded by an older version: Unicode lower case, no NFKC.
        let path = std::env::temp_dir().join(format!(
            "rustguac-rekey-{}-{:?}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let db = init_db(&path).unwrap();
            db.lock()
                .unwrap()
                .execute(
                    "INSERT INTO vdi_accounts (account, owner) VALUES ('zoe', 'zoe\u{0308}@x')",
                    [],
                )
                .unwrap();
        }
        let db = init_db(&path).unwrap();
        let a = vdi_account(&db, "ZOË@x", |_| false).unwrap();
        assert_eq!(a.name, "zoe");
        // Idempotent.
        drop(db);
        let db = init_db(&path).unwrap();
        assert_eq!(vdi_account(&db, "zoë@x", |_| false).unwrap().name, "zoe");
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    // audit 2027-01, P15: root@corp.com's VDI account was "root", so its
    // desktop logged in as the container's root.
    #[test]
    fn a_vdi_account_is_never_a_system_account() {
        let db = test_db();
        let none = |_: &str| false;
        for who in [
            "root@corp.com",
            "daemon@corp.com",
            "sshd@corp.com",
            "_apt@corp.com",
            // audit 2027-01, F-P15: the admin group is root on Ubuntu, and
            // an all-digit name reads as a numeric id (0 is root).
            "admin@corp.com",
            "Admin@corp.com",
            "0@corp.com",
            "1000@corp.com",
        ] {
            let a = vdi_account(&db, who, none).unwrap();
            assert!(
                !crate::vdi::is_reserved_account(&a.name),
                "{who}: {}",
                a.name
            );
            assert_eq!(a.name, hashed_vdi_account(who, 8));
        }
        // One an older version recorded is replaced.
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO vdi_accounts (account, owner) VALUES ('xrdp', 'xrdp@corp.com')",
                [],
            )
            .unwrap();
        let a = vdi_account(&db, "xrdp@corp.com", none).unwrap();
        assert_eq!(a.name, hashed_vdi_account("xrdp@corp.com", 8));
        assert_eq!(vdi_account(&db, "xrdp@corp.com", none).unwrap(), a);
        // Digits among other characters are an ordinary name.
        for name in ["a1000", "1000a", "user_1", "4dmin"] {
            assert!(!crate::vdi::is_reserved_account(name), "{name}");
        }
        assert!(crate::vdi::is_reserved_account("ADMIN"));
    }

    #[test]
    fn vdi_accounts_are_unique_and_stable() {
        let db = test_db();
        let none = |_: &str| false;
        let a = vdi_account(&db, "alice@corp.com", none).unwrap();
        assert_eq!(a.name, "alice");
        assert!(!a.legacy);
        let b = vdi_account(&db, "alice@gmail.com", none).unwrap();
        assert_eq!(b.name, hashed_vdi_account("alice@gmail.com", 8));
        // Asked again, the same answers, whatever else changed since.
        assert_eq!(vdi_account(&db, "ALICE@corp.com", none).unwrap(), a);
        assert_eq!(vdi_account(&db, "alice@gmail.com", |_| true).unwrap(), b);
        assert_eq!(find_vdi_account(&db, "alice@corp.com").unwrap(), Some(a));
        assert_eq!(find_vdi_account(&db, "nobody@corp.com").unwrap(), None);
        assert!(vdi_account_name_in_use(&db, "alice").unwrap());
        assert!(!vdi_account_name_in_use(&db, "svc").unwrap());
    }

    #[test]
    fn a_vdi_name_another_user_derives_is_given_to_neither() {
        let db = test_db();
        create_user(&db, "a.smith@x.com", "", "viewer").unwrap();
        create_user(&db, "a_smith@x.com", "", "viewer").unwrap();
        let dot = vdi_account(&db, "a.smith@x.com", |_| false).unwrap();
        let under = vdi_account(&db, "a_smith@x.com", |n| n == "a_smith").unwrap();
        assert_eq!(dot.name, hashed_vdi_account("a.smith@x.com", 8));
        assert_eq!(under.name, hashed_vdi_account("a_smith@x.com", 8));
        assert_eq!(dot.legacy_home_left, None);
        assert_eq!(under.legacy_home_left.as_deref(), Some("a_smith"));
        // A deleted user's directory is not handed to a newcomer either.
        let new = vdi_account(&db, "gone@y.com", |n| n == "gone").unwrap();
        assert_eq!(new.name, hashed_vdi_account("gone@y.com", 8));
        // Nor is a hashed name whose directory exists.
        let h8 = hashed_vdi_account("bob@z.com", 8);
        let bob = vdi_account(&db, "bob@z.com", |n| n == "bob" || n == h8).unwrap();
        assert_eq!(bob.name, hashed_vdi_account("bob@z.com", 16));
    }

    /// On upgrade, every known identity whose old name is theirs alone keeps
    /// it, before anyone signs in; an identity made later cannot take it.
    #[test]
    fn upgrade_records_old_vdi_names_and_keeps_them_from_newcomers() {
        let path = std::env::temp_dir().join(format!("rustguac-vdi-{}.db", uuid::Uuid::new_v4()));
        let db = init_db(&path).unwrap();
        create_user(&db, "alice@corp.com", "", "operator").unwrap();
        create_user(&db, "j.doe@corp.com", "", "operator").unwrap();
        create_user(&db, "j_doe@corp.com", "", "operator").unwrap();
        insert_session_history(
            &db,
            "s1",
            "vdi",
            "localhost",
            None,
            "ops_bot",
            "ops-bot",
            None,
            None,
            None,
        )
        .unwrap();
        db.lock()
            .unwrap()
            .execute_batch("DROP TABLE vdi_accounts")
            .unwrap();
        drop(db);
        let db = init_db(&path).unwrap();

        let alice = find_vdi_account(&db, "alice@corp.com").unwrap().unwrap();
        assert_eq!((alice.name.as_str(), alice.legacy), ("alice", true));
        let bot = find_vdi_account(&db, "ops-bot").unwrap().unwrap();
        assert_eq!((bot.name.as_str(), bot.legacy), ("ops_bot", true));
        assert_eq!(find_vdi_account(&db, "j.doe@corp.com").unwrap(), None);
        assert_eq!(find_vdi_account(&db, "j_doe@corp.com").unwrap(), None);

        // A newcomer with the same local part gets a name of their own.
        create_user(&db, "alice@evil.example", "", "operator").unwrap();
        let evil = vdi_account(&db, "alice@evil.example", |_| false).unwrap();
        assert_ne!(evil.name, "alice");
        assert!(!evil.legacy);
        // The colliding pair keep neither the old name nor its directory.
        let jd = vdi_account(&db, "j_doe@corp.com", |n| n == "j_doe").unwrap();
        assert_eq!(jd.name, hashed_vdi_account("j_doe@corp.com", 8));
        assert_eq!(jd.legacy_home_left.as_deref(), Some("j_doe"));
        // Users come and go; the recorded name stays with its owner.
        delete_user(&db, "alice@corp.com").unwrap();
        let again = vdi_account(&db, "alice@corp.com", |_| false).unwrap();
        assert_eq!(again.name, "alice");
        let _ = std::fs::remove_file(&path);
    }

    fn user_role(db: &Db, email: &str) -> String {
        get_user_by_email(db, email).unwrap().role
    }

    /// Upgrading drops the group-mapped roles older releases wrote into
    /// users' own roles, never raising one: back to the role last set on them
    /// directly, else to `default_role`, when that grants no more, else kept
    /// for review.
    #[test]
    fn upgrade_forgets_roles_recorded_from_group_mappings() {
        use crate::perms::{role_perms, PermSet};
        let db = init_db(Path::new(":memory:")).unwrap();
        create_group_mapping(&db, "admins", "admin").unwrap();
        create_group_mapping(&db, "ops", "operator").unwrap();
        create_group_mapping(&db, "contractors", "viewer").unwrap();
        // As an older release left them after a login.
        let legacy = |email: &str, role: &str, groups: &[&str]| {
            create_user(&db, email, "", role).unwrap();
            let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
            db.lock()
                .unwrap()
                .execute(
                    "UPDATE users SET oidc_groups = ?2 WHERE email = ?1",
                    params![email, encode_groups(&groups)],
                )
                .unwrap();
        };
        legacy("mapped@example.com", "admin", &["admins", "ops"]);
        // default_role would raise them: kept for review.
        legacy("contractor@example.com", "viewer", &["contractors"]);
        // Set directly to admin once, then overwritten to viewer by logins:
        // restoring admin would raise them, so kept for review too.
        legacy("was-admin@example.com", "viewer", &["contractors"]);
        log_cli_event(
            &db,
            "root",
            "set_user_role",
            Some("was-admin@example.com"),
            Some("role=admin"),
        )
        .unwrap();
        // Not what a login would have written: kept.
        legacy("direct@example.com", "admin", &["ops"]);
        legacy("nogroups@example.com", "admin", &[]);
        // Set directly, as the audit logs show: kept.
        legacy("api@example.com", "admin", &["admins"]);
        crate::roles::log_admin_event(
            &db,
            "boss@example.com",
            "user.role",
            "api@example.com",
            Some("viewer -> admin"),
            None,
        );
        // Set directly, then overwritten by a login: the direct role is
        // restored, even when it is above default_role.
        legacy("overwritten@example.com", "admin", &["admins"]);
        log_cli_event(
            &db,
            "root",
            "set_user_role",
            Some("overwritten@example.com"),
            Some("role=poweruser"),
        )
        .unwrap();
        // Set directly to a role since deleted and reassigned.
        legacy("reassigned@example.com", "admin", &["admins"]);
        log_cli_event(
            &db,
            "root",
            "add_user",
            Some("reassigned@example.com"),
            Some("role=gone"),
        )
        .unwrap();
        crate::roles::log_admin_event(
            &db,
            "boss@example.com",
            "role.delete",
            "gone",
            Some("reassigned to operator"),
            None,
        );

        // An unknown default role leaves it to a later start.
        let fix = forget_recorded_mapped_roles(&db, "nope").unwrap();
        assert!(fix.changed.is_empty() && fix.review.is_empty());
        assert_eq!(
            get_user_by_email(&db, "mapped@example.com").unwrap().role,
            "admin"
        );

        let fix = forget_recorded_mapped_roles(&db, "operator").unwrap();
        let s = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
        assert_eq!(
            fix.changed,
            [
                s("mapped@example.com", "admin", "operator"),
                s("overwritten@example.com", "admin", "poweruser"),
                s("reassigned@example.com", "admin", "operator"),
            ]
        );
        let r = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            fix.review,
            [
                r("contractor@example.com", "viewer"),
                r("was-admin@example.com", "viewer")
            ]
        );
        assert_eq!(user_role(&db, "was-admin@example.com"), "viewer");
        let user = |email: &str| get_user_by_email(&db, email).unwrap();
        let perms = |email: &str| {
            crate::roles::user_access(&db, &user(email))
                .unwrap()
                .permissions
        };
        assert_eq!(user("contractor@example.com").role, "viewer");
        // Nothing changes while the mapping applies.
        assert_eq!(perms("mapped@example.com"), PermSet::all());
        for email in [
            "direct@example.com",
            "nogroups@example.com",
            "api@example.com",
        ] {
            assert_eq!(user(email).role, "admin", "{email}");
        }
        // Once it stops applying, the mapped role is gone.
        let admins = list_group_mappings(&db)
            .unwrap()
            .into_iter()
            .find(|m| m.oidc_group == "admins")
            .unwrap();
        delete_group_mapping(&db, admins.id).unwrap();
        assert_eq!(perms("mapped@example.com"), role_perms("operator"));
        assert_eq!(perms("overwritten@example.com"), role_perms("poweruser"));
        // The changes are in the admin audit log, and it runs only once.
        let audit = crate::roles::list_admin_audit(&db, 50).unwrap();
        assert!(audit
            .iter()
            .any(|e| e.actor == "upgrade" && e.target == "mapped@example.com"));
        assert!(audit
            .iter()
            .any(|e| e.action == "user.role.review" && e.target == "contractor@example.com"));
        set_user_role(&db, "reassigned@example.com", "viewer").unwrap();
        let fix = forget_recorded_mapped_roles(&db, "operator").unwrap();
        assert!(fix.changed.is_empty() && fix.review.is_empty());
        assert_eq!(user("reassigned@example.com").role, "viewer");
    }
}
