//! Proxmox VE API client for brokering SPICE console access.
//!
//! Proxmox issues short-lived (~30s), single-use SPICE tickets via its API, so
//! a console cannot use a stored password. To open a VM console we call the
//! `spiceproxy` endpoint just-in-time and feed the returned host / proxy /
//! tls-port / ca / host-subject / ticket into a SPICE session (see the SPICE
//! branch of `session::SessionManager::create_session`).
//!
//! Endpoint: `POST /api2/json/nodes/{node}/qemu/{vmid}/spiceproxy` (optional
//! form param `proxy=<node>`). Auth: an API token header,
//! `Authorization: PVEAPIToken=USER@REALM!TOKENID=SECRET`.
//!
//! Security: the API token and the returned ticket are credentials. This
//! module never logs them, and it never includes the response body (which
//! carries the ticket) in error messages.

use std::collections::HashMap;
use std::time::Duration;

/// A just-in-time SPICE connection config from the PVE `spiceproxy` endpoint.
#[derive(Debug)]
pub struct PveSpiceConfig {
    /// Opaque proxy-routing token PVE returns as `host` (e.g.
    /// `pvespiceproxy:…:vmid:node::…`). Passed to guacd as the SPICE hostname;
    /// the SPICE proxy uses it to route to the real VM.
    pub host: String,
    /// The actual connect endpoint, e.g. `http://pve.example.com:3128`.
    pub proxy: String,
    /// TLS port on the proxy (typically 61000+).
    pub tls_port: u16,
    /// Single-use SPICE ticket, valid ~30s. Delivered to guacd via argv.
    pub ticket: String,
    /// Cluster CA certificate (PEM, with real newlines).
    pub ca_cert: String,
    /// Expected TLS certificate subject of the host.
    pub host_subject: String,
}

/// A configured Proxmox VE API target (host + API token).
pub struct PveBroker {
    /// Base URL of the PVE API, e.g. `https://pve.example.com:8006`: scheme,
    /// host and port only, built by rustguac (never a caller's path).
    pub base_url: String,
    /// Connect to this address whenever the URL names this host, instead of
    /// resolving it again (audit 2027-01, P7). The URL keeps the name, so
    /// TLS still sends it as SNI and checks the certificate against it.
    pub pin: Option<(String, std::net::SocketAddr)>,
    /// API token, formatted `USER@REALM!TOKENID=SECRET`.
    pub api_token: String,
    /// Verify the PVE API server's TLS certificate (on by default, audit
    /// 2027-01, P11). `false` sends the API token to whoever answers.
    pub verify_tls: bool,
    /// How to verify it: extra CAs and pinned fingerprints (`[proxmox]`),
    /// and the name the certificate must carry.
    pub trust: PveTrust,
}

/// What a PVE API certificate is checked against when `verify_tls` is on.
#[derive(Debug, Clone, Default)]
pub struct PveTrust {
    /// `[proxmox] ca_file`: PEM CA certificates trusted besides the system's.
    pub ca_file: Option<String>,
    /// `[proxmox] tls_fingerprints`: SHA-256 of API certificates accepted as
    /// they are.
    pub fingerprints: Vec<String>,
    /// The name the certificate must match: the host in `proxmox_url`. Needed
    /// when the connection goes to another address (a jump-host tunnel for
    /// an address literal); otherwise the URL's host is used.
    pub server_name: Option<String>,
}

impl PveTrust {
    pub fn from_config(cfg: &crate::config::ProxmoxConfig) -> Self {
        PveTrust {
            ca_file: cfg.ca_file.clone().filter(|f| !f.trim().is_empty()),
            fingerprints: cfg.tls_fingerprints.clone(),
            server_name: None,
        }
    }
}

/// What to tell an admin whose PVE API certificate is not trusted.
const TRUST_HINT: &str = "For a self-signed cluster, trust it in config.toml with \
     [proxmox] ca_file = \"/etc/rustguac/pve-root-ca.pem\" (a copy of a node's \
     /etc/pve/pve-root-ca.pem) or [proxmox] tls_fingerprints = [\"<SHA-256 fingerprint>\"], \
     then restart rustguac";

/// Parse a SHA-256 fingerprint: 64 hex digits, colons or spaces allowed,
/// optionally prefixed `sha256:` / `SHA256:`.
fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    let s = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s);
    let hex_only: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(hex_only).ok()?;
    bytes.try_into().ok()
}

/// A certificate's SHA-256 fingerprint as Proxmox shows it (`AB:CD:...`).
fn fingerprint_of(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Where a verifier records the fingerprint of the certificate it was shown.
type SeenSlot = std::sync::Arc<std::sync::Mutex<Option<String>>>;

/// The system's CA certificates, read once.
fn native_roots() -> &'static [rustls::pki_types::CertificateDer<'static>] {
    static ROOTS: std::sync::OnceLock<Vec<rustls::pki_types::CertificateDer<'static>>> =
        std::sync::OnceLock::new();
    ROOTS.get_or_init(|| rustls_native_certs::load_native_certs().certs)
}

/// Checks a PVE API certificate: accepted if its SHA-256 is pinned,
/// otherwise verified normally (system CAs plus `[proxmox] ca_file`) against
/// the expected name. Remembers the fingerprint it saw, so a refusal can
/// name it.
#[derive(Debug)]
struct PveVerifier {
    inner: std::sync::Arc<rustls::client::WebPkiServerVerifier>,
    pins: Vec<[u8; 32]>,
    name: Option<rustls::pki_types::ServerName<'static>>,
    seen: SeenSlot,
}

impl rustls::client::danger::ServerCertVerifier for PveVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(fingerprint_of(end_entity));
        }
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if self.pins.contains(&digest) {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let name = self.name.as_ref().unwrap_or(server_name);
        self.inner
            .verify_server_cert(end_entity, intermediates, name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The rustls configuration for a verified PVE API connection, and the slot
/// where its verifier records the certificate fingerprint it saw.
fn tls_config(trust: &PveTrust) -> Result<(rustls::ClientConfig, SeenSlot), PveError> {
    use std::sync::Arc;
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(native_roots().iter().cloned());
    if let Some(path) = &trust.ca_file {
        let pem = std::fs::read(path)
            .map_err(|e| PveError::Tls(format!("cannot read [proxmox] ca_file {path}: {e}")))?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_slice())
            .filter_map(Result::ok)
            .collect();
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(PveError::Tls(format!(
                "[proxmox] ca_file {path} holds no usable PEM certificate"
            )));
        }
    }

    let mut pins = Vec::new();
    for fp in &trust.fingerprints {
        pins.push(parse_fingerprint(fp).ok_or_else(|| {
            PveError::Tls(format!(
                "[proxmox] tls_fingerprints entry '{fp}' is not a SHA-256 fingerprint \
                 (64 hex digits, colons allowed)"
            ))
        })?);
    }

    let name = match &trust.server_name {
        Some(n) => Some(
            rustls::pki_types::ServerName::try_from(n.clone())
                .map_err(|_| PveError::Tls(format!("'{n}' is not a valid TLS server name")))?,
        ),
        None => None,
    };

    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| PveError::Tls(format!("no CA certificates to verify against: {e}")))?;
    let seen = Arc::new(std::sync::Mutex::new(None));
    let verifier = PveVerifier {
        inner,
        pins,
        name,
        seen: seen.clone(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| PveError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok((config, seen))
}

#[derive(Debug)]
pub enum PveError {
    /// Transport-level failure (connect, TLS, timeout). Never contains creds.
    Transport(String),
    /// The API returned a non-success status. Carries the status and a hint
    /// written by rustguac, never the response body (see `api_error`).
    Api(u16, String),
    /// The response could not be parsed / was missing an expected field.
    Parse(String),
    /// The TLS setup or the API certificate could not be used. The message
    /// says what to configure.
    Tls(String),
}

impl std::fmt::Display for PveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PveError::Transport(m) => write!(f, "PVE API transport error: {m}"),
            PveError::Api(code, msg) if msg.is_empty() => {
                write!(f, "PVE spiceproxy returned HTTP {code}")
            }
            PveError::Api(code, msg) => write!(f, "PVE spiceproxy returned HTTP {code}: {msg}"),
            PveError::Parse(m) => write!(f, "PVE spiceproxy response parse error: {m}"),
            PveError::Tls(m) => write!(f, "PVE API TLS: {m}"),
        }
    }
}
impl std::error::Error for PveError {}

/// Render an error together with its `source()` chain. reqwest's top-level
/// message is often opaque ("builder error"); the cause carries the detail.
/// The chain contains the URL/kind at most, never the auth header.
fn err_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}

/// Build a `PveError::Api` from a non-success response.
///
/// The body is never passed back to the caller (audit 2027-01, P7): whoever
/// asked for the session chose the URL, so the answer may come from any
/// service that address reaches, and echoing it turned the API call into a
/// way to read internal services. The caller gets the status and a hint; PVE's
/// own reason (its JSON `message`), if there is one, goes to the log only.
async fn api_error(code: u16, resp: reqwest::Response) -> PveError {
    let body = resp.text().await.unwrap_or_default();
    if let Some(reason) = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
    {
        let reason: String = reason.trim().chars().take(200).collect();
        tracing::warn!(status = code, reason = %reason, "Proxmox VE API call refused");
    }
    let hint = match code {
        401 => "authentication failed; check the API token",
        403 => "permission denied; the token needs VM.Console on the VM",
        300..=399 => "the API answered with a redirect, which is not followed",
        _ => "",
    };
    PveError::Api(code, hint.to_string())
}

/// Whether `node` can be a Proxmox VE node name (a host name label). It is
/// put into the API path, so nothing that could change the path gets through.
pub fn valid_node_name(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 63
        && node.starts_with(|c: char| c.is_ascii_alphanumeric())
        && node
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

/// A PVE API client and, when it verifies certificates, the fingerprint of
/// the last certificate it was shown.
struct Client {
    http: reqwest::Client,
    seen: Option<SeenSlot>,
}

impl Client {
    /// Send a request. A certificate that fails verification becomes a
    /// `PveError::Tls` naming the certificate's fingerprint and what to set.
    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response, PveError> {
        req.send().await.map_err(|e| {
            let detail = err_chain(&e);
            let fingerprint = self
                .seen
                .as_ref()
                .and_then(|s| s.lock().ok().and_then(|g| g.clone()));
            match fingerprint {
                Some(fp) if detail.contains("certificate") => PveError::Tls(format!(
                    "the certificate could not be verified ({detail}). Its SHA-256 \
                     fingerprint is {fp}; compare it with the one the node shows under \
                     System > Certificates. {TRUST_HINT}. proxmox_verify_tls = false turns \
                     verification off and is not recommended."
                )),
                _ => PveError::Transport(detail),
            }
        })
    }
}

impl PveBroker {
    /// Build an HTTP client for PVE API calls. PVE ships a self-signed cluster
    /// cert by default, so certificate verification follows `verify_tls`.
    ///
    /// PVE never redirects API calls, so redirects are not followed: one from
    /// an allowed address would otherwise take the request (and the token)
    /// anywhere. No environment proxy is used either, and the host is pinned
    /// to the address rustguac checked (audit 2027-01, P7).
    fn http_client(&self) -> Result<Client, PveError> {
        let mut builder = reqwest::Client::builder();
        let mut seen = None;
        if self.verify_tls {
            let (config, slot) = tls_config(&self.trust)?;
            builder = builder.use_preconfigured_tls(config);
            seen = Some(slot);
        } else {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let builder = builder
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15));
        let builder = match &self.pin {
            Some((host, addr)) => builder.resolve(host, *addr),
            None => builder,
        };
        let http = builder
            .build()
            .map_err(|e| PveError::Transport(err_chain(&e)))?;
        Ok(Client { http, seen })
    }

    /// Resolve which cluster node hosts a VM, via `/cluster/resources`. Lets a
    /// caller omit the node — the PVE web UI resolves vmid→node the same way,
    /// so the node-scoped console API can be reached with only the VM id.
    pub async fn resolve_node(&self, vmid: u32) -> Result<String, PveError> {
        let url = format!(
            "{}/api2/json/cluster/resources?type=vm",
            self.base_url.trim_end_matches('/')
        );
        let client = self.http_client()?;
        let resp = client
            .send(
                client
                    .http
                    .get(&url)
                    .header("Authorization", format!("PVEAPIToken={}", self.api_token)),
            )
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(api_error(status.as_u16(), resp).await);
        }
        let body = resp
            .text()
            .await
            .map_err(|e| PveError::Transport(e.to_string()))?;
        let wrap: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| PveError::Parse(e.to_string()))?;
        let items = wrap
            .get("data")
            .and_then(|d| d.as_array())
            .ok_or_else(|| PveError::Parse("cluster/resources missing 'data' array".into()))?;
        for item in items {
            if item.get("vmid").and_then(|v| v.as_u64()) == Some(vmid as u64) {
                if let Some(node) = item.get("node").and_then(|n| n.as_str()) {
                    if !valid_node_name(node) {
                        return Err(PveError::Parse("invalid node name in response".into()));
                    }
                    return Ok(node.to_string());
                }
            }
        }
        Err(PveError::Parse(format!(
            "VM {vmid} not found in the cluster (check the VM id, or that the token can see it)"
        )))
    }

    /// Fetch a just-in-time SPICE config for a VM console. `proxy` optionally
    /// overrides the SPICE proxy node (defaults to the node handling the
    /// request). This performs a live API call and should be invoked at
    /// connect time, as the returned ticket expires within ~30s.
    pub async fn fetch_spice_config(
        &self,
        node: &str,
        vmid: u32,
        proxy: Option<&str>,
    ) -> Result<PveSpiceConfig, PveError> {
        if !valid_node_name(node) {
            return Err(PveError::Parse("invalid node name".into()));
        }
        let url = format!(
            "{}/api2/json/nodes/{}/qemu/{}/spiceproxy",
            self.base_url.trim_end_matches('/'),
            node,
            vmid
        );

        let client = self.http_client()?;

        let mut req = client
            .http
            .post(&url)
            .header("Authorization", format!("PVEAPIToken={}", self.api_token));
        if let Some(p) = proxy {
            req = req.form(&[("proxy", p)]);
        }

        let resp = client.send(req).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(api_error(status.as_u16(), resp).await);
        }

        // Response shape: {"data": { "host": ..., "proxy": ..., "tls-port": ...,
        // "password": <ticket>, "ca": ..., "host-subject": ..., ... }}
        let body = resp
            .text()
            .await
            .map_err(|e| PveError::Transport(e.to_string()))?;
        let wrap: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| PveError::Parse(e.to_string()))?;
        let data: HashMap<String, serde_json::Value> =
            serde_json::from_value(wrap.get("data").cloned().unwrap_or_default())
                .map_err(|e| PveError::Parse(e.to_string()))?;

        let field = |k: &str| -> Option<String> {
            data.get(k).and_then(|v| v.as_str()).map(str::to_string)
        };
        let require = |k: &str| field(k).ok_or_else(|| PveError::Parse(format!("missing '{k}'")));

        // tls-port may be a JSON string or number depending on PVE version.
        let tls_port = data
            .get("tls-port")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n as u16)
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
            .ok_or_else(|| PveError::Parse("missing or invalid 'tls-port'".into()))?;

        Ok(PveSpiceConfig {
            host: require("host")?,
            proxy: require("proxy")?,
            tls_port,
            ticket: require("password")?,
            // PVE escapes newlines in the CA PEM as literal "\n"; guacd needs
            // real newlines.
            ca_cert: field("ca").unwrap_or_default().replace("\\n", "\n"),
            host_subject: field("host-subject").unwrap_or_default(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A one-response HTTP server on 127.0.0.1: answers every connection
    /// with `response` and counts the connections it got.
    pub(crate) async fn http_server(response: String) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, hits)
    }

    pub(crate) fn http_response(status: &str, extra_headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn broker(base_url: String, pin: Option<(String, std::net::SocketAddr)>) -> PveBroker {
        PveBroker {
            base_url,
            pin,
            api_token: "root@pam!t=secret".into(),
            verify_tls: false,
            trust: PveTrust::default(),
        }
    }

    /// A test CA (PEM) and a server certificate it issued for `name`
    /// (DER certificate, PKCS#8 key).
    pub(crate) struct TestPki {
        pub ca_pem: String,
        pub leaf: Vec<u8>,
        pub key: Vec<u8>,
    }

    pub(crate) fn test_pki(name: &str) -> TestPki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zz-fix-net test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        TestPki {
            ca_pem: ca_cert.pem(),
            leaf: leaf.der().to_vec(),
            key: leaf_key.serialize_der(),
        }
    }

    /// An HTTPS server on 127.0.0.1 presenting `pki`'s certificate and
    /// answering every request with `response`.
    pub(crate) async fn https_server(pki: &TestPki, response: String) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(pki.leaf.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(pki.key.clone().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let response = response.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 8192];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    fn resources_ok() -> String {
        http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"data":[{"vmid":100,"node":"n1"}]}"#,
        )
    }

    fn verifying(
        base_url: String,
        pin: Option<(String, std::net::SocketAddr)>,
        trust: PveTrust,
    ) -> PveBroker {
        PveBroker {
            verify_tls: true,
            trust,
            ..broker(base_url, pin)
        }
    }

    /// audit 2027-01, P11: an untrusted certificate is refused, and the
    /// error names its fingerprint and what to configure.
    #[tokio::test]
    async fn untrusted_certificate_is_refused_with_its_fingerprint() {
        let pki = test_pki("pve.test");
        let addr = https_server(&pki, resources_ok()).await;
        let pin = Some(("pve.test".to_string(), addr));
        let url = format!("https://pve.test:{}", addr.port());
        let err = verifying(url, pin, PveTrust::default())
            .resolve_node(100)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, PveError::Tls(_)), "got: {msg}");
        assert!(msg.contains(&fingerprint_of(&pki.leaf)), "got: {msg}");
        assert!(
            msg.contains("tls_fingerprints") && msg.contains("ca_file"),
            "got: {msg}"
        );
    }

    /// A pinned fingerprint, or the cluster CA with a matching name, is
    /// enough for a self-signed cluster; the CA alone does not excuse a
    /// wrong name. Turning verification off still connects.
    #[tokio::test]
    async fn pinned_fingerprint_or_ca_file_trusts_a_self_signed_cluster() {
        let pki = test_pki("pve.test");
        let addr = https_server(&pki, resources_ok()).await;
        let pin = || Some(("pve.test".to_string(), addr));
        let url = || format!("https://pve.test:{}", addr.port());

        let fp = PveTrust {
            fingerprints: vec![fingerprint_of(&pki.leaf).to_lowercase()],
            ..Default::default()
        };
        assert_eq!(
            verifying(url(), pin(), fp.clone())
                .resolve_node(100)
                .await
                .unwrap(),
            "n1"
        );
        // Pinned by fingerprint, so the address form of the URL works too.
        assert_eq!(
            verifying(format!("https://{addr}"), None, fp)
                .resolve_node(100)
                .await
                .unwrap(),
            "n1"
        );

        let dir = std::env::temp_dir().join(format!("zz-fix-net-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_file = dir.join("pve-root-ca.pem");
        std::fs::write(&ca_file, &pki.ca_pem).unwrap();
        let ca = PveTrust {
            ca_file: Some(ca_file.to_string_lossy().into()),
            ..Default::default()
        };
        assert_eq!(
            verifying(url(), pin(), ca.clone())
                .resolve_node(100)
                .await
                .unwrap(),
            "n1"
        );
        // Through a tunnel to an address literal: the name to check is given.
        let named = PveTrust {
            server_name: Some("pve.test".into()),
            ..ca.clone()
        };
        assert_eq!(
            verifying(format!("https://{addr}"), None, named)
                .resolve_node(100)
                .await
                .unwrap(),
            "n1"
        );
        let wrong_name = PveTrust {
            server_name: Some("other.test".into()),
            ..ca
        };
        assert!(verifying(url(), pin(), wrong_name)
            .resolve_node(100)
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(broker(url(), pin()).resolve_node(100).await.unwrap(), "n1");
    }

    #[test]
    fn fingerprints_parse_in_the_usual_spellings() {
        let hex64 = "ab".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        for s in [
            hex64.clone(),
            colons.clone(),
            format!("sha256:{hex64}"),
            format!(" {colons} "),
        ] {
            assert_eq!(parse_fingerprint(&s), Some([0xab; 32]), "{s}");
        }
        assert!(parse_fingerprint("abcd").is_none());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_none());
    }

    /// audit 2027-01, P7: the call goes to the pinned address, not to
    /// whatever the name resolves to when reqwest looks it up again. The
    /// name here does not resolve at all, so only the pin can reach it.
    #[tokio::test]
    async fn api_calls_go_to_the_pinned_address() {
        let (addr, hits) = http_server(http_response(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"data":[{"vmid":100,"node":"n1"}]}"#,
        ))
        .await;
        let b = broker(
            format!("http://pve.invalid:{}", addr.port()),
            Some(("pve.invalid".into(), addr)),
        );
        assert_eq!(b.resolve_node(100).await.unwrap(), "n1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// audit 2027-01, P7: a redirect is not followed, and an error body is
    /// never handed back.
    #[tokio::test]
    async fn redirects_are_not_followed_and_bodies_not_echoed() {
        let (inner, inner_hits) = http_server(http_response(
            "403 Forbidden",
            "",
            r#"{"message":"SECRET-METADATA-TOKEN"}"#,
        ))
        .await;
        let (outer, _) = http_server(http_response(
            "302 Found",
            &format!("Location: http://{inner}/latest/meta-data/\r\n"),
            "",
        ))
        .await;
        let err = broker(format!("http://{outer}"), None)
            .resolve_node(100)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("302"), "got: {err}");
        assert_eq!(
            inner_hits.load(Ordering::SeqCst),
            0,
            "redirect was followed"
        );

        let err = broker(format!("http://{inner}"), None)
            .fetch_spice_config("n1", 100, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("403"), "got: {err}");
        assert!(!err.contains("SECRET"), "body echoed: {err}");
    }

    #[test]
    fn node_names_cannot_change_the_path() {
        for ok in ["pve", "pve-01", "node1.example", "n_1"] {
            assert!(valid_node_name(ok), "{ok}");
        }
        for bad in ["", "../x", "a/b", "n?x", "n#x", "-n", "n%2f", "n x"] {
            assert!(!valid_node_name(bad), "{bad}");
        }
    }

    #[test]
    fn parses_spiceproxy_style_fields_and_unescapes_ca() {
        // Mirror of a real spiceproxy `data` payload (ticket/CA are dummies).
        let body = r#"{"data":{
            "type":"spice",
            "host":"pvespiceproxy:687ea156:10016:pve::abc",
            "proxy":"http://pve.example.com:3128",
            "tls-port":61002,
            "password":"one-time-ticket",
            "host-subject":"OU=PVE Cluster Node,CN=pve.example.com",
            "ca":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        }}"#;
        let wrap: serde_json::Value = serde_json::from_str(body).unwrap();
        let data: std::collections::HashMap<String, serde_json::Value> =
            serde_json::from_value(wrap.get("data").cloned().unwrap()).unwrap();
        // Exercise the same extraction the client uses.
        assert!(data
            .get("host")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("pvespiceproxy"));
        let tls_port = data.get("tls-port").unwrap().as_u64().unwrap() as u16;
        assert_eq!(tls_port, 61002);
        let ca = data
            .get("ca")
            .unwrap()
            .as_str()
            .unwrap()
            .replace("\\n", "\n");
        assert!(ca.contains("-----BEGIN CERTIFICATE-----\n"));
        assert!(!ca.contains("\\n"));
    }
}
