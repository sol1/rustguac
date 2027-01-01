//! Browser policy files for container web sessions.
//!
//! rustguac writes `policy.json` into the session directory before the
//! container starts; the image links it into the browser's managed policy
//! location (Chromium: `/etc/chromium/policies/managed/rustguac.json`,
//! Firefox: `/usr/lib/firefox-esr/distribution/policies.json`).
//!
//! The proxy settings are always set and locked: the container has no
//! network, so a browser without them reaches nothing at all.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::config::WebBrowser;

/// Address of the in-container relay to rustguac's proxy.
pub const PROXY_ADDR: &str = "127.0.0.1:3128";

/// Where the container sees the session's CA files (Firefox reads them by path).
pub const CA_DIR_IN_CONTAINER: &str = "/run/rg/ca";

/// An entry's browser settings (entry field `web_policy`). Container mode
/// only; host mode uses the machine-wide Chromium policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WebEntryPolicy {
    /// Kiosk mode: no address bar, tabs or window controls. Default: on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kiosk: Option<bool>,
    /// URL patterns the browser refuses, on top of rustguac's own
    /// (Chromium URLBlocklist / Firefox WebsiteFilter syntax).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_blocklist: Vec<String>,
    /// URL patterns allowed even when a blocklist pattern matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_allowlist: Vec<String>,
    /// PEM certificates the browser trusts for this entry's sites (#323).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certs: Option<String>,
    /// More policy for the entry's browser, as a JSON object. Merged under
    /// rustguac's own: a key rustguac sets is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_json: Option<String>,
}

impl WebEntryPolicy {
    pub fn kiosk(&self) -> bool {
        self.kiosk.unwrap_or(true)
    }

    /// The extra policy as a JSON object (a Firefox `{"policies": {...}}`
    /// wrapper is unwrapped). Errors are user-facing.
    pub fn extra(&self) -> Result<Map<String, Value>, String> {
        let Some(raw) = self.extra_json.as_deref().filter(|s| !s.trim().is_empty()) else {
            return Ok(Map::new());
        };
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(mut m)) => {
                if m.len() == 1 {
                    if let Some(Value::Object(inner)) = m.remove("policies") {
                        return Ok(inner);
                    }
                }
                Ok(m)
            }
            Ok(_) => Err("the entry's extra browser policy must be a JSON object".into()),
            Err(e) => Err(format!(
                "the entry's extra browser policy is not valid JSON: {}",
                e
            )),
        }
    }
}

/// Parse PEM text into DER certificates. Errors are user-facing.
pub fn parse_pem_certs(pem: &str, what: &str) -> Result<Vec<Vec<u8>>, String> {
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut pem.as_bytes()).collect();
    let certs = certs.map_err(|e| format!("{}: not valid PEM: {}", what, e))?;
    if certs.is_empty() && !pem.trim().is_empty() {
        return Err(format!("{}: no PEM certificates found", what));
    }
    Ok(certs.into_iter().map(|c| c.as_ref().to_vec()).collect())
}

/// Per-session inputs to the policy.
#[derive(Debug, Default)]
pub struct PolicyInput {
    /// Login scripts drive the browser over DevTools.
    pub need_cdp: bool,
    pub url_blocklist: Vec<String>,
    pub url_allowlist: Vec<String>,
    /// CA certificates (DER), site-wide then the entry's.
    pub ca_der: Vec<Vec<u8>>,
    /// Extra policy from the entry, merged under ours.
    pub extra: Map<String, Value>,
}

/// Build the browser's policy. Returns it with the extra keys that were
/// ignored because rustguac sets them.
pub fn build(browser: WebBrowser, input: &PolicyInput) -> (Value, Vec<String>) {
    let mut base = match browser {
        WebBrowser::Chromium => chromium(input),
        WebBrowser::Firefox => firefox(input),
    };
    let target = match browser {
        WebBrowser::Chromium => base.as_object_mut(),
        WebBrowser::Firefox => base.get_mut("policies").and_then(|p| p.as_object_mut()),
    }
    .expect("policy is an object");
    let mut ignored = Vec::new();
    for (k, v) in &input.extra {
        if target.contains_key(k) {
            ignored.push(k.clone());
        } else {
            target.insert(k.clone(), v.clone());
        }
    }
    (base, ignored)
}

/// File names for the CA files Firefox installs (`ca/0.pem`, ...).
pub fn ca_file_name(i: usize) -> String {
    format!("{}.pem", i)
}

fn pem_of(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// The CA files to write into the session directory's `ca/`.
pub fn ca_files(input: &PolicyInput) -> Vec<(String, String)> {
    input
        .ca_der
        .iter()
        .enumerate()
        .map(|(i, d)| (ca_file_name(i), pem_of(d)))
        .collect()
}

fn chromium(input: &PolicyInput) -> Value {
    json!({
        "ProxySettings": {
            "ProxyMode": "fixed_servers",
            "ProxyServer": format!("http://{}", PROXY_ADDR),
            // Loopback too: the container's own loopback has nothing on it,
            // and a localhost URL means this host, as in host mode.
            "ProxyBypassList": "<-loopback>",
        },
        "AllowFileSelectionDialogs": false,
        // No offer to save passwords: each session's profile is thrown
        // away, so a saved password is never used again. Passwords that
        // autofill puts in the profile are still filled in.
        "PasswordManagerEnabled": false,
        "ImportSavedPasswords": false,
        // 1 = allowed except for force-installed extensions; 2 = never.
        // DevTools stays reachable over CDP for login scripts only; the
        // UI is behind chrome://* in URLBlocklist either way.
        "DeveloperToolsAvailability": if input.need_cdp { 1 } else { 2 },
        "DownloadRestrictions": 3,
        "PrintingEnabled": false,
        "EditBookmarksEnabled": false,
        "BrowserSignin": 0,
        "SyncDisabled": true,
        "IncognitoModeAvailability": 1,
        "BrowserGuestModeEnabled": false,
        "BrowserAddPersonEnabled": false,
        "DefaultBrowserSettingEnabled": false,
        "MetricsReportingEnabled": false,
        "BackgroundModeEnabled": false,
        "ComponentUpdatesEnabled": false,
        "SafeBrowsingProtectionLevel": 0,
        "SpellCheckServiceEnabled": false,
        "TranslateEnabled": false,
        "PromotionalTabsEnabled": false,
        "ExtensionInstallBlocklist": ["*"],
        "URLBlocklist": chromium_blocklist(input),
        "URLAllowlist": chromium_allowlist(input),
        "CACertificates": chromium_cas(input),
    })
}

fn chromium_blocklist(input: &PolicyInput) -> Vec<String> {
    let mut v: Vec<String> = [
        "file://*",
        "chrome://*",
        "chrome-extension://*",
        "view-source:*",
        "javascript:*",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.extend(input.url_blocklist.iter().cloned());
    v
}

fn chromium_allowlist(input: &PolicyInput) -> Vec<String> {
    let mut v = vec!["chrome://policy".to_string()];
    v.extend(input.url_allowlist.iter().cloned());
    v
}

fn chromium_cas(input: &PolicyInput) -> Vec<String> {
    use base64::Engine;
    input
        .ca_der
        .iter()
        .map(|d| base64::engine::general_purpose::STANDARD.encode(d))
        .collect()
}

fn firefox(input: &PolicyInput) -> Value {
    let mut block: Vec<String> = [
        "file:///*",
        "about:config",
        "about:debugging*",
        "about:profiles",
        "about:addons",
        "about:policies",
        "about:support",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    block.extend(input.url_blocklist.iter().cloned());
    let install: Vec<String> = (0..input.ca_der.len())
        .map(|i| format!("{}/{}", CA_DIR_IN_CONTAINER, ca_file_name(i)))
        .collect();
    json!({
        "policies": {
            "Proxy": {
                "Mode": "manual",
                "Locked": true,
                "HTTPProxy": PROXY_ADDR,
                "UseHTTPProxyForAllProtocols": true,
                "UseProxyForDNS": true,
            },
            "DNSOverHTTPS": { "Enabled": false, "Locked": true },
            "Preferences": {
                "network.proxy.allow_hijacking_localhost": { "Value": true, "Status": "locked" }
            },
            "CaptivePortal": false,
            "NetworkPrediction": false,
            "DisableTelemetry": true,
            "DisableFirefoxStudies": true,
            "DisableAppUpdate": true,
            "DisableSystemAddonUpdate": true,
            "DisablePocket": true,
            "DisableFirefoxAccounts": true,
            "DisableDeveloperTools": true,
            "DisablePrivateBrowsing": true,
            "DisableProfileImport": true,
            "DisableSetDesktopBackground": true,
            "DontCheckDefaultBrowser": true,
            "NoDefaultBookmarks": true,
            "OverrideFirstRunPage": "",
            "OverridePostUpdatePage": "",
            "PasswordManagerEnabled": true,
            // As for Chromium: the profile is thrown away with the session.
            "OfferToSaveLogins": false,
            "PrintingEnabled": false,
            "SearchSuggestEnabled": false,
            "ExtensionSettings": { "*": { "installation_mode": "blocked" } },
            "FirefoxHome": {
                "Search": false, "TopSites": false, "SponsoredTopSites": false,
                "Highlights": false, "Pocket": false, "SponsoredPocket": false,
                "Snippets": false, "Locked": true
            },
            "UserMessaging": {
                "ExtensionRecommendations": false, "FeatureRecommendations": false,
                "UrlbarInterventions": false, "SkipOnboarding": true,
                "MoreFromMozilla": false, "Locked": true
            },
            "WebsiteFilter": {
                "Block": block,
                "Exceptions": input.url_allowlist,
            },
            "Certificates": { "Install": install },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_is_always_set_and_locked() {
        let (c, _) = build(WebBrowser::Chromium, &PolicyInput::default());
        assert_eq!(c["ProxySettings"]["ProxyServer"], "http://127.0.0.1:3128");
        assert_eq!(c["DeveloperToolsAvailability"], 2);
        let input = PolicyInput {
            need_cdp: true,
            ..Default::default()
        };
        let (c, _) = build(WebBrowser::Chromium, &input);
        assert_eq!(c["DeveloperToolsAvailability"], 1);
        let (f, _) = build(WebBrowser::Firefox, &PolicyInput::default());
        assert_eq!(f["policies"]["Proxy"]["Locked"], true);
        assert_eq!(f["policies"]["Proxy"]["HTTPProxy"], PROXY_ADDR);
    }

    #[test]
    fn browsers_do_not_offer_to_save_passwords() {
        let (c, _) = build(WebBrowser::Chromium, &PolicyInput::default());
        assert_eq!(c["PasswordManagerEnabled"], false);
        let (f, _) = build(WebBrowser::Firefox, &PolicyInput::default());
        assert_eq!(f["policies"]["OfferToSaveLogins"], false);
    }

    #[test]
    fn entry_lists_cas_and_extra_merge_under_ours() {
        let mut extra = Map::new();
        extra.insert("PrintingEnabled".into(), json!(true));
        extra.insert("ProxySettings".into(), json!({"ProxyMode": "direct"}));
        extra.insert("HomepageLocation".into(), json!("https://x.test"));
        let input = PolicyInput {
            url_blocklist: vec!["example.com/admin".into()],
            url_allowlist: vec!["example.com/admin/help".into()],
            ca_der: vec![vec![1, 2, 3]],
            extra,
            ..Default::default()
        };
        let (c, ignored) = build(WebBrowser::Chromium, &input);
        assert_eq!(c["PrintingEnabled"], false);
        assert_eq!(c["ProxySettings"]["ProxyMode"], "fixed_servers");
        assert_eq!(c["HomepageLocation"], "https://x.test");
        assert!(ignored.contains(&"PrintingEnabled".to_string()));
        assert!(ignored.contains(&"ProxySettings".to_string()));
        let bl = c["URLBlocklist"].as_array().unwrap();
        assert!(bl.contains(&json!("file://*")) && bl.contains(&json!("example.com/admin")));
        assert_eq!(c["CACertificates"][0], "AQID");

        let (f, _) = build(WebBrowser::Firefox, &input);
        let p = &f["policies"];
        assert_eq!(p["Certificates"]["Install"][0], "/run/rg/ca/0.pem");
        assert_eq!(
            p["WebsiteFilter"]["Exceptions"][0],
            "example.com/admin/help"
        );
        assert!(p["WebsiteFilter"]["Block"]
            .as_array()
            .unwrap()
            .contains(&json!("example.com/admin")));
        assert_eq!(p["HomepageLocation"], "https://x.test");
        assert!(ca_files(&input)[0]
            .1
            .starts_with("-----BEGIN CERTIFICATE-----\nAQID\n"));
    }

    #[test]
    fn extra_json_parsing() {
        let mut p = WebEntryPolicy::default();
        assert!(p.extra().unwrap().is_empty());
        assert!(p.kiosk());
        p.extra_json = Some(r#"{"policies": {"HomepageLocation": "x"}}"#.into());
        assert!(p.extra().unwrap().contains_key("HomepageLocation"));
        p.extra_json = Some("[1]".into());
        assert!(p.extra().is_err());
        p.extra_json = Some("{nope".into());
        assert!(p.extra().is_err());
        assert!(parse_pem_certs("garbage", "x").is_err());
        assert!(parse_pem_certs("", "x").unwrap().is_empty());
    }
}
