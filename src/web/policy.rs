//! Browser policy files for container web sessions.
//!
//! rustguac writes `policy.json` into the session directory before the
//! container starts; the image links it into the browser's managed policy
//! location (Chromium: `/etc/chromium/policies/managed/rustguac.json`,
//! Firefox: `/usr/lib/firefox-esr/distribution/policies.json`).
//!
//! The proxy settings are always set and locked: the container has no
//! network, so a browser without them reaches nothing at all.

use serde_json::{json, Value};

use crate::config::WebBrowser;

/// Address of the in-container relay to rustguac's proxy.
pub const PROXY_ADDR: &str = "127.0.0.1:3128";

/// Per-session inputs to the policy.
#[derive(Debug, Default)]
pub struct PolicyInput {
    /// Login scripts drive the browser over DevTools.
    pub need_cdp: bool,
}

pub fn build(browser: WebBrowser, input: &PolicyInput) -> Value {
    match browser {
        WebBrowser::Chromium => chromium(input),
        WebBrowser::Firefox => firefox(input),
    }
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
        "PasswordManagerEnabled": true,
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
        "URLBlocklist": [
            "file://*", "chrome://*", "chrome-extension://*", "view-source:*", "javascript:*"
        ],
        "URLAllowlist": ["chrome://policy"],
    })
}

fn firefox(_input: &PolicyInput) -> Value {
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
                "Block": [
                    "file:///*", "about:config", "about:debugging*", "about:profiles",
                    "about:addons", "about:policies", "about:support"
                ]
            },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_is_always_set_and_locked() {
        let c = build(WebBrowser::Chromium, &PolicyInput::default());
        assert_eq!(c["ProxySettings"]["ProxyServer"], "http://127.0.0.1:3128");
        assert_eq!(c["DeveloperToolsAvailability"], 2);
        let c = build(WebBrowser::Chromium, &PolicyInput { need_cdp: true });
        assert_eq!(c["DeveloperToolsAvailability"], 1);
        let f = build(WebBrowser::Firefox, &PolicyInput::default());
        assert_eq!(f["policies"]["Proxy"]["Locked"], true);
        assert_eq!(f["policies"]["Proxy"]["HTTPProxy"], PROXY_ADDR);
    }
}
