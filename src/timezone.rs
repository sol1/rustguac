//! Time zones handed to guacd and to web session containers.
//!
//! guacd takes a session's time zone from the handshake's `timezone`
//! instruction whenever the connection sets none of its own: RDP puts it in
//! `TZ` before FreeRDP reports it to the server, and SSH asks the server to
//! set `TZ`. A session gets the browser's time zone when the browser sent a
//! valid one, else the rustguac machine's.

/// An IANA zone name such as `Europe/Berlin`, `UTC` or `Etc/GMT+10`: what
/// browsers report and what `/usr/share/zoneinfo` holds. Not a path, not a
/// POSIX rule string, and not Chromium's `Etc/Unknown`.
pub fn valid_name(z: &str) -> bool {
    !z.is_empty()
        && z.len() <= 64
        && !z.starts_with('/')
        && !z.ends_with('/')
        && !z.contains("..")
        && !z.contains("//")
        && z != "Etc/Unknown"
        && z.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
}

/// The time zone for a new session: the browser's when it sent a valid
/// one, else the rustguac machine's, else none (guacd then uses its own).
pub fn for_session(requested: Option<&str>) -> Option<String> {
    match requested.map(str::trim).filter(|z| !z.is_empty()) {
        Some(z) if valid_name(z) => Some(z.to_string()),
        Some(_) => {
            tracing::debug!("Ignoring an invalid time zone from the browser");
            host().map(str::to_string)
        }
        None => host().map(str::to_string),
    }
}

/// The rustguac machine's time zone: `TZ` if set, else `/etc/timezone`,
/// else where `/etc/localtime` points. Worked out once.
pub fn host() -> Option<&'static str> {
    static TZ: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    TZ.get_or_init(|| {
        let env = std::env::var("TZ").ok();
        let file = std::fs::read_to_string("/etc/timezone").ok();
        let link = std::fs::read_link("/etc/localtime")
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        from_sources(env.as_deref(), file.as_deref(), link.as_deref())
    })
    .as_deref()
}

fn from_sources(env: Option<&str>, file: Option<&str>, link: Option<&str>) -> Option<String> {
    let from_link = link.and_then(|l| l.split_once("zoneinfo/").map(|(_, z)| z));
    [
        env.map(|z| z.trim().trim_start_matches(':')),
        file.map(str::trim),
        from_link,
    ]
    .into_iter()
    .flatten()
    .find(|z| valid_name(z))
    .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_time_zone_sources() {
        let link = Some("/usr/share/zoneinfo/Australia/Sydney");
        assert_eq!(
            from_sources(None, None, link).as_deref(),
            Some("Australia/Sydney")
        );
        assert_eq!(
            from_sources(None, Some("Europe/Berlin\n"), link).as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            from_sources(Some(":UTC"), Some("Europe/Berlin"), link).as_deref(),
            Some("UTC")
        );
        // A TZ that is a path or a rule string is skipped, not passed on.
        assert_eq!(
            from_sources(Some("/etc/localtime"), None, link).as_deref(),
            Some("Australia/Sydney")
        );
        assert_eq!(
            from_sources(Some("AEST-10AEDT,M10.1.0,M4.1.0/3"), None, None),
            None
        );
        assert_eq!(from_sources(None, None, Some("../../../tmp/x")), None);
        assert_eq!(from_sources(None, None, None), None);
    }

    #[test]
    fn browser_time_zone_names() {
        for ok in [
            "UTC",
            "Europe/Berlin",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+10",
            "Etc/GMT-14",
            "America/Port-au-Prince",
        ] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Etc/Unknown",
            "/etc/localtime",
            "Europe/",
            "Europe//Berlin",
            "../../etc/passwd",
            "Europe/Berlin\n",
            "Europe/Berlin;x",
            "Europe Berlin",
            "AEST-10AEDT,M10.1.0,M4.1.0/3",
            &"A".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn session_takes_the_browser_zone_when_valid() {
        assert_eq!(
            for_session(Some("Europe/Berlin")).as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            for_session(Some(" Asia/Tokyo ")).as_deref(),
            Some("Asia/Tokyo")
        );
        // Anything else falls back to the machine's zone, whatever it is.
        assert_eq!(for_session(Some("Etc/Unknown")).as_deref(), host());
        assert_eq!(for_session(Some("x;y")).as_deref(), host());
        assert_eq!(for_session(None).as_deref(), host());
    }
}
