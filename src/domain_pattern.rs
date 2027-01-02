//! What an entry's `allowed_domains` may hold (audit 2027-01, review of
//! P18).
//!
//! In host mode each value becomes an `EXCLUDE` in Chromium's
//! `--host-rules`, and an EXCLUDE exempts the hosts it matches from every
//! MAP rule, including the ones that keep the browser off other sessions'
//! DevTools ports and rustguac's own loopback address. Chromium reads the
//! value as a pattern (`*` and `?` match anything) inside a comma-separated
//! list, so `*`, `127.0.0.?` or `a.com, EXCLUDE *` undid those rules. So a
//! value must be one of:
//!
//! - a host name: dot-separated labels of ASCII letters, digits, `-` and
//!   `_`, each 1-63 long and not starting or ending with `-`, with an
//!   optional leading `*.` (subdomains only) and an optional trailing dot;
//! - an IPv4 address in plain dotted-quad form (`10.0.0.5`), no wildcard.
//!
//! Anything else is refused: other wildcards, commas, spaces, IPv6
//! addresses, non-ASCII names (enter the `xn--` form) and names that a
//! browser would read as an address (`1.2.3.0x7f`, `127.1`). Blank values
//! are ignored, as they always were.

use std::net::Ipv4Addr;

/// The longest host name DNS allows.
const MAX_NAME: usize = 253;
/// The longest DNS label.
const MAX_LABEL: usize = 63;

/// What a value is, once it has passed [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    /// A host name, lower case, without the trailing dot. `wildcard`: it
    /// was written `*.name` and matches subdomains only.
    Name { name: String, wildcard: bool },
    /// A dotted-quad IPv4 address.
    Ipv4(Ipv4Addr),
}

impl DomainPattern {
    /// The value written back as a host-rules pattern.
    pub fn pattern(&self) -> String {
        match self {
            DomainPattern::Name { name, wildcard } if *wildcard => format!("*.{name}"),
            DomainPattern::Name { name, .. } => name.clone(),
            DomainPattern::Ipv4(ip) => ip.to_string(),
        }
    }
}

/// Parse one value. `Ok(None)` for a blank one.
pub fn parse(raw: &str) -> Result<Option<DomainPattern>, String> {
    let d = raw.trim();
    if d.is_empty() {
        return Ok(None);
    }
    let bad = || {
        Err(format!(
            "allowed_domains: {d:?} is not a domain name; use names like example.com or \
             *.example.com (letters, digits, '-' and '_'), or an IPv4 address"
        ))
    };
    let (wildcard, rest) = match d.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, d),
    };
    let name = rest.strip_suffix('.').unwrap_or(rest);
    if name.is_empty() || name.len() > MAX_NAME {
        return bad();
    }
    let labels: Vec<&str> = name.split('.').collect();
    for l in &labels {
        let ok_chars = l
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if l.is_empty()
            || l.len() > MAX_LABEL
            || !ok_chars
            || l.starts_with('-')
            || l.ends_with('-')
        {
            return bad();
        }
    }
    // A browser reads a host whose last label is a number (decimal, or hex
    // with 0x) as an IPv4 address, in any of several spellings. Only the
    // plain dotted quad is taken, and never with a wildcard.
    let last = labels.last().copied().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"));
    if numeric {
        if wildcard || rest.ends_with('.') {
            return bad();
        }
        return match name.parse::<Ipv4Addr>() {
            Ok(ip) => Ok(Some(DomainPattern::Ipv4(ip))),
            Err(_) => bad(),
        };
    }
    Ok(Some(DomainPattern::Name {
        name: name.to_ascii_lowercase(),
        wildcard,
    }))
}

/// Check every value of a list, as a save or a session start does.
pub fn check_all(list: Option<&[String]>) -> Result<(), String> {
    for d in list.unwrap_or_default() {
        parse(d)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_wildcards_and_addresses_are_taken() {
        for (raw, want) in [
            ("example.com", "example.com"),
            ("  Example.COM ", "example.com"),
            ("*.corp.test", "*.corp.test"),
            ("intranet", "intranet"),
            ("localhost", "localhost"),
            ("wiki.internal.example.com.", "wiki.internal.example.com"),
            ("my_host.lan", "my_host.lan"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("10.0.0.5", "10.0.0.5"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            assert_eq!(parse(raw).unwrap().unwrap().pattern(), want, "{raw}");
        }
        assert_eq!(parse("  ").unwrap(), None);
        assert!(check_all(Some(&["".into(), "a.test".into()])).is_ok());
        assert!(check_all(None).is_ok());
    }

    // audit 2027-01, review of P18: each of these became an EXCLUDE that
    // reopened the DevTools ports and 127.0.0.2.
    #[test]
    fn host_rules_syntax_and_odd_addresses_are_refused() {
        for raw in [
            "*",
            "*.*",
            "*1",
            "127.0.0.?",
            "a.com, EXCLUDE *",
            "a.com,b.com",
            "a.com b.com",
            "a.*.com",
            "*example.com",
            "**.example.com",
            "ex?mple.com",
            "[::1]",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.2",
            "127.1",
            "2130706434",
            "0x7f.0.0.2",
            "1.2.3.0x7f",
            "127.000.000.002",
            "*.10.0.0.5",
            "10.0.0.5.",
            "-a.example",
            "a-.example",
            "a..example",
            ".example",
            "bücher.example",
            "example.com:443",
            "https://example.com",
            "example.com/path",
            "MAP * 127.0.0.2",
        ] {
            assert!(parse(raw).is_err(), "{raw:?} was accepted");
            assert!(check_all(Some(&["ok.test".into(), raw.into()])).is_err());
        }
        assert!(parse(&format!("{}.test", "a".repeat(64))).is_err());
        assert!(parse(&["abc"; 70].join(".")).is_err());
    }
}
