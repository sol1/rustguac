//! The one check every network allowlist goes through (audit 2027-01, P10).
//!
//! `ssh_allowed_networks`, `rdp_allowed_networks`, `vnc_allowed_networks`
//! and `web_allowed_networks` are all matched here, for session targets
//! (`session::allowed_address`) and for every connection a container web
//! session makes through rustguac's proxy (`web::proxy`).
//!
//! Two rules sit on top of plain CIDR matching:
//!
//! - An address is matched in its canonical form: an IPv4-mapped IPv6
//!   address (`::ffff:169.254.169.254`) is the IPv4 address it maps to, since
//!   a dual-stack socket connects it there. So it is checked against the IPv4
//!   networks, and `::/0` does not admit every IPv4 address.
//! - A catch-all entry (prefix length 0: `0.0.0.0/0`, `::/0`) never admits
//!   loopback, link-local (which holds the cloud metadata services at
//!   169.254.169.254 and `fd00:ec2::254`) or unspecified addresses. "Allow
//!   anything" means anything out there, not the services on the rustguac
//!   host or the instance's credentials. A site that needs loopback or
//!   link-local lists it explicitly (the default lists name `127.0.0.0/8`
//!   and `::1/128`).
//!
//! rustguac's own address, 127.0.0.2, is never allowed (GHSA-x9rq-pxm3-hqpx).

use std::net::{IpAddr, Ipv6Addr};

use ipnetwork::IpNetwork;

/// AWS's instance metadata service over IPv6 (Nitro).
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// Addresses a catch-all entry does not admit: loopback, link-local,
/// unspecified ("this network", 0.0.0.0/8) and the IPv6 metadata address.
/// `ip` must be canonical.
pub fn needs_explicit_entry(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6 == AWS_METADATA_V6
        }
    }
}

/// Whether `ip` may be connected to under `networks`: not rustguac's own
/// address, and inside a listed network, where a catch-all entry does not
/// count for the addresses in [`needs_explicit_entry`].
pub fn ip_allowed(ip: IpAddr, networks: &[IpNetwork]) -> bool {
    let ip = ip.to_canonical();
    if crate::internal_addr::is_internal(ip) {
        return false;
    }
    let special = needs_explicit_entry(ip);
    networks
        .iter()
        .any(|net| net.contains(ip) && (net.prefix() > 0 || !special))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNetwork> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn allowed(ip: &str, list: &[&str]) -> bool {
        ip_allowed(ip.parse().unwrap(), &nets(list))
    }

    /// audit 2027-01, P10: the documented "allow any" value no longer
    /// reaches the metadata service, loopback or unspecified addresses.
    #[test]
    fn catch_all_does_not_admit_loopback_link_local_or_metadata() {
        let any = ["0.0.0.0/0", "::/0"];
        for ip in [
            "169.254.169.254",
            "169.254.0.1",
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "127.0.0.2",
            "::ffff:127.0.0.2",
        ] {
            assert!(!allowed(ip, &any), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "10.1.2.3",
            "192.168.1.1",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(allowed(ip, &any), "{ip}");
        }
    }

    /// Listing loopback or link-local explicitly still admits it (the
    /// default lists do), but never 127.0.0.2.
    #[test]
    fn explicit_entries_admit_loopback_and_link_local() {
        let list = ["127.0.0.0/8", "::1/128", "169.254.169.254/32", "fe80::/10"];
        for ip in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(allowed(ip, &list), "{ip}");
        }
        assert!(!allowed("127.0.0.2", &list));
        assert!(!allowed("::ffff:127.0.0.2", &list));
        assert!(!allowed("169.254.169.253", &list));
        assert!(allowed("fd00:ec2::254", &["fd00::/8"]));
    }

    /// audit 2027-01, P10: an IPv4-mapped address is checked as IPv4, so
    /// `::/0` ("anything on IPv6") does not admit IPv4.
    #[test]
    fn mapped_ipv4_is_checked_as_ipv4() {
        let list = ["10.99.0.0/24", "2001:db8::/32", "::/0"];
        assert!(!allowed("::ffff:8.8.8.8", &list));
        assert!(!allowed("::ffff:169.254.169.254", &list));
        assert!(allowed("::ffff:10.99.0.5", &list));
        assert!(allowed("2001:db8::5", &list));
        assert!(!allowed("::ffff:10.99.0.5", &["::ffff:0:0/96"]));
    }
}
