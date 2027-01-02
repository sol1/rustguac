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
//! - A wide entry never admits loopback, link-local (which holds the cloud
//!   metadata service at 169.254.169.254), unspecified addresses or the
//!   other cloud metadata addresses (AWS `fd00:ec2::254`, GCP
//!   `fd20:ce::254`, Alibaba 100.100.100.200, Azure 168.63.129.16). "Allow
//!   anything" means anything out there, not the services on the rustguac
//!   host or the instance's credentials. Only an entry at least as narrow
//!   as a /8 (IPv4) or a /10 (IPv6) admits them, so a catch-all split in
//!   halves (`0.0.0.0/1` + `128.0.0.0/1`) or a ULA catch-all (`fc00::/7`)
//!   does not either (audit 2027-01, review of P10). A site that needs one
//!   lists it (the default lists name `127.0.0.0/8` and `::1/128`).
//!
//! rustguac's own address, 127.0.0.2, is never allowed (GHSA-x9rq-pxm3-hqpx).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnetwork::IpNetwork;

/// Cloud instance metadata services outside link-local: AWS (Nitro) and
/// GCP over IPv6.
const METADATA_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
];

/// Cloud instance metadata services outside link-local: Alibaba Cloud, and
/// Azure's WireServer.
const METADATA_V4: [Ipv4Addr; 2] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
];

/// The narrowest entry that counts as wide: shorter prefixes do not admit
/// the addresses in [`needs_explicit_entry`].
const WIDE_V4: u8 = 8;
const WIDE_V6: u8 = 10;

/// Addresses a wide entry does not admit: loopback, link-local,
/// unspecified ("this network", 0.0.0.0/8) and the cloud metadata
/// addresses. `ip` must be canonical.
pub fn needs_explicit_entry(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.octets()[0] == 0
                || METADATA_V4.contains(&v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || METADATA_V6.contains(&v6)
        }
    }
}

/// Whether `net` is narrow enough to admit the addresses in
/// [`needs_explicit_entry`]: at least a /8 for IPv4, a /10 for IPv6.
fn narrow_enough(net: &IpNetwork) -> bool {
    match net {
        IpNetwork::V4(n) => n.prefix() >= WIDE_V4,
        IpNetwork::V6(n) => n.prefix() >= WIDE_V6,
    }
}

/// Whether `ip` may be connected to under `networks`: not rustguac's own
/// address, and inside a listed network, where an entry wider than a /8
/// (IPv4) or /10 (IPv6) does not count for the addresses in
/// [`needs_explicit_entry`].
pub fn ip_allowed(ip: IpAddr, networks: &[IpNetwork]) -> bool {
    let ip = ip.to_canonical();
    if crate::internal_addr::is_internal(ip) {
        return false;
    }
    let special = needs_explicit_entry(ip);
    networks
        .iter()
        .any(|net| net.contains(ip) && (!special || narrow_enough(net)))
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
        assert!(allowed("fd00:ec2::254", &["fd00:ec2::/32"]));
        assert!(allowed("100.100.100.200", &["100.64.0.0/10"]));
    }

    /// audit 2027-01, review of P10: a catch-all split into halves, or any
    /// entry wider than a /8 (IPv4) or /10 (IPv6), is a catch-all too; and
    /// the metadata services outside link-local (Alibaba, Azure, GCP) need
    /// an explicit entry like the rest.
    #[test]
    fn wide_entries_and_other_metadata_addresses() {
        let halves = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!allowed(ip, &halves), "{ip}");
        }
        assert!(allowed("8.8.8.8", &halves));
        assert!(allowed("2001:db8::1", &halves));
        let any = ["0.0.0.0/0", "::/0"];
        for ip in ["100.100.100.200", "168.63.129.16", "fd20:ce::254"] {
            assert!(!allowed(ip, &any), "{ip}");
        }
        assert!(!allowed("127.0.0.1", &["64.0.0.0/2", "0.0.0.0/7"]));
        assert!(!allowed("fd00:ec2::254", &["fc00::/7"]));
        assert!(!allowed("fd20:ce::254", &["fd00::/8"]));
        assert!(!allowed("fe80::1", &["fe80::/9"]));
        assert!(allowed("fe80::1", &["fe80::/10"]));
        assert!(!allowed("168.63.129.16", &["128.0.0.0/2"]));
        assert!(allowed("168.63.129.16", &["168.0.0.0/8"]));
        // The neighbours of the metadata addresses are ordinary addresses.
        assert!(allowed("100.100.100.201", &any));
        assert!(allowed("168.63.129.17", &any));
        // The default lists keep working.
        for ip in ["127.0.0.1", "127.9.9.9", "::1"] {
            assert!(allowed(ip, &["127.0.0.0/8", "::1/128"]), "{ip}");
        }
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
