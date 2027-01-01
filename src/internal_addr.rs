//! The loopback address rustguac's own listeners use (GHSA-x9rq-pxm3-hqpx).
//!
//! The VNC servers of web session browsers (host mode's Xvnc, container
//! mode's relays), the DevTools relays for login scripts, jump-host tunnels
//! and VDI containers' RDP ports listen on this address instead of
//! 127.0.0.1, and no session target may be it, whatever the allowlists say.
//! The default allowlists include loopback, so while these listened on
//! 127.0.0.1, a user who could open an ad-hoc VNC session could point it at
//! another user's browser. Linux answers all of 127.0.0.0/8 on `lo`, so the
//! address needs no setup.

use std::net::{IpAddr, Ipv4Addr};

/// rustguac's own loopback address.
pub const INTERNAL_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// [`INTERNAL_IP`] as a host string, for guacd parameters and URLs.
pub const INTERNAL_HOST: &str = "127.0.0.2";

/// A socket address on [`INTERNAL_IP`] with an OS-assigned port, for binding.
pub const INTERNAL_ANY_PORT: (Ipv4Addr, u16) = (INTERNAL_IP, 0);

/// Whether `ip` is rustguac's own loopback address, also when written as an
/// IPv4-mapped or IPv4-compatible IPv6 address (`::ffff:127.0.0.2`), which
/// a dual-stack socket connects to the same place.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == INTERNAL_IP,
        IpAddr::V6(v6) => v6.to_ipv4() == Some(INTERNAL_IP),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_internal_address_in_every_spelling() {
        assert_eq!(INTERNAL_HOST.parse::<Ipv4Addr>().unwrap(), INTERNAL_IP);
        for s in ["127.0.0.2", "::ffff:127.0.0.2", "::127.0.0.2"] {
            assert!(is_internal(s.parse().unwrap()), "{s}");
        }
        for s in ["127.0.0.1", "127.0.0.3", "::1", "::2", "10.0.0.2"] {
            assert!(!is_internal(s.parse().unwrap()), "{s}");
        }
    }
}
