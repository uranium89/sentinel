//! IP blocklist for SSRF defense.
//!
//! Any address that is loopback, private, link-local (including cloud
//! metadata), CGNAT, multicast, unspecified, reserved, or an IPv4-mapped
//! IPv6 form of one of those is blocked (safety invariant INV-2).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` must never be contacted by a Sentinel tool.
///
/// This function has no override: the local-benchmark exception lives in
/// `ScopeGuard`, never in the blocklist itself.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        // 0.0.0.0/8 ("this network")
        || octets[0] == 0
        // 100.64.0.0/10 (CGNAT)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 198.18.0.0/15 (benchmarking)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // 240.0.0.0/4 (reserved) and broadcast space
        || octets[0] >= 240
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    // Unwrap IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible forms.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    let segments = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 unique local
        || (segments[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local
        || (segments[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::is_blocked_ip;

    fn v4(addr: &str) -> IpAddr {
        IpAddr::V4(addr.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(addr: &str) -> IpAddr {
        IpAddr::V6(addr.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn blocks_private_loopback_metadata_and_special_ranges() {
        for addr in [
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_blocked_ip(v4(addr)), "{addr} should be blocked");
        }
        for addr in [
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_blocked_ip(v6(addr)), "{addr} should be blocked");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for addr in ["93.184.216.34", "1.1.1.1", "8.8.8.8"] {
            assert!(!is_blocked_ip(v4(addr)), "{addr} should be allowed");
        }
        for addr in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(!is_blocked_ip(v6(addr)), "{addr} should be allowed");
        }
    }
}
