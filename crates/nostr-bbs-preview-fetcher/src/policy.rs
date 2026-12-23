//! Which URLs and addresses the fetcher may reach.
//!
//! A request URL must be `http` or `https` on its default port, carry no
//! credentials, and name a host whose every resolved address is public. One
//! private address refuses the whole host: a name that resolves to both a
//! public and an internal address is a rebinding attempt, not a choice.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

/// Longest URL accepted.
pub const MAX_URL_LEN: usize = 2048;

/// Why a URL was refused, for the log (never sent back verbatim).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Unparseable,
    TooLong,
    Scheme,
    Credentials,
    Port,
    NoHost,
    PrivateAddress,
}

/// Check a URL's shape. Addresses are checked separately, after resolution.
pub fn check_url(raw: &str) -> Result<Url, Refusal> {
    if raw.len() > MAX_URL_LEN {
        return Err(Refusal::TooLong);
    }
    let url = Url::parse(raw).map_err(|_| Refusal::Unparseable)?;
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        _ => return Err(Refusal::Scheme),
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refusal::Credentials);
    }
    if url.port_or_known_default() != Some(default_port) {
        return Err(Refusal::Port);
    }
    match url.host() {
        None => Err(Refusal::NoHost),
        Some(url::Host::Ipv4(ip)) if !is_public(IpAddr::V4(ip)) => Err(Refusal::PrivateAddress),
        Some(url::Host::Ipv6(ip)) if !is_public(IpAddr::V6(ip)) => Err(Refusal::PrivateAddress),
        Some(_) => Ok(url),
    }
}

/// Whether an address is on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                   // "this network"
        || a == 10                             // RFC 1918
        || a == 127                            // loopback
        || (a == 100 && (64..128).contains(&b)) // CGNAT 100.64/10
        || (a == 169 && b == 254)              // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b)) // RFC 1918
        || (a == 192 && b == 0 && c == 0)      // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)      // TEST-NET-1
        || (a == 192 && b == 88 && c == 99)    // 6to4 relay anycast
        || (a == 192 && b == 168)              // RFC 1918
        || (a == 198 && (b == 18 || b == 19))  // benchmarking
        || (a == 198 && b == 51 && c == 100)   // TEST-NET-2
        || (a == 203 && b == 0 && c == 113)    // TEST-NET-3
        || a >= 224) // multicast, reserved, broadcast
}

/// IPv6 is allowed only inside global unicast `2000::/3`, minus the IANA
/// special-use blocks there. Everything outside `2000::/3` is refused,
/// including every translation and transition form (IPv4-mapped
/// `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`) wholesale,
/// rather than judged by the IPv4 address they embed.
fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let global_unicast = (s[0] & 0xe000) == 0x2000; // 2000::/3
    global_unicast
        && !((s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23 IETF protocol assignments (Teredo, ORCHID, benchmarking, ...)
            || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
            || s[0] == 0x2002 // 2002::/16 6to4
            || (s[0] & 0xfff0) == 0x3ff0) // 3fff::/20 documentation (RFC 9637)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn internal_addresses_are_not_public() {
        for s in [
            "10.10.10.1",
            "10.0.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.2.132",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.8",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:10.10.10.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a0a:a01",
            "2002:0a0a:0a01::1",
            "2001:db8::1",
            "2001:0:4136:e378::1",
            "ff02::1",
            "::127.0.0.1",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "64:ff9b:1::1",
            "2002:0101:0101::1",
            "2001:10::1",
            "2001:2::1",
            "3fff::1",
            "100::1",
            "5f00::1",
            "4000::1",
        ] {
            assert!(!is_public(ip(s)), "{s} must not be reachable");
        }
    }

    #[test]
    fn ordinary_addresses_are_public() {
        for s in [
            "93.184.215.14",
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1111",
            "2a00:1450:4009:81f::200e",
            "2001:4860:4860::8888",
            "2001:200::1",
        ] {
            assert!(is_public(ip(s)), "{s} is public");
        }
    }

    #[test]
    fn url_shapes() {
        assert!(check_url("https://example.com/a?b=c").is_ok());
        assert!(check_url("http://example.com:80/").is_ok());
        assert_eq!(check_url("http://10.10.10.1:7469/"), Err(Refusal::Port));
        assert_eq!(
            check_url("http://10.10.10.1/"),
            Err(Refusal::PrivateAddress)
        );
        assert_eq!(check_url("https://[::1]/"), Err(Refusal::PrivateAddress));
        assert_eq!(
            check_url("https://127.1/"),
            Err(Refusal::PrivateAddress),
            "short IPv4 forms normalise"
        );
        assert_eq!(
            check_url("https://0x7f000001/"),
            Err(Refusal::PrivateAddress),
            "hex IPv4 normalises"
        );
        assert_eq!(check_url("ftp://example.com/"), Err(Refusal::Scheme));
        assert_eq!(check_url("file:///etc/passwd"), Err(Refusal::Scheme));
        assert_eq!(
            check_url("https://u:p@example.com/"),
            Err(Refusal::Credentials)
        );
        assert_eq!(check_url("https://example.com:8443/"), Err(Refusal::Port));
        assert_eq!(check_url("not a url"), Err(Refusal::Unparseable));
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(check_url(&long), Err(Refusal::TooLong));
    }
}
