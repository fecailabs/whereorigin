use regex::Regex;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;

const NAT64_PREFIX: Ipv6Addr = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0);

static IPV4: OnceLock<Regex> = OnceLock::new();
static CIDR: OnceLock<Regex> = OnceLock::new();

fn ipv4() -> &'static Regex {
    IPV4.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
            .unwrap()
    })
}

fn cidr() -> &'static Regex {
    CIDR.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:3[0-2]|[12]?[0-9])\b")
            .unwrap()
    })
}

pub fn extract_ips(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for m in ipv4().find_iter(text) {
        let s = m.as_str().to_string();
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen
}

pub fn extract_host_ips(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for m in ipv4().find_iter(text) {
        if text[m.end()..].starts_with('/') {
            continue;
        }
        let s = m.as_str().to_string();
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen
}

pub fn extract_cidrs(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for m in cidr().find_iter(text) {
        let s = m.as_str().to_string();
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen
}

pub fn is_valid_ip(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
}

pub fn is_public_str(value: &str) -> bool {
    value.parse::<IpAddr>().map(is_public).unwrap_or(false)
}

pub fn is_meaningful_leak(value: &str) -> bool {
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast())
        }
        Ok(IpAddr::V6(v6)) => {
            let segments = v6.segments();
            let is_link_local = segments[0] & 0xffc0 == 0xfe80;
            let is_nat64 = v6.octets()[..12] == NAT64_PREFIX.octets()[..12];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || v6.to_ipv4_mapped().is_some()
                || is_nat64)
        }
        Err(_) => false,
    }
}

pub fn is_public(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            let is_link_local = segments[0] & 0xffc0 == 0xfe80;
            let is_unique_local = segments[0] & 0xfe00 == 0xfc00;
            let is_nat64 = v6.octets()[..12] == NAT64_PREFIX.octets()[..12];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_unique_local
                || v6.to_ipv4_mapped().is_some()
                || is_nat64)
        }
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn in_scope(name: &str, domain: &str) -> bool {
    let n = normalize_host(name);
    n == domain || n.ends_with(&format!(".{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn extracts_ipv4() {
        let ips = extract_ips("origin is 203.0.113.9 and 10.0.0.1 maybe");
        assert!(ips.contains(&"203.0.113.9".to_string()));
    }

    #[test]
    fn host_ips_skip_cidr_bases() {
        let spf = "v=spf1 ip4:85.153.138.0/24 ip4:213.74.26.192/27 ip4:8.8.8.8 -all";
        let hosts = extract_host_ips(spf);
        assert_eq!(hosts, vec!["8.8.8.8".to_string()]);
        assert!(!hosts.contains(&"85.153.138.0".to_string()));
        assert!(!hosts.contains(&"213.74.26.192".to_string()));
    }

    #[test]
    fn scope_matching() {
        assert!(in_scope("api.example.com", "example.com"));
        assert!(in_scope("example.com", "example.com"));
        assert!(!in_scope("notexample.com", "example.com"));
        assert!(!in_scope("example.com.evil.com", "example.com"));
    }

    #[test]
    fn rejects_nat64_and_private() {
        let nat64: IpAddr = "64:ff9b::1.2.3.4".parse().unwrap();
        assert!(!is_public(nat64));
        assert!(!is_public_str("127.0.0.1"));
        assert!(!is_public_str("10.1.2.3"));
        assert!(is_public_str("8.8.8.8"));
    }

    #[test]
    fn meaningful_leak_keeps_private_drops_loopback() {
        assert!(is_meaningful_leak("10.0.0.5"));
        assert!(!is_meaningful_leak("127.0.0.1"));
        assert!(is_meaningful_leak("45.33.32.1"));
        assert!(!is_meaningful_leak("64:ff9b::1.2.3.4"));
        assert!(!is_meaningful_leak("::ffff:8.8.8.8"));
        assert!(is_meaningful_leak("fd00::1"));
    }
}
