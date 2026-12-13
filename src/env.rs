use crate::model::{EnvContext, IpClass, IpInfo};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

fn classify_ipv4(v4: Ipv4Addr) -> IpClass {
    let o = v4.octets();
    if v4.is_loopback() {
        return IpClass::Loopback;
    }
    // RFC 2544 benchmarking range 198.18.0.0/15 — widely used as Fake-IP pool by Clash/Mihomo/Surge/Sing-box
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return IpClass::FakeIp;
    }
    // RFC 6598 CGNAT / Tailscale 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return IpClass::Cgnat;
    }
    if v4.is_private() || v4.is_link_local() {
        return IpClass::Private;
    }
    IpClass::Public
}

fn classify_ipv6(v6: Ipv6Addr) -> IpClass {
    if v6.is_loopback() {
        return IpClass::Loopback;
    }
    let seg0 = v6.segments()[0];
    // Unique local fc00::/7 or link-local fe80::/10
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return IpClass::Private;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_ipv4(v4);
    }
    IpClass::Public
}

pub fn make_ip_info(ip: IpAddr) -> IpInfo {
    IpInfo {
        ip: ip.to_string(),
        family: if ip.is_ipv4() {
            "IPv4".to_string()
        } else {
            "IPv6".to_string()
        },
        class: classify_ip(ip),
    }
}

fn redact_proxy_url(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        return parsed.to_string();
    }
    raw.to_string()
}

pub fn collect_env_context() -> EnvContext {
    let mut proxies = BTreeMap::new();
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                proxies.insert(key.to_string(), redact_proxy_url(trimmed));
            }
        }
    }

    let mut system_nameservers = Vec::new();
    if let Ok(content) = fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(ns) = rest.split_whitespace().next() {
                    if !system_nameservers.contains(&ns.to_string()) {
                        system_nameservers.push(ns.to_string());
                    }
                }
            }
        }
    }

    EnvContext {
        proxies,
        system_nameservers,
    }
}
