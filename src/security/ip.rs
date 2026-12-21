//! IPv4 / IPv6 解析、私网与保留地址校验、CIDR 规则匹配及客户端真实 IP 解析。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::HeaderMap;

/// 严格解析 IPv4：拒绝前导 0、八进制混淆与非数字字符。
pub fn parse_ipv4_strict(input: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = input.split('.').collect();
    if parts.len() != 4 {
        return None;
    }

    let mut octets = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        octets[index] = part.parse::<u8>().ok()?;
    }
    Some(Ipv4Addr::from(octets))
}

/// 解析 IPv6；去除 zone index 并交由标准库严格解析（含嵌入 IPv4 写法）。
pub fn parse_ipv6_strict(input: &str) -> Option<Ipv6Addr> {
    let without_zone = input.split('%').next().unwrap_or(input);
    without_zone.parse::<Ipv6Addr>().ok()
}

fn parse_ip_literal(input: &str) -> Option<IpAddr> {
    if let Some(ipv4) = parse_ipv4_strict(input) {
        return Some(IpAddr::V4(ipv4));
    }
    parse_ipv6_strict(input).map(IpAddr::V6)
}

fn clean_ip(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let without_open = lower.strip_prefix('[').unwrap_or(&lower);
    let without_brackets = without_open.strip_suffix(']').unwrap_or(without_open);
    without_brackets.trim().to_string()
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [b0, b1, b2, b3] = ip.octets();
    b0 == 0 // 0.0.0.0/8
        || b0 == 10 // 10.0.0.0/8
        || (b0 == 100 && (64..=127).contains(&b1)) // 100.64.0.0/10（含 100.100.100.200 阿里云元数据）
        || (b0 == 100 && b1 == 100 && b2 == 100 && b3 == 200)
        || b0 == 127 // 127.0.0.0/8
        || (b0 == 169 && b1 == 254) // 169.254.0.0/16（链路本地 / 云元数据）
        || (b0 == 172 && (16..=31).contains(&b1)) // 172.16.0.0/12
        || (b0 == 192 && b1 == 0 && b2 == 0) // 192.0.0.0/24
        || (b0 == 192 && b1 == 0 && b2 == 2) // 192.0.2.0/24
        || (b0 == 192 && b1 == 168) // 192.168.0.0/16
        || (b0 == 198 && (b1 == 18 || b1 == 19)) // 198.18.0.0/15
        || (b0 == 198 && b1 == 51 && b2 == 100) // 198.51.100.0/24
        || (b0 == 203 && b1 == 0 && b2 == 113) // 203.0.113.0/24
        || (224..=239).contains(&b0) // 224.0.0.0/4（组播）
        || b0 >= 240 // 240.0.0.0/4（保留）
}

fn embedded_ipv4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();

    // IPv4-mapped IPv6 (::ffff:0:0/96)
    if segments[..5].iter().all(|&segment| segment == 0) && segments[5] == 0xffff {
        return is_private_ipv4(embedded_ipv4(segments[6], segments[7]));
    }

    // IPv4-translated IPv6 (::ffff:0:0:0/96)：::ffff:0:w.x.y.z
    if segments[..4].iter().all(|&segment| segment == 0)
        && segments[4] == 0xffff
        && segments[5] == 0
    {
        return is_private_ipv4(embedded_ipv4(segments[6], segments[7]));
    }

    // 已废弃的 IPv4-compatible IPv6 (::/96)，同时覆盖 ::/128 与 ::1/128。
    if segments[..6].iter().all(|&segment| segment == 0) {
        return is_private_ipv4(embedded_ipv4(segments[6], segments[7]));
    }

    // NAT64 (64:ff9b::/96)
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2..6].iter().all(|&segment| segment == 0)
    {
        return is_private_ipv4(embedded_ipv4(segments[6], segments[7]));
    }

    // 6to4 (2002::/16)
    if segments[0] == 0x2002 {
        return is_private_ipv4(embedded_ipv4(segments[1], segments[2]));
    }

    if segments[0..7].iter().all(|&segment| segment == 0) && segments[7] == 1 {
        return true; // ::1/128
    }
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true; // fc00::/7 (ULA)
    }
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true; // fe80::/10 (链路本地)
    }
    if (segments[0] & 0xff00) == 0xff00 {
        return true; // ff00::/8 (组播)
    }
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true; // 2001:db8::/32
    }
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return true; // 100::/64
    }
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        return true; // 64:ff9b:1::/48（RFC 8215 本地 NAT64 前缀）
    }
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        return true; // 2001::/32（Teredo 隧道，内嵌 IPv4）
    }
    if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0 {
        return true; // 2001:2::/48（基准测试保留前缀）
    }
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true; // fec0::/10（已废弃 site-local）
    }
    if segments[0] == 0x3fff && (segments[1] & 0xf000) == 0 {
        return true; // 3fff::/20（文档保留前缀）
    }

    false
}

/// 完整校验 IPv4 / IPv6 是否属于私有、保留、组播或受限地址段。
///
/// 无法解析的输入一律返回 `true`（fail-closed）。
pub fn is_private_or_reserved_ip(ip: &str) -> bool {
    let cleaned = clean_ip(ip);
    match parse_ip_literal(&cleaned) {
        Some(address) => is_private_or_reserved_ip_addr(address),
        None => true,
    }
}

pub fn is_private_or_reserved_ip_addr(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

/// 若主机名（可带 IPv6 方括号）是 IP 字面量则解析，否则返回 `None`。
pub fn parse_host_ip_literal(hostname: &str) -> Option<IpAddr> {
    let cleaned = clean_ip(hostname);
    parse_ip_literal(&cleaned)
}

fn ipv6_prefix_matches(target: Ipv6Addr, cidr: Ipv6Addr, prefix: u32) -> bool {
    if prefix > 128 {
        return false;
    }
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from_be_bytes(target.octets()) & mask) == (u128::from_be_bytes(cidr.octets()) & mask)
}

/// 将 IPv4-mapped / IPv4-translated IPv6 归一化为 IPv4，便于与 IPv4 IP/CIDR 规则比较。
fn canonicalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            if segments[..4].iter().all(|&segment| segment == 0)
                && segments[4] == 0xffff
                && segments[5] == 0
            {
                return IpAddr::V4(embedded_ipv4(segments[6], segments[7]));
            }
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// 校验目标 IP 是否匹配单条 IP / CIDR / `*` 规则（同时支持 IPv4 与 IPv6）。
pub fn matches_ip_rule(ip: &str, rule: &str) -> bool {
    let target = clean_ip(ip);
    let rule = clean_ip(rule);
    if target.is_empty() || rule.is_empty() {
        return false;
    }
    if rule == "*" {
        return true;
    }
    let target_ip = parse_ip_literal(&target).map(canonicalize_ip);

    if let Some((cidr_raw, prefix_raw)) = rule.split_once('/') {
        if prefix_raw.is_empty()
            || prefix_raw.len() > 3
            || !prefix_raw.bytes().all(|byte| byte.is_ascii_digit())
        {
            return false;
        }
        let Ok(prefix) = prefix_raw.parse::<u32>() else {
            return false;
        };
        let Some(target_ip) = target_ip else {
            return false;
        };
        let Some(cidr_ip) = parse_ip_literal(&clean_ip(cidr_raw)).map(canonicalize_ip) else {
            return false;
        };

        return match (target_ip, cidr_ip) {
            (IpAddr::V4(target_v4), IpAddr::V4(cidr_v4)) => {
                if prefix > 32 {
                    return false;
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                (u32::from(target_v4) & mask) == (u32::from(cidr_v4) & mask)
            }
            (IpAddr::V6(target_v6), IpAddr::V6(cidr_v6)) => {
                ipv6_prefix_matches(target_v6, cidr_v6, prefix)
            }
            _ => false,
        };
    }

    let rule_ip = parse_ip_literal(&rule).map(canonicalize_ip);
    target_ip.is_some() && target_ip == rule_ip
}

/// 校验给定 IP 是否与 IP / CIDR 列表匹配。
pub fn is_trusted_ip(ip: &str, rules: &[String]) -> bool {
    if rules.is_empty() {
        return false;
    }
    rules.iter().any(|rule| matches_ip_rule(ip, rule))
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

/// 规范化客户端 IP：去掉方括号/大小写差异，并把 IPv4-mapped IPv6
/// （如双栈监听得到的 `::ffff:10.0.0.1`）还原为 IPv4，确保命中 IP/CIDR 规则。
fn normalize_client_ip(raw: &str) -> String {
    let cleaned = clean_ip(raw);
    if let Some(address) = parse_ip_literal(&cleaned) {
        return canonicalize_ip(address).to_string();
    }
    raw.trim().to_string()
}

/// 解析客户端真实 IP。
///
/// 仅当直接对端地址属于 `trusted_proxies` 时才信任转发头。
/// `peer` 为 `None` 仅用于兼容旧的直接调用/单元测试路径；生产监听始终传入 TCP 对端地址。
pub fn resolve_client_ip(
    peer: Option<&str>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> String {
    let peer_ip = peer.map(normalize_client_ip).unwrap_or_default();

    if peer_ip.is_empty() {
        if let Some(value) =
            header_text(headers, "cf-connecting-ip").filter(|value| !value.is_empty())
        {
            return normalize_client_ip(&value);
        }
        if let Some(value) = header_text(headers, "x-real-ip").filter(|value| !value.is_empty()) {
            return normalize_client_ip(&value);
        }
        if let Some(first) = header_text(headers, "x-forwarded-for")
            .and_then(|value| value.split(',').next().map(|part| part.trim().to_string()))
            .filter(|value| !value.is_empty())
        {
            return normalize_client_ip(&first);
        }
        return "127.0.0.1".to_string();
    }

    if !trusted_proxies.is_empty() && is_trusted_ip(&peer_ip, trusted_proxies) {
        if let Some(value) =
            header_text(headers, "cf-connecting-ip").filter(|value| !value.is_empty())
        {
            return normalize_client_ip(&value);
        }
        if let Some(value) = header_text(headers, "x-real-ip").filter(|value| !value.is_empty()) {
            return normalize_client_ip(&value);
        }
        if let Some(value) =
            header_text(headers, "x-forwarded-for").filter(|value| !value.is_empty())
        {
            let forwarded: Vec<String> = value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(normalize_client_ip)
                .collect();
            for ip in forwarded.iter().rev() {
                if !is_trusted_ip(ip, trusted_proxies) {
                    return ip.clone();
                }
            }
            return forwarded.first().cloned().unwrap_or(peer_ip);
        }
    }

    peer_ip
}

#[cfg(test)]
mod tests {
    use super::{
        is_private_or_reserved_ip, is_trusted_ip, matches_ip_rule, parse_ipv4_strict,
        parse_ipv6_strict, resolve_client_ip,
    };
    use http::{HeaderMap, HeaderValue};

    #[test]
    fn ipv4_private_and_reserved_matrix() {
        let blocked = [
            "0.0.0.1",
            "10.1.2.3",
            "100.64.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.5",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "0177.0.0.1",
            "not-an-ip",
        ];
        for ip in blocked {
            assert!(is_private_or_reserved_ip(ip), "{ip} should be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "11.0.0.1",
            "93.184.216.34",
            "100.128.0.1",
            "172.32.0.1",
        ];
        for ip in allowed {
            assert!(!is_private_or_reserved_ip(ip), "{ip} should be allowed");
        }
    }

    #[test]
    fn ipv6_and_embedded_matrix() {
        let blocked = [
            "::",
            "::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "64:ff9b:1::1",
            "64:ff9b:1:7f00:1::",
            "fec0::1",
            "fefc::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "3fff::1",
            "3fff:fff::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:192.168.1.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2002:c0a8:101::",
        ];
        for ip in blocked {
            assert!(is_private_or_reserved_ip(ip), "{ip} should be blocked");
        }

        let allowed = [
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "::ffff:0:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::",
        ];
        for ip in allowed {
            assert!(!is_private_or_reserved_ip(ip), "{ip} should be allowed");
        }
    }

    #[test]
    fn strict_parsers_reject_ambiguous_forms() {
        assert!(parse_ipv4_strict("0177.0.0.1").is_none());
        assert!(parse_ipv4_strict("127.0.0.1").is_some());
        assert!(parse_ipv6_strict("fe80::1%eth0").is_some());
        assert!(parse_ipv6_strict("::ffff:192.168.1.1").is_some());
    }

    #[test]
    fn trusted_ip_exact_and_cidr_matching() {
        let rules = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(is_trusted_ip("10.0.0.1", &rules(&["10.0.0.1"])));
        assert!(!is_trusted_ip("10.0.0.2", &rules(&["10.0.0.1"])));
        assert!(is_trusted_ip("10.9.9.9", &rules(&["10.0.0.0/8"])));
        assert!(!is_trusted_ip("11.0.0.1", &rules(&["10.0.0.0/8"])));
        assert!(is_trusted_ip("172.31.0.1", &rules(&["172.16.0.0/12"])));
        assert!(!is_trusted_ip("172.32.0.1", &rules(&["172.16.0.0/12"])));
        assert!(is_trusted_ip("198.51.100.7", &rules(&["*"])));
        assert!(is_trusted_ip("[::1]", &rules(&["::1"])));
        assert!(!is_trusted_ip("10.0.0.1", &rules(&[])));

        assert!(is_trusted_ip(
            "2400:cb00:2048:1::c629:d7a2",
            &rules(&["2400:cb00::/32"])
        ));
        assert!(!is_trusted_ip("2400:cb01::1", &rules(&["2400:cb00::/32"])));
        assert!(is_trusted_ip("0:0:0:0:0:0:0:1", &rules(&["::1"])));
        assert!(is_trusted_ip(
            "[2001:db8::abcd]",
            &rules(&["2001:db8::/32"])
        ));
        assert!(is_trusted_ip("::ffff:10.0.0.1", &rules(&["10.0.0.0/8"])));
        assert!(is_trusted_ip("::ffff:0:10.0.0.1", &rules(&["10.0.0.0/8"])));
        assert!(matches_ip_rule("::ffff:203.0.113.9", "203.0.113.0/24"));
    }

    #[test]
    fn cidr_and_exact_rules_reject_bad_prefixes_and_families() {
        assert!(!matches_ip_rule("1.2.3.4", "1.2.3.0/33"));
        assert!(!matches_ip_rule("::1", "::/129"));
        assert!(!matches_ip_rule("1.2.3.4", "1.2.3.0/"));
        assert!(!matches_ip_rule("1.2.3.4", "1.2.3.0/abc"));
        assert!(!matches_ip_rule("1.2.3.4", "::/0"));
        assert!(matches_ip_rule("1.2.3.4", "0.0.0.0/0"));
        assert!(matches_ip_rule("::1", "::/0"));
    }

    #[test]
    fn ipv4_mapped_peers_and_forwarded_headers_are_canonicalized() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:203.0.113.7"),
        );
        assert_eq!(
            resolve_client_ip(Some("::ffff:10.0.0.1"), &headers, &trusted),
            "203.0.113.7"
        );
        assert_eq!(
            resolve_client_ip(Some("[::FFFF:10.0.0.1]"), &headers, &trusted),
            "203.0.113.7"
        );
        assert_eq!(
            resolve_client_ip(Some("::ffff:0:10.0.0.1"), &headers, &trusted),
            "203.0.113.7"
        );

        let mut cf_headers = HeaderMap::new();
        cf_headers.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("::ffff:198.51.100.9"),
        );
        assert_eq!(
            resolve_client_ip(Some("10.0.0.1"), &cf_headers, &trusted),
            "198.51.100.9"
        );
    }

    #[test]
    fn multiple_forwarded_header_lines_are_combined_in_order() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("10.0.0.9"));
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(
            resolve_client_ip(Some("10.0.0.1"), &headers, &trusted),
            "198.51.100.7"
        );
    }

    #[test]
    fn non_utf8_trusted_proxy_headers_do_not_fall_back_to_peer_ip() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(
            "cf-connecting-ip",
            HeaderValue::from_bytes(b"\xff-token").expect("obs-text header value"),
        );
        let client = resolve_client_ip(Some("10.0.0.1"), &headers, &trusted);
        assert_ne!(client, "10.0.0.1");
        assert!(client.contains('\u{FFFD}'), "{client}");
    }

    #[test]
    fn resolve_client_ip_only_trusts_configured_peers() {
        let trusted = vec!["10.0.0.1".to_string(), "172.16.0.0/12".to_string()];
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.199, 10.0.0.1"),
        );
        spoofed.insert("x-real-ip", HeaderValue::from_static("203.0.113.200"));
        spoofed.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("203.0.113.201"),
        );

        assert_eq!(
            resolve_client_ip(Some("198.51.100.5"), &spoofed, &trusted),
            "198.51.100.5"
        );
        assert_eq!(
            resolve_client_ip(Some("10.0.0.1"), &spoofed, &trusted),
            "203.0.113.201"
        );

        let mut xff_only = HeaderMap::new();
        xff_only.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.199, 172.16.0.9"),
        );
        assert_eq!(
            resolve_client_ip(Some("10.0.0.1"), &xff_only, &trusted),
            "203.0.113.199"
        );
        assert_eq!(
            resolve_client_ip(None, &xff_only, &trusted),
            "203.0.113.199"
        );
    }
}
