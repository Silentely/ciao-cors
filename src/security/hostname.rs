//! 目标 URL 规范化、主机名校验及请求头豁免域名匹配。

use url::Url;

use super::ip::{parse_ipv4_strict, parse_ipv6_strict};

fn find_scheme_separator(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    for (index, &byte) in bytes.iter().enumerate().skip(1) {
        if byte == b':' {
            return Some(index);
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return None;
        }
    }
    None
}

/// 与 TypeScript 版本等价的 URL 补全规则。
pub fn fix_url(url: &str) -> String {
    if let Some(separator) = find_scheme_separator(url) {
        let after = &url[separator + 1..];
        if after.starts_with("//") {
            return url.to_string();
        }
        if let Some(stripped) = after.strip_prefix('/') {
            let mut fixed = String::with_capacity(url.len() + 1);
            fixed.push_str(&url[..=separator]);
            fixed.push_str("//");
            fixed.push_str(stripped);
            return fixed;
        }
    }
    format!("https://{url}")
}

/// 规范化用于比较的主机名：统一小写、移除末尾根点；
/// IPv6 保持方括号形式；国际化域名转为 punycode。
///
/// 返回 `None` 表示无法安全规范化，调用方必须按“不匹配”处理。
pub fn normalize_hostname(raw_host: &str) -> Option<String> {
    let host = raw_host.trim().to_lowercase();
    if host.is_empty() {
        return None;
    }
    if host
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '/' | '\\' | '@' | '*' | '?' | '#' | '%'))
    {
        return None;
    }
    if host.starts_with('.') || host.contains("..") {
        return None;
    }

    if host.contains(':') {
        if !(host.starts_with('[') && host.ends_with(']')) {
            return None;
        }
        let inner = &host[1..host.len() - 1];
        parse_ipv6_strict(inner)?;
        let parsed = Url::parse(&format!("http://{host}/")).ok()?;
        return parsed.host_str().map(|value| value.to_ascii_lowercase());
    }
    if host.starts_with('[') || host.ends_with(']') {
        return None;
    }

    let parsed = Url::parse(&format!("http://{host}/")).ok()?;
    let hostname = parsed.host_str()?.to_ascii_lowercase();
    let trimmed = hostname.trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn has_scheme_prefix(value: &str) -> bool {
    find_scheme_separator(value).is_some_and(|separator| value[separator + 1..].starts_with("//"))
}

fn is_valid_hostname_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    // 单字符标签没有内部字符需要检查（如 a.com / t.co 为合法 DNS 标签）。
    if bytes.len() <= 2 {
        return true;
    }
    bytes[1..bytes.len() - 1]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// 将配置项规范化为精确匹配用的主机名。
/// 拒绝协议前缀、路径、端口、通配符、空标签等无效或容易产生歧义的规则。
pub fn normalize_exempt_domain_entry(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() {
        return None;
    }
    if has_scheme_prefix(value) {
        return None;
    }
    if value.chars().any(|ch| {
        ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#' | '\'' | '"' | '@' | '*' | ',')
    }) {
        return None;
    }

    let hostname = normalize_hostname(value)?;

    // ASCII 输入必须保持原样（仅大小写与尾部根点允许变化），拒绝 0x7f.1 等歧义别名。
    if value.is_ascii() {
        let expected = value.to_ascii_lowercase();
        if hostname != expected.trim_end_matches('.') {
            return None;
        }
    }

    if hostname.starts_with('[') {
        return Some(hostname);
    }

    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() > 127 {
        return None;
    }
    if labels.iter().any(|label| !is_valid_hostname_label(label)) {
        return None;
    }
    if labels
        .iter()
        .all(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
        && parse_ipv4_strict(&hostname).is_none()
    {
        return None;
    }

    Some(hostname)
}

/// 解析 `REQUIRE_HEADERS_EXEMPT_DOMAINS`：规范化、去重并丢弃非法条目。
pub fn parse_exempt_domains(entries: &[String]) -> Vec<String> {
    parse_exempt_domains_with_warnings(entries).0
}

/// 与 [`parse_exempt_domains`] 相同，同时返回非法条目的告警文本。
pub fn parse_exempt_domains_with_warnings(entries: &[String]) -> (Vec<String>, Vec<String>) {
    let mut normalized = Vec::new();
    let mut warnings = Vec::new();

    for entry in entries {
        match normalize_exempt_domain_entry(entry) {
            Some(hostname) => {
                if !normalized.contains(&hostname) {
                    normalized.push(hostname);
                }
            }
            None => warnings.push(format!(
                "⚠️  Ignoring invalid REQUIRE_HEADERS_EXEMPT_DOMAINS entry: {entry:?}"
            )),
        }
    }

    (normalized, warnings)
}

/// 判断目标主机名是否在请求头豁免名单中（精确匹配，不隐式包含子域名）。
pub fn is_header_exempt_domain(hostname: &str, exempt_domains: &[String]) -> bool {
    if exempt_domains.is_empty() {
        return false;
    }
    let Some(normalized) = normalize_hostname(hostname) else {
        return false;
    };
    exempt_domains.contains(&normalized)
}

/// 从代理目标路径中解析规范化后的主机名；无法解析时返回 `None`。
pub fn resolve_target_hostname(target_path: &str) -> Option<String> {
    let parsed = Url::parse(&fix_url(target_path)).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed
            .password()
            .is_some_and(|password| !password.is_empty())
    {
        return None;
    }
    normalize_hostname(parsed.host_str()?)
}

#[cfg(test)]
mod tests {
    use super::{
        fix_url, is_header_exempt_domain, normalize_exempt_domain_entry, normalize_hostname,
        parse_exempt_domains, parse_exempt_domains_with_warnings, resolve_target_hostname,
    };

    #[test]
    fn fix_url_matches_scheme_completion_rules() {
        assert_eq!(fix_url("httpbin.org/get"), "https://httpbin.org/get");
        assert_eq!(
            fix_url("https://httpbin.org/get"),
            "https://httpbin.org/get"
        );
        assert_eq!(fix_url("http:/httpbin.org/get"), "http://httpbin.org/get");
        assert_eq!(fix_url("HTTP://httpbin.org/get"), "HTTP://httpbin.org/get");
        assert_eq!(fix_url("ws://example.com"), "ws://example.com");
    }

    #[test]
    fn normalize_hostname_canonical_forms_and_rejections() {
        assert_eq!(
            normalize_hostname("API.Example.COM").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_hostname("api.example.com.").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(normalize_hostname("api.example.com:8443"), None);
        assert_eq!(normalize_hostname("https://api.example.com/path"), None);
        assert_eq!(
            normalize_hostname("münchen.example").as_deref(),
            Some("xn--mnchen-3ya.example")
        );
        assert_eq!(normalize_hostname("[::1]").as_deref(), Some("[::1]"));
        assert_eq!(normalize_hostname("api.example.com.."), None);
        assert_eq!(normalize_hostname(""), None);
    }

    #[test]
    fn exempt_domain_entries_are_strict() {
        assert_eq!(
            normalize_exempt_domain_entry("api.example.com").as_deref(),
            Some("api.example.com")
        );
        // 单字符标签是合法 DNS 标签，必须正常接受而不能 panic。
        assert_eq!(
            normalize_exempt_domain_entry("a.com").as_deref(),
            Some("a.com")
        );
        assert_eq!(
            normalize_exempt_domain_entry("x.io").as_deref(),
            Some("x.io")
        );
        assert_eq!(normalize_exempt_domain_entry("-a.com"), None);
        assert_eq!(normalize_exempt_domain_entry("a-.com"), None);
        assert_eq!(
            normalize_exempt_domain_entry(" API.Example.COM. ").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(normalize_exempt_domain_entry("*.example.com"), None);
        assert_eq!(
            normalize_exempt_domain_entry("https://api.example.com"),
            None
        );
        assert_eq!(normalize_exempt_domain_entry("api.example.com/path"), None);
        assert_eq!(normalize_exempt_domain_entry("api.example.com:8443"), None);
        assert_eq!(normalize_exempt_domain_entry("exa_mple.com"), None);
        assert_eq!(normalize_exempt_domain_entry("a..b"), None);
        assert_eq!(normalize_exempt_domain_entry("0x7f.1"), None);
        assert_eq!(normalize_exempt_domain_entry(""), None);
        assert_eq!(
            normalize_exempt_domain_entry("münchen.example").as_deref(),
            Some("xn--mnchen-3ya.example")
        );
        assert_eq!(
            normalize_exempt_domain_entry("[::1]").as_deref(),
            Some("[::1]")
        );
    }

    #[test]
    fn parse_exempt_domains_dedupes_and_warns_on_invalid_entries() {
        let entries = vec![
            "API.Example.COM.".to_string(),
            "api.example.com".to_string(),
            "*.bad.example".to_string(),
            "https://bad.example/path".to_string(),
            "münchen.example".to_string(),
        ];
        let (parsed, warnings) = parse_exempt_domains_with_warnings(&entries);
        assert_eq!(parsed, vec!["api.example.com", "xn--mnchen-3ya.example"]);
        assert_eq!(warnings.len(), 2);
        assert_eq!(parse_exempt_domains(&entries), parsed);
    }

    #[test]
    fn header_exemption_matches_exact_hostname_only() {
        let exempt = vec![
            "api.example.com".to_string(),
            "xn--mnchen-3ya.example".to_string(),
        ];
        assert!(is_header_exempt_domain("api.example.com", &exempt));
        assert!(is_header_exempt_domain("API.Example.COM.", &exempt));
        assert!(!is_header_exempt_domain("api.example.com:443", &exempt));
        assert!(!is_header_exempt_domain("sub.api.example.com", &exempt));
        assert!(!is_header_exempt_domain(
            "api.example.com.evil.test",
            &exempt
        ));
        assert!(is_header_exempt_domain("münchen.example", &exempt));
        assert!(!is_header_exempt_domain("api.example.com", &[]));
    }

    #[test]
    fn target_hostname_resolution_matches_all_modes() {
        assert_eq!(
            resolve_target_hostname("https://API.Example.COM./path").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("api.example.com/path").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("http://api.example.com:8443/path").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("münchen.example/x").as_deref(),
            Some("xn--mnchen-3ya.example")
        );
        assert_eq!(resolve_target_hostname("ftp://api.example.com/x"), None);
        assert_eq!(
            resolve_target_hostname("https://user:pass@api.example.com/x"),
            None
        );
        assert_eq!(
            resolve_target_hostname("http://@api.example.com/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("http://:@api.example.com/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("http://user:@api.example.com/x"),
            None
        );
        assert_eq!(resolve_target_hostname("not a url"), None);
        assert_eq!(
            resolve_target_hostname("https://api.example.com\\@evil.com/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            resolve_target_hostname("https://evil.example.org#@api.example.com"),
            Some("evil.example.org".to_string())
        );
    }
}
