//! URL 静态安全校验（不触发任何 DNS / 网络 I/O）。

use url::Url;

use crate::config::{CompiledConfig, Config};
use crate::security::hostname::{fix_url, normalize_hostname};
use crate::security::ip::is_trusted_ip;
use crate::util::decode_uri_component_lenient;

pub const RESTRICTED_DOMAINS: &[&str] = &[
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "169.254.42.42",
    "metadata",
    "instance-data",
    "consul",
    "vault.service.consul",
];

pub const RESTRICTED_PORTS: &[u16] = &[
    22, 23, 25, 53, 135, 139, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5984, 6379, 9200, 11211,
    27017,
];

#[derive(Debug, Clone)]
pub struct ParsedTarget {
    pub target_url: Url,
    pub hostname: String,
}

fn domain_matches(domain: &str, rule: &str) -> bool {
    domain == rule
        || domain
            .strip_suffix(rule)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// 纯内存 URL 语法与静态策略检查。
pub fn validate_target_syntax(raw_url: &str) -> Result<ParsedTarget, String> {
    let target_url = Url::parse(&fix_url(raw_url)).map_err(|_| "Invalid URL".to_string())?;

    if target_url.scheme() != "http" && target_url.scheme() != "https" {
        return Err("Unsupported URL protocol".to_string());
    }

    if !target_url.username().is_empty()
        || target_url
            .password()
            .is_some_and(|password| !password.is_empty())
    {
        return Err("URLs with userinfo credentials are not allowed".to_string());
    }

    if raw_url.contains(|ch: char| {
        let code = ch as u32;
        code <= 0x1F || (0x7F..=0x9F).contains(&code)
    }) {
        return Err("URL contains control characters".to_string());
    }

    let hostname = target_url
        .host_str()
        .and_then(normalize_hostname)
        .ok_or_else(|| "Invalid target hostname".to_string())?;

    if RESTRICTED_DOMAINS
        .iter()
        .any(|domain| domain_matches(&hostname, domain))
    {
        return Err("Access to restricted domains is not allowed".to_string());
    }

    if let Some(port) = target_url.port()
        && RESTRICTED_PORTS.contains(&port)
    {
        return Err("Access to restricted ports is not allowed".to_string());
    }

    Ok(ParsedTarget {
        target_url,
        hostname,
    })
}

const MAX_KEYWORD_DECODE_ROUNDS: usize = 8;

/// 检查 URL 是否命中关键字黑名单。
///
/// 同时检查原始小写形式与多轮 `decodeURIComponent` 后的形式，并在每轮解码后重新小写，
/// 防止 `%2547ooglevideo.com` / `.M3U8` 之类的多重编码与大小写组合绕过。
pub fn find_blocked_keyword(
    url: &str,
    config: &Config,
    compiled: &CompiledConfig,
) -> Option<String> {
    if !config.enable_keyword_block || config.blocked_keywords.is_empty() {
        return None;
    }

    let mut candidates = Vec::with_capacity(8);
    let mut current = url.to_lowercase();
    candidates.push(current.clone());
    for _ in 0..MAX_KEYWORD_DECODE_ROUNDS {
        let decoded = decode_uri_component_lenient(&current).to_lowercase();
        if decoded == current {
            break;
        }
        if !candidates.contains(&decoded) {
            candidates.push(decoded.clone());
        }
        current = decoded;
    }

    // 补充 URL/IDNA 规范化候选：全角字母、表意句点等会被 URL 解析器映射为 ASCII 主机名，
    // 仅检查原始字符串会让 `googlevideo。com` 绕过 ASCII 关键字规则。
    if let Ok(parsed) = Url::parse(&fix_url(url)) {
        if let Some(host) = parsed.host_str() {
            let host = host.to_lowercase();
            if !candidates.contains(&host) {
                candidates.push(host);
            }
        }
        let mut current = parsed.to_string().to_lowercase();
        if !candidates.contains(&current) {
            candidates.push(current.clone());
        }
        for _ in 0..MAX_KEYWORD_DECODE_ROUNDS {
            let decoded = decode_uri_component_lenient(&current).to_lowercase();
            if decoded == current {
                break;
            }
            if !candidates.contains(&decoded) {
                candidates.push(decoded.clone());
            }
            current = decoded;
        }
    }

    let fallback_keywords: Vec<String>;
    let lower_keywords = if compiled.blocked_keywords_lower.len() == config.blocked_keywords.len() {
        &compiled.blocked_keywords_lower
    } else {
        fallback_keywords = config
            .blocked_keywords
            .iter()
            .map(|keyword| keyword.to_lowercase())
            .collect();
        &fallback_keywords
    };

    for (index, keyword) in lower_keywords.iter().enumerate() {
        if candidates
            .iter()
            .any(|candidate| candidate.contains(keyword))
        {
            return Some(
                config
                    .blocked_keywords
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| keyword.clone()),
            );
        }
    }
    None
}

/// 域名黑名单校验（包含子域名）。
pub fn is_domain_blocked(domain: &str, config: &Config) -> bool {
    config
        .blocked_domains
        .iter()
        .any(|blocked| domain_matches(domain, blocked))
}

/// 域名白名单校验（包含子域名）；未配置白名单时全部放行。
pub fn is_domain_allowed(domain: &str, config: &Config) -> bool {
    if config.allowed_domains.is_empty() {
        return true;
    }
    config
        .allowed_domains
        .iter()
        .any(|allowed| domain_matches(domain, allowed))
}

/// Stage 1（纯内存、无 I/O）请求安全预检：
/// 在获取并发槽与发起 DNS 解析之前拦截 IP 黑名单、关键字、非法 URL、
/// 域名黑白名单和 Origin 白名单。
pub fn validate_request_preflight(
    raw_url: &str,
    ip: &str,
    config: &Config,
    compiled: &CompiledConfig,
    origin: Option<&str>,
) -> Result<ParsedTarget, String> {
    if !config.blocked_ips.is_empty() && is_trusted_ip(ip, &config.blocked_ips) {
        return Err("IP blocked".to_string());
    }

    if let Some(keyword) = find_blocked_keyword(raw_url, config, compiled) {
        return Err(format!("URL contains blocked keyword: {keyword}"));
    }

    let parsed = validate_target_syntax(raw_url)?;

    if is_domain_blocked(&parsed.hostname, config) {
        return Err("Domain blocked".to_string());
    }

    if !is_domain_allowed(&parsed.hostname, config) {
        return Err("Domain not allowed".to_string());
    }

    if !config.allowed_origins.is_empty()
        && let Some(origin) = origin.filter(|value| !value.is_empty())
        && !compiled.has_wildcard_origin
        && !compiled.allowed_origins_set.contains(origin)
    {
        return Err("Origin not allowed".to_string());
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::{
        find_blocked_keyword, is_domain_allowed, is_domain_blocked, validate_request_preflight,
        validate_target_syntax,
    };
    use crate::config::{CompiledConfig, load_config_from};
    use std::collections::HashMap;

    fn test_config(entries: &[(&str, &str)]) -> (crate::config::Config, CompiledConfig) {
        let values: HashMap<String, String> = entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        let config = load_config_from(|name| values.get(name).cloned())
            .expect("valid config")
            .config;
        let compiled = CompiledConfig::compile(&config);
        (config, compiled)
    }

    #[test]
    fn syntax_accepts_http_and_https_and_normalizes_hostname() {
        let parsed = validate_target_syntax("httpbin.org/get?a=1").unwrap();
        assert_eq!(parsed.hostname, "httpbin.org");
        assert_eq!(parsed.target_url.scheme(), "https");
        assert_eq!(parsed.target_url.path(), "/get");
        assert_eq!(parsed.target_url.query(), Some("a=1"));

        let parsed = validate_target_syntax("https://API.Example.COM./x").unwrap();
        assert_eq!(parsed.hostname, "api.example.com");

        // 私网 IP 的阻断在 Stage 2 DNS 校验完成；语法阶段本身允许解析。
        let loopback = validate_target_syntax("http://127.0.0.1/secret").unwrap();
        assert_eq!(loopback.hostname, "127.0.0.1");

        // 空的 userinfo 按 WHATWG/JS 语义视为不存在，与旧实现一致。
        assert_eq!(
            validate_target_syntax("http://@example.com/")
                .unwrap()
                .hostname,
            "example.com"
        );
        assert_eq!(
            validate_target_syntax("http://:@example.com/")
                .unwrap()
                .hostname,
            "example.com"
        );
        assert_eq!(
            validate_target_syntax("http://user:@example.com/").unwrap_err(),
            "URLs with userinfo credentials are not allowed"
        );
    }

    #[test]
    fn syntax_blocks_protocols_userinfo_restricted_domains_and_ports() {
        let cases = [
            ("ftp://example.com/file", "Unsupported URL protocol"),
            ("file:///etc/passwd", "Unsupported URL protocol"),
            (
                "http://user:pass@8.8.8.8/",
                "URLs with userinfo credentials are not allowed",
            ),
            (
                "http://localhost/",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://sub.localhost/",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://metadata.google.internal/",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://metadata.goog/",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://169.254.169.254/latest/meta-data/",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://vault.service.consul/v1/secret",
                "Access to restricted domains is not allowed",
            ),
            (
                "http://8.8.8.8:22/",
                "Access to restricted ports is not allowed",
            ),
            (
                "http://8.8.8.8:3306/",
                "Access to restricted ports is not allowed",
            ),
            (
                "http://8.8.8.8:6379/",
                "Access to restricted ports is not allowed",
            ),
            (
                "http://8.8.8.8:27017/",
                "Access to restricted ports is not allowed",
            ),
        ];

        for (url, reason) in cases {
            assert_eq!(validate_target_syntax(url).unwrap_err(), reason, "{url}");
        }

        assert_eq!(
            validate_target_syntax("not a url").unwrap_err(),
            "Invalid URL"
        );
        assert!(
            validate_target_syntax("http://example.com/\u{0001}").is_err(),
            "control characters must be rejected"
        );
    }

    #[test]
    fn syntax_allows_non_restricted_ports() {
        let parsed = validate_target_syntax("https://example.com:8443/api").unwrap();
        assert_eq!(parsed.target_url.port(), Some(8443));
        let parsed = validate_target_syntax("https://example.com:8080/api").unwrap();
        assert_eq!(parsed.target_url.port(), Some(8080));
    }

    #[test]
    fn blocked_keywords_check_decoded_and_case_insensitive() {
        let (config, compiled) = test_config(&[("BLOCKED_KEYWORDS", ".M3U8,GoogLeVideo.com")]);
        assert_eq!(
            find_blocked_keyword(
                "https://cdn.example.com/live/index.M3U8?x=1",
                &config,
                &compiled
            ),
            Some(".M3U8".to_string())
        );
        assert_eq!(
            find_blocked_keyword(
                "https://cdn.example.com/live/index%2Em3u8",
                &config,
                &compiled
            ),
            Some(".M3U8".to_string())
        );
        assert_eq!(
            find_blocked_keyword(
                "https://rr1.googlevideo.com/videoplayback",
                &config,
                &compiled
            ),
            Some("GoogLeVideo.com".to_string())
        );
        assert_eq!(
            find_blocked_keyword("https://example.com/ok", &config, &compiled),
            None
        );
        assert_eq!(
            find_blocked_keyword("https://example.com/%ZZ.m3u8", &config, &compiled),
            Some(".M3U8".to_string()),
            "malformed percent escapes fall back to raw lowercase URL"
        );
        assert_eq!(
            find_blocked_keyword("https://example.com/%ZZ.m%33u8", &config, &compiled),
            Some(".M3U8".to_string()),
            "malformed escape must not prevent decoding the remaining encoded keyword"
        );
        assert_eq!(
            find_blocked_keyword(
                "https://cdn.example.com/%2547ooglevideo.com/videoplayback",
                &config,
                &compiled
            ),
            Some("GoogLeVideo.com".to_string()),
            "double-encoded mixed-case host must still match"
        );
        assert_eq!(
            find_blocked_keyword(
                "https://cdn.example.com/%252E%254D3%2555%2538",
                &config,
                &compiled
            ),
            Some(".M3U8".to_string()),
            "double-encoded mixed-case keyword must still match"
        );
        assert_eq!(
            find_blocked_keyword(
                "https://googlevideo%E3%80%82com/videoplayback",
                &config,
                &compiled
            ),
            Some("GoogLeVideo.com".to_string()),
            "IDNA ideographic full stop host must not bypass keyword blocking"
        );
        assert_eq!(
            find_blocked_keyword(
                "https://ｇｏｏｇｌｅｖｉｄｅｏ．ｃｏｍ/videoplayback",
                &config,
                &compiled
            ),
            Some("GoogLeVideo.com".to_string()),
            "full-width IDNA host must not bypass keyword blocking"
        );

        let (disabled, disabled_compiled) = test_config(&[
            ("ENABLE_KEYWORD_BLOCK", "false"),
            ("BLOCKED_KEYWORDS", ".m3u8"),
        ]);
        assert_eq!(
            find_blocked_keyword("https://example.com/a.m3u8", &disabled, &disabled_compiled),
            None
        );
        let (empty, empty_compiled) =
            test_config(&[("BLOCKED_KEYWORDS", ""), ("BLOCK_KEYWORDS", "")]);
        assert_eq!(
            find_blocked_keyword("https://example.com/a.m3u8", &empty, &empty_compiled),
            None
        );
        let (empty_first_alias, empty_first_compiled) = test_config(&[("BLOCKED_KEYWORDS", "")]);
        assert_eq!(
            find_blocked_keyword(
                "https://example.com/a.m3u8",
                &empty_first_alias,
                &empty_first_compiled
            ),
            Some(".m3u8".to_string())
        );
    }

    #[test]
    fn domain_allow_and_block_lists_match_subdomains_with_boundaries() {
        let (config, _) = test_config(&[
            ("BLOCKED_DOMAINS", "Blocked.Example.COM.,Evil.Org"),
            ("ALLOWED_DOMAINS", "Allowed.Example.NET."),
        ]);
        assert!(is_domain_blocked("blocked.example.com", &config));
        assert!(is_domain_blocked("sub.blocked.example.com", &config));
        assert!(!is_domain_blocked("notblocked.example.com", &config));
        assert!(is_domain_blocked("evil.org", &config));

        assert!(is_domain_allowed("api.allowed.example.net", &config));
        assert!(is_domain_allowed("allowed.example.net", &config));
        assert!(!is_domain_allowed("other.example.com", &config));
        assert!(!is_domain_allowed("evilallowed.example.net", &config));
    }

    #[test]
    fn preflight_enforces_order_and_all_static_policies() {
        let (config, compiled) = test_config(&[
            ("BLOCKED_IPS", "203.0.113.9"),
            ("BLOCKED_DOMAINS", "blocked.example.com"),
            ("ALLOWED_DOMAINS", "allowed.example.com"),
            ("ALLOWED_ORIGINS", "https://app.example.com"),
            ("BLOCKED_KEYWORDS", ".m3u8"),
        ]);

        assert_eq!(
            validate_request_preflight(
                "https://allowed.example.com/a",
                "203.0.113.9",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .unwrap_err(),
            "IP blocked"
        );

        assert_eq!(
            validate_request_preflight(
                "https://allowed.example.com/%2em3u8",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .unwrap_err(),
            "URL contains blocked keyword: .m3u8"
        );

        assert_eq!(
            validate_request_preflight(
                "ftp://allowed.example.com/a",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .unwrap_err(),
            "Unsupported URL protocol"
        );

        assert_eq!(
            validate_request_preflight(
                "https://blocked.example.com/a",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .unwrap_err(),
            "Domain blocked"
        );

        assert_eq!(
            validate_request_preflight(
                "https://other.example.com/a",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .unwrap_err(),
            "Domain not allowed"
        );

        assert_eq!(
            validate_request_preflight(
                "https://allowed.example.com/a",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://evil.example.com")
            )
            .unwrap_err(),
            "Origin not allowed"
        );

        assert!(
            validate_request_preflight(
                "https://allowed.example.com/a",
                "203.0.113.10",
                &config,
                &compiled,
                Some("https://app.example.com")
            )
            .is_ok()
        );

        // 通配符 Origin 或未配置 Origin 时不施加来源白名单限制。
        let (wildcard, wildcard_compiled) = test_config(&[
            ("ALLOWED_ORIGINS", "*"),
            ("ALLOWED_DOMAINS", "allowed.example.com"),
        ]);
        assert!(
            validate_request_preflight(
                "https://allowed.example.com/a",
                "203.0.113.10",
                &wildcard,
                &wildcard_compiled,
                Some("https://anything.example.com")
            )
            .is_ok()
        );
    }
}
