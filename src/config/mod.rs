//! 环境变量配置加载、资源预设与预编译规则快照。

use std::collections::HashSet;

use serde::Serialize;

use crate::error::ConfigError;
use crate::security::hostname::{normalize_hostname, parse_exempt_domains_with_warnings};

/// 默认阻断的常见 URL 关键字（与 TypeScript 版本保持一致）。
pub const DEFAULT_BLOCKED_KEYWORDS: &[&str] = &[
    ".m3u8",
    ".ts",
    ".m4s",
    ".mpd",
    ".acc",
    "googlevideo.com",
    "photocall.tv",
    "liveradio.ie",
];

pub const STANDARD_RATE_LIMIT: u64 = 2500;
pub const STANDARD_CONCURRENT_LIMIT: usize = 10;
pub const STANDARD_TOTAL_CONCURRENT_LIMIT: usize = 1000;
pub const STANDARD_MAX_BODY_SIZE: usize = 10 * 1024 * 1024;
pub const STANDARD_TOTAL_BODY_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub const STANDARD_MAX_CACHE_ENTRIES: usize = 1000;
pub const STANDARD_MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;
pub const STANDARD_MAX_CACHE_ENTRY_BYTES: usize = 2 * 1024 * 1024;
pub const STANDARD_CACHE_TTL: u64 = 60_000;

pub const LOW_MEMORY_RATE_LIMIT: u64 = 500;
pub const LOW_MEMORY_CONCURRENT_LIMIT: usize = 4;
pub const LOW_MEMORY_TOTAL_CONCURRENT_LIMIT: usize = 16;
pub const LOW_MEMORY_MAX_BODY_SIZE: usize = 1024 * 1024;
pub const LOW_MEMORY_TOTAL_BODY_BUDGET_BYTES: usize = 8 * 1024 * 1024;
pub const LOW_MEMORY_MAX_CACHE_ENTRIES: usize = 32;
pub const LOW_MEMORY_MAX_CACHE_BYTES: usize = 8 * 1024 * 1024;
pub const LOW_MEMORY_MAX_CACHE_ENTRY_BYTES: usize = 256 * 1024;
pub const LOW_MEMORY_CACHE_TTL: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceProfile {
    Standard,
    LowMemory,
}

impl ResourceProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LowMemory => "low-memory",
        }
    }
}

/// 运行时生效的完整配置；字段名与 TypeScript `Config` 一一对应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub port: u16,
    pub host: String,
    pub resource_profile: ResourceProfile,
    pub allowed_origins: Vec<String>,
    #[serde(rename = "blockedIPs")]
    pub blocked_ips: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub rate_limit: u64,
    pub rate_limit_window: u64,
    pub concurrent_limit: usize,
    pub total_concurrent_limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_api_key: Option<String>,
    pub trusted_proxies: Vec<String>,
    pub enable_stats: bool,
    pub enable_logging: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_webhook: Option<String>,
    pub max_url_length: usize,
    pub max_body_size: usize,
    pub total_body_budget_bytes: usize,
    pub timeout: u64,
    pub body_idle_timeout: u64,
    pub require_headers: bool,
    pub require_headers_exempt_domains: Vec<String>,
    pub allow_credentials: bool,
    pub remove_origin_header: bool,
    pub enable_keyword_block: bool,
    pub blocked_keywords: Vec<String>,
    pub enable_cache: bool,
    pub max_cache_entries: usize,
    pub max_cache_bytes: usize,
    pub max_cache_entry_bytes: usize,
    pub cache_ttl: u64,
    pub drop_headers: Vec<String>,
    pub forward_set_cookie: bool,
    pub enable_management_api: bool,
}

/// 预编译的只读查找集合，随配置快照一同替换。
#[derive(Debug, Clone, Default)]
pub struct CompiledConfig {
    pub allowed_origins_set: HashSet<String>,
    pub has_wildcard_origin: bool,
    pub exempt_domains_set: HashSet<String>,
    pub blocked_keywords_lower: Vec<String>,
}

impl CompiledConfig {
    pub fn compile(config: &Config) -> Self {
        Self {
            allowed_origins_set: config.allowed_origins.iter().cloned().collect(),
            has_wildcard_origin: config.allowed_origins.iter().any(|item| item == "*"),
            exempt_domains_set: config
                .require_headers_exempt_domains
                .iter()
                .cloned()
                .collect(),
            blocked_keywords_lower: config
                .blocked_keywords
                .iter()
                .map(|keyword| keyword.to_lowercase())
                .collect(),
        }
    }
}

pub fn compile_config(config: &Config) -> CompiledConfig {
    CompiledConfig::compile(config)
}

/// 一次配置加载的结果，包含非致命告警。
#[derive(Debug, Clone)]
pub struct ConfigLoad {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// 从进程环境加载配置。
pub fn load_config() -> Result<ConfigLoad, ConfigError> {
    load_config_from(|name| std::env::var(name).ok())
}

/// 从可注入的键值查找函数加载配置（测试与热重载共用）。
pub fn load_config_from<F>(lookup: F) -> Result<ConfigLoad, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let mut warnings = Vec::new();

    let profile_raw = lookup("RESOURCE_PROFILE")
        .unwrap_or_default()
        .to_lowercase();
    let profile = match profile_raw.trim() {
        "low-memory" | "low" => ResourceProfile::LowMemory,
        _ => ResourceProfile::Standard,
    };
    let low_memory = profile == ResourceProfile::LowMemory;

    let default_rate_limit = if low_memory {
        LOW_MEMORY_RATE_LIMIT
    } else {
        STANDARD_RATE_LIMIT
    };
    let default_concurrent_limit = if low_memory {
        LOW_MEMORY_CONCURRENT_LIMIT
    } else {
        STANDARD_CONCURRENT_LIMIT
    };
    let default_total_concurrent_limit = if low_memory {
        LOW_MEMORY_TOTAL_CONCURRENT_LIMIT
    } else {
        STANDARD_TOTAL_CONCURRENT_LIMIT
    };
    let default_max_body_size = if low_memory {
        LOW_MEMORY_MAX_BODY_SIZE
    } else {
        STANDARD_MAX_BODY_SIZE
    };
    let default_total_body_budget = if low_memory {
        LOW_MEMORY_TOTAL_BODY_BUDGET_BYTES
    } else {
        STANDARD_TOTAL_BODY_BUDGET_BYTES
    };
    let default_max_cache_entries = if low_memory {
        LOW_MEMORY_MAX_CACHE_ENTRIES
    } else {
        STANDARD_MAX_CACHE_ENTRIES
    };
    let default_max_cache_bytes = if low_memory {
        LOW_MEMORY_MAX_CACHE_BYTES
    } else {
        STANDARD_MAX_CACHE_BYTES
    };
    let default_max_cache_entry_bytes = if low_memory {
        LOW_MEMORY_MAX_CACHE_ENTRY_BYTES
    } else {
        STANDARD_MAX_CACHE_ENTRY_BYTES
    };
    let default_cache_ttl = if low_memory {
        LOW_MEMORY_CACHE_TTL
    } else {
        STANDARD_CACHE_TTL
    };

    let port = parse_port(&lookup, &mut warnings);
    let host = lookup("HOST")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "0.0.0.0".to_string());

    let allowed_origins = validate_array_config(
        parse_array(lookup("ALLOWED_ORIGINS").as_deref()),
        "ALLOWED_ORIGINS",
        &mut warnings,
    );
    let blocked_ips = validate_array_config(
        parse_array(lookup("BLOCKED_IPS").as_deref()),
        "BLOCKED_IPS",
        &mut warnings,
    );
    let blocked_domains = normalize_domain_list(validate_array_config(
        parse_array(lookup("BLOCKED_DOMAINS").as_deref()),
        "BLOCKED_DOMAINS",
        &mut warnings,
    ));
    let allowed_domains_validated = validate_array_config(
        parse_array(lookup("ALLOWED_DOMAINS").as_deref()),
        "ALLOWED_DOMAINS",
        &mut warnings,
    );
    let had_allowed_entries = !allowed_domains_validated.is_empty();
    let allowed_domains = normalize_domain_list(allowed_domains_validated);
    if had_allowed_entries && allowed_domains.is_empty() {
        return Err(ConfigError::InvalidAllowedDomains);
    }

    let blocked_keywords_raw = match lookup("BLOCKED_KEYWORDS") {
        Some(value) if !value.is_empty() => Some(value),
        _ => lookup("BLOCK_KEYWORDS"),
    };
    let blocked_keywords = match blocked_keywords_raw {
        Some(raw) => {
            validate_array_config(parse_array(Some(&raw)), "BLOCKED_KEYWORDS", &mut warnings)
        }
        None => DEFAULT_BLOCKED_KEYWORDS
            .iter()
            .map(|keyword| (*keyword).to_string())
            .collect(),
    };

    let drop_headers = validate_array_config(
        parse_array(lookup("DROP_HEADERS").as_deref()),
        "DROP_HEADERS",
        &mut warnings,
    )
    .into_iter()
    .map(|header| header.to_lowercase())
    .collect();

    let trusted_proxies = validate_array_config(
        parse_array(lookup("TRUSTED_PROXIES").as_deref()),
        "TRUSTED_PROXIES",
        &mut warnings,
    );

    let exempt_validated = validate_array_config(
        parse_array(lookup("REQUIRE_HEADERS_EXEMPT_DOMAINS").as_deref()),
        "REQUIRE_HEADERS_EXEMPT_DOMAINS",
        &mut warnings,
    );
    let (require_headers_exempt_domains, exempt_warnings) =
        parse_exempt_domains_with_warnings(&exempt_validated);
    warnings.extend(exempt_warnings);

    let mut allow_credentials = lookup("ALLOW_CREDENTIALS").as_deref() == Some("true");
    if allow_credentials
        && (allowed_origins.is_empty() || allowed_origins.iter().any(|item| item == "*"))
    {
        warnings.push(
            "⚠️  ALLOW_CREDENTIALS requires an explicit ALLOWED_ORIGINS list; disabling credentials mode."
                .to_string(),
        );
        allow_credentials = false;
    }

    let config = Config {
        port,
        host,
        resource_profile: profile,
        allowed_origins,
        blocked_ips,
        blocked_domains,
        allowed_domains,
        rate_limit: parse_u64_env(&lookup, "RATE_LIMIT", default_rate_limit, &mut warnings),
        rate_limit_window: parse_u64_env(&lookup, "RATE_LIMIT_WINDOW", 60_000, &mut warnings),
        concurrent_limit: parse_usize_env(
            &lookup,
            "CONCURRENT_LIMIT",
            default_concurrent_limit,
            &mut warnings,
        ),
        total_concurrent_limit: parse_usize_env(
            &lookup,
            "TOTAL_CONCURRENT_LIMIT",
            default_total_concurrent_limit,
            &mut warnings,
        ),
        api_key: lookup("API_KEY")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        proxy_api_key: lookup("PROXY_API_KEY")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        trusted_proxies,
        enable_stats: lookup("ENABLE_STATS").as_deref() != Some("false"),
        enable_logging: lookup("ENABLE_LOGGING").as_deref() != Some("false"),
        log_webhook: lookup("LOG_WEBHOOK")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        max_url_length: parse_usize_env(&lookup, "MAX_URL_LENGTH", 2048, &mut warnings),
        max_body_size: parse_usize_env(
            &lookup,
            "MAX_BODY_SIZE",
            default_max_body_size,
            &mut warnings,
        ),
        total_body_budget_bytes: parse_usize_env(
            &lookup,
            "TOTAL_BODY_BUDGET_BYTES",
            default_total_body_budget,
            &mut warnings,
        ),
        timeout: parse_u64_env(&lookup, "TIMEOUT", 30_000, &mut warnings),
        body_idle_timeout: parse_u64_env(&lookup, "BODY_IDLE_TIMEOUT", 0, &mut warnings),
        require_headers: lookup("REQUIRE_HEADERS").as_deref() != Some("false"),
        require_headers_exempt_domains,
        allow_credentials,
        remove_origin_header: lookup("REMOVE_ORIGIN_HEADER").as_deref() == Some("true")
            || lookup("DROP_ORIGIN_HEADER").as_deref() == Some("true"),
        enable_keyword_block: lookup("ENABLE_KEYWORD_BLOCK").as_deref() != Some("false"),
        blocked_keywords,
        enable_cache: lookup("ENABLE_CACHE").as_deref() != Some("false"),
        max_cache_entries: parse_usize_env(
            &lookup,
            "MAX_CACHE_ENTRIES",
            default_max_cache_entries,
            &mut warnings,
        ),
        max_cache_bytes: parse_usize_env(
            &lookup,
            "MAX_CACHE_BYTES",
            default_max_cache_bytes,
            &mut warnings,
        ),
        max_cache_entry_bytes: parse_usize_env(
            &lookup,
            "MAX_CACHE_ENTRY_BYTES",
            default_max_cache_entry_bytes,
            &mut warnings,
        ),
        cache_ttl: parse_u64_env(&lookup, "CACHE_TTL", default_cache_ttl, &mut warnings),
        drop_headers,
        forward_set_cookie: lookup("FORWARD_SET_COOKIE").as_deref() == Some("true"),
        enable_management_api: lookup("ENABLE_MANAGEMENT_API").as_deref() != Some("false"),
    };

    Ok(ConfigLoad { config, warnings })
}

impl Config {
    /// 返回用于 `/_api/config` 的脱敏副本。
    pub fn public_view(&self) -> Self {
        let mut safe = self.clone();
        if safe.api_key.is_some() {
            safe.api_key = Some("***".to_string());
        }
        if safe.proxy_api_key.is_some() {
            safe.proxy_api_key = Some("***".to_string());
        }
        if safe.log_webhook.is_some() {
            safe.log_webhook = Some("***".to_string());
        }
        safe
    }
}

fn parse_array(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.filter(|value| !value.is_empty()) else {
        return Vec::new();
    };

    if let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) {
        let all_strings = items.iter().all(|item| item.is_string());
        if all_strings {
            return items
                .into_iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .filter(|item| !item.is_empty())
                .collect();
        }
    }

    raw.split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn validate_array_config(arr: Vec<String>, name: &str, warnings: &mut Vec<String>) -> Vec<String> {
    if arr.iter().any(|item| item.trim().is_empty()) {
        warnings.push(format!(
            "Warning: {name} contains invalid entries, filtering out empty values"
        ));
        return arr
            .into_iter()
            .filter(|item| !item.trim().is_empty())
            .collect();
    }
    arr
}

fn normalize_domain_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .filter_map(|item| {
            let trimmed = item.trim().to_lowercase();
            let trimmed = trimmed.trim_end_matches('.');
            if trimmed.is_empty() {
                return None;
            }
            // 与请求主机名使用同一 IDNA/小写规范化，避免 Unicode 配置项永久无法命中。
            Some(normalize_hostname(trimmed).unwrap_or_else(|| trimmed.to_string()))
        })
        .collect()
}

fn digit_value(byte: u8, radix: u32) -> Option<u32> {
    match byte {
        b'0'..=b'9' => Some((byte - b'0') as u32),
        b'a'..=b'f' if radix == 16 => Some((byte - b'a' + 10) as u32),
        b'A'..=b'F' if radix == 16 => Some((byte - b'A' + 10) as u32),
        _ => None,
    }
}

/// 等价于 JavaScript `parseInt(raw)`（无 radix 参数）的整数前缀解析：
/// 允许前导空白与正负号，自动识别 `0x`/`0X` 十六进制，遇到非法字符停止；
/// 超出 `i128` 时饱和，避免把“实际上无限”的旧配置回退成严格默认值。
fn parse_js_integer(raw: &str) -> Option<i128> {
    let trimmed = raw.trim_start();
    let (negative, rest) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };

    let (radix, digits) = if rest.starts_with("0x") || rest.starts_with("0X") {
        (16, &rest[2..])
    } else {
        (10, rest)
    };

    let mut value: i128 = 0;
    let mut saw_digit = false;
    for byte in digits.bytes() {
        let Some(digit) = digit_value(byte, radix) else {
            break;
        };
        value = value
            .saturating_mul(radix as i128)
            .saturating_add(digit as i128);
        saw_digit = true;
    }
    if !saw_digit {
        return None;
    }
    Some(if negative { -value } else { value })
}

fn parse_port<F>(lookup: &F, warnings: &mut Vec<String>) -> u16
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup("PORT").filter(|value| !value.is_empty()) else {
        return 3000;
    };
    match parse_port_value(&raw) {
        Some(port) => port,
        None => {
            warnings.push(format!("Invalid port {raw}, using default 3000"));
            3000
        }
    }
}

/// 使用与配置加载一致的 `parseInt` 语义解析端口，供 `healthcheck` 子命令复用。
pub fn parse_port_value(raw: &str) -> Option<u16> {
    parse_js_integer(raw).and_then(|port| (1..=65535).contains(&port).then_some(port as u16))
}

fn parse_u64_env<F>(lookup: &F, name: &str, default: u64, warnings: &mut Vec<String>) -> u64
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup(name).filter(|value| !value.is_empty()) else {
        return default;
    };
    match parse_js_integer(&raw) {
        Some(value) if value >= 0 => u64::try_from(value).unwrap_or(u64::MAX),
        _ => {
            warnings.push(format!("Invalid {name} {raw}, using default {default}"));
            default
        }
    }
}

fn parse_usize_env<F>(lookup: &F, name: &str, default: usize, warnings: &mut Vec<String>) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup(name).filter(|value| !value.is_empty()) else {
        return default;
    };
    match parse_js_integer(&raw) {
        Some(value) if value >= 0 => usize::try_from(value).unwrap_or(usize::MAX),
        _ => {
            warnings.push(format!("Invalid {name} {raw}, using default {default}"));
            default
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Config, DEFAULT_BLOCKED_KEYWORDS, LOW_MEMORY_CACHE_TTL, LOW_MEMORY_CONCURRENT_LIMIT,
        LOW_MEMORY_MAX_BODY_SIZE, LOW_MEMORY_MAX_CACHE_BYTES, LOW_MEMORY_MAX_CACHE_ENTRIES,
        LOW_MEMORY_MAX_CACHE_ENTRY_BYTES, LOW_MEMORY_RATE_LIMIT, LOW_MEMORY_TOTAL_CONCURRENT_LIMIT,
        ResourceProfile, STANDARD_CACHE_TTL, STANDARD_CONCURRENT_LIMIT, STANDARD_MAX_BODY_SIZE,
        STANDARD_MAX_CACHE_BYTES, STANDARD_MAX_CACHE_ENTRIES, STANDARD_MAX_CACHE_ENTRY_BYTES,
        STANDARD_RATE_LIMIT, STANDARD_TOTAL_CONCURRENT_LIMIT, compile_config, load_config_from,
    };
    use crate::error::ConfigError;
    use std::collections::HashMap;

    fn load(entries: &[(&str, &str)]) -> (Config, Vec<String>) {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        let loaded = load_config_from(|name| map.get(name).cloned()).expect("valid config");
        (loaded.config, loaded.warnings)
    }

    #[test]
    fn standard_profile_defaults_match_contract() {
        let (config, warnings) = load(&[]);
        assert!(warnings.is_empty());
        assert_eq!(config.port, 3000);
        assert_eq!(config.host, "0.0.0.0");
        assert_eq!(config.resource_profile, ResourceProfile::Standard);
        assert_eq!(config.resource_profile.as_str(), "standard");
        assert!(config.allowed_origins.is_empty());
        assert!(config.blocked_ips.is_empty());
        assert!(config.blocked_domains.is_empty());
        assert!(config.allowed_domains.is_empty());
        assert_eq!(config.rate_limit, STANDARD_RATE_LIMIT);
        assert_eq!(config.rate_limit, 2500);
        assert_eq!(config.rate_limit_window, 60_000);
        assert_eq!(config.concurrent_limit, STANDARD_CONCURRENT_LIMIT);
        assert_eq!(config.concurrent_limit, 10);
        assert_eq!(
            config.total_concurrent_limit,
            STANDARD_TOTAL_CONCURRENT_LIMIT
        );
        assert_eq!(config.total_concurrent_limit, 1000);
        assert_eq!(config.api_key, None);
        assert_eq!(config.proxy_api_key, None);
        assert!(config.trusted_proxies.is_empty());
        assert!(config.enable_stats);
        assert!(config.enable_logging);
        assert_eq!(config.log_webhook, None);
        assert_eq!(config.max_url_length, 2048);
        assert_eq!(config.max_body_size, STANDARD_MAX_BODY_SIZE);
        assert_eq!(config.max_body_size, 10 * 1024 * 1024);
        assert_eq!(config.total_body_budget_bytes, 64 * 1024 * 1024);
        assert_eq!(config.timeout, 30_000);
        assert_eq!(config.body_idle_timeout, 0);
        assert!(config.require_headers);
        assert!(config.require_headers_exempt_domains.is_empty());
        assert!(!config.allow_credentials);
        assert!(!config.remove_origin_header);
        assert!(config.enable_keyword_block);
        assert_eq!(
            config.blocked_keywords,
            DEFAULT_BLOCKED_KEYWORDS
                .iter()
                .map(|keyword| (*keyword).to_string())
                .collect::<Vec<_>>()
        );
        assert!(config.enable_cache);
        assert_eq!(config.max_cache_entries, STANDARD_MAX_CACHE_ENTRIES);
        assert_eq!(config.max_cache_entries, 1000);
        assert_eq!(config.max_cache_bytes, STANDARD_MAX_CACHE_BYTES);
        assert_eq!(config.max_cache_bytes, 32 * 1024 * 1024);
        assert_eq!(config.max_cache_entry_bytes, STANDARD_MAX_CACHE_ENTRY_BYTES);
        assert_eq!(config.max_cache_entry_bytes, 2 * 1024 * 1024);
        assert_eq!(config.cache_ttl, STANDARD_CACHE_TTL);
        assert_eq!(config.cache_ttl, 60_000);
        assert!(config.drop_headers.is_empty());
        assert!(!config.forward_set_cookie);
        assert!(config.enable_management_api);
    }

    #[test]
    fn low_memory_profile_defaults_match_contract() {
        for raw in ["low-memory", "low", " LOW-MEMORY "] {
            let (config, _) = load(&[("RESOURCE_PROFILE", raw)]);
            assert_eq!(config.resource_profile, ResourceProfile::LowMemory);
            assert_eq!(config.resource_profile.as_str(), "low-memory");
            assert_eq!(config.rate_limit, LOW_MEMORY_RATE_LIMIT);
            assert_eq!(config.rate_limit, 500);
            assert_eq!(config.concurrent_limit, LOW_MEMORY_CONCURRENT_LIMIT);
            assert_eq!(config.concurrent_limit, 4);
            assert_eq!(
                config.total_concurrent_limit,
                LOW_MEMORY_TOTAL_CONCURRENT_LIMIT
            );
            assert_eq!(config.total_concurrent_limit, 16);
            assert_eq!(config.max_body_size, LOW_MEMORY_MAX_BODY_SIZE);
            assert_eq!(config.max_body_size, 1024 * 1024);
            assert_eq!(config.total_body_budget_bytes, 8 * 1024 * 1024);
            assert_eq!(config.max_cache_entries, LOW_MEMORY_MAX_CACHE_ENTRIES);
            assert_eq!(config.max_cache_entries, 32);
            assert_eq!(config.max_cache_bytes, LOW_MEMORY_MAX_CACHE_BYTES);
            assert_eq!(config.max_cache_bytes, 8 * 1024 * 1024);
            assert_eq!(
                config.max_cache_entry_bytes,
                LOW_MEMORY_MAX_CACHE_ENTRY_BYTES
            );
            assert_eq!(config.max_cache_entry_bytes, 256 * 1024);
            assert_eq!(config.cache_ttl, LOW_MEMORY_CACHE_TTL);
            assert_eq!(config.cache_ttl, 15_000);
        }

        let (unknown, _) = load(&[("RESOURCE_PROFILE", "high")]);
        assert_eq!(unknown.resource_profile, ResourceProfile::Standard);
    }

    #[test]
    fn explicit_environment_overrides_preset_defaults() {
        let (config, warnings) = load(&[
            ("RESOURCE_PROFILE", "low-memory"),
            ("PORT", "8080"),
            ("HOST", "127.0.0.1"),
            ("RATE_LIMIT", "42"),
            ("RATE_LIMIT_WINDOW", "1234"),
            ("CONCURRENT_LIMIT", "7"),
            ("TOTAL_CONCURRENT_LIMIT", "99"),
            ("MAX_BODY_SIZE", "2048"),
            ("TOTAL_BODY_BUDGET_BYTES", "8192"),
            ("MAX_URL_LENGTH", "4096"),
            ("TIMEOUT", "1500"),
            ("BODY_IDLE_TIMEOUT", "250"),
            ("MAX_CACHE_ENTRIES", "5"),
            ("MAX_CACHE_BYTES", "4096"),
            ("MAX_CACHE_ENTRY_BYTES", "1024"),
            ("CACHE_TTL", "500"),
            ("ENABLE_STATS", "false"),
            ("ENABLE_LOGGING", "false"),
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_KEYWORD_BLOCK", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_MANAGEMENT_API", "false"),
            ("FORWARD_SET_COOKIE", "true"),
            ("REMOVE_ORIGIN_HEADER", "true"),
            ("ALLOW_CREDENTIALS", "true"),
            ("ALLOWED_ORIGINS", "https://app.example.com"),
            ("API_KEY", "  admin-secret  "),
            ("PROXY_API_KEY", "  proxy-secret  "),
            ("LOG_WEBHOOK", "  https://hooks.example.com/log  "),
        ]);
        assert!(warnings.is_empty());
        assert_eq!(config.port, 8080);
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.rate_limit, 42);
        assert_eq!(config.rate_limit_window, 1234);
        assert_eq!(config.concurrent_limit, 7);
        assert_eq!(config.total_concurrent_limit, 99);
        assert_eq!(config.max_body_size, 2048);
        assert_eq!(config.total_body_budget_bytes, 8192);
        assert_eq!(config.max_url_length, 4096);
        assert_eq!(config.timeout, 1500);
        assert_eq!(config.body_idle_timeout, 250);
        assert_eq!(config.max_cache_entries, 5);
        assert_eq!(config.max_cache_bytes, 4096);
        assert_eq!(config.max_cache_entry_bytes, 1024);
        assert_eq!(config.cache_ttl, 500);
        assert!(!config.enable_stats);
        assert!(!config.enable_logging);
        assert!(!config.require_headers);
        assert!(!config.enable_keyword_block);
        assert!(!config.enable_cache);
        assert!(!config.enable_management_api);
        assert!(config.forward_set_cookie);
        assert!(config.remove_origin_header);
        assert!(config.allow_credentials);
        assert_eq!(config.allowed_origins, vec!["https://app.example.com"]);
        assert_eq!(config.api_key.as_deref(), Some("admin-secret"));
        assert_eq!(config.proxy_api_key.as_deref(), Some("proxy-secret"));
        assert_eq!(
            config.log_webhook.as_deref(),
            Some("https://hooks.example.com/log")
        );
    }

    #[test]
    fn invalid_numeric_values_fall_back_with_warnings() {
        let (config, warnings) = load(&[
            ("PORT", "70000"),
            ("RATE_LIMIT", "-1"),
            ("CONCURRENT_LIMIT", "abc"),
            ("MAX_BODY_SIZE", "not-a-number"),
        ]);
        assert_eq!(config.port, 3000);
        assert_eq!(config.rate_limit, STANDARD_RATE_LIMIT);
        assert_eq!(config.concurrent_limit, STANDARD_CONCURRENT_LIMIT);
        assert_eq!(config.max_body_size, STANDARD_MAX_BODY_SIZE);
        assert_eq!(warnings.len(), 4);

        let (zero, zero_warnings) = load(&[("RATE_LIMIT", "0"), ("MAX_CACHE_ENTRIES", "0")]);
        assert_eq!(zero.rate_limit, 0);
        assert_eq!(zero.max_cache_entries, 0);
        assert!(zero_warnings.is_empty());

        let (empty, empty_warnings) = load(&[("PORT", ""), ("RATE_LIMIT", "")]);
        assert_eq!(empty.port, 3000);
        assert_eq!(empty.rate_limit, STANDARD_RATE_LIMIT);
        assert!(empty_warnings.is_empty());
    }

    #[test]
    fn numeric_env_parsing_matches_parse_int_prefix_semantics() {
        let (config, warnings) = load(&[
            ("PORT", "0x10"),
            ("CONCURRENT_LIMIT", "0x10"),
            ("RATE_LIMIT", "0X2A"),
            ("RATE_LIMIT_WINDOW", " 0x10 "),
            ("TIMEOUT", "123abc"),
            ("MAX_URL_LENGTH", "0b10"),
            ("MAX_CACHE_ENTRIES", "-0x10"),
        ]);
        assert_eq!(config.port, 16);
        assert_eq!(config.concurrent_limit, 16);
        assert_eq!(config.rate_limit, 42);
        assert_eq!(config.rate_limit_window, 16);
        assert_eq!(config.timeout, 123);
        // parseInt("0b10") 只消费前导 0，其余非法字符停止。
        assert_eq!(config.max_url_length, 0);
        // 负数仍回退默认并告警。
        assert_eq!(config.max_cache_entries, STANDARD_MAX_CACHE_ENTRIES);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("MAX_CACHE_ENTRIES"));
    }

    #[test]
    fn huge_positive_numeric_env_saturates_instead_of_falling_back() {
        let (config, warnings) = load(&[
            ("RATE_LIMIT", "100000000000000000000000000000000000000"),
            ("MAX_URL_LENGTH", "999999999999999999999999999999999999999"),
            ("CONCURRENT_LIMIT", "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
        ]);
        assert!(warnings.is_empty());
        assert_eq!(config.rate_limit, u64::MAX);
        assert_eq!(config.max_url_length, usize::MAX);
        assert_eq!(config.concurrent_limit, usize::MAX);
    }

    #[test]
    fn array_parsing_supports_json_and_comma_forms() {
        let (config, warnings) = load(&[
            ("BLOCKED_IPS", "10.0.0.1, 10.0.0.2"),
            ("TRUSTED_PROXIES", "[\"172.16.0.1\", \"10.0.0.0/8\"]"),
            ("BLOCKED_DOMAINS", "Blocked.Example.COM.,Evil.Org"),
            ("ALLOWED_DOMAINS", "Allowed.Example.NET."),
            ("DROP_HEADERS", "X-Internal, x-secret"),
        ]);
        assert!(warnings.is_empty());
        assert_eq!(config.blocked_ips, vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(config.trusted_proxies, vec!["172.16.0.1", "10.0.0.0/8"]);
        assert_eq!(
            config.blocked_domains,
            vec!["blocked.example.com", "evil.org"]
        );
        assert_eq!(config.allowed_domains, vec!["allowed.example.net"]);
        assert_eq!(config.drop_headers, vec!["x-internal", "x-secret"]);
    }

    #[test]
    fn blocked_keywords_precedence_and_empty_override() {
        let (defaults, _) = load(&[]);
        assert_eq!(
            defaults.blocked_keywords,
            vec![
                ".m3u8",
                ".ts",
                ".m4s",
                ".mpd",
                ".acc",
                "googlevideo.com",
                "photocall.tv",
                "liveradio.ie"
            ]
        );

        let (custom, _) = load(&[("BLOCKED_KEYWORDS", ".m3u8,custom")]);
        assert_eq!(custom.blocked_keywords, vec![".m3u8", "custom"]);

        let (alias, _) = load(&[("BLOCK_KEYWORDS", ".mp4,.mkv")]);
        assert_eq!(alias.blocked_keywords, vec![".mp4", ".mkv"]);

        let (empty_both, _) = load(&[("BLOCKED_KEYWORDS", ""), ("BLOCK_KEYWORDS", "")]);
        assert!(empty_both.blocked_keywords.is_empty());

        let (empty_first_alias, _) = load(&[("BLOCKED_KEYWORDS", ""), ("BLOCK_KEYWORDS", ".mp4")]);
        assert_eq!(empty_first_alias.blocked_keywords, vec![".mp4"]);

        let (empty_first_no_alias, _) = load(&[("BLOCKED_KEYWORDS", "")]);
        assert_eq!(
            empty_first_no_alias.blocked_keywords.len(),
            DEFAULT_BLOCKED_KEYWORDS.len()
        );
    }

    #[test]
    fn allowed_domains_reject_fully_invalid_list() {
        let map = HashMap::from([("ALLOWED_DOMAINS".to_string(), ".,...".to_string())]);
        let error = load_config_from(|name| map.get(name).cloned()).unwrap_err();
        assert_eq!(error, ConfigError::InvalidAllowedDomains);

        let (empty, _) = load(&[("ALLOWED_DOMAINS", ",,")]);
        assert!(empty.allowed_domains.is_empty());
    }

    #[test]
    fn credentials_require_explicit_origin_allowlist() {
        let (no_list, warnings) = load(&[("ALLOW_CREDENTIALS", "true")]);
        assert!(!no_list.allow_credentials);
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("ALLOW_CREDENTIALS"))
        );

        let (wildcard, warnings) = load(&[("ALLOW_CREDENTIALS", "true"), ("ALLOWED_ORIGINS", "*")]);
        assert!(!wildcard.allow_credentials);
        assert!(
            warnings
                .iter()
                .any(|line| line.contains("ALLOW_CREDENTIALS"))
        );

        let (explicit, warnings) = load(&[
            ("ALLOW_CREDENTIALS", "true"),
            ("ALLOWED_ORIGINS", "https://app.example.com"),
        ]);
        assert!(explicit.allow_credentials);
        assert!(warnings.is_empty());
    }

    #[test]
    fn exempt_domains_are_normalized_deduped_and_warned() {
        let (config, warnings) = load(&[(
            "REQUIRE_HEADERS_EXEMPT_DOMAINS",
            "API.Example.COM.,api.example.com,*.bad.example,translate.example.org,a.com",
        )]);
        assert_eq!(
            config.require_headers_exempt_domains,
            vec!["api.example.com", "translate.example.org", "a.com"]
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("*.bad.example"));
    }

    #[test]
    fn parse_port_value_matches_config_parse_int_semantics() {
        assert_eq!(super::parse_port_value("0x10"), Some(16));
        assert_eq!(super::parse_port_value(" 0080 "), Some(80));
        assert_eq!(super::parse_port_value("70000"), None);
        assert_eq!(super::parse_port_value("abc"), None);
        assert_eq!(super::parse_port_value(""), None);
    }

    #[test]
    fn domain_lists_normalize_idna_hosts() {
        let (config, warnings) = load(&[
            ("BLOCKED_DOMAINS", "münchen.example,Evil.Org."),
            ("ALLOWED_DOMAINS", "München.Example."),
        ]);
        assert!(warnings.is_empty());
        assert_eq!(
            config.blocked_domains,
            vec!["xn--mnchen-3ya.example", "evil.org"]
        );
        assert_eq!(config.allowed_domains, vec!["xn--mnchen-3ya.example"]);
    }

    #[test]
    fn compile_config_builds_lookup_sets() {
        let (config, _) = load(&[
            ("ALLOWED_ORIGINS", "https://a.example.com,*"),
            ("REQUIRE_HEADERS_EXEMPT_DOMAINS", "API.Example.COM."),
            ("BLOCKED_KEYWORDS", ".M3U8,GoogLeVideo.com"),
        ]);
        let compiled = compile_config(&config);
        assert!(
            compiled
                .allowed_origins_set
                .contains("https://a.example.com")
        );
        assert!(compiled.has_wildcard_origin);
        assert!(compiled.exempt_domains_set.contains("api.example.com"));
        assert_eq!(
            compiled.blocked_keywords_lower,
            vec![".m3u8", "googlevideo.com"]
        );
    }

    #[test]
    fn public_config_masks_secrets_and_uses_camel_case_contract() {
        let (config, _) = load(&[
            ("API_KEY", "admin-key"),
            ("PROXY_API_KEY", "proxy-key"),
            ("LOG_WEBHOOK", "https://hooks.example.com/log"),
            ("REQUIRE_HEADERS_EXEMPT_DOMAINS", "api.example.com"),
            ("ALLOWED_DOMAINS", "example.com"),
            ("BLOCKED_IPS", "10.0.0.1"),
        ]);
        let public = config.public_view();
        assert_eq!(public.api_key.as_deref(), Some("***"));
        assert_eq!(public.proxy_api_key.as_deref(), Some("***"));
        assert_eq!(public.log_webhook.as_deref(), Some("***"));

        let value = serde_json::to_value(&public).unwrap();
        assert_eq!(value["apiKey"], "***");
        assert_eq!(value["proxyApiKey"], "***");
        assert_eq!(value["logWebhook"], "***");
        assert_eq!(value["resourceProfile"], "standard");
        assert_eq!(value["blockedIPs"], serde_json::json!(["10.0.0.1"]));
        assert_eq!(
            value["requireHeadersExemptDomains"],
            serde_json::json!(["api.example.com"])
        );
        assert_eq!(value["maxUrlLength"], 2048);
        assert_eq!(value["maxCacheEntryBytes"], 2 * 1024 * 1024);
        assert_eq!(value["cacheTtl"], 60_000);
        assert_eq!(value["forwardSetCookie"], false);
        assert_eq!(value["enableManagementApi"], true);
        assert!(value.get("host").is_some());
        assert!(value.get("port").is_some());
    }

    #[test]
    fn public_config_omits_unset_optional_secrets() {
        let (config, _) = load(&[]);
        let value = serde_json::to_value(config.public_view()).unwrap();
        assert!(value.get("apiKey").is_none());
        assert!(value.get("proxyApiKey").is_none());
        assert!(value.get("logWebhook").is_none());
    }
}
