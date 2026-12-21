//! CORS 策略构建与响应头净化。
//!
//! 与 TypeScript 版本保持一致的常量、Vary 合并、凭证模式与预检回显语义。

use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, VARY,
};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::Config;

pub const ALLOW_METHODS: &str = "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD";
pub const ALLOW_HEADERS: &str = "Accept, Authorization, Cache-Control, Content-Type, DNT, If-Modified-Since, Keep-Alive, Origin, User-Agent, X-Requested-With, Token, x-access-token, X-Proxy-Key, Proxy-Authorization";
pub const EXPOSE_HEADERS_WITH_CREDENTIALS: &str = "Accept, Authorization, Cache-Control, Content-Type, DNT, ETag, Last-Modified, Location, Retry-After, Vary";

const BASE_SKIP_RESPONSE_HEADERS: [&str; 6] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "trailer",
    "proxy-authenticate",
    "upgrade",
];

fn combined_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

/// 仅设置来源相关 CORS 头（用于错误响应）。
pub fn apply_cors_origin(headers: &mut HeaderMap, config: &Config, origin: Option<&str>) {
    let has_explicit_allowlist = !config.allowed_origins.is_empty()
        && !config.allowed_origins.iter().any(|item| item == "*");

    if has_explicit_allowlist {
        let Some(origin) = origin.filter(|value| !value.is_empty()) else {
            return;
        };
        if !config.allowed_origins.iter().any(|item| item == origin) {
            return;
        }

        let Ok(origin_value) = HeaderValue::from_str(origin) else {
            return;
        };
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_value);
        if config.allow_credentials {
            headers.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }

        match combined_header(headers, "vary") {
            None => {
                headers.insert(VARY, HeaderValue::from_static("Origin"));
            }
            Some(existing) => {
                let already_present = existing
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("origin"));
                if !already_present
                    && let Ok(value) = HeaderValue::from_str(&format!("{existing}, Origin"))
                {
                    headers.insert(VARY, value);
                }
            }
        }
        return;
    }

    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
}

/// 基于原始响应头净化并重建完整 CORS 响应头。
pub fn build_cors_headers(
    original: &HeaderMap,
    config: &Config,
    origin: Option<&str>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let mut extra_skip: Vec<String> = Vec::new();

    if !config.forward_set_cookie {
        extra_skip.push("set-cookie".to_string());
        extra_skip.push("set-cookie2".to_string());
    }

    if let Some(connection) = combined_header(original, "connection") {
        for token in connection.split(',') {
            let name = token.trim().to_ascii_lowercase();
            if !name.is_empty() {
                extra_skip.push(name);
            }
        }
    }

    for (name, value) in original.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("access-control-")
            || BASE_SKIP_RESPONSE_HEADERS.contains(&lower.as_str())
            || extra_skip.iter().any(|skip| skip == &lower)
        {
            continue;
        }
        // 与 Fetch Headers 语义一致：保留上游同名多值（Set-Cookie 由 HTTP 层逐值处理，
        // 其余头保留所有值，不因 HeaderMap::insert 覆盖丢失 Link/Vary/WWW-Authenticate 等）。
        headers.append(name.clone(), value.clone());
    }

    apply_cors_origin(&mut headers, config, origin);

    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(ALLOW_METHODS),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(ALLOW_HEADERS),
    );
    let expose = if headers
        .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
        .and_then(|value| value.to_str().ok())
        == Some("true")
    {
        EXPOSE_HEADERS_WITH_CREDENTIALS
    } else {
        "*"
    };
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(expose),
    );
    headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));

    headers
}

/// 构建 OPTIONS 预检响应头，并回显 `Access-Control-Request-Headers`。
pub fn build_preflight_headers(
    config: &Config,
    origin: Option<&str>,
    request_headers: Option<&str>,
) -> HeaderMap {
    let mut headers = build_cors_headers(&HeaderMap::new(), config, origin);

    if let Some(raw) = request_headers.filter(|value| !value.is_empty()) {
        let safe: String = raw
            .chars()
            .filter(|ch| *ch != '\r' && *ch != '\n')
            .collect::<String>()
            .trim()
            .to_string();
        let current = headers
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if let Ok(value) = HeaderValue::from_str(&format!("{current}, {safe}")) {
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, value);
        }
    }

    headers
}

/// 判断响应头名称是否会被 `build_cors_headers` 剥离（供后续代理阶段复用）。
pub fn is_stripped_response_header(name: &HeaderName, config: &Config) -> bool {
    let lower = name.as_str().to_ascii_lowercase();
    lower.starts_with("access-control-")
        || BASE_SKIP_RESPONSE_HEADERS.contains(&lower.as_str())
        || (!config.forward_set_cookie && (lower == "set-cookie" || lower == "set-cookie2"))
}

#[cfg(test)]
mod tests {
    use super::{
        ALLOW_HEADERS, ALLOW_METHODS, EXPOSE_HEADERS_WITH_CREDENTIALS, apply_cors_origin,
        build_cors_headers, build_preflight_headers,
    };
    use crate::config::{Config, load_config_from};
    use http::header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
        ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
        ACCESS_CONTROL_MAX_AGE, CONNECTION, SET_COOKIE, VARY,
    };

    use http::{HeaderMap, HeaderValue};

    fn config_with(entries: &[(&str, &str)]) -> Config {
        let values: std::collections::HashMap<String, String> = entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        load_config_from(|name| values.get(name).cloned())
            .expect("valid test config")
            .config
    }

    #[test]
    fn wildcard_is_default_and_never_emits_credentials() {
        let config = config_with(&[]);
        let headers =
            build_cors_headers(&HeaderMap::new(), &config, Some("https://any.example.com"));
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            HeaderValue::from_static("*")
        );
        assert!(headers.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_METHODS).unwrap(),
            HeaderValue::from_static(ALLOW_METHODS)
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
            HeaderValue::from_static(ALLOW_HEADERS)
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
            HeaderValue::from_static("*")
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_MAX_AGE).unwrap(),
            HeaderValue::from_static("86400")
        );
    }

    #[test]
    fn explicit_allowlist_echoes_and_merges_vary() {
        let config = config_with(&[
            (
                "ALLOWED_ORIGINS",
                "https://a.example.com,https://b.example.com",
            ),
            ("ALLOW_CREDENTIALS", "true"),
        ]);

        let mut original = HeaderMap::new();
        original.insert(VARY, HeaderValue::from_static("Accept-Encoding, Origin"));

        let headers = build_cors_headers(&original, &config, Some("https://a.example.com"));
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            HeaderValue::from_static("https://a.example.com")
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            HeaderValue::from_static("true")
        );
        assert_eq!(
            headers.get(VARY).unwrap(),
            HeaderValue::from_static("Accept-Encoding, Origin")
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
            HeaderValue::from_static(EXPOSE_HEADERS_WITH_CREDENTIALS)
        );

        let denied =
            build_cors_headers(&HeaderMap::new(), &config, Some("https://evil.example.com"));
        assert!(denied.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert!(denied.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());

        let mut single = HeaderMap::new();
        apply_cors_origin(&mut single, &config, Some("https://b.example.com"));
        assert_eq!(
            single.get(VARY).unwrap(),
            HeaderValue::from_static("Origin")
        );
    }

    #[test]
    fn build_cors_headers_strips_upstream_policy_and_hop_headers() {
        let config = config_with(&[]);
        let mut original = HeaderMap::new();
        original.insert("content-type", HeaderValue::from_static("text/plain"));
        original.insert("x-normal", HeaderValue::from_static("kept"));
        original.insert(
            ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("https://upstream"),
        );
        original.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        original.insert(CONNECTION, HeaderValue::from_static("X-Hop-Only"));
        original.insert("x-hop-only", HeaderValue::from_static("dropped"));
        original.append(SET_COOKIE, HeaderValue::from_static("a=1; Path=/"));
        original.append(SET_COOKIE, HeaderValue::from_static("b=2; Path=/"));
        original.append("set-cookie2", HeaderValue::from_static("c=3; Path=/"));
        original.append("set-cookie2", HeaderValue::from_static("d=4; Path=/"));

        let headers = build_cors_headers(&original, &config, None);
        assert_eq!(headers.get("x-normal").unwrap(), "kept");
        assert!(headers.get("x-hop-only").is_none());
        assert!(headers.get("connection").is_none());
        assert!(headers.get(SET_COOKIE).is_none());
        assert!(headers.get("set-cookie2").is_none());
        assert_eq!(headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
        assert!(headers.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());

        let forwarding = config_with(&[("FORWARD_SET_COOKIE", "true")]);
        let headers = build_cors_headers(&original, &forwarding, None);
        let cookies: Vec<&str> = headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
        let cookies2: Vec<&str> = headers
            .get_all("set-cookie2")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(cookies2, vec!["c=3; Path=/", "d=4; Path=/"]);
    }

    #[test]
    fn build_cors_headers_preserves_multiple_non_cookie_header_values_and_merges_vary() {
        let config = config_with(&[]);
        let mut original = HeaderMap::new();
        original.append("link", HeaderValue::from_static("</a.css>; rel=preload"));
        original.append("link", HeaderValue::from_static("</b.js>; rel=preload"));
        original.append(
            "www-authenticate",
            HeaderValue::from_static("Basic realm=\"a\""),
        );
        original.append(
            "www-authenticate",
            HeaderValue::from_static("Bearer realm=\"b\""),
        );
        original.append(VARY, HeaderValue::from_static("Accept-Encoding"));
        original.append(VARY, HeaderValue::from_static("Accept-Language"));

        let headers = build_cors_headers(&original, &config, None);
        let links: Vec<&str> = headers
            .get_all("link")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(links, vec!["</a.css>; rel=preload", "</b.js>; rel=preload"]);
        let auths: Vec<&str> = headers
            .get_all("www-authenticate")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            auths,
            vec!["Basic realm=\"a\"", "Bearer realm=\"b\""],
            "all upstream auth challenges must survive"
        );
        let vary: Vec<&str> = headers
            .get_all(VARY)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(vary, vec!["Accept-Encoding", "Accept-Language"]);

        // 显式 Origin 白名单需要把全部 Vary 值与 Origin 合并到同一条 Vary。
        let allowlist = config_with(&[("ALLOWED_ORIGINS", "https://app.example.com")]);
        let headers = build_cors_headers(&original, &allowlist, Some("https://app.example.com"));
        let vary: Vec<&str> = headers
            .get_all(VARY)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(vary, vec!["Accept-Encoding, Accept-Language, Origin"]);
    }

    #[test]
    fn preflight_echoes_sanitized_request_headers() {
        let config = config_with(&[
            ("ALLOWED_ORIGINS", "https://app.example.com"),
            ("ALLOW_CREDENTIALS", "true"),
        ]);
        let headers = build_preflight_headers(
            &config,
            Some("https://app.example.com"),
            Some("X-Custom-Header\r\n, Authorization"),
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            headers.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        let allow = headers
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(allow.contains("X-Custom-Header, Authorization"));
        assert!(!allow.contains('\r'));
        assert!(!allow.contains('\n'));
    }
}
