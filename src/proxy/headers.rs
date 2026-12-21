//! 代理目标路径解析与查询参数剥离。
//!
//! 仅包含与网络/上游无关的纯函数；请求头转发与上游客户端在后续阶段接入。

use http::header::{ACCEPT, ACCEPT_ENCODING, ACCEPT_LANGUAGE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Uri};
use url::Url;

use crate::config::Config;
use crate::util::{UriEncodingError, decode_uri_component};

const BASE_DROP_REQUEST_HEADERS: &[&str] = &[
    "content-length",
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "cf-connecting-ip",
    "cf-ray",
    "cf-visitor",
    "cf-ipcountry",
    "cdn-loop",
    "k-proxy-request",
    "x-proxy-key",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "forwarded",
    "x-remove-origin",
    "x-drop-origin",
];

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
const DEFAULT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8";
const DEFAULT_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7";
const DEFAULT_ACCEPT_ENCODING: &str = "gzip, deflate, br";

fn combined_header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

/// 构建发往上游的请求头：剥离逐跳/基础设施/代理凭据头及配置项，并补全默认浏览器头。
pub fn build_proxy_headers(original: &HeaderMap, config: &Config) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let mut extra_drop: Vec<String> = Vec::new();

    if let Some(connection) = combined_header_text(original, "connection") {
        for token in connection.split(',') {
            let name = token.trim().to_ascii_lowercase();
            if !name.is_empty() {
                extra_drop.push(name);
            }
        }
    }

    let should_remove_origin = config.remove_origin_header
        || combined_header_text(original, "x-remove-origin").as_deref() == Some("true")
        || combined_header_text(original, "x-drop-origin").as_deref() == Some("true");
    if should_remove_origin {
        extra_drop.push("origin".to_string());
    }

    for header in &config.drop_headers {
        let name = header.trim().to_ascii_lowercase();
        if !name.is_empty() {
            extra_drop.push(name);
        }
    }

    for (name, value) in original.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if BASE_DROP_REQUEST_HEADERS.contains(&lower.as_str())
            || extra_drop.iter().any(|drop| drop == &lower)
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }

    if !headers.contains_key(USER_AGENT) {
        headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
    }
    if !headers.contains_key(ACCEPT) {
        headers.insert(ACCEPT, HeaderValue::from_static(DEFAULT_ACCEPT));
    }
    if !headers.contains_key(ACCEPT_LANGUAGE) {
        headers.insert(
            ACCEPT_LANGUAGE,
            HeaderValue::from_static(DEFAULT_ACCEPT_LANGUAGE),
        );
    }
    if !headers.contains_key(ACCEPT_ENCODING) {
        headers.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static(DEFAULT_ACCEPT_ENCODING),
        );
    }

    headers
}

/// 读取 URL 查询串中首次出现的参数（遵循 `URLSearchParams#get` 的解码语义）。
pub fn first_query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key.as_ref() == name)
        .map(|(_, value)| value.into_owned())
}

/// 从查询串中移除指定参数，并保留其余参数的原始编码与顺序。
pub fn strip_query_param(search: &str, name: &str) -> String {
    let raw = search.strip_prefix('?').unwrap_or(search);
    if raw.is_empty() {
        return String::new();
    }

    let kept: Vec<&str> = raw
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            let raw_name = pair.split_once('=').map_or(*pair, |(key, _)| key);
            let replaced = raw_name.replace('+', " ");
            let decoded_name =
                decode_uri_component(&replaced).unwrap_or_else(|_| raw_name.to_string());
            decoded_name != name
        })
        .collect();

    if kept.is_empty() {
        String::new()
    } else {
        format!("?{}", kept.join("&"))
    }
}

/// 将请求 URI 解析为供路径/查询处理的绝对 URL。
pub fn parse_request_url(uri: &Uri) -> Result<Url, url::ParseError> {
    if uri.scheme().is_some() {
        return Url::parse(&uri.to_string());
    }
    let path_and_query = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    Url::parse(&format!("http://localhost{path_and_query}"))
}

/// 解析代理目标：支持路径模式与 `?url=` 模式，并在需要时剥离 `proxy_key`。
pub fn build_target_path(url: &Url, strip_proxy_key: bool) -> Result<String, UriEncodingError> {
    if let Some(query_url) = first_query_param(url, "url").filter(|value| !value.is_empty()) {
        return Ok(query_url.trim().to_string());
    }

    let raw_query = url.query().unwrap_or("");
    let search = if raw_query.is_empty() {
        String::new()
    } else if strip_proxy_key {
        strip_query_param(raw_query, "proxy_key")
    } else {
        format!("?{raw_query}")
    };

    let pathname = url.path();
    let raw_path = pathname.strip_prefix('/').unwrap_or(pathname);
    let decoded_path = decode_uri_component(raw_path)?;
    Ok(format!("{decoded_path}{search}"))
}

#[cfg(test)]
mod tests {
    use super::{
        build_proxy_headers, build_target_path, first_query_param, parse_request_url,
        strip_query_param,
    };
    use crate::config::load_config_from;
    use http::{HeaderMap, HeaderValue, Uri};
    use std::collections::HashMap;
    use url::Url;

    fn test_config(entries: &[(&str, &str)]) -> crate::config::Config {
        let values: HashMap<String, String> = entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        load_config_from(|name| values.get(name).cloned())
            .expect("valid config")
            .config
    }

    fn parse(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn path_mode_and_query_mode_match_contract() {
        let path_url = parse("http://localhost:3000/httpbin.org/get?a=1&b=2");
        assert_eq!(
            build_target_path(&path_url, false).unwrap(),
            "httpbin.org/get?a=1&b=2"
        );

        let encoded_url = parse("http://localhost:3000/https%3A%2F%2Fhttpbin.org%2Fget%3Fa%3D1");
        assert_eq!(
            build_target_path(&encoded_url, false).unwrap(),
            "https://httpbin.org/get?a=1"
        );

        let query_mode = parse("http://localhost:3000/?url=%20httpbin.org%2Fget%3Fa%3D1%20");
        assert_eq!(
            build_target_path(&query_mode, false).unwrap(),
            "httpbin.org/get?a=1"
        );
    }

    #[test]
    fn query_mode_takes_precedence_and_empty_value_falls_through() {
        let both =
            parse("http://localhost:3000/ignored/path?url=https%3A%2F%2Fexample.com%2Fx&other=1");
        assert_eq!(
            build_target_path(&both, false).unwrap(),
            "https://example.com/x"
        );

        let empty = parse("http://localhost:3000/path?url=");
        assert_eq!(build_target_path(&empty, false).unwrap(), "path?url=");

        let duplicate =
            parse("http://localhost:3000/?url=first.example%2Fa&url=second.example%2Fb");
        assert_eq!(
            first_query_param(&duplicate, "url").as_deref(),
            Some("first.example/a")
        );
        assert_eq!(
            build_target_path(&duplicate, false).unwrap(),
            "first.example/a"
        );
    }

    #[test]
    fn proxy_key_is_stripped_only_when_requested() {
        let url =
            parse("http://localhost:3000/upstream-strip.example.net/data?proxy_key=secret&keep=1");
        assert_eq!(
            build_target_path(&url, true).unwrap(),
            "upstream-strip.example.net/data?keep=1"
        );
        assert_eq!(
            build_target_path(&url, false).unwrap(),
            "upstream-strip.example.net/data?proxy_key=secret&keep=1"
        );

        let query_mode = parse(
            "http://localhost:3000/?url=https%3A%2F%2Fexample.com%2Fdata%3Fproxy_key%3Dsecret&proxy_key=outer",
        );
        assert_eq!(
            build_target_path(&query_mode, true).unwrap(),
            "https://example.com/data?proxy_key=secret"
        );
    }

    #[test]
    fn strip_query_param_preserves_other_parameters_and_encoding() {
        assert_eq!(
            strip_query_param("?proxy_key=x&a=1&b=2", "proxy_key"),
            "?a=1&b=2"
        );
        assert_eq!(
            strip_query_param("?a=1&proxy_key=x&b=2", "proxy_key"),
            "?a=1&b=2"
        );
        assert_eq!(strip_query_param("?a=1&proxy_key=x", "proxy_key"), "?a=1");
        assert_eq!(strip_query_param("?proxy_key=x", "proxy_key"), "");
        assert_eq!(strip_query_param("", "proxy_key"), "");
        assert_eq!(
            strip_query_param("?a=%2F&proxy_key=x&b=1+2", "proxy_key"),
            "?a=%2F&b=1+2"
        );
        assert_eq!(strip_query_param("?proxy%5Fkey=x&a=1", "proxy_key"), "?a=1");
        assert_eq!(strip_query_param("?a=1&&proxy_key=x&", "proxy_key"), "?a=1");
        assert_eq!(strip_query_param("?proxy_key", "proxy_key"), "");
        assert_eq!(
            strip_query_param("?proxy%ZZkey=x&a=1", "proxy_key"),
            "?proxy%ZZkey=x&a=1"
        );
    }

    #[test]
    fn malformed_path_encoding_is_rejected() {
        let url = parse("http://localhost:3000/%E0%A4%A");
        assert!(build_target_path(&url, false).is_err());
    }

    #[test]
    fn request_url_parses_absolute_and_origin_forms() {
        let absolute =
            parse_request_url(&Uri::from_static("http://localhost:3000/health?a=1")).unwrap();
        assert_eq!(absolute.path(), "/health");
        assert_eq!(absolute.query(), Some("a=1"));

        let origin =
            parse_request_url(&Uri::from_static("/https%3A%2F%2Fexample.com%2F?a=1")).unwrap();
        assert_eq!(origin.path(), "/https%3A%2F%2Fexample.com%2F");
        assert_eq!(origin.query(), Some("a=1"));
    }

    #[test]
    fn proxy_headers_strip_hop_by_hop_proxy_credentials_and_infra_headers() {
        let mut original = HeaderMap::new();
        for (name, value) in [
            ("origin", "https://client.example"),
            ("authorization", "Bearer user-token"),
            ("cookie", "session=abc"),
            ("x-proxy-key", "proxy-secret"),
            ("proxy-authorization", "Bearer proxy-secret"),
            ("x-forwarded-for", "203.0.113.5"),
            ("cf-connecting-ip", "203.0.113.5"),
            ("connection", "keep-alive"),
            ("content-length", "10"),
            ("x-remove-origin", "true"),
        ] {
            original.insert(name, HeaderValue::from_static(value));
        }
        let config = test_config(&[]);
        let result = build_proxy_headers(&original, &config);
        assert!(result.get("origin").is_none());
        assert!(result.get("x-proxy-key").is_none());
        assert!(result.get("proxy-authorization").is_none());
        assert!(result.get("x-forwarded-for").is_none());
        assert!(result.get("cf-connecting-ip").is_none());
        assert!(result.get("connection").is_none());
        assert!(result.get("content-length").is_none());
        assert!(result.get("x-remove-origin").is_none());
        assert_eq!(result.get("authorization").unwrap(), "Bearer user-token");
        assert_eq!(result.get("cookie").unwrap(), "session=abc");
        assert!(result.get("user-agent").is_some());
        assert!(result.get("accept").is_some());
        assert_eq!(result.get("accept-encoding").unwrap(), "gzip, deflate, br");
    }

    #[test]
    fn proxy_headers_honor_remove_origin_and_drop_headers() {
        let config = test_config(&[
            ("DROP_HEADERS", "X-Internal, x-secret"),
            ("REMOVE_ORIGIN_HEADER", "true"),
        ]);
        let mut original = HeaderMap::new();
        for (name, value) in [
            ("origin", "https://client.example"),
            ("x-internal", "1"),
            ("x-secret", "2"),
            ("x-keep", "3"),
        ] {
            original.insert(name, HeaderValue::from_static(value));
        }
        let result = build_proxy_headers(&original, &config);
        assert!(result.get("origin").is_none());
        assert!(result.get("x-internal").is_none());
        assert!(result.get("x-secret").is_none());
        assert_eq!(result.get("x-keep").unwrap(), "3");
    }

    #[test]
    fn proxy_headers_strip_connection_nominated_and_infrastructure_fields() {
        let mut original = HeaderMap::new();
        for (name, value) in [
            ("origin", "https://client.example"),
            ("authorization", "Bearer upstream-token"),
            ("cookie", "session=abc"),
            ("k-proxy-request", "internal-route-marker"),
            ("cdn-loop", "cdn.example.net"),
            ("x-forwarded-for", "203.0.113.5"),
            ("x-forwarded-host", "proxy.internal"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-port", "443"),
            ("x-real-ip", "203.0.113.5"),
            ("forwarded", "for=203.0.113.5"),
            ("proxy-connection", "keep-alive"),
            ("connection", "X-Custom-Hop, Keep-Alive"),
            ("x-custom-hop", "hop-value"),
            ("x-business-header", "business-value"),
        ] {
            original.insert(name, HeaderValue::from_static(value));
        }
        let config = test_config(&[]);
        let result = build_proxy_headers(&original, &config);
        for name in [
            "k-proxy-request",
            "cdn-loop",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "x-real-ip",
            "forwarded",
            "proxy-connection",
            "connection",
            "x-custom-hop",
        ] {
            assert!(result.get(name).is_none(), "{name} must not be forwarded");
        }
        assert_eq!(
            result.get("authorization").unwrap(),
            "Bearer upstream-token"
        );
        assert_eq!(result.get("cookie").unwrap(), "session=abc");
        assert_eq!(result.get("x-business-header").unwrap(), "business-value");
    }

    #[test]
    fn proxy_headers_drop_headers_are_case_insensitive() {
        let config = test_config(&[("DROP_HEADERS", "X-Internal-Trace, X-Another")]);
        assert_eq!(config.drop_headers, vec!["x-internal-trace", "x-another"]);
        let mut original = HeaderMap::new();
        original.insert("x-internal-trace", HeaderValue::from_static("abc"));
        original.append(
            "X-INTERNAL-TRACE",
            HeaderValue::from_static("ignored-duplicate"),
        );
        original.insert("X-Another", HeaderValue::from_static("1"));
        original.insert("X-Keep", HeaderValue::from_static("2"));
        let result = build_proxy_headers(&original, &config);
        assert!(result.get("x-internal-trace").is_none());
        assert!(result.get("x-another").is_none());
        assert_eq!(result.get("x-keep").unwrap(), "2");
    }
    #[test]
    fn build_proxy_headers_preserves_multiple_request_header_values_and_connection_tokens() {
        let config = test_config(&[]);
        let mut original = HeaderMap::new();
        original.append("x-multi", HeaderValue::from_static("one"));
        original.append("x-multi", HeaderValue::from_static("two"));
        original.insert("connection", HeaderValue::from_static("X-Hop-Multi"));
        original.append("x-hop-multi", HeaderValue::from_static("must-drop"));
        original.append("cookie", HeaderValue::from_static("a=1"));
        original.append("cookie", HeaderValue::from_static("b=2"));

        let headers = build_proxy_headers(&original, &config);
        let multi: Vec<&str> = headers
            .get_all("x-multi")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            multi,
            vec!["one", "two"],
            "duplicate request headers must not overwrite"
        );
        let cookies: Vec<&str> = headers
            .get_all("cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["a=1", "b=2"]);
        assert!(headers.get("x-hop-multi").is_none());
        assert!(headers.contains_key(http::header::USER_AGENT));
        assert!(headers.contains_key(http::header::ACCEPT));
        assert!(headers.contains_key(http::header::ACCEPT_LANGUAGE));
        assert!(headers.contains_key(http::header::ACCEPT_ENCODING));
    }
}
