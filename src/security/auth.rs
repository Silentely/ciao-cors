//! 常量时间密钥比较与鉴权凭据提取。

use http::HeaderMap;
use subtle::{Choice, ConstantTimeEq};

/// 常量时间字符串比较：不因长度或首个不匹配字符提前返回。
///
/// 运行长度覆盖两侧最大值并混入长度差异，避免早退分支。
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let max_len = left.len().max(right.len());

    let mut diff = Choice::from(((left.len() ^ right.len()) != 0) as u8);
    for index in 0..max_len {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        let xor = left_byte ^ right_byte;
        // 将任意非零字节折叠为 1，零保持为 0，供 Choice 使用。
        let folded = ((xor | xor.wrapping_neg()) >> 7) & 1;
        diff |= Choice::from(folded);
    }

    bool::from(diff.ct_eq(&Choice::from(0u8)))
}

fn combined_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    // 使用 lossy UTF-8 而非丢弃 obs-text：存在但不可解析的凭据头必须按“不匹配”处理，
    // 不得回退到查询参数或下一个凭据来源。
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

/// 去除 `Proxy-Authorization` / `Authorization` 的 `Bearer ` 前缀（大小写不敏感）。
pub fn strip_bearer_prefix(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 6 && bytes[..6].eq_ignore_ascii_case(b"bearer") {
        // 前 6 字节已确认均为 ASCII，第 6 字节必为字符边界。
        let rest = &value[6..];
        let without_whitespace = rest.trim_start_matches(char::is_whitespace);
        if without_whitespace.len() < rest.len() {
            return without_whitespace;
        }
    }
    value
}

/// 提取代理访问密钥：优先 `X-Proxy-Key`，其次 `Proxy-Authorization`，最后查询参数。
pub fn extract_proxy_key(headers: &HeaderMap, query_key: Option<&str>) -> Option<String> {
    if let Some(value) = combined_header(headers, "x-proxy-key").filter(|value| !value.is_empty()) {
        return Some(value);
    }
    if let Some(value) =
        combined_header(headers, "proxy-authorization").filter(|value| !value.is_empty())
    {
        let stripped = strip_bearer_prefix(&value);
        if !stripped.is_empty() {
            return Some(stripped.to_string());
        }
    }
    query_key.map(ToOwned::to_owned)
}

/// 提取管理 API 密钥：优先 `Authorization: Bearer`，其次 `?key=`。
pub fn extract_management_key(headers: &HeaderMap, query_key: Option<&str>) -> Option<String> {
    if let Some(value) = combined_header(headers, "authorization") {
        let stripped = strip_bearer_prefix(&value);
        if !stripped.is_empty() {
            return Some(stripped.to_string());
        }
    }
    query_key.map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, extract_management_key, extract_proxy_key, strip_bearer_prefix};
    use http::{HeaderMap, HeaderValue};

    #[test]
    fn constant_time_comparison_handles_all_lengths_and_mismatches() {
        assert!(constant_time_eq("exact-secret-key", "exact-secret-key"));
        assert!(constant_time_eq("", ""));
        assert!(constant_time_eq("中文密钥", "中文密钥"));

        for candidate in ["exact", "exact-secret-key-extra", "exact-secret-keY", ""] {
            assert!(!constant_time_eq(candidate, "exact-secret-key"));
        }
    }

    #[test]
    fn bearer_prefix_stripping_matches_case_and_whitespace_rules() {
        assert_eq!(strip_bearer_prefix("Bearer abc"), "abc");
        assert_eq!(strip_bearer_prefix("bearer\tabc"), "abc");
        assert_eq!(strip_bearer_prefix("BEARER   abc"), "abc");
        assert_eq!(strip_bearer_prefix("Basic abc"), "Basic abc");
        assert_eq!(strip_bearer_prefix("Bearer"), "Bearer");
        assert_eq!(strip_bearer_prefix("Bearerabc"), "Bearerabc");
        assert_eq!(strip_bearer_prefix("Bearer "), "");
        assert_eq!(strip_bearer_prefix("中文密钥"), "中文密钥");
        assert_eq!(strip_bearer_prefix("bearer\t密钥"), "密钥");
    }

    #[test]
    fn proxy_key_extraction_keeps_legacy_precedence() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            extract_proxy_key(&headers, Some("query")),
            Some("query".to_string())
        );

        headers.insert("x-proxy-key", HeaderValue::from_static(""));
        headers.insert(
            "proxy-authorization",
            HeaderValue::from_static("Bearer header"),
        );
        assert_eq!(
            extract_proxy_key(&headers, Some("query")),
            Some("header".to_string())
        );

        headers.insert("x-proxy-key", HeaderValue::from_static("direct"));
        assert_eq!(
            extract_proxy_key(&headers, Some("query")),
            Some("direct".to_string())
        );

        let empty = HeaderMap::new();
        assert_eq!(extract_proxy_key(&empty, None), None);
        assert_eq!(extract_proxy_key(&empty, Some("")), Some(String::new()));
    }

    #[test]
    fn management_key_extraction_falls_back_to_query() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer admin"));
        assert_eq!(
            extract_management_key(&headers, Some("query")),
            Some("admin".to_string())
        );

        headers.insert("authorization", HeaderValue::from_static("admin-raw"));
        assert_eq!(
            extract_management_key(&headers, None),
            Some("admin-raw".to_string())
        );

        headers.insert("authorization", HeaderValue::from_static("Bearer "));
        assert_eq!(
            extract_management_key(&headers, Some("query")),
            Some("query".to_string())
        );
        assert_eq!(extract_management_key(&HeaderMap::new(), None), None);
    }
}
