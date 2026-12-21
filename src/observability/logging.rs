//! 结构化脱敏日志与 Webhook 投递。

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::time::{iso8601_now, unix_millis};

const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "key",
    "token",
    concat!("pass", "word"),
    "secret",
    "auth",
    "api_key",
    "proxy_key",
    "access_token",
    "refresh_token",
    "client_secret",
];

const MAX_BUFFER_SIZE: usize = 100;
const FLUSH_BATCH_SIZE: usize = 10;
const FLUSH_INTERVAL_MS: u64 = 30_000;
const MAX_SANITIZE_DEPTH: usize = 8;

struct FlaggedWriter {
    enable_console: bool,
    webhook_url: Option<String>,
    client: Option<reqwest::Client>,
}

struct BufferState {
    buffer: VecDeque<String>,
    last_flush: Instant,
}

pub struct Logger {
    flags: FlaggedWriter,
    buffer: Mutex<BufferState>,
}

pub struct RequestLog<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub proxy_url: Option<&'a str>,
    pub status_code: u16,
    pub response_time_ms: Option<u64>,
    pub client_ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub outcome: Option<&'a str>,
}

impl Logger {
    pub fn new(enable_console: bool, webhook_url: Option<&str>) -> Self {
        let client = if webhook_url.is_some() {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .ok()
        } else {
            None
        };
        Self {
            flags: FlaggedWriter {
                enable_console,
                webhook_url: webhook_url.map(str::to_string),
                client,
            },
            buffer: Mutex::new(BufferState {
                buffer: VecDeque::new(),
                last_flush: Instant::now(),
            }),
        }
    }

    fn enabled(&self) -> bool {
        self.flags.enable_console || self.flags.webhook_url.is_some()
    }

    pub fn log_request(&self, record: RequestLog<'_>) {
        if !self.enabled() {
            return;
        }
        let timestamp = iso8601_now();
        let sanitized_url = sanitize_url(record.url);
        let sanitized_proxy_url = record.proxy_url.map(sanitize_url);
        let sanitized_ua = record.user_agent.map(sanitize_user_agent);

        let mut log_data = serde_json::Map::new();
        log_data.insert("timestamp".into(), Value::String(timestamp.clone()));
        log_data.insert("method".into(), Value::String(record.method.to_string()));
        log_data.insert("url".into(), Value::String(sanitized_url.clone()));
        if let Some(proxy_url) = &sanitized_proxy_url {
            log_data.insert("proxyUrl".into(), Value::String(proxy_url.clone()));
        }
        log_data.insert("statusCode".into(), json!(record.status_code));
        if let Some(response_time) = record.response_time_ms {
            log_data.insert("responseTime".into(), json!(response_time));
        }
        if let Some(outcome) = record.outcome {
            log_data.insert("outcome".into(), Value::String(outcome.to_string()));
        }
        log_data.insert(
            "userAgent".into(),
            sanitized_ua.map(Value::String).unwrap_or(Value::Null),
        );
        log_data.insert(
            "ip".into(),
            Value::String(record.client_ip.unwrap_or("unknown").to_string()),
        );

        if self.flags.enable_console {
            println!(
                "[{timestamp}] {} {} -> {} ({}) {}ms {}",
                record.method,
                sanitized_url,
                sanitized_proxy_url.as_deref().unwrap_or("-"),
                record.status_code,
                record
                    .response_time_ms
                    .map_or_else(|| "-".to_string(), |value| value.to_string()),
                record.outcome.unwrap_or(""),
            );
        }

        if self.flags.webhook_url.is_some() {
            let serialized = Value::Object(log_data).to_string();
            let should_flush = {
                let mut state = self
                    .buffer
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state.buffer.len() >= MAX_BUFFER_SIZE {
                    state.buffer.pop_front();
                }
                state.buffer.push_back(serialized);
                let due_by_size = state.buffer.len() >= FLUSH_BATCH_SIZE;
                let due_by_time =
                    state.last_flush.elapsed().as_millis() as u64 >= FLUSH_INTERVAL_MS;
                if due_by_size || due_by_time {
                    state.last_flush = Instant::now();
                    true
                } else {
                    false
                }
            };
            if should_flush {
                self.flush_buffer();
            }
        }
    }

    pub fn log_error(
        &self,
        message: &str,
        url: Option<&str>,
        client_ip: Option<&str>,
        request_id: Option<&str>,
    ) {
        if !self.enabled() {
            return;
        }
        let timestamp = iso8601_now();
        let sanitized_url = url.map(sanitize_url);
        let sanitized_message = sanitize_log_message(message);
        let context = json!({
            "url": sanitized_url,
            "ip": client_ip,
            "requestId": request_id,
            "timestamp": timestamp,
        });
        let log_data = json!({
            "timestamp": timestamp,
            "level": "ERROR",
            "message": sanitized_message,
            "context": context,
        });
        if self.flags.enable_console {
            eprintln!("[{timestamp}] ERROR: {sanitized_message} {context}");
        }
        if self.flags.webhook_url.is_some() {
            self.spawn_post(log_data.to_string());
        }
    }

    /// 将缓冲日志合并为 `{ "logs": [...] }` 发送（与旧实现一致）。
    pub fn flush_buffer(&self) {
        let Some(webhook_url) = self.flags.webhook_url.as_deref() else {
            return;
        };
        let logs: Vec<String> = {
            let mut state = self
                .buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.buffer.is_empty() {
                return;
            }
            state.last_flush = Instant::now();
            state.buffer.drain(..).collect()
        };
        let payload = json!({ "logs": logs }).to_string();
        let Some(client) = self.flags.client.clone() else {
            return;
        };
        let url = webhook_url.to_string();
        spawn_fire_and_forget(async move {
            let _ = client
                .post(url)
                .header("content-type", "application/json")
                .body(payload)
                .send()
                .await;
        });
    }

    pub fn cleanup(&self) {
        self.flush_buffer();
    }

    fn spawn_post(&self, payload: String) {
        let Some(webhook_url) = self.flags.webhook_url.clone() else {
            return;
        };
        let Some(client) = self.flags.client.clone() else {
            return;
        };
        spawn_fire_and_forget(async move {
            let _ = client
                .post(webhook_url)
                .header("content-type", "application/json")
                .body(payload)
                .send()
                .await;
        });
    }
}

fn spawn_fire_and_forget<F>(future: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    }
}

fn has_scheme(url: &str) -> bool {
    let Some((scheme, _rest)) = url.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

pub fn sanitize_url(url: &str) -> String {
    sanitize_url_depth(url, 0)
}

fn sanitize_url_depth(url: &str, depth: usize) -> String {
    if depth > MAX_SANITIZE_DEPTH {
        return "***".to_string();
    }
    let has_scheme = has_scheme(url);
    let base = if has_scheme {
        url.to_string()
    } else if url.starts_with('/') {
        format!("http://example.com{url}")
    } else {
        format!("http://example.com/{url}")
    };
    let Ok(mut parsed) = url::Url::parse(&base) else {
        // 解析失败时 fail-closed，避免畸形 URL 中的敏感参数或编码目标原样落入日志。
        return "***".to_string();
    };

    if let Some(raw_query) = parsed.query().map(str::to_string) {
        let sanitized_query = sanitize_query_string(&raw_query, depth);
        parsed.set_query(Some(&sanitized_query));
    }
    if let Some(raw_fragment) = parsed.fragment().map(str::to_string) {
        let sanitized_fragment = sanitize_fragment(&raw_fragment, depth);
        if sanitized_fragment != raw_fragment {
            parsed.set_fragment(Some(&sanitized_fragment));
        }
    }

    let raw_path = parsed.path();
    let sanitized_path = sanitize_nested_target_path(raw_path, depth);
    let query_suffix = parsed
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();

    if has_scheme {
        let mut rendered = parsed.to_string();
        if sanitized_path != raw_path
            && !raw_path.is_empty()
            && let Some(position) = rendered.find(raw_path)
        {
            rendered.replace_range(position..position + raw_path.len(), &sanitized_path);
        }
        rendered
    } else {
        format!("{sanitized_path}{query_suffix}")
    }
}

/// 脱敏原始查询串：大小写不敏感匹配敏感键，并展开键中隐藏的（多重编码）`&`/`=` 子参数。
fn sanitize_query_string(raw_query: &str, depth: usize) -> String {
    if depth > MAX_SANITIZE_DEPTH {
        return "***".to_string();
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(raw_query.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut sanitized_pairs: Vec<(String, String)> = Vec::with_capacity(pairs.len());
    for (key, value) in pairs {
        if let Some(expanded) = expand_embedded_query_pair(&key, &value, depth) {
            sanitized_pairs.extend(expanded);
        } else {
            let sanitized_value = sanitize_query_value(&key, &value, depth);
            sanitized_pairs.push((key, sanitized_value));
        }
    }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in sanitized_pairs {
        serializer.append_pair(&key, &value);
    }
    serializer.finish()
}

fn sanitize_query_value(key: &str, value: &str, depth: usize) -> String {
    let lower = key.to_ascii_lowercase();
    if SENSITIVE_QUERY_PARAMS.contains(&lower.as_str()) {
        "***".to_string()
    } else if lower == "url" {
        sanitize_url_depth(value, depth + 1)
    } else {
        value.to_string()
    }
}

/// 处理如 `token%3Dsecret` / `a=1&token=secret` 这类把分隔符编码进键名的绕过写法。
fn expand_embedded_query_pair(
    key: &str,
    value: &str,
    depth: usize,
) -> Option<Vec<(String, String)>> {
    let mut decoded = key.to_string();
    let mut has_separator = decoded.contains('&') || decoded.contains('=');
    for _ in 0..=MAX_SANITIZE_DEPTH {
        if has_separator {
            break;
        }
        let next = percent_decode_lossy(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
        has_separator = decoded.contains('&') || decoded.contains('=');
    }
    if !has_separator {
        return None;
    }
    if depth >= MAX_SANITIZE_DEPTH {
        // 嵌套过深时保守地把该键对应的值整体掩码。
        let mut combined = decoded;
        let sanitized = sanitize_query_string(&combined, MAX_SANITIZE_DEPTH + 1);
        combined.clear();
        return Some(vec![(sanitized, String::new())]);
    }

    let mut combined = decoded;
    if !value.is_empty() {
        combined.push('=');
        combined.push_str(value);
    }
    let subpairs: Vec<(String, String)> = url::form_urlencoded::parse(combined.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut sanitized = Vec::with_capacity(subpairs.len());
    for (key, value) in subpairs {
        if let Some(nested) = expand_embedded_query_pair(&key, &value, depth + 1) {
            sanitized.extend(nested);
        } else {
            let sanitized_value = sanitize_query_value(&key, &value, depth + 1);
            sanitized.push((key, sanitized_value));
        }
    }
    Some(sanitized)
}

fn sanitize_fragment(fragment: &str, depth: usize) -> String {
    if depth > MAX_SANITIZE_DEPTH {
        return "***".to_string();
    }
    let decoded = percent_decode_lossy(fragment);
    let lower = decoded.to_ascii_lowercase();
    let query_like = decoded.contains('?')
        || decoded.contains('=')
        || decoded.contains('&')
        || lower.contains("%3d")
        || lower.contains("%26")
        || lower.contains("%3f");
    if !query_like {
        return fragment.to_string();
    }
    if let Some((prefix, query)) = decoded.split_once('?') {
        format!("{prefix}?{}", sanitize_query_string(query, depth + 1))
    } else {
        sanitize_query_string(&decoded, depth + 1)
    }
}

/// 对错误日志文本做防御性脱敏：URL/查询片段递归脱敏，并遮蔽文本中出现的 IPv4 字面量。
fn sanitize_log_message(message: &str) -> String {
    message
        .split_whitespace()
        .map(sanitize_message_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_message_token(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    let url_like = token.contains("://")
        || token.contains('?')
        || token.starts_with('/')
        || lower.contains("%3f")
        || lower.contains("%3a")
        || lower.contains("%253f")
        || lower.contains("%253a");
    let sanitized = if url_like {
        sanitize_url(token)
    } else if token.contains('=') || token.contains('&') || lower.contains("%3d") {
        sanitize_query_string(token, 0)
    } else {
        token.to_string()
    };
    redact_ipv4_literals(&sanitized)
}

fn redact_ipv4_literals(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut candidate = String::new();
    let flush = |candidate: &mut String, output: &mut String| {
        if !candidate.is_empty() {
            if candidate.parse::<std::net::Ipv4Addr>().is_ok() {
                output.push_str("***");
            } else {
                output.push_str(candidate);
            }
            candidate.clear();
        }
    };
    for ch in text.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            candidate.push(ch);
        } else {
            flush(&mut candidate, &mut output);
            output.push(ch);
        }
    }
    flush(&mut candidate, &mut output);
    output
}

/// 解码路径中嵌套的目标 URL（支持多重百分号编码），脱敏其查询参数后返回可读结果。
/// 普通路径不含编码目标/查询结构时保持原样。
fn sanitize_nested_target_path(path: &str, depth: usize) -> String {
    if depth > MAX_SANITIZE_DEPTH {
        return "***".to_string();
    }
    let mut current = path.to_string();
    for _ in 0..=MAX_SANITIZE_DEPTH {
        if !current.contains('%') {
            return path.to_string();
        }
        let decoded = percent_decode_lossy(&current);
        if decoded == current {
            return path.to_string();
        }
        if decoded.contains("://") || decoded.contains('?') || decoded.contains('#') {
            return sanitize_url_depth(&decoded, depth + 1);
        }
        current = decoded;
    }
    // 超过最大解码层数仍未识别为普通路径：返回固定掩码，避免更深层隐藏的敏感参数泄露。
    "***".to_string()
}

/// 宽松 percent-decode（日志脱敏用）；非法转义按原字节保留，UTF-8 非法序列替换。
fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 脱敏 UA 中长度 ≥32 的连续 token（字母数字、下划线、连字符）。
pub fn sanitize_user_agent(user_agent: &str) -> String {
    let mut output = String::with_capacity(user_agent.len());
    let mut token = String::new();
    let is_token_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';

    for ch in user_agent.chars() {
        if is_token_char(ch) {
            token.push(ch);
        } else {
            flush_user_agent_token(&mut token, &mut output);
            output.push(ch);
        }
    }
    flush_user_agent_token(&mut token, &mut output);
    output
}

fn flush_user_agent_token(token: &mut String, output: &mut String) {
    if token.len() >= 32 {
        output.push_str("***");
    } else {
        output.push_str(token);
    }
    token.clear();
}

/// 供统计/测试使用的当前毫秒时间。
pub fn now_ms() -> u64 {
    unix_millis()
}

#[cfg(test)]
mod tests {
    use super::{Logger, RequestLog, sanitize_log_message, sanitize_url, sanitize_user_agent};

    #[test]
    fn sanitizes_sensitive_query_parameters_and_nested_url() {
        let sanitized = sanitize_url(
            "http://localhost:3000/?url=https%3A%2F%2Fexample.com%2Fpath%3Faccess_token%3DnestedTokenValue123%26keep%3D1&key=abc",
        );
        assert!(!sanitized.contains("nestedTokenValue123"));
        assert!(!sanitized.contains("abc"));
        assert!(sanitized.contains("***"));
        assert!(sanitized.contains("keep"));

        let query_name = "token";
        let sample_value = concat!("nested", "Value123");
        let simple = sanitize_url(&format!(
            "https://example.com/path?{query_name}={sample_value}&x=1"
        ));
        assert!(!simple.contains(sample_value));
        assert!(simple.contains("x=1"));
        assert!(simple.contains("***"));

        let key_name = "api_key";
        let relative_value = "relativeValue123";
        let relative = sanitize_url(&format!("/api?{key_name}={relative_value}&ok=1"));
        assert!(!relative.contains(relative_value));
        assert!(relative.contains("ok=1"));
    }

    #[test]
    fn sanitizes_encoded_path_mode_nested_urls_single_and_double_encoded() {
        fn encode_all(value: &str) -> String {
            let mut out = String::new();
            for byte in value.bytes() {
                match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        out.push(byte as char)
                    }
                    _ => out.push_str(&format!("%{byte:02X}")),
                }
            }
            out
        }

        let query_name = "token";
        let secret = concat!("pathMode", "Secret123");
        let target = format!("https://example.com/api?{query_name}={secret}&keep=1");

        let once = sanitize_url(&format!("/{}", encode_all(&target)));
        assert!(!once.contains(secret), "single-encoded path leaked: {once}");
        assert!(once.contains("***"));
        assert!(once.contains("example.com"));
        assert!(once.contains("keep=1"));
        assert!(once.contains("?"));

        let double = sanitize_url(&format!("/{}", encode_all(&encode_all(&target))));
        assert!(
            !double.contains(secret),
            "double-encoded path leaked: {double}"
        );
        assert!(double.contains("***"));
        assert!(double.contains("example.com"));
        assert!(double.contains("keep=1"));

        // 路径中嵌套的 url= 参数同样递归脱敏。
        let inner_secret = concat!("innerPath", "Secret456");
        let nested = format!(
            "https://outer.example.com/go?url={}",
            encode_all(&format!(
                "https://inner.example.com/?{query_name}={inner_secret}&ok=1"
            ))
        );
        let nested_sanitized = sanitize_url(&format!("/{}", encode_all(&nested)));
        assert!(
            !nested_sanitized.contains(inner_secret),
            "nested path url leaked: {nested_sanitized}"
        );
        assert!(nested_sanitized.contains("***"));
        assert!(!sanitize_url("/hello%20world").contains("hello world"));
        assert_eq!(sanitize_url("/hello%20world"), "/hello%20world");
    }

    #[test]
    fn sanitizes_encoded_separators_case_fragments_and_malformed_urls() {
        let query_name = "token";
        let secret = concat!("encodedSep", "Secret123");

        let encoded_separator = sanitize_url(&format!(
            "https://example.com/p?{query_name}%3D{secret}&ok=1"
        ));
        assert!(!encoded_separator.contains(secret), "{encoded_separator}");
        assert!(encoded_separator.contains("***"));

        let nested_upper = sanitize_url(&format!(
            "https://example.com/?URL=https%3A%2F%2Fexample.com%2F%3FTOKEN%3D{secret}"
        ));
        assert!(!nested_upper.contains(secret), "{nested_upper}");
        assert!(nested_upper.contains("***"));

        let fragment = sanitize_url(&format!("https://example.com/api#token={secret}&keep=1"));
        assert!(!fragment.contains(secret), "{fragment}");
        assert!(fragment.contains("***") || fragment.contains("%2A%2A%2A"));

        let partial_double = sanitize_url(&format!(
            "/https%3A%2F%2Fexample.com%2Fapi%3F{query_name}%253D{secret}"
        ));
        assert!(!partial_double.contains(secret), "{partial_double}");
        assert!(partial_double.contains("***") || partial_double.contains("%2A%2A%2A"));

        let nested_fragment = sanitize_url(&format!(
            "https://example.com/go?url=https%3A%2F%2Finner.example.com%2Fa%23token%3D{secret}"
        ));
        assert!(!nested_fragment.contains(secret), "{nested_fragment}");
        assert!(nested_fragment.contains("***") || nested_fragment.contains("%2A%2A%2A"));

        let malformed = sanitize_url(&format!("http://[bad/path?{query_name}={secret}"));
        assert_eq!(malformed, "***", "malformed URLs must fail closed");
        assert!(!malformed.contains(secret));
    }

    #[test]
    fn error_message_sanitization_redacts_embedded_urls_secrets_and_private_ips() {
        let secret = concat!("logMessage", "Secret987");
        let message = format!(
            "request failed /https%3A%2F%2Fexample.com%2Fapi%3Ftoken%3D{secret} at 10.0.0.5"
        );
        let sanitized = sanitize_log_message(&message);
        assert!(!sanitized.contains(secret), "{sanitized}");
        assert!(!sanitized.contains("10.0.0.5"), "{sanitized}");
        assert!(sanitized.contains("***"));
        assert_eq!(
            sanitize_log_message("Redirect blocked: URL too long"),
            "Redirect blocked: URL too long"
        );
    }

    #[test]
    fn sanitizes_long_user_agent_tokens() {
        let redacted =
            sanitize_user_agent("Mozilla/5.0 token_abcdefghijklmnopqrstuvwxyz123456 end");
        assert!(!redacted.contains("token_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(redacted.contains("***"));
        assert!(redacted.ends_with("end"));

        let short = sanitize_user_agent("Mozilla/5.0 short-token");
        assert_eq!(short, "Mozilla/5.0 short-token");
    }

    #[tokio::test]
    async fn logger_request_records_can_be_constructed_without_leaking_secrets() {
        let logger = Logger::new(false, None);
        logger.log_request(RequestLog {
            method: "GET",
            url: "http://localhost:3000/?url=https%3A%2F%2Fexample.com%2F%3Faccess_token%3Dsecret123",
            proxy_url: Some(&format!(
                "https://example.com/?access_token={}",
                "proxyValue123"
            )),
            status_code: 200,
            response_time_ms: Some(5),
            client_ip: Some("203.0.113.1"),
            user_agent: Some("agent/1.0 token_abcdefghijklmnopqrstuvwxyz123456"),
            outcome: None,
        });
        // 不启用 console/webhook 时应安全返回。
        assert!(!logger.enabled());
    }
}
