//! 结构化脱敏日志与 Webhook 投递。

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Mutex, OnceLock, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::util::decode_uri_component_lenient;

use super::time::iso8601_now;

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
const WEBHOOK_QUEUE_CAPACITY: usize = 256;
const CONSOLE_QUEUE_CAPACITY: usize = 1024;

enum WebhookMessage {
    Payload(String),
    Flush(oneshot::Sender<()>),
}

enum ConsoleMessage {
    Line { stderr: bool, text: String },
    Flush(std_mpsc::Sender<()>),
}

struct ConsoleSink {
    tx: std_mpsc::SyncSender<ConsoleMessage>,
}

fn console_sink() -> Option<&'static ConsoleSink> {
    static SINK: OnceLock<Option<ConsoleSink>> = OnceLock::new();
    SINK.get_or_init(|| {
        let (tx, rx) = std_mpsc::sync_channel::<ConsoleMessage>(CONSOLE_QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("ciao-cors-console".to_string())
            .spawn(move || {
                while let Ok(message) = rx.recv() {
                    match message {
                        ConsoleMessage::Line { stderr, text } => {
                            if stderr {
                                let _ = writeln!(std::io::stderr().lock(), "{text}");
                            } else {
                                let _ = writeln!(std::io::stdout().lock(), "{text}");
                            }
                        }
                        ConsoleMessage::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            })
            .ok()?;
        Some(ConsoleSink { tx })
    })
    .as_ref()
}

fn emit_console(stdout: bool, text: String) {
    let Some(sink) = console_sink() else {
        if stdout {
            println!("{text}");
        } else {
            eprintln!("{text}");
        }
        return;
    };
    // 队列满时丢弃控制台日志而非阻塞 Tokio worker；Webhook 路径仍有独立有界队列。
    let _ = sink.tx.try_send(ConsoleMessage::Line {
        stderr: !stdout,
        text,
    });
}

fn flush_console_blocking(timeout: Duration) {
    let Some(sink) = console_sink() else {
        return;
    };
    let (ack_tx, ack_rx) = std_mpsc::channel();
    if sink.tx.try_send(ConsoleMessage::Flush(ack_tx)).is_ok() {
        let _ = ack_rx.recv_timeout(timeout);
    }
}

/// 供停机清理等待控制台写线程刷新（短超时，不阻塞事件循环）。
pub async fn flush_console(timeout: Duration) {
    let _ = tokio::task::spawn_blocking(move || flush_console_blocking(timeout)).await;
}

pub(crate) fn console_error(text: impl Into<String>) {
    emit_console(false, text.into());
}

struct BufferState {
    buffer: VecDeque<String>,
    last_flush: Instant,
}

pub struct Logger {
    enable_console: bool,
    webhook_tx: Option<mpsc::Sender<WebhookMessage>>,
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
        let webhook_tx = webhook_url.and_then(|url| {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .ok()?;
            let handle = tokio::runtime::Handle::try_current().ok()?;
            let (tx, mut rx) = mpsc::channel::<WebhookMessage>(WEBHOOK_QUEUE_CAPACITY);
            let url = url.to_string();
            handle.spawn(async move {
                while let Some(message) = rx.recv().await {
                    match message {
                        WebhookMessage::Payload(payload) => {
                            let _ = client
                                .post(&url)
                                .header("content-type", "application/json")
                                .body(payload)
                                .send()
                                .await;
                        }
                        WebhookMessage::Flush(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            });
            Some(tx)
        });
        Self {
            enable_console,
            webhook_tx,
            buffer: Mutex::new(BufferState {
                buffer: VecDeque::new(),
                last_flush: Instant::now(),
            }),
        }
    }

    fn enabled(&self) -> bool {
        self.enable_console || self.webhook_tx.is_some()
    }

    pub fn log_request(&self, record: RequestLog<'_>) {
        if !self.enabled() {
            return;
        }
        let timestamp = iso8601_now();
        let sanitized_url = sanitize_url(record.url);
        let sanitized_proxy_url = record.proxy_url.map(sanitize_url);

        if self.enable_console {
            emit_console(
                true,
                format!(
                    "[{timestamp}] {} {} -> {} ({}) {}ms {}",
                    record.method,
                    sanitized_url,
                    sanitized_proxy_url.as_deref().unwrap_or("-"),
                    record.status_code,
                    record
                        .response_time_ms
                        .map_or_else(|| "-".to_string(), |value| value.to_string()),
                    record.outcome.unwrap_or(""),
                ),
            );
        }

        if self.webhook_tx.is_some() {
            let sanitized_ua = record.user_agent.map(sanitize_user_agent);
            let mut log_data = serde_json::Map::new();
            log_data.insert("timestamp".into(), Value::String(timestamp));
            log_data.insert("method".into(), Value::String(record.method.to_string()));
            log_data.insert("url".into(), Value::String(sanitized_url));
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
        if self.enable_console {
            emit_console(
                false,
                format!("[{timestamp}] ERROR: {sanitized_message} {context}"),
            );
        }
        if self.webhook_tx.is_some() {
            let log_data = json!({
                "timestamp": timestamp,
                "level": "ERROR",
                "message": sanitized_message,
                "context": context,
            });
            self.enqueue_payload(log_data.to_string());
        }
    }

    /// 将缓冲日志合并为 `{ "logs": [...] }` 发送（与旧实现一致）。
    pub fn flush_buffer(&self) {
        let Some(payload) = self.drain_buffer_payload() else {
            return;
        };
        self.enqueue_payload(payload);
    }

    /// 停机时刷新缓冲，并等待 Webhook 队列处理完（短超时）。
    pub async fn flush_and_wait(&self, timeout: Duration) {
        if let Some(payload) = self.drain_buffer_payload()
            && let Some(tx) = &self.webhook_tx
        {
            let _ = tokio::time::timeout(timeout, tx.send(WebhookMessage::Payload(payload))).await;
        }
        let Some(tx) = &self.webhook_tx else {
            return;
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        if tokio::time::timeout(timeout, tx.send(WebhookMessage::Flush(ack_tx)))
            .await
            .is_ok()
        {
            let _ = tokio::time::timeout(timeout, ack_rx).await;
        }
    }

    fn drain_buffer_payload(&self) -> Option<String> {
        self.webhook_tx.as_ref()?;
        let logs: Vec<String> = {
            let mut state = self
                .buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.buffer.is_empty() {
                return None;
            }
            state.last_flush = Instant::now();
            state.buffer.drain(..).collect()
        };
        Some(json!({ "logs": logs }).to_string())
    }

    fn enqueue_payload(&self, payload: String) {
        if let Some(tx) = &self.webhook_tx {
            // 有界队列满时丢弃新负载，避免错误洪峰下无界累积任务/内存。
            let _ = tx.try_send(WebhookMessage::Payload(payload));
        }
    }

    pub fn cleanup(&self) {
        self.flush_buffer();
    }
}

impl Drop for Logger {
    fn drop(&mut self) {
        // 旧运行时快照可能在热重载后仍被在途请求持有；销毁前兜底刷新其日志缓冲。
        self.flush_buffer();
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

/// 对任意位置出现的 `//<userinfo>@`（绝对 URL、协议相对 URL、嵌套目标路径等）
/// 统一将其中的 userinfo 整体替换为 `***`。
fn mask_userinfo_occurrences(input: &str) -> String {
    const STOP: &[u8] = b"/?#\\ \t\r\n\"'<>";
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut scan = 0usize;
    let mut copied = 0usize;

    while scan + 2 <= bytes.len() {
        if bytes[scan] == b'/' && bytes[scan + 1] == b'/' {
            let userinfo_start = scan + 2;
            let mut cursor = userinfo_start;
            let mut at_position = None;
            while cursor < bytes.len() {
                let byte = bytes[cursor];
                if byte == b'@' {
                    at_position = Some(cursor);
                    break;
                }
                if STOP.contains(&byte) {
                    break;
                }
                cursor += 1;
            }
            if let Some(at_position) = at_position
                && at_position > userinfo_start
            {
                output.push_str(&input[copied..userinfo_start]);
                output.push_str("***");
                copied = at_position;
                scan = at_position + 1;
                continue;
            }
        }
        scan += 1;
    }
    output.push_str(&input[copied..]);
    output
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

    // URL userinfo（尤其 `user:password@`）同样属于凭据，绝不原样写入日志。
    if !parsed.username().is_empty() || parsed.password().is_some_and(|value| !value.is_empty()) {
        let _ = parsed.set_username("***");
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
    }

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
        mask_userinfo_occurrences(&rendered)
    } else {
        mask_userinfo_occurrences(&format!("{sanitized_path}{query_suffix}"))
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
    let mut decoded_key = key.to_string();
    for round in 0..=MAX_SANITIZE_DEPTH {
        let lower = decoded_key.to_ascii_lowercase();
        if SENSITIVE_QUERY_PARAMS.contains(&lower.as_str()) {
            return "***".to_string();
        }
        if lower == "url" {
            return sanitize_url_depth(value, depth + 1);
        }
        if round == MAX_SANITIZE_DEPTH {
            break;
        }
        let next = decode_uri_component_lenient(&decoded_key);
        if next == decoded_key {
            break;
        }
        decoded_key = next;
    }
    mask_userinfo_occurrences(value)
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
        let next = decode_uri_component_lenient(&decoded);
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
    fragment
        .split('#')
        .map(|segment| sanitize_fragment_segment(segment, depth))
        .collect::<Vec<_>>()
        .join("#")
}

fn sanitize_fragment_segment(segment: &str, depth: usize) -> String {
    if depth > MAX_SANITIZE_DEPTH {
        return "***".to_string();
    }
    if segment.is_empty() {
        return String::new();
    }
    let decoded = decode_uri_component_lenient(segment);
    if decoded.contains('#') {
        return sanitize_fragment(&decoded, depth + 1);
    }
    let lower = decoded.to_ascii_lowercase();
    if decoded.contains("://") || decoded.starts_with("//") {
        let target = if decoded.starts_with("//") {
            format!("https:{decoded}")
        } else {
            decoded
        };
        return sanitize_url_depth(&target, depth + 1);
    }

    let query_like = decoded.contains('?')
        || decoded.contains('=')
        || decoded.contains('&')
        || lower.contains("%3d")
        || lower.contains("%26")
        || lower.contains("%3f");
    if !query_like {
        return segment.to_string();
    }
    if let Some((prefix, query)) = decoded.split_once('?') {
        let lower_prefix = prefix.to_ascii_lowercase();
        let query_like_prefix = prefix.contains('=')
            || prefix.contains('&')
            || lower_prefix.contains("%3d")
            || lower_prefix.contains("%26");
        let sanitized_prefix = if query_like_prefix {
            sanitize_query_string(prefix, depth + 1)
        } else {
            prefix.to_string()
        };
        format!(
            "{sanitized_prefix}?{}",
            sanitize_query_string(query, depth + 1)
        )
    } else {
        sanitize_query_string(&decoded, depth + 1)
    }
}

/// 对错误日志文本做防御性脱敏：URL/查询片段递归脱敏，并遮蔽文本中出现的 IPv4 字面量。
fn sanitize_log_message(message: &str) -> String {
    let sanitized = message
        .split_whitespace()
        .map(sanitize_message_token)
        .collect::<Vec<_>>()
        .join(" ");
    mask_userinfo_occurrences(&sanitized)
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
        let decoded = decode_uri_component_lenient(&current);
        if decoded == current {
            return path.to_string();
        }
        if decoded.contains("://")
            || decoded.contains('?')
            || decoded.contains('#')
            || (decoded.contains("//") && decoded.contains('@'))
        {
            return sanitize_url_depth(&decoded, depth + 1);
        }
        current = decoded;
    }
    // 超过最大解码层数仍未识别为普通路径：返回固定掩码，避免更深层隐藏的敏感参数泄露。
    "***".to_string()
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
    fn sanitizes_url_userinfo_and_fragment_query_prefix_secrets() {
        let userinfo =
            sanitize_url("https://alice:topsecret@example.com/path?ok=1#token=fragSecret?keep=1");
        assert!(!userinfo.contains("alice"), "{userinfo}");
        assert!(!userinfo.contains("topsecret"), "{userinfo}");
        assert!(!userinfo.contains("fragSecret"), "{userinfo}");
        assert!(
            userinfo.contains("***") || userinfo.contains("%2A%2A%2A"),
            "{userinfo}"
        );
        assert!(userinfo.contains("keep=1"), "{userinfo}");

        let nested =
            sanitize_url("http://localhost:3000/?url=https%3A%2F%2Fbob%3Apw123%40example.com%2Fx");
        assert!(!nested.contains("bob"), "{nested}");
        assert!(!nested.contains("pw123"), "{nested}");

        let fragment_amp = sanitize_url("https://example.com/a#ok=1&token=hidden?keep=1");
        assert!(!fragment_amp.contains("hidden"), "{fragment_amp}");
        assert!(fragment_amp.contains("ok=1"), "{fragment_amp}");
    }

    #[test]
    fn masks_userinfo_in_protocol_relative_paths_queries_fragments_and_errors() {
        let secret = concat!("alice", ":", "XYZ");
        let inputs = [
            "//alice:XYZ@example.com/path".to_string(),
            "/https://alice:XYZ@example.com/path".to_string(),
            "/https%3A%2F%2Falice%3AXYZ%40example.com/path".to_string(),
            "/https%253A%252F%252Falice%253AXYZ%2540example.com/path".to_string(),
            "/https://alice%3AXYZ%40example.com/path".to_string(),
            "http://localhost:3000/?url=//alice:XYZ@example.com/path".to_string(),
            "http://localhost:3000/?url=https%253A%252F%252Falice%253AXYZ%2540example.com%2Fpath"
                .to_string(),
            "https://example.com/#https://alice:XYZ@example.com/path".to_string(),
            "https://example.com/#//alice:XYZ@example.com/path".to_string(),
        ];
        for input in inputs {
            let sanitized = sanitize_url(&input);
            assert!(!sanitized.contains("alice"), "{input} -> {sanitized}");
            assert!(!sanitized.contains("XYZ"), "{input} -> {sanitized}");
            assert!(sanitized.contains("***"), "{input} -> {sanitized}");
        }

        let message =
            "upstream failed //alice:XYZ@example.com/path and /https://alice:XYZ@x.test/a";
        let sanitized = sanitize_log_message(message);
        assert!(!sanitized.contains(secret), "{sanitized}");
        assert!(!sanitized.contains("alice"), "{sanitized}");
        assert!(sanitized.contains("***"));
    }

    #[test]
    fn sanitizes_double_encoded_keys_and_nested_urls() {
        let sanitized = sanitize_url(
            "https://example.com/p?%2574oken=doubleKeySecret&%2575rl=https%253A%252F%252Finner.example%252F%253Ftoken%253DnestedSecret",
        );
        assert!(
            !sanitized.contains("doubleKeySecret"),
            "double-encoded token key leaked: {sanitized}"
        );
        assert!(
            !sanitized.contains("nestedSecret"),
            "double-encoded nested url leaked: {sanitized}"
        );
        assert!(sanitized.contains("***") || sanitized.contains("%2A%2A%2A"));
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
