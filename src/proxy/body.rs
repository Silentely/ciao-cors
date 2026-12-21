//! 请求体读取：转发前完成大小校验、全局内存预算入账，并保留可重放字节。
//!
//! 与旧实现一致，仅 POST/PUT/PATCH/DELETE 读取请求体；Content-Length 预检与
//! chunked/流式实时累加同时生效，恰好等于上限允许，超过立即中止。

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt;
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, Method};

use crate::limits::body_budget::{BodyBudget, BodyBudgetPermit};

const DEFAULT_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyReadError {
    TooLarge { max: usize },
    BudgetExceeded,
    TimedOut,
    ReadFailed,
}

impl BodyReadError {
    pub fn message(&self) -> String {
        match self {
            Self::TooLarge { max } => {
                format!("Request body too large. Maximum size: {max} bytes")
            }
            Self::BudgetExceeded => "Request body memory budget exceeded".to_string(),
            Self::TimedOut => "Request body timeout".to_string(),
            Self::ReadFailed => "Proxy error".to_string(),
        }
    }
}

pub fn method_has_body(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// 已校验请求体；持有全局预算许可直至请求生命周期结束。
pub struct RequestData {
    bytes: Bytes,
    _budget: Option<BodyBudgetPermit>,
}

impl RequestData {
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

impl std::fmt::Debug for RequestData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestData")
            .field("len", &self.bytes.len())
            .finish()
    }
}

fn parse_content_length(raw: &str) -> Option<u64> {
    let trimmed = raw.trim_start();
    let (negative, digits) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let mut end = 0;
    for (index, byte) in digits.bytes().enumerate() {
        if byte.is_ascii_digit() {
            end = index + 1;
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let value = digits[..end].parse::<u64>().ok()?;
    if negative && value > 0 {
        Some(0)
    } else {
        Some(value)
    }
}

/// 读取并校验请求体。
pub async fn process_request_body(
    body: Body,
    headers: &HeaderMap,
    method: &Method,
    max_body_size: usize,
    budget: &Arc<BodyBudget>,
) -> Result<Option<RequestData>, BodyReadError> {
    process_request_body_with_timeout(
        body,
        headers,
        method,
        max_body_size,
        budget,
        DEFAULT_BODY_IDLE_TIMEOUT,
    )
    .await
}

/// 读取并校验请求体，逐块等待超时由 `idle_timeout` 约束。
///
/// 预算按实际收到的字节增量预留，不按未验证的 `Content-Length` 预占，
/// 避免空连接耗尽全局预算；多块合并期间临时按 2x 计入合并峰值。
pub async fn process_request_body_with_timeout(
    body: Body,
    headers: &HeaderMap,
    method: &Method,
    max_body_size: usize,
    budget: &Arc<BodyBudget>,
    idle_timeout: Duration,
) -> Result<Option<RequestData>, BodyReadError> {
    if !method_has_body(method) {
        return Ok(None);
    }

    let declared_size = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_content_length);

    if let Some(size) = declared_size
        && usize::try_from(size).is_ok_and(|size| size > max_body_size)
    {
        return Err(BodyReadError::TooLarge { max: max_body_size });
    }

    let mut reserved_body_bytes = 0usize;
    let mut permit: Option<BodyBudgetPermit> = None;

    let mut stream = body.into_data_stream();
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut total_bytes = 0usize;

    loop {
        let item = match tokio::time::timeout(idle_timeout, stream.next()).await {
            Ok(item) => item,
            Err(_) => return Err(BodyReadError::TimedOut),
        };
        let Some(item) = item else {
            break;
        };
        let chunk = item.map_err(|_| BodyReadError::ReadFailed)?;
        if chunk.is_empty() {
            continue;
        }
        let next_total = total_bytes
            .checked_add(chunk.len())
            .ok_or(BodyReadError::TooLarge { max: max_body_size })?;
        if next_total > max_body_size {
            return Err(BodyReadError::TooLarge { max: max_body_size });
        }

        if next_total > reserved_body_bytes {
            let additional = next_total - reserved_body_bytes;
            match permit.as_mut() {
                Some(existing) => {
                    if !existing.try_grow(additional) {
                        return Err(BodyReadError::BudgetExceeded);
                    }
                }
                None => {
                    permit = Some(
                        budget
                            .try_reserve(additional)
                            .ok_or(BodyReadError::BudgetExceeded)?,
                    );
                }
            }
            reserved_body_bytes = next_total;
        }

        total_bytes = next_total;
        chunks.push(chunk);
    }

    if total_bytes == 0 {
        return Ok(None);
    }

    let bytes = if chunks.len() == 1 {
        chunks.pop().expect("single chunk")
    } else {
        // 合并前临时按 total_bytes 再预留一份，覆盖 chunks 与新连续缓冲区峰值。
        let merge_permit = budget
            .try_reserve(total_bytes)
            .ok_or(BodyReadError::BudgetExceeded)?;
        let mut buffer = Vec::with_capacity(total_bytes);
        for chunk in chunks {
            buffer.extend_from_slice(&chunk);
        }
        drop(merge_permit);
        Bytes::from(buffer)
    };

    Ok(Some(RequestData {
        bytes,
        _budget: permit,
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        BodyReadError, parse_content_length, process_request_body,
        process_request_body_with_timeout,
    };
    use crate::limits::body_budget::BodyBudget;
    use axum::body::Body;
    use bytes::Bytes;
    use futures_util::StreamExt;
    use futures_util::stream;
    use http::header::CONTENT_LENGTH;
    use http::{HeaderMap, HeaderValue, Method};
    use std::io;

    fn headers_with_length(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn content_length_parser_matches_parse_int_prefix() {
        assert_eq!(parse_content_length("2048"), Some(2048));
        assert_eq!(parse_content_length(" 123abc"), Some(123));
        assert_eq!(parse_content_length("abc"), None);
        assert_eq!(parse_content_length(""), None);
        assert_eq!(parse_content_length("-5"), Some(0));
    }

    #[tokio::test]
    async fn content_length_precheck_rejects_before_reading() {
        let budget = BodyBudget::new(0);
        let result = process_request_body(
            Body::empty(),
            &headers_with_length("2048"),
            &Method::POST,
            1024,
            &budget,
        )
        .await;
        assert_eq!(result.unwrap_err(), BodyReadError::TooLarge { max: 1024 });
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn streamed_body_accepts_exact_limit_and_rejects_overflow() {
        let budget = BodyBudget::new(0);
        let chunk_size = 8 * 1024;
        let limit = 12 * chunk_size;

        let make_body = move |count: usize| {
            let chunk_size = chunk_size;
            Body::from_stream(stream::iter(
                (0..count).map(move |_| Ok::<Bytes, io::Error>(Bytes::from(vec![0u8; chunk_size]))),
            ))
        };

        let accepted = process_request_body(
            make_body(12),
            &HeaderMap::new(),
            &Method::POST,
            limit,
            &budget,
        )
        .await
        .expect("exact limit accepted")
        .expect("body present");
        assert_eq!(accepted.bytes().len(), limit);
        assert_eq!(budget.used(), limit);
        drop(accepted);
        assert_eq!(budget.used(), 0);

        let rejected = process_request_body(
            make_body(13),
            &HeaderMap::new(),
            &Method::POST,
            limit,
            &budget,
        )
        .await;
        assert_eq!(
            rejected.unwrap_err(),
            BodyReadError::TooLarge { max: limit }
        );
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn body_budget_is_enforced_and_released_on_all_paths() {
        let budget = BodyBudget::new(10);
        let ten = Bytes::from(vec![b'a'; 10]);
        let body = Body::from(ten.clone());
        let accepted = process_request_body(body, &HeaderMap::new(), &Method::PUT, 100, &budget)
            .await
            .expect("within budget")
            .expect("body present");
        assert_eq!(budget.used(), 10);
        assert_eq!(accepted.bytes().as_ref(), ten.as_ref());
        drop(accepted);
        assert_eq!(budget.used(), 0);

        let oversized = process_request_body(
            Body::from(vec![b'b'; 11]),
            &HeaderMap::new(),
            &Method::POST,
            100,
            &budget,
        )
        .await;
        assert_eq!(oversized.unwrap_err(), BodyReadError::BudgetExceeded);
        assert_eq!(budget.used(), 0);

        let declared_oversized = process_request_body(
            Body::from(vec![b'c'; 11]),
            &headers_with_length("11"),
            &Method::POST,
            100,
            &budget,
        )
        .await;
        assert_eq!(
            declared_oversized.unwrap_err(),
            BodyReadError::BudgetExceeded
        );
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn declared_content_length_is_not_pre_reserved_before_bytes_arrive() {
        let budget = BodyBudget::new(20);
        let headers = headers_with_length("80");
        let accepted = process_request_body(
            Body::from(vec![b'a'; 10]),
            &headers,
            &Method::POST,
            100,
            &budget,
        )
        .await
        .expect("actual bytes within budget")
        .expect("body present");
        assert_eq!(accepted.bytes().len(), 10);
        assert_eq!(budget.used(), 10);
        drop(accepted);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn stalled_request_body_times_out_and_releases_budget() {
        let budget = BodyBudget::new(10);
        let stalled = Body::from_stream(
            stream::iter(vec![
                Ok::<Bytes, io::Error>(Bytes::from_static(b"abc")),
                Ok(Bytes::from_static(b"def")),
            ])
            .then(|item| async move {
                if item.as_ref().is_ok_and(|bytes| bytes.as_ref() == b"def") {
                    std::future::pending::<()>().await;
                }
                item
            }),
        );
        let result = process_request_body_with_timeout(
            stalled,
            &HeaderMap::new(),
            &Method::POST,
            100,
            &budget,
            std::time::Duration::from_millis(20),
        )
        .await;
        assert_eq!(result.unwrap_err(), BodyReadError::TimedOut);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn multi_chunk_merge_accounts_for_transient_double_budget() {
        let make_body = || {
            Body::from_stream(stream::iter(vec![
                Ok::<Bytes, io::Error>(Bytes::from(vec![b'a'; 30])),
                Ok(Bytes::from(vec![b'b'; 30])),
            ]))
        };

        let tight = BodyBudget::new(100);
        let rejected =
            process_request_body(make_body(), &HeaderMap::new(), &Method::POST, 1000, &tight).await;
        assert_eq!(rejected.unwrap_err(), BodyReadError::BudgetExceeded);
        assert_eq!(tight.used(), 0);

        let enough = BodyBudget::new(120);
        let accepted =
            process_request_body(make_body(), &HeaderMap::new(), &Method::POST, 1000, &enough)
                .await
                .expect("merge within 2x budget")
                .expect("body present");
        assert_eq!(accepted.bytes().len(), 60);
        assert_eq!(enough.used(), 60);
    }

    #[tokio::test]
    async fn read_errors_and_non_body_methods_are_handled() {
        let budget = BodyBudget::new(0);
        let failing = Body::from_stream(stream::iter(vec![
            Ok::<Bytes, io::Error>(Bytes::from_static(b"abc")),
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "client gone",
            )),
        ]));
        let result =
            process_request_body(failing, &HeaderMap::new(), &Method::POST, 1024, &budget).await;
        assert_eq!(result.unwrap_err(), BodyReadError::ReadFailed);
        assert_eq!(budget.used(), 0);

        let get_result = process_request_body(
            Body::from("ignored"),
            &HeaderMap::new(),
            &Method::GET,
            1024,
            &budget,
        )
        .await;
        assert!(get_result.expect("GET body ignored").is_none());
        assert_eq!(budget.used(), 0);
    }
}
