//! HTTP API 响应构建与错误响应契约。

pub mod health;
pub mod management;

use axum::body::Body;
use axum::response::Response;
use http::header::{ALLOW, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::config::Config;
use crate::observability::time::iso8601_now;
use crate::security::cors::apply_cors_origin;

pub const JSON_CONTENT_TYPE: &str = "application/json";

/// 构建普通 JSON 响应（管理 API 成功响应不附加 CORS 头，与现有契约一致）。
pub fn json_response(status: StatusCode, value: &impl Serialize, pretty: bool) -> Response {
    let bytes = if pretty {
        serde_json::to_vec_pretty(value)
    } else {
        serde_json::to_vec(value)
    }
    .unwrap_or_else(|_| b"{}".to_vec());

    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    response
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: bool,
    code: u16,
    message: &'a str,
    timestamp: String,
    #[serde(flatten)]
    details: Map<String, Value>,
}

fn retry_after_header_value(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .filter(|value| *value > 0)
            .map(|value| value.to_string()),
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

/// 构建与 TypeScript 版本一致的结构化错误响应：
/// `{ "error": true, "code": 4xx, "message": "...", "timestamp": "...", ...details }`。
pub fn error_response(
    config: &Config,
    status: StatusCode,
    message: &str,
    details: Option<Value>,
    origin: Option<&str>,
) -> Response {
    let details_map = match details {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let retry_after = details_map
        .get("retryAfter")
        .and_then(retry_after_header_value);

    let body = ErrorBody {
        error: true,
        code: status.as_u16(),
        message,
        timestamp: iso8601_now(),
        details: details_map,
    };
    let bytes = serde_json::to_vec_pretty(&body).unwrap_or_else(|_| b"{}".to_vec());

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    apply_cors_origin(&mut headers, config, origin);
    if let Some(retry_after) = retry_after
        && let Ok(value) = HeaderValue::from_str(&retry_after)
    {
        headers.insert(RETRY_AFTER, value);
    }

    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

pub fn method_not_allowed_response(config: &Config, allow: &str) -> Response {
    let mut response = error_response(
        config,
        StatusCode::METHOD_NOT_ALLOWED,
        &format!("Method not allowed. Use {allow}"),
        None,
        None,
    );
    if let Ok(value) = HeaderValue::from_str(allow) {
        response.headers_mut().insert(ALLOW, value);
    }
    response
}
