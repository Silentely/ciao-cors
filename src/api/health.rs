//! 公开健康检查端点（`/health` 与 `/_health`）。

use axum::body::Body;
use axum::response::Response;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;

use crate::VERSION;
use crate::config::Config;
use crate::observability::time::iso8601_now;
use crate::security::cors::build_cors_headers;

#[derive(Serialize)]
struct HealthPayload<'a> {
    status: &'a str,
    ok: bool,
    healthy: bool,
    timestamp: String,
    version: &'a str,
    profile: &'a str,
}

/// 公开健康检查：无外部依赖、不要求鉴权与并发槽，并附带完整 CORS 策略头。
pub fn health_response(config: &Config, origin: Option<&str>) -> Response {
    let payload = HealthPayload {
        status: "healthy",
        ok: true,
        healthy: true,
        timestamp: iso8601_now(),
        version: VERSION,
        profile: config.resource_profile.as_str(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());

    let mut original = HeaderMap::new();
    original.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let headers = build_cors_headers(&original, config, origin);

    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    *response.headers_mut() = headers;
    response
}
