//! 管理 API 路由：认证、只读查询、统计重置、缓存清理与配置热重载。

use axum::response::Response;
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use url::Url;

use crate::VERSION;
use crate::api::{error_response, json_response, method_not_allowed_response};
use crate::app::AppRuntime;
use crate::app::AppState;
use crate::observability::memory::read_process_memory;
use crate::observability::time::{iso8601_now, unix_millis};
use crate::proxy::headers::first_query_param;
use crate::security::auth::{constant_time_eq, extract_management_key};

pub fn handle_management_api(
    state: &AppState,
    runtime: &AppRuntime,
    method: &Method,
    request_url: &Url,
    headers: &HeaderMap,
    target_path: &str,
) -> Response {
    let config = &runtime.config;

    if !config.enable_management_api {
        return error_response(
            config,
            StatusCode::NOT_FOUND,
            "Management API disabled",
            None,
            None,
        );
    }

    if let Some(expected) = config.api_key.as_deref() {
        let query_key = first_query_param(request_url, "key");
        let provided = extract_management_key(headers, query_key.as_deref());
        let authorized = provided
            .as_deref()
            .is_some_and(|candidate| constant_time_eq(candidate, expected));
        if !authorized {
            return error_response(
                config,
                StatusCode::UNAUTHORIZED,
                "Invalid API key",
                None,
                None,
            );
        }
    }

    let api_path = target_path
        .strip_prefix("_api/")
        .unwrap_or(target_path)
        .split('?')
        .next()
        .unwrap_or("")
        .trim_end_matches('/');

    match api_path {
        "stats" => {
            if !config.enable_stats {
                return error_response(config, StatusCode::NOT_FOUND, "Stats disabled", None, None);
            }
            let stats = state.stats.get_stats();
            let rate_limiter = state.rate_limiter.get_stats();
            let concurrency = state.concurrency.get_stats();
            let cache = runtime.cache.snapshot();
            let uptime = unix_millis().saturating_sub(stats.start_time);

            let payload = json!({
                "stats": stats,
                "rateLimiter": {
                    "totalIPs": rate_limiter.total_ips,
                    "totalRequests": rate_limiter.total_requests,
                },
                "concurrency": {
                    "totalCount": concurrency.total_count,
                    "activeIPs": concurrency.active_ips,
                },
                "cache": cache,
                "uptime": uptime,
                "version": VERSION,
            });
            json_response(StatusCode::OK, &payload, true)
        }

        "health" => {
            let memory = read_process_memory();
            let payload = json!({
                "status": "healthy",
                "timestamp": iso8601_now(),
                "version": VERSION,
                "profile": config.resource_profile.as_str(),
                "memory": {
                    "rss": memory.rss,
                    "heapTotal": null,
                    "heapUsed": null,
                    "cgroupBytes": memory.cgroup_bytes,
                },
            });
            json_response(StatusCode::OK, &payload, false)
        }

        "config" => {
            let payload = config.public_view();
            json_response(StatusCode::OK, &payload, true)
        }

        "reset-stats" => {
            if method != Method::POST {
                return method_not_allowed_response(config, "POST");
            }
            if !config.enable_stats {
                return error_response(config, StatusCode::NOT_FOUND, "Stats disabled", None, None);
            }
            state.stats.reset();
            let payload = json!({
                "success": true,
                "message": "Statistics reset successfully",
            });
            json_response(StatusCode::OK, &payload, false)
        }

        "clear-cache" => {
            if method != Method::POST {
                return method_not_allowed_response(config, "POST");
            }
            let (entries, bytes) = runtime.cache.clear();
            let payload = json!({
                "success": true,
                "message": format!("Cache cleared successfully ({entries} entries, {bytes} bytes)"),
            });
            json_response(StatusCode::OK, &payload, false)
        }

        "reload-config" => {
            if method != Method::POST {
                return method_not_allowed_response(config, "POST");
            }
            match state.reload_config() {
                Ok(load) => {
                    for warning in &load.warnings {
                        eprintln!("{warning}");
                    }
                    let profile = state.snapshot().config.resource_profile.as_str();
                    let payload = json!({
                        "success": true,
                        "message": "Configuration reloaded successfully",
                        "timestamp": iso8601_now(),
                        "profile": profile,
                    });
                    json_response(StatusCode::OK, &payload, false)
                }
                Err(error) => {
                    let payload = json!({
                        "success": false,
                        "error": "Failed to reload configuration",
                        "message": error.to_string(),
                        "timestamp": iso8601_now(),
                    });
                    json_response(StatusCode::INTERNAL_SERVER_ERROR, &payload, false)
                }
            }
        }

        "performance" => {
            if !config.enable_stats {
                return error_response(config, StatusCode::NOT_FOUND, "Stats disabled", None, None);
            }
            let payload = state.stats.get_performance_data();
            json_response(StatusCode::OK, &payload, true)
        }

        "version" => {
            let payload = json!({
                "version": VERSION,
                "runtime": format!("Rust {}", env!("RUSTC_VERSION_SHORT")),
                "rustc": env!("RUSTC_VERSION_FULL"),
                "typescript": null,
                "v8": null,
            });
            json_response(StatusCode::OK, &payload, false)
        }

        _ => error_response(
            config,
            StatusCode::NOT_FOUND,
            "API endpoint not found",
            None,
            None,
        ),
    }
}
