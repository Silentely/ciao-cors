//! 响应缓存、缓存预算/隔离、统计与日志脱敏集成测试。

mod common;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{Response, StatusCode};
use bytes::Bytes;
use common::{TestServer, get, post, response_json, response_text, target_uri};
use futures_util::stream::{Stream, StreamExt};
use serde_json::{Value, json};

struct PendingChunksStream {
    chunks: Vec<Bytes>,
    index: usize,
    error_after: Option<Duration>,
    error_started: bool,
}

impl Stream for PendingChunksStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.index < this.chunks.len() {
            let chunk = this.chunks[this.index].clone();
            this.index += 1;
            return Poll::Ready(Some(Ok(chunk)));
        }
        if let Some(delay) = this.error_after {
            if !this.error_started {
                this.error_started = true;
                let waker = cx.waker().clone();
                let handle = tokio::runtime::Handle::try_current().ok();
                if let Some(handle) = handle {
                    handle.spawn(async move {
                        tokio::time::sleep(delay).await;
                        waker.wake();
                    });
                }
                return Poll::Pending;
            }
            return Poll::Ready(Some(Err(io::Error::other("stream failed"))));
        }
        Poll::Pending
    }
}

fn pending_stream(first: Vec<u8>) -> Body {
    Body::from_stream(PendingChunksStream {
        chunks: vec![Bytes::from(first)],
        index: 0,
        error_after: None,
        error_started: false,
    })
}

#[tokio::test]
async fn cache_serves_repeats_bypasses_auth_or_nocache_and_reports_real_stats() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("CACHE_TTL", "60000"),
            ("MAX_CACHE_ENTRIES", "10"),
            ("MAX_CACHE_BYTES", "65536"),
            ("MAX_CACHE_ENTRY_BYTES", "8192"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut response = Response::new(Body::from("cached-body"));
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
                    response.headers_mut().insert(
                        "cache-control",
                        "public, max-age=60".parse().expect("header"),
                    );
                    response
                }
            })
        },
    );
    let target = target_uri("http://cache.example.net/data");

    let first = server.send(get(&target, &[])).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(response_text(first).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let second = server.send(get(&target, &[])).await;
    assert_eq!(response_text(second).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "repeat hits cache");

    // 带 Authorization 的请求禁用缓存。
    let auth = server
        .send(get(&target, &[("Authorization", "Bearer token")]))
        .await;
    assert_eq!(response_text(auth).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // no-cache 请求禁用缓存。
    let no_cache = server
        .send(get(&target, &[("Cache-Control", "no-cache")]))
        .await;
    assert_eq!(response_text(no_cache).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Cookie 请求同样禁用缓存。
    let cookie = server
        .send(get(&target, &[("Cookie", "session=abc")]))
        .await;
    assert_eq!(response_text(cookie).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["entries"], 1);
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
    assert!(
        stats["cache"]["bytes"].as_u64().expect("bytes") > "cached-body".len() as u64,
        "cache byte accounting must include metadata/headers"
    );
    assert_eq!(stats["stats"]["totalRequests"], 5);
    assert_eq!(stats["stats"]["successfulRequests"], 5);
    assert_eq!(stats["stats"]["topDomains"]["cache.example.net"], 5);
    assert_eq!(stats["stats"]["statusCodes"]["200"], 5);
    assert_eq!(stats["concurrency"]["totalCount"], 0);

    let cleared = server.send(post("/_api/clear-cache", &[])).await;
    assert_eq!(cleared.status(), StatusCode::OK);
    let cleared_body = response_json(cleared).await;
    assert!(
        cleared_body["message"]
            .as_str()
            .expect("message")
            .contains("1 entries")
    );
    assert!(cleared_body["message"].as_str().unwrap().contains("bytes"));

    let after_clear = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(after_clear["cache"]["entries"], 0);
    assert_eq!(after_clear["cache"]["bytes"], 0);

    let refetch = server.send(get(&target, &[])).await;
    assert_eq!(response_text(refetch).await, "cached-body");
    assert_eq!(calls.load(Ordering::SeqCst), 5, "cleared cache misses");

    let reset = server.send(post("/_api/reset-stats", &[])).await;
    assert_eq!(reset.status(), StatusCode::OK);
    let stats_after_reset = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats_after_reset["stats"]["totalRequests"], 0);
    assert_eq!(stats_after_reset["stats"]["topDomains"], json!({}));
}

#[tokio::test]
async fn cache_vary_matching_and_ineligible_responses_are_not_stored() {
    let vary_calls = Arc::new(AtomicUsize::new(0));
    let vary_calls_clone = Arc::clone(&vary_calls);
    let other_calls = Arc::new(AtomicUsize::new(0));
    let other_calls_clone = Arc::clone(&other_calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("CACHE_TTL", "60000"),
            ("MAX_CACHE_ENTRIES", "50"),
            ("MAX_CACHE_BYTES", "1048576"),
            ("MAX_CACHE_ENTRY_BYTES", "262144"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let vary_calls = Arc::clone(&vary_calls_clone);
            let other_calls = Arc::clone(&other_calls_clone);
            router
                .route(
                    "/vary",
                    axum::routing::any(move |request: axum::extract::Request| {
                        let vary_calls = Arc::clone(&vary_calls);
                        async move {
                            vary_calls.fetch_add(1, Ordering::SeqCst);
                            let marker = request
                                .headers()
                                .get("x-variant")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or("");
                            let mut response =
                                Response::new(Body::from(format!("variant:{marker}")));
                            response
                                .headers_mut()
                                .insert("cache-control", "public".parse().expect("header"));
                            response
                                .headers_mut()
                                .insert("vary", "X-Variant".parse().expect("header"));
                            response
                        }
                    }),
                )
                .fallback(move |request: axum::extract::Request| {
                    let other_calls = Arc::clone(&other_calls);
                    async move {
                        other_calls.fetch_add(1, Ordering::SeqCst);
                        let path = request.uri().path().to_string();
                        let mut response = Response::new(Body::from("ineligible"));
                        if path == "/status201" {
                            *response.status_mut() = StatusCode::CREATED;
                        }
                        let headers = response.headers_mut();
                        headers.insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
                        match path.as_str() {
                            "/no-store" => {
                                headers
                                    .insert("cache-control", "no-store".parse().expect("header"));
                            }
                            "/set-cookie" => {
                                headers.insert("cache-control", "public".parse().expect("header"));
                                headers.append(SET_COOKIE, "a=1; Path=/".parse().expect("header"));
                            }
                            "/vary-star" => {
                                headers.insert("cache-control", "public".parse().expect("header"));
                                headers.insert("vary", "*".parse().expect("header"));
                            }
                            "/status201" => {
                                headers.insert("cache-control", "public".parse().expect("header"));
                            }
                            "/sse" => {
                                headers.insert(
                                    CONTENT_TYPE,
                                    "text/event-stream".parse().expect("header"),
                                );
                                headers.insert("cache-control", "public".parse().expect("header"));
                            }
                            _ => {
                                headers.insert("cache-control", "public".parse().expect("header"));
                            }
                        }
                        response
                    }
                })
        },
    );

    let vary_target = target_uri("http://vary.example.net/vary");
    let a1 = server.send(get(&vary_target, &[("X-Variant", "a")])).await;
    assert_eq!(response_text(a1).await, "variant:a");
    let a2 = server.send(get(&vary_target, &[("X-Variant", "a")])).await;
    assert_eq!(response_text(a2).await, "variant:a");
    assert_eq!(vary_calls.load(Ordering::SeqCst), 1);
    let b1 = server.send(get(&vary_target, &[("X-Variant", "b")])).await;
    assert_eq!(response_text(b1).await, "variant:b");
    assert_eq!(vary_calls.load(Ordering::SeqCst), 2, "Vary mismatch misses");
    let b2 = server.send(get(&vary_target, &[("X-Variant", "b")])).await;
    assert_eq!(response_text(b2).await, "variant:b");
    assert_eq!(vary_calls.load(Ordering::SeqCst), 2);

    let other_calls_before = other_calls.load(Ordering::SeqCst);
    for path in [
        "/no-store",
        "/set-cookie",
        "/vary-star",
        "/status201",
        "/sse",
    ] {
        let target = target_uri(&format!("http://ineligible.example.net{path}"));
        let first = server.send(get(&target, &[])).await;
        let status = first.status();
        assert_eq!(
            status,
            if path == "/status201" {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            }
        );
        let _ = response_text(first).await;
        let second = server.send(get(&target, &[])).await;
        let _ = response_text(second).await;
    }
    assert_eq!(
        other_calls.load(Ordering::SeqCst) - other_calls_before,
        10,
        "each ineligible response must hit upstream twice"
    );
}

#[tokio::test]
async fn multi_vary_headers_are_all_enforced_and_second_star_blocks_cache() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("CACHE_TTL", "60000"),
            ("MAX_CACHE_ENTRIES", "20"),
            ("MAX_CACHE_BYTES", "1048576"),
            ("MAX_CACHE_ENTRY_BYTES", "262144"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move |request: axum::extract::Request| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let path = request.uri().path().to_string();
                    let variant = request
                        .headers()
                        .get("x-variant")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let locale = request
                        .headers()
                        .get("x-locale")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let mut response = Response::new(Body::from(format!("{variant}:{locale}")));
                    let headers = response.headers_mut();
                    headers.insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
                    headers.insert("cache-control", "public".parse().expect("header"));
                    if path == "/star-second" {
                        headers.append("vary", "Accept-Encoding".parse().expect("header"));
                        headers.append("vary", "*".parse().expect("header"));
                    } else if path == "/multi-cc" {
                        headers.append("cache-control", "public".parse().expect("header"));
                        headers.append("cache-control", "private".parse().expect("header"));
                    } else {
                        headers.append("vary", "X-Variant".parse().expect("header"));
                        headers.append("vary", "X-Locale".parse().expect("header"));
                    }
                    response
                }
            })
        },
    );

    let multi = target_uri("http://multivary.example.net/multi");
    let first = server
        .send(get(&multi, &[("X-Variant", "a"), ("X-Locale", "en")]))
        .await;
    assert_eq!(response_text(first).await, "a:en");
    let cache_hit = server
        .send(get(&multi, &[("X-Variant", "a"), ("X-Locale", "en")]))
        .await;
    assert_eq!(response_text(cache_hit).await, "a:en");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "matching all Vary values hits cache"
    );

    let second_locale = server
        .send(get(&multi, &[("X-Variant", "a"), ("X-Locale", "fr")]))
        .await;
    assert_eq!(response_text(second_locale).await, "a:fr");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "second Vary header must be recorded and enforced"
    );

    let star = target_uri("http://multivary.example.net/star-second");
    let a = server.send(get(&star, &[])).await;
    assert_eq!(response_text(a).await, ":");
    let b = server.send(get(&star, &[])).await;
    assert_eq!(response_text(b).await, ":");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "Vary: * in a later same-name header must disable caching"
    );

    let multi_cc = target_uri("http://multivary.example.net/multi-cc");
    let first_cc = server.send(get(&multi_cc, &[])).await;
    assert_eq!(response_text(first_cc).await, ":");
    let second_cc = server.send(get(&multi_cc, &[])).await;
    assert_eq!(response_text(second_cc).await, ":");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        6,
        "a later private Cache-Control header must make the response ineligible for cache"
    );
}

#[tokio::test]
async fn cache_zero_entry_limit_stores_nothing_and_reserves_nothing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_CACHE_ENTRIES", "0"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut response = Response::new(Body::from("value"));
                    response
                        .headers_mut()
                        .insert("cache-control", "public".parse().expect("header"));
                    response
                }
            })
        },
    );
    let target = target_uri("http://zero.example.net/data");
    let first = server.send(get(&target, &[])).await;
    assert_eq!(response_text(first).await, "value");
    let second = server.send(get(&target, &[])).await;
    assert_eq!(response_text(second).await, "value");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
}

#[tokio::test]
async fn cache_inflight_budget_released_on_cancel_and_error() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_CACHE_ENTRIES", "10"),
            ("MAX_CACHE_BYTES", "2000"),
            ("MAX_CACHE_ENTRY_BYTES", "512"),
            ("CONCURRENT_LIMIT", "4"),
            ("TOTAL_CONCURRENT_LIMIT", "4"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/stream",
                    axum::routing::any(|| async {
                        let mut response = Response::new(pending_stream(vec![0u8; 64]));
                        response
                            .headers_mut()
                            .insert("cache-control", "public".parse().expect("header"));
                        response.headers_mut().insert(
                            CONTENT_TYPE,
                            "application/octet-stream".parse().expect("header"),
                        );
                        response
                    }),
                )
                .route(
                    "/error",
                    axum::routing::any(|| async {
                        let mut response = Response::new(Body::from_stream(PendingChunksStream {
                            chunks: vec![Bytes::from(vec![0u8; 64])],
                            index: 0,
                            error_after: Some(Duration::from_millis(15)),
                            error_started: false,
                        }));
                        response
                            .headers_mut()
                            .insert("cache-control", "public".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let response = server
        .send(get(&target_uri("http://budget.example.net/stream"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    assert_eq!(body.next().await.unwrap().unwrap().len(), 64);
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["pendingReservedBytes"], 128);
    assert_eq!(stats["concurrency"]["totalCount"], 1);

    drop(body);
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["stats"]["failedRequests"], 1);

    let response = server
        .send(get(&target_uri("http://budget.example.net/error"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let result = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    assert!(result.is_err());
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["concurrency"]["totalCount"], 0);
}

#[tokio::test]
async fn oversized_stream_is_delivered_but_not_cached_and_releases_reservation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_CACHE_ENTRIES", "10"),
            ("MAX_CACHE_BYTES", "2000"),
            ("MAX_CACHE_ENTRY_BYTES", "512"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut response =
                        Response::new(Body::from_stream(futures_util::stream::iter(vec![
                            Ok::<Bytes, io::Error>(Bytes::from(vec![b'a'; 300])),
                            Ok(Bytes::from(vec![b'b'; 300])),
                        ])));
                    response.headers_mut().insert(
                        CONTENT_TYPE,
                        "application/octet-stream".parse().expect("header"),
                    );
                    response
                        .headers_mut()
                        .insert("cache-control", "public".parse().expect("header"));
                    response
                }
            })
        },
    );

    let target = target_uri("http://oversized-cache.example.net/stream");
    let first = server.send(get(&target, &[])).await;
    assert_eq!(first.status(), StatusCode::OK);
    let body = axum::body::to_bytes(first.into_body(), usize::MAX)
        .await
        .expect("oversized stream body");
    assert_eq!(body.len(), 600);
    assert!(body[..300].iter().all(|byte| *byte == b'a'));
    assert!(body[300..].iter().all(|byte| *byte == b'b'));

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
    assert_eq!(stats["concurrency"]["totalCount"], 0);

    let second = server.send(get(&target, &[])).await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = axum::body::to_bytes(second.into_body(), usize::MAX)
        .await
        .expect("second oversized stream body");
    assert_eq!(second_body.len(), 600);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "oversized stream must not be served from cache"
    );
}

#[tokio::test]
async fn cache_reload_isolates_pending_reservation_between_instances() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_CACHE_ENTRIES", "10"),
            ("MAX_CACHE_BYTES", "1024"),
            ("MAX_CACHE_ENTRY_BYTES", "512"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/stream",
                    axum::routing::any(|| async {
                        let mut response = Response::new(pending_stream(vec![0u8; 64]));
                        response
                            .headers_mut()
                            .insert("cache-control", "public".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://reload-cache.example.net/stream"),
            &[],
        ))
        .await;
    let mut body = response.into_body().into_data_stream();
    body.next().await.unwrap().unwrap();
    let before = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(before["cache"]["pendingReservedBytes"], 128);

    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);
    let after_reload = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(after_reload["cache"]["pendingReservedBytes"], 0);

    // 结束旧流不得扣减新缓存实例的预算。
    drop(body);
    let after_close = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(after_close["cache"]["pendingReservedBytes"], 0);
    assert_eq!(after_close["cache"]["entries"], 0);
}

#[tokio::test]
async fn cached_cors_rebuilt_for_current_origin_and_clear_blocks_old_stream_commit() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            (
                "ALLOWED_ORIGINS",
                "https://a.example.com,https://b.example.com",
            ),
            ("ALLOW_CREDENTIALS", "true"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router
                .route(
                    "/data",
                    axum::routing::any(move || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            let mut response = Response::new(Body::from("cached-cors-body"));
                            response.headers_mut().insert(
                                "cache-control",
                                "public, max-age=60".parse().expect("header"),
                            );
                            response.headers_mut().insert(
                                "access-control-allow-origin",
                                "*".parse().expect("header"),
                            );
                            response.headers_mut().insert(
                                "access-control-allow-credentials",
                                "true".parse().expect("header"),
                            );
                            response
                        }
                    }),
                )
                .route(
                    "/stream",
                    axum::routing::any(|| async {
                        let mut response = Response::new(pending_stream(vec![7u8; 32]));
                        response
                            .headers_mut()
                            .insert("cache-control", "public".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let target = target_uri("http://cache-cors.example.net/data");
    let first = server
        .send(get(&target, &[("Origin", "https://a.example.com")]))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        first
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://a.example.com")
    );
    assert_eq!(
        first
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(response_text(first).await, "cached-cors-body");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let second = server
        .send(get(&target, &[("Origin", "https://a.example.com")]))
        .await;
    assert_eq!(response_text(second).await, "cached-cors-body");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let third = server
        .send(get(&target, &[("Origin", "https://b.example.com")]))
        .await;
    assert_eq!(
        third
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://b.example.com")
    );
    assert_eq!(response_text(third).await, "cached-cors-body");

    let denied = server
        .send(get(&target, &[("Origin", "https://evil.example.com")]))
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(denied).await["message"], "Origin not allowed");

    // clear-cache 后，清理前已开始的在途流完成后不得回填。
    let stream_response = server
        .send(get(
            &target_uri("http://cache-cors.example.net/stream"),
            &[],
        ))
        .await;
    let mut body = stream_response.into_body().into_data_stream();
    body.next().await.unwrap().unwrap();
    let cleared = server.send(post("/_api/clear-cache", &[])).await;
    assert_eq!(cleared.status(), StatusCode::OK);
    drop(body);
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
}

#[tokio::test]
async fn clear_blocks_commit_of_stream_completing_after_clear() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_CACHE_ENTRIES", "10"),
            ("MAX_CACHE_BYTES", "65536"),
            ("MAX_CACHE_ENTRY_BYTES", "8192"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut response =
                        Response::new(Body::from_stream(futures_util::stream::iter(vec![
                            Ok::<Bytes, io::Error>(Bytes::from(vec![b'a'; 10])),
                            Ok(Bytes::from(vec![b'b'; 10])),
                        ])));
                    response.headers_mut().insert(
                        CONTENT_TYPE,
                        "application/octet-stream".parse().expect("header"),
                    );
                    response
                        .headers_mut()
                        .insert("cache-control", "public".parse().expect("header"));
                    response
                }
            })
        },
    );

    let target = target_uri("http://clear-commit.example.net/data");
    let first = server.send(get(&target, &[])).await;
    assert_eq!(first.status(), StatusCode::OK);
    let mut body = first.into_body().into_data_stream();
    let first_chunk = body.next().await.expect("first chunk").expect("bytes");
    assert!(!first_chunk.is_empty());

    let cleared = server.send(post("/_api/clear-cache", &[])).await;
    assert_eq!(cleared.status(), StatusCode::OK);

    let mut remaining = 0usize;
    while let Some(chunk) = body.next().await {
        remaining += chunk.expect("chunk").len();
    }
    assert_eq!(first_chunk.len() + remaining, 20);

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["cache"]["pendingReservedBytes"], 0);
    assert_eq!(stats["concurrency"]["totalCount"], 0);

    let second = server.send(get(&target, &[])).await;
    assert_eq!(second.status(), StatusCode::OK);
    let _ = axum::body::to_bytes(second.into_body(), usize::MAX)
        .await
        .expect("second body");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "stale stream must not repopulate cache after clear"
    );
}

#[tokio::test]
async fn cache_partitions_headerless_exempt_requests_and_rechecks_redirects() {
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let ok_calls_clone = Arc::clone(&ok_calls);
    let redirect_calls = Arc::new(AtomicUsize::new(0));
    let redirect_calls_clone = Arc::clone(&redirect_calls);
    let secret_calls = Arc::new(AtomicUsize::new(0));
    let secret_calls_clone = Arc::clone(&secret_calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            (
                "REQUIRE_HEADERS_EXEMPT_DOMAINS",
                "cache-direct.example.net,cache-exempt.example.net",
            ),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let capture_counter = Arc::clone(&ok_calls_clone);
            let redirect_counter = Arc::clone(&redirect_calls_clone);
            let secret_counter = Arc::clone(&secret_calls_clone);
            router
                .route(
                    "/ok",
                    axum::routing::any(move || {
                        let counter = Arc::clone(&capture_counter);
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let mut response = Response::new(Body::from("ok"));
                            response
                                .headers_mut()
                                .insert("cache-control", "public".parse().expect("header"));
                            response
                        }
                    }),
                )
                .route(
                    "/start",
                    axum::routing::any(move || {
                        let counter = Arc::clone(&redirect_counter);
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let mut response = Response::new(Body::empty());
                            *response.status_mut() = StatusCode::FOUND;
                            response.headers_mut().insert(
                                LOCATION,
                                "http://non-exempt.example.org/secret"
                                    .parse()
                                    .expect("header"),
                            );
                            response
                        }
                    }),
                )
                .route(
                    "/secret",
                    axum::routing::any(move || {
                        let counter = Arc::clone(&secret_counter);
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let mut response = Response::new(Body::from("secret"));
                            response
                                .headers_mut()
                                .insert("cache-control", "public".parse().expect("header"));
                            response
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let direct = target_uri("http://cache-direct.example.net/ok");
    let first = server.send(get(&direct, &[])).await;
    assert_eq!(response_text(first).await, "ok");
    let second = server.send(get(&direct, &[])).await;
    assert_eq!(response_text(second).await, "ok");
    assert_eq!(ok_calls.load(Ordering::SeqCst), 1);

    // 附带 Origin 的请求因 headerCheckState 不同使用独立缓存分区。
    let with_header = server
        .send(get(&direct, &[("Origin", "https://app.example.com")]))
        .await;
    assert_eq!(response_text(with_header).await, "ok");
    assert_eq!(ok_calls.load(Ordering::SeqCst), 2);
    let headerless_again = server.send(get(&direct, &[])).await;
    assert_eq!(response_text(headerless_again).await, "ok");
    assert_eq!(ok_calls.load(Ordering::SeqCst), 2);

    // 带空 Origin 头视为已携带头部，可经豁免域跳转到非豁免域并写入其缓存分区。
    let primed = server
        .send(get(
            &target_uri("http://cache-exempt.example.net/start"),
            &[("Origin", "")],
        ))
        .await;
    assert_eq!(primed.status(), StatusCode::OK);
    assert_eq!(response_text(primed).await, "secret");
    assert_eq!(secret_calls.load(Ordering::SeqCst), 1);

    // 无头请求使用不同缓存分区，必须重新执行重定向复检并被拦截。
    let blocked = server
        .send(get(
            &target_uri("http://cache-exempt.example.net/start"),
            &[],
        ))
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(blocked).await["message"]
            .as_str()
            .expect("message")
            .contains("Redirect blocked")
    );
    assert_eq!(redirect_calls.load(Ordering::SeqCst), 2);
    assert_eq!(secret_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stats_track_streaming_concurrency_until_response_body_finishes() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("CONCURRENT_LIMIT", "1"),
            ("TOTAL_CONCURRENT_LIMIT", "1"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/events",
                    axum::routing::any(|| async {
                        let mut response = Response::new(pending_stream(vec![1u8; 16]));
                        response
                            .headers_mut()
                            .insert(CONTENT_TYPE, "text/event-stream".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://stats-stream.example.net/events"),
            &[],
        ))
        .await;
    let mut body = response.into_body().into_data_stream();
    body.next().await.unwrap().unwrap();

    let live = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(live["concurrency"]["totalCount"], 1);
    assert_eq!(live["concurrency"]["activeIPs"], 1);

    drop(body);
    // 等待取消回调完成。
    for _ in 0..50 {
        let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
        if stats["concurrency"]["totalCount"] == 0 {
            assert_eq!(stats["stats"]["failedRequests"], 1);
            assert_eq!(stats["stats"]["statusCodes"]["200"], 1);
            assert_eq!(stats["stats"]["topDomains"]["stats-stream.example.net"], 1);
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("concurrency lease was not released after client disconnect");
}

#[tokio::test]
async fn logging_webhook_redacts_sensitive_values_and_errors() {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);
    let upstream = common::spawn_upstream(move |router| {
        let received = Arc::clone(&received_clone);
        router.fallback(move |request: axum::extract::Request| {
            let received = Arc::clone(&received);
            async move {
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                    received.lock().unwrap().push(value);
                }
                common::json_text_response(200, "ok")
            }
        })
    });
    let webhook_url = format!("http://127.0.0.1:{}/hook", upstream.addr.port());
    let logger = ciao_cors::observability::logging::Logger::new(false, Some(&webhook_url));
    let query_name = "access_token";
    let sample_value = concat!("nested", "Token123");
    let nested_url = format!("https://example.com/path?{query_name}={sample_value}&keep=1");
    let request_url = format!(
        "http://localhost:3000/?url={}",
        urlencoding_encode(&nested_url)
    );
    logger.log_request(ciao_cors::observability::logging::RequestLog {
        method: "GET",
        url: &request_url,
        proxy_url: Some(&nested_url),
        status_code: 200,
        response_time_ms: Some(5),
        client_ip: Some("203.0.113.1"),
        user_agent: Some("agent/1.0 token_abcdefghijklmnopqrstuvwxyz123456"),
        outcome: None,
    });
    let path_secret = concat!("pathLog", "Secret789");
    let path_target = format!("https://example.com/api?token={path_secret}&keep=1");
    let path_request = format!("/{}", urlencoding_encode(&path_target));
    logger.log_request(ciao_cors::observability::logging::RequestLog {
        method: "GET",
        url: &path_request,
        proxy_url: Some(&path_target),
        status_code: 200,
        response_time_ms: Some(3),
        client_ip: Some("203.0.113.1"),
        user_agent: Some("agent/1.0"),
        outcome: None,
    });
    let error_secret = concat!("errLog", "Secret321");
    let error_message = format!(
        "upstream failed /https%3A%2F%2Fexample.com%2Fapi%3Ftoken%3D{error_secret} at 10.0.0.5"
    );
    logger.log_error(
        &error_message,
        Some(&request_url),
        Some("203.0.113.1"),
        Some("req-1"),
    );
    logger.flush_buffer();

    // 热重载后被替换的旧日志器（在途请求仍可能持有）销毁时应刷新剩余缓冲。
    let drop_secret = concat!("dropBuffer", "Secret654");
    let dropped_logger = ciao_cors::observability::logging::Logger::new(false, Some(&webhook_url));
    dropped_logger.log_request(ciao_cors::observability::logging::RequestLog {
        method: "GET",
        url: &format!("https://example.com/drop?token={drop_secret}"),
        proxy_url: None,
        status_code: 200,
        response_time_ms: Some(1),
        client_ip: Some("203.0.113.1"),
        user_agent: Some("agent/1.0"),
        outcome: None,
    });
    drop(dropped_logger);

    // 停机清理路径：flush_and_wait 返回时最后一批日志必须已投递。
    let awaited_secret = concat!("awaitFlush", "Secret987");
    let awaited_logger = ciao_cors::observability::logging::Logger::new(false, Some(&webhook_url));
    awaited_logger.log_request(ciao_cors::observability::logging::RequestLog {
        method: "GET",
        url: &format!("https://example.com/awaited?token={awaited_secret}"),
        proxy_url: None,
        status_code: 200,
        response_time_ms: Some(1),
        client_ip: Some("203.0.113.1"),
        user_agent: Some("agent/1.0"),
        outcome: None,
    });
    awaited_logger.flush_and_wait(Duration::from_secs(2)).await;
    {
        let payloads = received.lock().unwrap().clone();
        let serialized = serde_json::to_string(&payloads).expect("serialize");
        assert!(
            serialized.contains("awaited"),
            "flush_and_wait must await webhook delivery: {serialized}"
        );
        assert!(
            !serialized.contains(awaited_secret),
            "awaited logger secret leaked: {serialized}"
        );
    }
    drop(awaited_logger);

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let count = received.lock().unwrap().len();
        if count >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let payloads = received.lock().unwrap().clone();
    assert!(
        payloads.len() >= 3,
        "expected dropped logger flush payload, got {}: {payloads:?}",
        payloads.len()
    );
    let serialized = serde_json::to_string(&payloads).expect("serialize");
    assert!(
        !serialized.contains(drop_secret),
        "dropped logger secret leaked: {serialized}"
    );
    assert!(
        serialized.contains("drop"),
        "dropped logger buffered entry was not flushed: {serialized}"
    );
    assert!(
        !serialized.contains(sample_value),
        "secret leaked: {serialized}"
    );
    assert!(
        !serialized.contains("token_abcdefghijklmnopqrstuvwxyz123456"),
        "long UA token leaked"
    );
    assert!(
        !serialized.contains(path_secret),
        "encoded path target secret leaked: {serialized}"
    );
    assert!(
        !serialized.contains(error_secret),
        "error message secret leaked: {serialized}"
    );
    assert!(
        !serialized.contains("10.0.0.5"),
        "error message private IP leaked: {serialized}"
    );
    assert!(serialized.contains("***"));
    assert!(payloads.iter().any(|payload| payload.get("logs").is_some()));
    assert!(
        payloads
            .iter()
            .any(|payload| payload.get("level").and_then(Value::as_str) == Some("ERROR"))
    );
}

fn urlencoding_encode(value: &str) -> String {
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

#[tokio::test]
async fn management_config_exposes_total_body_budget_bytes() {
    let server = TestServer::new(&[("TOTAL_BODY_BUDGET_BYTES", "12345")]);
    let config = response_json(server.send(get("/_api/config", &[])).await).await;
    assert_eq!(config["totalBodyBudgetBytes"], 12345);

    let default_server = TestServer::new(&[]);
    let default_config = response_json(default_server.send(get("/_api/config", &[])).await).await;
    assert_eq!(default_config["totalBodyBudgetBytes"], 64 * 1024 * 1024);

    let low_server = TestServer::new(&[("RESOURCE_PROFILE", "low-memory")]);
    let low_config = response_json(low_server.send(get("/_api/config", &[])).await).await;
    assert_eq!(low_config["totalBodyBudgetBytes"], 8 * 1024 * 1024);
}

type GatedDnsResult = Arc<Mutex<Option<Result<Vec<std::net::IpAddr>, String>>>>;

struct GatedDnsResolver {
    first_call: std::sync::atomic::AtomicBool,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    result: GatedDnsResult,
}

impl ciao_cors::security::dns::DnsResolver for GatedDnsResolver {
    fn resolve(&self, _hostname: String) -> ciao_cors::security::dns::ResolverFuture {
        let is_first = !self.first_call.swap(true, Ordering::SeqCst);
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        let result = Arc::clone(&self.result);
        Box::pin(async move {
            if is_first {
                entered.notify_one();
                release.notified().await;
            }
            result
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Err("gate not released".to_string()))
        })
    }
}

#[tokio::test]
async fn request_waiting_for_dns_during_reload_cannot_fill_new_cache() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let result = Arc::new(Mutex::new(None));
    let resolver = GatedDnsResolver {
        first_call: std::sync::atomic::AtomicBool::new(false),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        result: Arc::clone(&result),
    };
    let dns = ciao_cors::security::dns::DnsVerifier::new(Arc::new(resolver));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "true"),
            ("ENABLE_LOGGING", "false"),
            ("CACHE_TTL", "60000"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    Response::new(Body::from(format!("body-{count}")))
                }
            })
        },
        dns,
    );

    let request = || {
        get(
            &target_uri("http://dns-reload-cache.example.net/data"),
            &[("X-Requested-With", "test")],
        )
    };
    let pending = server.send(request());
    let driver = async {
        entered.notified().await;
        let reload = server.send(post("/_api/reload-config", &[])).await;
        assert_eq!(reload.status(), StatusCode::OK);
        *result.lock().unwrap() = Some(Ok(vec!["93.184.216.34".parse().expect("ip")]));
        release.notify_one();
    };
    let (first_response, ()) = tokio::join!(pending, driver);
    assert_eq!(first_response.status(), StatusCode::OK);
    assert_eq!(response_text(first_response).await, "body-1");

    let second = server.send(request()).await;
    assert_eq!(response_text(second).await, "body-2");
    let third = server.send(request()).await;
    assert_eq!(response_text(third).await, "body-2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(
        stats["cache"]["entries"], 1,
        "new cache holds only new entry"
    );
}
