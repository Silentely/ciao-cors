//! 代理转发、重定向、重试、请求体限制与 DNS 安全集成测试（Phase 2）。

mod common;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{Method, Response, StatusCode};
use bytes::Bytes;
use ciao_cors::security::dns::{DnsVerifier, FnDnsResolver};
use common::{
    TestServer, echo_request, get, post, request, response_json, response_text, target_uri,
};
use futures_util::StreamExt;
use futures_util::stream;
use serde_json::{Value, json};

fn redirect_response(status: u16, location: &str) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::from_u16(status).expect("status");
    response
        .headers_mut()
        .insert(LOCATION, location.parse().expect("header value"));
    response
}

async fn redirect_second() -> Response<Body> {
    redirect_response(302, "http://second.test/target")
}

async fn redirect_same() -> Response<Body> {
    redirect_response(302, "http://first.test/target")
}

async fn redirect_echo_303() -> Response<Body> {
    redirect_response(303, "/echo")
}

async fn redirect_echo_302() -> Response<Body> {
    redirect_response(302, "/echo")
}

async fn redirect_echo_307() -> Response<Body> {
    redirect_response(307, "/echo")
}

async fn redirect_echo_308() -> Response<Body> {
    redirect_response(308, "/echo")
}

async fn redirect_private() -> Response<Body> {
    redirect_response(302, "http://127.0.0.1/secret")
}

async fn redirect_keyword() -> Response<Body> {
    redirect_response(302, "/video.m3u8")
}

async fn redirect_exempt_ok() -> Response<Body> {
    redirect_response(302, "http://exempt-b.example.net/done")
}

async fn redirect_exempt_bad() -> Response<Body> {
    redirect_response(302, "http://other.example.net/done")
}

async fn redirect_long() -> Response<Body> {
    redirect_response(302, &format!("http://example.com/{}", "a".repeat(80)))
}

async fn redirect_invalid() -> Response<Body> {
    redirect_response(302, "http://[::1")
}

async fn redirect_invalid_bytes() -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    response.headers_mut().insert(
        LOCATION,
        http::HeaderValue::from_bytes(b"/bad\xff").expect("raw location header"),
    );
    response
}

async fn redirect_ftp() -> Response<Body> {
    redirect_response(302, "ftp://example.com/file")
}

async fn chain_handler(axum::extract::Path(step): axum::extract::Path<u32>) -> Response<Body> {
    if step < 6 {
        redirect_response(302, &format!("/chain/{}", step + 1))
    } else {
        common::json_text_response(200, "chain-done")
    }
}

#[tokio::test]
async fn status_body_and_content_type_are_preserved_for_normal_and_empty_responses() {
    let server = TestServer::with_mock_upstream(
        &[("REQUIRE_HEADERS", "false"), ("ENABLE_CACHE", "false")],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/json",
                    axum::routing::any(|| async {
                        let mut response = Response::new(Body::from(r#"{"result":"plain-json"}"#));
                        *response.status_mut() = StatusCode::CREATED;
                        response
                            .headers_mut()
                            .insert(CONTENT_TYPE, "application/json".parse().expect("header"));
                        response
                    }),
                )
                .route(
                    "/empty",
                    axum::routing::any(|| async {
                        Response::builder()
                            .status(204)
                            .body(Body::empty())
                            .expect("response")
                    }),
                )
                .route(
                    "/not-modified",
                    axum::routing::any(|| async {
                        Response::builder()
                            .status(304)
                            .body(Body::empty())
                            .expect("response")
                    }),
                )
                .route(
                    "/binary",
                    axum::routing::any(|| async {
                        let mut response = Response::new(Body::from(vec![0u8, 1, 2, 255]));
                        response.headers_mut().insert(
                            CONTENT_TYPE,
                            "application/octet-stream".parse().expect("header"),
                        );
                        response
                    }),
                )
                .route(
                    "/head",
                    axum::routing::any(|| async {
                        let mut response = Response::new(Body::from("hello-head"));
                        response
                            .headers_mut()
                            .insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let json_response = server
        .send(get(&target_uri("http://example.com/json"), &[]))
        .await;
    assert_eq!(json_response.status(), StatusCode::CREATED);
    assert_eq!(
        json_response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        json_response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("*")
    );
    assert_eq!(
        response_json(json_response).await,
        json!({"result": "plain-json"})
    );

    let no_content = server
        .send(get(&target_uri("http://example.com/empty"), &[]))
        .await;
    assert_eq!(no_content.status(), StatusCode::NO_CONTENT);
    assert!(response_text(no_content).await.is_empty());

    let not_modified = server
        .send(get(&target_uri("http://example.com/not-modified"), &[]))
        .await;
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert!(response_text(not_modified).await.is_empty());

    let binary = server
        .send(get(&target_uri("http://example.com/binary"), &[]))
        .await;
    assert_eq!(binary.status(), StatusCode::OK);
    assert_eq!(
        binary
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/octet-stream")
    );
    let binary_bytes = axum::body::to_bytes(binary.into_body(), usize::MAX)
        .await
        .expect("binary body");
    assert_eq!(binary_bytes.as_ref(), &[0u8, 1, 2, 255]);

    let head = server
        .send(request(
            Method::HEAD,
            &target_uri("http://example.com/head"),
            &[],
            Body::empty(),
        ))
        .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert!(response_text(head).await.is_empty());

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
}

#[tokio::test]
async fn response_headers_are_sanitized_and_cors_rebuilt_per_request() {
    let cors_handler = |router: axum::Router| {
        router.fallback(|| async {
            let mut response = Response::new(Body::from("cors-upstream-body"));
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
            headers.insert("cache-control", "no-store".parse().expect("header"));
            headers.insert("access-control-allow-origin", "*".parse().expect("header"));
            headers.insert(
                "access-control-allow-credentials",
                "true".parse().expect("header"),
            );
            headers.insert(
                "access-control-allow-headers",
                "X-Upstream-Only".parse().expect("header"),
            );
            headers.insert(
                "access-control-expose-headers",
                "X-Upstream-Expose".parse().expect("header"),
            );
            headers.insert("vary", "Accept-Encoding".parse().expect("header"));
            headers.insert("connection", "X-Hop-Only".parse().expect("header"));
            headers.insert("x-hop-only", "should-be-dropped".parse().expect("header"));
            headers.insert("x-normal", "kept".parse().expect("header"));
            headers.append(SET_COOKIE, "a=1; Path=/".parse().expect("header"));
            headers.append(SET_COOKIE, "b=2; Path=/".parse().expect("header"));
            response
        })
    };

    let wildcard = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        cors_handler,
    );
    let response = wildcard
        .send(get(
            &target_uri("http://cors-upstream.example.net/data"),
            &[],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("*")
    );
    assert!(headers.get("access-control-allow-credentials").is_none());
    let allow_headers = headers
        .get("access-control-allow-headers")
        .and_then(|value| value.to_str().ok())
        .expect("allow headers");
    assert!(!allow_headers.contains("X-Upstream-Only"));
    assert!(allow_headers.contains("Authorization"));
    let expose = headers
        .get("access-control-expose-headers")
        .and_then(|value| value.to_str().ok())
        .expect("expose");
    assert_eq!(expose, "*");
    let vary = headers
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .expect("vary")
        .to_ascii_lowercase();
    assert!(vary.contains("accept-encoding"));
    assert!(!vary.contains("origin"));
    assert!(headers.get("x-hop-only").is_none());
    assert!(headers.get("connection").is_none());
    assert_eq!(
        headers
            .get("x-normal")
            .and_then(|value| value.to_str().ok()),
        Some("kept")
    );
    assert!(headers.get(SET_COOKIE).is_none());
    assert_eq!(response_text(response).await, "cors-upstream-body");

    let forward_cookie = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("FORWARD_SET_COOKIE", "true"),
        ],
        "127.0.0.1:40000",
        cors_handler,
    );
    let response = forward_cookie
        .send(get(
            &target_uri("http://cors-upstream.example.net/data"),
            &[],
        ))
        .await;
    let cookies: Vec<&str> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
    assert_eq!(response_text(response).await, "cors-upstream-body");

    let credentials = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            (
                "ALLOWED_ORIGINS",
                "https://app.example.com,https://admin.example.com",
            ),
            ("ALLOW_CREDENTIALS", "true"),
        ],
        "127.0.0.1:40000",
        cors_handler,
    );
    let response = credentials
        .send(get(
            &target_uri("http://cors-upstream.example.net/data"),
            &[("Origin", "https://app.example.com")],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("https://app.example.com")
    );
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
    let vary = response
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .expect("vary")
        .to_ascii_lowercase();
    assert!(vary.contains("accept-encoding"));
    assert!(vary.contains("origin"));
    let expose = response
        .headers()
        .get("access-control-expose-headers")
        .and_then(|value| value.to_str().ok())
        .expect("expose");
    assert_ne!(expose, "*");
    assert!(expose.contains("Location"));
    assert_eq!(response_text(response).await, "cors-upstream-body");

    let denied = credentials
        .send(get(
            &target_uri("http://cors-upstream.example.net/data"),
            &[("Origin", "https://evil.example.com")],
        ))
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(response_json(denied).await["message"] == "Origin not allowed");
}

#[tokio::test]
async fn request_headers_are_filtered_and_defaults_added() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );

    let response = server
        .send(get(
            &target_uri("http://example.com/echo"),
            &[
                ("Host", "spoofed.example"),
                ("Origin", "https://client.example"),
                ("Authorization", "Bearer upstream-token"),
                ("Cookie", "session=abc"),
                ("X-Proxy-Key", "proxy-secret"),
                ("Proxy-Authorization", "Bearer proxy-secret"),
                ("Proxy-Authenticate", "Basic realm=x"),
                ("Proxy-Connection", "keep-alive"),
                ("X-Forwarded-For", "203.0.113.5"),
                ("CF-Connecting-IP", "203.0.113.5"),
                ("X-Forwarded-Host", "proxy.internal"),
                ("X-Real-IP", "203.0.113.5"),
                ("Forwarded", "for=203.0.113.5"),
                ("K-Proxy-Request", "internal-route"),
                ("CDN-Loop", "cdn.example.net"),
                ("Connection", "X-Custom-Hop, Keep-Alive"),
                ("X-Custom-Hop", "hop-value"),
                ("Transfer-Encoding", "chunked"),
                ("TE", "trailers"),
                ("Trailer", "X-Trailer"),
                ("Upgrade", "websocket"),
                ("X-Business", "business-value"),
            ],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let echoed = response_json(response).await;
    let headers = echoed["headers"].as_object().expect("headers");
    for removed in [
        "x-proxy-key",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "x-forwarded-for",
        "cf-connecting-ip",
        "x-forwarded-host",
        "x-real-ip",
        "forwarded",
        "k-proxy-request",
        "cdn-loop",
        "connection",
        "x-custom-hop",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
    ] {
        assert!(!headers.contains_key(removed), "{removed} must be stripped");
    }
    assert_ne!(
        headers.get("host").and_then(Value::as_str),
        Some("spoofed.example"),
        "client-supplied Host must not be forwarded"
    );
    assert_eq!(
        headers.get("origin").and_then(Value::as_str),
        Some("https://client.example")
    );
    assert_eq!(
        headers.get("authorization").and_then(Value::as_str),
        Some("Bearer upstream-token")
    );
    assert_eq!(
        headers.get("cookie").and_then(Value::as_str),
        Some("session=abc")
    );
    assert_eq!(
        headers.get("x-business").and_then(Value::as_str),
        Some("business-value")
    );
    assert!(headers.contains_key("user-agent"));
    assert!(headers.contains_key("accept"));
    assert!(headers.contains_key("accept-language"));
    assert_eq!(
        headers.get("accept-encoding").and_then(Value::as_str),
        Some("gzip, deflate, br")
    );

    // X-Remove-Origin 逐请求剥离 Origin。
    let removed_origin = server
        .send(get(
            &target_uri("http://example.com/echo"),
            &[
                ("Origin", "https://client.example"),
                ("X-Remove-Origin", "true"),
            ],
        ))
        .await;
    let echoed = response_json(removed_origin).await;
    let headers = echoed["headers"].as_object().expect("headers");
    assert!(!headers.contains_key("origin"));
    assert!(!headers.contains_key("x-remove-origin"));

    // 配置级 REMOVE_ORIGIN_HEADER + DROP_HEADERS。
    let configured = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_LOGGING", "false"),
            ("REMOVE_ORIGIN_HEADER", "true"),
            ("DROP_HEADERS", "X-Internal, x-secret"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let response = configured
        .send(get(
            &target_uri("http://example.com/echo"),
            &[
                ("Origin", "https://client.example"),
                ("X-Internal", "1"),
                ("X-Secret", "2"),
                ("X-Keep", "3"),
            ],
        ))
        .await;
    let echoed = response_json(response).await;
    let headers = echoed["headers"].as_object().expect("headers");
    assert!(!headers.contains_key("origin"));
    assert!(!headers.contains_key("x-internal"));
    assert!(!headers.contains_key("x-secret"));
    assert_eq!(headers.get("x-keep").and_then(Value::as_str), Some("3"));
}

#[tokio::test]
async fn path_and_query_modes_forward_original_target_and_body() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );

    let path_mode = server
        .send(get(&target_uri("http://example.com/echo?a=1&b=2"), &[]))
        .await;
    let echoed = response_json(path_mode).await;
    assert_eq!(echoed["method"], "GET");
    assert_eq!(echoed["uri"], "/echo?a=1&b=2");

    let encoded_path = server
        .send(get("/http%3A%2F%2Fexample.com%2Fecho%3Fa%3D1%26b%3D2", &[]))
        .await;
    assert_eq!(response_json(encoded_path).await["uri"], "/echo?a=1&b=2");

    let query_mode = server
        .send(get(
            "/?url=http%3A%2F%2Fexample.com%2Fecho%3Fa%3D1%26b%3D2",
            &[],
        ))
        .await;
    let echoed = response_json(query_mode).await;
    assert_eq!(echoed["method"], "GET");
    assert_eq!(echoed["uri"], "/echo?a=1&b=2");

    let posted = server
        .send(request(
            Method::POST,
            "/?url=http%3A%2F%2Fexample.com%2Fecho",
            &[("Content-Type", "application/json")],
            Body::from(r#"{"hello":"world"}"#),
        ))
        .await;
    assert_eq!(posted.status(), StatusCode::OK);
    let echoed = response_json(posted).await;
    assert_eq!(echoed["method"], "POST");
    assert_eq!(echoed["body"], r#"{"hello":"world"}"#);
    assert_eq!(
        echoed["headers"]
            .get("content-type")
            .and_then(Value::as_str),
        Some("application/json")
    );
}

#[tokio::test]
async fn gzip_and_br_encodings_pass_through_unchanged_without_double_decoding() {
    const GZIP_BODY: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 175, 202, 44, 80, 72,
        206, 207, 43, 73, 205, 43, 1, 0, 239, 62, 156, 231, 18, 0, 0, 0,
    ];
    const BR_BODY: &[u8] = &[0x1b, 0x02, 0x00, 0x41, 0x42, 0x43, 0x03];

    let server = TestServer::with_mock_upstream(
        &[("REQUIRE_HEADERS", "false"), ("ENABLE_CACHE", "false")],
        "127.0.0.1:40000",
        move |router| {
            router
                .route(
                    "/gzip",
                    axum::routing::any(|| async move {
                        let mut response = Response::new(Body::from(GZIP_BODY.to_vec()));
                        response
                            .headers_mut()
                            .insert(CONTENT_ENCODING, "gzip".parse().expect("header"));
                        response.headers_mut().insert(
                            "content-length",
                            GZIP_BODY.len().to_string().parse().expect("header"),
                        );
                        response
                            .headers_mut()
                            .insert(CONTENT_TYPE, "application/json".parse().expect("header"));
                        response
                    }),
                )
                .route(
                    "/br",
                    axum::routing::any(|| async move {
                        let mut response = Response::new(Body::from(BR_BODY.to_vec()));
                        response
                            .headers_mut()
                            .insert(CONTENT_ENCODING, "br".parse().expect("header"));
                        response
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let gzip = server
        .send(get(&target_uri("http://encoded.example.net/gzip"), &[]))
        .await;
    assert_eq!(gzip.status(), StatusCode::OK);
    assert_eq!(
        gzip.headers()
            .get(CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        gzip.headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok()),
        Some(GZIP_BODY.len().to_string().as_str())
    );
    let bytes = axum::body::to_bytes(gzip.into_body(), usize::MAX)
        .await
        .expect("gzip body");
    assert_eq!(bytes.as_ref(), GZIP_BODY);

    let brotli = server
        .send(get(&target_uri("http://encoded.example.net/br"), &[]))
        .await;
    assert_eq!(
        brotli
            .headers()
            .get(CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("br")
    );
    let bytes = axum::body::to_bytes(brotli.into_body(), usize::MAX)
        .await
        .expect("br body");
    assert_eq!(bytes.as_ref(), BR_BODY);
}

#[tokio::test]
async fn redirects_cross_origin_strip_credentials_and_method_rules_apply() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route("/redir-cross", axum::routing::any(redirect_second))
                .route("/redir-same", axum::routing::any(redirect_same))
                .route("/r303", axum::routing::any(redirect_echo_303))
                .route("/r302", axum::routing::any(redirect_echo_302))
                .route("/r307", axum::routing::any(redirect_echo_307))
                .route("/r308", axum::routing::any(redirect_echo_308))
                .route("/target", axum::routing::any(echo_request))
                .route("/echo", axum::routing::any(echo_request))
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let cross = server
        .send(get(
            &target_uri("http://first.test/redir-cross"),
            &[
                ("Authorization", "Bearer secret"),
                ("Cookie", "session=abc"),
                ("Token", "token-secret"),
                ("X-Access-Token", "access-secret"),
                ("X-Api-Key", "api-secret"),
                ("X-Keep", "yes"),
            ],
        ))
        .await;
    assert_eq!(cross.status(), StatusCode::OK);
    let echoed = response_json(cross).await;
    assert_eq!(echoed["uri"], "/target");
    let headers = echoed["headers"].as_object().expect("headers");
    assert!(!headers.contains_key("authorization"));
    assert!(!headers.contains_key("cookie"));
    assert!(!headers.contains_key("proxy-authorization"));
    assert!(!headers.contains_key("token"));
    assert!(!headers.contains_key("x-access-token"));
    assert!(!headers.contains_key("x-api-key"));
    assert_eq!(headers.get("x-keep").and_then(Value::as_str), Some("yes"));

    let same = server
        .send(get(
            &target_uri("http://first.test/redir-same"),
            &[
                ("Authorization", "Bearer secret"),
                ("Cookie", "session=abc"),
                ("X-Access-Token", "access-secret"),
            ],
        ))
        .await;
    let echoed = response_json(same).await;
    let headers = echoed["headers"].as_object().expect("headers");
    assert_eq!(
        headers.get("authorization").and_then(Value::as_str),
        Some("Bearer secret")
    );
    assert_eq!(
        headers.get("cookie").and_then(Value::as_str),
        Some("session=abc")
    );
    assert_eq!(
        headers.get("x-access-token").and_then(Value::as_str),
        Some("access-secret")
    );

    // 303 将 POST 转为 GET，清空请求体并移除 Content-Type / Content-Encoding。
    let converted = server
        .send(request(
            Method::POST,
            &target_uri("http://first.test/r303"),
            &[
                ("Content-Type", "application/json"),
                ("Content-Encoding", "gzip"),
            ],
            Body::from(r#"{"x":1}"#),
        ))
        .await;
    assert_eq!(converted.status(), StatusCode::OK);
    let echoed = response_json(converted).await;
    assert_eq!(echoed["method"], "GET");
    assert_eq!(echoed["body"], "");
    let headers = echoed["headers"].as_object().expect("headers");
    assert!(!headers.contains_key("content-type"));
    assert!(!headers.contains_key("content-encoding"));

    // 302 + POST 同样转为 GET；302 + PUT 保留方法与请求体。
    let post_302 = server
        .send(request(
            Method::POST,
            &target_uri("http://first.test/r302"),
            &[("Content-Type", "text/plain")],
            Body::from("payload"),
        ))
        .await;
    let echoed = response_json(post_302).await;
    assert_eq!(echoed["method"], "GET");
    assert_eq!(echoed["body"], "");

    let put_302 = server
        .send(request(
            Method::PUT,
            &target_uri("http://first.test/r302"),
            &[("Content-Type", "text/plain")],
            Body::from("put-payload"),
        ))
        .await;
    let echoed = response_json(put_302).await;
    assert_eq!(echoed["method"], "PUT");
    assert_eq!(echoed["body"], "put-payload");
    assert_eq!(
        echoed["headers"]
            .get("content-type")
            .and_then(Value::as_str),
        Some("text/plain")
    );

    // 307 / 308 保持 POST 及请求体。
    for (path, expected_status) in [("/r307", 200), ("/r308", 200)] {
        let response = server
            .send(request(
                Method::POST,
                &target_uri(&format!("http://first.test{path}")),
                &[("Content-Type", "application/json")],
                Body::from(r#"{"keep":true}"#),
            ))
            .await;
        assert_eq!(
            response.status(),
            StatusCode::from_u16(expected_status).unwrap()
        );
        let echoed = response_json(response).await;
        assert_eq!(echoed["method"], "POST");
        assert_eq!(echoed["body"], r#"{"keep":true}"#);
    }
}

#[tokio::test]
async fn redirect_limits_and_security_revalidation() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("BLOCKED_KEYWORDS", ".m3u8"),
            ("ALLOWED_DOMAINS", "allowed.example.com"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route("/chain/{step}", axum::routing::any(chain_handler))
                .route("/to-private", axum::routing::any(redirect_private))
                .route("/to-keyword", axum::routing::any(redirect_keyword))
                .route("/to-long", axum::routing::any(redirect_long))
                .route("/to-invalid", axum::routing::any(redirect_invalid))
                .route(
                    "/to-invalid-bytes",
                    axum::routing::any(redirect_invalid_bytes),
                )
                .route("/to-ftp", axum::routing::any(redirect_ftp))
                .route(
                    "/to-disallowed",
                    axum::routing::any(|| async {
                        redirect_response(302, "http://evil.example.com/target")
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let exact_five = server
        .send(get(&target_uri("http://allowed.example.com/chain/1"), &[]))
        .await;
    assert_eq!(exact_five.status(), StatusCode::OK);
    assert_eq!(response_text(exact_five).await, "chain-done");

    let too_many = server
        .send(get(&target_uri("http://allowed.example.com/chain/0"), &[]))
        .await;
    assert_eq!(too_many.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        response_json(too_many).await["message"],
        "Too many redirects"
    );

    let private = server
        .send(get(
            &target_uri("http://allowed.example.com/to-private"),
            &[],
        ))
        .await;
    assert_eq!(private.status(), StatusCode::FORBIDDEN);
    let private_body = response_json(private).await;
    let private_message = private_body["message"].as_str().expect("message");
    assert!(private_message.contains("Redirect blocked"));
    assert!(!private_message.contains("127.0.0.1"));

    let keyword = server
        .send(get(
            &target_uri("http://allowed.example.com/to-keyword"),
            &[],
        ))
        .await;
    assert_eq!(keyword.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(keyword).await["message"]
            .as_str()
            .expect("message")
            .contains("blocked keyword")
    );

    let disallowed = server
        .send(get(
            &target_uri("http://allowed.example.com/to-disallowed"),
            &[],
        ))
        .await;
    assert_eq!(disallowed.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(disallowed).await["message"],
        "Redirect target domain is not allowed"
    );

    let invalid = server
        .send(get(
            &target_uri("http://allowed.example.com/to-invalid"),
            &[],
        ))
        .await;
    assert_eq!(invalid.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(invalid).await["message"],
        "Redirect blocked: Invalid Location"
    );

    let invalid_bytes = server
        .send(get(
            &target_uri("http://allowed.example.com/to-invalid-bytes"),
            &[],
        ))
        .await;
    assert_eq!(invalid_bytes.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(invalid_bytes).await["message"],
        "Redirect blocked: Invalid Location"
    );

    let ftp = server
        .send(get(&target_uri("http://allowed.example.com/to-ftp"), &[]))
        .await;
    assert_eq!(ftp.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(ftp).await["message"]
            .as_str()
            .expect("message")
            .contains("Unsupported URL protocol")
    );

    // 重定向 URL 长度上限（MAX_URL_LENGTH 单独配置）。
    let short_limit = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("MAX_URL_LENGTH", "30"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route("/to-long", axum::routing::any(redirect_long))
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );
    let long = short_limit
        .send(get(&target_uri("http://a.co/to-long"), &[]))
        .await;
    assert_eq!(long.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(long).await["message"]
            .as_str()
            .expect("message")
            .contains("URL too long")
    );
}

#[tokio::test]
async fn empty_redirect_location_is_returned_without_looping() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    redirect_response(302, "")
                }
            })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://empty-location.example.net/start"),
            &[],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("")
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "empty Location must not be treated as a redirect loop"
    );
}

#[tokio::test]
async fn exempt_domain_redirect_policy_is_enforced() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            (
                "REQUIRE_HEADERS_EXEMPT_DOMAINS",
                "exempt-a.example.net,exempt-b.example.net",
            ),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route("/start-ok", axum::routing::any(redirect_exempt_ok))
                .route("/start-bad", axum::routing::any(redirect_exempt_bad))
                .fallback(|| async { common::json_text_response(200, "exempt-ok") })
        },
    );

    let allowed = server
        .send(get(
            &target_uri("http://exempt-a.example.net/start-ok"),
            &[],
        ))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(response_text(allowed).await, "exempt-ok");

    let blocked = server
        .send(get(
            &target_uri("http://exempt-a.example.net/start-bad"),
            &[],
        ))
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(blocked).await["message"]
            .as_str()
            .expect("message")
            .contains("not exempt")
    );

    // 携带浏览器请求头时经过正常头部校验，重定向到非豁免域允许。
    let with_header = server
        .send(get(
            &target_uri("http://exempt-a.example.net/start-bad"),
            &[("Origin", "https://client.example.com")],
        ))
        .await;
    assert_eq!(with_header.status(), StatusCode::OK);
}

#[tokio::test]
async fn retries_only_idempotent_requests_restore_state_and_respect_retry_limit() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let flaky = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move |request: axum::extract::Request| {
                let calls = Arc::clone(&calls);
                async move {
                    let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                        .await
                        .unwrap_or_default();
                    let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 1 {
                        return common::json_text_response(502, "down");
                    }
                    common::json_response_value(
                        200,
                        &json!({"ok": true, "body": String::from_utf8_lossy(&body)}),
                    )
                }
            })
        },
    );

    let get_retry = flaky
        .send(get(&target_uri("http://flaky.example.net/a"), &[]))
        .await;
    assert_eq!(get_retry.status(), StatusCode::OK);
    assert_eq!(response_json(get_retry).await["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    calls.store(0, Ordering::SeqCst);
    let put_retry = flaky
        .send(request(
            Method::PUT,
            &target_uri("http://flaky.example.net/b"),
            &[("Content-Type", "text/plain")],
            Body::from("replay-body"),
        ))
        .await;
    assert_eq!(put_retry.status(), StatusCode::OK);
    assert_eq!(response_json(put_retry).await["body"], "replay-body");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 非幂等 POST 不重试：直接返回首次上游响应（此处为 502）。
    calls.store(0, Ordering::SeqCst);
    let post_no_retry = flaky
        .send(request(
            Method::POST,
            &target_uri("http://flaky.example.net/c"),
            &[],
            Body::from("once"),
        ))
        .await;
    assert_eq!(post_no_retry.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(response_text(post_no_retry).await, "down");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 带 Idempotency-Key 的 POST 视为幂等并重试，且保留请求体。
    calls.store(0, Ordering::SeqCst);
    let keyed_retry = flaky
        .send(request(
            Method::POST,
            &target_uri("http://flaky.example.net/d"),
            &[("Idempotency-Key", "abc")],
            Body::from("keyed-body"),
        ))
        .await;
    assert_eq!(keyed_retry.status(), StatusCode::OK);
    assert_eq!(response_json(keyed_retry).await["body"], "keyed-body");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn retries_exhaust_after_two_attempts_and_return_final_upstream_status() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    common::json_text_response(503, "busy")
                }
            })
        },
    );

    let started = Instant::now();
    let response = server
        .send(get(&target_uri("http://always-busy.example.net/a"), &[]))
        .await;
    let elapsed = started.elapsed();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response_text(response).await, "busy");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(
        elapsed >= Duration::from_millis(380),
        "retry backoff 100ms + 300ms expected, got {elapsed:?}"
    );
}

#[tokio::test]
async fn retry_restores_original_method_headers_and_body_after_303() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let seen_clone = Arc::clone(&seen);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            let seen = Arc::clone(&seen_clone);
            let seen_start = Arc::clone(&seen);
            let seen_end = Arc::clone(&seen);
            let end_calls = Arc::new(AtomicUsize::new(0));
            router
                .route(
                    "/start",
                    axum::routing::any(move |request: axum::extract::Request| {
                        let calls = Arc::clone(&calls);
                        let seen = Arc::clone(&seen_start);
                        async move {
                            // 记录原始请求后返回 303。
                            let method = request.method().as_str().to_string();
                            let content_type = request
                                .headers()
                                .get(CONTENT_TYPE)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string);
                            seen.lock().unwrap().push(json!({
                                "path": "/start",
                                "method": method,
                                "content_type": content_type,
                            }));
                            calls.fetch_add(1, Ordering::SeqCst);
                            redirect_response(303, "/end")
                        }
                    }),
                )
                .route(
                    "/end",
                    axum::routing::any(move |request: axum::extract::Request| {
                        let seen = Arc::clone(&seen_end);
                        let end_calls = Arc::clone(&end_calls);
                        async move {
                            let method = request.method().as_str().to_string();
                            let content_type = request
                                .headers()
                                .get(CONTENT_TYPE)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string);
                            seen.lock().unwrap().push(json!({
                                "path": "/end",
                                "method": method,
                                "content_type": content_type,
                            }));
                            if end_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                                common::json_text_response(503, "retry-me")
                            } else {
                                common::json_text_response(204, "")
                            }
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let response = server
        .send(request(
            Method::PUT,
            &target_uri("http://restore.example.net/start"),
            &[("Content-Type", "application/json")],
            Body::from(r#"{"k":"v"}"#),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            json!({"path": "/start", "method": "PUT", "content_type": "application/json"}),
            json!({"path": "/end", "method": "GET", "content_type": null}),
            json!({"path": "/start", "method": "PUT", "content_type": "application/json"}),
            json!({"path": "/end", "method": "GET", "content_type": null}),
        ]
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn large_body_is_replayed_on_307_redirect() {
    let payload = "data".repeat(20 * 1024);
    let seen_bodies = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_bodies);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_BODY_SIZE", "102400"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let seen = Arc::clone(&seen_clone);
            let seen_start = Arc::clone(&seen);
            let seen_finish = Arc::clone(&seen);
            router
                .route(
                    "/start",
                    axum::routing::any(move |request: axum::extract::Request| {
                        let seen = Arc::clone(&seen_start);
                        async move {
                            let method = request.method().as_str().to_string();
                            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                                .await
                                .unwrap_or_default();
                            seen.lock().unwrap().push(format!(
                                "{}:{}",
                                method,
                                String::from_utf8_lossy(&body)
                            ));
                            redirect_response(307, "/finish")
                        }
                    }),
                )
                .route(
                    "/finish",
                    axum::routing::any(move |request: axum::extract::Request| {
                        let seen = Arc::clone(&seen_finish);
                        async move {
                            let method = request.method().as_str().to_string();
                            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                                .await
                                .unwrap_or_default();
                            seen.lock().unwrap().push(format!(
                                "{}:{}",
                                method,
                                String::from_utf8_lossy(&body)
                            ));
                            common::json_text_response(200, "received")
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let response = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/start"),
            &[],
            Body::from(payload.clone()),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_text(response).await, "received");
    let seen = seen_bodies.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], format!("POST:{payload}"));
    assert_eq!(seen[1], format!("POST:{payload}"));
}

#[tokio::test]
async fn request_body_content_length_and_chunked_limits_match_exact_boundary() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_BODY_SIZE", "1024"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move |request: axum::extract::Request| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    echo_request(request).await
                }
            })
        },
    );

    // Content-Length 预检超限：413 且不触达上游。
    let declared = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[("Content-Length", "2048")],
            Body::empty(),
        ))
        .await;
    assert_eq!(declared.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 恰好等于上限的流式请求体被接受。
    let make_chunks = |count: usize| {
        Body::from_stream(stream::iter(
            (0..count).map(|_| Ok::<Bytes, io::Error>(Bytes::from(vec![b'x'; 256]))),
        ))
    };
    let accepted = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[],
            make_chunks(4),
        ))
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(
        response_json(accepted).await["body"]
            .as_str()
            .unwrap()
            .len(),
        1024
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 多一个字节立即 413，且不触达上游。
    let overflow = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[],
            make_chunks(5),
        ))
        .await;
    assert_eq!(overflow.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 超过 1024 的 Content-Length 精确边界：1024 接受。
    let exact_declared = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[("Content-Length", "1024")],
            Body::from(vec![b'y'; 1024]),
        ))
        .await;
    assert_eq!(exact_declared.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // GET 携带 body 不读取也不转发。
    let get_body = server
        .send(request(
            Method::GET,
            &target_uri("http://upload.example.net/upload"),
            &[],
            Body::from("ignored"),
        ))
        .await;
    let echoed = response_json(get_body).await;
    assert_eq!(echoed["body"], "");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn request_body_read_failure_releases_budget_and_returns_error() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_BODY_SIZE", "1024"),
            ("TOTAL_BODY_BUDGET_BYTES", "4"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let broken = Body::from_stream(stream::iter(vec![
        Ok::<Bytes, io::Error>(Bytes::from_static(b"abc")),
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "client gone",
        )),
    ]));
    let response = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[],
            broken,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(
        stats["concurrency"]["totalCount"], 0,
        "body read failure must release the concurrency permit"
    );
    assert_eq!(stats["concurrency"]["activeIPs"], 0);

    // 预算已释放（3 + 2 <= 4），若失败路径泄漏 3 字节预算则本次会返回 503。
    let ok = server
        .send(request(
            Method::POST,
            &target_uri("http://upload.example.net/upload"),
            &[],
            Body::from("ok"),
        ))
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(response_json(ok).await["body"], "ok");
}

#[tokio::test]
async fn stalled_request_body_times_out_with_408_and_releases_resources() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            // 该超时也约束后续请求等待上游响应头的时间，给并行 CI 留出调度余量。
            ("TIMEOUT", "1000"),
            ("MAX_BODY_SIZE", "100"),
            ("TOTAL_BODY_BUDGET_BYTES", "8"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move |_request: axum::extract::Request| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    common::json_text_response(200, "ok")
                }
            })
        },
    );

    let stalled = stream::once(async { Ok::<Bytes, io::Error>(Bytes::from_static(b"abc")) })
        .chain(stream::pending::<Result<Bytes, io::Error>>());
    let response = server
        .send(request(
            Method::POST,
            &target_uri("http://stalled-body.example.net/upload"),
            &[],
            Body::from_stream(stalled),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        response_json(response).await["message"],
        "Request body timeout"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["concurrency"]["activeIPs"], 0);

    // 超时后预算和并发许可均已释放，恰好等于预算的后续请求可成功。
    let ok = server
        .send(request(
            Method::POST,
            &target_uri("http://stalled-body.example.net/upload"),
            &[],
            Body::from("12345678"),
        ))
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn global_body_budget_rejects_concurrent_large_bodies_and_releases() {
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_BODY_SIZE", "64"),
            ("TOTAL_BODY_BUDGET_BYTES", "8"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let entered = Arc::clone(&entered_clone);
            let release = Arc::clone(&release_clone);
            let calls = Arc::clone(&calls_clone);
            router.fallback(move |request: axum::extract::Request| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                let calls = Arc::clone(&calls);
                async move {
                    let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 1 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    echo_request(request).await
                }
            })
        },
    );

    let first = server.send(request(
        Method::POST,
        &target_uri("http://budget.example.net/upload"),
        &[],
        Body::from("12345678"),
    ));
    let second_server = &server;
    let second = async move {
        entered.notified().await;
        let response = second_server
            .send(request(
                Method::POST,
                &target_uri("http://budget.example.net/upload"),
                &[],
                Body::from("abcdefgh"),
            ))
            .await;
        release.notify_one();
        response
    };
    let (first, second) = tokio::join!(first, second);
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(response_json(first).await["body"], "12345678");
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(second).await["message"],
        "Request body memory budget exceeded"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 预算随第一个请求结束释放，后续请求可再次使用。
    let third = server
        .send(request(
            Method::POST,
            &target_uri("http://budget.example.net/upload"),
            &[],
            Body::from("12345678"),
        ))
        .await;
    assert_eq!(third.status(), StatusCode::OK);
}

#[tokio::test]
async fn reload_updates_total_body_budget_limit() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("MAX_BODY_SIZE", "4096"),
            ("TOTAL_BODY_BUDGET_BYTES", "1024"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let target = target_uri("http://budget-reload.example.net/upload");
    let payload = "x".repeat(600);

    let initial = server
        .send(request(
            Method::POST,
            &target,
            &[],
            Body::from(payload.clone()),
        ))
        .await;
    assert_eq!(initial.status(), StatusCode::OK);

    server.set_env("TOTAL_BODY_BUDGET_BYTES", "100");
    let reload_low = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload_low.status(), StatusCode::OK);
    let rejected = server
        .send(request(
            Method::POST,
            &target,
            &[],
            Body::from(payload.clone()),
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(rejected).await["message"],
        "Request body memory budget exceeded"
    );

    server.set_env("TOTAL_BODY_BUDGET_BYTES", "0");
    let reload_unlimited = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload_unlimited.status(), StatusCode::OK);
    let unlimited = server
        .send(request(
            Method::POST,
            &target,
            &[],
            Body::from(payload.clone()),
        ))
        .await;
    assert_eq!(unlimited.status(), StatusCode::OK);

    server.set_env("TOTAL_BODY_BUDGET_BYTES", "2048");
    let reload_high = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload_high.status(), StatusCode::OK);
    let allowed = server
        .send(request(Method::POST, &target, &[], Body::from(payload)))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[tokio::test]
async fn dns_rejects_private_mixed_and_failed_resolution_before_upstream() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let handler = move |router: axum::Router| {
        let calls = Arc::clone(&calls_clone);
        router.fallback(move || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                common::json_text_response(200, "should-not-reach")
            }
        })
    };

    let private_dns = DnsVerifier::new(FnDnsResolver::new(|_host| {
        Ok(vec!["127.0.0.1".parse().expect("ip")])
    }));
    let server = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        handler,
        private_dns,
    );
    let response = server
        .send(get(&target_uri("http://rebind.example.net/data"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let message = response_json(response).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(message.contains("restricted private IP"), "{message}");
    assert!(!message.contains("127.0.0.1"), "{message}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let mixed_dns = DnsVerifier::new(FnDnsResolver::new(|_host| {
        Ok(vec![
            "93.184.216.34".parse().expect("ip"),
            "10.0.0.5".parse().expect("ip"),
        ])
    }));
    let mixed = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| router.fallback(|| async { common::json_text_response(200, "no") }),
        mixed_dns,
    );
    let response = mixed
        .send(get(&target_uri("http://mixed.example.net/data"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let message = response_json(response).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(message.contains("restricted private IP"), "{message}");
    assert!(
        !message.contains("10.0.0.5"),
        "private IP leaked: {message}"
    );
    assert!(
        !message.contains("93.184.216.34"),
        "resolved IP leaked: {message}"
    );

    let failing_dns = DnsVerifier::new(FnDnsResolver::new(|_host| Err("servfail".to_string())));
    let failing = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| router.fallback(|| async { common::json_text_response(200, "no") }),
        failing_dns,
    );
    let response = failing
        .send(get(&target_uri("http://dnsfail.example.net/data"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let message = response_json(response).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(message.contains("could not be resolved"), "{message}");
    assert!(
        !message.contains("servfail"),
        "resolver detail leaked: {message}"
    );
    assert!(!message.contains("DNS lookup failed"), "{message}");

    let empty_dns = DnsVerifier::new(FnDnsResolver::new(|_host| Ok(vec![])));
    let empty = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| router.fallback(|| async { common::json_text_response(200, "no") }),
        empty_dns,
    );
    let response = empty
        .send(get(&target_uri("http://nodata.example.net/data"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(
        response_json(response).await["message"]
            .as_str()
            .expect("message")
            .contains("could not be resolved")
    );
}

#[tokio::test]
async fn dns_cache_is_bounded_and_cleared_on_reload() {
    use std::sync::atomic::AtomicBool;

    let calls = Arc::new(AtomicUsize::new(0));
    let use_private = Arc::new(AtomicBool::new(false));
    let calls_dns = Arc::clone(&calls);
    let private_flag = Arc::clone(&use_private);
    let resolver = FnDnsResolver::new(move |_host| {
        calls_dns.fetch_add(1, Ordering::SeqCst);
        if private_flag.load(Ordering::SeqCst) {
            Ok(vec!["127.0.0.1".parse().expect("ip")])
        } else {
            Ok(vec!["93.184.216.34".parse().expect("ip")])
        }
    });
    let dns = DnsVerifier::new(resolver);
    let server = TestServer::with_mock_upstream_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("pinned-ok"),
        dns,
    );

    let first = server
        .send(get(&target_uri("http://cache-dns.example.net/a"), &[]))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let second = server
        .send(get(&target_uri("http://cache-dns.example.net/b"), &[]))
        .await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);

    use_private.store(true, Ordering::SeqCst);
    let blocked = server
        .send(get(&target_uri("http://cache-dns.example.net/c"), &[]))
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let blocked_again = server
        .send(get(&target_uri("http://cache-dns.example.net/d"), &[]))
        .await;
    assert_eq!(blocked_again.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "private result is cached briefly"
    );

    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);
    use_private.store(false, Ordering::SeqCst);
    let recovered = server
        .send(get(&target_uri("http://cache-dns.example.net/e"), &[]))
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn native_client_bearer_json_post_without_origin_is_proxied() {
    let payload = r#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#;
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            (
                "REQUIRE_HEADERS_EXEMPT_DOMAINS",
                "api.native-client.example.net",
            ),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let response = server
        .send(request(
            Method::POST,
            &target_uri("http://api.native-client.example.net/v1/chat/completions"),
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer client-token"),
                ("X-Custom-Client", "native-app"),
            ],
            Body::from(payload),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let echoed = response_json(response).await;
    assert_eq!(echoed["method"], "POST");
    assert_eq!(echoed["body"], payload);
    let headers = echoed["headers"].as_object().expect("headers");
    assert_eq!(
        headers.get("authorization").and_then(Value::as_str),
        Some("Bearer client-token")
    );
    assert_eq!(
        headers.get("content-type").and_then(Value::as_str),
        Some("application/json")
    );
    assert_eq!(
        headers.get("x-custom-client").and_then(Value::as_str),
        Some("native-app")
    );
    assert!(!headers.contains_key("x-proxy-key"));
}

#[tokio::test]
async fn multi_value_upstream_headers_and_multiple_vary_headers_are_preserved() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router.fallback(|| async {
                let mut response = Response::new(Body::from("multi-value-body"));
                let headers = response.headers_mut();
                headers.insert(CONTENT_TYPE, "text/plain".parse().expect("header"));
                headers.append("link", "</a.css>; rel=preload".parse().expect("header"));
                headers.append("link", "</b.js>; rel=preload".parse().expect("header"));
                headers.append(
                    "www-authenticate",
                    "Basic realm=\"one\"".parse().expect("header"),
                );
                headers.append(
                    "www-authenticate",
                    "Bearer realm=\"two\"".parse().expect("header"),
                );
                headers.append("vary", "Accept-Encoding".parse().expect("header"));
                headers.append("vary", "Accept-Language".parse().expect("header"));
                response
            })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://multi.example.net/data"),
            &[("Origin", "https://client.example.com")],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let links: Vec<&str> = response
        .headers()
        .get_all("link")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(links, vec!["</a.css>; rel=preload", "</b.js>; rel=preload"]);
    let auths: Vec<&str> = response
        .headers()
        .get_all("www-authenticate")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(auths, vec!["Basic realm=\"one\"", "Bearer realm=\"two\""]);
    let vary: Vec<&str> = response
        .headers()
        .get_all("vary")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(vary.len(), 2, "all Vary values must be preserved: {vary:?}");
    let vary_joined = vary.join(", ");
    assert!(vary_joined.contains("Accept-Encoding"));
    assert!(vary_joined.contains("Accept-Language"));
    assert_eq!(response_text(response).await, "multi-value-body");
}

#[tokio::test]
async fn dns_and_redirect_private_errors_do_not_leak_ips_in_responses_or_logs() {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_received = Arc::clone(&received);
    let upstream = common::spawn_upstream(move |router| {
        router
            .route(
                "/redirect-private",
                axum::routing::any(|| async {
                    redirect_response(302, "http://private-target.example.net/secret")
                }),
            )
            .route(
                "/redirect-dns-fail",
                axum::routing::any(|| async {
                    redirect_response(302, "http://failing-target.example.net/secret")
                }),
            )
            .route(
                "/hook",
                axum::routing::post(move |request: axum::extract::Request| {
                    let hook_received = Arc::clone(&hook_received);
                    async move {
                        let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                            .await
                            .unwrap_or_default();
                        if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                            hook_received.lock().unwrap().push(value);
                        }
                        common::json_text_response(200, "ok")
                    }
                }),
            )
            .fallback(|| async { common::json_text_response(200, "ok") })
    });
    let upstream_addr = upstream.addr;
    let hook_url = format!("http://127.0.0.1:{}/hook", upstream_addr.port());
    let dns = DnsVerifier::new(FnDnsResolver::new(|host| match host {
        "private-target.example.net" | "direct-private.example.net" => {
            Ok(vec!["10.0.0.5".parse().expect("private test IP")])
        }
        "failing-target.example.net" => Err("servfail 10.0.0.5".to_string()),
        _ => Ok(vec!["93.184.216.34".parse().expect("public test IP")]),
    }));
    let server = TestServer::with_mock_upstream_and_dns(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("LOG_WEBHOOK", &hook_url),
        ],
        "127.0.0.1:40000",
        upstream,
        upstream_addr,
        Some(dns),
    );

    let redirect = server
        .send(get(
            &target_uri("http://allowed.example.net/redirect-private"),
            &[],
        ))
        .await;
    assert_eq!(redirect.status(), StatusCode::FORBIDDEN);
    let redirect_message = response_json(redirect).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(
        redirect_message.starts_with("Redirect blocked:"),
        "{redirect_message}"
    );
    assert!(
        redirect_message.contains("restricted private IP"),
        "{redirect_message}"
    );
    assert!(
        !redirect_message.contains("10.0.0.5"),
        "IP leaked: {redirect_message}"
    );

    let direct = server
        .send(get(
            &target_uri("http://direct-private.example.net/data"),
            &[],
        ))
        .await;
    assert_eq!(direct.status(), StatusCode::FORBIDDEN);
    let direct_message = response_json(direct).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(
        direct_message.contains("restricted private IP"),
        "{direct_message}"
    );
    assert!(
        !direct_message.contains("10.0.0.5"),
        "IP leaked: {direct_message}"
    );

    let redirect_dns_fail = server
        .send(get(
            &target_uri("http://allowed.example.net/redirect-dns-fail"),
            &[],
        ))
        .await;
    assert_eq!(redirect_dns_fail.status(), StatusCode::FORBIDDEN);
    let redirect_dns_message = response_json(redirect_dns_fail).await["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(
        redirect_dns_message.starts_with("Redirect blocked:")
            && redirect_dns_message.contains("could not be resolved"),
        "{redirect_dns_message}"
    );
    assert!(!redirect_dns_message.contains("servfail"));
    assert!(!redirect_dns_message.contains("10.0.0.5"));

    server.state().snapshot().logger.flush_buffer();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && received.lock().unwrap().len() < 3 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let payloads = received.lock().unwrap().clone();
    assert!(
        payloads.len() >= 3,
        "expected three DNS error logs, got {}: {payloads:?}",
        payloads.len()
    );
    let serialized = serde_json::to_string(&payloads).expect("serialize logs");
    assert!(
        !serialized.contains("10.0.0.5"),
        "IP leaked in logs: {serialized}"
    );
    assert!(
        !serialized.contains("93.184.216.34"),
        "public candidate leaked in logs: {serialized}"
    );
    assert!(
        !serialized.contains("servfail"),
        "resolver detail leaked in logs: {serialized}"
    );
    assert!(serialized.contains("restricted private IP"));
    assert!(serialized.contains("could not be resolved"));
    assert!(
        serialized.contains("\"requestId\":\"req-"),
        "error logs should carry a non-null per-request id: {serialized}"
    );
}
