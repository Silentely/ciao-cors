//! Phase 1 HTTP 路由、配置契约与管理 API 集成测试。

mod common;

use axum::body::Body;
use axum::http::{Method, StatusCode};
use ciao_cors::VERSION;
use common::{
    TestServer, get, header_str, post, query_mode_uri, request, response_json, response_text,
    target_uri,
};
use serde_json::{Value, json};

#[tokio::test]
async fn health_endpoints_return_runtime_fields_without_auth_or_rate_limit() {
    let server = TestServer::new(&[
        ("PROXY_API_KEY", "proxy-secret"),
        ("API_KEY", "admin-secret"),
        ("RATE_LIMIT", "0"),
        ("REQUIRE_HEADERS", "true"),
    ]);

    for path in ["/health", "/_health"] {
        let response = server.send(get(path, &[])).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            header_str(&response, "access-control-allow-origin"),
            Some("*")
        );
        let body = response_json(response).await;
        assert_eq!(body["status"], "healthy");
        assert_eq!(body["ok"], true);
        assert_eq!(body["healthy"], true);
        assert_eq!(body["version"], VERSION);
        assert_eq!(body["profile"], "standard");
        let timestamp = body["timestamp"].as_str().expect("timestamp string");
        assert!(timestamp.ends_with('Z'));
        assert_eq!(timestamp.len(), 24);
    }

    let post_health = server
        .send(request(Method::POST, "/health", &[], Body::empty()))
        .await;
    assert_eq!(post_health.status(), StatusCode::OK);
    assert_eq!(response_json(post_health).await["status"], "healthy");
}

#[tokio::test]
async fn health_cors_echoes_allowlisted_origin_with_credentials() {
    let server = TestServer::new(&[
        (
            "ALLOWED_ORIGINS",
            "https://frontend.example.com,https://second.example.com",
        ),
        ("ALLOW_CREDENTIALS", "true"),
    ]);

    let allowed = server
        .send(get(
            "/health",
            &[("Origin", "https://frontend.example.com")],
        ))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(
        header_str(&allowed, "access-control-allow-origin"),
        Some("https://frontend.example.com")
    );
    assert_eq!(
        header_str(&allowed, "access-control-allow-credentials"),
        Some("true")
    );
    assert!(
        header_str(&allowed, "vary")
            .expect("vary header")
            .to_ascii_lowercase()
            .contains("origin")
    );

    let denied = server
        .send(get("/health", &[("Origin", "https://evil.example.com")]))
        .await;
    assert_eq!(denied.status(), StatusCode::OK);
    assert_eq!(header_str(&denied, "access-control-allow-origin"), None);
    assert_eq!(
        header_str(&denied, "access-control-allow-credentials"),
        None
    );
}

#[tokio::test]
async fn options_preflight_is_unauthenticated_and_mirrors_actual_policy() {
    let server = TestServer::new(&[
        ("PROXY_API_KEY", "proxy-secret"),
        ("RATE_LIMIT", "0"),
        ("REQUIRE_HEADERS", "true"),
    ]);

    for _ in 0..3 {
        let response = server
            .send(request(
                Method::OPTIONS,
                "/example.com",
                &[
                    ("Origin", "https://myapp.com"),
                    (
                        "Access-Control-Request-Headers",
                        "X-Custom-Header, Authorization",
                    ),
                ],
                Body::empty(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            header_str(&response, "access-control-allow-origin"),
            Some("*")
        );
        assert_eq!(
            header_str(&response, "access-control-allow-credentials"),
            None
        );
        let allow_headers = header_str(&response, "access-control-allow-headers")
            .expect("allow headers")
            .to_string();
        assert!(allow_headers.contains("X-Custom-Header"));
        assert!(allow_headers.contains("Authorization"));
        assert!(response_text(response).await.is_empty());
    }

    let credentials = TestServer::new(&[
        ("ALLOWED_ORIGINS", "https://app.example.com"),
        ("ALLOW_CREDENTIALS", "true"),
    ]);
    let allowed = credentials
        .send(request(
            Method::OPTIONS,
            "/preflight.example.net/data",
            &[
                ("Origin", "https://app.example.com"),
                ("Access-Control-Request-Method", "POST"),
                (
                    "Access-Control-Request-Headers",
                    "authorization, content-type",
                ),
            ],
            Body::empty(),
        ))
        .await;
    assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_str(&allowed, "access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(
        header_str(&allowed, "access-control-allow-credentials"),
        Some("true")
    );
    assert!(
        header_str(&allowed, "access-control-allow-methods")
            .expect("allow methods")
            .contains("POST")
    );
    assert!(
        header_str(&allowed, "access-control-allow-headers")
            .expect("allow headers")
            .to_ascii_lowercase()
            .contains("authorization")
    );

    let denied = credentials
        .send(request(
            Method::OPTIONS,
            "/preflight.example.net/data",
            &[("Origin", "https://evil.example.com")],
            Body::empty(),
        ))
        .await;
    assert_eq!(denied.status(), StatusCode::NO_CONTENT);
    assert_eq!(header_str(&denied, "access-control-allow-origin"), None);
    assert_eq!(
        header_str(&denied, "access-control-allow-credentials"),
        None
    );
}

#[tokio::test]
async fn malformed_path_encoding_returns_400_before_auth() {
    let server = TestServer::new(&[
        ("PROXY_API_KEY", "proxy-secret"),
        ("REQUIRE_HEADERS", "true"),
    ]);
    let response = server.send(get("/%E0%A4%A", &[])).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["error"], true);
    assert_eq!(body["code"], 400);
    assert_eq!(body["message"], "Invalid URL encoding");
    assert!(body["timestamp"].is_string());
}

#[tokio::test]
async fn path_and_query_modes_feed_the_same_target_pipeline() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("BLOCKED_KEYWORDS", ".m3u8"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("video-ok"),
    );

    let raw = server
        .send(get(&target_uri("http://example.com/video.m3u8"), &[]))
        .await;
    assert_eq!(raw.status(), StatusCode::FORBIDDEN);
    let raw_body = response_json(raw).await;
    assert!(
        raw_body["message"]
            .as_str()
            .expect("message")
            .contains("blocked keyword: .m3u8")
    );

    let query = server
        .send(get(&query_mode_uri(" http://example.com/video.m3u8 "), &[]))
        .await;
    assert_eq!(query.status(), StatusCode::FORBIDDEN);
    let query_body = response_json(query).await;
    assert!(
        query_body["message"]
            .as_str()
            .expect("message")
            .contains("blocked keyword: .m3u8")
    );

    let encoded_path = server
        .send(get(&target_uri("http://example.com/video%2Em3u8"), &[]))
        .await;
    assert_eq!(encoded_path.status(), StatusCode::FORBIDDEN);

    let double_encoded_path = server
        .send(get(&target_uri("http://example.com/video%252Em3u8"), &[]))
        .await;
    assert_eq!(double_encoded_path.status(), StatusCode::FORBIDDEN);

    let public_target = server
        .send(get(&query_mode_uri("http://example.com/ok"), &[]))
        .await;
    assert_eq!(public_target.status(), StatusCode::OK);
    assert_eq!(response_text(public_target).await, "video-ok");
}

#[tokio::test]
async fn url_format_and_length_validation_match_contract() {
    let server = TestServer::with_mock_upstream(
        &[("REQUIRE_HEADERS", "false"), ("MAX_URL_LENGTH", "20")],
        "127.0.0.1:40000",
        common::static_upstream("local-ok"),
    );

    for path in ["/favicon.ico", "/robots.txt", "/ab", "/abc"] {
        let response = server.send(get(path, &[])).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body = response_json(response).await;
        assert_eq!(body["message"], "Invalid URL format");
        assert_eq!(
            body["usage"],
            "https://your-domain.com/{target-url} or https://your-domain.com/?url={target-url}"
        );
        assert_eq!(body["example"], "https://your-domain.com/httpbin.org/get");
        assert!(body["timestamp"].is_string());
    }

    let too_long = server
        .send(get("/example.com/this-is-longer-than-twenty", &[]))
        .await;
    assert_eq!(too_long.status(), StatusCode::BAD_REQUEST);
    let body = response_json(too_long).await;
    assert_eq!(body["message"], "URL too long");
    assert!(body.get("usage").is_none());

    // `localhostx` 不含 `.`/`:` 但以 localhost 开头，格式校验必须放行。
    // 无 scheme 时 fixUrl 补 `https://`，而测试上游是明文 HTTP，因此得到 502 而非 400。
    let localhost_prefix = server.send(get(&target_uri("localhostx"), &[])).await;
    assert_eq!(localhost_prefix.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn proxy_api_key_auth_supports_headers_query_and_conditional_stripping() {
    let server = TestServer::with_mock_upstream(
        &[
            ("PROXY_API_KEY", "proxy-secret"),
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );

    let missing = server
        .send(get(&target_uri("http://example.com/ok"), &[]))
        .await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        header_str(&missing, "access-control-allow-origin"),
        Some("*")
    );
    let missing_body = response_json(missing).await;
    assert_eq!(missing_body["error"], true);
    assert_eq!(missing_body["code"], 401);
    assert_eq!(missing_body["message"], "Invalid or missing Proxy API Key");
    assert_eq!(missing_body["header"], "X-Proxy-Key");

    let wrong = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("X-Proxy-Key", "wrong")],
        ))
        .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let valid_header = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("X-Proxy-Key", "proxy-secret")],
        ))
        .await;
    assert_eq!(valid_header.status(), StatusCode::OK);
    let echoed = response_json(valid_header).await;
    assert_eq!(echoed["uri"], "/ok");
    assert!(echoed["headers"].get("x-proxy-key").is_none());

    let valid_proxy_auth = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("Proxy-Authorization", "Bearer proxy-secret")],
        ))
        .await;
    assert_eq!(valid_proxy_auth.status(), StatusCode::OK);

    let valid_private_target = server
        .send(get(
            &target_uri("http://127.0.0.1/secret"),
            &[("X-Proxy-Key", "proxy-secret")],
        ))
        .await;
    assert_eq!(valid_private_target.status(), StatusCode::FORBIDDEN);

    let valid_query = server
        .send(get(
            "/?url=http%3A%2F%2Fexample.com%2Fok&proxy_key=proxy-secret",
            &[],
        ))
        .await;
    assert_eq!(valid_query.status(), StatusCode::OK);

    let valid_query_path = server
        .send(get(
            &target_uri("http://example.com/ok?proxy_key=proxy-secret&keep=1"),
            &[],
        ))
        .await;
    assert_eq!(valid_query_path.status(), StatusCode::OK);
    let echoed = response_json(valid_query_path).await;
    assert_eq!(echoed["uri"], "/ok?keep=1");
    assert!(
        !echoed["uri"].as_str().expect("uri").contains("proxy_key"),
        "proxy_key must be stripped from forwarded URL"
    );

    // 仅当 proxy_key 查询值与 PROXY_API_KEY 匹配时才从目标路径中剥离。
    let strip_server = TestServer::with_mock_upstream(
        &[
            ("PROXY_API_KEY", "real-secret"),
            ("REQUIRE_HEADERS", "false"),
            ("BLOCKED_KEYWORDS", ".m3u8"),
        ],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let stripped = strip_server
        .send(get(
            &target_uri("http://example.com/ok?proxy_key=real-secret&x=1"),
            &[],
        ))
        .await;
    assert_eq!(stripped.status(), StatusCode::OK);
    let echoed = response_json(stripped).await;
    assert_eq!(echoed["uri"], "/ok?x=1");

    let not_stripped = strip_server
        .send(get(
            &target_uri("http://example.com/ok?proxy_key=.m3u8&x=1"),
            &[("X-Proxy-Key", "real-secret")],
        ))
        .await;
    assert_eq!(not_stripped.status(), StatusCode::FORBIDDEN);
    let body = response_json(not_stripped).await;
    assert!(body["message"].as_str().expect("message").contains(".m3u8"));
}

#[tokio::test]
async fn required_headers_and_domain_exemptions_match_contract() {
    let default_server = TestServer::with_mock_upstream(
        &[("REQUIRE_HEADERS", "true")],
        "127.0.0.1:40000",
        common::static_upstream("data-ok"),
    );
    let missing = default_server
        .send(get(&target_uri("http://default.example.net/data"), &[]))
        .await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    let missing_body = response_json(missing).await;
    assert_eq!(
        missing_body["message"],
        "Missing required request header. Must specify one of: origin, x-requested-with"
    );
    assert_eq!(
        missing_body["usage"],
        "Add \"Origin\" or \"X-Requested-With\" header to your request"
    );

    for headers in [
        vec![("Origin", "https://client.example.com")],
        vec![("X-Requested-With", "XMLHttpRequest")],
        vec![("Origin", "")],
    ] {
        let response = default_server
            .send(get(
                &target_uri("http://default.example.net/data"),
                &headers,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "headers {headers:?}");
    }

    let exempt_server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            (
                "REQUIRE_HEADERS_EXEMPT_DOMAINS",
                "API.Example.COM., translate.example.org",
            ),
        ],
        "127.0.0.1:40000",
        common::static_upstream("exempt-ok"),
    );
    let upstream_port = exempt_server.upstream_port().expect("mock upstream port");
    for target in [
        "http://api.example.com/data".to_string(),
        "http://translate.example.org/v1/translate".to_string(),
        format!("http://API.Example.COM.:{upstream_port}/data"),
        "http://api.example.com".to_string(),
    ] {
        let response = exempt_server.send(get(&target_uri(&target), &[])).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "exempt target should pass header validation: {target}"
        );
    }

    for target in [
        "evil-api.example.com/data",
        "api.example.com.evil.test/data",
        "api.example.co/data",
        "sub.api.example.com/data",
    ] {
        let response = exempt_server.send(get(&target_uri(target), &[])).await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "must not be exempt: {target}"
        );
    }

    let query_mode = exempt_server
        .send(get(
            &query_mode_uri("http://api.example.com/v1/items?limit=1"),
            &[],
        ))
        .await;
    assert_eq!(query_mode.status(), StatusCode::OK);

    let unsupported = exempt_server
        .send(get(&query_mode_uri("ftp://api.example.com/file"), &[]))
        .await;
    assert_eq!(unsupported.status(), StatusCode::FORBIDDEN);

    let with_header_unsupported = exempt_server
        .send(get(
            &query_mode_uri("ftp://api.example.com/file"),
            &[("Origin", "https://client.example.com")],
        ))
        .await;
    assert_eq!(with_header_unsupported.status(), StatusCode::FORBIDDEN);
    let body = response_json(with_header_unsupported).await;
    assert_eq!(body["message"], "Unsupported URL protocol");

    let malformed = exempt_server.send(get("/%E0%A4%A", &[])).await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn exempt_domain_url_confusion_forms_resolve_consistently() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            ("REQUIRE_HEADERS_EXEMPT_DOMAINS", "api.example.com"),
            ("ENABLE_CACHE", "false"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("confusion-ok"),
    );
    let upstream_port = server.upstream_port().expect("mock upstream port");

    let allowed_paths = [
        target_uri(&format!("http://API.Example.COM.:{upstream_port}/data")),
        "/http://api.example.com%5C@evil.com/x".to_string(),
        "/http://api%2Eexample.com/x".to_string(),
        target_uri("http://api.example.com/@evil.example.org/x"),
    ];
    for path in allowed_paths {
        let response = server.send(get(&path, &[])).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }

    let blocked_paths = [
        "/http://evil.example.org%2F@api.example.com/x".to_string(),
        "/http://evil.example.org%23@api.example.com".to_string(),
    ];
    for path in blocked_paths {
        let response = server.send(get(&path, &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn header_exemption_does_not_bypass_other_static_policies() {
    let blocked_domain = TestServer::new(&[
        ("REQUIRE_HEADERS", "true"),
        (
            "REQUIRE_HEADERS_EXEMPT_DOMAINS",
            "blocked-exempt.example.net",
        ),
        ("BLOCKED_DOMAINS", "blocked-exempt.example.net"),
    ]);
    let response = blocked_domain
        .send(get(&target_uri("blocked-exempt.example.net/"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(response).await["message"], "Domain blocked");

    let proxy_key = TestServer::new(&[
        ("REQUIRE_HEADERS", "true"),
        ("REQUIRE_HEADERS_EXEMPT_DOMAINS", "key-exempt.example.net"),
        ("PROXY_API_KEY", "exempt-proxy-key"),
    ]);
    let response = proxy_key
        .send(get(&target_uri("key-exempt.example.net/"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let allowlist = TestServer::new(&[
        ("REQUIRE_HEADERS", "true"),
        (
            "REQUIRE_HEADERS_EXEMPT_DOMAINS",
            "not-in-allowlist.example.net",
        ),
        ("ALLOWED_DOMAINS", "allowed-only.example.net"),
    ]);
    let response = allowlist
        .send(get(&target_uri("not-in-allowlist.example.net/"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(response).await["message"],
        "Domain not allowed"
    );

    let origin_allowlist = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            (
                "REQUIRE_HEADERS_EXEMPT_DOMAINS",
                "origin-exempt.example.net",
            ),
            ("ALLOWED_ORIGINS", "https://trusted.example.com"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("origin-ok"),
    );
    let denied = origin_allowlist
        .send(get(
            &target_uri("http://origin-exempt.example.net/"),
            &[("Origin", "https://evil.example.com")],
        ))
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(denied).await["message"], "Origin not allowed");

    let allowed = origin_allowlist
        .send(get(
            &target_uri("http://origin-exempt.example.net/"),
            &[("Origin", "https://trusted.example.com")],
        ))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[tokio::test]
async fn hot_reload_updates_exempt_domains_immediately() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "true"),
            ("REQUIRE_HEADERS_EXEMPT_DOMAINS", "reload-a.example.net"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("reload-ok"),
    );

    assert_eq!(
        server
            .send(get(&target_uri("http://reload-a.example.net/"), &[]))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .send(get(&target_uri("http://reload-b.example.net/"), &[]))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    server.set_env("REQUIRE_HEADERS_EXEMPT_DOMAINS", "reload-b.example.net");
    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);
    let body = response_json(reload).await;
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "Configuration reloaded successfully");
    assert_eq!(body["profile"], "standard");

    assert_eq!(
        server
            .send(get(&target_uri("http://reload-a.example.net/"), &[]))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .send(get(&target_uri("http://reload-b.example.net/"), &[]))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn management_api_masks_secrets_and_exposes_runtime_contract() {
    let server = TestServer::new(&[
        ("API_KEY", "admin-secret"),
        ("PROXY_API_KEY", "proxy-secret"),
        ("LOG_WEBHOOK", "https://hooks.example.com/log"),
        (
            "REQUIRE_HEADERS_EXEMPT_DOMAINS",
            "API.Example.COM., other.example.org",
        ),
    ]);
    let auth = [("Authorization", "Bearer admin-secret")];

    let unauth = server.send(get("/_api/stats", &[])).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        header_str(&unauth, "access-control-allow-origin"),
        Some("*")
    );
    let unauth_body = response_json(unauth).await;
    assert_eq!(unauth_body["error"], true);
    assert_eq!(unauth_body["code"], 401);
    assert_eq!(unauth_body["message"], "Invalid API key");

    let health = server.send(get("/_api/health", &auth)).await;
    assert_eq!(health.status(), StatusCode::OK);
    let health_body = response_json(health).await;
    assert_eq!(health_body["status"], "healthy");
    assert_eq!(health_body["version"], VERSION);
    assert_eq!(health_body["profile"], "standard");
    assert!(health_body["memory"].is_object());
    assert!(health_body["memory"]["rss"].is_number() || health_body["memory"]["rss"].is_null());
    assert!(health_body["memory"]["heapTotal"].is_null());
    assert!(health_body["memory"]["heapUsed"].is_null());
    assert!(health_body["memory"].get("cgroupBytes").is_some());

    let config_response = server.send(get("/_api/config", &auth)).await;
    assert_eq!(config_response.status(), StatusCode::OK);
    let config_body = response_json(config_response).await;
    assert_eq!(config_body["apiKey"], "***");
    assert_eq!(config_body["proxyApiKey"], "***");
    assert_eq!(config_body["logWebhook"], "***");
    assert_eq!(config_body["resourceProfile"], "standard");
    assert_eq!(
        config_body["requireHeadersExemptDomains"],
        json!(["api.example.com", "other.example.org"])
    );
    assert_eq!(config_body["maxCacheBytes"], 33_554_432_u64);
    assert_eq!(config_body["maxCacheEntryBytes"], 2_097_152_u64);
    assert_eq!(config_body["cacheTtl"], 60_000);
    assert_eq!(config_body["maxUrlLength"], 2048);
    assert!(config_body.get("blockedIPs").is_some());

    let stats = server.send(get("/_api/stats", &auth)).await;
    assert_eq!(stats.status(), StatusCode::OK);
    let stats_body = response_json(stats).await;
    assert_eq!(stats_body["stats"]["totalRequests"], 0);
    assert_eq!(stats_body["stats"]["successfulRequests"], 0);
    assert_eq!(stats_body["stats"]["failedRequests"], 0);
    assert!(stats_body["stats"]["topDomains"].is_object());
    assert!(stats_body["stats"]["topIPs"].is_object());
    assert!(stats_body["stats"]["statusCodes"].is_object());
    assert!(stats_body["stats"]["hourlyStats"].is_array());
    assert_eq!(stats_body["rateLimiter"]["totalIPs"], 0);
    assert_eq!(stats_body["rateLimiter"]["totalRequests"], 0);
    assert_eq!(stats_body["concurrency"]["totalCount"], 0);
    assert_eq!(stats_body["concurrency"]["activeIPs"], 0);
    assert_eq!(stats_body["cache"]["entries"], 0);
    assert_eq!(stats_body["cache"]["bytes"], 0);
    assert_eq!(stats_body["cache"]["pendingReservedBytes"], 0);
    assert_eq!(stats_body["cache"]["maxBytes"], 33_554_432_u64);
    assert_eq!(stats_body["cache"]["maxEntries"], 1000);
    assert!(stats_body["uptime"].is_number());
    assert_eq!(stats_body["version"], VERSION);

    let performance = server.send(get("/_api/performance", &auth)).await;
    assert_eq!(performance.status(), StatusCode::OK);
    let performance_body = response_json(performance).await;
    assert_eq!(performance_body["requestsPerMinute"], 0);
    assert_eq!(performance_body["averageResponseTime"], 0.0);
    assert_eq!(performance_body["errorRate"], 0.0);
    assert_eq!(performance_body["topEndpoints"], json!([]));

    let version = server.send(get("/_api/version", &auth)).await;
    assert_eq!(version.status(), StatusCode::OK);
    let version_body = response_json(version).await;
    assert_eq!(version_body["version"], VERSION);
    assert!(
        version_body["runtime"]
            .as_str()
            .expect("runtime")
            .starts_with("Rust ")
    );
    assert!(
        version_body["rustc"]
            .as_str()
            .expect("rustc")
            .starts_with("rustc ")
    );
    assert!(version_body["typescript"].is_null());
    assert!(version_body["v8"].is_null());

    let clear_get = server.send(get("/_api/clear-cache", &auth)).await;
    assert_eq!(clear_get.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(header_str(&clear_get, "allow"), Some("POST"));
    let clear_get_body = response_json(clear_get).await;
    assert_eq!(clear_get_body["message"], "Method not allowed. Use POST");

    let clear_post = server.send(post("/_api/clear-cache", &auth)).await;
    assert_eq!(clear_post.status(), StatusCode::OK);
    let clear_body = response_json(clear_post).await;
    assert_eq!(clear_body["success"], true);
    assert_eq!(
        clear_body["message"],
        "Cache cleared successfully (0 entries, 0 bytes)"
    );
}

#[tokio::test]
async fn management_auth_supports_query_key_trailing_slash_and_rejects_bad_keys() {
    let server = TestServer::new(&[("API_KEY", "admin-secret"), ("ENABLE_LOGGING", "false")]);

    let query_key = server
        .send(get("/_api/health/?key=admin-secret", &[]))
        .await;
    assert_eq!(query_key.status(), StatusCode::OK);
    assert_eq!(response_json(query_key).await["status"], "healthy");

    let raw_auth = server
        .send(get("/_api/health/", &[("Authorization", "admin-secret")]))
        .await;
    assert_eq!(raw_auth.status(), StatusCode::OK);

    let trailing_slash = server
        .send(get(
            "/_api/config/",
            &[("Authorization", "Bearer admin-secret")],
        ))
        .await;
    assert_eq!(trailing_slash.status(), StatusCode::OK);

    for candidate in ["exact", "admin", "admin-secret-extra", "admin-secreT"] {
        let header = format!("Bearer {candidate}");
        let response = server
            .send(get("/_api/health", &[("Authorization", &header)]))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{candidate}");
    }
    let empty_header = server
        .send(get("/_api/health", &[("Authorization", "Bearer ")]))
        .await;
    assert_eq!(empty_header.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn management_disabled_unknown_route_and_header_priority() {
    let disabled = TestServer::new(&[
        ("API_KEY", "admin-secret"),
        ("ENABLE_MANAGEMENT_API", "false"),
    ]);
    let disabled_response = disabled.send(get("/_api/stats", &[])).await;
    assert_eq!(disabled_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(disabled_response).await["message"],
        "Management API disabled"
    );

    let server = TestServer::new(&[("API_KEY", "admin-secret"), ("ENABLE_LOGGING", "false")]);
    let unknown = server
        .send(get(
            "/_api/unknown",
            &[("Authorization", "Bearer admin-secret")],
        ))
        .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(unknown).await["message"],
        "API endpoint not found"
    );

    let wrong_header = server
        .send(get(
            "/_api/health?key=admin-secret",
            &[("Authorization", "Bearer wrong")],
        ))
        .await;
    assert_eq!(wrong_header.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(wrong_header).await["message"],
        "Invalid API key"
    );
}

#[tokio::test]
async fn management_mutations_require_auth_and_post() {
    let server = TestServer::new(&[
        ("API_KEY", "management-test-key"),
        ("ENABLE_LOGGING", "false"),
        ("ENABLE_STATS", "true"),
    ]);
    let auth = [("Authorization", "Bearer management-test-key")];

    for path in [
        "/_api/reset-stats",
        "/_api/clear-cache",
        "/_api/reload-config",
    ] {
        let unauth = server.send(post(path, &[])).await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED, "{path}");
        let get_response = server.send(get(path, &auth)).await;
        assert_eq!(
            get_response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{path}"
        );
        assert_eq!(header_str(&get_response, "allow"), Some("POST"));
        let post_response = server.send(post(path, &auth)).await;
        assert_eq!(post_response.status(), StatusCode::OK, "{path}");
        let body = response_json(post_response).await;
        assert_eq!(body["success"], true, "{path}");
    }
}

#[tokio::test]
async fn management_can_be_disabled_and_stats_can_be_disabled() {
    let disabled = TestServer::new(&[("ENABLE_MANAGEMENT_API", "false")]);
    let response = disabled.send(get("/_api/health", &[])).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(response).await["message"],
        "Management API disabled"
    );

    let stats_disabled = TestServer::new(&[("ENABLE_STATS", "false")]);
    let stats = stats_disabled.send(get("/_api/stats", &[])).await;
    assert_eq!(stats.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(stats).await["message"], "Stats disabled");

    let performance = stats_disabled.send(get("/_api/performance", &[])).await;
    assert_eq!(performance.status(), StatusCode::NOT_FOUND);

    let reset_get = stats_disabled.send(get("/_api/reset-stats", &[])).await;
    assert_eq!(reset_get.status(), StatusCode::METHOD_NOT_ALLOWED);
    let reset_post = stats_disabled.send(post("/_api/reset-stats", &[])).await;
    assert_eq!(reset_post.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(reset_post).await["message"], "Stats disabled");

    let health = stats_disabled.send(get("/_api/health", &[])).await;
    assert_eq!(health.status(), StatusCode::OK);

    // 未配置 API_KEY 时管理接口按现有契约保持公开。
    let open = TestServer::new(&[]);
    let open_health = open.send(get("/_api/health", &[])).await;
    assert_eq!(open_health.status(), StatusCode::OK);
    assert_eq!(response_json(open_health).await["status"], "healthy");
}

#[tokio::test]
async fn management_reload_applies_profile_and_rejects_invalid_config_atomically() {
    let server = TestServer::new(&[("RESOURCE_PROFILE", "standard")]);
    assert_eq!(
        response_json(server.send(get("/_api/health", &[])).await).await["profile"],
        "standard"
    );

    server.set_env("RESOURCE_PROFILE", "low-memory");
    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);
    let body = response_json(reload).await;
    assert_eq!(body["success"], true);
    assert_eq!(body["profile"], "low-memory");

    let config = response_json(server.send(get("/_api/config", &[])).await).await;
    assert_eq!(config["resourceProfile"], "low-memory");
    assert_eq!(config["rateLimit"], 500);
    assert_eq!(config["rateLimitWindow"], 60_000);
    assert_eq!(config["concurrentLimit"], 4);
    assert_eq!(config["totalConcurrentLimit"], 16);
    assert_eq!(config["maxBodySize"], 1_048_576);
    assert_eq!(config["maxCacheEntries"], 32);
    assert_eq!(config["maxCacheBytes"], 8_388_608);
    assert_eq!(config["maxCacheEntryBytes"], 262_144);
    assert_eq!(config["cacheTtl"], 15_000);

    let health = response_json(server.send(get("/_api/health", &[])).await).await;
    assert_eq!(health["profile"], "low-memory");

    server.set_env("ALLOWED_DOMAINS", ".,...");
    let failed = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let failed_body = response_json(failed).await;
    assert_eq!(failed_body["success"], false);
    assert_eq!(failed_body["error"], "Failed to reload configuration");
    assert_eq!(
        failed_body["message"],
        "ALLOWED_DOMAINS contains no valid domain entries"
    );

    let preserved = response_json(server.send(get("/_api/config", &[])).await).await;
    assert_eq!(preserved["resourceProfile"], "low-memory");
    assert_eq!(preserved["rateLimit"], 500);
}

#[tokio::test]
async fn management_reload_preserves_allowed_domains_when_new_list_is_invalid() {
    let server = TestServer::new(&[("ALLOWED_DOMAINS", "example.com")]);
    server.set_env("ALLOWED_DOMAINS", ".,...");
    let failed = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let config = response_json(server.send(get("/_api/config", &[])).await).await;
    assert_eq!(config["allowedDomains"], json!(["example.com"]));
    let health = server.send(get("/health", &[])).await;
    assert_eq!(health.status(), StatusCode::OK);
}

#[tokio::test]
async fn stats_endpoint_reflects_live_rate_limiter_and_concurrency_state() {
    let server = TestServer::new(&[
        ("API_KEY", "admin-secret"),
        ("ENABLE_LOGGING", "false"),
        ("REQUIRE_HEADERS", "false"),
        ("RATE_LIMIT", "5"),
        ("CONCURRENT_LIMIT", "2"),
        ("TOTAL_CONCURRENT_LIMIT", "5"),
    ]);
    let auth = [("Authorization", "Bearer admin-secret")];

    for _ in 0..3 {
        let response = server
            .send(get(&target_uri("http://127.0.0.1/"), &[]))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let stats = server.send(get("/_api/stats", &auth)).await;
    let stats_body = response_json(stats).await;
    assert_eq!(stats_body["rateLimiter"]["totalIPs"], 1);
    assert_eq!(stats_body["rateLimiter"]["totalRequests"], 3);
    assert_eq!(stats_body["concurrency"]["totalCount"], 0);
    assert_eq!(stats_body["concurrency"]["activeIPs"], 0);
    assert_eq!(stats_body["cache"]["entries"], 0);
}

#[tokio::test]
async fn proxied_response_preserves_cors_and_forwards_clean_headers() {
    let server = TestServer::with_mock_upstream(
        &[("REQUIRE_HEADERS", "false"), ("ENABLE_CACHE", "false")],
        "127.0.0.1:40000",
        common::echo_upstream(),
    );
    let response = server
        .send(get(
            &target_uri("http://example.com/ok?q=1"),
            &[
                ("Origin", "https://client.example.com"),
                ("Authorization", "Bearer upstream-token"),
                ("X-Proxy-Key", "local-secret"),
            ],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_str(&response, "access-control-allow-origin"),
        Some("*")
    );
    let body = response_json(response).await;
    assert_eq!(body["method"], "GET");
    assert_eq!(body["uri"], "/ok?q=1");
    let forwarded = body["headers"].as_object().expect("headers object");
    assert_eq!(
        forwarded.get("authorization").and_then(Value::as_str),
        Some("Bearer upstream-token")
    );
    assert!(!forwarded.contains_key("x-proxy-key"));
    assert!(forwarded.contains_key("user-agent"));
    assert!(forwarded.contains_key("accept"));
    assert!(forwarded.contains_key("accept-language"));
    assert_eq!(
        forwarded.get("accept-encoding").and_then(Value::as_str),
        Some("gzip, deflate, br")
    );
}

#[tokio::test]
async fn management_health_precedes_proxy_url_length_validation() {
    let server = TestServer::new(&[("REQUIRE_HEADERS", "false"), ("MAX_URL_LENGTH", "1")]);
    let response = server
        .send(request(Method::POST, "/_api/health", &[], Body::empty()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["status"], "healthy");
}
