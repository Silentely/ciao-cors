//! Phase 1 静态安全矩阵、客户端 IP、限流与并发许可集成测试。

mod common;

use axum::http::{HeaderValue, StatusCode};
use ciao_cors::security::ip::{is_private_or_reserved_ip, is_trusted_ip};
use common::{TestServer, get, header_str, response_json, target_uri};

fn rules(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

#[tokio::test]
async fn ssrf_blocks_private_and_metadata_ipv4_targets() {
    let server = TestServer::new(&[("REQUIRE_HEADERS", "false")]);
    let blocked_targets = [
        "http://127.0.0.1/secret",
        "http://127.0.0.2:8080/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.42.42/",
        "http://100.100.100.200/",
    ];

    for target in blocked_targets {
        let response = server.send(get(&target_uri(target), &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{target}");
    }
}

#[tokio::test]
async fn ssrf_blocks_ipv6_mapped_nat64_and_6to4_private_targets() {
    let server = TestServer::new(&[("REQUIRE_HEADERS", "false")]);
    let blocked_targets = [
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://[ff02::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:192.168.1.1]/",
        "http://[::ffff:0:127.0.0.1]/",
        "http://[64:ff9b::127.0.0.1]/",
        "http://[2002:7f00:0001::]/",
        "http://[2002:c0a8:101::]/",
    ];
    for target in blocked_targets {
        let response = server.send(get(&target_uri(target), &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{target}");
    }

    // 允许的公共 IP 字面量直接校验 DNS 检查器（不触发真实外网连接）。
    let allowed_targets = [
        "8.8.8.8",
        "::ffff:8.8.8.8",
        "::ffff:0:8.8.8.8",
        "64:ff9b::808:808",
        "2002:808:808::",
        "2606:4700:4700::1111",
    ];
    for target in allowed_targets {
        assert!(
            !is_private_or_reserved_ip(target),
            "public IP should be allowed: {target}"
        );
    }
}

#[tokio::test]
async fn ssrf_blocks_restricted_domains_ports_and_userinfo() {
    let server = TestServer::new(&[("REQUIRE_HEADERS", "false")]);
    let blocked_targets = [
        "http://localhost/",
        "http://sub.localhost/",
        "http://metadata.google.internal/",
        "http://metadata.goog/",
        "http://metadata/",
        "http://instance-data/",
        "http://consul/",
        "http://vault.service.consul/v1/secret",
        "http://8.8.8.8:22/",
        "http://8.8.8.8:23/",
        "http://8.8.8.8:25/",
        "http://8.8.8.8:53/",
        "http://8.8.8.8:135/",
        "http://8.8.8.8:139/",
        "http://8.8.8.8:445/",
        "http://8.8.8.8:993/",
        "http://8.8.8.8:995/",
        "http://8.8.8.8:1433/",
        "http://8.8.8.8:1521/",
        "http://8.8.8.8:3389/",
        "http://8.8.8.8:5432/",
        "http://8.8.8.8:5984/",
        "http://8.8.8.8:9200/",
        "http://8.8.8.8:11211/",
        "http://8.8.8.8:27017/",
        "http://user:pass@8.8.8.8/",
    ];

    for target in blocked_targets {
        let response = server.send(get(&target_uri(target), &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{target}");
    }
}

#[tokio::test]
async fn encoded_control_characters_are_blocked_before_upstream() {
    let server = TestServer::new(&[("REQUIRE_HEADERS", "false"), ("ENABLE_LOGGING", "false")]);
    let blocked_paths = [
        "/http://example.com/%00",
        "/http://example.com/%0D%0A",
        "/http://example.com/%7F",
        "/?url=http%3A%2F%2Fexample.com%2F%0D%0Ax",
        "/?url=http%3A%2F%2Fexample.com%2F%00x",
    ];
    for path in blocked_paths {
        let response = server.send(get(path, &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            response_json(response).await["message"],
            "URL contains control characters",
            "{path}"
        );
    }
}

#[tokio::test]
async fn allowed_domains_never_bypass_private_ip_blocking() {
    let server = TestServer::new(&[
        ("REQUIRE_HEADERS", "false"),
        ("ALLOWED_DOMAINS", "127.0.0.1,localhost"),
    ]);
    let response = server
        .send(get(&target_uri("http://127.0.0.1:8080/"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn domain_allow_and_block_lists_use_normalized_suffix_matching() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_LOGGING", "false"),
            ("BLOCKED_DOMAINS", "Blocked.Example.COM.,Evil.Org"),
            ("ALLOWED_DOMAINS", "Allowed.Example.NET."),
        ],
        "127.0.0.1:40000",
        common::static_upstream("allowed-body"),
    );

    let blocked = server
        .send(get(&target_uri("https://sub.blocked.example.com/a"), &[]))
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(blocked).await["message"], "Domain blocked");

    let allowed = server
        .send(get(&target_uri("http://api.allowed.example.net/ok"), &[]))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);

    let not_allowed = server
        .send(get(&target_uri("https://other.example.com/ok"), &[]))
        .await;
    assert_eq!(not_allowed.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(not_allowed).await["message"],
        "Domain not allowed"
    );

    let lookalike = server
        .send(get(&target_uri("https://evilallowed.example.net/ok"), &[]))
        .await;
    assert_eq!(lookalike.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cors_policy_is_rebuilt_for_errors_and_blocks_disallowed_origins() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            (
                "ALLOWED_ORIGINS",
                "https://a.example.com,https://b.example.com",
            ),
            ("ALLOW_CREDENTIALS", "true"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("cors-body"),
    );

    let allowed = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("Origin", "https://a.example.com")],
        ))
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(
        header_str(&allowed, "access-control-allow-origin"),
        Some("https://a.example.com")
    );
    assert_eq!(
        header_str(&allowed, "access-control-allow-credentials"),
        Some("true")
    );
    assert!(
        header_str(&allowed, "vary")
            .expect("vary")
            .to_ascii_lowercase()
            .contains("origin")
    );

    let denied = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("Origin", "https://evil.example.com")],
        ))
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied_body = response_json(denied).await;
    assert_eq!(denied_body["message"], "Origin not allowed");

    let denied_again = server
        .send(get(
            &target_uri("http://example.com/ok"),
            &[("Origin", "https://evil.example.com")],
        ))
        .await;
    assert_eq!(
        header_str(&denied_again, "access-control-allow-origin"),
        None
    );
    assert_eq!(
        header_str(&denied_again, "access-control-allow-credentials"),
        None
    );

    let private_target = server
        .send(get(
            &target_uri("http://127.0.0.1/secret"),
            &[("Origin", "https://b.example.com")],
        ))
        .await;
    assert_eq!(private_target.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        header_str(&private_target, "access-control-allow-origin"),
        Some("https://b.example.com")
    );
    assert_eq!(
        header_str(&private_target, "access-control-allow-credentials"),
        Some("true")
    );
}

#[tokio::test]
async fn blocked_client_ips_and_trusted_proxy_headers_are_enforced() {
    let entries = [
        ("REQUIRE_HEADERS", "false"),
        ("ENABLE_LOGGING", "false"),
        ("BLOCKED_IPS", "203.0.113.9"),
        ("TRUSTED_PROXIES", "10.0.0.1,172.16.0.0/12"),
    ];
    let public_target = target_uri("http://example.com/ok");

    let blocked_direct =
        TestServer::with_mock_upstream(&entries, "203.0.113.9:1234", common::static_upstream("ok"));
    let response = blocked_direct.send(get(&public_target, &[])).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(response).await["message"], "IP blocked");

    let trusted_peer =
        TestServer::with_mock_upstream(&entries, "10.0.0.1:1234", common::static_upstream("ok"));
    let via_proxy = trusted_peer
        .send(get(
            &public_target,
            &[("X-Forwarded-For", "203.0.113.9, 10.0.0.1")],
        ))
        .await;
    assert_eq!(via_proxy.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(via_proxy).await["message"], "IP blocked");

    let trusted_cidr_peer =
        TestServer::with_mock_upstream(&entries, "172.20.0.2:1234", common::static_upstream("ok"));
    let via_cidr_proxy = trusted_cidr_peer
        .send(get(&public_target, &[("X-Forwarded-For", "203.0.113.9")]))
        .await;
    assert_eq!(via_cidr_proxy.status(), StatusCode::FORBIDDEN);

    let untrusted_peer = TestServer::with_mock_upstream(
        &entries,
        "198.51.100.5:1234",
        common::static_upstream("ok"),
    );
    let spoofed = untrusted_peer
        .send(get(&public_target, &[("X-Forwarded-For", "203.0.113.9")]))
        .await;
    assert_eq!(spoofed.status(), StatusCode::OK);

    let forwarded_chain = trusted_peer
        .send(get(
            &public_target,
            &[("X-Forwarded-For", "198.51.100.7, 10.0.0.2")],
        ))
        .await;
    assert_eq!(forwarded_chain.status(), StatusCode::OK);

    let cf_priority = trusted_peer
        .send(get(
            &public_target,
            &[
                ("CF-Connecting-IP", "198.51.100.8"),
                ("X-Forwarded-For", "203.0.113.9"),
            ],
        ))
        .await;
    assert_eq!(cf_priority.status(), StatusCode::OK);
}

#[tokio::test]
async fn ipv6_peer_cidr_blocking_works_for_blocked_ips() {
    let entries = [
        ("REQUIRE_HEADERS", "false"),
        ("ENABLE_LOGGING", "false"),
        ("BLOCKED_IPS", "2001:db8:abcd::/48,203.0.113.0/24"),
    ];
    let target = target_uri("http://example.com/test");

    let blocked_v6 = TestServer::with_mock_upstream(
        &entries,
        "[2001:db8:abcd::42]:1234",
        common::static_upstream("ok"),
    );
    let response = blocked_v6.send(get(&target, &[])).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(response).await["message"], "IP blocked");

    let allowed_v6 = TestServer::with_mock_upstream(
        &entries,
        "[2001:db8:abce::42]:1234",
        common::static_upstream("ok"),
    );
    let response = allowed_v6.send(get(&target, &[])).await;
    assert_eq!(response.status(), StatusCode::OK);

    let blocked_v4_cidr = TestServer::with_mock_upstream(
        &entries,
        "203.0.113.99:1234",
        common::static_upstream("ok"),
    );
    let response = blocked_v4_cidr.send(get(&target, &[])).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ip_rule_unit_matrix_matches_legacy_behavior() {
    assert!(is_trusted_ip(
        "2400:cb00:2048:1::c629:d7a2",
        &rules(&["2400:cb00::/32"])
    ));
    assert!(!is_trusted_ip("2400:cb01::1", &rules(&["2400:cb00::/32"])));
    assert!(is_trusted_ip("0:0:0:0:0:0:0:1", &rules(&["::1"])));
    assert!(is_trusted_ip(
        "[2001:db8::abcd]",
        &rules(&["2001:db8::/32"])
    ));
    assert!(is_private_or_reserved_ip("0177.0.0.1"));
    assert!(!is_private_or_reserved_ip("93.184.216.34"));
}

#[tokio::test]
async fn rate_limiter_returns_429_with_retry_after_after_threshold() {
    let server = TestServer::new(&[
        ("RATE_LIMIT", "2"),
        ("RATE_LIMIT_WINDOW", "60000"),
        ("REQUIRE_HEADERS", "false"),
        ("ENABLE_LOGGING", "false"),
    ]);
    let target = target_uri("http://127.0.0.1/");

    for _ in 0..2 {
        let response = server.send(get(&target, &[])).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let limited = server.send(get(&target, &[])).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header_str(&limited, "retry-after"), Some("60"));
    assert_eq!(
        header_str(&limited, "access-control-allow-origin"),
        Some("*")
    );
    let body = response_json(limited).await;
    assert_eq!(body["error"], true);
    assert_eq!(body["code"], 429);
    assert_eq!(body["message"], "Rate limit exceeded");
    assert_eq!(body["retryAfter"], 60);
}

#[tokio::test]
async fn rate_limit_retry_after_uses_ceiling_seconds() {
    let server = TestServer::with_mock_upstream(
        &[
            ("RATE_LIMIT", "1"),
            ("RATE_LIMIT_WINDOW", "1500"),
            ("REQUIRE_HEADERS", "false"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("ok"),
    );
    let target = target_uri("http://example.com/ok");
    assert_eq!(
        server.send(get(&target, &[])).await.status(),
        StatusCode::OK
    );
    let limited = server.send(get(&target, &[])).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header_str(&limited, "retry-after"), Some("2"));
    let body = response_json(limited).await;
    assert_eq!(body["retryAfter"], 2);
}

#[tokio::test]
async fn concurrency_leases_release_after_blocked_and_proxied_responses() {
    let server = TestServer::with_mock_upstream(
        &[
            ("CONCURRENT_LIMIT", "2"),
            ("TOTAL_CONCURRENT_LIMIT", "5"),
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        common::static_upstream("ok"),
    );

    let blocked = server
        .send(get(&target_uri("http://127.0.0.1/"), &[]))
        .await;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    let proxied = server
        .send(get(&target_uri("http://example.com/ok"), &[]))
        .await;
    assert_eq!(proxied.status(), StatusCode::OK);
    let body = common::response_text(proxied).await;
    assert_eq!(body, "ok");

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["concurrency"]["activeIPs"], 0);
}

#[tokio::test]
async fn concurrency_limit_zero_returns_503_with_retry_after() {
    let server = TestServer::new(&[("CONCURRENT_LIMIT", "0"), ("REQUIRE_HEADERS", "false")]);
    let response = server
        .send(get(&target_uri("http://example.com/ok"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(header_str(&response, "retry-after"), Some("5"));
    let body = response_json(response).await;
    assert_eq!(body["error"], true);
    assert_eq!(body["code"], 503);
    assert_eq!(body["message"], "Concurrency limit exceeded");
    assert_eq!(body["retryAfter"], 5);

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
}

#[tokio::test]
async fn stage1_preflight_rejects_before_concurrency_or_dns() {
    let server = TestServer::new(&[
        ("CONCURRENT_LIMIT", "0"),
        ("REQUIRE_HEADERS", "false"),
        ("BLOCKED_DOMAINS", "blocked.example.com"),
        ("BLOCKED_KEYWORDS", ".m3u8"),
    ]);

    let blocked_domain = server
        .send(get(&target_uri("https://blocked.example.com/nope"), &[]))
        .await;
    assert_eq!(blocked_domain.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(blocked_domain).await["message"],
        "Domain blocked"
    );

    let blocked_keyword = server
        .send(get(&target_uri("http://example.com/video.m3u8"), &[]))
        .await;
    assert_eq!(blocked_keyword.status(), StatusCode::FORBIDDEN);
    assert!(
        response_json(blocked_keyword).await["message"]
            .as_str()
            .expect("message")
            .contains(".m3u8")
    );

    let blocked_ip = server
        .send(get(&target_uri("http://127.0.0.1/"), &[]))
        .await;
    assert_eq!(blocked_ip.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(blocked_ip).await["message"],
        "Concurrency limit exceeded"
    );

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["cache"]["entries"], 0);
    assert_eq!(stats["stats"]["totalRequests"], 0);
    assert_eq!(stats["rateLimiter"]["totalRequests"], 3);
}

#[tokio::test]
async fn unparseable_origin_header_cannot_bypass_allowlist() {
    let server = TestServer::new(&[
        ("REQUIRE_HEADERS", "false"),
        ("ALLOWED_ORIGINS", "https://trusted.example.com"),
        ("ALLOW_CREDENTIALS", "true"),
    ]);
    let mut request = get(&target_uri("http://example.com/ok"), &[]);
    request.headers_mut().insert(
        "origin",
        HeaderValue::from_bytes(&[0x80]).expect("opaque header"),
    );
    let response = server.send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(response).await["message"],
        "Origin not allowed"
    );
}

#[tokio::test]
async fn unparseable_proxy_key_header_does_not_fall_back_to_query() {
    let server = TestServer::new(&[
        ("REQUIRE_HEADERS", "false"),
        ("PROXY_API_KEY", "proxy-secret"),
    ]);
    let mut request = get(
        "/?url=https%3A%2F%2Fexample.com%2Fok&proxy_key=proxy-secret",
        &[],
    );
    request.headers_mut().insert(
        "x-proxy-key",
        HeaderValue::from_bytes(&[0x80]).expect("opaque header"),
    );
    let response = server.send(request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn blocked_ips_accept_ipv6_cidr_and_exact_values() {
    let server = TestServer::with_peer(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("BLOCKED_IPS", "2001:db8:abcd::/48,203.0.113.0/24"),
        ],
        "[2001:db8:abcd::42]:1234",
    );
    let response = server
        .send(get(&target_uri("http://example.com/test"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response_json(response).await["message"], "IP blocked");

    let entries = [
        ("REQUIRE_HEADERS", "false"),
        ("BLOCKED_KEYWORDS", ""),
        ("BLOCK_KEYWORDS", ""),
    ];
    let keyword_disabled = TestServer::with_mock_upstream(
        &entries,
        "127.0.0.1:40000",
        common::static_upstream("video"),
    );
    let response = keyword_disabled
        .send(get(&target_uri("http://example.com/video.m3u8"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let custom_keywords = TestServer::new(&[
        ("REQUIRE_HEADERS", "false"),
        ("BLOCK_KEYWORDS", ".mp4,.mkv"),
    ]);
    let response = custom_keywords
        .send(get(&target_uri("http://example.com/movie.mp4"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(response).await["message"],
        "URL contains blocked keyword: .mp4"
    );
}
