//! 流式转发、背压、空闲超时、上游断开与客户端取消集成测试。

mod common;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Response, StatusCode};
use bytes::Bytes;
use common::{TestServer, get, post, request, response_json, response_text, target_uri};
use futures_util::stream::{self, Stream, StreamExt};

fn timed_stream(
    items: Vec<(Bytes, Duration)>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    stream::unfold(items.into_iter(), |mut iter| async move {
        let (chunk, delay) = iter.next()?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Some((Ok(chunk), iter))
    })
}

fn stream_response(content_type: &'static str, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, content_type.parse().expect("content-type"));
    response
}

async fn simple_stream(content_type: &'static str, items: &[&'static str]) -> Response<Body> {
    let chunks: Vec<Result<Bytes, io::Error>> = items
        .iter()
        .map(|item| Ok(Bytes::from_static(item.as_bytes())))
        .collect();
    stream_response(content_type, Body::from_stream(stream::iter(chunks)))
}

struct GuardedPendingStream {
    sent: bool,
    dropped: Arc<AtomicBool>,
}

impl Stream for GuardedPendingStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if !this.sent {
            this.sent = true;
            return Poll::Ready(Some(Ok(Bytes::from_static(b"data: first\n\n"))));
        }
        Poll::Pending
    }
}

impl Drop for GuardedPendingStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

static BIG_CHUNK: [u8; 64 * 1024] = [b'x'; 64 * 1024];

struct CountingStream {
    remaining: usize,
    produced: Arc<AtomicUsize>,
}

impl Stream for CountingStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        this.remaining -= 1;
        this.produced.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Bytes::from_static(&BIG_CHUNK))))
    }
}

#[tokio::test]
async fn sse_ndjson_and_multipart_stream_bytes_and_headers_in_order() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/sse",
                    axum::routing::any(|| async {
                        simple_stream(
                            "text/event-stream",
                            &["data: {\"delta\":\"a\"}\n\n", "data: {\"delta\":\"b\"}\n\n"],
                        )
                        .await
                    }),
                )
                .route(
                    "/ndjson",
                    axum::routing::any(|| async {
                        simple_stream(
                            "application/x-ndjson",
                            &["{\"n\":1}\n", "{\"n\":2}\n", "{\"n\":3}\n"],
                        )
                        .await
                    }),
                )
                .route(
                    "/multipart",
                    axum::routing::any(|| async {
                        simple_stream(
                            "multipart/x-mixed-replace; boundary=frame",
                            &["--frame\r\n", "part-a\r\n", "--frame--\r\n"],
                        )
                        .await
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let sse = server
        .send(get(&target_uri("http://stream.example.net/sse"), &[]))
        .await;
    assert_eq!(sse.status(), StatusCode::OK);
    assert_eq!(
        sse.headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream")
    );
    assert_eq!(
        response_text(sse).await,
        "data: {\"delta\":\"a\"}\n\ndata: {\"delta\":\"b\"}\n\n"
    );

    let ndjson = server
        .send(get(&target_uri("http://stream.example.net/ndjson"), &[]))
        .await;
    assert_eq!(
        ndjson
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/x-ndjson")
    );
    assert_eq!(
        response_text(ndjson).await,
        "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n"
    );

    let multipart = server
        .send(get(&target_uri("http://stream.example.net/multipart"), &[]))
        .await;
    assert!(
        multipart
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .starts_with("multipart/x-mixed-replace")
    );
    assert_eq!(
        response_text(multipart).await,
        "--frame\r\npart-a\r\n--frame--\r\n"
    );
}

#[tokio::test]
async fn header_timeout_is_504_and_not_applied_to_stream_lifetime() {
    // TIMEOUT 只覆盖等待响应头；SSE/长流不受其生命周期限制。
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "40"),
            ("BODY_IDLE_TIMEOUT", "20"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/sse-long",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/event-stream",
                            Body::from_stream(timed_stream(vec![
                                (Bytes::from_static(b"data: first\n\n"), Duration::ZERO),
                                (
                                    Bytes::from_static(b"data: second\n\n"),
                                    Duration::from_millis(80),
                                ),
                            ])),
                        )
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let started = Instant::now();
    let response = server
        .send(get(
            &target_uri("http://slow-body.example.net/sse-long"),
            &[],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_text(response).await;
    assert_eq!(body, "data: first\n\ndata: second\n\n");
    assert!(
        started.elapsed() >= Duration::from_millis(70),
        "stream must outlive TIMEOUT"
    );
}

#[tokio::test]
async fn header_timeout_returns_504_and_idempotent_get_retries() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "30"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let calls = Arc::clone(&calls_clone);
            router.fallback(move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    common::json_text_response(200, "slow")
                }
            })
        },
    );

    let post_started = Instant::now();
    let post_response = server
        .send(request(
            Method::POST,
            &target_uri("http://slow-header.example.net/a"),
            &[],
            Body::from("x"),
        ))
        .await;
    assert_eq!(post_response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        response_json(post_response).await["message"],
        "Request timeout"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "POST must not retry");
    assert!(post_started.elapsed() < Duration::from_millis(1000));

    calls.store(0, Ordering::SeqCst);
    let get_started = Instant::now();
    let get_response = server
        .send(get(&target_uri("http://slow-header.example.net/b"), &[]))
        .await;
    assert_eq!(get_response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(calls.load(Ordering::SeqCst), 3, "GET retries twice");
    assert!(get_started.elapsed() >= Duration::from_millis(380));
}

#[tokio::test]
async fn upstream_connection_failures_return_generic_502_without_retrying_post() {
    let server = TestServer::with_unreachable_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
    );

    let post_response = server
        .send(request(
            Method::POST,
            &target_uri("http://unreachable.example.net/start"),
            &[],
            Body::from("body"),
        ))
        .await;
    assert_eq!(post_response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        response_json(post_response).await["message"],
        "Upstream connection failed"
    );

    let started = Instant::now();
    let get_response = server
        .send(get(&target_uri("http://unreachable.example.net/get"), &[]))
        .await;
    assert_eq!(get_response.status(), StatusCode::BAD_GATEWAY);
    assert!(started.elapsed() >= Duration::from_millis(380));
}

#[tokio::test]
async fn body_idle_timeout_applies_to_normal_but_not_streaming_content_types() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "5000"),
            ("BODY_IDLE_TIMEOUT", "25"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/plain",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/plain",
                            Body::from_stream(stream::pending::<Result<Bytes, io::Error>>()),
                        )
                    }),
                )
                .route(
                    "/sse",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/event-stream",
                            Body::from_stream(timed_stream(vec![(
                                Bytes::from_static(b"data: ready\n\n"),
                                Duration::from_millis(90),
                            )])),
                        )
                    }),
                )
                .route(
                    "/ndjson",
                    axum::routing::any(|| async {
                        stream_response(
                            "application/x-ndjson",
                            Body::from_stream(timed_stream(vec![(
                                Bytes::from_static(b"{\"ok\":true}\n"),
                                Duration::from_millis(90),
                            )])),
                        )
                    }),
                )
                .route(
                    "/multipart",
                    axum::routing::any(|| async {
                        stream_response(
                            "multipart/x-mixed-replace; boundary=x",
                            Body::from_stream(timed_stream(vec![(
                                Bytes::from_static(b"--x\r\nbody\r\n"),
                                Duration::from_millis(90),
                            )])),
                        )
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let plain = server
        .send(get(&target_uri("http://idle.example.net/plain"), &[]))
        .await;
    assert_eq!(plain.status(), StatusCode::OK);
    let plain_result = axum::body::to_bytes(plain.into_body(), usize::MAX).await;
    assert!(plain_result.is_err(), "normal response should idle-timeout");

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);

    for (path, expected) in [
        ("/sse", "data: ready\n\n"),
        ("/ndjson", "{\"ok\":true}\n"),
        ("/multipart", "--x\r\nbody\r\n"),
    ] {
        let response = server
            .send(get(
                &target_uri(&format!("http://idle.example.net{path}")),
                &[],
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response_text(response).await, expected, "{path}");
    }
}

#[tokio::test]
async fn body_idle_timeout_only_counts_time_waiting_for_upstream_not_downstream() {
    // 下游暂停读取期间不应触发空闲超时；重新读取时上游下一块已就绪则正常完成。
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "5000"),
            ("BODY_IDLE_TIMEOUT", "30"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/chunks",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/plain",
                            Body::from_stream(stream::iter(vec![
                                Ok::<Bytes, io::Error>(Bytes::from_static(b"first")),
                                Ok(Bytes::from_static(b"second")),
                            ])),
                        )
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let response = server
        .send(get(&target_uri("http://idle.example.net/chunks"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    assert_eq!(
        body.next().await.unwrap().unwrap(),
        Bytes::from_static(b"first")
    );
    // 模拟慢客户端：停读 80ms（> BODY_IDLE_TIMEOUT），然后继续读取。
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        body.next().await.unwrap().unwrap(),
        Bytes::from_static(b"second")
    );
    assert!(body.next().await.is_none());
}

#[tokio::test]
async fn body_idle_timeout_resets_on_each_chunk() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "5000"),
            ("BODY_IDLE_TIMEOUT", "200"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/steady",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/plain",
                            Body::from_stream(timed_stream(vec![
                                (Bytes::from_static(b"a"), Duration::from_millis(80)),
                                (Bytes::from_static(b"b"), Duration::from_millis(80)),
                                (Bytes::from_static(b"c"), Duration::from_millis(80)),
                                (Bytes::from_static(b"d"), Duration::from_millis(80)),
                            ])),
                        )
                    }),
                )
                .route(
                    "/stall",
                    axum::routing::any(|| async {
                        stream_response(
                            "text/plain",
                            Body::from_stream(
                                stream::iter(vec![Ok::<Bytes, io::Error>(Bytes::from_static(
                                    b"a",
                                ))])
                                .chain(stream::pending::<Result<Bytes, io::Error>>()),
                            ),
                        )
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    // 每块间隔 80ms < 200ms，但总时长 320ms > 200ms；块间必须重置空闲计时器。
    let steady = server
        .send(get(
            &target_uri("http://idle-reset.example.net/steady"),
            &[],
        ))
        .await;
    assert_eq!(steady.status(), StatusCode::OK);
    assert_eq!(response_text(steady).await, "abcd");

    // 首块后等待 400ms > 200ms，普通响应应触发空闲超时并释放并发许可。
    let stall = server
        .send(get(&target_uri("http://idle-reset.example.net/stall"), &[]))
        .await;
    assert_eq!(stall.status(), StatusCode::OK);
    let stalled = axum::body::to_bytes(stall.into_body(), usize::MAX).await;
    assert!(
        stalled.is_err(),
        "stalled stream must fail with idle timeout"
    );

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["concurrency"]["activeIPs"], 0);
}

#[tokio::test]
async fn upstream_disconnect_after_headers_ends_stream_without_json_override() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router
                .route(
                    "/broken",
                    axum::routing::any(|| async {
                        // 第一块先送达并刷新，随后模拟上游连接中断。
                        let stream = stream::unfold(0u8, |step| async move {
                            match step {
                                0 => Some((Ok(Bytes::from_static(b"partial-data")), 1u8)),
                                1 => {
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    Some((Err(io::Error::other("upstream broke")), 2))
                                }
                                _ => None,
                            }
                        });
                        stream_response("text/plain", Body::from_stream(stream))
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://broken-upstream.example.net/broken"),
            &[],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let result = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    assert!(result.is_err(), "stream error must surface as body error");

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
}

#[tokio::test]
async fn client_disconnect_cancels_upstream_stream_and_releases_concurrency_lease() {
    let upstream_cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_clone = Arc::clone(&upstream_cancelled);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("CONCURRENT_LIMIT", "1"),
            ("TOTAL_CONCURRENT_LIMIT", "1"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let cancelled_clone = Arc::clone(&cancelled_clone);
            router
                .route(
                    "/events",
                    axum::routing::any(move || {
                        let cancelled = Arc::clone(&cancelled_clone);
                        async move {
                            stream_response(
                                "text/event-stream",
                                Body::from_stream(GuardedPendingStream {
                                    sent: false,
                                    dropped: cancelled,
                                }),
                            )
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let response = server
        .send(get(&target_uri("http://abort.example.net/events"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let first = body.next().await.expect("first chunk").expect("chunk");
    assert_eq!(first, Bytes::from_static(b"data: first\n\n"));

    // 客户端断开（丢弃响应体流）应取消上游并释放并发许可。
    drop(body);
    let mut cancelled = false;
    for _ in 0..100 {
        if upstream_cancelled.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        cancelled,
        "upstream stream must be cancelled on client disconnect"
    );

    let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(stats["concurrency"]["totalCount"], 0);
    assert_eq!(stats["concurrency"]["activeIPs"], 0);
}

#[tokio::test]
async fn slow_client_backpressure_limits_upstream_polling() {
    let produced = Arc::new(AtomicUsize::new(0));
    let produced_clone = Arc::clone(&produced);
    let total_chunks = 2000usize;
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
            ("TIMEOUT", "30000"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let produced = Arc::clone(&produced_clone);
            router
                .route(
                    "/big",
                    axum::routing::any(move || {
                        let produced = Arc::clone(&produced);
                        async move {
                            stream_response(
                                "application/octet-stream",
                                Body::from_stream(CountingStream {
                                    remaining: total_chunks,
                                    produced,
                                }),
                            )
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "fallback") })
        },
    );

    let response = server
        .send(get(&target_uri("http://big.example.net/big"), &[]))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let first = body.next().await.expect("first chunk").expect("chunk");
    assert!(!first.is_empty());

    // 慢客户端暂停读取：上游不应被无界预读完全拉爆。
    tokio::time::sleep(Duration::from_millis(80)).await;
    let paused = produced.load(Ordering::SeqCst);
    assert!(
        paused < total_chunks / 2,
        "upstream should be backpressured, produced {paused}/{total_chunks}"
    );
    drop(body);
}

#[tokio::test]
async fn reload_preserves_lease_of_unfinished_response() {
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
                        stream_response(
                            "text/event-stream",
                            Body::from_stream(stream::unfold(true, |first| async move {
                                if first {
                                    Some((
                                        Ok::<Bytes, io::Error>(Bytes::from_static(
                                            b"data: first\n\n",
                                        )),
                                        false,
                                    ))
                                } else {
                                    std::future::pending().await
                                }
                            })),
                        )
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let first = server
        .send(get(
            &target_uri("http://reload-lease.example.net/events"),
            &[],
        ))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let mut body = first.into_body().into_data_stream();
    body.next().await.unwrap().unwrap();

    // 配置热重载后，未完成响应的并发许可仍然有效。
    let reload = server.send(post("/_api/reload-config", &[])).await;
    assert_eq!(reload.status(), StatusCode::OK);
    let second = server
        .send(get(
            &target_uri("http://reload-lease.example.net/events"),
            &[],
        ))
        .await;
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(second).await["message"],
        "Concurrency limit exceeded"
    );

    drop(body);
    for _ in 0..50 {
        let stats = response_json(server.send(get("/_api/stats", &[])).await).await;
        if stats["concurrency"]["totalCount"] == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let third = server
        .send(get(
            &target_uri("http://reload-lease.example.net/events"),
            &[],
        ))
        .await;
    assert_eq!(third.status(), StatusCode::OK);
    drop(third);
}

fn free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

#[tokio::test]
async fn graceful_shutdown_drains_active_sse_rejects_new_connections_and_releases_permit() {
    let port = free_local_port();
    let port_string = port.to_string();
    let (chunk_tx, chunk_rx) = tokio::sync::mpsc::unbounded_channel::<io::Result<Bytes>>();
    let receiver_slot = Arc::new(Mutex::new(Some(chunk_rx)));
    let server = TestServer::with_mock_upstream(
        &[
            ("HOST", "127.0.0.1"),
            ("PORT", port_string.as_str()),
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let receiver_slot = Arc::clone(&receiver_slot);
            router
                .route(
                    "/events",
                    axum::routing::any(move || {
                        let receiver_slot = Arc::clone(&receiver_slot);
                        async move {
                            let rx = receiver_slot
                                .lock()
                                .unwrap()
                                .take()
                                .expect("single upstream SSE request");
                            let body = Body::from_stream(stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|item| (item, rx))
                            }));
                            stream_response("text/event-stream", body)
                        }
                    }),
                )
                .fallback(|| async { common::json_text_response(200, "ok") })
        },
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let state = Arc::clone(server.state());
    let serve_task = tokio::spawn(async move {
        ciao_cors::server::run_with_shutdown(state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // 等待监听端口就绪。
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline, "server did not start listening");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect client");
    stream
        .write_all(
            b"GET /http://sse-drain.example.net/events HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write request");

    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    // 必须先读响应头，再发送首块，验证响应开始前/后停机均等待在途流完成。
    loop {
        if received.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        let count = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .expect("read response headers timeout")
            .expect("read response headers");
        assert!(count > 0, "connection closed before response headers");
        received.extend_from_slice(&buffer[..count]);
    }
    let header_text = String::from_utf8_lossy(&received).to_string();
    assert!(header_text.starts_with("HTTP/1.1 200"), "{header_text}");
    assert!(
        header_text
            .to_ascii_lowercase()
            .contains("text/event-stream")
    );

    chunk_tx
        .send(Ok(Bytes::from_static(b"data: first\n\n")))
        .expect("send first SSE chunk");
    loop {
        if received
            .windows(b"data: first\n\n".len())
            .any(|window| window == b"data: first\n\n")
        {
            break;
        }
        let count = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .expect("read first chunk timeout")
            .expect("read first chunk");
        assert!(count > 0, "connection closed before first chunk");
        received.extend_from_slice(&buffer[..count]);
    }

    let active_stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(active_stats["concurrency"]["totalCount"], 1);

    shutdown_tx.send(()).expect("trigger graceful shutdown");
    let refused_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            break;
        }
        assert!(
            Instant::now() < refused_deadline,
            "server kept accepting new connections after shutdown started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !serve_task.is_finished(),
        "graceful shutdown must wait for active SSE response"
    );
    let draining_stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(
        draining_stats["concurrency"]["totalCount"], 1,
        "permit must stay held until active SSE ends"
    );

    chunk_tx
        .send(Ok(Bytes::from_static(b"data: done\n\n")))
        .expect("send final SSE chunk");
    drop(chunk_tx);
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(count)) => received.extend_from_slice(&buffer[..count]),
            Err(_) => panic!("timed out waiting for SSE drain completion"),
        }
    }
    assert!(
        received
            .windows(b"data: done\n\n".len())
            .any(|window| window == b"data: done\n\n"),
        "final SSE chunk should be delivered while draining"
    );
    let result = tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .expect("server shutdown timeout")
        .expect("server task join");
    assert!(
        result.is_ok(),
        "graceful shutdown should succeed: {result:?}"
    );

    let final_stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(final_stats["concurrency"]["totalCount"], 0);
    assert_eq!(final_stats["concurrency"]["activeIPs"], 0);
}

#[tokio::test]
async fn shutdown_timeout_forces_cancel_of_active_stream_and_releases_all_resources() {
    let port = free_local_port();
    let port_string = port.to_string();
    let server = TestServer::with_mock_upstream(
        &[
            ("HOST", "127.0.0.1"),
            ("PORT", port_string.as_str()),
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
            router.fallback(move || async move {
                let mut response = Response::new(Body::from_stream(GuardedPendingStream {
                    sent: false,
                    dropped: Arc::new(AtomicBool::new(false)),
                }));
                let headers = response.headers_mut();
                headers.insert(
                    CONTENT_TYPE,
                    "application/octet-stream".parse().expect("header"),
                );
                headers.insert("cache-control", "public".parse().expect("header"));
                response
            })
        },
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let state = Arc::clone(server.state());
    let serve_task = tokio::spawn(async move {
        ciao_cors::server::run_with_shutdown_timeout(
            state,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_millis(100),
        )
        .await
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline, "server did not start listening");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect client");
    stream
        .write_all(
            b"GET /http://slow-timeout.example.net/data HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write request");
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    let needle = b"data: first\n\n";
    loop {
        let count = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .expect("read response timeout")
            .expect("read response");
        assert!(count > 0, "connection closed before first chunk");
        received.extend_from_slice(&buffer[..count]);
        if received
            .windows(needle.len())
            .any(|window| window == needle)
        {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&received).starts_with("HTTP/1.1 200"),
        "unexpected headers"
    );

    let active_stats = response_json(server.send(get("/_api/stats", &[])).await).await;
    assert_eq!(active_stats["concurrency"]["totalCount"], 1);
    assert!(
        active_stats["cache"]["pendingReservedBytes"]
            .as_u64()
            .expect("pending bytes")
            > 0,
        "in-flight response should hold cache reservation: {active_stats}"
    );

    shutdown_tx.send(()).expect("trigger graceful shutdown");
    let result = tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .expect("forced shutdown timeout")
        .expect("server task join");
    assert!(
        matches!(
            result,
            Err(ciao_cors::server::ServerError::ForcedShutdown(
                "graceful shutdown timed out"
            ))
        ),
        "expected timeout forced shutdown, got {result:?}"
    );
    assert_eq!(
        server.state().concurrency_stats().total_count,
        0,
        "forced shutdown must release concurrency permits"
    );
    assert_eq!(server.state().concurrency_stats().active_ips, 0);
    let cache_after = server.state().snapshot().cache.snapshot();
    assert_eq!(cache_after.pending_reserved_bytes, 0);
    assert_eq!(cache_after.entries, 0);

    // 监听端口在强制停机返回后已释放。
    let rebound = std::net::TcpListener::bind(("127.0.0.1", port))
        .expect("listener port must be released after forced shutdown");
    drop(rebound);
    drop(stream);
}

#[tokio::test]
async fn forced_shutdown_aborts_streaming_body_with_error() {
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        |router| {
            router.fallback(|| async {
                stream_response(
                    "application/octet-stream",
                    Body::from_stream(
                        stream::iter(vec![Ok::<Bytes, io::Error>(Bytes::from_static(b"first"))])
                            .chain(stream::pending::<Result<Bytes, io::Error>>()),
                    ),
                )
            })
        },
    );

    let response = server
        .send(get(
            &target_uri("http://forced-stream.example.net/data"),
            &[],
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    assert_eq!(
        body.next().await.expect("chunk").expect("bytes"),
        Bytes::from_static(b"first")
    );

    server.state().trigger_forced_shutdown();
    let next = body.next().await.expect("truncation error item");
    assert!(
        next.is_err(),
        "forced shutdown must abort chunked body instead of clean EOF"
    );
    assert_eq!(server.state().concurrency_stats().total_count, 0);
}

#[tokio::test]
async fn forced_shutdown_returns_503_to_direct_and_inflight_requests() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let entered_clone = Arc::clone(&entered);
    let release_clone = Arc::clone(&release);
    let server = TestServer::with_mock_upstream(
        &[
            ("REQUIRE_HEADERS", "false"),
            ("ENABLE_CACHE", "false"),
            ("ENABLE_LOGGING", "false"),
        ],
        "127.0.0.1:40000",
        move |router| {
            let entered = Arc::clone(&entered_clone);
            let release = Arc::clone(&release_clone);
            router.fallback(move |_request: axum::extract::Request| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    common::json_text_response(200, "late")
                }
            })
        },
    );

    let pending = server.send(get(
        &target_uri("http://forced-shutdown.example.net/blocked"),
        &[],
    ));
    tokio::pin!(pending);
    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    tokio::select! {
        _ = &mut pending => panic!("request should remain blocked on upstream"),
        _ = &mut entered_wait => {}
    }

    server.state().trigger_forced_shutdown();
    let response = pending.await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(response).await;
    assert_eq!(body["error"], true);
    assert_eq!(body["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(body["message"], "Server is shutting down");
    assert_eq!(body["retryAfter"], 1);

    let stats = server.state().concurrency_stats();
    assert_eq!(stats.total_count, 0);
    assert_eq!(stats.active_ips, 0);
    release.notify_one();

    // 强制停机信号已触发时，后续请求直接由 handle_any 返回 503。
    let direct = server.send(get("/health", &[])).await;
    assert_eq!(direct.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_json(direct).await["message"],
        "Server is shutting down"
    );
}
