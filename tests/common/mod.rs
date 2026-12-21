//! 集成测试公共辅助：可注入配置源 + 虚拟 TCP 对端 + 本地模拟上游服务器。

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, Response, StatusCode};
use ciao_cors::app::{AppState, ConfigLoader, build_router};
use ciao_cors::config::{ConfigLoad, load_config_from};
use ciao_cors::proxy::upstream::build_http_client;
use ciao_cors::security::dns::{DnsVerifier, FnDnsResolver};
use serde_json::Value;
use tower::ServiceExt;

pub struct TestServer {
    state: Arc<AppState>,
    router: Router,
    env: Arc<Mutex<HashMap<String, String>>>,
    _upstream: Option<MockUpstream>,
}

impl TestServer {
    pub fn new(entries: &[(&str, &str)]) -> Self {
        Self::with_peer(entries, "127.0.0.1:40000")
    }

    /// 对不触及真实代理的目标（health、预检、管理 API、静态拒绝）使用。
    pub fn with_peer(entries: &[(&str, &str)], peer: &str) -> Self {
        let (env, loader) = shared_env_loader(entries);
        let initial: ConfigLoad = loader().expect("initial test config must be valid");
        let budget_limit = initial.config.total_body_budget_bytes;
        let dns = DnsVerifier::new(FnDnsResolver::new(|_| Ok(vec![])));
        let http_client = Arc::new(
            build_http_client(dns.clone()).expect("build test HTTP client must not degrade"),
        );
        let state = AppState::with_deps(initial.config, loader, dns, http_client, budget_limit);
        let router = build_router(Arc::clone(&state)).layer(MockConnectInfo(
            peer.parse::<SocketAddr>()
                .expect("valid peer socket address"),
        ));
        Self {
            state,
            router,
            env,
            _upstream: None,
        }
    }

    /// 依赖本进程内真实回环模拟上游构建代理测试服务器：
    /// - 安全校验 DNS 返回公共 IP（使 SSRF 预检通过）；
    /// - 连接层静态解析器把任意主机钉到本地回环 mock 上游；
    /// - 传入自定义 DNS 校验器时（`dns`）改用该校验器，便于测试私有解析拦截。
    pub fn with_mock_upstream(
        entries: &[(&str, &str)],
        peer: &str,
        handler: impl Fn(Router) -> Router + Send + 'static,
    ) -> Self {
        let upstream = spawn_upstream(handler);
        let loopback = upstream.addr;
        Self::with_mock_upstream_and_dns(entries, peer, upstream, loopback, None)
    }

    /// 连接层指向一个未监听的回环端口，用于验证上游连接失败 / 超时错误语义。
    pub fn with_unreachable_upstream(entries: &[(&str, &str)], peer: &str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
        let closed = listener.local_addr().expect("local addr");
        drop(listener);
        let (env, loader) = shared_env_loader(entries);
        let initial: ConfigLoad = loader().expect("initial test config must be valid");
        let budget_limit = initial.config.total_body_budget_bytes;
        let dns = DnsVerifier::new(FnDnsResolver::new(|_| {
            Ok(vec!["93.184.216.34".parse().expect("public test IP")])
        }));
        let http_client = Arc::new(build_test_http_client(closed));
        let state = AppState::with_deps(initial.config, loader, dns, http_client, budget_limit);
        let router = build_router(Arc::clone(&state)).layer(MockConnectInfo(
            peer.parse::<SocketAddr>()
                .expect("valid peer socket address"),
        ));
        Self {
            state,
            router,
            env,
            _upstream: None,
        }
    }

    /// 允许注入自定义安全校验 DNS（例如解析到私网以便测试重绑定拦截），
    /// 连接层仍钉到本地 mock 上游。
    pub fn with_mock_upstream_dns(
        entries: &[(&str, &str)],
        peer: &str,
        handler: impl Fn(Router) -> Router + Send + 'static,
        dns_override: DnsVerifier,
    ) -> Self {
        let upstream = spawn_upstream(handler);
        let loopback = upstream.addr;
        Self::with_mock_upstream_and_dns(entries, peer, upstream, loopback, Some(dns_override))
    }

    pub fn with_mock_upstream_and_dns(
        entries: &[(&str, &str)],
        peer: &str,
        upstream: MockUpstream,
        loopback: SocketAddr,
        dns_override: Option<DnsVerifier>,
    ) -> Self {
        let (env, loader) = shared_env_loader(entries);
        let initial: ConfigLoad = loader().expect("initial test config must be valid");
        let budget_limit = initial.config.total_body_budget_bytes;
        let dns = dns_override.unwrap_or_else(|| {
            DnsVerifier::new(FnDnsResolver::new(|_| {
                Ok(vec!["93.184.216.34".parse().expect("public test IP")])
            }))
        });
        let http_client = Arc::new(build_test_http_client(loopback));
        let state = AppState::with_deps(initial.config, loader, dns, http_client, budget_limit);
        let router = build_router(Arc::clone(&state)).layer(MockConnectInfo(
            peer.parse::<SocketAddr>()
                .expect("valid peer socket address"),
        ));
        Self {
            state,
            router,
            env,
            _upstream: Some(upstream),
        }
    }

    pub fn state(&self) -> &Arc<AppState> {
        &self.state
    }

    /// 模拟上游实际监听的本地端口（仅 mock upstream 模式可用）。
    pub fn upstream_port(&self) -> Option<u16> {
        self._upstream.as_ref().map(|upstream| upstream.addr.port())
    }

    pub fn set_env(&self, key: &str, value: &str) {
        self.env
            .lock()
            .expect("env lock")
            .insert(key.to_string(), value.to_string());
    }

    pub async fn send(&self, request: Request<Body>) -> Response<Body> {
        self.router
            .clone()
            .oneshot(request)
            .await
            .expect("axum router is infallible")
    }
}

/// 可注入配置源：返回共享的环境 Arc 与基于它的闭包加载器。
/// `TestServer::set_env` 修改前者，热重载读取后者，二者始终一致。
fn shared_env_loader(
    entries: &[(&str, &str)],
) -> (Arc<Mutex<HashMap<String, String>>>, ConfigLoader) {
    let map = Arc::new(Mutex::new(ArrayEnv::from(entries).into_map()));
    let map_clone = Arc::clone(&map);
    let loader: ConfigLoader = Arc::new(move || {
        let snapshot = map_clone.lock().expect("env lock").clone();
        load_config_from(|name| snapshot.get(name).cloned())
    });
    (map, loader)
}

struct ArrayEnv(Vec<(String, String)>);
impl ArrayEnv {
    fn from(entries: &[(&str, &str)]) -> Self {
        Self(
            entries
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        )
    }
    fn into_map(self) -> HashMap<String, String> {
        self.0.into_iter().collect()
    }
    fn into_arc(self) -> Arc<Mutex<HashMap<String, String>>> {
        Arc::new(Mutex::new(self.into_map()))
    }
}

/// 测试上游连接解析器：将所有主机名解析到固定的本地回环地址。
struct FixedLoopbackResolver(SocketAddr);

impl reqwest::dns::Resolve for FixedLoopbackResolver {
    fn resolve(
        &self,
        _name: reqwest::dns::Name,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>>,
                > + Send,
        >,
    > {
        let addr = self.0;
        Box::pin(async move { Ok(Box::new(std::iter::once(addr)) as reqwest::dns::Addrs) })
    }
}

/// 构造测试专用 reqwest 客户端：同样禁用自动重定向/解压，仅连接层解析器改为固定回环。
pub fn build_test_http_client(loopback: SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .dns_resolver(FixedLoopbackResolver(loopback))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .http1_only()
        .build()
        .expect("build test http client")
}

/// 本地循环上游：绑定回环端口，accepted 后用 hyper 提供 axum Router。
pub struct MockUpstream {
    pub addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub fn spawn_upstream(mut_final: impl FnOnce(Router) -> Router + Send + 'static) -> MockUpstream {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    std_listener
        .set_nonblocking(true)
        .expect("set loopback listener nonblocking");
    let addr = std_listener.local_addr().expect("upstream addr");
    let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
    let app = mut_final(Router::new()).with_state(());

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let app = app.clone();
            use hyper_util::rt::TokioIo;
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let app = app.clone();
                    async move {
                        let response = app.oneshot(req).await.unwrap_or_else(|err| match err {});
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    MockUpstream { addr, handle }
}

pub fn request(
    method: Method,
    target: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(target);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(body).expect("valid test request")
}

pub fn get(target: &str, headers: &[(&str, &str)]) -> Request<Body> {
    request(Method::GET, target, headers, Body::empty())
}

pub fn post(target: &str, headers: &[(&str, &str)]) -> Request<Body> {
    request(Method::POST, target, headers, Body::empty())
}

pub async fn response_json(response: Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("valid JSON response")
}

pub async fn response_text(response: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    String::from_utf8(bytes.to_vec()).expect("UTF-8 response")
}

/// 构造路径模式的代理请求目标，对特殊字符做最小编码以通过 `http::Uri` 校验。
pub fn target_uri(target: &str) -> String {
    let mut out = String::from("/");
    for byte in target.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b':'
            | b'?'
            | b'&'
            | b'='
            | b'+'
            | b'%'
            | b'@' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 等价于 JavaScript `encodeURIComponent`（用于 `?url=` 模式测试）。
pub fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn query_mode_uri(target: &str) -> String {
    format!("/?url={}", encode_uri_component(target))
}

pub fn header_str<'a>(response: &'a Response<Body>, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

/// 便捷：生成一个总是返回 `200 body` 的测试上游（匹配所有路径与方法）。
pub fn static_upstream(body: &'static str) -> impl Fn(Router) -> Router + 'static {
    move |router| router.fallback(move || async move { json_text_response(200, body) })
}

pub fn json_text_response(status: u16, body: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    response
}

pub fn json_response_value(status: u16, value: &Value) -> Response<Body> {
    let mut response = Response::new(Body::from(value.to_string()));
    *response.status_mut() = StatusCode::from_u16(status).expect("valid status");
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

/// 回显上游：把收到的请求方法、URI、头部与请求体作为 JSON 返回，
/// 便于测试断言代理实际转发给上游的内容。
pub async fn echo_request(request: Request<Body>) -> Response<Body> {
    let method = request.method().to_string();
    let uri = request.uri().to_string();
    let headers: HashMap<String, String> = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let body = axum::body::to_bytes(request.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let payload = serde_json::json!({
        "method": method,
        "uri": uri,
        "headers": headers,
        "body": String::from_utf8_lossy(&body),
    });
    json_response_value(200, &payload)
}

pub fn echo_upstream() -> impl Fn(Router) -> Router + 'static {
    |router| router.fallback(echo_request)
}

/// 将接收到的真实 proxy 响应聚合成便于断言的 JSON。
pub async fn proxy_json(response: Response<Body>) -> Value {
    response_json(response).await
}

pub fn mock_peer() -> &'static str {
    "127.0.0.1:40000"
}
