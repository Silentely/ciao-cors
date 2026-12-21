//! 应用状态、请求处理管线与 axum 路由装配。

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Request, State};
use axum::response::Response;
use http::header::{ACCESS_CONTROL_REQUEST_HEADERS, USER_AGENT};
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;

use crate::api::error_response;
use crate::api::health::health_response;
use crate::api::management::handle_management_api;
use crate::cache::{
    ByteLruCache, CacheTap, cacheable_response_headers, collect_vary_values, generate_cache_key,
};
use crate::config::{Config, ConfigLoad, compile_config, load_config};
use crate::error::ConfigError;
use crate::limits::body_budget::BodyBudget;
use crate::limits::concurrency::ConcurrencyLimiter;
use crate::limits::rate_limiter::RateLimiter;
use crate::limits::shutdown::{ForcedShutdown, ForcedShutdownSubscription};
use crate::observability::logging::{Logger, RequestLog};
use crate::observability::stats::StatsCollector;
use crate::proxy::body::{BodyReadError, process_request_body_with_timeout};
use crate::proxy::headers::{
    build_proxy_headers, build_target_path, first_query_param, parse_request_url,
};
use crate::proxy::stream::{ProxyBodyStream, StreamOutcome};
use crate::proxy::upstream::{build_http_client, perform_proxy};
use crate::security::auth::{constant_time_eq, extract_proxy_key};
use crate::security::cors::build_preflight_headers;
use crate::security::dns::{DnsResolverPlaceholder, DnsVerifier, SystemDnsResolver};
use crate::security::hostname::resolve_target_hostname;
use crate::security::ip::resolve_client_ip;
use crate::security::validator::validate_request_preflight;

pub type ConfigLoader = Arc<dyn Fn() -> Result<ConfigLoad, ConfigError> + Send + Sync>;

/// 启动阶段初始化错误；任何安全关键组件构造失败都必须 fail-closed 终止启动。
#[derive(Debug, thiserror::Error)]
pub enum AppInitError {
    #[error("Failed to load configuration: {0}")]
    Config(#[from] ConfigError),
    #[error("Failed to initialize HTTP client: {0}")]
    HttpClient(String),
}

/// 仅用于让显式 Origin 白名单拒绝无法解析的 `Origin` 头值；
/// 环境变量与 HTTP 头均不可能合法携带 NUL，因此不会与任何真实白名单条目冲突。
const UNPARSEABLE_ORIGIN_SENTINEL: &str = "\0";

/// 请求级不可变运行时快照（配置、预编译规则、缓存实例与日志器）。
pub struct AppRuntime {
    pub config: Config,
    pub compiled: crate::config::CompiledConfig,
    pub cache: ByteLruCache,
    pub logger: Arc<Logger>,
}

impl AppRuntime {
    fn new(config: Config) -> Self {
        let compiled = compile_config(&config);
        let cache = ByteLruCache::with_ttl(
            config.max_cache_entries,
            config.max_cache_bytes,
            config.max_cache_entry_bytes,
            config.cache_ttl,
        );
        let logger = Arc::new(Logger::new(
            config.enable_logging,
            config.log_webhook.as_deref(),
        ));
        Self {
            config,
            compiled,
            cache,
            logger,
        }
    }
}

struct LogContext {
    stats: Arc<StatsCollector>,
    logger: Arc<Logger>,
    method: String,
    request_url: String,
    target_url: String,
    user_agent: Option<String>,
    client_ip: String,
    target_host: String,
    request_id: String,
    started: Instant,
}

impl LogContext {
    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn record(&self, status: u16, success: bool, outcome: Option<&str>) {
        let elapsed = self.elapsed_ms();
        self.stats
            .record_request(&self.client_ip, &self.target_host, status, elapsed, success);
        self.logger.log_request(RequestLog {
            method: &self.method,
            url: &self.request_url,
            proxy_url: Some(&self.target_url),
            status_code: status,
            response_time_ms: Some(elapsed),
            client_ip: Some(&self.client_ip),
            user_agent: self.user_agent.as_deref(),
            outcome,
        });
    }

    fn record_error(&self, status: u16, message: &str) {
        let elapsed = self.elapsed_ms();
        self.stats
            .record_request(&self.client_ip, "error", status, elapsed, false);
        self.logger.log_error(
            message,
            Some(&self.request_url),
            Some(&self.client_ip),
            Some(&self.request_id),
        );
    }
}

/// 进程级共享状态；配置通过不可变快照原子替换。
pub struct AppState {
    runtime: ArcSwap<AppRuntime>,
    loader: ConfigLoader,
    reload_lock: Mutex<()>,
    pub(crate) rate_limiter: RateLimiter,
    pub(crate) concurrency: Arc<ConcurrencyLimiter>,
    pub(crate) stats: Arc<StatsCollector>,
    pub(crate) dns_verifier: DnsVerifier,
    pub(crate) http_client: Arc<reqwest::Client>,
    pub(crate) body_budget: Arc<BodyBudget>,
    forced_shutdown: Arc<ForcedShutdown>,
}

impl AppState {
    pub fn new(config: Config) -> Result<Arc<Self>, AppInitError> {
        Self::with_loader(config, Arc::new(load_config))
    }

    pub fn from_env() -> Result<(Arc<Self>, ConfigLoad), AppInitError> {
        let load = load_config()?;
        let state = Self::with_loader(load.config.clone(), Arc::new(load_config))?;
        Ok((state, load))
    }

    /// 使用可注入的配置加载器构造状态，便于无环境变量竞争地测试热重载。
    pub fn with_loader(
        initial_config: Config,
        loader: ConfigLoader,
    ) -> Result<Arc<Self>, AppInitError> {
        let dns_verifier = DnsVerifier::new(match SystemDnsResolver::new() {
            Ok(resolver) => Arc::new(resolver) as Arc<dyn crate::security::dns::DnsResolver>,
            Err(_error) => {
                // 系统 DNS 不可用时退化为纯静态（直接 IP 字面量）校验；不输出解析器内部细节。
                eprintln!(
                    "⚠️  System DNS resolver unavailable; only validated direct IP literal targets are allowed"
                );
                Arc::new(DnsResolverPlaceholder)
            }
        });
        Self::with_loader_and_client_builder(initial_config, loader, dns_verifier, |verifier| {
            build_http_client(verifier)
        })
    }

    fn with_loader_and_client_builder<F>(
        initial_config: Config,
        loader: ConfigLoader,
        dns_verifier: DnsVerifier,
        client_builder: F,
    ) -> Result<Arc<Self>, AppInitError>
    where
        F: FnOnce(DnsVerifier) -> Result<reqwest::Client, String>,
    {
        let rate_limiter =
            RateLimiter::new(initial_config.rate_limit_window, initial_config.rate_limit);
        let concurrency = Arc::new(ConcurrencyLimiter::new(
            initial_config.concurrent_limit,
            initial_config.total_concurrent_limit,
        ));
        let stats = Arc::new(StatsCollector::new(initial_config.enable_stats));
        let body_budget_limit = initial_config.total_body_budget_bytes;
        let runtime = AppRuntime::new(initial_config);
        // 安全底线：客户端构造失败必须终止启动，绝不回退到未钉住 DNS/自动重定向的默认客户端。
        let http_client =
            Arc::new(client_builder(dns_verifier.clone()).map_err(AppInitError::HttpClient)?);
        let body_budget = BodyBudget::new(body_budget_limit);
        let forced_shutdown = ForcedShutdown::new();

        Ok(Arc::new(Self {
            runtime: ArcSwap::from_pointee(runtime),
            loader,
            reload_lock: Mutex::new(()),
            rate_limiter,
            concurrency,
            stats,
            dns_verifier,
            http_client,
            body_budget,
            forced_shutdown,
        }))
    }

    /// 获取当前不可变运行时快照。
    pub fn snapshot(&self) -> Arc<AppRuntime> {
        self.runtime.load_full()
    }

    /// 使用注入的 DNS 校验器、HTTP 客户端、配置加载器与预算上限构造状态。
    pub fn with_deps(
        config: Config,
        loader: ConfigLoader,
        dns: DnsVerifier,
        http_client: Arc<reqwest::Client>,
        budget_limit: usize,
    ) -> Arc<Self> {
        let rate_limiter = RateLimiter::new(config.rate_limit_window, config.rate_limit);
        let concurrency = Arc::new(ConcurrencyLimiter::new(
            config.concurrent_limit,
            config.total_concurrent_limit,
        ));
        let stats = Arc::new(StatsCollector::new(config.enable_stats));
        let runtime = AppRuntime::new(config);
        let body_budget = BodyBudget::new(budget_limit);
        let forced_shutdown = ForcedShutdown::new();

        Arc::new(Self {
            runtime: ArcSwap::from_pointee(runtime),
            loader,
            reload_lock: Mutex::new(()),
            rate_limiter,
            concurrency,
            stats,
            dns_verifier: dns,
            http_client,
            body_budget,
            forced_shutdown,
        })
    }

    /// 强制停机时触发取消信号：在途请求与响应流会终止并释放 RAII 资源。
    pub fn trigger_forced_shutdown(&self) {
        self.forced_shutdown.trigger();
    }

    pub fn forced_shutdown_subscription(&self) -> ForcedShutdownSubscription {
        self.forced_shutdown.subscribe()
    }

    /// 当前在途并发许可快照（用于生命周期/诊断验证）。
    pub fn concurrency_stats(&self) -> crate::limits::concurrency::ConcurrencyStats {
        self.concurrency.get_stats()
    }

    /// 重新加载配置；无效配置不会覆盖当前有效快照。
    pub fn reload_config(&self) -> Result<ConfigLoad, ConfigError> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let load = (self.loader)()?;
        let new_runtime = AppRuntime::new(load.config.clone());

        self.stats.set_enabled(new_runtime.config.enable_stats);
        self.rate_limiter.set_limits(
            new_runtime.config.rate_limit_window,
            new_runtime.config.rate_limit,
        );
        self.concurrency.set_limits(
            new_runtime.config.concurrent_limit,
            new_runtime.config.total_concurrent_limit,
        );
        self.body_budget
            .set_limit(new_runtime.config.total_body_budget_bytes);
        // DNS 安全策略随配置快照替换而清空；已建立连接不受影响。
        self.dns_verifier.clear();
        let previous = self.runtime.swap(Arc::new(new_runtime));
        previous.logger.cleanup();

        Ok(load)
    }

    /// 处理单个 HTTP 请求；`peer` 为 TCP 对端地址。
    pub async fn handle_request(&self, request: Request, peer: IpAddr) -> Response {
        // 请求级不可变快照，避免热重载造成处理过程撕裂。
        let runtime = self.snapshot();
        let config = &runtime.config;
        let compiled = &runtime.compiled;

        let (parts, body) = request.into_parts();
        let method = parts.method;
        let uri = parts.uri;
        let headers = parts.headers;
        let started = Instant::now();
        let request_url_for_log = request_log_url(&uri, &headers);
        let request_id_for_log = next_request_id();
        let method_for_log = method.as_str().to_string();
        let user_agent_for_log = combined_header(&headers, USER_AGENT.as_str());

        let peer_text = peer.to_string();
        let client_ip = resolve_client_ip(Some(&peer_text), &headers, &config.trusted_proxies);
        // 多条 Origin 按 Fetch Headers 语义合并；显式白名单下合并值不会匹配任何合法来源。
        let origin_combined = combined_header(&headers, "origin");
        let origin = origin_combined.as_deref().filter(|value| !value.is_empty());
        let origin_unparseable = headers
            .get_all("origin")
            .iter()
            .any(|value| value.to_str().is_err());

        // 1. OPTIONS 预检：放行鉴权、限流与并发槽。
        if method == Method::OPTIONS {
            let requested_headers =
                combined_header(&headers, ACCESS_CONTROL_REQUEST_HEADERS.as_str());
            let cors_headers =
                build_preflight_headers(config, origin, requested_headers.as_deref());
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NO_CONTENT;
            *response.headers_mut() = cors_headers;
            return response;
        }

        // 2. 解析目标路径；畸形百分号编码返回 400。
        let parsed_request_url = match parse_request_url(&uri) {
            Ok(url) => url,
            Err(_) => {
                return error_response(
                    config,
                    StatusCode::BAD_REQUEST,
                    "Invalid URL encoding",
                    None,
                    None,
                );
            }
        };
        let proxy_key_from_query = first_query_param(&parsed_request_url, "proxy_key");
        let strip_proxy_key = config.proxy_api_key.as_deref().is_some_and(|expected| {
            proxy_key_from_query
                .as_deref()
                .is_some_and(|candidate| constant_time_eq(candidate, expected))
        });
        let target_path = match build_target_path(&parsed_request_url, strip_proxy_key) {
            Ok(path) => path,
            Err(_) => {
                return error_response(
                    config,
                    StatusCode::BAD_REQUEST,
                    "Invalid URL encoding",
                    None,
                    None,
                );
            }
        };

        // 3. 公开健康检查：不要求鉴权与并发槽。
        if target_path == "health" || target_path == "_health" {
            return health_response(config, origin);
        }

        // 4. 管理 API 路由。
        if target_path.starts_with("_api/") {
            return handle_management_api(
                self,
                &runtime,
                &method,
                &parsed_request_url,
                &headers,
                &target_path,
            );
        }

        // 5. URL 长度与基本格式校验。
        let target_len = target_path.encode_utf16().count();
        if target_len > config.max_url_length {
            return error_response(config, StatusCode::BAD_REQUEST, "URL too long", None, None);
        }
        if target_len < 3
            || (!target_path.contains('.')
                && !target_path.contains(':')
                && !target_path.starts_with("localhost"))
            || target_path == "favicon.ico"
            || target_path == "robots.txt"
        {
            return error_response(
                config,
                StatusCode::BAD_REQUEST,
                "Invalid URL format",
                Some(json!({
                    "usage": "https://your-domain.com/{target-url} or https://your-domain.com/?url={target-url}",
                    "example": "https://your-domain.com/httpbin.org/get",
                })),
                None,
            );
        }

        // 6. 独立代理访问鉴权（PROXY_API_KEY）。
        if let Some(expected) = config.proxy_api_key.as_deref() {
            let provided = extract_proxy_key(&headers, proxy_key_from_query.as_deref());
            let valid = provided
                .as_deref()
                .is_some_and(|candidate| constant_time_eq(candidate, expected));
            if !valid {
                return error_response(
                    config,
                    StatusCode::UNAUTHORIZED,
                    "Invalid or missing Proxy API Key",
                    Some(json!({ "header": "X-Proxy-Key" })),
                    origin,
                );
            }
        }

        // 7. 必需头部校验（Origin / X-Requested-With）与豁免域名。
        let has_origin = headers.contains_key("origin");
        let has_x_requested_with = headers.contains_key("x-requested-with");
        let missing_required_headers = !has_origin && !has_x_requested_with;
        let header_exempt = config.require_headers
            && missing_required_headers
            && is_header_check_exempt(&target_path, config, compiled);
        if config.require_headers && missing_required_headers && !header_exempt {
            return error_response(
                config,
                StatusCode::FORBIDDEN,
                "Missing required request header. Must specify one of: origin, x-requested-with",
                Some(json!({
                    "usage": "Add \"Origin\" or \"X-Requested-With\" header to your request",
                })),
                origin,
            );
        }
        let header_check_bypassed =
            config.require_headers && missing_required_headers && header_exempt;

        // 8. 请求频率限制。
        if !self.rate_limiter.check_limit(&client_ip) {
            let retry_after = config.rate_limit_window.div_ceil(1000);
            return error_response(
                config,
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded",
                Some(json!({ "retryAfter": retry_after })),
                origin,
            );
        }

        // 9. Stage 1 纯内存安全预检。
        // 非 ASCII/不可解析 Origin 在显式白名单下必须按“不匹配”拒绝，不能被静默跳过。
        let origin_for_policy = if origin_unparseable
            && !config.allowed_origins.is_empty()
            && !compiled.has_wildcard_origin
        {
            Some(UNPARSEABLE_ORIGIN_SENTINEL)
        } else {
            origin
        };
        let parsed_target = match validate_request_preflight(
            &target_path,
            &client_ip,
            config,
            compiled,
            origin_for_policy,
        ) {
            Ok(parsed) => parsed,
            Err(reason) => {
                return error_response(config, StatusCode::FORBIDDEN, &reason, None, origin);
            }
        };

        // 10. 并发许可（RAII；提前失败分支也必须释放）。
        let Some(permit) = self.concurrency.acquire(&client_ip) else {
            return error_response(
                config,
                StatusCode::SERVICE_UNAVAILABLE,
                "Concurrency limit exceeded",
                Some(json!({ "retryAfter": 5 })),
                origin,
            );
        };
        // 并发许可绑定到本 async 块生命周期；响应体流需要独立管理释放。

        let target_url_for_proxy = crate::security::hostname::fix_url(&target_path);
        let log_context = || LogContext {
            stats: Arc::clone(&self.stats),
            logger: runtime.logger.clone(),
            method: method_for_log.clone(),
            request_url: request_url_for_log.clone(),
            target_url: target_url_for_proxy.clone(),
            user_agent: user_agent_for_log.clone(),
            client_ip: client_ip.clone(),
            target_host: parsed_target.hostname.clone(),
            request_id: request_id_for_log.clone(),
            started,
        };

        // Stage 2：DNS 安全校验（fail-closed）。私网/保留地址→403，解析失败→502。
        // 连接层仍通过自定义 Resolver 钉住已校验地址，这里是前置的干净错误语义。
        // DnsCheck 的原因文本已脱敏为通用原因（不含具体 IP / 解析器内部错误），可用于响应与日志。
        let dns_check = self.dns_verifier.verify(&parsed_target.hostname).await;
        match &dns_check {
            crate::security::dns::DnsCheck::Safe(_) => {}
            crate::security::dns::DnsCheck::Blocked(reason) => {
                drop(permit);
                log_context().record_error(StatusCode::FORBIDDEN.as_u16(), reason);
                return error_response(config, StatusCode::FORBIDDEN, reason, None, origin);
            }
            crate::security::dns::DnsCheck::Failure(reason) => {
                drop(permit);
                log_context().record_error(StatusCode::BAD_GATEWAY.as_u16(), reason);
                return error_response(config, StatusCode::BAD_GATEWAY, reason, None, origin);
            }
        }

        // 11. 缓存查询（仅 GET、无授权头、无 no-cache/no-store 且启用缓存）。
        let has_auth_header = ["authorization", "cookie", "token", "x-access-token"]
            .iter()
            .any(|name| headers.contains_key(*name));
        let request_cache_control = combined_header(&headers, "cache-control")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let bypass_cache = request_cache_control.contains("no-cache")
            || request_cache_control.contains("no-store");
        let can_check_cache = config.enable_cache
            && config.max_cache_entries > 0
            && method == Method::GET
            && !has_auth_header
            && !bypass_cache;
        let cache_key = can_check_cache.then(|| {
            generate_cache_key(
                method.as_str(),
                &target_url_for_proxy,
                &combined_header(&headers, "origin").unwrap_or_default(),
                &combined_header(&headers, "accept").unwrap_or_default(),
                &combined_header(&headers, "accept-language").unwrap_or_default(),
                header_check_bypassed,
            )
        });

        if let Some(key) = &cache_key
            && let Some(entry) = runtime.cache.get(key, Some(&headers))
        {
            drop(permit);
            let status = StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK);
            let cors_headers =
                crate::security::cors::build_cors_headers(&entry.headers, config, origin);
            log_context().record(entry.status, true, None);
            let mut response = Response::new(Body::from(entry.body));
            *response.status_mut() = status;
            *response.headers_mut() = cors_headers;
            return response;
        }

        // 读取并校验请求体（转发前完成；Content-Length 预检 + 流式实时累加 + 全局预算 + 空闲超时）。
        let body_data = match process_request_body_with_timeout(
            body,
            &headers,
            &method,
            config.max_body_size,
            &self.body_budget,
            Duration::from_millis(config.timeout),
        )
        .await
        {
            Ok(body_data) => body_data,
            Err(BodyReadError::TooLarge { max }) => {
                drop(permit);
                return error_response(
                    config,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &BodyReadError::TooLarge { max }.message(),
                    None,
                    origin,
                );
            }
            Err(BodyReadError::BudgetExceeded) => {
                drop(permit);
                return error_response(
                    config,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Request body memory budget exceeded",
                    Some(json!({ "retryAfter": 5 })),
                    origin,
                );
            }
            Err(BodyReadError::TimedOut) => {
                drop(permit);
                return error_response(
                    config,
                    StatusCode::REQUEST_TIMEOUT,
                    &BodyReadError::TimedOut.message(),
                    None,
                    origin,
                );
            }
            Err(BodyReadError::ReadFailed) => {
                drop(permit);
                log_context().record_error(500, "Proxy error");
                return error_response(
                    config,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Proxy error",
                    None,
                    origin,
                );
            }
        };

        // 目标 URL 已通过 Stage 1/直接 IP 校验；交给上游传输（含 DNS 钉住与重定向重验）。
        let proxy_headers = build_proxy_headers(&headers, config);
        let body_bytes = body_data.as_ref().map(|data| data.bytes().clone());
        let idempotent_request = crate::proxy::upstream::is_idempotent_request(&method, &headers);

        let upstream = perform_proxy(crate::proxy::upstream::ProxyRequest {
            client: &self.http_client,
            initial_url: &target_url_for_proxy,
            method: method.as_str(),
            headers: proxy_headers,
            body: body_bytes,
            idempotent: idempotent_request,
            config,
            compiled,
            verifier: &self.dns_verifier,
            header_check_bypassed,
        })
        .await;
        // 请求体预算在完整上游请求（含重试/重定向）结束后才释放。
        drop(body_data);

        let (upstream, final_method) = match upstream {
            Ok(response) => response,
            Err(error) => {
                let status = StatusCode::from_u16(error.status_code())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                drop(permit);
                log_context().record_error(error.status_code(), &error.to_string());
                return error_response(config, status, error.public_message(), None, origin);
            }
        };

        let status = upstream.status();
        let status_code = status.as_u16();
        let upstream_headers = upstream.headers().clone();

        // 构建 CORS 重建后的响应头（剥离上游 Access-Control-* 并按当前配置重建）。
        let cors_headers =
            crate::security::cors::build_cors_headers(&upstream_headers, config, origin);

        // 判断缓存资格；仅在满足条件时创建旁路采集器（避免无意义缓冲）。
        let success = status_code < 400;
        let response_cache_control = combined_header(&upstream_headers, "cache-control")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_no_store = response_cache_control.contains("no-store")
            || response_cache_control.contains("no-cache")
            || response_cache_control.contains("private");
        let is_streaming = is_streaming_content_type(&upstream_headers);
        let has_set_cookie = upstream_headers.contains_key("set-cookie")
            || upstream_headers.contains_key("set-cookie2");
        let is_vary_star = crate::cache::vary_contains_star(&upstream_headers);
        let should_cache = can_check_cache
            && success
            && !is_no_store
            && !is_streaming
            && !has_set_cookie
            && !is_vary_star
            && status == StatusCode::OK;
        let cache_tap = if should_cache {
            cache_key.as_ref().map(|key| {
                CacheTap::new(
                    runtime.cache.clone(),
                    key.clone(),
                    status_code,
                    cacheable_response_headers(&upstream_headers),
                    collect_vary_values(&upstream_headers, &headers),
                )
            })
        } else {
            None
        };

        // HEAD / 204 / 304 无响应体：立即释放并发许可并返回空体响应。
        if final_method.eq_ignore_ascii_case("HEAD")
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
        {
            if let Some(tap) = cache_tap {
                tap.cancel();
            }
            drop(upstream);
            drop(permit);
            log_context().record(status_code, success, None);
            let mut response = axum::response::Response::new(Body::empty());
            *response.status_mut() = status;
            *response.headers_mut() = cors_headers;
            return response;
        }

        // 普通响应施加 BODY_IDLE_TIMEOUT；流式内容类型例外。
        let idle_timeout = if is_streaming {
            None
        } else {
            (config.body_idle_timeout > 0).then(|| Duration::from_millis(config.body_idle_timeout))
        };

        // 响应体流持有并发许可：流结束/错误/取消/对象析构时恰好释放一次，
        // 慢客户端通过背压自然约束上游读取；完成/取消时记录统计与日志并提交/丢弃缓存。
        let stream_log = log_context();
        let body_stream = ProxyBodyStream::new(
            upstream.bytes_stream(),
            permit,
            idle_timeout,
            move |outcome| {
                let outcome_str = match outcome {
                    StreamOutcome::Complete => "complete",
                    StreamOutcome::Cancelled => "cancelled",
                    StreamOutcome::Error => "error",
                };
                let stream_success = success && outcome == StreamOutcome::Complete;
                stream_log.record(status_code, stream_success, Some(outcome_str));
            },
        )
        .with_cache_tap(cache_tap)
        .with_forced_shutdown(self.forced_shutdown_subscription());
        let mut response = axum::response::Response::new(Body::from_stream(body_stream));
        *response.status_mut() = status;
        *response.headers_mut() = cors_headers;
        response
    }
}

fn is_streaming_content_type(headers: &HeaderMap) -> bool {
    combined_header(headers, "content-type").is_some_and(|content_type| {
        let lower = content_type.to_ascii_lowercase();
        lower.contains("text/event-stream")
            || lower.contains("application/x-ndjson")
            || lower.contains("multipart/x-mixed-replace")
    })
}

fn combined_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    let mut combined = String::from_utf8_lossy(first.as_bytes()).into_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(&String::from_utf8_lossy(value.as_bytes()));
    }
    Some(combined)
}

fn is_header_check_exempt(
    target_path: &str,
    config: &Config,
    compiled: &crate::config::CompiledConfig,
) -> bool {
    if !config.require_headers || compiled.exempt_domains_set.is_empty() {
        return false;
    }
    resolve_target_hostname(target_path)
        .is_some_and(|hostname| compiled.exempt_domains_set.contains(&hostname))
}

/// 装配 axum 路由：所有未匹配路径统一进入请求处理管线。
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(handle_any).with_state(state)
}

async fn handle_any(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let subscription = state.forced_shutdown_subscription();
    let forced = std::future::poll_fn(move |cx| {
        if subscription.is_triggered() {
            Poll::Ready(())
        } else {
            subscription.register(cx.waker());
            Poll::Pending
        }
    });
    tokio::select! {
        biased;
        _ = forced => forced_shutdown_response(),
        response = state.handle_request(request, peer.ip()) => response,
    }
}

fn forced_shutdown_response() -> Response {
    let mut response = Response::new(Body::from(
        r#"{"error":true,"code":"SERVICE_UNAVAILABLE","message":"Server is shutting down","retryAfter":1}"#,
    ));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

/// 还原旧版 `request.url` 的完整形式；缺少 Host 时退回原始 request-target。
fn request_log_url(uri: &http::Uri, headers: &HeaderMap) -> String {
    if uri.scheme().is_some() {
        return uri.to_string();
    }
    match combined_header(headers, "host").filter(|host| !host.is_empty()) {
        Some(host) => format!("http://{host}{uri}"),
        None => uri.to_string(),
    }
}

fn next_request_id() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    format!(
        "req-{}-{}-{}",
        crate::observability::time::unix_millis(),
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
mod tests {
    use super::{AppInitError, AppState, ConfigLoader, next_request_id, request_log_url};
    use crate::config::load_config_from;
    use crate::security::dns::{DnsResolverPlaceholder, DnsVerifier};
    use std::sync::Arc;

    #[test]
    fn request_log_url_includes_host_scheme_and_request_id_is_unique() {
        let mut headers = http::HeaderMap::new();
        headers.insert("host", "proxy.example.com:3000".parse().expect("host"));
        assert_eq!(
            request_log_url(
                &"/https://target.example/x?q=1".parse().expect("uri"),
                &headers
            ),
            "http://proxy.example.com:3000/https://target.example/x?q=1"
        );
        assert_eq!(
            request_log_url(
                &"http://proxy.example.com/health"
                    .parse()
                    .expect("absolute uri"),
                &headers
            ),
            "http://proxy.example.com/health"
        );
        assert_ne!(next_request_id(), next_request_id());
    }

    #[test]
    fn client_build_failure_fails_closed_without_default_client_fallback() {
        let config = load_config_from(|_| None)
            .expect("default test config")
            .config;
        let loader: ConfigLoader = Arc::new(|| load_config_from(|_| None));
        let dns = DnsVerifier::new(Arc::new(DnsResolverPlaceholder));
        let error = match AppState::with_loader_and_client_builder(config, loader, dns, |_| {
            Err("simulated TLS client initialization failure".to_string())
        }) {
            Ok(_) => panic!("client build failure must abort startup"),
            Err(error) => error,
        };
        assert!(matches!(error, AppInitError::HttpClient(_)));
        let rendered = error.to_string();
        assert!(
            rendered.contains("Failed to initialize HTTP client"),
            "{rendered}"
        );
        assert!(
            rendered.contains("simulated TLS client initialization failure"),
            "{rendered}"
        );
    }
}
