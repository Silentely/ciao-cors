//! 上游代理：reqwest 客户端 + DNS 钉住 + 手动重定向 + 幂等重试。
//!
//! 安全基线：
//! - rustls（aws-lc-rs 提供者）+ 系统平台根证书；保留原始目标
//!   Host 头、SNI 与证书校验，禁止关闭证书/主机名校验。
//! - 自定义 `reqwest::dns::Resolve` 把 `DnsVerifier` 校验通过的地址钉到连接层。
//! - `redirect = none` 手动逐跳，每跳重新执行完整安全校验；幂等重试最多 2 次。

use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use reqwest::dns::{Addrs, Name, Resolve};
use reqwest::redirect::Policy;

use crate::config::{CompiledConfig, Config};
use crate::error::ProxyError;
use crate::security::dns::{
    DnsCheck, DnsVerifier, PinnedHostResolver, REASON_PRIVATE_IP_CANDIDATE,
    REASON_PRIVATE_IP_LITERAL, REASON_RESOLUTION_FAILED, pinned_socket_addrs,
};
use crate::security::hostname::{is_header_exempt_domain, resolve_target_hostname};
use crate::security::validator::{
    find_blocked_keyword, is_domain_allowed, is_domain_blocked, validate_target_syntax,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const REDIRECT_STATUS: &[u16] = &[301, 302, 303, 307, 308];
const IDEMPOTENT_METHODS: &[&str] = &["GET", "HEAD", "PUT", "DELETE", "OPTIONS"];
const RETRYABLE_STATUS: &[u16] = &[502, 503, 504, 429];
const MAX_REDIRECTS: usize = 5;
const MAX_RETRIES: usize = 2;
const RETRY_DELAYS: &[Duration] = &[Duration::from_millis(100), Duration::from_millis(300)];
const CROSS_ORIGIN_CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "token",
    "x-access-token",
    "x-api-key",
    "api-key",
    "x-auth-token",
];

/// 把安全校验通过的 IP 钉到 reqwest 解析层的解析器。
struct PinnedResolver {
    verifier: DnsVerifier,
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Pin<Box<dyn Future<Output = Result<Addrs, BoxError>> + Send>> {
        let hostname = name.as_str().to_string();
        let verifier = self.verifier.clone();
        Box::pin(async move {
            let addresses = verifier
                .resolve_for_connect(hostname)
                .await
                .map_err(|_| BoxError::from("DNS resolution result rejected by security policy"))?;
            let addrs: Addrs = Box::new(pinned_socket_addrs(addresses).into_iter());
            Ok(addrs)
        })
    }
}

pub fn build_http_client(verifier: DnsVerifier) -> Result<reqwest::Client, String> {
    build_http_client_with_resolver(PinnedResolver { verifier })
}

/// 使用给定 DNS 解析器构建上游客户端，集中维护安全与传输选项。
/// 测试通过替换解析器复用同一组选项，避免测试客户端与生产行为漂移。
pub fn build_http_client_with_resolver<R>(resolver: R) -> Result<reqwest::Client, String>
where
    R: Resolve + 'static,
{
    // reqwest 内置 rustls 默认提供者（aws-lc-rs），无需手动安装。
    reqwest::Client::builder()
        .dns_resolver(resolver)
        .no_proxy()
        .redirect(Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .http1_only()
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(4)
        .build()
        .map_err(|error| format!("build http client: {error}"))
}

/// 幂等请求判定：幂等方法或带 `Idempotency-Key` 的请求才允许重试。
pub fn is_idempotent_request(method: &Method, headers: &http::HeaderMap) -> bool {
    IDEMPOTENT_METHODS.contains(&method.as_str()) || headers.contains_key("idempotency-key")
}

/// 单次上游请求封装：取消信号、Header/TLS 超时由 reqwest 内部处理。
async fn execute(
    client: &reqwest::Client,
    method: String,
    url: String,
    headers: http::HeaderMap,
    body: Option<Bytes>,
    deadline: tokio::time::Instant,
) -> Result<reqwest::Response, ProxyError> {
    let mut request = client
        .request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|_| ProxyError::upstream_connection())?,
            &url,
        )
        .headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    // 仅对“等待响应头”施加超时；响应体阶段由 BODY_IDLE_TIMEOUT 单独控制，
    // 不得让 TIMEOUT 成为 SSE/长连接的全生命周期上限。
    match tokio::time::timeout_at(deadline, request.send()).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => {
            if error.is_timeout() {
                Err(ProxyError::upstream_timeout())
            } else {
                Err(ProxyError::upstream_connection())
            }
        }
        Err(_) => Err(ProxyError::upstream_timeout()),
    }
}

/// 一次代理请求的输入参数集合。
pub struct ProxyRequest<'a> {
    pub client: &'a reqwest::Client,
    pub initial_url: &'a str,
    pub method: &'a str,
    pub headers: http::HeaderMap,
    pub body: Option<Bytes>,
    pub idempotent: bool,
    pub config: &'a Config,
    pub compiled: &'a CompiledConfig,
    pub verifier: &'a DnsVerifier,
    pub header_check_bypassed: bool,
}

/// 执行完整代理请求：初始 URL →（手动重定向循环 →）响应，含幂等重试。
/// 同时返回最终响应使用的 HTTP 方法（用于 HEAD/204/304 空体判断）。
pub async fn perform_proxy(
    request: ProxyRequest<'_>,
) -> Result<(reqwest::Response, String), ProxyError> {
    let ProxyRequest {
        client,
        initial_url,
        method,
        headers,
        body,
        idempotent,
        config,
        compiled,
        verifier,
        header_check_bypassed,
    } = request;
    let is_idempotent = idempotent;
    let timeout = Duration::from_millis(config.timeout);
    let mut attempt = 0;

    loop {
        let mut current_url = initial_url.to_string();
        let mut current_method = method.to_string();
        let mut current_headers = headers.clone();
        let mut current_body = body.clone();
        let mut redirects = 0;
        let deadline = tokio::time::Instant::now() + timeout;

        let outcome = loop {
            let response = match execute(
                client,
                current_method.clone(),
                current_url.clone(),
                current_headers.clone(),
                current_body.clone(),
                deadline,
            )
            .await
            {
                Ok(response) => response,
                Err(error) => break Err(error),
            };

            // 重定向检测：空 Location 按普通响应返回；无法解码的 Location fail-closed。
            let status = response.status().as_u16();
            let location = if REDIRECT_STATUS.contains(&status) {
                match response.headers().get(http::header::LOCATION) {
                    Some(value) => {
                        let value = value.to_str().map_err(|_| {
                            ProxyError::redirect_blocked("Redirect blocked: Invalid Location")
                        })?;
                        (!value.trim().is_empty()).then(|| value.to_string())
                    }
                    None => None,
                }
            } else {
                None
            };

            if let Some(location) = location {
                if redirects >= MAX_REDIRECTS {
                    return Err(ProxyError::too_many_redirects());
                }
                redirects += 1;

                // 释放上一跳 response 及其连接/缓冲，再执行可能较慢的 DNS 校验。
                drop(response);
                let next_url = match validate_redirect_target(
                    &location,
                    &current_url,
                    config,
                    compiled,
                    verifier,
                    header_check_bypassed,
                )
                .await
                {
                    Ok(url) => url,
                    Err(error) => return Err(error),
                };

                // 跨 Origin 剥离凭据（与认可的鉴权头集合保持一致）
                let prev_origin = origin_of(&current_url);
                let next_origin = origin_of(&next_url);
                if prev_origin != next_origin {
                    for header in CROSS_ORIGIN_CREDENTIAL_HEADERS {
                        current_headers.remove(*header);
                    }
                }

                // 方法转换
                if status == 303
                    || ((status == 301 || status == 302)
                        && current_method.eq_ignore_ascii_case("POST"))
                {
                    current_method = "GET".to_string();
                    current_body = None;
                    current_headers.remove(CONTENT_TYPE);
                    current_headers.remove(CONTENT_ENCODING);
                }

                current_url = next_url;
                continue;
            }

            // 幂等可重试状态
            if is_idempotent && attempt < MAX_RETRIES && RETRYABLE_STATUS.contains(&status) {
                if config.enable_logging {
                    crate::observability::logging::console_error(format!(
                        "Attempt {} failed with status {status}, retrying...",
                        attempt + 1
                    ));
                }
                break Err(ProxyError::upstream_connection_with(
                    format!("upstream returned {status}"),
                    "Upstream connection failed",
                ));
            }
            break Ok(response);
        };

        match outcome {
            Ok(response) => return Ok((response, current_method)),
            Err(error) => {
                if is_idempotent && attempt < MAX_RETRIES && error.retryable() {
                    if config.enable_logging {
                        crate::observability::logging::console_error(format!(
                            "Attempt {} failed: {}, retrying...",
                            attempt + 1,
                            error.public_message()
                        ));
                    }
                    tokio::time::sleep(RETRY_DELAYS[attempt]).await;
                    attempt += 1;
                    continue;
                }
                return Err(error);
            }
        }
    }
}

fn origin_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|parsed| parsed.origin().ascii_serialization())
        .unwrap_or_default()
}

/// 每跳重定向目标校验：URL 长度、关键字、SSRF、域名黑白名单、豁免策略。
async fn validate_redirect_target(
    location: &str,
    base_url: &str,
    config: &Config,
    compiled: &CompiledConfig,
    verifier: &DnsVerifier,
    header_check_bypassed: bool,
) -> Result<String, ProxyError> {
    let resolved = join_url(base_url, location)
        .map_err(|_| ProxyError::redirect_blocked("Redirect blocked: Invalid Location"))?;
    let resolved_str = resolved.to_string();

    if resolved_str.encode_utf16().count() > config.max_url_length {
        return Err(ProxyError::redirect_blocked(
            "Redirect blocked: URL too long",
        ));
    }

    if let Some(keyword) = find_blocked_keyword(&resolved_str, config, compiled) {
        return Err(ProxyError::redirect_blocked(format!(
            "Redirect blocked: contains blocked keyword: {keyword}"
        )));
    }

    let parsed = validate_target_syntax(&resolved_str)
        .map_err(|reason| ProxyError::redirect_blocked(format!("Redirect blocked: {reason}")))?;

    let domain = if let Some(hostname) = resolve_target_hostname(&resolved_str) {
        hostname
    } else {
        return Err(ProxyError::redirect_blocked(
            "Redirect blocked: Invalid target hostname".to_string(),
        ));
    };

    // 与旧实现一致：先做目标 URL 的 DNS/SSRF 校验，再检查域名黑白名单与豁免策略。
    match verifier.verify(&parsed.hostname).await {
        DnsCheck::Safe(_) => {}
        DnsCheck::Blocked(reason) => {
            // 白名单映射固定公开文案，绝不把解析细节/具体 IP 带入重定向错误与日志。
            let public_reason = if reason == REASON_PRIVATE_IP_CANDIDATE {
                REASON_PRIVATE_IP_CANDIDATE
            } else if reason == REASON_PRIVATE_IP_LITERAL {
                REASON_PRIVATE_IP_LITERAL
            } else {
                "Access to a restricted target address is forbidden"
            };
            return Err(ProxyError::redirect_blocked(format!(
                "Redirect blocked: {public_reason}"
            )));
        }
        DnsCheck::Failure(_) => {
            return Err(ProxyError::redirect_blocked(format!(
                "Redirect blocked: {REASON_RESOLUTION_FAILED}"
            )));
        }
    }

    if is_domain_blocked(&domain, config) || !is_domain_allowed(&domain, config) {
        return Err(ProxyError::redirect_blocked(
            "Redirect target domain is not allowed",
        ));
    }

    if header_check_bypassed
        && !is_header_exempt_domain(&domain, &config.require_headers_exempt_domains)
    {
        return Err(ProxyError::redirect_blocked(
            "Redirect blocked: target domain is not exempt from required request headers",
        ));
    }

    Ok(resolved_str)
}

fn join_url(base: &str, location: &str) -> Result<url::Url, url::ParseError> {
    url::Url::parse(base).and_then(|base| base.join(location))
}

#[cfg(test)]
mod tests {
    use super::{PinnedResolver, is_idempotent_request, origin_of};
    use crate::security::dns::{DnsVerifier, FnDnsResolver};
    use http::Method;
    use reqwest::dns::{Name, Resolve};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn origin_comparison_includes_port_and_scheme() {
        assert_eq!(origin_of("http://example.com/a"), "http://example.com");
        assert_eq!(
            origin_of("http://example.com:8080/a"),
            "http://example.com:8080"
        );
        assert_ne!(
            origin_of("http://example.com:8080/a"),
            origin_of("http://example.com:9090/a")
        );
        assert_ne!(
            origin_of("http://example.com/a"),
            origin_of("https://example.com/a")
        );
    }

    #[test]
    fn idempotency_accepts_methods_and_idempotency_key_header() {
        let empty = http::HeaderMap::new();
        for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS"] {
            assert!(
                is_idempotent_request(
                    &http::Method::from_bytes(method.as_bytes()).expect("method"),
                    &empty
                ),
                "{method}"
            );
        }
        assert!(!is_idempotent_request(&Method::POST, &empty));
        let mut keyed = http::HeaderMap::new();
        keyed.insert("idempotency-key", "abc".parse().expect("header"));
        assert!(is_idempotent_request(&Method::POST, &keyed));
    }

    #[tokio::test]
    async fn pinned_resolver_returns_only_validated_addresses_and_rejects_private() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let resolver = FnDnsResolver::new(move |_host| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(vec!["93.184.216.34".parse().expect("ip")])
        });
        let verifier = DnsVerifier::new(resolver);
        let pinned = PinnedResolver {
            verifier: verifier.clone(),
        };
        let addrs: Vec<_> = pinned
            .resolve(Name::from_str("pinned.example.com").expect("name"))
            .await
            .expect("resolved")
            .collect();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].ip().to_string(), "93.184.216.34");
        assert_eq!(addrs[0].port(), 0, "reqwest fills scheme port for 0");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let private = DnsVerifier::new(FnDnsResolver::new(|_host| {
            Ok(vec!["127.0.0.1".parse().expect("ip")])
        }));
        let pinned_private = PinnedResolver { verifier: private };
        assert!(
            pinned_private
                .resolve(Name::from_str("private.example.com").expect("name"))
                .await
                .is_err()
        );
    }
}
