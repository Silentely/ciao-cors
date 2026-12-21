//! DNS 解析与 SSRF 校验器。
//!
//! - 生产实现使用 hickory-resolver 解析 A/AAAA 全量候选；
//! - 校验失败/无记录 fail-closed；
//! - 所有候选地址都必须通过私网/保留地址校验；
//! - 校验结果以有界 LRU + TTL 缓存，并作为 reqwest 自定义解析器的唯一来源，
//!   从而把出站连接钉在已校验地址上，避免二次不可控解析。

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{LookupIpStrategy, ResolveHosts};
use lru::LruCache;

use crate::observability::time::unix_millis;
use crate::security::ip::{is_private_or_reserved_ip_addr, parse_host_ip_literal};

pub type ResolverFuture = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>>;
pub type ResolverFn = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

/// 可注入的 DNS 解析器接口（生产使用 hickory，测试/诊断可注入替身）。
pub trait DnsResolver: Send + Sync {
    fn resolve(&self, hostname: String) -> ResolverFuture;
}

/// 基于闭包的轻量解析器，用于测试与显式依赖注入。
pub struct FnDnsResolver {
    resolver: ResolverFn,
}

impl FnDnsResolver {
    pub fn new<F>(resolver: F) -> Arc<Self>
    where
        F: Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
    {
        Arc::new(Self {
            resolver: Arc::new(resolver),
        })
    }
}

impl DnsResolver for FnDnsResolver {
    fn resolve(&self, hostname: String) -> ResolverFuture {
        let result = (self.resolver)(&hostname);
        Box::pin(async move { result })
    }
}

/// 当系统 DNS 不可用时的兜底实现：仅接受直接 IP 字面量。
pub struct DnsResolverPlaceholder;

impl DnsResolver for DnsResolverPlaceholder {
    fn resolve(&self, _hostname: String) -> ResolverFuture {
        Box::pin(async move { Err("system DNS resolver unavailable".to_string()) })
    }
}

/// 生产 hickory-resolver 实现：读取系统 DNS 配置，A/AAAA 双栈解析。
pub struct SystemDnsResolver {
    resolver: TokioResolver,
}

impl SystemDnsResolver {
    pub fn new() -> Result<Self, String> {
        // 不向上层/启动日志暴露 resolv.conf、搜索域或 resolver 内部错误细节。
        let mut builder = TokioResolver::builder_tokio()
            .map_err(|_| "System DNS resolver initialization failed".to_string())?;
        let options = builder.options_mut();
        options.timeout = Duration::from_millis(2500);
        options.attempts = 1;
        // 由 DnsVerifier 统一管理安全策略相关的缓存与淘汰；禁用内部缓存确保重载可彻底清空。
        options.cache_size = 0;
        options.use_hosts_file = ResolveHosts::Never;
        options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let resolver = builder
            .build()
            .map_err(|_| "System DNS resolver initialization failed".to_string())?;
        Ok(Self { resolver })
    }
}

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, hostname: String) -> ResolverFuture {
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let query = if hostname.ends_with('.') {
                hostname
            } else {
                format!("{hostname}.")
            };
            let lookup = resolver
                .lookup_ip(query)
                .await
                .map_err(|_| "DNS lookup failed".to_string())?;
            Ok(lookup.iter().collect())
        })
    }
}

/// 对外/日志可安全展示的通用 DNS 安全原因（不包含解析出的具体 IP、解析器错误或内部地址）。
pub const REASON_PRIVATE_IP_CANDIDATE: &str =
    "Target domain resolves to a restricted private IP address";
pub const REASON_PRIVATE_IP_LITERAL: &str = "Access to private or reserved IP address is forbidden";
pub const REASON_RESOLUTION_FAILED: &str = "Target domain could not be resolved";
pub const REASON_NO_RECORDS: &str = "Target domain could not be resolved or returned no records";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsCheck {
    /// 全部候选地址通过安全校验（直接 IP 时返回单元素）。
    Safe(Vec<IpAddr>),
    /// 命中私网/保留地址；映射 HTTP 403。原因文本为通用安全原因，不携带具体 IP。
    Blocked(String),
    /// 解析失败/超时/无记录；映射 HTTP 502。原因文本不携带解析器内部错误。
    Failure(String),
}

impl DnsCheck {
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Safe(_))
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Safe(_) => None,
            Self::Blocked(reason) | Self::Failure(reason) => Some(reason),
        }
    }
}

/// 供上游连接层使用的“只返回已校验地址”的解析接口。
pub trait PinnedHostResolver: Send + Sync {
    fn resolve_for_connect(&self, hostname: String) -> ResolverFuture;
}

#[derive(Debug, Clone)]
enum CacheValue {
    Safe(Vec<IpAddr>),
    Blocked {
        /// 仅用于对外与日志的通用原因。
        public_reason: &'static str,
        /// 仅在 DNS 缓存内部保留候选地址分类，便于诊断/测试；绝不渲染到响应或日志。
        #[allow(dead_code)]
        internal_private_ip: IpAddr,
    },
}

impl CacheValue {
    fn to_check(&self) -> DnsCheck {
        match self {
            Self::Safe(addresses) => DnsCheck::Safe(addresses.clone()),
            Self::Blocked { public_reason, .. } => DnsCheck::Blocked((*public_reason).to_string()),
        }
    }
}

struct CacheEntry {
    value: CacheValue,
    expire_at: u64,
}

struct Inner {
    resolver: Arc<dyn DnsResolver>,
    cache: Mutex<LruCache<String, CacheEntry>>,
    max_entries: usize,
    timeout: Duration,
    success_ttl_ms: u64,
    failure_ttl_ms: u64,
}

/// 实例级 DNS 安全校验器（克隆共享同一缓存与策略）。
#[derive(Clone)]
pub struct DnsVerifier {
    inner: Arc<Inner>,
}

impl DnsVerifier {
    pub fn new(resolver: Arc<dyn DnsResolver>) -> Self {
        Self::with_options(resolver, 256, Duration::from_millis(2500), 60_000, 10_000)
    }

    pub fn with_options(
        resolver: Arc<dyn DnsResolver>,
        max_entries: usize,
        timeout: Duration,
        success_ttl_ms: u64,
        failure_ttl_ms: u64,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                resolver,
                cache: Mutex::new(LruCache::sparse(
                    NonZeroUsize::new(max_entries.max(1)).expect("non-zero cache capacity"),
                )),
                max_entries,
                timeout,
                success_ttl_ms,
                failure_ttl_ms,
            }),
        }
    }

    pub fn clear(&self) {
        self.lock_cache().clear();
    }

    pub fn cache_len(&self) -> usize {
        self.lock_cache().len()
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, LruCache<String, CacheEntry>> {
        self.inner
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cache_result(&self, host: &str, value: CacheValue, ttl_ms: u64) {
        if self.inner.max_entries == 0 {
            return;
        }
        let now = unix_millis();
        let mut cache = self.lock_cache();
        if cache.len() >= self.inner.max_entries {
            let expired: Vec<String> = cache
                .iter()
                .filter(|(_, entry)| now >= entry.expire_at)
                .map(|(key, _)| key.clone())
                .collect();
            for key in expired {
                cache.pop(&key);
            }
        }
        if cache.len() >= self.inner.max_entries {
            cache.pop_lru();
        }
        cache.put(
            host.to_string(),
            CacheEntry {
                value,
                expire_at: now.saturating_add(ttl_ms),
            },
        );
    }

    fn cached(&self, host: &str) -> Option<DnsCheck> {
        let now = unix_millis();
        let mut cache = self.lock_cache();
        if let Some(entry) = cache.get(host) {
            if now < entry.expire_at {
                return Some(entry.value.to_check());
            }
            cache.pop(host);
        }
        None
    }

    /// 校验目标主机名（直接 IP 或域名）。
    pub async fn verify(&self, hostname: &str) -> DnsCheck {
        let clean = normalize_lookup_host(hostname);
        if clean.is_empty() {
            return DnsCheck::Failure(REASON_NO_RECORDS.to_string());
        }

        if let Some(address) = parse_host_ip_literal(&clean) {
            if is_private_or_reserved_ip_addr(address) {
                return DnsCheck::Blocked(REASON_PRIVATE_IP_LITERAL.to_string());
            }
            return DnsCheck::Safe(vec![address]);
        }

        if let Some(cached) = self.cached(&clean) {
            return cached;
        }

        let resolution = tokio::time::timeout(
            self.inner.timeout,
            self.inner.resolver.resolve(clean.clone()),
        )
        .await;

        match resolution {
            Ok(Ok(records)) => {
                let mut unique = Vec::new();
                for ip in records {
                    if !unique.contains(&ip) {
                        unique.push(ip);
                    }
                }
                if unique.is_empty() {
                    return DnsCheck::Failure(REASON_NO_RECORDS.to_string());
                }

                for ip in &unique {
                    if is_private_or_reserved_ip_addr(*ip) {
                        // 内部缓存保留命中的候选地址分类，但对外与日志只返回通用原因。
                        self.cache_result(
                            &clean,
                            CacheValue::Blocked {
                                public_reason: REASON_PRIVATE_IP_CANDIDATE,
                                internal_private_ip: *ip,
                            },
                            self.inner.failure_ttl_ms,
                        );
                        return DnsCheck::Blocked(REASON_PRIVATE_IP_CANDIDATE.to_string());
                    }
                }

                self.cache_result(
                    &clean,
                    CacheValue::Safe(unique.clone()),
                    self.inner.success_ttl_ms,
                );
                DnsCheck::Safe(unique)
            }
            Ok(Err(_error)) => {
                // 解析器/系统错误只用于内部判断，不进入 HTTP 响应或日志。
                DnsCheck::Failure(REASON_RESOLUTION_FAILED.to_string())
            }
            Err(_) => DnsCheck::Failure(REASON_RESOLUTION_FAILED.to_string()),
        }
    }
}

impl PinnedHostResolver for DnsVerifier {
    fn resolve_for_connect(&self, hostname: String) -> ResolverFuture {
        let verifier = self.clone();
        Box::pin(async move {
            match verifier.verify(&hostname).await {
                DnsCheck::Safe(addresses) => Ok(addresses),
                DnsCheck::Blocked(reason) | DnsCheck::Failure(reason) => Err(reason),
            }
        })
    }
}

fn normalize_lookup_host(hostname: &str) -> String {
    let lower = hostname.to_ascii_lowercase();
    let without_open = lower.strip_prefix('[').unwrap_or(&lower);
    let without_brackets = without_open.strip_suffix(']').unwrap_or(without_open);
    without_brackets.trim().to_string()
}

/// 将已校验 IP 列表转换为 reqwest `Resolve` 所需的 `SocketAddr`（端口 0 由 reqwest 按 URL 补全）。
pub fn pinned_socket_addrs(addresses: Vec<IpAddr>) -> Vec<SocketAddr> {
    addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, 0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        CacheValue, DnsCheck, DnsResolver, DnsResolverPlaceholder, DnsVerifier, FnDnsResolver,
        PinnedHostResolver, REASON_NO_RECORDS, REASON_PRIVATE_IP_CANDIDATE,
        REASON_RESOLUTION_FAILED, ResolverFuture,
    };
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid test IP")
    }

    fn verifier_with<F>(resolver: F) -> DnsVerifier
    where
        F: Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
    {
        DnsVerifier::new(FnDnsResolver::new(resolver))
    }

    #[tokio::test]
    async fn direct_ip_literals_are_checked_without_dns_lookup() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let verifier = verifier_with(move |_| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(vec![ip("93.184.216.34")])
        });

        assert!(matches!(
            verifier.verify("8.8.8.8").await,
            DnsCheck::Safe(addresses) if addresses == vec![ip("8.8.8.8")]
        ));
        assert!(matches!(
            verifier.verify("[2606:4700:4700::1111]").await,
            DnsCheck::Safe(_)
        ));
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
        ] {
            let result = verifier.verify(blocked).await;
            assert!(
                matches!(result, DnsCheck::Blocked(_)),
                "{blocked}: {result:?}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn validates_every_candidate_and_fails_closed() {
        let public = ip("93.184.216.34");
        let private = ip("10.0.0.5");

        let safe = verifier_with(move |_| Ok(vec![public, ip("2606:4700:4700::1111")]));
        assert!(matches!(
            safe.verify("safe.example.com").await,
            DnsCheck::Safe(addresses) if addresses.len() == 2
        ));

        let mixed = verifier_with(move |_| Ok(vec![public, private]));
        let result = mixed.verify("mixed.example.com").await;
        assert!(
            matches!(&result, DnsCheck::Blocked(reason) if reason == REASON_PRIVATE_IP_CANDIDATE),
            "{result:?}"
        );
        assert!(!format!("{result:?}").contains("10.0.0.5"));
        assert!(
            !result
                .reason()
                .expect("blocked reason")
                .contains("10.0.0.5")
        );
        // DNS 缓存内部仍保留命中的候选地址分类，但不会透出到 DnsCheck/响应/日志。
        {
            let cache = mixed.lock_cache();
            let entry = cache
                .peek("mixed.example.com")
                .expect("cached private result");
            assert!(matches!(
                &entry.value,
                CacheValue::Blocked { public_reason, internal_private_ip }
                    if *public_reason == REASON_PRIVATE_IP_CANDIDATE
                        && *internal_private_ip == private
            ));
        }

        let empty = verifier_with(|_| Ok(vec![]));
        assert!(matches!(
            empty.verify("empty.example.com").await,
            DnsCheck::Failure(reason) if reason == REASON_NO_RECORDS
        ));

        let failed = verifier_with(|_| Err("servfail 10.0.0.5".to_string()));
        let failed_result = failed.verify("failed.example.com").await;
        assert!(matches!(
            &failed_result,
            DnsCheck::Failure(reason) if reason == REASON_RESOLUTION_FAILED
        ));
        assert!(!format!("{failed_result:?}").contains("servfail"));
        assert!(!format!("{failed_result:?}").contains("10.0.0.5"));
    }

    struct SlowResolver;
    impl DnsResolver for SlowResolver {
        fn resolve(&self, _hostname: String) -> ResolverFuture {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(vec![ip("93.184.216.34")])
            })
        }
    }

    #[tokio::test]
    async fn resolution_timeout_returns_failure() {
        let verifier = DnsVerifier::with_options(
            Arc::new(SlowResolver),
            16,
            Duration::from_millis(10),
            60_000,
            10_000,
        );
        let result = verifier.verify("slow.example.com").await;
        assert!(
            matches!(&result, DnsCheck::Failure(reason) if reason == REASON_RESOLUTION_FAILED),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn placeholder_resolver_rejects_hostnames_and_allows_only_validated_public_literal() {
        let verifier = DnsVerifier::new(Arc::new(DnsResolverPlaceholder));
        assert!(matches!(
            verifier.verify("example.com").await,
            DnsCheck::Failure(reason) if reason == REASON_RESOLUTION_FAILED
        ));
        assert!(matches!(
            verifier.verify("10.0.0.5").await,
            DnsCheck::Blocked(reason) if reason == super::REASON_PRIVATE_IP_LITERAL
        ));
        assert!(matches!(
            verifier.verify("93.184.216.34").await,
            DnsCheck::Safe(addresses) if addresses == vec![ip("93.184.216.34")]
        ));
    }

    #[tokio::test]
    async fn cache_covers_success_and_private_results_but_not_dns_failures() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let resolver = FnDnsResolver::new(move |host| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            match host {
                "safe.example.com" => Ok(vec![ip("93.184.216.34")]),
                "blocked.example.com" => Ok(vec![ip("127.0.0.1")]),
                "missing.example.com" => Ok(vec![]),
                _ => Err("unexpected".to_string()),
            }
        });
        let verifier = DnsVerifier::new(resolver);

        assert!(verifier.verify("safe.example.com").await.is_safe());
        assert!(verifier.verify("safe.example.com").await.is_safe());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        assert!(matches!(
            verifier.verify("blocked.example.com").await,
            DnsCheck::Blocked(_)
        ));
        assert!(matches!(
            verifier.verify("blocked.example.com").await,
            DnsCheck::Blocked(_)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        assert!(matches!(
            verifier.verify("missing.example.com").await,
            DnsCheck::Failure(_)
        ));
        assert!(matches!(
            verifier.verify("missing.example.com").await,
            DnsCheck::Failure(_)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        verifier.clear();
        assert_eq!(verifier.cache_len(), 0);
        assert!(verifier.verify("safe.example.com").await.is_safe());
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn cache_respects_ttl_and_capacity() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let resolver = FnDnsResolver::new(move |_| {
            let index = calls_clone.fetch_add(1, Ordering::SeqCst);
            // 所有主机名都返回安全地址；用不同地址便于观察。
            Ok(vec![IpAddr::from([93, 184, 216, (index % 200) as u8])])
        });
        let verifier =
            DnsVerifier::with_options(resolver, 2, Duration::from_millis(500), 5, 10_000);
        assert!(verifier.verify("a.example.com").await.is_safe());
        assert!(verifier.verify("b.example.com").await.is_safe());
        assert_eq!(verifier.cache_len(), 2);
        assert!(verifier.verify("c.example.com").await.is_safe());
        assert!(verifier.cache_len() <= 2);

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(verifier.verify("a.example.com").await.is_safe());
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn pinned_resolver_returns_only_validated_addresses() {
        let verifier = verifier_with(|host| {
            if host == "private.example.com" {
                Ok(vec![ip("10.0.0.1")])
            } else {
                Ok(vec![ip("93.184.216.34")])
            }
        });
        let resolved = verifier
            .resolve_for_connect("public.example.com".to_string())
            .await
            .expect("safe resolution");
        assert_eq!(resolved, vec![ip("93.184.216.34")]);
        assert!(
            verifier
                .resolve_for_connect("private.example.com".to_string())
                .await
                .is_err()
        );
    }
}
