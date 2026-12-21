//! 监听、信号处理与优雅停机。

use std::future::Future;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;

use crate::VERSION;
use crate::app::{AppState, build_router};
use crate::config::Config;
use crate::observability::logging::flush_console;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("Failed to bind {host}:{port}: {source}")]
    Bind {
        host: String,
        port: u16,
        #[source]
        source: std::io::Error,
    },
    #[error("Server error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Forced shutdown: {0}")]
    ForcedShutdown(&'static str),
    #[error("Failed to register signal handler: {0}")]
    Signal(String),
}

const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// 输出与旧版兼容的启动摘要（不含任何 Deno 运行时信息）。
pub fn print_startup_banner(config: &Config) {
    println!(
        r#"
====================================================
  🚀 CIAO-CORS Server v{VERSION}
====================================================
  📌 Listen: {}:{}
  🏷️ Profile: {}
  📊 Stats: {}
  📝 Logging: {}
  ⏱️ Rate limit: {} requests per {}s
  🔄 Concurrent limit: {} per IP, {} total
  🔒 API key (admin): {}
  🔑 Proxy API key: {}
  🛡️ Header validation: {}
  🪪 Header-exempt domains: {}
  🍪 CORS credentials: {}
  ✂️ Remove Origin header: {}
  🚫 Keyword blocking: {}
  📦 LRU Cache: {}
  ✂️ Drop upstream headers: {}
====================================================
"#,
        config.host,
        config.port,
        config.resource_profile.as_str(),
        if config.enable_stats {
            "enabled"
        } else {
            "disabled"
        },
        if config.enable_logging {
            "enabled"
        } else {
            "disabled"
        },
        config.rate_limit,
        config.rate_limit_window / 1000,
        config.concurrent_limit,
        config.total_concurrent_limit,
        if config.api_key.is_some() {
            "configured"
        } else {
            "not set"
        },
        if config.proxy_api_key.is_some() {
            "configured"
        } else {
            "disabled (open proxy)"
        },
        if config.require_headers {
            "enabled"
        } else {
            "disabled"
        },
        if !config.require_headers {
            "inactive (header validation disabled)".to_string()
        } else if config.require_headers_exempt_domains.is_empty() {
            "none".to_string()
        } else {
            format!(
                "{} ({})",
                config.require_headers_exempt_domains.len(),
                config.require_headers_exempt_domains.join(", ")
            )
        },
        if config.allow_credentials {
            "enabled"
        } else {
            "disabled"
        },
        if config.remove_origin_header {
            "enabled"
        } else {
            "disabled"
        },
        if config.enable_keyword_block {
            format!("enabled ({} keywords)", config.blocked_keywords.len())
        } else {
            "disabled".to_string()
        },
        if config.enable_cache {
            format!(
                "enabled (max {} entries, {}MB total, max {}KB/entry)",
                config.max_cache_entries,
                config.max_cache_bytes / 1024 / 1024,
                config.max_cache_entry_bytes / 1024
            )
        } else {
            "disabled".to_string()
        },
        if config.drop_headers.is_empty() {
            "none".to_string()
        } else {
            config.drop_headers.join(", ")
        },
    );
}

/// 启动 HTTP 服务；收到 SIGINT / SIGTERM 时优雅停机，SIGHUP 重读进程环境并热重载配置。
///
/// 首次停机信号会停止接受新连接并排空在途请求（最多等待 30 秒）；
/// 等待期间再次收到 SIGINT/SIGTERM 或超时会触发强制停机（取消在途请求/响应流并回收资源）
/// 并以非零错误退出。
pub async fn run(state: Arc<AppState>) -> Result<(), ServerError> {
    // 在绑定端口/进入服务循环前同步注册信号处理，避免启动瞬间到达的信号走默认动作。
    let terminate = register_signal(SignalKind::terminate(), "SIGTERM")?;
    let interrupt = register_signal(SignalKind::interrupt(), "SIGINT")?;
    let hup_stream = register_signal(SignalKind::hangup(), "SIGHUP")?;

    let config = state.snapshot().config.clone();
    let listener = bind_listener(&config).await?;

    let hup_state = Arc::clone(&state);
    let hup_task = tokio::spawn(async move {
        let mut hup_stream = hup_stream;
        while hup_stream.recv().await.is_some() {
            println!("🔄 Received SIGHUP, reloading configuration...");
            match hup_state.reload_config() {
                Ok(load) => {
                    for warning in &load.warnings {
                        eprintln!("{warning}");
                    }
                    println!(
                        "✅ Configuration reloaded successfully [profile: {}]",
                        load.config.resource_profile.as_str()
                    );
                }
                Err(error) => eprintln!("❌ Failed to reload configuration: {error}"),
            }
        }
    });

    // 后台维护任务：每 30 秒清理过期缓存并刷新日志缓冲（对应旧版两个 unref 定时器）。
    let maintenance_state = Arc::clone(&state);
    let maintenance_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let runtime = maintenance_state.snapshot();
            runtime.cache.cleanup(runtime.config.cache_ttl);
            runtime.logger.flush_buffer();
            maintenance_state.rate_limiter.cleanup();
            maintenance_state.stats.record_hourly();
        }
    });

    let (graceful_tx, graceful_rx) = oneshot::channel::<()>();
    let (force_tx, force_rx) = oneshot::channel::<&'static str>();
    let signal_task = tokio::spawn(handle_shutdown_signals(
        graceful_tx,
        force_tx,
        terminate,
        interrupt,
        GRACEFUL_SHUTDOWN_TIMEOUT,
    ));

    let result =
        serve_with_forced_shutdown(Arc::clone(&state), listener, graceful_rx, force_rx).await;

    hup_task.abort();
    maintenance_task.abort();
    signal_task.abort();
    cleanup_runtime(&state).await;

    match result {
        Ok(()) => {
            println!("🛑 Server stopped gracefully");
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn register_signal(kind: SignalKind, name: &str) -> Result<Signal, ServerError> {
    signal(kind).map_err(|error| ServerError::Signal(format!("{name}: {error}")))
}

async fn serve_with_forced_shutdown(
    state: Arc<AppState>,
    listener: TcpListener,
    graceful_rx: oneshot::Receiver<()>,
    force_rx: oneshot::Receiver<&'static str>,
) -> Result<(), ServerError> {
    let mut forced_triggered = false;
    let result = {
        let app: Router = build_router(Arc::clone(&state));
        let serve = std::future::IntoFuture::into_future(
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = graceful_rx.await;
            }),
        );
        tokio::pin!(serve);
        tokio::select! {
            result = &mut serve => result.map_err(ServerError::Io),
            forced = force_rx => {
                let reason = forced.unwrap_or("shutdown signal");
                forced_triggered = true;
                state.trigger_forced_shutdown();
                Err(ServerError::ForcedShutdown(reason))
            }
        }
    };
    if forced_triggered {
        wait_for_forced_drain(&state).await;
    }
    result
}

async fn wait_for_forced_drain(state: &AppState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < deadline {
        if state.concurrency.get_stats().total_count == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 使用外部 shutdown future 启动服务与优雅停机清理（供生命周期/集成测试复用）。
pub async fn run_with_shutdown<F>(state: Arc<AppState>, shutdown: F) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let config = state.snapshot().config.clone();
    let listener = bind_listener(&config).await?;
    let app: Router = build_router(Arc::clone(&state));
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(ServerError::Io);
    cleanup_runtime(&state).await;
    match result {
        Ok(()) => {
            println!("🛑 Server stopped gracefully");
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// 与 `run_with_shutdown` 相同，但在优雅停机触发后最多等待 `grace_timeout`；
/// 超时后触发强制停机取消在途请求/流，返回 `ForcedShutdown("graceful shutdown timed out")`。
pub async fn run_with_shutdown_timeout<F>(
    state: Arc<AppState>,
    shutdown: F,
    grace_timeout: Duration,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let config = state.snapshot().config.clone();
    let listener = bind_listener(&config).await?;
    let (graceful_tx, graceful_rx) = oneshot::channel::<()>();
    let (force_tx, force_rx) = oneshot::channel::<&'static str>();
    let control_task = tokio::spawn(async move {
        shutdown.await;
        let _ = graceful_tx.send(());
        tokio::time::sleep(grace_timeout).await;
        let _ = force_tx.send("graceful shutdown timed out");
    });
    let result =
        serve_with_forced_shutdown(Arc::clone(&state), listener, graceful_rx, force_rx).await;
    control_task.abort();
    cleanup_runtime(&state).await;
    match result {
        Ok(()) => {
            println!("🛑 Server stopped gracefully");
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn bind_listener(config: &Config) -> Result<TcpListener, ServerError> {
    TcpListener::bind((config.host.as_str(), config.port))
        .await
        .map_err(|source| ServerError::Bind {
            host: config.host.clone(),
            port: config.port,
            source,
        })
}

async fn cleanup_runtime(state: &AppState) {
    let runtime = state.snapshot();
    runtime.logger.flush_and_wait(SHUTDOWN_FLUSH_TIMEOUT).await;
    flush_console(SHUTDOWN_FLUSH_TIMEOUT).await;
    runtime.cache.clear();
    state.rate_limiter.destroy();
    state.dns_verifier.clear();
}

async fn handle_shutdown_signals(
    graceful_tx: oneshot::Sender<()>,
    force_tx: oneshot::Sender<&'static str>,
    mut terminate: Signal,
    mut interrupt: Signal,
    grace_timeout: Duration,
) {
    wait_for_shutdown_signal(&mut terminate, &mut interrupt).await;
    println!("💤 Shutting down gracefully...");
    let _ = graceful_tx.send(());

    let reason = tokio::select! {
        _ = wait_for_shutdown_signal(&mut terminate, &mut interrupt) => {
            "received second shutdown signal"
        }
        _ = tokio::time::sleep(grace_timeout) => {
            "graceful shutdown timed out"
        }
    };
    eprintln!("⚠️  Forcing shutdown: {reason}");
    let _ = force_tx.send(reason);
}

async fn wait_for_shutdown_signal(terminate: &mut Signal, interrupt: &mut Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// 规范化健康检查探测主机：通配监听映射到回环地址，IPv6 主机同时生成方括号 Host 头。
fn normalize_healthcheck_host(raw_host: &str) -> (String, String) {
    let trimmed = raw_host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(trimmed);
    let probe = match unbracketed {
        "" | "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        other => other,
    };
    let header = if probe.contains(':') {
        format!("[{probe}]")
    } else {
        probe.to_string()
    };
    (probe.to_string(), header)
}

/// 将探测主机解析为所有候选地址（IP 字面量直接使用；主机名按系统解析顺序尝试 IPv4/IPv6）。
fn healthcheck_targets(probe_host: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = probe_host.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    let Ok(addresses) = (probe_host, port).to_socket_addrs() else {
        return Vec::new();
    };
    let mut targets: Vec<SocketAddr> = addresses.collect();
    targets.sort_by_key(|address| address.is_ipv6());
    targets.dedup();
    targets
}

fn probe_local_health(target: SocketAddr, host_header: &str, port: u16) -> bool {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let Ok(mut stream) = TcpStream::connect_timeout(&target, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if stream
        .write_all(
            format!(
                "GET /health HTTP/1.1\r\nHost: {host_header}:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .is_err()
    {
        return false;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }
    response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200")
}

/// 本地健康检查（供容器 HEALTHCHECK / `ciao-cors healthcheck` 使用，不依赖外部网络）。
pub fn local_healthcheck() -> bool {
    let port = std::env::var("PORT")
        .ok()
        .filter(|value| !value.is_empty())
        .and_then(|value| crate::config::parse_port_value(&value))
        .unwrap_or(3000);
    let raw_host = std::env::var("HEALTHCHECK_HOST")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("HOST")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let (probe_host, host_header) = normalize_healthcheck_host(&raw_host);
    healthcheck_targets(&probe_host, port)
        .into_iter()
        .any(|target| probe_local_health(target, &host_header, port))
}

#[cfg(test)]
mod tests {
    use super::{healthcheck_targets, normalize_healthcheck_host};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn healthcheck_host_normalization_maps_wildcards_and_ipv6() {
        assert_eq!(
            normalize_healthcheck_host("0.0.0.0"),
            ("127.0.0.1".to_string(), "127.0.0.1".to_string())
        );
        assert_eq!(
            normalize_healthcheck_host(""),
            ("127.0.0.1".to_string(), "127.0.0.1".to_string())
        );
        assert_eq!(
            normalize_healthcheck_host("::"),
            ("::1".to_string(), "[::1]".to_string())
        );
        assert_eq!(
            normalize_healthcheck_host("[::]"),
            ("::1".to_string(), "[::1]".to_string())
        );
        assert_eq!(
            normalize_healthcheck_host("localhost"),
            ("localhost".to_string(), "localhost".to_string())
        );
        assert_eq!(
            normalize_healthcheck_host("[::1]"),
            ("::1".to_string(), "[::1]".to_string())
        );
    }

    #[test]
    fn healthcheck_targets_cover_ipv4_ipv6_and_localhost() {
        assert_eq!(
            healthcheck_targets("127.0.0.1", 3000),
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000)]
        );
        assert_eq!(
            healthcheck_targets("::1", 3000),
            vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3000)]
        );
        let targets = healthcheck_targets("localhost", 3000);
        assert!(
            targets.iter().any(|target| target.ip().is_loopback()),
            "localhost must resolve to loopback: {targets:?}"
        );
        assert!(targets.iter().all(|target| target.port() == 3000));
    }
}
