//! Phase 1 原生二进制启动、健康检查、SIGHUP 与 SIGTERM 优雅停机冒烟测试。

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);
    port
}

fn binary_path() -> String {
    std::env::var("CARGO_BIN_EXE_ciao-cors").unwrap_or_else(|_| {
        let mut path = std::env::current_exe().expect("current test executable");
        path.pop();
        path.pop();
        path.push("ciao-cors");
        path.to_string_lossy().into_owned()
    })
}

fn spawn_server(port: u16) -> Child {
    spawn_server_with_env(port, &[], Stdio::null())
}

fn spawn_server_with_env(port: u16, entries: &[(&str, &str)], stderr: Stdio) -> Child {
    Command::new(binary_path())
        .env_clear()
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("ENABLE_LOGGING", "false")
        .env("REQUIRE_HEADERS", "false")
        .env("ENABLE_STATS", "true")
        .envs(entries.iter().copied())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn ciao-cors binary")
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&address, Duration::from_millis(200))
}

fn wait_until_connection_refused(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if connect(port).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn send_signal(child: &Child, signal: &str) {
    let status = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .expect("invoke kill");
    assert!(status.success(), "kill {signal} failed");
}

fn http_get(port: u16, path: &str) -> Option<String> {
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(200)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn wait_until_healthy(port: u16, child: &mut Child) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll child status") {
            panic!("server exited before becoming healthy: {status}");
        }
        if let Some(response) = http_get(port, "/health")
            && response.starts_with("HTTP/1.1 200")
            && response.contains("\"status\":\"healthy\"")
        {
            return response;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("server did not become healthy on port {port}");
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll child status") {
            return status;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    panic!("server did not exit within {timeout:?}");
}

#[test]
fn binary_serves_health_reloads_on_hup_and_exits_zero_on_term() {
    let port = free_local_port();
    let mut child = spawn_server(port);

    let health = wait_until_healthy(port, &mut child);
    assert!(health.contains("\"healthy\":true"));
    assert!(health.contains("\"profile\":\"standard\""));

    let options = http_get(port, "/_api/health").expect("admin health response");
    assert!(options.starts_with("HTTP/1.1 200"));

    send_signal(&child, "-HUP");
    std::thread::sleep(Duration::from_millis(120));
    assert!(child.try_wait().expect("poll after HUP").is_none());
    let after_hup = http_get(port, "/health").expect("health after HUP");
    assert!(after_hup.starts_with("HTTP/1.1 200"));

    send_signal(&child, "-TERM");
    let status = wait_for_exit(&mut child, Duration::from_secs(5));
    assert!(
        status.success(),
        "SIGTERM should lead to exit code 0: {status}"
    );
}

#[test]
fn binary_version_and_healthcheck_subcommands_behave_correctly() {
    for flag in ["--version", "-V", "version"] {
        let version = Command::new(binary_path())
            .arg(flag)
            .output()
            .expect("run version subcommand");
        assert!(version.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&version.stdout).trim(),
            format!("ciao-cors {}", env!("CARGO_PKG_VERSION")),
            "{flag}"
        );
    }

    let dead_port = free_local_port();
    let dead_check = Command::new(binary_path())
        .arg("healthcheck")
        .env("HOST", "127.0.0.1")
        .env("PORT", dead_port.to_string())
        .status()
        .expect("run healthcheck against stopped server");
    assert!(
        !dead_check.success(),
        "healthcheck must fail without server"
    );

    let port = free_local_port();
    let mut child = spawn_server(port);
    wait_until_healthy(port, &mut child);
    let live_check = Command::new(binary_path())
        .arg("healthcheck")
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .status()
        .expect("run healthcheck against live server");
    assert!(
        live_check.success(),
        "healthcheck must pass against live server"
    );
    send_signal(&child, "-TERM");
    assert!(wait_for_exit(&mut child, Duration::from_secs(5)).success());
}

#[test]
fn healthcheck_resolves_localhost_before_fallback() {
    let port = free_local_port();
    let mut child = spawn_server_with_env(port, &[("HOST", "localhost")], Stdio::null());
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = child.try_wait().expect("poll healthcheck server") {
            panic!("server bound to localhost exited before healthy: {status}");
        }
        let check = Command::new(binary_path())
            .arg("healthcheck")
            .env_clear()
            .env("HOST", "localhost")
            .env("PORT", port.to_string())
            .status()
            .expect("run healthcheck against localhost");
        if check.success() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("binary healthcheck did not succeed for HOST=localhost on port {port}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    send_signal(&child, "-TERM");
    assert!(wait_for_exit(&mut child, Duration::from_secs(5)).success());
}

#[test]
fn sigterm_drains_active_slow_request_rejects_new_connections_and_exits_zero() {
    let port = free_local_port();
    let mut child = spawn_server(port);
    wait_until_healthy(port, &mut child);

    // 保持一个未完成的 POST 请求体：处理管线已读取头部并持有并发许可，正在等待剩余 body。
    let mut active = connect(port).expect("connect active request");
    active
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    write!(
        active,
        "POST /93.184.216.34/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc"
    )
    .expect("write partial request");
    std::thread::sleep(Duration::from_millis(120));

    let stats = http_get(port, "/_api/stats").expect("stats while request active");
    assert!(stats.starts_with("HTTP/1.1 200"));
    let stats_body = stats
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("stats body");
    let stats_json: serde_json::Value = serde_json::from_str(stats_body).expect("stats JSON");
    assert_eq!(
        stats_json["concurrency"]["totalCount"], 1,
        "active request should hold exactly one concurrency permit: {stats}"
    );

    send_signal(&child, "-TERM");
    assert!(
        wait_until_connection_refused(port),
        "SIGTERM must stop accepting new connections while draining"
    );
    assert!(
        child.try_wait().expect("poll child").is_none(),
        "process must wait for the active request to drain"
    );

    // 半关闭写端使未完成的 body 读取以错误结束；处理器释放许可并返回 500，随后优雅退出。
    active
        .shutdown(Shutdown::Write)
        .expect("shutdown write side");
    let mut response = String::new();
    active
        .read_to_string(&mut response)
        .expect("read drained response");
    assert!(
        response.starts_with("HTTP/1.1 500"),
        "incomplete body should finish with a clean 500 response: {response}"
    );
    drop(active);
    let status = wait_for_exit(&mut child, Duration::from_secs(5));
    assert!(
        status.success(),
        "graceful drain should exit 0 after active request completes: {status}"
    );
}

#[test]
fn second_sigterm_forces_shutdown_and_releases_listener_resources() {
    let port = free_local_port();
    let mut child = spawn_server_with_env(port, &[], Stdio::piped());
    wait_until_healthy(port, &mut child);

    // 保持一个持有并发许可的未完成 POST 请求体，确保强制停机覆盖真实在途 handler。
    let mut active = connect(port).expect("connect active request");
    active
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    write!(
        active,
        "POST /93.184.216.34/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc"
    )
    .expect("write partial request");
    std::thread::sleep(Duration::from_millis(120));
    let stats = http_get(port, "/_api/stats").expect("stats while request active");
    let stats_body = stats
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("stats body");
    let stats_json: serde_json::Value = serde_json::from_str(stats_body).expect("stats JSON");
    assert_eq!(stats_json["concurrency"]["totalCount"], 1);

    send_signal(&child, "-TERM");
    std::thread::sleep(Duration::from_millis(120));
    assert!(
        child.try_wait().expect("poll before force").is_none(),
        "first SIGTERM should drain, not exit immediately"
    );
    send_signal(&child, "-TERM");

    let status = wait_for_exit(&mut child, Duration::from_secs(3));
    assert_eq!(
        status.code(),
        Some(1),
        "second signal must force a non-zero shutdown: {status}"
    );
    let mut stderr_output = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut stderr_output);
    }
    assert!(
        stderr_output.contains("Forced shutdown")
            && stderr_output.contains("received second shutdown signal"),
        "forced shutdown reason must be explicit on stderr: {stderr_output}"
    );
    // 在途请求收到强制停机响应（或连接直接关闭），随后连接关闭且监听端口可立即重新绑定。
    active
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");
    let mut tail = Vec::new();
    let mut buffer = [0u8; 256];
    loop {
        match active.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => tail.extend_from_slice(&buffer[..count]),
        }
    }
    let tail_text = String::from_utf8_lossy(&tail);
    assert!(
        tail.is_empty() || tail_text.contains("503") || tail_text.contains("shutting down"),
        "unexpected forced shutdown response bytes: {tail_text}"
    );
    drop(active);
    let rebound = TcpListener::bind(("127.0.0.1", port)).expect("listener port must be released");
    drop(rebound);
}

#[test]
fn startup_port_conflict_exits_one_with_clear_error() {
    let held = TcpListener::bind("127.0.0.1:0").expect("hold conflicting port");
    let port = held.local_addr().expect("held local address").port();
    let output = Command::new(binary_path())
        .env_clear()
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("ENABLE_LOGGING", "false")
        .output()
        .expect("run binary against occupied port");
    assert_eq!(
        output.status.code(),
        Some(1),
        "port conflict must exit 1: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Failed to start server"),
        "startup error should be explicit: {stderr}"
    );
    assert!(
        stderr.contains(&format!("Port {port} is already in use.")),
        "startup error should identify the occupied port: {stderr}"
    );
    drop(held);
}

#[test]
fn invalid_startup_configuration_exits_nonzero_with_clear_error() {
    let port = free_local_port();
    let output = Command::new(binary_path())
        .env_clear()
        .env("HOST", "127.0.0.1")
        .env("PORT", port.to_string())
        .env("ALLOWED_DOMAINS", ".,...")
        .output()
        .expect("run binary with invalid config");
    assert_eq!(
        output.status.code(),
        Some(1),
        "invalid startup config must exit 1: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Failed to load configuration"),
        "startup error should be explicit: {stderr}"
    );
    assert!(
        stderr.contains("ALLOWED_DOMAINS contains no valid domain entries"),
        "startup error should identify the invalid setting: {stderr}"
    );
}
