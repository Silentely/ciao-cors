//! CIAO-CORS — 原生二进制入口。
//!
//! 作者: Silentely
//! 项目: https://github.com/Silentely/ciao-cors

#![forbid(unsafe_code)]

use ciao_cors::app::AppState;
use ciao_cors::server::{ServerError, print_startup_banner, run};

#[tokio::main]
async fn main() {
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("--version" | "-V" | "version")
    ) {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        if ciao_cors::server::local_healthcheck() {
            return;
        }
        std::process::exit(1);
    }

    let (state, load) = match AppState::from_env() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("❌ {error}");
            std::process::exit(1);
        }
    };

    for warning in &load.warnings {
        eprintln!("{warning}");
    }

    let config = load.config.clone();
    print_startup_banner(&config);

    if config.enable_management_api && config.api_key.is_none() {
        eprintln!(
            "⚠️  Management API is enabled without API_KEY; /_api/* is publicly accessible. Set API_KEY or ENABLE_MANAGEMENT_API=false."
        );
    }

    println!(
        "🌐 Starting server on http://{}:{}...",
        config.host, config.port
    );

    if let Err(error) = run(state).await {
        match &error {
            ServerError::ForcedShutdown(reason) => {
                eprintln!("⚠️ Forced shutdown: {reason}");
            }
            _ => {
                eprintln!("Failed to start server: {error}");
                if let ServerError::Bind { port, source, .. } = &error
                    && source.kind() == std::io::ErrorKind::AddrInUse
                {
                    eprintln!("Port {port} is already in use.");
                }
            }
        }
        std::process::exit(1);
    }
}
