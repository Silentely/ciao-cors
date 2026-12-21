//! CIAO-CORS — Rust 原生 CORS 代理服务库。
//!
//! 作者: Silentely
//! 项目: https://github.com/Silentely/ciao-cors

#![forbid(unsafe_code)]

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod api;
pub mod app;
pub mod cache;
pub mod config;
pub mod error;
pub mod limits;
pub mod observability;
pub mod proxy;
pub mod security;
pub mod server;
pub mod util;
