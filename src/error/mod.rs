//! 类型化错误体系。
//!
//! 与 TypeScript 版本保持等价的状态码、错误码、对外消息与可重试标记。

use thiserror::Error;

/// 代理链路中可映射为 HTTP 响应的错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProxyError {
    #[error("{message}")]
    PayloadTooLarge { message: String },

    #[error("{message}")]
    RedirectBlocked { message: String },

    #[error("{message}")]
    TooManyRedirects { message: String },

    #[error("{message}")]
    UpstreamTimeout { message: String },

    #[error("{message}")]
    UpstreamConnection {
        message: String,
        public_message: String,
    },

    /// 兼容旧版通用 `ProxyError` 构造能力。
    #[error("{message}")]
    Custom {
        status_code: u16,
        code: String,
        message: String,
        public_message: String,
        retryable: bool,
    },
}

impl ProxyError {
    pub fn payload_too_large() -> Self {
        Self::payload_too_large_with("Request body too large")
    }

    pub fn payload_too_large_with(message: impl Into<String>) -> Self {
        Self::PayloadTooLarge {
            message: message.into(),
        }
    }

    pub fn redirect_blocked(message: impl Into<String>) -> Self {
        Self::RedirectBlocked {
            message: message.into(),
        }
    }

    pub fn too_many_redirects() -> Self {
        Self::TooManyRedirects {
            message: "Too many redirects".to_string(),
        }
    }

    pub fn upstream_timeout() -> Self {
        Self::UpstreamTimeout {
            message: "Request timeout after retries".to_string(),
        }
    }

    pub fn upstream_connection() -> Self {
        Self::UpstreamConnection {
            message: "Upstream connection failed".to_string(),
            public_message: "Upstream connection failed".to_string(),
        }
    }

    pub fn upstream_connection_with(
        message: impl Into<String>,
        public_message: impl Into<String>,
    ) -> Self {
        Self::UpstreamConnection {
            message: message.into(),
            public_message: public_message.into(),
        }
    }

    pub fn custom(
        status_code: u16,
        code: impl Into<String>,
        message: impl Into<String>,
        public_message: Option<String>,
        retryable: bool,
    ) -> Self {
        let message = message.into();
        let public_message = public_message.unwrap_or_else(|| message.clone());
        Self::Custom {
            status_code,
            code: code.into(),
            message,
            public_message,
            retryable,
        }
    }

    pub fn status_code(&self) -> u16 {
        match self {
            Self::PayloadTooLarge { .. } => 413,
            Self::RedirectBlocked { .. } => 403,
            Self::TooManyRedirects { .. } => 502,
            Self::UpstreamTimeout { .. } => 504,
            Self::UpstreamConnection { .. } => 502,
            Self::Custom { status_code, .. } => *status_code,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::PayloadTooLarge { .. } => "PAYLOAD_TOO_LARGE",
            Self::RedirectBlocked { .. } => "REDIRECT_BLOCKED",
            Self::TooManyRedirects { .. } => "TOO_MANY_REDIRECTS",
            Self::UpstreamTimeout { .. } => "UPSTREAM_TIMEOUT",
            Self::UpstreamConnection { .. } => "UPSTREAM_CONNECTION_ERROR",
            Self::Custom { code, .. } => code,
        }
    }

    pub fn public_message(&self) -> &str {
        match self {
            Self::PayloadTooLarge { message }
            | Self::RedirectBlocked { message }
            | Self::TooManyRedirects { message } => message,
            Self::UpstreamTimeout { .. } => "Request timeout",
            Self::UpstreamConnection { public_message, .. } => public_message,
            Self::Custom { public_message, .. } => public_message,
        }
    }

    pub fn retryable(&self) -> bool {
        match self {
            Self::UpstreamTimeout { .. } | Self::UpstreamConnection { .. } => true,
            Self::Custom { retryable, .. } => *retryable,
            Self::PayloadTooLarge { .. }
            | Self::RedirectBlocked { .. }
            | Self::TooManyRedirects { .. } => false,
        }
    }
}

/// 环境变量配置错误；无效重载不得覆盖当前生效配置。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error("ALLOWED_DOMAINS contains no valid domain entries")]
    InvalidAllowedDomains,
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, ProxyError};

    #[test]
    fn typed_proxy_errors_map_to_contract_status_codes() {
        let cases = [
            (
                ProxyError::payload_too_large(),
                413,
                "PAYLOAD_TOO_LARGE",
                false,
            ),
            (
                ProxyError::redirect_blocked("Redirect blocked"),
                403,
                "REDIRECT_BLOCKED",
                false,
            ),
            (
                ProxyError::too_many_redirects(),
                502,
                "TOO_MANY_REDIRECTS",
                false,
            ),
            (
                ProxyError::upstream_timeout(),
                504,
                "UPSTREAM_TIMEOUT",
                true,
            ),
            (
                ProxyError::upstream_connection(),
                502,
                "UPSTREAM_CONNECTION_ERROR",
                true,
            ),
        ];

        for (error, status, code, retryable) in cases {
            assert_eq!(error.status_code(), status);
            assert_eq!(error.code(), code);
            assert_eq!(error.retryable(), retryable);
        }

        assert_eq!(
            ProxyError::upstream_timeout().public_message(),
            "Request timeout"
        );
        assert_eq!(
            ProxyError::upstream_connection().public_message(),
            "Upstream connection failed"
        );
    }

    #[test]
    fn custom_error_defaults_public_message_to_message() {
        let error = ProxyError::custom(418, "TEAPOT", "internal detail", None, false);
        assert_eq!(error.status_code(), 418);
        assert_eq!(error.code(), "TEAPOT");
        assert_eq!(error.public_message(), "internal detail");
        assert!(!error.retryable());
    }

    #[test]
    fn config_error_message_matches_existing_contract() {
        assert_eq!(
            ConfigError::InvalidAllowedDomains.to_string(),
            "ALLOWED_DOMAINS contains no valid domain entries"
        );
    }
}
