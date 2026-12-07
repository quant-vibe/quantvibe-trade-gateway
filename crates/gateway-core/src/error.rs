//! Typed gateway errors with strict HTTP status classification and secret-safe formatting.

use thiserror::Error;

/// Canonical error enum shared across `gateway-core`, `gateway-plugin-sdk`, plugins, and HTTP server.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GatewayError {
    /// Live real-money execution was requested without unlocking all safety gates.
    #[error("live execution locked: {0}")]
    LiveExecutionLocked(String),

    /// Missing/invalid credentials, paper/live mismatch, or broker HTTP 401/403.
    #[error("authentication error: {0}")]
    Auth(String),

    /// Broker or plugin endpoint failed SSRF host/scheme allowlist validation.
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),

    /// Pre-trade deterministic risk policy or kill switch rejected the order.
    #[error("policy rejected: {0}")]
    PolicyRejected(String),

    /// Client-side input validation failed.
    #[error("validation error: {0}")]
    Validation(String),

    /// Broker rejected the order submission, cancellation, or replacement.
    #[error("order rejected (HTTP {status}): {message}")]
    OrderRejected { status: u16, message: String },

    /// Requested resource (order, asset, plugin, credential profile) was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Idempotency or state conflict (HTTP 409).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Rate limit exceeded (HTTP 429).
    #[error("rate limited: {message}")]
    RateLimited {
        retry_after_secs: Option<u64>,
        message: String,
    },

    /// Transient broker/plugin outage (`408`/`429`/`5xx`/timeout) — safe to reconcile via `client_order_id`.
    #[error("upstream unavailable: {0}")]
    Unavailable(String),

    /// Out-of-process or HTTP plugin protocol error.
    #[error("plugin protocol error: {0}")]
    PluginProtocol(String),

    /// Write-only encrypted vault error.
    #[error("credential vault error: {0}")]
    Vault(String),

    /// Response or decimal parsing failure.
    #[error("parse error: {0}")]
    Parse(String),
}

impl GatewayError {
    /// Canonical HTTP status code mapping for the trade gateway REST API.
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::LiveExecutionLocked(_) => 403,
            Self::Auth(_) => 401,
            Self::InvalidEndpoint(_) | Self::Validation(_) => 400,
            Self::PolicyRejected(_) => 422,
            Self::OrderRejected { status, .. } => {
                if (400..600).contains(status) {
                    *status
                } else {
                    422
                }
            }
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::RateLimited { .. } => 429,
            Self::Unavailable(_) => 503,
            Self::PluginProtocol(_) | Self::Parse(_) => 502,
            Self::Vault(_) => 500,
        }
    }

    /// Stable machine-readable error code for JSON API clients.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::LiveExecutionLocked(_) => "live_execution_locked",
            Self::Auth(_) => "auth_error",
            Self::InvalidEndpoint(_) => "invalid_endpoint",
            Self::PolicyRejected(_) => "policy_rejected",
            Self::Validation(_) => "validation_error",
            Self::OrderRejected { .. } => "order_rejected",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::RateLimited { .. } => "rate_limited",
            Self::Unavailable(_) => "unavailable",
            Self::PluginProtocol(_) => "plugin_protocol_error",
            Self::Vault(_) => "vault_error",
            Self::Parse(_) => "parse_error",
        }
    }
}
