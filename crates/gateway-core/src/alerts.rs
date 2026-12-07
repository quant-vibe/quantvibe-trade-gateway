//! Structured, secret-redacted **Trade Alerts**, bounded local audit ledger, and write-only
//! HTTPS webhook / NotifyHub Protobuf destination validation.

use crate::decimal::FixedDecimal;
use crate::dlp::{redact_secrets, SecretString};
use crate::error::GatewayError;
use crate::types::ExecutionEnvironment;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use url::{Host, Url};

/// Canonical trade & guardrail alert event kinds emitted inside the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TradeAlertKind {
    OrderSubmitted,
    OrderFilled,
    OrderRejectedByPolicy,
    OrderPendingApproval,
    KillSwitchTripped,
    DailyLossLimitHit,
    BrokerUnavailable,
}

impl TradeAlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OrderSubmitted => "order_submitted",
            Self::OrderFilled => "order_filled",
            Self::OrderRejectedByPolicy => "order_rejected_by_policy",
            Self::OrderPendingApproval => "order_pending_approval",
            Self::KillSwitchTripped => "kill_switch_tripped",
            Self::DailyLossLimitHit => "daily_loss_limit_hit",
            Self::BrokerUnavailable => "broker_unavailable",
        }
    }
}

/// Secret-redacted trade/guardrail alert stored in the gateway audit log and dispatched to destinations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TradeAlert {
    pub alert_id: String,
    pub kind: TradeAlertKind,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notional: Option<FixedDecimal>,
    pub detail: String,
    pub occurred_at_utc: String,
}

/// Bounded in-memory trade alert audit ledger (newest first on query).
#[derive(Debug)]
pub struct TradeAlertLedger {
    max_entries: usize,
    entries: VecDeque<TradeAlert>,
}

impl Default for TradeAlertLedger {
    fn default() -> Self {
        Self::new(500)
    }
}

impl TradeAlertLedger {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, mut alert: TradeAlert, extra_secrets: &[&str]) -> TradeAlert {
        alert.detail = redact_secrets(&alert.detail, extra_secrets);
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(alert.clone());
        alert
    }

    pub fn list(&self, limit: usize) -> Vec<TradeAlert> {
        let cap = limit.clamp(1, self.max_entries);
        self.entries.iter().rev().take(cap).cloned().collect()
    }
}

/// Alert transport kind supported by the gateway dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertDestinationKind {
    WebhookJson,
    NotifyhubProtobuf,
}

/// Write-only request to register an alert destination (URL and optional bearer token are secrets!).
///
/// Intentionally does NOT implement [`Serialize`] so webhook secrets/tokens can never be echoed.
#[derive(Clone, Deserialize)]
pub struct SaveAlertDestinationRequest {
    pub destination_id: String,
    pub kind: AlertDestinationKind,
    pub endpoint_url: SecretString,
    #[serde(default)]
    pub bearer_token: Option<SecretString>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Allow `http://127.0.0.1` strictly for local NotifyHub / integration tests.
    #[serde(default)]
    pub allow_loopback_http: bool,
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for SaveAlertDestinationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveAlertDestinationRequest")
            .field("destination_id", &self.destination_id)
            .field("kind", &self.kind)
            .field("endpoint_url", &"[REDACTED]")
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Public metadata-only alert destination status (ZERO webhook URL path/token/secret bytes!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDestinationStatus {
    pub destination_id: String,
    pub kind: AlertDestinationKind,
    pub enabled: bool,
    pub configured: bool,
    pub write_only: bool,
    pub revealable: bool,
    pub updated_at_utc: String,
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(Host::Domain(d)) => {
            d.eq_ignore_ascii_case("localhost") || d.to_ascii_lowercase().ends_with(".localhost")
        }
        None => false,
    }
}

fn is_forbidden_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_this_network = octets[0] == 0; // 0.0.0.0/8
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19); // 198.18.0.0/15
    let is_doc = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
    ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
        || is_this_network
        || is_benchmark
        || is_doc
}

fn is_private_or_link_local_ip(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_forbidden_ipv4(ip),
        Some(Host::Ipv6(ip)) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                if is_forbidden_ipv4(v4) {
                    return true;
                }
            }
            ip.is_unspecified()
                || ip.is_multicast()
                || ((ip.segments()[0] & 0xfe00) == 0xfc00)
                || ((ip.segments()[0] & 0xffc0) == 0xfe80)
        }
        Some(Host::Domain(d)) => {
            let lower = d.to_ascii_lowercase();
            lower == "metadata"
                || lower == "metadata.internal"
                || lower.ends_with(".internal")
                || lower == "instance-data"
        }
        _ => false,
    }
}

/// Strictly validate an alert webhook / NotifyHub endpoint URL against SSRF.
///
/// - Rejects embedded userinfo (`user:pass@`), fragments, trailing dots, and private/metadata IPs
///   (`169.254.169.254`, `10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`, `100.64.0.0/10`,
///   IPv6 ULA/link-local, and IPv4-mapped IPv6 `::ffff:...`).
/// - Rejects loopback hosts (`127.0.0.0/8`, `::1`, `localhost`) over BOTH `http://` AND `https://`
///   unless `allow_loopback_http == true`.
/// - Requires `https://` for remote destinations; permits `http://` ONLY on strict loopback when
///   `allow_loopback_http == true`.
pub fn validate_alert_destination_url(
    raw_url: &str,
    allow_loopback_http: bool,
) -> Result<String, GatewayError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|_| {
        GatewayError::InvalidEndpoint("invalid alert destination URL format".to_string())
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "alert destination URL must not embed userinfo credentials".to_string(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "alert destination URL must not include a fragment".to_string(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        GatewayError::InvalidEndpoint("alert destination URL missing host".to_string())
    })?;
    if host.ends_with('.') {
        return Err(GatewayError::InvalidEndpoint(
            "alert destination host must not end with a trailing dot".to_string(),
        ));
    }
    if is_private_or_link_local_ip(&parsed) {
        return Err(GatewayError::InvalidEndpoint(
            "refusing private, metadata, or link-local alert destination host (SSRF protection)"
                .to_string(),
        ));
    }
    if is_loopback_host(&parsed) && !allow_loopback_http {
        return Err(GatewayError::InvalidEndpoint(
            "refusing loopback alert destination unless allow_loopback_http is enabled".to_string(),
        ));
    }
    match parsed.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" if allow_loopback_http && is_loopback_host(&parsed) => Ok(trimmed.to_string()),
        _ => Err(GatewayError::InvalidEndpoint(
            "alert destination must use https:// (or loopback http:// when explicitly enabled)"
                .to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_url_validator_blocks_ssrf_metadata_and_private_ips() {
        assert!(validate_alert_destination_url("https://hooks.example.com/notify/secret", false).is_ok());
        assert!(validate_alert_destination_url("http://169.254.169.254/latest/meta-data", true).is_err());
        assert!(validate_alert_destination_url("https://[::ffff:169.254.169.254]/latest/meta-data", false).is_err());
        assert!(validate_alert_destination_url("https://[::ffff:10.0.0.1]/hook", false).is_err());
        assert!(validate_alert_destination_url("https://100.64.0.1/hook", false).is_err());
        assert!(validate_alert_destination_url("https://127.0.0.1:8787/v1/kill-switch", false).is_err());
        assert!(validate_alert_destination_url("https://[::1]/hook", false).is_err());
        assert!(validate_alert_destination_url("https://localhost/hook", false).is_err());
        assert!(validate_alert_destination_url("https://10.0.0.5/webhook", false).is_err());
        assert!(validate_alert_destination_url("https://user:pass@hooks.example.com/a", false).is_err());
        assert!(validate_alert_destination_url("http://127.0.0.1:9999/alerts", false).is_err());
        assert!(validate_alert_destination_url("http://127.0.0.1:9999/alerts", true).is_ok());
    }
}
