//! Pure-Rust NotifyHub client for `quantvibe-trade-gateway` supporting gRPC-Web Protobuf
//! (`/notifyhub.v1.NotifyHubService/SendNotification`, default) and JSON REST (`/v1/notifications`)
//! with canonical `sha256=` HMAC-SHA256 signing, HTTPS SSRF validation, no redirects, and
//! zero-secret logging.

use chrono::Utc;
use gateway_core::{redact_secrets, validate_alert_destination_url, ExecutionEnvironment, SecretString, TradeAlert, TradeAlertKind};
use hmac::{Hmac, Mac};
use prost::Message;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

type HmacSha256 = Hmac<Sha256>;

pub const SEND_NOTIFICATION_RPC_PATH: &str = "/notifyhub.v1.NotifyHubService/SendNotification";
pub const JSON_NOTIFICATIONS_PATH: &str = "/v1/notifications";

#[derive(Clone, PartialEq, Message)]
struct ChannelTargetProto {
    #[prost(string, tag = "1")]
    channel: String,
    #[prost(string, tag = "2")]
    credential_id: String,
    #[prost(string, tag = "3")]
    credential_name: String,
    #[prost(string, tag = "4")]
    target: String,
    #[prost(string, tag = "5")]
    overrides_json: String,
}

#[derive(Clone, PartialEq, Message)]
struct SendNotificationRequestProto {
    #[prost(string, tag = "1")]
    tenant_id: String,
    #[prost(string, tag = "2")]
    user_id: String,
    #[prost(string, tag = "3")]
    idempotency_key: String,
    #[prost(string, tag = "4")]
    dedup_key: String,
    #[prost(uint32, tag = "5")]
    dedup_window_seconds: u32,
    #[prost(string, tag = "6")]
    event_type: String,
    #[prost(string, tag = "7")]
    category: String,
    #[prost(string, tag = "8")]
    severity: String,
    #[prost(string, tag = "9")]
    title: String,
    #[prost(string, tag = "10")]
    body: String,
    #[prost(string, tag = "11")]
    payload_json: String,
    #[prost(btree_map = "string, string", tag = "12")]
    tags: BTreeMap<String, String>,
    #[prost(string, tag = "13")]
    deep_link: String,
    #[prost(message, repeated, tag = "14")]
    channels: Vec<ChannelTargetProto>,
    #[prost(bool, tag = "15")]
    bypass_preferences: bool,
    #[prost(bool, tag = "16")]
    bypass_quiet_hours: bool,
    #[prost(bool, tag = "17")]
    sync: bool,
    #[prost(string, tag = "18")]
    route_name: String,
}

#[derive(Clone, PartialEq, Message)]
struct SendNotificationResponseProto {
    #[prost(string, tag = "1")]
    notification_id: String,
    #[prost(string, tag = "2")]
    status: String,
    #[prost(bool, tag = "3")]
    idempotent_replay: bool,
    #[prost(bool, tag = "4")]
    deduplicated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyHubTransport {
    GrpcWeb,
    Json,
}

impl NotifyHubTransport {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" | "rest" | "http" => Self::Json,
            _ => Self::GrpcWeb,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GrpcWeb => "grpc-web",
            Self::Json => "json",
        }
    }
}

#[derive(Clone)]
pub struct NotifyHubConfig {
    pub base_url: String,
    pub api_key: SecretString,
    pub hmac_secret: Option<SecretString>,
    pub tenant_id: String,
    pub route_name: String,
    pub deep_link: String,
    pub transport: NotifyHubTransport,
    pub allow_loopback: bool,
}

impl fmt::Debug for NotifyHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyHubConfig")
            .field("base_url", &self.base_url)
            .field("has_api_key", &!self.api_key.expose_secret().trim().is_empty())
            .field("has_hmac_secret", &self.hmac_secret.is_some())
            .field("tenant_id", &self.tenant_id)
            .field("route_name", &self.route_name)
            .field("transport", &self.transport.as_str())
            .finish()
    }
}

impl NotifyHubConfig {
    /// Load opt-in NotifyHub configuration from environment variables.
    /// Returns `None` unless BOTH `QUANT_NOTIFY_HUB_API_KEY` (or `NOTIFY_HUB_API_KEY`) AND an
    /// explicit `QUANT_NOTIFY_HUB_BASE_URL` (or `NOTIFY_HUB_BASE_URL`) are configured.
    pub fn from_env() -> Option<Self> {
        let non_empty = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let api_key = non_empty("QUANT_NOTIFY_HUB_API_KEY")
            .or_else(|| non_empty("NOTIFY_HUB_API_KEY"))?;
        let Some(raw_base_url) = non_empty("QUANT_NOTIFY_HUB_BASE_URL")
            .or_else(|| non_empty("NOTIFY_HUB_BASE_URL"))
        else {
            tracing::warn!(
                "ignoring NotifyHub configuration: QUANT_NOTIFY_HUB_BASE_URL (or NOTIFY_HUB_BASE_URL) must be set explicitly"
            );
            return None;
        };
        let base_url = raw_base_url.trim_end_matches('/').to_string();
        if validate_alert_destination_url(&base_url, false).is_err() {
            tracing::warn!(
                base_url = %base_url,
                "ignoring NotifyHub configuration: base URL failed HTTPS SSRF validation"
            );
            return None;
        }
        let hmac_secret = non_empty("QUANT_NOTIFY_HUB_HMAC_SECRET")
            .or_else(|| non_empty("NOTIFY_HUB_HMAC_SECRET"))
            .map(SecretString::new);
        let tenant_id = non_empty("QUANT_NOTIFY_HUB_TENANT_ID")
            .or_else(|| non_empty("NOTIFY_HUB_TENANT_ID"))
            .unwrap_or_else(|| "default".to_string());
        let route_name = non_empty("QUANT_NOTIFY_HUB_ROUTE_NAME").unwrap_or_default();
        let deep_link = non_empty("QUANT_NOTIFY_HUB_DEEP_LINK")
            .or_else(|| non_empty("QUANT_LIVE_CONTROL_UI_URL"))
            .unwrap_or_default();
        let transport = non_empty("QUANT_NOTIFY_HUB_TRANSPORT")
            .or_else(|| non_empty("NOTIFY_HUB_TRANSPORT"))
            .map(|v| NotifyHubTransport::parse(&v))
            .unwrap_or(NotifyHubTransport::GrpcWeb);

        Some(Self {
            base_url,
            api_key: SecretString::new(api_key),
            hmac_secret,
            tenant_id,
            route_name,
            deep_link,
            transport,
            allow_loopback: false,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NotifyHubDeliveryReceipt {
    pub ok: bool,
    pub transport: String,
    pub status_code: Option<u16>,
    pub detail: String,
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sign_hmac_canonical(secret: &str, ts: i64, method: &str, path: &str, body_part: &str) -> String {
    let canonical = format!("{ts}.{}.{path}.{body_part}", method.to_ascii_uppercase());
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(canonical.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0x00);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_grpc_web_response(bytes: &[u8]) -> (Option<Vec<u8>>, Option<i32>, Option<String>) {
    let mut pos = 0usize;
    let mut payload: Option<Vec<u8>> = None;
    let mut grpc_status: Option<i32> = None;
    let mut grpc_message: Option<String> = None;
    while pos + 5 <= bytes.len() {
        let flag = bytes[pos];
        let len = u32::from_be_bytes([
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
        ]) as usize;
        pos += 5;
        if pos + len > bytes.len() {
            break;
        }
        let frame = &bytes[pos..pos + len];
        pos += len;
        if flag == 0x00 {
            payload = Some(frame.to_vec());
        } else if (flag & 0x80) != 0 {
            let text = String::from_utf8_lossy(frame);
            for line in text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if kl == "grpc-status" {
                        grpc_status = val.parse::<i32>().ok();
                    } else if kl == "grpc-message" {
                        grpc_message = Some(val.to_string());
                    }
                }
            }
        }
    }
    (payload, grpc_status, grpc_message)
}

fn alert_severity(kind: TradeAlertKind) -> &'static str {
    match kind {
        TradeAlertKind::KillSwitchTripped
        | TradeAlertKind::DailyLossLimitHit
        | TradeAlertKind::BrokerUnavailable => "critical",
        TradeAlertKind::OrderFilled
        | TradeAlertKind::OrderSubmitted
        | TradeAlertKind::OrderPendingApproval
        | TradeAlertKind::OrderRejectedByPolicy => "high",
    }
}

fn alert_sub_event(alert: &TradeAlert) -> String {
    if alert.alert_id.starts_with("alt-test-") {
        "trade_gateway.test".to_string()
    } else {
        format!("trade_gateway.{}", alert.kind.as_str())
    }
}

fn alert_title(alert: &TradeAlert) -> String {
    let env_tag = match alert.environment {
        ExecutionEnvironment::Live => "LIVE",
        ExecutionEnvironment::Paper => "PAPER",
    };
    let sym = alert.symbol.as_deref().unwrap_or("ACCOUNT");
    let label = match alert.kind {
        TradeAlertKind::OrderSubmitted => "Order Submitted",
        TradeAlertKind::OrderFilled => "Order Filled",
        TradeAlertKind::OrderRejectedByPolicy => "Order Rejected (Policy)",
        TradeAlertKind::OrderPendingApproval => "Approval Required",
        TradeAlertKind::KillSwitchTripped => "Kill Switch Tripped",
        TradeAlertKind::DailyLossLimitHit => "Daily Loss Limit Hit",
        TradeAlertKind::BrokerUnavailable => "Broker Unavailable",
    };
    format!("[{env_tag}] {label}: {sym}")
}

fn alert_body(alert: &TradeAlert) -> String {
    let mut parts = vec![alert.detail.clone()];
    if let Some(notional) = alert.notional {
        parts.push(format!("Notional: ${notional}"));
    }
    if let Some(ref oid) = alert.broker_order_id {
        if !oid.trim().is_empty() {
            parts.push(format!("Broker Order: {oid}"));
        }
    }
    parts.push(format!(
        "Plugin: {} ({}) · {}",
        alert.plugin_id,
        alert.environment.as_str(),
        alert.occurred_at_utc
    ));
    parts.join("\n")
}

/// Dispatch a redacted [`TradeAlert`] to NotifyHub (`grpc-web` or `json`) with HMAC signing.
pub async fn dispatch_trade_alert(
    http: &reqwest::Client,
    cfg: &NotifyHubConfig,
    alert: &TradeAlert,
) -> NotifyHubDeliveryReceipt {
    if let Err(e) = validate_alert_destination_url(&cfg.base_url, cfg.allow_loopback) {
        return NotifyHubDeliveryReceipt {
            ok: false,
            transport: cfg.transport.as_str().to_string(),
            status_code: None,
            detail: format!("SSRF blocked: {e}"),
        };
    }

    let mut extra_secrets: Vec<&str> = vec![cfg.api_key.expose_secret()];
    if let Some(ref h) = cfg.hmac_secret {
        extra_secrets.push(h.expose_secret());
    }

    let severity = alert_severity(alert.kind).to_string();
    let title = alert_title(alert);
    let body = alert_body(alert);
    let category = "auto_trade".to_string();
    let event_type = "quant.auto_trade".to_string();
    let sub_event = alert_sub_event(alert);
    let idempotency_key = format!("qv-gw:{}:{}", alert.environment.as_str(), alert.alert_id);

    let mut tags = BTreeMap::new();
    tags.insert("source".to_string(), "quantvibe-trade-gateway".to_string());
    tags.insert("sub_event".to_string(), sub_event.clone());
    tags.insert("env".to_string(), alert.environment.as_str().to_string());
    tags.insert("plugin".to_string(), alert.plugin_id.clone());
    tags.insert("kind".to_string(), alert.kind.as_str().to_string());
    if let Some(ref sym) = alert.symbol {
        tags.insert("symbols".to_string(), sym.clone());
    }
    if !cfg.route_name.is_empty() {
        tags.insert("route".to_string(), cfg.route_name.clone());
    }

    let payload_val = json!({
        "source": "quantvibe-trade-gateway",
        "sub_event": sub_event,
        "alert_id": alert.alert_id,
        "kind": alert.kind.as_str(),
        "environment": alert.environment.as_str(),
        "plugin_id": alert.plugin_id,
        "symbol": alert.symbol,
        "notional": alert.notional.map(|d| d.to_string()),
        "broker_order_id": alert.broker_order_id,
        "occurred_at_utc": alert.occurred_at_utc,
    });
    let payload_json = payload_val.to_string();

    let bypass_quiet = alert.environment.is_live();
    let ts = Utc::now().timestamp();
    let base = cfg.base_url.trim_end_matches('/');

    let mut headers = HeaderMap::new();
    if let Ok(mut auth_val) =
        HeaderValue::from_str(&format!("Bearer {}", cfg.api_key.expose_secret().trim()))
    {
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
    }
    if let Ok(v) = HeaderValue::from_str(&idempotency_key) {
        headers.insert("Idempotency-Key", v);
    }

    let (url, wire_body) = match cfg.transport {
        NotifyHubTransport::GrpcWeb => {
            let proto = SendNotificationRequestProto {
                tenant_id: cfg.tenant_id.clone(),
                user_id: String::new(),
                idempotency_key: idempotency_key.clone(),
                dedup_key: String::new(),
                dedup_window_seconds: 0,
                event_type,
                category,
                severity,
                title,
                body,
                payload_json,
                tags,
                deep_link: cfg.deep_link.clone(),
                channels: Vec::new(),
                bypass_preferences: false,
                bypass_quiet_hours: bypass_quiet,
                sync: false,
                route_name: cfg.route_name.clone(),
            };
            let framed = encode_grpc_frame(&proto.encode_to_vec());
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/grpc-web+proto"),
            );
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("application/grpc-web+proto"),
            );
            headers.insert("X-Grpc-Web", HeaderValue::from_static("1"));
            if let Some(ref hmac_sec) = cfg.hmac_secret {
                let body_hash = sha256_hex(&framed);
                let sig = sign_hmac_canonical(
                    hmac_sec.expose_secret().trim(),
                    ts,
                    "POST",
                    SEND_NOTIFICATION_RPC_PATH,
                    &format!("sha256:{body_hash}"),
                );
                if let Ok(v) = HeaderValue::from_str(&ts.to_string()) {
                    headers.insert("X-Notify-Timestamp", v);
                }
                if let Ok(v) = HeaderValue::from_str(&sig) {
                    headers.insert("X-Notify-Signature", v);
                }
                if let Ok(v) = HeaderValue::from_str(&body_hash) {
                    headers.insert("X-Notify-Body-Sha256", v);
                }
            }
            (format!("{base}{SEND_NOTIFICATION_RPC_PATH}"), framed)
        }
        NotifyHubTransport::Json => {
            let raw_json = json!({
                "tenantId": cfg.tenant_id,
                "idempotencyKey": idempotency_key,
                "eventType": event_type,
                "category": category,
                "severity": severity,
                "title": title,
                "body": body,
                "payload": payload_val,
                "deepLink": cfg.deep_link,
                "tags": tags,
                "bypassQuietHours": bypass_quiet,
            })
            .to_string();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            if let Some(ref hmac_sec) = cfg.hmac_secret {
                let sig = sign_hmac_canonical(
                    hmac_sec.expose_secret().trim(),
                    ts,
                    "POST",
                    JSON_NOTIFICATIONS_PATH,
                    &raw_json,
                );
                if let Ok(v) = HeaderValue::from_str(&ts.to_string()) {
                    headers.insert("X-Notify-Timestamp", v);
                }
                if let Ok(v) = HeaderValue::from_str(&sig) {
                    headers.insert("X-Notify-Signature", v);
                }
            }
            (format!("{base}{JSON_NOTIFICATIONS_PATH}"), raw_json.into_bytes())
        }
    };

    match http.post(&url).headers(headers).body(wire_body).send().await {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let hdr_grpc_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<i32>().ok());
            let hdr_grpc_msg = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let bytes = resp.bytes().await.unwrap_or_default();
            if !(200..300).contains(&status_code) {
                let snippet = String::from_utf8_lossy(&bytes);
                let safe = redact_secrets(&format!("HTTP {status_code}: {snippet}"), &extra_secrets);
                return NotifyHubDeliveryReceipt {
                    ok: false,
                    transport: cfg.transport.as_str().to_string(),
                    status_code: Some(status_code),
                    detail: safe.chars().take(240).collect(),
                };
            }
            match cfg.transport {
                NotifyHubTransport::GrpcWeb => {
                    let (payload, trailer_status, trailer_msg) = decode_grpc_web_response(&bytes);
                    let code = trailer_status.or(hdr_grpc_status).unwrap_or(0);
                    if code != 0 {
                        let msg = trailer_msg
                            .or(hdr_grpc_msg)
                            .unwrap_or_else(|| format!("gRPC error {code}"));
                        return NotifyHubDeliveryReceipt {
                            ok: false,
                            transport: "grpc-web".to_string(),
                            status_code: Some(status_code),
                            detail: redact_secrets(&format!("grpc-status={code}: {msg}"), &extra_secrets),
                        };
                    }
                    let detail = payload
                        .as_deref()
                        .and_then(|p| SendNotificationResponseProto::decode(p).ok())
                        .map(|r| format!("grpc-status=0 id={} status={}", r.notification_id, r.status))
                        .unwrap_or_else(|| "grpc-status=0".to_string());
                    NotifyHubDeliveryReceipt {
                        ok: true,
                        transport: "grpc-web".to_string(),
                        status_code: Some(status_code),
                        detail,
                    }
                }
                NotifyHubTransport::Json => NotifyHubDeliveryReceipt {
                    ok: true,
                    transport: "json".to_string(),
                    status_code: Some(status_code),
                    detail: format!("HTTP {status_code}"),
                },
            }
        }
        Err(e) => NotifyHubDeliveryReceipt {
            ok: false,
            transport: cfg.transport.as_str().to_string(),
            status_code: None,
            detail: redact_secrets(&format!("request failed: {e}"), &extra_secrets),
        },
    }
}

/// Parse comma-separated internal cluster hostnames allowed for plaintext `http://` Bark URLs
/// from `QUANT_BARK_ALLOWED_INTERNAL_HOSTS` (empty by default).
pub fn parse_bark_allowed_internal_hosts(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && !s.contains('*')
                && !s.contains('/')
                && !s.contains(':')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        })
        .collect()
}

/// Opt-in Bark push notification configuration loaded strictly from `QUANT_BARK_URL`.
#[derive(Clone)]
pub struct BarkConfig {
    pub push_url: SecretString,
    pub preview: String,
    pub deep_link: String,
    pub allow_loopback: bool,
    pub allowed_internal_hosts: Vec<String>,
}

impl std::fmt::Debug for BarkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BarkConfig")
            .field("preview", &self.preview)
            .field("deep_link", &self.deep_link)
            .field("allowed_internal_hosts", &self.allowed_internal_hosts)
            .finish()
    }
}

impl BarkConfig {
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var("QUANT_BARK_URL").ok()?;
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return None;
        }
        let allowed_internal_hosts = parse_bark_allowed_internal_hosts(
            std::env::var("QUANT_BARK_ALLOWED_INTERNAL_HOSTS")
                .ok()
                .as_deref(),
        );
        let preview =
            validate_and_mask_bark_url(&trimmed, false, &allowed_internal_hosts).ok()?;
        let deep_link = std::env::var("QUANT_LIVE_CONTROL_UI_URL")
            .or_else(|_| std::env::var("QUANT_PUBLIC_BASE_URL"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .unwrap_or_default();
        Some(Self {
            push_url: SecretString::new(trimmed),
            preview,
            deep_link,
            allow_loopback: false,
            allowed_internal_hosts,
        })
    }
}

fn validate_and_mask_bark_url(
    raw: &str,
    allow_loopback: bool,
    allowed_internal_hosts: &[String],
) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid Bark URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Bark URL must not contain userinfo credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Bark URL missing host".to_string())?
        .to_ascii_lowercase();
    let segs: Vec<&str> = parsed
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return Err("Bark URL must include a device key path segment".to_string());
    }
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
    let is_internal_bark = allowed_internal_hosts.iter().any(|h| h == &host);
    match parsed.scheme() {
        "https" => {
            if is_loopback && !allow_loopback {
                return Err("loopback Bark URL is forbidden in production".to_string());
            }
        }
        "http" => {
            if is_loopback {
                if !allow_loopback {
                    return Err("loopback Bark URL is forbidden in production".to_string());
                }
            } else if !is_internal_bark {
                return Err(format!(
                    "plaintext http:// Bark host `{host}` is not listed in QUANT_BARK_ALLOWED_INTERNAL_HOSTS"
                ));
            }
        }
        other => return Err(format!("unsupported Bark URL scheme `{other}`")),
    }
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{}{}/•••", parsed.scheme(), host, port_part))
}

/// Dispatch a [`TradeAlert`] to Bark (JSON POST to `<bark_server>/<device_key>`).
pub async fn dispatch_bark_alert(
    http: &reqwest::Client,
    cfg: &BarkConfig,
    alert: &TradeAlert,
) -> NotifyHubDeliveryReceipt {
    let raw_url = cfg.push_url.expose_secret();
    if let Err(e) =
        validate_and_mask_bark_url(raw_url, cfg.allow_loopback, &cfg.allowed_internal_hosts)
    {
        return NotifyHubDeliveryReceipt {
            ok: false,
            transport: "bark".to_string(),
            status_code: None,
            detail: e,
        };
    }
    let title = alert_title(alert);
    let body = alert_body(alert);
    let level = match alert_severity(alert.kind) {
        "critical" | "high" => "timeSensitive",
        _ => "active",
    };
    let mut payload = serde_json::json!({
        "title": title,
        "body": body,
        "group": if alert.environment.is_live() { "QuantVibe Live" } else { "QuantVibe Paper" },
        "level": level,
    });
    if !cfg.deep_link.is_empty() {
        payload["url"] = serde_json::Value::String(cfg.deep_link.clone());
    }
    let secrets: Vec<&str> = vec![raw_url];
    match http
        .post(raw_url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .json(&payload)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            let bytes = resp.bytes().await.unwrap_or_default();
            if (200..300).contains(&status_code) {
                NotifyHubDeliveryReceipt {
                    ok: true,
                    transport: "bark".to_string(),
                    status_code: Some(status_code),
                    detail: format!("HTTP {status_code} ({})", cfg.preview),
                }
            } else {
                let snippet = String::from_utf8_lossy(&bytes);
                let safe = redact_secrets(&format!("HTTP {status_code}: {snippet}"), &secrets);
                NotifyHubDeliveryReceipt {
                    ok: false,
                    transport: "bark".to_string(),
                    status_code: Some(status_code),
                    detail: safe.chars().take(240).collect(),
                }
            }
        }
        Err(e) => NotifyHubDeliveryReceipt {
            ok: false,
            transport: "bark".to_string(),
            status_code: None,
            detail: redact_secrets(&format!("bark request failed: {e}"), &secrets),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Router};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn notify_hub_grpc_web_signs_and_delivers_alert() {
        let captured_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_body: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let ch = captured_headers.clone();
        let cb = captured_body.clone();

        let app = Router::new().route(
            SEND_NOTIFICATION_RPC_PATH,
            post(move |headers: HeaderMap, body: bytes::Bytes| {
                let ch = ch.clone();
                let cb = cb.clone();
                async move {
                    let mut h = ch.lock().unwrap();
                    for (k, v) in headers.iter() {
                        h.push((
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        ));
                    }
                    *cb.lock().unwrap() = body.to_vec();
                    let resp = SendNotificationResponseProto {
                        notification_id: "ntf_test_123".to_string(),
                        status: "processing".to_string(),
                        idempotent_replay: false,
                        deduplicated: false,
                    };
                    let mut out = encode_grpc_frame(&resp.encode_to_vec());
                    let trailers = b"grpc-status: 0\r\n";
                    out.push(0x80);
                    out.extend_from_slice(&(trailers.len() as u32).to_be_bytes());
                    out.extend_from_slice(trailers);
                    (
                        axum::http::StatusCode::OK,
                        [(CONTENT_TYPE, "application/grpc-web+proto")],
                        out,
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = NotifyHubConfig {
            base_url: format!("http://{addr}"),
            api_key: SecretString::new("nhk_test_canary_key_123456"),
            hmac_secret: Some(SecretString::new("hmac_test_secret_0123456789")),
            tenant_id: "default".to_string(),
            route_name: String::new(),
            deep_link: "https://trader.example.com".to_string(),
            transport: NotifyHubTransport::GrpcWeb,
            allow_loopback: true,
        };
        let alert = TradeAlert {
            alert_id: "alt-test-1".to_string(),
            kind: TradeAlertKind::OrderFilled,
            plugin_id: "alpaca".to_string(),
            environment: ExecutionEnvironment::Live,
            symbol: Some("MSFT".to_string()),
            client_order_id: Some("qv-live-1".to_string()),
            broker_order_id: Some("alp-ord-1".to_string()),
            notional: gateway_core::FixedDecimal::from_str_exact("446.50").ok(),
            detail: "Order filled on live Alpaca".to_string(),
            occurred_at_utc: "2026-12-07T16:00:00Z".to_string(),
        };
        let http = reqwest::Client::new();
        let receipt = dispatch_trade_alert(&http, &cfg, &alert).await;
        assert!(receipt.ok, "unexpected failure: {receipt:?}");
        assert!(receipt.detail.contains("ntf_test_123"));

        let hdrs = captured_headers.lock().unwrap();
        assert!(hdrs.iter().any(|(k, v)| k == "authorization" && v == "Bearer nhk_test_canary_key_123456"));
        assert!(hdrs.iter().any(|(k, v)| k == "x-grpc-web" && v == "1"));
        assert!(hdrs.iter().any(|(k, v)| k == "x-notify-signature" && v.starts_with("sha256=")));
        assert!(hdrs.iter().any(|(k, _)| k == "x-notify-body-sha256"));
        assert!(hdrs.iter().any(|(k, _)| k == "x-notify-timestamp"));

        let body = captured_body.lock().unwrap();
        assert!(body.len() > 5 && body[0] == 0x00);
        let decoded = SendNotificationRequestProto::decode(&body[5..]).unwrap();
        assert_eq!(decoded.tenant_id, "default");
        assert_eq!(decoded.event_type, "quant.auto_trade");
        assert_eq!(decoded.category, "auto_trade");
        assert_eq!(decoded.severity, "high");
        assert_eq!(decoded.dedup_key, "");
        assert_eq!(
            decoded.tags.get("sub_event").map(String::as_str),
            Some("trade_gateway.test")
        );
        let parsed_payload: serde_json::Value =
            serde_json::from_str(&decoded.payload_json).unwrap();
        assert_eq!(parsed_payload["sub_event"], "trade_gateway.test");
        assert_eq!(decoded.title, "[LIVE] Order Filled: MSFT");
        assert_eq!(decoded.deep_link, "https://trader.example.com");
        assert!(decoded.bypass_quiet_hours);

        let regular_alert = TradeAlert {
            alert_id: "alt-live-2".to_string(),
            ..alert
        };
        assert_eq!(alert_sub_event(&regular_alert), "trade_gateway.order_filled");
        assert_eq!(alert_severity(TradeAlertKind::OrderRejectedByPolicy), "high");
        assert_eq!(alert_severity(TradeAlertKind::BrokerUnavailable), "critical");
    }

    #[tokio::test]
    async fn bark_config_validates_masks_and_delivers_alert() {
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = captured.clone();
        let app = Router::new().route(
            "/secret_bark_device_key_987654",
            post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let cap_clone = cap_clone.clone();
                async move {
                    *cap_clone.lock().unwrap() = Some(v);
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({"code": 200, "message": "success"})),
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // By default (empty allowlist), plaintext http:// internal hosts are rejected fail-closed.
        assert!(validate_and_mask_bark_url("http://push.internal:8080/secret_key_abc", false, &[]).is_err());
        let allowed = parse_bark_allowed_internal_hosts(Some("push.internal, *.bad, push.svc.local"));
        assert_eq!(allowed, vec!["push.internal", "push.svc.local"]);
        let preview =
            validate_and_mask_bark_url("http://push.internal:8080/secret_key_abc", false, &allowed)
                .unwrap();
        assert_eq!(preview, "http://push.internal:8080/•••");
        assert!(!preview.contains("secret_key_abc"));
        assert!(validate_and_mask_bark_url("http://evil.example.com/key", false, &allowed).is_err());

        let url = format!("http://{addr}/secret_bark_device_key_987654");
        let cfg = BarkConfig {
            push_url: SecretString::new(&url),
            preview: validate_and_mask_bark_url(&url, true, &[]).unwrap(),
            deep_link: "https://trader.example.com".to_string(),
            allow_loopback: true,
            allowed_internal_hosts: Vec::new(),
        };
        let alert = TradeAlert {
            alert_id: "alt-bark-1".to_string(),
            kind: TradeAlertKind::OrderFilled,
            plugin_id: "alpaca".to_string(),
            environment: ExecutionEnvironment::Live,
            symbol: Some("V".to_string()),
            client_order_id: Some("qv-live-2".to_string()),
            broker_order_id: Some("alp-ord-2".to_string()),
            notional: gateway_core::FixedDecimal::from_str_exact("436.50").ok(),
            detail: "BUY 1.5 V @ $291.00".to_string(),
            occurred_at_utc: "2026-12-07T16:30:00Z".to_string(),
        };
        let http = reqwest::Client::new();
        let receipt = dispatch_bark_alert(&http, &cfg, &alert).await;
        assert!(receipt.ok, "bark delivery failed: {receipt:?}");
        assert!(!receipt.detail.contains("secret_bark_device_key_987654"));
        let sent = captured.lock().unwrap().clone().expect("bark payload received");
        assert_eq!(sent["title"], "[LIVE] Order Filled: V");
        assert_eq!(sent["group"], "QuantVibe Live");
        assert_eq!(sent["level"], "timeSensitive");
        assert_eq!(sent["url"], "https://trader.example.com");
    }
}
