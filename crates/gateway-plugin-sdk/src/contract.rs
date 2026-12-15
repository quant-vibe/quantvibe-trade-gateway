//! Versioned [`BrokerPlugin`] async trait with explicit broker customization hooks
//! (`format_symbol`, `validate_broker_order`, `customize_wire_order`) and `plugin.json` manifest schema.

use async_trait::async_trait;
use gateway_core::proto::{
    proto_execution_environment_to_domain, ProtoCredentialFieldSpec, ProtoExecutionEnvironment,
    ProtoPluginCapabilities, ProtoPluginMetadata, ProtoPluginTransport,
};
use gateway_core::vault::validate_profile_id;
use gateway_core::{
    canonicalize_symbol, Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter,
    GatewayError, HealthStatus, LiveQuote, MarketClock, Order, OrderFilter, OrderRequest,
    PluginCapabilities, Position, ReplaceOrderRequest, SecretString,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "native")]
use std::fs;
#[cfg(feature = "native")]
use std::path::Path;

/// Current broker plugin Protobuf protocol version.
pub const PLUGIN_PROTOCOL_VERSION: &str = "1.0";

/// How a broker plugin is hosted by the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginTransport {
    /// Compiled directly into the gateway binary (in-process Rust crate).
    Builtin,
    /// Out-of-process executable speaking length-delimited binary Protobuf over stdin/stdout.
    StdioProtobuf,
    /// External HTTP(S) plugin speaking `Content-Type: application/x-protobuf`.
    HttpProtobuf,
    /// Cloudflare Worker edge plugin speaking `Content-Type: application/x-protobuf` over HTTPS.
    CloudflareWorker,
}

impl From<PluginTransport> for ProtoPluginTransport {
    fn from(t: PluginTransport) -> Self {
        match t {
            PluginTransport::Builtin => Self::Builtin,
            PluginTransport::StdioProtobuf => Self::StdioProtobuf,
            PluginTransport::HttpProtobuf => Self::HttpProtobuf,
            PluginTransport::CloudflareWorker => Self::CloudflareWorker,
        }
    }
}

impl From<ProtoPluginTransport> for PluginTransport {
    fn from(t: ProtoPluginTransport) -> Self {
        match t {
            ProtoPluginTransport::StdioProtobuf => Self::StdioProtobuf,
            ProtoPluginTransport::HttpProtobuf => Self::HttpProtobuf,
            ProtoPluginTransport::CloudflareWorker => Self::CloudflareWorker,
            _ => Self::Builtin,
        }
    }
}

/// Non-secret schema describing a credential field expected by a broker plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialFieldSpec {
    pub name: String,
    pub label: String,
    pub required: bool,
    pub secret: bool,
    #[serde(default)]
    pub placeholder: String,
}

impl From<CredentialFieldSpec> for ProtoCredentialFieldSpec {
    fn from(c: CredentialFieldSpec) -> Self {
        Self {
            name: c.name,
            label: c.label,
            required: c.required,
            secret: c.secret,
            placeholder: c.placeholder,
        }
    }
}

impl From<ProtoCredentialFieldSpec> for CredentialFieldSpec {
    fn from(c: ProtoCredentialFieldSpec) -> Self {
        Self {
            name: c.name,
            label: c.label,
            required: c.required,
            secret: c.secret,
            placeholder: c.placeholder,
        }
    }
}

/// Public plugin descriptor returned by `GET /v1/plugins` and Protobuf `Metadata` RPC (zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub protocol_version: String,
    pub transport: PluginTransport,
    pub environment: ExecutionEnvironment,
    pub description: String,
    pub capabilities: PluginCapabilities,
    #[serde(default)]
    pub credential_fields: Vec<CredentialFieldSpec>,
}

impl From<PluginMetadata> for ProtoPluginMetadata {
    fn from(m: PluginMetadata) -> Self {
        Self {
            id: m.id,
            name: m.name,
            version: m.version,
            protocol_version: m.protocol_version,
            transport: ProtoPluginTransport::from(m.transport) as i32,
            environment: ProtoExecutionEnvironment::from(m.environment) as i32,
            description: m.description,
            capabilities: Some(ProtoPluginCapabilities::from(m.capabilities)),
            credential_fields: m.credential_fields.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ProtoPluginMetadata> for PluginMetadata {
    fn from(m: ProtoPluginMetadata) -> Self {
        let transport = ProtoPluginTransport::try_from(m.transport)
            .map(PluginTransport::from)
            .unwrap_or(PluginTransport::Builtin);
        Self {
            id: m.id,
            name: m.name,
            version: m.version,
            protocol_version: m.protocol_version,
            transport,
            environment: proto_execution_environment_to_domain(m.environment),
            description: m.description,
            capabilities: m.capabilities.map(Into::into).unwrap_or_default(),
            credential_fields: m.credential_fields.into_iter().map(Into::into).collect(),
        }
    }
}

/// Declarative `plugin.json` manifest allowing users to load external Protobuf plugins
/// (local stdio, HTTP sidecar, or Cloudflare Worker) without forking the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
    pub transport: PluginTransport,
    #[serde(default = "default_paper_env")]
    pub environment: ExecutionEnvironment,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub capabilities: PluginCapabilities,
    #[serde(default)]
    pub credential_fields: Vec<CredentialFieldSpec>,
    /// Executable command path for `stdio_protobuf` plugins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Optional command arguments for `stdio_protobuf` plugins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Endpoint URL for `http_protobuf` or `cloudflare_worker` plugins (`POST /rpc` `application/x-protobuf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// Optional timeout in milliseconds (defaults to 15000ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Allow `http://127.0.0.1` / `http://localhost` for local sidecar testing.
    #[serde(default)]
    pub allow_loopback_http: bool,
}

fn default_protocol_version() -> String {
    PLUGIN_PROTOCOL_VERSION.to_string()
}

fn default_paper_env() -> ExecutionEnvironment {
    ExecutionEnvironment::Paper
}

impl PluginManifest {
    #[cfg(feature = "native")]
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GatewayError> {
        let raw = fs::read_to_string(path.as_ref()).map_err(|e| {
            GatewayError::PluginProtocol(format!("failed reading plugin manifest: {e}"))
        })?;
        let manifest: Self = serde_json::from_str(&raw).map_err(|e| {
            GatewayError::PluginProtocol(format!("invalid plugin.json manifest: {e}"))
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), GatewayError> {
        validate_profile_id(&self.id)?;
        if self.name.trim().is_empty() {
            return Err(GatewayError::PluginProtocol(
                "plugin manifest `name` must not be empty".to_string(),
            ));
        }
        if self.protocol_version.trim() != PLUGIN_PROTOCOL_VERSION {
            return Err(GatewayError::PluginProtocol(format!(
                "unsupported plugin protocol_version {:?}; gateway expects {:?}",
                self.protocol_version, PLUGIN_PROTOCOL_VERSION
            )));
        }
        match self.transport {
            PluginTransport::Builtin => {}
            PluginTransport::StdioProtobuf => {
                if self
                    .command
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(GatewayError::PluginProtocol(
                        "stdio_protobuf plugin manifest requires non-empty `command`".to_string(),
                    ));
                }
            }
            PluginTransport::HttpProtobuf | PluginTransport::CloudflareWorker => {
                if self
                    .endpoint_url
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(GatewayError::PluginProtocol(
                        "http_protobuf / cloudflare_worker plugin manifest requires `endpoint_url`"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            protocol_version: self.protocol_version.clone(),
            transport: self.transport,
            environment: self.environment,
            description: self.description.clone(),
            capabilities: self.capabilities.clone(),
            credential_fields: self.credential_fields.clone(),
        }
    }
}

/// Core broker plugin contract with additive broker-layer validation & wire customization hooks.
#[async_trait]
pub trait BrokerPlugin: Send + Sync {
    /// Static metadata describing plugin identity, environment, and supported capabilities.
    fn metadata(&self) -> PluginMetadata;

    /// Broker-specific outbound symbol formatter (e.g. Alpaca/Robinhood convert `BRK-B` -> `BRK.B`).
    fn format_symbol(&self, symbol: &str, _asset_class: Option<&AssetClass>) -> String {
        canonicalize_symbol(symbol)
    }

    /// Additive broker-layer order validation running strictly AFTER common-layer policy enforcement.
    ///
    /// A plugin may ONLY tighten validation (reject unsupported order types, classes, TIFs, or
    /// broker-specific rules). It can NEVER relax common-layer caps.
    fn validate_broker_order(
        &self,
        request: &OrderRequest,
        _account: &Account,
        _asset: Option<&Asset>,
    ) -> Result<OrderRequest, GatewayError> {
        let caps = self.metadata().capabilities;
        if request.extended_hours && !caps.supports_extended_hours {
            return Err(GatewayError::Validation(format!(
                "broker plugin {:?} does not support extended-hours orders",
                self.metadata().id
            )));
        }
        if matches!(request.asset_class, Some(AssetClass::UsOption)) && !caps.supports_options {
            return Err(GatewayError::Validation(format!(
                "broker plugin {:?} does not support options orders",
                self.metadata().id
            )));
        }
        match request.order_class {
            gateway_core::OrderClass::Bracket if !caps.supports_bracket_orders => {
                return Err(GatewayError::Validation(format!(
                    "broker plugin {:?} does not support bracket orders",
                    self.metadata().id
                )));
            }
            gateway_core::OrderClass::Oco if !caps.supports_oco_orders => {
                return Err(GatewayError::Validation(format!(
                    "broker plugin {:?} does not support OCO orders",
                    self.metadata().id
                )));
            }
            _ => {}
        }
        Ok(request.clone())
    }

    /// Broker-specific wire customization hook executed AFTER common + broker validation.
    ///
    /// May normalize wire symbols (`format_symbol`) or attach broker-specific non-secret metadata,
    /// while the gateway's anti-weakening invariant strictly forbids mutating validated risk fields
    /// (canonical symbol, side, qty, notional, limit_price, stop_price, extended_hours, client_order_id).
    fn customize_wire_order(&self, validated: &OrderRequest) -> Result<OrderRequest, GatewayError> {
        let mut out = validated.clone();
        out.symbol = self.format_symbol(&validated.symbol, validated.asset_class.as_ref());
        Ok(out)
    }

    /// Check broker/plugin connectivity and account readiness.
    async fn health(&self) -> Result<HealthStatus, GatewayError>;

    /// Returns `true` when this plugin has an explicit test clock override injected (e.g. PaperSim).
    fn has_explicit_clock_override(&self) -> bool {
        false
    }

    /// Fetch the current US market clock snapshot (`23_5` deterministic default).
    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        #[cfg(feature = "native")]
        {
            Ok(gateway_core::current_us_market_clock(
                gateway_core::ScheduleMode::Mode23_5,
            ))
        }
        #[cfg(not(feature = "native"))]
        {
            Err(GatewayError::Unavailable(
                "system clock unavailable without native feature; override get_clock".to_string(),
            ))
        }
    }

    /// Fetch latest real-time broker quotes for the requested canonical symbols (`GET /v1/quotes/latest`).
    /// Defaults to empty so plugins without a market data feed degrade cleanly.
    async fn get_latest_quotes(&self, _symbols: &[String]) -> Result<Vec<LiveQuote>, GatewayError> {
        Ok(Vec::new())
    }

    /// Fetch canonical account balances, buying power, and trading status flags.
    async fn get_account(&self) -> Result<Account, GatewayError>;

    /// List open broker positions with canonical symbols (`BRK-B`) + wire symbols (`BRK.B`).
    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError>;

    /// List broker orders matching optional filter criteria.
    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError>;

    /// List recent execution fills matching optional filter criteria.
    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError>;

    /// Look up tradable asset metadata (normalizes `BRK-B` / `BRK.B` transparently).
    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError>;

    /// Submit a pre-validated order with an idempotent `client_order_id`.
    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError>;

    /// Cancel an open order by broker order ID.
    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError>;

    /// Replace/modify an open order by broker order ID.
    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError>;

    /// Look up an existing order by broker order ID (`GET /v1/orders/{id}`, `Ok(None)` if not found).
    /// Default implementation scans `list_orders(status="all", limit=500)` recursively across
    /// nested bracket/OCO/OTO `legs` so plugins without a dedicated single-order lookup endpoint
    /// stay compliant without returning `405`.
    async fn get_order(&self, order_id: &str) -> Result<Option<Order>, GatewayError> {
        let target = order_id.trim();
        if target.is_empty() {
            return Ok(None);
        }
        let orders = self
            .list_orders(&OrderFilter {
                status: Some("all".to_string()),
                limit: Some(500),
                symbols: Vec::new(),
            })
            .await?;
        Ok(find_order_recursive(&orders, target).cloned())
    }

    /// Look up an existing order by idempotent `client_order_id` (`Ok(None)` if not found).
    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError>;

    /// Optional real-time WebSocket stream specification for push fill updates
    /// (implemented by Alpaca; other plugins use bounded gateway polling).
    fn trade_updates_stream(&self) -> Option<TradeUpdatesStreamSpec> {
        None
    }
}

/// Recursively locate an order by trimmed broker `order_id` across top-level orders and nested `legs`.
pub fn find_order_recursive<'a>(orders: &'a [Order], target_id: &str) -> Option<&'a Order> {
    let clean = target_id.trim();
    if clean.is_empty() {
        return None;
    }
    for order in orders {
        if order.id.trim() == clean {
            return Some(order);
        }
        if let Some(found) = find_order_recursive(&order.legs, clean) {
            return Some(found);
        }
    }
    None
}

/// Optional real-time broker WebSocket stream descriptor for push trade/fill updates.
#[derive(Clone)]
pub enum TradeUpdatesStreamSpec {
    Alpaca {
        plugin_id: String,
        ws_url: String,
        api_key: SecretString,
        api_secret: SecretString,
    },
}

impl std::fmt::Debug for TradeUpdatesStreamSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Alpaca {
                plugin_id, ws_url, ..
            } => f
                .debug_struct("TradeUpdatesStreamSpec::Alpaca")
                .field("plugin_id", plugin_id)
                .field("ws_url", ws_url)
                .field("api_key", &"[REDACTED]")
                .field("api_secret", &"[REDACTED]")
                .finish(),
        }
    }
}
