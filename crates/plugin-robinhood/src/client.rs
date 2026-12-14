//! Robinhood REST API adapter implementing [`BrokerPlugin`] with canonical `BRK.B` normalization
//! and loopback-HTTP integration tests.

use crate::config::{RobinhoodAuth, RobinhoodPluginConfig};
use crate::wire::{
    build_robinhood_create_order_wire, to_robinhood_wire_symbol, validate_robinhood_broker_order,
};
use async_trait::async_trait;
use gateway_core::dlp::sanitize_error_body;
use gateway_core::types::mask_account_label;
use gateway_core::{
    canonicalize_symbol, current_us_market_clock, redact_secrets, Account, Asset, AssetClass,
    ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, MarketClock,
    Order, OrderClass, OrderFilter, OrderRequest, OrderSide, OrderStatus, OrderType,
    PluginCapabilities, Position, ReplaceOrderRequest, ScheduleMode, TimeInForce,
};
use gateway_plugin_sdk::{
    BrokerPlugin, CredentialFieldSpec, PluginManifest, PluginMetadata, PluginTransport,
    PLUGIN_PROTOCOL_VERSION,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use url::Url;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn validate_same_origin_url(base_url: &str, candidate: &str) -> Result<Url, GatewayError> {
    let base = Url::parse(base_url)
        .map_err(|_| GatewayError::InvalidEndpoint("invalid Robinhood base URL".to_string()))?;
    let parsed = Url::parse(candidate).map_err(|_| {
        GatewayError::InvalidEndpoint("invalid Robinhood resource URL".to_string())
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayError::InvalidEndpoint(
            "refusing Robinhood URL with embedded userinfo credentials".to_string(),
        ));
    }
    if parsed.scheme() != base.scheme()
        || parsed.host_str() != base.host_str()
        || parsed.port_or_known_default() != base.port_or_known_default()
    {
        return Err(GatewayError::InvalidEndpoint(
            "refusing cross-origin Robinhood instrument/order URL".to_string(),
        ));
    }
    Ok(parsed)
}

const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn encode_segment(raw: &str) -> String {
    utf8_percent_encode(raw.trim(), RFC3986_UNRESERVED).to_string()
}

fn parse_dec(field: &str, raw: &str) -> Result<FixedDecimal, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(FixedDecimal::ZERO);
    }
    FixedDecimal::from_str_rounded(trimmed).map_err(|e| {
        GatewayError::Parse(format!(
            "invalid Robinhood decimal `{field}` ({trimmed:?}): {e}"
        ))
    })
}

fn parse_opt_dec(field: &str, raw: Option<&str>) -> Result<Option<FixedDecimal>, GatewayError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => Ok(Some(parse_dec(field, v)?)),
    }
}

/// Latest quote snapshot returned by [`RobinhoodPlugin::get_latest_quote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobinhoodQuote {
    pub symbol: String,
    pub broker_symbol: String,
    pub bid_price: Option<FixedDecimal>,
    pub ask_price: Option<FixedDecimal>,
    pub last_trade_price: Option<FixedDecimal>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PaginatedResponse<T> {
    #[serde(default = "Vec::new")]
    results: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct RhAccountWire {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    account_number: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    buying_power: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cash: String,
    #[serde(default)]
    portfolio_cash: Option<String>,
    #[serde(default)]
    equity: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    deactivated: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    locked: bool,
    #[serde(default)]
    option_level: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RhInstrumentWire {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    symbol: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default)]
    simple_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    state: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tradeable: bool,
    #[serde(default)]
    fractional_tradability: Option<String>,
    #[serde(default)]
    all_day_tradability: Option<String>,
    #[serde(default)]
    overnight_tradability: Option<String>,
    #[serde(default)]
    is_24_hour_market: Option<bool>,
    #[serde(default)]
    overnight_tradable: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    market: String,
}

#[derive(Debug, Deserialize)]
struct RhPositionWire {
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    instrument: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    quantity: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    average_buy_price: String,
    #[serde(default)]
    current_price: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RhQuoteWire {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    symbol: String,
    #[serde(default)]
    bid_price: Option<String>,
    #[serde(default)]
    ask_price: Option<String>,
    #[serde(default)]
    last_trade_price: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RhExecutionWire {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    quantity: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    price: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    timestamp: String,
}

#[derive(Debug, Deserialize)]
struct RhOrderWire {
    id: String,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    symbol: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    instrument: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    side: String,
    #[serde(rename = "type", default, deserialize_with = "deserialize_null_default")]
    order_type: String,
    #[serde(default)]
    trigger: Option<String>,
    #[serde(default)]
    time_in_force: Option<String>,
    #[serde(default)]
    quantity: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cumulative_quantity: String,
    #[serde(default)]
    average_price: Option<String>,
    #[serde(default)]
    price: Option<String>,
    #[serde(default)]
    stop_price: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    extended_hours: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    state: String,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    executions: Vec<RhExecutionWire>,
}

/// Modular Robinhood broker plugin implementing [`BrokerPlugin`].
pub struct RobinhoodPlugin {
    config: RobinhoodPluginConfig,
    base_url: String,
    http: reqwest::Client,
    /// Cache mapping Robinhood instrument URL -> wire symbol (`BRK.B`).
    instrument_url_cache: RwLock<HashMap<String, String>>,
    /// Cache mapping canonical symbol (`BRK-B`) -> instrument URL.
    symbol_url_cache: RwLock<HashMap<String, String>>,
}

impl fmt::Debug for RobinhoodPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RobinhoodPlugin")
            .field("config", &self.config)
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl RobinhoodPlugin {
    /// Declarative manifest describing the Robinhood broker plugin for external registries and UI.
    pub fn plugin_manifest(environment: ExecutionEnvironment) -> PluginManifest {
        PluginManifest {
            id: "robinhood".to_string(),
            name: "Robinhood Brokerage Plugin".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment,
            description: "Modular Robinhood equities/options adapter with write-only OAuth/API-key auth, BRK.B normalization, and fail-closed live safety locks".to_string(),
            capabilities: Self::capabilities(),
            credential_fields: Self::credential_fields(),
            command: None,
            args: Vec::new(),
            endpoint_url: None,
            timeout_ms: Some(15_000),
            allow_loopback_http: false,
        }
    }

    pub fn capabilities() -> PluginCapabilities {
        PluginCapabilities {
            supports_paper: false,
            supports_live: true,
            supports_equities: true,
            supports_options: true,
            supports_fractional: true,
            supports_extended_hours: true,
            supports_bracket_orders: false,
            supports_oco_orders: false,
            supports_order_replace: true,
        }
    }

    pub fn credential_fields() -> Vec<CredentialFieldSpec> {
        vec![
            CredentialFieldSpec {
                name: "access_token".to_string(),
                label: "Robinhood OAuth Bearer Access Token".to_string(),
                required: false,
                secret: true,
                placeholder: "Write-only OAuth token".to_string(),
            },
            CredentialFieldSpec {
                name: "api_key".to_string(),
                label: "Robinhood API Key (rh-api-...)".to_string(),
                required: false,
                secret: true,
                placeholder: "rh-api-...".to_string(),
            },
            CredentialFieldSpec {
                name: "private_key_b64".to_string(),
                label: "Robinhood Base64 Private Signing Key".to_string(),
                required: false,
                secret: true,
                placeholder: "Base64 private key".to_string(),
            },
            CredentialFieldSpec {
                name: "account_number".to_string(),
                label: "Optional Account Number Pin".to_string(),
                required: false,
                secret: false,
                placeholder: "Account number (optional)".to_string(),
            },
        ]
    }

    pub fn new(config: RobinhoodPluginConfig) -> Result<Self, GatewayError> {
        let base_url = config.validate()?;
        let http = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!(
                "quantvibe-trade-gateway/{}",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| GatewayError::Unavailable(format!("HTTP client init failed: {e}")))?;
        Ok(Self {
            config,
            base_url,
            http,
            instrument_url_cache: RwLock::new(HashMap::new()),
            symbol_url_cache: RwLock::new(HashMap::new()),
        })
    }

    fn auth_headers(
        &self,
        method: &Method,
        path_and_query: &str,
        body_json: &str,
    ) -> Result<HeaderMap, GatewayError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        match &self.config.auth {
            RobinhoodAuth::OAuthBearer { access_token } => {
                let mut val = HeaderValue::from_str(&format!(
                    "Bearer {}",
                    access_token.expose_secret()
                ))
                .map_err(|_| GatewayError::Auth("invalid characters in Robinhood token".into()))?;
                val.set_sensitive(true);
                headers.insert(AUTHORIZATION, val);
            }
            RobinhoodAuth::ApiKeyPair { .. } => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let (api_key, ts_str, sig_b64) = self
                    .config
                    .auth
                    .sign_api_key_request(ts, path_and_query, method.as_str(), body_json)?
                    .ok_or_else(|| GatewayError::Auth("missing Robinhood signing key".into()))?;

                let mut key_val = HeaderValue::from_str(&api_key).map_err(|_| {
                    GatewayError::Auth("invalid characters in Robinhood API key".into())
                })?;
                key_val.set_sensitive(true);
                headers.insert(HeaderName::from_static("x-api-key"), key_val);

                let ts_val =
                    HeaderValue::from_str(&ts_str).unwrap_or_else(|_| HeaderValue::from_static("0"));
                headers.insert(HeaderName::from_static("x-timestamp"), ts_val);

                let mut sig_val = HeaderValue::from_str(&sig_b64).map_err(|_| {
                    GatewayError::Auth("invalid characters in Ed25519 signature".into())
                })?;
                sig_val.set_sensitive(true);
                headers.insert(HeaderName::from_static("x-signature"), sig_val);
            }
        }
        Ok(headers)
    }

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path_or_url: &str,
        body: Option<&B>,
        is_order_mutation: bool,
    ) -> Result<T, GatewayError> {
        let parsed_url = if path_or_url.starts_with('/') {
            let candidate = format!("{}{}", self.base_url, path_or_url);
            validate_same_origin_url(&self.base_url, &candidate)?
        } else {
            validate_same_origin_url(&self.base_url, path_or_url)?
        };
        let path_and_query = match parsed_url.query() {
            Some(q) => format!("{}?{q}", parsed_url.path()),
            None => parsed_url.path().to_string(),
        };
        let body_str = match body {
            Some(payload) => serde_json::to_string(payload).map_err(|e| {
                GatewayError::Parse(format!("failed serializing Robinhood request JSON: {e}"))
            })?,
            None => String::new(),
        };

        let secrets = self.config.auth.secret_slices();
        let headers = self.auth_headers(&method, &path_and_query, &body_str)?;
        let mut req = self.http.request(method, parsed_url.as_str()).headers(headers);
        if !body_str.is_empty() {
            req = req.body(body_str);
        }
        let resp = req.send().await.map_err(|e| {
            GatewayError::Unavailable(redact_secrets(
                &format!("Robinhood transport error: {}", e.without_url()),
                &secrets,
            ))
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            return serde_json::from_str(&text).map_err(|e| {
                GatewayError::Parse(format!(
                    "failed decoding Robinhood JSON: {}",
                    redact_secrets(&e.to_string(), &secrets)
                ))
            });
        }
        Err(self.map_http_error(status, &text, is_order_mutation))
    }

    fn map_http_error(
        &self,
        status: StatusCode,
        body: &str,
        is_order_mutation: bool,
    ) -> GatewayError {
        let secrets = self.config.auth.secret_slices();
        let clean = sanitize_error_body(body, &secrets);
        match status.as_u16() {
            408 | 429 | 500..=599 => GatewayError::Unavailable(format!(
                "Robinhood transient HTTP {}: {clean}",
                status.as_u16()
            )),
            401 => GatewayError::Auth(format!("Robinhood HTTP 401 unauthorized: {clean}")),
            403 if !is_order_mutation => {
                GatewayError::Auth(format!("Robinhood HTTP 403 forbidden: {clean}"))
            }
            404 => GatewayError::NotFound(format!("Robinhood HTTP 404 not found: {clean}")),
            code => GatewayError::OrderRejected {
                status: code,
                message: clean,
            },
        }
    }

    async fn fetch_primary_account(&self) -> Result<RhAccountWire, GatewayError> {
        let page: PaginatedResponse<RhAccountWire> = self
            .send_json::<(), _>(Method::GET, "/accounts/", None, false)
            .await?;
        let chosen = if let Some(ref target) = self.config.account_number {
            page.results
                .into_iter()
                .find(|a| a.account_number.trim().eq_ignore_ascii_case(target))
                .ok_or_else(|| {
                    GatewayError::Auth("configured Robinhood account_number not found".to_string())
                })?
        } else {
            page.results
                .into_iter()
                .next()
                .ok_or_else(|| GatewayError::Auth("no Robinhood accounts returned".to_string()))?
        };
        if chosen.deactivated || chosen.locked {
            return Err(GatewayError::Auth(format!(
                "Robinhood account blocked (deactivated={}, locked={})",
                chosen.deactivated, chosen.locked
            )));
        }
        Ok(chosen)
    }

    async fn resolve_instrument_symbol(&self, instrument_url: &str) -> Result<String, GatewayError> {
        if let Some(cached) = self.instrument_url_cache.read().await.get(instrument_url) {
            return Ok(cached.clone());
        }
        let inst: RhInstrumentWire = self
            .send_json::<(), _>(Method::GET, instrument_url, None, false)
            .await?;
        let wire_sym = inst.symbol.trim().to_ascii_uppercase();
        if wire_sym.is_empty() {
            return Err(GatewayError::Parse(
                "Robinhood instrument response missing symbol".to_string(),
            ));
        }
        self.instrument_url_cache
            .write()
            .await
            .insert(instrument_url.to_string(), wire_sym.clone());
        self.symbol_url_cache
            .write()
            .await
            .insert(canonicalize_symbol(&wire_sym), instrument_url.to_string());
        Ok(wire_sym)
    }

    async fn resolve_instrument_url(&self, symbol: &str) -> Result<(String, String), GatewayError> {
        let canon = canonicalize_symbol(symbol);
        let wire = to_robinhood_wire_symbol(symbol, None);
        if let Some(url) = self.symbol_url_cache.read().await.get(&canon) {
            return Ok((url.clone(), wire));
        }
        let path = format!("/instruments/?symbol={}", encode_segment(&wire));
        let page: PaginatedResponse<RhInstrumentWire> = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        let inst = page.results.into_iter().next().ok_or_else(|| {
            GatewayError::NotFound(format!("Robinhood instrument not found for {wire:?}"))
        })?;
        let resolved_wire = inst.symbol.trim().to_ascii_uppercase();
        let resolved_url = if inst.url.trim().is_empty() {
            format!("{}/instruments/{}/", self.base_url, encode_segment(&resolved_wire))
        } else {
            inst.url
        };
        self.instrument_url_cache
            .write()
            .await
            .insert(resolved_url.clone(), resolved_wire.clone());
        self.symbol_url_cache
            .write()
            .await
            .insert(canonicalize_symbol(&resolved_wire), resolved_url.clone());
        Ok((resolved_url, resolved_wire))
    }

    /// Fetch latest quote for `symbol` (normalizes `BRK-B` -> `BRK.B` on the wire).
    pub async fn get_latest_quote(&self, symbol: &str) -> Result<RobinhoodQuote, GatewayError> {
        let wire_sym = to_robinhood_wire_symbol(symbol, None);
        let path = format!("/quotes/{}/", encode_segment(&wire_sym));
        let q: RhQuoteWire = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        let broker_symbol = if q.symbol.trim().is_empty() {
            wire_sym
        } else {
            q.symbol.trim().to_ascii_uppercase()
        };
        Ok(RobinhoodQuote {
            symbol: canonicalize_symbol(&broker_symbol),
            broker_symbol,
            bid_price: parse_opt_dec("quote.bid_price", q.bid_price.as_deref())?,
            ask_price: parse_opt_dec("quote.ask_price", q.ask_price.as_deref())?,
            last_trade_price: parse_opt_dec(
                "quote.last_trade_price",
                q.last_trade_price.as_deref(),
            )?,
            updated_at: q.updated_at,
        })
    }

    async fn map_order(&self, wire: RhOrderWire) -> Result<Order, GatewayError> {
        let broker_symbol = match wire.symbol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s.to_ascii_uppercase(),
            None if !wire.instrument.trim().is_empty() => {
                self.resolve_instrument_symbol(&wire.instrument).await?
            }
            None => String::new(),
        };
        let canonical = canonicalize_symbol(&broker_symbol);
        let side = if wire.side.trim().eq_ignore_ascii_case("sell") {
            OrderSide::Sell
        } else {
            OrderSide::Buy
        };
        let order_type = match (
            wire.order_type.trim().to_ascii_lowercase().as_str(),
            wire.trigger.as_deref().unwrap_or("immediate"),
        ) {
            ("market", "stop") => OrderType::Stop,
            ("limit", "stop") => OrderType::StopLimit,
            ("market", _) => OrderType::Market,
            _ => OrderType::Limit,
        };
        let tif = match wire
            .time_in_force
            .as_deref()
            .unwrap_or("gfd")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "gtc" => TimeInForce::Gtc,
            "ioc" => TimeInForce::Ioc,
            "fok" => TimeInForce::Fok,
            "opg" => TimeInForce::Opg,
            _ => TimeInForce::Day,
        };
        let raw_status = wire.state.clone();
        Ok(Order {
            id: wire.id.clone(),
            client_order_id: wire.ref_id.unwrap_or_else(|| wire.id.clone()),
            plugin_id: self.config.plugin_id.clone(),
            symbol: canonical,
            broker_symbol,
            asset_class: AssetClass::UsEquity,
            side,
            order_type,
            order_class: OrderClass::Simple,
            time_in_force: tif,
            qty: parse_opt_dec("order.quantity", wire.quantity.as_deref())?,
            notional: None,
            filled_qty: parse_dec("order.cumulative_quantity", &wire.cumulative_quantity)?,
            filled_avg_price: parse_opt_dec("order.average_price", wire.average_price.as_deref())?,
            limit_price: parse_opt_dec("order.price", wire.price.as_deref())?,
            stop_price: parse_opt_dec("order.stop_price", wire.stop_price.as_deref())?,
            extended_hours: wire.extended_hours,
            status: OrderStatus::from_broker_str(&raw_status),
            raw_status,
            position_intent: None,
            submitted_at_utc: wire.created_at,
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        })
    }
}

#[async_trait]
impl BrokerPlugin for RobinhoodPlugin {
    fn metadata(&self) -> PluginMetadata {
        let mut meta = Self::plugin_manifest(self.config.environment).to_metadata();
        meta.id = self.config.plugin_id.clone();
        meta
    }

    fn format_symbol(&self, symbol: &str, asset_class: Option<&AssetClass>) -> String {
        to_robinhood_wire_symbol(symbol, asset_class)
    }

    fn validate_broker_order(
        &self,
        request: &OrderRequest,
        account: &Account,
        asset: Option<&Asset>,
    ) -> Result<OrderRequest, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        validate_robinhood_broker_order(request, account, asset)
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        let start = Instant::now();
        let acct = self.get_account().await?;
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.config.plugin_id.clone(),
            environment: self.config.environment,
            message: format!("Robinhood account {} active", acct.account_label),
            latency_ms: Some(start.elapsed().as_millis() as u64),
        })
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        Ok(current_us_market_clock(ScheduleMode::Mode23_5))
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        let acct = self.fetch_primary_account().await?;
        let cash = parse_dec(
            "account.cash",
            acct.portfolio_cash.as_deref().unwrap_or(&acct.cash),
        )?;
        let buying_power = parse_dec("account.buying_power", &acct.buying_power)?;
        let equity = match acct.equity.as_deref() {
            Some(e) if !e.trim().is_empty() => parse_dec("account.equity", e)?,
            _ => buying_power.max_val(cash),
        };
        let opt_level = match acct.option_level.as_deref().unwrap_or("") {
            "option_level_3" => 3,
            "option_level_2" => 2,
            "option_level_1" => 1,
            _ => 0,
        };
        Ok(Account {
            plugin_id: self.config.plugin_id.clone(),
            environment: self.config.environment,
            account_label: mask_account_label(&acct.account_number),
            account_id: acct.account_number,
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash,
            buying_power,
            equity,
            non_marginable_buying_power: Some(cash),
            last_equity: Some(equity),
            options_trading_level: opt_level,
            shorting_enabled: false,
            trading_blocked: acct.locked,
            account_blocked: acct.deactivated,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let page: PaginatedResponse<RhPositionWire> = self
            .send_json::<(), _>(Method::GET, "/positions/?nonzero=true", None, false)
            .await?;
        let mut out = Vec::with_capacity(page.results.len());
        for p in page.results {
            let qty = parse_dec("position.quantity", &p.quantity)?;
            if qty.is_zero() {
                continue;
            }
            let broker_symbol = match p.symbol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => s.to_ascii_uppercase(),
                None => self.resolve_instrument_symbol(&p.instrument).await?,
            };
            let avg = parse_dec("position.average_buy_price", &p.average_buy_price)?;
            let current = match p.current_price.as_deref() {
                Some(c) if !c.trim().is_empty() => parse_dec("position.current_price", c)?,
                _ => avg,
            };
            let mv = qty.checked_mul(current).unwrap_or(FixedDecimal::ZERO);
            let basis = qty.checked_mul(avg).unwrap_or(FixedDecimal::ZERO);
            out.push(Position {
                symbol: canonicalize_symbol(&broker_symbol),
                broker_symbol,
                asset_class: AssetClass::UsEquity,
                qty,
                avg_entry_price: avg,
                current_price: current,
                market_value: mv,
                unrealized_pl: mv.checked_sub(basis).unwrap_or(FixedDecimal::ZERO),
                cost_basis: Some(basis),
            });
        }
        Ok(out)
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let page: PaginatedResponse<RhOrderWire> = self
            .send_json::<(), _>(Method::GET, "/orders/", None, false)
            .await?;
        let status_filter = filter
            .status
            .as_deref()
            .unwrap_or("all")
            .trim()
            .to_ascii_lowercase();
        let sym_filters: Vec<String> = filter
            .symbols
            .iter()
            .map(|s| canonicalize_symbol(s))
            .collect();

        let mut out = Vec::new();
        for wire in page.results {
            let ord = self.map_order(wire).await?;
            let status_ok = match status_filter.as_str() {
                "open" => !ord.status.is_terminal(),
                "closed" => ord.status.is_terminal(),
                _ => true,
            };
            if status_ok && (sym_filters.is_empty() || sym_filters.contains(&ord.symbol)) {
                out.push(ord);
            }
        }
        if let Some(limit) = filter.limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let page: PaginatedResponse<RhOrderWire> = self
            .send_json::<(), _>(Method::GET, "/orders/", None, false)
            .await?;
        let target = filter.symbol.as_deref().map(canonicalize_symbol);
        let mut out = Vec::new();
        for wire in page.results {
            if wire.executions.is_empty() {
                continue;
            }
            let broker_symbol = match wire.symbol.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                Some(s) => s.to_ascii_uppercase(),
                None => self.resolve_instrument_symbol(&wire.instrument).await?,
            };
            let canon = canonicalize_symbol(&broker_symbol);
            if target.as_ref().is_some_and(|t| t != &canon) {
                continue;
            }
            let side = if wire.side.trim().eq_ignore_ascii_case("sell") {
                OrderSide::Sell
            } else {
                OrderSide::Buy
            };
            for exec in wire.executions {
                out.push(Fill {
                    id: exec.id,
                    order_id: wire.id.clone(),
                    client_order_id: wire.ref_id.clone(),
                    plugin_id: self.config.plugin_id.clone(),
                    symbol: canon.clone(),
                    broker_symbol: broker_symbol.clone(),
                    side,
                    qty: parse_dec("execution.quantity", &exec.quantity)?,
                    price: parse_dec("execution.price", &exec.price)?,
                    executed_at_utc: exec.timestamp,
                });
            }
        }
        if let Some(limit) = filter.limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let wire_sym = to_robinhood_wire_symbol(symbol, None);
        if wire_sym.is_empty() {
            return Err(GatewayError::Validation("symbol must not be empty".into()));
        }
        let path = format!("/instruments/?symbol={}", encode_segment(&wire_sym));
        let page: PaginatedResponse<RhInstrumentWire> = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        let inst = page.results.into_iter().next().ok_or_else(|| {
            GatewayError::NotFound(format!("Robinhood instrument {wire_sym:?} not found"))
        })?;
        let broker_symbol = inst.symbol.trim().to_ascii_uppercase();
        let canonical = canonicalize_symbol(&broker_symbol);
        if !inst.url.trim().is_empty() {
            self.instrument_url_cache
                .write()
                .await
                .insert(inst.url.clone(), broker_symbol.clone());
            self.symbol_url_cache
                .write()
                .await
                .insert(canonical.clone(), inst.url);
        }
        let overnight_tradable = if !inst.tradeable {
            false
        } else {
            match inst.overnight_tradable.or(inst.is_24_hour_market) {
                Some(explicit) => explicit,
                None => inst
                    .all_day_tradability
                    .as_deref()
                    .or(inst.overnight_tradability.as_deref())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("tradable")),
            }
        };
        Ok(Asset {
            symbol: canonical,
            broker_symbol,
            asset_class: AssetClass::UsEquity,
            name: inst.simple_name.unwrap_or(inst.name),
            exchange: inst.market,
            status: inst.state,
            tradable: inst.tradeable,
            marginable: true,
            shortable: false,
            easy_to_borrow: false,
            fractionable: inst
                .fractional_tradability
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("tradable")),
            overnight_tradable,
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        // Defense-in-depth live dual-lock enforcement on every submission.
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;

        let acct = self.fetch_primary_account().await?;
        let account_url = if acct.url.trim().is_empty() {
            format!("{}/accounts/{}/", self.base_url, encode_segment(&acct.account_number))
        } else {
            acct.url
        };
        let (instrument_url, wire_symbol) = self.resolve_instrument_url(&request.symbol).await?;

        let payload =
            build_robinhood_create_order_wire(request, account_url, instrument_url, wire_symbol)?;

        let wire: RhOrderWire = self
            .send_json(Method::POST, "/orders/", Some(&payload), true)
            .await?;
        self.map_order(wire).await
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation("order_id must not be empty".into()));
        }
        let path = format!("/orders/{}/cancel/", encode_segment(clean));
        let _: serde_json::Value = self
            .send_json(Method::POST, &path, Some(&serde_json::json!({})), true)
            .await?;
        Ok(())
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        // Robinhood equities API does not offer atomic PATCH replace; perform safe cancel + resubmit.
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let path = format!("/orders/{}/", encode_segment(order_id.trim()));
        let orig_wire: RhOrderWire = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        let orig = self.map_order(orig_wire).await?;
        if orig.status.is_terminal() {
            return Err(GatewayError::Conflict(format!(
                "cannot replace terminal Robinhood order {order_id:?}"
            )));
        }
        self.cancel_order(order_id).await?;

        let new_req = OrderRequest {
            plugin_id: Some(self.config.plugin_id.clone()),
            symbol: orig.symbol,
            asset_class: Some(orig.asset_class),
            side: orig.side,
            order_type: orig.order_type,
            order_class: OrderClass::Simple,
            time_in_force: request.time_in_force.unwrap_or(orig.time_in_force),
            qty: request.qty.or(orig.qty),
            notional: orig.notional,
            limit_price: request.effective_limit_price().or(orig.limit_price),
            stop_price: request.stop_price.or(orig.stop_price),
            trail_percent: None,
            trail_price: None,
            extended_hours: orig.extended_hours,
            client_order_id: request
                .client_order_id
                .clone()
                .unwrap_or_else(|| format!("{}-r", orig.client_order_id)),
            position_intent: None,
            take_profit: None,
            stop_loss: None,
            reference_price: None,
            extra: Default::default(),
        };
        self.submit_order(&new_req).await
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let orders = self.list_orders(&OrderFilter::default()).await?;
        Ok(orders
            .into_iter()
            .find(|o| o.client_order_id == client_order_id.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use gateway_core::LiveSafetyLocks;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct LoopbackRhState {
        submitted_symbols: Vec<String>,
        canceled_ids: Vec<String>,
        fail_next_status: Option<u16>,
    }

    async fn spawn_loopback_robinhood() -> (String, Arc<Mutex<LoopbackRhState>>) {
        let state = Arc::new(Mutex::new(LoopbackRhState::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let base_for_routes = base_url.clone();

        let app = Router::new()
            .route(
                "/accounts/",
                get({
                    let base = base_for_routes.clone();
                    move |headers: HeaderMap, State(st): State<Arc<Mutex<LoopbackRhState>>>| {
                        let base = base.clone();
                        async move {
                            if let Some(code) = st.lock().await.fail_next_status.take() {
                                let auth = headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                return (
                                    StatusCode::from_u16(code).unwrap(),
                                    Json(json!({"detail": format!("upstream error echoing {auth}")})),
                                );
                            }
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "results": [{
                                        "url": format!("{base}/accounts/RH88881234/"),
                                        "account_number": "RH88881234",
                                        "buying_power": "50000.00",
                                        "cash": "25000.00",
                                        "equity": "75000.00",
                                        "deactivated": false,
                                        "locked": false,
                                        "option_level": "option_level_2"
                                    }]
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/instruments/",
                get({
                    let base = base_for_routes.clone();
                    move |Query(params): Query<HashMap<String, String>>| {
                        let base = base.clone();
                        async move {
                            let sym = params.get("symbol").cloned().unwrap_or_default();
                            if sym != "BRK.B" && sym != "AAPL" {
                                return (StatusCode::OK, Json(json!({"results": []})));
                            }
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "results": [{
                                        "url": format!("{base}/instruments/inst-{sym}/"),
                                        "symbol": sym,
                                        "name": "Berkshire Hathaway Inc. Class B",
                                        "state": "active",
                                        "tradeable": true,
                                        "fractional_tradability": "tradable",
                                        "market": "XNYS"
                                    }]
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/instruments/inst-BRK.B/",
                get({
                    let base = base_for_routes.clone();
                    move || {
                        let base = base.clone();
                        async move {
                            Json(json!({
                                "url": format!("{base}/instruments/inst-BRK.B/"),
                                "symbol": "BRK.B",
                                "name": "Berkshire Hathaway Inc. Class B",
                                "state": "active",
                                "tradeable": true,
                                "fractional_tradability": "tradable",
                                "market": "XNYS"
                            }))
                        }
                    }
                }),
            )
            .route(
                "/positions/",
                get({
                    let base = base_for_routes.clone();
                    move || {
                        let base = base.clone();
                        async move {
                            Json(json!({
                                "results": [{
                                    "instrument": format!("{base}/instruments/inst-BRK.B/"),
                                    "quantity": "10.0000",
                                    "average_buy_price": "440.00",
                                    "current_price": "455.00"
                                }]
                            }))
                        }
                    }
                }),
            )
            .route(
                "/quotes/{sym}/",
                get(|Path(sym): Path<String>| async move {
                    Json(json!({
                        "symbol": sym,
                        "bid_price": "454.90",
                        "ask_price": "455.10",
                        "last_trade_price": "455.00",
                        "updated_at": "2026-12-06T15:30:00Z"
                    }))
                }),
            )
            .route(
                "/orders/",
                get({
                    let base = base_for_routes.clone();
                    move || {
                        let base = base.clone();
                        async move {
                            Json(json!({
                                "results": [{
                                    "id": "rh-ord-1",
                                    "ref_id": "cid-rh-brk-1",
                                    "instrument": format!("{base}/instruments/inst-BRK.B/"),
                                    "symbol": "BRK.B",
                                    "side": "buy",
                                    "type": "limit",
                                    "trigger": "immediate",
                                    "time_in_force": "gfd",
                                    "quantity": "5",
                                    "cumulative_quantity": "0",
                                    "price": "450.00",
                                    "extended_hours": false,
                                    "state": "confirmed",
                                    "created_at": "2026-12-06T15:30:00Z",
                                    "executions": []
                                }]
                            }))
                        }
                    }
                })
                .post(|State(st): State<Arc<Mutex<LoopbackRhState>>>, Json(body): Json<Value>| async move {
                    let sym = body["symbol"].as_str().unwrap_or("").to_string();
                    let ref_id = body["ref_id"].as_str().unwrap_or("cid").to_string();
                    st.lock().await.submitted_symbols.push(sym.clone());
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "rh-ord-new",
                            "ref_id": ref_id,
                            "instrument": body["instrument"],
                            "symbol": sym,
                            "side": body["side"],
                            "type": body["type"],
                            "trigger": body["trigger"],
                            "time_in_force": body["time_in_force"],
                            "quantity": body["quantity"],
                            "cumulative_quantity": "0",
                            "price": body["price"],
                            "extended_hours": body["extended_hours"],
                            "state": "confirmed",
                            "created_at": "2026-12-06T15:31:00Z",
                            "executions": []
                        })),
                    )
                }),
            )
            .route(
                "/orders/{id}/",
                get({
                    let base = base_for_routes.clone();
                    move |Path(id): Path<String>| {
                        let base = base.clone();
                        async move {
                            Json(json!({
                                "id": id,
                                "ref_id": "cid-rh-brk-1",
                                "instrument": format!("{base}/instruments/inst-BRK.B/"),
                                "symbol": "BRK.B",
                                "side": "buy",
                                "type": "limit",
                                "trigger": "immediate",
                                "time_in_force": "gfd",
                                "quantity": "5",
                                "cumulative_quantity": "0",
                                "price": "450.00",
                                "extended_hours": false,
                                "state": "confirmed",
                                "executions": []
                            }))
                        }
                    }
                }),
            )
            .route(
                "/orders/{id}/cancel/",
                post(|Path(id): Path<String>, State(st): State<Arc<Mutex<LoopbackRhState>>>| async move {
                    st.lock().await.canceled_ids.push(id);
                    (StatusCode::OK, Json(json!({})))
                }),
            )
            .with_state(state.clone());

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (base_url, state)
    }

    #[tokio::test]
    async fn robinhood_loopback_integration_brk_b_replace_and_secret_redaction() {
        let (base_url, loopback_state) = spawn_loopback_robinhood().await;

        // Live lock missing -> fail closed.
        let locked_cfg = RobinhoodPluginConfig::new(
            ExecutionEnvironment::Live,
            RobinhoodAuth::oauth("rh_canary_oauth_secret_998877").unwrap(),
            LiveSafetyLocks {
                allow_live_execution: true,
                confirm_live_execution: false,
            },
        )
        .with_loopback_url(&base_url);
        assert!(matches!(
            RobinhoodPlugin::new(locked_cfg),
            Err(GatewayError::LiveExecutionLocked(_))
        ));

        let unlocked_cfg = RobinhoodPluginConfig::new(
            ExecutionEnvironment::Live,
            RobinhoodAuth::oauth("rh_canary_oauth_secret_998877").unwrap(),
            LiveSafetyLocks {
                allow_live_execution: true,
                confirm_live_execution: true,
            },
        )
        .with_loopback_url(&base_url);
        let plugin = RobinhoodPlugin::new(unlocked_cfg).unwrap();

        // Account, Positions, Quote, and Asset canonicalize BRK.B <-> BRK-B cleanly.
        let acct = plugin.get_account().await.unwrap();
        assert_eq!(acct.account_label, "***1234");
        assert_eq!(acct.buying_power.to_string(), "50000");

        let positions = plugin.list_positions().await.unwrap();
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0].symbol, "BRK-B");
        assert_eq!(positions[0].broker_symbol, "BRK.B");

        let quote = plugin.get_latest_quote("BRK-B").await.unwrap();
        assert_eq!(quote.symbol, "BRK-B");
        assert_eq!(quote.broker_symbol, "BRK.B");
        assert_eq!(quote.last_trade_price.unwrap().to_string(), "455");

        // Submitting order with `BRK-B` MUST send `BRK.B` on the wire to Robinhood!
        let ord = plugin
            .submit_order(&OrderRequest {
                plugin_id: None,
                symbol: "BRK-B".to_string(),
                asset_class: Some(AssetClass::UsEquity),
                side: OrderSide::Buy,
                order_type: OrderType::Limit,
                order_class: OrderClass::Simple,
                time_in_force: TimeInForce::Day,
                qty: Some(FixedDecimal::from_i64(2).unwrap()),
                notional: None,
                limit_price: Some(FixedDecimal::from_i64(450).unwrap()),
                stop_price: None,
                trail_percent: None,
                trail_price: None,
                extended_hours: false,
                client_order_id: "cid-rh-brk-2".to_string(),
                position_intent: None,
                take_profit: None,
                stop_loss: None,
                reference_price: None,
                extra: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(ord.symbol, "BRK-B");
        assert_eq!(ord.broker_symbol, "BRK.B");
        assert_eq!(loopback_state.lock().await.submitted_symbols, vec!["BRK.B"]);

        // Replace performs cancel + resubmit cleanly.
        let replaced = plugin
            .replace_order(
                "rh-ord-1",
                &ReplaceOrderRequest {
                    limit_price: Some(FixedDecimal::from_i64(452).unwrap()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(replaced.limit_price.unwrap().to_string(), "452");
        assert_eq!(loopback_state.lock().await.canceled_ids, vec!["rh-ord-1"]);

        // 401 and 503 errors MUST scrub OAuth token even if upstream echoes it back!
        loopback_state.lock().await.fail_next_status = Some(401);
        let err_401 = plugin.get_account().await.unwrap_err();
        assert!(matches!(err_401, GatewayError::Auth(_)));
        assert!(!err_401.to_string().contains("rh_canary_oauth_secret_998877"));

        loopback_state.lock().await.fail_next_status = Some(503);
        let err_503 = plugin.get_account().await.unwrap_err();
        assert!(matches!(err_503, GatewayError::Unavailable(_)));
        assert!(!err_503.to_string().contains("rh_canary_oauth_secret_998877"));
    }

    #[test]
    fn robinhood_ssrf_origin_check_ed25519_signing_and_notional_rejection() {
        use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
        use base64::Engine;
        use ed25519_dalek::{Signature, SigningKey, Verifier};

        // 1. SSRF prefix bypass MUST be blocked fail-closed!
        assert!(validate_same_origin_url(
            "https://api.robinhood.com",
            "https://api.robinhood.com/instruments/123/"
        )
        .is_ok());
        assert!(validate_same_origin_url(
            "https://api.robinhood.com",
            "https://api.robinhood.com.evil.com/steal"
        )
        .is_err());
        assert!(validate_same_origin_url(
            "https://api.robinhood.com",
            "https://api.robinhood.com@evil.com/steal"
        )
        .is_err());
        assert!(validate_same_origin_url(
            "https://api.robinhood.com",
            "http://api.robinhood.com/downgrade"
        )
        .is_err());

        // 2. Invalid base64 or wrong-length signing key fails closed at construction!
        assert!(RobinhoodAuth::api_key_pair("rh-api-test", "not-valid-base64!!!").is_err());
        assert!(RobinhoodAuth::api_key_pair(
            "rh-api-test",
            BASE64_STANDARD.encode([1u8; 16])
        )
        .is_err());

        // 3. Valid 32-byte Ed25519 seed produces cryptographically verifiable `x-signature`!
        let seed = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let auth =
            RobinhoodAuth::api_key_pair("rh-api-test-1234", BASE64_STANDARD.encode(seed)).unwrap();
        let (key, ts, sig_b64) = auth
            .sign_api_key_request(1_700_000_000, "/orders/", "POST", r#"{"symbol":"BRK.B"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(key, "rh-api-test-1234");
        assert_eq!(ts, "1700000000");
        let sig_bytes: [u8; 64] = BASE64_STANDARD
            .decode(sig_b64.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(
                b"rh-api-test-12341700000000/orders/POST{\"symbol\":\"BRK.B\"}",
                &signature,
            )
            .expect("Ed25519 signature must verify");

        // 4. Robinhood broker validation rejects dollar notional orders (explicit qty required).
        let acct = Account {
            plugin_id: "robinhood".into(),
            environment: ExecutionEnvironment::Live,
            account_id: "RH1".into(),
            account_label: "***1".into(),
            status: "ACTIVE".into(),
            currency: "USD".into(),
            cash: FixedDecimal::from_i64(10_000).unwrap(),
            buying_power: FixedDecimal::from_i64(10_000).unwrap(),
            equity: FixedDecimal::from_i64(10_000).unwrap(),
            non_marginable_buying_power: None,
            last_equity: None,
            options_trading_level: 2,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        };
        let notional_req = OrderRequest {
            plugin_id: None,
            symbol: "BRK-B".into(),
            asset_class: Some(AssetClass::UsEquity),
            side: OrderSide::Buy,
            order_type: OrderType::Market,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: None,
            notional: Some(FixedDecimal::from_i64(500).unwrap()),
            limit_price: None,
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: "cid-rh-notional".into(),
            position_intent: None,
            take_profit: None,
            stop_loss: None,
            reference_price: Some(FixedDecimal::from_i64(450).unwrap()),
            extra: Default::default(),
        };
        assert!(validate_robinhood_broker_order(&notional_req, &acct, None).is_err());
    }
}
