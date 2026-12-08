//! Async native Alpaca Trading API v2 client implementing [`BrokerPlugin`] with explicit
//! broker-layer validation & wire customization hooks.

use crate::config::AlpacaPluginConfig;
use crate::wire::{
    build_alpaca_create_order_wire, build_alpaca_replace_order_wire, map_alpaca_account,
    map_alpaca_asset, map_alpaca_clock, map_alpaca_order, map_alpaca_positions,
    parse_alpaca_fills_json, to_alpaca_wire_symbol, validate_alpaca_broker_order,
    AlpacaAccountWire, AlpacaAssetWire, AlpacaClockWire, AlpacaOrderWire, AlpacaPositionWire,
};
use async_trait::async_trait;
use gateway_core::dlp::sanitize_error_body;
use gateway_core::{
    canonicalize_symbol, current_us_market_clock, is_occ_option_symbol, redact_secrets, Account,
    Asset, AssetClass, Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, LiveQuote,
    MarketClock, Order, OrderFilter, OrderRequest, PluginCapabilities, Position,
    ReplaceOrderRequest, ScheduleMode, SecretString,
};
use gateway_plugin_sdk::{
    BrokerPlugin, CredentialFieldSpec, PluginMetadata, PluginTransport, TradeUpdatesStreamSpec,
    PLUGIN_PROTOCOL_VERSION,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt;
use std::time::Instant;

const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn encode_segment(raw: &str) -> String {
    utf8_percent_encode(raw.trim(), RFC3986_UNRESERVED).to_string()
}

/// Built-in Alpaca Trading API v2 plugin.
pub struct AlpacaPlugin {
    config: AlpacaPluginConfig,
    base_url: String,
    http: reqwest::Client,
}

impl fmt::Debug for AlpacaPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaPlugin")
            .field("config", &self.config)
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl AlpacaPlugin {
    pub fn new(config: AlpacaPluginConfig) -> Result<Self, GatewayError> {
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
            .map_err(|e| GatewayError::Unavailable(format!("failed building HTTP client: {e}")))?;
        Ok(Self {
            config,
            base_url,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn data_base_url(&self) -> String {
        if let Ok(parsed) = url::Url::parse(&self.base_url) {
            if let Some(host) = parsed.host_str() {
                if host.eq_ignore_ascii_case("api.alpaca.markets")
                    || host.eq_ignore_ascii_case("paper-api.alpaca.markets")
                {
                    return "https://data.alpaca.markets".to_string();
                }
            }
        }
        self.base_url.trim_end_matches('/').to_string()
    }

    async fn fetch_alpaca_quotes_chunk(
        &self,
        data_base: &str,
        wire_syms: &[String],
        feed: Option<&str>,
    ) -> std::collections::BTreeMap<String, LiveQuote> {
        #[derive(serde::Deserialize)]
        struct LatestQuotesEnvelope {
            #[serde(default)]
            quotes: std::collections::BTreeMap<String, LatestQuoteItem>,
        }
        #[derive(serde::Deserialize)]
        struct LatestQuoteItem {
            #[serde(default)]
            bp: Option<serde_json::Value>,
            #[serde(default)]
            ap: Option<serde_json::Value>,
            #[serde(default)]
            t: Option<String>,
        }
        fn parse_pos_dec(v: Option<&serde_json::Value>) -> Option<FixedDecimal> {
            let val = v?;
            if let Some(f) = val.as_f64() {
                FixedDecimal::from_f64_checked(f)
                    .ok()
                    .filter(|p| p.is_positive())
            } else if let Some(s) = val.as_str() {
                FixedDecimal::from_str_exact(s)
                    .ok()
                    .filter(|p| p.is_positive())
            } else {
                None
            }
        }

        let joined = wire_syms
            .iter()
            .map(|s| encode_segment(s))
            .collect::<Vec<_>>()
            .join(",");
        let mut url = format!("{data_base}/v2/stocks/quotes/latest?symbols={joined}");
        if let Some(f) = feed {
            url.push_str(&format!("&feed={}", encode_segment(f)));
        }
        let Ok(headers) = self.auth_headers() else {
            return std::collections::BTreeMap::new();
        };
        let Ok(resp) = self.http.get(&url).headers(headers).send().await else {
            return std::collections::BTreeMap::new();
        };
        if !resp.status().is_success() {
            return std::collections::BTreeMap::new();
        }
        let Ok(body) = resp.text().await else {
            return std::collections::BTreeMap::new();
        };
        let Ok(env) = serde_json::from_str::<LatestQuotesEnvelope>(&body) else {
            return std::collections::BTreeMap::new();
        };
        let two = FixedDecimal::from_i64(2).unwrap();
        let mut out = std::collections::BTreeMap::new();
        for (sym, q) in env.quotes {
            let canon = canonicalize_symbol(&sym);
            if canon.is_empty() {
                continue;
            }
            let bid_price = parse_pos_dec(q.bp.as_ref());
            let ask_price = parse_pos_dec(q.ap.as_ref());
            let timestamp_utc = q
                .t
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
            if bid_price.is_none() && ask_price.is_none() && timestamp_utc.is_none() {
                continue;
            }
            let last_price = match (bid_price, ask_price) {
                (Some(b), Some(a)) if a >= b => {
                    b.checked_add(a).and_then(|s| s.checked_div(two)).ok()
                }
                (Some(b), None) => Some(b),
                (None, Some(a)) => Some(a),
                _ => None,
            };
            out.insert(
                canon.clone(),
                LiveQuote {
                    symbol: canon,
                    bid_price,
                    ask_price,
                    last_price,
                    timestamp_utc,
                },
            );
        }
        out
    }

    fn auth_headers(&self) -> Result<HeaderMap, GatewayError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let mut key_hdr = HeaderValue::from_str(self.config.credentials.api_key())
            .map_err(|_| GatewayError::Auth("invalid characters in Alpaca API key".to_string()))?;
        key_hdr.set_sensitive(true);
        headers.insert(HeaderName::from_static("apca-api-key-id"), key_hdr);

        let mut sec_hdr = HeaderValue::from_str(self.config.credentials.api_secret()).map_err(
            |_| GatewayError::Auth("invalid characters in Alpaca secret key".to_string()),
        )?;
        sec_hdr.set_sensitive(true);
        headers.insert(HeaderName::from_static("apca-api-secret-key"), sec_hdr);
        Ok(headers)
    }

    fn secrets(&self) -> [&str; 2] {
        [
            self.config.credentials.api_key(),
            self.config.credentials.api_secret(),
        ]
    }

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        is_order_mutation: bool,
    ) -> Result<T, GatewayError> {
        let url = format!("{}{}", self.base_url, path);
        let secrets = self.secrets();
        let mut req = self.http.request(method, &url).headers(self.auth_headers()?);
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await.map_err(|e| {
            GatewayError::Unavailable(redact_secrets(
                &format!("Alpaca transport error: {}", e.without_url()),
                &secrets,
            ))
        })?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            return serde_json::from_str(&text).map_err(|e| {
                GatewayError::Parse(format!(
                    "failed decoding Alpaca response: {}",
                    redact_secrets(&e.to_string(), &secrets)
                ))
            });
        }
        Err(self.map_http_error(status, &text, is_order_mutation))
    }

    async fn send_raw_text(&self, method: Method, path: &str) -> Result<String, GatewayError> {
        let url = format!("{}{}", self.base_url, path);
        let secrets = self.secrets();
        let resp = self
            .http
            .request(method, &url)
            .headers(self.auth_headers()?)
            .send()
            .await
            .map_err(|e| {
                GatewayError::Unavailable(redact_secrets(
                    &format!("Alpaca transport error: {}", e.without_url()),
                    &secrets,
                ))
            })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            Ok(text)
        } else {
            Err(self.map_http_error(status, &text, false))
        }
    }

    fn map_http_error(
        &self,
        status: StatusCode,
        body: &str,
        is_order_mutation: bool,
    ) -> GatewayError {
        let secrets = self.secrets();
        let clean_body = sanitize_error_body(body, &secrets);
        match status.as_u16() {
            408 | 429 | 500..=599 => GatewayError::Unavailable(format!(
                "Alpaca transient HTTP {}: {clean_body}",
                status.as_u16()
            )),
            401 => GatewayError::Auth(format!("Alpaca HTTP 401 unauthorized: {clean_body}")),
            403 if !is_order_mutation => {
                GatewayError::Auth(format!("Alpaca HTTP 403 forbidden: {clean_body}"))
            }
            404 => GatewayError::NotFound(format!("Alpaca HTTP 404 not found: {clean_body}")),
            code => GatewayError::OrderRejected {
                status: code,
                message: clean_body,
            },
        }
    }
}

#[async_trait]
impl BrokerPlugin for AlpacaPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.config.plugin_id.clone(),
            name: "Alpaca Trading API v2".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: self.config.environment,
            description: "Built-in Alpaca Paper/Live Trading API v2 plugin with PK*/AK* pinning and canonical BRK.B normalization".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_live: true,
                supports_equities: true,
                supports_options: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                supports_order_replace: true,
            },
            credential_fields: vec![
                CredentialFieldSpec {
                    name: "api_key".to_string(),
                    label: "Alpaca API Key ID (PK* paper / AK* live)".to_string(),
                    required: true,
                    secret: true,
                    placeholder: "PK... or AK...".to_string(),
                },
                CredentialFieldSpec {
                    name: "api_secret".to_string(),
                    label: "Alpaca Secret Key".to_string(),
                    required: true,
                    secret: true,
                    placeholder: "Alpaca secret key".to_string(),
                },
            ],
        }
    }

    fn format_symbol(&self, symbol: &str, asset_class: Option<&AssetClass>) -> String {
        to_alpaca_wire_symbol(symbol, asset_class)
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
        validate_alpaca_broker_order(request, account, asset)
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        let start = Instant::now();
        let acct = self.get_account().await?;
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.config.plugin_id.clone(),
            environment: self.config.environment,
            message: format!(
                "Alpaca {} account {} active",
                self.config.environment.as_str(),
                acct.account_label
            ),
            latency_ms: Some(start.elapsed().as_millis() as u64),
        })
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        let wire: AlpacaClockWire = self
            .send_json::<(), _>(Method::GET, "/v2/clock", None, false)
            .await?;
        map_alpaca_clock(wire)
    }

    async fn get_latest_quotes(&self, symbols: &[String]) -> Result<Vec<LiveQuote>, GatewayError> {
        let mut wire_syms: Vec<String> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for raw in symbols {
            let canon = canonicalize_symbol(raw);
            if canon.is_empty() || is_occ_option_symbol(&canon) {
                continue;
            }
            if seen.insert(canon.clone()) {
                wire_syms.push(to_alpaca_wire_symbol(&canon, None));
            }
        }
        if wire_syms.is_empty() {
            return Ok(Vec::new());
        }

        let data_base = self.data_base_url();
        let is_overnight =
            current_us_market_clock(ScheduleMode::Mode23_5).session_phase == "overnight";
        let mut merged = std::collections::BTreeMap::new();
        for chunk in wire_syms.chunks(25) {
            let mut chunk_quotes = self
                .fetch_alpaca_quotes_chunk(&data_base, chunk, None)
                .await;
            if is_overnight {
                // Best-effort Blue Ocean ATS overnight feed merge when available on the account.
                let boats_quotes = self
                    .fetch_alpaca_quotes_chunk(&data_base, chunk, Some("boats"))
                    .await;
                for (sym, bq) in boats_quotes {
                    let replace = match chunk_quotes.get(&sym) {
                        None => true,
                        Some(existing) => bq.timestamp_utc > existing.timestamp_utc,
                    };
                    if replace {
                        chunk_quotes.insert(sym, bq);
                    }
                }
            }
            merged.extend(chunk_quotes);
        }
        Ok(merged.into_values().collect())
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        let wire: AlpacaAccountWire = self
            .send_json::<(), _>(Method::GET, "/v2/account", None, false)
            .await?;
        map_alpaca_account(
            wire,
            &self.config.plugin_id,
            self.config.environment,
            &self.base_url,
        )
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let raw: Vec<AlpacaPositionWire> = self
            .send_json::<(), _>(Method::GET, "/v2/positions", None, false)
            .await?;
        map_alpaca_positions(raw)
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let status = filter
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("all");
        let limit = filter.limit.unwrap_or(100).clamp(1, 500);
        let mut path = format!(
            "/v2/orders?status={}&limit={limit}&direction=desc&nested=true",
            encode_segment(status)
        );
        if !filter.symbols.is_empty() {
            let wire_syms: Vec<String> = filter
                .symbols
                .iter()
                .map(|s| to_alpaca_wire_symbol(s, None))
                .collect();
            path.push_str(&format!("&symbols={}", encode_segment(&wire_syms.join(","))));
        }

        let raw: Vec<AlpacaOrderWire> = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        raw.into_iter()
            .map(|w| map_alpaca_order(w, &self.config.plugin_id))
            .collect()
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let page_size = filter.limit.unwrap_or(100).clamp(1, 100);
        let path = format!("/v2/account/activities/FILL?direction=desc&page_size={page_size}");
        let raw_json = self.send_raw_text(Method::GET, &path).await?;
        parse_alpaca_fills_json(&raw_json, &self.config.plugin_id, filter.symbol.as_deref())
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let wire_sym = to_alpaca_wire_symbol(symbol, None);
        if wire_sym.is_empty() {
            return Err(GatewayError::Validation("symbol must not be empty".to_string()));
        }
        let path = format!("/v2/assets/{}", encode_segment(&wire_sym));
        let wire: AlpacaAssetWire = self
            .send_json::<(), _>(Method::GET, &path, None, false)
            .await?;
        Ok(map_alpaca_asset(wire))
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let payload = build_alpaca_create_order_wire(request);
        let wire: AlpacaOrderWire = self
            .send_json(Method::POST, "/v2/orders", Some(&payload), true)
            .await?;
        map_alpaca_order(wire, &self.config.plugin_id)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "order_id must not be empty".to_string(),
            ));
        }
        let url = format!("{}/v2/orders/{}", self.base_url, encode_segment(clean));
        let secrets = self.secrets();
        let resp = self
            .http
            .delete(&url)
            .headers(self.auth_headers()?)
            .send()
            .await
            .map_err(|e| {
                GatewayError::Unavailable(redact_secrets(
                    &format!("Alpaca cancel transport error: {}", e.without_url()),
                    &secrets,
                ))
            })?;

        let status = resp.status();
        if status.is_success() || status == StatusCode::NO_CONTENT {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(self.map_http_error(status, &body, true))
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "order_id must not be empty".to_string(),
            ));
        }
        let payload = build_alpaca_replace_order_wire(request);
        let path = format!("/v2/orders/{}", encode_segment(clean));
        let wire: AlpacaOrderWire = self
            .send_json(Method::PATCH, &path, Some(&payload), true)
            .await?;
        map_alpaca_order(wire, &self.config.plugin_id)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let clean = client_order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "client_order_id must not be empty".to_string(),
            ));
        }
        let path = format!(
            "/v2/orders:by_client_order_id?client_order_id={}",
            encode_segment(clean)
        );
        match self
            .send_json::<(), AlpacaOrderWire>(Method::GET, &path, None, false)
            .await
        {
            Ok(wire) => Ok(Some(map_alpaca_order(wire, &self.config.plugin_id)?)),
            Err(GatewayError::NotFound(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn trade_updates_stream(&self) -> Option<TradeUpdatesStreamSpec> {
        let base = self.base_url.trim_end_matches('/');
        let ws_url = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}/stream")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}/stream")
        } else {
            return None;
        };
        Some(TradeUpdatesStreamSpec::Alpaca {
            plugin_id: self.config.plugin_id.clone(),
            ws_url,
            api_key: SecretString::new(self.config.credentials.api_key()),
            api_secret: SecretString::new(self.config.credentials.api_secret()),
        })
    }
}
