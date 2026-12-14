//! Async native Alpaca Trading API v2 client implementing [`BrokerPlugin`] by delegating
//! HTTP transport, authentication, error redaction, and endpoint calls to [`alpaca_markets::AlpacaClient`].

use crate::config::{to_alpaca_env, AlpacaPluginConfig};
use crate::wire::{
    build_alpaca_create_order_wire, build_alpaca_replace_order_wire, map_alpaca_account,
    map_alpaca_asset, map_alpaca_clock, map_alpaca_fills, map_alpaca_order, map_alpaca_positions,
    to_alpaca_wire_symbol, validate_alpaca_broker_order,
};
use alpaca_markets::{
    is_real_alpaca_host, AlpacaClient, AlpacaClientConfig, AlpacaError, ListFillActivitiesParams,
    ListOrdersParams, QueryOrderStatus, Quote, ALPACA_DATA_BASE_URL,
};
use async_trait::async_trait;
use chrono::SecondsFormat;
use gateway_core::{
    canonicalize_symbol, current_us_market_clock, is_occ_option_symbol, redact_secrets, Account,
    Asset, AssetClass, Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, LiveQuote,
    MarketClock, Order, OrderClass, OrderFilter, OrderRequest, OrderType, PluginCapabilities,
    Position, ReplaceOrderRequest, ScheduleMode, SecretString,
};
use gateway_plugin_sdk::{
    BrokerPlugin, CredentialFieldSpec, PluginMetadata, PluginTransport, TradeUpdatesStreamSpec,
    PLUGIN_PROTOCOL_VERSION,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Instant;

const CLOSED_BRACKET_RECOVERY_LIMIT: u16 = 500;
const CLOSED_BRACKET_SYMBOL_CHUNK: usize = 25;

#[derive(Default)]
struct SymbolOpenBracketState {
    wire_symbol: String,
    has_visible_bracket_stop: bool,
    has_visible_bracket_limit: bool,
    has_detached_bracket: bool,
    has_detached_oto: bool,
}

#[derive(Default)]
struct OpenOrderScan {
    seen_ids: BTreeSet<String>,
    open_bracket_ids: BTreeSet<String>,
    open_bracket_parent_ids: BTreeSet<String>,
    by_symbol: BTreeMap<String, SymbolOpenBracketState>,
}

fn scan_open_order_tree(ord: &Order, in_bracket_or_oto: bool, scan: &mut OpenOrderScan) {
    let clean_id = ord.id.trim();
    if !clean_id.is_empty() {
        scan.seen_ids.insert(clean_id.to_string());
    }
    let ord_is_bracket_or_oto = matches!(ord.order_class, OrderClass::Bracket | OrderClass::Oto);
    let effective_bracket_or_oto = in_bracket_or_oto || ord_is_bracket_or_oto;

    if !ord.status.is_terminal() {
        let canon_sym = canonicalize_symbol(&ord.symbol);
        if !canon_sym.is_empty() {
            let entry = scan.by_symbol.entry(canon_sym).or_default();
            if entry.wire_symbol.is_empty() {
                let wire = ord.broker_symbol.trim();
                entry.wire_symbol = if wire.is_empty() {
                    ord.symbol.trim().to_ascii_uppercase()
                } else {
                    wire.to_string()
                };
            }
            if effective_bracket_or_oto {
                match ord.order_type {
                    OrderType::Stop | OrderType::StopLimit => entry.has_visible_bracket_stop = true,
                    OrderType::Limit => entry.has_visible_bracket_limit = true,
                    _ => {}
                }
            }
            if ord_is_bracket_or_oto {
                if !clean_id.is_empty() {
                    scan.open_bracket_ids.insert(clean_id.to_string());
                }
                if let Some(pid) = ord
                    .parent_order_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    scan.open_bracket_parent_ids.insert(pid.to_string());
                }
                if ord.legs.is_empty() {
                    match ord.order_class {
                        OrderClass::Bracket => entry.has_detached_bracket = true,
                        OrderClass::Oto => entry.has_detached_oto = true,
                        _ => {}
                    }
                }
            }
        }
    }
    for leg in &ord.legs {
        scan_open_order_tree(leg, effective_bracket_or_oto, scan);
    }
}

fn collect_orphan_bracket_symbols(scan: &OpenOrderScan) -> Vec<String> {
    scan.by_symbol
        .values()
        .filter(|st| {
            !st.wire_symbol.is_empty()
                && (((st.has_detached_bracket || st.has_detached_oto)
                    && !st.has_visible_bracket_stop)
                    || (st.has_detached_bracket && !st.has_visible_bracket_limit))
        })
        .map(|st| st.wire_symbol.clone())
        .collect()
}

fn backfill_parent_order_ids(ord: &mut Order, backfills: &BTreeMap<String, String>) {
    if ord
        .parent_order_id
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        if let Some(pid) = backfills.get(ord.id.trim()) {
            ord.parent_order_id = Some(pid.clone());
        }
    }
    for leg in &mut ord.legs {
        backfill_parent_order_ids(leg, backfills);
    }
}

fn collect_recovered_bracket_legs(
    closed_parents: Vec<Order>,
    scan: &mut OpenOrderScan,
    parent_backfills: &mut BTreeMap<String, String>,
) -> Vec<Order> {
    let mut recovered = Vec::new();
    for parent in closed_parents {
        if !matches!(parent.order_class, OrderClass::Bracket | OrderClass::Oto)
            || parent.legs.is_empty()
        {
            continue;
        }
        let parent_id = parent.id.trim().to_string();
        let matched_open_ids: Vec<String> = parent
            .legs
            .iter()
            .filter_map(|leg| {
                let lid = leg.id.trim();
                (!lid.is_empty() && scan.open_bracket_ids.contains(lid)).then(|| lid.to_string())
            })
            .collect();
        let parent_matches_open = (!parent_id.is_empty()
            && scan.open_bracket_parent_ids.contains(&parent_id))
            || !matched_open_ids.is_empty();
        if !parent_matches_open {
            continue;
        }
        if !parent_id.is_empty() {
            for lid in matched_open_ids {
                parent_backfills
                    .entry(lid)
                    .or_insert_with(|| parent_id.clone());
            }
        }
        for mut leg in parent.legs {
            if leg.status.is_terminal() {
                continue;
            }
            let leg_id = leg.id.trim().to_string();
            if leg_id.is_empty() || !scan.seen_ids.insert(leg_id) {
                continue;
            }
            if leg
                .parent_order_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
                && !parent_id.is_empty()
            {
                leg.parent_order_id = Some(parent_id.clone());
            }
            recovered.push(leg);
        }
    }
    recovered
}

/// Built-in Alpaca Trading API v2 plugin backed by [`alpaca_markets::AlpacaClient`].
pub struct AlpacaPlugin {
    config: AlpacaPluginConfig,
    base_url: String,
    client: AlpacaClient,
}

impl fmt::Debug for AlpacaPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpacaPlugin")
            .field("config", &self.config)
            .field("base_url", &self.base_url)
            .finish()
    }
}

fn parse_non_transient_4xx(msg: &str) -> Option<u16> {
    let rest = msg.strip_prefix("HTTP ")?;
    let code_str = rest.split_whitespace().next()?;
    let code = code_str.parse::<u16>().ok()?;
    if (400..500).contains(&code) && !matches!(code, 408 | 429) {
        Some(code)
    } else {
        None
    }
}

fn map_alpaca_error(err: AlpacaError, secrets: &[&str]) -> GatewayError {
    match err {
        AlpacaError::Auth(m) => GatewayError::Auth(redact_secrets(&m, secrets)),
        AlpacaError::LiveExecutionLocked(m) => {
            GatewayError::LiveExecutionLocked(redact_secrets(&m, secrets))
        }
        AlpacaError::InvalidEndpoint(m) => {
            GatewayError::InvalidEndpoint(redact_secrets(&m, secrets))
        }
        AlpacaError::Validation(m) => GatewayError::Validation(redact_secrets(&m, secrets)),
        AlpacaError::NotFound(m) => GatewayError::NotFound(redact_secrets(&m, secrets)),
        AlpacaError::Parse(m) => GatewayError::Parse(redact_secrets(&m, secrets)),
        AlpacaError::RateLimited { message, .. } => {
            GatewayError::Unavailable(redact_secrets(&message, secrets))
        }
        AlpacaError::OrderRejected { status, message } => GatewayError::OrderRejected {
            status,
            message: redact_secrets(&message, secrets),
        },
        AlpacaError::Http(m) => {
            let clean = redact_secrets(&m, secrets);
            if let Some(status) = parse_non_transient_4xx(&clean) {
                GatewayError::OrderRejected {
                    status,
                    message: clean,
                }
            } else {
                GatewayError::Unavailable(clean)
            }
        }
    }
}

fn map_alpaca_quote(canon: String, q: Quote) -> Option<LiveQuote> {
    let bid_price = FixedDecimal::from_f64_checked(q.bid_price)
        .ok()
        .filter(|p| p.is_positive());
    let ask_price = FixedDecimal::from_f64_checked(q.ask_price)
        .ok()
        .filter(|p| p.is_positive());
    let timestamp_utc = Some(q.timestamp.to_rfc3339_opts(SecondsFormat::AutoSi, true));
    if bid_price.is_none() && ask_price.is_none() && timestamp_utc.is_none() {
        return None;
    }
    let two = FixedDecimal::from_i64(2).unwrap();
    let last_price = match (bid_price, ask_price) {
        (Some(b), Some(a)) if a >= b => b.checked_add(a).and_then(|s| s.checked_div(two)).ok(),
        (Some(b), None) => Some(b),
        (None, Some(a)) => Some(a),
        _ => None,
    };
    Some(LiveQuote {
        symbol: canon,
        bid_price,
        ask_price,
        last_price,
        timestamp_utc,
    })
}

impl AlpacaPlugin {
    pub fn new(config: AlpacaPluginConfig) -> Result<Self, GatewayError> {
        let base_url = config.validate()?;
        let data_base_url = if is_real_alpaca_host(&base_url) {
            ALPACA_DATA_BASE_URL.to_string()
        } else {
            base_url.clone()
        };
        let creds = config
            .credentials
            .to_alpaca_credentials(config.environment)?;
        let secrets = [
            config.credentials.api_key(),
            config.credentials.api_secret(),
        ];
        let mut alpaca_cfg = AlpacaClientConfig::for_environment(
            to_alpaca_env(config.environment),
            creds,
            config.environment.is_live(),
        );
        alpaca_cfg.trading_base_url = base_url.clone();
        alpaca_cfg.data_base_url = data_base_url;
        alpaca_cfg.allow_loopback_http = config.allow_loopback_http;
        alpaca_cfg.connect_timeout = config.connect_timeout;
        alpaca_cfg.request_timeout = config.request_timeout;

        let client = AlpacaClient::new(alpaca_cfg).map_err(|e| map_alpaca_error(e, &secrets))?;
        Ok(Self {
            config,
            base_url,
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn data_base_url(&self) -> String {
        self.client.data_base_url().to_string()
    }

    fn secrets(&self) -> [&str; 2] {
        [
            self.config.credentials.api_key(),
            self.config.credentials.api_secret(),
        ]
    }

    async fn fetch_alpaca_quotes_chunk(
        &self,
        symbols: &[String],
        feed: Option<&str>,
    ) -> BTreeMap<String, LiveQuote> {
        let refs: Vec<&str> = symbols.iter().map(String::as_str).collect();
        let Ok(quotes) = self.client.get_stock_latest_quotes(&refs, feed).await else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (sym, q) in quotes {
            let canon = canonicalize_symbol(&sym);
            if canon.is_empty() {
                continue;
            }
            if let Some(live) = map_alpaca_quote(canon.clone(), q) {
                out.insert(canon, live);
            }
        }
        out
    }
    /// Recover active `held` bracket/OTO legs that Alpaca omits from `GET /v2/orders?status=open`
    /// once the entry parent order has reached `filled` and moved under `status=closed`.
    async fn recover_held_bracket_legs(&self, orders: &mut Vec<Order>) -> Result<(), GatewayError> {
        let mut scan = OpenOrderScan::default();
        for ord in orders.iter() {
            scan_open_order_tree(ord, false, &mut scan);
        }
        let orphan_syms = collect_orphan_bracket_symbols(&scan);
        if orphan_syms.is_empty() {
            return Ok(());
        }

        let secrets = self.secrets();
        let mut parent_backfills = BTreeMap::new();
        for chunk in orphan_syms.chunks(CLOSED_BRACKET_SYMBOL_CHUNK) {
            let closed_params = ListOrdersParams {
                status: QueryOrderStatus::Closed,
                limit: CLOSED_BRACKET_RECOVERY_LIMIT,
                after: None,
                until: None,
                direction: Some("desc".to_string()),
                nested: true,
                symbols: chunk.to_vec(),
            };
            let raw_closed = self
                .client
                .list_orders(&closed_params)
                .await
                .map_err(|e| map_alpaca_error(e, &secrets))?;
            let closed_parents = raw_closed
                .into_iter()
                .map(|w| map_alpaca_order(w, &self.config.plugin_id))
                .collect::<Result<Vec<_>, _>>()?;
            orders.extend(collect_recovered_bracket_legs(
                closed_parents,
                &mut scan,
                &mut parent_backfills,
            ));
        }
        if !parent_backfills.is_empty() {
            for ord in orders.iter_mut() {
                backfill_parent_order_ids(ord, &parent_backfills);
            }
        }
        Ok(())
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
        let secrets = self.secrets();
        let wire = self
            .client
            .get_clock()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_clock(wire)
    }

    async fn get_latest_quotes(&self, symbols: &[String]) -> Result<Vec<LiveQuote>, GatewayError> {
        let mut canon_syms: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in symbols {
            let canon = canonicalize_symbol(raw);
            if canon.is_empty() || is_occ_option_symbol(&canon) {
                continue;
            }
            if seen.insert(canon.clone()) {
                canon_syms.push(canon);
            }
        }
        if canon_syms.is_empty() {
            return Ok(Vec::new());
        }

        let is_overnight =
            current_us_market_clock(ScheduleMode::Mode23_5).session_phase == "overnight";
        let mut merged = BTreeMap::new();
        for chunk in canon_syms.chunks(25) {
            let mut chunk_quotes = self.fetch_alpaca_quotes_chunk(chunk, None).await;
            if is_overnight {
                // Best-effort Blue Ocean ATS overnight feed merge when available on the account.
                let boats_quotes = self.fetch_alpaca_quotes_chunk(chunk, Some("boats")).await;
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
        let secrets = self.secrets();
        let wire = self
            .client
            .get_account()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_account(
            wire,
            &self.config.plugin_id,
            self.config.environment,
            &self.base_url,
        )
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let secrets = self.secrets();
        let raw = self
            .client
            .list_positions()
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_positions(raw)
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let status = match filter
            .status
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("open") => QueryOrderStatus::Open,
            Some("closed") => QueryOrderStatus::Closed,
            _ => QueryOrderStatus::All,
        };
        let params = ListOrdersParams {
            status,
            limit: filter.limit.unwrap_or(100).clamp(1, 500) as u16,
            after: None,
            until: None,
            direction: Some("desc".to_string()),
            nested: true,
            symbols: filter.symbols.clone(),
        };
        let secrets = self.secrets();
        let raw = self
            .client
            .list_orders(&params)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        let mut orders: Vec<Order> = raw
            .into_iter()
            .map(|w| map_alpaca_order(w, &self.config.plugin_id))
            .collect::<Result<Vec<_>, _>>()?;
        if status == QueryOrderStatus::Open {
            self.recover_held_bracket_legs(&mut orders).await?;
        }
        Ok(orders)
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let params = ListFillActivitiesParams {
            direction: Some("desc".to_string()),
            page_size: Some(filter.limit.unwrap_or(100).clamp(1, 100) as u16),
            ..ListFillActivitiesParams::default()
        };
        let secrets = self.secrets();
        let raw = self
            .client
            .list_fill_activities(&params)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_fills(raw, &self.config.plugin_id, filter.symbol.as_deref())
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let wire_sym = to_alpaca_wire_symbol(symbol, None);
        if wire_sym.is_empty() {
            return Err(GatewayError::Validation(
                "symbol must not be empty".to_string(),
            ));
        }
        let secrets = self.secrets();
        let wire = self
            .client
            .get_asset(&wire_sym)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        Ok(map_alpaca_asset(wire))
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        self.config
            .live_locks
            .validate(self.config.environment, self.config.environment)?;
        let payload = build_alpaca_create_order_wire(request);
        let secrets = self.secrets();
        let wire = self
            .client
            .submit_order(&payload)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
        map_alpaca_order(wire, &self.config.plugin_id)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let clean = order_id.trim();
        if clean.is_empty() {
            return Err(GatewayError::Validation(
                "order_id must not be empty".to_string(),
            ));
        }
        let secrets = self.secrets();
        self.client
            .cancel_order(clean)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))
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
        let secrets = self.secrets();
        let wire = self
            .client
            .replace_order(clean, &payload)
            .await
            .map_err(|e| map_alpaca_error(e, &secrets))?;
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
        let secrets = self.secrets();
        match self.client.get_order_by_client_id(clean).await {
            Ok(wire) => Ok(Some(map_alpaca_order(wire, &self.config.plugin_id)?)),
            Err(AlpacaError::NotFound(_)) => Ok(None),
            Err(other) => Err(map_alpaca_error(other, &secrets)),
        }
    }

    fn trade_updates_stream(&self) -> Option<TradeUpdatesStreamSpec> {
        let base = self.base_url.trim_end_matches('/');
        let ws_url = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}/stream")
        } else {
            let rest = base.strip_prefix("http://")?;
            format!("ws://{rest}/stream")
        };
        Some(TradeUpdatesStreamSpec::Alpaca {
            plugin_id: self.config.plugin_id.clone(),
            ws_url,
            api_key: SecretString::new(self.config.credentials.api_key()),
            api_secret: SecretString::new(self.config.credentials.api_secret()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_alpaca_errors_and_redacts_secrets() {
        let key_canary = "PKTESTKEY00000000";
        let sec_canary = "example-alpaca-val-0000";
        let secrets = [key_canary, sec_canary];
        let err = map_alpaca_error(
            AlpacaError::Auth(format!("bad key {key_canary} / {sec_canary}")),
            &secrets,
        );
        assert!(matches!(err, GatewayError::Auth(_)));
        let msg = err.to_string();
        assert!(!msg.contains(key_canary));
        assert!(!msg.contains(sec_canary));

        assert!(matches!(
            map_alpaca_error(
                AlpacaError::RateLimited {
                    retry_after_secs: Some(5),
                    message: "HTTP 429 rate limited".to_string(),
                },
                &secrets,
            ),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(AlpacaError::Http("HTTP 408 timeout".to_string()), &secrets),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(AlpacaError::Http("HTTP 503 upstream".to_string()), &secrets),
            GatewayError::Unavailable(_)
        ));
        assert!(matches!(
            map_alpaca_error(
                AlpacaError::Http("HTTP 422 on GET /v2/orders: invalid".to_string()),
                &secrets
            ),
            GatewayError::OrderRejected { status: 422, .. }
        ));
    }
}
