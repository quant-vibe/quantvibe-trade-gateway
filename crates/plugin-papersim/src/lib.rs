//! Deterministic local paper-trading simulator implementing [`BrokerPlugin`].
//!
//! Designed for zero-key dry runs, CI conformance suites, and offline strategy verification.
//! Fully honors canonical US share-class normalization (`BRK.B` <-> `BRK-B`, `BF.B` <-> `BF-B`),
//! idempotent `client_order_id` deduplication, order replacement, cancellation, and fill accounting.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gateway_core::types::mask_account_label;
use gateway_core::{
    canonicalize_symbol, evaluate_us_market_clock, is_occ_option_symbol, to_dot_share_class_symbol,
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, LiveQuote, MarketClock, Order, OrderFilter, OrderRequest, OrderSide, OrderStatus,
    OrderType, PluginCapabilities, Position, ReplaceOrderRequest, ScheduleMode, TimeInForce,
};
use gateway_plugin_sdk::{BrokerPlugin, PluginMetadata, PluginTransport, PLUGIN_PROTOCOL_VERSION};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Debug)]
struct PaperSimState {
    account_id: String,
    cash: FixedDecimal,
    positions: BTreeMap<String, Position>,
    orders: BTreeMap<String, Order>,
    client_id_index: BTreeMap<String, String>,
    fills: Vec<Fill>,
    mark_prices: BTreeMap<String, FixedDecimal>,
    overnight_overrides: BTreeMap<String, bool>,
    clock_override: Option<DateTime<Utc>>,
    schedule_mode: ScheduleMode,
}

/// Deterministic zero-key local paper broker simulator.
pub struct PaperSimPlugin {
    plugin_id: String,
    has_clock_override: AtomicBool,
    state: Mutex<PaperSimState>,
}

impl Default for PaperSimPlugin {
    fn default() -> Self {
        Self::new(FixedDecimal::from_i64(100_000).unwrap())
    }
}

impl PaperSimPlugin {
    pub fn new(initial_cash: FixedDecimal) -> Self {
        Self::with_id("papersim", initial_cash)
    }

    pub fn with_id(plugin_id: impl Into<String>, initial_cash: FixedDecimal) -> Self {
        let mut mark_prices = BTreeMap::new();
        for (sym, px) in [
            ("AAPL", "225.00"),
            ("MSFT", "420.00"),
            ("NVDA", "135.00"),
            ("SPY", "580.00"),
            ("BRK-B", "450.00"),
            ("BF-B", "42.50"),
            ("SHY", "82.50"),
            ("V", "310.00"),
            ("XLP", "81.00"),
            ("SOXL", "32.00"),
        ] {
            mark_prices.insert(sym.to_string(), FixedDecimal::from_str_exact(px).unwrap());
        }
        Self {
            plugin_id: plugin_id.into(),
            has_clock_override: AtomicBool::new(false),
            state: Mutex::new(PaperSimState {
                account_id: "PAPERSIM-0001".to_string(),
                cash: initial_cash,
                positions: BTreeMap::new(),
                orders: BTreeMap::new(),
                client_id_index: BTreeMap::new(),
                fills: Vec::new(),
                mark_prices,
                overnight_overrides: BTreeMap::new(),
                clock_override: None,
                schedule_mode: ScheduleMode::Mode23_5,
            }),
        }
    }

    /// Configure whether a symbol is tradable during US overnight sessions (canonicalized across `BRK.B` <-> `BRK-B`).
    pub async fn set_overnight_tradable(&self, symbol: &str, tradable: bool) {
        let canon = canonicalize_symbol(symbol);
        self.state
            .lock()
            .await
            .overnight_overrides
            .insert(canon, tradable);
    }

    /// Inject a deterministic UTC clock timestamp for tests (or `None` to revert to `Utc::now()`).
    pub async fn set_clock_utc(&self, now: Option<DateTime<Utc>>) {
        let mut st = self.state.lock().await;
        st.clock_override = now;
        self.has_clock_override
            .store(now.is_some(), Ordering::Release);
    }

    /// Configure the US market schedule mode evaluated by `get_clock()` (defaults to `23_5`).
    pub async fn set_schedule_mode(&self, mode: ScheduleMode) {
        self.state.lock().await.schedule_mode = mode;
    }

    /// Seed or update a deterministic mark price (canonicalized across `BRK.B` <-> `BRK-B`).
    pub async fn set_mark_price(&self, symbol: &str, price: FixedDecimal) {
        let canon = canonicalize_symbol(symbol);
        let mut st = self.state.lock().await;
        st.mark_prices.insert(canon.clone(), price);
        if let Some(pos) = st.positions.get_mut(&canon) {
            let mult = if pos.asset_class == AssetClass::UsOption {
                FixedDecimal::HUNDRED
            } else {
                FixedDecimal::ONE
            };
            pos.current_price = price;
            if let Ok(mv) = pos.qty.checked_mul(price).and_then(|v| v.checked_mul(mult)) {
                pos.market_value = mv;
                if let Ok(basis) = pos
                    .qty
                    .checked_mul(pos.avg_entry_price)
                    .and_then(|v| v.checked_mul(mult))
                {
                    pos.unrealized_pl = mv.checked_sub(basis).unwrap_or(FixedDecimal::ZERO);
                }
            }
        }
    }

    /// Seed an existing position directly for testing policy checks and closing orders.
    pub async fn seed_position(&self, mut pos: Position) {
        let canon = canonicalize_symbol(&pos.symbol);
        pos.symbol = canon.clone();
        let mut st = self.state.lock().await;
        st.mark_prices.insert(canon.clone(), pos.current_price);
        st.positions.insert(canon, pos);
    }

    /// Seed a historical fill (for testing fill-watcher startup priming and deduplication).
    pub async fn seed_historical_fill(&self, fill: Fill) {
        let mut st = self.state.lock().await;
        st.fills.push(fill);
    }

    /// Simulate filling a resting open order at `fill_price` (for testing delayed fills).
    pub async fn trigger_fill_resting_order(
        &self,
        order_id: &str,
        fill_price: FixedDecimal,
    ) -> Result<Fill, GatewayError> {
        let mut st = self.state.lock().await;
        let now = st.clock_override.unwrap_or_else(Utc::now).to_rfc3339();
        let (symbol, broker_symbol, asset_class, side, qty, client_order_id) = {
            let ord = st.orders.get_mut(order_id).ok_or_else(|| {
                GatewayError::NotFound(format!("order {order_id:?} not found"))
            })?;
            if ord.status.is_terminal() {
                return Err(GatewayError::Conflict(format!(
                    "order {order_id:?} is already terminal ({})",
                    ord.raw_status
                )));
            }
            let qty = ord.qty.unwrap_or(FixedDecimal::ONE);
            ord.filled_qty = qty;
            ord.filled_avg_price = Some(fill_price);
            ord.status = OrderStatus::Filled;
            ord.raw_status = "filled".to_string();
            ord.filled_at_utc = Some(now.clone());
            (
                ord.symbol.clone(),
                ord.broker_symbol.clone(),
                ord.asset_class.clone(),
                ord.side,
                qty,
                ord.client_order_id.clone(),
            )
        };
        let is_opt = asset_class == AssetClass::UsOption;
        let mult = if is_opt {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };
        let cash_delta = qty
            .checked_mul(fill_price)
            .and_then(|v| v.checked_mul(mult))
            .unwrap_or(FixedDecimal::ZERO);
        match side {
            OrderSide::Buy => {
                st.cash = st.cash.checked_sub(cash_delta).unwrap_or(st.cash);
            }
            OrderSide::Sell => {
                st.cash = st.cash.checked_add(cash_delta).unwrap_or(st.cash);
            }
        }
        let signed_delta = match side {
            OrderSide::Buy => qty,
            OrderSide::Sell => qty.checked_neg().unwrap_or(FixedDecimal::ZERO),
        };
        let prev_qty = st
            .positions
            .get(&symbol)
            .map(|p| p.qty)
            .unwrap_or(FixedDecimal::ZERO);
        let new_qty = prev_qty.checked_add(signed_delta).unwrap_or(prev_qty);
        if new_qty.is_zero() {
            st.positions.remove(&symbol);
        } else {
            let mv = new_qty
                .checked_mul(fill_price)
                .and_then(|v| v.checked_mul(mult))
                .unwrap_or(FixedDecimal::ZERO);
            st.positions.insert(
                symbol.clone(),
                Position {
                    symbol: symbol.clone(),
                    broker_symbol: broker_symbol.clone(),
                    asset_class,
                    qty: new_qty,
                    avg_entry_price: fill_price,
                    current_price: fill_price,
                    market_value: mv,
                    unrealized_pl: FixedDecimal::ZERO,
                    cost_basis: Some(mv),
                },
            );
        }
        let fill = Fill {
            id: format!("fill-{}", Uuid::new_v4()),
            order_id: order_id.to_string(),
            client_order_id: Some(client_order_id),
            plugin_id: self.plugin_id.clone(),
            symbol,
            broker_symbol,
            side,
            qty,
            price: fill_price,
            executed_at_utc: now,
        };
        st.fills.push(fill.clone());
        Ok(fill)
    }
}

#[async_trait]
impl BrokerPlugin for PaperSimPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.plugin_id.clone(),
            name: "PaperSim Local Simulator".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Deterministic zero-key local paper-trading simulator for dry runs and testing".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_live: false,
                supports_equities: true,
                supports_options: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                supports_order_replace: true,
            },
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.plugin_id.clone(),
            environment: ExecutionEnvironment::Paper,
            message: "PaperSim ready (deterministic local paper engine)".to_string(),
            latency_ms: Some(0),
        })
    }

    fn format_symbol(&self, symbol: &str, _asset_class: Option<&AssetClass>) -> String {
        canonicalize_symbol(symbol)
    }

    fn validate_broker_order(
        &self,
        request: &OrderRequest,
        _account: &Account,
        asset: Option<&Asset>,
    ) -> Result<OrderRequest, GatewayError> {
        let is_opt = matches!(request.asset_class, Some(AssetClass::UsOption))
            || is_occ_option_symbol(&request.symbol)
            || asset.is_some_and(|a| a.asset_class == AssetClass::UsOption);
        if request.order_class == gateway_core::OrderClass::Bracket {
            if is_opt {
                return Err(GatewayError::Validation(
                    "PaperSim does not support order_class=bracket on options orders".to_string(),
                ));
            }
            if request.extended_hours {
                return Err(GatewayError::Validation(
                    "PaperSim bracket orders do not support extended_hours=true".to_string(),
                ));
            }
            if !matches!(request.time_in_force, TimeInForce::Day | TimeInForce::Gtc) {
                return Err(GatewayError::Validation(
                    "PaperSim bracket orders require time_in_force=day or gtc".to_string(),
                ));
            }
            if !request
                .qty
                .is_some_and(|q| q.is_positive() && q.is_whole_integer())
                || request.notional.is_some()
            {
                return Err(GatewayError::Validation(
                    "PaperSim bracket orders require whole-share integer qty >= 1".to_string(),
                ));
            }
            if request.take_profit.is_none() || request.stop_loss.is_none() {
                return Err(GatewayError::Validation(
                    "PaperSim bracket orders require both take_profit and stop_loss legs"
                        .to_string(),
                ));
            }
        }
        if request.extended_hours {
            if is_opt {
                return Err(GatewayError::Validation(
                    "PaperSim does not support extended_hours on options orders".to_string(),
                ));
            }
            if request.order_class != gateway_core::OrderClass::Simple {
                return Err(GatewayError::Validation(format!(
                    "PaperSim order_class={} does not support extended_hours=true",
                    request.order_class.as_str()
                )));
            }
            if request.order_type != OrderType::Limit || request.time_in_force != TimeInForce::Day {
                return Err(GatewayError::Validation(
                    "PaperSim extended_hours orders require order_type=limit and time_in_force=day"
                        .to_string(),
                ));
            }
            if !request
                .qty
                .is_some_and(|q| q.is_positive() && q.is_whole_integer())
                || request.notional.is_some()
            {
                return Err(GatewayError::Validation(
                    "PaperSim extended_hours orders require whole-share integer qty".to_string(),
                ));
            }
        }
        Ok(request.clone())
    }

    fn has_explicit_clock_override(&self) -> bool {
        self.has_clock_override.load(Ordering::Acquire)
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        let st = self.state.lock().await;
        let now = st.clock_override.unwrap_or_else(Utc::now);
        Ok(evaluate_us_market_clock(now, st.schedule_mode))
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        let st = self.state.lock().await;
        let mut pos_mv = FixedDecimal::ZERO;
        for p in st.positions.values() {
            pos_mv = pos_mv.checked_add(p.market_value).unwrap_or(pos_mv);
        }
        let equity = st.cash.checked_add(pos_mv).unwrap_or(st.cash);
        Ok(Account {
            plugin_id: self.plugin_id.clone(),
            environment: ExecutionEnvironment::Paper,
            account_id: st.account_id.clone(),
            account_label: mask_account_label(&st.account_id),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: st.cash,
            buying_power: st.cash.max_val(FixedDecimal::ZERO),
            equity,
            non_marginable_buying_power: Some(st.cash.max_val(FixedDecimal::ZERO)),
            last_equity: Some(equity),
            options_trading_level: 2,
            shorting_enabled: true,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let st = self.state.lock().await;
        Ok(st.positions.values().cloned().collect())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let st = self.state.lock().await;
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

        let mut out: Vec<Order> = st
            .orders
            .values()
            .filter(|o| match status_filter.as_str() {
                "open" => !o.status.is_terminal(),
                "closed" => o.status.is_terminal(),
                _ => true,
            })
            .filter(|o| sym_filters.is_empty() || sym_filters.contains(&o.symbol))
            .cloned()
            .collect();
        out.reverse();
        if let Some(limit) = filter.limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let st = self.state.lock().await;
        let target = filter.symbol.as_deref().map(canonicalize_symbol);
        let mut out: Vec<Fill> = st
            .fills
            .iter()
            .rev()
            .filter(|f| match &target {
                None => true,
                Some(t) => &f.symbol == t,
            })
            .cloned()
            .collect();
        if let Some(limit) = filter.limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let canon = canonicalize_symbol(symbol);
        if canon.is_empty() {
            return Err(GatewayError::Validation("symbol must not be empty".to_string()));
        }
        let is_opt = is_occ_option_symbol(&canon);
        let broker_symbol = if is_opt {
            canon.clone()
        } else {
            to_dot_share_class_symbol(&canon)
        };
        let overnight_tradable = if is_opt {
            false
        } else {
            self.state
                .lock()
                .await
                .overnight_overrides
                .get(&canon)
                .copied()
                .unwrap_or(true)
        };
        Ok(Asset {
            symbol: canon.clone(),
            broker_symbol,
            asset_class: if is_opt {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            },
            name: format!("{canon} (PaperSim)"),
            exchange: "SIM".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: !is_opt,
            shortable: !is_opt,
            easy_to_borrow: !is_opt,
            fractionable: !is_opt,
            overnight_tradable,
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        let mut st = self.state.lock().await;

        // Idempotent client_order_id check.
        if let Some(existing_id) = st.client_id_index.get(&request.client_order_id) {
            if let Some(existing) = st.orders.get(existing_id) {
                return Ok(existing.clone());
            }
        }

        let canon = canonicalize_symbol(&request.symbol);
        let is_opt = matches!(request.asset_class, Some(AssetClass::UsOption))
            || is_occ_option_symbol(&canon);
        let asset_class = if is_opt {
            AssetClass::UsOption
        } else {
            request
                .asset_class
                .clone()
                .unwrap_or(AssetClass::UsEquity)
        };
        let broker_symbol = if is_opt {
            canon.clone()
        } else {
            to_dot_share_class_symbol(&canon)
        };

        let mark = st
            .mark_prices
            .get(&canon)
            .copied()
            .or(request.reference_price)
            .or(request.limit_price)
            .or(request.stop_price)
            .unwrap_or_else(|| FixedDecimal::from_i64(100).unwrap());

        let qty = match (request.qty, request.notional) {
            (Some(q), _) => q,
            (None, Some(n)) => n.checked_div(mark).map_err(|e| {
                GatewayError::Validation(format!("cannot derive qty from notional: {e}"))
            })?,
            (None, None) => {
                return Err(GatewayError::Validation(
                    "order requires qty or notional".to_string(),
                ));
            }
        };

        let now = st.clock_override.unwrap_or_else(Utc::now).to_rfc3339();
        let order_id = format!("sim-{}", Uuid::new_v4());

        // Market orders and marketable limit orders fill immediately; passive limit/stop orders rest.
        let fills_now = match request.order_type {
            OrderType::Market => true,
            OrderType::Limit => match (request.side, request.limit_price) {
                (OrderSide::Buy, Some(lim)) => lim >= mark,
                (OrderSide::Sell, Some(lim)) => lim <= mark,
                _ => false,
            },
            OrderType::Stop | OrderType::StopLimit | OrderType::TrailingStop => false,
        };

        let mut order = Order {
            id: order_id.clone(),
            client_order_id: request.client_order_id.clone(),
            plugin_id: self.plugin_id.clone(),
            symbol: canon.clone(),
            broker_symbol: broker_symbol.clone(),
            asset_class: asset_class.clone(),
            side: request.side,
            order_type: request.order_type,
            order_class: request.order_class,
            time_in_force: request.time_in_force,
            qty: Some(qty),
            notional: request.notional,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: request.limit_price,
            stop_price: request.stop_price,
            extended_hours: request.extended_hours,
            status: OrderStatus::Submitted,
            raw_status: "accepted".to_string(),
            position_intent: request.position_intent,
            submitted_at_utc: Some(now.clone()),
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        };

        if fills_now {
            let mult = if is_opt {
                FixedDecimal::HUNDRED
            } else {
                FixedDecimal::ONE
            };
            let fill_px = mark;
            let cash_delta = qty
                .checked_mul(fill_px)
                .and_then(|v| v.checked_mul(mult))
                .map_err(|e| GatewayError::OrderRejected {
                    status: 422,
                    message: format!("notional overflow: {e}"),
                })?;

            match request.side {
                OrderSide::Buy => {
                    st.cash = st.cash.checked_sub(cash_delta).map_err(|e| {
                        GatewayError::OrderRejected {
                            status: 422,
                            message: format!("cash underflow: {e}"),
                        }
                    })?;
                }
                OrderSide::Sell => {
                    st.cash = st.cash.checked_add(cash_delta).map_err(|e| {
                        GatewayError::OrderRejected {
                            status: 422,
                            message: format!("cash overflow: {e}"),
                        }
                    })?;
                }
            }

            let signed_delta = match request.side {
                OrderSide::Buy => qty,
                OrderSide::Sell => qty.checked_neg().unwrap_or(FixedDecimal::ZERO),
            };

            let prev_qty = st
                .positions
                .get(&canon)
                .map(|p| p.qty)
                .unwrap_or(FixedDecimal::ZERO);
            let new_qty = prev_qty.checked_add(signed_delta).unwrap_or(prev_qty);
            if new_qty.is_zero() {
                st.positions.remove(&canon);
            } else {
                let prev_avg = st
                    .positions
                    .get(&canon)
                    .map(|p| p.avg_entry_price)
                    .unwrap_or(fill_px);
                let new_avg = if (prev_qty.is_positive() && signed_delta.is_positive())
                    || (prev_qty.is_negative() && signed_delta.is_negative())
                {
                    let prev_cost = prev_qty.abs().unwrap_or(FixedDecimal::ZERO).checked_mul(prev_avg);
                    let add_cost = qty.checked_mul(fill_px);
                    match (prev_cost, add_cost, new_qty.abs()) {
                        (Ok(pc), Ok(ac), Ok(nq)) if nq.is_positive() => {
                            pc.checked_add(ac).and_then(|t| t.checked_div(nq)).unwrap_or(fill_px)
                        }
                        _ => fill_px,
                    }
                } else {
                    if prev_qty.is_zero() {
                        fill_px
                    } else {
                        prev_avg
                    }
                };
                let mv = new_qty
                    .checked_mul(fill_px)
                    .and_then(|v| v.checked_mul(mult))
                    .unwrap_or(FixedDecimal::ZERO);
                let basis = new_qty
                    .checked_mul(new_avg)
                    .and_then(|v| v.checked_mul(mult))
                    .unwrap_or(FixedDecimal::ZERO);
                st.positions.insert(
                    canon.clone(),
                    Position {
                        symbol: canon.clone(),
                        broker_symbol: broker_symbol.clone(),
                        asset_class,
                        qty: new_qty,
                        avg_entry_price: new_avg,
                        current_price: fill_px,
                        market_value: mv,
                        unrealized_pl: mv.checked_sub(basis).unwrap_or(FixedDecimal::ZERO),
                        cost_basis: Some(basis),
                    },
                );
            }

            order.filled_qty = qty;
            order.filled_avg_price = Some(fill_px);
            order.status = OrderStatus::Filled;
            order.raw_status = "filled".to_string();
            order.filled_at_utc = Some(now.clone());

            st.fills.push(Fill {
                id: format!("fill-{}", Uuid::new_v4()),
                order_id: order_id.clone(),
                client_order_id: Some(request.client_order_id.clone()),
                plugin_id: self.plugin_id.clone(),
                symbol: canon,
                broker_symbol,
                side: request.side,
                qty,
                price: fill_px,
                executed_at_utc: now,
            });
        }

        st.client_id_index
            .insert(request.client_order_id.clone(), order_id.clone());
        st.orders.insert(order_id, order.clone());
        Ok(order)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let mut st = self.state.lock().await;
        let ord = st
            .orders
            .get_mut(order_id)
            .ok_or_else(|| GatewayError::NotFound(format!("order {order_id:?} not found")))?;
        if ord.status.is_terminal() {
            return Err(GatewayError::Conflict(format!(
                "order {order_id:?} is already terminal ({})",
                ord.raw_status
            )));
        }
        ord.status = OrderStatus::Canceled;
        ord.raw_status = "canceled".to_string();
        Ok(())
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        let mut st = self.state.lock().await;
        let now_utc = st.clock_override.unwrap_or_else(Utc::now).to_rfc3339();
        let existing = st
            .orders
            .get_mut(order_id)
            .ok_or_else(|| GatewayError::NotFound(format!("order {order_id:?} not found")))?;
        if existing.status.is_terminal() {
            return Err(GatewayError::Conflict(format!(
                "cannot replace terminal order {order_id:?}"
            )));
        }
        existing.status = OrderStatus::Canceled;
        existing.raw_status = "replaced".to_string();

        let mut replacement = existing.clone();
        let new_id = format!("sim-{}", Uuid::new_v4());
        replacement.id = new_id.clone();
        if let Some(q) = request.qty {
            replacement.qty = Some(q);
        }
        if let Some(tif) = request.time_in_force {
            replacement.time_in_force = tif;
        }
        if let Some(lp) = request.effective_limit_price() {
            replacement.limit_price = Some(lp);
        }
        if let Some(sp) = request.stop_price {
            replacement.stop_price = Some(sp);
        }
        if let Some(ref cid) = request.client_order_id {
            replacement.client_order_id = cid.clone();
        }
        replacement.status = OrderStatus::Submitted;
        replacement.raw_status = "accepted".to_string();
        replacement.submitted_at_utc = Some(now_utc);

        st.client_id_index
            .insert(replacement.client_order_id.clone(), new_id.clone());
        st.orders.insert(new_id, replacement.clone());
        Ok(replacement)
    }

    async fn get_latest_quotes(&self, symbols: &[String]) -> Result<Vec<LiveQuote>, GatewayError> {
        let st = self.state.lock().await;
        let ts = st.clock_override.unwrap_or_else(Utc::now).to_rfc3339();
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in symbols {
            let canon = canonicalize_symbol(raw);
            if canon.is_empty() || !seen.insert(canon.clone()) {
                continue;
            }
            let price = st
                .mark_prices
                .get(&canon)
                .copied()
                .or_else(|| st.positions.get(&canon).map(|p| p.current_price));
            if let Some(px) = price.filter(|p| p.is_positive()) {
                out.push(LiveQuote {
                    symbol: canon,
                    bid_price: Some(px),
                    ask_price: Some(px),
                    last_price: Some(px),
                    timestamp_utc: Some(ts.clone()),
                });
            }
        }
        Ok(out)
    }

    async fn get_order(&self, order_id: &str) -> Result<Option<Order>, GatewayError> {
        let target = order_id.trim();
        if target.is_empty() {
            return Ok(None);
        }
        let st = self.state.lock().await;
        Ok(st.orders.get(target).cloned())
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let st = self.state.lock().await;
        Ok(st
            .client_id_index
            .get(client_order_id)
            .and_then(|id| st.orders.get(id))
            .cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn get_latest_quotes_returns_seeded_and_updated_marks_with_share_class_canonicalization() {
        let sim = PaperSimPlugin::default();
        let fixed_ts = chrono::DateTime::parse_from_rfc3339("2026-04-15T14:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        sim.set_clock_utc(Some(fixed_ts)).await;
        sim.set_mark_price("BRK.B", FixedDecimal::from_str_exact("462.50").unwrap())
            .await;

        let quotes = sim
            .get_latest_quotes(&[
                "spy".to_string(),
                "BRK.B".to_string(),
                "BRK-B".to_string(),
                "UNKNOWN_TICKER".to_string(),
            ])
            .await
            .unwrap();
        assert_eq!(quotes.len(), 2);
        assert_eq!(quotes[0].symbol, "SPY");
        assert_eq!(
            quotes[0].last_price,
            Some(FixedDecimal::from_str_exact("580.00").unwrap())
        );
        assert_eq!(quotes[0].bid_price, quotes[0].last_price);
        assert_eq!(quotes[0].ask_price, quotes[0].last_price);
        assert_eq!(
            quotes[0].timestamp_utc.as_deref(),
            Some("2026-04-15T14:30:00+00:00")
        );

        assert_eq!(quotes[1].symbol, "BRK-B");
        assert_eq!(
            quotes[1].last_price,
            Some(FixedDecimal::from_str_exact("462.50").unwrap())
        );
    }

    #[tokio::test]
    async fn get_order_returns_single_order_by_id_and_none_for_missing() {
        let sim = PaperSimPlugin::default();
        let req = OrderRequest {
            plugin_id: None,
            symbol: "AAPL".to_string(),
            asset_class: Some(AssetClass::UsEquity),
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            time_in_force: TimeInForce::Day,
            qty: Some(FixedDecimal::from_i64(2).unwrap()),
            notional: None,
            limit_price: Some(FixedDecimal::from_str_exact("200.00").unwrap()),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: "cid-papersim-get-order-1".to_string(),
            order_class: gateway_core::OrderClass::Simple,
            take_profit: None,
            stop_loss: None,
            position_intent: None,
            reference_price: None,
            extra: BTreeMap::new(),
        };
        let submitted = sim.submit_order(&req).await.unwrap();
        let fetched = sim.get_order(&submitted.id).await.unwrap();
        assert_eq!(fetched.as_ref().map(|o| o.id.as_str()), Some(submitted.id.as_str()));
        assert!(sim.get_order("sim-does-not-exist").await.unwrap().is_none());
    }
}
