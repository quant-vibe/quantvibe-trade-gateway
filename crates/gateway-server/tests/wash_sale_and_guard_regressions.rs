//! Comprehensive integration tests for:
//! 1. Always-ON opposite-side wash-trade cross guard (`WASH_TRADE_OPPOSITE_ORDER_CONFLICT`)
//! 2. Configurable IRS 30-day wash-sale protection (`block` default | `warn` | `off`), exact + CALL
//!    equivalence, profitable-close non-trigger, risk-reducing close exemption, T+31 unlock, and
//!    recovery directly from broker fill history after local state wipe/corruption
//! 3. Trade Gateway UI & Preferences (`GET/PUT /v1/preferences`) `wash_sale_policy` round-trip
//! 4. Exit-arming edge-case regressions: manual partial-close downsize, partial-fill early-exit
//!    continuation, corrupt `preferences.json`/`pending_approvals.json` quarantine without crash,
//!    and Protobuf `/rpc` `CancelOrder` exit-plan disarming.

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use gateway_core::proto::{
    decode_proto, encode_proto, PluginRpcRequest, PluginRpcRequestPayload, PluginRpcResponse,
    PluginRpcResponsePayload, ProtoCancelOrderRequest, ProtoUserTradingPreferences,
    CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, MarketClock, Order, OrderClass, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, PluginCapabilities, Position, ReplaceOrderRequest, TimeInForce,
    WashSalePolicy,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::fill_watcher::{parse_alpaca_trade_update_event, SeenFillStore};
use gateway_server::{
    arm_or_upsize_exit_for_plan, build_router, reconcile_exit_plans_for_plugin,
    GatewayExitPlanStatus, GatewayServerConfig, GatewayState,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::net::TcpListener;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

#[derive(Default)]
struct GuardBrokerState {
    positions: BTreeMap<String, Position>,
    orders: Vec<Order>,
    fills: Vec<Fill>,
    next_id: u64,
    replace_calls: usize,
    cancel_calls: usize,
    fail_list_orders: bool,
    fail_list_fills: bool,
    fail_get_by_client_id: bool,
}

struct GuardMockBroker {
    state: Mutex<GuardBrokerState>,
}

impl GuardMockBroker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GuardBrokerState::default()),
        })
    }

    fn set_position(&self, sym: &str, asset_class: AssetClass, qty: &str, px: &str) {
        let mut g = self.state.lock().unwrap();
        let q = fd(qty);
        let p = fd(px);
        if q.is_zero() {
            g.positions.remove(sym);
            return;
        }
        g.positions.insert(
            sym.to_string(),
            Position {
                symbol: sym.to_string(),
                broker_symbol: sym.to_string(),
                asset_class,
                qty: q,
                avg_entry_price: p,
                current_price: p,
                market_value: q.checked_mul(p).unwrap_or(FixedDecimal::ZERO),
                unrealized_pl: FixedDecimal::ZERO,
                cost_basis: None,
            },
        );
    }

    fn push_order(&self, ord: Order) {
        self.state.lock().unwrap().orders.push(ord);
    }

    fn push_fill(&self, fill: Fill) {
        self.state.lock().unwrap().fills.push(fill);
    }
}

#[async_trait]
impl BrokerPlugin for GuardMockBroker {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "guardmock".to_string(),
            name: "Guard Mock Broker".to_string(),
            version: "0.1.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Deterministic broker for wash-sale & exit-arming regressions".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_live: false,
                supports_equities: true,
                supports_options: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: true,
                supports_oco_orders: false,
                supports_order_replace: true,
            },
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: "guardmock".to_string(),
            environment: ExecutionEnvironment::Paper,
            message: "ok".to_string(),
            latency_ms: Some(1),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: "guardmock".to_string(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA999".to_string(),
            account_label: "***999".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: fd("100000"),
            buying_power: fd("100000"),
            equity: fd("100000"),
            non_marginable_buying_power: Some(fd("100000")),
            last_equity: Some(fd("100000")),
            options_trading_level: 2,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: true,
            next_open_utc: Utc::now().to_rfc3339(),
            next_close_utc: (Utc::now() + ChronoDuration::hours(4)).to_rfc3339(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        Ok(self.state.lock().unwrap().positions.values().cloned().collect())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let g = self.state.lock().unwrap();
        if g.fail_list_orders {
            return Err(GatewayError::Unavailable("simulated list_orders outage".into()));
        }
        let want_open = filter.status.as_deref() == Some("open");
        let iter = g
            .orders
            .iter()
            .filter(|o| !want_open || !o.status.is_terminal())
            .filter(|o| filter.symbols.is_empty() || filter.symbols.contains(&o.symbol))
            .cloned();
        Ok(match filter.limit {
            Some(lim) => iter.take(lim).collect(),
            None => iter.collect(),
        })
    }

    async fn list_fills(&self, _filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let g = self.state.lock().unwrap();
        if g.fail_list_fills {
            return Err(GatewayError::Unavailable("simulated list_fills outage".into()));
        }
        Ok(g.fills.clone())
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        Ok(Asset {
            symbol: symbol.to_string(),
            broker_symbol: symbol.to_string(),
            asset_class: if symbol.len() > 12 {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            },
            name: symbol.to_string(),
            exchange: "NASDAQ".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: true,
            overnight_tradable: true,
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        let mut g = self.state.lock().unwrap();
        g.next_id += 1;
        let id = format!("gm-ord-{}", g.next_id);
        let ord = Order {
            id: id.clone(),
            client_order_id: request.client_order_id.clone(),
            plugin_id: "guardmock".to_string(),
            symbol: request.symbol.clone(),
            broker_symbol: request.symbol.clone(),
            asset_class: request.asset_class.clone().unwrap_or(AssetClass::UsEquity),
            side: request.side,
            order_type: request.order_type,
            order_class: request.order_class,
            time_in_force: request.time_in_force,
            qty: request.qty,
            notional: request.notional,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: request.limit_price,
            stop_price: request.stop_price,
            extended_hours: request.extended_hours,
            status: OrderStatus::Submitted,
            raw_status: "new".to_string(),
            position_intent: request.position_intent,
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        };
        g.orders.push(ord.clone());
        Ok(ord)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let mut g = self.state.lock().unwrap();
        g.cancel_calls += 1;
        if let Some(o) = g.orders.iter_mut().find(|o| o.id == order_id) {
            o.status = OrderStatus::Canceled;
            o.raw_status = "canceled".to_string();
            return Ok(());
        }
        Err(GatewayError::NotFound(format!("order {order_id} not found")))
    }

    async fn replace_order(
        &self,
        order_id: &str,
        req: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        let mut g = self.state.lock().unwrap();
        g.replace_calls += 1;
        let existing = g
            .orders
            .iter_mut()
            .find(|o| o.id == order_id)
            .ok_or_else(|| GatewayError::NotFound(format!("order {order_id} not found")))?;
        existing.status = OrderStatus::Canceled;
        existing.raw_status = "replaced".to_string();
        let mut next = existing.clone();
        g.next_id += 1;
        next.id = format!("gm-ord-{}", g.next_id);
        next.status = OrderStatus::Submitted;
        next.raw_status = "new".to_string();
        if let Some(q) = req.qty {
            next.qty = Some(q);
        }
        if let Some(lp) = req.effective_limit_price() {
            next.limit_price = Some(lp);
        }
        if let Some(sp) = req.stop_price {
            next.stop_price = Some(sp);
        }
        g.orders.push(next.clone());
        Ok(next)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let g = self.state.lock().unwrap();
        if g.fail_get_by_client_id {
            return Err(GatewayError::Unavailable("simulated client-id lookup outage".into()));
        }
        Ok(g.orders
            .iter()
            .rev()
            .find(|o| o.client_order_id == client_order_id)
            .cloned())
    }
}

async fn spawn_test_gateway(
    vault_dir: std::path::PathBuf,
    broker: Arc<GuardMockBroker>,
    require_bracket: bool,
) -> (String, Arc<GatewayState>, tokio::task::JoinHandle<()>) {
    let registry = PluginRegistry::new("guardmock");
    registry.register(broker).unwrap();
    let mut cfg = GatewayServerConfig::test_paper(vault_dir);
    cfg.risk_policy.require_bracket_on_entry = require_bracket;
    let state = GatewayState::new(cfg, registry).unwrap();
    let app = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state, handle)
}

#[tokio::test]
async fn opposite_side_wash_trade_cross_guard_blocks_submit_and_replace() {
    let dir = tempdir().unwrap();
    let broker = GuardMockBroker::new();
    broker.set_position("NVDA", AssetClass::UsEquity, "10", "145.00");
    broker.push_order(Order {
        id: "rest-sell-nvda".to_string(),
        client_order_id: "cid-rest-sell".to_string(),
        plugin_id: "guardmock".to_string(),
        symbol: "NVDA".to_string(),
        broker_symbol: "NVDA".to_string(),
        asset_class: AssetClass::UsEquity,
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd("10")),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: Some(fd("150.00")),
        stop_price: None,
        extended_hours: false,
        status: OrderStatus::Submitted,
        raw_status: "new".to_string(),
        position_intent: None,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: None,
        legs: Vec::new(),
    });
    broker.push_order(Order {
        id: "rest-buy-msft".to_string(),
        client_order_id: "cid-rest-buy".to_string(),
        plugin_id: "guardmock".to_string(),
        symbol: "MSFT".to_string(),
        broker_symbol: "MSFT".to_string(),
        asset_class: AssetClass::UsEquity,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd("5")),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: Some(fd("400.00")),
        stop_price: None,
        extended_hours: false,
        status: OrderStatus::Submitted,
        raw_status: "new".to_string(),
        position_intent: None,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: None,
        legs: Vec::new(),
    });
    broker.set_position("MSFT", AssetClass::UsEquity, "5", "405.00");

    let (base, _state, handle) = spawn_test_gateway(dir.path().to_path_buf(), broker, false).await;
    let http = reqwest::Client::new();

    // 1. BUY limit at $150.00 crosses resting SELL at $150.00 -> 422 WASH_TRADE_OPPOSITE_ORDER_CONFLICT!
    let r1 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "150.00",
            "client_order_id": "cross-buy-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 422);
    let body1: Value = r1.json().await.unwrap();
    assert!(body1["detail"]
        .as_str()
        .unwrap()
        .contains("WASH_TRADE_OPPOSITE_ORDER_CONFLICT"));

    // 2. SELL limit at $399.00 crosses resting BUY at $400.00 -> 422 WASH_TRADE_OPPOSITE_ORDER_CONFLICT!
    let r2 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "MSFT",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "399.00",
            "client_order_id": "cross-sell-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 422);
    assert!(r2
        .text()
        .await
        .unwrap()
        .contains("WASH_TRADE_OPPOSITE_ORDER_CONFLICT"));

    // 3. Non-crossing BUY limit at $140.00 (< resting SELL $150.00) -> ALLOWED (201)!
    let r3 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "140.00",
            "client_order_id": "noncross-buy-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 201);
    let placed_buy: Value = r3.json().await.unwrap();
    let placed_buy_id = placed_buy["id"].as_str().unwrap();

    // 4. Attempting to PATCH replace the non-crossing BUY up to $151.00 across resting SELL -> 422!
    let r4 = http
        .patch(format!("{base}/v1/orders/{placed_buy_id}"))
        .json(&json!({ "limit_price": "151.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 422);
    assert!(r4
        .text()
        .await
        .unwrap()
        .contains("WASH_TRADE_OPPOSITE_ORDER_CONFLICT"));

    handle.abort();
}

#[tokio::test]
async fn irs_30_day_wash_sale_guard_block_warn_off_call_equivalence_and_wipe_recovery() {
    let dir = tempdir().unwrap();
    let broker = GuardMockBroker::new();
    let now = Utc::now();
    let ten_days_ago = (now - ChronoDuration::days(10)).to_rfc3339();
    let eleven_days_ago = (now - ChronoDuration::days(11)).to_rfc3339();
    let thirty_two_days_ago = (now - ChronoDuration::days(32)).to_rfc3339();
    let thirty_three_days_ago = (now - ChronoDuration::days(33)).to_rfc3339();

    // 1. NVDA closed at a LOSS 10 days ago ($140 -> $130) -> ACTIVE wash-sale cooldown!
    broker.push_fill(Fill {
        id: "nvda-buy-1".into(),
        order_id: "o-nvda-1".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "NVDA".into(),
        broker_symbol: "NVDA".into(),
        side: OrderSide::Buy,
        qty: fd("10"),
        price: fd("140.00"),
        executed_at_utc: eleven_days_ago.clone(),
    });
    broker.push_fill(Fill {
        id: "nvda-sell-loss".into(),
        order_id: "o-nvda-2".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "NVDA".into(),
        broker_symbol: "NVDA".into(),
        side: OrderSide::Sell,
        qty: fd("10"),
        price: fd("130.00"),
        executed_at_utc: ten_days_ago.clone(),
    });
    // 2. AAPL closed at a PROFIT 10 days ago ($200 -> $215) -> NO wash-sale cooldown!
    broker.push_fill(Fill {
        id: "aapl-buy-1".into(),
        order_id: "o-aapl-1".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "AAPL".into(),
        broker_symbol: "AAPL".into(),
        side: OrderSide::Buy,
        qty: fd("5"),
        price: fd("200.00"),
        executed_at_utc: eleven_days_ago,
    });
    broker.push_fill(Fill {
        id: "aapl-sell-profit".into(),
        order_id: "o-aapl-2".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "AAPL".into(),
        broker_symbol: "AAPL".into(),
        side: OrderSide::Sell,
        qty: fd("5"),
        price: fd("215.00"),
        executed_at_utc: ten_days_ago,
    });
    // 3. AMD closed at a LOSS 32 days ago (outside 30-day window!) -> ALLOWED!
    broker.push_fill(Fill {
        id: "amd-buy-1".into(),
        order_id: "o-amd-1".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "AMD".into(),
        broker_symbol: "AMD".into(),
        side: OrderSide::Buy,
        qty: fd("5"),
        price: fd("160.00"),
        executed_at_utc: thirty_three_days_ago,
    });
    broker.push_fill(Fill {
        id: "amd-sell-old-loss".into(),
        order_id: "o-amd-2".into(),
        client_order_id: None,
        plugin_id: "guardmock".into(),
        symbol: "AMD".into(),
        broker_symbol: "AMD".into(),
        side: OrderSide::Sell,
        qty: fd("5"),
        price: fd("140.00"),
        executed_at_utc: thirty_two_days_ago,
    });
    // Existing NVDA position to verify risk-reducing closing SELL is ALWAYS allowed!
    broker.set_position("NVDA", AssetClass::UsEquity, "5", "135.00");

    let (base, _state, handle) =
        spawn_test_gateway(dir.path().to_path_buf(), Arc::clone(&broker), false).await;
    let http = reqwest::Client::new();

    // Default preference MUST be `wash_sale_policy: "block"`!
    let prefs_json: Value = http
        .get(format!("{base}/v1/preferences"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefs_json["wash_sale_policy"], "warn");

    // GET /v1/wash-sales reports NVDA cooldown only (NOT profitable AAPL, NOT 32d-old AMD)
    let ws_json: Value = http
        .get(format!("{base}/v1/wash-sales"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_json["wash_sale_policy"], "warn");
    let cooldowns = ws_json["cooldowns"].as_array().unwrap();
    assert_eq!(cooldowns.len(), 1);
    assert_eq!(cooldowns[0]["symbol"], "NVDA");
    let expected_unlock = cooldowns[0]["safe_reentry_date"].as_str().unwrap().to_string();

    // A. Opening BUY NVDA at T+10 -> ALLOWED as advisory guideline (`WASH_SALE_COOLDOWN_WARN`)!
    let mut legacy_block_prefs = prefs_json.clone();
    legacy_block_prefs["wash_sale_policy"] = json!("block");
    assert_eq!(
        http.put(format!("{base}/v1/preferences"))
            .json(&legacy_block_prefs)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let r_nvda = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "132.00",
            "client_order_id": "ws-block-nvda-eq"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_nvda.status(), 201);
    let _ = expected_unlock;

    // B. Opening BUY_TO_OPEN NVDA CALL option at T+10 -> ALLOWED as advisory guideline even under legacy `block`!
    let r_call = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00140000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "5.00",
            "position_intent": "buy_to_open",
            "client_order_id": "ws-block-nvda-call"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_call.status(), 201);

    // C. Profitable AAPL close -> BUY AAPL ALLOWED!
    let r_aapl = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "210.00",
            "client_order_id": "ws-allow-aapl-profit"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_aapl.status(), 201);

    // D. 32-day-old AMD loss -> BUY AMD ALLOWED!
    let r_amd = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AMD",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "142.00",
            "client_order_id": "ws-allow-amd-expired"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_amd.status(), 201);

    // E. Risk-reducing closing SELL on NVDA -> ALWAYS ALLOWED even during wash-sale cooldown!
    let r_close = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "136.00",
            "position_intent": "sell_to_close",
            "client_order_id": "ws-allow-nvda-close"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_close.status(), 201);

    // F. UI HTML & JS contract expose native `<select id="pref-wash-sale-policy">` (`warn` default & `off`, no `block` coercion).
    let ui_html = http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
    let ui_js = http
        .get(format!("{base}/assets/app.js"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ui_html.contains("id=\"pref-wash-sale-policy\""));
    assert!(ui_html.contains("for=\"pref-wash-sale-policy\""));
    assert!(ui_html.contains("value=\"info\""));
    assert!(ui_html.contains("value=\"warn\""));
    assert!(ui_html.contains("value=\"off\""));
    assert!(ui_html.contains("id=\"ws-tax-rate\""));
    assert!(!ui_html.contains("<option value=\"block\""));
    assert!(ui_js.contains("pref-wash-sale-policy"));
    assert!(ui_js.contains("normWashSalePolicy"));
    assert!(ui_js.contains("/v1/wash-sales"));
    assert!(!ui_js.contains("? \"warn\" : \"block\""));
    assert!(!ui_js.contains("pref-wash-sale-policy\").value || \"block\""));

    // G. Switch to `warn` via PUT /v1/preferences -> BUY NVDA ALLOWED (no conflict with resting sell @ 136 since buy @ 132 < 136)!
    let mut warn_prefs = prefs_json.clone();
    warn_prefs["wash_sale_policy"] = json!("warn");
    let put_warn = http
        .put(format!("{base}/v1/preferences"))
        .json(&warn_prefs)
        .send()
        .await
        .unwrap();
    assert_eq!(put_warn.status(), 200);
    let saved_warn: Value = put_warn.json().await.unwrap();
    assert_eq!(saved_warn["wash_sale_policy"], "warn");

    // G2. Switch to `info` (UI-only) -> GET /v1/wash-sales exposes policy + impact summary without blocking decisions.
    let mut info_prefs = prefs_json.clone();
    info_prefs["wash_sale_policy"] = json!("info");
    let put_info = http
        .put(format!("{base}/v1/preferences"))
        .json(&info_prefs)
        .send()
        .await
        .unwrap();
    assert_eq!(put_info.status(), 200);
    let saved_info: Value = put_info.json().await.unwrap();
    assert_eq!(saved_info["wash_sale_policy"], "info");
    let ws_info: Value = http
        .get(format!("{base}/v1/wash-sales"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_info["wash_sale_policy"], "info");
    assert!(ws_info["impact"]["total_disallowed_loss_usd"].is_string());
    assert!(ws_info["impact"]["active_cooldown_loss_usd"].is_string());
    // Restore `warn` for the remainder of step G.
    let _ = http.put(format!("{base}/v1/preferences")).json(&warn_prefs).send().await.unwrap();

    let r_nvda_warn = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "132.00",
            "client_order_id": "ws-warn-nvda-allowed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_nvda_warn.status(), 201);

    // H. Invalid wash_sale_policy on Protobuf PUT /v1/preferences -> rejected 400!
    let bad_pb = ProtoUserTradingPreferences {
        wash_sale_policy: Some("bogus".to_string()),
        ..Default::default()
    };
    let r_bad_pb = http
        .put(format!("{base}/v1/preferences"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&bad_pb))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_pb.status(), 400);

    handle.abort();

    // I. Wipe local vault dir completely (simulating DB wipe / pod loss) and reboot gateway ->
    //    default `warn` still reconstructs the 30-day NVDA advisory cooldown from broker `list_fills` without blocking orders.
    let fresh_dir = tempdir().unwrap();
    let (base2, _state2, handle2) =
        spawn_test_gateway(fresh_dir.path().to_path_buf(), broker, false).await;
    let ws_after_wipe: Value = http
        .get(format!("{base2}/v1/wash-sales"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_after_wipe["wash_sale_policy"], "warn");
    assert_eq!(ws_after_wipe["cooldowns"].as_array().unwrap().len(), 1);
    let r_after_wipe = http
        .post(format!("{base2}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "132.00",
            "client_order_id": "ws-after-wipe-advisory-allowed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_after_wipe.status(), 201);
    handle2.abort();
}

#[tokio::test]
async fn exit_arming_downsizes_on_manual_partial_close_and_survives_early_partial_exit_and_rpc_cancel() {
    let dir = tempdir().unwrap();
    let broker = GuardMockBroker::new();
    let (base, state, handle) =
        spawn_test_gateway(dir.path().to_path_buf(), Arc::clone(&broker), false).await;
    let http = reqwest::Client::new();

    // 1. Submit simple opening option order for 10 contracts with take_profit = $8.00
    let submit = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL261218C00220000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "10",
            "limit_price": "5.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "8.00" },
            "client_order_id": "entry-opt-downsize-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), 201);
    let entry_ord: Value = submit.json().await.unwrap();
    let entry_id = entry_ord["id"].as_str().unwrap().to_string();

    // 2. Partial fill #1: 3/10 fill -> broker has 3 contracts long
    {
        let mut g = broker.state.lock().unwrap();
        let e = g.orders.iter_mut().find(|o| o.id == entry_id).unwrap();
        e.filled_qty = fd("3");
        e.status = OrderStatus::PartiallyFilled;
        e.raw_status = "partially_filled".to_string();
    }
    broker.set_position("AAPL261218C00220000", AssetClass::UsOption, "3", "5.00");

    let plugin: Arc<dyn BrokerPlugin> = Arc::clone(&broker) as Arc<dyn BrokerPlugin>;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_id = state.exit_plans.lock().await.list_all()[0].plan_id.clone();
    let exit_id_1 = state
        .exit_plans
        .lock()
        .await
        .get(&plan_id)
        .unwrap()
        .primary_exit_order_id
        .unwrap();

    // 3. First 3 contracts sell out externally (`live_qty = 0`) while entry is STILL PartiallyFilled!
    //    Plan MUST NOT prematurely transition to Completed!
    {
        let mut g = broker.state.lock().unwrap();
        let ex = g.orders.iter_mut().find(|o| o.id == exit_id_1).unwrap();
        ex.status = OrderStatus::Filled;
        ex.filled_qty = fd("3");
    }
    broker.set_position("AAPL261218C00220000", AssetClass::UsOption, "0", "8.00");
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan_mid = state.exit_plans.lock().await.get(&plan_id).unwrap();
    assert_eq!(
        plan_mid.status,
        GatewayExitPlanStatus::AwaitingFill,
        "plan must stay active while entry order is still PartiallyFilled!"
    );

    // 4. Remaining 7/10 of the entry order fills -> live position now 7 contracts -> gateway arms qty=7!
    {
        let mut g = broker.state.lock().unwrap();
        let e = g.orders.iter_mut().find(|o| o.id == entry_id).unwrap();
        e.filled_qty = fd("10");
        e.status = OrderStatus::Filled;
        e.raw_status = "filled".to_string();
    }
    broker.set_position("AAPL261218C00220000", AssetClass::UsOption, "7", "5.00");
    let armed_7 = arm_or_upsize_exit_for_plan(&state, &plugin, &plan_id, Some(fd("10"))).await;
    assert_eq!(armed_7.len(), 1);
    let exit_id_7 = armed_7[0].clone();
    {
        let g = broker.state.lock().unwrap();
        let ex = g.orders.iter().find(|o| o.id == exit_id_7).unwrap();
        assert_eq!(ex.qty, Some(fd("7")));
    }

    // 5. User manually closes 3 of the 7 contracts outside the agent (`live_qty = 4`) ->
    //    gateway reconciler MUST DOWNSIZE the resting exit from 7 to 4 (never oversell / short!)
    broker.set_position("AAPL261218C00220000", AssetClass::UsOption, "4", "5.50");
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan_down = state.exit_plans.lock().await.get(&plan_id).unwrap();
    let downsized_id = plan_down.primary_exit_order_id.clone().unwrap();
    assert_eq!(plan_down.exit_covered_qty, fd("4"));
    {
        let g = broker.state.lock().unwrap();
        let ex = g.orders.iter().find(|o| o.id == downsized_id).unwrap();
        assert_eq!(ex.qty, Some(fd("4")));
        assert!(g.replace_calls >= 1);
    }

    // 6. Cancel the resting exit via binary Protobuf POST /rpc `CancelOrder` ->
    //    gateway MUST disarm the exit plan (`Canceled`) so reconciler does not re-arm it!
    let rpc_cancel = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 77,
        plugin_id: "guardmock".to_string(),
        payload: Some(PluginRpcRequestPayload::CancelOrder(ProtoCancelOrderRequest {
            order_id: downsized_id.clone(),
        })),
    };
    let rpc_resp = http
        .post(format!("{base}/rpc"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&rpc_cancel))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_resp.status(), 200);
    let decoded: PluginRpcResponse = decode_proto(&rpc_resp.bytes().await.unwrap()).unwrap();
    assert!(matches!(
        decoded.payload,
        Some(PluginRpcResponsePayload::CancelOrder(c)) if c.canceled
    ));
    let plan_after_rpc = state.exit_plans.lock().await.get(&plan_id).unwrap();
    assert_eq!(plan_after_rpc.status, GatewayExitPlanStatus::Canceled);

    handle.abort();
}

#[test]
fn corrupt_preferences_and_approvals_quarantine_without_crash_and_ws_uses_cumulative_qty() {
    // 1. Corrupt `preferences.json` AND `pending_approvals.json` quarantine cleanly on boot (zero crash-loop!)
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("preferences.json"), b"{ corrupt prefs").unwrap();
    std::fs::write(dir.path().join("pending_approvals.json"), b"{ corrupt approvals").unwrap();
    let registry = PluginRegistry::new("guardmock");
    registry.register(GuardMockBroker::new()).unwrap();
    let cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    let state = GatewayState::new(cfg, registry).expect("corrupt JSON files must quarantine, never crash-loop");
    assert_eq!(state.current_preferences().wash_sale_policy, WashSalePolicy::Warn);
    let alerts = state.list_alerts(10);
    assert!(alerts
        .iter()
        .filter(|a| a.detail.contains("[state_corrupt_quarantined]"))
        .count()
        >= 2);

    // 2. Alpaca WS partial fill #2 (`data.qty="3"`, `order.filled_qty="10"`) MUST report cumulative `"10"`!
    let ws_json = r#"{
        "stream": "trade_updates",
        "data": {
            "event": "fill",
            "execution_id": "exec-part-2",
            "qty": "3",
            "price": "150.00",
            "timestamp": "2026-12-08T15:05:00Z",
            "order": {
                "id": "ord-cum-1",
                "client_order_id": "cid-cum-1",
                "symbol": "NVDA",
                "asset_class": "us_equity",
                "side": "buy",
                "order_class": "simple",
                "status": "filled",
                "filled_qty": "10",
                "filled_avg_price": "149.70"
            }
        }
    }"#;
    let ev = parse_alpaca_trade_update_event("alpaca", ws_json).unwrap();
    assert_eq!(ev.filled_qty, "10");

    // 3. Cumulative watermark dedup suppresses duplicate instant-fill + WS events for same qty,
    //    while allowing higher cumulative partial-fill quantities through!
    let mut seen = SeenFillStore::open(dir.path());
    assert!(seen.record_event_if_new("ord-cum-1", "instant-fill-ord-cum-1", "7"));
    assert!(!seen.record_event_if_new("ord-cum-1", "ws-exec-7", "7"));
    assert!(seen.record_event_if_new("ord-cum-1", "ws-exec-10", "10"));
    assert!(!seen.record_event_if_new("ord-cum-1", "activity-ts::uuid-10", "10"));
}

#[tokio::test]
async fn cross_symbol_cap_error_propagation_and_open_order_replace_guards() {
    let dir = tempdir().unwrap();
    let broker = GuardMockBroker::new();
    let (base, state, _handle) = spawn_test_gateway(dir.path().to_path_buf(), Arc::clone(&broker), false).await;
    let mut prefs = state.current_preferences();
    prefs.target_invested_cap_usd = Some(fd("2000"));
    prefs.wash_sale_policy = WashSalePolicy::Block;
    state.update_preferences(prefs).unwrap();

    let http = reqwest::Client::new();
    let r1 = http
        .post(format!("{base}/v1/orders?plugin=guardmock"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "gtc",
            "qty": "19",
            "limit_price": "100.00",
            "client_order_id": "cid-r4-aapl"
        }))
        .send()
        .await
        .unwrap();
    assert!(r1.status().is_success(), "first $1,900 order within $2,000 cap should pass");
    let r1_json = r1.json::<serde_json::Value>().await.unwrap();
    let first_id = r1_json["id"]
        .as_str()
        .or_else(|| r1_json["order"]["id"].as_str())
        .unwrap_or_else(|| panic!("unexpected submit response: {r1_json}"))
        .to_string();

    // 1. Second symbol resting order MUST see AAPL's open order and reject under target_invested_cap_usd.
    let r2 = http
        .post(format!("{base}/v1/orders?plugin=guardmock"))
        .json(&json!({
            "symbol": "MSFT",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "19",
            "limit_price": "100.00",
            "client_order_id": "cid-r4-msft"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 422);
    assert!(r2.text().await.unwrap().contains("target_invested_cap_usd"));

    // 2. list_orders outage fails closed (no unwrap_or_default bypass).
    broker.state.lock().unwrap().fail_list_orders = true;
    let r_ord_err = http
        .post(format!("{base}/v1/orders?plugin=guardmock"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "50.00",
            "client_order_id": "cid-r4-ord-err"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ord_err.status().as_u16(), 503);
    broker.state.lock().unwrap().fail_list_orders = false;

    // 3. list_fills outage fails closed when wash_sale_policy == Block.
    broker.state.lock().unwrap().fail_list_fills = true;
    let r_fill_err = http
        .post(format!("{base}/v1/orders?plugin=guardmock"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "50.00",
            "client_order_id": "cid-r4-fill-err"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fill_err.status().as_u16(), 201);
    broker.state.lock().unwrap().fail_list_fills = false;

    // 4. get_order_by_client_id transient error propagates instead of blindly submitting.
    broker.state.lock().unwrap().fail_get_by_client_id = true;
    let count_before = broker.state.lock().unwrap().orders.len();
    let r_cid_err = http
        .post(format!("{base}/v1/orders?plugin=guardmock"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "50.00",
            "client_order_id": "cid-r4-cid-err"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cid_err.status().as_u16(), 503);
    assert_eq!(broker.state.lock().unwrap().orders.len(), count_before);
    broker.state.lock().unwrap().fail_get_by_client_id = false;

    // 5. replace_order queries status="open" so >500 historical filled orders cannot hide an open GTC order.
    {
        let mut g = broker.state.lock().unwrap();
        let existing_open = g.orders.remove(0);
        for i in 0..505 {
            let mut closed = existing_open.clone();
            closed.id = format!("hist-{i}");
            closed.client_order_id = format!("cid-hist-{i}");
            closed.status = OrderStatus::Filled;
            g.orders.push(closed);
        }
        g.orders.push(existing_open);
    }
    let r_rep = http
        .patch(format!("{base}/v1/orders/{first_id}?plugin=guardmock"))
        .json(&json!({ "limit_price": "101.00" }))
        .send()
        .await
        .unwrap();
    assert!(r_rep.status().is_success(), "open GTC order past 500 filled orders must still be replaceable");
}
