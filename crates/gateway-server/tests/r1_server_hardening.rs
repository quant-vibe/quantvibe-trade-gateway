// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Zero-mock Round 1 server, routes, and exit-arming regression tests.

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::Utc;
use gateway_core::{
    canonicalize_symbol, is_occ_option_symbol, Account, Asset, AssetClass, ExecutionEnvironment,
    Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, MarketClock, Order, OrderClass,
    OrderFilter, OrderRequest, OrderSide, OrderStatus, OrderType, PluginCapabilities, Position,
    PositionIntent, ReplaceOrderRequest, TimeInForce,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::fill_watcher::poll_plugin_once;
use gateway_server::{
    build_router, reconcile_exit_plans_for_plugin, GatewayExitPlanStatus, GatewayServerConfig,
    GatewayState, PENDING_EXIT_PLANS_FILE_NAME,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

#[derive(Default)]
struct ExchangeLedgerState {
    positions: BTreeMap<String, Position>,
    orders: Vec<Order>,
    fills: Vec<Fill>,
    submitted_wire_requests: Vec<OrderRequest>,
    replaced_requests: Vec<(String, ReplaceOrderRequest)>,
    accept_replace_then_timeout_count: usize,
    zero_fresh_positions_after_cancel_count: usize,
    fail_cid_probe_count: usize,
    seq: u64,
}

struct TestExchangePlugin {
    plugin_id: String,
    environment: ExecutionEnvironment,
    capabilities: PluginCapabilities,
    inner: Mutex<ExchangeLedgerState>,
}

impl TestExchangePlugin {
    fn new(
        plugin_id: &str,
        environment: ExecutionEnvironment,
        supports_bracket: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            plugin_id: plugin_id.to_string(),
            environment,
            capabilities: PluginCapabilities {
                supports_paper: environment == ExecutionEnvironment::Paper,
                supports_live: environment == ExecutionEnvironment::Live,
                supports_equities: true,
                supports_options: true,
                supports_fractional: false,
                supports_extended_hours: true,
                supports_bracket_orders: supports_bracket,
                supports_oco_orders: supports_bracket,
                supports_order_replace: true,
            },
            inner: Mutex::new(ExchangeLedgerState::default()),
        })
    }

    async fn insert_order(&self, ord: Order) {
        self.inner.lock().await.orders.push(ord);
    }

    async fn set_live_price(&self, symbol: &str, price: &str) {
        let canon = canonicalize_symbol(symbol);
        if let Some(pos) = self.inner.lock().await.positions.get_mut(&canon) {
            pos.current_price = fd(price);
        }
    }

    async fn fill_order(&self, order_id: &str, delta_qty: i64, fill_price: &str) {
        let mut st = self.inner.lock().await;
        let delta = FixedDecimal::from_i64(delta_qty).unwrap();
        let px = fd(fill_price);
        let now = Utc::now().to_rfc3339();
        st.seq += 1;
        let seq = st.seq;
        let ord = st.orders.iter_mut().find(|o| o.id == order_id).unwrap();
        ord.filled_qty = ord.filled_qty.checked_add(delta).unwrap();
        ord.filled_avg_price = Some(px);
        let total = ord.qty.unwrap_or(delta);
        if ord.filled_qty >= total {
            ord.status = OrderStatus::Filled;
            ord.raw_status = "filled".to_string();
            ord.filled_at_utc = Some(now.clone());
        } else {
            ord.status = OrderStatus::PartiallyFilled;
            ord.raw_status = "partially_filled".to_string();
        }
        let symbol = ord.symbol.clone();
        let broker_symbol = ord.broker_symbol.clone();
        let side = ord.side;
        let cid = ord.client_order_id.clone();

        let entry = st
            .positions
            .entry(symbol.clone())
            .or_insert_with(|| Position {
                symbol: symbol.clone(),
                broker_symbol: broker_symbol.clone(),
                asset_class: AssetClass::UsEquity,
                qty: FixedDecimal::ZERO,
                avg_entry_price: px,
                current_price: px,
                market_value: FixedDecimal::ZERO,
                unrealized_pl: FixedDecimal::ZERO,
                cost_basis: Some(FixedDecimal::ZERO),
            });
        entry.qty = match side {
            OrderSide::Buy => entry.qty.checked_add(delta).unwrap(),
            OrderSide::Sell => entry.qty.checked_sub(delta).unwrap(),
        };
        entry.current_price = px;
        entry.market_value = entry.qty.checked_mul(px).unwrap();
        if entry.qty.is_zero() {
            st.positions.remove(&symbol);
        }
        st.fills.push(Fill {
            id: format!("fill-{seq}"),
            order_id: order_id.to_string(),
            client_order_id: Some(cid),
            plugin_id: self.plugin_id.clone(),
            symbol,
            broker_symbol,
            side,
            qty: delta,
            price: px,
            executed_at_utc: now,
        });
    }
}

#[async_trait]
impl BrokerPlugin for TestExchangePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.plugin_id.clone(),
            name: self.plugin_id.clone(),
            version: "0.1.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: self.environment,
            description: "R1 integration broker".to_string(),
            capabilities: self.capabilities.clone(),
            credential_fields: Vec::new(),
        }
    }

    fn has_explicit_clock_override(&self) -> bool {
        true
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        Ok(MarketClock {
            timestamp_utc: "2026-12-08T15:00:00Z".to_string(),
            is_open: true,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.plugin_id.clone(),
            environment: self.environment,
            message: "ok".to_string(),
            latency_ms: Some(1),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: self.plugin_id.clone(),
            environment: self.environment,
            account_id: "PA-R1".to_string(),
            account_label: "***R1".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: fd("100000"),
            buying_power: fd("100000"),
            equity: fd("100000"),
            non_marginable_buying_power: Some(fd("100000")),
            last_equity: Some(fd("100000")),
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
        let mut st = self.inner.lock().await;
        if st.zero_fresh_positions_after_cancel_count > 0 {
            let any_canceled_tp = st.orders.iter().any(|o| {
                o.client_order_id.starts_with("exit_tp_") && o.status == OrderStatus::Canceled
            });
            if any_canceled_tp {
                st.zero_fresh_positions_after_cancel_count -= 1;
                return Ok(Vec::new());
            }
        }
        Ok(st.positions.values().cloned().collect())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let st = self.inner.lock().await;
        let status = filter.status.as_deref().unwrap_or("all");
        Ok(st
            .orders
            .iter()
            .filter(|o| match status {
                "open" => !o.status.is_terminal(),
                "closed" => o.status.is_terminal(),
                _ => true,
            })
            .cloned()
            .collect())
    }

    async fn list_fills(&self, _filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        Ok(self.inner.lock().await.fills.clone())
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let canon = canonicalize_symbol(symbol);
        let is_opt = is_occ_option_symbol(&canon);
        Ok(Asset {
            symbol: canon.clone(),
            broker_symbol: canon,
            asset_class: if is_opt {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            },
            name: "Asset".to_string(),
            exchange: "XNYS".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: !is_opt,
            easy_to_borrow: !is_opt,
            fractionable: !is_opt,
            overnight_tradable: !is_opt,
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        let mut st = self.inner.lock().await;
        if let Some(existing) = st
            .orders
            .iter()
            .find(|o| o.client_order_id == request.client_order_id)
            .cloned()
        {
            return Ok(existing);
        }
        st.submitted_wire_requests.push(request.clone());
        st.seq += 1;
        let id = format!("ex-ord-{}", st.seq);
        let canon = canonicalize_symbol(&request.symbol);
        let ord = Order {
            id,
            client_order_id: request.client_order_id.clone(),
            plugin_id: self.plugin_id.clone(),
            symbol: canon.clone(),
            broker_symbol: canon,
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
            raw_status: "accepted".to_string(),
            position_intent: request.position_intent,
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        };
        st.orders.push(ord.clone());
        Ok(ord)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let mut st = self.inner.lock().await;
        if let Some(ord) = st.orders.iter_mut().find(|o| o.id == order_id) {
            ord.status = OrderStatus::Canceled;
            ord.raw_status = "canceled".to_string();
        }
        Ok(())
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        let mut st = self.inner.lock().await;
        st.replaced_requests
            .push((order_id.to_string(), request.clone()));
        st.seq += 1;
        let new_id = format!("ex-ord-{}", st.seq);
        let mut next = {
            let old = st
                .orders
                .iter_mut()
                .find(|o| o.id == order_id)
                .ok_or_else(|| GatewayError::NotFound(order_id.to_string()))?;
            old.status = OrderStatus::Canceled;
            old.raw_status = "replaced".to_string();
            old.clone()
        };
        next.id = new_id;
        next.status = OrderStatus::Submitted;
        next.raw_status = "accepted".to_string();
        if let Some(q) = request.qty {
            next.qty = Some(q);
        }
        if let Some(lp) = request.effective_limit_price() {
            next.limit_price = Some(lp);
        }
        if let Some(sp) = request.stop_price {
            next.stop_price = Some(sp);
        }
        if let Some(tif) = request.time_in_force {
            next.time_in_force = tif;
        }
        if let Some(ref cid) = request.client_order_id {
            next.client_order_id = cid.clone();
        }
        st.orders.push(next.clone());
        if st.accept_replace_then_timeout_count > 0 {
            st.accept_replace_then_timeout_count -= 1;
            return Err(GatewayError::Unavailable(
                "ambiguous timeout after broker accepted replace".to_string(),
            ));
        }
        Ok(next)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let mut st = self.inner.lock().await;
        if st.fail_cid_probe_count > 0 {
            st.fail_cid_probe_count -= 1;
            return Err(GatewayError::Unavailable(
                "cid probe unavailable".to_string(),
            ));
        }
        Ok(st
            .orders
            .iter()
            .rev()
            .find(|o| o.client_order_id == client_order_id)
            .cloned())
    }
}

async fn start_gateway_with_plugin(
    dir: &std::path::Path,
    plugin: Arc<TestExchangePlugin>,
    gateway_env: ExecutionEnvironment,
) -> (String, Arc<GatewayState>) {
    let registry = PluginRegistry::new(&plugin.metadata().id);
    registry.register(plugin).unwrap();
    let mut cfg = GatewayServerConfig::test_paper(dir.to_path_buf());
    cfg.environment = gateway_env;
    cfg.risk_policy.environment = gateway_env;
    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router_state = Arc::clone(&state);
    tokio::spawn(async move {
        axum::serve(listener, build_router(router_state))
            .await
            .unwrap();
    });
    (base, state)
}

async fn post_simple_buy(
    http: &reqwest::Client,
    base: &str,
    qty: &str,
    cid: &str,
    with_exits: bool,
) -> reqwest::Response {
    let mut payload = json!({
        "symbol": "AAPL",
        "side": "buy",
        "order_type": "limit",
        "order_class": "simple",
        "time_in_force": "day",
        "qty": qty,
        "limit_price": "150.00",
        "client_order_id": cid
    });
    if with_exits {
        payload["take_profit"] = json!({ "limit_price": "170.00" });
        payload["stop_loss"] = json!({ "stop_price": "140.00" });
    }
    http.post(format!("{base}/v1/orders"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn item3_non_bracket_plugin_blocks_bare_simple_buy_even_with_fill_callback() {
    let dir = tempdir().unwrap();
    let broker = TestExchangePlugin::new("robinhood", ExecutionEnvironment::Paper, false);
    let (base, state) =
        start_gateway_with_plugin(dir.path(), broker.clone(), ExecutionEnvironment::Paper).await;
    state
        .fill_callbacks
        .register("http://127.0.0.1:18080/cb")
        .unwrap();
    assert!(state.fill_callbacks.has_callbacks());

    let http = reqwest::Client::new();
    // Bare Simple Buy WITHOUT take_profit or stop_loss MUST reject 422 require_bracket_on_entry!
    let bare_buy = post_simple_buy(&http, &base, "5", "cid-bare-simple-buy", false).await;
    assert_eq!(bare_buy.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bare_buy
        .text()
        .await
        .unwrap()
        .contains("require_bracket_on_entry"));
    assert!(broker.inner.lock().await.submitted_wire_requests.is_empty());

    // Simple Buy WITH explicit take_profit + stop_loss persists write-ahead plan & succeeds (201).
    let plan_buy = post_simple_buy(&http, &base, "5", "cid-planned-simple-buy", true).await;
    assert_eq!(plan_buy.status(), StatusCode::CREATED);
    assert_eq!(state.exit_plans.lock().await.list_all().len(), 1);
}

#[tokio::test]
async fn item4_software_stop_zero_fresh_qty_with_open_entry_resets_to_awaiting_fill() {
    let dir = tempdir().unwrap();
    let broker = TestExchangePlugin::new("robinhood", ExecutionEnvironment::Paper, false);
    let (base, state) =
        start_gateway_with_plugin(dir.path(), broker.clone(), ExecutionEnvironment::Paper).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let http = reqwest::Client::new();

    let resp = post_simple_buy(&http, &base, "10", "cid-item4-entry", true).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry: Order = resp.json().await.unwrap();

    // Partial fill 5/10 -> arms exit_tp_* for 5 shares.
    broker.fill_order(&entry.id, 5, "150.00").await;
    poll_plugin_once(&state, &plugin).await;
    let tp_id = {
        let plans = state.exit_plans.lock().await.list_all();
        assert_eq!(plans[0].status, GatewayExitPlanStatus::PartiallyArmed);
        plans[0].primary_exit_order_id.clone().unwrap()
    };

    // Trigger software stop (live price <= 140) while list_positions after TP cancel reports 0 qty
    // (early exit filled concurrently) AND entry order is STILL open (5/10 filled):
    // plan MUST reset to AwaitingFill instead of Completed!
    broker
        .inner
        .lock()
        .await
        .zero_fresh_positions_after_cancel_count = 1;
    broker.set_live_price("AAPL", "139.00").await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    {
        let mut st = broker.inner.lock().await;
        st.positions.remove("AAPL");
    }
    let plans_after = state.exit_plans.lock().await.list_all();
    assert_eq!(plans_after[0].status, GatewayExitPlanStatus::AwaitingFill);
    assert!(plans_after[0].primary_exit_order_id.is_none());
    assert!(!plans_after[0].software_stop_triggered);
    let old_tp = broker
        .inner
        .lock()
        .await
        .orders
        .iter()
        .find(|o| o.id == tp_id)
        .unwrap()
        .status;
    assert_eq!(old_tp, OrderStatus::Canceled);

    // Remaining 5/10 fills -> gateway re-arms a fresh exit order cleanly!
    broker.fill_order(&entry.id, 5, "151.00").await;
    poll_plugin_once(&state, &plugin).await;
    let plans_final = state.exit_plans.lock().await.list_all();
    assert_eq!(plans_final[0].status, GatewayExitPlanStatus::Armed);
    assert!(plans_final[0].primary_exit_order_id.is_some());
    assert_eq!(plans_final[0].exit_covered_qty, fd("5"));
}

#[tokio::test]
async fn item5_partial_fill_resize_persists_cid_and_adopts_on_ambiguous_timeout_and_restart() {
    let dir = tempdir().unwrap();
    let broker = TestExchangePlugin::new("robinhood", ExecutionEnvironment::Paper, false);
    let (base, state) =
        start_gateway_with_plugin(dir.path(), broker.clone(), ExecutionEnvironment::Paper).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let http = reqwest::Client::new();

    let resp = post_simple_buy(&http, &base, "10", "cid-item5-entry", true).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry: Order = resp.json().await.unwrap();

    // 3/10 partial fill -> exit_tp v1 (qty=3).
    broker.fill_order(&entry.id, 3, "150.00").await;
    poll_plugin_once(&state, &plugin).await;
    assert_eq!(
        broker
            .inner
            .lock()
            .await
            .orders
            .iter()
            .filter(|o| o.side == OrderSide::Sell)
            .count(),
        1
    );

    // Remaining 7/10 fill -> upsize calls replace_order with deterministic exit_tp_*_v2 client_order_id;
    // broker accepts replacement THEN times out! Gateway immediately adopts via get_order_by_client_id
    // with ZERO duplicate sell submissions!
    broker.inner.lock().await.accept_replace_then_timeout_count = 1;
    broker.fill_order(&entry.id, 7, "151.00").await;
    poll_plugin_once(&state, &plugin).await;

    let (rep_cid, rep_id, sell_submit_count) = {
        let st = broker.inner.lock().await;
        assert_eq!(st.replaced_requests.len(), 1);
        let cid = st.replaced_requests[0]
            .1
            .client_order_id
            .clone()
            .expect("resize replace must carry deterministic client_order_id");
        assert!(cid.starts_with("exit_tp_") && cid.ends_with("_v2"), "{cid}");
        let rep = st
            .orders
            .iter()
            .find(|o| o.client_order_id == cid)
            .unwrap()
            .clone();
        let submits = st
            .submitted_wire_requests
            .iter()
            .filter(|r| r.side == OrderSide::Sell)
            .count();
        (cid, rep.id, submits)
    };
    assert_eq!(sell_submit_count, 1);

    let plans = state.exit_plans.lock().await.list_all();
    assert_eq!(plans[0].status, GatewayExitPlanStatus::Armed);
    assert_eq!(
        plans[0].primary_exit_order_id.as_deref(),
        Some(rep_id.as_str())
    );
    assert!(plans[0].pending_resize_replace_cid.is_none());
    assert_eq!(plans[0].exit_covered_qty, fd("10"));

    // Verify recovery from persisted JSON if process crashed mid-resize with old exit Canceled:
    let mut crashed_plan = plans[0].clone();
    crashed_plan.primary_exit_order_id = Some("old-canceled-exit".to_string());
    crashed_plan.exit_revision = 1;
    crashed_plan.pending_resize_replace_cid = Some(rep_cid);
    let mut old_canceled = sample_order(
        "old-canceled-exit",
        "exit_tp_old_v1",
        "robinhood",
        OrderSide::Sell,
        OrderType::Limit,
        OrderClass::Simple,
        "3",
        Some("170"),
        None,
    );
    old_canceled.status = OrderStatus::Canceled;
    old_canceled.raw_status = "canceled".to_string();
    broker.insert_order(old_canceled).await;
    state.exit_plans.lock().await.upsert(crashed_plan).unwrap();

    // Reload GatewayState from disk (cold restart recovery) and reconcile:
    let raw_json = std::fs::read_to_string(dir.path().join(PENDING_EXIT_PLANS_FILE_NAME)).unwrap();
    assert!(raw_json.contains("pending_resize_replace_cid"));
    let reg2 = PluginRegistry::new("robinhood");
    reg2.register(broker.clone()).unwrap();
    let state2 = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        reg2,
    )
    .unwrap();
    reconcile_exit_plans_for_plugin(&state2, &plugin).await;

    let recovered = state2.exit_plans.lock().await.list_all();
    assert_eq!(
        recovered[0].primary_exit_order_id.as_deref(),
        Some(rep_id.as_str())
    );
    assert!(recovered[0].pending_resize_replace_cid.is_none());
    assert_eq!(
        broker
            .inner
            .lock()
            .await
            .submitted_wire_requests
            .iter()
            .filter(|r| r.side == OrderSide::Sell)
            .count(),
        1
    );
}

#[tokio::test]
async fn item5_cross_field_pending_replace_guard_dual_cid_fallthrough_and_inplace_id() {
    let dir = tempdir().unwrap();
    let broker = TestExchangePlugin::new("robinhood", ExecutionEnvironment::Paper, false);
    let plugin: Arc<dyn gateway_plugin_sdk::BrokerPlugin> = broker.clone();
    let (base, state) =
        start_gateway_with_plugin(dir.path(), broker.clone(), ExecutionEnvironment::Paper).await;
    let http = reqwest::Client::new();

    let submit = post_simple_buy(&http, &base, "10", "cid-item5-cross", true).await;
    assert_eq!(submit.status(), StatusCode::CREATED);
    let entry: Order = submit.json().await.unwrap();
    broker.fill_order(&entry.id, 10, "150.00").await;
    broker.set_live_price("AAPL", "138.00").await;
    poll_plugin_once(&state, &plugin).await;

    let plan = state.exit_plans.lock().await.list_all()[0].clone();
    let active_sl_id = plan.primary_exit_order_id.clone().unwrap();
    let active_sl = broker
        .inner
        .lock()
        .await
        .orders
        .iter()
        .find(|o| o.id == active_sl_id)
        .unwrap()
        .clone();

    // 1. In-place-ID replace recovery (`rep.id == active.id`): clears pending_resize_replace_cid.
    let mut inplace_plan = plan.clone();
    inplace_plan.pending_resize_replace_cid = Some(active_sl.client_order_id.clone());
    state.exit_plans.lock().await.upsert(inplace_plan).unwrap();
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let after_inplace = state.exit_plans.lock().await.list_all()[0].clone();
    assert!(after_inplace.pending_resize_replace_cid.is_none());

    // 2. Cross-field guard: pending_resize_replace_cid blocks software-stop mark-reprice!
    broker.inner.lock().await.fail_cid_probe_count = 1;
    let mut guard_plan = after_inplace.clone();
    guard_plan.pending_resize_replace_cid = Some("cid-resize-inflight".to_string());
    guard_plan.last_stop_reprice_at_utc = None;
    state.exit_plans.lock().await.upsert(guard_plan).unwrap();
    broker.set_live_price("AAPL", "134.00").await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(broker.inner.lock().await.replaced_requests.is_empty());

    // 3. Cross-field guard: pending_stop_replace_cid blocks partial-fill resize!
    broker.inner.lock().await.fail_cid_probe_count = 1;
    let mut stop_guard = state.exit_plans.lock().await.list_all()[0].clone();
    stop_guard.pending_resize_replace_cid = None;
    stop_guard.pending_stop_replace_cid = Some("cid-stop-inflight".to_string());
    state.exit_plans.lock().await.upsert(stop_guard).unwrap();
    broker
        .inner
        .lock()
        .await
        .positions
        .get_mut("AAPL")
        .unwrap()
        .qty = fd("4");
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(broker.inner.lock().await.replaced_requests.is_empty());

    // 4. Dual-CID fallthrough in handle_canceled_primary_exit: absent stop CID probes Ok(None)
    //    and falls through to adopt live pending_resize_replace_cid with ZERO duplicate submits!
    let live_rep = sample_order(
        "live-resize-ord",
        "cid-live-resize",
        "robinhood",
        OrderSide::Sell,
        OrderType::Limit,
        OrderClass::Simple,
        "4",
        Some("134"),
        None,
    );
    {
        let mut st = broker.inner.lock().await;
        let sl = st.orders.iter_mut().find(|o| o.id == active_sl_id).unwrap();
        sl.status = OrderStatus::Canceled;
        sl.raw_status = "canceled".to_string();
        st.orders.push(live_rep);
    }
    let sells_before = broker
        .inner
        .lock()
        .await
        .submitted_wire_requests
        .iter()
        .filter(|r| r.side == OrderSide::Sell)
        .count();
    let mut dual_plan = state.exit_plans.lock().await.list_all()[0].clone();
    dual_plan.pending_stop_replace_cid = Some("cid-absent-stop".to_string());
    dual_plan.pending_resize_replace_cid = Some("cid-live-resize".to_string());
    state.exit_plans.lock().await.upsert(dual_plan).unwrap();
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let adopted = state.exit_plans.lock().await.list_all()[0].clone();
    assert_eq!(
        adopted.primary_exit_order_id.as_deref(),
        Some("live-resize-ord")
    );
    assert!(adopted.pending_resize_replace_cid.is_none());
    let sells = broker
        .inner
        .lock()
        .await
        .submitted_wire_requests
        .iter()
        .filter(|r| r.side == OrderSide::Sell)
        .count();
    assert_eq!(sells, sells_before);
}

#[allow(clippy::too_many_arguments)]
fn sample_order(
    id: &str,
    cid: &str,
    plugin_id: &str,
    side: OrderSide,
    order_type: OrderType,
    order_class: OrderClass,
    qty: &str,
    limit: Option<&str>,
    stop: Option<&str>,
) -> Order {
    Order {
        id: id.to_string(),
        client_order_id: cid.to_string(),
        plugin_id: plugin_id.to_string(),
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        side,
        order_type,
        order_class,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd(qty)),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: limit.map(fd),
        stop_price: stop.map(fd),
        extended_hours: false,
        status: OrderStatus::Submitted,
        raw_status: "held".to_string(),
        position_intent: Some(if side == OrderSide::Buy {
            PositionIntent::BuyToOpen
        } else {
            PositionIntent::SellToClose
        }),
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: None,
        legs: Vec::new(),
    }
}
