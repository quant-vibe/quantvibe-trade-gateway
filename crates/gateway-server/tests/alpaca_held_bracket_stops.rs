//! Zero-mock loopback HTTP regression tests for Alpaca hidden `held` bracket stop-loss leg recovery.
//!
//! When a bracket order's opening entry fills on Alpaca, `GET /v2/orders?status=open&nested=true`
//! returns only the active TP `limit` child (`legs: null`) and hides the sibling `held` `stop` /
//! `stop_limit` leg under the `filled` parent in `GET /v2/orders?status=closed&nested=true`.
//! These tests verify that `AlpacaPlugin::list_orders` recovers live `held` legs fail-closed
//! without resurrecting stale legs, making extra API calls on `oco`/`simple` books, or double-counting.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use gateway_core::{
    evaluate_pre_trade_policy, Account, AssetClass, ExecutionEnvironment, FixedDecimal,
    KillSwitchState, LiveSafetyLocks, OrderClass, OrderFilter, OrderRequest, OrderSide, OrderType,
    PolicyContext, Position, PositionIntent, RiskPolicyConfig, TimeInForce, WashSalePolicy,
};
use gateway_plugin_sdk::{BrokerPlugin, PluginRegistry};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Clone, Debug)]
struct RecordedRequest {
    status: String,
    nested: String,
    direction: Option<String>,
    symbols: Option<String>,
    limit: Option<String>,
}

#[derive(Default)]
struct LoopbackAlpacaState {
    requests: Vec<RecordedRequest>,
    open_orders: Value,
    closed_orders: Value,
    closed_by_single_symbol: BTreeMap<String, Value>,
    all_orders: Value,
    fail_closed_status: Option<StatusCode>,
}

async fn spawn_loopback_alpaca(
    initial: LoopbackAlpacaState,
) -> (String, Arc<Mutex<LoopbackAlpacaState>>) {
    let state = Arc::new(Mutex::new(initial));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/orders",
            get(
                |Query(q): Query<HashMap<String, String>>,
                 State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
                    let mut guard = st.lock().await;
                    let status = q.get("status").cloned().unwrap_or_default();
                    let symbols = q.get("symbols").cloned();
                    guard.requests.push(RecordedRequest {
                        status: status.clone(),
                        nested: q.get("nested").cloned().unwrap_or_default(),
                        direction: q.get("direction").cloned(),
                        symbols: symbols.clone(),
                        limit: q.get("limit").cloned(),
                    });
                    if status == "closed" {
                        if let Some(code) = guard.fail_closed_status {
                            return (
                                code,
                                Json(json!({ "message": "upstream closed orders unavailable" })),
                            );
                        }
                        if let Some(sym_csv) = symbols.as_deref() {
                            if !sym_csv.contains(',') {
                                if let Some(per_sym) = guard.closed_by_single_symbol.get(sym_csv) {
                                    return (StatusCode::OK, Json(per_sym.clone()));
                                }
                            }
                        }
                        return (StatusCode::OK, Json(guard.closed_orders.clone()));
                    }
                    if status == "all" {
                        return (StatusCode::OK, Json(guard.all_orders.clone()));
                    }
                    (StatusCode::OK, Json(guard.open_orders.clone()))
                },
            ),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), state)
}

fn paper_plugin(alpaca_url: &str) -> Arc<AlpacaPlugin> {
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKTESTBRACKET00001",
        "paper_secret_canary_bracket_01",
    )
    .unwrap();
    let cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(alpaca_url);
    Arc::new(AlpacaPlugin::new(cfg).unwrap())
}

struct OrderFixture<'a> {
    id: &'a str,
    symbol: &'a str,
    side: &'a str,
    order_type: &'a str,
    status: &'a str,
    order_class: Option<&'a str>,
    limit_price: Option<&'a str>,
    stop_price: Option<&'a str>,
    parent_order_id: Option<&'a str>,
    legs: Option<Vec<Value>>,
}

impl<'a> OrderFixture<'a> {
    fn new(
        id: &'a str,
        symbol: &'a str,
        side: &'a str,
        order_type: &'a str,
        status: &'a str,
    ) -> Self {
        Self {
            id,
            symbol,
            side,
            order_type,
            status,
            order_class: None,
            limit_price: None,
            stop_price: None,
            parent_order_id: None,
            legs: None,
        }
    }

    fn class(mut self, cls: &'a str) -> Self {
        self.order_class = Some(cls);
        self
    }

    fn limit(mut self, price: &'a str) -> Self {
        self.limit_price = Some(price);
        self
    }

    fn stop(mut self, price: &'a str) -> Self {
        self.stop_price = Some(price);
        self
    }

    fn parent(mut self, pid: &'a str) -> Self {
        self.parent_order_id = Some(pid);
        self
    }

    fn legs(mut self, legs: Vec<Value>) -> Self {
        self.legs = Some(legs);
        self
    }

    fn build(self) -> Value {
        json!({
            "id": self.id,
            "client_order_id": format!("cid-{}", self.id),
            "created_at": "2026-12-14T04:00:00Z",
            "updated_at": "2026-12-14T04:00:00Z",
            "submitted_at": "2026-12-14T04:00:00Z",
            "symbol": self.symbol,
            "asset_class": "us_equity",
            "qty": "10",
            "filled_qty": if self.status == "filled" { "10" } else { "0" },
            "order_class": self.order_class,
            "type": self.order_type,
            "order_type": self.order_type,
            "side": self.side,
            "time_in_force": "gtc",
            "limit_price": self.limit_price,
            "stop_price": self.stop_price,
            "status": self.status,
            "extended_hours": false,
            "parent_order_id": self.parent_order_id,
            "legs": self.legs
        })
    }
}

#[tokio::test]
async fn recovers_held_bracket_stop_leg_ignores_stale_and_preserves_netting() {
    let open_orders = json!([
        OrderFixture::new(
            "9c89a340-0000-4000-8000-000000000001",
            "U",
            "sell",
            "limit",
            "new"
        )
        .class("bracket")
        .limit("55.00")
        .build(),
        OrderFixture::new(
            "1438f528-0000-4000-8000-000000000002",
            "U",
            "sell",
            "limit",
            "pending_replace"
        )
        .class("bracket")
        .limit("56.00")
        .build(),
        OrderFixture::new("brk-tp-1", "BRK.B", "sell", "limit", "new")
            .class("bracket")
            .limit("480.00")
            .build(),
    ]);

    let closed_orders = json!([
        // Live filled parent for U holding the visible limit TP + hidden `held` stop leg.
        OrderFixture::new(
            "a561f670-0000-4000-8000-000000000000",
            "U",
            "buy",
            "limit",
            "filled"
        )
        .class("bracket")
        .limit("50.00")
        .legs(vec![
            OrderFixture::new(
                "9c89a340-0000-4000-8000-000000000001",
                "U",
                "sell",
                "limit",
                "new"
            )
            .class("bracket")
            .limit("55.00")
            .parent("a561f670-0000-4000-8000-000000000000")
            .build(),
            OrderFixture::new(
                "2a9e486b-0000-4000-8000-000000000003",
                "U",
                "sell",
                "stop",
                "held"
            )
            .class("bracket")
            .stop("47.50")
            .build(),
        ])
        .build(),
        // Stale closed bracket for U with all terminal legs -> never returned.
        OrderFixture::new("stale-parent-u", "U", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("stale-tp-u", "U", "sell", "limit", "filled")
                    .class("bracket")
                    .limit("52.00")
                    .build(),
                OrderFixture::new("stale-sl-u", "U", "sell", "stop", "canceled")
                    .class("bracket")
                    .stop("42.00")
                    .build(),
            ])
            .build(),
        // Unrelated closed bracket for U that does not match any active open bracket leg -> never returned.
        OrderFixture::new("unrelated-parent-u", "U", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![OrderFixture::new(
                "unrelated-sl-u",
                "U",
                "sell",
                "stop",
                "held"
            )
            .class("bracket")
            .stop("39.00")
            .build(),])
            .build(),
        // Live filled parent for BRK.B matching via open leg ID + recovering `held` stop_limit.
        OrderFixture::new("brk-parent-1", "BRK.B", "buy", "limit", "filled")
            .class("bracket")
            .limit("450.00")
            .legs(vec![
                OrderFixture::new("brk-tp-1", "BRK.B", "sell", "limit", "new")
                    .class("bracket")
                    .limit("480.00")
                    .build(),
                OrderFixture::new("brk-sl-1", "BRK.B", "sell", "stop_limit", "held")
                    .class("bracket")
                    .limit("429.00")
                    .stop("430.00")
                    .build(),
            ])
            .build(),
    ]);

    let (alpaca_url, alpaca_state) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        closed_orders,
        ..Default::default()
    })
    .await;
    let plugin = paper_plugin(&alpaca_url);

    // Even when caller sets limit=3 (exact count of open orders), recovered `held` legs must NOT be truncated.
    let orders = plugin
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: Some(3),
            symbols: Vec::new(),
        })
        .await
        .unwrap();

    let reqs = alpaca_state.lock().await.requests.clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].status, "open");
    assert_eq!(reqs[0].nested, "true");
    assert_eq!(reqs[1].status, "closed");
    assert_eq!(reqs[1].nested, "true");
    assert_eq!(reqs[1].direction.as_deref(), Some("desc"));
    assert_eq!(reqs[1].limit.as_deref(), Some("500"));
    let closed_sym_tokens: BTreeSet<&str> = reqs[1]
        .symbols
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .collect();
    assert_eq!(closed_sym_tokens, BTreeSet::from(["BRK.B", "U"]));

    let ids: Vec<&str> = orders.iter().map(|o| o.id.as_str()).collect();
    assert!(!ids.contains(&"a561f670-0000-4000-8000-000000000000"));
    assert!(!ids.contains(&"stale-sl-u"));
    assert!(!ids.contains(&"unrelated-sl-u"));
    assert!(!ids.contains(&"brk-parent-1"));

    // Recovered U stop leg: exact stop price, `held`, non-terminal, parent_order_id linked.
    let u_stop = orders
        .iter()
        .find(|o| o.id == "2a9e486b-0000-4000-8000-000000000003")
        .expect("missing recovered U held stop leg");
    assert_eq!(u_stop.order_type, OrderType::Stop);
    assert_eq!(u_stop.raw_status, "held");
    assert!(!u_stop.status.is_terminal());
    assert_eq!(
        u_stop.stop_price,
        Some(FixedDecimal::from_str_rounded("47.50").unwrap())
    );
    assert_eq!(
        u_stop.parent_order_id.as_deref(),
        Some("a561f670-0000-4000-8000-000000000000")
    );

    // Recovered BRK-B stop_limit leg: canonicalized symbol + parent_order_id linked.
    let brk_stop = orders
        .iter()
        .find(|o| o.id == "brk-sl-1")
        .expect("missing recovered BRK-B held stop_limit leg");
    assert_eq!(brk_stop.symbol, "BRK-B");
    assert_eq!(brk_stop.broker_symbol, "BRK.B");
    assert_eq!(brk_stop.order_type, OrderType::StopLimit);
    assert_eq!(brk_stop.raw_status, "held");
    assert_eq!(brk_stop.parent_order_id.as_deref(), Some("brk-parent-1"));

    // End-to-end HTTP `/v1/orders?status=open` preserves parent_order_id and `held` stop_price.
    let dir = tempdir().unwrap();
    let registry = PluginRegistry::new("alpaca");
    registry.register(plugin).unwrap();
    let srv_cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    let gw_state = GatewayState::new(srv_cfg, registry).unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(gw_state))
            .await
            .unwrap();
    });
    let resp = reqwest::Client::new()
        .get(format!("{gw_url}/v1/orders?status=open&limit=3"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["orders"].as_array().unwrap().len(), 5);

    // Zero double-counting in OpenOrderNetter: `brk-tp-1` receives backfilled `parent_order_id`
    // matching `brk-sl-1`, so TP + SL share the parent key and add zero phantom short exposure.
    let brk_only_orders: Vec<_> = orders.into_iter().filter(|o| o.symbol == "BRK-B").collect();
    assert_eq!(brk_only_orders.len(), 2);
    assert!(brk_only_orders
        .iter()
        .all(|o| o.parent_order_id.as_deref() == Some("brk-parent-1")));
    let positions = vec![Position {
        symbol: "BRK-B".to_string(),
        broker_symbol: "BRK.B".to_string(),
        asset_class: AssetClass::UsEquity,
        qty: FixedDecimal::from_i64(10).unwrap(),
        avg_entry_price: FixedDecimal::from_i64(450).unwrap(),
        current_price: FixedDecimal::from_i64(455).unwrap(),
        market_value: FixedDecimal::from_i64(4550).unwrap(),
        unrealized_pl: FixedDecimal::from_i64(50).unwrap(),
        cost_basis: None,
    }];
    let invested_usd =
        gateway_core::policy::compute_current_invested_usd(&positions, &brk_only_orders, None)
            .unwrap();
    assert_eq!(invested_usd, FixedDecimal::from_i64(4550).unwrap());

    let policy = RiskPolicyConfig {
        allowed_symbols: vec!["BRK-B".to_string()],
        max_order_notional: FixedDecimal::from_i64(5_000).unwrap(),
        max_single_position_pct: FixedDecimal::from_str_rounded("0.06").unwrap(),
        require_bracket_on_entry: false,
        wash_sale_policy: WashSalePolicy::Off,
        ..Default::default()
    };
    let ctx = PolicyContext {
        config: policy,
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: Account {
            plugin_id: "alpaca".into(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA001".into(),
            account_label: "***001".into(),
            status: "ACTIVE".into(),
            currency: "USD".into(),
            cash: FixedDecimal::from_i64(50_000).unwrap(),
            buying_power: FixedDecimal::from_i64(50_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(50_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(100_000).unwrap()),
            options_trading_level: 2,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        },
        positions,
        asset: None,
        daily_pnl: FixedDecimal::ZERO,
        orders_submitted_today: 0,
        reference_price: Some(FixedDecimal::from_i64(455).unwrap()),
        market_clock: None,
        open_orders: brk_only_orders,
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    };
    let check_req = OrderRequest {
        plugin_id: None,
        symbol: "BRK-B".to_string(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::from_i64(1).unwrap()),
        notional: None,
        limit_price: Some(FixedDecimal::from_i64(455).unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-brk-addon".to_string(),
        position_intent: Some(PositionIntent::BuyToOpen),
        take_profit: None,
        stop_loss: None,
        reference_price: Some(FixedDecimal::from_i64(455).unwrap()),
        extra: BTreeMap::new(),
    };
    let decision = evaluate_pre_trade_policy(&check_req, &ctx);
    assert!(!decision.allowed);
    assert!(
        decision
            .rejection_reasons
            .iter()
            .any(|r| r.contains("brk-sl-1")),
        "{:?}",
        decision.rejection_reasons
    );
}

#[tokio::test]
async fn parent_order_id_match_recovers_held_leg_and_skips_canceled_stop() {
    let open_orders = json!([
        OrderFixture::new("tp-replaced-nvda", "NVDA", "sell", "limit", "new")
            .class("bracket")
            .limit("150.00")
            .parent("parent-nvda-1")
            .build(),
        OrderFixture::new("tp-aapl-canceled-stop", "AAPL", "sell", "limit", "new")
            .class("bracket")
            .limit("240.00")
            .build(),
    ]);
    let closed_orders = json!([
        OrderFixture::new("parent-nvda-1", "NVDA", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("tp-orig-nvda", "NVDA", "sell", "limit", "replaced")
                    .class("bracket")
                    .limit("145.00")
                    .build(),
                OrderFixture::new("sl-held-nvda", "NVDA", "sell", "stop", "held")
                    .class("bracket")
                    .stop("120.00")
                    .build(),
            ])
            .build(),
        OrderFixture::new("parent-aapl-1", "AAPL", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("tp-aapl-canceled-stop", "AAPL", "sell", "limit", "new")
                    .class("bracket")
                    .limit("240.00")
                    .build(),
                OrderFixture::new("sl-canceled-aapl", "AAPL", "sell", "stop", "canceled")
                    .class("bracket")
                    .stop("210.00")
                    .build(),
            ])
            .build(),
    ]);

    let (alpaca_url, _) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        closed_orders,
        ..Default::default()
    })
    .await;
    let orders = paper_plugin(&alpaca_url)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: Some(100),
            symbols: Vec::new(),
        })
        .await
        .unwrap();

    let ids: Vec<&str> = orders.iter().map(|o| o.id.as_str()).collect();
    assert!(ids.contains(&"sl-held-nvda"));
    assert!(!ids.contains(&"sl-canceled-aapl"));
}

#[tokio::test]
async fn oco_simple_and_nested_brackets_and_non_open_queries_make_only_one_request() {
    let open_orders = json!([
        OrderFixture::new("oco-1", "MSFT", "sell", "limit", "new")
            .class("oco")
            .limit("450.00")
            .legs(vec![OrderFixture::new(
                "oco-sl-1", "MSFT", "sell", "stop", "held"
            )
            .class("oco")
            .stop("400.00")
            .build(),])
            .build(),
        OrderFixture::new("simple-1", "SPY", "sell", "limit", "new")
            .class("simple")
            .limit("610.00")
            .build(),
        OrderFixture::new("unfilled-bracket-1", "QQQ", "buy", "limit", "new")
            .class("bracket")
            .limit("500.00")
            .legs(vec![OrderFixture::new(
                "unfilled-sl-1",
                "QQQ",
                "sell",
                "stop",
                "held",
            )
            .class("bracket")
            .stop("485.00")
            .build()])
            .build(),
        OrderFixture::new("oto-limit-1", "AMD", "sell", "limit", "new")
            .class("oto")
            .limit("180.00")
            .build(),
    ]);

    let (alpaca_url, alpaca_state) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        closed_orders: json!([]),
        all_orders: json!([]),
        ..Default::default()
    })
    .await;
    let plugin = paper_plugin(&alpaca_url);

    let open_res = plugin
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(open_res.len(), 4);
    assert_eq!(alpaca_state.lock().await.requests.len(), 1);

    let closed_res = plugin
        .list_orders(&OrderFilter {
            status: Some("closed".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    assert!(closed_res.is_empty());
    assert_eq!(alpaca_state.lock().await.requests.len(), 2);

    let all_res = plugin
        .list_orders(&OrderFilter {
            status: Some("all".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    assert!(all_res.is_empty());
    let reqs = alpaca_state.lock().await.requests.clone();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].status, "open");
    assert_eq!(reqs[1].status, "closed");
    assert_eq!(reqs[2].status, "all");
}

#[tokio::test]
async fn closed_lookup_failure_fails_closed_and_chunks_over_25_symbols() {
    let open_orders = json!([OrderFixture::new("tp-fail-u", "U", "sell", "limit", "new")
        .class("bracket")
        .limit("55.00")
        .build(),]);
    let (alpaca_url, _) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        fail_closed_status: Some(StatusCode::SERVICE_UNAVAILABLE),
        ..Default::default()
    })
    .await;
    let err = paper_plugin(&alpaca_url)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .expect_err("503 on secondary status=closed lookup must fail closed");
    assert!(!err.to_string().is_empty());

    let mut expected_syms = BTreeSet::new();
    let mut many_open = Vec::new();
    let mut many_closed = Vec::new();
    for i in 0..27u32 {
        let sym = format!(
            "SYM{}{}",
            (b'A' + (i / 26) as u8) as char,
            (b'A' + (i % 26) as u8) as char
        );
        expected_syms.insert(sym.clone());
        let tp_id = format!("tp-{i}");
        let sl_id = format!("sl-{i}");
        let parent_id = format!("parent-{i}");
        many_open.push(
            OrderFixture::new(&tp_id, &sym, "sell", "limit", "new")
                .class("bracket")
                .limit("110.00")
                .build(),
        );
        many_closed.push(
            OrderFixture::new(&parent_id, &sym, "buy", "market", "filled")
                .class("bracket")
                .legs(vec![
                    OrderFixture::new(&tp_id, &sym, "sell", "limit", "new")
                        .class("bracket")
                        .limit("110.00")
                        .build(),
                    OrderFixture::new(&sl_id, &sym, "sell", "stop", "held")
                        .class("bracket")
                        .stop("90.00")
                        .build(),
                ])
                .build(),
        );
    }

    let (chunk_url, chunk_state) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders: Value::Array(many_open),
        closed_orders: Value::Array(many_closed),
        ..Default::default()
    })
    .await;
    let orders = paper_plugin(&chunk_url)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: Some(100),
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(orders.len(), 54);
    let reqs = chunk_state.lock().await.requests.clone();
    assert_eq!(reqs.len(), 3);
    let chunk1: BTreeSet<String> = reqs[1]
        .symbols
        .as_ref()
        .unwrap()
        .split(',')
        .map(str::to_string)
        .collect();
    let chunk2: BTreeSet<String> = reqs[2]
        .symbols
        .as_ref()
        .unwrap()
        .split(',')
        .map(str::to_string)
        .collect();
    assert_eq!(chunk1.len(), 25);
    assert_eq!(chunk2.len(), 2);
    assert!(chunk1.is_disjoint(&chunk2));
    assert_eq!(
        chunk1.union(&chunk2).cloned().collect::<BTreeSet<_>>(),
        expected_syms
    );
}

#[tokio::test]
async fn same_symbol_multi_bracket_and_unfilled_addon_still_recover_held_stops() {
    let open_orders = json!([
        // (a) XOM has BOTH a detached filled bracket (hidden SL) AND an unfilled nested add-on bracket.
        OrderFixture::new("xom-tp-1", "XOM", "sell", "limit", "new")
            .class("bracket")
            .limit("125.00")
            .build(),
        OrderFixture::new("xom-addon-entry", "XOM", "buy", "limit", "new")
            .class("bracket")
            .limit("110.00")
            .legs(vec![
                OrderFixture::new("xom-addon-tp", "XOM", "sell", "limit", "held")
                    .class("bracket")
                    .limit("130.00")
                    .build(),
                OrderFixture::new("xom-addon-sl", "XOM", "sell", "stop", "held")
                    .class("bracket")
                    .stop("102.00")
                    .build(),
            ])
            .build(),
        // (b) META has TWO detached filled brackets: parent-1 shows both legs, parent-2 hides its SL.
        OrderFixture::new("meta-tp-1", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("650.00")
            .parent("meta-parent-1")
            .build(),
        OrderFixture::new("meta-sl-1", "META", "sell", "stop", "new")
            .class("bracket")
            .stop("580.00")
            .parent("meta-parent-1")
            .build(),
        OrderFixture::new("meta-tp-2", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("660.00")
            .parent("meta-parent-2")
            .build(),
    ]);
    let closed_orders = json!([
        OrderFixture::new("xom-parent-1", "XOM", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("xom-tp-1", "XOM", "sell", "limit", "new")
                    .class("bracket")
                    .limit("125.00")
                    .build(),
                OrderFixture::new("xom-sl-1", "XOM", "sell", "stop", "held")
                    .class("bracket")
                    .stop("105.00")
                    .build(),
            ])
            .build(),
        OrderFixture::new("meta-parent-2", "META", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("meta-tp-2", "META", "sell", "limit", "new")
                    .class("bracket")
                    .limit("660.00")
                    .build(),
                OrderFixture::new("meta-sl-2", "META", "sell", "stop", "held")
                    .class("bracket")
                    .stop("590.00")
                    .build(),
            ])
            .build(),
    ]);

    let (alpaca_url, _) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        closed_orders,
        ..Default::default()
    })
    .await;
    let orders = paper_plugin(&alpaca_url)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();

    let ids: BTreeSet<&str> = orders.iter().map(|o| o.id.as_str()).collect();
    assert!(ids.contains("xom-sl-1"), "got {ids:?}");
    assert!(ids.contains("meta-sl-2"), "got {ids:?}");
}

#[tokio::test]
async fn skips_malformed_non_bracket_closed_rows_and_retries_crowded_500_batches() {
    let open_orders = json!([
        OrderFixture::new("churn-tp-1", "CHURN", "sell", "limit", "new")
            .class("bracket")
            .limit("25.00")
            .build(),
        OrderFixture::new("prot-tp-1", "PROTECTED", "sell", "limit", "new")
            .class("bracket")
            .limit("95.00")
            .build(),
    ]);

    // 499 minimal non-bracket malformed-qty rows for CHURN + 1 CHURN bracket parent = 500 rows,
    // crowding PROTECTED out of the multi-symbol batch. Individual PROTECTED lookup recovers it.
    let mut batch_closed = Vec::with_capacity(500);
    for i in 0..499u32 {
        batch_closed.push(json!({
            "id": format!("churn-simple-{i}"),
            "symbol": "CHURN",
            "qty": "not-a-decimal",
            "order_class": "simple",
            "type": "limit",
            "side": "buy",
            "time_in_force": "day",
            "status": "filled"
        }));
    }
    batch_closed.push(
        OrderFixture::new("churn-parent-1", "CHURN", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("churn-tp-1", "CHURN", "sell", "limit", "new")
                    .class("bracket")
                    .limit("25.00")
                    .build(),
                OrderFixture::new("churn-sl-1", "CHURN", "sell", "stop", "held")
                    .class("bracket")
                    .stop("18.00")
                    .build(),
            ])
            .build(),
    );

    let protected_closed =
        json!([
            OrderFixture::new("prot-parent-1", "PROTECTED", "buy", "market", "filled")
                .class("bracket")
                .legs(vec![
                    OrderFixture::new("prot-tp-1", "PROTECTED", "sell", "limit", "new")
                        .class("bracket")
                        .limit("95.00")
                        .build(),
                    OrderFixture::new("prot-sl-1", "PROTECTED", "sell", "stop", "held")
                        .class("bracket")
                        .stop("75.00")
                        .build(),
                ])
                .build(),
        ]);

    let mut closed_by_single_symbol = BTreeMap::new();
    closed_by_single_symbol.insert("PROTECTED".to_string(), protected_closed);

    let (alpaca_url, alpaca_state) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders,
        closed_orders: Value::Array(batch_closed),
        closed_by_single_symbol,
        ..Default::default()
    })
    .await;
    let orders = paper_plugin(&alpaca_url)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();

    let ids: BTreeSet<&str> = orders.iter().map(|o| o.id.as_str()).collect();
    assert!(ids.contains("churn-sl-1"), "got {ids:?}");
    assert!(ids.contains("prot-sl-1"), "got {ids:?}");

    let reqs = alpaca_state.lock().await.requests.clone();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].status, "closed");
    assert_eq!(reqs[2].symbols.as_deref(), Some("PROTECTED"));
}

#[tokio::test]
async fn same_symbol_two_brackets_retries_singly_when_second_parent_is_crowded() {
    // Variant A: CHURN + META where META has TWO incomplete detached brackets (`meta-parent-1` &
    // `meta-parent-2`), and the 500-row batch returns `meta-parent-1` while crowding out `meta-parent-2`.
    let open_incomplete = json!([
        OrderFixture::new("churn-tp-1", "CHURN", "sell", "limit", "new")
            .class("bracket")
            .limit("25.00")
            .build(),
        OrderFixture::new("meta-tp-1", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("650.00")
            .parent("meta-parent-1")
            .build(),
        OrderFixture::new("meta-tp-2", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("660.00")
            .parent("meta-parent-2")
            .build(),
    ]);
    let mut batch_closed = Vec::with_capacity(500);
    for i in 0..498u32 {
        batch_closed.push(json!({
            "id": format!("churn-filler-{i}"),
            "symbol": "CHURN",
            "qty": "1",
            "order_class": "simple",
            "type": "limit",
            "side": "buy",
            "time_in_force": "day",
            "status": "filled"
        }));
    }
    batch_closed.push(
        OrderFixture::new("churn-parent-1", "CHURN", "buy", "market", "filled")
            .class("bracket")
            .legs(vec![
                OrderFixture::new("churn-tp-1", "CHURN", "sell", "limit", "new")
                    .class("bracket")
                    .limit("25.00")
                    .build(),
                OrderFixture::new("churn-sl-1", "CHURN", "sell", "stop", "held")
                    .class("bracket")
                    .stop("18.00")
                    .build(),
            ])
            .build(),
    );
    let meta_parent_1 = OrderFixture::new("meta-parent-1", "META", "buy", "market", "filled")
        .class("bracket")
        .legs(vec![
            OrderFixture::new("meta-tp-1", "META", "sell", "limit", "new")
                .class("bracket")
                .limit("650.00")
                .build(),
            OrderFixture::new("meta-sl-1", "META", "sell", "stop", "held")
                .class("bracket")
                .stop("580.00")
                .build(),
        ])
        .build();
    batch_closed.push(meta_parent_1.clone());

    let meta_parent_2 = OrderFixture::new("meta-parent-2", "META", "buy", "market", "filled")
        .class("bracket")
        .legs(vec![
            OrderFixture::new("meta-tp-2", "META", "sell", "limit", "new")
                .class("bracket")
                .limit("660.00")
                .build(),
            OrderFixture::new("meta-sl-2", "META", "sell", "stop", "held")
                .class("bracket")
                .stop("590.00")
                .build(),
        ])
        .build();

    let mut closed_by_single_symbol = BTreeMap::new();
    closed_by_single_symbol.insert(
        "META".to_string(),
        json!([meta_parent_1.clone(), meta_parent_2.clone()]),
    );

    let (url_a, state_a) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders: open_incomplete,
        closed_orders: Value::Array(batch_closed.clone()),
        closed_by_single_symbol: closed_by_single_symbol.clone(),
        ..Default::default()
    })
    .await;
    let orders_a = paper_plugin(&url_a)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    let ids_a: BTreeSet<&str> = orders_a.iter().map(|o| o.id.as_str()).collect();
    assert!(ids_a.contains("churn-sl-1"), "got {ids_a:?}");
    assert!(ids_a.contains("meta-sl-1"), "got {ids_a:?}");
    assert!(ids_a.contains("meta-sl-2"), "got {ids_a:?}");
    let reqs_a = state_a.lock().await.requests.clone();
    assert_eq!(reqs_a.len(), 3);
    assert_eq!(reqs_a[2].symbols.as_deref(), Some("META"));

    // Variant B: `meta-parent-1` is already paired in `open`, `meta-parent-2` is incomplete,
    // and the 500-row batch returns `meta-parent-1` while crowding out `meta-parent-2`.
    let open_paired_plus_orphan = json!([
        OrderFixture::new("churn-tp-1", "CHURN", "sell", "limit", "new")
            .class("bracket")
            .limit("25.00")
            .build(),
        OrderFixture::new("meta-tp-1", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("650.00")
            .parent("meta-parent-1")
            .build(),
        OrderFixture::new("meta-sl-1", "META", "sell", "stop", "new")
            .class("bracket")
            .stop("580.00")
            .parent("meta-parent-1")
            .build(),
        OrderFixture::new("meta-tp-2", "META", "sell", "limit", "new")
            .class("bracket")
            .limit("660.00")
            .parent("meta-parent-2")
            .build(),
    ]);
    let (url_b, state_b) = spawn_loopback_alpaca(LoopbackAlpacaState {
        open_orders: open_paired_plus_orphan,
        closed_orders: Value::Array(batch_closed),
        closed_by_single_symbol,
        ..Default::default()
    })
    .await;
    let orders_b = paper_plugin(&url_b)
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    let ids_b: BTreeSet<&str> = orders_b.iter().map(|o| o.id.as_str()).collect();
    assert!(ids_b.contains("meta-sl-2"), "got {ids_b:?}");
    let reqs_b = state_b.lock().await.requests.clone();
    assert_eq!(reqs_b.len(), 3);
    assert_eq!(reqs_b[2].symbols.as_deref(), Some("META"));
}
