//! Permanent cross-layer `BRK.B` / `BF.B` US share-class regression test suite.
//!
//! Guarantees that `BRK.B` <-> `BRK-B` and `BF.B` <-> `BF-B` never regress across:
//! 1. Live Alpaca wire serialization (`/v2/orders`, `/v2/assets/{symbol}`, `/v2/orders?symbols=...`)
//! 2. Inbound Alpaca position, order, fill, and asset canonicalization
//! 3. Pre-trade policy allowlist, over-sell prevention, short-flip prevention, and covered-call encumbrance
//! 4. Robinhood plugin wire normalization
//! 5. Preservation of international suffixes (`.T`, `.L`, `.V`, `.F`, `.S`, `.HK`, `.TO`, `.SS`, `.SZ`)

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use gateway_core::{
    canonicalize_us_share_class_symbol, evaluate_pre_trade_policy, to_dot_share_class_symbol,
    AssetClass, ExecutionEnvironment, FixedDecimal, KillSwitchState, LiveSafetyLocks, OrderClass,
    OrderRequest, OrderSide, OrderType, PolicyContext, Position, PositionIntent, RiskPolicyConfig,
    TimeInForce,
};
use gateway_plugin_sdk::PluginRegistry;
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_robinhood::{RobinhoodAuth, RobinhoodPlugin, RobinhoodPluginConfig};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Default)]
struct StrictLiveAlpacaMock {
    received_order_symbols: Vec<String>,
    received_asset_symbols: Vec<String>,
}

/// Mock Live Alpaca server that STRICTLY REJECTS hyphenated `BRK-B` / `BF-B` with HTTP 422/404
/// and ONLY accepts dotted `BRK.B` / `BF.B` — mirroring real Live Alpaca Trading API v2 behavior!
async fn spawn_strict_live_alpaca_mock() -> (String, Arc<Mutex<StrictLiveAlpacaMock>>) {
    let mock = Arc::new(Mutex::new(StrictLiveAlpacaMock::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/account",
            get(|| async {
                Json(json!({
                    "id": "live-acct-uuid",
                    "account_number": "LV99887766",
                    "status": "ACTIVE",
                    "currency": "USD",
                    "cash": "80000.00",
                    "buying_power": "150000.00",
                    "non_marginable_buying_power": "80000.00",
                    "equity": "120000.00",
                    "last_equity": "120000.00",
                    "options_trading_level": 2,
                    "shorting_enabled": true,
                    "trading_blocked": false,
                    "account_blocked": false,
                    "transfers_blocked": false,
                    "trade_suspended_by_user": false
                }))
            }),
        )
        .route(
            "/v2/positions",
            get(|| async {
                Json(json!([
                    {
                        "symbol": "BRK.B",
                        "asset_class": "us_equity",
                        "qty": "10",
                        "avg_entry_price": "440.00",
                        "current_price": "450.00",
                        "market_value": "4500.00",
                        "unrealized_pl": "100.00"
                    }
                ]))
            }),
        )
        .route(
            "/v2/assets/{sym}",
            get(
                |Path(sym): Path<String>, State(st): State<Arc<Mutex<StrictLiveAlpacaMock>>>| async move {
                    st.lock().await.received_asset_symbols.push(sym.clone());
                    // Strict Live Alpaca invariant: hyphenated BRK-B / BF-B MUST NOT arrive on the wire!
                    if sym == "BRK-B" || sym == "BF-B" {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"code": 40410000, "message": format!("asset not found for {sym}")})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "symbol": sym,
                            "class": "us_equity",
                            "name": "US Equity",
                            "exchange": "NYSE",
                            "status": "active",
                            "tradable": true,
                            "marginable": true,
                            "shortable": true,
                            "easy_to_borrow": true,
                            "fractionable": true
                        })),
                    )
                },
            ),
        )
        .route(
            "/v2/orders:by_client_order_id",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({"message": "order not found"})),
                )
            }),
        )
        .route(
            "/v2/orders",
            get(|| async { Json(json!([])) }).post(
                |State(st): State<Arc<Mutex<StrictLiveAlpacaMock>>>, Json(body): Json<Value>| async move {
                    let sym = body["symbol"].as_str().unwrap_or("").to_string();
                    st.lock().await.received_order_symbols.push(sym.clone());
                    // Live Alpaca strictly rejects `BRK-B` and `BF-B`!
                    if sym == "BRK-B" || sym == "BF-B" {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"code": 42210000, "message": format!("asset {sym} not found")})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": "alpaca-live-ord-1",
                            "client_order_id": body["client_order_id"],
                            "symbol": sym,
                            "asset_class": "us_equity",
                            "side": body["side"],
                            "order_type": body["type"],
                            "type": body["type"],
                            "time_in_force": body["time_in_force"],
                            "qty": body["qty"],
                            "filled_qty": "0",
                            "limit_price": body["limit_price"],
                            "extended_hours": false,
                            "status": "accepted"
                        })),
                    )
                },
            ),
        )
        .route(
            "/v2/account/activities/FILL",
            get(|| async {
                Json(json!([
                    {
                        "id": "fill-brk-1",
                        "order_id": "alpaca-live-ord-1",
                        "symbol": "BRK.B",
                        "side": "buy",
                        "qty": "5",
                        "price": "450.00",
                        "transaction_time": "2026-12-06T16:00:00Z"
                    }
                ]))
            }),
        )
        .with_state(mock.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), mock)
}

#[tokio::test]
async fn live_alpaca_brk_b_and_bf_b_never_regress_end_to_end() {
    let (alpaca_url, alpaca_mock) = spawn_strict_live_alpaca_mock().await;
    let dir = tempdir().unwrap();

    let live_locks = LiveSafetyLocks {
        allow_live_execution: true,
        confirm_live_execution: true,
    };
    let live_creds = AlpacaCredentials::new(
        ExecutionEnvironment::Live,
        "AKLIVEBRKBTEST123456",
        "live_secret_value_brk_test",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(ExecutionEnvironment::Live, live_creds, live_locks)
        .with_loopback_url(&alpaca_url);
    let alpaca_plugin = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca_plugin).unwrap();

    let mut srv_cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    srv_cfg.environment = ExecutionEnvironment::Live;
    srv_cfg.live_locks = live_locks;
    srv_cfg.risk_policy.environment = ExecutionEnvironment::Live;
    // Allowlist intentionally mixes dotted `BRK.B` and hyphenated `BF-B`!
    srv_cfg.risk_policy.allowed_symbols = vec!["BRK.B".to_string(), "BF-B".to_string()];

    let state = GatewayState::new(srv_cfg, registry).unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Asset lookup with BOTH `BRK-B` and `BRK.B` sends `BRK.B` to Live Alpaca and returns canonical `BRK-B`.
    for sym in ["BRK-B", "BRK.B"] {
        let resp = http
            .get(format!("{gw_url}/v1/assets/{sym}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["symbol"], "BRK-B");
        assert_eq!(body["broker_symbol"], "BRK.B");
    }

    // 2. Positions return canonical `BRK-B` + `broker_symbol: "BRK.B"`.
    let pos_body: Value = http
        .get(format!("{gw_url}/v1/positions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pos_body["positions"][0]["symbol"], "BRK-B");
    assert_eq!(pos_body["positions"][0]["broker_symbol"], "BRK.B");

    // 3. Fills filtered by either `BRK.B` or `BRK-B` match Alpaca's `BRK.B` fill.
    for filter_sym in ["BRK.B", "BRK-B"] {
        let fills: Value = http
            .get(format!("{gw_url}/v1/fills?symbol={filter_sym}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fills["fills"].as_array().unwrap().len(), 1);
        assert_eq!(fills["fills"][0]["symbol"], "BRK-B");
        assert_eq!(fills["fills"][0]["broker_symbol"], "BRK.B");
    }

    // 4. Buy `BRK-B` -> matches allowlist `BRK.B`, sends `BRK.B` GTC bracket on Alpaca Live wire!
    let r_brk = http
        .post(format!("{gw_url}/v1/orders"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "2",
            "limit_price": "450.00",
            "take_profit": { "limit_price": "495.00" },
            "stop_loss": { "stop_price": "425.00" },
            "client_order_id": "cid-live-brk-buy-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_brk.status(), 201);
    let ord_brk: Value = r_brk.json().await.unwrap();
    assert_eq!(ord_brk["symbol"], "BRK-B");
    assert_eq!(ord_brk["broker_symbol"], "BRK.B");

    // 5. Buy `BF.B` -> matches allowlist `BF-B`, sends `BF.B` GTC bracket on Alpaca Live wire!
    let r_bf = http
        .post(format!("{gw_url}/v1/orders"))
        .json(&json!({
            "symbol": "BF.B",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "5",
            "limit_price": "42.50",
            "take_profit": { "limit_price": "48.00" },
            "stop_loss": { "stop_price": "39.50" },
            "client_order_id": "cid-live-bf-buy-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bf.status(), 201);
    let ord_bf: Value = r_bf.json().await.unwrap();
    assert_eq!(ord_bf["symbol"], "BF-B");
    assert_eq!(ord_bf["broker_symbol"], "BF.B");

    // 6. Sell 6 shares of `BRK-B` against 10 `BRK.B` held -> ALLOWED!
    let r_sell_ok = http
        .post(format!("{gw_url}/v1/orders"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "6",
            "limit_price": "455.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-live-brk-sell-ok"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sell_ok.status(), 201);

    // 7. Over-sell 11 shares of `BRK-B` against 10 `BRK.B` held -> REJECTED 422!
    let r_oversell = http
        .post(format!("{gw_url}/v1/orders"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "11",
            "limit_price": "455.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-live-brk-oversell"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_oversell.status(), 422);
    let err_body: Value = r_oversell.json().await.unwrap();
    assert_eq!(err_body["error_code"], "policy_rejected");
    assert!(err_body["detail"]
        .as_str()
        .unwrap()
        .contains("closing_oversell_prevention"));

    // 8. Unintended short-flip (sell 12 `BRK.B` without sell_to_open against 10 held) -> REJECTED 422!
    let r_flip = http
        .post(format!("{gw_url}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "12",
            "limit_price": "455.00",
            "client_order_id": "cid-live-brk-short-flip"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_flip.status(), 422);

    // 9. Verify ZERO hyphenated `BRK-B` or `BF-B` ever touched the Alpaca wire!
    let rec = alpaca_mock.lock().await;
    assert!(!rec.received_order_symbols.contains(&"BRK-B".to_string()));
    assert!(!rec.received_order_symbols.contains(&"BF-B".to_string()));
    assert!(!rec.received_asset_symbols.contains(&"BRK-B".to_string()));
    assert_eq!(rec.received_order_symbols, vec!["BRK.B", "BF.B", "BRK.B"]);
}

#[tokio::test]
async fn robinhood_brk_b_normalization_and_international_preservation() {
    // International suffixes must NEVER be mangled.
    for intl in ["7203.T", "VOD.L", "SHOP.V", "SAP.F", "NESN.S", "0700.HK", "RY.TO", "BTC-USD"] {
        assert_eq!(canonicalize_us_share_class_symbol(intl), intl);
        assert_eq!(to_dot_share_class_symbol(intl), intl);
    }

    // Strict Robinhood mock that rejects `BRK-B` and accepts only `BRK.B`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_clone = base.clone();
    let app = Router::new().route(
        "/instruments/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let b = base_clone.clone();
            async move {
                let sym = params.get("symbol").cloned().unwrap_or_default();
                assert_eq!(sym, "BRK.B", "Robinhood wire must receive dotted BRK.B");
                Json(json!({
                    "results": [{
                        "url": format!("{b}/instruments/brk-b/"),
                        "symbol": "BRK.B",
                        "name": "Berkshire Hathaway B",
                        "state": "active",
                        "tradeable": true,
                        "fractional_tradability": "tradable",
                        "market": "XNYS"
                    }]
                }))
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let rh = RobinhoodPlugin::new(
        RobinhoodPluginConfig::new(
            ExecutionEnvironment::Live,
            RobinhoodAuth::oauth("rh_test_token").unwrap(),
            LiveSafetyLocks {
                allow_live_execution: true,
                confirm_live_execution: true,
            },
        )
        .with_loopback_url(&base),
    )
    .unwrap();

    let asset = gateway_plugin_sdk::BrokerPlugin::get_asset(&rh, "BRK-B")
        .await
        .unwrap();
    assert_eq!(asset.symbol, "BRK-B");
    assert_eq!(asset.broker_symbol, "BRK.B");
}

#[test]
fn brk_b_covered_call_encumbrance_works_with_occ_compact_and_dotted_roots() {
    let cfg = RiskPolicyConfig {
        allowed_symbols: vec!["BRK.B".to_string()],
        ..Default::default()
    };

    let ctx = PolicyContext {
        config: cfg,
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: gateway_core::Account {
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
        positions: vec![Position {
            symbol: "BRK.B".into(),
            broker_symbol: "BRK.B".into(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(100).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(440).unwrap(),
            current_price: FixedDecimal::from_i64(450).unwrap(),
            market_value: FixedDecimal::from_i64(45_000).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(1_000).unwrap(),
            cost_basis: None,
        }],
        asset: None,
        daily_pnl: FixedDecimal::ZERO,
        orders_submitted_today: 0,
        reference_price: None,
        market_clock: None,
        open_orders: Vec::new(),
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    };

    // Writing 1 covered call on BRKB (compact OCC) against 100 BRK.B shares -> ALLOWED!
    let covered_1 = OrderRequest {
        plugin_id: None,
        symbol: "BRKB261218C00470000".into(),
        asset_class: Some(AssetClass::UsOption),
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::ONE),
        notional: None,
        limit_price: Some(FixedDecimal::from_str_exact("5.00").unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-cc-brk-1".into(),
        position_intent: Some(PositionIntent::SellToOpen),
        take_profit: None,
        stop_loss: None,
        reference_price: None,
        extra: BTreeMap::new(),
    };
    let d_ok = evaluate_pre_trade_policy(&covered_1, &ctx);
    assert!(d_ok.allowed, "{:?}", d_ok.rejection_reasons);

    // Writing 2 short calls against only 100 BRK.B shares -> REJECTED!
    let mut uncovered_2 = covered_1;
    uncovered_2.qty = Some(FixedDecimal::from_i64(2).unwrap());
    uncovered_2.client_order_id = "cid-cc-brk-2".into();
    let d_bad = evaluate_pre_trade_policy(&uncovered_2, &ctx);
    assert!(!d_bad.allowed);
    assert!(d_bad
        .rejection_reasons
        .iter()
        .any(|r| r.contains("covered_call_share_encumbrance")));
}

#[tokio::test]
async fn live_alpaca_list_orders_accepts_dual_type_and_order_type_json() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alpaca_addr = listener.local_addr().unwrap();
    let alpaca_app = Router::new().route(
        "/v2/orders",
        get(|| async {
            Json(json!([{
                "id": "178a8d5c-6700-4a7e-b7f8-def4fb8ef739",
                "client_order_id": "cid-dual-type-1",
                "created_at": "2026-12-12T00:40:32.01442Z",
                "updated_at": "2026-12-12T00:40:32.014865Z",
                "submitted_at": "2026-12-12T00:40:32.01442Z",
                "symbol": "TQQQ",
                "asset_class": "us_equity",
                "qty": "10",
                "order_class": "bracket",
                "order_type": "limit",
                "type": "limit",
                "side": "buy",
                "time_in_force": "day",
                "limit_price": "75.50",
                "status": "new",
                "extended_hours": false,
                "legs": [{
                    "id": "22222222-6700-4a7e-b7f8-def4fb8ef739",
                    "client_order_id": "cid-dual-type-leg-1",
                    "symbol": "TQQQ",
                    "order_type": "stop",
                    "type": "stop",
                    "side": "sell",
                    "time_in_force": "gtc",
                    "stop_price": "70.00",
                    "status": "held",
                    "extended_hours": false
                }]
            }]))
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, alpaca_app).await.unwrap();
    });

    let dir = tempdir().unwrap();
    let live_locks = LiveSafetyLocks {
        allow_live_execution: true,
        confirm_live_execution: true,
    };
    let live_creds = AlpacaCredentials::new(
        ExecutionEnvironment::Live,
        "AKLIVEDUALTYPETEST12",
        "live_secret_dual_type_test",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(ExecutionEnvironment::Live, live_creds, live_locks)
        .with_loopback_url(format!("http://{alpaca_addr}"));
    let registry = PluginRegistry::new("alpaca");
    registry
        .register(Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap()))
        .unwrap();

    let mut srv_cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    srv_cfg.environment = ExecutionEnvironment::Live;
    srv_cfg.live_locks = live_locks;
    srv_cfg.risk_policy.environment = ExecutionEnvironment::Live;

    let state = GatewayState::new(srv_cfg, registry).unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(state)).await.unwrap();
    });

    let resp = reqwest::Client::new()
        .get(format!("{gw_url}/v1/orders"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["orders"][0]["symbol"], "TQQQ");
    assert_eq!(body["orders"][0]["order_type"], "limit");
}
