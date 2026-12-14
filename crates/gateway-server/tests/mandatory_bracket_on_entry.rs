//! End-to-end integration tests for mandatory broker-native bracket protection on entry
//! (`require_bracket_on_entry: true` default) against both PaperSim and loopback Alpaca Trading API v2.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, ProtoOrder, ProtoOrderClass, ProtoOrderSide,
    ProtoOrderType, ProtoStopLossSpec, ProtoSubmitOrderRequest, ProtoTakeProfitSpec,
    ProtoTimeInForce, ProtoUserTradingPreferences, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{ExecutionEnvironment, FixedDecimal, LiveSafetyLocks};
use gateway_plugin_sdk::PluginRegistry;
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Default)]
struct LoopbackAlpacaState {
    submitted_orders: Vec<Value>,
}

async fn spawn_loopback_alpaca_server() -> (String, Arc<Mutex<LoopbackAlpacaState>>) {
    let st = Arc::new(Mutex::new(LoopbackAlpacaState::default()));
    let app = Router::new()
        .route(
            "/v2/account",
            get(|| async {
                Json(json!({
                    "id": "acct-paper-bracket",
                    "account_number": "PA99887766",
                    "status": "ACTIVE",
                    "currency": "USD",
                    "cash": "50000.00",
                    "buying_power": "100000.00",
                    "non_marginable_buying_power": "50000.00",
                    "equity": "100000.00",
                    "last_equity": "100000.00",
                    "options_trading_level": 2,
                    "shorting_enabled": true,
                    "trading_blocked": false,
                    "account_blocked": false,
                    "transfers_blocked": false,
                    "trade_suspended_by_user": false,
                    "pattern_day_trader": false,
                    "daytrade_count": 0
                }))
            }),
        )
        .route(
            "/v2/positions",
            get(|| async {
                Json(json!([
                    {
                        "symbol": "AAPL",
                        "asset_class": "us_equity",
                        "qty": "10",
                        "avg_entry_price": "220.00",
                        "current_price": "225.00",
                        "market_value": "2250.00",
                        "unrealized_pl": "50.00",
                        "cost_basis": "2200.00"
                    }
                ]))
            }),
        )
        .route(
            "/v2/clock",
            get(|| async {
                Json(json!({
                    "timestamp": "2026-12-07T15:30:00Z",
                    "is_open": true,
                    "next_open": "2026-12-08T14:30:00Z",
                    "next_close": "2026-12-07T21:00:00Z"
                }))
            }),
        )
        .route(
            "/v2/assets/{symbol}",
            get(|axum::extract::Path(sym): axum::extract::Path<String>| async move {
                let is_opt = sym.len() >= 15;
                Json(json!({
                    "symbol": sym,
                    "class": if is_opt { "us_option" } else { "us_equity" },
                    "name": "Loopback Asset",
                    "exchange": "NASDAQ",
                    "status": "active",
                    "tradable": true,
                    "marginable": !is_opt,
                    "shortable": !is_opt,
                    "easy_to_borrow": !is_opt,
                    "fractionable": !is_opt,
                    "overnight_tradable": !is_opt
                }))
            }),
        )
        .route(
            "/v2/orders:by_client_order_id",
            get(|| async { (StatusCode::NOT_FOUND, Json(json!({"message": "not found"}))) }),
        )
        .route(
            "/v2/account/activities/FILL",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/v2/orders",
            get(|| async { Json(json!([])) }).post(
                |State(state): State<Arc<Mutex<LoopbackAlpacaState>>>, Json(body): Json<Value>| async move {
                    let mut guard = state.lock().await;
                    guard.submitted_orders.push(body.clone());
                    let idx = guard.submitted_orders.len();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": format!("alpaca-ord-{idx}"),
                            "client_order_id": body["client_order_id"],
                            "symbol": body["symbol"],
                            "asset_class": "us_equity",
                            "side": body["side"],
                            "type": body["type"],
                            "order_class": body.get("order_class").and_then(Value::as_str).unwrap_or("simple"),
                            "time_in_force": body["time_in_force"],
                            "qty": body["qty"],
                            "filled_qty": "0",
                            "limit_price": body.get("limit_price"),
                            "extended_hours": body.get("extended_hours").and_then(Value::as_bool).unwrap_or(false),
                            "status": "new",
                            "submitted_at": "2026-12-07T15:30:01Z"
                        })),
                    )
                },
            ),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

#[tokio::test]
async fn alpaca_mandatory_bracket_on_entry_default_blocks_naked_and_serializes_gtc_bracket() {
    let dir = tempdir().unwrap();
    let (alpaca_url, alpaca_state) = spawn_loopback_alpaca_server().await;

    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKTESTBRACKET1234567",
        "secret_bracket_test_456",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&alpaca_url);
    let alpaca = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());
    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();

    // Default config MUST have require_bracket_on_entry == true!
    let cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    assert!(cfg.risk_policy.require_bracket_on_entry);
    let state = GatewayState::new(cfg, registry).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let http = reqwest::Client::new();

    // 0. GET /v1/preferences exposes require_bracket_on_entry=true in BOTH JSON & binary Protobuf!
    let prefs_json: Value = http
        .get(format!("{base}/v1/preferences"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefs_json["require_bracket_on_entry"], true);

    let prefs_pb_bytes = http
        .get(format!("{base}/v1/preferences"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let prefs_pb: ProtoUserTradingPreferences = decode_proto(&prefs_pb_bytes).unwrap();
    assert_eq!(prefs_pb.require_bracket_on_entry, Some(true));

    // 1. Naked equity opening BUY -> 422 policy_rejected BEFORE touching Alpaca!
    let naked = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "135.00",
            "client_order_id": "cid-naked-nvda-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(naked.status(), 422);
    let naked_body: Value = naked.json().await.unwrap();
    assert!(naked_body["detail"]
        .as_str()
        .unwrap()
        .contains("require_bracket_on_entry"));
    assert!(alpaca_state.lock().await.submitted_orders.is_empty());

    // 2. Extended-hours naked equity opening BUY -> 422 policy_rejected!
    let ext_open = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "135.00",
            "extended_hours": true,
            "client_order_id": "cid-ext-naked-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ext_open.status(), 422);
    assert!(alpaca_state.lock().await.submitted_orders.is_empty());

    // 3. Invalid TP/SL geometry (TP < entry) -> 422 policy_rejected!
    let bad_geom = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "5",
            "limit_price": "135.00",
            "take_profit": { "limit_price": "130.00" },
            "stop_loss": { "stop_price": "125.00" },
            "client_order_id": "cid-bad-geom-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_geom.status(), 422);
    assert!(alpaca_state.lock().await.submitted_orders.is_empty());

    // 4. Valid broker-native GTC bracket via binary Protobuf -> 201 Created & serialized cleanly to Alpaca!
    let proto_bracket = ProtoSubmitOrderRequest {
        symbol: "BRK-B".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        order_class: ProtoOrderClass::Bracket as i32,
        time_in_force: ProtoTimeInForce::Gtc as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(4).unwrap())),
        limit_price: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("450.00").unwrap(),
        )),
        take_profit: Some(ProtoTakeProfitSpec {
            limit_price: Some(DecimalValue::from(
                FixedDecimal::from_str_exact("495.00").unwrap(),
            )),
        }),
        stop_loss: Some(ProtoStopLossSpec {
            stop_price: Some(DecimalValue::from(
                FixedDecimal::from_str_exact("425.00").unwrap(),
            )),
            limit_price: None,
        }),
        client_order_id: "cid-proto-bracket-brk-1".to_string(),
        ..Default::default()
    };
    let ok_resp = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_bracket))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 201);
    let created_ord: ProtoOrder = decode_proto(&ok_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(created_ord.symbol, "BRK-B");
    assert_eq!(created_ord.broker_symbol, "BRK.B");
    assert_eq!(created_ord.order_class, ProtoOrderClass::Bracket as i32);

    {
        let sent = alpaca_state.lock().await;
        assert_eq!(sent.submitted_orders.len(), 1);
        let wire = &sent.submitted_orders[0];
        assert_eq!(wire["symbol"], "BRK.B");
        assert_eq!(wire["order_class"], "bracket");
        assert_eq!(wire["time_in_force"], "gtc");
        assert_eq!(wire["qty"], "4");
        assert_eq!(wire["limit_price"], "450");
        assert_eq!(wire["take_profit"]["limit_price"], "495");
        assert_eq!(wire["stop_loss"]["stop_price"], "425");
        assert!(wire.get("extended_hours").is_none());
    }

    // 5. Closing SELL against held 10 AAPL shares -> ALLOWED without bracket (even with extended_hours=true)!
    let close_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "225.00",
            "extended_hours": true,
            "position_intent": "sell_to_close",
            "client_order_id": "cid-close-aapl-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(close_resp.status(), 201);

    // 6. Defined-risk long option (simple, DAY) -> ALLOWED without bracket!
    let opt_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL261218C00230000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "5.50",
            "position_intent": "buy_to_open",
            "client_order_id": "cid-long-opt-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(opt_resp.status(), 201);

    // 7. Operator explicitly opts out via PUT /v1/preferences (require_bracket_on_entry=false) -> simple opening BUY allowed!
    let mut updated_prefs = prefs_json.clone();
    updated_prefs["require_bracket_on_entry"] = json!(false);
    let put_resp = http
        .put(format!("{base}/v1/preferences"))
        .json(&updated_prefs)
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);
    let saved_json: Value = put_resp.json().await.unwrap();
    assert_eq!(saved_json["require_bracket_on_entry"], false);

    let simple_after_opt_out = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "135.00",
            "client_order_id": "cid-opt-out-nvda-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(simple_after_opt_out.status(), 201);
}
