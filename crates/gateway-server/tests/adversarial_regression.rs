//! Adversarial security, policy-bypass, restart-persistence, concurrency, and wire regression tests.
//!
//! Directly tests every vulnerability & edge case discovered during skeptical audit:
//! 1. `PATCH /v1/orders/{id}` & Protobuf `POST /rpc` `ReplaceOrder` cannot bypass Layer 1 caps,
//!    extended-hours rules, Stage B approval thresholds, or negative-price validation.
//! 2. Market SELL notional without price fails closed (cannot bypass oversell/short/covered-call).
//! 3. TrailingStop, OTO leg geometry, short-equity concentration cap, short-put collateral Stage B
//!    threshold, option BuyToClose over-buy, and anti-weakening `time_in_force` mutation guard.
//! 4. Live intraday `daily_pnl = equity - last_equity` enforces `daily_loss_limit` and emits
//!    `daily_loss_limit_hit` alert.
//! 5. Kill switch, Stage B pending approvals, and write-only alert destinations persist across
//!    gateway restarts (`0600`, zero secret leakage); Stage B retry deduplication & concurrent
//!    approve/reject serialization (`409 Conflict`).
//! 6. `POST /rpc` binary Protobuf `SetKillSwitch` & `GetCredentialsStatus` RPCs.
//! 7. External `StdioProtobufPlugin` subprocess inherits ZERO gateway vault/auth/broker secrets!
//! 8. DNS rebinding non-loopback `Host` rejection, reserved `alert_destination` rejection on
//!    `/v1/credentials`, pre-write atomic credential validation, live alert vault key enforcement,
//!    and UI zero inline `style=` / `onclick=` strict-CSP check.

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoEmpty, ProtoKillSwitchRequest,
    ProtoReplaceOrderRequest, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, LiveSafetyLocks, Order, OrderFilter, OrderRequest, OrderSide, PluginCapabilities,
    Position, ReplaceOrderRequest, TimeInForce,
};
use gateway_plugin_sdk::{
    enforce_no_policy_weakening, BrokerPlugin, PluginManifest, PluginMetadata, PluginRegistry,
    PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// Minimal mock broker whose `equity` is below `last_equity` to simulate live intraday loss.
struct DrawdownBroker {
    equity: FixedDecimal,
    last_equity: FixedDecimal,
}

#[async_trait]
impl BrokerPlugin for DrawdownBroker {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "drawdown-sim".into(),
            name: "Drawdown Test Broker".into(),
            version: "0.1.0".into(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.into(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Simulates intraday loss for daily_loss_limit verification".into(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_equities: true,
                ..Default::default()
            },
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: "drawdown-sim".into(),
            environment: ExecutionEnvironment::Paper,
            message: "ok".into(),
            latency_ms: Some(0),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: "drawdown-sim".into(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA-DD-1".into(),
            account_label: "***DD-1".into(),
            status: "ACTIVE".into(),
            currency: "USD".into(),
            cash: self.equity,
            buying_power: self.equity,
            equity: self.equity,
            non_marginable_buying_power: Some(self.equity),
            last_equity: Some(self.last_equity),
            options_trading_level: 2,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        Ok(Vec::new())
    }
    async fn list_orders(&self, _filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        Ok(Vec::new())
    }
    async fn list_fills(&self, _filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        Ok(Vec::new())
    }
    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        Ok(Asset {
            symbol: symbol.into(),
            broker_symbol: symbol.into(),
            asset_class: AssetClass::UsEquity,
            name: symbol.into(),
            exchange: "SIM".into(),
            status: "active".into(),
            tradable: true,
            marginable: true,
            shortable: false,
            easy_to_borrow: false,
            fractionable: true,
            overnight_tradable: true,
        })
    }
    async fn submit_order(&self, _request: &OrderRequest) -> Result<Order, GatewayError> {
        panic!("drawdown broker submit_order MUST NOT be called when daily_loss_limit trips");
    }
    async fn cancel_order(&self, _order_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }
    async fn replace_order(
        &self,
        _order_id: &str,
        _request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        Err(GatewayError::NotFound("none".into()))
    }
    async fn get_order_by_client_id(
        &self,
        _client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        Ok(None)
    }
}

#[tokio::test]
async fn replace_order_cannot_bypass_common_layer_or_stage_b_via_rest_or_protobuf_rpc() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(
        FixedDecimal::from_i64(100_000).unwrap(),
    ));
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.risk_policy.max_order_notional = FixedDecimal::from_i64(5_000).unwrap();
    cfg.risk_policy.approval_threshold_usd = Some(FixedDecimal::from_i64(1_500).unwrap());
    // Opt out of mandatory brackets here so this test exercises extended-hours simple order replace guards.
    cfg.risk_policy.require_bracket_on_entry = false;

    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Place small resting extended-hours BUY LIMIT order (1 share MSFT @ $300 = $300 < $1,500).
    let created: Value = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "MSFT",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "300.00",
            "extended_hours": true,
            "client_order_id": "cid-rep-base-1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let order_id = created["id"].as_str().unwrap().to_string();

    // 2. Attack A: PATCH qty 1 -> 100 ($30,000 > $5,000 max_order_notional) -> 422 policy_rejected!
    let rep_huge = http
        .patch(format!("{base}/v1/orders/{order_id}"))
        .json(&json!({ "qty": "100" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_huge.status(), 422);
    let rep_huge_body: Value = rep_huge.json().await.unwrap();
    assert!(rep_huge_body["detail"]
        .as_str()
        .unwrap()
        .contains("max_order_notional"));

    // 3. Attack B: Binary Protobuf POST /rpc ReplaceOrder qty -> 100 -> policy_rejected!
    let proto_rep = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 77,
        plugin_id: "papersim".to_string(),
        payload: Some(PluginRpcRequestPayload::ReplaceOrder(
            ProtoReplaceOrderRequest {
                order_id: order_id.clone(),
                plugin_id: "papersim".to_string(),
                qty: Some(DecimalValue::from(FixedDecimal::from_i64(100).unwrap())),
                ..Default::default()
            },
        )),
    };
    let rpc_raw = http
        .post(format!("{base}/rpc"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_rep))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let rpc_resp: PluginRpcResponse = decode_proto(&rpc_raw).unwrap();
    match rpc_resp.payload {
        Some(PluginRpcResponsePayload::Error(err)) => {
            assert_eq!(err.error_code, "policy_rejected");
            assert!(err.message.contains("max_order_notional"));
        }
        other => panic!("expected policy_rejected from RPC ReplaceOrder, got {other:?}"),
    }

    // 4. Attack C: PATCH qty 1 -> 6 ($1,800 >= $1,500 Stage B threshold) -> 422 replace_requires_approval!
    let rep_stage_b = http
        .patch(format!("{base}/v1/orders/{order_id}"))
        .json(&json!({ "qty": "6" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_stage_b.status(), 422);
    assert!(rep_stage_b
        .text()
        .await
        .unwrap()
        .contains("replace_requires_approval"));

    // 5. Attack D: PATCH extended-hours order to GTC -> 422 extended_hours_day_only!
    let rep_gtc = http
        .patch(format!("{base}/v1/orders/{order_id}"))
        .json(&json!({ "time_in_force": "gtc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_gtc.status(), 422);
    assert!(rep_gtc
        .text()
        .await
        .unwrap()
        .contains("extended_hours_day_only"));

    // 6. Attack E: Negative limit_price -> 400 validation_error!
    let rep_neg = http
        .patch(format!("{base}/v1/orders/{order_id}"))
        .json(&json!({ "limit_price": "-10.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_neg.status(), 400);

    // 7. Legitimate replace within all caps (qty=2, limit_price=305 = $610 < $1,500) -> 200 OK!
    let rep_ok = http
        .patch(format!("{base}/v1/orders/{order_id}"))
        .json(&json!({ "qty": "2", "limit_price": "305.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_ok.status(), 200);
    let rep_ok_body: Value = rep_ok.json().await.unwrap();
    assert_eq!(rep_ok_body["qty"], "2");
    assert_eq!(rep_ok_body["limit_price"], "305");
}

#[tokio::test]
async fn policy_hardening_blocks_notional_sell_bypass_bad_trailing_oto_short_cap_and_tif_mutation()
{
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(
        FixedDecimal::from_i64(100_000).unwrap(),
    ));
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.risk_policy.allow_short_equity = true;
    cfg.risk_policy.max_order_notional = FixedDecimal::from_i64(50_000).unwrap();
    cfg.risk_policy.max_single_position_pct = FixedDecimal::from_str_exact("0.10").unwrap(); // $10k cap
    cfg.risk_policy.approval_threshold_usd = Some(FixedDecimal::from_i64(15_000).unwrap());

    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Market SELL with notional and NO reference_price MUST fail closed!
    let notional_sell = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "sell",
            "order_type": "market",
            "time_in_force": "day",
            "notional": "5000",
            "client_order_id": "cid-notional-sell-bypass"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(notional_sell.status(), 422);
    assert!(notional_sell
        .text()
        .await
        .unwrap()
        .contains("sell_notional_price_required"));

    // 2. TrailingStop without trail_percent or trail_price -> 422 trailing_stop_spec!
    let bad_trail = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "trailing_stop",
            "time_in_force": "day",
            "qty": "5",
            "reference_price": "200.00",
            "client_order_id": "cid-bad-trail"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_trail.status(), 422);
    assert!(bad_trail
        .text()
        .await
        .unwrap()
        .contains("trailing_stop_spec"));

    // 3. OTO with inverted take_profit <= entry -> 422 oto_leg_geometry!
    let bad_oto = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "order_class": "oto",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "take_profit": { "limit_price": "190.00" },
            "client_order_id": "cid-bad-oto"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_oto.status(), 422);
    assert!(bad_oto.text().await.unwrap().contains("oto_leg_geometry"));

    // 4. Opening SHORT equity exceeding max_single_position_pct (10% of $100k = $10k) -> 422!
    let big_short = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "60",
            "limit_price": "200.00",
            "position_intent": "sell_to_open",
            "client_order_id": "cid-big-short-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(big_short.status(), 422);
    assert!(big_short
        .text()
        .await
        .unwrap()
        .contains("max_single_position_pct"));

    // 5. Cash-secured short put with $200 premium (< $15k) but $20,000 strike collateral:
    //    - First, MUST be rejected (`422 max_single_position_pct`) under the 10% ($10k) single-position cap!
    let short_put_blocked = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218P00200000",
            "asset_class": "us_option",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "2.00",
            "position_intent": "sell_to_open",
            "client_order_id": "cid-short-put-cap-blocked"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(short_put_blocked.status(), 422);
    assert!(short_put_blocked
        .text()
        .await
        .unwrap()
        .contains("max_single_position_pct"));

    //    - After raising max_single_position_pct to 25% ($25k), the same $20,000 collateral (>= $15k
    //      approval threshold) MUST enter Stage B pending approval (`202 Accepted`)!
    let mut prefs: gateway_core::UserTradingPreferences = http
        .get(format!("{base}/v1/preferences"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    prefs.max_single_position_pct = FixedDecimal::from_str_exact("0.25").unwrap();
    let put_prefs = http
        .put(format!("{base}/v1/preferences"))
        .json(&prefs)
        .send()
        .await
        .unwrap();
    assert_eq!(put_prefs.status(), 200);

    let short_put = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218P00200000",
            "asset_class": "us_option",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "2.00",
            "position_intent": "sell_to_open",
            "client_order_id": "cid-short-put-stage-b"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(short_put.status(), 202);

    // 6. Option BuyToClose with ZERO short option position -> 422 option_closing_overbuy!
    let bad_btc = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218P00200000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "2.00",
            "position_intent": "buy_to_close",
            "client_order_id": "cid-opt-overbuy"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_btc.status(), 422);
    assert!(bad_btc
        .text()
        .await
        .unwrap()
        .contains("option_closing_overbuy"));

    // 7. Anti-weakening guard rejects plugin mutating `time_in_force` (`Day` -> `Gtc`)!
    let orig = OrderRequest {
        plugin_id: None,
        symbol: "AAPL".into(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: gateway_core::OrderType::Limit,
        order_class: gateway_core::OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::from_i64(5).unwrap()),
        notional: None,
        limit_price: Some(FixedDecimal::from_i64(200).unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: true,
        client_order_id: "cid-tif-guard".into(),
        position_intent: None,
        take_profit: None,
        stop_loss: None,
        reference_price: None,
        extra: BTreeMap::new(),
    };
    let mut mutated = orig.clone();
    mutated.time_in_force = TimeInForce::Gtc;
    assert!(enforce_no_policy_weakening(&orig, &mutated).is_err());
}

#[tokio::test]
async fn live_intraday_daily_loss_limit_rejects_orders_and_emits_daily_loss_alert() {
    let dir = tempdir().unwrap();
    let registry = PluginRegistry::new("drawdown-sim");
    registry
        .register(Arc::new(DrawdownBroker {
            equity: FixedDecimal::from_i64(96_000).unwrap(),
            last_equity: FixedDecimal::from_i64(100_000).unwrap(), // -$4,000 intraday loss
        }))
        .unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.risk_policy.max_daily_loss = FixedDecimal::from_i64(2_500).unwrap();
    let state = GatewayState::new(cfg, registry).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "client_order_id": "cid-dd-blocked-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);
    let body: Value = resp.json().await.unwrap();
    assert!(body["detail"]
        .as_str()
        .unwrap()
        .contains("daily_loss_limit"));

    let alerts: Value = http
        .get(format!("{base}/v1/alerts"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let kinds: Vec<&str> = alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"daily_loss_limit_hit"),
        "expected daily_loss_limit_hit alert, got {kinds:?}"
    );
}

#[tokio::test]
async fn kill_switch_approvals_and_alert_destinations_persist_across_restart_and_serialize_races() {
    let received_alerts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    let wh_app = Router::new().route(
        "/hook/secret_path_canary_8899",
        post({
            let store = received_alerts.clone();
            move |Json(body): Json<Value>| {
                let store = store.clone();
                async move {
                    store.lock().await.push(body);
                    StatusCode::OK
                }
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(wh_listener, wh_app).await.unwrap();
    });

    let dir = tempdir().unwrap();

    // --- Boot #1 ---
    let (approval_id, base1_url) = {
        let papersim = Arc::new(PaperSimPlugin::new(
            FixedDecimal::from_i64(100_000).unwrap(),
        ));
        let registry = PluginRegistry::new("papersim");
        registry.register(papersim).unwrap();
        let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
        cfg.risk_policy.approval_threshold_usd = Some(FixedDecimal::from_i64(1_000).unwrap());
        let state = GatewayState::new(cfg, registry).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let http = reqwest::Client::new();

        // Save write-only alert destination.
        let save_dest = http
            .post(format!("{base}/v1/alerts/destinations"))
            .json(&json!({
                "destination_id": "persist-hook",
                "kind": "webhook_json",
                "endpoint_url": format!("http://{wh_addr}/hook/secret_path_canary_8899"),
                "bearer_token": "persist_bearer_canary_7766",
                "enabled": true,
                "allow_loopback_http": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(save_dest.status(), 200);

        // Internal alert_destination vault entry MUST NOT show up in GET /v1/credentials/status!
        let cred_status: Value = http
            .get(format!("{base}/v1/credentials/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(cred_status["profiles"].as_array().unwrap().is_empty());

        // Trigger Stage B pending approval & verify idempotent retry returns SAME approval_id!
        let req_json = json!({
            "symbol": "BRK.B",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "4",
            "limit_price": "450.00",
            "take_profit": { "limit_price": "495.00" },
            "stop_loss": { "stop_price": "425.00" },
            "client_order_id": "cid-stage-b-dedup-1"
        });
        let p1: Value = http
            .post(format!("{base}/v1/orders"))
            .json(&req_json)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let p2: Value = http
            .post(format!("{base}/v1/orders"))
            .json(&req_json)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id1 = p1["approval"]["approval_id"].as_str().unwrap().to_string();
        assert_eq!(id1, p2["approval"]["approval_id"].as_str().unwrap());

        // Arm kill switch via binary Protobuf POST /rpc SetKillSwitch!
        let ks_rpc = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: 201,
            plugin_id: String::new(),
            payload: Some(PluginRpcRequestPayload::SetKillSwitch(
                ProtoKillSwitchRequest {
                    enabled: true,
                    reason: "incident halt before restart".to_string(),
                    allow_risk_reducing_closes: false,
                },
            )),
        };
        let ks_raw = http
            .post(format!("{base}/rpc"))
            .header("Content-Type", CONTENT_TYPE_PROTOBUF)
            .body(encode_proto(&ks_rpc))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let ks_resp: PluginRpcResponse = decode_proto(&ks_raw).unwrap();
        match ks_resp.payload {
            Some(PluginRpcResponsePayload::KillSwitch(ks)) => assert!(ks.enabled),
            other => panic!("expected KillSwitch RPC response, got {other:?}"),
        }

        // Verify persisted files on disk are 0600 and contain ZERO webhook secrets.
        for fname in [
            "kill_switch.json",
            "pending_approvals.json",
            "alert_destinations.json",
        ] {
            let path = dir.path().join(fname);
            let raw = fs::read_to_string(&path).unwrap();
            assert!(!raw.contains("secret_path_canary_8899"));
            assert!(!raw.contains("persist_bearer_canary_7766"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{fname} must be 0600");
            }
        }
        (id1, base)
    };
    let _ = base1_url;

    // --- Boot #2 (Fresh GatewayState reading same vault_dir!) ---
    let papersim2 = Arc::new(PaperSimPlugin::new(
        FixedDecimal::from_i64(100_000).unwrap(),
    ));
    let registry2 = PluginRegistry::new("papersim");
    registry2.register(papersim2).unwrap();
    let mut cfg2 = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg2.risk_policy.approval_threshold_usd = Some(FixedDecimal::from_i64(1_000).unwrap());
    let state2 = GatewayState::new(cfg2, registry2).unwrap();

    // Kill switch MUST STILL BE ARMED after restart!
    assert!(state2.current_kill_switch().enabled);

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base2 = format!("http://{}", listener2.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener2, build_router(state2)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // Pending approval & alert destinations MUST survive restart!
    let approvals_after: Value = http
        .get(format!("{base2}/v1/approvals"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approvals_after["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(approvals_after["approvals"][0]["approval_id"], approval_id);

    let dests_after: Value = http
        .get(format!("{base2}/v1/alerts/destinations/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dests_after["destinations"].as_array().unwrap().len(), 1);

    // Binary Protobuf POST /rpc GetCredentialsStatus works cleanly (zero leak).
    let cred_rpc = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 202,
        plugin_id: String::new(),
        payload: Some(PluginRpcRequestPayload::GetCredentialsStatus(ProtoEmpty {})),
    };
    let cred_raw = http
        .post(format!("{base2}/rpc"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&cred_rpc))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let cred_resp: PluginRpcResponse = decode_proto(&cred_raw).unwrap();
    match cred_resp.payload {
        Some(PluginRpcResponsePayload::CredentialsStatus(cs)) => {
            assert!(cs.write_only);
            assert!(!cs.revealable);
            assert!(cs.profiles.is_empty());
        }
        other => panic!("expected CredentialsStatus RPC response, got {other:?}"),
    }

    // Disarm kill switch, then race two concurrent approve calls -> strictly ONE 200 and ONE 409!
    assert_eq!(
        http.post(format!("{base2}/v1/kill-switch"))
            .json(&json!({ "enabled": false, "reason": "all clear" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    received_alerts.lock().await.clear();
    let url_approve = format!("{base2}/v1/approvals/{approval_id}/approve");
    let (r_a, r_b) = tokio::join!(
        http.post(&url_approve)
            .json(&json!({"note": "race-a"}))
            .send(),
        http.post(&url_approve)
            .json(&json!({"note": "race-b"}))
            .send(),
    );
    let mut statuses = vec![
        r_a.unwrap().status().as_u16(),
        r_b.unwrap().status().as_u16(),
    ];
    statuses.sort();
    assert_eq!(
        statuses,
        vec![200, 409],
        "concurrent approves must yield one 200 and one 409"
    );

    // Alert destination MUST still deliver after restart!
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !received_alerts.lock().await.is_empty(),
        "persisted alert destination must still dispatch alerts after gateway restart"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_plugin_subprocess_never_inherits_gateway_secrets() {
    use std::os::unix::fs::PermissionsExt;

    // Place a canary secret in our test process env and verify the external stdio plugin child
    // sees NONE of them!
    let secret_env_name = "ALPACA_LIVE_SECRET_KEY";
    let vault_env_name = "QUANT_GATEWAY_VAULT_KEY";
    let prev_alpaca = std::env::var(secret_env_name).ok();
    let prev_vault = std::env::var(vault_env_name).ok();
    std::env::set_var(secret_env_name, "CANARY_CHILD_ENV_LEAK_ALPACA_999");
    std::env::set_var(vault_env_name, "CANARY_CHILD_ENV_LEAK_VAULT_888");

    let dir = tempdir().unwrap();
    let bin_path = env!("CARGO_BIN_EXE_quantvibe-trade-gateway");
    let wrapper = dir.path().join("check_env_plugin.sh");
    let script = format!(
        "#!/bin/sh\n\
         if [ -n \"$ALPACA_LIVE_SECRET_KEY\" ] || [ -n \"$QUANT_GATEWAY_VAULT_KEY\" ] || [ -n \"$TRADE_GATEWAY_AUTH_TOKEN\" ]; then\n\
           exit 99\n\
         fi\n\
         exec \"{bin_path}\" serve-stdio-papersim\n"
    );
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();

    let manifest = PluginManifest {
        id: "env-check-stdio".into(),
        name: "Env Isolation Stdio Plugin".into(),
        version: "0.1.0".into(),
        protocol_version: PLUGIN_PROTOCOL_VERSION.into(),
        transport: PluginTransport::StdioProtobuf,
        environment: ExecutionEnvironment::Paper,
        description: "Fails with exit 99 if any gateway secret leaks into child env".into(),
        capabilities: PluginCapabilities {
            supports_paper: true,
            supports_equities: true,
            ..Default::default()
        },
        credential_fields: Vec::new(),
        command: Some(wrapper.to_string_lossy().into_owned()),
        args: Vec::new(),
        endpoint_url: None,
        timeout_ms: Some(10_000),
        allow_loopback_http: false,
    };

    let registry = PluginRegistry::new("env-check-stdio");
    registry.register_from_manifest(&manifest, None).unwrap();
    let plugin = registry.resolve(Some("env-check-stdio")).unwrap();
    let health = plugin
        .health()
        .await
        .expect("stdio plugin exited non-zero — gateway secrets leaked into child environment!");
    assert!(health.ok);

    // Restore original env cleanly.
    match prev_alpaca {
        Some(v) => std::env::set_var(secret_env_name, v),
        None => std::env::remove_var(secret_env_name),
    }
    match prev_vault {
        Some(v) => std::env::set_var(vault_env_name, v),
        None => std::env::remove_var(vault_env_name),
    }
}

#[tokio::test]
async fn security_hardening_dns_rebinding_atomic_cred_validation_live_alert_vault_and_ui_csp() {
    let dir = tempdir().unwrap();
    let registry = PluginRegistry::new("papersim");
    registry
        .register(Arc::new(PaperSimPlugin::default()))
        .unwrap();
    let state = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        registry,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. DNS rebinding attack with external Host header -> 403 host_forbidden!
    let rebind = http
        .get(format!("{base}/v1/account"))
        .header("Host", "evil-rebind.example:8787")
        .send()
        .await
        .unwrap();
    assert_eq!(rebind.status(), 403);
    assert!(rebind.text().await.unwrap().contains("host_forbidden"));

    // 2. Reserved plugin_id `alert_destination` rejected on POST /v1/credentials!
    let reserved = http
        .post(format!("{base}/v1/credentials"))
        .json(&json!({
            "profile_id": "alert-hijack",
            "plugin_id": "alert_destination",
            "environment": "paper",
            "fields": { "endpoint_url": "https://evil.example/hook" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reserved.status(), 400);

    // 3. Incomplete Alpaca credentials (missing api_secret) rejected BEFORE writing to disk!
    let incomplete = http
        .post(format!("{base}/v1/credentials"))
        .json(&json!({
            "profile_id": "alpaca-broken",
            "plugin_id": "alpaca",
            "environment": "paper",
            "fields": { "api_key": "PKONLYKEYNOSECRET1234" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete.status(), 401);
    let statuses: Value = http
        .get(format!("{base}/v1/credentials/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        statuses["profiles"].as_array().unwrap().is_empty(),
        "failed credential validation must NOT persist partial record on disk"
    );

    // 4. UI HTML must strictly pass CSP: ZERO inline `style=` and ZERO `onclick=`!
    let ui_html = http
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let lower = ui_html.to_ascii_lowercase();
    assert!(
        !lower.contains("style="),
        "UI HTML must not contain inline style= under strict CSP"
    );
    assert!(
        !lower.contains("onclick="),
        "UI HTML must not contain inline onclick="
    );
    assert!(ui_html.contains("pref-blocked-symbols"));
    assert!(ui_html.contains("alert-dest-form"));

    // 5. Live gateway WITHOUT QUANT_GATEWAY_VAULT_KEY refuses saving alert destination (no disk fallback!).
    let live_dir = tempdir().unwrap();
    let mut live_cfg = GatewayServerConfig::test_paper(live_dir.path().to_path_buf());
    live_cfg.environment = ExecutionEnvironment::Live;
    live_cfg.live_locks = LiveSafetyLocks {
        allow_live_execution: true,
        confirm_live_execution: true,
    };
    live_cfg.vault_primary_key = None;
    let live_state = GatewayState::new(live_cfg, PluginRegistry::new("alpaca")).unwrap();
    let err = live_state
        .save_alert_destination(gateway_core::SaveAlertDestinationRequest {
            destination_id: "live-hook".into(),
            kind: gateway_core::AlertDestinationKind::WebhookJson,
            endpoint_url: gateway_core::SecretString::new("https://hooks.example.com/live-alert"),
            bearer_token: None,
            enabled: true,
            allow_loopback_http: false,
        })
        .unwrap_err();
    assert!(
        matches!(err, GatewayError::Vault(_)),
        "live alert destination without explicit QUANT_GATEWAY_VAULT_KEY must refuse disk fallback, got {err:?}"
    );
}
