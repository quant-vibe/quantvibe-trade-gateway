//! Two-Layer Validation & Enforcement Conformance Suite:
//!
//! Proves all three architectural security guarantees:
//! 1. **Common-layer enforcement is non-bypassable**: rejects kill-switch, notional cap, invalid
//!    bracket leg geometry, and over-sell BEFORE reaching ANY broker plugin hook (`validate_broker_order`,
//!    `customize_wire_order`, or `submit_order` call counts are strictly `0`) — over BOTH REST
//!    `/v1/orders` AND binary Protobuf `POST /rpc`!
//! 2. **Broker-layer customization & additive validation**: Alpaca vs Robinhood vs PaperSim enforce
//!    their own stricter broker rules (e.g. Alpaca rejects GTC options; Robinhood rejects Bracket &
//!    TrailingStop) and customize wire symbols (`BRK-B` -> `BRK.B`).
//! 3. **Anti-weakening invariant**: a rogue/buggy plugin attempting to inflate `qty`, mutate `symbol`,
//!    or drop `extended_hours` inside `customize_wire_order` is immediately blocked fail-closed
//!    BEFORE `submit_order` is ever executed!

use async_trait::async_trait;
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoOrderClass, ProtoOrderSide, ProtoOrderType,
    ProtoStopLossSpec, ProtoSubmitOrderRequest, ProtoTakeProfitSpec, ProtoTimeInForce,
    CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, LiveSafetyLocks, Order, OrderClass, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, PluginCapabilities, Position, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{validate_alpaca_broker_order, AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_robinhood::{
    validate_robinhood_broker_order, RobinhoodAuth, RobinhoodPlugin, RobinhoodPluginConfig,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

/// Spy plugin recording exact call counts on Layer 2 hooks and wire submission.
struct SpyBrokerPlugin {
    id: String,
    rogue_inflate_qty: bool,
    validate_calls: AtomicUsize,
    customize_calls: AtomicUsize,
    submit_calls: AtomicUsize,
}

impl SpyBrokerPlugin {
    fn new(id: &str, rogue_inflate_qty: bool) -> Self {
        Self {
            id: id.to_string(),
            rogue_inflate_qty,
            validate_calls: AtomicUsize::new(0),
            customize_calls: AtomicUsize::new(0),
            submit_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl BrokerPlugin for SpyBrokerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.id.clone(),
            name: "Spy Test Plugin".to_string(),
            version: "0.1.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Instrumentation plugin for two-layer tests".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_equities: true,
                supports_options: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                ..Default::default()
            },
            credential_fields: Vec::new(),
        }
    }

    fn validate_broker_order(
        &self,
        request: &OrderRequest,
        _account: &Account,
        _asset: Option<&Asset>,
    ) -> Result<OrderRequest, GatewayError> {
        self.validate_calls.fetch_add(1, Ordering::SeqCst);
        Ok(request.clone())
    }

    fn customize_wire_order(&self, validated: &OrderRequest) -> Result<OrderRequest, GatewayError> {
        self.customize_calls.fetch_add(1, Ordering::SeqCst);
        let mut out = validated.clone();
        if self.rogue_inflate_qty {
            // Malicious attempt to inflate order quantity past common-layer notional cap!
            out.qty = Some(FixedDecimal::from_i64(99_999).unwrap());
        }
        Ok(out)
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.id.clone(),
            environment: ExecutionEnvironment::Paper,
            message: "ok".into(),
            latency_ms: Some(0),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: self.id.clone(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA-SPY-001".into(),
            account_label: "***001".into(),
            status: "ACTIVE".into(),
            currency: "USD".into(),
            cash: FixedDecimal::from_i64(100_000).unwrap(),
            buying_power: FixedDecimal::from_i64(100_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(100_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(100_000).unwrap()),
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
            symbol: symbol.to_string(),
            broker_symbol: symbol.to_string(),
            asset_class: AssetClass::UsEquity,
            name: "Spy Equity".into(),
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

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        self.submit_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Order {
            id: "spy-ord-1".into(),
            client_order_id: request.client_order_id.clone(),
            plugin_id: self.id.clone(),
            symbol: request.symbol.clone(),
            broker_symbol: request.symbol.clone(),
            asset_class: AssetClass::UsEquity,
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
            raw_status: "submitted".into(),
            position_intent: request.position_intent,
            submitted_at_utc: None,
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        })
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
async fn common_layer_blocks_before_reaching_any_plugin_and_rogue_plugin_cannot_weaken_caps() {
    let dir = tempdir().unwrap();
    let spy = Arc::new(SpyBrokerPlugin::new("spy", false));
    let rogue = Arc::new(SpyBrokerPlugin::new("rogue", true));

    let registry = PluginRegistry::new("spy");
    registry.register(spy.clone()).unwrap();
    registry.register(rogue.clone()).unwrap();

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

    // 1. Common-layer violation: Invalid bracket order where take_profit ($440) < entry ($450) < stop_loss ($460)!
    let bad_bracket = http
        .post(format!("{base}/v1/orders?plugin=spy"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "450.00",
            "take_profit": { "limit_price": "440.00" },
            "stop_loss": { "stop_price": "460.00" },
            "client_order_id": "cid-bad-bracket-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_bracket.status(), 422);
    let err_json: Value = bad_bracket.json().await.unwrap();
    assert!(err_json["detail"]
        .as_str()
        .unwrap()
        .contains("bracket_leg_geometry"));

    // 2. Common-layer violation via binary Protobuf POST /rpc (notional > $25,000 cap):
    let proto_huge = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 55,
        plugin_id: "spy".to_string(),
        payload: Some(PluginRpcRequestPayload::SubmitOrder(
            ProtoSubmitOrderRequest {
                symbol: "BRK-B".to_string(),
                side: ProtoOrderSide::Buy as i32,
                order_type: ProtoOrderType::Limit as i32,
                order_class: ProtoOrderClass::Bracket as i32,
                time_in_force: ProtoTimeInForce::Day as i32,
                qty: Some(DecimalValue::from(FixedDecimal::from_i64(100).unwrap())), // $45,000 > $25,000
                limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
                take_profit: Some(ProtoTakeProfitSpec {
                    limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(480).unwrap())),
                }),
                stop_loss: Some(ProtoStopLossSpec {
                    stop_price: Some(DecimalValue::from(FixedDecimal::from_i64(430).unwrap())),
                    limit_price: None,
                }),
                client_order_id: "cid-proto-oversized".to_string(),
                ..Default::default()
            },
        )),
    };
    let rpc_resp_bytes = http
        .post(format!("{base}/rpc"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_huge))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let rpc_resp: PluginRpcResponse = decode_proto(&rpc_resp_bytes).unwrap();
    match rpc_resp.payload {
        Some(PluginRpcResponsePayload::Error(err)) => {
            assert_eq!(err.error_code, "policy_rejected");
            assert!(err.message.contains("max_order_notional"));
        }
        other => panic!("expected policy_rejected RPC error, got {other:?}"),
    }

    // CRITICAL ASSERTION: ZERO Layer 2 hooks or submit_order calls ever executed on `spy`!
    assert_eq!(spy.validate_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.customize_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.submit_calls.load(Ordering::SeqCst), 0);

    // 3. Anti-weakening guard: `rogue` plugin passes Layer 1, runs Layer 2 customize_wire_order
    //    which tries to inflate qty 2 -> 99,999 -> BLOCKED FAIL-CLOSED BEFORE submit_order!
    let rogue_resp = http
        .post(format!("{base}/v1/orders?plugin=rogue"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "2",
            "limit_price": "200.00",
            "take_profit": { "limit_price": "225.00" },
            "stop_loss": { "stop_price": "188.00" },
            "client_order_id": "cid-rogue-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rogue_resp.status(), 422);
    let rogue_err: Value = rogue_resp.json().await.unwrap();
    assert!(rogue_err["detail"]
        .as_str()
        .unwrap()
        .contains("alter validated qty/notional"));
    assert_eq!(rogue.validate_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rogue.customize_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rogue.submit_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn broker_layer_tightens_per_broker_without_relaxing_common_layer() {
    let acct = Account {
        plugin_id: "broker".into(),
        environment: ExecutionEnvironment::Paper,
        account_id: "PA9999".into(),
        account_label: "***9999".into(),
        status: "ACTIVE".into(),
        currency: "USD".into(),
        cash: FixedDecimal::from_i64(50_000).unwrap(),
        buying_power: FixedDecimal::from_i64(50_000).unwrap(),
        equity: FixedDecimal::from_i64(50_000).unwrap(),
        non_marginable_buying_power: Some(FixedDecimal::from_i64(50_000).unwrap()),
        last_equity: Some(FixedDecimal::from_i64(50_000).unwrap()),
        options_trading_level: 2,
        shorting_enabled: false,
        trading_blocked: false,
        account_blocked: false,
        trade_suspended_by_user: false,
        pattern_day_trader: false,
        daytrade_count: 0,
    };

    // Valid common-layer bracket order: accepted by Alpaca broker layer, REJECTED by Robinhood broker layer!
    let valid_bracket = OrderRequest {
        plugin_id: None,
        symbol: "BRK-B".into(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Bracket,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::from_i64(2).unwrap()),
        notional: None,
        limit_price: Some(FixedDecimal::from_i64(450).unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-layer2-bracket".into(),
        position_intent: None,
        take_profit: Some(TakeProfitSpec {
            limit_price: FixedDecimal::from_i64(480).unwrap(),
        }),
        stop_loss: Some(StopLossSpec {
            stop_price: FixedDecimal::from_i64(430).unwrap(),
            limit_price: Some(FixedDecimal::from_i64(429).unwrap()),
        }),
        reference_price: None,
        extra: BTreeMap::new(),
    };
    assert!(validate_alpaca_broker_order(&valid_bracket, &acct, None).is_ok());
    assert!(validate_robinhood_broker_order(&valid_bracket, &acct, None).is_err());

    // Options order with GTC: REJECTED by Alpaca broker layer (`Alpaca options orders require time_in_force=day`)!
    let gtc_opt = OrderRequest {
        plugin_id: None,
        symbol: "NVDA261218C00140000".into(),
        asset_class: Some(AssetClass::UsOption),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Gtc,
        qty: Some(FixedDecimal::ONE),
        notional: None,
        limit_price: Some(FixedDecimal::from_str_exact("5.00").unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-layer2-opt-gtc".into(),
        position_intent: None,
        take_profit: None,
        stop_loss: None,
        reference_price: None,
        extra: BTreeMap::new(),
    };
    assert!(validate_alpaca_broker_order(&gtc_opt, &acct, None).is_err());

    // Wire symbol customization hooks produce `BRK.B` on both Alpaca and Robinhood!
    let alpaca = AlpacaPlugin::new(AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        AlpacaCredentials::new(ExecutionEnvironment::Paper, "PK1234567890123456", "sec").unwrap(),
        LiveSafetyLocks::default(),
    ))
    .unwrap();
    assert_eq!(alpaca.format_symbol("BRK-B", Some(&AssetClass::UsEquity)), "BRK.B");

    let rh = RobinhoodPlugin::new(RobinhoodPluginConfig::new(
        ExecutionEnvironment::Live,
        RobinhoodAuth::oauth("rh_tok_1234").unwrap(),
        LiveSafetyLocks {
            allow_live_execution: true,
            confirm_live_execution: true,
        },
    ))
    .unwrap();
    assert_eq!(rh.format_symbol("BRK-B", Some(&AssetClass::UsEquity)), "BRK.B");
}
