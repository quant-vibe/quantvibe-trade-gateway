//! Full loopback HTTP Protobuf (`application/x-protobuf`) + JSON conformance test suite:
//! - PaperSim full lifecycle (JSON + binary Protobuf on `/v1/*` and `POST /rpc`)
//! - Alpaca transient `408`/`429`/`503` -> `503 unavailable` + `trade_suspended_by_user` fail-closed
//! - Out-of-process length-delimited **stdio Protobuf** plugin (`quantvibe-trade-gateway serve-stdio-papersim`)
//! - Out-of-process **HTTP Protobuf** / **Cloudflare Worker** plugin (`application/x-protobuf`)
//! - Bearer auth token enforcement

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoAccount, ProtoAsset, ProtoEmpty,
    ProtoListPositionsResponse, ProtoMarketClock, ProtoOrder, ProtoOrderSide, ProtoOrderType,
    ProtoQuotesResponse, ProtoSubmitOrderRequest, ProtoTimeInForce, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    ExecutionEnvironment, FixedDecimal, LiveSafetyLocks, PluginCapabilities, SecretString,
};
use gateway_plugin_sdk::{
    dispatch_proto_bytes, PluginManifest, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[tokio::test]
async fn papersim_full_http_protobuf_and_json_lifecycle_with_kill_switch() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new("super-secure-gateway-token-123456"));
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let tok = "super-secure-gateway-token-123456";

    // Unauthenticated /v1/* and /rpc calls MUST fail with 401.
    assert_eq!(
        http.get(format!("{base}/v1/account")).send().await.unwrap().status(),
        401
    );
    assert_eq!(
        http.post(format!("{base}/rpc"))
            .header("Content-Type", CONTENT_TYPE_PROTOBUF)
            .body(Vec::new())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Binary Protobuf GET /v1/account with Accept: application/x-protobuf.
    let acct_proto_resp = http
        .get(format!("{base}/v1/account"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(acct_proto_resp.status(), 200);
    assert_eq!(
        acct_proto_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(CONTENT_TYPE_PROTOBUF)
    );
    let acct_proto: ProtoAccount = decode_proto(&acct_proto_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(acct_proto.status, "ACTIVE");
    assert_eq!(acct_proto.cash.unwrap().units, 100_000);

    // Binary Protobuf POST /v1/orders with Content-Type: application/x-protobuf!
    let proto_ord_req = ProtoSubmitOrderRequest {
        symbol: "AAPL".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        order_class: gateway_core::proto::ProtoOrderClass::Bracket as i32,
        time_in_force: ProtoTimeInForce::Gtc as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(10).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(230).unwrap())),
        take_profit: Some(gateway_core::proto::ProtoTakeProfitSpec {
            limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(260).unwrap())),
        }),
        stop_loss: Some(gateway_core::proto::ProtoStopLossSpec {
            stop_price: Some(DecimalValue::from(FixedDecimal::from_i64(215).unwrap())),
            limit_price: None,
        }),
        client_order_id: "cid-proto-aapl-1".to_string(),
        ..Default::default()
    };
    let r1 = http
        .post(format!("{base}/v1/orders"))
        .header("X-Quant-Gateway-Token", tok)
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_ord_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 201);
    let ord1: ProtoOrder = decode_proto(&r1.bytes().await.unwrap()).unwrap();
    assert_eq!(ord1.symbol, "AAPL");
    assert_eq!(ord1.raw_status, "filled");

    // Duplicate idempotent POST returns 200 with SAME order ID (no double fill!).
    let r1_dup = http
        .post(format!("{base}/v1/orders"))
        .header("X-Quant-Gateway-Token", tok)
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_ord_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r1_dup.status(), 200);
    let ord1_dup: ProtoOrder = decode_proto(&r1_dup.bytes().await.unwrap()).unwrap();
    assert_eq!(ord1_dup.id, ord1.id);

    // Binary Protobuf POST /rpc (ListPositions) returns exact DecimalValue qty=10!
    let rpc_pos_req = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 99,
        plugin_id: "papersim".to_string(),
        payload: Some(PluginRpcRequestPayload::ListPositions(ProtoEmpty {})),
    };
    let rpc_resp_raw = http
        .post(format!("{base}/rpc"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&rpc_pos_req))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_resp_raw.status(), 200);
    let rpc_resp: PluginRpcResponse = decode_proto(&rpc_resp_raw.bytes().await.unwrap()).unwrap();
    assert_eq!(rpc_resp.request_id, 99);
    match rpc_resp.payload {
        Some(PluginRpcResponsePayload::Positions(ProtoListPositionsResponse { positions })) => {
            assert_eq!(positions.len(), 1);
            assert_eq!(positions[0].symbol, "AAPL");
            assert_eq!(positions[0].qty.unwrap().units, 10);
        }
        other => panic!("unexpected RPC payload: {other:?}"),
    }

    // Passive resting limit bracket order -> PATCH replace -> DELETE cancel (JSON path still works for UI).
    let resting: Value = http
        .post(format!("{base}/v1/orders"))
        .header("X-Quant-Gateway-Token", tok)
        .json(&json!({
            "symbol": "MSFT",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "5",
            "limit_price": "300.00",
            "take_profit": { "limit_price": "345.00" },
            "stop_loss": { "stop_price": "280.00" },
            "client_order_id": "cid-sim-msft-rest"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resting["status"], "submitted");
    let resting_id = resting["id"].as_str().unwrap();

    let replaced: Value = http
        .patch(format!("{base}/v1/orders/{resting_id}"))
        .header("X-Quant-Gateway-Token", tok)
        .json(&json!({ "limit_price": "305.00" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replaced["limit_price"], "305");
    let replaced_id = replaced["id"].as_str().unwrap();

    let canceled = http
        .delete(format!("{base}/v1/orders/{replaced_id}"))
        .header("X-Quant-Gateway-Token", tok)
        .send()
        .await
        .unwrap();
    assert_eq!(canceled.status(), 200);

    // Arm kill switch with allow_risk_reducing_closes = true.
    assert_eq!(
        http.post(format!("{base}/v1/kill-switch"))
            .header("X-Quant-Gateway-Token", tok)
            .json(&json!({
                "enabled": true,
                "reason": "operator risk pause",
                "allow_risk_reducing_closes": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Opening BUY blocked (422), risk-reducing SELL allowed (201).
    let blocked_buy = http
        .post(format!("{base}/v1/orders"))
        .header("X-Quant-Gateway-Token", tok)
        .json(&json!({
            "symbol": "MSFT",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "400.00",
            "client_order_id": "cid-sim-blocked-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_buy.status(), 422);

    let close_ok = http
        .post(format!("{base}/v1/orders"))
        .header("X-Quant-Gateway-Token", tok)
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "220.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-sim-risk-close-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(close_ok.status(), 201);
}

#[tokio::test]
async fn alpaca_transient_408_429_503_maps_to_unavailable_and_suspended_fails_closed() {
    let next_order_status = Arc::new(Mutex::new(StatusCode::REQUEST_TIMEOUT));
    let suspended_flag = Arc::new(Mutex::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/account",
            get({
                let susp = suspended_flag.clone();
                move || {
                    let susp = susp.clone();
                    async move {
                        let is_susp = *susp.lock().await;
                        Json(json!({
                            "id": "paper-acct-1",
                            "account_number": "PA12345678",
                            "status": "ACTIVE",
                            "currency": "USD",
                            "cash": "100000.00",
                            "buying_power": "100000.00",
                            "equity": "100000.00",
                            "options_trading_level": 2,
                            "shorting_enabled": true,
                            "trading_blocked": false,
                            "account_blocked": false,
                            "transfers_blocked": false,
                            "trade_suspended_by_user": is_susp
                        }))
                    }
                }
            }),
        )
        .route("/v2/positions", get(|| async { Json(json!([])) }))
        .route(
            "/v2/assets/{sym}",
            get(|| async {
                Json(json!({
                    "symbol": "AAPL",
                    "class": "us_equity",
                    "name": "Apple Inc.",
                    "exchange": "NASDAQ",
                    "status": "active",
                    "tradable": true,
                    "marginable": true,
                    "shortable": true,
                    "easy_to_borrow": true,
                    "fractionable": true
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
            get(|| async { Json(json!([])) }).post({
                let code = next_order_status.clone();
                move || {
                    let code = code.clone();
                    async move {
                        let st = *code.lock().await;
                        (st, Json(json!({"message": "transient upstream fault"})))
                    }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dir = tempdir().unwrap();
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKTESTRETRY12345678",
        "secret-retry",
    )
    .unwrap();
    let alpaca = Arc::new(
        AlpacaPlugin::new(
            AlpacaPluginConfig::new(
                ExecutionEnvironment::Paper,
                creds,
                LiveSafetyLocks::default(),
            )
            .with_loopback_url(format!("http://{addr}")),
        )
        .unwrap(),
    );

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();
    let state = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        registry,
    )
    .unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();
    for (idx, code) in [
        StatusCode::REQUEST_TIMEOUT,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ]
    .into_iter()
    .enumerate()
    {
        *next_order_status.lock().await = code;
        let resp = http
            .post(format!("{gw_url}/v1/orders"))
            .json(&json!({
                "symbol": "AAPL",
                "side": "buy",
                "order_type": "limit",
                "order_class": "bracket",
                "time_in_force": "gtc",
                "qty": "1",
                "limit_price": "200.00",
                "take_profit": { "limit_price": "230.00" },
                "stop_loss": { "stop_price": "185.00" },
                "client_order_id": format!("cid-retry-{idx}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 503);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error_code"], "unavailable");
    }

    *suspended_flag.lock().await = true;
    let susp_resp = http
        .get(format!("{gw_url}/v1/account"))
        .send()
        .await
        .unwrap();
    assert_eq!(susp_resp.status(), 401);
}

#[tokio::test]
async fn external_stdio_protobuf_and_http_protobuf_cloudflare_plugins_work_end_to_end() {
    let dir = tempdir().unwrap();

    // 1. Real out-of-process length-delimited binary Protobuf stdio plugin!
    let bin_path = env!("CARGO_BIN_EXE_quantvibe-trade-gateway");
    let stdio_manifest = PluginManifest {
        id: "ext-stdio-proto".to_string(),
        name: "External Stdio Protobuf PaperSim".to_string(),
        version: "0.1.0".to_string(),
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        transport: PluginTransport::StdioProtobuf,
        environment: ExecutionEnvironment::Paper,
        description: "Out-of-process length-delimited binary Protobuf stdio plugin".to_string(),
        capabilities: PluginCapabilities {
            supports_paper: true,
            supports_equities: true,
            supports_bracket_orders: true,
            ..Default::default()
        },
        credential_fields: Vec::new(),
        command: Some(bin_path.to_string()),
        args: vec!["serve-stdio-papersim".to_string()],
        endpoint_url: None,
        timeout_ms: Some(10_000),
        allow_loopback_http: false,
    };

    // 2. Real out-of-process HTTP Protobuf (`application/x-protobuf`) sidecar / Cloudflare Worker mock!
    let sidecar_plugin = Arc::new(PaperSimPlugin::with_id(
        "ext-cf-proto",
        FixedDecimal::from_i64(75_000).unwrap(),
    ));
    let sidecar_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sidecar_addr = sidecar_listener.local_addr().unwrap();
    let sidecar_app = Router::new().route(
        "/rpc",
        post({
            let p = sidecar_plugin.clone();
            move |body: Bytes| {
                let p = p.clone();
                async move {
                    let resp_bytes = dispatch_proto_bytes(p.as_ref(), &body).await;
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, CONTENT_TYPE_PROTOBUF)],
                        resp_bytes,
                    )
                }
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(sidecar_listener, sidecar_app).await.unwrap();
    });

    let cf_manifest = PluginManifest {
        id: "ext-cf-proto".to_string(),
        name: "External Cloudflare Worker Protobuf Plugin".to_string(),
        version: "0.1.0".to_string(),
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        transport: PluginTransport::CloudflareWorker,
        environment: ExecutionEnvironment::Paper,
        description: "Edge Cloudflare Worker speaking binary Protobuf over HTTP".to_string(),
        capabilities: PluginCapabilities {
            supports_paper: true,
            supports_equities: true,
            supports_bracket_orders: true,
            ..Default::default()
        },
        credential_fields: Vec::new(),
        command: None,
        args: Vec::new(),
        endpoint_url: Some(format!("http://{sidecar_addr}/rpc")),
        timeout_ms: Some(10_000),
        allow_loopback_http: true,
    };

    let registry = PluginRegistry::new("ext-stdio-proto");
    registry.register_from_manifest(&stdio_manifest, None).unwrap();
    registry.register_from_manifest(&cf_manifest, None).unwrap();

    let state = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        registry,
    )
    .unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    for plugin_id in ["ext-stdio-proto", "ext-cf-proto"] {
        // Verify Binary Protobuf GetClock & Asset.overnight_tradable (tag 13) over BOTH stdio and HTTP plugins!
        let clock_resp = http
            .get(format!("{gw_url}/v1/clock?plugin={plugin_id}"))
            .header("Accept", CONTENT_TYPE_PROTOBUF)
            .send()
            .await
            .unwrap();
        assert_eq!(clock_resp.status(), 200);
        let clock_pb: ProtoMarketClock =
            decode_proto(&clock_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(clock_pb.schedule_mode, "23_5");
        assert!(!clock_pb.timestamp_utc.is_empty());
        assert!(!clock_pb.next_open_utc.is_empty());
        assert!(!clock_pb.next_close_utc.is_empty());

        let asset_resp = http
            .get(format!("{gw_url}/v1/assets/BRK.B?plugin={plugin_id}"))
            .header("Accept", CONTENT_TYPE_PROTOBUF)
            .send()
            .await
            .unwrap();
        assert_eq!(asset_resp.status(), 200);
        let asset_pb: ProtoAsset = decode_proto(&asset_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(asset_pb.symbol, "BRK-B");
        assert_eq!(asset_pb.broker_symbol, "BRK.B");
        assert!(asset_pb.overnight_tradable);

        let acct: Value = http
            .get(format!("{gw_url}/v1/account?plugin={plugin_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acct["status"], "ACTIVE");

        let submit = http
            .post(format!("{gw_url}/v1/orders?plugin={plugin_id}"))
            .json(&json!({
                "symbol": "BRK.B",
                "side": "buy",
                "order_type": "limit",
                "order_class": "bracket",
                "time_in_force": "gtc",
                "qty": "3",
                "limit_price": "460.00",
                "take_profit": { "limit_price": "510.00" },
                "stop_loss": { "stop_price": "430.00" },
                "client_order_id": format!("cid-{plugin_id}-brk-1")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(submit.status(), 201);
        let ord: Value = submit.json().await.unwrap();
        assert_eq!(ord["symbol"], "BRK-B");
        assert_eq!(ord["broker_symbol"], "BRK.B");
        assert_eq!(ord["status"], "filled");

        let positions: Value = http
            .get(format!("{gw_url}/v1/positions?plugin={plugin_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(positions["positions"][0]["symbol"], "BRK-B");
        assert_eq!(positions["positions"][0]["qty"], "3");
    }
}

#[tokio::test]
async fn papersim_quotes_get_order_by_id_and_kill_switch_active_alias() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new("super-secure-gateway-token-interop-1"));
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let tok = "super-secure-gateway-token-interop-1";

    // 1. BUG-C2: GET /v1/quotes/latest returns PaperSim seeded marks in JSON and Protobuf.
    let quotes_json: Value = http
        .get(format!("{base}/v1/quotes/latest?symbols=SPY,BRK.B,UNKNOWN"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(quotes_json["quotes"]["SPY"]["last_price"], "580");
    assert_eq!(quotes_json["quotes"]["BRK-B"]["last_price"], "450");
    assert!(quotes_json["quotes"].get("UNKNOWN").is_none());

    let quotes_pb_resp = http
        .get(format!("{base}/v1/quotes/latest?symbols=SPY,BRK.B"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(quotes_pb_resp.status(), 200);
    let quotes_pb: ProtoQuotesResponse =
        decode_proto(&quotes_pb_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(quotes_pb.quotes.len(), 2);

    // 2. BUG-C4: GET /v1/orders/{id} returns 200 JSON + Protobuf for an existing order and 404 for unknown.
    let submit = http
        .post(format!("{base}/v1/orders"))
        .header("Authorization", format!("Bearer {tok}"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "1",
            "limit_price": "200.00",
            "take_profit": { "limit_price": "240.00" },
            "stop_loss": { "stop_price": "185.00" },
            "client_order_id": "cid-get-order-interop-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), 201);
    let created: Value = submit.json().await.unwrap();
    let order_id = created["id"].as_str().unwrap();

    let fetched_json = http
        .get(format!("{base}/v1/orders/{order_id}"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(fetched_json.status(), 200);
    let fetched_body: Value = fetched_json.json().await.unwrap();
    assert_eq!(fetched_body["id"], order_id);
    assert_eq!(fetched_body["client_order_id"], "cid-get-order-interop-1");

    let fetched_pb = http
        .get(format!("{base}/v1/orders/{order_id}"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(fetched_pb.status(), 200);
    let order_pb: ProtoOrder = decode_proto(&fetched_pb.bytes().await.unwrap()).unwrap();
    assert_eq!(order_pb.id, order_id);

    let missing_resp = http
        .get(format!("{base}/v1/orders/sim-missing-id-999"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), 404);

    // 3. BUG-C1: POST /v1/kill-switch accepts canonical `enabled` AND backwards-compatible `active` alias.
    let ks_alias_on = http
        .post(format!("{base}/v1/kill-switch"))
        .header("Authorization", format!("Bearer {tok}"))
        .json(&json!({ "active": true, "reason": "legacy active alias" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ks_alias_on.status(), 200);
    let ks_on_body: Value = ks_alias_on.json().await.unwrap();
    assert_eq!(ks_on_body["enabled"], true);
    assert_eq!(ks_on_body["reason"], "legacy active alias");

    let ks_canonical_off = http
        .post(format!("{base}/v1/kill-switch"))
        .header("Authorization", format!("Bearer {tok}"))
        .json(&json!({ "enabled": false, "reason": "canonical clear" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ks_canonical_off.status(), 200);
    let ks_off_body: Value = ks_canonical_off.json().await.unwrap();
    assert_eq!(ks_off_body["enabled"], false);
}
