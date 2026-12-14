// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Zero-mock Round 1 bracket-replace hydration & cancel live-locks regression tests.

use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, PluginRpcRequest, PluginRpcRequestPayload, PluginRpcResponse,
    PluginRpcResponsePayload, ProtoCancelOrderRequest, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{ExecutionEnvironment, LiveSafetyLocks};
use gateway_plugin_sdk::{PluginRegistry, PLUGIN_PROTOCOL_VERSION};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

async fn spawn_alpaca_bracket_server() -> String {
    let app =
        Router::new()
            .route(
                "/v2/account",
                get(|| async {
                    Json(json!({
                        "id": "acct-r1",
                        "account_number": "PA11223344",
                        "status": "ACTIVE",
                        "currency": "USD",
                        "cash": "50000.00",
                        "buying_power": "50000.00",
                        "equity": "50000.00",
                        "last_equity": "50000.00",
                        "options_trading_level": 2,
                        "shorting_enabled": false
                    }))
                }),
            )
            .route("/v2/positions", get(|| async { Json(json!([])) }))
            .route(
                "/v2/clock",
                get(|| async {
                    Json(json!({
                        "timestamp": "2026-12-14T16:00:00-05:00",
                        "is_open": true,
                        "next_open": "2026-12-15T09:30:00-05:00",
                        "next_close": "2026-12-14T16:00:00-05:00"
                    }))
                }),
            )
            .route(
                "/v2/account/activities/FILL",
                get(|| async { Json(json!([])) }),
            )
            .route(
                "/v2/assets/{symbol}",
                get(
                    |axum::extract::Path(sym): axum::extract::Path<String>| async move {
                        Json(json!({
                            "symbol": sym,
                            "class": "us_equity",
                            "name": "Apple Inc",
                            "exchange": "NASDAQ",
                            "status": "active",
                            "tradable": true,
                            "marginable": true,
                            "shortable": false,
                            "easy_to_borrow": false,
                            "fractionable": true,
                            "overnight_tradable": true
                        }))
                    },
                ),
            )
            .route(
                "/v2/orders",
                get(|| async {
                    Json(json!([{
                        "id": "brk-entry-1",
                        "client_order_id": "cid-brk-entry-1",
                        "symbol": "AAPL",
                        "asset_class": "us_equity",
                        "side": "buy",
                        "type": "limit",
                        "order_class": "bracket",
                        "time_in_force": "gtc",
                        "qty": "10",
                        "filled_qty": "0",
                        "limit_price": "100.00",
                        "status": "new",
                        "legs": [
                            {
                                "id": "brk-tp-1",
                                "client_order_id": "cid-brk-tp-1",
                                "symbol": "AAPL",
                                "asset_class": "us_equity",
                                "side": "sell",
                                "type": "limit",
                                "order_class": "bracket",
                                "time_in_force": "gtc",
                                "qty": "10",
                                "filled_qty": "0",
                                "limit_price": "120.00",
                                "status": "held",
                                "parent_order_id": "brk-entry-1"
                            },
                            {
                                "id": "brk-sl-1",
                                "client_order_id": "cid-brk-sl-1",
                                "symbol": "AAPL",
                                "asset_class": "us_equity",
                                "side": "sell",
                                "type": "stop",
                                "order_class": "bracket",
                                "time_in_force": "gtc",
                                "qty": "10",
                                "filled_qty": "0",
                                "stop_price": "95.00",
                                "status": "held",
                                "parent_order_id": "brk-entry-1"
                            }
                        ]
                    }]))
                }),
            )
            .route(
                "/v2/orders/{id}",
                patch(
                    |axum::extract::Path(_id): axum::extract::Path<String>,
                     Json(body): Json<Value>| async move {
                        Json(json!({
                            "id": "brk-entry-2",
                            "client_order_id": "cid-brk-entry-1",
                            "symbol": "AAPL",
                            "asset_class": "us_equity",
                            "side": "buy",
                            "type": "limit",
                            "order_class": "bracket",
                            "time_in_force": "gtc",
                            "qty": "10",
                            "filled_qty": "0",
                            "limit_price": body["limit_price"],
                            "status": "new"
                        }))
                    },
                )
                .delete(|| async { StatusCode::NO_CONTENT }),
            );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

async fn patch_limit(
    http: &reqwest::Client,
    base: &str,
    id: &str,
    limit: &str,
) -> (StatusCode, String) {
    let resp = http
        .patch(format!("{base}/v1/orders/{id}"))
        .json(&json!({ "limit_price": limit }))
        .send()
        .await
        .unwrap();
    (resp.status(), resp.text().await.unwrap())
}

#[tokio::test]
async fn item6_and_8b_bracket_replace_hydration_and_cancel_live_locks_validation() {
    let alp_url = spawn_alpaca_bracket_server().await;
    let dir = tempdir().unwrap();
    let creds = AlpacaCredentials::new(ExecutionEnvironment::Paper, "PK_TEST_R1", "secret_test_r1")
        .unwrap();
    let alp_plugin = Arc::new(
        AlpacaPlugin::new(
            AlpacaPluginConfig::new(
                ExecutionEnvironment::Paper,
                creds,
                LiveSafetyLocks::default(),
            )
            .with_loopback_url(&alp_url),
        )
        .unwrap(),
    );
    let reg = PluginRegistry::new("alpaca");
    reg.register(alp_plugin).unwrap();
    let state = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        reg,
    )
    .unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", gw_listener.local_addr().unwrap());
    let router_state = Arc::clone(&state);
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(router_state))
            .await
            .unwrap();
    });
    let http = reqwest::Client::new();

    // 1. Replace parent entry limit above TP ($125 > $120) -> 422 bracket_leg_geometry!
    let (s_geom, b_geom) = patch_limit(&http, &base, "brk-entry-1", "125.00").await;
    assert_eq!(s_geom, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(b_geom.contains("bracket_leg_geometry"));

    // 2. Replace parent entry limit breaking min R:R ($115: reward=5, risk=20) -> 422 bracket_risk_reward!
    let (s_rr, b_rr) = patch_limit(&http, &base, "brk-entry-1", "115.00").await;
    assert_eq!(s_rr, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(b_rr.contains("bracket_risk_reward"));

    // 3. Valid replace ($101: 95 < 101 < 120, reward=19/risk=6 > 0.50) -> 200 OK!
    let (s_ok, b_ok) = patch_limit(&http, &base, "brk-entry-1", "101.00").await;
    assert_eq!(s_ok, StatusCode::OK, "unexpected reject: {b_ok}");

    // 4. Cancel succeeds even while kill switch is enabled (`Paper`/`Paper`).
    state
        .set_kill_switch(true, "halt".to_string(), true)
        .unwrap();
    let ok_cancel = http
        .delete(format!("{base}/v1/orders/brk-entry-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_cancel.status(), StatusCode::OK);

    // 5. Cross-environment cancel mismatch (Paper gateway + Live plugin) MUST fail closed (403)
    //    on BOTH HTTP DELETE and RPC CancelOrder!
    let dir_live = tempdir().unwrap();
    let live_creds =
        AlpacaCredentials::new(ExecutionEnvironment::Live, "AK_TEST_R1", "secret_live_r1").unwrap();
    let live_locks = LiveSafetyLocks {
        allow_live_execution: true,
        confirm_live_execution: true,
    };
    let live_plugin = Arc::new(
        AlpacaPlugin::new(
            AlpacaPluginConfig::new(ExecutionEnvironment::Live, live_creds, live_locks)
                .with_loopback_url(&alp_url),
        )
        .unwrap(),
    );
    let live_reg = PluginRegistry::new("alpaca");
    live_reg.register(live_plugin).unwrap();
    let live_state = GatewayState::new(
        GatewayServerConfig::test_paper(dir_live.path().to_path_buf()),
        live_reg,
    )
    .unwrap();
    let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mismatch_base = format!("http://{}", live_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(live_listener, build_router(live_state))
            .await
            .unwrap();
    });

    let del_mismatch = http
        .delete(format!("{mismatch_base}/v1/orders/ord-live-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_mismatch.status(), StatusCode::FORBIDDEN);
    assert!(del_mismatch
        .text()
        .await
        .unwrap()
        .contains("environment mismatch"));

    let rpc_cancel = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 99,
        plugin_id: "alpaca".to_string(),
        payload: Some(PluginRpcRequestPayload::CancelOrder(
            ProtoCancelOrderRequest {
                order_id: "ord-live-1".to_string(),
            },
        )),
    };
    let rpc_resp = http
        .post(format!("{mismatch_base}/rpc"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&rpc_cancel))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_resp.status(), StatusCode::OK);
    let decoded: PluginRpcResponse = decode_proto(&rpc_resp.bytes().await.unwrap()).unwrap();
    assert!(matches!(
        decoded.payload,
        Some(PluginRpcResponsePayload::Error(ref err))
            if err.http_status == 403 && err.error_code == "live_execution_locked"
    ));
}

#[tokio::test]
async fn nested_alpaca_oco_child_leg_replace_succeeds_via_list_and_get_order_fallback() {
    for nested_in_list in [true, false] {
        let oco_child = json!({
            "id": "oco-c",
            "client_order_id": "cid-oco-c",
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "type": "stop",
            "order_class": "oco",
            "time_in_force": "gtc",
            "qty": "10",
            "filled_qty": "0",
            "stop_price": "140.00",
            "parent_order_id": "oco-p",
            "status": "held",
            "legs": []
        });
        let oco_parent = json!({
            "id": "oco-p",
            "client_order_id": "cid-oco-p",
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "type": "limit",
            "order_class": "oco",
            "time_in_force": "gtc",
            "qty": "10",
            "filled_qty": "0",
            "limit_price": "170.00",
            "status": "new",
            "legs": if nested_in_list { vec![oco_child.clone()] } else { Vec::new() }
        });
        let child_for_all = oco_child.clone();
        let child_for_patch = oco_child.clone();
        let app = Router::new()
            .route(
                "/v2/account",
                get(|| async {
                    Json(json!({
                        "id": "acct-oco",
                        "account_number": "PA99887766",
                        "status": "ACTIVE",
                        "currency": "USD",
                        "cash": "50000.00",
                        "buying_power": "50000.00",
                        "equity": "50000.00",
                        "last_equity": "50000.00",
                        "options_trading_level": 2,
                        "shorting_enabled": false
                    }))
                }),
            )
            .route(
                "/v2/positions",
                get(|| async {
                    Json(json!([{
                        "symbol": "AAPL",
                        "asset_class": "us_equity",
                        "qty": "10",
                        "market_value": "1500.00",
                        "cost_basis": "1450.00",
                        "unrealized_pl": "50.00",
                        "avg_entry_price": "145.00",
                        "current_price": "150.00"
                    }]))
                }),
            )
            .route(
                "/v2/clock",
                get(|| async {
                    Json(json!({
                        "timestamp": "2026-12-14T11:00:00-05:00",
                        "is_open": true,
                        "next_open": "2026-12-15T09:30:00-05:00",
                        "next_close": "2026-12-14T16:00:00-05:00"
                    }))
                }),
            )
            .route(
                "/v2/account/activities/FILL",
                get(|| async { Json(json!([])) }),
            )
            .route(
                "/v2/assets/{symbol}",
                get(
                    |axum::extract::Path(sym): axum::extract::Path<String>| async move {
                        Json(json!({
                            "symbol": sym,
                            "class": "us_equity",
                            "name": "Apple Inc",
                            "exchange": "NASDAQ",
                            "status": "active",
                            "tradable": true,
                            "marginable": true,
                            "shortable": false,
                            "easy_to_borrow": false,
                            "fractionable": true,
                            "overnight_tradable": true
                        }))
                    },
                ),
            )
            .route(
                "/v2/orders",
                get(
                    move |axum::extract::Query(q): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| async move {
                        if !nested_in_list
                            && q.get("status").map(String::as_str) == Some("all")
                        {
                            Json(json!([oco_parent.clone(), child_for_all.clone()]))
                        } else {
                            Json(json!([oco_parent.clone()]))
                        }
                    },
                ),
            )
            .route(
                "/v2/orders/oco-c",
                get(move || async move { Json(child_for_patch.clone()) }).patch(
                    |Json(req): Json<Value>| async move {
                        Json(json!({
                            "id": "oco-c-v2",
                            "client_order_id": req.get("client_order_id").and_then(Value::as_str).unwrap_or("cid-oco-c-v2"),
                            "symbol": "AAPL",
                            "asset_class": "us_equity",
                            "side": "sell",
                            "type": "stop",
                            "order_class": "oco",
                            "time_in_force": "gtc",
                            "qty": "10",
                            "filled_qty": "0",
                            "stop_price": req.get("stop_price").and_then(Value::as_str).unwrap_or("145.00"),
                            "parent_order_id": "oco-p",
                            "status": "held",
                            "legs": []
                        }))
                    },
                ),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alp_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = tempdir().unwrap();
        let creds =
            AlpacaCredentials::new(ExecutionEnvironment::Paper, "PK_OCO", "sec_oco").unwrap();
        let plugin = Arc::new(
            AlpacaPlugin::new(
                AlpacaPluginConfig::new(
                    ExecutionEnvironment::Paper,
                    creds,
                    LiveSafetyLocks::default(),
                )
                .with_loopback_url(&alp_url),
            )
            .unwrap(),
        );
        let reg = PluginRegistry::new("alpaca");
        reg.register(plugin).unwrap();
        let state = GatewayState::new(
            GatewayServerConfig::test_paper(dir.path().to_path_buf()),
            reg,
        )
        .unwrap();
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_base = format!("http://{}", gw_listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(gw_listener, build_router(state)).await.unwrap();
        });

        let http = reqwest::Client::new();
        let resp = http
            .patch(format!("{gw_base}/v1/orders/oco-c"))
            .json(&json!({ "stop_price": "145.00" }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "nested_in_list={nested_in_list} unexpected reject: {body}"
        );
    }
}
