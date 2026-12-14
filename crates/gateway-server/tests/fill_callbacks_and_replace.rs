//! Integration tests for:
//! 1. Background fill watcher startup priming & durable `fill_id` deduplication.
//! 2. Signed HMAC-SHA256 programmatic fill callback delivery with bounded exponential-backoff retry
//!    and redirect refusal (`Policy::none()`).
//! 3. Real-time Alpaca WebSocket `trade_updates` fill push (including `has_active_child_legs`).
//! 4. `POST /v1/callbacks/register` bearer authentication & SSRF/IMDS rejection.
//! 5. Resting exit order `PATCH /v1/orders/{id}` & Protobuf `ReplaceOrderRequest` parity
//!    (`limit_price`, `stop_price`, `stop_limit_price`, `qty`, nested child bracket legs).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, ProtoOrder, ProtoReplaceOrderRequest,
    CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    AssetClass, ExecutionEnvironment, Fill, FixedDecimal, LiveSafetyLocks, OrderFillCallbackEvent,
    OrderSide, Position, SecretString,
};
use gateway_plugin_sdk::PluginRegistry;
use gateway_server::fill_watcher::poll_plugin_once;
use gateway_server::{
    build_router, spawn_fill_watcher, verify_fill_callback_signature, GatewayServerConfig,
    GatewayState, HEADER_GATEWAY_SIGNATURE, HEADER_GATEWAY_TIMESTAMP,
};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;

const TEST_AUTH_TOKEN: &str = "gw-callback-test-token-0123456789abcdef";

#[derive(Default)]
struct CallbackReceiverState {
    received: Vec<(String, String, OrderFillCallbackEvent)>,
    fail_first_n: AtomicUsize,
    attempts: AtomicUsize,
    return_redirect: bool,
    redirect_target_hits: AtomicUsize,
}

async fn spawn_mock_callback_receiver(
    fail_first_n: usize,
    return_redirect: bool,
) -> (String, Arc<Mutex<CallbackReceiverState>>, Arc<AtomicUsize>) {
    let st = Arc::new(Mutex::new(CallbackReceiverState {
        received: Vec::new(),
        fail_first_n: AtomicUsize::new(fail_first_n),
        attempts: AtomicUsize::new(0),
        return_redirect,
        redirect_target_hits: AtomicUsize::new(0),
    }));
    let attempts_counter = Arc::new(AtomicUsize::new(0));
    let attempts_for_route = Arc::clone(&attempts_counter);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_dest = format!("http://{addr}/redirected");

    let app = Router::new()
        .route(
            "/v1/callbacks/order-filled",
            post({
                let redirect_dest = redirect_dest.clone();
                move |State(state): State<Arc<Mutex<CallbackReceiverState>>>,
                      headers: HeaderMap,
                      body: Bytes| {
                    let attempts_for_route = Arc::clone(&attempts_for_route);
                    let redirect_dest = redirect_dest.clone();
                    async move {
                        let attempt_no = attempts_for_route.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut guard = state.lock().await;
                        guard.attempts.fetch_add(1, Ordering::SeqCst);
                        if guard.return_redirect {
                            return (
                                StatusCode::FOUND,
                                [("location", redirect_dest.as_str())],
                                "redirect",
                            )
                                .into_response();
                        }
                        if attempt_no <= guard.fail_first_n.load(Ordering::SeqCst) {
                            return (StatusCode::SERVICE_UNAVAILABLE, "transient error")
                                .into_response();
                        }
                        let ts = headers
                            .get(HEADER_GATEWAY_TIMESTAMP)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let sig = headers
                            .get(HEADER_GATEWAY_SIGNATURE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let ts_num: i64 = ts.parse().expect("numeric timestamp header");
                        assert!(
                            verify_fill_callback_signature(TEST_AUTH_TOKEN, ts_num, &body, &sig),
                            "callback HMAC signature verification failed"
                        );
                        let event: OrderFillCallbackEvent =
                            serde_json::from_slice(&body).expect("valid OrderFillCallbackEvent");
                        guard.received.push((ts, sig, event));
                        (StatusCode::OK, "ok").into_response()
                    }
                }
            }),
        )
        .route(
            "/redirected",
            post(
                |State(state): State<Arc<Mutex<CallbackReceiverState>>>| async move {
                    let guard = state.lock().await;
                    guard.redirect_target_hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&st));

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        format!("http://{addr}/v1/callbacks/order-filled"),
        st,
        attempts_counter,
    )
}

use axum::response::IntoResponse;

#[tokio::test]
async fn callback_registration_enforces_auth_and_blocks_ssrf_and_redirects() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::default());
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg.callback_retry_attempts = 2;
    cfg.callback_retry_base_delay = Duration::from_millis(10);
    let state = GatewayState::new(cfg, registry).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state.clone()))
            .await
            .unwrap();
    });
    let http = reqwest::Client::new();

    // 1. Missing bearer token -> 401 Unauthorized
    let no_auth = http
        .post(format!("{base}/v1/callbacks/register"))
        .json(&json!({ "callback_url": "http://127.0.0.1:8787/v1/callbacks/order-filled" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), 401);

    // 2. Wrong bearer token -> 401 Unauthorized
    let bad_auth = http
        .post(format!("{base}/v1/callbacks/register"))
        .header("Authorization", "Bearer wrong-token-000000000000")
        .json(&json!({ "callback_url": "http://127.0.0.1:8787/v1/callbacks/order-filled" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), 401);

    // 3. Valid token + SSRF/IMDS callback URLs -> 400 Bad Request
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[fd00:c1::a9fe:a9fe]/opc/v2/instance/",
        "http://metadata.internal/cb",
        "http://user:pass@127.0.0.1:8787/cb",
        "http://example.com/v1/callbacks/order-filled",
    ] {
        let resp = http
            .post(format!("{base}/v1/callbacks/register"))
            .header("Authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
            .json(&json!({ "callback_url": bad_url }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "SSRF callback URL {bad_url:?} must be rejected with 400"
        );
    }

    // 4. Valid token + internal container hostname & loopback URL -> 200 OK
    let ok_container = http
        .post(format!("{base}/v1/callbacks/register"))
        .header("Authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
        .json(&json!({ "callback_url": "http://quant-agent:8787/v1/callbacks/order-filled" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_container.status(), 200);

    // 5. Redirect response from callback target MUST NOT be followed (`Policy::none()`).
    let (redir_url, redir_st, _) = spawn_mock_callback_receiver(0, true).await;
    let dir2 = tempdir().unwrap();
    let sim2 = Arc::new(PaperSimPlugin::default());
    let reg2 = PluginRegistry::new("papersim");
    reg2.register(sim2.clone()).unwrap();
    let mut cfg2 = GatewayServerConfig::test_paper(dir2.path().to_path_buf());
    cfg2.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg2.fill_callback_urls = vec![redir_url];
    cfg2.callback_retry_attempts = 1;
    cfg2.callback_retry_base_delay = Duration::from_millis(5);
    let state2 = GatewayState::new(cfg2, reg2).unwrap();
    let ev = OrderFillCallbackEvent {
        fill_id: "fill-redir-1".into(),
        order_id: "ord-redir-1".into(),
        client_order_id: "cid-redir-1".into(),
        parent_order_id: None,
        plugin_id: "papersim".into(),
        symbol: "AAPL".into(),
        asset_type: "equity".into(),
        side: "buy".into(),
        filled_qty: "1".into(),
        filled_avg_price: "200".into(),
        order_status: "filled".into(),
        order_class: "simple".into(),
        has_active_child_legs: false,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc: "2026-12-08T15:00:00Z".into(),
    };
    gateway_server::fill_watcher::emit_fill_alert_and_dispatch(&state2, &ev).await;
    let guard = redir_st.lock().await;
    assert_eq!(guard.redirect_target_hits.load(Ordering::SeqCst), 0);
    assert_eq!(state2.fill_callbacks.status().dispatched_failed, 1);
}

#[tokio::test]
async fn fill_watcher_primes_history_deduplicates_durably_and_retries_signed_callback() {
    let dir = tempdir().unwrap();
    // Receiver fails first 2 attempts with 503, succeeds on 3rd attempt (verifying HMAC signature!).
    let (cb_url, cb_state, attempts) = spawn_mock_callback_receiver(2, false).await;

    let papersim = Arc::new(PaperSimPlugin::default());
    papersim
        .set_mark_price("NVDA", FixedDecimal::from_str_exact("140.00").unwrap())
        .await;
    // Historical fill from prior day -> MUST be primed without firing a callback!
    papersim
        .seed_historical_fill(Fill {
            id: "hist-fill-old-1".into(),
            order_id: "hist-ord-old-1".into(),
            client_order_id: Some("cid-old-1".into()),
            plugin_id: "papersim".into(),
            symbol: "AAPL".into(),
            broker_symbol: "AAPL".into(),
            side: OrderSide::Buy,
            qty: FixedDecimal::from_i64(2).unwrap(),
            price: FixedDecimal::from_str_exact("195.00").unwrap(),
            executed_at_utc: "2026-12-01T15:00:00Z".into(),
        })
        .await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg.risk_policy.require_bracket_on_entry = false;
    cfg.fill_callback_urls = vec![cb_url.clone()];
    cfg.fill_poll_interval = Duration::from_millis(40);
    cfg.callback_retry_attempts = 4;
    cfg.callback_retry_base_delay = Duration::from_millis(15);
    let state = GatewayState::new(cfg, registry).unwrap();

    // Prime historical fills via first poll pass -> zero callbacks dispatched!
    let primed = poll_plugin_once(&state, &(papersim.clone() as Arc<_>)).await;
    assert!(primed.is_empty());
    assert!(cb_state.lock().await.received.is_empty());

    // Submit a resting passive BUY limit order below mark ($135 < $140) via HTTP API
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state.clone()))
            .await
            .unwrap();
    });
    let http = reqwest::Client::new();
    let order_resp = http
        .post(format!("{base}/v1/orders"))
        .header("Authorization", format!("Bearer {TEST_AUTH_TOKEN}"))
        .json(&json!({
            "symbol": "NVDA",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "135.00",
            "client_order_id": "cid-passive-nvda-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(order_resp.status(), 201);
    let created: Value = order_resp.json().await.unwrap();
    let order_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["status"], "submitted");

    // Now simulate broker filling the resting passive order!
    let fill = papersim
        .trigger_fill_resting_order(&order_id, FixedDecimal::from_str_exact("135.00").unwrap())
        .await
        .unwrap();

    // Start background watcher (or poll) -> must detect the new fill, retry past 2x 503s, and succeed!
    // Re-open fresh state pointing to the SAME vault_dir to also test durable seen_fill_ids across restart!
    let reg2 = PluginRegistry::new("papersim");
    reg2.register(papersim.clone()).unwrap();
    let mut cfg2 = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg2.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg2.fill_callback_urls = vec![cb_url.clone()];
    cfg2.fill_poll_interval = Duration::from_millis(30);
    cfg2.callback_retry_attempts = 4;
    cfg2.callback_retry_base_delay = Duration::from_millis(15);
    let state2 = GatewayState::new(cfg2, reg2).unwrap();

    // Pre-mark plugin primed as if already running, then poll twice!
    {
        let mut g = state2.seen_fills.lock().await;
        g.prime_plugin("papersim", &[], &[]);
    }
    let first_poll = poll_plugin_once(&state2, &(papersim.clone() as Arc<_>)).await;
    assert_eq!(first_poll.len(), 1);
    assert_eq!(first_poll[0].fill_id, fill.id);
    assert_eq!(first_poll[0].order_id, order_id);
    assert_eq!(first_poll[0].client_order_id, "cid-passive-nvda-1");
    assert_eq!(first_poll[0].symbol, "NVDA");
    assert_eq!(first_poll[0].asset_type, "equity");
    assert_eq!(first_poll[0].side, "buy");
    assert_eq!(first_poll[0].filled_qty, "5");
    assert_eq!(first_poll[0].filled_avg_price, "135");
    assert_eq!(first_poll[0].order_status, "filled");
    assert!(!first_poll[0].has_active_child_legs);

    // Retry verified: 2 failed attempts + 1 success = 3 total HTTP attempts
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(cb_state.lock().await.received.len(), 1);

    // Second poll tick MUST deduplicate cleanly (zero additional callbacks)
    let second_poll = poll_plugin_once(&state2, &(papersim.clone() as Arc<_>)).await;
    assert!(second_poll.is_empty());
    assert_eq!(cb_state.lock().await.received.len(), 1);

    // Simulated restart with same vault_dir loads seen_fill_ids.json -> still zero replay!
    let reg3 = PluginRegistry::new("papersim");
    reg3.register(papersim.clone()).unwrap();
    let mut cfg3 = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg3.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg3.fill_callback_urls = vec![cb_url];
    let state3 = GatewayState::new(cfg3, reg3).unwrap();
    {
        let mut g = state3.seen_fills.lock().await;
        g.prime_plugin("papersim", &[], &[]);
    }
    let restart_poll = poll_plugin_once(&state3, &(papersim.clone() as Arc<_>)).await;
    assert!(restart_poll.is_empty());
    assert_eq!(cb_state.lock().await.received.len(), 1);
}

#[tokio::test]
async fn alpaca_websocket_trade_updates_dispatches_signed_fill_callback_with_child_legs() {
    let dir = tempdir().unwrap();
    let (cb_url, cb_state, _) = spawn_mock_callback_receiver(0, false).await;

    // Spawn mock Alpaca WS + HTTP server on a single loopback listener via raw TCP accept:
    // Here we spin up a dedicated WS server and point AlpacaPlugin's loopback URL at it.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let saw_auth = Arc::new(AtomicUsize::new(0));
    let saw_listen = Arc::new(AtomicUsize::new(0));
    let saw_auth_srv = Arc::clone(&saw_auth);
    let saw_listen_srv = Arc::clone(&saw_listen);

    tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            let saw_auth_srv = Arc::clone(&saw_auth_srv);
            let saw_listen_srv = Arc::clone(&saw_listen_srv);
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                    // Read auth + listen messages
                    for _ in 0..2 {
                        if let Some(Ok(Message::Text(txt))) = ws.next().await {
                            if txt.contains("\"auth\"") {
                                saw_auth_srv.fetch_add(1, Ordering::SeqCst);
                                let _ = ws
                                    .send(Message::Text(
                                        r#"{"stream":"authorization","data":{"status":"authorized","action":"authenticate"}}"#.into(),
                                    ))
                                    .await;
                            } else if txt.contains("\"trade_updates\"") {
                                saw_listen_srv.fetch_add(1, Ordering::SeqCst);
                                let _ = ws
                                    .send(Message::Text(
                                        r#"{"stream":"listening","data":{"streams":["trade_updates"]}}"#
                                            .into(),
                                    ))
                                    .await;
                            }
                        }
                    }
                    // Push binary JSON frame (just like live Alpaca Trading WebSocket!)
                    let fill_frame = json!({
                        "stream": "trade_updates",
                        "data": {
                            "event": "fill",
                            "execution_id": "alpaca-ws-exec-42",
                            "qty": "3",
                            "price": "450.25",
                            "timestamp": "2026-12-08T15:10:00Z",
                            "order": {
                                "id": "alp-parent-42",
                                "client_order_id": "qv-brk-42",
                                "symbol": "BRK.B",
                                "asset_class": "us_equity",
                                "side": "buy",
                                "order_class": "bracket",
                                "status": "filled",
                                "filled_qty": "3",
                                "filled_avg_price": "450.25",
                                "legs": [
                                    {"id": "alp-tp-42", "status": "new"},
                                    {"id": "alp-sl-42", "status": "held"}
                                ]
                            }
                        }
                    })
                    .to_string();
                    let _ = ws
                        .send(Message::Binary(fill_frame.into_bytes().into()))
                        .await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            });
        }
    });

    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PK_TEST_WS_FILL_01",
        "secret_ws_fill_test_123",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(format!("http://{ws_addr}"));
    let alpaca = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new(TEST_AUTH_TOKEN));
    cfg.fill_callback_urls = vec![cb_url];
    cfg.fill_poll_interval = Duration::from_secs(60);
    cfg.callback_retry_base_delay = Duration::from_millis(10);
    let state = GatewayState::new(cfg, registry).unwrap();

    let watcher = spawn_fill_watcher(state);
    // Wait up to 3s for WS push -> signed callback receipt
    for _ in 0..60 {
        if !cb_state.lock().await.received.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    watcher.abort();

    assert_eq!(saw_auth.load(Ordering::SeqCst), 1);
    assert_eq!(saw_listen.load(Ordering::SeqCst), 1);
    let rec = cb_state.lock().await;
    assert_eq!(rec.received.len(), 1);
    let (_, _, ev) = &rec.received[0];
    assert_eq!(ev.fill_id, "alpaca-ws-exec-42");
    assert_eq!(ev.order_id, "alp-parent-42");
    assert_eq!(ev.symbol, "BRK-B");
    assert_eq!(ev.order_class, "bracket");
    assert!(ev.has_active_child_legs);
}

#[tokio::test]
async fn replace_order_supports_resting_exit_limit_stop_stop_limit_and_nested_child_legs() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::default());
    papersim
        .seed_position(Position {
            symbol: "AAPL".into(),
            broker_symbol: "AAPL".into(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_str_exact("200.00").unwrap(),
            current_price: FixedDecimal::from_str_exact("205.00").unwrap(),
            market_value: FixedDecimal::from_str_exact("2050.00").unwrap(),
            unrealized_pl: FixedDecimal::from_str_exact("50.00").unwrap(),
            cost_basis: Some(FixedDecimal::from_str_exact("2000.00").unwrap()),
        })
        .await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();
    let cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    let state = GatewayState::new(cfg, registry).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let http = reqwest::Client::new();

    // 1. Place resting SELL LIMIT target order at $220 -> replace target to $225 + qty 8 via JSON
    let tp_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "limit",
            "time_in_force": "gtc",
            "qty": "10",
            "limit_price": "220.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-exit-tp-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tp_resp.status(), 201);
    let tp_ord: Value = tp_resp.json().await.unwrap();
    let tp_id = tp_ord["id"].as_str().unwrap().to_string();

    let patch_tp = http
        .patch(format!("{base}/v1/orders/{tp_id}"))
        .json(&json!({
            "limit_price": "225.00",
            "qty": "8"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_tp.status(), 200);
    let patched_tp: Value = patch_tp.json().await.unwrap();
    assert_eq!(patched_tp["limit_price"], "225");
    assert_eq!(patched_tp["qty"], "8");

    // An unlinked second `sell_to_close` 10 while 8 shares remain open MUST be rejected (oversell);
    // once the resting TP order is canceled, submitting SL 10 succeeds.
    let oversell_sl_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "stop_limit",
            "time_in_force": "gtc",
            "qty": "10",
            "stop_price": "190.00",
            "limit_price": "189.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-exit-sl-oversell"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(oversell_sl_resp.status(), 422);
    assert!(oversell_sl_resp
        .text()
        .await
        .unwrap()
        .contains("closing_oversell_prevention"));

    let patched_tp_id = patched_tp["id"].as_str().unwrap();
    let cancel_tp = http
        .delete(format!("{base}/v1/orders/{patched_tp_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_tp.status(), 200);

    // 2. Place resting SELL STOP_LIMIT protective stop ($190 stop / $189 limit) -> replace via Protobuf
    //    using `stop_price` + `stop_limit_price`!
    let sl_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "stop_limit",
            "time_in_force": "gtc",
            "qty": "10",
            "stop_price": "190.00",
            "limit_price": "189.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-exit-sl-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sl_resp.status(), 201);
    let sl_ord: Value = sl_resp.json().await.unwrap();
    let sl_id = sl_ord["id"].as_str().unwrap().to_string();

    // Inverted sell stop_limit (`stop_limit_price` > `stop_price`) MUST fail validation (400)!
    let bad_sl_proto = ProtoReplaceOrderRequest {
        order_id: sl_id.clone(),
        stop_price: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("192.00").unwrap(),
        )),
        stop_limit_price: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("195.00").unwrap(),
        )),
        ..Default::default()
    };
    let bad_sl_resp = http
        .patch(format!("{base}/v1/orders/{sl_id}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&bad_sl_proto))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sl_resp.status(), 400);

    // Valid Protobuf replace with `stop_price` + `stop_limit_price` succeeds!
    let ok_sl_proto = ProtoReplaceOrderRequest {
        order_id: sl_id.clone(),
        stop_price: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("194.00").unwrap(),
        )),
        stop_limit_price: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("193.25").unwrap(),
        )),
        ..Default::default()
    };
    let ok_sl_resp = http
        .patch(format!("{base}/v1/orders/{sl_id}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&ok_sl_proto))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_sl_resp.status(), 200);
    let replaced_sl: ProtoOrder = decode_proto(&ok_sl_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        FixedDecimal::try_from(replaced_sl.stop_price.unwrap())
            .unwrap()
            .to_string(),
        "194"
    );
    assert_eq!(
        FixedDecimal::try_from(replaced_sl.limit_price.unwrap())
            .unwrap()
            .to_string(),
        "193.25"
    );

    // 3. Nested Alpaca child bracket leg lookup & PATCH replace forwarding
    let patched_alpaca: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_alp = Arc::clone(&patched_alpaca);
    let alp_app = Router::new()
        .route(
            "/v2/account",
            get(|| async {
                Json(json!({
                    "id": "acct-1",
                    "account_number": "PA11223344",
                    "status": "ACTIVE",
                    "currency": "USD",
                    "cash": "50000.00",
                    "buying_power": "50000.00",
                    "equity": "52000.00",
                    "last_equity": "52000.00",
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
                    "qty": "5",
                    "avg_entry_price": "200.00",
                    "current_price": "205.00",
                    "market_value": "1025.00",
                    "unrealized_pl": "25.00"
                }]))
            }),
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
            "/v2/account/activities/FILL",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/v2/orders",
            get(|| async {
                Json(json!([{
                    "id": "parent-brk-1",
                    "client_order_id": "cid-parent-1",
                    "symbol": "AAPL",
                    "asset_class": "us_equity",
                    "side": "buy",
                    "type": "limit",
                    "order_class": "bracket",
                    "time_in_force": "gtc",
                    "qty": "5",
                    "filled_qty": "5",
                    "filled_avg_price": "200.00",
                    "status": "filled",
                    "legs": [{
                        "id": "child-tp-leg-1",
                        "client_order_id": "cid-tp-1",
                        "symbol": "AAPL",
                        "asset_class": "us_equity",
                        "side": "sell",
                        "type": "limit",
                        "order_class": "bracket",
                        "time_in_force": "gtc",
                        "qty": "5",
                        "filled_qty": "0",
                        "limit_price": "220.00",
                        "status": "new"
                    }]
                }]))
            }),
        )
        .route(
            "/v2/orders/{id}",
            patch(
                move |axum::extract::Path(id): axum::extract::Path<String>,
                      Json(body): Json<Value>| {
                    let cap_alp = Arc::clone(&cap_alp);
                    async move {
                        cap_alp.lock().await.push((id.clone(), body.clone()));
                        Json(json!({
                            "id": "child-tp-leg-2",
                            "client_order_id": "cid-tp-1",
                            "symbol": "AAPL",
                            "asset_class": "us_equity",
                            "side": "sell",
                            "type": "limit",
                            "order_class": "bracket",
                            "time_in_force": "gtc",
                            "qty": "5",
                            "filled_qty": "0",
                            "limit_price": body["limit_price"],
                            "status": "new"
                        }))
                    }
                },
            ),
        );
    let alp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alp_url = format!("http://{}", alp_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(alp_listener, alp_app).await.unwrap();
    });

    let dir_alp = tempdir().unwrap();
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PK_TEST_CHILD_LEG_01",
        "secret_child_leg_test_123",
    )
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
    let alp_reg = PluginRegistry::new("alpaca");
    alp_reg.register(alp_plugin).unwrap();
    let alp_state = GatewayState::new(
        GatewayServerConfig::test_paper(dir_alp.path().to_path_buf()),
        alp_reg,
    )
    .unwrap();
    let alp_gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alp_gw_base = format!("http://{}", alp_gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(alp_gw_listener, build_router(alp_state))
            .await
            .unwrap();
    });

    let patch_child = http
        .patch(format!("{alp_gw_base}/v1/orders/child-tp-leg-1"))
        .json(&json!({ "limit_price": "230.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_child.status(), 200);
    let patched_child_json: Value = patch_child.json().await.unwrap();
    assert_eq!(patched_child_json["limit_price"], "230");
    let captured = patched_alpaca.lock().await;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0, "child-tp-leg-1");
    assert_eq!(captured[0].1["limit_price"], "230");
}
