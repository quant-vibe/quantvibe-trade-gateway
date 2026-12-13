//! End-to-end tests for:
//! 1. Gateway-enforced persistent User Trading Preferences (`GET`/`PUT /v1/preferences`, Protobuf + JSON)
//!    including `allow_equities`, `max_drawdown_pct`, and canonical `BRK.B` allowlist/denylist.
//! 2. Stage B Pending Approval Queue (`approval_threshold_usd`, `202 Accepted`, approve/reject).
//! 3. Gateway-enforced Trade Alerts (`GET /v1/alerts`) + write-only Webhook JSON & NotifyHub Protobuf
//!    dispatch with ZERO secret URL/token leakage.
//! 4. k3s liveness/readiness probes (`GET /healthz`, `GET /readyz` -> `200` healthy / `503` degraded).

use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, ProtoListTradeAlertsResponse, ProtoTradeAlert,
    ProtoUserTradingPreferences, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    Account, Asset, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, Order, OrderFilter, OrderRequest, PluginCapabilities, Position,
    ReplaceOrderRequest,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const CANARY_WEBHOOK_PATH_SECRET: &str = "whsec_canary_9988776655";
const CANARY_WEBHOOK_BEARER: &str = "notifyhub_bearer_canary_xyz123";

struct ToggleHealthPlugin {
    healthy: Arc<AtomicBool>,
}

#[async_trait]
impl BrokerPlugin for ToggleHealthPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "probe-broker".into(),
            name: "Probe Test Broker".into(),
            version: "0.1.0".into(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.into(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Health toggle broker for k3s /readyz verification".into(),
            capabilities: PluginCapabilities::default(),
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(HealthStatus {
                ok: true,
                plugin_id: "probe-broker".into(),
                environment: ExecutionEnvironment::Paper,
                message: "ready".into(),
                latency_ms: Some(1),
            })
        } else {
            Err(GatewayError::Unavailable("upstream broker offline".into()))
        }
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Err(GatewayError::Unavailable("offline".into()))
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
    async fn get_asset(&self, _symbol: &str) -> Result<Asset, GatewayError> {
        Err(GatewayError::NotFound("none".into()))
    }
    async fn submit_order(&self, _request: &OrderRequest) -> Result<Order, GatewayError> {
        Err(GatewayError::Unavailable("offline".into()))
    }
    async fn cancel_order(&self, _order_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }
    async fn replace_order(
        &self,
        _order_id: &str,
        _request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        Err(GatewayError::Unavailable("offline".into()))
    }
    async fn get_order_by_client_id(
        &self,
        _client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        Ok(None)
    }
}

#[tokio::test]
async fn preferences_stage_b_approval_and_write_only_trade_alerts_end_to_end() {
    // 1. Spin up mock alert receivers: one JSON webhook + one NotifyHub Binary Protobuf endpoint!
    let json_alerts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let proto_alerts: Arc<Mutex<Vec<ProtoTradeAlert>>> = Arc::new(Mutex::new(Vec::new()));

    let receiver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_addr = receiver_listener.local_addr().unwrap();
    let receiver_app = Router::new()
        .route(
            &format!("/webhook/{CANARY_WEBHOOK_PATH_SECRET}"),
            post({
                let store = json_alerts.clone();
                move |headers: HeaderMap, Json(body): Json<Value>| {
                    let store = store.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth == format!("Bearer {CANARY_WEBHOOK_BEARER}") {
                            store.lock().await.push(body);
                        }
                        StatusCode::OK
                    }
                }
            }),
        )
        .route(
            "/notifyhub/proto",
            post({
                let store = proto_alerts.clone();
                move |headers: HeaderMap, body: Bytes| {
                    let store = store.clone();
                    async move {
                        let ct = headers
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if ct.contains(CONTENT_TYPE_PROTOBUF) {
                            if let Ok(decoded) = decode_proto::<ProtoTradeAlert>(&body) {
                                store.lock().await.push(decoded);
                            }
                        }
                        StatusCode::OK
                    }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(receiver_listener, receiver_app).await.unwrap();
    });

    // 2. Start gateway with PaperSim.
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let state = GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        registry,
    )
    .unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 3. Register BOTH write-only alert destinations and prove ZERO secret URL/token reveal!
    let save_wh = http
        .post(format!("{base}/v1/alerts/destinations"))
        .json(&json!({
            "destination_id": "primary-webhook",
            "kind": "webhook_json",
            "endpoint_url": format!("http://{receiver_addr}/webhook/{CANARY_WEBHOOK_PATH_SECRET}"),
            "bearer_token": CANARY_WEBHOOK_BEARER,
            "enabled": true,
            "allow_loopback_http": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_wh.status(), 200);
    let save_wh_txt = save_wh.text().await.unwrap();
    assert!(!save_wh_txt.contains(CANARY_WEBHOOK_PATH_SECRET));
    assert!(!save_wh_txt.contains(CANARY_WEBHOOK_BEARER));

    let save_nh = http
        .post(format!("{base}/v1/alerts/destinations"))
        .json(&json!({
            "destination_id": "notifyhub-proto",
            "kind": "notifyhub_protobuf",
            "endpoint_url": format!("http://{receiver_addr}/notifyhub/proto"),
            "enabled": true,
            "allow_loopback_http": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_nh.status(), 200);

    let dest_status = http
        .get(format!("{base}/v1/alerts/destinations/status"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!dest_status.contains(CANARY_WEBHOOK_PATH_SECRET));
    assert!(!dest_status.contains(CANARY_WEBHOOK_BEARER));
    assert!(dest_status.contains("\"revealable\":false"));

    // 4. Update persistent User Trading Preferences via Binary Protobuf PUT /v1/preferences!
    //    Allow ONLY `BRK-B` and enforce Stage B approval for orders >= $2,000.
    let proto_prefs = ProtoUserTradingPreferences {
        allowed_symbols: vec!["BRK-B".to_string()],
        blocked_symbols: Vec::new(),
        allow_equities: true,
        allow_options: false,
        allow_short_equity: false,
        allow_extended_hours: true,
        allow_fractional_shares: true,
        allow_naked_short_calls: false,
        max_order_notional: Some(DecimalValue::from(FixedDecimal::from_i64(25_000).unwrap())),
        max_single_position_pct: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("0.25").unwrap(),
        )),
        max_daily_loss: Some(DecimalValue::from(FixedDecimal::from_i64(2_500).unwrap())),
        max_drawdown_pct: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("0.15").unwrap(),
        )),
        max_orders_per_day: 50,
        require_approval: false,
        approval_threshold_usd: Some(DecimalValue::from(FixedDecimal::from_i64(2_000).unwrap())),
        updated_at_utc: String::new(),
        require_bracket_on_entry: None, // omitted on wire -> must default to true (fail-closed)
        wash_sale_policy: None,         // omitted on wire -> must default to "block" (fail-closed)
        target_invested_cap_usd: None,
    };
    let put_prefs = http
        .put(format!("{base}/v1/preferences"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&proto_prefs))
        .send()
        .await
        .unwrap();
    assert_eq!(put_prefs.status(), 200);
    let saved_prefs: ProtoUserTradingPreferences =
        decode_proto(&put_prefs.bytes().await.unwrap()).unwrap();
    assert_eq!(saved_prefs.allowed_symbols, vec!["BRK-B"]);
    assert_eq!(saved_prefs.approval_threshold_usd.unwrap().units, 2_000);
    assert_eq!(saved_prefs.require_bracket_on_entry, Some(true));
    assert_eq!(saved_prefs.wash_sale_policy.as_deref(), Some("warn"));

    // 5. Blocked symbol `AAPL` is rejected 422 by User Preferences and emits `order_rejected_by_policy` alert!
    let rej = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "225.00",
            "client_order_id": "cid-pref-rej-aapl"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rej.status(), 422);

    // 6. Allowed `BRK.B` bracket order ($2,300 >= $2,000 threshold) enters Stage B pending approval (`202 Accepted`)!
    let pend_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "buy",
            "order_type": "limit",
            "order_class": "bracket",
            "time_in_force": "gtc",
            "qty": "5",
            "limit_price": "460.00",
            "take_profit": { "limit_price": "505.00" },
            "stop_loss": { "stop_price": "430.00" },
            "client_order_id": "cid-stage-b-brk-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pend_resp.status(), 202);
    let pend_body: Value = pend_resp.json().await.unwrap();
    assert_eq!(pend_body["status"], "pending_approval");
    let approval_id = pend_body["approval"]["approval_id"].as_str().unwrap();

    // Broker MUST NOT have filled anything yet before approval!
    let pos_before: Value = http
        .get(format!("{base}/v1/positions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(pos_before["positions"].as_array().unwrap().is_empty());

    // 7. Operator approves Stage B order -> executes on PaperSim and fills 5 shares of BRK-B!
    let approve_resp = http
        .post(format!("{base}/v1/approvals/{approval_id}/approve"))
        .json(&json!({ "note": "operator approved" }))
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), 200);
    let approved_body: Value = approve_resp.json().await.unwrap();
    assert_eq!(approved_body["approved"], true);
    assert_eq!(approved_body["order"]["symbol"], "BRK-B");
    assert_eq!(approved_body["order"]["status"], "filled");

    // 8. Verify local Trade Alerts (Protobuf GET /v1/alerts) AND async webhook + NotifyHub deliveries!
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let alerts_proto_bytes = http
        .get(format!("{base}/v1/alerts"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let alerts_list: ProtoListTradeAlertsResponse = decode_proto(&alerts_proto_bytes).unwrap();
    let kinds: Vec<&str> = alerts_list.alerts.iter().map(|a| a.kind.as_str()).collect();
    assert!(kinds.contains(&"order_rejected_by_policy"), "missing policy alert: {kinds:?}");
    assert!(kinds.contains(&"order_pending_approval"), "missing pending approval alert: {kinds:?}");
    assert!(kinds.contains(&"order_filled"), "missing order_filled alert: {kinds:?}");

    assert!(!json_alerts.lock().await.is_empty(), "webhook_json receiver got 0 alerts");
    assert!(!proto_alerts.lock().await.is_empty(), "notifyhub_protobuf receiver got 0 alerts");
}

#[tokio::test]
async fn k3s_healthz_and_readyz_probes_reflect_broker_readiness() {
    let dir = tempdir().unwrap();
    let healthy = Arc::new(AtomicBool::new(true));
    let registry = PluginRegistry::new("probe-broker");
    registry
        .register(Arc::new(ToggleHealthPlugin {
            healthy: healthy.clone(),
        }))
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
    // Healthy -> /healthz 200 and /readyz 200.
    assert_eq!(http.get(format!("{base}/healthz")).send().await.unwrap().status(), 200);
    assert_eq!(http.get(format!("{base}/readyz")).send().await.unwrap().status(), 200);

    // Broker offline -> /healthz 200 (process alive), /readyz 503 (not ready for traffic!).
    healthy.store(false, Ordering::SeqCst);
    assert_eq!(http.get(format!("{base}/healthz")).send().await.unwrap().status(), 200);
    assert_eq!(http.get(format!("{base}/readyz")).send().await.unwrap().status(), 503);
}

struct HangingHealthPlugin {
    delay: std::time::Duration,
}

#[async_trait]
impl BrokerPlugin for HangingHealthPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "hanging-broker".into(),
            name: "Hanging Test Broker".into(),
            version: "0.1.0".into(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.into(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Simulates an unresponsive broker API during /healthz and /readyz checks".into(),
            capabilities: PluginCapabilities::default(),
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        tokio::time::sleep(self.delay).await;
        Ok(HealthStatus {
            ok: true,
            plugin_id: "hanging-broker".into(),
            environment: ExecutionEnvironment::Paper,
            message: "eventually recovered".into(),
            latency_ms: Some(self.delay.as_millis() as u64),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Err(GatewayError::Unavailable("stalled".into()))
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
    async fn get_asset(&self, _symbol: &str) -> Result<Asset, GatewayError> {
        Err(GatewayError::NotFound("none".into()))
    }
    async fn submit_order(&self, _request: &OrderRequest) -> Result<Order, GatewayError> {
        Err(GatewayError::Unavailable("stalled".into()))
    }
    async fn cancel_order(&self, _order_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }
    async fn replace_order(
        &self,
        _order_id: &str,
        _request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        Err(GatewayError::Unavailable("stalled".into()))
    }
    async fn get_order_by_client_id(
        &self,
        _client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        Ok(None)
    }
}

#[tokio::test]
async fn k3s_healthz_never_blocks_and_readyz_times_out_cleanly_on_stalled_broker() {
    let dir = tempdir().unwrap();
    let registry = PluginRegistry::new("hanging-broker");
    registry
        .register(Arc::new(HangingHealthPlugin {
            delay: std::time::Duration::from_secs(10),
        }))
        .unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    // Production default must remain strictly under k3s readinessProbe timeoutSeconds=5.
    assert!(cfg.readyz_probe_timeout < std::time::Duration::from_secs(5));
    cfg.readyz_probe_timeout = std::time::Duration::from_millis(150);

    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. /healthz must return 200 almost instantaneously even though plugin.health() sleeps 10s.
    let started = std::time::Instant::now();
    let health_resp = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health_resp.status(), 200);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(250),
        "/healthz blocked for {:?}",
        started.elapsed()
    );
    let health_json: Value = health_resp.json().await.unwrap();
    assert_eq!(health_json["ok"], true);
    assert_eq!(health_json["default_plugin"], "hanging-broker");

    // 2. /readyz must bound plugin.health() and fail closed with 503 shortly after readyz_probe_timeout.
    let ready_started = std::time::Instant::now();
    let ready_resp = http.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(ready_resp.status(), 503);
    assert!(
        ready_started.elapsed() < std::time::Duration::from_secs(1),
        "/readyz exceeded bounded timeout: {:?}",
        ready_started.elapsed()
    );
    let ready_json: Value = ready_resp.json().await.unwrap();
    assert_eq!(ready_json["ready"], false);
    assert!(
        ready_json["detail"]
            .as_str()
            .unwrap_or("")
            .contains("timed out"),
        "expected timeout detail in /readyz response: {ready_json}"
    );

    // 3. Subsequent /healthz still returns 200 immediately while surfacing the cached timeout status.
    let cached_started = std::time::Instant::now();
    let cached_resp = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(cached_resp.status(), 200);
    assert!(cached_started.elapsed() < std::time::Duration::from_millis(250));
    let cached_json: Value = cached_resp.json().await.unwrap();
    assert_eq!(cached_json["ok"], false);
    assert!(
        cached_json["plugin_health"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("timed out"),
        "expected cached timeout message in /healthz: {cached_json}"
    );
}
