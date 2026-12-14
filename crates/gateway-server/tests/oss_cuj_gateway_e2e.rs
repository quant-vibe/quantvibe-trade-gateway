// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Zero-mock end-to-end CUJ tests for `gateway-server` and `gateway-plugin-sdk` using real
//! Axum HTTP servers, real `PaperSimPlugin` instances, and real loopback `TcpListener` services.

use async_trait::async_trait;
use axum::http::{HeaderValue, StatusCode};
use axum::routing::{any, post};
use axum::{body::Bytes, Router};
use gateway_core::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, MarketClock, Order, OrderFilter, OrderRequest, PluginCapabilities, Position,
    ReplaceOrderRequest, SecretString,
};
use gateway_plugin_sdk::{
    validate_http_plugin_url, BrokerPlugin, HttpProtobufPlugin, PluginManifest, PluginMetadata,
    PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

async fn spawn_gateway(state: Arc<GatewayState>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Real in-process BrokerPlugin whose clock/lookup behavior is observable without mocks.
struct DegradedClockBroker {
    clock_unavailable: bool,
    cid_lookup_count: Arc<AtomicUsize>,
    submit_count: Arc<AtomicUsize>,
}

#[async_trait]
impl BrokerPlugin for DegradedClockBroker {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "degraded-clock".to_string(),
            name: "Degraded Clock Test Broker".to_string(),
            version: "0.1.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Deterministic broker reporting unavailable clock".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_equities: true,
                supports_bracket_orders: true,
                ..Default::default()
            },
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: !self.clock_unavailable,
            plugin_id: "degraded-clock".to_string(),
            environment: ExecutionEnvironment::Paper,
            message: "degraded".to_string(),
            latency_ms: Some(1),
        })
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        if self.clock_unavailable {
            return Err(GatewayError::Unavailable(
                "broker clock service temporarily unreachable (503)".to_string(),
            ));
        }
        Ok(MarketClock {
            timestamp_utc: "2026-12-07T15:30:00Z".to_string(),
            is_open: true,
            session_phase: "regular".to_string(),
            next_open_utc: "2026-12-08T14:30:00Z".to_string(),
            next_close_utc: "2026-12-07T21:00:00Z".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: "degraded-clock".to_string(),
            environment: ExecutionEnvironment::Paper,
            account_id: "acct-deg-1".to_string(),
            account_label: "***deg1".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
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
            name: "Equity".to_string(),
            exchange: "NASDAQ".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: true,
            overnight_tradable: true,
        })
    }
    async fn submit_order(&self, _request: &OrderRequest) -> Result<Order, GatewayError> {
        self.submit_count.fetch_add(1, Ordering::SeqCst);
        Err(GatewayError::Unavailable(
            "submit should not be reached".to_string(),
        ))
    }
    async fn cancel_order(&self, _order_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }
    async fn replace_order(
        &self,
        _order_id: &str,
        _request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        Err(GatewayError::Unavailable("not implemented".to_string()))
    }
    async fn get_order_by_client_id(
        &self,
        _client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        self.cid_lookup_count.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

#[tokio::test]
async fn cuj_concurrent_idempotency_and_whitespace_normalization() {
    let dir = tempdir().unwrap();
    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.risk_policy.require_bracket_on_entry = false;
    cfg.enforce_market_hours = false;

    let reg = PluginRegistry::new("papersim");
    reg.register(Arc::new(PaperSimPlugin::default())).unwrap();
    let cid_lookups = Arc::new(AtomicUsize::new(0));
    let submits = Arc::new(AtomicUsize::new(0));
    reg.register(Arc::new(DegradedClockBroker {
        clock_unavailable: false,
        cid_lookup_count: cid_lookups.clone(),
        submit_count: submits.clone(),
    }))
    .unwrap();

    let state = GatewayState::new(cfg, reg).unwrap();
    let base = spawn_gateway(state).await;
    let client = reqwest::Client::new();

    // 1. Fire 12 concurrent submissions sharing the same logical client_order_id (half padded with spaces).
    let mut handles = Vec::new();
    for i in 0..12 {
        let c = client.clone();
        let url = format!("{base}/v1/orders?plugin=papersim");
        let cid = if i % 2 == 0 {
            "cid-concurrent-race-1".to_string()
        } else {
            "  cid-concurrent-race-1  ".to_string()
        };
        handles.push(tokio::spawn(async move {
            let resp = c
                .post(&url)
                .json(&json!({
                    "symbol": "AAPL",
                    "side": "buy",
                    "order_type": "limit",
                    "time_in_force": "day",
                    "qty": "2",
                    "limit_price": "220.00",
                    "client_order_id": cid
                }))
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }));
    }

    let mut created_count = 0usize;
    let mut replay_count = 0usize;
    let mut order_ids = std::collections::BTreeSet::new();
    for h in handles {
        let (status, body) = h.await.unwrap();
        match status {
            StatusCode::CREATED => created_count += 1,
            StatusCode::OK => replay_count += 1,
            other => panic!("unexpected status {other}: {body}"),
        }
        order_ids.insert(body["id"].as_str().unwrap().to_string());
    }
    assert_eq!(created_count, 1, "exactly one broker order must be created");
    assert_eq!(
        replay_count, 11,
        "remaining 11 calls must replay idempotently"
    );
    assert_eq!(
        order_ids.len(),
        1,
        "all 12 responses must share identical order id"
    );

    // 2. Malformed/traversal/control-char client_order_id must NEVER reach broker lookup.
    for bad_cid in ["", "../escape", "cid\nheader-inject"] {
        let resp = client
            .post(format!("{base}/v1/orders?plugin=degraded-clock"))
            .json(&json!({
                "symbol": "AAPL",
                "side": "buy",
                "order_type": "limit",
                "time_in_force": "day",
                "qty": "1",
                "limit_price": "220.00",
                "client_order_id": bad_cid
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(
        cid_lookups.load(Ordering::SeqCst),
        0,
        "invalid client_order_id must never be forwarded to broker get_order_by_client_id"
    );
    assert_eq!(submits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cuj_auth_token_fail_closed_on_empty_and_csrf_host_fences() {
    // 1. Whitespace-only configured auth_token MUST fail closed (401), never fail open!
    let dir_empty = tempdir().unwrap();
    let mut cfg_empty = GatewayServerConfig::test_paper(dir_empty.path().to_path_buf());
    cfg_empty.auth_token = Some(SecretString::new("   "));
    let reg_empty = PluginRegistry::new("papersim");
    reg_empty
        .register(Arc::new(PaperSimPlugin::default()))
        .unwrap();
    let state_empty = GatewayState::new(cfg_empty, reg_empty).unwrap();
    let base_empty = spawn_gateway(state_empty).await;

    let client = reqwest::Client::new();
    let r_empty = client
        .get(format!("{base_empty}/v1/plugins"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid configured auth_token enforces auth, CSRF Origin/Sec-Fetch-Site, and proxy header fence.
    let dir_auth = tempdir().unwrap();
    let tok = ["gw", "cuj", "token", "918273"].join("-");
    let mut cfg_auth = GatewayServerConfig::test_paper(dir_auth.path().to_path_buf());
    cfg_auth.auth_token = Some(SecretString::new(tok.clone()));
    let reg_auth = PluginRegistry::new("papersim");
    reg_auth
        .register(Arc::new(PaperSimPlugin::default()))
        .unwrap();
    let state_auth = GatewayState::new(cfg_auth, reg_auth).unwrap();
    let base_auth = spawn_gateway(state_auth).await;

    assert_eq!(
        client
            .get(format!("{base_auth}/v1/plugins"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base_auth}/v1/plugins"))
            .header("X-Quant-Gateway-Token", "wrong-token")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base_auth}/v1/plugins"))
            .header("Authorization", format!("Bearer {tok}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Cross-site write rejected (403 csrf_blocked) & forwarded proxy header rejected (403).
    assert_eq!(
        client
            .post(format!("{base_auth}/v1/kill-switch"))
            .header("X-Quant-Gateway-Token", &tok)
            .header("Origin", "https://evil.example.net")
            .json(&json!({"enabled": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base_auth}/v1/kill-switch"))
            .header("X-Quant-Gateway-Token", &tok)
            .header("Sec-Fetch-Site", "cross-site")
            .json(&json!({"enabled": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base_auth}/v1/plugins"))
            .header("X-Quant-Gateway-Token", &tok)
            .header("X-Forwarded-For", "203.0.113.10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn cuj_ssrf_http_plugin_transport_and_degraded_broker_clock() {
    // 1. SSRF URL validation blocks private/metadata/loopback/HTTP/userinfo URLs.
    for bad in [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/rpc",
        "https://10.0.0.1/rpc",
        "http://127.0.0.1:8080/rpc",
        "https://user:pass@broker.example.com/rpc",
        "http://broker.example.com/rpc",
    ] {
        assert!(
            validate_http_plugin_url(bad, false).is_err(),
            "expected SSRF rejection for {bad}"
        );
    }

    // 2. Real loopback HTTP server verifying redirect refusal & bearer secret redaction on 500.
    let bearer_canary = ["plugin", "bearer", "canary", "64209"].join("_");
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/redirect",
            any(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("http://169.254.169.254/latest"),
                    )],
                    "redirecting",
                )
            }),
        )
        .route(
            "/echo-error",
            post(|headers: axum::http::HeaderMap, _body: Bytes| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("upstream failure echoing {auth}"),
                )
            }),
        );
    tokio::spawn(async move {
        axum::serve(srv_listener, app).await.unwrap();
    });

    let make_manifest = |path: &str| PluginManifest {
        id: "loopback-proto".to_string(),
        name: "Loopback Protobuf Plugin".to_string(),
        version: "0.1.0".to_string(),
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        transport: PluginTransport::HttpProtobuf,
        environment: ExecutionEnvironment::Paper,
        description: "Test HTTP Protobuf plugin".to_string(),
        capabilities: PluginCapabilities::default(),
        credential_fields: Vec::new(),
        command: None,
        args: Vec::new(),
        endpoint_url: Some(format!("http://{srv_addr}{path}")),
        timeout_ms: Some(3_000),
        allow_loopback_http: true,
    };

    let redir_plugin = HttpProtobufPlugin::from_manifest(
        &make_manifest("/redirect"),
        Some(SecretString::new(bearer_canary.clone())),
    )
    .unwrap();
    let redir_err = redir_plugin.health().await.unwrap_err();
    assert!(matches!(redir_err, GatewayError::PluginProtocol(_)));
    assert!(!redir_err.to_string().contains(&bearer_canary));

    let err_plugin = HttpProtobufPlugin::from_manifest(
        &make_manifest("/echo-error"),
        Some(SecretString::new(bearer_canary.clone())),
    )
    .unwrap();
    let err_500 = err_plugin.health().await.unwrap_err();
    assert!(matches!(err_500, GatewayError::Unavailable(_)));
    assert!(
        !err_500.to_string().contains(&bearer_canary),
        "bearer token leaked in HTTP plugin error: {err_500}"
    );

    // 3. Degraded broker clock (`503 Unavailable`) fails closed when `enforce_market_hours = true`.
    let dir = tempdir().unwrap();
    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    cfg.risk_policy.require_bracket_on_entry = false;
    let submits = Arc::new(AtomicUsize::new(0));
    let reg = PluginRegistry::new("degraded-clock");
    reg.register(Arc::new(DegradedClockBroker {
        clock_unavailable: true,
        cid_lookup_count: Arc::new(AtomicUsize::new(0)),
        submit_count: submits.clone(),
    }))
    .unwrap();
    let state = GatewayState::new(cfg, reg).unwrap();
    let base = spawn_gateway(state).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "220.00",
            "client_order_id": "cid-clock-503"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(submits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cuj_kill_switch_and_multi_plugin_isolation_e2e() {
    let dir = tempdir().unwrap();
    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.risk_policy.require_bracket_on_entry = false;
    cfg.enforce_market_hours = false;

    let reg = PluginRegistry::new("paper-a");
    reg.register(Arc::new(PaperSimPlugin::with_id(
        "paper-a",
        FixedDecimal::from_i64(100_000).unwrap(),
    )))
    .unwrap();
    reg.register(Arc::new(PaperSimPlugin::with_id(
        "paper-b",
        FixedDecimal::from_i64(50_000).unwrap(),
    )))
    .unwrap();
    let state = GatewayState::new(cfg, reg).unwrap();
    let base = spawn_gateway(state).await;
    let client = reqwest::Client::new();

    // 1. Submit identical client_order_id on paper-a and paper-b -> isolated per plugin!
    for plugin in ["paper-a", "paper-b"] {
        let r = client
            .post(format!("{base}/v1/orders?plugin={plugin}"))
            .json(&json!({
                "symbol": "AAPL",
                "side": "buy",
                "order_type": "market",
                "time_in_force": "day",
                "qty": "5",
                "reference_price": "225.00",
                "client_order_id": "cid-shared-across-plugins"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    let pos_a: Value = client
        .get(format!("{base}/v1/positions?plugin=paper-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pos_b: Value = client
        .get(format!("{base}/v1/positions?plugin=paper-b"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pos_a["positions"].as_array().unwrap().len(), 1);
    assert_eq!(pos_b["positions"].as_array().unwrap().len(), 1);

    // 2. Arm kill switch allowing risk-reducing closes only -> opening BUY rejected (422), closing SELL succeeds (201).
    let ks_resp = client
        .post(format!("{base}/v1/kill-switch"))
        .json(&json!({
            "enabled": true,
            "reason": "emergency halt",
            "allow_risk_reducing_closes": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), StatusCode::OK);

    let blocked_open = client
        .post(format!("{base}/v1/orders?plugin=paper-a"))
        .json(&json!({
            "symbol": "MSFT",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "400.00",
            "client_order_id": "cid-ks-blocked-open"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_open.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let allowed_close = client
        .post(format!("{base}/v1/orders?plugin=paper-a"))
        .json(&json!({
            "symbol": "AAPL",
            "side": "sell",
            "order_type": "market",
            "time_in_force": "day",
            "qty": "5",
            "reference_price": "225.00",
            "position_intent": "sell_to_close",
            "client_order_id": "cid-ks-allowed-close"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_close.status(), StatusCode::CREATED);

    // Confirm paper-b position remains untouched after paper-a closed!
    let pos_b_after: Value = client
        .get(format!("{base}/v1/positions?plugin=paper-b"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pos_b_after["positions"].as_array().unwrap()[0]["qty"], "5");
}
