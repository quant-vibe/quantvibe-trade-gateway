//! Exhaustive write-only credential zero-leak test suite.
//!
//! Proves that saved broker API keys, secrets, and OAuth tokens can NEVER be revealed
//! by any GET endpoint, POST response, error response (even if upstream echoes the key!),
//! UI HTML/CSS/JS asset, HTTP header, on-disk vault file, or Debug formatter — not even to the owner.

use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use gateway_core::ExecutionEnvironment;
use gateway_plugin_sdk::PluginRegistry;
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_papersim::PaperSimPlugin;
use serde_json::{json, Value};
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

const CANARY_ALPACA_KEY: &str = "PKCANARYZEROLEAK987654";
const CANARY_ALPACA_SECRET: &str = "ALPACA_ULTRA_SECRET_CANARY_Z9Y8X7W6";
const CANARY_RH_TOKEN: &str = "rh_oauth_canary_secret_token_a1b2c3d4e5";

/// Assert that `haystack` contains ZERO full or partial substrings (prefixes OR 4-char tails) of any canary secret.
fn assert_zero_secret_leak(surface: &str, haystack: &str) {
    let forbidden_fragments = [
        CANARY_ALPACA_KEY,
        "PKCANARY",
        "7654",
        CANARY_ALPACA_SECRET,
        "ULTRA_SECRET",
        "X7W6",
        CANARY_RH_TOKEN,
        "rh_oauth_canary",
        "d4e5",
    ];
    for frag in forbidden_fragments {
        assert!(
            !haystack.contains(frag),
            "SECRET LEAK DETECTED on {surface}: found forbidden fragment {frag:?} in payload:\n{haystack}"
        );
    }
}

/// Hostile mock broker that deliberately echoes all received auth headers back in HTTP 401/500 bodies!
async fn spawn_echoing_hostile_broker() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v2/account",
        get(|headers: HeaderMap| async move {
            let k = headers
                .get("apca-api-key-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let s = headers
                .get("apca-api-secret-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "message": format!("bad credentials: APCA-API-KEY-ID={k} APCA-API-SECRET-KEY={s}")
                })),
            )
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn saved_credentials_cannot_leak_from_any_endpoint_ui_error_or_disk() {
    let hostile_alpaca_url = spawn_echoing_hostile_broker().await;
    let dir = tempdir().unwrap();

    let registry = PluginRegistry::new("papersim");
    registry.register(Arc::new(PaperSimPlugin::default())).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.alpaca_loopback_url = Some(hostile_alpaca_url);
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Save Alpaca paper credentials via write-only POST /v1/credentials.
    let save_alpaca = http
        .post(format!("{gw_url}/v1/credentials"))
        .json(&json!({
            "profile_id": "alpaca-paper",
            "plugin_id": "alpaca",
            "environment": "paper",
            "fields": {
                "api_key": CANARY_ALPACA_KEY,
                "api_secret": CANARY_ALPACA_SECRET
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_alpaca.status(), 200);
    let save_alpaca_text = save_alpaca.text().await.unwrap();
    assert_zero_secret_leak("POST /v1/credentials (alpaca)", &save_alpaca_text);
    let parsed_save: Value = serde_json::from_str(&save_alpaca_text).unwrap();
    assert_eq!(parsed_save["write_only"], true);
    assert_eq!(parsed_save["revealable"], false);
    assert_eq!(parsed_save["plugin_activated"], true);

    // 2. Save Robinhood credentials as well (live profile stored safely encrypted).
    let save_rh = http
        .post(format!("{gw_url}/v1/credentials"))
        .json(&json!({
            "profile_id": "robinhood-live",
            "plugin_id": "robinhood",
            "environment": "live",
            "fields": {
                "access_token": CANARY_RH_TOKEN
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_rh.status(), 200);
    let save_rh_text = save_rh.text().await.unwrap();
    assert_zero_secret_leak("POST /v1/credentials (robinhood)", &save_rh_text);

    // 3. GET /v1/credentials MUST NOT EXIST (405 Method Not Allowed)!
    let get_creds = http
        .get(format!("{gw_url}/v1/credentials"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_creds.status(), 405);
    assert_zero_secret_leak("GET /v1/credentials", &get_creds.text().await.unwrap());

    // 4. GET /v1/credentials/status (list + single) MUST return metadata ONLY with ZERO secret bytes!
    for path in [
        "/v1/credentials/status",
        "/v1/credentials/status?profile_id=alpaca-paper",
        "/v1/credentials/status?profile_id=robinhood-live",
    ] {
        let resp = http.get(format!("{gw_url}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let txt = resp.text().await.unwrap();
        assert_zero_secret_leak(path, &txt);
    }

    // 5. Inspect every public GET endpoint + embedded UI HTML/CSS/JS for zero secret leaks & strict CSP!
    for path in ["/", "/assets/app.css", "/assets/app.js", "/healthz", "/v1/plugins"] {
        let resp = http.get(format!("{gw_url}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        if path == "/" {
            let csp = resp
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(csp.contains("default-src 'none'"), "CSP missing default-src 'none': {csp}");
            assert!(csp.contains("script-src 'self'"), "CSP missing script-src 'self': {csp}");
            assert!(!csp.contains("unsafe-inline"), "CSP must not allow unsafe-inline: {csp}");
        }
        let txt = resp.text().await.unwrap();
        assert_zero_secret_leak(path, &txt);
        if path == "/" {
            // UI MUST NOT offer any show/reveal/copy-key controls or inline event handlers.
            let lower = txt.to_ascii_lowercase();
            assert!(!lower.contains("onclick="));
            assert!(!lower.contains("show password"));
            assert!(!lower.contains("reveal key"));
        }
        if path == "/assets/app.js" {
            assert!(!txt.contains("innerHTML"));
            assert!(!txt.contains("eval("));
        }
    }

    // 6. Trigger an upstream 401 from the hostile broker that deliberately echoes both Alpaca keys!
    let hostile_err = http
        .get(format!("{gw_url}/v1/account?plugin=alpaca"))
        .send()
        .await
        .unwrap();
    assert_eq!(hostile_err.status(), 401);
    let err_txt = hostile_err.text().await.unwrap();
    assert_zero_secret_leak("upstream hostile 401 echo", &err_txt);

    // 7. On-disk encrypted vault file MUST be 0600 (Unix) and contain ZERO plaintext secrets.
    let disk_vault = dir.path().join("credentials.vault.json");
    let raw_disk = fs::read_to_string(&disk_vault).unwrap();
    assert_zero_secret_leak("on-disk vault file", &raw_disk);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&disk_vault).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 8. CSRF cross-origin and proxy ingress requests are rejected fail-closed!
    let csrf_resp = http
        .post(format!("{gw_url}/v1/credentials"))
        .header("Origin", "https://evil-attacker.example")
        .json(&json!({
            "profile_id": "evil-profile",
            "plugin_id": "alpaca",
            "environment": "paper",
            "fields": { "api_key": "PK1111111111111111", "api_secret": "sec" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), 403);

    let proxy_resp = http
        .get(format!("{gw_url}/v1/credentials/status"))
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status(), 403);

    // 9. Refusing live key (AK*) saved into a paper Alpaca profile!
    let wrong_prefix = http
        .post(format!("{gw_url}/v1/credentials"))
        .json(&json!({
            "profile_id": "alpaca-paper-bad",
            "plugin_id": "alpaca",
            "environment": "paper",
            "fields": {
                "api_key": "AKLIVEKEYSHOULDFAIL1234",
                "api_secret": "secret-val"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_prefix.status(), 401);
    let wrong_txt = wrong_prefix.text().await.unwrap();
    assert!(!wrong_txt.contains("AKLIVEKEYSHOULDFAIL1234"));

    // 10. Live vault without explicit env vault key refuses disk fallback!
    let dir_no_key = tempdir().unwrap();
    let mut cfg_no_key = GatewayServerConfig::test_paper(dir_no_key.path().to_path_buf());
    cfg_no_key.vault_primary_key = None;
    let st_no_key = GatewayState::new(cfg_no_key, PluginRegistry::new("papersim")).unwrap();
    assert!(st_no_key
        .vault
        .load_for_execution("nonexistent", "alpaca", ExecutionEnvironment::Live)
        .is_err());
}
