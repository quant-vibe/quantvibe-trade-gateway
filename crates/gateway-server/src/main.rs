//! `quantvibe-trade-gateway` CLI entry point.

use clap::{Parser, Subcommand};
use gateway_core::{
    ExecutionEnvironment, FixedDecimal, LiveSafetyLocks, SecretString, WashSalePolicy,
};
use gateway_plugin_sdk::{serve_stdio_protobuf_plugin, PluginManifest, PluginRegistry};
use gateway_server::{
    build_router, spawn_fill_watcher, BarkConfig, GatewayConfigFile, GatewayServerConfig,
    GatewayState, NotifyHubConfig, DEFAULT_CALLBACK_RETRY_ATTEMPTS, DEFAULT_CALLBACK_RETRY_BASE_MS,
    DEFAULT_EXIT_RETRY_BASE_MS, DEFAULT_FILL_POLL_INTERVAL_SECS,
};
use plugin_alpaca::{AlpacaPlugin, AlpacaPluginConfig};
use plugin_papersim::PaperSimPlugin;
use plugin_robinhood::{RobinhoodAuth, RobinhoodPlugin, RobinhoodPluginConfig};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "quantvibe-trade-gateway",
    version,
    about = "Open-source pure-Rust trade execution API gateway with broker plugins and write-only encrypted credential vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTP JSON trade API gateway server.
    Serve {
        /// Loopback bind address (`127.0.0.1:8788` by default, avoiding `quant-agent` UI on 8787; non-loopback requires `--allow-non-loopback`).
        #[arg(long, env = "QUANT_GATEWAY_BIND", default_value = "127.0.0.1:8788")]
        bind: String,

        /// Explicitly permit binding to a non-loopback network interface (requires auth token).
        #[arg(long, default_value_t = false)]
        allow_non_loopback: bool,

        /// Execution environment (`paper` or `live`).
        #[arg(long, env = "QUANT_GATEWAY_ENVIRONMENT", default_value = "paper")]
        environment: String,

        /// Default active broker plugin ID (`papersim`, `alpaca`, `robinhood`, or custom plugin ID).
        #[arg(long, env = "QUANT_GATEWAY_DEFAULT_PLUGIN", default_value = "papersim")]
        default_plugin: String,

        /// Optional TOML configuration file listing risk limits and external plugin manifests.
        #[arg(long, env = "QUANT_GATEWAY_CONFIG")]
        config: Option<PathBuf>,

        /// Directory for encrypted 0600 write-only credential vault storage.
        #[arg(long, env = "QUANT_GATEWAY_VAULT_DIR", default_value = "./vault")]
        vault_dir: PathBuf,
    },

    /// Validate TOML config and plugin manifests without starting the server.
    CheckConfig {
        #[arg(long)]
        config: PathBuf,
    },

    /// Print a declarative `plugin.json` manifest template for a built-in plugin (e.g. `robinhood`).
    PrintManifest {
        #[arg(long, default_value = "robinhood")]
        broker: String,
    },

    /// Run the deterministic PaperSim broker as an out-of-process length-delimited binary Protobuf stdio plugin.
    ServeStdioPapersim {
        #[arg(long, default_value = "100000")]
        initial_cash: String,
    },
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn resolve_gateway_auth_token_from_lookup<F>(lookup: F) -> Option<SecretString>
where
    F: Fn(&str) -> Option<String>,
{
    for key in [
        "TRADE_GATEWAY_AUTH_TOKEN",
        "QUANT_GATEWAY_AUTH_TOKEN",
        "TRADE_GATEWAY_TOKEN",
    ] {
        if let Some(val) = lookup(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(SecretString::new(trimmed.to_string()));
            }
        }
    }
    None
}

fn read_live_locks_from_env() -> LiveSafetyLocks {
    LiveSafetyLocks {
        allow_live_execution: non_empty_env("QUANT_ALLOW_LIVE_EXECUTION").as_deref() == Some("1"),
        confirm_live_execution: non_empty_env("QUANT_CONFIRM_LIVE_EXECUTION")
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
    }
}

fn validate_bind_addr(raw: &str, allow_non_loopback: bool, has_auth_token: bool) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid bind address {raw:?}: {e}"))?;
    if !addr.ip().is_loopback() {
        if !allow_non_loopback {
            return Err(format!(
                "refusing non-loopback bind address {addr} without --allow-non-loopback"
            ));
        }
            if !has_auth_token {
                return Err(
                    "refusing non-loopback bind without TRADE_GATEWAY_AUTH_TOKEN, QUANT_GATEWAY_AUTH_TOKEN, or TRADE_GATEWAY_TOKEN (>= 16 chars)"
                        .to_string(),
                );
            }
    }
    Ok(addr)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::PrintManifest { broker } => {
            let manifest = match broker.trim().to_ascii_lowercase().as_str() {
                "robinhood" => RobinhoodPlugin::plugin_manifest(ExecutionEnvironment::Live),
                other => {
                    eprintln!("Unsupported manifest template {other:?}; try `robinhood`");
                    std::process::exit(2);
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&manifest).expect("serialize manifest")
            );
        }
        Commands::CheckConfig { config } => match GatewayConfigFile::from_file(&config) {
            Ok(cfg) => {
                for p in &cfg.plugin_manifests {
                    if let Err(e) = PluginManifest::from_file(p) {
                        eprintln!("Invalid plugin manifest {}: {e}", p.display());
                        std::process::exit(1);
                    }
                }
                for inline in &cfg.plugins {
                    if let Err(e) = inline.validate() {
                        eprintln!("Invalid inline plugin {:?}: {e}", inline.id);
                        std::process::exit(1);
                    }
                }
                println!("Config {} is valid.", config.display());
            }
            Err(e) => {
                eprintln!("Config error: {e}");
                std::process::exit(1);
            }
        },
        Commands::ServeStdioPapersim { initial_cash } => {
            let cash = FixedDecimal::from_str_rounded(&initial_cash)
                .unwrap_or_else(|_| FixedDecimal::from_i64(100_000).unwrap());
            let plugin = PaperSimPlugin::new(cash);
            if let Err(e) = serve_stdio_protobuf_plugin(&plugin).await {
                eprintln!("stdio protobuf plugin I/O error: {e}");
                std::process::exit(1);
            }
        }
        Commands::Serve {
            bind,
            allow_non_loopback,
            environment,
            default_plugin,
            config,
            vault_dir,
        } => {
            let env = match ExecutionEnvironment::parse(&environment) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            };
            let live_locks = read_live_locks_from_env();
            if env.is_live() && !live_locks.is_live_unlocked() {
                eprintln!(
                    "Live mode locked: set BOTH QUANT_ALLOW_LIVE_EXECUTION=1 and QUANT_CONFIRM_LIVE_EXECUTION=true"
                );
                std::process::exit(2);
            }

            let auth_token = resolve_gateway_auth_token_from_lookup(non_empty_env);
            if let Some(ref tok) = auth_token {
                if tok.len() < 16 {
                    eprintln!("TRADE_GATEWAY_AUTH_TOKEN / QUANT_GATEWAY_AUTH_TOKEN / TRADE_GATEWAY_TOKEN must be at least 16 characters");
                    std::process::exit(2);
                }
            }
            let bind_addr =
                match validate_bind_addr(&bind, allow_non_loopback, auth_token.is_some()) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(2);
                    }
                };

            let cfg_file = match config {
                Some(ref path) => match GatewayConfigFile::from_file(path) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        eprintln!("Failed loading config {}: {e}", path.display());
                        std::process::exit(1);
                    }
                },
                None => None,
            };

            let mut risk_policy = cfg_file
                .as_ref()
                .and_then(|c| c.risk.clone())
                .unwrap_or_default();
            risk_policy.environment = env;
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_MAX_SINGLE_POSITION_PCT") {
                if let Ok(v) = FixedDecimal::from_str_rounded(&raw) {
                    if !v.is_negative() && v <= FixedDecimal::ONE {
                        risk_policy.max_single_position_pct = v;
                    }
                }
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_MAX_ORDER_NOTIONAL") {
                if let Ok(v) = FixedDecimal::from_str_rounded(&raw) {
                    if v.is_positive() {
                        risk_policy.max_order_notional = v;
                    }
                }
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_TARGET_INVESTED_CAP_USD") {
                match FixedDecimal::from_str_rounded(&raw) {
                    Ok(v) if !v.is_negative() => risk_policy.target_invested_cap_usd = Some(v),
                    _ => {
                        eprintln!("Invalid QUANT_GATEWAY_TARGET_INVESTED_CAP_USD (expected finite number >= 0)");
                        std::process::exit(2);
                    }
                }
            }
            if risk_policy
                .target_invested_cap_usd
                .is_some_and(|v| v.is_negative())
            {
                eprintln!("Invalid risk.target_invested_cap_usd (expected >= 0)");
                std::process::exit(2);
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_ALLOW_SHORT_EQUITY") {
                risk_policy.allow_short_equity =
                    matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_ALLOW_OPTIONS") {
                risk_policy.allow_options =
                    matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_REQUIRE_BRACKET_ON_ENTRY") {
                risk_policy.require_bracket_on_entry =
                    matches!(raw.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            }
            if let Some(raw) = non_empty_env("QUANT_GATEWAY_WASH_SALE_POLICY") {
                match WashSalePolicy::parse_str(&raw) {
                    Ok(ws) => risk_policy.wash_sale_policy = ws,
                    Err(e) => {
                        eprintln!("Invalid QUANT_GATEWAY_WASH_SALE_POLICY: {e}");
                        std::process::exit(2);
                    }
                }
            }

            let effective_default = cfg_file
                .as_ref()
                .and_then(|c| c.default_plugin.clone())
                .unwrap_or(default_plugin);

            let registry = PluginRegistry::new(&effective_default);
            // Register deterministic zero-key PaperSim in paper mode.
            if env.is_paper() {
                let sim = PaperSimPlugin::default();
                if let Some(raw_ts) = non_empty_env("QUANT_GATEWAY_PAPERSIM_CLOCK_UTC") {
                    match chrono::DateTime::parse_from_rfc3339(&raw_ts) {
                        Ok(dt) => sim.set_clock_utc(Some(dt.with_timezone(&chrono::Utc))).await,
                        Err(e) => {
                            eprintln!("Invalid QUANT_GATEWAY_PAPERSIM_CLOCK_UTC {raw_ts:?}: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                let _ = registry.register(Arc::new(sim));
            }

            // Auto-register built-in Alpaca plugin if isolated env vars are provided.
            if let Ok(alpaca_cfg) = AlpacaPluginConfig::from_env(env, None) {
                match AlpacaPlugin::new(alpaca_cfg) {
                    Ok(p) => {
                        let _ = registry.register(Arc::new(p));
                        info!("Registered built-in Alpaca plugin ({})", env.as_str());
                    }
                    Err(e) => warn!("Skipping Alpaca plugin initialization: {e}"),
                }
            }

            // Auto-register built-in Robinhood plugin if OAuth token or Ed25519 API key pair is in env.
            let rh_auth_opt = if let Some(rh_tok) = non_empty_env("ROBINHOOD_ACCESS_TOKEN") {
                RobinhoodAuth::oauth(rh_tok).ok()
            } else if let (Some(rh_key), Some(rh_priv)) = (
                non_empty_env("ROBINHOOD_API_KEY"),
                non_empty_env("ROBINHOOD_PRIVATE_KEY_B64"),
            ) {
                match RobinhoodAuth::api_key_pair(rh_key, rh_priv) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        warn!("Skipping Robinhood API key pair initialization: {e}");
                        None
                    }
                }
            } else {
                None
            };
            if let Some(auth) = rh_auth_opt {
                let mut rh_cfg = RobinhoodPluginConfig::new(env, auth, live_locks);
                if let Some(acct) = non_empty_env("ROBINHOOD_ACCOUNT_NUMBER") {
                    rh_cfg = rh_cfg.with_account_number(acct);
                }
                match RobinhoodPlugin::new(rh_cfg) {
                    Ok(p) => {
                        let _ = registry.register(Arc::new(p));
                        info!("Registered built-in Robinhood plugin ({})", env.as_str());
                    }
                    Err(e) => warn!("Skipping Robinhood plugin initialization: {e}"),
                }
            }

            // Load external stdio/HTTP plugin manifests from TOML config.
            if let Some(ref cf) = cfg_file {
                for manifest_path in &cf.plugin_manifests {
                    match PluginManifest::from_file(manifest_path) {
                        Ok(m) => {
                            if let Err(e) = registry.register_from_manifest(&m, None) {
                                eprintln!(
                                    "Failed registering plugin manifest {}: {e}",
                                    manifest_path.display()
                                );
                                std::process::exit(1);
                            }
                            info!("Loaded external plugin {:?} ({:?})", m.id, m.transport);
                        }
                        Err(e) => {
                            eprintln!(
                                "Failed loading plugin manifest {}: {e}",
                                manifest_path.display()
                            );
                            std::process::exit(1);
                        }
                    }
                }
                for inline in &cf.plugins {
                    if let Err(e) = registry.register_from_manifest(inline, None) {
                        eprintln!("Failed registering inline plugin {:?}: {e}", inline.id);
                        std::process::exit(1);
                    }
                    info!("Loaded inline plugin {:?} ({:?})", inline.id, inline.transport);
                }
            }

            let vault_primary_key =
                non_empty_env("QUANT_GATEWAY_VAULT_KEY").map(SecretString::new);
            let vault_previous_keys: Vec<SecretString> =
                non_empty_env("QUANT_GATEWAY_VAULT_KEY_PREV")
                    .map(|raw| {
                        raw.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(SecretString::new)
                            .collect()
                    })
                    .unwrap_or_default();

            let enforce_market_hours = non_empty_env("QUANT_GATEWAY_ENFORCE_MARKET_HOURS")
                .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
                .unwrap_or(true);

            let notify_hub = NotifyHubConfig::from_env();
            if let Some(ref nh) = notify_hub {
                info!(
                    base_url = %nh.base_url,
                    transport = nh.transport.as_str(),
                    tenant_id = %nh.tenant_id,
                    "NotifyHub trade alert delivery enabled"
                );
            }
            let bark = BarkConfig::from_env();
            if let Some(ref b) = bark {
                info!(
                    preview = %b.preview,
                    "Bark trade alert delivery enabled"
                );
            }

            let fill_callback_urls: Vec<String> = non_empty_env("QUANT_GATEWAY_FILL_CALLBACK_URL")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let callback_allowed_hosts: Vec<String> =
                non_empty_env("QUANT_GATEWAY_CALLBACK_ALLOWED_HOSTS")
                    .map(|raw| {
                        raw.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
            let fill_poll_interval_secs = non_empty_env("QUANT_GATEWAY_FILL_POLL_INTERVAL_SECS")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&v| v >= 1)
                .unwrap_or(DEFAULT_FILL_POLL_INTERVAL_SECS);
            if !fill_callback_urls.is_empty() {
                info!(
                    count = fill_callback_urls.len(),
                    poll_interval_secs = fill_poll_interval_secs,
                    "Programmatic signed order-fill callbacks enabled"
                );
            }

            let server_cfg = GatewayServerConfig {
                bind_addr: bind_addr.to_string(),
                environment: env,
                live_locks,
                risk_policy,
                auth_token,
                reject_forwarded_headers: !allow_non_loopback,
                vault_dir,
                vault_primary_key,
                vault_previous_keys,
                alpaca_loopback_url: None,
                robinhood_loopback_url: None,
                enforce_market_hours,
                notify_hub,
                bark,
                fill_callback_urls,
                callback_allowed_hosts,
                fill_poll_interval: std::time::Duration::from_secs(fill_poll_interval_secs),
                callback_retry_attempts: DEFAULT_CALLBACK_RETRY_ATTEMPTS,
                callback_retry_base_delay: std::time::Duration::from_millis(
                    DEFAULT_CALLBACK_RETRY_BASE_MS,
                ),
                exit_retry_base_delay: std::time::Duration::from_millis(
                    DEFAULT_EXIT_RETRY_BASE_MS,
                ),
                readyz_probe_timeout: std::time::Duration::from_millis(
                    gateway_server::DEFAULT_READYZ_PROBE_TIMEOUT_MS,
                ),
            };

            let state = match GatewayState::new(server_cfg, registry) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed initializing gateway state: {e}");
                    std::process::exit(1);
                }
            };

            // Hydrate any matching saved built-in broker credentials from the encrypted vault.
            for status in state.list_broker_credential_statuses() {
                if let Err(e) = state.try_activate_builtin_from_vault(
                    &status.profile_id,
                    &status.plugin_id,
                    status.environment,
                ) {
                    warn!("Skipping vault profile {:?}: {e}", status.profile_id);
                }
            }

            let _fill_watcher = spawn_fill_watcher(state.clone());

            let app = build_router(state);
            let listener = match TcpListener::bind(bind_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Failed binding {bind_addr}: {e}");
                    std::process::exit(1);
                }
            };
            info!(
                "quantvibe-trade-gateway listening on http://{bind_addr} (env={})",
                env.as_str()
            );

            if let Err(e) = axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_signal())
                .await
            {
                eprintln!("Server error: {e}");
                std::process::exit(1);
            }
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Received shutdown signal; draining active gateway connections gracefully");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn resolves_gateway_auth_token_with_fallback_aliases() {
        let mut env_map = HashMap::new();
        env_map.insert("TRADE_GATEWAY_TOKEN", "fallback_token_1234567890".to_string());
        let resolved = resolve_gateway_auth_token_from_lookup(|k| env_map.get(k).cloned());
        assert_eq!(
            resolved.as_ref().map(|s| s.expose_secret()),
            Some("fallback_token_1234567890")
        );

        env_map.insert(
            "QUANT_GATEWAY_AUTH_TOKEN",
            "quant_alias_token_1234567890".to_string(),
        );
        let resolved = resolve_gateway_auth_token_from_lookup(|k| env_map.get(k).cloned());
        assert_eq!(
            resolved.as_ref().map(|s| s.expose_secret()),
            Some("quant_alias_token_1234567890")
        );

        env_map.insert(
            "TRADE_GATEWAY_AUTH_TOKEN",
            "primary_auth_token_1234567890".to_string(),
        );
        let resolved = resolve_gateway_auth_token_from_lookup(|k| env_map.get(k).cloned());
        assert_eq!(
            resolved.as_ref().map(|s| s.expose_secret()),
            Some("primary_auth_token_1234567890")
        );
    }

    #[test]
    fn cli_default_serve_bind_uses_port_8788() {
        let parsed = Cli::try_parse_from(["quantvibe-trade-gateway", "serve"]).unwrap();
        match parsed.command {
            Commands::Serve { bind, .. } => assert_eq!(bind, "127.0.0.1:8788"),
            other => panic!("expected Serve subcommand, got {other:?}"),
        }
    }
}
