//! Pure-Rust, WASM-compiled (`wasm32-unknown-unknown`) Cloudflare Worker & Queue handler
//! speaking binary **Protobuf** (`Content-Type: application/x-protobuf`).
//!
//! ## Architecture & Security Invariants
//! - Zero native OS / filesystem dependencies (`default-features = false` across all gateway crates).
//! - Runs the exact same non-bypassable **two-layer validation & enforcement pipeline**
//!   (`gateway-core::evaluate_pre_trade_policy` -> broker-layer validation -> anti-weakening guard
//!   -> `BRK-B` -> `BRK.B` wire serialization) at the Cloudflare edge!
//! - Credentials are NEVER stored in `wrangler.toml`, KV, or returned by any endpoint — they are
//!   injected exclusively at runtime from Cloudflare Worker Secrets (`wrangler secret put`).
//! - Supports **Cloudflare Queues** for asynchronous binary Protobuf [`FillAuditEvent`] ingestion.

use gateway_core::dlp::sanitize_error_body;
use gateway_core::proto::{
    decode_proto, encode_proto, FillAuditEvent, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoGatewayRpcError, ProtoGetClockResponse,
};
use gateway_core::{
    canonicalize_symbol, evaluate_pre_trade_policy, redact_secrets, Account, Asset,
    ExecutionEnvironment, FixedDecimal, GatewayError, KillSwitchState, LiveSafetyLocks,
    MarketClock, OrderRequest, PolicyContext, Position, RiskPolicyConfig,
};
use gateway_plugin_sdk::{
    enforce_no_policy_weakening, gateway_error_to_proto, PLUGIN_PROTOCOL_VERSION,
};
use plugin_alpaca::{
    build_alpaca_create_order_json, parse_alpaca_account_json, parse_alpaca_asset_json,
    parse_alpaca_clock_json, parse_alpaca_fills_json, parse_alpaca_order_json,
    parse_alpaca_orders_json, parse_alpaca_positions_json, to_alpaca_wire_symbol,
    validate_alpaca_base_url, validate_alpaca_broker_order, validate_alpaca_key_prefix,
    ALPACA_LIVE_BASE_URL, ALPACA_PAPER_BASE_URL,
};
use plugin_robinhood::{
    build_robinhood_create_order_json, to_robinhood_wire_symbol, validate_robinhood_broker_order,
    ROBINHOOD_EQUITIES_BASE_URL,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported edge broker plugins compiled directly into the WASM worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeBrokerTarget {
    Alpaca,
    Robinhood,
}

/// Outbound HTTP fetch plan produced by the WASM core for the Cloudflare Worker `fetch()` runtime.
///
/// INVARIANT: Contains ZERO broker API keys or tokens; `worker.mjs` attaches Worker Secrets strictly
/// onto the outbound TLS request headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeFetchPlan {
    pub request_id: u64,
    pub method: String,
    pub url: String,
    pub body_json: Option<String>,
    pub canonical_symbol: Option<String>,
    pub broker_symbol: Option<String>,
}

/// Edge context snapshot passed into order validation before producing an outbound fetch plan.
#[derive(Debug, Clone)]
pub struct EdgeOrderContext {
    pub broker: EdgeBrokerTarget,
    pub environment: ExecutionEnvironment,
    pub live_locks: LiveSafetyLocks,
    pub risk_policy: RiskPolicyConfig,
    pub kill_switch: KillSwitchState,
    pub account: Account,
    pub positions: Vec<Position>,
    pub asset: Option<Asset>,
    pub daily_pnl: FixedDecimal,
    pub orders_submitted_today: usize,
    /// Optional Robinhood account & instrument URLs resolved by the worker.
    pub robinhood_account_url: Option<String>,
    pub robinhood_instrument_url: Option<String>,
    /// Optional US market clock snapshot for edge session-aware policy checks.
    pub market_clock: Option<MarketClock>,
}

/// Validate a Cloudflare Worker Alpaca secret key prefix (`PK*` vs `AK*`) and resolve its pinned URL.
pub fn resolve_edge_alpaca_base_url(
    environment: ExecutionEnvironment,
    api_key: &str,
    live_locks: LiveSafetyLocks,
) -> Result<String, GatewayError> {
    live_locks.validate(environment, environment)?;
    validate_alpaca_key_prefix(api_key, environment)?;
    let default_url = if environment.is_live() {
        ALPACA_LIVE_BASE_URL
    } else {
        ALPACA_PAPER_BASE_URL
    };
    validate_alpaca_base_url(default_url, environment, false)
}

/// Decode a binary Protobuf [`PluginRpcRequest`], run the non-bypassable two-layer order policy
/// pipeline (when submitting an order), and return the outbound broker [`EdgeFetchPlan`].
pub fn plan_edge_protobuf_rpc(
    raw_proto_req: &[u8],
    ctx: &EdgeOrderContext,
) -> Result<EdgeFetchPlan, Vec<u8>> {
    let rpc_req: PluginRpcRequest = match decode_proto(raw_proto_req) {
        Ok(r) => r,
        Err(e) => return Err(encode_rpc_error(0, &e)),
    };
    let req_id = rpc_req.request_id;
    let base_url = match ctx.broker {
        EdgeBrokerTarget::Alpaca => {
            if ctx.environment.is_live() {
                ALPACA_LIVE_BASE_URL
            } else {
                ALPACA_PAPER_BASE_URL
            }
        }
        EdgeBrokerTarget::Robinhood => ROBINHOOD_EQUITIES_BASE_URL,
    };

    let Some(payload) = rpc_req.payload else {
        return Err(encode_rpc_error(
            req_id,
            &GatewayError::Validation("missing PluginRpcRequest payload".into()),
        ));
    };

    match payload {
        PluginRpcRequestPayload::GetAccount(_) | PluginRpcRequestPayload::Health(_) => {
            let path = match ctx.broker {
                EdgeBrokerTarget::Alpaca => "/v2/account",
                EdgeBrokerTarget::Robinhood => "/accounts/",
            };
            Ok(EdgeFetchPlan {
                request_id: req_id,
                method: "GET".to_string(),
                url: format!("{base_url}{path}"),
                body_json: None,
                canonical_symbol: None,
                broker_symbol: None,
            })
        }
        PluginRpcRequestPayload::ListPositions(_) => {
            let path = match ctx.broker {
                EdgeBrokerTarget::Alpaca => "/v2/positions",
                EdgeBrokerTarget::Robinhood => "/positions/?nonzero=true",
            };
            Ok(EdgeFetchPlan {
                request_id: req_id,
                method: "GET".to_string(),
                url: format!("{base_url}{path}"),
                body_json: None,
                canonical_symbol: None,
                broker_symbol: None,
            })
        }
        PluginRpcRequestPayload::GetAsset(r) => {
            let canon = canonicalize_symbol(&r.symbol);
            if canon.is_empty()
                || canon.contains("..")
                || !canon
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(encode_rpc_error(
                    req_id,
                    &GatewayError::Validation(format!(
                        "invalid symbol for edge asset lookup: {:?}",
                        r.symbol
                    )),
                ));
            }
            let (url, wire_sym) = match ctx.broker {
                EdgeBrokerTarget::Alpaca => {
                    let w = to_alpaca_wire_symbol(&canon, None);
                    (format!("{base_url}/v2/assets/{w}"), w)
                }
                EdgeBrokerTarget::Robinhood => {
                    let w = to_robinhood_wire_symbol(&canon, None);
                    (format!("{base_url}/instruments/?symbol={w}"), w)
                }
            };
            Ok(EdgeFetchPlan {
                request_id: req_id,
                method: "GET".to_string(),
                url,
                body_json: None,
                canonical_symbol: Some(canon),
                broker_symbol: Some(wire_sym),
            })
        }
        PluginRpcRequestPayload::GetClock(_) => match ctx.broker {
            EdgeBrokerTarget::Alpaca => Ok(EdgeFetchPlan {
                request_id: req_id,
                method: "GET".to_string(),
                url: format!("{base_url}/v2/clock"),
                body_json: None,
                canonical_symbol: None,
                broker_symbol: None,
            }),
            EdgeBrokerTarget::Robinhood => Err(encode_rpc_error(
                req_id,
                &GatewayError::PluginProtocol(
                    "Robinhood clock is computed deterministically via gateway-core::evaluate_us_market_clock"
                        .to_string(),
                ),
            )),
        },
        PluginRpcRequestPayload::SubmitOrder(proto_ord) => {
            let order_req = match OrderRequest::try_from(proto_ord) {
                Ok(o) => o,
                Err(e) => return Err(encode_rpc_error(req_id, &e)),
            };

            // LAYER 1: Non-bypassable Common Policy Enforcement
            let policy_ctx = PolicyContext {
                config: ctx.risk_policy.clone(),
                live_locks: ctx.live_locks,
                plugin_environment: ctx.environment,
                kill_switch: ctx.kill_switch.clone(),
                account: ctx.account.clone(),
                positions: ctx.positions.clone(),
                asset: ctx.asset.clone(),
                daily_pnl: ctx.daily_pnl,
                orders_submitted_today: ctx.orders_submitted_today,
                reference_price: order_req.reference_price,
                market_clock: ctx.market_clock.clone(),
                open_orders: Vec::new(),
                exclude_order_id: None,
                wash_sale_cooldowns: Vec::new(),
            };
            let decision = evaluate_pre_trade_policy(&order_req, &policy_ctx);
            if !decision.allowed {
                return Err(encode_rpc_error(
                    req_id,
                    &GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                ));
            }
            // Non-bypassable Stage B approval enforcement at the edge: stateless edge workers
            // cannot hold an operator approval queue, so fail-closed with `pending_approval`!
            if decision.requires_approval {
                let reason = decision
                    .approval_reason
                    .unwrap_or_else(|| "Stage B operator approval required".to_string());
                let resp = PluginRpcResponse {
                    protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                    request_id: req_id,
                    payload: Some(PluginRpcResponsePayload::Error(ProtoGatewayRpcError {
                        error_code: "pending_approval".to_string(),
                        http_status: 202,
                        message: format!(
                            "edge execution blocked: order requires Stage B operator approval on gateway ({reason})"
                        ),
                    })),
                };
                return Err(encode_proto(&resp));
            }

            // LAYER 2: Additive Broker Validation + Anti-Weakening Guard + Wire Customization
            match ctx.broker {
                EdgeBrokerTarget::Alpaca => {
                    let checked = match validate_alpaca_broker_order(
                        &order_req,
                        &ctx.account,
                        ctx.asset.as_ref(),
                    ) {
                        Ok(v) => v,
                        Err(e) => return Err(encode_rpc_error(req_id, &e)),
                    };
                    if let Err(e) = enforce_no_policy_weakening(&order_req, &checked) {
                        return Err(encode_rpc_error(req_id, &e));
                    }
                    let wire_sym =
                        to_alpaca_wire_symbol(&checked.symbol, checked.asset_class.as_ref());
                    let body_json = match build_alpaca_create_order_json(&checked) {
                        Ok(j) => j,
                        Err(e) => return Err(encode_rpc_error(req_id, &e)),
                    };
                    Ok(EdgeFetchPlan {
                        request_id: req_id,
                        method: "POST".to_string(),
                        url: format!("{base_url}/v2/orders"),
                        body_json: Some(body_json),
                        canonical_symbol: Some(decision.canonical_symbol),
                        broker_symbol: Some(wire_sym),
                    })
                }
                EdgeBrokerTarget::Robinhood => {
                    let checked = match validate_robinhood_broker_order(
                        &order_req,
                        &ctx.account,
                        ctx.asset.as_ref(),
                    ) {
                        Ok(v) => v,
                        Err(e) => return Err(encode_rpc_error(req_id, &e)),
                    };
                    if let Err(e) = enforce_no_policy_weakening(&order_req, &checked) {
                        return Err(encode_rpc_error(req_id, &e));
                    }
                    let acct_url = ctx
                        .robinhood_account_url
                        .clone()
                        .unwrap_or_else(|| format!("{base_url}/accounts/{}/", ctx.account.account_id));
                    let wire_sym =
                        to_robinhood_wire_symbol(&checked.symbol, checked.asset_class.as_ref());
                    let inst_url = ctx
                        .robinhood_instrument_url
                        .clone()
                        .unwrap_or_else(|| format!("{base_url}/instruments/{wire_sym}/"));
                    let body_json =
                        match build_robinhood_create_order_json(&checked, acct_url, inst_url) {
                            Ok(j) => j,
                            Err(e) => return Err(encode_rpc_error(req_id, &e)),
                        };
                    Ok(EdgeFetchPlan {
                        request_id: req_id,
                        method: "POST".to_string(),
                        url: format!("{base_url}/orders/"),
                        body_json: Some(body_json),
                        canonical_symbol: Some(decision.canonical_symbol),
                        broker_symbol: Some(wire_sym),
                    })
                }
            }
        }
        _ => Err(encode_rpc_error(
            req_id,
            &GatewayError::PluginProtocol(
                "RPC payload routed via generic edge passthrough".to_string(),
            ),
        )),
    }
}

/// Encode an Alpaca broker HTTP response into a binary Protobuf [`PluginRpcResponse`], scrubbing
/// any secret leakage and mapping `408`/`429`/`5xx` to `unavailable`.
#[allow(clippy::too_many_arguments)]
pub fn map_alpaca_edge_response_to_proto(
    request_id: u64,
    rpc_method: &str,
    status_code: u16,
    body_text: &str,
    plugin_id: &str,
    environment: ExecutionEnvironment,
    base_url: &str,
    extra_secrets: &[&str],
) -> Vec<u8> {
    if !(200..300).contains(&status_code) {
        let scrubbed = sanitize_error_body(body_text, extra_secrets);
        let err = match status_code {
            408 | 429 | 500..=599 => GatewayError::Unavailable(format!(
                "Alpaca edge transient HTTP {status_code}: {scrubbed}"
            )),
            401 | 403 => GatewayError::Auth(format!("Alpaca edge HTTP {status_code}: {scrubbed}")),
            404 => GatewayError::NotFound(format!("Alpaca edge HTTP 404: {scrubbed}")),
            code => GatewayError::OrderRejected {
                status: code,
                message: scrubbed,
            },
        };
        return encode_rpc_error(request_id, &err);
    }

    let payload_res: Result<PluginRpcResponsePayload, GatewayError> = match rpc_method {
        "get_account" => parse_alpaca_account_json(body_text, plugin_id, environment, base_url)
            .map(|a| PluginRpcResponsePayload::Account(a.into())),
        "list_positions" => parse_alpaca_positions_json(body_text).map(|list| {
            PluginRpcResponsePayload::Positions(gateway_core::proto::ProtoListPositionsResponse {
                positions: list.into_iter().map(Into::into).collect(),
            })
        }),
        "list_orders" => parse_alpaca_orders_json(body_text, plugin_id).map(|list| {
            PluginRpcResponsePayload::Orders(gateway_core::proto::ProtoListOrdersResponse {
                orders: list.into_iter().map(Into::into).collect(),
            })
        }),
        "list_fills" => parse_alpaca_fills_json(body_text, plugin_id, None).map(|list| {
            PluginRpcResponsePayload::Fills(gateway_core::proto::ProtoListFillsResponse {
                fills: list.into_iter().map(Into::into).collect(),
            })
        }),
        "get_asset" => {
            parse_alpaca_asset_json(body_text).map(|a| PluginRpcResponsePayload::Asset(a.into()))
        }
        "get_clock" => parse_alpaca_clock_json(body_text).map(|c| {
            PluginRpcResponsePayload::Clock(ProtoGetClockResponse {
                clock: Some(c.into()),
            })
        }),
        "submit_order" => parse_alpaca_order_json(body_text, plugin_id)
            .map(|o| PluginRpcResponsePayload::Order(o.into())),
        other => Err(GatewayError::PluginProtocol(format!(
            "unsupported edge method {other:?}"
        ))),
    };

    match payload_res {
        Ok(payload) => encode_proto(&PluginRpcResponse {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id,
            payload: Some(payload),
        }),
        Err(err) => encode_rpc_error(request_id, &err),
    }
}

fn encode_rpc_error(request_id: u64, err: &GatewayError) -> Vec<u8> {
    let mut rpc_err: ProtoGatewayRpcError = gateway_error_to_proto(err);
    rpc_err.message = redact_secrets(&rpc_err.message, &[]);
    encode_proto(&PluginRpcResponse {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id,
        payload: Some(PluginRpcResponsePayload::Error(rpc_err)),
    })
}

/// Summary produced by the **Cloudflare Queues** async Protobuf audit batch consumer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueAuditBatchSummary {
    pub processed: usize,
    pub failed_decode: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
    pub canonical_symbols: Vec<String>,
    pub sanitized_details: Vec<String>,
}

/// Process a batch of binary Protobuf [`FillAuditEvent`] payloads delivered by Cloudflare Queues.
///
/// Automatically canonicalizes `BRK.B` -> `BRK-B` and runs DLP secret redaction on every detail field.
pub fn process_queue_audit_batch(encoded_messages: &[Vec<u8>]) -> QueueAuditBatchSummary {
    let mut processed = 0usize;
    let mut failed_decode = 0usize;
    let mut counts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut canonical_symbols = Vec::new();
    let mut sanitized_details = Vec::new();

    for raw in encoded_messages {
        match decode_proto::<FillAuditEvent>(raw) {
            Ok(ev) => {
                processed += 1;
                *counts_by_kind.entry(ev.event_kind).or_insert(0) += 1;
                if !ev.symbol.is_empty() {
                    canonical_symbols.push(canonicalize_symbol(&ev.symbol));
                }
                sanitized_details.push(redact_secrets(&ev.detail, &[]));
            }
            Err(_) => {
                failed_decode += 1;
            }
        }
    }

    QueueAuditBatchSummary {
        processed,
        failed_decode,
        counts_by_kind,
        canonical_symbols,
        sanitized_details,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::proto::{
        DecimalValue, ProtoExecutionEnvironment, ProtoOrderSide, ProtoOrderType,
        ProtoSubmitOrderRequest, ProtoTimeInForce,
    };

    fn sample_edge_ctx(broker: EdgeBrokerTarget) -> EdgeOrderContext {
        let policy = RiskPolicyConfig {
            allowed_symbols: vec!["BRK-B".to_string()],
            ..Default::default()
        };
        EdgeOrderContext {
            broker,
            environment: ExecutionEnvironment::Paper,
            live_locks: LiveSafetyLocks::default(),
            risk_policy: policy,
            kill_switch: KillSwitchState::default(),
            account: Account {
                plugin_id: "alpaca".into(),
                environment: ExecutionEnvironment::Paper,
                account_id: "PA123456".into(),
                account_label: "***3456".into(),
                status: "ACTIVE".into(),
                currency: "USD".into(),
                cash: FixedDecimal::from_i64(50_000).unwrap(),
                buying_power: FixedDecimal::from_i64(100_000).unwrap(),
                equity: FixedDecimal::from_i64(100_000).unwrap(),
                non_marginable_buying_power: Some(FixedDecimal::from_i64(50_000).unwrap()),
                last_equity: Some(FixedDecimal::from_i64(100_000).unwrap()),
                options_trading_level: 2,
                shorting_enabled: false,
                trading_blocked: false,
                account_blocked: false,
                trade_suspended_by_user: false,
                pattern_day_trader: false,
                daytrade_count: 0,
            },
            positions: Vec::new(),
            asset: None,
            daily_pnl: FixedDecimal::ZERO,
            orders_submitted_today: 0,
            robinhood_account_url: None,
            robinhood_instrument_url: None,
            market_clock: None,
        }
    }

    #[test]
    fn cloudflare_edge_plans_alpaca_brk_b_order_via_protobuf_and_enforces_two_layers() {
        let ctx = sample_edge_ctx(EdgeBrokerTarget::Alpaca);
        let proto_req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: 7,
            plugin_id: "alpaca".to_string(),
            payload: Some(PluginRpcRequestPayload::SubmitOrder(
                ProtoSubmitOrderRequest {
                    symbol: "BRK-B".to_string(),
                    side: ProtoOrderSide::Buy as i32,
                    order_type: ProtoOrderType::Limit as i32,
                    order_class: gateway_core::proto::ProtoOrderClass::Bracket as i32,
                    time_in_force: ProtoTimeInForce::Gtc as i32,
                    qty: Some(DecimalValue::from(FixedDecimal::from_i64(4).unwrap())),
                    limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
                    take_profit: Some(gateway_core::proto::ProtoTakeProfitSpec {
                        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(495).unwrap())),
                    }),
                    stop_loss: Some(gateway_core::proto::ProtoStopLossSpec {
                        stop_price: Some(DecimalValue::from(FixedDecimal::from_i64(420).unwrap())),
                        limit_price: None,
                    }),
                    client_order_id: "cf-edge-brk-1".to_string(),
                    ..Default::default()
                },
            )),
        };

        let plan = plan_edge_protobuf_rpc(&encode_proto(&proto_req), &ctx).unwrap();
        assert_eq!(plan.method, "POST");
        assert_eq!(plan.url, "https://paper-api.alpaca.markets/v2/orders");
        assert_eq!(plan.canonical_symbol.as_deref(), Some("BRK-B"));
        assert_eq!(plan.broker_symbol.as_deref(), Some("BRK.B"));
        let body = plan.body_json.unwrap();
        assert!(body.contains("\"symbol\":\"BRK.B\""));
        assert!(body.contains("\"order_class\":\"bracket\""));
        assert!(body.contains("\"time_in_force\":\"gtc\""));
        assert!(body.contains("\"take_profit\":{\"limit_price\":\"495\"}"));
        assert!(body.contains("\"stop_loss\":{\"stop_price\":\"420\"}"));

        // Robinhood edge rejects TrailingStop at Layer 2 broker validation!
        let mut rh_ctx = sample_edge_ctx(EdgeBrokerTarget::Robinhood);
        rh_ctx.risk_policy.require_bracket_on_entry = false;
        let bad_rh_req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: 8,
            plugin_id: "robinhood".to_string(),
            payload: Some(PluginRpcRequestPayload::SubmitOrder(
                ProtoSubmitOrderRequest {
                    symbol: "BRK-B".to_string(),
                    side: ProtoOrderSide::Buy as i32,
                    order_type: ProtoOrderType::TrailingStop as i32,
                    time_in_force: ProtoTimeInForce::Day as i32,
                    qty: Some(DecimalValue::from(FixedDecimal::from_i64(2).unwrap())),
                    trail_percent: Some(DecimalValue::from(FixedDecimal::from_i64(5).unwrap())),
                    reference_price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
                    client_order_id: "cf-edge-rh-trail".to_string(),
                    ..Default::default()
                },
            )),
        };
        let err_bytes = plan_edge_protobuf_rpc(&encode_proto(&bad_rh_req), &rh_ctx).unwrap_err();
        let err_resp: PluginRpcResponse = decode_proto(&err_bytes).unwrap();
        match err_resp.payload {
            Some(PluginRpcResponsePayload::Error(e)) => {
                assert_eq!(e.error_code, "validation_error");
                assert!(e.message.contains("trailing_stop"));
            }
            other => panic!("expected error payload, got {other:?}"),
        }
    }

    #[test]
    fn cloudflare_queue_audit_consumer_decodes_protobuf_and_redacts_secrets() {
        let ev = FillAuditEvent {
            event_id: "evt-1".to_string(),
            event_kind: "fill".to_string(),
            plugin_id: "alpaca".to_string(),
            environment: ProtoExecutionEnvironment::Paper as i32,
            account_scope: "alpaca:paper:abc".to_string(),
            client_order_id: "cid-1".to_string(),
            broker_order_id: "ord-1".to_string(),
            symbol: "BRK.B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            side: ProtoOrderSide::Buy as i32,
            qty: Some(DecimalValue::from(FixedDecimal::from_i64(5).unwrap())),
            price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
            status: "filled".to_string(),
            detail: "filled via APCA-API-KEY-ID: PKCANARYSECRET123456".to_string(),
            occurred_at_utc: None,
        };
        let summary = process_queue_audit_batch(&[encode_proto(&ev)]);
        assert_eq!(summary.processed, 1);
        assert_eq!(summary.failed_decode, 0);
        assert_eq!(summary.canonical_symbols, vec!["BRK-B"]);
        assert!(!summary.sanitized_details[0].contains("PKCANARYSECRET123456"));
    }

    #[test]
    fn cloudflare_edge_blocks_stage_b_approval_and_asset_path_traversal() {
        let mut ctx = sample_edge_ctx(EdgeBrokerTarget::Alpaca);
        ctx.risk_policy.approval_threshold_usd = Some(FixedDecimal::from_i64(1_000).unwrap());

        let large_req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: 9,
            plugin_id: "alpaca".to_string(),
            payload: Some(PluginRpcRequestPayload::SubmitOrder(
                ProtoSubmitOrderRequest {
                    symbol: "BRK-B".to_string(),
                    side: ProtoOrderSide::Buy as i32,
                    order_type: ProtoOrderType::Limit as i32,
                    order_class: gateway_core::proto::ProtoOrderClass::Bracket as i32,
                    time_in_force: ProtoTimeInForce::Gtc as i32,
                    qty: Some(DecimalValue::from(FixedDecimal::from_i64(4).unwrap())), // $1,800 >= $1,000
                    limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
                    take_profit: Some(gateway_core::proto::ProtoTakeProfitSpec {
                        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(495).unwrap())),
                    }),
                    stop_loss: Some(gateway_core::proto::ProtoStopLossSpec {
                        stop_price: Some(DecimalValue::from(FixedDecimal::from_i64(420).unwrap())),
                        limit_price: None,
                    }),
                    client_order_id: "cf-edge-stage-b-1".to_string(),
                    ..Default::default()
                },
            )),
        };
        let err_bytes = plan_edge_protobuf_rpc(&encode_proto(&large_req), &ctx).unwrap_err();
        let err_resp: PluginRpcResponse = decode_proto(&err_bytes).unwrap();
        match err_resp.payload {
            Some(PluginRpcResponsePayload::Error(e)) => {
                assert_eq!(e.error_code, "pending_approval");
                assert_eq!(e.http_status, 202);
            }
            other => panic!("expected pending_approval fail-closed error, got {other:?}"),
        }

        // Path traversal attempt in GetAsset MUST be rejected fail-closed.
        let trav_req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: 10,
            plugin_id: "alpaca".to_string(),
            payload: Some(PluginRpcRequestPayload::GetAsset(
                gateway_core::proto::ProtoGetAssetRequest {
                    symbol: "../account".to_string(),
                },
            )),
        };
        let trav_bytes = plan_edge_protobuf_rpc(&encode_proto(&trav_req), &ctx).unwrap_err();
        let trav_resp: PluginRpcResponse = decode_proto(&trav_bytes).unwrap();
        match trav_resp.payload {
            Some(PluginRpcResponsePayload::Error(e)) => {
                assert_eq!(e.error_code, "validation_error");
            }
            other => panic!("expected validation_error for path traversal, got {other:?}"),
        }
    }
}
