// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Fail-closed AWS Cedar trading guard powered by `omni-policy` (`features = ["trading"]`).
//!
//! Enforces non-overridable baseline `forbid` invariants (live kill switch, paper-only fence,
//! cross-account isolation, positive/capped order notional and quantity, canonical symbol
//! allow/denylists, and `@require_approval` thresholds) alongside gateway pre-trade risk checks.
//! Compiles on both native targets and `wasm32-unknown-unknown` (`default-features = false`).

use crate::decimal::{FixedDecimal, NANOS_PER_UNIT};
use crate::error::GatewayError;
use crate::policy::{LiveSafetyLocks, PolicyContext};
use crate::symbol::{canonicalize_symbol, option_root_matches_equity};
use crate::types::{AssetClass, ExecutionEnvironment, OrderRequest};
use omni_policy::packs::trading::{
    TradingAccount, TradingAgent, TradingBroker, TradingOrder, TradingPolicyEngine,
    TradingStrategy, TradingSymbol,
};
use omni_policy::PolicyDecision as CedarDecision;
use std::sync::OnceLock;

const DEFAULT_CUSTOM_PERMIT: &str = "permit(principal, action, resource);";
const CENTS_PER_UNIT: i128 = 100;
const MICROS_PER_UNIT: i128 = 1_000_000;
const NANOS_PER_MICRO: i128 = NANOS_PER_UNIT / MICROS_PER_UNIT;

static DEFAULT_ENGINE: OnceLock<Result<TradingPolicyEngine, String>> = OnceLock::new();

fn default_engine() -> Result<&'static TradingPolicyEngine, GatewayError> {
    match DEFAULT_ENGINE
        .get_or_init(|| TradingPolicyEngine::new(DEFAULT_CUSTOM_PERMIT).map_err(|e| e.to_string()))
    {
        Ok(engine) => Ok(engine),
        Err(msg) => Err(GatewayError::PolicyRejected(format!(
            "omni-policy trading engine failed to initialize (fail-closed): {msg}"
        ))),
    }
}

/// Outcome of the `omni-policy` Cedar trading baseline guard for an order request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CedarGuardOutcome {
    pub allowed: bool,
    pub requires_approval: bool,
    pub approval_reason: Option<String>,
    pub denial_reason: Option<String>,
    pub matched_forbids: Vec<String>,
    pub bundle_hash: String,
}

impl CedarGuardOutcome {
    fn fail_closed(reason: String) -> Self {
        Self {
            allowed: false,
            requires_approval: false,
            approval_reason: None,
            denial_reason: Some(reason),
            matched_forbids: Vec::new(),
            bundle_hash: String::new(),
        }
    }

    fn from_decision(decision: CedarDecision) -> Self {
        let approval_reason = if decision.require_approval && !decision.approval_reasons.is_empty()
        {
            Some(decision.approval_reasons.join("; "))
        } else {
            None
        };
        let denial_reason = if decision.is_denied() && !decision.require_approval {
            let detail = if !decision.matched_forbids.is_empty() {
                decision.matched_forbids.join(", ")
            } else if !decision.errors.is_empty() {
                decision.errors.join("; ")
            } else {
                "implicit deny by Cedar policy".to_string()
            };
            Some(format!("denied by omni-policy Cedar guard ({detail})"))
        } else {
            None
        };
        Self {
            allowed: decision.is_allowed() || decision.require_approval,
            requires_approval: decision.require_approval,
            approval_reason,
            denial_reason,
            matched_forbids: decision.matched_forbids,
            bundle_hash: decision.bundle_hash,
        }
    }
}

/// Evaluates the canonical `omni-policy` Cedar `Trading::Action::"SubmitOrder"` invariants for an
/// order request using the default baseline-only engine (`permit(principal, action, resource);`
/// bounded by immutable non-overridable `omni-policy` `forbid` rules).
pub fn evaluate_cedar_pre_trade(
    order: &OrderRequest,
    ctx: &PolicyContext,
    canonical_symbol: &str,
    asset_class: &AssetClass,
    estimated_notional: Option<FixedDecimal>,
    risk_reducing: bool,
) -> CedarGuardOutcome {
    let engine = match default_engine() {
        Ok(e) => e,
        Err(e) => return CedarGuardOutcome::fail_closed(e.to_string()),
    };
    evaluate_cedar_pre_trade_with_engine(
        engine,
        order,
        ctx,
        canonical_symbol,
        asset_class,
        estimated_notional,
        risk_reducing,
        false,
    )
}

/// Evaluates `Trading::Action::"SubmitOrder"` against a caller-supplied [`TradingPolicyEngine`]
/// (e.g., carrying extra hot-reloadable custom Cedar rules). Baseline `forbid`s remain immutable.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_cedar_pre_trade_with_engine(
    engine: &TradingPolicyEngine,
    order: &OrderRequest,
    ctx: &PolicyContext,
    canonical_symbol: &str,
    asset_class: &AssetClass,
    estimated_notional: Option<FixedDecimal>,
    risk_reducing: bool,
    human_approved: bool,
) -> CedarGuardOutcome {
    let account_id = non_empty_or(&ctx.account.account_id, "gateway-account");
    let broker_id = non_empty_or(&ctx.account.plugin_id, "gateway-broker");
    let order_id = order.client_order_id.trim();
    if order_id.is_empty() || canonical_symbol.trim().is_empty() {
        return CedarGuardOutcome::fail_closed(
            "omni-policy rejected empty client_order_id or symbol".to_string(),
        );
    }

    let is_live = ctx.config.environment.is_live()
        || ctx.plugin_environment.is_live()
        || ctx.account.environment.is_live();
    let paper_only = ctx.config.environment.is_paper()
        || ctx.plugin_environment.is_paper()
        || ctx.account.environment.is_paper();
    let live_enabled = ctx.live_locks.is_live_unlocked()
        && !paper_only
        && (!ctx.kill_switch.enabled
            || (ctx.kill_switch.allow_risk_reducing_closes && risk_reducing));

    // When kill switch blocks a paper order (non-risk-reducing), mirror fail-closed denial directly.
    if ctx.kill_switch.enabled && !(ctx.kill_switch.allow_risk_reducing_closes && risk_reducing) {
        return CedarGuardOutcome::fail_closed(
            "denied by omni-policy Cedar guard (kill_switch_enabled)".to_string(),
        );
    }

    let notional_cents = match estimated_notional.or(order.notional) {
        Some(n) => ceil_usd_to_cents(n),
        None if risk_reducing => 1,
        None => 0,
    };
    let max_notional_cents = if risk_reducing {
        i64::MAX
    } else {
        floor_usd_to_cents(ctx.config.max_order_notional)
    };
    let qty_micros = match order.qty {
        Some(q) => ceil_to_micros(q),
        None => match order.notional {
            Some(n) if n.scaled_nanos() > 0 => 1,
            _ => 0,
        },
    };
    let approval_threshold_cents = if risk_reducing {
        i64::MAX
    } else if ctx.config.require_approval {
        0
    } else if let Some(thresh) = ctx.config.approval_threshold_usd {
        floor_usd_to_cents(thresh).saturating_sub(1)
    } else {
        i64::MAX
    };

    let effective_symbol = canonicalize_symbol(canonical_symbol);
    let mut account = match TradingAccount::new(account_id, "gateway") {
        Ok(a) => a
            .with_live_mode(is_live, live_enabled, paper_only)
            .with_risk_caps(
                max_notional_cents,
                i64::MAX,
                i64::MAX,
                approval_threshold_cents,
            ),
        Err(e) => return CedarGuardOutcome::fail_closed(format!("omni-policy account error: {e}")),
    };
    if !ctx.config.blocked_symbols.is_empty() {
        account = account.with_denied_symbols(expand_symbol_list(
            &ctx.config.blocked_symbols,
            &effective_symbol,
            asset_class,
        ));
    }
    if !ctx.config.allowed_symbols.is_empty() {
        account = account.with_allowed_symbols(expand_symbol_list(
            &ctx.config.allowed_symbols,
            &effective_symbol,
            asset_class,
        ));
    }

    let strategy = match TradingStrategy::new("default", account_id) {
        Ok(s) => s
            .with_caps(max_notional_cents, i64::MAX)
            .with_live_mode(paper_only, live_enabled),
        Err(e) => {
            return CedarGuardOutcome::fail_closed(format!("omni-policy strategy error: {e}"))
        }
    };
    let broker = match TradingBroker::new(broker_id, account_id) {
        Ok(b) => b.with_live_mode(is_live, live_enabled),
        Err(e) => return CedarGuardOutcome::fail_closed(format!("omni-policy broker error: {e}")),
    };
    let agent = match TradingAgent::new("gateway-caller", "gateway", account_id) {
        Ok(a) => a.with_live_allowed(live_enabled),
        Err(e) => return CedarGuardOutcome::fail_closed(format!("omni-policy agent error: {e}")),
    };
    let symbol = match TradingSymbol::new(&effective_symbol) {
        Ok(s) => s,
        Err(e) => return CedarGuardOutcome::fail_closed(format!("omni-policy symbol error: {e}")),
    };
    let cedar_order = match TradingOrder::new(
        order_id,
        account_id,
        "default",
        broker_id,
        &effective_symbol,
        is_live,
        notional_cents,
        qty_micros,
        0,
    ) {
        Ok(o) => o,
        Err(e) => return CedarGuardOutcome::fail_closed(format!("omni-policy order error: {e}")),
    };

    match engine.authorize_submit_order(
        &agent,
        &cedar_order,
        &account,
        &strategy,
        &broker,
        &symbol,
        human_approved,
    ) {
        Ok(decision) => CedarGuardOutcome::from_decision(decision),
        Err(e) => CedarGuardOutcome::fail_closed(format!("omni-policy evaluation failed: {e}")),
    }
}

/// Authorizes `Trading::Action::"LiveExecution"` fail-closed via `omni-policy`.
pub fn authorize_cedar_live_execution(
    account_id: &str,
    locks: LiveSafetyLocks,
    expected_env: ExecutionEnvironment,
    plugin_env: ExecutionEnvironment,
    kill_switch_enabled: bool,
) -> Result<CedarDecision, GatewayError> {
    let engine = default_engine()?;
    let paper_only = expected_env.is_paper() || plugin_env.is_paper();
    let is_live = expected_env.is_live() || plugin_env.is_live();
    let live_enabled = is_live && !paper_only && locks.is_live_unlocked() && !kill_switch_enabled;
    let account = TradingAccount::new(account_id, "gateway")
        .map_err(|e| GatewayError::LiveExecutionLocked(e.to_string()))?
        .with_live_mode(is_live, live_enabled, paper_only);
    let agent = TradingAgent::new("gateway-caller", "gateway", account_id)
        .map_err(|e| GatewayError::LiveExecutionLocked(e.to_string()))?
        .with_live_allowed(live_enabled);
    let decision = engine
        .authorize_live_execution_account(&agent, &account, false)
        .map_err(|e| GatewayError::LiveExecutionLocked(e.to_string()))?;
    if decision.is_allowed() {
        Ok(decision)
    } else {
        Err(GatewayError::LiveExecutionLocked(format!(
            "live execution denied by omni-policy Cedar guard ({})",
            decision.matched_forbids.join(", ")
        )))
    }
}

/// Authorizes `Trading::Action::"CancelOrder"` fail-closed via `omni-policy`, enforcing
/// cross-account isolation and valid identifier hygiene while allowing cancels during kill switches.
pub fn authorize_cedar_cancel_order(
    caller_account_id: &str,
    order_account_id: &str,
    broker_id: &str,
    order_id: &str,
    is_live: bool,
    live_enabled: bool,
) -> Result<CedarDecision, GatewayError> {
    let engine = default_engine()?;
    let paper_only = !is_live;
    let account = TradingAccount::new(order_account_id, "gateway")
        .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?
        .with_live_mode(is_live, live_enabled, paper_only);
    let strategy = TradingStrategy::new("default", order_account_id)
        .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?
        .with_live_mode(paper_only, live_enabled);
    let broker = TradingBroker::new(broker_id, order_account_id)
        .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?
        .with_live_mode(is_live, live_enabled);
    let agent = TradingAgent::new("gateway-caller", "gateway", caller_account_id)
        .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?
        .with_live_allowed(live_enabled);
    let symbol =
        TradingSymbol::new("CANCEL").map_err(|e| GatewayError::PolicyRejected(e.to_string()))?;
    let order = TradingOrder::new(
        order_id,
        order_account_id,
        "default",
        broker_id,
        "CANCEL",
        is_live,
        1,
        1,
        0,
    )
    .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?;
    let decision = engine
        .authorize_cancel_order(&agent, &order, &account, &strategy, &broker, &symbol, false)
        .map_err(|e| GatewayError::PolicyRejected(e.to_string()))?;
    if decision.is_allowed() {
        Ok(decision)
    } else {
        Err(GatewayError::PolicyRejected(format!(
            "order cancellation denied by omni-policy Cedar guard ({})",
            decision.matched_forbids.join(", ")
        )))
    }
}

fn non_empty_or<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        fallback
    } else {
        trimmed
    }
}

fn expand_symbol_list(list: &[String], order_canon: &str, asset_class: &AssetClass) -> Vec<String> {
    let mut out = Vec::with_capacity(list.len() + 1);
    let mut matched_option_root = false;
    for raw in list {
        let canon = canonicalize_symbol(raw);
        if *asset_class == AssetClass::UsOption && option_root_matches_equity(order_canon, &canon) {
            matched_option_root = true;
        }
        if !canon.is_empty() {
            out.push(canon);
        }
    }
    if matched_option_root {
        out.push(order_canon.to_string());
    }
    out
}

fn ceil_usd_to_cents(value: FixedDecimal) -> i64 {
    let nanos = value.scaled_nanos();
    if nanos <= 0 {
        return 0;
    }
    let scaled = nanos
        .saturating_mul(CENTS_PER_UNIT)
        .saturating_add(NANOS_PER_UNIT - 1)
        / NANOS_PER_UNIT;
    i64::try_from(scaled).unwrap_or(i64::MAX)
}

fn floor_usd_to_cents(value: FixedDecimal) -> i64 {
    let nanos = value.scaled_nanos();
    if nanos <= 0 {
        return 0;
    }
    let scaled = nanos.saturating_mul(CENTS_PER_UNIT) / NANOS_PER_UNIT;
    i64::try_from(scaled).unwrap_or(i64::MAX)
}

fn ceil_to_micros(value: FixedDecimal) -> i64 {
    let nanos = value.scaled_nanos();
    if nanos <= 0 {
        return 0;
    }
    let scaled = nanos.saturating_add(NANOS_PER_MICRO - 1) / NANOS_PER_MICRO;
    i64::try_from(scaled).unwrap_or(i64::MAX)
}
