// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

use gateway_core::{
    authorize_cedar_cancel_order, authorize_cedar_live_execution, evaluate_cedar_pre_trade,
    evaluate_cedar_pre_trade_with_engine, evaluate_pre_trade_policy, Account, AssetClass,
    ExecutionEnvironment, FixedDecimal, KillSwitchState, LiveSafetyLocks, OrderClass, OrderRequest,
    OrderSide, OrderType, PolicyContext, RiskPolicyConfig, TimeInForce,
};
use omni_policy::packs::trading::TradingPolicyEngine;
use std::collections::BTreeMap;

fn sample_ctx(env: ExecutionEnvironment, live_unlocked: bool) -> PolicyContext {
    let cfg = RiskPolicyConfig {
        environment: env,
        max_order_notional: FixedDecimal::from_i64(10_000).unwrap(),
        require_bracket_on_entry: false,
        allowed_symbols: vec!["AAPL".to_string(), "BRK.B".to_string()],
        blocked_symbols: vec!["GME".to_string()],
        approval_threshold_usd: Some(FixedDecimal::from_i64(5_000).unwrap()),
        ..RiskPolicyConfig::default()
    };

    PolicyContext {
        config: cfg,
        live_locks: LiveSafetyLocks {
            allow_live_execution: live_unlocked,
            confirm_live_execution: live_unlocked,
        },
        plugin_environment: env,
        kill_switch: KillSwitchState::default(),
        account: Account {
            plugin_id: "alpaca".to_string(),
            environment: env,
            account_id: "acct-1".to_string(),
            account_label: "***0001".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(100_000).unwrap(),
            buying_power: FixedDecimal::from_i64(100_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: None,
            last_equity: None,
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
        reference_price: Some(FixedDecimal::from_i64(100).unwrap()),
        market_clock: None,
        open_orders: Vec::new(),
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    }
}

fn sample_order(symbol: &str, qty: i64) -> OrderRequest {
    OrderRequest {
        plugin_id: None,
        symbol: symbol.to_string(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::from_i64(qty).unwrap()),
        notional: None,
        limit_price: Some(FixedDecimal::from_i64(100).unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-cedar-1".to_string(),
        position_intent: None,
        take_profit: None,
        stop_loss: None,
        reference_price: Some(FixedDecimal::from_i64(100).unwrap()),
        extra: BTreeMap::new(),
    }
}

#[test]
fn cedar_guard_enforces_live_kill_switch_caps_symbols_and_approval() {
    // 1. Live order with locks missing is hard-denied by omni-policy Cedar guard
    let locked_ctx = sample_ctx(ExecutionEnvironment::Live, false);
    let order = sample_order("AAPL", 10);
    let out = evaluate_cedar_pre_trade(
        &order,
        &locked_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(1_000).unwrap()),
        false,
    );
    assert!(!out.allowed);
    assert!(out
        .matched_forbids
        .iter()
        .any(|id| id == "omni_policy_builtin_trading_live_kill_switch_order"));

    // 2. Live execution guard rejects locked live and paper/live mismatch; permits unlocked live
    assert!(authorize_cedar_live_execution(
        "acct-1",
        LiveSafetyLocks::default(),
        ExecutionEnvironment::Live,
        ExecutionEnvironment::Live,
        false,
    )
    .is_err());
    assert!(authorize_cedar_live_execution(
        "acct-1",
        LiveSafetyLocks {
            allow_live_execution: true,
            confirm_live_execution: true,
        },
        ExecutionEnvironment::Live,
        ExecutionEnvironment::Live,
        true,
    )
    .is_err());
    assert!(authorize_cedar_live_execution(
        "acct-1",
        LiveSafetyLocks {
            allow_live_execution: true,
            confirm_live_execution: true,
        },
        ExecutionEnvironment::Live,
        ExecutionEnvironment::Live,
        false,
    )
    .is_ok());

    // 3. Notional cap exceeded -> denied even with human_approved=true and wildcard permit
    let live_ctx = sample_ctx(ExecutionEnvironment::Live, true);
    let wildcard = TradingPolicyEngine::new("permit(principal, action, resource);").unwrap();
    let over_cap = evaluate_cedar_pre_trade_with_engine(
        &wildcard,
        &sample_order("AAPL", 200),
        &live_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(20_000).unwrap()),
        false,
        true,
    );
    assert!(!over_cap.allowed);
    assert!(!over_cap.requires_approval);

    // 4. Denylisted & non-allowlisted symbols rejected; canonical share class BRK-B matches BRK.B
    let denied_sym = evaluate_cedar_pre_trade(
        &sample_order("GME", 5),
        &live_ctx,
        "GME",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(500).unwrap()),
        false,
    );
    assert!(!denied_sym.allowed);

    let unlisted_sym = evaluate_cedar_pre_trade(
        &sample_order("MSFT", 5),
        &live_ctx,
        "MSFT",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(500).unwrap()),
        false,
    );
    assert!(!unlisted_sym.allowed);

    let brk_ok = evaluate_cedar_pre_trade(
        &sample_order("BRK-B", 5),
        &live_ctx,
        "BRK-B",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(500).unwrap()),
        false,
    );
    assert!(brk_ok.allowed);
    assert!(!brk_ok.requires_approval);

    // 5. Above approval threshold (6_000 >= 5_000) triggers require_approval
    let needs_approval = evaluate_cedar_pre_trade(
        &sample_order("AAPL", 60),
        &live_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(6_000).unwrap()),
        false,
    );
    assert!(needs_approval.allowed);
    assert!(needs_approval.requires_approval);

    // 6. Zero quantity fails closed
    let zero_qty = evaluate_cedar_pre_trade(
        &sample_order("AAPL", 0),
        &live_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(100).unwrap()),
        false,
    );
    assert!(!zero_qty.allowed);

    // 7. Full evaluate_pre_trade_policy emits omni_policy_cedar verdict
    let full = evaluate_pre_trade_policy(&sample_order("AAPL", 10), &live_ctx);
    assert!(full
        .verdicts
        .iter()
        .any(|v| v.rule_id == "omni_policy_cedar" && v.passed));

    // 8. CancelOrder allows same-account (even if live kill switch active) and blocks cross-account
    assert!(
        authorize_cedar_cancel_order("acct-1", "acct-1", "alpaca", "ord-1", true, false).is_ok()
    );
    assert!(
        authorize_cedar_cancel_order("acct-2", "acct-1", "alpaca", "ord-1", true, true).is_err()
    );
    assert!(authorize_cedar_cancel_order("acct-1", "acct-1", "alpaca", "", false, false).is_err());
}
