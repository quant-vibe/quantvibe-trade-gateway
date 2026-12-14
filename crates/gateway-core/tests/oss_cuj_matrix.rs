// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! OSS-benchmarked zero-mock CUJ tests for `gateway-core` covering exact decimal arithmetic,
//! fail-closed pre-trade risk & circuit-breaker limits, `omni-policy` Cedar enforcement,
//! cross-account isolation, reconcile safety, and DLP secret redaction.

use gateway_core::dlp::{sanitize_error_body, MAX_ERROR_BODY_CHARS};
use gateway_core::{
    authorize_cedar_cancel_order, authorize_cedar_live_execution, canonical_account_scope,
    evaluate_cedar_pre_trade, evaluate_pre_trade_policy, is_open_working_opening_order,
    redact_secrets, validate_client_order_id, Account, AssetClass, DecimalError,
    ExecutionEnvironment, FixedDecimal, KillSwitchState, LiveSafetyLocks, Order, OrderClass,
    OrderRequest, OrderSide, OrderStatus, OrderType, PolicyContext, Position, RiskPolicyConfig,
    SecretString, StopLossSpec, TakeProfitSpec, TimeInForce,
};
use std::collections::BTreeMap;

fn base_ctx() -> PolicyContext {
    PolicyContext {
        config: RiskPolicyConfig {
            environment: ExecutionEnvironment::Paper,
            max_order_notional: FixedDecimal::from_i64(25_000).unwrap(),
            max_single_position_pct: FixedDecimal::from_str_exact("0.25").unwrap(),
            max_daily_loss: FixedDecimal::from_i64(2_500).unwrap(),
            max_drawdown_pct: FixedDecimal::from_str_exact("0.15").unwrap(),
            max_orders_per_day: 100,
            require_bracket_on_entry: false,
            ..RiskPolicyConfig::default()
        },
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: Account {
            plugin_id: "papersim".to_string(),
            environment: ExecutionEnvironment::Paper,
            account_id: "acct-core-1".to_string(),
            account_label: "***0001".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(100_000).unwrap(),
            buying_power: FixedDecimal::from_i64(100_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: None,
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
        reference_price: Some(FixedDecimal::from_i64(100).unwrap()),
        market_clock: None,
        open_orders: Vec::new(),
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    }
}

fn limit_buy(symbol: &str, qty: &str, price: &str, cid: &str) -> OrderRequest {
    OrderRequest {
        plugin_id: None,
        symbol: symbol.to_string(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(FixedDecimal::from_str_exact(qty).unwrap()),
        notional: None,
        limit_price: Some(FixedDecimal::from_str_exact(price).unwrap()),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: cid.to_string(),
        position_intent: None,
        take_profit: None,
        stop_loss: None,
        reference_price: Some(FixedDecimal::from_str_exact(price).unwrap()),
        extra: BTreeMap::new(),
    }
}

#[test]
fn cuj_decimal_arithmetic_overflow_rounding_and_non_finite_rejection() {
    assert_eq!(
        FixedDecimal::from_f64_checked(f64::NAN),
        Err(DecimalError::NonFiniteFloat)
    );
    assert_eq!(
        FixedDecimal::from_f64_checked(f64::INFINITY),
        Err(DecimalError::NonFiniteFloat)
    );
    assert_eq!(
        FixedDecimal::from_f64_checked(f64::NEG_INFINITY),
        Err(DecimalError::NonFiniteFloat)
    );
    assert_eq!(
        FixedDecimal::ONE.checked_div(FixedDecimal::ZERO),
        Err(DecimalError::DivisionByZero)
    );

    let max = FixedDecimal::from_scaled_nanos(i128::MAX);
    let min = FixedDecimal::from_scaled_nanos(i128::MIN);
    assert_eq!(
        max.checked_add(FixedDecimal::ONE),
        Err(DecimalError::Overflow)
    );
    assert_eq!(
        min.checked_sub(FixedDecimal::ONE),
        Err(DecimalError::Overflow)
    );
    assert_eq!(min.abs(), Err(DecimalError::Overflow));
    assert_eq!(min.checked_neg(), Err(DecimalError::Overflow));
    assert_eq!(
        max.checked_mul(FixedDecimal::HUNDRED),
        Err(DecimalError::Overflow)
    );

    // Exact fractional arithmetic without IEEE-754 drift & half-away-from-zero rounding.
    let q = FixedDecimal::from_str_exact("0.125").unwrap();
    let p = FixedDecimal::from_str_exact("451.33").unwrap();
    assert_eq!(q.checked_mul(p).unwrap().to_string(), "56.41625");

    let neg_round = FixedDecimal::from_str_rounded("-1.0000000005").unwrap();
    assert_eq!(neg_round.to_string(), "-1.000000001");
    assert!(FixedDecimal::from_str_exact("0.1234567891").is_err());
    assert!(FixedDecimal::from_str_rounded("1e999999").is_err());
    assert!(FixedDecimal::from_str_rounded(".").is_err());
}

#[test]
fn cuj_pre_trade_risk_fail_closed_invalid_limits_overflow_and_collars() {
    let order = limit_buy("AAPL", "10", "100", "cid-risk-1");

    // 1. Negative max_daily_loss fails closed (never silently passes).
    let mut ctx_neg_loss = base_ctx();
    ctx_neg_loss.config.max_daily_loss = FixedDecimal::from_i64(-100).unwrap();
    let d1 = evaluate_pre_trade_policy(&order, &ctx_neg_loss);
    assert!(!d1.allowed);
    assert!(d1
        .verdicts
        .iter()
        .any(|v| v.rule_id == "daily_loss_limit" && !v.passed));

    // 2. Out-of-range max_drawdown_pct (< 0 or > 1) fails closed.
    let mut ctx_bad_dd = base_ctx();
    ctx_bad_dd.config.max_drawdown_pct = FixedDecimal::from_str_exact("1.5").unwrap();
    let d2 = evaluate_pre_trade_policy(&order, &ctx_bad_dd);
    assert!(!d2.allowed);
    assert!(d2
        .verdicts
        .iter()
        .any(|v| v.rule_id == "max_drawdown_pct" && !v.passed));

    // 3. Out-of-range max_single_position_pct or non-positive equity fails closed.
    let mut ctx_zero_eq = base_ctx();
    ctx_zero_eq.account.equity = FixedDecimal::ZERO;
    let d3 = evaluate_pre_trade_policy(&order, &ctx_zero_eq);
    assert!(!d3.allowed);
    assert!(d3
        .verdicts
        .iter()
        .any(|v| v.rule_id == "max_single_position_pct" && !v.passed));

    // 4. Existing position market_value + order notional overflow fails closed.
    let mut ctx_ovf = base_ctx();
    ctx_ovf.positions.push(Position {
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        qty: FixedDecimal::from_i64(1).unwrap(),
        avg_entry_price: FixedDecimal::from_i64(100).unwrap(),
        current_price: FixedDecimal::from_i64(100).unwrap(),
        market_value: FixedDecimal::from_scaled_nanos(i128::MAX - 10),
        unrealized_pl: FixedDecimal::ZERO,
        cost_basis: None,
    });
    let d4 = evaluate_pre_trade_policy(&order, &ctx_ovf);
    assert!(!d4.allowed);
    assert!(d4
        .verdicts
        .iter()
        .any(|v| v.rule_id == "max_single_position_pct" && !v.passed));

    // 5. Fat-finger notional cap & bracket TP/SL price collars fail closed.
    let mut ctx_bracket = base_ctx();
    ctx_bracket.config.require_bracket_on_entry = true;
    let mut wide_bracket = limit_buy("AAPL", "10", "200", "cid-collar-1");
    wide_bracket.order_class = OrderClass::Bracket;
    wide_bracket.time_in_force = TimeInForce::Gtc;
    wide_bracket.stop_loss = Some(StopLossSpec {
        stop_price: FixedDecimal::from_i64(50).unwrap(), // 75% below entry -> exceeds 50% collar
        limit_price: None,
    });
    wide_bracket.take_profit = Some(TakeProfitSpec {
        limit_price: FixedDecimal::from_i64(1000).unwrap(), // 400% above entry -> exceeds 300% collar
    });
    let d5 = evaluate_pre_trade_policy(&wide_bracket, &ctx_bracket);
    assert!(!d5.allowed);
    assert!(d5
        .verdicts
        .iter()
        .any(|v| v.rule_id == "bracket_stop_collar" && !v.passed));
    assert!(d5
        .verdicts
        .iter()
        .any(|v| v.rule_id == "bracket_tp_collar" && !v.passed));

    // 6. client_order_id rejects control chars before trim and rejects dot-traversal segments.
    for bad in [
        "", "   ", "cid\n1", "cid\r\n", "\tcid", ".", "..", "a..b", "a/b", "a?b=1",
    ] {
        assert!(
            validate_client_order_id(bad).is_err(),
            "expected invalid client_order_id for {bad:?}"
        );
    }
    assert_eq!(
        validate_client_order_id("  ord-1:a.b  ").unwrap(),
        "ord-1:a.b"
    );
}

#[test]
fn cuj_kill_switch_cedar_policy_and_cross_account_isolation() {
    // 1. Cross-account cancel order denied fail-closed by Cedar guard.
    assert!(authorize_cedar_cancel_order(
        "acct-alpha",
        "acct-beta",
        "alpaca",
        "ord-123",
        false,
        false,
    )
    .is_err());
    assert!(authorize_cedar_cancel_order(
        "acct-alpha",
        "acct-alpha",
        "alpaca",
        "ord-123",
        false,
        false,
    )
    .is_ok());

    // 2. Live execution denied when only 1 of 2 locks set or kill switch armed.
    assert!(authorize_cedar_live_execution(
        "acct-1",
        LiveSafetyLocks {
            allow_live_execution: true,
            confirm_live_execution: false,
        },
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

    // 3. Kill switch blocks opening orders via Cedar, permits risk-reducing close when configured.
    let mut ks_ctx = base_ctx();
    ks_ctx.kill_switch.enabled = true;
    ks_ctx.kill_switch.allow_risk_reducing_closes = true;
    ks_ctx.kill_switch.reason = "circuit breaker tripped".to_string();
    let open_ord = limit_buy("AAPL", "5", "100", "cid-ks-open");
    let open_out = evaluate_cedar_pre_trade(
        &open_ord,
        &ks_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(500).unwrap()),
        false,
    );
    assert!(!open_out.allowed);
    let close_out = evaluate_cedar_pre_trade(
        &open_ord,
        &ks_ctx,
        "AAPL",
        &AssetClass::UsEquity,
        Some(FixedDecimal::from_i64(500).unwrap()),
        true,
    );
    assert!(close_out.allowed);

    // 4. Canonical account scopes isolate broker, environment, and account ID.
    let s_paper = canonical_account_scope("alpaca", "PA123", true).unwrap();
    let s_live = canonical_account_scope("alpaca", "PA123", false).unwrap();
    let s_other = canonical_account_scope("robinhood", "PA123", true).unwrap();
    assert_ne!(s_paper, s_live);
    assert_ne!(s_paper, s_other);

    // 5. Reconcile fail-safe: notional-only sell order on held position is NOT falsely marked closing.
    let held = vec![Position {
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        qty: FixedDecimal::from_i64(1).unwrap(),
        avg_entry_price: FixedDecimal::from_i64(100).unwrap(),
        current_price: FixedDecimal::from_i64(100).unwrap(),
        market_value: FixedDecimal::from_i64(100).unwrap(),
        unrealized_pl: FixedDecimal::ZERO,
        cost_basis: None,
    }];
    let notional_order = Order {
        id: "ord-notional-1".to_string(),
        plugin_id: "papersim".to_string(),
        client_order_id: "cid-notional-1".to_string(),
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        side: OrderSide::Sell,
        order_type: OrderType::Market,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        status: OrderStatus::New,
        raw_status: "new".to_string(),
        qty: None,
        notional: Some(FixedDecimal::from_i64(50_000).unwrap()),
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: None,
        stop_price: None,
        extended_hours: false,
        position_intent: None,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: None,
        legs: Vec::new(),
    };
    assert!(is_open_working_opening_order(&notional_order, Some(&held)));
}

#[test]
fn cuj_dlp_secret_redaction_and_zero_echoes() {
    let ws_pass = ["ws", "canary", "pass", "7719"].join("_");
    let hdr_key = ["hdr", "secret", "val", "8821"].join("_");
    let wh_sec = ["wh", "signing", "canary", "9932"].join("_");
    let explicit_val = ["explicit", "broker", "secret", "4455"].join("_");

    let secret_box = SecretString::new(explicit_val.clone());
    let dbg = format!("{secret_box:?}");
    assert!(!dbg.contains(&explicit_val));
    assert!(dbg.contains("[REDACTED]"));

    let raw = format!(
        "wss://trader:{ws_pass}@stream.broker.example/v2 \
         {{\"apca-api-secret-key\": \"{hdr_key}\", \"webhook_secret\": \"{wh_sec}\"}} \
         body_echo={explicit_val}"
    );
    let scrubbed = redact_secrets(&raw, &[&explicit_val]);
    assert!(
        !scrubbed.contains(&ws_pass),
        "wss userinfo leaked: {scrubbed}"
    );
    assert!(
        !scrubbed.contains(&hdr_key),
        "quoted header secret leaked: {scrubbed}"
    );
    assert!(
        !scrubbed.contains(&wh_sec),
        "webhook_secret leaked: {scrubbed}"
    );
    assert!(
        !scrubbed.contains(&explicit_val),
        "explicit secret leaked: {scrubbed}"
    );

    let long_body = format!("err {hdr_key} {}", "x".repeat(600));
    let sanitized = sanitize_error_body(&long_body, &[&hdr_key]);
    assert!(!sanitized.contains(&hdr_key));
    assert!(sanitized.ends_with("..."));
    assert!(sanitized.chars().count() <= MAX_ERROR_BODY_CHARS + 3);
}
