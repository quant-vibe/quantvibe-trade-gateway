// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Zero-mock Round 1 pre-trade policy & bracket-replace regression tests.

use gateway_core::{
    build_effective_replaced_order_request_with_open_orders, evaluate_pre_trade_policy, Account,
    AssetClass, ExecutionEnvironment, FixedDecimal, KillSwitchState, LiveSafetyLocks, Order,
    OrderClass, OrderRequest, OrderSide, OrderStatus, OrderType, PolicyContext, Position,
    PositionIntent, ReplaceOrderRequest, RiskPolicyConfig, TimeInForce,
};
use std::collections::BTreeMap;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn make_account(options_level: u8, shorting: bool) -> Account {
    Account {
        plugin_id: "alpaca".to_string(),
        environment: ExecutionEnvironment::Paper,
        account_id: "acct-r1".to_string(),
        account_label: "***0001".to_string(),
        status: "ACTIVE".to_string(),
        currency: "USD".to_string(),
        cash: fd("100000"),
        buying_power: fd("100000"),
        equity: fd("100000"),
        non_marginable_buying_power: Some(fd("100000")),
        last_equity: Some(fd("100000")),
        options_trading_level: options_level,
        shorting_enabled: shorting,
        trading_blocked: false,
        account_blocked: false,
        trade_suspended_by_user: false,
        pattern_day_trader: false,
        daytrade_count: 0,
    }
}

fn make_ctx(positions: Vec<Position>, open_orders: Vec<Order>) -> PolicyContext {
    PolicyContext {
        config: RiskPolicyConfig {
            environment: ExecutionEnvironment::Paper,
            max_order_notional: fd("50000"),
            max_single_position_pct: fd("0.25"),
            max_daily_loss: fd("5000"),
            max_drawdown_pct: fd("0.20"),
            max_orders_per_day: 100,
            require_bracket_on_entry: false,
            allow_options: true,
            ..RiskPolicyConfig::default()
        },
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: make_account(2, false),
        positions,
        asset: None,
        daily_pnl: FixedDecimal::ZERO,
        orders_submitted_today: 0,
        reference_price: None,
        market_clock: None,
        open_orders,
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    }
}

fn make_pos(symbol: &str, ac: AssetClass, qty: &str, px: &str, mv: &str) -> Position {
    Position {
        symbol: symbol.to_string(),
        broker_symbol: symbol.to_string(),
        asset_class: ac,
        qty: fd(qty),
        avg_entry_price: fd(px),
        current_price: fd(px),
        market_value: fd(mv),
        unrealized_pl: FixedDecimal::ZERO,
        cost_basis: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_order(
    id: &str,
    symbol: &str,
    ac: AssetClass,
    side: OrderSide,
    order_type: OrderType,
    order_class: OrderClass,
    qty: &str,
    limit: Option<&str>,
    stop: Option<&str>,
    intent: Option<PositionIntent>,
    parent: Option<&str>,
) -> Order {
    Order {
        id: id.to_string(),
        client_order_id: format!("cid-{id}"),
        plugin_id: "alpaca".to_string(),
        symbol: symbol.to_string(),
        broker_symbol: symbol.to_string(),
        asset_class: ac,
        side,
        order_type,
        order_class,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd(qty)),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: limit.map(fd),
        stop_price: stop.map(fd),
        extended_hours: false,
        status: OrderStatus::New,
        raw_status: "new".to_string(),
        position_intent: intent,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: parent.map(str::to_string),
        legs: Vec::new(),
    }
}

fn order_req(
    symbol: &str,
    ac: AssetClass,
    side: OrderSide,
    qty: &str,
    limit: &str,
    intent: Option<PositionIntent>,
) -> OrderRequest {
    OrderRequest {
        plugin_id: None,
        symbol: symbol.to_string(),
        asset_class: Some(ac),
        side,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(fd(qty)),
        notional: None,
        limit_price: Some(fd(limit)),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-r1-test".to_string(),
        position_intent: intent,
        take_profit: None,
        stop_loss: None,
        reference_price: Some(fd(limit)),
        extra: BTreeMap::new(),
    }
}

#[test]
fn open_closing_qty_dedups_oco_siblings_and_blocks_oversell_short_flip_and_encumbrance() {
    // 1. Holding 100 AAPL with two independent open SellToClose orders (60 + 40) leaves 0 shares:
    //    both another SellToClose AND kill-switch risk_reducing allowance MUST reject!
    let pos = vec![make_pos(
        "AAPL",
        AssetClass::UsEquity,
        "100",
        "150",
        "15000",
    )];
    let ind_orders = vec![
        make_order(
            "sell-1",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "60",
            Some("160"),
            None,
            Some(PositionIntent::SellToClose),
            None,
        ),
        make_order(
            "sell-2",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "40",
            Some("165"),
            None,
            Some(PositionIntent::SellToClose),
            None,
        ),
    ];
    let mut ctx = make_ctx(pos.clone(), ind_orders.clone());
    ctx.kill_switch = KillSwitchState {
        enabled: true,
        reason: "halt".to_string(),
        allow_risk_reducing_closes: true,
        updated_at_utc: String::new(),
    };
    let extra_close = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "10",
        "155",
        Some(PositionIntent::SellToClose),
    );
    let d_over = evaluate_pre_trade_policy(&extra_close, &ctx);
    assert!(!d_over.allowed);
    assert!(d_over
        .rejection_reasons
        .iter()
        .any(|r| r.contains("closing_oversell_prevention")));
    assert!(d_over
        .rejection_reasons
        .iter()
        .any(|r| r.contains("kill_switch")));

    // 2. Paired OCO TP (60) + SL (60) sharing parent_order_id="p-oco" only consume 60 shares:
    //    40 shares remain available for closing!
    let oco_orders = vec![
        make_order(
            "oco-tp",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Bracket,
            "60",
            Some("170"),
            None,
            Some(PositionIntent::SellToClose),
            Some("p-oco"),
        ),
        make_order(
            "oco-sl",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Stop,
            OrderClass::Bracket,
            "60",
            None,
            Some("140"),
            Some(PositionIntent::SellToClose),
            Some("p-oco"),
        ),
    ];
    let mut oco_ctx = make_ctx(pos, oco_orders);
    oco_ctx.config.allow_short_equity = true;
    oco_ctx.account.shorting_enabled = true;
    let close_40 = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "40",
        "155",
        Some(PositionIntent::SellToClose),
    );
    assert!(evaluate_pre_trade_policy(&close_40, &oco_ctx).allowed);

    // 41 without explicit intent triggers short_flip_prevention (even when shorting is enabled).
    let flip_41 = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "41",
        "155",
        None,
    );
    let d_flip = evaluate_pre_trade_policy(&flip_41, &oco_ctx);
    assert!(!d_flip.allowed);
    assert!(d_flip
        .rejection_reasons
        .iter()
        .any(|r| r.contains("short_flip_prevention")));

    // Replacing `oco-tp` (exclude_order_id="oco-tp") is NOT blocked by its own OCO sibling `oco-sl`.
    let mut rep_oco_ctx = oco_ctx.clone();
    rep_oco_ctx.exclude_order_id = Some("oco-tp".to_string());
    let rep_tp = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "60",
        "175",
        Some(PositionIntent::SellToClose),
    );
    assert!(evaluate_pre_trade_policy(&rep_tp, &rep_oco_ctx).allowed);

    // Replacing `sell-1` (60 -> 70) when `sell-2` (40) is independent fails oversell (`70 > 60`),
    // while `60 -> 55` passes.
    let mut rep_ind_ctx = make_ctx(
        vec![make_pos(
            "AAPL",
            AssetClass::UsEquity,
            "100",
            "150",
            "15000",
        )],
        ind_orders,
    );
    rep_ind_ctx.exclude_order_id = Some("sell-1".to_string());
    let rep_70 = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "70",
        "160",
        Some(PositionIntent::SellToClose),
    );
    assert!(!evaluate_pre_trade_policy(&rep_70, &rep_ind_ctx).allowed);
    let rep_55 = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "55",
        "160",
        Some(PositionIntent::SellToClose),
    );
    assert!(evaluate_pre_trade_policy(&rep_55, &rep_ind_ctx).allowed);

    // 3. Covered-call share encumbrance counts open equity SellToClose orders:
    //    200 shares long + 1 short call (100 encumbered) + open SellToClose 50 -> SellToClose 60 leaves 90 < 100!
    let cc_pos = vec![
        make_pos("AAPL", AssetClass::UsEquity, "200", "150", "30000"),
        make_pos(
            "AAPL270115C00200000",
            AssetClass::UsOption,
            "-1",
            "5",
            "-500",
        ),
    ];
    let open_sell_50 = vec![make_order(
        "sell-50",
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        OrderType::Limit,
        OrderClass::Simple,
        "50",
        Some("160"),
        None,
        Some(PositionIntent::SellToClose),
        None,
    )];
    let cc_ctx = make_ctx(cc_pos, open_sell_50);
    let sell_60 = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "60",
        "160",
        Some(PositionIntent::SellToClose),
    );
    let d_cc = evaluate_pre_trade_policy(&sell_60, &cc_ctx);
    assert!(!d_cc.allowed);
    assert!(d_cc
        .rejection_reasons
        .iter()
        .any(|r| r.contains("covered_call_share_encumbrance")));

    // 4. Option closing oversell & overbuy subtract open closing option orders.
    let opt_pos = vec![
        make_pos(
            "AAPL270115C00200000",
            AssetClass::UsOption,
            "5",
            "5",
            "2500",
        ),
        make_pos(
            "AAPL270115P00140000",
            AssetClass::UsOption,
            "-5",
            "4",
            "-2000",
        ),
    ];
    let opt_open = vec![
        make_order(
            "opt-sell-3",
            "AAPL270115C00200000",
            AssetClass::UsOption,
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "3",
            Some("6"),
            None,
            Some(PositionIntent::SellToClose),
            None,
        ),
        make_order(
            "opt-buy-3",
            "AAPL270115P00140000",
            AssetClass::UsOption,
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "3",
            Some("3"),
            None,
            Some(PositionIntent::BuyToClose),
            None,
        ),
    ];
    let opt_ctx = make_ctx(opt_pos, opt_open);
    let close_call_3 = order_req(
        "AAPL270115C00200000",
        AssetClass::UsOption,
        OrderSide::Sell,
        "3",
        "6",
        Some(PositionIntent::SellToClose),
    );
    assert!(evaluate_pre_trade_policy(&close_call_3, &opt_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("option_closing_oversell")));
    let close_put_3 = order_req(
        "AAPL270115P00140000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "3",
        "3",
        Some(PositionIntent::BuyToClose),
    );
    assert!(evaluate_pre_trade_policy(&close_put_3, &opt_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("option_closing_overbuy")));
}

#[test]
fn concentration_aggregates_root_pending_exposure_and_short_option_collateral_excluding_covered_calls(
) {
    // Equity $12k + pending Buy AAPL $8k + pending Buy AAPL option $3k = $23k on root AAPL
    // (paired OCO exit sells sharing parent_order_id must NOT count as pending opening exposure).
    let pos = vec![make_pos("AAPL", AssetClass::UsEquity, "80", "150", "12000")];
    let open = vec![
        make_order(
            "pending-buy-eq",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "50",
            Some("160"),
            None,
            Some(PositionIntent::BuyToOpen),
            None,
        ),
        make_order(
            "pending-buy-opt",
            "AAPL270115C00200000",
            AssetClass::UsOption,
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "6",
            Some("5"),
            None,
            Some(PositionIntent::BuyToOpen),
            None,
        ),
        make_order(
            "oco-tp",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Bracket,
            "80",
            Some("180"),
            None,
            Some(PositionIntent::SellToClose),
            Some("p1"),
        ),
        make_order(
            "oco-sl",
            "AAPL",
            AssetClass::UsEquity,
            OrderSide::Sell,
            OrderType::Stop,
            OrderClass::Bracket,
            "80",
            None,
            Some("140"),
            Some(PositionIntent::SellToClose),
            Some("p1"),
        ),
    ];
    let ctx = make_ctx(pos, open); // $100k equity * 25% = $25k cap; existing_mv = $12k + $8k + $3k = $23k.

    // New $3k AAPL-root option buy -> $26k > $25k -> rejected SOLELY by max_single_position_pct.
    let buy_3k = order_req(
        "AAPL270115C00210000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "6",
        "5",
        Some(PositionIntent::BuyToOpen),
    );
    let d_over = evaluate_pre_trade_policy(&buy_3k, &ctx);
    assert!(!d_over.allowed);
    assert_eq!(d_over.rejection_reasons.len(), 1);
    assert!(d_over.rejection_reasons[0].contains("max_single_position_pct"));

    // New $1.5k AAPL-root option buy -> $24.5k <= $25k -> allowed.
    let buy_1500 = order_req(
        "AAPL270115C00210000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "3",
        "5",
        Some(PositionIntent::BuyToOpen),
    );
    let d_ok = evaluate_pre_trade_policy(&buy_1500, &ctx);
    assert!(
        d_ok.allowed,
        "unexpected rejection: {:?}",
        d_ok.rejection_reasons
    );

    // Canonical BRK.B position + BRKB option pending buy aggregate under the same root.
    let brk_ctx = make_ctx(
        vec![make_pos(
            "BRK.B",
            AssetClass::UsEquity,
            "40",
            "500",
            "20000",
        )],
        vec![make_order(
            "brk-opt",
            "BRKB270115C00500000",
            AssetClass::UsOption,
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "4",
            Some("10"),
            None,
            Some(PositionIntent::BuyToOpen),
            None,
        )],
    );
    let brk_new = order_req(
        "BRK-B",
        AssetClass::UsEquity,
        OrderSide::Buy,
        "3",
        "500",
        Some(PositionIntent::BuyToOpen),
    );
    assert!(evaluate_pre_trade_policy(&brk_new, &brk_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("max_single_position_pct")));

    // Short put collateral ($30k > $25k) rejected by max_single_position_pct.
    let empty_ctx = make_ctx(Vec::new(), Vec::new());
    let short_put = order_req(
        "AAPL270115P00300000",
        AssetClass::UsOption,
        OrderSide::Sell,
        "1",
        "2",
        Some(PositionIntent::SellToOpen),
    );
    assert!(evaluate_pre_trade_policy(&short_put, &empty_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("max_single_position_pct")));

    // Naked short call ($30k > $25k) rejected by max_single_position_pct.
    let mut naked_ctx = make_ctx(Vec::new(), Vec::new());
    naked_ctx.config.allow_naked_short_calls = true;
    naked_ctx.account.options_trading_level = 3;
    let naked_call = order_req(
        "AAPL270115C00300000",
        AssetClass::UsOption,
        OrderSide::Sell,
        "1",
        "2",
        Some(PositionIntent::SellToOpen),
    );
    assert!(evaluate_pre_trade_policy(&naked_call, &naked_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("max_single_position_pct")));

    // Covered call MUST NOT be rejected by max_single_position_pct even when underlying equity exceeds cap.
    let cc_ctx = make_ctx(
        vec![make_pos(
            "AAPL",
            AssetClass::UsEquity,
            "100",
            "300",
            "30000",
        )],
        Vec::new(),
    );
    let covered_call = order_req(
        "AAPL270115C00310000",
        AssetClass::UsOption,
        OrderSide::Sell,
        "1",
        "3",
        Some(PositionIntent::SellToOpen),
    );
    assert!(evaluate_pre_trade_policy(&covered_call, &cc_ctx).allowed);
}

#[test]
fn bracket_replace_hydrates_legs_options_level_blocks_level1_buy_and_math_saturates() {
    // Item 6: Bracket replace hydrates nested and detached child TP/SL legs.
    let mut parent = make_order(
        "brk-parent",
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Buy,
        OrderType::Limit,
        OrderClass::Bracket,
        "10",
        Some("100"),
        None,
        Some(PositionIntent::BuyToOpen),
        None,
    );
    let tp_leg = make_order(
        "brk-tp",
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        OrderType::Limit,
        OrderClass::Bracket,
        "10",
        Some("120"),
        None,
        Some(PositionIntent::SellToClose),
        Some("brk-parent"),
    );
    let sl_leg = make_order(
        "brk-sl",
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        OrderType::Stop,
        OrderClass::Bracket,
        "10",
        None,
        Some("95"),
        Some(PositionIntent::SellToClose),
        Some("brk-parent"),
    );
    parent.legs = vec![tp_leg.clone(), sl_leg.clone()];

    let bad_replace = ReplaceOrderRequest {
        limit_price: Some(fd("125")), // > TP (120) -> bracket_leg_geometry violation!
        ..Default::default()
    };
    let eff_bad =
        build_effective_replaced_order_request_with_open_orders(&parent, &bad_replace, &[])
            .unwrap();
    assert_eq!(eff_bad.order_class, OrderClass::Bracket);
    assert_eq!(eff_bad.take_profit.as_ref().unwrap().limit_price, fd("120"));
    assert_eq!(eff_bad.stop_loss.as_ref().unwrap().stop_price, fd("95"));

    let mut brk_ctx = make_ctx(Vec::new(), Vec::new());
    brk_ctx.config.require_bracket_on_entry = true;
    let d_bad = evaluate_pre_trade_policy(&eff_bad, &brk_ctx);
    assert!(!d_bad.allowed);
    assert!(d_bad
        .rejection_reasons
        .iter()
        .any(|r| r.contains("bracket_leg_geometry")));

    // Detached sibling legs in open_orders also hydrate cleanly when parent.legs is empty.
    let mut parent_detached = parent.clone();
    parent_detached.legs.clear();
    let rr_replace = ReplaceOrderRequest {
        limit_price: Some(fd("115")), // reward=5, risk=20 -> R:R=0.25 < 0.50!
        ..Default::default()
    };
    let eff_rr = build_effective_replaced_order_request_with_open_orders(
        &parent_detached,
        &rr_replace,
        &[tp_leg, sl_leg],
    )
    .unwrap();
    let d_rr = evaluate_pre_trade_policy(&eff_rr, &brk_ctx);
    assert!(!d_rr.allowed);
    assert!(d_rr
        .rejection_reasons
        .iter()
        .any(|r| r.contains("bracket_risk_reward")));

    // Unfilled bracket entry with zero nested/sibling legs falls back to Simple cleanly.
    let eff_no_legs =
        build_effective_replaced_order_request_with_open_orders(&parent_detached, &rr_replace, &[])
            .unwrap();
    assert_eq!(eff_no_legs.order_class, OrderClass::Simple);
    assert!(eff_no_legs.take_profit.is_none());
    assert!(eff_no_legs.stop_loss.is_none());

    // Item 7: Opening Buy option rejected when options_trading_level < 2; BuyToClose allowed.
    let mut lvl1_ctx = make_ctx(
        vec![make_pos(
            "AAPL270115P00140000",
            AssetClass::UsOption,
            "-2",
            "3",
            "-600",
        )],
        Vec::new(),
    );
    lvl1_ctx.account.options_trading_level = 1;
    let buy_open_opt = order_req(
        "AAPL270115C00200000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "1",
        "5",
        Some(PositionIntent::BuyToOpen),
    );
    assert!(evaluate_pre_trade_policy(&buy_open_opt, &lvl1_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("options_trading_level")));
    let buy_implicit_open = order_req(
        "AAPL270115C00200000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "1",
        "5",
        None,
    );
    assert!(evaluate_pre_trade_policy(&buy_implicit_open, &lvl1_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("options_trading_level")));
    let buy_close_opt = order_req(
        "AAPL270115P00140000",
        AssetClass::UsOption,
        OrderSide::Buy,
        "1",
        "3",
        Some(PositionIntent::BuyToClose),
    );
    assert!(evaluate_pre_trade_policy(&buy_close_opt, &lvl1_ctx).allowed);

    // Item 8a: FixedDecimal saturating_add saturates to MAX / MIN rather than dropping summands.
    assert_eq!(
        FixedDecimal::MAX.saturating_add(FixedDecimal::ONE),
        FixedDecimal::MAX
    );
    assert_eq!(
        FixedDecimal::MIN.saturating_add(fd("-1")),
        FixedDecimal::MIN
    );
    let huge_pos = vec![
        make_pos(
            "AAPL",
            AssetClass::UsEquity,
            "1000000000",
            "1",
            "1000000000",
        ),
        Position {
            qty: FixedDecimal::MAX,
            ..make_pos("AAPL", AssetClass::UsEquity, "1", "1", "1")
        },
    ];
    let huge_ctx = make_ctx(huge_pos, Vec::new());
    let small_sell = order_req(
        "AAPL",
        AssetClass::UsEquity,
        OrderSide::Sell,
        "1",
        "1",
        Some(PositionIntent::SellToClose),
    );
    assert!(evaluate_pre_trade_policy(&small_sell, &huge_ctx).allowed);
}
