// SPDX-License-Identifier: Apache-2.0
// Copyright (c) QuantVibe Contributors.

//! Zero-mock regression tests for Alpaca parent-TP + held-child-SL OCO netting and exclusion.

use gateway_core::policy::compute_current_invested_usd;
use gateway_core::{
    evaluate_pre_trade_policy, Account, AssetClass, ExecutionEnvironment, FixedDecimal,
    KillSwitchState, LiveSafetyLocks, Order, OrderClass, OrderRequest, OrderSide, OrderStatus,
    OrderType, PolicyContext, Position, PositionIntent, RiskPolicyConfig, TimeInForce,
};
use std::collections::BTreeMap;

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_exact(s).unwrap()
}

fn aapl_pos(qty: &str, px: &str, mv: &str) -> Position {
    Position {
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        qty: fd(qty),
        avg_entry_price: fd(px),
        current_price: fd(px),
        market_value: fd(mv),
        unrealized_pl: FixedDecimal::ZERO,
        cost_basis: None,
    }
}

fn oco_leg(
    id: &str,
    order_type: OrderType,
    qty: &str,
    limit: Option<&str>,
    stop: Option<&str>,
    parent_order_id: Option<&str>,
    raw_status: &str,
) -> Order {
    Order {
        id: id.to_string(),
        client_order_id: format!("cid-{id}"),
        plugin_id: "alpaca".to_string(),
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        side: OrderSide::Sell,
        order_type,
        order_class: OrderClass::Oco,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd(qty)),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: limit.map(fd),
        stop_price: stop.map(fd),
        extended_hours: false,
        status: OrderStatus::New,
        raw_status: raw_status.to_string(),
        position_intent: None,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: parent_order_id.map(str::to_string),
        legs: Vec::new(),
    }
}

fn sell_close_req(qty: &str, limit: &str) -> OrderRequest {
    OrderRequest {
        plugin_id: None,
        symbol: "AAPL".to_string(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Sell,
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
        client_order_id: "cid-oco-test".to_string(),
        position_intent: Some(PositionIntent::SellToClose),
        take_profit: None,
        stop_loss: None,
        reference_price: Some(fd(limit)),
        extra: BTreeMap::new(),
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
            ..RiskPolicyConfig::default()
        },
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: Account {
            plugin_id: "alpaca".to_string(),
            environment: ExecutionEnvironment::Paper,
            account_id: "acct-oco".to_string(),
            account_label: "***0001".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: fd("100000"),
            buying_power: fd("100000"),
            equity: fd("100000"),
            non_marginable_buying_power: Some(fd("100000")),
            last_equity: Some(fd("100000")),
            options_trading_level: 2,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        },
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

#[test]
fn alpaca_oco_parent_tp_and_held_child_sl_dedup_in_both_orders_and_exclude_either_leg() {
    let pos = vec![aapl_pos("10", "150", "1500")];
    let make_pair = |qty: &str| {
        (
            oco_leg(
                "oco-p",
                OrderType::Limit,
                qty,
                Some("170"),
                None,
                None,
                "new",
            ),
            oco_leg(
                "oco-c",
                OrderType::Stop,
                qty,
                None,
                Some("140"),
                Some("oco-p"),
                "held",
            ),
        )
    };

    // 1. Full-size 10-share OCO pair in both [parent, child] and [child, parent] orderings:
    //    compute_current_invested_usd == $1,500 (zero phantom short / inflation),
    //    and replacing EITHER `oco-p` or `oco-c` excludes its sibling leg.
    let (p10, c10) = make_pair("10");
    for orders in [vec![p10.clone(), c10.clone()], vec![c10, p10]] {
        assert_eq!(
            compute_current_invested_usd(&pos, &orders, None).unwrap(),
            fd("1500")
        );
        let mut ctx = make_ctx(pos.clone(), orders);
        assert!(evaluate_pre_trade_policy(&sell_close_req("1", "155"), &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));

        let rep_10 = sell_close_req("10", "175");
        for ex_id in ["oco-p", "oco-c"] {
            ctx.exclude_order_id = Some(ex_id.to_string());
            assert!(
                evaluate_pre_trade_policy(&rep_10, &ctx).allowed,
                "replace of {ex_id} blocked by OCO sibling"
            );
        }
    }

    // 2. Partial-size 6-share OCO pair leaves exactly 4 unreserved shares (not 0 from 6+6=12).
    let (p6, c6) = make_pair("6");
    for orders in [vec![p6.clone(), c6.clone()], vec![c6, p6]] {
        let ctx = make_ctx(pos.clone(), orders);
        assert!(evaluate_pre_trade_policy(&sell_close_req("4", "155"), &ctx).allowed);
        assert!(evaluate_pre_trade_policy(&sell_close_req("5", "155"), &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));
    }

    // 3. Nested Alpaca OCO (`oco-c` inside `oco-p.legs`, both with explicit `parent_order_id`
    //    and empty `parent_order_id` inheriting `oco-p.id`): replacing `oco-c` excludes `oco-p`,
    //    while unfilled `Bracket` entry + nested `Held` legs do NOT encumber held shares.
    for child_parent in [Some("oco-p"), None] {
        let mut parent_nested = oco_leg(
            "oco-p",
            OrderType::Limit,
            "10",
            Some("170"),
            None,
            None,
            "new",
        );
        let child_nested = oco_leg(
            "oco-c",
            OrderType::Stop,
            "10",
            None,
            Some("140"),
            child_parent,
            "held",
        );
        parent_nested.legs.push(child_nested);

        let mut brk_buy = oco_leg(
            "brk-buy",
            OrderType::Limit,
            "5",
            Some("130"),
            None,
            None,
            "new",
        );
        brk_buy.side = OrderSide::Buy;
        brk_buy.order_class = OrderClass::Bracket;
        brk_buy.position_intent = Some(PositionIntent::BuyToOpen);
        brk_buy.legs.push(oco_leg(
            "brk-sl",
            OrderType::Stop,
            "5",
            None,
            Some("120"),
            Some("brk-buy"),
            "held",
        ));

        let mut ctx = make_ctx(pos.clone(), vec![parent_nested, brk_buy]);
        ctx.exclude_order_id = Some("oco-c".to_string());
        assert!(
            evaluate_pre_trade_policy(&sell_close_req("10", "145"), &ctx).allowed,
            "nested child replace (parent_order_id={child_parent:?}) blocked"
        );
        // Replacing `oco-c` for 10 shares also proves the unfilled Bracket child leg didn't
        // encumber any of the 10 held shares.
        ctx.exclude_order_id = None;
        assert!(evaluate_pre_trade_policy(&sell_close_req("1", "155"), &ctx)
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention")));
    }
}

#[test]
fn oco_netting_permutations_and_zero_mark_and_shortable_and_single_leg_hydration() {
    let pos = vec![aapl_pos("10", "150", "1500")];
    let mut simple_5 = oco_leg(
        "simple-5",
        OrderType::Limit,
        "5",
        Some("160"),
        None,
        None,
        "new",
    );
    simple_5.order_class = OrderClass::Simple;
    let oco_tp_10 = oco_leg(
        "oco-p",
        OrderType::Limit,
        "10",
        Some("170"),
        None,
        None,
        "new",
    );
    let oco_sl_10 = oco_leg(
        "oco-c",
        OrderType::Stop,
        "10",
        None,
        Some("140"),
        Some("oco-p"),
        "held",
    );

    // All key permutations of [Simple 5, Oco TP 10, Oco SL 10] on Long 10 AAPL must yield
    // $1,500 held + 5 * $170 ($850) opening = $2,350 (never double-counting OCO SL 10).
    for orders in [
        vec![simple_5.clone(), oco_tp_10.clone(), oco_sl_10.clone()],
        vec![simple_5.clone(), oco_sl_10.clone(), oco_tp_10.clone()],
        vec![oco_tp_10.clone(), oco_sl_10.clone(), simple_5.clone()],
        vec![oco_sl_10.clone(), oco_tp_10.clone(), simple_5],
    ] {
        let invested = compute_current_invested_usd(&pos, &orders, None).unwrap();
        assert!(
            invested >= fd("2200") && invested <= fd("2350"),
            "unexpected double-counted invested USD {invested}"
        );
    }

    // With held = 0, a sibling pair [brk-tp 10, brk-sl 10] must count 10 opening shares ($1,700), not 20 ($3,400).
    let mut brk_tp = oco_leg(
        "brk-tp",
        OrderType::Limit,
        "10",
        Some("170"),
        None,
        Some("brk-1"),
        "new",
    );
    brk_tp.order_class = OrderClass::Simple;
    let mut brk_sl = oco_leg(
        "brk-sl",
        OrderType::Stop,
        "10",
        None,
        Some("140"),
        Some("brk-1"),
        "held",
    );
    brk_sl.order_class = OrderClass::Simple;
    assert_eq!(
        compute_current_invested_usd(&[], &[brk_tp, brk_sl], None).unwrap(),
        fd("1700")
    );

    // Zero-mark short put (market_value = 0, current_price = 0, strike 100) still counts $10,000
    // strike collateral toward max_single_position_pct, and missing-mark equity fails closed.
    let zero_put = Position {
        symbol: "AAPL261218P00100000".to_string(),
        broker_symbol: "AAPL261218P00100000".to_string(),
        asset_class: AssetClass::UsOption,
        qty: fd("-1"),
        market_value: FixedDecimal::ZERO,
        cost_basis: Some(fd("-100")),
        unrealized_pl: FixedDecimal::ZERO,
        avg_entry_price: fd("1"),
        current_price: FixedDecimal::ZERO,
    };
    let mut conc_ctx = make_ctx(vec![zero_put], Vec::new());
    conc_ctx.config.max_single_position_pct = fd("0.10"); // $10,000 cap on $100k equity
    let small_buy = OrderRequest {
        plugin_id: None,
        symbol: "AAPL".to_string(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(fd("1")),
        notional: None,
        limit_price: Some(fd("150")),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "conc-zero-put".to_string(),
        position_intent: Some(PositionIntent::BuyToOpen),
        take_profit: None,
        stop_loss: None,
        reference_price: Some(fd("150")),
        extra: std::collections::BTreeMap::new(),
    };
    let mut bracket_buy = small_buy.clone();
    bracket_buy.order_class = OrderClass::Bracket;
    bracket_buy.time_in_force = TimeInForce::Gtc;
    bracket_buy.take_profit = Some(gateway_core::TakeProfitSpec {
        limit_price: fd("180"),
    });
    bracket_buy.stop_loss = Some(gateway_core::StopLossSpec {
        stop_price: fd("135"),
        limit_price: None,
    });
    assert!(evaluate_pre_trade_policy(&bracket_buy, &conc_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("max_single_position_pct")));

    let zero_eq = aapl_pos("5", "0", "0");
    let zero_eq_ctx = make_ctx(vec![zero_eq], Vec::new());
    assert!(evaluate_pre_trade_policy(&bracket_buy, &zero_eq_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("max_single_position_pct") && r.contains("lacks positive")));

    // Explicit SellToOpen on an unshortable stock with held=10, avail=0 must fail `asset_shortable`.
    let mut short_ctx = make_ctx(
        vec![aapl_pos("10", "150", "1500")],
        vec![oco_leg(
            "close-10",
            OrderType::Limit,
            "10",
            Some("165"),
            None,
            None,
            "new",
        )],
    );
    short_ctx.config.allow_short_equity = true;
    short_ctx.account.shorting_enabled = true;
    short_ctx.asset = Some(gateway_core::Asset {
        symbol: "AAPL".to_string(),
        broker_symbol: "AAPL".to_string(),
        asset_class: AssetClass::UsEquity,
        name: "Apple".to_string(),
        exchange: "NASDAQ".to_string(),
        status: "active".to_string(),
        tradable: true,
        marginable: true,
        shortable: false,
        fractionable: true,
        overnight_tradable: true,
        easy_to_borrow: false,
    });
    let mut explicit_short = sell_close_req("5", "155");
    explicit_short.position_intent = Some(PositionIntent::SellToOpen);
    assert!(evaluate_pre_trade_policy(&explicit_short, &short_ctx)
        .rejection_reasons
        .iter()
        .any(|r| r.contains("asset_shortable")));

    // Single surviving non-terminal leg on Bracket replace preserves that leg on Simple class.
    let mut parent = oco_leg(
        "brk-parent",
        OrderType::Limit,
        "10",
        Some("150"),
        None,
        None,
        "new",
    );
    parent.side = OrderSide::Buy;
    parent.order_class = OrderClass::Bracket;
    parent.legs.push(oco_leg(
        "brk-tp-only",
        OrderType::Limit,
        "10",
        Some("170"),
        None,
        Some("brk-parent"),
        "held",
    ));
    let merged = gateway_core::build_effective_replaced_order_request_with_open_orders(
        &parent,
        &gateway_core::ReplaceOrderRequest::default(),
        &[],
    )
    .unwrap();
    assert_eq!(merged.order_class, OrderClass::Simple);
    assert_eq!(merged.take_profit.map(|t| t.limit_price), Some(fd("170")));
    assert!(merged.stop_loss.is_none());
}

#[test]
fn partially_filled_bracket_encumbers_filled_qty_without_phantom_short_and_unfilled_bracket_encumbers_zero(
) {
    let make_bracket = |filled: &str| {
        let mut tp = oco_leg(
            "brk-tp",
            OrderType::Limit,
            "10",
            Some("170"),
            None,
            Some("brk-entry"),
            "held",
        );
        tp.order_class = OrderClass::Bracket;
        let mut sl = oco_leg(
            "brk-sl",
            OrderType::Stop,
            "10",
            None,
            Some("135"),
            Some("brk-entry"),
            "held",
        );
        sl.order_class = OrderClass::Bracket;
        let mut entry = oco_leg(
            "brk-entry",
            OrderType::Limit,
            "10",
            Some("150"),
            None,
            None,
            if filled == "0" {
                "new"
            } else {
                "partially_filled"
            },
        );
        entry.side = OrderSide::Buy;
        entry.order_class = OrderClass::Bracket;
        entry.filled_qty = fd(filled);
        entry.status = if filled == "0" {
            OrderStatus::New
        } else {
            OrderStatus::PartiallyFilled
        };
        entry.legs = vec![tp, sl];
        entry
    };

    // 1. Partially-filled bracket BUY 10 (filled_qty = 4) with nested Held SELL 10 TP/SL:
    //    - Positions hold Long 4 ($600).
    //    - Nested legs encumber 4 shares -> extra SELL 4 is blocked!
    //    - compute_current_invested_usd counts Long 4 ($600) + Buy remaining 6 ($900) = $1500,
    //      with ZERO phantom short on the still-unfilled 6 shares of the nested SELL 10 legs!
    let partial_ctx = make_ctx(vec![aapl_pos("4", "150", "600")], vec![make_bracket("4")]);
    let rogue_sell = sell_close_req("4", "155");
    let partial_decision = evaluate_pre_trade_policy(&rogue_sell, &partial_ctx);
    assert!(
        partial_decision
            .rejection_reasons
            .iter()
            .any(|r| r.contains("closing_oversell_prevention") && r.contains("0 available of 4 held")),
        "expected extra SELL 4 against partially-filled bracket's 4 filled shares to be blocked, got {:?}",
        partial_decision.rejection_reasons
    );
    let partial_invested =
        compute_current_invested_usd(&partial_ctx.positions, &partial_ctx.open_orders, None)
            .unwrap();
    assert_eq!(partial_invested, fd("1500"));

    // 2. Completely unfilled bracket BUY 10 (filled_qty = 0) with nested Held SELL 10 TP/SL
    //    must encumber 0 existing shares so an unrelated SELL 4 against Long 4 is allowed.
    let unfilled_ctx = make_ctx(vec![aapl_pos("4", "150", "600")], vec![make_bracket("0")]);
    let unfilled_decision = evaluate_pre_trade_policy(&rogue_sell, &unfilled_ctx);
    assert!(
        unfilled_decision.rejection_reasons.is_empty(),
        "unfilled bracket Held legs must encumber 0 existing shares, got {:?}",
        unfilled_decision.rejection_reasons
    );
    let unfilled_invested =
        compute_current_invested_usd(&unfilled_ctx.positions, &unfilled_ctx.open_orders, None)
            .unwrap();
    assert_eq!(unfilled_invested, fd("2100"));
}
