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
}
