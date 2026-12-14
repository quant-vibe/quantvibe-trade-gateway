//! Battle-tested US XNYS Market Calendar, canonical broker account scopes, position drift
//! reconciliation, and fail-safe opening-order classifier.
//!
//! Ported directly from QuantVibe's execution reconciliation core (`quant_execution::reconcile`),
//! completely storage-agnostic and WASM-safe for native daemons and Cloudflare Workers.

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
pub use crate::market_hours::{
    infer_us_market_session, is_xnys_session, xnys_close_local_time, ScheduleMode,
};
use crate::symbol::canonicalize_symbol;
use crate::types::{Order, OrderSide, Position, PositionIntent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical `<broker>:<paper|live>:<sha256(UPPER(TRIM(account_id)))>` account scope identifier.
pub fn canonical_account_scope(
    broker: &str,
    account_id: &str,
    is_paper: bool,
) -> Result<String, GatewayError> {
    let clean_broker = broker.trim().to_ascii_lowercase();
    let clean_id = account_id.trim();
    if clean_broker.is_empty() || clean_id.is_empty() {
        return Err(GatewayError::Validation(
            "broker and account_id are required for canonical_account_scope".to_string(),
        ));
    }
    let mode = if is_paper { "paper" } else { "live" };
    let mut hasher = Sha256::new();
    hasher.update(clean_id.to_ascii_uppercase().as_bytes());
    let digest = hex::encode(hasher.finalize());
    Ok(format!("{clean_broker}:{mode}:{digest}"))
}

/// Fail-safe classifier identifying working opening orders (never falsely flagging protective
/// closing/TP/SL orders on held positions!).
pub fn is_open_working_opening_order(order: &Order, positions: Option<&[Position]>) -> bool {
    if order.id.trim().is_empty() || order.status.is_terminal() {
        return false;
    }
    match order.position_intent {
        Some(PositionIntent::BuyToOpen | PositionIntent::SellToOpen) => return true,
        Some(PositionIntent::BuyToClose | PositionIntent::SellToClose) => return false,
        None => {}
    }
    // Fail-safe: if positions cannot be verified, never guess on ambiguous BUY/SELL orders.
    let Some(pos_list) = positions else {
        return false;
    };
    let canon = canonicalize_symbol(&order.symbol);
    let mut held = FixedDecimal::ZERO;
    for p in pos_list {
        if canonicalize_symbol(&p.symbol) == canon {
            held = held.checked_add(p.qty).unwrap_or(held);
        }
    }
    let Some(total_qty) = order.qty else {
        // Fail-safe: unquantified notional-only orders cannot be proven <= held position.
        return order.notional.is_some();
    };
    let remaining = total_qty
        .checked_sub(order.filled_qty)
        .unwrap_or(FixedDecimal::ZERO)
        .max_val(FixedDecimal::ZERO);
    match order.side {
        OrderSide::Buy => {
            !(held.is_negative()
                && held
                    .abs()
                    .map(|short_abs| remaining <= short_abs)
                    .unwrap_or(false))
        }
        OrderSide::Sell => !(held.is_positive() && remaining <= held),
    }
}

/// Position drift item produced by [`reconcile_positions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionDrift {
    pub symbol: String,
    pub expected_qty: FixedDecimal,
    pub broker_qty: FixedDecimal,
    pub delta_qty: FixedDecimal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileSummary {
    pub reconciled: bool,
    pub drifts: Vec<PositionDrift>,
}

/// Compare expected ledger positions against live broker positions canonically across `BRK.B` <-> `BRK-B`.
pub fn reconcile_positions(
    expected_by_symbol: &BTreeMap<String, FixedDecimal>,
    broker_positions: &[Position],
) -> ReconcileSummary {
    let mut exp_canon: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    for (sym, qty) in expected_by_symbol {
        let c = canonicalize_symbol(sym);
        let entry = exp_canon.entry(c).or_insert(FixedDecimal::ZERO);
        *entry = entry.checked_add(*qty).unwrap_or(*entry);
    }

    let mut broker_canon: BTreeMap<String, FixedDecimal> = BTreeMap::new();
    for pos in broker_positions {
        let c = canonicalize_symbol(&pos.symbol);
        let entry = broker_canon.entry(c).or_insert(FixedDecimal::ZERO);
        *entry = entry.checked_add(pos.qty).unwrap_or(*entry);
    }

    let all_syms: BTreeSet<String> = exp_canon
        .keys()
        .chain(broker_canon.keys())
        .cloned()
        .collect();

    let mut drifts = Vec::new();
    for sym in all_syms {
        let e = exp_canon.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        let b = broker_canon.get(&sym).copied().unwrap_or(FixedDecimal::ZERO);
        if e != b {
            drifts.push(PositionDrift {
                symbol: sym,
                expected_qty: e,
                broker_qty: b,
                delta_qty: b.checked_sub(e).unwrap_or(FixedDecimal::ZERO),
            });
        }
    }

    ReconcileSummary {
        reconciled: drifts.is_empty(),
        drifts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AssetClass;
    use chrono::{NaiveDate, NaiveTime};

    #[test]
    fn reconcile_positions_matches_brk_b_canonically() {
        let mut expected = BTreeMap::new();
        expected.insert("BRK-B".to_string(), FixedDecimal::from_i64(10).unwrap());

        let broker = vec![Position {
            symbol: "BRK.B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            qty: FixedDecimal::from_i64(10).unwrap(),
            avg_entry_price: FixedDecimal::from_i64(440).unwrap(),
            current_price: FixedDecimal::from_i64(450).unwrap(),
            market_value: FixedDecimal::from_i64(4500).unwrap(),
            unrealized_pl: FixedDecimal::from_i64(100).unwrap(),
            cost_basis: None,
        }];

        let summary = reconcile_positions(&expected, &broker);
        assert!(summary.reconciled);
        assert!(summary.drifts.is_empty());
    }

    #[test]
    fn xnys_calendar_handles_holidays_and_early_closes() {
        // Christmas Day 2026 -> closed
        assert!(!is_xnys_session(NaiveDate::from_ymd_opt(2026, 12, 25).unwrap()));
        // Black Friday 2026 (Nov 27) -> 13:00 ET early close
        assert_eq!(
            xnys_close_local_time(NaiveDate::from_ymd_opt(2026, 11, 27).unwrap()),
            NaiveTime::from_hms_opt(13, 0, 0)
        );
    }
}
