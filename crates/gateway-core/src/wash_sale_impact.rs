//! Deterministic IRC Section 1091 wash-sale disallowed-loss calculation from chronological broker fills.
//!
//! Computes read-only UI telemetry (total disallowed losses, subset still deferred in open
//! replacement lots, and active 30-day cooldown loss total) using fixed-point `FixedDecimal` math.
//! Compiles cleanly on both native and `wasm32-unknown-unknown` targets.

use crate::decimal::FixedDecimal;
use crate::symbol::is_occ_option_symbol;
use crate::types::{AssetClass, Fill, OrderSide};
use crate::wash_sale::{
    classify_symbol_for_wash_sale, parse_utc_timestamp, wash_sale_matches_order, WashSaleCooldown,
    IRS_WASH_SALE_WINDOW_DAYS,
};
use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Single matched IRC Section 1091 wash-sale replacement event (loss slice matched to a separate
/// substantially identical acquisition within `[-30, +30]` US Eastern calendar days).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleDisallowedEvent {
    pub loss_symbol: String,
    pub replacement_symbol: String,
    pub loss_date_et: String,
    pub replacement_date_et: String,
    /// `replacement_date_et - loss_date_et` in calendar days (negative = bought before losing sale).
    pub window_days_offset: i64,
    /// Matched quantity in share equivalents (shares for equities, `contracts * 100` for options).
    pub matched_share_equiv: FixedDecimal,
    /// Positive USD realized loss disallowed/deferred into the replacement lot's cost basis.
    pub disallowed_loss_usd: FixedDecimal,
    /// `true` when the replacement buy lot still holds unclosed shares in the analyzed fill window.
    pub replacement_still_open: bool,
}

/// Aggregated deterministic wash-sale deferral summary rendered in control UIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleImpactSummary {
    pub fills_analyzed: usize,
    pub triggered_count: usize,
    pub total_disallowed_loss_usd: FixedDecimal,
    pub open_deferred_loss_usd: FixedDecimal,
    pub active_cooldown_loss_usd: FixedDecimal,
    pub events: Vec<WashSaleDisallowedEvent>,
}

struct BuyLot {
    fill_id: String,
    order_id: String,
    symbol: String,
    asset_class: AssetClass,
    date_et: NaiveDate,
    remaining_open_se: FixedDecimal,
    remaining_repl_se: FixedDecimal,
}

struct LossSlice {
    origin_buy_idx: usize,
    origin_fill_id: String,
    origin_order_id: String,
    symbol: String,
    underlying: String,
    is_call: bool,
    is_put: bool,
    date_et: NaiveDate,
    remaining_se: FixedDecimal,
    loss_per_se: FixedDecimal,
}

/// Reconstruct triggered `±30`-day wash-sale disallowances from chronological broker fills using
/// FIFO lot matching and one-time replacement share-equivalent allocation.
pub fn compute_wash_sale_impact(
    fills: &[Fill],
    active_cooldowns: &[WashSaleCooldown],
) -> WashSaleImpactSummary {
    struct TimedFill<'a> {
        ts: DateTime<Utc>,
        side_rank: u8,
        fill: &'a Fill,
    }

    let mut ordered: Vec<TimedFill<'_>> = fills
        .iter()
        .filter_map(|f| {
            let ts = parse_utc_timestamp(&f.executed_at_utc)?;
            if !f.qty.is_positive() || !f.price.is_positive() {
                return None;
            }
            let side_rank = match f.side {
                OrderSide::Buy => 0,
                OrderSide::Sell => 1,
            };
            Some(TimedFill { ts, side_rank, fill: f })
        })
        .collect();
    ordered.sort_by(|a, b| {
        a.ts.cmp(&b.ts)
            .then_with(|| a.side_rank.cmp(&b.side_rank))
            .then_with(|| a.fill.id.cmp(&b.fill.id))
    });

    let mut buys: Vec<BuyLot> = Vec::new();
    let mut long_lots: BTreeMap<String, VecDeque<(usize, FixedDecimal, FixedDecimal)>> =
        BTreeMap::new();
    let mut losses: Vec<LossSlice> = Vec::new();

    for item in ordered {
        let f = item.fill;
        let (canonical, underlying, is_call, is_put) = classify_symbol_for_wash_sale(&f.symbol);
        if canonical.is_empty() {
            continue;
        }
        let is_opt = is_call || is_put || is_occ_option_symbol(&canonical);
        let mult = if is_opt { FixedDecimal::HUNDRED } else { FixedDecimal::ONE };
        let Ok(share_equiv) = f.qty.checked_mul(mult) else { continue };
        let date_et = item.ts.with_timezone(&New_York).date_naive();

        match f.side {
            OrderSide::Buy => {
                let buy_idx = buys.len();
                buys.push(BuyLot {
                    fill_id: f.id.clone(),
                    order_id: f.order_id.trim().to_string(),
                    symbol: canonical.clone(),
                    asset_class: if is_opt { AssetClass::UsOption } else { AssetClass::UsEquity },
                    date_et,
                    remaining_open_se: share_equiv,
                    remaining_repl_se: share_equiv,
                });
                long_lots.entry(canonical).or_default().push_back((buy_idx, share_equiv, f.price));
            }
            OrderSide::Sell => {
                let Some(queue) = long_lots.get_mut(&canonical) else { continue };
                let mut rem = share_equiv;
                while rem.is_positive() {
                    let Some((origin_idx, mut lot_se, lot_px)) = queue.pop_front() else { break };
                    let matched = rem.min_val(lot_se);
                    buys[origin_idx].remaining_open_se = buys[origin_idx]
                        .remaining_open_se
                        .checked_sub(matched)
                        .unwrap_or(FixedDecimal::ZERO);
                    if lot_px > f.price {
                        if let Ok(loss_per_se) = lot_px.checked_sub(f.price) {
                            losses.push(LossSlice {
                                origin_buy_idx: origin_idx,
                                origin_fill_id: buys[origin_idx].fill_id.clone(),
                                origin_order_id: buys[origin_idx].order_id.clone(),
                                symbol: canonical.clone(),
                                underlying: underlying.clone(),
                                is_call,
                                is_put,
                                date_et,
                                remaining_se: matched,
                                loss_per_se,
                            });
                        }
                    }
                    rem = rem.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                    lot_se = lot_se.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                    if lot_se.is_positive() {
                        queue.push_front((origin_idx, lot_se, lot_px));
                    }
                }
            }
        }
    }

    let mut events = Vec::new();
    let mut total_disallowed = FixedDecimal::ZERO;
    let mut open_deferred = FixedDecimal::ZERO;

    for loss in &mut losses {
        let probe = WashSaleCooldown {
            symbol: loss.symbol.clone(),
            underlying: loss.underlying.clone(),
            is_call_option: loss.is_call,
            is_put_option: loss.is_put,
            last_loss_date_utc: String::new(),
            loss_date_et: String::new(),
            safe_reentry_date: String::new(),
            realized_loss: FixedDecimal::ZERO,
        };
        for (buy_idx, buy) in buys.iter_mut().enumerate() {
            if !loss.remaining_se.is_positive() {
                break;
            }
            if !buy.remaining_repl_se.is_positive() || buy_idx == loss.origin_buy_idx {
                continue;
            }
            if buy.fill_id == loss.origin_fill_id
                || (!buy.order_id.is_empty() && buy.order_id == loss.origin_order_id)
            {
                continue;
            }
            let offset = (buy.date_et - loss.date_et).num_days();
            if offset.abs() > IRS_WASH_SALE_WINDOW_DAYS {
                continue;
            }
            if !wash_sale_matches_order(&buy.symbol, &buy.asset_class, &probe) {
                continue;
            }
            let matched = loss.remaining_se.min_val(buy.remaining_repl_se);
            let Ok(disallowed) = loss.loss_per_se.checked_mul(matched) else { continue };
            loss.remaining_se = loss.remaining_se.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
            buy.remaining_repl_se =
                buy.remaining_repl_se.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
            let still_open = buy.remaining_open_se.is_positive();
            total_disallowed = total_disallowed.checked_add(disallowed).unwrap_or(total_disallowed);
            if still_open {
                open_deferred = open_deferred.checked_add(disallowed).unwrap_or(open_deferred);
            }
            events.push(WashSaleDisallowedEvent {
                loss_symbol: loss.symbol.clone(),
                replacement_symbol: buy.symbol.clone(),
                loss_date_et: loss.date_et.format("%Y-%m-%d").to_string(),
                replacement_date_et: buy.date_et.format("%Y-%m-%d").to_string(),
                window_days_offset: offset,
                matched_share_equiv: matched,
                disallowed_loss_usd: disallowed,
                replacement_still_open: still_open,
            });
        }
    }

    events.sort_by(|a, b| {
        b.loss_date_et
            .cmp(&a.loss_date_et)
            .then_with(|| b.replacement_date_et.cmp(&a.replacement_date_et))
            .then_with(|| a.loss_symbol.cmp(&b.loss_symbol))
    });

    let active_cooldown_loss_usd = active_cooldowns
        .iter()
        .fold(FixedDecimal::ZERO, |acc, cd| {
            let mag = cd.realized_loss.abs().unwrap_or(FixedDecimal::ZERO);
            acc.checked_add(mag).unwrap_or(acc)
        });

    WashSaleImpactSummary {
        fills_analyzed: fills.len(),
        triggered_count: events.len(),
        total_disallowed_loss_usd: total_disallowed,
        open_deferred_loss_usd: open_deferred,
        active_cooldown_loss_usd,
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn mk_fill(id: &str, order_id: &str, sym: &str, side: OrderSide, qty: &str, px: &str, ts: &str) -> Fill {
        Fill {
            id: id.into(),
            order_id: order_id.into(),
            client_order_id: None,
            plugin_id: "alpaca".into(),
            symbol: sym.into(),
            broker_symbol: sym.into(),
            side,
            qty: fd(qty),
            price: fd(px),
            executed_at_utc: ts.into(),
        }
    }

    #[test]
    fn partial_sale_of_single_order_is_not_wash_sale_but_separate_rebuy_prorates() {
        let fills = vec![
            mk_fill("b1", "ord-1", "SOXL", OrderSide::Buy, "10", "40.00", "2026-11-01T15:00:00Z"),
            mk_fill("b1b", "ord-1", "SOXL", OrderSide::Buy, "10", "40.00", "2026-11-01T15:00:01Z"),
            mk_fill("s1", "ord-2", "SOXL", OrderSide::Sell, "10", "30.00", "2026-11-05T15:00:00Z"),
            mk_fill("b2", "ord-3", "SOXL", OrderSide::Buy, "4", "28.00", "2026-11-08T15:00:00Z"),
            mk_fill("b3", "ord-4", "SOXL", OrderSide::Buy, "6", "29.00", "2026-12-06T15:00:00Z"), // day +31
        ];
        let out = compute_wash_sale_impact(&fills, &[]);
        assert_eq!(out.triggered_count, 1);
        assert_eq!(out.total_disallowed_loss_usd, fd("40"));
        assert_eq!(out.open_deferred_loss_usd, fd("40"));
        assert_eq!(out.events[0].window_days_offset, 3);
        assert!(out.events[0].replacement_still_open);
    }

    #[test]
    fn prebuy_triggers_and_closed_replacement_clears_open_deferred_bucket() {
        let fills = vec![
            mk_fill("b1", "ord-1", "NVDA", OrderSide::Buy, "10", "140.00", "2026-10-01T15:00:00Z"),
            mk_fill("b2", "ord-2", "NVDA", OrderSide::Buy, "10", "135.00", "2026-10-03T15:00:00Z"),
            mk_fill("s1", "ord-3", "NVDA", OrderSide::Sell, "10", "130.00", "2026-10-05T15:00:00Z"),
            mk_fill("s2", "ord-4", "NVDA", OrderSide::Sell, "10", "145.00", "2026-11-20T15:00:00Z"),
        ];
        let out = compute_wash_sale_impact(&fills, &[]);
        assert_eq!(out.triggered_count, 1);
        assert_eq!(out.total_disallowed_loss_usd, fd("100"));
        assert_eq!(out.open_deferred_loss_usd, fd("0"));
        assert_eq!(out.events[0].window_days_offset, -2);
        assert!(!out.events[0].replacement_still_open);
    }

    #[test]
    fn replacement_capacity_is_consumed_once_and_call_option_matches_100_shares() {
        let fills = vec![
            mk_fill("b1", "o1", "SOXL", OrderSide::Buy, "100", "36.00", "2026-08-01T15:00:00Z"),
            mk_fill("b2", "o2", "SOXL", OrderSide::Buy, "100", "40.00", "2026-09-01T15:00:00Z"),
            mk_fill("s1", "o3", "SOXL", OrderSide::Sell, "100", "35.00", "2026-11-03T15:00:00Z"),
            mk_fill("s2", "o4", "SOXL", OrderSide::Sell, "100", "32.00", "2026-11-04T15:00:00Z"),
            mk_fill("c1", "o5", "SOXL261218C00035000", OrderSide::Buy, "1", "4.00", "2026-11-06T15:00:00Z"),
        ];
        let cds = vec![WashSaleCooldown {
            symbol: "SOXL".into(),
            underlying: "SOXL".into(),
            is_call_option: false,
            is_put_option: false,
            last_loss_date_utc: "2026-11-04T15:00:00Z".into(),
            loss_date_et: "2026-11-04".into(),
            safe_reentry_date: "2026-12-05".into(),
            realized_loss: fd("-800"),
        }];
        let out = compute_wash_sale_impact(&fills, &cds);
        assert_eq!(out.triggered_count, 1);
        assert_eq!(out.events[0].matched_share_equiv, fd("100"));
        assert_eq!(out.events[0].replacement_symbol, "SOXL261218C00035000");
        assert_eq!(out.total_disallowed_loss_usd, fd("100"));
        assert_eq!(out.open_deferred_loss_usd, fd("100"));
        assert_eq!(out.active_cooldown_loss_usd, fd("800"));
    }
}
