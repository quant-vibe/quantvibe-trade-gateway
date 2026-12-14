//! Deterministic opposite-side wash-trade cross guard (always-ON) and IRS 30-day wash-sale
//! realized-loss cooldown engine (`block` default | `warn` | `off`).
//!
//! Compiles cleanly on both native targets and `wasm32-unknown-unknown` (`--no-default-features`).

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
use crate::symbol::{
    canonical_symbol_eq, canonicalize_symbol, canonicalize_us_share_class_symbol,
    is_occ_option_symbol, option_root_matches_equity, parse_occ_option_symbol,
};
use crate::types::{AssetClass, Fill, Order, OrderRequest, OrderSide, OrderType};
use chrono::{DateTime, Days, NaiveDate, Utc};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// IRS 30-day wash-sale window length in calendar days after the losing sale date.
/// Day 0 = sale date; Days 1..=30 = wash-sale window; Day 31 = first safe re-entry date.
pub const IRS_WASH_SALE_WINDOW_DAYS: i64 = 30;

/// Advisory mode for IRS 30-day wash-sale realized-loss tracking.
///
/// The IRS Section 1091 30-day wash-sale rule is treated strictly as a non-blocking tax-deferral
/// guideline (`Warn` default | `Off`; legacy `Block` values remain accepted for wire compatibility
/// and emit an advisory warning pass instead of rejecting orders). The separate opposite-side
/// wash-trade (self-trade) cross guard stays always-ON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WashSalePolicy {
    /// Legacy wire value; accepted for backwards config compatibility and evaluated as advisory `Warn`.
    Block,
    /// Allow orders while surfacing active 30-day cooldowns as a non-blocking advisory guideline.
    #[default]
    Warn,
    /// UI-only informational tracking: never fed to AI prompts or evaluated during order decisions.
    Info,
    /// Disabled (do not evaluate or display wash-sale cooldown tracking).
    Off,
}

impl WashSalePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Off => "off",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, GatewayError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "off" => Ok(Self::Off),
            other => Err(GatewayError::Validation(format!(
                "invalid wash_sale_policy {other:?}; expected \"block\", \"warn\", \"info\", or \"off\""
            ))),
        }
    }

    /// `true` when advisory wash-sale warnings should run during order evaluation / AI cycles.
    #[inline]
    pub fn surfaces_to_decision(self) -> bool {
        matches!(self, Self::Warn | Self::Block)
    }

    /// `true` when wash-sale cooldowns and tax-impact telemetry should be computed for the UI.
    #[inline]
    pub fn tracks_in_ui(self) -> bool {
        !matches!(self, Self::Off)
    }

    #[inline]
    pub fn strictness_rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Info => 1,
            Self::Warn => 2,
            Self::Block => 3,
        }
    }

    /// Return the stricter of two wash-sale policies (`Block > Warn > Off`).
    #[inline]
    pub fn stricter(self, other: Self) -> Self {
        if self.strictness_rank() >= other.strictness_rank() {
            self
        } else {
            other
        }
    }
}

/// Durable realized-loss close record used to reconstruct 30-day IRS wash-sale cooldowns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleLossEvent {
    /// Canonical symbol closed at a loss (e.g. `NVDA`, `BRK-B`, or OCC `NVDA261218C00140000`).
    pub symbol: String,
    /// Canonical underlying equity symbol (e.g. `NVDA` for both `NVDA` shares and `NVDA` calls).
    pub underlying: String,
    /// `true` when `symbol` is an OCC CALL option, `false` when equity or non-call option.
    #[serde(default)]
    pub is_call_option: bool,
    /// `true` when `symbol` is an OCC PUT option (matches exact OCC contract only).
    #[serde(default)]
    pub is_put_option: bool,
    /// Broker fill ID that realized the loss (for deduplication).
    pub fill_id: String,
    /// RFC-3339 UTC timestamp of the losing closing sell.
    pub loss_executed_at_utc: String,
    /// Strictly negative realized P&L in USD.
    pub realized_pnl: FixedDecimal,
}

/// Active IRS 30-day wash-sale cooldown entry surfaced to policy checks and AI prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WashSaleCooldown {
    pub symbol: String,
    pub underlying: String,
    pub is_call_option: bool,
    pub is_put_option: bool,
    pub last_loss_date_utc: String,
    /// US Eastern (`America/New_York`) calendar date of the losing sale (`YYYY-MM-DD`).
    pub loss_date_et: String,
    /// First US Eastern calendar date safe for re-entry (`loss_date_et + 31 days`, `YYYY-MM-DD`).
    pub safe_reentry_date: String,
    /// Strictly negative realized P&L of the triggering loss sale.
    pub realized_loss: FixedDecimal,
}

pub(crate) fn classify_symbol_for_wash_sale(raw_symbol: &str) -> (String, String, bool, bool) {
    let canonical = canonicalize_symbol(raw_symbol);
    if is_occ_option_symbol(&canonical) {
        if let Ok(parsed) = parse_occ_option_symbol(&canonical) {
            let is_call = parsed.option_type.eq_ignore_ascii_case("CALL");
            let is_put = parsed.option_type.eq_ignore_ascii_case("PUT");
            let underlying = canonicalize_us_share_class_symbol(&parsed.underlying);
            return (canonical, underlying, is_call, is_put);
        }
    }
    let eq = canonicalize_us_share_class_symbol(&canonical);
    (eq.clone(), eq, false, false)
}

pub(crate) fn parse_utc_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(clean) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(d) = NaiveDate::parse_from_str(clean, "%Y-%m-%d") {
        return d
            .and_hms_opt(16, 0, 0)
            .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

/// Reconstruct realized-loss closing sells from chronological broker fills using deterministic
/// FIFO lot matching.
///
/// Handles both US equities (multiplier `1`) and OCC options (multiplier `100`). Profitable or
/// breakeven closes do NOT produce loss events.
pub fn extract_realized_loss_events_from_fills(fills: &[Fill]) -> Vec<WashSaleLossEvent> {
    #[derive(Clone)]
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
            // Process BUYs before SELLs when two fills share an identical timestamp.
            let side_rank = match f.side {
                OrderSide::Buy => 0,
                OrderSide::Sell => 1,
            };
            Some(TimedFill {
                ts,
                side_rank,
                fill: f,
            })
        })
        .collect();

    ordered.sort_by(|a, b| {
        a.ts.cmp(&b.ts)
            .then_with(|| a.side_rank.cmp(&b.side_rank))
            .then_with(|| a.fill.id.cmp(&b.fill.id))
    });

    // FIFO open long lots per exact canonical symbol: (remaining_qty, unit_cost_price)
    let mut long_lots: BTreeMap<String, VecDeque<(FixedDecimal, FixedDecimal)>> = BTreeMap::new();
    let mut losses = Vec::new();

    for item in ordered {
        let f = item.fill;
        let (canonical, underlying, is_call, is_put) = classify_symbol_for_wash_sale(&f.symbol);
        if canonical.is_empty() {
            continue;
        }
        let mult = if is_call || is_put || is_occ_option_symbol(&canonical) {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };

        match f.side {
            OrderSide::Buy => {
                long_lots
                    .entry(canonical)
                    .or_default()
                    .push_back((f.qty, f.price));
            }
            OrderSide::Sell => {
                let Some(queue) = long_lots.get_mut(&canonical) else {
                    continue;
                };
                let mut rem = f.qty;
                let mut realized = FixedDecimal::ZERO;
                let mut matched_any = false;

                while rem.is_positive() {
                    let Some((mut lot_qty, lot_px)) = queue.pop_front() else {
                        break;
                    };
                    let matched = rem.min_val(lot_qty);
                    matched_any = true;
                    if let Ok(diff) = f.price.checked_sub(lot_px) {
                        if let Ok(pnl_unit) = diff.checked_mul(matched) {
                            if let Ok(pnl_usd) = pnl_unit.checked_mul(mult) {
                                realized = realized.checked_add(pnl_usd).unwrap_or(realized);
                            }
                        }
                    }
                    rem = rem.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                    lot_qty = lot_qty.checked_sub(matched).unwrap_or(FixedDecimal::ZERO);
                    if lot_qty.is_positive() {
                        queue.push_front((lot_qty, lot_px));
                    }
                }

                if matched_any && realized.is_negative() {
                    losses.push(WashSaleLossEvent {
                        symbol: canonical,
                        underlying,
                        is_call_option: is_call,
                        is_put_option: is_put,
                        fill_id: f.id.clone(),
                        loss_executed_at_utc: item.ts.to_rfc3339(),
                        realized_pnl: realized,
                    });
                }
            }
        }
    }

    losses
}

/// Reconstruct active IRS 30-day wash-sale cooldowns from broker fill history + optional persisted
/// loss events as of `now_utc`.
///
/// Any loss closed on US Eastern calendar date `sale_date_et` stays active while
/// `0 <= (today_et - sale_date_et).num_days() <= 30`; day 31 (`sale_date_et + 31 days`) is the
/// first safe re-entry date.
pub fn reconstruct_wash_sale_cooldowns(
    fills: &[Fill],
    persisted_losses: &[WashSaleLossEvent],
    now_utc: DateTime<Utc>,
) -> Vec<WashSaleCooldown> {
    let mut combined = extract_realized_loss_events_from_fills(fills);
    combined.extend(persisted_losses.iter().cloned());

    type CooldownKey = (String, String, bool, bool);
    let today_et = now_utc.with_timezone(&New_York).date_naive();
    let mut latest_by_key: BTreeMap<CooldownKey, (DateTime<Utc>, WashSaleCooldown)> =
        BTreeMap::new();

    for ev in combined {
        if !ev.realized_pnl.is_negative() {
            continue;
        }
        let Some(loss_dt) = parse_utc_timestamp(&ev.loss_executed_at_utc) else {
            continue;
        };
        if loss_dt > now_utc {
            continue;
        }
        let sale_date_et = loss_dt.with_timezone(&New_York).date_naive();
        let days_elapsed = (today_et - sale_date_et).num_days();
        if !(0..=IRS_WASH_SALE_WINDOW_DAYS).contains(&days_elapsed) {
            continue;
        }
        let safe_reentry = sale_date_et
            .checked_add_days(Days::new((IRS_WASH_SALE_WINDOW_DAYS + 1) as u64))
            .unwrap_or(sale_date_et);

        let (sym, underlying, is_call, is_put) = classify_symbol_for_wash_sale(&ev.symbol);
        if sym.is_empty() {
            continue;
        }
        let key = (sym.clone(), underlying.clone(), is_call, is_put);
        let cooldown = WashSaleCooldown {
            symbol: sym,
            underlying,
            is_call_option: is_call,
            is_put_option: is_put,
            last_loss_date_utc: loss_dt.to_rfc3339(),
            loss_date_et: sale_date_et.format("%Y-%m-%d").to_string(),
            safe_reentry_date: safe_reentry.format("%Y-%m-%d").to_string(),
            realized_loss: ev.realized_pnl,
        };

        match latest_by_key.get(&key) {
            Some((prev_dt, _)) if *prev_dt >= loss_dt => {}
            _ => {
                latest_by_key.insert(key, (loss_dt, cooldown));
            }
        }
    }

    latest_by_key.into_values().map(|(_, c)| c).collect()
}

/// Returns `true` when an opening `BUY` / `BUY_TO_OPEN` on `(order_symbol, order_asset_class)`
/// triggers an IRS Section 1091 wash sale against `cooldown`.
///
/// Matches:
/// 1. Exact canonical symbol (`BRK.B == BRK-B`, exact OCC option contract).
/// 2. Underlying equity <-> CALL option equivalence (buying shares or calls on the same underlying
///    within 30 days of closing shares or calls on that underlying at a loss).
pub fn wash_sale_matches_order(
    order_symbol: &str,
    order_asset_class: &AssetClass,
    cooldown: &WashSaleCooldown,
) -> bool {
    if canonical_symbol_eq(order_symbol, &cooldown.symbol) {
        return true;
    }

    let (ord_sym, ord_underlying, ord_is_call, ord_is_put) =
        classify_symbol_for_wash_sale(order_symbol);
    let order_is_equity =
        *order_asset_class == AssetClass::UsEquity && !ord_is_call && !ord_is_put;
    let order_is_call = ord_is_call;

    let loss_is_equity = !cooldown.is_call_option && !cooldown.is_put_option;
    let loss_is_call = cooldown.is_call_option;

    if (order_is_equity || order_is_call) && (loss_is_equity || loss_is_call) {
        if canonical_symbol_eq(&ord_underlying, &cooldown.underlying) {
            return true;
        }
        if is_occ_option_symbol(&ord_sym)
            && option_root_matches_equity(&ord_sym, &cooldown.underlying)
        {
            return true;
        }
        if is_occ_option_symbol(&cooldown.symbol)
            && option_root_matches_equity(&cooldown.symbol, &ord_underlying)
        {
            return true;
        }
    }

    false
}

fn collect_open_orders_recursive<'a>(
    orders: &'a [Order],
    exclude: Option<&str>,
    out: &mut Vec<&'a Order>,
) {
    for ord in orders {
        if exclude.is_some_and(|ex| {
            ord.id.trim() == ex || ord.parent_order_id.as_deref().map(str::trim) == Some(ex)
        }) {
            continue;
        }
        if !ord.status.is_terminal() {
            out.push(ord);
        }
        if !ord.legs.is_empty() {
            collect_open_orders_recursive(&ord.legs, exclude, out);
        }
    }
}

/// Always-ON opposite-side wash-trade cross guard.
///
/// Inspects ALL active (non-terminal) broker open orders (including nested bracket/OCO legs) for
/// the same canonical symbol (and exact OCC option contract). Fails closed with a descriptive
/// reason whenever submitting `order` would cross or risk self-matching an opposite-side resting
/// order:
/// - New `BUY` limit >= resting `SELL` limit -> CONFLICT
/// - New `SELL` limit <= resting `BUY` limit -> CONFLICT
/// - Market / Stop / StopLimit / TrailingStop on EITHER side when an opposite-side resting order
///   exists -> CONFLICT
pub fn check_opposite_side_wash_trade_conflict(
    order: &OrderRequest,
    open_orders: &[Order],
    exclude_order_id: Option<&str>,
) -> Option<String> {
    if open_orders.is_empty() {
        return None;
    }
    let exclude = exclude_order_id.map(str::trim).filter(|s| !s.is_empty());
    let mut active = Vec::new();
    collect_open_orders_recursive(open_orders, exclude, &mut active);

    for open in active {
        if !canonical_symbol_eq(&open.symbol, &order.symbol) {
            continue;
        }
        if open.side == order.side {
            continue;
        }

        // Market / Stop / StopLimit / TrailingStop on either side conflicts with any opposite resting order.
        if order.order_type != OrderType::Limit || open.order_type != OrderType::Limit {
            return Some(format!(
                "new {} {} order on {} conflicts with resting opposite-side {} {} order {} (cancel conflicting order first to avoid broker wash-trade rejection)",
                order.side.as_str(),
                order.order_type.as_str(),
                canonicalize_symbol(&order.symbol),
                open.side.as_str(),
                open.order_type.as_str(),
                open.id
            ));
        }

        match (order.side, order.limit_price, open.limit_price) {
            (OrderSide::Buy, Some(buy_px), Some(sell_px)) if buy_px >= sell_px => {
                return Some(format!(
                    "new BUY limit ({buy_px}) on {} crosses/matches resting SELL limit ({sell_px}) on order {} (wash-trade cross conflict)",
                    canonicalize_symbol(&order.symbol),
                    open.id
                ));
            }
            (OrderSide::Sell, Some(sell_px), Some(buy_px)) if sell_px <= buy_px => {
                return Some(format!(
                    "new SELL limit ({sell_px}) on {} crosses/matches resting BUY limit ({buy_px}) on order {} (wash-trade cross conflict)",
                    canonicalize_symbol(&order.symbol),
                    open.id
                ));
            }
            (_, None, _) | (_, _, None) => {
                return Some(format!(
                    "new {} limit on {} conflicts with resting opposite-side {} order {} with unspecified limit price",
                    order.side.as_str(),
                    canonicalize_symbol(&order.symbol),
                    open.side.as_str(),
                    open.id
                ));
            }
            _ => {}
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{OrderClass, OrderStatus, TimeInForce};
    use chrono::TimeZone;
    use std::collections::BTreeMap;

    fn fd(s: &str) -> FixedDecimal {
        FixedDecimal::from_str_exact(s).unwrap()
    }

    fn mk_fill(id: &str, sym: &str, side: OrderSide, qty: &str, px: &str, ts: &str) -> Fill {
        Fill {
            id: id.to_string(),
            order_id: format!("ord-{id}"),
            client_order_id: None,
            plugin_id: "alpaca".to_string(),
            symbol: sym.to_string(),
            broker_symbol: sym.to_string(),
            side,
            qty: fd(qty),
            price: fd(px),
            executed_at_utc: ts.to_string(),
        }
    }

    fn mk_open(id: &str, sym: &str, side: OrderSide, ot: OrderType, lp: Option<&str>) -> Order {
        Order {
            id: id.to_string(),
            client_order_id: format!("cid-{id}"),
            plugin_id: "alpaca".to_string(),
            symbol: sym.to_string(),
            broker_symbol: sym.to_string(),
            asset_class: AssetClass::UsEquity,
            side,
            order_type: ot,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Gtc,
            qty: Some(fd("10")),
            notional: None,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: lp.map(fd),
            stop_price: None,
            extended_hours: false,
            status: OrderStatus::Submitted,
            raw_status: "new".to_string(),
            position_intent: None,
            submitted_at_utc: None,
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        }
    }

    fn mk_req(sym: &str, side: OrderSide, ot: OrderType, lp: Option<&str>) -> OrderRequest {
        OrderRequest {
            plugin_id: None,
            symbol: sym.to_string(),
            asset_class: Some(AssetClass::UsEquity),
            side,
            order_type: ot,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(fd("5")),
            notional: None,
            limit_price: lp.map(fd),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: "req-1".to_string(),
            position_intent: None,
            take_profit: None,
            stop_loss: None,
            reference_price: lp.map(fd),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn wash_sale_policy_defaults_to_warn_and_strictness_orders() {
        assert_eq!(WashSalePolicy::default(), WashSalePolicy::Warn);
        assert_eq!(
            WashSalePolicy::Warn.stricter(WashSalePolicy::Block),
            WashSalePolicy::Block
        );
        assert_eq!(
            WashSalePolicy::Off.stricter(WashSalePolicy::Info),
            WashSalePolicy::Info
        );
        assert_eq!(
            WashSalePolicy::Info.stricter(WashSalePolicy::Warn),
            WashSalePolicy::Warn
        );
        assert!(!WashSalePolicy::Info.surfaces_to_decision());
        assert!(WashSalePolicy::Info.tracks_in_ui());
        assert!(WashSalePolicy::parse_str("invalid").is_err());
    }

    #[test]
    fn fifo_wash_sale_reconstruction_window_and_call_equivalence() {
        let fills = vec![
            mk_fill("f1", "NVDA", OrderSide::Buy, "10", "140.00", "2026-06-01T14:00:00Z"),
            mk_fill("f2", "NVDA", OrderSide::Sell, "10", "130.00", "2026-06-02T15:00:00Z"),
            // Profitable AAPL close MUST NOT trigger cooldown!
            mk_fill("f3", "AAPL", OrderSide::Buy, "10", "200.00", "2026-06-01T14:00:00Z"),
            mk_fill("f4", "AAPL", OrderSide::Sell, "10", "215.00", "2026-06-02T15:00:00Z"),
        ];

        // T + 10 days -> NVDA cooldown active (matches NVDA equity AND NVDA call option!)
        let t_plus_10 = Utc.with_ymd_and_hms(2026, 6, 12, 15, 0, 0).unwrap();
        let active = reconstruct_wash_sale_cooldowns(&fills, &[], t_plus_10);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].symbol, "NVDA");
        assert_eq!(active[0].loss_date_et, "2026-06-02");
        assert_eq!(active[0].safe_reentry_date, "2026-07-03");
        assert!(wash_sale_matches_order("NVDA", &AssetClass::UsEquity, &active[0]));
        assert!(wash_sale_matches_order(
            "NVDA261218C00150000",
            &AssetClass::UsOption,
            &active[0]
        ));
        // Put option is NOT substantially identical to acquiring stock
        assert!(!wash_sale_matches_order(
            "NVDA261218P00120000",
            &AssetClass::UsOption,
            &active[0]
        ));
        assert!(!wash_sale_matches_order("AAPL", &AssetClass::UsEquity, &active[0]));

        // T + 30 days -> still active
        let t_plus_30 = Utc.with_ymd_and_hms(2026, 7, 2, 15, 0, 0).unwrap();
        assert_eq!(reconstruct_wash_sale_cooldowns(&fills, &[], t_plus_30).len(), 1);

        // T + 31 days -> unlocked!
        let t_plus_31 = Utc.with_ymd_and_hms(2026, 7, 3, 15, 0, 0).unwrap();
        assert!(reconstruct_wash_sale_cooldowns(&fills, &[], t_plus_31).is_empty());
    }

    #[test]
    fn opposite_side_wash_trade_cross_guard_blocks_crosses_and_allows_non_crossing_limits() {
        let resting_sell = mk_open("s1", "NVDA", OrderSide::Sell, OrderType::Limit, Some("150.00"));
        let resting_buy = mk_open("b1", "MSFT", OrderSide::Buy, OrderType::Limit, Some("400.00"));

        // BUY limit 150.00 matches resting SELL 150.00 -> blocked
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("NVDA", OrderSide::Buy, OrderType::Limit, Some("150.00")),
            std::slice::from_ref(&resting_sell),
            None
        )
        .is_some());
        // BUY limit 151.00 exceeds resting SELL 150.00 -> blocked
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("NVDA", OrderSide::Buy, OrderType::Limit, Some("151.00")),
            std::slice::from_ref(&resting_sell),
            None
        )
        .is_some());
        // BUY limit 145.00 strictly below resting SELL 150.00 -> allowed
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("NVDA", OrderSide::Buy, OrderType::Limit, Some("145.00")),
            std::slice::from_ref(&resting_sell),
            None
        )
        .is_none());
        // Market BUY vs resting SELL -> blocked
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("NVDA", OrderSide::Buy, OrderType::Market, None),
            &[resting_sell],
            None
        )
        .is_some());
        // SELL limit 399.00 crosses resting BUY 400.00 -> blocked
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("MSFT", OrderSide::Sell, OrderType::Limit, Some("399.00")),
            std::slice::from_ref(&resting_buy),
            None
        )
        .is_some());
        // SELL limit 410.00 strictly above resting BUY 400.00 -> allowed
        assert!(check_opposite_side_wash_trade_conflict(
            &mk_req("MSFT", OrderSide::Sell, OrderType::Limit, Some("410.00")),
            &[resting_buy],
            None
        )
        .is_none());
    }
}
