//! Deterministic fixed-point (`10^-9`) Software-OCO exit monitor engine.
//!
//! Ported from QuantVibe's battle-tested execution OCO engine (`quant_execution::oco`), decoupled
//! from SQLite so it compiles cleanly on BOTH native servers and `wasm32-unknown-unknown`
//! (Cloudflare Workers / Queues).

use crate::decimal::{FixedDecimal, NANOS_PER_UNIT};
use crate::symbol::canonicalize_symbol;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum tolerated forward clock skew for live quote timestamps (5 seconds).
pub const MAX_FUTURE_QUOTE_SKEW_MS: i64 = 5_000;

/// Maximum elapsed time between two consecutive overnight stop-breach quotes (10 minutes).
pub const MAX_OVERNIGHT_STOP_CONFIRM_AGE_SECS: i64 = 600;

/// OPRA Penny Interval Program ETFs that trade in $0.01 increments at all price levels.
pub fn is_penny_all_prices_option_symbol(symbol: &str) -> bool {
    matches!(
        symbol.trim().to_ascii_uppercase().as_str(),
        "SPY" | "QQQ" | "IWM"
    )
}

/// Canonical OPRA tick step-up (`$0.01` -> `$0.05` at/above `$3.00` unless SPY/QQQ/IWM or override).
pub fn effective_option_tick_nanos(
    base_tick: i128,
    asset_class_lower: &str,
    symbol: &str,
    price_nanos: i128,
    quote_mid_nanos: i128,
    penny_pilot_override: Option<bool>,
) -> i128 {
    let mut tick = if base_tick > 0 { base_tick } else { 10_000_000 };
    if (asset_class_lower == "option" || asset_class_lower == "us_option") && tick == 10_000_000 {
        let penny_all =
            penny_pilot_override.unwrap_or_else(|| is_penny_all_prices_option_symbol(symbol));
        if !penny_all && (price_nanos >= 3 * NANOS_PER_UNIT || quote_mid_nanos >= 3 * NANOS_PER_UNIT)
        {
            tick = 50_000_000;
        }
    }
    tick
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcoMarketSession {
    Unspecified,
    Regular,
    PreMarket,
    AfterHours,
    Overnight,
    MaintenanceBreak,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OvernightStopMode {
    RthOnly,
    SyntheticStopLimit23h,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcoActionKind {
    ArmTakeProfit,
    TriggerProtectiveStop,
    RecordOvernightStopHit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcoQuote {
    pub bid: FixedDecimal,
    pub ask: FixedDecimal,
    pub mid: Option<FixedDecimal>,
    pub quoted_at_epoch_ms: Option<i64>,
}

/// Input OCO exit monitor specification (storage-agnostic, WASM-safe).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcoMonitorSpec {
    pub monitor_id: String,
    pub portfolio_id: String,
    pub symbol: String,
    pub asset_class: String,
    pub exit_side: String,
    pub quantity: FixedDecimal,
    pub take_profit_price: Option<FixedDecimal>,
    pub stop_loss_price: Option<FixedDecimal>,
    pub stop_limit_price: Option<FixedDecimal>,
    pub active_tp_broker_order_id: String,
    pub active_tp_client_order_id: String,
    /// Previous consecutive overnight stop-breach hits (from KV/SQLite/D1).
    pub prev_overnight_hits: i64,
    pub prev_overnight_quote_ts_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcoRecommendedAction {
    pub action: OcoActionKind,
    pub monitor_id: String,
    pub portfolio_id: String,
    pub symbol: String,
    pub asset_class: String,
    pub exit_side: String,
    pub exit_tif: String,
    pub extended_hours: bool,
    pub quantity: FixedDecimal,
    pub limit_price: FixedDecimal,
    pub cancel_tp_broker_order_id_first: String,
    pub cancel_tp_client_order_id_first: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOvernightStopConfirmation {
    pub monitor_id: String,
    pub portfolio_id: String,
    pub symbol: String,
    pub observed_mid: FixedDecimal,
    pub stop_loss: FixedDecimal,
    pub quote_ts_unix: i64,
    pub consecutive_hits: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcoScanOutput {
    pub actions: Vec<OcoRecommendedAction>,
    pub pending_stop_confirmations: Vec<PendingOvernightStopConfirmation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcoScanConfig {
    pub tick_nanos: i128,
    pub now_epoch_ms: i64,
    pub require_quote_timestamp: bool,
    pub max_quote_age_seconds_equity: i64,
    pub max_quote_age_seconds_option: i64,
    pub max_spread_pct_equity_nanos: i128,
    pub max_spread_pct_option_nanos: i128,
    pub max_limit_deviation_pct_equity_nanos: i128,
    pub max_limit_deviation_pct_option_nanos: i128,
    pub max_marketable_slippage_bps_equity: i128,
    pub max_marketable_slippage_bps_option: i128,
    pub max_quote_age_seconds_overnight: i64,
    pub max_spread_pct_overnight_nanos: i128,
    pub max_limit_deviation_pct_overnight_nanos: i128,
    pub max_marketable_slippage_bps_overnight: i128,
    pub market_session: OcoMarketSession,
    pub overnight_stop_mode: OvernightStopMode,
    pub emit_confirmation_actions: bool,
}

impl OcoScanConfig {
    pub fn default_for_tick(
        tick_nanos: i128,
        now_epoch_ms: i64,
        require_quote_timestamp: bool,
    ) -> Self {
        Self {
            tick_nanos,
            now_epoch_ms,
            require_quote_timestamp,
            max_quote_age_seconds_equity: 30,
            max_quote_age_seconds_option: 60,
            max_spread_pct_equity_nanos: 20_000_000,
            max_spread_pct_option_nanos: 150_000_000,
            max_limit_deviation_pct_equity_nanos: 20_000_000,
            max_limit_deviation_pct_option_nanos: 100_000_000,
            max_marketable_slippage_bps_equity: 25,
            max_marketable_slippage_bps_option: 200,
            max_quote_age_seconds_overnight: 90,
            max_spread_pct_overnight_nanos: 35_000_000,
            max_limit_deviation_pct_overnight_nanos: 30_000_000,
            max_marketable_slippage_bps_overnight: 50,
            market_session: OcoMarketSession::Regular,
            overnight_stop_mode: OvernightStopMode::RthOnly,
            emit_confirmation_actions: false,
        }
    }
}

/// Overflow-safe quote usability check for Software-OCO monitoring.
#[allow(clippy::too_many_arguments)]
pub fn is_live_quote_usable_for_oco(
    bid: i128,
    ask: i128,
    mid: Option<i128>,
    quoted_at_epoch_ms: Option<i64>,
    now_epoch_ms: i64,
    require_quote_timestamp: bool,
    max_quote_age_seconds: i64,
    max_spread_nanos: i128,
) -> Option<i128> {
    if bid <= 0 || ask <= 0 || ask < bid {
        return None;
    }
    let eff_mid = match mid {
        Some(m) if m > 0 => m,
        Some(_) => return None,
        None => bid.checked_add((ask - bid) / 2)?,
    };
    if eff_mid <= 0 {
        return None;
    }

    match quoted_at_epoch_ms {
        Some(q_ms) => {
            if q_ms > now_epoch_ms.saturating_add(MAX_FUTURE_QUOTE_SKEW_MS) {
                return None;
            }
            let age_ms = now_epoch_ms.saturating_sub(q_ms);
            if max_quote_age_seconds > 0 && age_ms > max_quote_age_seconds.saturating_mul(1000) {
                return None;
            }
        }
        None if require_quote_timestamp => return None,
        None => {}
    }

    if max_spread_nanos > 0 {
        let spread = ask.checked_sub(bid)?;
        let lhs = spread.checked_mul(NANOS_PER_UNIT)?;
        let rhs = max_spread_nanos.checked_mul(eff_mid)?;
        if lhs > rhs {
            return None;
        }
    }
    Some(eff_mid)
}

fn is_buy_side(side: &str) -> bool {
    matches!(
        side.trim().to_ascii_uppercase().as_str(),
        "BUY" | "COVER" | "BUY_TO_OPEN" | "BUY_TO_CLOSE"
    )
}

fn quantize_down(val: i128, tick: i128) -> i128 {
    if tick <= 0 {
        return val;
    }
    (val / tick) * tick
}

fn quantize_ceiling(val: i128, tick: i128) -> i128 {
    if tick <= 0 {
        return val;
    }
    let rem = val % tick;
    if rem == 0 {
        val
    } else if val > 0 {
        val.saturating_add(tick - rem)
    } else {
        val - rem
    }
}

/// Compute a tick-aligned, slippage- and deviation-bounded protective exit limit price (`10^-9`).
#[allow(clippy::too_many_arguments)]
pub fn compute_bounded_exit_limit(
    exit_side: &str,
    asset_class_lower: &str,
    symbol: &str,
    bid: i128,
    ask: i128,
    mid: i128,
    base_tick: i128,
    slippage_bps: i128,
    max_dev_nanos: i128,
    explicit_stop_limit: Option<i128>,
) -> Option<i128> {
    let buy = is_buy_side(exit_side);
    let slip_num = 10_000_i128;
    let raw_target = if buy {
        ask.checked_mul(slip_num.checked_add(slippage_bps)?)? / slip_num
    } else {
        bid.checked_mul(slip_num.checked_sub(slippage_bps)?.max(1))? / slip_num
    };

    let dev_bound = if max_dev_nanos > 0 {
        let delta = mid.checked_mul(max_dev_nanos)? / NANOS_PER_UNIT;
        if buy {
            mid.checked_add(delta)?
        } else {
            mid.checked_sub(delta)?.max(1)
        }
    } else {
        raw_target
    };

    let mut bounded = if buy {
        raw_target.min(dev_bound)
    } else {
        raw_target.max(dev_bound)
    };

    if let Some(sl_lim) = explicit_stop_limit.filter(|&v| v > 0) {
        bounded = if buy {
            bounded.min(sl_lim)
        } else {
            bounded.max(sl_lim)
        };
    }

    let tick = effective_option_tick_nanos(
        base_tick,
        asset_class_lower,
        symbol,
        bounded,
        mid,
        None,
    );
    let quantized = if buy {
        quantize_down(bounded, tick)
    } else {
        quantize_ceiling(bounded, tick)
    };
    if quantized > 0 {
        Some(quantized)
    } else {
        None
    }
}

/// Pure, deterministic Software-OCO monitor evaluation (storage-agnostic & WASM-safe).
///
/// Matches quotes canonically across `BRK.B` <-> `BRK-B` and enforces whole-share extended-hours
/// truncation and 2-quote overnight confirmation.
pub fn evaluate_oco_monitors(
    monitors: &[OcoMonitorSpec],
    quotes: &BTreeMap<String, OcoQuote>,
    config: &OcoScanConfig,
) -> OcoScanOutput {
    let base_tick = if config.tick_nanos > 0 {
        config.tick_nanos
    } else {
        10_000_000
    };
    let mut actions = Vec::new();
    let mut pending_stop_confirmations = Vec::new();

    for m in monitors {
        let ac_lower = m.asset_class.trim().to_ascii_lowercase();
        let is_option = matches!(ac_lower.as_str(), "option" | "us_option");
        let is_crypto = ac_lower == "crypto";

        if !is_crypto {
            if is_option {
                if !matches!(
                    config.market_session,
                    OcoMarketSession::Unspecified | OcoMarketSession::Regular
                ) {
                    continue;
                }
            } else if matches!(
                config.market_session,
                OcoMarketSession::MaintenanceBreak | OcoMarketSession::Closed
            ) {
                continue;
            }
        }

        let canon_sym = canonicalize_symbol(&m.symbol);
        let quote_opt = quotes.get(&m.symbol).or_else(|| {
            quotes.get(&canon_sym).or_else(|| {
                quotes
                    .iter()
                    .find(|(k, _)| canonicalize_symbol(k) == canon_sym)
                    .map(|(_, v)| v)
            })
        });
        let Some(q) = quote_opt else { continue };

        let is_overnight_eq = !is_option && !is_crypto && config.market_session == OcoMarketSession::Overnight;
        let eq_extended = !is_option
            && !is_crypto
            && matches!(
                config.market_session,
                OcoMarketSession::PreMarket
                    | OcoMarketSession::AfterHours
                    | OcoMarketSession::Overnight
            );

        let max_age = if is_option {
            config.max_quote_age_seconds_option
        } else if is_overnight_eq {
            config.max_quote_age_seconds_overnight
        } else {
            config.max_quote_age_seconds_equity
        };
        let max_spread = if is_option {
            config.max_spread_pct_option_nanos
        } else if is_overnight_eq {
            config.max_spread_pct_overnight_nanos
        } else {
            config.max_spread_pct_equity_nanos
        };

        let Some(mid) = is_live_quote_usable_for_oco(
            q.bid.scaled_nanos(),
            q.ask.scaled_nanos(),
            q.mid.map(FixedDecimal::scaled_nanos),
            q.quoted_at_epoch_ms,
            config.now_epoch_ms,
            config.require_quote_timestamp,
            max_age,
            max_spread,
        ) else {
            continue;
        };

        let mut qty_nanos = m.quantity.scaled_nanos();
        if qty_nanos <= 0 {
            continue;
        }
        if eq_extended && qty_nanos % NANOS_PER_UNIT != 0 {
            let whole = (qty_nanos / NANOS_PER_UNIT) * NANOS_PER_UNIT;
            if whole < NANOS_PER_UNIT {
                continue;
            }
            qty_nanos = whole;
        }
        let qty = FixedDecimal::from_scaled_nanos(qty_nanos);
        let exit_tif = if is_crypto { "GTC" } else { "DAY" }.to_string();
        let buy_close = is_buy_side(&m.exit_side);

        let sl_nanos = m
            .stop_loss_price
            .map(FixedDecimal::scaled_nanos)
            .filter(|&v| v > 0)
            .unwrap_or(0);
        let stop_hit = sl_nanos > 0 && if buy_close { mid >= sl_nanos } else { mid <= sl_nanos };

        if stop_hit {
            if eq_extended {
                if config.overnight_stop_mode == OvernightStopMode::RthOnly {
                    continue;
                }
                let q_ts_sec = q
                    .quoted_at_epoch_ms
                    .unwrap_or(config.now_epoch_ms)
                    .div_euclid(1000);
                let hits = if m.prev_overnight_hits > 0
                    && q_ts_sec > m.prev_overnight_quote_ts_unix
                    && q_ts_sec.saturating_sub(m.prev_overnight_quote_ts_unix)
                        <= MAX_OVERNIGHT_STOP_CONFIRM_AGE_SECS
                {
                    m.prev_overnight_hits.saturating_add(1)
                } else {
                    1
                };
                if hits < 2 {
                    pending_stop_confirmations.push(PendingOvernightStopConfirmation {
                        monitor_id: m.monitor_id.clone(),
                        portfolio_id: m.portfolio_id.clone(),
                        symbol: canon_sym.clone(),
                        observed_mid: FixedDecimal::from_scaled_nanos(mid),
                        stop_loss: FixedDecimal::from_scaled_nanos(sl_nanos),
                        quote_ts_unix: q_ts_sec,
                        consecutive_hits: hits,
                    });
                    if config.emit_confirmation_actions {
                        actions.push(OcoRecommendedAction {
                            action: OcoActionKind::RecordOvernightStopHit,
                            monitor_id: m.monitor_id.clone(),
                            portfolio_id: m.portfolio_id.clone(),
                            symbol: canon_sym,
                            asset_class: ac_lower,
                            exit_side: m.exit_side.clone(),
                            exit_tif,
                            extended_hours: eq_extended,
                            quantity: qty,
                            limit_price: FixedDecimal::from_scaled_nanos(mid),
                            cancel_tp_broker_order_id_first: String::new(),
                            cancel_tp_client_order_id_first: String::new(),
                            reason: format!(
                                "Extended-hours stop breach confirmation {hits}/2 at mid {}",
                                FixedDecimal::from_scaled_nanos(mid)
                            ),
                        });
                    }
                    continue;
                }
            }

            let bps = if is_option {
                config.max_marketable_slippage_bps_option
            } else if is_overnight_eq {
                config.max_marketable_slippage_bps_overnight
            } else {
                config.max_marketable_slippage_bps_equity
            };
            let max_dev = if is_option {
                config.max_limit_deviation_pct_option_nanos
            } else if is_overnight_eq {
                config.max_limit_deviation_pct_overnight_nanos
            } else {
                config.max_limit_deviation_pct_equity_nanos
            };

            let Some(bounded) = compute_bounded_exit_limit(
                &m.exit_side,
                &ac_lower,
                &canon_sym,
                q.bid.scaled_nanos(),
                q.ask.scaled_nanos(),
                mid,
                base_tick,
                bps,
                max_dev,
                m.stop_limit_price.map(FixedDecimal::scaled_nanos),
            ) else {
                continue;
            };

            actions.push(OcoRecommendedAction {
                action: OcoActionKind::TriggerProtectiveStop,
                monitor_id: m.monitor_id.clone(),
                portfolio_id: m.portfolio_id.clone(),
                symbol: canon_sym,
                asset_class: ac_lower,
                exit_side: m.exit_side.clone(),
                exit_tif,
                extended_hours: eq_extended,
                quantity: qty,
                limit_price: FixedDecimal::from_scaled_nanos(bounded),
                cancel_tp_broker_order_id_first: m.active_tp_broker_order_id.trim().to_string(),
                cancel_tp_client_order_id_first: m.active_tp_client_order_id.trim().to_string(),
                reason: format!(
                    "Live mid {} breached stop_loss {}",
                    FixedDecimal::from_scaled_nanos(mid),
                    FixedDecimal::from_scaled_nanos(sl_nanos)
                ),
            });
            continue;
        }

        // Arm resting Take-Profit limit order if not yet active.
        if let Some(tp_dec) = m.take_profit_price.filter(|v| v.is_positive()) {
            if m.active_tp_broker_order_id.trim().is_empty()
                && m.active_tp_client_order_id.trim().is_empty()
            {
                let tp_tick = effective_option_tick_nanos(
                    base_tick,
                    &ac_lower,
                    &canon_sym,
                    tp_dec.scaled_nanos(),
                    mid,
                    None,
                );
                let quantized_tp = if buy_close {
                    quantize_down(tp_dec.scaled_nanos(), tp_tick)
                } else {
                    quantize_ceiling(tp_dec.scaled_nanos(), tp_tick)
                };
                if quantized_tp > 0 {
                    actions.push(OcoRecommendedAction {
                        action: OcoActionKind::ArmTakeProfit,
                        monitor_id: m.monitor_id.clone(),
                        portfolio_id: m.portfolio_id.clone(),
                        symbol: canon_sym,
                        asset_class: ac_lower,
                        exit_side: m.exit_side.clone(),
                        exit_tif,
                        extended_hours: eq_extended,
                        quantity: qty,
                        limit_price: FixedDecimal::from_scaled_nanos(quantized_tp),
                        cancel_tp_broker_order_id_first: String::new(),
                        cancel_tp_client_order_id_first: String::new(),
                        reason: format!(
                            "Arm resting take-profit limit at {}",
                            FixedDecimal::from_scaled_nanos(quantized_tp)
                        ),
                    });
                }
            }
        }
    }

    OcoScanOutput {
        actions,
        pending_stop_confirmations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oco_triggers_protective_stop_with_canonical_brk_b_quote_matching() {
        let monitor = OcoMonitorSpec {
            monitor_id: "mon-brk-1".into(),
            portfolio_id: "main".into(),
            symbol: "BRK-B".into(),
            asset_class: "us_equity".into(),
            exit_side: "SELL".into(),
            quantity: FixedDecimal::from_i64(10).unwrap(),
            take_profit_price: Some(FixedDecimal::from_i64(480).unwrap()),
            stop_loss_price: Some(FixedDecimal::from_i64(440).unwrap()),
            stop_limit_price: Some(FixedDecimal::from_i64(435).unwrap()),
            active_tp_broker_order_id: "tp-order-123".into(),
            active_tp_client_order_id: "cid-tp-123".into(),
            prev_overnight_hits: 0,
            prev_overnight_quote_ts_unix: 0,
        };

        // Quote arrives keyed as dotted `BRK.B` from Alpaca!
        let mut quotes = BTreeMap::new();
        quotes.insert(
            "BRK.B".to_string(),
            OcoQuote {
                bid: FixedDecimal::from_str_exact("438.80").unwrap(),
                ask: FixedDecimal::from_str_exact("439.20").unwrap(),
                mid: None,
                quoted_at_epoch_ms: Some(1_700_000_000_000),
            },
        );

        let cfg = OcoScanConfig::default_for_tick(10_000_000, 1_700_000_005_000, true);
        let out = evaluate_oco_monitors(&[monitor], &quotes, &cfg);
        assert_eq!(out.actions.len(), 1);
        assert_eq!(out.actions[0].action, OcoActionKind::TriggerProtectiveStop);
        assert_eq!(out.actions[0].symbol, "BRK-B");
        assert_eq!(out.actions[0].cancel_tp_broker_order_id_first, "tp-order-123");
    }
}
