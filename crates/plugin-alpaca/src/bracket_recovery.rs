//! Helpers for recovering active `held` bracket exit legs omitted by Alpaca's `status=open` API.

use crate::wire::AlpacaOrderWire;
use gateway_core::{canonicalize_symbol, Order, OrderClass, OrderType};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const CLOSED_BRACKET_RECOVERY_LIMIT: u16 = 500;
pub(crate) const CLOSED_BRACKET_SYMBOL_CHUNK: usize = 25;

#[derive(Default)]
struct DetachedBracketParentGroup {
    has_stop: bool,
    has_limit: bool,
    leg_ids: Vec<String>,
}

#[derive(Default)]
struct SymbolDetachedBracketState {
    wire_symbol: String,
    unlinked_leg_ids: Vec<String>,
    by_parent: BTreeMap<String, DetachedBracketParentGroup>,
}

#[derive(Default)]
pub(crate) struct OpenOrderScan {
    seen_ids: BTreeSet<String>,
    open_bracket_ids: BTreeSet<String>,
    open_bracket_parent_ids: BTreeSet<String>,
    covered_open_leg_ids: BTreeSet<String>,
    covered_parent_ids: BTreeSet<String>,
    by_symbol: BTreeMap<String, SymbolDetachedBracketState>,
}

/// Inspect an open order tree, deduplicating all visible IDs and tracking top-level detached
/// `bracket` legs per `(symbol, parent_order_id)` so nested children of unfilled entries or `oto`
/// orders never mask a missing `held` stop-loss leg.
pub(crate) fn scan_open_order_tree(ord: &Order, in_nested_legs: bool, scan: &mut OpenOrderScan) {
    let clean_id = ord.id.trim();
    if !clean_id.is_empty() {
        scan.seen_ids.insert(clean_id.to_string());
    }

    if !in_nested_legs
        && ord.legs.is_empty()
        && !ord.status.is_terminal()
        && ord.order_class == OrderClass::Bracket
    {
        let canon_sym = canonicalize_symbol(&ord.symbol);
        if !canon_sym.is_empty() {
            let entry = scan.by_symbol.entry(canon_sym).or_default();
            if entry.wire_symbol.is_empty() {
                let wire = ord.broker_symbol.trim();
                entry.wire_symbol = if wire.is_empty() {
                    ord.symbol.trim().to_ascii_uppercase()
                } else {
                    wire.to_string()
                };
            }
            if !clean_id.is_empty() {
                scan.open_bracket_ids.insert(clean_id.to_string());
            }
            if let Some(pid) = ord
                .parent_order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                scan.open_bracket_parent_ids.insert(pid.to_string());
                let group = entry.by_parent.entry(pid.to_string()).or_default();
                if !clean_id.is_empty() {
                    group.leg_ids.push(clean_id.to_string());
                }
                match ord.order_type {
                    OrderType::Stop | OrderType::StopLimit => group.has_stop = true,
                    OrderType::Limit => group.has_limit = true,
                    _ => {}
                }
            } else {
                entry.unlinked_leg_ids.push(clean_id.to_string());
            }
        }
    }

    for leg in &ord.legs {
        scan_open_order_tree(leg, true, scan);
    }
}

/// Return wire symbols that hold any detached non-terminal `bracket` leg lacking a paired
/// `limit` + `stop`/`stop_limit` sibling in the same `parent_order_id` group.
pub(crate) fn collect_orphan_bracket_symbols(scan: &OpenOrderScan) -> Vec<String> {
    scan.by_symbol
        .values()
        .filter(|st| {
            !st.wire_symbol.is_empty()
                && (!st.unlinked_leg_ids.is_empty()
                    || st.by_parent.values().any(|g| !g.has_stop || !g.has_limit))
        })
        .map(|st| st.wire_symbol.clone())
        .collect()
}

/// Returns `true` if `symbol` still has any orphan/unlinked detached `bracket` leg whose closed
/// parent has not yet been matched in `scan`, so crowded 500-row batches retry it singly.
pub(crate) fn symbol_needs_crowding_retry(scan: &OpenOrderScan, symbol: &str) -> bool {
    let canon = canonicalize_symbol(symbol);
    let Some(st) = scan.by_symbol.get(&canon) else {
        return false;
    };
    if st
        .unlinked_leg_ids
        .iter()
        .any(|lid| lid.is_empty() || !scan.covered_open_leg_ids.contains(lid))
    {
        return true;
    }
    st.by_parent.iter().any(|(pid, group)| {
        (!group.has_stop || !group.has_limit)
            && !scan.covered_parent_ids.contains(pid)
            && (group.leg_ids.is_empty()
                || group
                    .leg_ids
                    .iter()
                    .any(|lid| !scan.covered_open_leg_ids.contains(lid)))
    })
}

/// Pre-filter raw Alpaca wire orders before `map_alpaca_order` so unrelated malformed historical
/// `simple`/`oco` rows cannot fail `list_orders(open)`.
pub(crate) fn is_raw_bracket_parent_wire(wire: &AlpacaOrderWire) -> bool {
    wire.order_class
        .as_deref()
        .is_some_and(|c| c.trim().eq_ignore_ascii_case("bracket"))
        && wire.legs.as_ref().is_some_and(|legs| !legs.is_empty())
}

/// Propagate `parent_order_id` onto matched open detached bracket siblings so `OpenOrderNetter`
/// groups TP and recovered SL legs under one parent key without double-counting shares.
pub(crate) fn backfill_parent_order_ids(ord: &mut Order, backfills: &BTreeMap<String, String>) {
    if ord
        .parent_order_id
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        if let Some(pid) = backfills.get(ord.id.trim()) {
            ord.parent_order_id = Some(pid.clone());
        }
    }
    for leg in &mut ord.legs {
        backfill_parent_order_ids(leg, backfills);
    }
}

/// Extract non-terminal hidden legs from closed `bracket` parents proven active by matching an
/// open bracket child ID or `parent_order_id`.
pub(crate) fn collect_recovered_bracket_legs(
    closed_parents: Vec<Order>,
    scan: &mut OpenOrderScan,
    parent_backfills: &mut BTreeMap<String, String>,
) -> Vec<Order> {
    let mut recovered = Vec::new();
    for parent in closed_parents {
        if parent.order_class != OrderClass::Bracket || parent.legs.is_empty() {
            continue;
        }
        let parent_id = parent.id.trim().to_string();
        let matched_open_ids: Vec<String> = parent
            .legs
            .iter()
            .filter_map(|leg| {
                let lid = leg.id.trim();
                (!lid.is_empty() && scan.open_bracket_ids.contains(lid)).then(|| lid.to_string())
            })
            .collect();
        let parent_matches_open = (!parent_id.is_empty()
            && scan.open_bracket_parent_ids.contains(&parent_id))
            || !matched_open_ids.is_empty();
        if !parent_matches_open {
            continue;
        }
        if !parent_id.is_empty() {
            scan.covered_parent_ids.insert(parent_id.clone());
        }
        for lid in matched_open_ids {
            scan.covered_open_leg_ids.insert(lid.clone());
            if !parent_id.is_empty() {
                parent_backfills
                    .entry(lid)
                    .or_insert_with(|| parent_id.clone());
            }
        }
        for mut leg in parent.legs {
            if leg.status.is_terminal() {
                continue;
            }
            let leg_id = leg.id.trim().to_string();
            if leg_id.is_empty() || !scan.seen_ids.insert(leg_id) {
                continue;
            }
            if leg
                .parent_order_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
                && !parent_id.is_empty()
            {
                leg.parent_order_id = Some(parent_id.clone());
            }
            recovered.push(leg);
        }
    }
    recovered
}
