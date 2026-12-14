//! Gateway-owned write-ahead exit-arming state machine & non-happy-path resilience engine.
//!
//! Responsibilities:
//! 1. **Write-ahead durability**: Persists [`GatewayPendingExitPlan`] to `vault_dir/pending_exit_plans.json`
//!    (`0600` atomic tempfile + `sync_all` rename) *before* forwarding simple opening orders
//!    (options, non-bracket brokers, or extended-hours entries carrying AI exit targets) to the broker.
//! 2. **Zero-hop exit arming**: The moment a fill or partial fill arrives (instant fill, Alpaca
//!    WebSocket `trade_updates`, or background poller), the gateway itself places or upsizes the
//!    resting `SELL` / `SELL_TO_CLOSE` exit order directly at the broker — even if `quant-agent`
//!    is restarting or offline.
//! 3. **Partial-fill upsizing**: Tracks `filled_qty` vs `exit_covered_qty`; places on first partial
//!    fill and `replace_order`-upsizes on subsequent fills, always clamped `<= live position_qty`.
//! 4. **Ambiguous-timeout idempotency**: Uses deterministic `client_order_id` (`exit_<tag>_v<rev>`)
//!    and probes `get_order_by_client_id` + open orders before retrying so timeouts never produce
//!    duplicate sell orders.
//! 5. **Transient 429/503 retry**: Keeps failed exit arms in `RetryPending` with bounded
//!    exponential backoff + jitter and emits a high-severity redacted alert once retry thresholds
//!    are reached.
//! 6. **Multi-day options `DAY` re-arming**: Persists active option `TargetExitPlan` across sessions;
//!    when a `DAY` `SELL_TO_CLOSE` limit expires at 16:00 ET and the position remains open when the
//!    next regular session opens (`clock.can_trade_options && clock.is_open`), automatically re-arms
//!    the resting `SELL_TO_CLOSE` `LIMIT` clamped to live broker `position_qty`.
//! 7. **Corrupt state quarantine**: If `pending_exit_plans.json` (or operational watcher files) is
//!    corrupted or truncated, atomically quarantines it to `<file>.corrupt.<YYYYMMDDTHHMMSSZ>`,
//!    emits a high-severity alert, and continues cleanly using broker truth without crash-looping
//!    or blindly market-dumping holdings.

use crate::fill_watcher::{detect_active_child_legs, find_order_recursive};
use crate::state::GatewayState;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use gateway_core::vault::{atomic_write_0600_file, read_non_symlink_file};
use gateway_core::{
    canonical_symbol_eq, canonicalize_symbol, is_occ_option_symbol, AssetClass, FixedDecimal,
    GatewayError, Order, OrderClass, OrderFillCallbackEvent, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, Position, PositionIntent, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce, TradeAlertKind,
};
use gateway_plugin_sdk::BrokerPlugin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const PENDING_EXIT_PLANS_FILE_NAME: &str = "pending_exit_plans.json";
pub const DEFAULT_EXIT_RETRY_BASE_MS: u64 = 2_000;
const MAX_EXIT_RETRY_BACKOFF_SECS: i64 = 60;
const EXIT_RETRY_ALERT_THRESHOLD: u32 = 3;
const SUBMITTING_ORPHAN_GRACE_SECS: i64 = 120;
const MAX_PERSISTED_PLANS: usize = 512;

/// Lifecycle state of a gateway-managed exit arming plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayExitPlanStatus {
    /// Write-ahead persisted before `plugin.submit_order`; awaiting broker acknowledgement.
    Submitting,
    /// Broker accepted entry order; waiting for first fill.
    AwaitingFill,
    /// Entry partially filled and a resting exit covers `exit_covered_qty`.
    PartiallyArmed,
    /// Resting exit order(s) active at broker (or awaiting next RTH open for multi-day option re-arm).
    Armed,
    /// Transient broker error (e.g. 429/503/timeout); scheduled for bounded exponential backoff retry.
    RetryPending,
    /// Position fully closed / exit filled.
    Completed,
    /// Entry order definitively rejected, canceled, or expired with zero fill.
    Canceled,
}

impl GatewayExitPlanStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Canceled)
    }
}

/// Durable write-ahead exit target plan owned by `quantvibe-trade-gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPendingExitPlan {
    pub plan_id: String,
    pub plugin_id: String,
    pub symbol: String,
    pub asset_class: AssetClass,
    pub entry_side: OrderSide,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_order_id: Option<String>,
    pub entry_client_order_id: String,
    pub entry_qty: FixedDecimal,
    pub filled_qty: FixedDecimal,
    pub exit_covered_qty: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss_limit_price: Option<FixedDecimal>,
    #[serde(default)]
    pub exit_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_exit_order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub armed_exit_order_ids: Vec<String>,
    pub status: GatewayExitPlanStatus,
    #[serde(default)]
    pub retry_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_retry_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub alerted_retry_failure: bool,
    #[serde(default)]
    pub software_stop_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stop_reprice_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_stop_replace_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_resize_replace_cid: Option<String>,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

impl GatewayPendingExitPlan {
    /// Construct a new write-ahead plan from a validated simple opening [`OrderRequest`].
    pub fn new_write_ahead(plugin_id: &str, req: &OrderRequest) -> Option<Self> {
        if req.take_profit.is_none() && req.stop_loss.is_none() {
            return None;
        }
        let symbol = canonicalize_symbol(&req.symbol);
        let asset_class = req.asset_class.clone().unwrap_or_else(|| {
            if is_occ_option_symbol(&symbol) {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            }
        });
        let now = Utc::now().to_rfc3339();
        Some(Self {
            plan_id: format!("exitplan-{}", Uuid::new_v4()),
            plugin_id: plugin_id.to_string(),
            symbol,
            asset_class,
            entry_side: req.side,
            entry_order_id: None,
            entry_client_order_id: req.client_order_id.clone(),
            entry_qty: req.qty.unwrap_or(FixedDecimal::ZERO),
            filled_qty: FixedDecimal::ZERO,
            exit_covered_qty: FixedDecimal::ZERO,
            take_profit_price: req.take_profit.as_ref().map(|tp| tp.limit_price),
            stop_loss_price: req.stop_loss.as_ref().map(|sl| sl.stop_price),
            stop_loss_limit_price: req.stop_loss.as_ref().and_then(|sl| sl.limit_price),
            exit_revision: 1,
            primary_exit_order_id: None,
            armed_exit_order_ids: Vec::new(),
            status: GatewayExitPlanStatus::Submitting,
            retry_count: 0,
            next_retry_at_utc: None,
            last_error: None,
            alerted_retry_failure: false,
            software_stop_triggered: false,
            last_stop_reprice_at_utc: None,
            pending_stop_replace_cid: None,
            pending_resize_replace_cid: None,
            created_at_utc: now.clone(),
            updated_at_utc: now,
        })
    }

    /// Stable key identifying the entry order for deterministic exit `client_order_id` generation.
    pub fn idempotency_key(&self) -> &str {
        self.entry_order_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(self.entry_client_order_id.as_str())
    }
}

/// Atomically quarantine a corrupted or truncated local state file to
/// `<file>.corrupt.<YYYYMMDDTHHMMSSZ>` so the process recovers cleanly without crash-looping.
pub fn quarantine_corrupt_file(path: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let parent = path.parent()?;
    let base_name = path.file_name()?.to_string_lossy();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut candidate = parent.join(format!("{base_name}.corrupt.{ts}"));
    let mut suffix = 1u32;
    while candidate.exists() {
        candidate = parent.join(format!("{base_name}.corrupt.{ts}.{suffix}"));
        suffix = suffix.saturating_add(1);
    }
    match fs::rename(path, &candidate) {
        Ok(()) => {
            warn!(
                original = %path.display(),
                quarantined = %candidate.display(),
                "quarantined corrupt local gateway state file"
            );
            Some(candidate)
        }
        Err(e) => {
            warn!(
                original = %path.display(),
                error = %e,
                "failed quarantining corrupt local gateway state file"
            );
            None
        }
    }
}

/// Deterministic, broker-safe (`<= 48` ASCII chars) `client_order_id` for gateway-armed exits.
///
/// Format: `exit_<leg>_<16-hex-sha256>_v<rev>` (e.g. `exit_tp_a1b2c3d4e5f60718_v1`).
/// Stays identical across timeout retries (same `revision`) so `get_order_by_client_id` adopts
/// already-accepted orders cleanly with zero duplicate sells.
pub fn deterministic_gateway_exit_client_order_id(
    entry_key: &str,
    leg_tag: &str,
    revision: u32,
) -> String {
    let clean_leg: String = leg_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect::<String>()
        .to_ascii_lowercase();
    let leg = if clean_leg.is_empty() {
        "tp".to_string()
    } else {
        clean_leg
    };
    let mut hasher = Sha256::new();
    hasher.update(entry_key.trim().as_bytes());
    hasher.update(b":");
    hasher.update(leg.as_bytes());
    hasher.update(b":");
    hasher.update(revision.to_string().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("exit_{leg}_{}_v{revision}", &digest[..16])
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedExitPlans {
    plans: Vec<GatewayPendingExitPlan>,
}

/// Durable `0600` atomic store for [`GatewayPendingExitPlan`]s.
#[derive(Debug)]
pub struct GatewayExitPlanStore {
    path: PathBuf,
    plans: BTreeMap<String, GatewayPendingExitPlan>,
}

impl GatewayExitPlanStore {
    /// Load persisted exit plans, atomically quarantining corrupted/truncated JSON instead of
    /// crash-looping. Returns `(store, Some(quarantined_path))` when corruption was quarantined.
    pub fn open_or_quarantine(vault_dir: &Path) -> (Self, Option<PathBuf>) {
        let path = vault_dir.join(PENDING_EXIT_PLANS_FILE_NAME);
        let mut plans = BTreeMap::new();
        let mut quarantined = None;

        match read_non_symlink_file(&path, "pending exit plans file") {
            Ok(Some(raw)) => match serde_json::from_str::<PersistedExitPlans>(&raw) {
                Ok(parsed) => {
                    for p in parsed.plans {
                        if !p.plan_id.trim().is_empty() {
                            plans.insert(p.plan_id.clone(), p);
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        path = %path.display(),
                        error = %e,
                        "corrupt pending_exit_plans.json detected; quarantining and starting clean"
                    );
                    quarantined = quarantine_corrupt_file(&path);
                }
            },
            Ok(None) => {}
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "unreadable pending_exit_plans.json detected; attempting quarantine"
                );
                quarantined = quarantine_corrupt_file(&path);
            }
        }

        (Self { path, plans }, quarantined)
    }

    pub fn upsert(&mut self, mut plan: GatewayPendingExitPlan) -> Result<(), GatewayError> {
        plan.updated_at_utc = Utc::now().to_rfc3339();
        self.plans.insert(plan.plan_id.clone(), plan);
        self.prune_old_terminal();
        self.persist()
    }

    pub fn get(&self, plan_id: &str) -> Option<GatewayPendingExitPlan> {
        self.plans.get(plan_id).cloned()
    }

    pub fn find_by_entry(
        &self,
        plugin_id: &str,
        order_id: &str,
        client_order_id: &str,
    ) -> Option<GatewayPendingExitPlan> {
        let oid = order_id.trim();
        let cid = client_order_id.trim();
        self.plans
            .values()
            .find(|p| {
                p.plugin_id == plugin_id
                    && ((!oid.is_empty() && p.entry_order_id.as_deref() == Some(oid))
                        || (!cid.is_empty() && p.entry_client_order_id == cid))
            })
            .cloned()
    }

    pub fn list_all(&self) -> Vec<GatewayPendingExitPlan> {
        let mut out: Vec<_> = self.plans.values().cloned().collect();
        out.sort_by(|a, b| b.created_at_utc.cmp(&a.created_at_utc));
        out
    }

    pub fn list_active_for_plugin(&self, plugin_id: &str) -> Vec<GatewayPendingExitPlan> {
        self.plans
            .values()
            .filter(|p| p.plugin_id == plugin_id && !p.status.is_terminal())
            .cloned()
            .collect()
    }

    /// Update any tracked exit plan when the AI/operator explicitly replaces a resting exit order
    /// (`PATCH /v1/orders/{id}`), preserving the updated broker order ID and updated target price
    /// so overnight option re-arming uses the latest AI target.
    pub fn on_exit_order_replaced(
        &mut self,
        old_order_id: &str,
        replaced: &Order,
    ) -> Result<(), GatewayError> {
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for plan in self.plans.values_mut() {
            if plan.status.is_terminal() {
                continue;
            }
            let matches = plan.primary_exit_order_id.as_deref() == Some(old_order_id)
                || plan
                    .armed_exit_order_ids
                    .iter()
                    .any(|id| id == old_order_id);
            if matches {
                if plan.primary_exit_order_id.as_deref() == Some(old_order_id) {
                    plan.primary_exit_order_id = Some(replaced.id.clone());
                }
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                for id in &mut plan.armed_exit_order_ids {
                    if id == old_order_id {
                        *id = replaced.id.clone();
                    }
                }
                if !plan.armed_exit_order_ids.contains(&replaced.id) {
                    plan.armed_exit_order_ids.push(replaced.id.clone());
                }
                if let Some(lp) = replaced.limit_price {
                    if matches!(replaced.order_type, OrderType::Limit) {
                        if plan.software_stop_triggered {
                            if plan.stop_loss_limit_price.is_some() {
                                plan.stop_loss_limit_price = Some(lp);
                            }
                        } else {
                            plan.take_profit_price = Some(lp);
                        }
                    } else if matches!(replaced.order_type, OrderType::StopLimit) {
                        plan.stop_loss_limit_price = Some(lp);
                    }
                }
                if let Some(sp) = replaced.stop_price {
                    plan.stop_loss_price = Some(sp);
                }
                if let Some(q) = replaced.qty {
                    plan.exit_covered_qty = q;
                }
                plan.updated_at_utc = now.clone();
                changed = true;
            }
        }
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    /// Disarm a tracked exit plan when the AI/operator explicitly cancels its resting exit order
    /// (`DELETE /v1/orders/{id}`), preventing the background watcher from racing cancel-before-close.
    pub fn on_exit_order_explicitly_canceled(
        &mut self,
        order_id: &str,
    ) -> Result<(), GatewayError> {
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for plan in self.plans.values_mut() {
            if plan.status.is_terminal() {
                continue;
            }
            let matches = plan.primary_exit_order_id.as_deref() == Some(order_id)
                || plan.armed_exit_order_ids.iter().any(|id| id == order_id);
            if matches {
                plan.status = GatewayExitPlanStatus::Canceled;
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                plan.last_error = Some(format!(
                    "resting exit order {order_id} explicitly canceled by caller"
                ));
                plan.updated_at_utc = now.clone();
                changed = true;
            }
        }
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    fn prune_old_terminal(&mut self) {
        if self.plans.len() <= MAX_PERSISTED_PLANS {
            return;
        }
        let mut terminal_ids: Vec<(String, String)> = self
            .plans
            .values()
            .filter(|p| p.status.is_terminal())
            .map(|p| (p.updated_at_utc.clone(), p.plan_id.clone()))
            .collect();
        terminal_ids.sort();
        let remove_count = self.plans.len().saturating_sub(MAX_PERSISTED_PLANS);
        for (_, pid) in terminal_ids.into_iter().take(remove_count) {
            self.plans.remove(&pid);
        }
    }

    fn persist(&self) -> Result<(), GatewayError> {
        let payload = PersistedExitPlans {
            plans: self.plans.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| {
            GatewayError::Vault(format!("failed serializing pending_exit_plans: {e}"))
        })?;
        atomic_write_0600_file(&self.path, &bytes)
    }
}

fn live_long_position<'a>(positions: &'a [Position], symbol: &str) -> Option<&'a Position> {
    positions
        .iter()
        .find(|p| canonical_symbol_eq(&p.symbol, symbol) && p.qty.is_positive())
}

fn live_long_qty(positions: &[Position], symbol: &str) -> FixedDecimal {
    live_long_position(positions, symbol)
        .map(|p| p.qty)
        .unwrap_or(FixedDecimal::ZERO)
}

fn compute_retry_backoff_ms(base_ms: u64, retry_count: u32, plan_id: &str) -> i64 {
    let shift = retry_count.saturating_sub(1).min(8);
    let exp = base_ms.saturating_mul(1u64 << shift);
    let max_ms = (MAX_EXIT_RETRY_BACKOFF_SECS as u64).saturating_mul(1000);
    let bounded = exp.min(max_ms).max(10);
    // Deterministic bounded jitter (0..=20%) derived from plan_id + retry_count.
    let mut hash_byte = retry_count as u64;
    for b in plan_id.bytes() {
        hash_byte = hash_byte.wrapping_mul(31).wrapping_add(b as u64);
    }
    let jitter_pct = hash_byte % 21;
    let with_jitter = bounded.saturating_add(bounded.saturating_mul(jitter_pct) / 100);
    with_jitter.min(max_ms) as i64
}

fn is_retry_due(plan: &GatewayPendingExitPlan) -> bool {
    let Some(ref next_raw) = plan.next_retry_at_utc else {
        return true;
    };
    match DateTime::parse_from_rfc3339(next_raw) {
        Ok(dt) => Utc::now() >= dt.with_timezone(&Utc),
        Err(_) => true,
    }
}

fn mark_plan_retry_pending(
    state: &GatewayState,
    plan: &mut GatewayPendingExitPlan,
    err_detail: String,
) {
    plan.retry_count = plan.retry_count.saturating_add(1);
    let safe_err = state.scrub_error_text(&err_detail);
    plan.last_error = Some(safe_err.clone());
    plan.status = GatewayExitPlanStatus::RetryPending;
    let base_ms = state.config.exit_retry_base_delay.as_millis() as u64;
    let delay_ms = compute_retry_backoff_ms(base_ms.max(10), plan.retry_count, &plan.plan_id);
    plan.next_retry_at_utc =
        Some((Utc::now() + ChronoDuration::milliseconds(delay_ms)).to_rfc3339());

    if plan.retry_count >= EXIT_RETRY_ALERT_THRESHOLD && !plan.alerted_retry_failure {
        plan.alerted_retry_failure = true;
        state.emit_alert(
            TradeAlertKind::BrokerUnavailable,
            &plan.plugin_id,
            Some(plan.symbol.clone()),
            Some(plan.entry_client_order_id.clone()),
            plan.entry_order_id.clone(),
            None,
            format!(
                "[exit_arming_retry] failed arming resting exit for {} after {} attempts: {}",
                plan.symbol, plan.retry_count, safe_err
            ),
        );
    }
}

fn build_exit_order_request(
    plan: &GatewayPendingExitPlan,
    qty: FixedDecimal,
    client_order_id: String,
    supports_oco: bool,
    live_mark_price: Option<FixedDecimal>,
) -> Option<OrderRequest> {
    if !qty.is_positive() {
        return None;
    }
    let exit_side = match plan.entry_side {
        OrderSide::Buy => OrderSide::Sell,
        OrderSide::Sell => OrderSide::Buy,
    };

    if plan.asset_class == AssetClass::UsOption {
        let tp = plan.take_profit_price?;
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(AssetClass::UsOption),
            side: exit_side,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(qty),
            notional: None,
            limit_price: Some(tp),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(tp)),
            extra: BTreeMap::new(),
        });
    }

    // Equity exit order construction:
    let whole_shares = qty.is_whole_integer() && qty >= FixedDecimal::ONE;

    // 1. Both TP + SL on OCO-capable broker for whole shares -> single atomic OCO (`gtc`).
    if whole_shares {
        if let (Some(tp), Some(sl)) = (plan.take_profit_price, plan.stop_loss_price) {
            if supports_oco {
                return Some(OrderRequest {
                    plugin_id: Some(plan.plugin_id.clone()),
                    symbol: plan.symbol.clone(),
                    asset_class: Some(plan.asset_class.clone()),
                    side: exit_side,
                    order_type: OrderType::Limit,
                    order_class: OrderClass::Oco,
                    time_in_force: TimeInForce::Gtc,
                    qty: Some(qty),
                    notional: None,
                    limit_price: None,
                    stop_price: None,
                    trail_percent: None,
                    trail_price: None,
                    extended_hours: false,
                    client_order_id,
                    position_intent: Some(if exit_side == OrderSide::Sell {
                        PositionIntent::SellToClose
                    } else {
                        PositionIntent::BuyToClose
                    }),
                    take_profit: Some(TakeProfitSpec { limit_price: tp }),
                    stop_loss: Some(StopLossSpec {
                        stop_price: sl,
                        limit_price: plan.stop_loss_limit_price,
                    }),
                    reference_price: live_mark_price.or(Some(tp)),
                    extra: BTreeMap::new(),
                });
            }
        }
    }

    // 2. Take-profit limit resting order (fractional shares MUST use DAY TIF; whole shares use GTC).
    if let Some(tp) = plan.take_profit_price {
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(plan.asset_class.clone()),
            side: exit_side,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: if whole_shares {
                TimeInForce::Gtc
            } else {
                TimeInForce::Day
            },
            qty: Some(qty),
            notional: None,
            limit_price: Some(tp),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(tp)),
            extra: BTreeMap::new(),
        });
    }

    // 3. Stop-only fallback if only stop_loss_price was specified.
    if let Some(sl) = plan.stop_loss_price {
        let (order_type, limit_price) = match plan.stop_loss_limit_price {
            Some(lim) => (OrderType::StopLimit, Some(lim)),
            None => (OrderType::Stop, None),
        };
        return Some(OrderRequest {
            plugin_id: Some(plan.plugin_id.clone()),
            symbol: plan.symbol.clone(),
            asset_class: Some(plan.asset_class.clone()),
            side: exit_side,
            order_type,
            order_class: OrderClass::Simple,
            time_in_force: if whole_shares {
                TimeInForce::Gtc
            } else {
                TimeInForce::Day
            },
            qty: Some(qty),
            notional: None,
            limit_price,
            stop_price: Some(sl),
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id,
            position_intent: Some(if exit_side == OrderSide::Sell {
                PositionIntent::SellToClose
            } else {
                PositionIntent::BuyToClose
            }),
            take_profit: None,
            stop_loss: None,
            reference_price: live_mark_price.or(Some(sl)),
            extra: BTreeMap::new(),
        });
    }

    None
}

/// Order-id kind token separating take-profit (`tp`) vs triggered software-stop (`sl`) exits.
fn exit_cid_kind(plan: &GatewayPendingExitPlan) -> &'static str {
    if plan.software_stop_triggered {
        "sl"
    } else {
        "tp"
    }
}

const STOP_REPRICE_COOLDOWN_SECS: i64 = 30;

fn is_stop_reprice_due(plan: &GatewayPendingExitPlan) -> bool {
    let Some(ref raw) = plan.last_stop_reprice_at_utc else {
        return true;
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => {
            (Utc::now() - dt.with_timezone(&Utc))
                >= ChronoDuration::seconds(STOP_REPRICE_COOLDOWN_SECS)
        }
        Err(_) => true,
    }
}

async fn reset_plan_awaiting_fill(
    state: &GatewayState,
    mut plan: GatewayPendingExitPlan,
) -> Vec<String> {
    plan.primary_exit_order_id = None;
    plan.armed_exit_order_ids.clear();
    plan.exit_covered_qty = FixedDecimal::ZERO;
    plan.exit_revision = plan.exit_revision.saturating_add(1);
    plan.software_stop_triggered = false;
    plan.last_stop_reprice_at_utc = None;
    plan.pending_stop_replace_cid = None;
    plan.pending_resize_replace_cid = None;
    plan.status = GatewayExitPlanStatus::AwaitingFill;
    let _ = state.exit_plans.lock().await.upsert(plan);
    Vec::new()
}

async fn adopt_replaced_exit_order(
    state: &GatewayState,
    plan: &mut GatewayPendingExitPlan,
    replaced: &Order,
    replace_rev: u32,
    fallback_qty: FixedDecimal,
    is_software_stop: bool,
) -> Vec<String> {
    state.seen_fills.lock().await.track_order_id(&replaced.id);
    plan.primary_exit_order_id = Some(replaced.id.clone());
    plan.armed_exit_order_ids = collect_order_and_leg_ids(replaced);
    plan.exit_covered_qty = replaced.qty.unwrap_or(fallback_qty);
    if is_software_stop {
        plan.software_stop_triggered = true;
        plan.pending_stop_replace_cid = None;
    } else {
        plan.pending_resize_replace_cid = None;
    }
    plan.exit_revision = replace_rev;
    plan.retry_count = 0;
    plan.next_retry_at_utc = None;
    plan.last_error = None;
    plan.status = if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
        GatewayExitPlanStatus::PartiallyArmed
    } else {
        GatewayExitPlanStatus::Armed
    };
    let _ = state.exit_plans.lock().await.upsert(plan.clone());
    plan.armed_exit_order_ids.clone()
}

enum FailedReplaceOutcome {
    Adopted(Vec<String>),
    OriginalOpenRetryable,
    AmbiguousPending,
}

struct PendingReplaceMeta<'a> {
    replace_cid: &'a str,
    replace_rev: u32,
    fallback_qty: FixedDecimal,
    is_software_stop: bool,
}

async fn reconcile_failed_replace(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    orig_order_id: &str,
    meta: PendingReplaceMeta<'_>,
) -> FailedReplaceOutcome {
    let orig_open_non_pending = || async {
        matches!(
            plugin.get_order(orig_order_id).await,
            Ok(Some(ref orig))
                if !orig.status.is_terminal()
                    && !is_in_flight_pending_status(&orig.raw_status)
        )
    };
    let clear_cid = |p: &mut GatewayPendingExitPlan| {
        if meta.is_software_stop {
            p.pending_stop_replace_cid = None;
        } else {
            p.pending_resize_replace_cid = None;
        }
    };
    match plugin.get_order_by_client_id(meta.replace_cid).await {
        Ok(Some(adopted)) if !adopted.status.is_terminal() => {
            let ids = adopt_replaced_exit_order(
                state,
                plan,
                &adopted,
                meta.replace_rev,
                meta.fallback_qty,
                meta.is_software_stop,
            )
            .await;
            FailedReplaceOutcome::Adopted(ids)
        }
        Ok(None) if orig_open_non_pending().await => {
            clear_cid(plan);
            plan.exit_revision = plan.exit_revision.max(meta.replace_rev);
            FailedReplaceOutcome::OriginalOpenRetryable
        }
        Ok(Some(rep))
            if rep.status.is_terminal()
                && rep.status != OrderStatus::Filled
                && orig_open_non_pending().await =>
        {
            clear_cid(plan);
            plan.exit_revision = plan.exit_revision.max(meta.replace_rev);
            FailedReplaceOutcome::OriginalOpenRetryable
        }
        _ => FailedReplaceOutcome::AmbiguousPending,
    }
}

fn is_in_flight_pending_status(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "pending_cancel" | "pending_replace" | "canceling" | "cancelling"
    )
}

async fn probe_canceled_pending_replace(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    meta: PendingReplaceMeta<'_>,
    entry_still_open: bool,
    live_qty: FixedDecimal,
) -> Option<Vec<String>> {
    let clear_cid = |p: &mut GatewayPendingExitPlan| {
        if meta.is_software_stop {
            p.pending_stop_replace_cid = None;
        } else {
            p.pending_resize_replace_cid = None;
        }
    };
    let kind_label = if meta.is_software_stop { "stop" } else { "resize" };
    match plugin.get_order_by_client_id(meta.replace_cid).await {
        Ok(Some(rep)) if !rep.status.is_terminal() => {
            Some(
                adopt_replaced_exit_order(
                    state,
                    plan,
                    &rep,
                    meta.replace_rev,
                    meta.fallback_qty,
                    meta.is_software_stop,
                )
                .await,
            )
        }
        Ok(Some(rep)) if rep.status == OrderStatus::Filled => {
            clear_cid(plan);
            if live_qty > rep.filled_qty {
                if meta.is_software_stop {
                    plan.software_stop_triggered = true;
                }
                plan.exit_revision = plan.exit_revision.saturating_add(2);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                return None;
            }
            if entry_still_open {
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                plan.exit_revision = plan.exit_revision.saturating_add(2);
                plan.software_stop_triggered = false;
                plan.last_stop_reprice_at_utc = None;
                plan.pending_stop_replace_cid = None;
                plan.pending_resize_replace_cid = None;
                plan.status = GatewayExitPlanStatus::AwaitingFill;
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                return Some(Vec::new());
            }
            let rep_id = rep.id.clone();
            if meta.is_software_stop {
                plan.software_stop_triggered = true;
            }
            plan.primary_exit_order_id = Some(rep.id);
            plan.exit_revision = plan.exit_revision.saturating_add(1);
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            mark_plan_retry_pending(
                state,
                plan,
                format!(
                    "{kind_label} replacement {rep_id} filled ({}) while broker still reports live_qty={live_qty}; deferring position reconciliation",
                    rep.filled_qty
                ),
            );
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            Some(Vec::new())
        }
        Ok(_) => {
            clear_cid(plan);
            if meta.is_software_stop {
                plan.software_stop_triggered = true;
            }
            plan.exit_revision = plan.exit_revision.saturating_add(2);
            plan.primary_exit_order_id = None;
            plan.armed_exit_order_ids.clear();
            plan.exit_covered_qty = FixedDecimal::ZERO;
            None
        }
        Err(err) => {
            mark_plan_retry_pending(
                state,
                plan,
                format!(
                    "probe pending {kind_label} replacement {} failed: {err}",
                    meta.replace_cid
                ),
            );
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            Some(plan.armed_exit_order_ids.clone())
        }
    }
}

/// Handle a tracked primary exit order whose broker status is `OrderStatus::Canceled`.
/// Returns `Some(ids)` when reconciliation completed/deferred and the caller should return,
/// or `None` when the plan should fall through to Step 7/8 to submit a fresh exit order.
async fn handle_canceled_primary_exit(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &mut GatewayPendingExitPlan,
    prev_order: Option<&Order>,
    entry_still_open: bool,
    live_qty: FixedDecimal,
    target_exit_qty: FixedDecimal,
) -> Option<Vec<String>> {
    let mut probed_any = false;
    for (pending_cid, is_software_stop) in [
        (plan.pending_stop_replace_cid.clone(), true),
        (plan.pending_resize_replace_cid.clone(), false),
    ] {
        if let Some(pending_cid) = pending_cid {
            probed_any = true;
            let meta = PendingReplaceMeta {
                replace_cid: &pending_cid,
                replace_rev: plan.exit_revision.saturating_add(1),
                fallback_qty: target_exit_qty,
                is_software_stop,
            };
            if let Some(ids) = probe_canceled_pending_replace(
                state,
                plugin,
                plan,
                meta,
                entry_still_open,
                live_qty,
            )
            .await
            {
                return Some(ids);
            }
        }
    }
    if probed_any {
        return None;
    }
    if plan.software_stop_triggered
        && prev_order.is_some_and(|o| o.client_order_id.starts_with("exit_tp_"))
    {
        plan.exit_revision = plan.exit_revision.saturating_add(1);
        plan.primary_exit_order_id = None;
        plan.armed_exit_order_ids.clear();
        plan.exit_covered_qty = FixedDecimal::ZERO;
        return None;
    }
    plan.status = GatewayExitPlanStatus::Canceled;
    plan.exit_covered_qty = FixedDecimal::ZERO;
    let _ = state.exit_plans.lock().await.upsert(plan.clone());
    Some(Vec::new())
}

enum SoftwareStopSessionCheck {
    Ready {
        use_extended_hours_stop: bool,
        force_limit_order: bool,
    },
    DeferClosed {
        reason: String,
    },
    ClockUnavailableRetry {
        reason: String,
    },
}

async fn evaluate_software_stop_session(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan: &GatewayPendingExitPlan,
    qty: FixedDecimal,
    stop_limit_preview: Option<FixedDecimal>,
) -> SoftwareStopSessionCheck {
    if plan.asset_class == AssetClass::UsOption {
        let enforced = state.config.enforce_market_hours || plugin.has_explicit_clock_override();
        return match plugin.get_clock().await {
            Ok(clock) if clock.can_trade_options && clock.is_open => {
                SoftwareStopSessionCheck::Ready {
                    use_extended_hours_stop: false,
                    force_limit_order: true,
                }
            }
            Ok(clock) => SoftwareStopSessionCheck::DeferClosed {
                reason: format!(
                    "options session closed (phase={}, can_trade_options={})",
                    clock.session_phase, clock.can_trade_options
                ),
            },
            Err(e) if enforced => SoftwareStopSessionCheck::ClockUnavailableRetry {
                reason: format!("get_clock failed for option software stop: {e}"),
            },
            Err(_) => SoftwareStopSessionCheck::Ready {
                use_extended_hours_stop: false,
                force_limit_order: true,
            },
        };
    }

    match plugin.get_clock().await {
        Ok(clock) => {
            if clock.is_open {
                SoftwareStopSessionCheck::Ready {
                    use_extended_hours_stop: false,
                    force_limit_order: false,
                }
            } else if clock.is_extended_hours {
                let allow_ext = state.current_risk_policy().allow_extended_hours
                    && plugin.metadata().capabilities.supports_extended_hours;
                let whole_qty = qty.is_whole_integer() && qty >= FixedDecimal::ONE;
                let overnight_ok = if clock.session_phase.trim().eq_ignore_ascii_case("overnight") {
                    plugin
                        .get_asset(&plan.symbol)
                        .await
                        .map(|a| a.overnight_tradable)
                        .unwrap_or(false)
                } else {
                    true
                };
                if allow_ext && whole_qty && stop_limit_preview.is_some() && overnight_ok {
                    SoftwareStopSessionCheck::Ready {
                        use_extended_hours_stop: true,
                        force_limit_order: true,
                    }
                } else {
                    SoftwareStopSessionCheck::DeferClosed {
                        reason: format!(
                            "extended-hours equity stop ineligible (allow_ext={allow_ext}, whole_qty={whole_qty}, has_limit={}, overnight_ok={overnight_ok})",
                            stop_limit_preview.is_some()
                        ),
                    }
                }
            } else {
                SoftwareStopSessionCheck::DeferClosed {
                    reason: format!(
                        "equity market closed / break (phase={})",
                        clock.session_phase
                    ),
                }
            }
        }
        Err(_) => SoftwareStopSessionCheck::Ready {
            // Never silently downgrade to blind Market when session clock is unavailable.
            use_extended_hours_stop: false,
            force_limit_order: true,
        },
    }
}

fn build_software_stop_order_request(
    plan: &GatewayPendingExitPlan,
    stop_qty: FixedDecimal,
    stop_cid: String,
    live_mark: Option<FixedDecimal>,
    use_extended_hours_stop: bool,
    force_limit_order: bool,
) -> Option<OrderRequest> {
    let needs_limit = plan.asset_class == AssetClass::UsOption
        || plan.stop_loss_limit_price.is_some()
        || use_extended_hours_stop
        || force_limit_order;
    let stop_limit_px = if needs_limit {
        let px = plan.stop_loss_limit_price.or(live_mark)?;
        if !px.is_positive() {
            return None;
        }
        Some(px)
    } else {
        None
    };
    let effective_ext = use_extended_hours_stop
        && stop_limit_px.is_some()
        && stop_qty.is_whole_integer()
        && stop_qty >= FixedDecimal::ONE;
    Some(OrderRequest {
        plugin_id: Some(plan.plugin_id.clone()),
        symbol: plan.symbol.clone(),
        asset_class: Some(plan.asset_class.clone()),
        side: OrderSide::Sell,
        order_type: if stop_limit_px.is_some() {
            OrderType::Limit
        } else {
            OrderType::Market
        },
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(stop_qty),
        notional: None,
        limit_price: stop_limit_px,
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: effective_ext,
        client_order_id: stop_cid,
        position_intent: Some(PositionIntent::SellToClose),
        take_profit: None,
        stop_loss: None,
        reference_price: stop_limit_px.or(live_mark),
        extra: BTreeMap::new(),
    })
}

/// Wait for a canceled order to reach a confirmed terminal status on the broker.
/// Returns `Ok(Some(order))` when confirmed terminal, `Ok(None)` if the order is no longer present
/// in open/all orders, or `Err(...)` if the order remained non-terminal or broker polling failed.
async fn wait_for_order_terminal(
    plugin: &dyn BrokerPlugin,
    order_id: &str,
    symbol: &str,
) -> Result<Option<Order>, GatewayError> {
    let mut last_err: Option<GatewayError> = None;
    for attempt in 0..8 {
        match plugin
            .list_orders(&OrderFilter {
                status: Some("all".to_string()),
                limit: Some(250),
                symbols: vec![symbol.to_string()],
            })
            .await
        {
            Ok(orders) => {
                if let Some(found) = find_order_recursive(&orders, order_id) {
                    if found.status.is_terminal() {
                        return Ok(Some(found.clone()));
                    }
                    last_err = Some(GatewayError::Unavailable(format!(
                        "order {order_id} remained non-terminal ({}) after cancel",
                        found.raw_status
                    )));
                } else {
                    return Ok(None);
                }
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        if attempt + 1 < 8 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    Err(last_err.unwrap_or_else(|| {
        GatewayError::Unavailable(format!(
            "timed out waiting for order {order_id} to reach terminal state"
        ))
    }))
}

fn collect_order_and_leg_ids(order: &Order) -> Vec<String> {
    let mut ids = Vec::new();
    if !order.id.trim().is_empty() {
        ids.push(order.id.clone());
    }
    for leg in &order.legs {
        for leg_id in collect_order_and_leg_ids(leg) {
            if !ids.contains(&leg_id) {
                ids.push(leg_id);
            }
        }
    }
    ids
}

fn collect_active_child_leg_ids(entry_order_id: &str, all_orders: &[Order]) -> Vec<String> {
    let mut ids = Vec::new();
    for ord in all_orders {
        if ord.id == entry_order_id {
            for leg in &ord.legs {
                if !leg.status.is_terminal() && !ids.contains(&leg.id) {
                    ids.push(leg.id.clone());
                }
            }
        } else if !ord.status.is_terminal()
            && ord.parent_order_id.as_deref() == Some(entry_order_id)
            && !ids.contains(&ord.id)
        {
            ids.push(ord.id.clone());
        }
    }
    ids
}

/// Core idempotent arm / upsize / re-arm execution for a single [`GatewayPendingExitPlan`].
///
/// Always clamps exit quantity `<= live broker position_qty` and probes `get_order_by_client_id`
/// on timeout/retry so duplicate sells are impossible.
pub async fn arm_or_upsize_exit_for_plan(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    plan_id: &str,
    observed_filled_qty_hint: Option<FixedDecimal>,
) -> Vec<String> {
    let _guard = state.exit_arming_lock.lock().await;

    let Some(mut plan) = state.exit_plans.lock().await.get(plan_id) else {
        return Vec::new();
    };
    if plan.status.is_terminal() {
        return plan.armed_exit_order_ids;
    }
    if plan.status == GatewayExitPlanStatus::RetryPending
        && observed_filled_qty_hint.is_none()
        && !is_retry_due(&plan)
    {
        return plan.armed_exit_order_ids;
    }

    let plugin_meta = plugin.metadata();
    if state
        .config
        .live_locks
        .validate(state.config.environment, plugin_meta.environment)
        .is_err()
    {
        return plan.armed_exit_order_ids;
    }

    // 1. Fetch live broker positions and orders for this symbol.
    let positions = match plugin.list_positions().await {
        Ok(p) => p,
        Err(e) => {
            mark_plan_retry_pending(state, &mut plan, format!("list_positions failed: {e}"));
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        }
    };
    let all_orders = match plugin
        .list_orders(&OrderFilter {
            status: Some("all".to_string()),
            limit: Some(250),
            symbols: vec![plan.symbol.clone()],
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            mark_plan_retry_pending(state, &mut plan, format!("list_orders failed: {e}"));
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        }
    };

    // 2. Reconcile entry order status & cumulative filled quantity (survives crash during submit).
    let mut entry_order = all_orders
        .iter()
        .find(|o| {
            plan.entry_order_id.as_deref() == Some(o.id.as_str())
                || o.client_order_id == plan.entry_client_order_id
        })
        .cloned();
    if entry_order.is_none() {
        if let Ok(Some(found)) = plugin
            .get_order_by_client_id(&plan.entry_client_order_id)
            .await
        {
            entry_order = Some(found);
        }
    }

    if let Some(ref entry) = entry_order {
        if plan.entry_order_id.is_none() {
            plan.entry_order_id = Some(entry.id.clone());
        }
        if entry.filled_qty > plan.filled_qty {
            plan.filled_qty = entry.filled_qty;
        }
        if plan.entry_qty.is_zero() {
            if let Some(q) = entry.qty {
                plan.entry_qty = q;
            }
        }
        if matches!(
            entry.status,
            OrderStatus::Canceled | OrderStatus::Expired | OrderStatus::Rejected
        ) && plan.filled_qty.is_zero()
        {
            plan.status = GatewayExitPlanStatus::Canceled;
            let _ = state.exit_plans.lock().await.upsert(plan);
            return Vec::new();
        }
        if plan.status == GatewayExitPlanStatus::Submitting {
            plan.status = GatewayExitPlanStatus::AwaitingFill;
        }
    } else if plan.status == GatewayExitPlanStatus::Submitting {
        // Entry was write-ahead persisted before submit, but broker doesn't know about it.
        if let Ok(created) = DateTime::parse_from_rfc3339(&plan.created_at_utc) {
            let age = Utc::now().signed_duration_since(created.with_timezone(&Utc));
            if age.num_seconds() > SUBMITTING_ORPHAN_GRACE_SECS {
                plan.status = GatewayExitPlanStatus::Canceled;
                plan.last_error = Some(
                    "write-ahead entry order not found on broker after grace window".to_string(),
                );
                let _ = state.exit_plans.lock().await.upsert(plan);
                return Vec::new();
            }
        }
    }

    if let Some(hint) = observed_filled_qty_hint {
        if hint > plan.filled_qty {
            plan.filled_qty = hint;
        }
    }

    // 3. Check live broker position quantity — NEVER oversell or go short!
    let live_pos = live_long_position(&positions, &plan.symbol);
    let live_qty = live_pos.map(|p| p.qty).unwrap_or(FixedDecimal::ZERO);

    if plan.filled_qty.is_zero() && live_qty.is_zero() {
        let _ = state.exit_plans.lock().await.upsert(plan.clone());
        return plan.armed_exit_order_ids;
    }
    let entry_still_open = entry_order
        .as_ref()
        .is_some_and(|e| !e.status.is_terminal());
    if plan.filled_qty.is_positive() && live_qty.is_zero() {
        // Only mark Completed if the entry order is terminal (or no remaining entry qty open).
        // If an early partial fill sold out while the rest of the entry order is still open,
        // keep the plan alive so future partial fills of the same entry still get armed!
        if entry_still_open {
            return reset_plan_awaiting_fill(state, plan).await;
        }
        // Position has been fully closed (e.g. exit filled or closed externally).
        plan.status = GatewayExitPlanStatus::Completed;
        plan.exit_covered_qty = FixedDecimal::ZERO;
        let _ = state.exit_plans.lock().await.upsert(plan);
        return Vec::new();
    }

    let mut target_exit_qty = if plan.filled_qty.is_positive() {
        plan.filled_qty.min_val(live_qty)
    } else {
        live_qty
    };
    if plan.asset_class == AssetClass::UsOption && !target_exit_qty.is_whole_integer() {
        let whole = target_exit_qty.to_f64().floor() as i64;
        target_exit_qty = FixedDecimal::from_i64(whole).unwrap_or(FixedDecimal::ZERO);
    }
    if !target_exit_qty.is_positive() {
        return plan.armed_exit_order_ids;
    }

    // 4. Native broker bracket child-leg detection: NEVER duplicate native broker legs!
    if let Some(ref entry_id) = plan.entry_order_id {
        if detect_active_child_legs(
            entry_order.as_ref(),
            entry_id,
            &plan.symbol,
            plan.entry_side,
            &all_orders,
        ) {
            let child_ids = collect_active_child_leg_ids(entry_id, &all_orders);
            plan.armed_exit_order_ids = child_ids.clone();
            plan.exit_covered_qty = target_exit_qty;
            plan.status = GatewayExitPlanStatus::Armed;
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            let _ = state.exit_plans.lock().await.upsert(plan);
            return child_ids;
        }
    }

    let open_orders: Vec<&Order> = all_orders
        .iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    let expected_cid = deterministic_gateway_exit_client_order_id(
        plan.idempotency_key(),
        exit_cid_kind(&plan),
        plan.exit_revision,
    );

    // 5. Locate existing active resting exit order (by tracked ID or deterministic client_order_id).
    let mut active_primary: Option<Order> = open_orders
        .iter()
        .find(|o| {
            plan.primary_exit_order_id.as_deref() == Some(o.id.as_str())
                || o.client_order_id == expected_cid
        })
        .copied()
        .cloned();

    // Check tracked `primary_exit_order_id` terminal status FIRST before falling back to `expected_cid`
    // so an explicitly-canceled AI-replaced exit order is never overridden by an older replaced v1 order!
    let mut skip_expected_cid_probe = false;
    if active_primary.is_none() {
        if let Some(prev_id) = plan.primary_exit_order_id.clone() {
            if let Some(prev_order) = find_order_recursive(&all_orders, &prev_id) {
                if prev_order.status == OrderStatus::Canceled {
                    if let Some(done_ids) = handle_canceled_primary_exit(
                        state,
                        plugin,
                        &mut plan,
                        Some(prev_order),
                        entry_still_open,
                        live_qty,
                        target_exit_qty,
                    )
                    .await
                    {
                        return done_ids;
                    }
                    skip_expected_cid_probe = true;
                }
            }
        }
    }

    // If not in open_orders, probe broker `get_order_by_client_id` to catch ambiguous timeouts!
    if active_primary.is_none() && !skip_expected_cid_probe {
        if let Ok(Some(by_cid)) = plugin.get_order_by_client_id(&expected_cid).await {
            if !by_cid.status.is_terminal() {
                info!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    adopted_order_id = %by_cid.id,
                    client_order_id = %expected_cid,
                    "adopted already-accepted exit order by deterministic client_order_id"
                );
                active_primary = Some(by_cid);
            } else if matches!(
                by_cid.status,
                OrderStatus::Expired
                    | OrderStatus::Canceled
                    | OrderStatus::Rejected
                    | OrderStatus::Filled
            ) {
                // Previous revision reached terminal state while position is still open:
                // bump revision so we can cleanly re-arm (e.g. next-day option DAY expiration).
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
        }
    }

    // 6. Active resting exit exists -> check for software stop trigger or partial-fill upsizing!
    if let Some(active) = active_primary {
        plan.primary_exit_order_id = Some(active.id.clone());
        if !is_in_flight_pending_status(&active.raw_status) {
            for is_stop in [true, false] {
                let pending_cid = if is_stop {
                    plan.pending_stop_replace_cid.clone()
                } else {
                    plan.pending_resize_replace_cid.clone()
                };
                if let Some(pending_cid) = pending_cid {
                    match plugin.get_order_by_client_id(&pending_cid).await {
                        Ok(Some(rep)) if !rep.status.is_terminal() => {
                            if rep.id != active.id {
                                let replace_rev = plan.exit_revision.saturating_add(1);
                                return adopt_replaced_exit_order(
                                    state,
                                    &mut plan,
                                    &rep,
                                    replace_rev,
                                    target_exit_qty,
                                    is_stop,
                                )
                                .await;
                            }
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            plan.exit_revision = plan.exit_revision.saturating_add(1);
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        }
                        Ok(None) => {
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        }
                        Ok(Some(rep))
                            if rep.status.is_terminal() && rep.status != OrderStatus::Filled =>
                        {
                            if is_stop {
                                plan.pending_stop_replace_cid = None;
                            } else {
                                plan.pending_resize_replace_cid = None;
                            }
                            plan.exit_revision = plan.exit_revision.saturating_add(1);
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        }
                        _ => {}
                    }
                }
            }
        }
        let remaining_covered = active
            .qty
            .unwrap_or(FixedDecimal::ZERO)
            .checked_sub(active.filled_qty)
            .unwrap_or(FixedDecimal::ZERO);

        // Software-OCO stop monitoring for options / non-OCO equities:
        // If live mark <= stop_loss_price while position is open and market allows trading,
        // cancel the resting TP order first, verify terminal, re-read live qty, and submit protective stop exit!
        // Never re-trigger once `software_stop_triggered` is set or while an `exit_sl_*` stop order is active.
        let is_software_stop_active =
            plan.software_stop_triggered || active.client_order_id.starts_with("exit_sl_");
        let needs_software_stop = !is_software_stop_active
            && !matches!(active.order_class, OrderClass::Oco | OrderClass::Bracket)
            && plan.stop_loss_price.is_some_and(|sl| {
                live_pos.is_some_and(|p| p.current_price.is_positive() && p.current_price <= sl)
            });
        if needs_software_stop {
            let stop_limit_preview = plan.stop_loss_limit_price.or_else(|| {
                live_pos
                    .map(|p| p.current_price)
                    .filter(|p| p.is_positive())
            });
            let session_check = evaluate_software_stop_session(
                state,
                plugin,
                &plan,
                target_exit_qty,
                stop_limit_preview,
            )
            .await;
            if let SoftwareStopSessionCheck::Ready {
                use_extended_hours_stop,
                force_limit_order,
            } = session_check
            {
                if let Err(e) = plugin.cancel_order(&active.id).await {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!("software stop cancel of TP {} failed: {e}", active.id),
                    );
                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                    return plan.armed_exit_order_ids;
                }
                plan.software_stop_triggered = true;
                let _ = state.exit_plans.lock().await.upsert(plan.clone());

                if let Err(wait_err) =
                    wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol).await
                {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!("software stop cancel did not confirm terminal: {wait_err}"),
                    );
                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                    return plan.armed_exit_order_ids;
                }
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                let _ = state.exit_plans.lock().await.upsert(plan.clone());

                let fresh_positions = match plugin.list_positions().await {
                    Ok(p) => p,
                    Err(pos_err) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("list_positions after software stop cancel failed: {pos_err}"),
                        );
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        return plan.armed_exit_order_ids;
                    }
                };
                let fresh_qty = live_long_qty(&fresh_positions, &plan.symbol);
                if !fresh_qty.is_positive() {
                    if entry_still_open {
                        return reset_plan_awaiting_fill(state, plan).await;
                    }
                    plan.status = GatewayExitPlanStatus::Completed;
                    plan.exit_covered_qty = FixedDecimal::ZERO;
                    let _ = state.exit_plans.lock().await.upsert(plan);
                    return Vec::new();
                }
                let stop_qty = target_exit_qty.min_val(fresh_qty);
                let stop_cid = deterministic_gateway_exit_client_order_id(
                    plan.idempotency_key(),
                    "sl",
                    plan.exit_revision,
                );
                let live_mark = live_long_position(&fresh_positions, &plan.symbol)
                    .map(|p| p.current_price)
                    .filter(|p| p.is_positive())
                    .or_else(|| {
                        live_pos
                            .map(|p| p.current_price)
                            .filter(|p| p.is_positive())
                    });
                let Some(stop_req) = build_software_stop_order_request(
                    &plan,
                    stop_qty,
                    stop_cid,
                    live_mark,
                    use_extended_hours_stop,
                    force_limit_order,
                ) else {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        "software stop limit order requires stop_loss_limit_price or positive live mark"
                            .to_string(),
                    );
                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                    return plan.armed_exit_order_ids;
                };
                let wire_stop = match plugin.customize_wire_order(&stop_req) {
                    Ok(w) => w,
                    Err(e) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("software stop customize_wire_order failed: {e}"),
                        );
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        return plan.armed_exit_order_ids;
                    }
                };
                match plugin.submit_order(&wire_stop).await {
                    Ok(placed) => {
                        state.seen_fills.lock().await.track_order_id(&placed.id);
                        plan.primary_exit_order_id = Some(placed.id.clone());
                        plan.armed_exit_order_ids = collect_order_and_leg_ids(&placed);
                        plan.exit_covered_qty = stop_qty;
                        plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                        plan.status = if placed.status == OrderStatus::Filled {
                            GatewayExitPlanStatus::Completed
                        } else {
                            GatewayExitPlanStatus::Armed
                        };
                        plan.retry_count = 0;
                        plan.next_retry_at_utc = None;
                        plan.last_error = None;
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        state.emit_alert(
                            TradeAlertKind::OrderSubmitted,
                            &plan.plugin_id,
                            Some(plan.symbol.clone()),
                            Some(placed.client_order_id.clone()),
                            Some(placed.id.clone()),
                            None,
                            format!(
                                "[software_oco_stop] triggered protective stop exit for {} qty={}",
                                plan.symbol, stop_qty
                            ),
                        );
                        return plan.armed_exit_order_ids;
                    }
                    Err(e) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("software stop submit failed: {e}"),
                        );
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        return plan.armed_exit_order_ids;
                    }
                }
            }
        }

        // Self-heal persisted plans whose resting order is already `exit_sl_*` BEFORE any
        // upsize/downsize cancel+resubmit so re-submission preserves `sl` instead of `tp`.
        if active.client_order_id.starts_with("exit_sl_") && !plan.software_stop_triggered {
            plan.software_stop_triggered = true;
        }

        // Partial-fill upsize OR manual-partial-close downsize:
        // - If `target_exit_qty > remaining_covered`, upsize resting exit to cover newly filled qty.
        // - If `remaining_covered > live_qty`, downsize resting exit to `target_exit_qty` (<= live_qty)
        //   so an external/manual partial close can NEVER cause the resting exit to oversell / go short!
        let awaiting_canceled_tp_terminal =
            plan.software_stop_triggered && active.client_order_id.starts_with("exit_tp_");
        let needs_upsize = target_exit_qty > remaining_covered;
        let needs_downsize = remaining_covered > live_qty && target_exit_qty < remaining_covered;
        if !awaiting_canceled_tp_terminal && (needs_upsize || needs_downsize) {
            if is_in_flight_pending_status(&active.raw_status)
                || plan.pending_stop_replace_cid.is_some()
                || plan.pending_resize_replace_cid.is_some()
            {
                return plan.armed_exit_order_ids;
            }
            let resize_verb = if needs_downsize {
                "downsized"
            } else {
                "upsized"
            };
            if plugin_meta.capabilities.supports_order_replace {
                let replace_rev = plan.exit_revision.saturating_add(1);
                let replace_cid = deterministic_gateway_exit_client_order_id(
                    plan.idempotency_key(),
                    exit_cid_kind(&plan),
                    replace_rev,
                );
                plan.pending_resize_replace_cid = Some(replace_cid.clone());
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                let replace_req = ReplaceOrderRequest {
                    plugin_id: Some(plan.plugin_id.clone()),
                    qty: Some(target_exit_qty),
                    client_order_id: Some(replace_cid.clone()),
                    ..Default::default()
                };
                let replace_err = match plugin.replace_order(&active.id, &replace_req).await {
                    Ok(replaced) => {
                        let ids = adopt_replaced_exit_order(
                            state,
                            &mut plan,
                            &replaced,
                            replace_rev,
                            target_exit_qty,
                            false,
                        )
                        .await;
                        info!(
                            plan_id = %plan.plan_id,
                            symbol = %plan.symbol,
                            exit_order_id = %replaced.id,
                            new_qty = %target_exit_qty,
                            action = resize_verb,
                            "resized resting exit order to match live position qty"
                        );
                        return ids;
                    }
                    Err(e) => {
                        match reconcile_failed_replace(
                            state,
                            plugin,
                            &mut plan,
                            &active.id,
                            PendingReplaceMeta {
                                replace_cid: &replace_cid,
                                replace_rev,
                                fallback_qty: target_exit_qty,
                                is_software_stop: false,
                            },
                        )
                        .await
                        {
                            FailedReplaceOutcome::Adopted(ids) => {
                                info!(
                                    plan_id = %plan.plan_id,
                                    symbol = %plan.symbol,
                                    new_qty = %target_exit_qty,
                                    action = resize_verb,
                                    "adopted already-accepted exit resize replacement via client_order_id"
                                );
                                return ids;
                            }
                            FailedReplaceOutcome::AmbiguousPending => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!(
                                        "replace_order resize failed with pending recovery: {e}"
                                    ),
                                );
                                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                                return plan.armed_exit_order_ids;
                            }
                            FailedReplaceOutcome::OriginalOpenRetryable => e,
                        }
                    }
                };
                match replace_err {
                    GatewayError::Unavailable(msg) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("replace_order resize unavailable: {msg}"),
                        );
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        return plan.armed_exit_order_ids;
                    }
                    e => {
                        warn!(
                            plan_id = %plan.plan_id,
                            symbol = %plan.symbol,
                            error = %e,
                            "replace_order resize rejected; falling back to verified cancel+replace"
                        );
                        if let Err(cancel_err) = plugin.cancel_order(&active.id).await {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!("cancel before resize failed: {cancel_err}"),
                            );
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                            return plan.armed_exit_order_ids;
                        }
                        if let Err(wait_err) =
                            wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol).await
                        {
                            mark_plan_retry_pending(
                                state,
                                &mut plan,
                                format!(
                                    "cancel before resize did not confirm terminal: {wait_err}"
                                ),
                            );
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                            return plan.armed_exit_order_ids;
                        }
                        let fresh_positions = match plugin.list_positions().await {
                            Ok(p) => p,
                            Err(pos_err) => {
                                mark_plan_retry_pending(
                                    state,
                                    &mut plan,
                                    format!("list_positions after resize cancel failed: {pos_err}"),
                                );
                                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                                return plan.armed_exit_order_ids;
                            }
                        };
                        let fresh_live_qty = live_long_qty(&fresh_positions, &plan.symbol);
                        if !fresh_live_qty.is_positive() {
                            if entry_still_open {
                                return reset_plan_awaiting_fill(state, plan).await;
                            }
                            plan.primary_exit_order_id = None;
                            plan.armed_exit_order_ids.clear();
                            plan.exit_covered_qty = FixedDecimal::ZERO;
                            plan.status = GatewayExitPlanStatus::Completed;
                            let _ = state.exit_plans.lock().await.upsert(plan);
                            return Vec::new();
                        }
                        target_exit_qty = target_exit_qty.min_val(fresh_live_qty);
                        plan.exit_revision = plan.exit_revision.saturating_add(1);
                        plan.primary_exit_order_id = None;
                        plan.exit_covered_qty = FixedDecimal::ZERO;
                    }
                }
            } else {
                // Broker does not support native replace_order -> verified cancel + re-submit.
                if let Err(cancel_err) = plugin.cancel_order(&active.id).await {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!("cancel before resize failed: {cancel_err}"),
                    );
                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                    return plan.armed_exit_order_ids;
                }
                if let Err(wait_err) =
                    wait_for_order_terminal(plugin.as_ref(), &active.id, &plan.symbol).await
                {
                    mark_plan_retry_pending(
                        state,
                        &mut plan,
                        format!("cancel before resize did not confirm terminal: {wait_err}"),
                    );
                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                    return plan.armed_exit_order_ids;
                }
                let fresh_positions = match plugin.list_positions().await {
                    Ok(p) => p,
                    Err(pos_err) => {
                        mark_plan_retry_pending(
                            state,
                            &mut plan,
                            format!("list_positions after resize cancel failed: {pos_err}"),
                        );
                        let _ = state.exit_plans.lock().await.upsert(plan.clone());
                        return plan.armed_exit_order_ids;
                    }
                };
                let fresh_live_qty = live_long_qty(&fresh_positions, &plan.symbol);
                if !fresh_live_qty.is_positive() {
                    if entry_still_open {
                        return reset_plan_awaiting_fill(state, plan).await;
                    }
                    plan.primary_exit_order_id = None;
                    plan.armed_exit_order_ids.clear();
                    plan.exit_covered_qty = FixedDecimal::ZERO;
                    plan.status = GatewayExitPlanStatus::Completed;
                    let _ = state.exit_plans.lock().await.upsert(plan);
                    return Vec::new();
                }
                target_exit_qty = target_exit_qty.min_val(fresh_live_qty);
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
        } else {
            // Already cleanly covered by active resting exit!
            // If a protective Limit stop (`exit_sl_*` with auto-limit, no explicit user stop_loss_limit_price)
            // rests above the live mark, >= 30s cooldown elapsed, and session matches, step limit downward.
            let in_flight_pending = is_in_flight_pending_status(&active.raw_status)
                || plan.pending_stop_replace_cid.is_some()
                || plan.pending_resize_replace_cid.is_some();
            if (plan.software_stop_triggered || active.client_order_id.starts_with("exit_sl_"))
                && !active.client_order_id.starts_with("exit_tp_")
                && !in_flight_pending
                && active.order_type == OrderType::Limit
                && plan.stop_loss_limit_price.is_none()
                && plugin_meta.capabilities.supports_order_replace
                && is_stop_reprice_due(&plan)
            {
                if let (Some(resting_limit), Some(mark)) = (
                    active.limit_price.filter(|p| p.is_positive()),
                    live_pos
                        .map(|p| p.current_price)
                        .filter(|p| p.is_positive()),
                ) {
                    if mark < resting_limit {
                        let session_ready = matches!(
                            evaluate_software_stop_session(
                                state,
                                plugin,
                                &plan,
                                remaining_covered,
                                Some(mark),
                            )
                            .await,
                            SoftwareStopSessionCheck::Ready {
                                use_extended_hours_stop,
                                ..
                            } if plan.asset_class == AssetClass::UsOption
                                || use_extended_hours_stop == active.extended_hours
                        );
                        if session_ready {
                            let replace_rev = plan.exit_revision.saturating_add(1);
                            let replace_cid = deterministic_gateway_exit_client_order_id(
                                plan.idempotency_key(),
                                "sl",
                                replace_rev,
                            );
                            plan.pending_stop_replace_cid = Some(replace_cid.clone());
                            let _ = state.exit_plans.lock().await.upsert(plan.clone());
                            let replace_req = ReplaceOrderRequest {
                                plugin_id: Some(plan.plugin_id.clone()),
                                limit_price: Some(mark),
                                client_order_id: Some(replace_cid.clone()),
                                ..Default::default()
                            };
                            match plugin.replace_order(&active.id, &replace_req).await {
                                Ok(replaced) => {
                                    plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                                    let ids = adopt_replaced_exit_order(
                                        state,
                                        &mut plan,
                                        &replaced,
                                        replace_rev,
                                        remaining_covered,
                                        true,
                                    )
                                    .await;
                                    info!(
                                        plan_id = %plan.plan_id,
                                        symbol = %plan.symbol,
                                        exit_order_id = %replaced.id,
                                        old_limit = %resting_limit,
                                        new_limit = %mark,
                                        "repriced resting software stop limit downward to live mark"
                                    );
                                    return ids;
                                }
                                Err(e) => {
                                    plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                                    if let FailedReplaceOutcome::Adopted(ids) =
                                        reconcile_failed_replace(
                                            state,
                                            plugin,
                                            &mut plan,
                                            &active.id,
                                            PendingReplaceMeta {
                                                replace_cid: &replace_cid,
                                                replace_rev,
                                                fallback_qty: remaining_covered,
                                                is_software_stop: true,
                                            },
                                        )
                                        .await
                                    {
                                        return ids;
                                    }
                                    let _ = state.exit_plans.lock().await.upsert(plan.clone());
                                    warn!(
                                        plan_id = %plan.plan_id,
                                        symbol = %plan.symbol,
                                        exit_order_id = %active.id,
                                        error = %state.scrub_error_text(&e.to_string()),
                                        "software stop mark-reprice failed; retaining recovery state"
                                    );
                                    return plan.armed_exit_order_ids;
                                }
                            }
                        }
                    }
                }
            }
            plan.armed_exit_order_ids = collect_order_and_leg_ids(&active);
            plan.exit_covered_qty = remaining_covered;
            if awaiting_canceled_tp_terminal {
                // Preserve RetryPending backoff/error while an already-canceled TP finishes going terminal.
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                return plan.armed_exit_order_ids;
            }
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            plan.status = if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
                GatewayExitPlanStatus::PartiallyArmed
            } else {
                GatewayExitPlanStatus::Armed
            };
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        }
    } else if let Some(prev_id) = plan.primary_exit_order_id.clone() {
        // Previously tracked exit order is no longer open.
        // - If it EXPIRED (e.g. option DAY limit expired at 16:00 ET / done_for_day) or was
        //   broker-rejected, bump revision and re-arm at next regular open!
        // - If it was EXPLICITLY CANCELED (e.g. AI cancel-before-close), do NOT fight the caller;
        //   mark the plan Canceled cleanly.
        let prev_order = find_order_recursive(&all_orders, &prev_id);
        match prev_order.map(|o| o.status) {
            Some(OrderStatus::Canceled) => {
                if let Some(done_ids) = handle_canceled_primary_exit(
                    state,
                    plugin,
                    &mut plan,
                    prev_order,
                    entry_still_open,
                    live_qty,
                    target_exit_qty,
                )
                .await
                {
                    return done_ids;
                }
            }
            Some(OrderStatus::Expired | OrderStatus::Rejected) | None => {
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
            Some(OrderStatus::Filled) => {
                // Prior exit filled, yet `live_qty > 0` (partial fill or add-on) -> re-arm remainder.
                plan.exit_revision = plan.exit_revision.saturating_add(1);
                plan.primary_exit_order_id = None;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
            }
            _ => {}
        }
    }

    // 7. For options, ensure options regular trading hours are currently open before placing/re-arming!
    if plan.asset_class == AssetClass::UsOption
        && (state.config.enforce_market_hours || plugin.has_explicit_clock_override())
    {
        match plugin.get_clock().await {
            Ok(clock) if clock.can_trade_options && clock.is_open => {}
            Ok(clock) => {
                debug!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    session_phase = %clock.session_phase,
                    "deferring option SELL_TO_CLOSE arm/re-arm until regular options market open"
                );
                plan.status = GatewayExitPlanStatus::Armed;
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                let _ = state.exit_plans.lock().await.upsert(plan);
                return Vec::new();
            }
            Err(e) => {
                mark_plan_retry_pending(state, &mut plan, format!("get_clock failed: {e}"));
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                return plan.armed_exit_order_ids;
            }
        }
    }

    // 8. Recompute deterministic client_order_id and double-check broker before submitting!
    let submit_cid = deterministic_gateway_exit_client_order_id(
        plan.idempotency_key(),
        exit_cid_kind(&plan),
        plan.exit_revision,
    );
    if let Ok(Some(existing)) = plugin.get_order_by_client_id(&submit_cid).await {
        if !existing.status.is_terminal() {
            plan.primary_exit_order_id = Some(existing.id.clone());
            plan.armed_exit_order_ids = collect_order_and_leg_ids(&existing);
            plan.exit_covered_qty = existing.qty.unwrap_or(target_exit_qty);
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            plan.status = if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
                GatewayExitPlanStatus::PartiallyArmed
            } else {
                GatewayExitPlanStatus::Armed
            };
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        }
    }

    let live_mark_price = live_long_position(&positions, &plan.symbol)
        .map(|p| p.current_price)
        .filter(|p| p.is_positive());
    let exit_req = if plan.software_stop_triggered {
        let stop_limit_preview = plan.stop_loss_limit_price.or(live_mark_price);
        let (use_extended_hours_stop, force_limit_order) = match evaluate_software_stop_session(
            state,
            plugin,
            &plan,
            target_exit_qty,
            stop_limit_preview,
        )
        .await
        {
            SoftwareStopSessionCheck::Ready {
                use_extended_hours_stop,
                force_limit_order,
            } => (use_extended_hours_stop, force_limit_order),
            SoftwareStopSessionCheck::DeferClosed { reason } => {
                debug!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    reason = %reason,
                    "deferring protective software stop until tradable session"
                );
                plan.status = if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
                    GatewayExitPlanStatus::PartiallyArmed
                } else {
                    GatewayExitPlanStatus::Armed
                };
                plan.armed_exit_order_ids.clear();
                plan.exit_covered_qty = FixedDecimal::ZERO;
                let _ = state.exit_plans.lock().await.upsert(plan);
                return Vec::new();
            }
            SoftwareStopSessionCheck::ClockUnavailableRetry { reason } => {
                mark_plan_retry_pending(state, &mut plan, reason);
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                return plan.armed_exit_order_ids;
            }
        };
        let Some(req) = build_software_stop_order_request(
            &plan,
            target_exit_qty,
            submit_cid.clone(),
            live_mark_price,
            use_extended_hours_stop,
            force_limit_order,
        ) else {
            mark_plan_retry_pending(
                state,
                &mut plan,
                "software stop limit order requires stop_loss_limit_price or positive live mark"
                    .to_string(),
            );
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        };
        req
    } else {
        let Some(req) = build_exit_order_request(
            &plan,
            target_exit_qty,
            submit_cid.clone(),
            plugin_meta.capabilities.supports_oco_orders,
            live_mark_price,
        ) else {
            plan.status = GatewayExitPlanStatus::Completed;
            let _ = state.exit_plans.lock().await.upsert(plan);
            return Vec::new();
        };
        req
    };

    let wire_exit = match plugin.customize_wire_order(&exit_req) {
        Ok(w) => w,
        Err(e) => {
            mark_plan_retry_pending(
                state,
                &mut plan,
                format!("customize_wire_order for exit failed: {e}"),
            );
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            return plan.armed_exit_order_ids;
        }
    };

    match plugin.submit_order(&wire_exit).await {
        Ok(placed) => {
            state.seen_fills.lock().await.track_order_id(&placed.id);
            let is_rearm = plan.exit_revision > 1;
            plan.primary_exit_order_id = Some(placed.id.clone());
            plan.armed_exit_order_ids = collect_order_and_leg_ids(&placed);
            plan.exit_covered_qty = target_exit_qty;
            if plan.software_stop_triggered {
                plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
            }
            plan.retry_count = 0;
            plan.next_retry_at_utc = None;
            plan.last_error = None;
            plan.alerted_retry_failure = false;
            plan.status = if placed.status == OrderStatus::Filled {
                GatewayExitPlanStatus::Completed
            } else if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
                GatewayExitPlanStatus::PartiallyArmed
            } else {
                GatewayExitPlanStatus::Armed
            };
            let _ = state.exit_plans.lock().await.upsert(plan.clone());

            state.emit_alert(
                TradeAlertKind::OrderSubmitted,
                &plan.plugin_id,
                Some(plan.symbol.clone()),
                Some(placed.client_order_id.clone()),
                Some(placed.id.clone()),
                None,
                format!(
                    "[gateway_exit_{}] {} {} qty={} @ tp={} sl={}",
                    if is_rearm { "rearmed" } else { "armed" },
                    placed.side.as_str(),
                    plan.symbol,
                    target_exit_qty,
                    plan.take_profit_price
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                    plan.stop_loss_price
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".to_string()),
                ),
            );
            info!(
                plan_id = %plan.plan_id,
                symbol = %plan.symbol,
                exit_order_id = %placed.id,
                qty = %target_exit_qty,
                revision = plan.exit_revision,
                "gateway armed resting exit order"
            );
            plan.armed_exit_order_ids
        }
        Err(err) => {
            // CRITICAL: On ambiguous timeout / 5xx error, probe broker `get_order_by_client_id`
            // immediately so if the broker actually accepted the order we adopt it instead of duplicating!
            if let Ok(Some(adopted)) = plugin.get_order_by_client_id(&submit_cid).await {
                state.seen_fills.lock().await.track_order_id(&adopted.id);
                plan.primary_exit_order_id = Some(adopted.id.clone());
                plan.armed_exit_order_ids = collect_order_and_leg_ids(&adopted);
                plan.exit_covered_qty = adopted.qty.unwrap_or(target_exit_qty);
                if plan.software_stop_triggered {
                    plan.last_stop_reprice_at_utc = Some(Utc::now().to_rfc3339());
                }
                plan.retry_count = 0;
                plan.next_retry_at_utc = None;
                plan.last_error = None;
                plan.status = if adopted.status == OrderStatus::Filled {
                    GatewayExitPlanStatus::Completed
                } else if plan.entry_qty.is_positive() && plan.filled_qty < plan.entry_qty {
                    GatewayExitPlanStatus::PartiallyArmed
                } else {
                    GatewayExitPlanStatus::Armed
                };
                let _ = state.exit_plans.lock().await.upsert(plan.clone());
                info!(
                    plan_id = %plan.plan_id,
                    symbol = %plan.symbol,
                    adopted_order_id = %adopted.id,
                    client_order_id = %submit_cid,
                    "adopted exit order after ambiguous broker error (zero duplicate sell)"
                );
                return plan.armed_exit_order_ids;
            }

            mark_plan_retry_pending(state, &mut plan, format!("exit submit failed: {err}"));
            let _ = state.exit_plans.lock().await.upsert(plan.clone());
            warn!(
                plan_id = %plan.plan_id,
                symbol = %plan.symbol,
                retry_count = plan.retry_count,
                error = %state.scrub_error_text(&err.to_string()),
                "gateway exit order placement failed; scheduled retry with backoff"
            );
            plan.armed_exit_order_ids
        }
    }
}

/// Trigger gateway-owned exit arming when a fill event arrives, populating
/// `event.armed_exit_order_ids` before signed callback dispatch.
pub async fn arm_exit_on_fill_event(
    state: &GatewayState,
    plugin: &Arc<dyn BrokerPlugin>,
    event: &mut OrderFillCallbackEvent,
) {
    if !event.side.eq_ignore_ascii_case("buy") {
        return;
    }
    let plan = {
        let store = state.exit_plans.lock().await;
        store.find_by_entry(&event.plugin_id, &event.order_id, &event.client_order_id)
    };
    let Some(plan) = plan else {
        return;
    };
    let filled_hint = FixedDecimal::from_str_rounded(&event.filled_qty)
        .ok()
        .filter(|q| q.is_positive());
    let armed_ids = arm_or_upsize_exit_for_plan(state, plugin, &plan.plan_id, filled_hint).await;
    if !armed_ids.is_empty() {
        event.armed_exit_order_ids = armed_ids;
    }
}

/// Reconcile ALL active write-ahead exit plans for `plugin` (called on startup after container
/// restart and on every fast watcher tick to drive retries, partial-fill recovery, software stops,
/// and next-open multi-day option re-arming).
pub async fn reconcile_exit_plans_for_plugin(state: &GatewayState, plugin: &Arc<dyn BrokerPlugin>) {
    let plugin_id = plugin.metadata().id;
    let active_plans = {
        let store = state.exit_plans.lock().await;
        store.list_active_for_plugin(&plugin_id)
    };
    for plan in active_plans {
        let _ = arm_or_upsize_exit_for_plan(state, plugin, &plan.plan_id, None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn deterministic_client_order_id_is_stable_and_broker_safe() {
        let a = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 1);
        let b = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 1);
        let c = deterministic_gateway_exit_client_order_id("ord-1234567890", "tp", 2);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("exit_tp_"));
        assert!(a.len() <= 48);
        assert!(gateway_core::validate_client_order_id(&a).is_ok());
    }

    #[test]
    fn corrupt_pending_exit_plans_file_is_quarantined_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(PENDING_EXIT_PLANS_FILE_NAME);
        fs::write(&path, b"{ truncated corrupt json").unwrap();

        let (store, quarantined) = GatewayExitPlanStore::open_or_quarantine(dir.path());
        assert!(store.list_all().is_empty());
        let qpath = quarantined.expect("corrupt file should be quarantined");
        assert!(qpath.exists());
        assert!(!path.exists());
        assert!(qpath
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("pending_exit_plans.json.corrupt."));
    }
}
