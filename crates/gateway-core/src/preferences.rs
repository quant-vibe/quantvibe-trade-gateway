//! Persistent **User Trading Preferences** and Stage B **Pending Approval Queue** types.
//!
//! Enforced in the non-bypassable common layer (`gateway-core::policy`) BEFORE any broker plugin
//! hook is ever invoked.

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
use crate::policy::RiskPolicyConfig;
use crate::types::{ExecutionEnvironment, OrderRequest};
use crate::wash_sale::WashSalePolicy;
use serde::{Deserialize, Serialize};
#[cfg(feature = "native")]
use std::fs;
#[cfg(feature = "native")]
use std::io::Write;
#[cfg(feature = "native")]
use std::path::Path;
#[cfg(feature = "native")]
use tempfile::NamedTempFile;

/// Authoritative User Trading Preferences enforced inside the gateway common layer.
///
/// Strictly non-secret (safe to inspect and edit via Protobuf API & localhost UI).
/// Broker API keys remain isolated exclusively inside the write-only encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserTradingPreferences {
    /// Allowed US equity/option symbols (canonicalized automatically: `BRK.B` == `BRK-B`).
    #[serde(default)]
    pub allowed_symbols: Vec<String>,
    /// Blocked US equity/option symbols (canonicalized automatically: `BRK.B` == `BRK-B`).
    #[serde(default)]
    pub blocked_symbols: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_equities: bool,
    #[serde(default = "default_true")]
    pub allow_options: bool,
    #[serde(default)]
    pub allow_short_equity: bool,
    #[serde(default = "default_true")]
    pub allow_extended_hours: bool,
    #[serde(default = "default_true")]
    pub allow_fractional_shares: bool,
    #[serde(default)]
    pub allow_naked_short_calls: bool,
    pub max_order_notional: FixedDecimal,
    /// Fractional ratio of equity NAV (e.g. `0.25` = 25%).
    pub max_single_position_pct: FixedDecimal,
    /// Maximum tolerated daily realized/unrealized loss in USD (positive value, e.g. `2500`).
    pub max_daily_loss: FixedDecimal,
    /// Maximum tolerated peak-to-trough equity drawdown ratio (e.g. `0.15` = 15%, `0` disables).
    #[serde(default = "default_max_drawdown_pct")]
    pub max_drawdown_pct: FixedDecimal,
    pub max_orders_per_day: usize,
    /// Stage B approval gate: when `true`, ALL opening orders enter the pending approval queue.
    #[serde(default)]
    pub require_approval: bool,
    /// Stage B threshold: opening orders with notional >= threshold require operator approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_threshold_usd: Option<FixedDecimal>,
    /// Mandatory broker-native bracket protection (`order_class=bracket`, TP + SL, `time_in_force=gtc`)
    /// on opening US equity entries so positions self-exit even if the AI agent crashes.
    #[serde(default = "default_true")]
    pub require_bracket_on_entry: bool,
    /// Configurable IRS 30-day wash-sale realized-loss protection (`block` default | `warn` | `off`).
    #[serde(default)]
    pub wash_sale_policy: WashSalePolicy,
    /// Optional permanent hard USD ceiling on total deployed capital (`None` = uncapped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_invested_cap_usd: Option<FixedDecimal>,
    #[serde(default)]
    pub updated_at_utc: String,
}

fn default_true() -> bool {
    true
}

fn default_max_drawdown_pct() -> FixedDecimal {
    FixedDecimal::from_str_exact("0.15").unwrap()
}

impl Default for UserTradingPreferences {
    fn default() -> Self {
        Self {
            allowed_symbols: Vec::new(),
            blocked_symbols: Vec::new(),
            allow_equities: true,
            allow_options: true,
            allow_short_equity: false,
            allow_extended_hours: true,
            allow_fractional_shares: true,
            allow_naked_short_calls: false,
            max_order_notional: FixedDecimal::from_i64(25_000).unwrap(),
            max_single_position_pct: FixedDecimal::from_str_exact("0.25").unwrap(),
            max_daily_loss: FixedDecimal::from_i64(2_500).unwrap(),
            max_drawdown_pct: default_max_drawdown_pct(),
            max_orders_per_day: 100,
            require_approval: false,
            approval_threshold_usd: None,
            require_bracket_on_entry: true,
            wash_sale_policy: WashSalePolicy::Block,
            target_invested_cap_usd: None,
            updated_at_utc: String::new(),
        }
    }
}

impl UserTradingPreferences {
    /// Validate preference numeric invariants fail-closed before saving.
    pub fn validate(&self) -> Result<(), GatewayError> {
        if !self.max_order_notional.is_positive() {
            return Err(GatewayError::Validation(
                "max_order_notional must be strictly positive".to_string(),
            ));
        }
        if self.max_single_position_pct.is_negative() || self.max_single_position_pct > FixedDecimal::ONE
        {
            return Err(GatewayError::Validation(
                "max_single_position_pct must be within [0, 1]".to_string(),
            ));
        }
        if self.max_daily_loss.is_negative() {
            return Err(GatewayError::Validation(
                "max_daily_loss must be non-negative".to_string(),
            ));
        }
        if self.max_drawdown_pct.is_negative() || self.max_drawdown_pct > FixedDecimal::ONE {
            return Err(GatewayError::Validation(
                "max_drawdown_pct must be within [0, 1]".to_string(),
            ));
        }
        if let Some(thresh) = self.approval_threshold_usd {
            if !thresh.is_positive() {
                return Err(GatewayError::Validation(
                    "approval_threshold_usd must be strictly positive when set".to_string(),
                ));
            }
        }
        if let Some(cap) = self.target_invested_cap_usd {
            if cap.is_negative() {
                return Err(GatewayError::Validation(
                    "target_invested_cap_usd must be non-negative when set".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Build a [`RiskPolicyConfig`] bound to `environment` from these user preferences.
    pub fn to_risk_policy(&self, environment: ExecutionEnvironment) -> RiskPolicyConfig {
        RiskPolicyConfig {
            environment,
            max_order_notional: self.max_order_notional,
            max_single_position_pct: self.max_single_position_pct,
            max_daily_loss: self.max_daily_loss,
            max_drawdown_pct: self.max_drawdown_pct,
            max_orders_per_day: self.max_orders_per_day,
            allow_equities: self.allow_equities,
            allow_short_equity: self.allow_short_equity,
            allow_options: self.allow_options,
            allow_naked_short_calls: self.allow_naked_short_calls,
            allow_extended_hours: self.allow_extended_hours,
            allow_fractional_shares: self.allow_fractional_shares,
            allowed_symbols: self.allowed_symbols.clone(),
            blocked_symbols: self.blocked_symbols.clone(),
            require_approval: self.require_approval,
            approval_threshold_usd: self.approval_threshold_usd,
            require_bracket_on_entry: self.require_bracket_on_entry,
            wash_sale_policy: self.wash_sale_policy,
            target_invested_cap_usd: self.target_invested_cap_usd,
        }
    }

    pub fn from_risk_policy(cfg: &RiskPolicyConfig) -> Self {
        Self {
            allowed_symbols: cfg.allowed_symbols.clone(),
            blocked_symbols: cfg.blocked_symbols.clone(),
            allow_equities: cfg.allow_equities,
            allow_options: cfg.allow_options,
            allow_short_equity: cfg.allow_short_equity,
            allow_extended_hours: cfg.allow_extended_hours,
            allow_fractional_shares: cfg.allow_fractional_shares,
            allow_naked_short_calls: cfg.allow_naked_short_calls,
            max_order_notional: cfg.max_order_notional,
            max_single_position_pct: cfg.max_single_position_pct,
            max_daily_loss: cfg.max_daily_loss,
            max_drawdown_pct: cfg.max_drawdown_pct,
            max_orders_per_day: cfg.max_orders_per_day,
            require_approval: cfg.require_approval,
            approval_threshold_usd: cfg.approval_threshold_usd,
            require_bracket_on_entry: cfg.require_bracket_on_entry,
            wash_sale_policy: cfg.wash_sale_policy,
            target_invested_cap_usd: cfg.target_invested_cap_usd,
            updated_at_utc: String::new(),
        }
    }

    #[cfg(feature = "native")]
    pub fn load_file(path: &Path) -> Result<Option<Self>, GatewayError> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(GatewayError::Vault(
                    "refusing symlinked preferences file".to_string(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(GatewayError::Vault(format!(
                    "failed inspecting preferences file: {e}"
                )));
            }
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| GatewayError::Vault(format!("failed reading preferences file: {e}")))?;
        let prefs: Self = serde_json::from_str(&raw)
            .map_err(|e| GatewayError::Validation(format!("corrupt preferences JSON: {e}")))?;
        prefs.validate()?;
        Ok(Some(prefs))
    }

    #[cfg(feature = "native")]
    pub fn save_file_atomic(&self, path: &Path) -> Result<(), GatewayError> {
        self.validate()?;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(GatewayError::Vault(
                    "refusing symlinked preferences file".to_string(),
                ));
            }
        }
        let parent = path
            .parent()
            .ok_or_else(|| GatewayError::Vault("preferences path missing parent".to_string()))?;
        if !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| GatewayError::Vault(format!("failed creating preferences dir: {e}")))?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| GatewayError::Vault(format!("failed serializing preferences: {e}")))?;
        let mut tmp = NamedTempFile::new_in(parent)
            .map_err(|e| GatewayError::Vault(format!("failed creating temp preferences file: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600)).map_err(|e| {
                GatewayError::Vault(format!("failed setting 0600 on preferences file: {e}"))
            })?;
        }
        tmp.write_all(&bytes)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|e| GatewayError::Vault(format!("failed writing preferences: {e}")))?;
        tmp.persist(path)
            .map_err(|e| GatewayError::Vault(format!("failed persisting preferences: {e}")))?;
        Ok(())
    }
}

/// Lifecycle state of a Stage B operator approval request inside the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

/// Stage B pending order awaiting explicit operator approval before broker submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalOrder {
    pub approval_id: String,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub canonical_symbol: String,
    pub estimated_notional: Option<FixedDecimal>,
    pub reason: String,
    pub status: ApprovalStatus,
    pub created_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_order_id: Option<String>,
    pub request: OrderRequest,
}
