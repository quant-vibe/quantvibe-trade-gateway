//! Core domain types, Protobuf wire contracts (`proto`), exact `10^-9` fixed-point decimal math,
//! US share-class symbol normalization (`BRK.B` <-> `BRK-B`), pre-trade execution risk policy
//! engine, Software-OCO exit monitor engine (`oco`), XNYS market calendar & broker reconciliation
//! (`reconcile`), DLP secret redaction, and write-only encrypted credential vault (`vault`).
//!
//! Compiles cleanly on both native targets (`default = ["native"]`) and `wasm32-unknown-unknown`
//! (`--no-default-features`) for Cloudflare Workers and Queues.

pub mod alerts;
pub mod cedar_guard;
pub mod decimal;
pub mod dlp;
pub mod error;
pub mod market_hours;
pub mod oco;
pub mod policy;
pub mod preferences;
pub mod proto;
pub mod reconcile;
pub mod symbol;
pub mod types;
pub mod vault;
pub mod wash_sale;
pub mod wash_sale_impact;

pub use alerts::{
    validate_alert_destination_url, AlertDestinationKind, AlertDestinationStatus,
    SaveAlertDestinationRequest, TradeAlert, TradeAlertKind, TradeAlertLedger,
};
pub use cedar_guard::{
    authorize_cedar_cancel_order, authorize_cedar_live_execution, evaluate_cedar_pre_trade,
    evaluate_cedar_pre_trade_with_engine, CedarGuardOutcome,
};
pub use decimal::{DecimalError, FixedDecimal, NANOS_PER_UNIT};
pub use dlp::{redact_secrets, SecretString};
pub use error::GatewayError;
#[cfg(feature = "native")]
pub use market_hours::current_us_market_clock;
pub use market_hours::{
    evaluate_us_market_clock, infer_us_market_session, is_xnys_holiday, is_xnys_session,
    merge_broker_clock_with_schedule, next_xnys_trading_day_after, xnys_close_local_time,
    ScheduleMode,
};
pub use oco::{
    compute_bounded_exit_limit, effective_option_tick_nanos, evaluate_oco_monitors,
    is_live_quote_usable_for_oco, OcoActionKind, OcoMarketSession, OcoMonitorSpec, OcoQuote,
    OcoRecommendedAction, OcoScanConfig, OcoScanOutput, OvernightStopMode,
    PendingOvernightStopConfirmation,
};
pub use policy::{
    build_effective_replaced_order_request,
    build_effective_replaced_order_request_with_open_orders, evaluate_pre_trade_policy,
    validate_client_order_id, IdempotencyLedger, KillSwitchState, LiveSafetyLocks, PolicyContext,
    PolicyDecision, PolicyVerdict, RiskPolicyConfig,
};
pub use preferences::{ApprovalStatus, PendingApprovalOrder, UserTradingPreferences};
pub use proto::CONTENT_TYPE_PROTOBUF;
pub use reconcile::{
    canonical_account_scope, is_open_working_opening_order, reconcile_positions, PositionDrift,
    ReconcileSummary,
};
pub use symbol::{
    canonical_symbol_eq, canonicalize_symbol, canonicalize_us_share_class_symbol,
    extract_option_underlying_canonical, format_occ_option_symbol, is_occ_option_symbol,
    option_root_matches_equity, parse_occ_option_symbol, to_dot_share_class_symbol,
    ParsedOccOption,
};
pub use types::{
    mask_account_label, Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter,
    HealthStatus, LiveQuote, MarketClock, Order, OrderClass, OrderFillCallbackEvent, OrderFilter,
    OrderRequest, OrderSide, OrderStatus, OrderType, PluginCapabilities, Position, PositionIntent,
    ReplaceOrderRequest, StopLossSpec, TakeProfitSpec, TimeInForce,
};
#[cfg(feature = "native")]
pub use vault::WriteOnlyCredentialVault;
pub use vault::{validate_profile_id, CredentialStatus, SaveCredentialsRequest, VaultSecrets};
pub use wash_sale::{
    check_opposite_side_wash_trade_conflict, extract_realized_loss_events_from_fills,
    reconstruct_wash_sale_cooldowns, wash_sale_matches_order, WashSaleCooldown, WashSaleLossEvent,
    WashSalePolicy, IRS_WASH_SALE_WINDOW_DAYS,
};
pub use wash_sale_impact::{
    compute_wash_sale_impact, WashSaleDisallowedEvent, WashSaleImpactSummary,
};
