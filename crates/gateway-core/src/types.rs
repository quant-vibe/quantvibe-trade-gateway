//! Vendor-neutral trading domain models shared across plugins, policy engine, and HTTP API.

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Strictly segregated execution environment (`paper` vs `live`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEnvironment {
    Paper,
    Live,
}

impl ExecutionEnvironment {
    pub fn parse(raw: &str) -> Result<Self, GatewayError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "paper" => Ok(Self::Paper),
            "live" => Ok(Self::Live),
            other => Err(GatewayError::Validation(format!(
                "unsupported execution environment {other:?}; expected \"paper\" or \"live\""
            ))),
        }
    }

    #[inline]
    pub fn is_paper(self) -> bool {
        matches!(self, Self::Paper)
    }

    #[inline]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paper => "paper",
            Self::Live => "live",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetClass {
    UsEquity,
    UsOption,
    Crypto,
    Other(String),
}

impl AssetClass {
    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "us_equity" | "equity" | "stock" => Self::UsEquity,
            "us_option" | "option" => Self::UsOption,
            "crypto" => Self::Crypto,
            "" => Self::UsEquity,
            other => Self::Other(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderSide {
    Buy,
    Sell,
}

impl OrderSide {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Buy => "buy",
            Self::Sell => "sell",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderType {
    Market,
    Limit,
    Stop,
    StopLimit,
    TrailingStop,
}

impl OrderType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Market => "market",
            Self::Limit => "limit",
            Self::Stop => "stop",
            Self::StopLimit => "stop_limit",
            Self::TrailingStop => "trailing_stop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OrderClass {
    #[default]
    Simple,
    Bracket,
    Oco,
    Oto,
}

impl OrderClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Bracket => "bracket",
            Self::Oco => "oco",
            Self::Oto => "oto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimeInForce {
    #[default]
    Day,
    Gtc,
    Opg,
    Cls,
    Ioc,
    Fok,
}

impl TimeInForce {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Gtc => "gtc",
            Self::Opg => "opg",
            Self::Cls => "cls",
            Self::Ioc => "ioc",
            Self::Fok => "fok",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PositionIntent {
    BuyToOpen,
    BuyToClose,
    SellToOpen,
    SellToClose,
}

impl PositionIntent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BuyToOpen => "buy_to_open",
            Self::BuyToClose => "buy_to_close",
            Self::SellToOpen => "sell_to_open",
            Self::SellToClose => "sell_to_close",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    New,
    Submitted,
    PartiallyFilled,
    Filled,
    Canceled,
    Expired,
    Rejected,
}

impl OrderStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Filled | Self::Canceled | Self::Expired | Self::Rejected
        )
    }

    pub fn from_broker_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "new" => Self::New,
            "accepted"
            | "accepted_for_bidding"
            | "pending_new"
            | "pending_replace"
            | "pending_cancel"
            | "submitted"
            | "queued"
            | "unconfirmed"
            | "confirmed"
            | "held"
            | "stopped"
            | "calculated" => Self::Submitted,
            "partially_filled" => Self::PartiallyFilled,
            "filled" => Self::Filled,
            "canceled" | "cancelled" | "replaced" => Self::Canceled,
            "expired" | "done_for_day" => Self::Expired,
            "rejected" | "failed" | "suspended" => Self::Rejected,
            _ => Self::Submitted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeProfitSpec {
    pub limit_price: FixedDecimal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopLossSpec {
    pub stop_price: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_price: Option<FixedDecimal>,
}

/// Plugin capability advertisement used by policy engine, broker layer, and UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PluginCapabilities {
    pub supports_paper: bool,
    pub supports_live: bool,
    pub supports_equities: bool,
    pub supports_options: bool,
    pub supports_fractional: bool,
    pub supports_extended_hours: bool,
    pub supports_bracket_orders: bool,
    pub supports_oco_orders: bool,
    pub supports_order_replace: bool,
}

/// Alias emphasizing broker-layer capability inspection.
pub type BrokerCapabilities = PluginCapabilities;

/// Plugin health report returned by `/healthz` and `BrokerPlugin::health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ok: bool,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Canonical broker account snapshot (never includes raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub account_id: String,
    /// Masked account identifier safe for UI/logging (e.g. `***4821`).
    pub account_label: String,
    pub status: String,
    pub currency: String,
    pub cash: FixedDecimal,
    pub buying_power: FixedDecimal,
    pub equity: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_marginable_buying_power: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_equity: Option<FixedDecimal>,
    pub options_trading_level: u8,
    pub shorting_enabled: bool,
    pub trading_blocked: bool,
    pub account_blocked: bool,
    pub trade_suspended_by_user: bool,
    #[serde(default)]
    pub pattern_day_trader: bool,
    #[serde(default)]
    pub daytrade_count: u32,
}

/// Canonical broker position snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    /// Canonical symbol (e.g. `BRK-B`, `NVDA261218C00140000`).
    pub symbol: String,
    /// Broker wire symbol (e.g. `BRK.B`).
    pub broker_symbol: String,
    pub asset_class: AssetClass,
    /// Signed quantity (positive = long, negative = short).
    pub qty: FixedDecimal,
    pub avg_entry_price: FixedDecimal,
    pub current_price: FixedDecimal,
    pub market_value: FixedDecimal,
    pub unrealized_pl: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_basis: Option<FixedDecimal>,
}

/// Canonical broker order representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub id: String,
    pub client_order_id: String,
    pub plugin_id: String,
    /// Canonical symbol (e.g. `BRK-B`).
    pub symbol: String,
    /// Broker wire symbol (e.g. `BRK.B`).
    pub broker_symbol: String,
    pub asset_class: AssetClass,
    pub side: OrderSide,
    pub order_type: OrderType,
    pub order_class: OrderClass,
    pub time_in_force: TimeInForce,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qty: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notional: Option<FixedDecimal>,
    pub filled_qty: FixedDecimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filled_avg_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_price: Option<FixedDecimal>,
    pub extended_hours: bool,
    pub status: OrderStatus,
    pub raw_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_intent: Option<PositionIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filled_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_order_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legs: Vec<Order>,
}

impl Order {
    /// Returns `true` when this order carries at least one non-terminal child leg
    /// (e.g., broker-native bracket take-profit or stop-loss leg).
    pub fn has_active_child_legs(&self) -> bool {
        self.legs.iter().any(|leg| !leg.status.is_terminal())
    }
}

/// Canonical execution fill record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fill {
    pub id: String,
    pub order_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_order_id: Option<String>,
    pub plugin_id: String,
    /// Canonical symbol (e.g. `BRK-B`).
    pub symbol: String,
    /// Broker wire symbol (e.g. `BRK.B`).
    pub broker_symbol: String,
    pub side: OrderSide,
    pub qty: FixedDecimal,
    pub price: FixedDecimal,
    pub executed_at_utc: String,
}

/// Canonical tradable asset metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    /// Canonical symbol (e.g. `BRK-B`).
    pub symbol: String,
    /// Broker wire symbol (e.g. `BRK.B`).
    pub broker_symbol: String,
    pub asset_class: AssetClass,
    pub name: String,
    pub exchange: String,
    pub status: String,
    pub tradable: bool,
    pub marginable: bool,
    pub shortable: bool,
    pub easy_to_borrow: bool,
    pub fractionable: bool,
    #[serde(default)]
    pub overnight_tradable: bool,
}

/// Canonical US Equity & Options market clock snapshot (`GET /v1/clock`, Protobuf + JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketClock {
    pub timestamp_utc: String,
    /// `true` during Regular Trading Hours (`09:30–16:00 ET`, or `09:30–13:00 ET` on half-days).
    pub is_open: bool,
    pub next_open_utc: String,
    pub next_close_utc: String,
    /// `"regular" | "pre_market" | "after_hours" | "overnight" | "maintenance_break" | "closed"`
    pub session_phase: String,
    pub can_trade_equities: bool,
    pub can_trade_options: bool,
    pub is_extended_hours: bool,
    /// `"23_5" | "24_5_ats" | "legacy_16h"`
    pub schedule_mode: String,
}

/// Outbound order submission request accepted by `POST /v1/orders` and `BrokerPlugin::submit_order`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderRequest {
    /// Target plugin override (defaults to active gateway plugin when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    /// Ticker symbol in either canonical (`BRK-B`), dotted (`BRK.B`), or OCC option format.
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_class: Option<AssetClass>,
    pub side: OrderSide,
    pub order_type: OrderType,
    #[serde(default)]
    pub order_class: OrderClass,
    #[serde(default)]
    pub time_in_force: TimeInForce,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qty: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notional: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trail_percent: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trail_price: Option<FixedDecimal>,
    #[serde(default)]
    pub extended_hours: bool,
    pub client_order_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_intent: Option<PositionIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take_profit: Option<TakeProfitSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_loss: Option<StopLossSpec>,
    /// Optional reference price used by policy checks for market orders when no live quote is cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_price: Option<FixedDecimal>,
    /// Optional extra plugin-specific metadata (never secrets).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Request payload for `PATCH /v1/orders/{id}` and `BrokerPlugin::replace_order`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReplaceOrderRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qty: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_in_force: Option<TimeInForce>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_limit_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trail: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_order_id: Option<String>,
}

impl ReplaceOrderRequest {
    /// Effective limit price sent to brokers (maps `stop_limit_price` cleanly onto `limit_price`
    /// for `STOP_LIMIT` orders).
    pub fn effective_limit_price(&self) -> Option<FixedDecimal> {
        self.stop_limit_price.or(self.limit_price)
    }
}

/// Signed programmatic fill callback payload dispatched from `quantvibe-trade-gateway`
/// to `quant-agent` (`POST /v1/callbacks/order-filled`) whenever a broker order fills.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderFillCallbackEvent {
    pub fill_id: String,
    pub order_id: String,
    pub client_order_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_order_id: Option<String>,
    pub plugin_id: String,
    pub symbol: String,
    pub asset_type: String,
    pub side: String,
    pub filled_qty: String,
    pub filled_avg_price: String,
    pub order_status: String,
    pub order_class: String,
    pub has_active_child_legs: bool,
    /// Resting exit order ID(s) already armed by `quantvibe-trade-gateway` for this fill.
    /// When non-empty, downstream agents treat the position as already protected and avoid
    /// placing duplicate exit orders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub armed_exit_order_ids: Vec<String>,
    pub occurred_at_utc: String,
}

/// Query filter for `GET /v1/orders` and `BrokerPlugin::list_orders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OrderFilter {
    /// `"open"`, `"closed"`, or `"all"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
}

/// Query filter for `GET /v1/fills` and `BrokerPlugin::list_fills`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FillFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Real-time broker top-of-book quote returned by `GET /v1/quotes/latest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveQuote {
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bid_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_price: Option<FixedDecimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<String>,
}

/// Mask an account ID for safe UI/log display (`***1234`, or `****` if <= 4 chars).
pub fn mask_account_label(account_id: &str) -> String {
    let clean = account_id.trim();
    if clean.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= 4 {
        return "*".repeat(chars.len());
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("***{tail}")
}
