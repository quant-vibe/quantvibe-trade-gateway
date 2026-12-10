//! Hand-verified `prost::Message` wire definitions matching
//! `proto/quantvibe/trade_gateway/v1/trade_gateway.proto` tag-for-tag.
//!
//! Uses exact fixed-point `10^-9` [`DecimalValue`] (`int64 units` + `int32 nanos`) — zero floating
//! point precision drift, zero external `protoc` build dependency, and 100% compatible with both
//! native Linux/macOS/Windows targets and `wasm32-unknown-unknown` (Cloudflare Workers / Queues).

use crate::alerts::{TradeAlert, TradeAlertKind};
use crate::decimal::{DecimalError, FixedDecimal, NANOS_PER_UNIT};
use crate::error::GatewayError;
use crate::policy::KillSwitchState;
use crate::preferences::{ApprovalStatus, PendingApprovalOrder, UserTradingPreferences};
use crate::types::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, HealthStatus, LiveQuote,
    MarketClock, Order, OrderClass, OrderFilter, OrderRequest, OrderSide, OrderStatus, OrderType,
    PluginCapabilities, Position, PositionIntent, ReplaceOrderRequest, StopLossSpec,
    TakeProfitSpec, TimeInForce,
};
use crate::vault::CredentialStatus;
use prost::Message;
use std::collections::HashMap;

/// Standard HTTP Content-Type for binary Protobuf RPC and REST payloads.
pub const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";

/// Exact fixed-point decimal (`value = units + nanos * 10^-9`).
/// Wire-compatible with `quantvibe.v1.DecimalValue`.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct DecimalValue {
    #[prost(int64, tag = "1")]
    pub units: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

impl DecimalValue {
    pub fn from_fixed(v: FixedDecimal) -> Result<Self, DecimalError> {
        let raw = v.scaled_nanos();
        let units_i128 = raw / NANOS_PER_UNIT;
        let nanos_i128 = raw % NANOS_PER_UNIT;
        let units = i64::try_from(units_i128).map_err(|_| DecimalError::Overflow)?;
        Ok(Self {
            units,
            nanos: nanos_i128 as i32,
        })
    }

    pub fn to_fixed(self) -> Result<FixedDecimal, DecimalError> {
        if self.nanos.abs() > 999_999_999 {
            return Err(DecimalError::InvalidFormat(format!(
                "DecimalValue nanos out of range: {}",
                self.nanos
            )));
        }
        if (self.units > 0 && self.nanos < 0) || (self.units < 0 && self.nanos > 0) {
            return Err(DecimalError::InvalidFormat(format!(
                "DecimalValue sign mismatch: units={}, nanos={}",
                self.units, self.nanos
            )));
        }
        let total = (self.units as i128)
            .checked_mul(NANOS_PER_UNIT)
            .and_then(|u| u.checked_add(self.nanos as i128))
            .ok_or(DecimalError::Overflow)?;
        Ok(FixedDecimal::from_scaled_nanos(total))
    }
}

impl From<FixedDecimal> for DecimalValue {
    fn from(v: FixedDecimal) -> Self {
        Self::from_fixed(v).unwrap_or(Self { units: 0, nanos: 0 })
    }
}

impl TryFrom<DecimalValue> for FixedDecimal {
    type Error = GatewayError;

    fn try_from(v: DecimalValue) -> Result<Self, Self::Error> {
        v.to_fixed()
            .map_err(|e| GatewayError::Parse(format!("invalid protobuf DecimalValue: {e}")))
    }
}

fn opt_dec_to_proto(opt: Option<FixedDecimal>) -> Option<DecimalValue> {
    opt.map(DecimalValue::from)
}

fn opt_proto_to_dec(opt: Option<DecimalValue>) -> Result<Option<FixedDecimal>, GatewayError> {
    match opt {
        None => Ok(None),
        Some(d) => Ok(Some(FixedDecimal::try_from(d)?)),
    }
}

fn req_proto_to_dec(opt: Option<DecimalValue>) -> Result<FixedDecimal, GatewayError> {
    match opt {
        None => Ok(FixedDecimal::ZERO),
        Some(d) => FixedDecimal::try_from(d),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct UtcTimestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoExecutionEnvironment {
    Unspecified = 0,
    Paper = 1,
    Live = 2,
}

impl From<ExecutionEnvironment> for ProtoExecutionEnvironment {
    fn from(v: ExecutionEnvironment) -> Self {
        match v {
            ExecutionEnvironment::Paper => Self::Paper,
            ExecutionEnvironment::Live => Self::Live,
        }
    }
}

impl ProtoExecutionEnvironment {
    pub fn to_domain(raw: i32) -> ExecutionEnvironment {
        match Self::try_from(raw) {
            Ok(Self::Live) => ExecutionEnvironment::Live,
            _ => ExecutionEnvironment::Paper,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoAssetClass {
    Unspecified = 0,
    UsEquity = 1,
    UsOption = 2,
    Crypto = 3,
    Other = 4,
}

impl ProtoAssetClass {
    pub fn from_domain(ac: &AssetClass) -> (i32, String) {
        match ac {
            AssetClass::UsEquity => (Self::UsEquity as i32, String::new()),
            AssetClass::UsOption => (Self::UsOption as i32, String::new()),
            AssetClass::Crypto => (Self::Crypto as i32, String::new()),
            AssetClass::Other(s) => (Self::Other as i32, s.clone()),
        }
    }

    pub fn to_domain(raw: i32, other: String) -> AssetClass {
        match Self::try_from(raw) {
            Ok(Self::UsOption) => AssetClass::UsOption,
            Ok(Self::Crypto) => AssetClass::Crypto,
            Ok(Self::Other) if !other.is_empty() => AssetClass::Other(other),
            _ => AssetClass::UsEquity,
        }
    }

    pub fn to_opt_domain(raw: i32) -> Option<AssetClass> {
        match Self::try_from(raw) {
            Ok(Self::UsEquity) => Some(AssetClass::UsEquity),
            Ok(Self::UsOption) => Some(AssetClass::UsOption),
            Ok(Self::Crypto) => Some(AssetClass::Crypto),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoOrderSide {
    Unspecified = 0,
    Buy = 1,
    Sell = 2,
}

impl From<OrderSide> for ProtoOrderSide {
    fn from(v: OrderSide) -> Self {
        match v {
            OrderSide::Buy => Self::Buy,
            OrderSide::Sell => Self::Sell,
        }
    }
}

impl ProtoOrderSide {
    pub fn to_domain(raw: i32) -> Result<OrderSide, GatewayError> {
        match Self::try_from(raw) {
            Ok(Self::Buy) => Ok(OrderSide::Buy),
            Ok(Self::Sell) => Ok(OrderSide::Sell),
            _ => Err(GatewayError::Validation("order side unspecified".into())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoOrderType {
    Unspecified = 0,
    Market = 1,
    Limit = 2,
    Stop = 3,
    StopLimit = 4,
    TrailingStop = 5,
}

impl From<OrderType> for ProtoOrderType {
    fn from(v: OrderType) -> Self {
        match v {
            OrderType::Market => Self::Market,
            OrderType::Limit => Self::Limit,
            OrderType::Stop => Self::Stop,
            OrderType::StopLimit => Self::StopLimit,
            OrderType::TrailingStop => Self::TrailingStop,
        }
    }
}

impl ProtoOrderType {
    pub fn to_domain(raw: i32) -> OrderType {
        match Self::try_from(raw) {
            Ok(Self::Market) => OrderType::Market,
            Ok(Self::Limit) => OrderType::Limit,
            Ok(Self::Stop) => OrderType::Stop,
            Ok(Self::StopLimit) => OrderType::StopLimit,
            Ok(Self::TrailingStop) => OrderType::TrailingStop,
            _ => OrderType::Limit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoOrderClass {
    Unspecified = 0,
    Simple = 1,
    Bracket = 2,
    Oco = 3,
    Oto = 4,
}

impl From<OrderClass> for ProtoOrderClass {
    fn from(v: OrderClass) -> Self {
        match v {
            OrderClass::Simple => Self::Simple,
            OrderClass::Bracket => Self::Bracket,
            OrderClass::Oco => Self::Oco,
            OrderClass::Oto => Self::Oto,
        }
    }
}

impl ProtoOrderClass {
    pub fn to_domain(raw: i32) -> OrderClass {
        match Self::try_from(raw) {
            Ok(Self::Bracket) => OrderClass::Bracket,
            Ok(Self::Oco) => OrderClass::Oco,
            Ok(Self::Oto) => OrderClass::Oto,
            _ => OrderClass::Simple,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoTimeInForce {
    Unspecified = 0,
    Day = 1,
    Gtc = 2,
    Opg = 3,
    Cls = 4,
    Ioc = 5,
    Fok = 6,
}

impl From<TimeInForce> for ProtoTimeInForce {
    fn from(v: TimeInForce) -> Self {
        match v {
            TimeInForce::Day => Self::Day,
            TimeInForce::Gtc => Self::Gtc,
            TimeInForce::Opg => Self::Opg,
            TimeInForce::Cls => Self::Cls,
            TimeInForce::Ioc => Self::Ioc,
            TimeInForce::Fok => Self::Fok,
        }
    }
}

impl ProtoTimeInForce {
    pub fn to_domain(raw: i32) -> TimeInForce {
        match Self::try_from(raw) {
            Ok(Self::Gtc) => TimeInForce::Gtc,
            Ok(Self::Opg) => TimeInForce::Opg,
            Ok(Self::Cls) => TimeInForce::Cls,
            Ok(Self::Ioc) => TimeInForce::Ioc,
            Ok(Self::Fok) => TimeInForce::Fok,
            _ => TimeInForce::Day,
        }
    }

    pub fn to_opt_domain(raw: i32) -> Option<TimeInForce> {
        match Self::try_from(raw) {
            Ok(Self::Day) => Some(TimeInForce::Day),
            Ok(Self::Gtc) => Some(TimeInForce::Gtc),
            Ok(Self::Opg) => Some(TimeInForce::Opg),
            Ok(Self::Cls) => Some(TimeInForce::Cls),
            Ok(Self::Ioc) => Some(TimeInForce::Ioc),
            Ok(Self::Fok) => Some(TimeInForce::Fok),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoPositionIntent {
    Unspecified = 0,
    BuyToOpen = 1,
    BuyToClose = 2,
    SellToOpen = 3,
    SellToClose = 4,
}

impl ProtoPositionIntent {
    pub fn from_opt(opt: Option<PositionIntent>) -> i32 {
        match opt {
            Some(PositionIntent::BuyToOpen) => Self::BuyToOpen as i32,
            Some(PositionIntent::BuyToClose) => Self::BuyToClose as i32,
            Some(PositionIntent::SellToOpen) => Self::SellToOpen as i32,
            Some(PositionIntent::SellToClose) => Self::SellToClose as i32,
            None => Self::Unspecified as i32,
        }
    }

    pub fn to_opt(raw: i32) -> Option<PositionIntent> {
        match Self::try_from(raw) {
            Ok(Self::BuyToOpen) => Some(PositionIntent::BuyToOpen),
            Ok(Self::BuyToClose) => Some(PositionIntent::BuyToClose),
            Ok(Self::SellToOpen) => Some(PositionIntent::SellToOpen),
            Ok(Self::SellToClose) => Some(PositionIntent::SellToClose),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoOrderStatus {
    Unspecified = 0,
    New = 1,
    Submitted = 2,
    PartiallyFilled = 3,
    Filled = 4,
    Canceled = 5,
    Expired = 6,
    Rejected = 7,
}

impl From<OrderStatus> for ProtoOrderStatus {
    fn from(v: OrderStatus) -> Self {
        match v {
            OrderStatus::New => Self::New,
            OrderStatus::Submitted => Self::Submitted,
            OrderStatus::PartiallyFilled => Self::PartiallyFilled,
            OrderStatus::Filled => Self::Filled,
            OrderStatus::Canceled => Self::Canceled,
            OrderStatus::Expired => Self::Expired,
            OrderStatus::Rejected => Self::Rejected,
        }
    }
}

impl ProtoOrderStatus {
    pub fn to_domain(raw: i32) -> OrderStatus {
        match Self::try_from(raw) {
            Ok(Self::New) => OrderStatus::New,
            Ok(Self::Submitted) => OrderStatus::Submitted,
            Ok(Self::PartiallyFilled) => OrderStatus::PartiallyFilled,
            Ok(Self::Filled) => OrderStatus::Filled,
            Ok(Self::Canceled) => OrderStatus::Canceled,
            Ok(Self::Expired) => OrderStatus::Expired,
            Ok(Self::Rejected) => OrderStatus::Rejected,
            _ => OrderStatus::Submitted,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ProtoPluginTransport {
    Unspecified = 0,
    Builtin = 1,
    StdioProtobuf = 2,
    HttpProtobuf = 3,
    CloudflareWorker = 4,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoPluginCapabilities {
    #[prost(bool, tag = "1")]
    pub supports_paper: bool,
    #[prost(bool, tag = "2")]
    pub supports_live: bool,
    #[prost(bool, tag = "3")]
    pub supports_equities: bool,
    #[prost(bool, tag = "4")]
    pub supports_options: bool,
    #[prost(bool, tag = "5")]
    pub supports_fractional: bool,
    #[prost(bool, tag = "6")]
    pub supports_extended_hours: bool,
    #[prost(bool, tag = "7")]
    pub supports_bracket_orders: bool,
    #[prost(bool, tag = "8")]
    pub supports_oco_orders: bool,
    #[prost(bool, tag = "9")]
    pub supports_order_replace: bool,
}

impl From<PluginCapabilities> for ProtoPluginCapabilities {
    fn from(c: PluginCapabilities) -> Self {
        Self {
            supports_paper: c.supports_paper,
            supports_live: c.supports_live,
            supports_equities: c.supports_equities,
            supports_options: c.supports_options,
            supports_fractional: c.supports_fractional,
            supports_extended_hours: c.supports_extended_hours,
            supports_bracket_orders: c.supports_bracket_orders,
            supports_oco_orders: c.supports_oco_orders,
            supports_order_replace: c.supports_order_replace,
        }
    }
}

impl From<ProtoPluginCapabilities> for PluginCapabilities {
    fn from(c: ProtoPluginCapabilities) -> Self {
        Self {
            supports_paper: c.supports_paper,
            supports_live: c.supports_live,
            supports_equities: c.supports_equities,
            supports_options: c.supports_options,
            supports_fractional: c.supports_fractional,
            supports_extended_hours: c.supports_extended_hours,
            supports_bracket_orders: c.supports_bracket_orders,
            supports_oco_orders: c.supports_oco_orders,
            supports_order_replace: c.supports_order_replace,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoCredentialFieldSpec {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub label: String,
    #[prost(bool, tag = "3")]
    pub required: bool,
    #[prost(bool, tag = "4")]
    pub secret: bool,
    #[prost(string, tag = "5")]
    pub placeholder: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoPluginMetadata {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub version: String,
    #[prost(string, tag = "4")]
    pub protocol_version: String,
    #[prost(enumeration = "ProtoPluginTransport", tag = "5")]
    pub transport: i32,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "6")]
    pub environment: i32,
    #[prost(string, tag = "7")]
    pub description: String,
    #[prost(message, optional, tag = "8")]
    pub capabilities: Option<ProtoPluginCapabilities>,
    #[prost(message, repeated, tag = "9")]
    pub credential_fields: Vec<ProtoCredentialFieldSpec>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListPluginsResponse {
    #[prost(string, tag = "1")]
    pub default_plugin: String,
    #[prost(message, repeated, tag = "2")]
    pub plugins: Vec<ProtoPluginMetadata>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoHealthStatus {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "3")]
    pub environment: i32,
    #[prost(string, tag = "4")]
    pub message: String,
    #[prost(uint64, optional, tag = "5")]
    pub latency_ms: Option<u64>,
}

impl From<HealthStatus> for ProtoHealthStatus {
    fn from(h: HealthStatus) -> Self {
        Self {
            ok: h.ok,
            plugin_id: h.plugin_id,
            environment: ProtoExecutionEnvironment::from(h.environment) as i32,
            message: h.message,
            latency_ms: h.latency_ms,
        }
    }
}

impl From<ProtoHealthStatus> for HealthStatus {
    fn from(h: ProtoHealthStatus) -> Self {
        Self {
            ok: h.ok,
            plugin_id: h.plugin_id,
            environment: ProtoExecutionEnvironment::to_domain(h.environment),
            message: h.message,
            latency_ms: h.latency_ms,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAccount {
    #[prost(string, tag = "1")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "2")]
    pub environment: i32,
    #[prost(string, tag = "3")]
    pub account_id: String,
    #[prost(string, tag = "4")]
    pub account_label: String,
    #[prost(string, tag = "5")]
    pub status: String,
    #[prost(string, tag = "6")]
    pub currency: String,
    #[prost(message, optional, tag = "7")]
    pub cash: Option<DecimalValue>,
    #[prost(message, optional, tag = "8")]
    pub buying_power: Option<DecimalValue>,
    #[prost(message, optional, tag = "9")]
    pub equity: Option<DecimalValue>,
    #[prost(message, optional, tag = "10")]
    pub non_marginable_buying_power: Option<DecimalValue>,
    #[prost(message, optional, tag = "11")]
    pub last_equity: Option<DecimalValue>,
    #[prost(uint32, tag = "12")]
    pub options_trading_level: u32,
    #[prost(bool, tag = "13")]
    pub shorting_enabled: bool,
    #[prost(bool, tag = "14")]
    pub trading_blocked: bool,
    #[prost(bool, tag = "15")]
    pub account_blocked: bool,
    #[prost(bool, tag = "16")]
    pub trade_suspended_by_user: bool,
    #[prost(bool, tag = "17")]
    pub pattern_day_trader: bool,
    #[prost(uint32, tag = "18")]
    pub daytrade_count: u32,
}

impl From<Account> for ProtoAccount {
    fn from(a: Account) -> Self {
        Self {
            plugin_id: a.plugin_id,
            environment: ProtoExecutionEnvironment::from(a.environment) as i32,
            account_id: a.account_id,
            account_label: a.account_label,
            status: a.status,
            currency: a.currency,
            cash: Some(a.cash.into()),
            buying_power: Some(a.buying_power.into()),
            equity: Some(a.equity.into()),
            non_marginable_buying_power: opt_dec_to_proto(a.non_marginable_buying_power),
            last_equity: opt_dec_to_proto(a.last_equity),
            options_trading_level: a.options_trading_level as u32,
            shorting_enabled: a.shorting_enabled,
            trading_blocked: a.trading_blocked,
            account_blocked: a.account_blocked,
            trade_suspended_by_user: a.trade_suspended_by_user,
            pattern_day_trader: a.pattern_day_trader,
            daytrade_count: a.daytrade_count,
        }
    }
}

impl TryFrom<ProtoAccount> for Account {
    type Error = GatewayError;

    fn try_from(a: ProtoAccount) -> Result<Self, Self::Error> {
        Ok(Self {
            plugin_id: a.plugin_id,
            environment: ProtoExecutionEnvironment::to_domain(a.environment),
            account_id: a.account_id,
            account_label: a.account_label,
            status: a.status,
            currency: a.currency,
            cash: req_proto_to_dec(a.cash)?,
            buying_power: req_proto_to_dec(a.buying_power)?,
            equity: req_proto_to_dec(a.equity)?,
            non_marginable_buying_power: opt_proto_to_dec(a.non_marginable_buying_power)?,
            last_equity: opt_proto_to_dec(a.last_equity)?,
            options_trading_level: a.options_trading_level.min(u8::MAX as u32) as u8,
            shorting_enabled: a.shorting_enabled,
            trading_blocked: a.trading_blocked,
            account_blocked: a.account_blocked,
            trade_suspended_by_user: a.trade_suspended_by_user,
            pattern_day_trader: a.pattern_day_trader,
            daytrade_count: a.daytrade_count,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoPosition {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(string, tag = "2")]
    pub broker_symbol: String,
    #[prost(enumeration = "ProtoAssetClass", tag = "3")]
    pub asset_class: i32,
    #[prost(string, tag = "4")]
    pub asset_class_other: String,
    #[prost(message, optional, tag = "5")]
    pub qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "6")]
    pub avg_entry_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "7")]
    pub current_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "8")]
    pub market_value: Option<DecimalValue>,
    #[prost(message, optional, tag = "9")]
    pub unrealized_pl: Option<DecimalValue>,
    #[prost(message, optional, tag = "10")]
    pub cost_basis: Option<DecimalValue>,
}

impl From<Position> for ProtoPosition {
    fn from(p: Position) -> Self {
        let (ac, other) = ProtoAssetClass::from_domain(&p.asset_class);
        Self {
            symbol: p.symbol,
            broker_symbol: p.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            qty: Some(p.qty.into()),
            avg_entry_price: Some(p.avg_entry_price.into()),
            current_price: Some(p.current_price.into()),
            market_value: Some(p.market_value.into()),
            unrealized_pl: Some(p.unrealized_pl.into()),
            cost_basis: opt_dec_to_proto(p.cost_basis),
        }
    }
}

impl TryFrom<ProtoPosition> for Position {
    type Error = GatewayError;

    fn try_from(p: ProtoPosition) -> Result<Self, Self::Error> {
        Ok(Self {
            symbol: p.symbol,
            broker_symbol: p.broker_symbol,
            asset_class: ProtoAssetClass::to_domain(p.asset_class, p.asset_class_other),
            qty: req_proto_to_dec(p.qty)?,
            avg_entry_price: req_proto_to_dec(p.avg_entry_price)?,
            current_price: req_proto_to_dec(p.current_price)?,
            market_value: req_proto_to_dec(p.market_value)?,
            unrealized_pl: req_proto_to_dec(p.unrealized_pl)?,
            cost_basis: opt_proto_to_dec(p.cost_basis)?,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListPositionsResponse {
    #[prost(message, repeated, tag = "1")]
    pub positions: Vec<ProtoPosition>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoTakeProfitSpec {
    #[prost(message, optional, tag = "1")]
    pub limit_price: Option<DecimalValue>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoStopLossSpec {
    #[prost(message, optional, tag = "1")]
    pub stop_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "2")]
    pub limit_price: Option<DecimalValue>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoOrder {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub client_order_id: String,
    #[prost(string, tag = "3")]
    pub plugin_id: String,
    #[prost(string, tag = "4")]
    pub symbol: String,
    #[prost(string, tag = "5")]
    pub broker_symbol: String,
    #[prost(enumeration = "ProtoAssetClass", tag = "6")]
    pub asset_class: i32,
    #[prost(string, tag = "7")]
    pub asset_class_other: String,
    #[prost(enumeration = "ProtoOrderSide", tag = "8")]
    pub side: i32,
    #[prost(enumeration = "ProtoOrderType", tag = "9")]
    pub order_type: i32,
    #[prost(enumeration = "ProtoOrderClass", tag = "10")]
    pub order_class: i32,
    #[prost(enumeration = "ProtoTimeInForce", tag = "11")]
    pub time_in_force: i32,
    #[prost(message, optional, tag = "12")]
    pub qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "13")]
    pub notional: Option<DecimalValue>,
    #[prost(message, optional, tag = "14")]
    pub filled_qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "15")]
    pub filled_avg_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "16")]
    pub limit_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "17")]
    pub stop_price: Option<DecimalValue>,
    #[prost(bool, tag = "18")]
    pub extended_hours: bool,
    #[prost(enumeration = "ProtoOrderStatus", tag = "19")]
    pub status: i32,
    #[prost(string, tag = "20")]
    pub raw_status: String,
    #[prost(enumeration = "ProtoPositionIntent", tag = "21")]
    pub position_intent: i32,
    #[prost(string, tag = "22")]
    pub submitted_at_utc: String,
    #[prost(string, tag = "23")]
    pub filled_at_utc: String,
    #[prost(string, tag = "24")]
    pub parent_order_id: String,
    #[prost(message, repeated, tag = "25")]
    pub legs: Vec<ProtoOrder>,
}

impl From<Order> for ProtoOrder {
    fn from(o: Order) -> Self {
        let (ac, other) = ProtoAssetClass::from_domain(&o.asset_class);
        Self {
            id: o.id,
            client_order_id: o.client_order_id,
            plugin_id: o.plugin_id,
            symbol: o.symbol,
            broker_symbol: o.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            side: ProtoOrderSide::from(o.side) as i32,
            order_type: ProtoOrderType::from(o.order_type) as i32,
            order_class: ProtoOrderClass::from(o.order_class) as i32,
            time_in_force: ProtoTimeInForce::from(o.time_in_force) as i32,
            qty: opt_dec_to_proto(o.qty),
            notional: opt_dec_to_proto(o.notional),
            filled_qty: Some(o.filled_qty.into()),
            filled_avg_price: opt_dec_to_proto(o.filled_avg_price),
            limit_price: opt_dec_to_proto(o.limit_price),
            stop_price: opt_dec_to_proto(o.stop_price),
            extended_hours: o.extended_hours,
            status: ProtoOrderStatus::from(o.status) as i32,
            raw_status: o.raw_status,
            position_intent: ProtoPositionIntent::from_opt(o.position_intent),
            submitted_at_utc: o.submitted_at_utc.unwrap_or_default(),
            filled_at_utc: o.filled_at_utc.unwrap_or_default(),
            parent_order_id: o.parent_order_id.unwrap_or_default(),
            legs: o.legs.into_iter().map(ProtoOrder::from).collect(),
        }
    }
}

impl TryFrom<ProtoOrder> for Order {
    type Error = GatewayError;

    fn try_from(o: ProtoOrder) -> Result<Self, Self::Error> {
        let legs: Vec<Order> = o
            .legs
            .into_iter()
            .map(Order::try_from)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            id: o.id,
            client_order_id: o.client_order_id,
            plugin_id: o.plugin_id,
            symbol: o.symbol,
            broker_symbol: o.broker_symbol,
            asset_class: ProtoAssetClass::to_domain(o.asset_class, o.asset_class_other),
            side: ProtoOrderSide::to_domain(o.side)?,
            order_type: ProtoOrderType::to_domain(o.order_type),
            order_class: ProtoOrderClass::to_domain(o.order_class),
            time_in_force: ProtoTimeInForce::to_domain(o.time_in_force),
            qty: opt_proto_to_dec(o.qty)?,
            notional: opt_proto_to_dec(o.notional)?,
            filled_qty: req_proto_to_dec(o.filled_qty)?,
            filled_avg_price: opt_proto_to_dec(o.filled_avg_price)?,
            limit_price: opt_proto_to_dec(o.limit_price)?,
            stop_price: opt_proto_to_dec(o.stop_price)?,
            extended_hours: o.extended_hours,
            status: ProtoOrderStatus::to_domain(o.status),
            raw_status: o.raw_status,
            position_intent: ProtoPositionIntent::to_opt(o.position_intent),
            submitted_at_utc: (!o.submitted_at_utc.is_empty()).then_some(o.submitted_at_utc),
            filled_at_utc: (!o.filled_at_utc.is_empty()).then_some(o.filled_at_utc),
            parent_order_id: (!o.parent_order_id.is_empty()).then_some(o.parent_order_id),
            legs,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListOrdersResponse {
    #[prost(message, repeated, tag = "1")]
    pub orders: Vec<ProtoOrder>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoFill {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub order_id: String,
    #[prost(string, tag = "3")]
    pub client_order_id: String,
    #[prost(string, tag = "4")]
    pub plugin_id: String,
    #[prost(string, tag = "5")]
    pub symbol: String,
    #[prost(string, tag = "6")]
    pub broker_symbol: String,
    #[prost(enumeration = "ProtoOrderSide", tag = "7")]
    pub side: i32,
    #[prost(message, optional, tag = "8")]
    pub qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "9")]
    pub price: Option<DecimalValue>,
    #[prost(string, tag = "10")]
    pub executed_at_utc: String,
}

impl From<Fill> for ProtoFill {
    fn from(f: Fill) -> Self {
        Self {
            id: f.id,
            order_id: f.order_id,
            client_order_id: f.client_order_id.unwrap_or_default(),
            plugin_id: f.plugin_id,
            symbol: f.symbol,
            broker_symbol: f.broker_symbol,
            side: ProtoOrderSide::from(f.side) as i32,
            qty: Some(f.qty.into()),
            price: Some(f.price.into()),
            executed_at_utc: f.executed_at_utc,
        }
    }
}

impl TryFrom<ProtoFill> for Fill {
    type Error = GatewayError;

    fn try_from(f: ProtoFill) -> Result<Self, Self::Error> {
        Ok(Self {
            id: f.id,
            order_id: f.order_id,
            client_order_id: (!f.client_order_id.is_empty()).then_some(f.client_order_id),
            plugin_id: f.plugin_id,
            symbol: f.symbol,
            broker_symbol: f.broker_symbol,
            side: ProtoOrderSide::to_domain(f.side)?,
            qty: req_proto_to_dec(f.qty)?,
            price: req_proto_to_dec(f.price)?,
            executed_at_utc: f.executed_at_utc,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListFillsResponse {
    #[prost(message, repeated, tag = "1")]
    pub fills: Vec<ProtoFill>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoAsset {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(string, tag = "2")]
    pub broker_symbol: String,
    #[prost(enumeration = "ProtoAssetClass", tag = "3")]
    pub asset_class: i32,
    #[prost(string, tag = "4")]
    pub asset_class_other: String,
    #[prost(string, tag = "5")]
    pub name: String,
    #[prost(string, tag = "6")]
    pub exchange: String,
    #[prost(string, tag = "7")]
    pub status: String,
    #[prost(bool, tag = "8")]
    pub tradable: bool,
    #[prost(bool, tag = "9")]
    pub marginable: bool,
    #[prost(bool, tag = "10")]
    pub shortable: bool,
    #[prost(bool, tag = "11")]
    pub easy_to_borrow: bool,
    #[prost(bool, tag = "12")]
    pub fractionable: bool,
    #[prost(bool, tag = "13")]
    pub overnight_tradable: bool,
}

impl From<Asset> for ProtoAsset {
    fn from(a: Asset) -> Self {
        let (ac, other) = ProtoAssetClass::from_domain(&a.asset_class);
        Self {
            symbol: a.symbol,
            broker_symbol: a.broker_symbol,
            asset_class: ac,
            asset_class_other: other,
            name: a.name,
            exchange: a.exchange,
            status: a.status,
            tradable: a.tradable,
            marginable: a.marginable,
            shortable: a.shortable,
            easy_to_borrow: a.easy_to_borrow,
            fractionable: a.fractionable,
            overnight_tradable: a.overnight_tradable,
        }
    }
}

impl From<ProtoAsset> for Asset {
    fn from(a: ProtoAsset) -> Self {
        Self {
            symbol: a.symbol,
            broker_symbol: a.broker_symbol,
            asset_class: ProtoAssetClass::to_domain(a.asset_class, a.asset_class_other),
            name: a.name,
            exchange: a.exchange,
            status: a.status,
            tradable: a.tradable,
            marginable: a.marginable,
            shortable: a.shortable,
            easy_to_borrow: a.easy_to_borrow,
            fractionable: a.fractionable,
            overnight_tradable: a.overnight_tradable,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoMarketClock {
    #[prost(string, tag = "1")]
    pub timestamp_utc: String,
    #[prost(bool, tag = "2")]
    pub is_open: bool,
    #[prost(string, tag = "3")]
    pub next_open_utc: String,
    #[prost(string, tag = "4")]
    pub next_close_utc: String,
    #[prost(string, tag = "5")]
    pub session_phase: String,
    #[prost(bool, tag = "6")]
    pub can_trade_equities: bool,
    #[prost(bool, tag = "7")]
    pub can_trade_options: bool,
    #[prost(bool, tag = "8")]
    pub is_extended_hours: bool,
    #[prost(string, tag = "9")]
    pub schedule_mode: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoQuote {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(message, optional, tag = "2")]
    pub bid_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "3")]
    pub ask_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "4")]
    pub last_price: Option<DecimalValue>,
    #[prost(string, tag = "5")]
    pub timestamp_utc: String,
}

impl From<LiveQuote> for ProtoQuote {
    fn from(q: LiveQuote) -> Self {
        Self {
            symbol: q.symbol,
            bid_price: opt_dec_to_proto(q.bid_price),
            ask_price: opt_dec_to_proto(q.ask_price),
            last_price: opt_dec_to_proto(q.last_price),
            timestamp_utc: q.timestamp_utc.unwrap_or_default(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoQuotesResponse {
    #[prost(message, repeated, tag = "1")]
    pub quotes: Vec<ProtoQuote>,
}

impl From<MarketClock> for ProtoMarketClock {
    fn from(c: MarketClock) -> Self {
        Self {
            timestamp_utc: c.timestamp_utc,
            is_open: c.is_open,
            next_open_utc: c.next_open_utc,
            next_close_utc: c.next_close_utc,
            session_phase: c.session_phase,
            can_trade_equities: c.can_trade_equities,
            can_trade_options: c.can_trade_options,
            is_extended_hours: c.is_extended_hours,
            schedule_mode: c.schedule_mode,
        }
    }
}

impl From<ProtoMarketClock> for MarketClock {
    fn from(c: ProtoMarketClock) -> Self {
        Self {
            timestamp_utc: c.timestamp_utc,
            is_open: c.is_open,
            next_open_utc: c.next_open_utc,
            next_close_utc: c.next_close_utc,
            session_phase: c.session_phase,
            can_trade_equities: c.can_trade_equities,
            can_trade_options: c.can_trade_options,
            is_extended_hours: c.is_extended_hours,
            schedule_mode: c.schedule_mode,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetClockRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetClockResponse {
    #[prost(message, optional, tag = "1")]
    pub clock: Option<ProtoMarketClock>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoSubmitOrderRequest {
    #[prost(string, tag = "1")]
    pub plugin_id: String,
    #[prost(string, tag = "2")]
    pub symbol: String,
    #[prost(enumeration = "ProtoAssetClass", tag = "3")]
    pub asset_class: i32,
    #[prost(enumeration = "ProtoOrderSide", tag = "4")]
    pub side: i32,
    #[prost(enumeration = "ProtoOrderType", tag = "5")]
    pub order_type: i32,
    #[prost(enumeration = "ProtoOrderClass", tag = "6")]
    pub order_class: i32,
    #[prost(enumeration = "ProtoTimeInForce", tag = "7")]
    pub time_in_force: i32,
    #[prost(message, optional, tag = "8")]
    pub qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "9")]
    pub notional: Option<DecimalValue>,
    #[prost(message, optional, tag = "10")]
    pub limit_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "11")]
    pub stop_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "12")]
    pub trail_percent: Option<DecimalValue>,
    #[prost(message, optional, tag = "13")]
    pub trail_price: Option<DecimalValue>,
    #[prost(bool, tag = "14")]
    pub extended_hours: bool,
    #[prost(string, tag = "15")]
    pub client_order_id: String,
    #[prost(enumeration = "ProtoPositionIntent", tag = "16")]
    pub position_intent: i32,
    #[prost(message, optional, tag = "17")]
    pub take_profit: Option<ProtoTakeProfitSpec>,
    #[prost(message, optional, tag = "18")]
    pub stop_loss: Option<ProtoStopLossSpec>,
    #[prost(message, optional, tag = "19")]
    pub reference_price: Option<DecimalValue>,
    #[prost(map = "string, string", tag = "20")]
    pub extra: HashMap<String, String>,
}

impl From<&OrderRequest> for ProtoSubmitOrderRequest {
    fn from(r: &OrderRequest) -> Self {
        let ac = match &r.asset_class {
            Some(a) => ProtoAssetClass::from_domain(a).0,
            None => ProtoAssetClass::Unspecified as i32,
        };
        Self {
            plugin_id: r.plugin_id.clone().unwrap_or_default(),
            symbol: r.symbol.clone(),
            asset_class: ac,
            side: ProtoOrderSide::from(r.side) as i32,
            order_type: ProtoOrderType::from(r.order_type) as i32,
            order_class: ProtoOrderClass::from(r.order_class) as i32,
            time_in_force: ProtoTimeInForce::from(r.time_in_force) as i32,
            qty: opt_dec_to_proto(r.qty),
            notional: opt_dec_to_proto(r.notional),
            limit_price: opt_dec_to_proto(r.limit_price),
            stop_price: opt_dec_to_proto(r.stop_price),
            trail_percent: opt_dec_to_proto(r.trail_percent),
            trail_price: opt_dec_to_proto(r.trail_price),
            extended_hours: r.extended_hours,
            client_order_id: r.client_order_id.clone(),
            position_intent: ProtoPositionIntent::from_opt(r.position_intent),
            take_profit: r.take_profit.as_ref().map(|tp| ProtoTakeProfitSpec {
                limit_price: Some(tp.limit_price.into()),
            }),
            stop_loss: r.stop_loss.as_ref().map(|sl| ProtoStopLossSpec {
                stop_price: Some(sl.stop_price.into()),
                limit_price: opt_dec_to_proto(sl.limit_price),
            }),
            reference_price: opt_dec_to_proto(r.reference_price),
            extra: r.extra.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }
    }
}

impl TryFrom<ProtoSubmitOrderRequest> for OrderRequest {
    type Error = GatewayError;

    fn try_from(r: ProtoSubmitOrderRequest) -> Result<Self, Self::Error> {
        let take_profit = match r.take_profit {
            Some(tp) => Some(TakeProfitSpec {
                limit_price: req_proto_to_dec(tp.limit_price)?,
            }),
            None => None,
        };
        let stop_loss = match r.stop_loss {
            Some(sl) => Some(StopLossSpec {
                stop_price: req_proto_to_dec(sl.stop_price)?,
                limit_price: opt_proto_to_dec(sl.limit_price)?,
            }),
            None => None,
        };
        Ok(Self {
            plugin_id: (!r.plugin_id.is_empty()).then_some(r.plugin_id),
            symbol: r.symbol,
            asset_class: ProtoAssetClass::to_opt_domain(r.asset_class),
            side: ProtoOrderSide::to_domain(r.side)?,
            order_type: ProtoOrderType::to_domain(r.order_type),
            order_class: ProtoOrderClass::to_domain(r.order_class),
            time_in_force: ProtoTimeInForce::to_domain(r.time_in_force),
            qty: opt_proto_to_dec(r.qty)?,
            notional: opt_proto_to_dec(r.notional)?,
            limit_price: opt_proto_to_dec(r.limit_price)?,
            stop_price: opt_proto_to_dec(r.stop_price)?,
            trail_percent: opt_proto_to_dec(r.trail_percent)?,
            trail_price: opt_proto_to_dec(r.trail_price)?,
            extended_hours: r.extended_hours,
            client_order_id: r.client_order_id,
            position_intent: ProtoPositionIntent::to_opt(r.position_intent),
            take_profit,
            stop_loss,
            reference_price: opt_proto_to_dec(r.reference_price)?,
            extra: r.extra.into_iter().collect(),
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoReplaceOrderRequest {
    #[prost(string, tag = "1")]
    pub order_id: String,
    #[prost(string, tag = "2")]
    pub plugin_id: String,
    #[prost(message, optional, tag = "3")]
    pub qty: Option<DecimalValue>,
    #[prost(enumeration = "ProtoTimeInForce", tag = "4")]
    pub time_in_force: i32,
    #[prost(message, optional, tag = "5")]
    pub limit_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "6")]
    pub stop_price: Option<DecimalValue>,
    #[prost(message, optional, tag = "7")]
    pub trail: Option<DecimalValue>,
    #[prost(string, tag = "8")]
    pub client_order_id: String,
    #[prost(message, optional, tag = "9")]
    pub stop_limit_price: Option<DecimalValue>,
}

impl ProtoReplaceOrderRequest {
    pub fn from_domain(order_id: &str, r: &ReplaceOrderRequest) -> Self {
        Self {
            order_id: order_id.to_string(),
            plugin_id: r.plugin_id.clone().unwrap_or_default(),
            qty: opt_dec_to_proto(r.qty),
            time_in_force: r
                .time_in_force
                .map(|t| ProtoTimeInForce::from(t) as i32)
                .unwrap_or(0),
            limit_price: opt_dec_to_proto(r.limit_price),
            stop_price: opt_dec_to_proto(r.stop_price),
            trail: opt_dec_to_proto(r.trail),
            client_order_id: r.client_order_id.clone().unwrap_or_default(),
            stop_limit_price: opt_dec_to_proto(r.stop_limit_price),
        }
    }

    pub fn into_domain(self) -> Result<(String, ReplaceOrderRequest), GatewayError> {
        Ok((
            self.order_id,
            ReplaceOrderRequest {
                plugin_id: (!self.plugin_id.is_empty()).then_some(self.plugin_id),
                qty: opt_proto_to_dec(self.qty)?,
                time_in_force: ProtoTimeInForce::to_opt_domain(self.time_in_force),
                limit_price: opt_proto_to_dec(self.limit_price)?,
                stop_price: opt_proto_to_dec(self.stop_price)?,
                stop_limit_price: opt_proto_to_dec(self.stop_limit_price)?,
                trail: opt_proto_to_dec(self.trail)?,
                client_order_id: (!self.client_order_id.is_empty()).then_some(self.client_order_id),
            },
        ))
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListOrdersRequest {
    #[prost(string, tag = "1")]
    pub status: String,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
    #[prost(string, repeated, tag = "3")]
    pub symbols: Vec<String>,
}

impl From<&OrderFilter> for ProtoListOrdersRequest {
    fn from(f: &OrderFilter) -> Self {
        Self {
            status: f.status.clone().unwrap_or_default(),
            limit: f.limit.unwrap_or(0).min(u32::MAX as usize) as u32,
            symbols: f.symbols.clone(),
        }
    }
}

impl From<ProtoListOrdersRequest> for OrderFilter {
    fn from(r: ProtoListOrdersRequest) -> Self {
        Self {
            status: (!r.status.is_empty()).then_some(r.status),
            limit: (r.limit > 0).then_some(r.limit as usize),
            symbols: r.symbols,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListFillsRequest {
    #[prost(string, tag = "1")]
    pub symbol: String,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
}

impl From<&FillFilter> for ProtoListFillsRequest {
    fn from(f: &FillFilter) -> Self {
        Self {
            symbol: f.symbol.clone().unwrap_or_default(),
            limit: f.limit.unwrap_or(0).min(u32::MAX as usize) as u32,
        }
    }
}

impl From<ProtoListFillsRequest> for FillFilter {
    fn from(r: ProtoListFillsRequest) -> Self {
        Self {
            symbol: (!r.symbol.is_empty()).then_some(r.symbol),
            limit: (r.limit > 0).then_some(r.limit as usize),
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetAssetRequest {
    #[prost(string, tag = "1")]
    pub symbol: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoCancelOrderRequest {
    #[prost(string, tag = "1")]
    pub order_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoCancelOrderResponse {
    #[prost(bool, tag = "1")]
    pub canceled: bool,
    #[prost(string, tag = "2")]
    pub order_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetOrderByClientIdRequest {
    #[prost(string, tag = "1")]
    pub client_order_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGetOrderByClientIdResponse {
    #[prost(bool, tag = "1")]
    pub found: bool,
    #[prost(message, optional, tag = "2")]
    pub order: Option<ProtoOrder>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoKillSwitchRequest {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(bool, tag = "3")]
    pub allow_risk_reducing_closes: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoKillSwitchState {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(string, tag = "2")]
    pub reason: String,
    #[prost(bool, tag = "3")]
    pub allow_risk_reducing_closes: bool,
    #[prost(string, tag = "4")]
    pub updated_at_utc: String,
}

impl From<KillSwitchState> for ProtoKillSwitchState {
    fn from(k: KillSwitchState) -> Self {
        Self {
            enabled: k.enabled,
            reason: k.reason,
            allow_risk_reducing_closes: k.allow_risk_reducing_closes,
            updated_at_utc: k.updated_at_utc,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoCredentialStatus {
    #[prost(string, tag = "1")]
    pub profile_id: String,
    #[prost(string, tag = "2")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "3")]
    pub environment: i32,
    #[prost(bool, tag = "4")]
    pub configured: bool,
    #[prost(string, repeated, tag = "5")]
    pub field_names: Vec<String>,
    #[prost(string, tag = "6")]
    pub updated_at_utc: String,
    #[prost(uint64, tag = "7")]
    pub revision: u64,
    #[prost(bool, tag = "8")]
    pub write_only: bool,
    #[prost(bool, tag = "9")]
    pub revealable: bool,
}

impl From<CredentialStatus> for ProtoCredentialStatus {
    fn from(s: CredentialStatus) -> Self {
        Self {
            profile_id: s.profile_id,
            plugin_id: s.plugin_id,
            environment: ProtoExecutionEnvironment::from(s.environment) as i32,
            configured: s.configured,
            field_names: s.field_names,
            updated_at_utc: s.updated_at_utc,
            revision: s.revision,
            write_only: s.write_only,
            revealable: s.revealable,
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListCredentialsStatusResponse {
    #[prost(bool, tag = "1")]
    pub write_only: bool,
    #[prost(bool, tag = "2")]
    pub revealable: bool,
    #[prost(message, repeated, tag = "3")]
    pub profiles: Vec<ProtoCredentialStatus>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoEmpty {}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoGatewayRpcError {
    #[prost(string, tag = "1")]
    pub error_code: String,
    #[prost(uint32, tag = "2")]
    pub http_status: u32,
    #[prost(string, tag = "3")]
    pub message: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum PluginRpcRequestPayload {
    #[prost(message, tag = "10")]
    Metadata(ProtoEmpty),
    #[prost(message, tag = "11")]
    Health(ProtoEmpty),
    #[prost(message, tag = "12")]
    GetAccount(ProtoEmpty),
    #[prost(message, tag = "13")]
    ListPositions(ProtoEmpty),
    #[prost(message, tag = "14")]
    ListOrders(ProtoListOrdersRequest),
    #[prost(message, tag = "15")]
    ListFills(ProtoListFillsRequest),
    #[prost(message, tag = "16")]
    GetAsset(ProtoGetAssetRequest),
    #[prost(message, tag = "17")]
    SubmitOrder(ProtoSubmitOrderRequest),
    #[prost(message, tag = "18")]
    CancelOrder(ProtoCancelOrderRequest),
    #[prost(message, tag = "19")]
    ReplaceOrder(ProtoReplaceOrderRequest),
    #[prost(message, tag = "20")]
    GetOrderByClientId(ProtoGetOrderByClientIdRequest),
    #[prost(message, tag = "21")]
    SetKillSwitch(ProtoKillSwitchRequest),
    #[prost(message, tag = "22")]
    GetCredentialsStatus(ProtoEmpty),
    #[prost(message, tag = "23")]
    GetClock(ProtoGetClockRequest),
}

/// Unified binary Protobuf RPC request envelope for HTTP `POST /rpc`, stdio plugins, and Cloudflare Workers.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PluginRpcRequest {
    #[prost(string, tag = "1")]
    pub protocol_version: String,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(string, tag = "3")]
    pub plugin_id: String,
    #[prost(
        oneof = "PluginRpcRequestPayload",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23"
    )]
    pub payload: Option<PluginRpcRequestPayload>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum PluginRpcResponsePayload {
    #[prost(message, tag = "9")]
    Error(ProtoGatewayRpcError),
    #[prost(message, tag = "10")]
    Metadata(ProtoPluginMetadata),
    #[prost(message, tag = "11")]
    Health(ProtoHealthStatus),
    #[prost(message, tag = "12")]
    Account(ProtoAccount),
    #[prost(message, tag = "13")]
    Positions(ProtoListPositionsResponse),
    #[prost(message, tag = "14")]
    Orders(ProtoListOrdersResponse),
    #[prost(message, tag = "15")]
    Fills(ProtoListFillsResponse),
    #[prost(message, tag = "16")]
    Asset(ProtoAsset),
    #[prost(message, tag = "17")]
    Order(ProtoOrder),
    #[prost(message, tag = "18")]
    CancelOrder(ProtoCancelOrderResponse),
    #[prost(message, tag = "20")]
    OrderByClientId(ProtoGetOrderByClientIdResponse),
    #[prost(message, tag = "21")]
    KillSwitch(ProtoKillSwitchState),
    #[prost(message, tag = "22")]
    CredentialsStatus(ProtoListCredentialsStatusResponse),
    #[prost(message, tag = "23")]
    Clock(ProtoGetClockResponse),
}

/// Unified binary Protobuf RPC response envelope.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PluginRpcResponse {
    #[prost(string, tag = "1")]
    pub protocol_version: String,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(
        oneof = "PluginRpcResponsePayload",
        tags = "9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22, 23"
    )]
    pub payload: Option<PluginRpcResponsePayload>,
}

/// Async fill & audit event streamed over Cloudflare Queues (ZERO credentials!).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FillAuditEvent {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(string, tag = "2")]
    pub event_kind: String,
    #[prost(string, tag = "3")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "4")]
    pub environment: i32,
    #[prost(string, tag = "5")]
    pub account_scope: String,
    #[prost(string, tag = "6")]
    pub client_order_id: String,
    #[prost(string, tag = "7")]
    pub broker_order_id: String,
    #[prost(string, tag = "8")]
    pub symbol: String,
    #[prost(string, tag = "9")]
    pub broker_symbol: String,
    #[prost(enumeration = "ProtoOrderSide", tag = "10")]
    pub side: i32,
    #[prost(message, optional, tag = "11")]
    pub qty: Option<DecimalValue>,
    #[prost(message, optional, tag = "12")]
    pub price: Option<DecimalValue>,
    #[prost(string, tag = "13")]
    pub status: String,
    #[prost(string, tag = "14")]
    pub detail: String,
    #[prost(message, optional, tag = "15")]
    pub occurred_at_utc: Option<UtcTimestamp>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoUserTradingPreferences {
    #[prost(string, repeated, tag = "1")]
    pub allowed_symbols: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub blocked_symbols: Vec<String>,
    #[prost(bool, tag = "3")]
    pub allow_equities: bool,
    #[prost(bool, tag = "4")]
    pub allow_options: bool,
    #[prost(bool, tag = "5")]
    pub allow_short_equity: bool,
    #[prost(bool, tag = "6")]
    pub allow_extended_hours: bool,
    #[prost(bool, tag = "7")]
    pub allow_fractional_shares: bool,
    #[prost(bool, tag = "8")]
    pub allow_naked_short_calls: bool,
    #[prost(message, optional, tag = "9")]
    pub max_order_notional: Option<DecimalValue>,
    #[prost(message, optional, tag = "10")]
    pub max_single_position_pct: Option<DecimalValue>,
    #[prost(message, optional, tag = "11")]
    pub max_daily_loss: Option<DecimalValue>,
    #[prost(message, optional, tag = "12")]
    pub max_drawdown_pct: Option<DecimalValue>,
    #[prost(uint32, tag = "13")]
    pub max_orders_per_day: u32,
    #[prost(bool, tag = "14")]
    pub require_approval: bool,
    #[prost(message, optional, tag = "15")]
    pub approval_threshold_usd: Option<DecimalValue>,
    #[prost(string, tag = "16")]
    pub updated_at_utc: String,
    #[prost(bool, optional, tag = "17")]
    pub require_bracket_on_entry: Option<bool>,
    #[prost(string, optional, tag = "18")]
    pub wash_sale_policy: Option<String>,
    #[prost(message, optional, tag = "19")]
    pub target_invested_cap_usd: Option<DecimalValue>,
}

impl From<&UserTradingPreferences> for ProtoUserTradingPreferences {
    fn from(p: &UserTradingPreferences) -> Self {
        Self {
            allowed_symbols: p.allowed_symbols.clone(),
            blocked_symbols: p.blocked_symbols.clone(),
            allow_equities: p.allow_equities,
            allow_options: p.allow_options,
            allow_short_equity: p.allow_short_equity,
            allow_extended_hours: p.allow_extended_hours,
            allow_fractional_shares: p.allow_fractional_shares,
            allow_naked_short_calls: p.allow_naked_short_calls,
            max_order_notional: Some(p.max_order_notional.into()),
            max_single_position_pct: Some(p.max_single_position_pct.into()),
            max_daily_loss: Some(p.max_daily_loss.into()),
            max_drawdown_pct: Some(p.max_drawdown_pct.into()),
            max_orders_per_day: p.max_orders_per_day.min(u32::MAX as usize) as u32,
            require_approval: p.require_approval,
            approval_threshold_usd: opt_dec_to_proto(p.approval_threshold_usd),
            updated_at_utc: p.updated_at_utc.clone(),
            require_bracket_on_entry: Some(p.require_bracket_on_entry),
            wash_sale_policy: Some(p.wash_sale_policy.as_str().to_string()),
            target_invested_cap_usd: opt_dec_to_proto(p.target_invested_cap_usd),
        }
    }
}

impl TryFrom<ProtoUserTradingPreferences> for UserTradingPreferences {
    type Error = GatewayError;

    fn try_from(p: ProtoUserTradingPreferences) -> Result<Self, Self::Error> {
        let defaults = UserTradingPreferences::default();
        let wash_sale_policy = match p.wash_sale_policy {
            Some(ref raw) if !raw.trim().is_empty() => crate::wash_sale::WashSalePolicy::parse_str(raw)?,
            _ => defaults.wash_sale_policy,
        };
        Ok(Self {
            allowed_symbols: p.allowed_symbols,
            blocked_symbols: p.blocked_symbols,
            allow_equities: p.allow_equities,
            allow_options: p.allow_options,
            allow_short_equity: p.allow_short_equity,
            allow_extended_hours: p.allow_extended_hours,
            allow_fractional_shares: p.allow_fractional_shares,
            allow_naked_short_calls: p.allow_naked_short_calls,
            max_order_notional: match p.max_order_notional {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_order_notional,
            },
            max_single_position_pct: match p.max_single_position_pct {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_single_position_pct,
            },
            max_daily_loss: match p.max_daily_loss {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_daily_loss,
            },
            max_drawdown_pct: match p.max_drawdown_pct {
                Some(d) => FixedDecimal::try_from(d)?,
                None => defaults.max_drawdown_pct,
            },
            max_orders_per_day: p.max_orders_per_day as usize,
            require_approval: p.require_approval,
            approval_threshold_usd: opt_proto_to_dec(p.approval_threshold_usd)?,
            require_bracket_on_entry: p
                .require_bracket_on_entry
                .unwrap_or(defaults.require_bracket_on_entry),
            wash_sale_policy,
            target_invested_cap_usd: opt_proto_to_dec(p.target_invested_cap_usd)?,
            updated_at_utc: p.updated_at_utc,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoTradeAlert {
    #[prost(string, tag = "1")]
    pub alert_id: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "4")]
    pub environment: i32,
    #[prost(string, tag = "5")]
    pub symbol: String,
    #[prost(string, tag = "6")]
    pub client_order_id: String,
    #[prost(string, tag = "7")]
    pub broker_order_id: String,
    #[prost(message, optional, tag = "8")]
    pub notional: Option<DecimalValue>,
    #[prost(string, tag = "9")]
    pub detail: String,
    #[prost(string, tag = "10")]
    pub occurred_at_utc: String,
}

impl From<&TradeAlert> for ProtoTradeAlert {
    fn from(a: &TradeAlert) -> Self {
        Self {
            alert_id: a.alert_id.clone(),
            kind: a.kind.as_str().to_string(),
            plugin_id: a.plugin_id.clone(),
            environment: ProtoExecutionEnvironment::from(a.environment) as i32,
            symbol: a.symbol.clone().unwrap_or_default(),
            client_order_id: a.client_order_id.clone().unwrap_or_default(),
            broker_order_id: a.broker_order_id.clone().unwrap_or_default(),
            notional: opt_dec_to_proto(a.notional),
            detail: a.detail.clone(),
            occurred_at_utc: a.occurred_at_utc.clone(),
        }
    }
}

impl TryFrom<ProtoTradeAlert> for TradeAlert {
    type Error = GatewayError;

    fn try_from(a: ProtoTradeAlert) -> Result<Self, Self::Error> {
        let kind = match a.kind.as_str() {
            "order_submitted" => TradeAlertKind::OrderSubmitted,
            "order_filled" => TradeAlertKind::OrderFilled,
            "order_rejected_by_policy" => TradeAlertKind::OrderRejectedByPolicy,
            "order_pending_approval" => TradeAlertKind::OrderPendingApproval,
            "kill_switch_tripped" => TradeAlertKind::KillSwitchTripped,
            "daily_loss_limit_hit" => TradeAlertKind::DailyLossLimitHit,
            _ => TradeAlertKind::BrokerUnavailable,
        };
        Ok(Self {
            alert_id: a.alert_id,
            kind,
            plugin_id: a.plugin_id,
            environment: ProtoExecutionEnvironment::to_domain(a.environment),
            symbol: (!a.symbol.is_empty()).then_some(a.symbol),
            client_order_id: (!a.client_order_id.is_empty()).then_some(a.client_order_id),
            broker_order_id: (!a.broker_order_id.is_empty()).then_some(a.broker_order_id),
            notional: opt_proto_to_dec(a.notional)?,
            detail: a.detail,
            occurred_at_utc: a.occurred_at_utc,
        })
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListTradeAlertsResponse {
    #[prost(message, repeated, tag = "1")]
    pub alerts: Vec<ProtoTradeAlert>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoPendingApprovalOrder {
    #[prost(string, tag = "1")]
    pub approval_id: String,
    #[prost(string, tag = "2")]
    pub plugin_id: String,
    #[prost(enumeration = "ProtoExecutionEnvironment", tag = "3")]
    pub environment: i32,
    #[prost(string, tag = "4")]
    pub canonical_symbol: String,
    #[prost(message, optional, tag = "5")]
    pub estimated_notional: Option<DecimalValue>,
    #[prost(string, tag = "6")]
    pub reason: String,
    #[prost(string, tag = "7")]
    pub status: String,
    #[prost(string, tag = "8")]
    pub created_at_utc: String,
    #[prost(string, tag = "9")]
    pub resolved_at_utc: String,
    #[prost(string, tag = "10")]
    pub resolution_note: String,
    #[prost(string, tag = "11")]
    pub broker_order_id: String,
    #[prost(message, optional, tag = "12")]
    pub request: Option<ProtoSubmitOrderRequest>,
}

impl From<&PendingApprovalOrder> for ProtoPendingApprovalOrder {
    fn from(p: &PendingApprovalOrder) -> Self {
        let status = match p.status {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Rejected => "rejected",
        };
        Self {
            approval_id: p.approval_id.clone(),
            plugin_id: p.plugin_id.clone(),
            environment: ProtoExecutionEnvironment::from(p.environment) as i32,
            canonical_symbol: p.canonical_symbol.clone(),
            estimated_notional: opt_dec_to_proto(p.estimated_notional),
            reason: p.reason.clone(),
            status: status.to_string(),
            created_at_utc: p.created_at_utc.clone(),
            resolved_at_utc: p.resolved_at_utc.clone().unwrap_or_default(),
            resolution_note: p.resolution_note.clone().unwrap_or_default(),
            broker_order_id: p.broker_order_id.clone().unwrap_or_default(),
            request: Some(ProtoSubmitOrderRequest::from(&p.request)),
        }
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ProtoListApprovalsResponse {
    #[prost(message, repeated, tag = "1")]
    pub approvals: Vec<ProtoPendingApprovalOrder>,
}

/// Encode any `prost::Message` to a compact binary Protobuf byte vector.
pub fn encode_proto<M: Message>(msg: &M) -> Vec<u8> {
    msg.encode_to_vec()
}

/// Decode any `prost::Message` from binary Protobuf bytes.
pub fn decode_proto<M: Message + Default>(bytes: &[u8]) -> Result<M, GatewayError> {
    M::decode(bytes).map_err(|e| GatewayError::Parse(format!("protobuf decode failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_value_proto_roundtrip_zero_float_drift() {
        for raw in ["0", "450.125", "-1234567.000000001", "999999999.999999999"] {
            let dec = FixedDecimal::from_str_exact(raw).unwrap();
            let proto = DecimalValue::from_fixed(dec).unwrap();
            let bytes = encode_proto(&proto);
            let decoded: DecimalValue = decode_proto(&bytes).unwrap();
            let back = FixedDecimal::try_from(decoded).unwrap();
            assert_eq!(back, dec);
            assert_eq!(back.to_string(), raw);
        }
    }

    #[test]
    fn rpc_envelope_binary_roundtrip() {
        let req = PluginRpcRequest {
            protocol_version: "1.0".to_string(),
            request_id: 42,
            plugin_id: "alpaca".to_string(),
            payload: Some(PluginRpcRequestPayload::GetAsset(ProtoGetAssetRequest {
                symbol: "BRK-B".to_string(),
            })),
        };
        let encoded = encode_proto(&req);
        let decoded: PluginRpcRequest = decode_proto(&encoded).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn market_clock_and_asset_overnight_tag13_binary_roundtrip() {
        let clock = MarketClock {
            timestamp_utc: "2026-12-07T02:41:50Z".to_string(),
            is_open: false,
            next_open_utc: "2026-12-07T14:30:00Z".to_string(),
            next_close_utc: "2026-12-07T21:00:00Z".to_string(),
            session_phase: "overnight".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        };
        let proto_clock = ProtoMarketClock::from(clock.clone());
        let decoded_clock: ProtoMarketClock = decode_proto(&encode_proto(&proto_clock)).unwrap();
        assert_eq!(MarketClock::from(decoded_clock), clock);

        let rpc_resp = PluginRpcResponse {
            protocol_version: "1.0".to_string(),
            request_id: 77,
            payload: Some(PluginRpcResponsePayload::Clock(ProtoGetClockResponse {
                clock: Some(proto_clock),
            })),
        };
        let decoded_rpc: PluginRpcResponse = decode_proto(&encode_proto(&rpc_resp)).unwrap();
        assert_eq!(decoded_rpc, rpc_resp);

        let asset = Asset {
            symbol: "BRK-B".to_string(),
            broker_symbol: "BRK.B".to_string(),
            asset_class: AssetClass::UsEquity,
            name: "Berkshire Hathaway Inc. Class B".to_string(),
            exchange: "NYSE".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: true,
            easy_to_borrow: true,
            fractionable: true,
            overnight_tradable: true,
        };
        let proto_asset = ProtoAsset::from(asset.clone());
        let bytes = encode_proto(&proto_asset);
        let decoded_asset: ProtoAsset = decode_proto(&bytes).unwrap();
        assert!(decoded_asset.overnight_tradable);
        assert_eq!(Asset::from(decoded_asset), asset);
    }
}
