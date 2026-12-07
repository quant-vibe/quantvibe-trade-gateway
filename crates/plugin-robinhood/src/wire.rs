//! Stateless, WASM-compatible Robinhood wire formatters, `BRK.B` symbol normalization,
//! and broker-layer additive order validation.

use gateway_core::{
    is_occ_option_symbol, to_dot_share_class_symbol, Account, Asset, AssetClass, GatewayError,
    OrderClass, OrderRequest, OrderType, TimeInForce,
};
use serde::Serialize;

/// Convert a canonical symbol (`BRK-B`, `BF-B`) into Robinhood's dot-format equity wire ticker (`BRK.B`).
pub fn to_robinhood_wire_symbol(symbol: &str, asset_class: Option<&AssetClass>) -> String {
    let clean = symbol.trim().to_ascii_uppercase();
    if matches!(asset_class, Some(AssetClass::UsOption)) || is_occ_option_symbol(&clean) {
        return clean;
    }
    to_dot_share_class_symbol(&clean)
}

/// Additive Robinhood broker-layer validation running strictly AFTER common-layer enforcement.
///
/// Enforces Robinhood equities/options REST constraints:
/// - Rejects `OrderType::TrailingStop` (unsupported on equities endpoint)
/// - Rejects `OrderClass::Bracket`, `Oco`, `Oto` (single-leg orders only)
/// - Rejects `TimeInForce::Cls`
/// - Rejects extended-hours market/stop/non-DAY orders
/// - Rejects notional orders without whole-qty / market-DAY support
pub fn validate_robinhood_broker_order(
    request: &OrderRequest,
    account: &Account,
    _asset: Option<&Asset>,
) -> Result<OrderRequest, GatewayError> {
    if account.trading_blocked || account.account_blocked {
        return Err(GatewayError::Auth(
            "Robinhood account is locked or deactivated".to_string(),
        ));
    }
    if request.order_type == OrderType::TrailingStop {
        return Err(GatewayError::Validation(
            "Robinhood equities plugin does not support trailing_stop orders".to_string(),
        ));
    }
    if request.order_class != OrderClass::Simple {
        return Err(GatewayError::Validation(format!(
            "Robinhood plugin does not support order_class={}; use simple orders with gateway Software-OCO",
            request.order_class.as_str()
        )));
    }
    if request.time_in_force == TimeInForce::Cls {
        return Err(GatewayError::Validation(
            "Robinhood plugin does not support time_in_force=cls".to_string(),
        ));
    }
    let is_option = matches!(request.asset_class, Some(AssetClass::UsOption))
        || is_occ_option_symbol(&request.symbol)
        || _asset.is_some_and(|a| a.asset_class == AssetClass::UsOption);
    if request.extended_hours {
        if is_option {
            return Err(GatewayError::Validation(
                "Robinhood does not support extended_hours on options orders".to_string(),
            ));
        }
        if request.order_type != OrderType::Limit || request.time_in_force != TimeInForce::Day {
            return Err(GatewayError::Validation(
                "Robinhood extended_hours orders require order_type=limit and time_in_force=day"
                    .to_string(),
            ));
        }
        if !request
            .qty
            .is_some_and(|q| q.is_positive() && q.is_whole_integer())
        {
            return Err(GatewayError::Validation(
                "Robinhood extended_hours orders require whole-share integer qty".to_string(),
            ));
        }
    }
    if request.notional.is_some() || request.qty.is_none() {
        return Err(GatewayError::Validation(
            "Robinhood plugin requires explicit share quantity (`qty`); dollar notional orders are unsupported"
                .to_string(),
        ));
    }
    Ok(request.clone())
}

#[derive(Debug, Serialize)]
pub struct RhCreateOrderWire {
    pub account: String,
    pub instrument: String,
    pub symbol: String,
    #[serde(rename = "type")]
    pub order_type: &'static str,
    pub time_in_force: &'static str,
    pub trigger: &'static str,
    pub side: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_price: Option<String>,
    pub extended_hours: bool,
    pub ref_id: String,
}

/// Build a Robinhood `/orders/` JSON payload with `BRK-B` -> `BRK.B` wire normalization.
pub fn build_robinhood_create_order_wire(
    request: &OrderRequest,
    account_url: String,
    instrument_url: String,
    wire_symbol: String,
) -> Result<RhCreateOrderWire, GatewayError> {
    let (order_type, trigger) = match request.order_type {
        OrderType::Market => ("market", "immediate"),
        OrderType::Limit => ("limit", "immediate"),
        OrderType::Stop => ("market", "stop"),
        OrderType::StopLimit => ("limit", "stop"),
        OrderType::TrailingStop => {
            return Err(GatewayError::Validation(
                "trailing_stop is not supported by Robinhood equities plugin".to_string(),
            ));
        }
    };
    let tif = match request.time_in_force {
        TimeInForce::Day => "gfd",
        TimeInForce::Gtc => "gtc",
        TimeInForce::Ioc => "ioc",
        TimeInForce::Fok => "fok",
        TimeInForce::Opg => "opg",
        TimeInForce::Cls => {
            return Err(GatewayError::Validation(
                "time_in_force=cls is not supported by Robinhood plugin".to_string(),
            ));
        }
    };
    if request.notional.is_some() || request.qty.is_none() {
        return Err(GatewayError::Validation(
            "Robinhood order wire requires explicit `qty` (dollar notional orders are unsupported)"
                .to_string(),
        ));
    }
    Ok(RhCreateOrderWire {
        account: account_url,
        instrument: instrument_url,
        symbol: wire_symbol,
        order_type,
        time_in_force: tif,
        trigger,
        side: request.side.as_str(),
        quantity: request.qty.map(|v| v.to_string()),
        price: request.limit_price.map(|v| v.to_string()),
        stop_price: request.stop_price.map(|v| v.to_string()),
        extended_hours: request.extended_hours,
        ref_id: request.client_order_id.clone(),
    })
}

/// Serialize a Robinhood `/orders/` JSON string (WASM-friendly for Cloudflare Workers).
pub fn build_robinhood_create_order_json(
    request: &OrderRequest,
    account_url: String,
    instrument_url: String,
) -> Result<String, GatewayError> {
    let wire_sym = to_robinhood_wire_symbol(&request.symbol, request.asset_class.as_ref());
    let wire = build_robinhood_create_order_wire(request, account_url, instrument_url, wire_sym)?;
    serde_json::to_string(&wire)
        .map_err(|e| GatewayError::Parse(format!("failed serializing Robinhood order JSON: {e}")))
}
