//! Production-grade Alpaca Trading API v2 broker plugin & WASM-ready stateless wire mapper.
//!
//! Compiles cleanly on both native targets (`default = ["native"]`, full `reqwest` client)
//! and `wasm32-unknown-unknown` (`--no-default-features`, stateless wire builders, response
//! decoders, `BRK.B` normalization, and broker-layer validation for Cloudflare Workers).

#[cfg(feature = "native")]
mod bracket_recovery;
#[cfg(feature = "native")]
pub mod client;
pub mod config;
pub mod wire;

#[cfg(feature = "native")]
pub use client::AlpacaPlugin;
pub use config::{
    validate_alpaca_base_url, validate_alpaca_key_prefix, AlpacaCredentials, AlpacaPluginConfig,
    ALPACA_LIVE_BASE_URL, ALPACA_PAPER_BASE_URL,
};
pub use wire::{
    build_alpaca_create_order_json, parse_alpaca_account_json, parse_alpaca_asset_json,
    parse_alpaca_clock_json, parse_alpaca_fills_json, parse_alpaca_order_json,
    parse_alpaca_orders_json, parse_alpaca_positions_json, to_alpaca_wire_symbol,
    validate_alpaca_broker_order,
};
