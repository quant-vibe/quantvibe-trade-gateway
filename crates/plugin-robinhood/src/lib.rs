//! Modular **Robinhood Broker Plugin** & WASM-ready stateless wire mapper.
//!
//! Compiles cleanly on both native servers (`default = ["native"]`) and `wasm32-unknown-unknown`
//! (`--no-default-features`) for Cloudflare Workers.

#[cfg(feature = "native")]
pub mod client;
pub mod config;
pub mod wire;

#[cfg(feature = "native")]
pub use client::{RobinhoodPlugin, RobinhoodQuote};
pub use config::{
    validate_robinhood_base_url, RobinhoodAuth, RobinhoodPluginConfig, ROBINHOOD_CRYPTO_BASE_URL,
    ROBINHOOD_EQUITIES_BASE_URL,
};
pub use wire::{
    build_robinhood_create_order_json, to_robinhood_wire_symbol, validate_robinhood_broker_order,
    RhCreateOrderWire,
};
