//! Pure-Rust QuantVibe Trade API Gateway server library.
//!
//! Exposes [`GatewayState`], [`build_router`], and configuration loaders so both the
//! `quantvibe-trade-gateway` binary and integration tests share the exact same HTTP router,
//! middleware stack, policy engine, and write-only vault.

pub mod notify_hub;
pub mod routes;
pub mod state;
pub mod ui;

pub use notify_hub::{BarkConfig, NotifyHubConfig, NotifyHubDeliveryReceipt, NotifyHubTransport};
pub use routes::build_router;
pub use state::{GatewayConfigFile, GatewayServerConfig, GatewayState};
