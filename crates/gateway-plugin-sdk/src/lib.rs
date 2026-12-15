//! Versioned Broker Plugin SDK using binary **Protobuf** (`application/x-protobuf` &
//! length-delimited stdio frames) and a non-bypassable **two-layer validation & enforcement pipeline**.
//!
//! Compiles cleanly for BOTH native servers (`default = ["native"]`) and `wasm32-unknown-unknown`
//! (`--no-default-features`) for Cloudflare Workers and Queues.

pub mod contract;
#[cfg(feature = "native")]
pub mod http_proto;
pub mod pipeline;
pub mod proto_rpc;
pub mod registry;
#[cfg(feature = "native")]
pub mod stdio_proto;

pub use contract::{
    find_order_recursive, BrokerPlugin, CredentialFieldSpec, PluginManifest, PluginMetadata,
    PluginTransport, TradeUpdatesStreamSpec, PLUGIN_PROTOCOL_VERSION,
};
#[cfg(feature = "native")]
pub use http_proto::{validate_http_plugin_url, HttpProtobufPlugin};
pub use pipeline::{
    enforce_no_policy_weakening, execute_approved_order_pipeline, execute_two_layer_order_pipeline,
    PipelineOutcome,
};
pub use proto_rpc::{
    decode_rpc_frame, dispatch_proto_bytes, dispatch_proto_request, encode_rpc_frame,
    gateway_error_to_proto, proto_error_to_gateway, MAX_PROTO_FRAME_BYTES,
};
pub use registry::PluginRegistry;
#[cfg(feature = "native")]
pub use stdio_proto::{serve_stdio_protobuf_plugin, StdioProtobufPlugin};
