//! Out-of-process length-delimited binary **Protobuf** plugin transport over `stdin` / `stdout`.

use crate::contract::{BrokerPlugin, PluginManifest, PluginMetadata, PLUGIN_PROTOCOL_VERSION};
use crate::proto_rpc::{dispatch_proto_request, proto_error_to_gateway, MAX_PROTO_FRAME_BYTES};
use async_trait::async_trait;
use gateway_core::proto::{
    decode_proto, encode_proto, proto_replace_order_request_from_domain, PluginRpcRequest,
    PluginRpcRequestPayload, PluginRpcResponse, PluginRpcResponsePayload, ProtoCancelOrderRequest,
    ProtoEmpty, ProtoGetAssetRequest, ProtoGetClockRequest, ProtoGetOrderByClientIdRequest,
    ProtoListFillsRequest, ProtoListOrdersRequest, ProtoSubmitOrderRequest,
};
use gateway_core::{
    Account, Asset, Fill, FillFilter, GatewayError, HealthStatus, MarketClock, Order, OrderFilter,
    OrderRequest, Position, ReplaceOrderRequest,
};
use proto_plugin_transport::{read_frame_async, write_frame_async, FrameCodec, TransportError};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 15_000;
const SAFE_STDIO_INHERITED_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "RUST_LOG",
    "RUST_BACKTRACE",
];

/// Serve any [`BrokerPlugin`] as an out-of-process length-delimited binary Protobuf stdio plugin.
pub async fn serve_stdio_protobuf_plugin<P: BrokerPlugin>(plugin: &P) -> std::io::Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    loop {
        let body =
            match read_frame_async(&mut stdin, FrameCodec::BeU32, MAX_PROTO_FRAME_BYTES).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(TransportError::Io(e)) => return Err(e),
                Err(e) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            };

        let resp = match decode_proto::<PluginRpcRequest>(&body) {
            Ok(req) => dispatch_proto_request(plugin, req).await,
            Err(e) => PluginRpcResponse {
                protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                request_id: 0,
                payload: Some(PluginRpcResponsePayload::Error(
                    crate::proto_rpc::gateway_error_to_proto(&e),
                )),
            },
        };
        let encoded = encode_proto(&resp);
        write_frame_async(
            &mut stdout,
            FrameCodec::BeU32,
            &encoded,
            MAX_PROTO_FRAME_BYTES,
        )
        .await
        .map_err(|e| match e {
            TransportError::Io(io_err) => io_err,
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        })?;
    }
    Ok(())
}

struct StdioProcessHandle {
    _child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

/// Client adapter hosting an external out-of-process length-delimited Protobuf stdio plugin.
pub struct StdioProtobufPlugin {
    metadata: PluginMetadata,
    command: String,
    args: Vec<String>,
    timeout: Duration,
    next_id: AtomicU64,
    process: Mutex<Option<StdioProcessHandle>>,
}

impl StdioProtobufPlugin {
    pub fn from_manifest(manifest: &PluginManifest) -> Result<Self, GatewayError> {
        manifest.validate()?;
        let command = manifest
            .command
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                GatewayError::PluginProtocol("stdio_protobuf plugin missing command".to_string())
            })?;
        Ok(Self {
            metadata: manifest.to_metadata(),
            command,
            args: manifest.args.clone(),
            timeout: Duration::from_millis(
                manifest.timeout_ms.unwrap_or(DEFAULT_PLUGIN_TIMEOUT_MS),
            ),
            next_id: AtomicU64::new(1),
            process: Mutex::new(None),
        })
    }

    fn spawn_child(&self) -> Result<StdioProcessHandle, GatewayError> {
        let mut cmd = Command::new(&self.command);
        // Strictly clear parent environment so gateway vault keys, auth tokens, and other
        // brokers' credentials can NEVER leak into an external third-party stdio plugin process!
        cmd.env_clear();
        for &safe_key in SAFE_STDIO_INHERITED_ENV_VARS {
            if let Ok(val) = std::env::var(safe_key) {
                cmd.env(safe_key, val);
            }
        }
        cmd.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .env("QUANT_PLUGIN_PROTOCOL_VERSION", PLUGIN_PROTOCOL_VERSION)
            .env("QUANT_PLUGIN_ID", &self.metadata.id);

        let mut child = cmd.spawn().map_err(|e| {
            GatewayError::PluginProtocol(format!(
                "failed spawning stdio protobuf plugin {:?}: {e}",
                self.metadata.id
            ))
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            GatewayError::PluginProtocol("failed opening plugin stdin pipe".to_string())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            GatewayError::PluginProtocol("failed opening plugin stdout pipe".to_string())
        })?;

        Ok(StdioProcessHandle {
            _child: child,
            stdin,
            stdout,
        })
    }

    async fn call(
        &self,
        payload: PluginRpcRequestPayload,
    ) -> Result<PluginRpcResponsePayload, GatewayError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: req_id,
            plugin_id: self.metadata.id.clone(),
            payload: Some(payload),
        };
        let encoded = encode_proto(&req);

        let mut guard = self.process.lock().await;
        if guard.is_none() {
            *guard = Some(self.spawn_child()?);
        }
        let handle = guard.as_mut().expect("child spawned");

        let io_fut = async {
            write_frame_async(
                &mut handle.stdin,
                FrameCodec::BeU32,
                &encoded,
                MAX_PROTO_FRAME_BYTES,
            )
            .await
            .map_err(|e| {
                GatewayError::PluginProtocol(format!("stdio protobuf write failed: {e}"))
            })?;

            match read_frame_async(&mut handle.stdout, FrameCodec::BeU32, MAX_PROTO_FRAME_BYTES)
                .await
            {
                Ok(Some(bytes)) => Ok(bytes),
                Ok(None) => Err(GatewayError::Unavailable(
                    "stdio protobuf plugin closed stdout before responding".to_string(),
                )),
                Err(TransportError::FrameTooLarge { size, .. }) => {
                    Err(GatewayError::PluginProtocol(format!(
                        "stdio plugin returned oversized frame ({size} bytes)"
                    )))
                }
                Err(e) => Err(GatewayError::Unavailable(format!(
                    "stdio protobuf plugin read failed: {e}"
                ))),
            }
        };

        let resp_bytes = match tokio::time::timeout(self.timeout, io_fut).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                *guard = None;
                return Err(err);
            }
            Err(_) => {
                *guard = None;
                return Err(GatewayError::Unavailable(format!(
                    "stdio protobuf plugin {:?} timed out",
                    self.metadata.id
                )));
            }
        };

        let rpc_resp: PluginRpcResponse = decode_proto(&resp_bytes)?;
        if rpc_resp.request_id != req_id {
            return Err(GatewayError::PluginProtocol(format!(
                "protobuf RPC request_id mismatch (expected {req_id}, got {})",
                rpc_resp.request_id
            )));
        }
        match rpc_resp.payload {
            Some(PluginRpcResponsePayload::Error(err)) => Err(proto_error_to_gateway(err)),
            Some(ok_payload) => Ok(ok_payload),
            None => Err(GatewayError::PluginProtocol(
                "protobuf RPC response missing payload".to_string(),
            )),
        }
    }
}

#[async_trait]
impl BrokerPlugin for StdioProtobufPlugin {
    fn metadata(&self) -> PluginMetadata {
        self.metadata.clone()
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::Health(ProtoEmpty {}))
            .await?
        {
            PluginRpcResponsePayload::Health(h) => Ok(h.into()),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for health".into(),
            )),
        }
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::GetClock(ProtoGetClockRequest {}))
            .await?
        {
            PluginRpcResponsePayload::Clock(resp) => resp.clock.map(Into::into).ok_or_else(|| {
                GatewayError::PluginProtocol(
                    "stdio Protobuf GetClockResponse missing clock payload".into(),
                )
            }),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for get_clock".into(),
            )),
        }
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::GetAccount(ProtoEmpty {}))
            .await?
        {
            PluginRpcResponsePayload::Account(a) => Account::try_from(a),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for get_account".into(),
            )),
        }
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::ListPositions(ProtoEmpty {}))
            .await?
        {
            PluginRpcResponsePayload::Positions(p) => {
                p.positions.into_iter().map(Position::try_from).collect()
            }
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for list_positions".into(),
            )),
        }
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::ListOrders(
                ProtoListOrdersRequest::from(filter),
            ))
            .await?
        {
            PluginRpcResponsePayload::Orders(o) => {
                o.orders.into_iter().map(Order::try_from).collect()
            }
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for list_orders".into(),
            )),
        }
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::ListFills(
                ProtoListFillsRequest::from(filter),
            ))
            .await?
        {
            PluginRpcResponsePayload::Fills(f) => f.fills.into_iter().map(Fill::try_from).collect(),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for list_fills".into(),
            )),
        }
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::GetAsset(ProtoGetAssetRequest {
                symbol: symbol.to_string(),
            }))
            .await?
        {
            PluginRpcResponsePayload::Asset(a) => Ok(a.into()),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for get_asset".into(),
            )),
        }
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::SubmitOrder(
                ProtoSubmitOrderRequest::from(request),
            ))
            .await?
        {
            PluginRpcResponsePayload::Order(o) => Order::try_from(o),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for submit_order".into(),
            )),
        }
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        match self
            .call(PluginRpcRequestPayload::CancelOrder(
                ProtoCancelOrderRequest {
                    order_id: order_id.to_string(),
                },
            ))
            .await?
        {
            PluginRpcResponsePayload::CancelOrder(_) => Ok(()),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for cancel_order".into(),
            )),
        }
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::ReplaceOrder(
                proto_replace_order_request_from_domain(order_id, request),
            ))
            .await?
        {
            PluginRpcResponsePayload::Order(o) => Order::try_from(o),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for replace_order".into(),
            )),
        }
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        match self
            .call(PluginRpcRequestPayload::GetOrderByClientId(
                ProtoGetOrderByClientIdRequest {
                    client_order_id: client_order_id.to_string(),
                },
            ))
            .await?
        {
            PluginRpcResponsePayload::OrderByClientId(r) => match r.order {
                Some(o) if r.found => Ok(Some(Order::try_from(o)?)),
                _ => Ok(None),
            },
            _ => Err(GatewayError::PluginProtocol(
                "unexpected response variant for get_order_by_client_id".into(),
            )),
        }
    }
}
