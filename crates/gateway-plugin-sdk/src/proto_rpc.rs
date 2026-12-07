//! Pure binary **Protobuf** RPC dispatcher & length-delimited framing shared across:
//! - HTTP `POST /rpc` (`Content-Type: application/x-protobuf`)
//! - Local out-of-process stdio plugins (4-byte big-endian length prefix + Protobuf frame)
//! - Cloudflare Workers (`wasm32-unknown-unknown`)

use crate::contract::{BrokerPlugin, PLUGIN_PROTOCOL_VERSION};
use gateway_core::proto::{
    decode_proto, encode_proto, PluginRpcRequest, PluginRpcRequestPayload, PluginRpcResponse,
    PluginRpcResponsePayload, ProtoCancelOrderResponse, ProtoGatewayRpcError,
    ProtoGetClockResponse, ProtoGetOrderByClientIdResponse, ProtoListFillsResponse,
    ProtoListOrdersResponse, ProtoListPositionsResponse, ProtoPluginMetadata,
};
use gateway_core::{redact_secrets, FillFilter, GatewayError, OrderFilter, OrderRequest};

/// Hard safety limit on a single length-delimited Protobuf plugin frame (4 MiB).
pub const MAX_PROTO_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Convert a [`GatewayError`] into a wire-safe Protobuf [`ProtoGatewayRpcError`] (scrubbed).
pub fn gateway_error_to_proto(err: &GatewayError) -> ProtoGatewayRpcError {
    ProtoGatewayRpcError {
        error_code: err.error_code().to_string(),
        http_status: err.http_status_code() as u32,
        message: redact_secrets(&err.to_string(), &[]),
    }
}

/// Reconstruct a typed [`GatewayError`] from a remote Protobuf [`ProtoGatewayRpcError`].
pub fn proto_error_to_gateway(err: ProtoGatewayRpcError) -> GatewayError {
    let msg = redact_secrets(&err.message, &[]);
    match err.error_code.as_str() {
        "live_execution_locked" => GatewayError::LiveExecutionLocked(msg),
        "auth_error" => GatewayError::Auth(msg),
        "invalid_endpoint" => GatewayError::InvalidEndpoint(msg),
        "policy_rejected" => GatewayError::PolicyRejected(msg),
        "validation_error" => GatewayError::Validation(msg),
        "order_rejected" => GatewayError::OrderRejected {
            status: err.http_status.clamp(400, 599) as u16,
            message: msg,
        },
        "not_found" => GatewayError::NotFound(msg),
        "conflict" => GatewayError::Conflict(msg),
        "rate_limited" => GatewayError::RateLimited {
            retry_after_secs: None,
            message: msg,
        },
        "unavailable" => GatewayError::Unavailable(msg),
        "vault_error" => GatewayError::Vault(msg),
        "parse_error" => GatewayError::Parse(msg),
        _ => GatewayError::PluginProtocol(format!("RPC error ({}): {msg}", err.error_code)),
    }
}

/// Encode a `PluginRpcRequest` or `PluginRpcResponse` with a 4-byte big-endian length prefix.
pub fn encode_rpc_frame<M: prost::Message>(msg: &M) -> Result<Vec<u8>, GatewayError> {
    let body = encode_proto(msg);
    if body.len() > MAX_PROTO_FRAME_BYTES {
        return Err(GatewayError::PluginProtocol(format!(
            "protobuf frame size {} exceeds max {MAX_PROTO_FRAME_BYTES}",
            body.len()
        )));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| GatewayError::PluginProtocol("protobuf frame overflow".to_string()))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a single 4-byte big-endian length-prefixed Protobuf frame from a complete slice.
pub fn decode_rpc_frame<M: prost::Message + Default>(frame: &[u8]) -> Result<M, GatewayError> {
    if frame.len() < 4 {
        return Err(GatewayError::PluginProtocol(
            "truncated protobuf length header".to_string(),
        ));
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len > MAX_PROTO_FRAME_BYTES {
        return Err(GatewayError::PluginProtocol(format!(
            "protobuf frame length {len} exceeds max {MAX_PROTO_FRAME_BYTES}"
        )));
    }
    if frame.len() < 4 + len {
        return Err(GatewayError::PluginProtocol(
            "truncated protobuf frame payload".to_string(),
        ));
    }
    decode_proto(&frame[4..4 + len])
}

fn error_response(request_id: u64, err: GatewayError) -> PluginRpcResponse {
    PluginRpcResponse {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id,
        payload: Some(PluginRpcResponsePayload::Error(gateway_error_to_proto(&err))),
    }
}

/// Dispatch a decoded [`PluginRpcRequest`] against any [`BrokerPlugin`] implementation.
pub async fn dispatch_proto_request(
    plugin: &dyn BrokerPlugin,
    req: PluginRpcRequest,
) -> PluginRpcResponse {
    let req_id = req.request_id;
    if !req.protocol_version.is_empty() && req.protocol_version != PLUGIN_PROTOCOL_VERSION {
        return error_response(
            req_id,
            GatewayError::PluginProtocol(format!(
                "unsupported protocol_version {:?}; expected {:?}",
                req.protocol_version, PLUGIN_PROTOCOL_VERSION
            )),
        );
    }

    let Some(payload) = req.payload else {
        return error_response(
            req_id,
            GatewayError::Validation("missing PluginRpcRequest payload".to_string()),
        );
    };

    let result: Result<PluginRpcResponsePayload, GatewayError> = match payload {
        PluginRpcRequestPayload::Metadata(_) => {
            Ok(PluginRpcResponsePayload::Metadata(ProtoPluginMetadata::from(plugin.metadata())))
        }
        PluginRpcRequestPayload::Health(_) => plugin
            .health()
            .await
            .map(|h| PluginRpcResponsePayload::Health(h.into())),
        PluginRpcRequestPayload::GetAccount(_) => plugin
            .get_account()
            .await
            .map(|a| PluginRpcResponsePayload::Account(a.into())),
        PluginRpcRequestPayload::ListPositions(_) => plugin.list_positions().await.map(|list| {
            PluginRpcResponsePayload::Positions(ProtoListPositionsResponse {
                positions: list.into_iter().map(Into::into).collect(),
            })
        }),
        PluginRpcRequestPayload::ListOrders(f) => {
            let filter: OrderFilter = f.into();
            plugin.list_orders(&filter).await.map(|list| {
                PluginRpcResponsePayload::Orders(ProtoListOrdersResponse {
                    orders: list.into_iter().map(Into::into).collect(),
                })
            })
        }
        PluginRpcRequestPayload::ListFills(f) => {
            let filter: FillFilter = f.into();
            plugin.list_fills(&filter).await.map(|list| {
                PluginRpcResponsePayload::Fills(ProtoListFillsResponse {
                    fills: list.into_iter().map(Into::into).collect(),
                })
            })
        }
        PluginRpcRequestPayload::GetAsset(r) => plugin
            .get_asset(&r.symbol)
            .await
            .map(|a| PluginRpcResponsePayload::Asset(a.into())),
        PluginRpcRequestPayload::SubmitOrder(r) => match OrderRequest::try_from(r) {
            Ok(order_req) => plugin
                .submit_order(&order_req)
                .await
                .map(|o| PluginRpcResponsePayload::Order(o.into())),
            Err(e) => Err(e),
        },
        PluginRpcRequestPayload::CancelOrder(r) => plugin.cancel_order(&r.order_id).await.map(|()| {
            PluginRpcResponsePayload::CancelOrder(ProtoCancelOrderResponse {
                canceled: true,
                order_id: r.order_id,
            })
        }),
        PluginRpcRequestPayload::ReplaceOrder(r) => match r.into_domain() {
            Ok((order_id, replace_req)) => plugin
                .replace_order(&order_id, &replace_req)
                .await
                .map(|o| PluginRpcResponsePayload::Order(o.into())),
            Err(e) => Err(e),
        },
        PluginRpcRequestPayload::GetOrderByClientId(r) => plugin
            .get_order_by_client_id(&r.client_order_id)
            .await
            .map(|opt| {
                PluginRpcResponsePayload::OrderByClientId(ProtoGetOrderByClientIdResponse {
                    found: opt.is_some(),
                    order: opt.map(Into::into),
                })
            }),
        PluginRpcRequestPayload::GetClock(_) => plugin.get_clock().await.map(|c| {
            PluginRpcResponsePayload::Clock(ProtoGetClockResponse {
                clock: Some(c.into()),
            })
        }),
        PluginRpcRequestPayload::SetKillSwitch(_)
        | PluginRpcRequestPayload::GetCredentialsStatus(_) => Err(GatewayError::Validation(
            "gateway control RPC (SetKillSwitch / GetCredentialsStatus) must target gateway /rpc, not a broker plugin"
                .to_string(),
        )),
    };

    match result {
        Ok(resp_payload) => PluginRpcResponse {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: req_id,
            payload: Some(resp_payload),
        },
        Err(err) => error_response(req_id, err),
    }
}

/// Dispatch raw binary Protobuf request bytes and return encoded [`PluginRpcResponse`] bytes.
///
/// Ideal for HTTP `POST /rpc` (`application/x-protobuf`) and Cloudflare Workers.
pub async fn dispatch_proto_bytes(plugin: &dyn BrokerPlugin, raw_req: &[u8]) -> Vec<u8> {
    let resp = match decode_proto::<PluginRpcRequest>(raw_req) {
        Ok(req) => dispatch_proto_request(plugin, req).await,
        Err(err) => error_response(0, err),
    };
    encode_proto(&resp)
}
