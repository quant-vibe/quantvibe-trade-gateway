//! Out-of-process HTTP(S) binary **Protobuf** (`Content-Type: application/x-protobuf`)
//! broker plugin adapter — works with BOTH local sidecars AND **Cloudflare Workers**!

use crate::contract::{BrokerPlugin, PluginManifest, PluginMetadata, PLUGIN_PROTOCOL_VERSION};
use crate::proto_rpc::{proto_error_to_gateway, MAX_PROTO_FRAME_BYTES};
use async_trait::async_trait;
use gateway_core::proto::{
    decode_proto, encode_proto, proto_replace_order_request_from_domain, PluginRpcRequest,
    PluginRpcRequestPayload, PluginRpcResponse, PluginRpcResponsePayload, ProtoCancelOrderRequest,
    ProtoEmpty, ProtoGetAssetRequest, ProtoGetClockRequest, ProtoGetOrderByClientIdRequest,
    ProtoListFillsRequest, ProtoListOrdersRequest, ProtoSubmitOrderRequest,
};
use gateway_core::{
    redact_secrets, Account, Asset, Fill, FillFilter, GatewayError, HealthStatus, MarketClock,
    Order, OrderFilter, OrderRequest, Position, ReplaceOrderRequest, SecretString,
};
use proto_plugin_transport::{
    validate_plugin_url, HeaderMap, HeaderName, HeaderValue, HttpClientConfig, HttpProtobufClient,
    TransportError, UrlPolicy, DEFAULT_ERROR_BODY_PREVIEW_BYTES,
};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const DEFAULT_HTTP_PLUGIN_TIMEOUT_MS: u64 = 15_000;

/// Strictly validate an external HTTP(S) / Cloudflare Worker Protobuf plugin endpoint URL.
pub fn validate_http_plugin_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<String, GatewayError> {
    let policy = UrlPolicy::strict().with_allow_loopback_http(allow_loopback_http);
    validate_plugin_url(raw, &policy)
        .map(|_| raw.trim().to_string())
        .map_err(|e| GatewayError::InvalidEndpoint(redact_secrets(&e.to_string(), &[])))
}

/// Client adapter calling a remote HTTP(S) or Cloudflare Worker Protobuf plugin (`POST` `application/x-protobuf`).
pub struct HttpProtobufPlugin {
    metadata: PluginMetadata,
    endpoint_url: String,
    bearer_token: Option<SecretString>,
    http: HttpProtobufClient,
    next_id: AtomicU64,
}

impl fmt::Debug for HttpProtobufPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProtobufPlugin")
            .field("id", &self.metadata.id)
            .field("endpoint_url", &self.endpoint_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish()
    }
}

impl HttpProtobufPlugin {
    pub fn from_manifest(
        manifest: &PluginManifest,
        bearer_token: Option<SecretString>,
    ) -> Result<Self, GatewayError> {
        manifest.validate()?;
        let raw_url = manifest.endpoint_url.as_deref().ok_or_else(|| {
            GatewayError::InvalidEndpoint("HTTP Protobuf manifest missing endpoint_url".to_string())
        })?;
        let endpoint_url = validate_http_plugin_url(raw_url, manifest.allow_loopback_http)?;
        let timeout = Duration::from_millis(
            manifest
                .timeout_ms
                .unwrap_or(DEFAULT_HTTP_PLUGIN_TIMEOUT_MS),
        );
        let config = HttpClientConfig::default()
            .with_url_policy(
                UrlPolicy::strict().with_allow_loopback_http(manifest.allow_loopback_http),
            )
            .with_connect_timeout(Duration::from_secs(5))
            .with_timeout(timeout)
            .with_max_response_bytes(MAX_PROTO_FRAME_BYTES)
            .with_user_agent(format!(
                "quantvibe-trade-gateway/{}",
                env!("CARGO_PKG_VERSION")
            ));
        let http = HttpProtobufClient::new(config).map_err(|e| {
            GatewayError::PluginProtocol(format!("failed building HTTP client: {e}"))
        })?;

        Ok(Self {
            metadata: manifest.to_metadata(),
            endpoint_url,
            bearer_token,
            http,
            next_id: AtomicU64::new(1),
        })
    }

    fn build_headers(&self) -> Result<HeaderMap, GatewayError> {
        let mut headers = HeaderMap::new();
        if let Some(ref tok) = self.bearer_token {
            let mut val = HeaderValue::from_str(&format!("Bearer {}", tok.expose_secret()))
                .map_err(|_| {
                    GatewayError::Auth("invalid characters in HTTP plugin bearer token".to_string())
                })?;
            val.set_sensitive(true);
            headers.insert(HeaderName::from_static("authorization"), val);
        }
        Ok(headers)
    }

    async fn call(
        &self,
        payload: PluginRpcRequestPayload,
    ) -> Result<PluginRpcResponsePayload, GatewayError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rpc_req = PluginRpcRequest {
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            request_id: req_id,
            plugin_id: self.metadata.id.clone(),
            payload: Some(payload),
        };
        let encoded = encode_proto(&rpc_req);

        let secret_slice: Vec<&str> = self
            .bearer_token
            .as_ref()
            .map(|s| vec![s.expose_secret()])
            .unwrap_or_default();

        let headers = self.build_headers()?;
        let resp = self
            .http
            .post_bytes(&self.endpoint_url, encoded, Some(&headers))
            .await
            .map_err(|e| match e {
                TransportError::HttpStatus {
                    status,
                    body_preview,
                } => {
                    let snippet = String::from_utf8_lossy(&body_preview);
                    GatewayError::Unavailable(format!(
                        "HTTP Protobuf plugin returned {status}: {}",
                        redact_secrets(&snippet, &secret_slice)
                    ))
                }
                TransportError::InvalidUrl(msg) | TransportError::DisallowedHost(msg) => {
                    GatewayError::InvalidEndpoint(redact_secrets(&msg, &secret_slice))
                }
                TransportError::DisallowedResolvedIp { .. } => {
                    GatewayError::InvalidEndpoint(redact_secrets(&e.to_string(), &secret_slice))
                }
                TransportError::RedirectNotAllowed { .. }
                | TransportError::ResponseTooLarge { .. } => {
                    GatewayError::PluginProtocol(redact_secrets(&e.to_string(), &secret_slice))
                }
                other => GatewayError::Unavailable(redact_secrets(
                    &format!("HTTP Protobuf plugin transport error: {other}"),
                    &secret_slice,
                )),
            })?;

        let status = resp.status;
        let bytes = resp.body;

        // Decode structured Protobuf response envelope (even on 4xx if plugin returned PluginRpcResponse).
        if let Ok(rpc_resp) = decode_proto::<PluginRpcResponse>(&bytes) {
            if rpc_resp.request_id != 0 && rpc_resp.request_id != req_id {
                return Err(GatewayError::PluginProtocol(format!(
                    "HTTP Protobuf RPC request_id mismatch (expected {req_id}, got {})",
                    rpc_resp.request_id
                )));
            }
            if let Some(PluginRpcResponsePayload::Error(err)) = rpc_resp.payload {
                return Err(proto_error_to_gateway(err));
            }
            if (200..300).contains(&status) {
                return rpc_resp.payload.ok_or_else(|| {
                    GatewayError::PluginProtocol(
                        "HTTP Protobuf RPC response missing payload".to_string(),
                    )
                });
            }
        }

        let preview = &bytes[..bytes.len().min(DEFAULT_ERROR_BODY_PREVIEW_BYTES)];
        let snippet = String::from_utf8_lossy(preview);
        Err(GatewayError::PluginProtocol(format!(
            "HTTP Protobuf plugin returned {status}: {}",
            redact_secrets(&snippet, &secret_slice)
        )))
    }
}

#[async_trait]
impl BrokerPlugin for HttpProtobufPlugin {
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
                "unexpected HTTP Protobuf response for health".into(),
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
                    "HTTP Protobuf GetClockResponse missing clock payload".into(),
                )
            }),
            _ => Err(GatewayError::PluginProtocol(
                "unexpected HTTP Protobuf response for get_clock".into(),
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
                "unexpected HTTP Protobuf response for get_account".into(),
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
                "unexpected HTTP Protobuf response for list_positions".into(),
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
                "unexpected HTTP Protobuf response for list_orders".into(),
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
                "unexpected HTTP Protobuf response for list_fills".into(),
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
                "unexpected HTTP Protobuf response for get_asset".into(),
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
                "unexpected HTTP Protobuf response for submit_order".into(),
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
                "unexpected HTTP Protobuf response for cancel_order".into(),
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
                "unexpected HTTP Protobuf response for replace_order".into(),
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
                "unexpected HTTP Protobuf response for get_order_by_client_id".into(),
            )),
        }
    }
}
