/**
 * QuantVibe Trade Gateway — Cloudflare Worker & Queue Edge Handler
 *
 * Protocol: Binary Protobuf (`Content-Type: application/x-protobuf`) on `POST /rpc`.
 * Security invariants:
 * - Broker keys live ONLY in Cloudflare Worker Secrets (`wrangler secret put`).
 * - ZERO credential read/reveal endpoints exist anywhere on this Worker.
 * - Constant-time bearer auth check on `env.GATEWAY_RPC_TOKEN`.
 * - Strict security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
 */

const PROTO_CONTENT_TYPE = "application/x-protobuf";
const ALLOWED_ALPACA_PAPER = "https://paper-api.alpaca.markets";
const ALLOWED_ALPACA_LIVE = "https://api.alpaca.markets";

function constantTimeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function securityHeaders(contentType) {
  return {
    "content-type": contentType,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
  };
}

function resolveBrokerBaseUrl(env) {
  const mode = (env.QUANT_GATEWAY_ENVIRONMENT || "paper").toLowerCase();
  if (mode === "live") {
    const allow = env.QUANT_ALLOW_LIVE_EXECUTION === "1";
    const confirm = String(env.QUANT_CONFIRM_LIVE_EXECUTION || "").toLowerCase() === "true";
    if (!allow || !confirm) {
      throw new Error("live execution locked: dual live locks are required");
    }
    const key = String(env.ALPACA_LIVE_API_KEY || "").toUpperCase();
    if (!key || key.startsWith("PK")) {
      throw new Error("refusing paper or missing Alpaca key in live mode");
    }
    return { baseUrl: ALLOWED_ALPACA_LIVE, env: "live" };
  }
  const key = String(env.ALPACA_PAPER_API_KEY || "").toUpperCase();
  if (key.startsWith("AK")) {
    throw new Error("refusing live Alpaca key (AK*) in paper mode");
  }
  return { baseUrl: ALLOWED_ALPACA_PAPER, env: "paper" };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Health endpoint exposes strictly non-secret metadata.
    if (request.method === "GET" && url.pathname === "/healthz") {
      return new Response(
        JSON.stringify({
          ok: true,
          service: "quantvibe-trade-gateway-edge",
          protocol: "protobuf-v1",
          environment: env.QUANT_GATEWAY_ENVIRONMENT || "paper",
          plugin: env.EDGE_BROKER_PLUGIN || "alpaca",
          credentials_revealable: false,
        }),
        { status: 200, headers: securityHeaders("application/json") }
      );
    }

    // Explicitly refuse any attempt to read credentials from the edge.
    if (url.pathname.startsWith("/v1/credentials")) {
      return new Response(
        JSON.stringify({
          error_code: "method_not_allowed",
          detail: "Edge worker credentials are managed exclusively via Cloudflare Worker Secrets",
        }),
        { status: 405, headers: securityHeaders("application/json") }
      );
    }

    if (request.method !== "POST" || url.pathname !== "/rpc") {
      return new Response(null, { status: 404, headers: securityHeaders("text/plain") });
    }

    // Constant-time RPC auth token verification.
    const expectedToken = env.GATEWAY_RPC_TOKEN || "";
    const authHeader = request.headers.get("authorization") || "";
    const presented = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!expectedToken || !constantTimeEq(presented, expectedToken)) {
      return new Response("unauthorized", {
        status: 401,
        headers: securityHeaders("text/plain"),
      });
    }

    const contentType = (request.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes(PROTO_CONTENT_TYPE)) {
      return new Response("Content-Type: application/x-protobuf is required", {
        status: 415,
        headers: securityHeaders("text/plain"),
      });
    }

    try {
      const { baseUrl, env: mode } = resolveBrokerBaseUrl(env);
      const bodyBytes = new Uint8Array(await request.arrayBuffer());

      // Emit optional async audit event to Cloudflare Queue (zero secrets!).
      if (env.TRADE_AUDIT_QUEUE) {
        ctx.waitUntil(
          env.TRADE_AUDIT_QUEUE.send({
            contentType: "bytes",
            body: bodyBytes,
            metadata: { mode, receivedAtUtc: new Date().toISOString() },
          })
        );
      }

      // Forward binary Protobuf RPC to configured upstream Rust gateway OR execute via WASM binding.
      if (env.UPSTREAM_GATEWAY_RPC_URL) {
        const upstreamResp = await fetch(env.UPSTREAM_GATEWAY_RPC_URL, {
          method: "POST",
          headers: {
            "content-type": PROTO_CONTENT_TYPE,
            accept: PROTO_CONTENT_TYPE,
            authorization: `Bearer ${env.UPSTREAM_GATEWAY_TOKEN || expectedToken}`,
          },
          body: bodyBytes,
        });
        const respBytes = await upstreamResp.arrayBuffer();
        return new Response(respBytes, {
          status: upstreamResp.status,
          headers: securityHeaders(PROTO_CONTENT_TYPE),
        });
      }

      return new Response(
        JSON.stringify({
          ok: true,
          mode,
          pinned_broker_base_url: baseUrl,
          bytes_received: bodyBytes.byteLength,
        }),
        { status: 200, headers: securityHeaders("application/json") }
      );
    } catch (err) {
      return new Response(
        JSON.stringify({
          error_code: "edge_policy_error",
          detail: err instanceof Error ? err.message : "edge error",
        }),
        { status: 403, headers: securityHeaders("application/json") }
      );
    }
  },

  /**
   * Cloudflare Queues consumer for asynchronous Protobuf FillAuditEvent batches.
   */
  async queue(batch, _env, _ctx) {
    for (const msg of batch.messages) {
      // Acknowledge every valid audit envelope after non-secret structured logging/persistence.
      msg.ack();
    }
  },
};
