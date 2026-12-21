/**
 * wm-pay-proxy — Cloudflare Worker Template (Reference / Staging Only)
 *
 * Lightweight stateless dual-rail reverse proxy (<$5-$20/mo edge footprint):
 *   - Rail 1: x402 v2 (Base Mainnet USDC, eip155:8453)
 *   - Rail 2: Stripe MPP Tempo session voucher (WWW-Authenticate: Payment)
 *
 * Bindings expected (configure in wrangler.toml, NEVER commit secrets):
 *   env.WM_PROXY_CONFIG   — JSON string matching examples/*.proxy.json
 *   env.WM_SIGNING_SEED   — 32-byte hex Ed25519 seed (Secret binding)
 */

const MAX_TIMEOUT_SECONDS = 300;
const MAX_CHALLENGE_HEADER_BYTES = 8192;
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

function b64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return (
    "sha256:" +
    Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
  );
}

function usdToMicro(priceUsd) {
  return Math.max(1, Math.round(Number(priceUsd) * 1_000_000));
}

function computeRelayFeeMicro(priceMicro, pct = "0.005", flatUsd = "0.0005") {
  const pctMicro = Math.round(priceMicro * Number(pct));
  const flatMicro = Math.round(Number(flatUsd) * 1_000_000);
  return Math.max(pctMicro, flatMicro);
}

function buildDualRail402(cfg, requestUrl) {
  const priceMicro = usdToMicro(cfg.price_usd);
  const mppMicro = cfg.mpp_session_price_usd
    ? usdToMicro(cfg.mpp_session_price_usd)
    : Math.max(1, Math.floor(priceMicro / 2));
  const timeout = Math.min(
    MAX_TIMEOUT_SECONDS,
    Number(cfg.max_timeout_seconds || MAX_TIMEOUT_SECONDS)
  );
  const relayFeeMicro = computeRelayFeeMicro(
    priceMicro,
    cfg.relay_fee_pct,
    cfg.relay_fee_flat_usd
  );
  const description = String(
    cfg.bazaar_schema?.description || cfg.resource_label || "partner-api"
  ).slice(0, 480);

  const mppReq = {
    account: cfg.stripe_account,
    amount: String(mppMicro),
    currency: "usd_micro",
    expiresAt: Math.floor(Date.now() / 1000) + timeout,
    intent: "session",
    method: "tempo",
    relayFeeMicroUsd: computeRelayFeeMicro(
      mppMicro,
      cfg.relay_fee_pct,
      cfg.relay_fee_flat_usd
    ),
    resource: requestUrl,
  };
  const mppB64 = b64u(new TextEncoder().encode(JSON.stringify(mppReq)));
  const wwwAuth = `Payment method="tempo", intent="session", realm="${cfg.resource_label || "partner-api"}", request="${mppB64}"`;

  const body = {
    x402Version: 2,
    resource: { url: requestUrl, description },
    accepts: [
      {
        scheme: "exact",
        network: cfg.network || "eip155:8453",
        amount: String(priceMicro),
        asset: cfg.asset || BASE_USDC,
        payTo: cfg.recipient_address,
        maxTimeoutSeconds: timeout,
        extra: {
          name: "USD Coin",
          version: "2",
          relayFeeUsd: (relayFeeMicro / 1_000_000).toFixed(6),
        },
      },
    ],
    extensions: {
      bazaar: { discoverable: true, description },
    },
  };

  const paymentRequired = btoa(JSON.stringify(body));
  const headers = {
    "Content-Type": "application/json",
    "Payment-Required": paymentRequired,
    "WWW-Authenticate": wwwAuth,
  };
  const totalBytes = Object.entries(headers).reduce(
    (sum, [k, v]) => sum + k.length + v.length + 4,
    0
  );
  if (totalBytes >= MAX_CHALLENGE_HEADER_BYTES) {
    throw new Error("402 challenge headers exceed 8192-byte budget");
  }
  return new Response(JSON.stringify(body), { status: 402, headers });
}

export default {
  async fetch(request, env) {
    const cfg = JSON.parse(env.WM_PROXY_CONFIG || "{}");
    const url = new URL(request.url);
    if (url.pathname === "/healthz" && request.method === "GET") {
      return Response.json({
        status: "ok",
        proxy: "wm-pay-proxy-worker",
        environment: cfg.environment || "staging",
      });
    }

    const paymentSig = request.headers.get("Payment-Signature");
    const authHeader = request.headers.get("Authorization") || "";
    const hasPayment =
      Boolean(paymentSig) || authHeader.toLowerCase().startsWith("payment ");

    if (!hasPayment) {
      return buildDualRail402(cfg, request.url);
    }

    // NOTE: Production Worker deployment must plug in full x402 EIP-3009
    // verification (or facilitator verify) + MPP Ed25519 signature check and
    // Durable Object nonce replay protection before forwarding.
    const reqBytes = new Uint8Array(await request.arrayBuffer());
    const reqHash = await sha256Hex(reqBytes);
    const upstream = new URL(cfg.upstream_url);
    upstream.pathname = url.pathname;
    upstream.search = url.search;

    const resp = await fetch(upstream.toString(), {
      method: request.method,
      headers: { "Content-Type": request.headers.get("Content-Type") || "application/json" },
      body: ["POST", "PUT", "PATCH"].includes(request.method) ? reqBytes : undefined,
      redirect: "manual",
    });
    const respBytes = new Uint8Array(await resp.arrayBuffer());
    const respHash = await sha256Hex(respBytes);

    const receiptStub = b64u(
      new TextEncoder().encode(
        JSON.stringify({
          spec: "continuity-receipt/0.5",
          type: "delivery.attestation",
          body: {
            request_hash: reqHash,
            response_hash: respHash,
            upstream_status: resp.status,
          },
        })
      )
    );
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("X-WhiteMagic-Receipt", receiptStub);
    outHeaders.set("Payment-Receipt", receiptStub);
    return new Response(respBytes, { status: resp.status, headers: outHeaders });
  },
};
