# aiboom Product Video Ads — Shopify App Blueprint, Admin Extension & Backend Server

Turn any Shopify product photo into a short TikTok / Instagram Reels / Storefront **AI video ad** directly from Shopify Admin (`admin.product-details.action.render`, API **`2026-04`** Preact + Polaris Web Components) powered by **aiboom MCP** (`https://aiboom.ai/mcp`).

## Curated Presets (3 Video Models · 5 Presets from aiboom's 59-Model Catalog)

| Preset | Model & Spec | Web Club Ref (`aiboom.ai/prices.json`) | Web PAYG Ref |
|---|---|---|---|
| **Fast Product Loop** | **Vivix W1.2** · 5s 720p + Product Photo | `$0.11` (`$0.108`) | `$0.176` |
| **Full HD Product Ad** | **Vivix W1.2** · 5s 1080p + Product Photo | `$0.18` (`$0.176`) | `$0.29` |
| **Kling Quick Hook** | **Kling 4.5 Preview** · 3s 480p | `$0.20` (`$0.198`) | `$0.32` |
| **Kling Commercial** | **Kling 4.5 Preview** · 5s 480p | `$0.33` (`$0.331`) | `$0.54` |
| **Cinema Showcase** | **HappyWan** · 5s 720p | `$0.68` | `$1.10` |

> **Billing transparency:** MCP calls (`source: 'mcp'`) charge the merchant's aiboom credit balance. The Admin Action enforces a **two-step confirmation**: click **1. Preview Exact Quote** to display `quote.credits` before **2. Confirm & Generate** activates. Web Wholesale Club USD prices (`$9/mo`, 60–80% off retail) apply on [aiboom.ai](https://aiboom.ai/?utm_source=shopify&utm_medium=app).

## End-to-End Architecture (Implemented in `extensions/` + `src/`)

```text
Shopify Admin Product Page (API 2026-04 · Preact + Polaris Web Components)
  └─ extensions/product-video-action/src/ActionExtension.jsx
       ├─ Step 1: POST /api/aiboom/quote   ──▶ src/server.js (CORS + HS256 JWT iss/dest/sub + staff auth)
       │                                        ├─ fetches authoritative product & photo from Shopify GraphQL
       │                                        └─ calls aiboomClient.quoteProductVideo({ refCount: 1 }) -> quoteToken
       ├─ Step 2: POST /api/aiboom/animate ──▶ src/server.js verifies JWT + confirmed quoteToken
       │                                        ├─ calls aiboomClient.animateConfirmedProductPhoto()
       │                                        ├─ stages MP4 via Shopify stagedUploadsCreate -> multipart upload -> productCreateMedia
       │                                        └─ returns { videoUrl, creditsSpent, attachedToProduct, attachError? }
       └─ Retry:  POST /api/aiboom/attach  ──▶ retries Shopify staged upload + productCreateMedia only (0 extra credits)
```

## Security Controls (`src/server.js` + `src/aiboomClient.js`)

1. **Authoritative Product Photo Lookup & Fail-Closed Staff Auth:** The backend validates Shopify App Bridge HS256 JWTs (`aud`, exact `dest === https://<shop>.myshopify.com`, exact `iss === "${dest}/admin"`, numeric staff `sub`), requires an explicit `authorizeStaffUser` callback (no permissive default), ships `PostgresShopStore` + `PostgresWebhookDeduplicator` (ACID multi-process PostgreSQL AES-256-GCM persistent storage with revocation tombstones & lease-fenced two-phase dedup via `DATABASE_URL` + `SHOPIFY_STORE_ENCRYPTION_KEY`) + `verifyShopifyStaffViaOnlineTokenExchange` (official Shopify Online Token Exchange checking `associated_user.id` and staff-specific `associated_user_scope` on any Shopify plan; local dev fallback is blocked in `NODE_ENV=production`), handles CORS preflight (`OPTIONS`) strictly for Shopify Admin/extension origins, and fetches the authoritative product image directly from Shopify Admin GraphQL (`https://<shop>/admin/api/2026-04/graphql.json`).
2. **Mandatory Confirmed `quoteToken`, Pinned-DNS Staged Video Upload & Zero Lost Paid Videos:** `/api/aiboom/animate` requires a merchant-confirmed `quoteToken` with strictly positive numeric `credits` and validates `productGid` BEFORE calling MCP `start`. Completed MP4s are staged using Shopify's `stagedUploadsCreate` -> pinned-DNS MP4 download + `pinnedMultipartUpload` -> `productCreateMedia(originalSource: resourceUrl)`, rejecting empty media or `FAILED` status. MCP JSON-RPC errors always map to HTTP 4xx/5xx (never 200). If attachment fails, the response preserves `videoUrl`, `jobId`, and `creditsSpent` so the merchant can retry via `POST /api/aiboom/attach` at 0 additional cost.
3. **Fail-Closed Shopify Webhook HMAC, Signed-Payload Binding & Replay/Reinstall Guards:** `POST /webhooks/compliance` and `POST /webhooks/app-uninstalled` enforce timing-safe `X-Shopify-Hmac-Sha256` verification (`401`), bind `X-Shopify-Topic` to the exact route and `X-Shopify-Shop-Domain` to the HMAC-signed JSON body (`400` on mismatch), deduplicate `X-Shopify-Webhook-Id`, guard stale uninstall timestamps (`triggeredAt < installedAt`), and return `503` if unconfigured or `500` on callback failure.
4. **Node 20+ Pinned-DNS SSRF Protection & Full MCP Lifecycle:** Honors Node 20+ `lookup(..., { all: true })`, blocks private/loopback/CGNAT/metadata/mapped-IPv6 hosts and redirects, runs MCP `initialize` + `result.isError` checks, and retries transient `429`/`5xx` polling errors without losing `jobId`.

## Run Tests

```bash
npm test
```

## Support
- Website: [https://aiboom.ai](https://aiboom.ai/?utm_source=shopify&utm_medium=app)
- Support: `support@aiboom.ai`
