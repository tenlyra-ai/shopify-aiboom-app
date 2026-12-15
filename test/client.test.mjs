import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AiboomShopifyClient,
  buildProductAdPrompt,
  buildShopifyProductMediaMutation,
  buildShopifyStagedUploadMutation,
  isValidPositiveCredits,
  makePinnedLookup,
  resolvePublicHost,
  sanitizeSecret,
  validateHttpsUrl,
} from '../src/aiboomClient.js';
import {
  createShopifyAppServer,
  defaultStageVideoForShopify,
  EncryptedMemoryShopStore,
  MemoryWebhookDeduplicator,
  pinnedMultipartUpload,
  PostgresShopStore,
  PostgresWebhookDeduplicator,
  SHOPIFY_POSTGRES_SCHEMA_SQL,
  verifyShopifySessionToken,
  verifyShopifyStaffViaOnlineTokenExchange,
  verifyShopifyWebhookHmac,
} from '../src/server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function makeShopifyJwt(payload, secret) {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const s = createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${s}`;
}

describe('shopify-aiboom-app 2026-04 extension, staged upload & security', () => {
  it('aligns API version 2026-04, Preact jsxImportSource, and Polaris Web Components across config & JSX', () => {
    const appToml = fs.readFileSync(path.join(ROOT, 'shopify.app.toml'), 'utf8');
    assert.match(appToml, /api_version = "2026-04"/);

    const extToml = fs.readFileSync(path.join(ROOT, 'extensions/product-video-action/shopify.extension.toml'), 'utf8');
    assert.match(extToml, /api_version = "2026-04"/);
    assert.match(extToml, /target = "admin\.product-details\.action\.render"/);

    const tsconfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'extensions/product-video-action/tsconfig.json'), 'utf8'));
    assert.equal(tsconfig.compilerOptions.jsxImportSource, 'preact');

    const jsx = fs.readFileSync(path.join(ROOT, 'extensions/product-video-action/src/ActionExtension.jsx'), 'utf8');
    assert.match(jsx, /@jsxImportSource preact/);
    assert.match(jsx, /<s-admin-action/);
    assert.match(jsx, /shopify:admin\/api\/graphql\.json/);
  });

  it('makePinnedLookup honors Node 20+ { all: true } array contract and scalar contract', async () => {
    const resolved = await resolvePublicHost('https://aiboom.ai/mcp', {
      resolver: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    const lookup = makePinnedLookup(resolved);
    const arr = await new Promise((res, rej) => lookup('aiboom.ai', { all: true }, (e, list) => (e ? rej(e) : res(list))));
    assert.deepEqual(arr, [{ address: '93.184.216.34', family: 4 }]);
    const scalar = await new Promise((res, rej) => lookup('aiboom.ai', {}, (e, a, f) => (e ? rej(e) : res({ a, f }))));
    assert.deepEqual(scalar, { a: '93.184.216.34', f: 4 });
  });

  it('rejects HTTP 200 JSON-RPC error on notifications/initialized, non-positive credits, and SSRF URLs', async () => {
    assert.equal(isValidPositiveCredits(null), false);
    assert.equal(isValidPositiveCredits(''), false);
    assert.equal(isValidPositiveCredits(0), false);
    assert.equal(isValidPositiveCredits(-1), false);
    assert.equal(isValidPositiveCredits(25), true);

    const badNotif200 = new AiboomShopifyClient({
      apiToken: 'mcp_11112222333344445555666677778888',
      httpExecutor: async (req) => {
        if (req.body.method === 'initialize') return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', id: 1, result: {} } };
        return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', error: { code: -32600, message: 'bad init notification' } } };
      },
    });
    await assert.rejects(
      () => badNotif200.quoteProductVideo({ productImageUrl: 'https://cdn.shopify.com/a.jpg' }),
      (err) => /bad init notification/i.test(err.message) && err.statusCode === 502,
    );

    // Streamable HTTP: SSE batch id matching, 404 session-expiry re-init, and foreign-id rejection
    const seenSessions = [];
    let shopifyInits = 0;
    let expireOnce = true;
    const sseClient = new AiboomShopifyClient({
      apiToken: 'mcp_11112222333344445555666677778888',
      httpExecutor: async (req) => {
        seenSessions.push(req.headers['Mcp-Session-Id'] || null);
        if (req.body.method === 'initialize') {
          shopifyInits += 1;
          return {
            statusCode: 200,
            headers: { 'mcp-session-id': `sess_shopify_${shopifyInits}` },
            body: { jsonrpc: '2.0', id: req.body.id, result: {} },
          };
        }
        if (req.body.method === 'notifications/initialized') {
          return { statusCode: 202, headers: {}, body: '' };
        }
        if (expireOnce) {
          expireOnce = false;
          return { statusCode: 404, headers: {}, body: { error: 'session expired' } };
        }
        return {
          statusCode: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `event: message\ndata: [{"jsonrpc":"2.0","id":999,"result":{"wrong":true}},{"jsonrpc":"2.0","id":${req.body.id},"result":{"structuredContent":{"quoteToken":"qt_sse","credits":20}}}]\n\n`,
        };
      },
    });
    const sseQuote = await sseClient.quoteProductVideo({ productImageUrl: 'https://cdn.shopify.com/a.jpg' });
    assert.equal(sseQuote.quoteToken, 'qt_sse');
    assert.equal(shopifyInits, 2);
    assert.deepEqual(seenSessions, [null, 'sess_shopify_1', 'sess_shopify_1', null, 'sess_shopify_2', 'sess_shopify_2']);

    const foreignIdClient = new AiboomShopifyClient({
      apiToken: 'mcp_11112222333344445555666677778888',
      skipInitialize: true,
      httpExecutor: async () => ({
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        body: { jsonrpc: '2.0', id: 777, result: { structuredContent: { quoteToken: 'qt_wrong', credits: 10 } } },
      }),
    });
    await assert.rejects(() => foreignIdClient.quoteProductVideo({ productImageUrl: 'https://cdn.shopify.com/a.jpg' }), /mismatched JSON-RPC response id/i);

    // pinnedMultipartUpload rejects DNS rebinding to private IP
    await assert.rejects(
      () =>
        pinnedMultipartUpload('https://shopify-staged-uploads.storage.googleapis.com/upload', {
          fileBytes: Buffer.from('MP4'),
          resolver: async () => [{ address: '127.0.0.1', family: 4 }],
        }),
      /private|non-public/i,
    );

    for (const bad of ['http://cdn.shopify.com/a.jpg', 'https://127.0.0.1/a.jpg', 'https://169.254.169.254/a', 'https://[::ffff:127.0.0.1]/a.jpg']) {
      assert.throws(() => validateHttpsUrl(bad));
    }

    const stagedMut = buildShopifyStagedUploadMutation({ fileSize: 1024 });
    assert.match(stagedMut.query, /stagedUploadsCreate/);
    assert.equal(stagedMut.variables.input[0].resource, 'VIDEO');
    assert.equal(buildProductAdPrompt({ productTitle: '<b>Kettle</b>' }).includes('<b>'), false);
    assert.equal(sanitizeSecret('Bearer mcp_deadbeef1234567890abcdef shpat_secret1234567890').includes('deadbeef'), false);
  });

  it('stages MP4 via stagedUploadsCreate -> upload -> productCreateMedia, enforces staff auth & strict JWT, and guards webhook exceptions', async () => {
    const apiKey = 'test_shopify_api_key';
    const apiSecret = 'test_shopify_api_secret_32bytes!';
    const now = 1765831000;
    const validJwt = makeShopifyJwt(
      {
        aud: apiKey,
        dest: 'https://demo-store.myshopify.com',
        iss: 'https://demo-store.myshopify.com/admin',
        sub: '987654321',
        exp: now + 60,
        nbf: now - 5,
      },
      apiSecret,
    );
    const paddedDestJwt = makeShopifyJwt(
      {
        aud: apiKey,
        dest: ' https://demo-store.myshopify.com ',
        iss: 'https://demo-store.myshopify.com/admin',
        sub: '987654321',
        exp: now + 60,
      },
      apiSecret,
    );
    assert.equal(verifyShopifySessionToken(`Bearer ${validJwt}`, { apiSecret, apiKey, nowSec: now }).shop, 'demo-store.myshopify.com');
    assert.throws(() => verifyShopifySessionToken(`Bearer ${paddedDestJwt}`, { apiSecret, apiKey, nowSec: now }), /Invalid Shopify shop origin/i);

    // Server MUST require explicit authorizeStaffUser
    assert.throws(() => createShopifyAppServer({ apiKey, apiSecret, getShopCredentials: async () => null }), /authorizeStaffUser/);

    // Verify defaultStageVideoForShopify performs stagedUploadsCreate + POST to staged target
    let uploadedForm = false;
    const stagedResourceUrl = await defaultStageVideoForShopify({
      shop: 'demo-store.myshopify.com',
      accessToken: 'shpat_demo_1234',
      videoUrl: 'https://media.getaireels.com/v/srv_1.mp4',
      downloadBytes: async () => Buffer.from('MP4BYTES'),
      shopifyGraphqlExecutor: async ({ query }) => {
        assert.match(query, /stagedUploadsCreate/);
        return {
          stagedUploadsCreate: {
            stagedTargets: [
              {
                url: 'https://shopify-staged-uploads.storage.googleapis.com/upload',
                resourceUrl: 'https://shopify-staged-uploads.storage.googleapis.com/tmp/aiboom.mp4',
                parameters: [{ name: 'key', value: 'tmp/aiboom.mp4' }],
              },
            ],
            userErrors: [],
          },
        };
      },
      fetchImpl: async (url, init) => {
        assert.equal(url, 'https://shopify-staged-uploads.storage.googleapis.com/upload');
        assert.equal(init.method, 'POST');
        uploadedForm = true;
        return { ok: true, status: 201 };
      },
    });
    assert.equal(uploadedForm, true);
    assert.equal(stagedResourceUrl, 'https://shopify-staged-uploads.storage.googleapis.com/tmp/aiboom.mp4');

    const uninstallPayload = Buffer.from(JSON.stringify({ id: 55501, myshopify_domain: 'demo-store.myshopify.com' }));
    const goodUninstallHmac = createHmac('sha256', apiSecret).update(uninstallPayload).digest('base64');
    assert.equal(verifyShopifyWebhookHmac(uninstallPayload, goodUninstallHmac, apiSecret), true);

    const compliancePayload = Buffer.from(JSON.stringify({ shop_id: 55501, shop_domain: 'demo-store.myshopify.com' }));
    const goodComplianceHmac = createHmac('sha256', apiSecret).update(compliancePayload).digest('base64');

    // Verify ACID PostgresShopStore (tombstones prevent delayed-upsert token resurrection, canonical shopId rejects "0"/"00042")
    // AND PostgresWebhookDeduplicator (claim_token lease fencing prevents expired worker from releasing/committing newer lease!)
    const pgShopRows = new Map();
    const pgWebhookRows = new Map();
    const fakePgQuery = async (sql, params = []) => {
      if (sql.startsWith('CREATE TABLE')) return { rows: [], rowCount: 0 };
      if (sql.startsWith('INSERT INTO shopify_shops') && sql.includes('VALUES ($1, $2, 0, $3::bigint')) {
        const [shop, shopId, trigStr] = params;
        const prev = pgShopRows.get(shop);
        if (!prev) {
          pgShopRows.set(shop, {
            shop,
            shop_id: shopId,
            installed_at: '0',
            last_event_at: trigStr,
            revoked_at: trigStr,
            payload_ciphertext: null,
            iv: null,
            auth_tag: null,
          });
          return { rows: [{ shop }], rowCount: 1 };
        }
        if (
          prev.shop_id !== shopId ||
          BigInt(prev.installed_at) > BigInt(trigStr) ||
          (!prev.payload_ciphertext && BigInt(prev.last_event_at) >= BigInt(trigStr))
        ) {
          return { rows: [], rowCount: 0 };
        }
        const prevRev = prev.revoked_at ? BigInt(prev.revoked_at) : 0n;
        const trigBig = BigInt(trigStr);
        pgShopRows.set(shop, {
          ...prev,
          payload_ciphertext: null,
          iv: null,
          auth_tag: null,
          revoked_at: String(prevRev > trigBig ? prevRev : trigBig),
          last_event_at: String(BigInt(prev.last_event_at) > trigBig ? BigInt(prev.last_event_at) : trigBig),
        });
        return { rows: [{ shop }], rowCount: 1 };
      }
      if (sql.startsWith('INSERT INTO shopify_shops')) {
        const [shop, shopId, installedAtStr, ct, iv, tag] = params;
        const prev = pgShopRows.get(shop);
        if (prev) {
          const allowed =
            BigInt(prev.last_event_at) < BigInt(installedAtStr) ||
            (prev.revoked_at === null && BigInt(prev.installed_at) <= BigInt(installedAtStr));
          if (!allowed) return { rows: [], rowCount: 0 };
        }
        pgShopRows.set(shop, {
          shop,
          shop_id: shopId,
          installed_at: installedAtStr,
          last_event_at: installedAtStr,
          revoked_at: null,
          payload_ciphertext: ct,
          iv,
          auth_tag: tag,
        });
        return { rows: [], rowCount: 1 };
      }
      if (sql.startsWith('SELECT shop, shop_id')) {
        const row = pgShopRows.get(params[0]);
        return { rows: row && row.payload_ciphertext ? [row] : [], rowCount: row && row.payload_ciphertext ? 1 : 0 };
      }
      if (sql.startsWith('UPDATE shopify_shops')) {
        const [shop, shopId, trigStr] = params;
        const row = pgShopRows.get(shop);
        if (!row || !row.payload_ciphertext || row.shop_id !== shopId || BigInt(row.installed_at) > BigInt(trigStr)) {
          return { rows: [], rowCount: 0 };
        }
        pgShopRows.set(shop, {
          ...row,
          payload_ciphertext: null,
          iv: null,
          auth_tag: null,
          revoked_at: trigStr,
          last_event_at: BigInt(row.last_event_at) > BigInt(trigStr) ? row.last_event_at : trigStr,
        });
        return { rows: [{ shop }], rowCount: 1 };
      }
      if (sql.startsWith('INSERT INTO shopify_webhook_deliveries')) {
        const [id, token, leaseUntil, nowStr] = params;
        const prev = pgWebhookRows.get(id);
        if (prev && BigInt(prev.expires_at) > BigInt(nowStr)) return { rows: [], rowCount: 0 };
        pgWebhookRows.set(id, { webhook_id: id, status: 'in_flight', claim_token: token, expires_at: leaseUntil });
        return { rows: [{ status: 'in_flight' }], rowCount: 1 };
      }
      if (sql.startsWith('SELECT status, expires_at FROM shopify_webhook_deliveries')) {
        const row = pgWebhookRows.get(params[0]);
        return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
      }
      if (sql.startsWith('UPDATE shopify_webhook_deliveries')) {
        const [id, expStr, token, nowStr] = params;
        const row = pgWebhookRows.get(id);
        if (!row || row.status !== 'in_flight' || row.claim_token !== token || BigInt(row.expires_at) <= BigInt(nowStr)) {
          return { rows: [], rowCount: 0 };
        }
        pgWebhookRows.set(id, { webhook_id: id, status: 'done', claim_token: token, expires_at: expStr });
        return { rows: [], rowCount: 1 };
      }
      if (sql.startsWith('DELETE FROM shopify_webhook_deliveries')) {
        const [id, token] = params;
        const row = pgWebhookRows.get(id);
        if (row && row.status === 'in_flight' && row.claim_token === token) {
          pgWebhookRows.delete(id);
          return { rows: [], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    };

    assert.match(SHOPIFY_POSTGRES_SCHEMA_SQL, /shopify_shops/);
    assert.match(SHOPIFY_POSTGRES_SCHEMA_SQL, /ADD COLUMN IF NOT EXISTS claim_token/);
    assert.match(SHOPIFY_POSTGRES_SCHEMA_SQL, /ADD COLUMN IF NOT EXISTS last_event_at/);
    assert.match(SHOPIFY_POSTGRES_SCHEMA_SQL, /ADD COLUMN IF NOT EXISTS revoked_at/);
    assert.match(SHOPIFY_POSTGRES_SCHEMA_SQL, /ALTER COLUMN payload_ciphertext DROP NOT NULL/);
    const pgStoreA = new PostgresShopStore({ query: fakePgQuery, encryptionKey: 'store-enc-secret-key-32bytes!!' });
    const pgStoreB = new PostgresShopStore({ query: fakePgQuery, encryptionKey: 'store-enc-secret-key-32bytes!!' });
    await pgStoreA.init();
    // Canonical positive shopId rejects "0" and leading-zero "00042"!
    await assert.rejects(() => pgStoreA.upsert('shop-a.myshopify.com', { shopId: '0', shopifyAccessToken: 'x', aiboomMcpToken: 'y', installedAt: 2000 }));
    await assert.rejects(() => pgStoreA.upsert('shop-a.myshopify.com', { shopId: '00042', shopifyAccessToken: 'x', aiboomMcpToken: 'y', installedAt: 2000 }));
    await pgStoreA.upsert('shop-a.myshopify.com', {
      shopId: '55501',
      shopifyAccessToken: 'shpat_live_a',
      aiboomMcpToken: 'mcp_1234567890abcdef1234567890abcdef',
      installedAt: 2000,
    });
    await pgStoreB.upsert('shop-b.myshopify.com', {
      shopId: '55502',
      shopifyAccessToken: 'shpat_live_b',
      aiboomMcpToken: 'mcp_abcdef1234567890abcdef1234567890',
      installedAt: 2500,
    });
    assert.equal(pgShopRows.get('shop-a.myshopify.com').payload_ciphertext.includes('shpat_live_a'), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: null, triggeredAt: null }), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: [55501], triggeredAt: 3000 }), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: ' 55501 ', triggeredAt: 3000 }), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: '00055501', triggeredAt: 3000 }), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: '55501', triggeredAt: [3000] }), false);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: '55501', triggeredAt: 1000 }), false);
    // Revoke A at 2000, then advance revocation tombstone at 4000 -> delayed upsert at 3000 MUST NOT resurrect tokens!
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: '55501', triggeredAt: 2000 }), true);
    assert.equal(await pgStoreA.revokeIfCurrent({ shop: 'shop-a.myshopify.com', shopId: '55501', triggeredAt: 4000 }), true);
    assert.equal(await pgStoreB.get('shop-a.myshopify.com'), null);
    assert.equal(pgShopRows.get('shop-a.myshopify.com').payload_ciphertext, null);
    assert.equal(
      await pgStoreA.upsert('shop-a.myshopify.com', {
        shopId: '55501',
        shopifyAccessToken: 'shpat_zombie',
        aiboomMcpToken: 'mcp_zombie1234567890',
        installedAt: 3000,
      }),
      false,
    );
    assert.equal(await pgStoreA.get('shop-a.myshopify.com'), null);
    // Genuine newer reinstall (installedAt 5000 > revokedAt 4000) succeeds!
    assert.equal(
      await pgStoreA.upsert('shop-a.myshopify.com', {
        shopId: '55501',
        shopifyAccessToken: 'shpat_reinstalled',
        aiboomMcpToken: 'mcp_reinstalled12345',
        installedAt: 5000,
      }),
      true,
    );
    assert.equal((await pgStoreA.get('shop-a.myshopify.com')).shopifyAccessToken, 'shpat_reinstalled');
    assert.equal((await pgStoreA.get('shop-b.myshopify.com')).shopifyAccessToken, 'shpat_live_b');

    // Verify PostgresWebhookDeduplicator AND MemoryWebhookDeduplicator claim_token lease fencing & lease expiry!
    const pgDedup = new PostgresWebhookDeduplicator({ query: fakePgQuery, inFlightLeaseMs: 100 });
    assert.equal(await pgDedup.begin('wh_pg_lease', 2000, 'tok_worker_a'), 'ok');
    assert.equal(await pgDedup.begin('wh_pg_lease', 2200, 'tok_worker_b'), 'ok');
    assert.equal(await pgDedup.release('wh_pg_lease', 'tok_worker_a'), false);
    assert.equal(await pgDedup.commit('wh_pg_lease', 2210, 'tok_worker_a'), false);
    assert.equal(await pgDedup.commit('wh_pg_lease', 2220, 'tok_worker_b'), true);
    assert.equal(await pgDedup.begin('wh_pg_lease', 2230, 'tok_worker_c'), 'duplicate');

    const memLeaseDedup = new MemoryWebhookDeduplicator({ inFlightLeaseMs: 100 });
    assert.equal(memLeaseDedup.begin('wh_mem_lease', 1000, 'tok_a'), 'ok');
    assert.equal(memLeaseDedup.begin('wh_mem_lease', 1050, 'tok_b'), 'in_flight');
    // Lease expires at 1100 -> Worker B takes over cleanly; stale Worker A cannot release or commit!
    assert.equal(memLeaseDedup.begin('wh_mem_lease', 1150, 'tok_b'), 'ok');
    assert.equal(memLeaseDedup.release('wh_mem_lease', 'tok_a'), false);
    assert.equal(memLeaseDedup.commit('wh_mem_lease', 1160, 'tok_a'), false);
    assert.equal(memLeaseDedup.commit('wh_mem_lease', 1170, 'tok_b'), true);
    assert.equal(memLeaseDedup.begin('wh_mem_lease', 1180, 'tok_c'), 'duplicate');

    // Direct lease-expiry commit rejection WITHOUT any second worker taking over!
    assert.equal(await pgDedup.begin('wh_pg_solo_exp', 3000, 'tok_solo'), 'ok');
    assert.equal(await pgDedup.commit('wh_pg_solo_exp', 3200, 'tok_solo'), false);
    assert.equal(memLeaseDedup.begin('wh_mem_solo_exp', 3000, 'tok_solo'), 'ok');
    assert.equal(memLeaseDedup.commit('wh_mem_solo_exp', 3200, 'tok_solo'), false);

    // Verify EncryptedMemoryShopStore tombstone advancement (2000 -> 4000 blocks 3000!)
    const memStore = new EncryptedMemoryShopStore();
    memStore.upsert('shop-m.myshopify.com', { shopId: '42', shopifyAccessToken: 'shpat_m', aiboomMcpToken: 'mcp_1111222233334444', installedAt: 1000 });
    assert.equal(memStore.revokeIfCurrent({ shop: 'shop-m.myshopify.com', shopId: '0042', triggeredAt: 2000 }), false);
    assert.equal(memStore.revokeIfCurrent({ shop: 'shop-m.myshopify.com', shopId: '42', triggeredAt: 2000 }), true);
    assert.equal(memStore.revokeIfCurrent({ shop: 'shop-m.myshopify.com', shopId: '42', triggeredAt: 4000 }), true);
    assert.equal(memStore.upsert('shop-m.myshopify.com', { shopId: '42', shopifyAccessToken: 'shpat_old', aiboomMcpToken: 'mcp_1111222233334444', installedAt: 3000 }), false);
    assert.equal(memStore.get('shop-m.myshopify.com'), null);

    // Verify online token exchange strictly reads associated_user_scope (never app-wide scope) + honors write_products -> read_products
    assert.equal(
      await verifyShopifyStaffViaOnlineTokenExchange({
        shop: 'demo-store.myshopify.com',
        sub: '987654321',
        sessionToken: validJwt,
        requiredPermission: 'read_products',
        apiKey,
        apiSecret,
        httpExecutor: async () => ({
          statusCode: 200,
          headers: {},
          body: { associated_user: { id: 987654321 }, associated_user_scope: 'write_products,write_files' },
        }),
      }),
      true,
    );
    assert.equal(
      await verifyShopifyStaffViaOnlineTokenExchange({
        shop: 'demo-store.myshopify.com',
        sub: '987654321',
        sessionToken: validJwt,
        requiredPermission: 'read_products',
        apiKey,
        apiSecret,
        httpExecutor: async () => ({
          statusCode: 200,
          headers: {},
          // Empty associated_user_scope MUST return false even when app-wide `scope` has read_products!
          body: { associated_user: { id: 987654321 }, scope: 'read_products,write_products,write_files', associated_user_scope: '' },
        }),
      }),
      false,
    );
    assert.equal(
      await verifyShopifyStaffViaOnlineTokenExchange({
        shop: 'demo-store.myshopify.com',
        sub: '987654321',
        sessionToken: validJwt,
        requiredPermission: 'write_products',
        apiKey,
        apiSecret,
        httpExecutor: async () => ({
          statusCode: 200,
          headers: {},
          body: { associated_user: { id: 987654321 }, associated_user_scope: 'read_products' },
        }),
      }),
      false,
    );

    let currentNowSec = now;
    let expireLeaseInCompliance = false;
    let mediaAttempt = 0;
    let simulateMcp200Error = false;
    let syncAuthThrow = false;
    let complianceCalls = 0;
    let uninstallAttempts = 0;
    const dedup = new MemoryWebhookDeduplicator({ maxEntries: 2, inFlightLeaseMs: 10_000 });
    const server = createShopifyAppServer({
      apiKey,
      apiSecret,
      nowSec: () => currentNowSec,
      webhookDeduplicator: dedup,
      // Deliberately synchronous boolean & synchronous throw to prove non-Promise safety!
      authorizeStaffUser: ({ shop, sub, requiredPermission }) => {
        if (syncAuthThrow) throw new Error('sync auth failure');
        return shop === 'demo-store.myshopify.com' && sub === '987654321' && Boolean(requiredPermission);
      },
      getShopCredentials: async (shop) =>
        shop === 'demo-store.myshopify.com'
          ? { shopifyAccessToken: 'shpat_demo_token_1234', aiboomMcpToken: 'mcp_1234567890abcdef1234567890abcdef' }
          : null,
      stageVideoForShopify: async () => 'https://shopify-staged-uploads.storage.googleapis.com/tmp/aiboom.mp4',
      shopifyGraphqlExecutor: async ({ query, variables }) => {
        if (query.includes('GetAuthoritativeProduct')) {
          return {
            product: {
              id: 'gid://shopify/Product/777',
              title: 'Oak Desk Lamp',
              description: 'Warm LED oak lamp',
              featuredMedia: { image: { url: 'https://cdn.shopify.com/s/files/lamp.jpg' } },
            },
          };
        }
        assert.equal(variables.media[0].originalSource, 'https://shopify-staged-uploads.storage.googleapis.com/tmp/aiboom.mp4');
        mediaAttempt += 1;
        if (mediaAttempt === 1) {
          // Empty media / FAILED must NOT report attachedToProduct: true!
          return { productCreateMedia: { media: [{ id: 'gid://shopify/Video/1', status: 'FAILED' }], mediaUserErrors: [] } };
        }
        return {
          productCreateMedia: {
            media: [{ id: 'gid://shopify/Video/2', alt: 'Oak Desk Lamp', mediaContentType: 'VIDEO', status: 'UPLOADED' }],
            mediaUserErrors: [],
          },
        };
      },
      createAiboomClient: ({ apiToken }) =>
        new AiboomShopifyClient({
          apiToken,
          skipInitialize: true,
          sleep: async () => {},
          httpExecutor: async (req) => {
            if (simulateMcp200Error) {
              return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', id: req.body.id, error: { code: -32010, message: 'upstream model error' } } };
            }
            const { name } = req.body.params;
            if (name === 'quote') return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', id: req.body.id, result: { quoteToken: 'qt_srv_1', credits: 25 } } };
            if (name === 'start') return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', id: req.body.id, result: { jobId: 'job_srv_1', status: 'queued', creditsSpent: 25 } } };
            return { statusCode: 200, headers: {}, body: { jsonrpc: '2.0', id: req.body.id, result: { jobId: 'job_srv_1', status: 'done', resultUrl: 'https://media.getaireels.com/v/srv_1.mp4' } } };
          },
        }),
      onComplianceWebhook: async () => {
        complianceCalls += 1;
        if (expireLeaseInCompliance) {
          currentNowSec += 20; // Exceed 10s inFlightLeaseMs during processing WITHOUT a second worker!
        }
      },
      onAppUninstalled: async () => {
        uninstallAttempts += 1;
        if (uninstallAttempts === 1) throw new Error('DB temporarily down');
      },
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      // HTTP 200 JSON-RPC error from MCP MUST return HTTP 502 (NEVER HTTP 200!)
      simulateMcp200Error = true;
      const err200Res = await fetch(`http://127.0.0.1:${port}/api/aiboom/animate`, {
        method: 'POST',
        headers: { Origin: 'https://extensions.shopifycdn.com', Authorization: `Bearer ${validJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ productGid: 'gid://shopify/Product/777', quoteToken: 'qt_srv_1', preset: 'vivix_720p_5s' }),
      });
      assert.equal(err200Res.status, 502);
      simulateMcp200Error = false;

      // Synchronous throw inside authorizeStaffUser returns 403 cleanly
      syncAuthThrow = true;
      const syncErrRes = await fetch(`http://127.0.0.1:${port}/api/aiboom/quote`, {
        method: 'POST',
        headers: { Origin: 'https://extensions.shopifycdn.com', Authorization: `Bearer ${validJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ productGid: 'gid://shopify/Product/777', preset: 'vivix_720p_5s' }),
      });
      assert.equal(syncErrRes.status, 403);
      syncAuthThrow = false;

      // Animate: Shopify returns status=FAILED -> attachedToProduct MUST be false, paid videoUrl preserved!
      const animRes = await fetch(`http://127.0.0.1:${port}/api/aiboom/animate`, {
        method: 'POST',
        headers: { Origin: 'https://extensions.shopifycdn.com', Authorization: `Bearer ${validJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ productGid: 'gid://shopify/Product/777', quoteToken: 'qt_srv_1', preset: 'vivix_720p_5s' }),
      });
      assert.equal(animRes.status, 200);
      const animData = await animRes.json();
      assert.equal(animData.attachedToProduct, false);
      assert.equal(animData.mediaStatus, 'FAILED');
      assert.equal(animData.videoUrl, 'https://media.getaireels.com/v/srv_1.mp4');

      // Retry via /attach -> succeeds with staged resourceUrl!
      const retryRes = await fetch(`http://127.0.0.1:${port}/api/aiboom/attach`, {
        method: 'POST',
        headers: { Origin: 'https://extensions.shopifycdn.com', Authorization: `Bearer ${validJwt}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ productGid: 'gid://shopify/Product/777', videoUrl: animData.videoUrl }),
      });
      assert.equal(retryRes.status, 200);
      assert.equal((await retryRes.json()).attachedToProduct, true);

      const triggeredIso = '2026-12-15T20:00:00Z';
      // Webhook header/body shop mismatch rejected with 400!
      const mismatchRes = await fetch(`http://127.0.0.1:${port}/webhooks/app-uninstalled`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodUninstallHmac,
          'X-Shopify-Topic': 'app/uninstalled',
          'X-Shopify-Shop-Domain': 'other-shop.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_mismatch',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: uninstallPayload,
      });
      assert.equal(mismatchRes.status, 400);

      // Missing webhook-id, non-ISO "2030" triggered-at, or array shop_id rejected with 400
      const missingMetaRes = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: { 'X-Shopify-Hmac-Sha256': goodComplianceHmac, 'X-Shopify-Topic': 'shop/redact', 'X-Shopify-Shop-Domain': 'demo-store.myshopify.com' },
        body: compliancePayload,
      });
      assert.equal(missingMetaRes.status, 400);

      const badDateRes = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_bad_date',
          'X-Shopify-Triggered-At': '2030',
        },
        body: compliancePayload,
      });
      assert.equal(badDateRes.status, 400);

      // Non-existent calendar date 2030-02-30T00:00:00Z MUST be rejected (not rolled over to March 2!)
      const rolloverDateRes = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_rollover_date',
          'X-Shopify-Triggered-At': '2030-02-30T00:00:00Z',
        },
        body: compliancePayload,
      });
      assert.equal(rolloverDateRes.status, 400);

      const arrIdPayload = Buffer.from(JSON.stringify({ id: [55501], myshopify_domain: 'demo-store.myshopify.com' }));
      const arrIdHmac = createHmac('sha256', apiSecret).update(arrIdPayload).digest('base64');
      const arrIdRes = await fetch(`http://127.0.0.1:${port}/webhooks/app-uninstalled`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': arrIdHmac,
          'X-Shopify-Topic': 'app/uninstalled',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_arr_id',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: arrIdPayload,
      });
      assert.equal(arrIdRes.status, 400);

      // Failed webhook returns 500 AND releases webhookId so Shopify retry with SAME ID runs and succeeds!
      const whErr1 = await fetch(`http://127.0.0.1:${port}/webhooks/app-uninstalled`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodUninstallHmac,
          'X-Shopify-Topic': 'app/uninstalled',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_retry_1',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: uninstallPayload,
      });
      assert.equal(whErr1.status, 500);
      const whRetry2 = await fetch(`http://127.0.0.1:${port}/webhooks/app-uninstalled`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodUninstallHmac,
          'X-Shopify-Topic': 'app/uninstalled',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_retry_1',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: uninstallPayload,
      });
      assert.equal(whRetry2.status, 200);
      assert.equal(uninstallAttempts, 2);

      // Lease expires mid-handler without any second worker -> commit uses fresh nowSec() and returns HTTP 503!
      expireLeaseInCompliance = true;
      const expiredLeaseRes = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_lease_exp_solo',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: compliancePayload,
      });
      assert.equal(expiredLeaseRes.status, 503);
      expireLeaseInCompliance = false;

      // Committed webhookId deduplicates replay cleanly (fills slot 2 of maxEntries=2)
      const compRes1 = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_dup_1',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: compliancePayload,
      });
      assert.equal(compRes1.status, 200);
      const compRes2 = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_dup_1',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: compliancePayload,
      });
      assert.equal(compRes2.status, 200);
      assert.equal((await compRes2.json()).duplicate, true);
      assert.equal(complianceCalls, 2);

      // Saturated dedup cache MUST return 503 (never 200 duplicate!) so Shopify retries new deliveries
      const satRes = await fetch(`http://127.0.0.1:${port}/webhooks/compliance`, {
        method: 'POST',
        headers: {
          'X-Shopify-Hmac-Sha256': goodComplianceHmac,
          'X-Shopify-Topic': 'shop/redact',
          'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
          'X-Shopify-Webhook-Id': 'wh_new_when_full',
          'X-Shopify-Triggered-At': triggeredIso,
        },
        body: compliancePayload,
      });
      assert.equal(satRes.status, 503);
      assert.equal(buildShopifyProductMediaMutation({ productGid: 'gid://shopify/Product/777', resourceUrl: stagedResourceUrl }).variables.media[0].originalSource, stagedResourceUrl);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
