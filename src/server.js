import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { pathToFileURL } from 'node:url';
import {
  AiboomShopifyClient,
  buildShopifyProductMediaMutation,
  buildShopifyStagedUploadMutation,
  DEFAULT_MCP_URL,
  makePinnedLookup,
  pinnedHttpsExecutor,
  resolvePublicHost,
  sanitizeSecret,
  ShopifyAiboomError,
  validateHttpsUrl,
  validateProductGid,
} from './aiboomClient.js';

export const SHOPIFY_ADMIN_API_VERSION = '2026-04';
const MAX_BODY_BYTES = 64 * 1024;
const MAX_VIDEO_STAGE_BYTES = 250 * 1024 * 1024;
const SHOP_DOMAIN_RE = /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/;
const ALLOWED_CORS_EXACT_ORIGINS = new Set([
  'https://extensions.shopifycdn.com',
  'https://admin.shopify.com',
]);
const COMPLIANCE_TOPICS = new Set(['customers/data_request', 'customers/redact', 'shop/redact']);
const ONLINE_TOKEN_TYPE = 'urn:shopify:params:oauth:token-type:online-access-token';
const SUBJECT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';

const STRICT_ISO_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

function parseStrictShopId(raw) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) return null;
    return String(raw);
  }
  if (typeof raw === 'string') {
    // Strictly canonical positive integer string (no leading zeros, no "0", no whitespace)
    return /^[1-9]\d{0,24}$/.test(raw) ? raw : null;
  }
  return null;
}

function parseStrictIsoTimestampMs(raw) {
  if (typeof raw !== 'string') return null;
  const m = STRICT_ISO_TIMESTAMP_RE.exec(raw);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  if (m[8] !== 'Z') {
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    if (offH > 23 || offM > 59) return null;
  }
  // Reject non-existent calendar dates like 2030-02-30 or 2026-02-29 that Date.parse silently rolls over
  const probe = new Date(Date.UTC(year, month - 1, day, 0, 0, 0));
  if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) {
    return null;
  }
  const ms = Date.parse(raw);
  return Number.isFinite(ms) && ms > 0 ? ms : null;
}

function parseStrictEpochMs(raw) {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return null;
  return raw;
}

export const SHOPIFY_POSTGRES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS shopify_shops (
  shop TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL,
  installed_at BIGINT NOT NULL,
  last_event_at BIGINT NOT NULL DEFAULT 0,
  revoked_at BIGINT,
  payload_ciphertext TEXT,
  iv TEXT,
  auth_tag TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE shopify_shops ADD COLUMN IF NOT EXISTS last_event_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE shopify_shops ADD COLUMN IF NOT EXISTS revoked_at BIGINT;
ALTER TABLE shopify_shops ALTER COLUMN payload_ciphertext DROP NOT NULL;
ALTER TABLE shopify_shops ALTER COLUMN iv DROP NOT NULL;
ALTER TABLE shopify_shops ALTER COLUMN auth_tag DROP NOT NULL;
UPDATE shopify_shops SET last_event_at = installed_at WHERE last_event_at = 0 AND installed_at > 0;
CREATE TABLE IF NOT EXISTS shopify_webhook_deliveries (
  webhook_id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('in_flight', 'done')),
  claim_token TEXT,
  expires_at BIGINT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE shopify_webhook_deliveries ADD COLUMN IF NOT EXISTS claim_token TEXT;
CREATE INDEX IF NOT EXISTS idx_shopify_webhook_deliveries_exp ON shopify_webhook_deliveries (expires_at);
`.trim();

function encryptShopPayload(key, shop, shopId, payload) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`shopify-shop:${shop}:${shopId}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    ciphertext: ct.toString('base64'),
  };
}

function decryptShopPayload(key, shop, shopId, sealed) {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'));
  decipher.setAAD(Buffer.from(`shopify-shop:${shop}:${shopId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(sealed.authTag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(sealed.ciphertext, 'base64')), decipher.final()]).toString('utf8');
  return JSON.parse(plain);
}

/**
 * Two-phase bounded webhook ID deduplicator with per-claim lease fencing & in-flight lease expiry:
 * - `begin(id, nowMs, claimToken)` returns strictly 'ok' | 'duplicate' | 'in_flight' | 'saturated' (throws on empty id)
 * - In-flight leases auto-expire after `inFlightLeaseMs` so stalled workers never lock out retries
 * - `commit(id, nowMs, claimToken)` returns true ONLY if `claimToken` still owns an unexpired in-flight lease
 * - `release(id, claimToken)` releases ONLY if `claimToken` still owns the in-flight lease
 */
export class MemoryWebhookDeduplicator {
  #done = new Map(); // id -> expiresAt
  #inFlight = new Map(); // id -> { token, expiresAt }
  #ttlMs;
  #inFlightLeaseMs;
  #maxEntries;

  constructor({ ttlMs = 24 * 60 * 60_000, inFlightLeaseMs = 5 * 60_000, maxEntries = 50_000 } = {}) {
    this.#ttlMs = ttlMs;
    this.#inFlightLeaseMs = inFlightLeaseMs;
    this.#maxEntries = maxEntries;
  }

  begin(webhookId, nowMs = Date.now(), claimToken = 'default') {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    if (!id) throw new TypeError('webhookId must be a non-empty string.');
    const exp = this.#done.get(id);
    if (exp !== undefined && exp > nowMs) return 'duplicate';
    if (exp !== undefined) this.#done.delete(id);

    const active = this.#inFlight.get(id);
    if (active && active.expiresAt > nowMs) return 'in_flight';
    if (active) this.#inFlight.delete(id);

    if (this.#done.size + this.#inFlight.size >= this.#maxEntries) {
      for (const [k, v] of this.#done.entries()) {
        if (v <= nowMs) this.#done.delete(k);
      }
      for (const [k, v] of this.#inFlight.entries()) {
        if (v.expiresAt <= nowMs) this.#inFlight.delete(k);
      }
    }
    if (this.#done.size + this.#inFlight.size >= this.#maxEntries) return 'saturated';
    this.#inFlight.set(id, { token: String(claimToken || 'default'), expiresAt: nowMs + this.#inFlightLeaseMs });
    return 'ok';
  }

  commit(webhookId, nowMs = Date.now(), claimToken = 'default') {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    if (!id) return false;
    const cur = this.#inFlight.get(id);
    if (!cur || cur.token !== String(claimToken || 'default') || cur.expiresAt <= nowMs) return false;
    this.#inFlight.delete(id);
    this.#done.set(id, nowMs + this.#ttlMs);
    return true;
  }

  release(webhookId, claimToken = 'default') {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    if (!id) return false;
    const cur = this.#inFlight.get(id);
    if (!cur || cur.token !== String(claimToken || 'default')) return false;
    this.#inFlight.delete(id);
    return true;
  }
}

/**
 * ACID multi-process two-phase webhook deduplicator backed by PostgreSQL (`shopify_webhook_deliveries`).
 * Uses per-claim `claim_token` fencing so an expired slow worker can NEVER release or commit a newer worker's lease.
 */
export class PostgresWebhookDeduplicator {
  #query;
  #ttlMs;
  #inFlightLeaseMs;

  constructor({ query, ttlMs = 24 * 60 * 60_000, inFlightLeaseMs = 5 * 60_000 } = {}) {
    if (typeof query !== 'function') {
      throw new Error('PostgresWebhookDeduplicator requires a pg query(sql, params) function.');
    }
    this.#query = query;
    this.#ttlMs = ttlMs;
    this.#inFlightLeaseMs = inFlightLeaseMs;
  }

  async init() {
    await this.#query(SHOPIFY_POSTGRES_SCHEMA_SQL);
  }

  async begin(webhookId, nowMs = Date.now(), claimToken = randomBytes(12).toString('hex')) {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    if (!id) throw new TypeError('webhookId must be a non-empty string.');
    const token = String(claimToken || '').trim();
    if (!token) throw new TypeError('claimToken must be a non-empty string.');
    const leaseUntil = nowMs + this.#inFlightLeaseMs;
    const claimed = await this.#query(
      `INSERT INTO shopify_webhook_deliveries (webhook_id, status, claim_token, expires_at, updated_at)
       VALUES ($1, 'in_flight', $2, $3::bigint, NOW())
       ON CONFLICT (webhook_id) DO UPDATE SET
         status = 'in_flight',
         claim_token = EXCLUDED.claim_token,
         expires_at = EXCLUDED.expires_at,
         updated_at = NOW()
       WHERE shopify_webhook_deliveries.expires_at <= $4::bigint
       RETURNING status`,
      [id, token, String(leaseUntil), String(nowMs)],
    );
    if ((claimed?.rowCount ?? 0) > 0) return 'ok';
    const existing = await this.#query(
      `SELECT status, expires_at FROM shopify_webhook_deliveries WHERE webhook_id = $1`,
      [id],
    );
    const row = existing?.rows?.[0];
    if (row && row.status === 'done' && Number(row.expires_at) > nowMs) {
      return 'duplicate';
    }
    return 'in_flight';
  }

  async commit(webhookId, nowMs = Date.now(), claimToken = '') {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    const token = String(claimToken || '').trim();
    if (!id || !token) return false;
    const res = await this.#query(
      `UPDATE shopify_webhook_deliveries
       SET status = 'done', expires_at = $2::bigint, updated_at = NOW()
       WHERE webhook_id = $1 AND status = 'in_flight' AND claim_token = $3 AND expires_at > $4::bigint`,
      [id, String(nowMs + this.#ttlMs), token, String(nowMs)],
    );
    return (res?.rowCount ?? 0) > 0;
  }

  async release(webhookId, claimToken = '') {
    const id = typeof webhookId === 'string' ? webhookId.trim() : '';
    const token = String(claimToken || '').trim();
    if (!id || !token) return false;
    const res = await this.#query(
      `DELETE FROM shopify_webhook_deliveries
       WHERE webhook_id = $1 AND status = 'in_flight' AND claim_token = $2`,
      [id, token],
    );
    return (res?.rowCount ?? 0) > 0;
  }
}

/**
 * ACID multi-process, multi-shop AES-256-GCM encrypted store backed by PostgreSQL (`shopify_shops`).
 * - Concurrent writers across multiple containers/processes are serialized row-atomically by Postgres (zero lockfiles!).
 * - `revokeIfCurrent` wipes all token ciphertext to NULL while keeping a monotonic `last_event_at`/`revoked_at` tombstone
 *   so delayed older `upsert()` retries can NEVER resurrect revoked credentials.
 * - Fails closed whenever canonical positive `shopId` or numeric `triggeredAt` is missing/invalid.
 */
export class PostgresShopStore {
  #query;
  #key;

  constructor({ query, encryptionKey } = {}) {
    if (typeof query !== 'function') {
      throw new Error('PostgresShopStore requires a pg query(sql, params) function.');
    }
    if (!encryptionKey || String(encryptionKey).trim().length < 16) {
      throw new Error('PostgresShopStore requires encryptionKey (>= 16 chars).');
    }
    this.#query = query;
    this.#key = createHash('sha256').update(String(encryptionKey), 'utf8').digest();
  }

  async init() {
    await this.#query(SHOPIFY_POSTGRES_SCHEMA_SQL);
  }

  async get(shop) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    if (!SHOP_DOMAIN_RE.test(key)) return null;
    const res = await this.#query(
      `SELECT shop, shop_id, installed_at, payload_ciphertext, iv, auth_tag
       FROM shopify_shops
       WHERE shop = $1 AND payload_ciphertext IS NOT NULL`,
      [key],
    );
    const row = res?.rows?.[0];
    if (!row || !row.payload_ciphertext) return null;
    const payload = decryptShopPayload(this.#key, row.shop, row.shop_id, {
      ciphertext: row.payload_ciphertext,
      iv: row.iv,
      authTag: row.auth_tag,
    });
    return {
      shop: row.shop,
      shopId: String(row.shop_id),
      installedAt: Number(row.installed_at),
      ...payload,
    };
  }

  async upsert(shop, { shopId, shopifyAccessToken, aiboomMcpToken, allowedStaffSubs = null, installedAt = Date.now() }) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    if (!SHOP_DOMAIN_RE.test(key)) throw new Error('Invalid shop domain.');
    const cleanShopId = parseStrictShopId(shopId);
    if (!cleanShopId) {
      throw new Error('Canonical positive numeric Shopify shopId is required.');
    }
    const cleanInstalledAt = parseStrictEpochMs(installedAt);
    if (!cleanInstalledAt) {
      throw new Error('Valid numeric installedAt epoch milliseconds timestamp is required.');
    }
    const sealed = encryptShopPayload(this.#key, key, cleanShopId, {
      shopifyAccessToken: String(shopifyAccessToken || ''),
      aiboomMcpToken: String(aiboomMcpToken || ''),
      allowedStaffSubs: Array.isArray(allowedStaffSubs) ? allowedStaffSubs.map(String) : null,
    });
    const res = await this.#query(
      `INSERT INTO shopify_shops (shop, shop_id, installed_at, last_event_at, revoked_at, payload_ciphertext, iv, auth_tag, updated_at)
       VALUES ($1, $2, $3::bigint, $3::bigint, NULL, $4, $5, $6, NOW())
       ON CONFLICT (shop) DO UPDATE SET
         shop_id = EXCLUDED.shop_id,
         installed_at = EXCLUDED.installed_at,
         last_event_at = EXCLUDED.last_event_at,
         revoked_at = NULL,
         payload_ciphertext = EXCLUDED.payload_ciphertext,
         iv = EXCLUDED.iv,
         auth_tag = EXCLUDED.auth_tag,
         updated_at = NOW()
       WHERE shopify_shops.last_event_at < EXCLUDED.installed_at
          OR (shopify_shops.revoked_at IS NULL AND shopify_shops.installed_at <= EXCLUDED.installed_at)`,
      [key, cleanShopId, String(cleanInstalledAt), sealed.ciphertext, sealed.iv, sealed.authTag],
    );
    return (res?.rowCount ?? 0) > 0;
  }

  async revokeIfCurrent({ shop, shopId = null, triggeredAt = null }) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    const cleanShopId = parseStrictShopId(shopId);
    const cleanTriggered = parseStrictEpochMs(triggeredAt);
    if (!SHOP_DOMAIN_RE.test(key) || !cleanShopId || !cleanTriggered) {
      return false;
    }
    // Atomic tombstone UPSERT: wipes all token ciphertext to NULL AND advances monotonic last_event_at/revoked_at
    // even if a prior revocation already cleared ciphertext (prevents delayed intermediate upsert resurrection!).
    const res = await this.#query(
      `INSERT INTO shopify_shops (shop, shop_id, installed_at, last_event_at, revoked_at, payload_ciphertext, iv, auth_tag, updated_at)
       VALUES ($1, $2, 0, $3::bigint, $3::bigint, NULL, NULL, NULL, NOW())
       ON CONFLICT (shop) DO UPDATE SET
         payload_ciphertext = NULL,
         iv = NULL,
         auth_tag = NULL,
         revoked_at = GREATEST(COALESCE(shopify_shops.revoked_at, 0), EXCLUDED.revoked_at),
         last_event_at = GREATEST(shopify_shops.last_event_at, EXCLUDED.last_event_at),
         updated_at = NOW()
       WHERE shopify_shops.shop_id = EXCLUDED.shop_id
         AND shopify_shops.installed_at <= EXCLUDED.revoked_at
         AND (shopify_shops.payload_ciphertext IS NOT NULL OR shopify_shops.last_event_at < EXCLUDED.last_event_at)
       RETURNING shop`,
      [key, cleanShopId, String(cleanTriggered)],
    );
    return (res?.rowCount ?? 0) > 0;
  }
}

/**
 * In-memory AES-256-GCM encrypted shop store for single-process local development and unit tests.
 * Uses the exact same monotonic tombstone semantics as PostgresShopStore so stale upserts never resurrect revoked tokens.
 */
export class EncryptedMemoryShopStore {
  #key;
  #records = new Map();

  constructor({ encryptionKey = randomBytes(32).toString('hex') } = {}) {
    if (!encryptionKey || String(encryptionKey).trim().length < 16) {
      throw new Error('EncryptedMemoryShopStore requires encryptionKey (>= 16 chars).');
    }
    this.#key = createHash('sha256').update(String(encryptionKey), 'utf8').digest();
  }

  get(shop) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    const row = this.#records.get(key);
    if (!row || !row.sealed) return null;
    const payload = decryptShopPayload(this.#key, key, row.shopId, row.sealed);
    return { shop: key, shopId: row.shopId, installedAt: row.installedAt, ...payload };
  }

  upsert(shop, { shopId, shopifyAccessToken, aiboomMcpToken, allowedStaffSubs = null, installedAt = Date.now() }) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    if (!SHOP_DOMAIN_RE.test(key)) throw new Error('Invalid shop domain.');
    const cleanShopId = parseStrictShopId(shopId);
    if (!cleanShopId) throw new Error('Canonical positive numeric Shopify shopId is required.');
    const cleanInstalledAt = parseStrictEpochMs(installedAt);
    if (!cleanInstalledAt) throw new Error('Valid numeric installedAt epoch milliseconds timestamp is required.');
    const prev = this.#records.get(key);
    if (prev) {
      const allowed = prev.lastEventAt < cleanInstalledAt || (prev.revokedAt === null && prev.installedAt <= cleanInstalledAt);
      if (!allowed) return false;
    }
    const sealed = encryptShopPayload(this.#key, key, cleanShopId, {
      shopifyAccessToken: String(shopifyAccessToken || ''),
      aiboomMcpToken: String(aiboomMcpToken || ''),
      allowedStaffSubs: Array.isArray(allowedStaffSubs) ? allowedStaffSubs.map(String) : null,
    });
    this.#records.set(key, {
      shopId: cleanShopId,
      installedAt: cleanInstalledAt,
      lastEventAt: cleanInstalledAt,
      revokedAt: null,
      sealed,
    });
    return true;
  }

  revokeIfCurrent({ shop, shopId = null, triggeredAt = null }) {
    const key = typeof shop === 'string' ? shop.toLowerCase() : '';
    const cleanShopId = parseStrictShopId(shopId);
    const cleanTriggered = parseStrictEpochMs(triggeredAt);
    if (!SHOP_DOMAIN_RE.test(key) || !cleanShopId || !cleanTriggered) return false;
    const prev = this.#records.get(key);
    if (!prev) {
      this.#records.set(key, {
        shopId: cleanShopId,
        installedAt: 0,
        lastEventAt: cleanTriggered,
        revokedAt: cleanTriggered,
        sealed: null,
      });
      return true;
    }
    if (prev.shopId !== cleanShopId || cleanTriggered < prev.installedAt) return false;
    if (!prev.sealed && prev.lastEventAt >= cleanTriggered) return false;
    this.#records.set(key, {
      shopId: prev.shopId,
      installedAt: prev.installedAt,
      lastEventAt: Math.max(prev.lastEventAt, cleanTriggered),
      revokedAt: Math.max(prev.revokedAt || 0, cleanTriggered),
      sealed: null,
    });
    return true;
  }
}

/**
 * Verify a staff user's real Shopify permissions on ANY Shopify plan via Shopify's official
 * Online Access Token Exchange (https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens/token-exchange).
 * Strictly inspects `associated_user_scope` (NEVER falls back to app-wide `scope`) and honors
 * Shopify scope inheritance (`write_products` implies `read_products`).
 */
export async function verifyShopifyStaffViaOnlineTokenExchange({
  shop,
  sub,
  sessionToken,
  requiredPermission,
  apiKey,
  apiSecret,
  getShopCredentials = null,
  httpExecutor = null,
}) {
  if (!SHOP_DOMAIN_RE.test(shop) || !sessionToken || !apiKey || !apiSecret) return false;
  if (typeof getShopCredentials === 'function') {
    const creds = await getShopCredentials(shop);
    if (Array.isArray(creds?.allowedStaffSubs) && creds.allowedStaffSubs.length > 0) {
      if (!creds.allowedStaffSubs.includes(String(sub))) return false;
    }
  }
  const exec = httpExecutor || ((req) => pinnedHttpsExecutor(req, { allowedHosts: new Set([shop]) }));
  const resp = await exec({
    method: 'POST',
    url: `https://${shop}/admin/oauth/access_token`,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: {
      client_id: apiKey,
      client_secret: apiSecret,
      grant_type: TOKEN_EXCHANGE_GRANT,
      subject_token: sessionToken,
      subject_token_type: SUBJECT_TOKEN_TYPE,
      requested_token_type: ONLINE_TOKEN_TYPE,
    },
    timeoutMs: 15_000,
  });
  if (resp.statusCode < 200 || resp.statusCode >= 300 || !resp.body || typeof resp.body !== 'object') {
    return false;
  }
  const assocUserId = resp.body.associated_user?.id;
  if (assocUserId === undefined || assocUserId === null || String(assocUserId) !== String(sub)) {
    return false;
  }
  // Strictly require staff-specific `associated_user_scope` (never fall back to app-wide `scope`)
  const rawUserScope = resp.body.associated_user_scope;
  if (typeof rawUserScope !== 'string' || !rawUserScope.trim()) {
    return false;
  }
  const grantedScopes = new Set(
    rawUserScope
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  if (requiredPermission === 'read_products') {
    // Per Shopify access-scope rules, `write_products` implicitly grants `read_products`
    return grantedScopes.has('read_products') || grantedScopes.has('write_products');
  }
  if (requiredPermission === 'write_products') {
    return grantedScopes.has('write_products') && grantedScopes.has('write_files');
  }
  if (requiredPermission) {
    return grantedScopes.has(requiredPermission);
  }
  return true;
}

const AUTHORITATIVE_PRODUCT_QUERY = `
query GetAuthoritativeProduct($id: ID!) {
  product(id: $id) {
    id
    title
    description
    featuredMedia {
      ... on MediaImage {
        image {
          url
        }
      }
    }
  }
}
`.trim();

function decodeBase64UrlJson(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

export function resolveCorsOrigin(originHeader) {
  const origin = String(originHeader || '').trim();
  if (!origin) return null;
  if (ALLOWED_CORS_EXACT_ORIGINS.has(origin)) return origin;
  try {
    const parsed = new URL(origin);
    if (
      parsed.protocol === 'https:' &&
      !parsed.port &&
      !parsed.username &&
      !parsed.password &&
      parsed.pathname === '/' &&
      !parsed.search &&
      !parsed.hash &&
      SHOP_DOMAIN_RE.test(parsed.hostname.toLowerCase())
    ) {
      return parsed.origin;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Strictly verify a Shopify App Bridge session JWT (HS256):
 * - Validates HS256 signature with SHOPIFY_API_SECRET
 * - Validates `aud === apiKey`, `exp`, `nbf`
 * - Requires exact string `dest === https://<shop>.myshopify.com` (no trimming/coercion/path/port/creds)
 * - Requires exact string `iss === "${dest}/admin"`
 * - Requires numeric string `sub` (staff user ID)
 */
export function verifyShopifySessionToken(authHeader, { apiSecret, apiKey, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const m = /^Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(String(authHeader || '').trim());
  if (!m) {
    throw new ShopifyAiboomError('Missing or malformed Shopify session token.', { code: 'unauthorized', statusCode: 401 });
  }
  const [headerB64, payloadB64, sigB64] = m[1].split('.');
  let header;
  let payload;
  try {
    header = decodeBase64UrlJson(headerB64);
    payload = decodeBase64UrlJson(payloadB64);
  } catch {
    throw new ShopifyAiboomError('Invalid Shopify session token encoding.', { code: 'unauthorized', statusCode: 401 });
  }
  if (header?.alg !== 'HS256') {
    throw new ShopifyAiboomError('Unsupported session token algorithm.', { code: 'unauthorized', statusCode: 401 });
  }
  const expectedSig = createHmac('sha256', String(apiSecret || ''))
    .update(`${headerB64}.${payloadB64}`)
    .digest();
  const actualSig = Buffer.from(sigB64, 'base64url');
  if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
    throw new ShopifyAiboomError('Invalid Shopify session token signature.', { code: 'unauthorized', statusCode: 401 });
  }
  if (apiKey && payload.aud !== apiKey) {
    throw new ShopifyAiboomError('Session token audience mismatch.', { code: 'unauthorized', statusCode: 401 });
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
    throw new ShopifyAiboomError('Shopify session token expired.', { code: 'unauthorized', statusCode: 401 });
  }
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec < payload.nbf - 5)) {
    throw new ShopifyAiboomError('Shopify session token not active yet.', { code: 'unauthorized', statusCode: 401 });
  }

  if (typeof payload.dest !== 'string') {
    throw new ShopifyAiboomError('Missing dest string claim in Shopify session token.', { code: 'unauthorized', statusCode: 401 });
  }
  let parsedDest;
  try {
    parsedDest = new URL(payload.dest);
  } catch {
    throw new ShopifyAiboomError('Invalid dest claim in Shopify session token.', { code: 'unauthorized', statusCode: 401 });
  }
  const shopHost = parsedDest.hostname.toLowerCase();
  const canonicalOrigin = `https://${shopHost}`;
  if (
    parsedDest.protocol !== 'https:' ||
    parsedDest.port ||
    parsedDest.username ||
    parsedDest.password ||
    parsedDest.search ||
    parsedDest.hash ||
    payload.dest !== canonicalOrigin ||
    !SHOP_DOMAIN_RE.test(shopHost)
  ) {
    throw new ShopifyAiboomError('Invalid Shopify shop origin in dest claim.', { code: 'unauthorized', statusCode: 401 });
  }

  const expectedIss = `${canonicalOrigin}/admin`;
  if (typeof payload.iss !== 'string' || payload.iss !== expectedIss) {
    throw new ShopifyAiboomError('Invalid iss claim in Shopify session token.', { code: 'unauthorized', statusCode: 401 });
  }

  if (typeof payload.sub !== 'string' || !/^\d{1,25}$/.test(payload.sub)) {
    throw new ShopifyAiboomError('Missing or invalid staff user sub claim in Shopify session token.', { code: 'unauthorized', statusCode: 401 });
  }

  return { shop: shopHost, sub: payload.sub, iss: expectedIss };
}

export function verifyShopifyWebhookHmac(rawBody, hmacHeader, apiSecret) {
  if (!hmacHeader || !apiSecret) return false;
  const expected = createHmac('sha256', String(apiSecret)).update(rawBody).digest('base64');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(hmacHeader).trim(), 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function defaultShopifyGraphqlExecutor({ shop, accessToken, query, variables, httpExecutor = null }) {
  if (!SHOP_DOMAIN_RE.test(shop)) {
    throw new ShopifyAiboomError('Invalid shop domain.', { code: 'bad_shop', statusCode: 400 });
  }
  const url = `https://${shop}/admin/api/${SHOPIFY_ADMIN_API_VERSION}/graphql.json`;
  const exec = httpExecutor || ((req) => pinnedHttpsExecutor(req, { allowedHosts: new Set([shop]) }));
  const resp = await exec({
    method: 'POST',
    url,
    headers: {
      'Content-Type': 'application/json',
      'X-Shopify-Access-Token': accessToken,
    },
    body: { query, variables },
    timeoutMs: 20_000,
  });
  if (resp.statusCode < 200 || resp.statusCode >= 300 || !resp.body || typeof resp.body !== 'object') {
    throw new ShopifyAiboomError(`Shopify Admin GraphQL error (HTTP ${resp.statusCode}).`, { code: 'shopify_graphql_error', statusCode: 502 });
  }
  if (Array.isArray(resp.body.errors) && resp.body.errors.length > 0) {
    throw new ShopifyAiboomError(`Shopify GraphQL error: ${resp.body.errors[0]?.message || 'unknown'}`, { code: 'shopify_graphql_error', statusCode: 502 });
  }
  return resp.body.data;
}

/**
 * Default pinned-DNS HTTPS binary downloader for staging an aiboom MP4 into Shopify.
 * Guards res.on('error') and res.on('aborted') so mid-stream drops reject immediately.
 */
export async function downloadPinnedVideoBytes(videoUrl, { maxBytes = MAX_VIDEO_STAGE_BYTES, resolver = null } = {}) {
  const resolved = await resolvePublicHost(videoUrl, { resolver });
  return new Promise((resolve, reject) => {
    let settled = false;
    const doneResolve = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const doneReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = https.request(
      {
        hostname: resolved.hostname,
        port: 443,
        path: `${resolved.parsed.pathname}${resolved.parsed.search}`,
        method: 'GET',
        servername: resolved.hostname,
        lookup: makePinnedLookup(resolved),
        timeout: 120_000,
      },
      (res) => {
        res.on('error', (err) => doneReject(new ShopifyAiboomError(err?.message || 'MP4 response stream error.', { code: 'network_error', statusCode: 502 })));
        res.on('aborted', () => doneReject(new ShopifyAiboomError('MP4 download stream aborted before completion.', { code: 'network_error', statusCode: 502 })));
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          doneReject(new ShopifyAiboomError(`Blocked redirect downloading video (HTTP ${res.statusCode}).`, { code: 'redirect_blocked', statusCode: 502 }));
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          doneReject(new ShopifyAiboomError(`Failed to download rendered MP4 (HTTP ${res.statusCode}).`, { code: 'download_failed', statusCode: 502 }));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          total += c.length;
          if (total > maxBytes) {
            req.destroy();
            doneReject(new ShopifyAiboomError('Rendered MP4 exceeds staging byte limit.', { code: 'file_too_large', statusCode: 502 }));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => doneResolve(Buffer.concat(chunks)));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      doneReject(new ShopifyAiboomError('Timed out downloading rendered MP4 for staging.', { code: 'timeout', statusCode: 504 }));
    });
    req.on('error', (err) => doneReject(new ShopifyAiboomError(err.message || 'Network error', { code: 'network_error', statusCode: 502 })));
    req.end();
  });
}

function escapeMultipartHeaderValue(val) {
  return String(val ?? '').replace(/[\r\n"\\]/g, '_');
}

export function buildMultipartFormBuffer({ parameters = [], filename, fileBytes, mimeType = 'video/mp4' }) {
  const boundary = `----aiboomShopifyStage${randomBytes(12).toString('hex')}`;
  const parts = [];
  for (const param of parameters) {
    if (!param || typeof param.name !== 'string') continue;
    const safeName = escapeMultipartHeaderValue(param.name);
    parts.push(
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${safeName}"\r\n\r\n${String(param.value ?? '')}\r\n`, 'utf8'),
    );
  }
  const safeFile = escapeMultipartHeaderValue(filename || 'aiboom-product-ad.mp4');
  parts.push(
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${safeFile}"\r\nContent-Type: ${mimeType}\r\n\r\n`,
      'utf8',
    ),
  );
  parts.push(Buffer.isBuffer(fileBytes) ? fileBytes : Buffer.from(fileBytes));
  parts.push(Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8'));
  return { boundary, body: Buffer.concat(parts) };
}

/**
 * Pinned-DNS HTTPS multipart upload to Shopify's stagedTarget.url (eliminates DNS rebinding on POST too).
 */
export async function pinnedMultipartUpload(
  targetUrl,
  { parameters = [], filename = 'aiboom-product-ad.mp4', fileBytes, mimeType = 'video/mp4', resolver = null, timeoutMs = 120_000 } = {},
) {
  const resolved = await resolvePublicHost(targetUrl, { resolver });
  const { boundary, body } = buildMultipartFormBuffer({ parameters, filename, fileBytes, mimeType });
  return new Promise((resolve, reject) => {
    let settled = false;
    const doneResolve = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const doneReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = https.request(
      {
        hostname: resolved.hostname,
        port: 443,
        path: `${resolved.parsed.pathname}${resolved.parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': body.length,
        },
        servername: resolved.hostname,
        lookup: makePinnedLookup(resolved),
        timeout: timeoutMs,
      },
      (res) => {
        res.on('error', (err) => doneReject(new ShopifyAiboomError(err?.message || 'Staged upload response error.', { code: 'staged_upload_failed', statusCode: 502 })));
        res.on('aborted', () => doneReject(new ShopifyAiboomError('Staged upload response aborted.', { code: 'staged_upload_failed', statusCode: 502 })));
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          doneReject(new ShopifyAiboomError(`Blocked redirect during Shopify staged upload (HTTP ${res.statusCode}).`, { code: 'redirect_blocked', statusCode: 502 }));
          return;
        }
        res.resume();
        res.on('end', () => doneResolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode || 0 }));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      doneReject(new ShopifyAiboomError('Timed out uploading video to Shopify staged target.', { code: 'timeout', statusCode: 504 }));
    });
    req.on('error', (err) => doneReject(new ShopifyAiboomError(err?.message || 'Staged upload network error.', { code: 'staged_upload_failed', statusCode: 502 })));
    req.write(body);
    req.end();
  });
}

/**
 * Default Shopify Staged Upload uploader: downloads MP4 via pinned-DNS HTTPS, requests stagedUploadsCreate,
 * uploads multipart form data via pinned-DNS HTTPS to stagedTarget.url, and returns `stagedTarget.resourceUrl`.
 */
export async function defaultStageVideoForShopify({
  shop,
  accessToken,
  videoUrl,
  filename = 'aiboom-product-ad.mp4',
  shopifyGraphqlExecutor,
  uploadExecutor = null,
  fetchImpl = null,
  downloadBytes = downloadPinnedVideoBytes,
}) {
  const bytes = await downloadBytes(videoUrl);
  const stagedMutation = buildShopifyStagedUploadMutation({ filename, mimeType: 'video/mp4', fileSize: bytes.length });
  const stagedData = await shopifyGraphqlExecutor({
    shop,
    accessToken,
    query: stagedMutation.query,
    variables: stagedMutation.variables,
  });
  const stagedErrors = stagedData?.stagedUploadsCreate?.userErrors || [];
  const target = stagedData?.stagedUploadsCreate?.stagedTargets?.[0];
  if (stagedErrors.length > 0 || !target?.url || !target?.resourceUrl) {
    throw new ShopifyAiboomError(
      stagedErrors.length > 0
        ? stagedErrors.map((e) => e.message).join('; ')
        : 'Shopify stagedUploadsCreate did not return a staged target.',
      { code: 'staged_upload_failed', statusCode: 502 },
    );
  }

  const safeTargetUrl = validateHttpsUrl(target.url);
  const safeResourceUrl = validateHttpsUrl(target.resourceUrl);

  let upRes;
  if (typeof uploadExecutor === 'function') {
    upRes = await uploadExecutor(safeTargetUrl, {
      parameters: target.parameters || [],
      filename,
      fileBytes: bytes,
      mimeType: 'video/mp4',
    });
  } else if (typeof fetchImpl === 'function') {
    const form = new FormData();
    for (const param of target.parameters || []) {
      if (param && typeof param.name === 'string') form.append(param.name, String(param.value ?? ''));
    }
    form.append('file', new Blob([bytes], { type: 'video/mp4' }), filename);
    upRes = await fetchImpl(safeTargetUrl, { method: 'POST', body: form, redirect: 'manual' });
  } else {
    upRes = await pinnedMultipartUpload(safeTargetUrl, {
      parameters: target.parameters || [],
      filename,
      fileBytes: bytes,
      mimeType: 'video/mp4',
    });
  }

  if (!upRes.ok && upRes.status !== 201 && upRes.status !== 204) {
    throw new ShopifyAiboomError(`Shopify staged upload failed (HTTP ${upRes.status}).`, { code: 'staged_upload_failed', statusCode: 502 });
  }
  return safeResourceUrl;
}

function readLimitedBody(req, limitBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function corsHeadersFor(req) {
  const allowedOrigin = resolveCorsOrigin(req.headers?.origin);
  if (!allowedOrigin) return { Vary: 'Origin' };
  return {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

async function stageAndAttachVideoToShopifyProduct({
  shopifyGraphqlExecutor,
  stageVideoForShopify,
  shop,
  accessToken,
  productGid,
  videoUrl,
  altText,
}) {
  try {
    const resourceUrl = await stageVideoForShopify({
      shop,
      accessToken,
      videoUrl,
      shopifyGraphqlExecutor,
    });
    const mutation = buildShopifyProductMediaMutation({ productGid, resourceUrl, altText });
    const gqlData = await shopifyGraphqlExecutor({
      shop,
      accessToken,
      query: mutation.query,
      variables: mutation.variables,
    });
    const userErrors = gqlData?.productCreateMedia?.mediaUserErrors || [];
    if (userErrors.length > 0) {
      return {
        attachedToProduct: false,
        mediaStatus: null,
        attachError: userErrors.map((e) => e.message).join('; '),
      };
    }
    const mediaList = gqlData?.productCreateMedia?.media;
    const first = Array.isArray(mediaList) && mediaList.length > 0 ? mediaList[0] : null;
    if (!first) {
      return {
        attachedToProduct: false,
        mediaStatus: null,
        attachError: 'Shopify productCreateMedia returned an empty media list.',
      };
    }
    if (String(first.status || '').toUpperCase() === 'FAILED') {
      return {
        attachedToProduct: false,
        mediaStatus: 'FAILED',
        attachError: 'Shopify marked uploaded product media as FAILED.',
      };
    }
    return {
      attachedToProduct: true,
      mediaStatus: first.status || 'UPLOADED',
      attachError: null,
    };
  } catch (err) {
    return {
      attachedToProduct: false,
      mediaStatus: null,
      attachError: sanitizeSecret(err?.message || 'Shopify video staging/attach error'),
    };
  }
}

/**
 * Complete runnable Shopify App backend:
 * - OPTIONS /api/aiboom/*          (CORS preflight for Shopify Admin UI Extensions)
 * - POST /api/aiboom/quote         (strict JWT + explicit staff authorization -> Shopify product -> MCP quote)
 * - POST /api/aiboom/animate       (confirmed quoteToken -> MCP start/poll -> Shopify staged upload + productCreateMedia)
 * - POST /api/aiboom/attach        (retry staged upload + productCreateMedia for an already-paid videoUrl with 0 extra credits)
 * - POST /webhooks/compliance      (HMAC-SHA256 verified GDPR webhooks; try/catch guarded; 503 if unconfigured)
 * - POST /webhooks/app-uninstalled (HMAC-SHA256 verified uninstall cleanup; try/catch guarded; 503 if unconfigured)
 * - GET  /health
 */
export function createShopifyAppServer({
  apiKey,
  apiSecret,
  getShopCredentials,
  authorizeStaffUser,
  revokeShopCredentials = null,
  webhookDeduplicator = new MemoryWebhookDeduplicator(),
  shopifyGraphqlExecutor = defaultShopifyGraphqlExecutor,
  stageVideoForShopify = defaultStageVideoForShopify,
  createAiboomClient = ({ apiToken }) => new AiboomShopifyClient({ apiToken, mcpUrl: DEFAULT_MCP_URL }),
  onComplianceWebhook = null,
  onAppUninstalled = null,
  nowSec = () => Math.floor(Date.now() / 1000),
} = {}) {
  if (!apiKey || !apiSecret) {
    throw new Error('SHOPIFY_API_KEY and SHOPIFY_API_SECRET are required.');
  }
  if (typeof getShopCredentials !== 'function') {
    throw new Error('getShopCredentials(shop) function is required.');
  }
  if (typeof authorizeStaffUser !== 'function') {
    throw new Error(
      'authorizeStaffUser({ shop, sub, requiredPermission }) function is required (must verify real Shopify staff permissions, e.g. via online per-user OAuth token exchange).',
    );
  }

  const API_ROUTES = new Set(['/api/aiboom/quote', '/api/aiboom/animate', '/api/aiboom/attach']);

  return http.createServer(async (req, res) => {
    const urlPath = (req.url || '/').split('?')[0];
    const cors = API_ROUTES.has(urlPath) ? corsHeadersFor(req) : {};

    if (req.method === 'GET' && urlPath === '/health') {
      return sendJson(res, 200, { ok: true, service: 'shopify-aiboom-app' });
    }

    if (req.method === 'OPTIONS' && API_ROUTES.has(urlPath)) {
      res.writeHead(204, cors);
      res.end();
      return;
    }

    if (req.method !== 'POST') {
      return sendJson(res, 404, { error: 'Not found' }, cors);
    }

    let rawBody;
    try {
      rawBody = await readLimitedBody(req, MAX_BODY_BYTES);
    } catch (err) {
      return sendJson(res, err?.statusCode === 413 ? 413 : 400, { error: err?.statusCode === 413 ? 'Payload too large' : 'Bad request' }, cors);
    }

    if (urlPath === '/webhooks/compliance' || urlPath === '/webhooks/app-uninstalled') {
      const valid = verifyShopifyWebhookHmac(rawBody, req.headers['x-shopify-hmac-sha256'], apiSecret);
      if (!valid) return sendJson(res, 401, { error: 'Invalid webhook HMAC' });
      let webhookBody = {};
      try {
        webhookBody = JSON.parse(rawBody.toString('utf8') || '{}');
      } catch {
        return sendJson(res, 400, { error: 'Invalid webhook JSON' });
      }
      if (!webhookBody || typeof webhookBody !== 'object' || Array.isArray(webhookBody)) {
        return sendJson(res, 400, { error: 'Webhook payload must be a JSON object.' });
      }

      const topic = String(req.headers['x-shopify-topic'] || '').trim().toLowerCase();
      const headerShop = String(req.headers['x-shopify-shop-domain'] || '').trim().toLowerCase();
      const webhookId = String(req.headers['x-shopify-webhook-id'] || '').trim();
      const triggeredAt = parseStrictIsoTimestampMs(req.headers['x-shopify-triggered-at']);

      if (urlPath === '/webhooks/app-uninstalled' && topic !== 'app/uninstalled') {
        return sendJson(res, 400, { error: 'Webhook topic does not match /webhooks/app-uninstalled.' });
      }
      if (urlPath === '/webhooks/compliance' && !COMPLIANCE_TOPICS.has(topic)) {
        return sendJson(res, 400, { error: 'Webhook topic does not match /webhooks/compliance.' });
      }
      if (!webhookId) {
        return sendJson(res, 400, { error: 'Missing required X-Shopify-Webhook-Id header.' });
      }
      if (!triggeredAt) {
        return sendJson(res, 400, { error: 'Missing or invalid ISO-8601 X-Shopify-Triggered-At header.' });
      }

      // Bind shop identity AND numeric shopId strictly to the HMAC-signed JSON payload (never trust unsigned headers or coerce arrays!)
      const signedShopRaw =
        urlPath === '/webhooks/app-uninstalled'
          ? webhookBody.myshopify_domain
          : webhookBody.shop_domain;
      const signedShop = typeof signedShopRaw === 'string' ? signedShopRaw.trim().toLowerCase() : '';
      if (!SHOP_DOMAIN_RE.test(signedShop)) {
        return sendJson(res, 400, { error: 'Signed webhook body is missing a valid Shopify shop domain.' });
      }
      if (!headerShop || headerShop !== signedShop) {
        return sendJson(res, 400, { error: 'X-Shopify-Shop-Domain header does not match HMAC-signed payload.' });
      }
      const rawShopId = urlPath === '/webhooks/app-uninstalled' ? webhookBody.id : webhookBody.shop_id;
      const cleanShopId = parseStrictShopId(rawShopId);
      if (!cleanShopId) {
        return sendJson(res, 400, { error: 'Signed webhook body is missing a valid numeric Shopify shop ID.' });
      }

      // Fail-closed handler check BEFORE beginning dedup so unconfigured 503 is never cached as duplicate
      if (urlPath === '/webhooks/app-uninstalled') {
        if (typeof onAppUninstalled !== 'function' && typeof revokeShopCredentials !== 'function') {
          return sendJson(res, 503, { error: 'Uninstall cleanup handler is not configured.' });
        }
      } else if (typeof onComplianceWebhook !== 'function') {
        return sendJson(res, 503, { error: 'Compliance webhook processor is not configured.' });
      }

      // Two-phase deduplication with per-claim lease fencing & Postgres error protection:
      const beginNowMs = nowSec() * 1000;
      const claimToken = randomBytes(12).toString('hex');
      if (webhookDeduplicator) {
        let state;
        try {
          state = await Promise.resolve(webhookDeduplicator.begin(webhookId, beginNowMs, claimToken));
        } catch {
          return sendJson(res, 503, { error: 'Webhook deduplication store unavailable; please retry.' });
        }
        if (state === 'duplicate') {
          return sendJson(res, 200, { ok: true, duplicate: true });
        }
        if (state === 'in_flight' || state === 'saturated') {
          return sendJson(res, 503, { error: 'Webhook processor busy or saturated; please retry.' });
        }
        if (state !== 'ok') {
          return sendJson(res, 400, { error: 'Invalid webhook delivery ID.' });
        }
      }

      const webhookMeta = {
        shop: signedShop,
        shopId: cleanShopId,
        topic,
        webhookId,
        triggeredAt,
        payload: webhookBody,
      };

      try {
        if (urlPath === '/webhooks/app-uninstalled') {
          if (typeof revokeShopCredentials === 'function') await Promise.resolve(revokeShopCredentials(webhookMeta));
          if (typeof onAppUninstalled === 'function') await Promise.resolve(onAppUninstalled(webhookMeta));
        } else {
          await Promise.resolve(onComplianceWebhook(webhookMeta));
        }
        if (webhookDeduplicator) {
          const commitNowMs = nowSec() * 1000;
          const committed = await Promise.resolve(webhookDeduplicator.commit(webhookId, commitNowMs, claimToken));
          if (committed === false) {
            return sendJson(res, 503, { error: 'Webhook delivery lease lost before commit; please retry.' });
          }
        }
        return sendJson(res, 200, { ok: true });
      } catch {
        if (webhookDeduplicator) {
          try {
            await Promise.resolve(webhookDeduplicator.release(webhookId, claimToken));
          } catch {
            // Never let a dedup-store failure prevent returning HTTP 500 to Shopify
          }
        }
        return sendJson(res, 500, { error: 'Webhook processing failed.' });
      }
    }

    if (!API_ROUTES.has(urlPath)) {
      return sendJson(res, 404, { error: 'Not found' });
    }

    let session;
    try {
      session = verifyShopifySessionToken(req.headers.authorization, { apiSecret, apiKey, nowSec: nowSec() });
    } catch (err) {
      return sendJson(res, 401, { error: err.message }, cors);
    }

    const rawSessionToken = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    let allowedStaff = false;
    try {
      allowedStaff = Boolean(
        await Promise.resolve(
          authorizeStaffUser({
            shop: session.shop,
            sub: session.sub,
            sessionToken: rawSessionToken,
            requiredPermission: urlPath === '/api/aiboom/quote' ? 'read_products' : 'write_products',
          }),
        ),
      );
    } catch {
      allowedStaff = false;
    }
    if (!allowedStaff) {
      return sendJson(res, 403, { error: 'Staff account is not authorized for this action.' }, cors);
    }

    let body;
    try {
      body = JSON.parse(rawBody.toString('utf8'));
    } catch {
      return sendJson(res, 400, { error: 'Invalid JSON body.' }, cors);
    }

    let creds;
    try {
      creds = await getShopCredentials(session.shop);
    } catch {
      creds = null;
    }
    if (!creds?.shopifyAccessToken || !creds?.aiboomMcpToken) {
      return sendJson(res, 403, { error: 'Shop is missing Shopify Admin token or connected aiboom MCP token.' }, cors);
    }

    try {
      const productGid = validateProductGid(body.productGid);

      if (urlPath === '/api/aiboom/attach') {
        const safeVideoUrl = validateHttpsUrl(body.videoUrl);
        const attachRes = await stageAndAttachVideoToShopifyProduct({
          shopifyGraphqlExecutor,
          stageVideoForShopify,
          shop: session.shop,
          accessToken: creds.shopifyAccessToken,
          productGid,
          videoUrl: safeVideoUrl,
          altText: body.altText || 'AI Product Video Ad by aiboom',
        });
        return sendJson(res, 200, { ok: attachRes.attachedToProduct, ...attachRes }, cors);
      }

      if (urlPath === '/api/aiboom/animate' && !String(body.quoteToken ?? '').trim()) {
        return sendJson(res, 400, { error: 'Confirmed quoteToken is required before starting generation.' }, cors);
      }

      const data = await shopifyGraphqlExecutor({
        shop: session.shop,
        accessToken: creds.shopifyAccessToken,
        query: AUTHORITATIVE_PRODUCT_QUERY,
        variables: { id: productGid },
      });
      const product = data?.product;
      const featuredUrl = product?.featuredMedia?.image?.url || '';
      if (!product || !featuredUrl) {
        return sendJson(res, 400, { error: 'Product not found or missing a featured image.' }, cors);
      }

      const client = createAiboomClient({ apiToken: creds.aiboomMcpToken });

      if (urlPath === '/api/aiboom/quote') {
        const quoted = await client.quoteProductVideo({
          preset: body.preset,
          aspect: body.aspect,
          productImageUrl: featuredUrl,
        });
        return sendJson(res, 200, quoted, cors);
      }

      const result = await client.animateConfirmedProductPhoto({
        quoteToken: body.quoteToken,
        productGid,
        productTitle: product.title,
        productDescription: product.description || '',
        productImageUrl: featuredUrl,
        preset: body.preset,
        style: body.style,
        customNote: body.customNote || '',
      });

      let attachRes = { attachedToProduct: false, mediaStatus: null, attachError: null };
      if (body.attachToProduct !== false) {
        attachRes = await stageAndAttachVideoToShopifyProduct({
          shopifyGraphqlExecutor,
          stageVideoForShopify,
          shop: session.shop,
          accessToken: creds.shopifyAccessToken,
          productGid,
          videoUrl: result.videoUrl,
          altText: `${product.title} — AI Product Video Ad`,
        });
      }

      return sendJson(
        res,
        200,
        {
          ok: true,
          jobId: result.jobId,
          creditsSpent: result.creditsSpent,
          videoUrl: result.videoUrl,
          attachedToProduct: attachRes.attachedToProduct,
          mediaStatus: attachRes.mediaStatus,
          ...(attachRes.attachError ? { attachError: attachRes.attachError } : {}),
        },
        cors,
      );
    } catch (err) {
      const code =
        err instanceof ShopifyAiboomError && Number.isInteger(err.statusCode) && err.statusCode >= 400 && err.statusCode <= 599
          ? err.statusCode
          : 502;
      return sendJson(
        res,
        code,
        {
          error: sanitizeSecret(err?.message || 'Request failed.', creds?.aiboomMcpToken),
          ...(err?.jobId ? { jobId: err.jobId } : {}),
        },
        cors,
      );
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  (async () => {
    const port = Number(process.env.PORT || 8090);
    const databaseUrl = String(process.env.DATABASE_URL || '').trim();
    const storeKey = String(process.env.SHOPIFY_STORE_ENCRYPTION_KEY || '').trim();

    let getShopCredentials;
    let authorizeStaffUser;
    let revokeShopCredentials;
    let onComplianceWebhook;
    let webhookDeduplicator;
    let modeLabel;

    if (databaseUrl) {
      const pgMod = await import('pg');
      const Pool = pgMod.default?.Pool || pgMod.Pool;
      const pool = new Pool({ connectionString: databaseUrl });
      pool.on('error', (err) => {
        console.error('[shopify-aiboom-app] Idle PostgreSQL pool error:', sanitizeSecret(err?.message || String(err)));
      });
      const query = (sql, params) => pool.query(sql, params);
      const shopStore = new PostgresShopStore({ query, encryptionKey: storeKey });
      const pgDedup = new PostgresWebhookDeduplicator({ query });
      await shopStore.init();
      getShopCredentials = (shop) => shopStore.get(shop);
      authorizeStaffUser = ({ shop, sub, sessionToken, requiredPermission }) =>
        verifyShopifyStaffViaOnlineTokenExchange({
          shop,
          sub,
          sessionToken,
          requiredPermission,
          apiKey: process.env.SHOPIFY_API_KEY,
          apiSecret: process.env.SHOPIFY_API_SECRET,
          getShopCredentials,
        });
      revokeShopCredentials = ({ shop, shopId, triggeredAt }) =>
        shopStore.revokeIfCurrent({ shop, shopId, triggeredAt });
      onComplianceWebhook = async ({ shop, shopId, topic, triggeredAt }) => {
        if (topic === 'shop/redact') await shopStore.revokeIfCurrent({ shop, shopId, triggeredAt });
      };
      webhookDeduplicator = pgDedup;
      modeLabel = 'multi-shop ACID PostgreSQL store';
    } else {
      if (String(process.env.NODE_ENV || '').toLowerCase() === 'production') {
        throw new Error(
          'Production mode requires DATABASE_URL + SHOPIFY_STORE_ENCRYPTION_KEY (or programmatic createShopifyAppServer wiring). Single-shop DEV_* vars are blocked in production.',
        );
      }
      const allowedDevShop = String(process.env.DEV_ALLOWED_SHOP || '').trim().toLowerCase();
      const allowedDevStaffSub = String(process.env.DEV_ALLOWED_STAFF_SUB || '').trim();
      const devShopId = parseStrictShopId(process.env.DEV_ALLOWED_SHOP_ID || '1');
      if (!SHOP_DOMAIN_RE.test(allowedDevShop) || !/^\d{1,25}$/.test(allowedDevStaffSub) || !devShopId) {
        throw new Error(
          'Set DATABASE_URL + SHOPIFY_STORE_ENCRYPTION_KEY for production multi-shop PostgreSQL mode, OR DEV_ALLOWED_SHOP + DEV_ALLOWED_STAFF_SUB for local development.',
        );
      }
      const devStore = new EncryptedMemoryShopStore();
      devStore.upsert(allowedDevShop, {
        shopId: devShopId,
        shopifyAccessToken: process.env.DEV_SHOPIFY_ADMIN_TOKEN || '',
        aiboomMcpToken: process.env.DEV_AIBOOM_MCP_TOKEN || '',
        installedAt: Date.now(),
      });
      getShopCredentials = async (shop) => devStore.get(shop);
      authorizeStaffUser = async ({ shop, sub }) => shop === allowedDevShop && sub === allowedDevStaffSub;
      revokeShopCredentials = async ({ shop, shopId, triggeredAt }) =>
        devStore.revokeIfCurrent({ shop, shopId, triggeredAt });
      onComplianceWebhook = async ({ shop, shopId, topic, triggeredAt }) => {
        if (topic === 'shop/redact') devStore.revokeIfCurrent({ shop, shopId, triggeredAt });
      };
      webhookDeduplicator = new MemoryWebhookDeduplicator();
      modeLabel = `local dev shop ${allowedDevShop}`;
    }

    const server = createShopifyAppServer({
      apiKey: process.env.SHOPIFY_API_KEY,
      apiSecret: process.env.SHOPIFY_API_SECRET,
      getShopCredentials,
      authorizeStaffUser,
      revokeShopCredentials,
      onComplianceWebhook,
      webhookDeduplicator,
    });
    server.listen(port, () => {
      console.log(`[shopify-aiboom-app] Listening on port ${port} (${modeLabel})`);
    });
  })().catch((err) => {
    console.error('[shopify-aiboom-app] Startup failed:', err?.message || err);
    process.exit(1);
  });
}
