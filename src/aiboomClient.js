import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';

export const DEFAULT_MCP_URL = 'https://aiboom.ai/mcp';
export const AIBOOM_SHOPIFY_UTM_URL = 'https://aiboom.ai/?utm_source=shopify&utm_medium=app';
export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const TRUSTED_AIBOOM_HOSTS = new Set(['aiboom.ai', 'getaireels.com']);
export const USER_AGENT = 'shopify-aiboom-app/1.0.0 (+https://aiboom.ai)';

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);
const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.home.arpa'];

const TERMINAL_DONE = new Set(['done', 'completed', 'succeeded']);
const TERMINAL_FAILED = new Set(['failed', 'error', 'canceled', 'cancelled']);
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

/**
 * Curated presets (3 video models across 5 configurations).
 * Web Club USD values are published reference rates from https://aiboom.ai/prices.json (2026-12-15);
 * actual MCP executions bill in aiboom credits returned by `quote.credits` and `creditsSpent`.
 */
export const SHOPIFY_VIDEO_PRESETS = Object.freeze({
  vivix_720p_5s: {
    id: 'vivix_720p_5s',
    modelId: 'vivix_w12',
    label: 'Vivix W1.2 (5s · 720p + Product Photo)',
    seconds: 5,
    resolution: '720p',
    webClubRefUsd: 0.108,
    webPaygRefUsd: 0.176,
    webPriceRefLabel: 'Web Club ref $0.11 / PAYG $0.176',
  },
  vivix_1080p_5s: {
    id: 'vivix_1080p_5s',
    modelId: 'vivix_w12',
    label: 'Vivix W1.2 (5s · 1080p + Product Photo)',
    seconds: 5,
    resolution: '1080p',
    webClubRefUsd: 0.1755,
    webPaygRefUsd: 0.286,
    webPriceRefLabel: 'Web Club ref $0.18 / PAYG $0.29',
  },
  kling45_480p_3s: {
    id: 'kling45_480p_3s',
    modelId: 'kling45',
    label: 'Kling 4.5 Preview (3s · 480p)',
    seconds: 3,
    resolution: '480p',
    webClubRefUsd: 0.19845,
    webPaygRefUsd: 0.3234,
    webPriceRefLabel: 'Web Club ref $0.20 / PAYG $0.32',
  },
  kling45_480p_5s: {
    id: 'kling45_480p_5s',
    modelId: 'kling45',
    label: 'Kling 4.5 Preview (5s · 480p)',
    seconds: 5,
    resolution: '480p',
    webClubRefUsd: 0.33075,
    webPaygRefUsd: 0.539,
    webPriceRefLabel: 'Web Club ref $0.33 / PAYG $0.54',
  },
  happywan_720p_5s: {
    id: 'happywan_720p_5s',
    modelId: 'happywan',
    label: 'HappyWan (5s · 720p)',
    seconds: 5,
    resolution: '720p',
    webClubRefUsd: 0.675,
    webPaygRefUsd: 1.1,
    webPriceRefLabel: 'Web Club ref $0.68 / PAYG $1.10',
  },
});

const STYLE_DIRECTIONS = Object.freeze({
  studio_orbit: 'Smooth 360-degree commercial tabletop orbit around the exact product, crisp softbox reflections, stable silhouette and label fidelity, clean studio backdrop.',
  macro_reveal: 'Slow macro tracking shot gliding across product material details and contours, subtle key-light sweep, zero distortion of product shape or branding.',
  lifestyle_table: 'Natural handheld social video motion, soft daylight shadows shifting gently across a modern minimalist surface, authentic e-commerce showcase.',
  ad_hook: 'Attention-grabbing smooth push-in reveal on the product centerpiece with crisp depth of field, ready for TikTok and Instagram Reels ad hook.',
});

export class ShopifyAiboomError extends Error {
  constructor(message, opts = {}) {
    super(message);
    this.name = 'ShopifyAiboomError';
    this.code = opts.code;
    this.statusCode = opts.statusCode;
    this.retryAfterSec = opts.retryAfterSec;
    this.jobId = opts.jobId;
    this.refunded = opts.refunded;
  }
}

export function isValidPositiveCredits(val) {
  return typeof val === 'number' && Number.isFinite(val) && val > 0;
}

export function sanitizeSecret(text, token = null) {
  let out = String(text ?? '').trim();
  if (token) out = out.split(token).join('[REDACTED]');
  out = out.replace(/mcp_[0-9a-fA-F]{12,}/g, '[REDACTED_TOKEN]');
  out = out.replace(/shpat_[0-9a-zA-Z_-]{12,}/g, '[REDACTED_SHOPIFY_TOKEN]');
  out = out.replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
  return out;
}

function isPrivateIpv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return false;
  const parts = match.slice(1).map((n) => Number(n));
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(rawHost) {
  const host = String(rawHost || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!host.includes(':')) return false;
  const clean = host.split('%')[0];
  if (clean === '::' || clean === '::1') return true;
  const v4Dotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(clean);
  if (v4Dotted) return isPrivateIpv4(v4Dotted[1]);
  const v4Hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(clean);
  if (v4Hex) {
    const hi = parseInt(v4Hex[1], 16);
    const lo = parseInt(v4Hex[2], 16);
    const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isPrivateIpv4(dotted);
  }
  if (/^(fc|fd)[0-9a-f]{2}:/.test(clean)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(clean)) return true;
  if (/^ff[0-9a-f]{2}:/.test(clean)) return true;
  if (/^64:ff9b:/.test(clean)) return true;
  return false;
}

export function isPublicIp(ip) {
  const clean = String(ip || '').replace(/^\[|\]$/g, '').split('%')[0];
  const ver = net.isIP(clean);
  if (ver === 4) return !isPrivateIpv4(clean);
  if (ver === 6) return !isPrivateIpv6(clean);
  return false;
}

export function validateHttpsUrl(rawUrl, { allowedHosts = null } = {}) {
  if (typeof rawUrl !== 'string') {
    throw new ShopifyAiboomError('URL must be a string.', { code: 'invalid_url' });
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    throw new ShopifyAiboomError('Invalid URL: contains whitespace or control characters.', { code: 'invalid_url' });
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new ShopifyAiboomError('Invalid URL format.', { code: 'invalid_url' });
  }
  if (parsed.protocol !== 'https:') {
    throw new ShopifyAiboomError(`Only https:// URLs are allowed (got ${parsed.protocol}).`, { code: 'insecure_url' });
  }
  if (parsed.username || parsed.password) {
    throw new ShopifyAiboomError('URLs with embedded credentials are not allowed.', { code: 'insecure_url' });
  }
  if (parsed.port && parsed.port !== '443') {
    throw new ShopifyAiboomError(`Non-standard HTTPS port is not allowed: ${parsed.port}`, { code: 'insecure_url' });
  }
  const host = parsed.hostname.replace(/\.$/, '').toLowerCase();
  if (!host) {
    throw new ShopifyAiboomError('URL is missing a hostname.', { code: 'invalid_url' });
  }
  if (allowedHosts && !allowedHosts.has(host)) {
    throw new ShopifyAiboomError(`Untrusted host '${host}'.`, { code: 'untrusted_host' });
  }
  if (
    BLOCKED_HOSTS.has(host) ||
    BLOCKED_SUFFIXES.some((sfx) => host.endsWith(sfx)) ||
    isPrivateIpv4(host) ||
    isPrivateIpv6(host)
  ) {
    throw new ShopifyAiboomError(`Blocked internal or non-public URL host: ${host}`, { code: 'blocked_host' });
  }
  return trimmed;
}

export function validateProductGid(productGid) {
  const gid = String(productGid ?? '').trim();
  if (!/^gid:\/\/shopify\/Product\/\d+$/.test(gid)) {
    throw new ShopifyAiboomError('Invalid Shopify product GID (expected gid://shopify/Product/<digits>).', { code: 'bad_gid', statusCode: 400 });
  }
  return gid;
}

export async function resolvePublicHost(rawUrl, { allowedHosts = null, resolver = null } = {}) {
  const safeUrl = validateHttpsUrl(rawUrl, { allowedHosts });
  const parsed = new URL(safeUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();

  if (net.isIP(host)) {
    if (!isPublicIp(host)) throw new ShopifyAiboomError('Blocked non-public IP address.', { code: 'blocked_host' });
    return { url: safeUrl, parsed, hostname: host, address: host, family: net.isIP(host), addresses: [{ address: host, family: net.isIP(host) }] };
  }

  let records;
  try {
    records = resolver ? await resolver(host) : await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new ShopifyAiboomError(`Could not resolve host '${host}'.`, { code: 'dns_error' });
  }

  const list = (Array.isArray(records) ? records : [records])
    .map((r) => (typeof r === 'string' ? { address: r, family: net.isIP(r) } : { address: r?.address, family: r?.family || net.isIP(r?.address || '') }))
    .filter((r) => r && typeof r.address === 'string' && r.family);

  if (!list.length) throw new ShopifyAiboomError(`Host '${host}' resolved to no IP addresses.`, { code: 'dns_error' });
  for (const rec of list) {
    if (!isPublicIp(rec.address)) {
      throw new ShopifyAiboomError(`Blocked host '${host}' resolving to a non-public IP.`, { code: 'blocked_host' });
    }
  }
  return {
    url: safeUrl,
    parsed,
    hostname: host,
    address: list[0].address,
    family: list[0].family,
    addresses: list,
  };
}

/**
 * Node 20+ compliant lookup helper honoring both `{ all: true }` and scalar callback signatures.
 */
export function makePinnedLookup(resolved) {
  return (_hostname, opts, cb) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const options = typeof opts === 'object' && opts !== null ? opts : {};
    if (options.all) {
      const list = Array.isArray(resolved.addresses) && resolved.addresses.length > 0
        ? resolved.addresses
        : [{ address: resolved.address, family: resolved.family }];
      callback(null, list);
      return;
    }
    callback(null, resolved.address, resolved.family);
  };
}

export function getHeaderCaseInsensitive(headers, name) {
  if (!headers) return undefined;
  const target = String(name).toLowerCase();
  if (typeof headers.get === 'function') {
    const val = headers.get(name) ?? headers.get(target);
    return val === null ? undefined : val;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

export function parseMcpResponseBody(rawBody, headers, expectedId = null) {
  const selectMessage = (items) => {
    const objs = items.filter((m) => m && typeof m === 'object' && !Array.isArray(m));
    if (objs.length === 0) return null;
    if (expectedId !== null && expectedId !== undefined) {
      const exact = objs.find((m) => m.id === expectedId);
      if (exact) return exact;
      return { __idMismatch: true };
    }
    const errMsg = objs.find((m) => m.error !== undefined && m.error !== null);
    if (errMsg) return errMsg;
    return objs[objs.length - 1];
  };

  if (Array.isArray(rawBody)) {
    return selectMessage(rawBody);
  }
  if (rawBody !== null && typeof rawBody === 'object') {
    if (expectedId !== null && expectedId !== undefined && rawBody.id !== expectedId) {
      return { __idMismatch: true };
    }
    return rawBody;
  }
  const text = typeof rawBody === 'string' ? rawBody : '';
  const contentType = String(getHeaderCaseInsensitive(headers, 'content-type') || '').toLowerCase();
  if (contentType.includes('text/event-stream') || /^\s*(event:|data:)/m.test(text)) {
    const messages = [];
    for (const block of text.replace(/\r\n/g, '\n').split(/\n\n+/)) {
      const dataLines = [];
      for (const line of block.split('\n')) {
        if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
      }
      if (dataLines.length === 0) continue;
      const joined = dataLines.join('\n').trim();
      if (!joined || joined === '[DONE]') continue;
      try {
        const parsed = JSON.parse(joined);
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item && typeof item === 'object' && !Array.isArray(item)) messages.push(item);
          }
        } else if (parsed && typeof parsed === 'object') {
          messages.push(parsed);
        }
      } catch {
        // Ignore non-JSON SSE control frames
      }
    }
    if (messages.length > 0) return selectMessage(messages);
  }
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return selectMessage(parsed);
    if (parsed && typeof parsed === 'object' && expectedId !== null && expectedId !== undefined && parsed.id !== expectedId) {
      return { __idMismatch: true };
    }
    return parsed;
  } catch {
    return text;
  }
}

export async function pinnedHttpsExecutor(req, { allowedHosts = null, resolver = null } = {}) {
  const resolved = await resolvePublicHost(req.url, { allowedHosts, resolver });
  const payload = req.body !== undefined ? JSON.stringify(req.body) : null;
  const headers = { ...(req.headers || {}) };
  if (payload !== null && !headers['Content-Length'] && !headers['content-length']) {
    headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
  }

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

    const request = https.request(
      {
        hostname: resolved.hostname,
        port: 443,
        path: `${resolved.parsed.pathname}${resolved.parsed.search}`,
        method: req.method || 'GET',
        headers,
        servername: resolved.hostname,
        lookup: makePinnedLookup(resolved),
        timeout: req.timeoutMs ?? 30_000,
      },
      (res) => {
        res.on('error', (err) => doneReject(new ShopifyAiboomError(err?.message || 'Response stream error.', { code: 'network_error' })));
        res.on('aborted', () => doneReject(new ShopifyAiboomError('Response stream aborted before completion.', { code: 'network_error' })));
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          doneReject(new ShopifyAiboomError(`Blocked redirect (HTTP ${res.statusCode}).`, { code: 'redirect_blocked', statusCode: res.statusCode }));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_RESPONSE_BYTES) {
            request.destroy();
            doneReject(new ShopifyAiboomError('Response exceeded maximum allowed size.', { code: 'response_too_large' }));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const contentType = String(res.headers?.['content-type'] || '').toLowerCase();
          let body = text;
          if (!contentType.includes('text/event-stream')) {
            try {
              body = JSON.parse(text);
            } catch {
              // Keep raw text for SSE or diagnostics
            }
          }
          doneResolve({ statusCode: res.statusCode || 0, headers: res.headers || {}, body });
        });
      },
    );
    request.on('timeout', () => {
      request.destroy();
      doneReject(new ShopifyAiboomError('Request timed out.', { code: 'timeout' }));
    });
    request.on('error', (err) => doneReject(new ShopifyAiboomError(err.message || 'Network error.', { code: 'network_error' })));
    if (payload !== null) request.write(payload);
    request.end();
  });
}

function stripHtmlAndControl(text, maxLen) {
  return String(text ?? '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function buildProductAdPrompt({
  productTitle,
  productDescription = '',
  style = 'studio_orbit',
  customNote = '',
} = {}) {
  const title = stripHtmlAndControl(productTitle, 140);
  if (!title) {
    throw new ShopifyAiboomError('productTitle is required to build a product ad prompt.', { code: 'bad_input', statusCode: 400 });
  }
  const desc = stripHtmlAndControl(productDescription, 300);
  const note = stripHtmlAndControl(customNote, 300);
  const direction = STYLE_DIRECTIONS[style] || STYLE_DIRECTIONS.studio_orbit;

  const parts = [
    `Commercial product video advertisement for "${title}".`,
    desc ? `Key details: ${desc}.` : null,
    direction,
    note ? `Additional direction: ${note}.` : null,
    'Preserve the exact product appearance, proportions, colors, and branding from the reference photo.',
  ].filter(Boolean);

  return parts.join(' ').slice(0, 2400);
}

/**
 * Builds Shopify Admin GraphQL `stagedUploadsCreate` mutation for VIDEO (required before productCreateMedia).
 */
export function buildShopifyStagedUploadMutation({ filename = 'aiboom-product-ad.mp4', mimeType = 'video/mp4', fileSize } = {}) {
  const sizeNum = Number(fileSize);
  if (!Number.isInteger(sizeNum) || sizeNum <= 0) {
    throw new ShopifyAiboomError('Valid positive fileSize is required for Shopify staged upload.', { code: 'bad_file_size', statusCode: 400 });
  }
  const safeName = String(filename || 'aiboom-product-ad.mp4').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 80) || 'aiboom-product-ad.mp4';
  return {
    query: `mutation StagedUploadsCreateVideo($input: [StagedUploadInput!]!) {
  stagedUploadsCreate(input: $input) {
    stagedTargets {
      url
      resourceUrl
      parameters {
        name
        value
      }
    }
    userErrors {
      field
      message
    }
  }
}`,
    variables: {
      input: [
        {
          filename: safeName,
          mimeType,
          httpMethod: 'POST',
          resource: 'VIDEO',
          fileSize: String(sizeNum),
        },
      ],
    },
  };
}

/**
 * Builds Shopify Admin GraphQL `productCreateMedia` payload using a Shopify staged upload `resourceUrl`.
 */
export function buildShopifyProductMediaMutation({ productGid, resourceUrl, videoUrl, altText = 'AI Product Video Ad by aiboom' } = {}) {
  const gid = validateProductGid(productGid);
  const safeSource = validateHttpsUrl(resourceUrl || videoUrl);
  const cleanAlt = stripHtmlAndControl(altText, 250) || 'AI Product Video Ad';

  return {
    query: `mutation ProductCreateVideoMedia($productId: ID!, $media: [CreateMediaInput!]!) {
  productCreateMedia(productId: $productId, media: $media) {
    media {
      id
      alt
      mediaContentType
      status
    }
    mediaUserErrors {
      field
      message
    }
  }
}`,
    variables: {
      productId: gid,
      media: [
        {
          alt: cleanAlt,
          mediaContentType: 'VIDEO',
          originalSource: safeSource,
        },
      ],
    },
  };
}

function unwrapMcpResult(result, token) {
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw new ShopifyAiboomError('Unexpected MCP response shape.', { code: 'bad_response' });
  }
  if (result.isError === true) {
    const text = Array.isArray(result.content) && typeof result.content[0]?.text === 'string'
      ? result.content[0].text
      : 'MCP tool returned an error.';
    throw new ShopifyAiboomError(sanitizeSecret(text, token), { code: 'tool_error' });
  }
  if (result.structuredContent && typeof result.structuredContent === 'object') return result.structuredContent;
  if (Array.isArray(result.content) && result.content[0]?.type === 'text') {
    try {
      const parsed = JSON.parse(result.content[0].text);
      if (parsed && typeof parsed === 'object') return parsed;
    } catch {
      // Fall through
    }
  }
  return result;
}

function extractVideoUrl(statusPayload) {
  for (const key of ['urls', 'resultUrls']) {
    if (Array.isArray(statusPayload[key]) && typeof statusPayload[key][0] === 'string') {
      return validateHttpsUrl(statusPayload[key][0]);
    }
  }
  for (const key of ['signedUrl', 'resultUrl', 'url']) {
    if (typeof statusPayload[key] === 'string' && statusPayload[key].trim()) {
      return validateHttpsUrl(statusPayload[key].trim());
    }
  }
  return null;
}

export class AiboomShopifyClient {
  #token;
  #httpExecutor;
  #sleep;
  #now;
  #rpcId = 0;
  #initialized = false;
  #sessionId = null;
  #skipInitialize;

  constructor({
    apiToken,
    mcpUrl = DEFAULT_MCP_URL,
    httpExecutor = null,
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
    now = () => Date.now(),
    skipInitialize = false,
  }) {
    const cleanToken = String(apiToken ?? '').trim();
    if (!cleanToken || cleanToken.length < 16 || /[\u0000-\u001f\u007f\s]/.test(cleanToken)) {
      throw new ShopifyAiboomError(`Missing or invalid aiboom MCP token. Create one at ${AIBOOM_SHOPIFY_UTM_URL}#mcp`, {
        code: 'invalid_token_format',
        statusCode: 401,
      });
    }
    this.#token = cleanToken;
    this.mcpUrl = validateHttpsUrl(mcpUrl, { allowedHosts: TRUSTED_AIBOOM_HOSTS });
    this.#httpExecutor = httpExecutor || ((req) => pinnedHttpsExecutor(req, { allowedHosts: TRUSTED_AIBOOM_HOSTS }));
    this.#sleep = sleep;
    this.#now = now;
    this.#skipInitialize = Boolean(skipInitialize);
  }

  async #rpc(method, params, { includeProtocolHeader = true, isNotification = false } = {}) {
    if (!isNotification) this.#rpcId += 1;
    const reqId = isNotification ? null : this.#rpcId;
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${this.#token}`,
      'User-Agent': USER_AGENT,
    };
    if (includeProtocolHeader) headers['MCP-Protocol-Version'] = MCP_PROTOCOL_VERSION;
    const sentSessionId = this.#sessionId;
    if (sentSessionId) headers['Mcp-Session-Id'] = sentSessionId;

    const reqBody = isNotification
      ? { jsonrpc: '2.0', method, ...(params ? { params } : {}) }
      : { jsonrpc: '2.0', id: reqId, method, params };

    let resp;
    try {
      resp = await this.#httpExecutor({
        method: 'POST',
        url: this.mcpUrl,
        headers,
        body: reqBody,
        timeoutMs: 30_000,
      });
    } catch (err) {
      if (err instanceof ShopifyAiboomError) throw err;
      throw new ShopifyAiboomError(`Network error: ${sanitizeSecret(err?.message || String(err), this.#token)}`, {
        code: 'network_error',
      });
    }

    if (resp.statusCode === 404 && sentSessionId) {
      this.#sessionId = null;
      this.#initialized = false;
      throw new ShopifyAiboomError('MCP session expired (HTTP 404).', { code: 'session_expired', statusCode: 404 });
    }

    const returnedSession = getHeaderCaseInsensitive(resp.headers, 'mcp-session-id');
    if (typeof returnedSession === 'string' && returnedSession.trim()) {
      this.#sessionId = returnedSession.trim();
    }

    if (isNotification && (resp.statusCode === 202 || resp.statusCode === 204)) {
      return null;
    }

    const body = parseMcpResponseBody(resp.body, resp.headers, reqId);

    if (resp.statusCode < 200 || resp.statusCode >= 300 || body?.error) {
      const msg = sanitizeSecret(body?.error?.message || body?.error || `HTTP ${resp.statusCode}`, this.#token);
      const code = body?.error?.data?.code || body?.code || undefined;
      const raHeader = getHeaderCaseInsensitive(resp.headers, 'retry-after');
      const retryAfterSec = raHeader && /^\d+$/.test(String(raHeader).trim()) ? Number(String(raHeader).trim()) : undefined;
      const errStatus = resp.statusCode >= 400 && resp.statusCode <= 599 ? resp.statusCode : 502;
      throw new ShopifyAiboomError(msg, { code, statusCode: errStatus, retryAfterSec });
    }
    if (isNotification) return null;
    if (!body || typeof body !== 'object' || body.__idMismatch) {
      throw new ShopifyAiboomError('Invalid or mismatched JSON-RPC response id from aiboom MCP.', { code: 'bad_response', statusCode: 502 });
    }
    return body.result;
  }

  async initialize() {
    if (this.#initialized || this.#skipInitialize) return;
    try {
      await this.#rpc(
        'initialize',
        {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'shopify-aiboom-app', version: '1.0.0' },
        },
        { includeProtocolHeader: false },
      );
      await this.#rpc('notifications/initialized', undefined, { includeProtocolHeader: true, isNotification: true });
      this.#initialized = true;
    } catch (err) {
      this.#initialized = false;
      this.#sessionId = null;
      throw err;
    }
  }

  async callTool(name, args = {}) {
    try {
      await this.initialize();
      const res = await this.#rpc('tools/call', { name, arguments: args });
      return unwrapMcpResult(res, this.#token);
    } catch (err) {
      if (err instanceof ShopifyAiboomError && err.code === 'session_expired' && !this.#skipInitialize) {
        await this.initialize();
        const res = await this.#rpc('tools/call', { name, arguments: args });
        return unwrapMcpResult(res, this.#token);
      }
      throw err;
    }
  }

  resolvePreset(presetKey = 'vivix_720p_5s') {
    const preset = SHOPIFY_VIDEO_PRESETS[presetKey];
    if (!preset) {
      throw new ShopifyAiboomError(`Unknown preset '${presetKey}'.`, { code: 'bad_preset', statusCode: 400 });
    }
    return preset;
  }

  /**
   * Step 1: Request exact server-signed MCP credit quote (binds refCount: 1).
   */
  async quoteProductVideo({ preset = 'vivix_720p_5s', aspect = '9:16', productImageUrl }) {
    const p = this.resolvePreset(preset);
    const safeImage = validateHttpsUrl(productImageUrl);
    const cleanAspect = ['9:16', '1:1', '16:9', '4:3', '3:4'].includes(aspect) ? aspect : '9:16';

    const q = await this.callTool('quote', {
      modelId: p.modelId,
      seconds: p.seconds,
      resolution: p.resolution,
      aspect: cleanAspect,
      refCount: 1,
    });

    if (!q.quoteToken || !isValidPositiveCredits(q.credits)) {
      throw new ShopifyAiboomError('aiboom MCP quote returned an invalid credit amount or missing quoteToken.', { code: 'bad_response' });
    }

    return {
      quoteId: q.quoteId,
      quoteToken: q.quoteToken,
      credits: q.credits,
      expiresInSec: q.expiresInSec,
      modelId: q.modelId || p.modelId,
      preset: p.id,
      webPriceRefLabel: p.webPriceRefLabel,
      productImageUrl: safeImage,
    };
  }

  /**
   * Step 2: Execute an ALREADY CONFIRMED quoteToken (never silently re-quotes!).
   * Validates productGid BEFORE calling start, and retries transient 429/5xx errors during status polling.
   */
  async animateConfirmedProductPhoto({
    quoteToken,
    productGid = null,
    productTitle,
    productDescription = '',
    productImageUrl,
    preset = 'vivix_720p_5s',
    style = 'studio_orbit',
    customNote = '',
    pollIntervalMs = 3000,
    timeoutMs = 300_000,
  }) {
    const cleanQuote = String(quoteToken ?? '').trim();
    if (!cleanQuote) {
      throw new ShopifyAiboomError('Confirmed quoteToken is required before starting generation.', {
        code: 'missing_quote_token',
        statusCode: 400,
      });
    }
    const p = this.resolvePreset(preset);
    const validatedGid = productGid ? validateProductGid(productGid) : null;
    const safeImage = validateHttpsUrl(productImageUrl);
    const prompt = buildProductAdPrompt({ productTitle, productDescription, style, customNote });

    const started = await this.callTool('start', {
      quoteToken: cleanQuote,
      prompt,
      imageUrls: [safeImage],
    });
    const jobId = started.jobId || started.taskId;
    if (!jobId) {
      throw new ShopifyAiboomError('aiboom MCP start did not return jobId.', { code: 'bad_response' });
    }

    const deadline = this.#now() + Math.max(5000, timeoutMs);
    const interval = Math.max(500, pollIntervalMs);
    let transientErrors = 0;
    let finalPayload;

    while (true) {
      let status;
      try {
        status = await this.callTool('status', { jobId });
        transientErrors = 0;
      } catch (err) {
        if (err instanceof ShopifyAiboomError && err.statusCode === 429) {
          const remaining = deadline - this.#now();
          if (remaining <= 0) {
            throw new ShopifyAiboomError(`Timed out while rate-limited polling job ${jobId}.`, { code: 'timeout', jobId });
          }
          await this.#sleep(Math.min((err.retryAfterSec ?? 10) * 1000, remaining));
          continue;
        }
        if (err instanceof ShopifyAiboomError && err.statusCode >= 400 && err.statusCode < 500) {
          throw new ShopifyAiboomError(err.message, { code: err.code, statusCode: err.statusCode, jobId });
        }
        transientErrors += 1;
        const remaining = deadline - this.#now();
        if (transientErrors > 3 || remaining <= 0) {
          throw new ShopifyAiboomError(
            `Failed polling job ${jobId}: ${sanitizeSecret(err?.message || 'network_error', this.#token)}`,
            { code: err?.code || 'poll_failed', jobId },
          );
        }
        await this.#sleep(Math.min(interval * transientErrors, remaining));
        continue;
      }

      const state = String(status.status || '').trim().toLowerCase();
      if (TERMINAL_DONE.has(state)) {
        finalPayload = status;
        break;
      }
      if (TERMINAL_FAILED.has(state)) {
        const refunded = Boolean(status.refunded);
        throw new ShopifyAiboomError(
          `Product video failed: ${sanitizeSecret(status.error || 'Unknown error', this.#token)}.${refunded ? ' Credits refunded.' : ''}`,
          { code: status.errorCode || 'job_failed', jobId, refunded },
        );
      }
      const remaining = deadline - this.#now();
      if (remaining <= 0) {
        throw new ShopifyAiboomError(`Timed out waiting for job ${jobId}.`, { code: 'timeout', jobId });
      }
      await this.#sleep(Math.min(interval, remaining));
    }

    const videoUrl = extractVideoUrl(finalPayload);
    if (!videoUrl) {
      throw new ShopifyAiboomError(`Job ${jobId} completed without a valid HTTPS video URL.`, { code: 'missing_media', jobId });
    }

    const mediaMutation = validatedGid
      ? buildShopifyProductMediaMutation({
          productGid: validatedGid,
          videoUrl,
          altText: `${productTitle} — AI Product Video Ad`,
        })
      : null;

    return {
      jobId,
      preset: p.id,
      modelId: p.modelId,
      creditsSpent: started.creditsSpent ?? null,
      webPriceRefLabel: p.webPriceRefLabel,
      videoUrl,
      mediaMutation,
    };
  }
}
