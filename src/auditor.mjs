/**
 * Standalone x402 v2 Compliance Auditor & PAYMENT-REQUIRED Header Linter.
 *
 * Performs zero calls to any vendor server:
 *   - `auditPaymentRequiredHeader()` runs 100% offline on a base64 or JSON header.
 *   - `auditEndpointUrl()` sends one unpaid GET request directly to the caller's target URL
 *     with `redirect: 'manual'` and inspects the returned `PAYMENT-REQUIRED` header.
 */
import dns from 'node:dns/promises';
import net from 'node:net';

export const BASE_CAIP2 = 'eip155:8453';
export const BASE_USDC_ADDRESS = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const SOLANA_CAIP2 = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
export const SOLANA_USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
export const SOLANA_USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';

const CANONICAL_6_DEC_STABLECOINS = Object.freeze({
  [BASE_CAIP2]: new Set([
    BASE_USDC_ADDRESS.toLowerCase(),
    '0xfde4c96c8593536e31f229ea8f37b2ada2699bb2', // Base bridged USDT (6 decimals)
  ]),
  [SOLANA_CAIP2]: new Set([
    SOLANA_USDC_MINT,
    SOLANA_USDT_MINT,
  ]),
  'eip155:1': new Set([
    '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', // Ethereum USDC (6 decimals)
    '0xdac17f958d2ee523a2206206994597c13d831ec7', // Ethereum USDT (6 decimals)
  ]),
  'eip155:10': new Set([
    '0x0b2c639c533813f4aa9d7837caf62653d097ff85', // Optimism USDC (6 decimals)
    '0x94b008aa00579c1307b0ef2c499ad98a8ce58e58', // Optimism USDT (6 decimals)
  ]),
  'eip155:137': new Set([
    '0x3c499c542cef5e3811e1192ce70d8cc03d5c3359', // Polygon native USDC (6 decimals)
    '0x2791bca1f2de4661ed88a30c99a7a9449aa84174', // Polygon USDC.e (6 decimals)
    '0xc2132d05d31c914a87c6611c10748aeb04b58e8f', // Polygon USDT (6 decimals)
  ]),
  'eip155:42161': new Set([
    '0xaf88d065e77c8cc2239327c5edb3a432268e5831', // Arbitrum native USDC (6 decimals)
    '0xff970a61a04b1ca14834a4325de4533ebddb5cc8', // Arbitrum USDC.e (6 decimals)
    '0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9', // Arbitrum USDT (6 decimals)
  ]),
  'eip155:43114': new Set([
    '0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e', // Avalanche USDC (6 decimals)
    '0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7', // Avalanche USDT (6 decimals)
  ]),
  'eip155:42220': new Set([
    '0xceba9300f2b948710d2653dd7b07f33a8b32118c', // Celo USDC (6 decimals)
    '0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e', // Celo USDT (6 decimals)
  ]),
  'eip155:84532': new Set([
    '0x036cbd53842c5426634e7929541ec2318f3dcf7e', // Base Sepolia USDC (6 decimals)
  ]),
});

function isCanonical6DecStablecoin(netId, asset) {
  const allowed = CANONICAL_6_DEC_STABLECOINS[netId];
  if (!allowed || !asset) return false;
  const normalized = netId.startsWith('eip155:') ? asset.toLowerCase() : asset;
  return allowed.has(normalized);
}

export const AIOHTTP_MAX_HEADER_BYTES = 8_190;
export const UNDICI_MAX_HEADER_BYTES = 16_384;
export const MAX_AUDIT_HEADER_BYTES = 32_768;

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const SOLANA_BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const PRIVATE_HOST_SUFFIXES = Object.freeze([
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
  '.lan',
  '.localdomain',
]);

export function isPrivateOrReservedIp(ip) {
  let clean = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return true;
  const pct = clean.indexOf('%');
  if (pct !== -1) clean = clean.slice(0, pct);

  const ver = net.isIP(clean);
  if (ver === 4) {
    const parts = clean.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (ver === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (
      clean.startsWith('fc') ||
      clean.startsWith('fd') ||
      clean.startsWith('fe8') ||
      clean.startsWith('fe9') ||
      clean.startsWith('fea') ||
      clean.startsWith('feb') ||
      clean.startsWith('ff')
    ) {
      return true;
    }
    if (clean.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(clean.slice('::ffff:'.length));
    }
    return false;
  }
  return true;
}

export function validatePublicTargetUrl(rawUrl, { allowHttpLocal = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, error: 'invalid_url', detail: 'URL must be a non-empty string' };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 512) {
    return { ok: false, error: 'invalid_url', detail: 'URL exceeds 512 characters' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'invalid_url', detail: 'URL could not be parsed' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'invalid_url', detail: 'Embedded credentials are not allowed' };
  }
  if (allowHttpLocal && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
    return { ok: true, url: parsed.toString(), parsed };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'insecure_protocol', detail: 'Production x402 endpoints must use https://' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { ok: false, error: 'non_standard_port', detail: 'Production x402 endpoints should serve on standard port :443' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || PRIVATE_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return { ok: false, error: 'ssrf_blocked', detail: 'Private or loopback hostnames are blocked unless allowHttpLocal is set' };
  }
  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    return { ok: false, error: 'ssrf_blocked', detail: 'Private, loopback, or reserved IP addresses are blocked' };
  }
  if (!net.isIP(host) && !host.includes('.')) {
    return { ok: false, error: 'ssrf_blocked', detail: 'Hostname must be a public FQDN' };
  }
  return { ok: true, url: parsed.toString(), parsed };
}

function summarizeAudit(checks, fixes, decodedSummary) {
  let score = 100;
  for (const check of checks) {
    if (check.status === 'FAIL') score -= 25;
    else if (check.status === 'WARN') score -= 10;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return {
    score,
    grade,
    checks,
    fixes,
    summary: decodedSummary,
  };
}

/**
 * Audit a raw base64-encoded (or raw JSON) x402 v2 PAYMENT-REQUIRED payload.
 */
export function auditPaymentRequiredHeader(
  headerValue,
  { httpStatus = 402, targetUrl = null, redirectLocation = null, corsExposeHeaders = null } = {},
) {
  const checks = [];
  const fixes = [];

  // 1. Canonical HTTPS :443 and zero redirect
  if (targetUrl) {
    let parsed = null;
    try {
      parsed = new URL(targetUrl);
    } catch {
      /* ignore */
    }
    const cleanPort = !parsed?.port || parsed.port === '443';
    const isHttps = parsed?.protocol === 'https:';
    const hasRedirect = Boolean(redirectLocation) || (httpStatus >= 300 && httpStatus < 400);
    if (isHttps && cleanPort && !hasRedirect) {
      checks.push({ id: 'https_443_no_redirect', status: 'PASS', detail: 'Clean HTTPS :443 endpoint with zero 3xx redirect.' });
    } else {
      const reasons = [];
      if (!isHttps) reasons.push('not HTTPS');
      if (!cleanPort) reasons.push(`non-standard port :${parsed?.port}`);
      if (hasRedirect) reasons.push(`3xx redirect (${redirectLocation || httpStatus}) strips PAYMENT-SIGNATURE on retry`);
      checks.push({ id: 'https_443_no_redirect', status: 'FAIL', detail: reasons.join('; ') });
      fixes.push('Serve paid routes directly on HTTPS :443 without 301/302 redirects so PAYMENT-SIGNATURE survives client retry.');
    }
  }

  // 2. HTTP 402 status
  if (httpStatus === 402) {
    checks.push({ id: 'http_402_status', status: 'PASS', detail: 'Unpaid request returned HTTP 402 Payment Required.' });
  } else {
    checks.push({ id: 'http_402_status', status: 'FAIL', detail: `Expected HTTP 402 on unpaid probe, got HTTP ${httpStatus}.` });
    fixes.push('Return HTTP 402 with a base64-encoded PAYMENT-REQUIRED header on unauthenticated requests.');
  }

  // 3. Base64 decode & safe header wire-size limit (8,190B aiohttp / 16KB undici)
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    checks.push({ id: 'payment_required_header', status: 'FAIL', detail: 'Missing PAYMENT-REQUIRED header.' });
    fixes.push('Emit the x402 v2 PAYMENT-REQUIRED response header (base64 JSON) instead of legacy v1 X-PAYMENT.');
    return summarizeAudit(checks, fixes, null);
  }

  const trimmed = headerValue.trim();
  const wireBytes = Buffer.byteLength(trimmed, 'utf8');
  if (wireBytes <= AIOHTTP_MAX_HEADER_BYTES) {
    checks.push({
      id: 'header_wire_size',
      status: 'PASS',
      detail: `Header size ${wireBytes} bytes (within 8,190B aiohttp and 16KB undici limits).`,
    });
  } else if (wireBytes <= UNDICI_MAX_HEADER_BYTES) {
    checks.push({
      id: 'header_wire_size',
      status: 'WARN',
      detail: `Header size ${wireBytes} bytes exceeds Python aiohttp's 8,190-byte single-header limit.`,
    });
    fixes.push('Trim oversized extensions.bazaar examples so the base64 PAYMENT-REQUIRED header stays under 8,190 bytes.');
  } else {
    checks.push({
      id: 'header_wire_size',
      status: 'FAIL',
      detail: `Header size ${wireBytes} bytes exceeds Node.js undici's 16KB header limit (UND_ERR_HEADERS_OVERFLOW).`,
    });
    fixes.push('Reduce PAYMENT-REQUIRED payload size below 8,190 bytes to prevent undici and aiohttp header overflows.');
  }

  let decoded = null;
  try {
    const rawText = trimmed.startsWith('{') ? trimmed : Buffer.from(trimmed, 'base64').toString('utf8');
    decoded = JSON.parse(rawText);
    checks.push({ id: 'valid_base64_json', status: 'PASS', detail: 'PAYMENT-REQUIRED decoded cleanly to valid JSON.' });
  } catch {
    checks.push({ id: 'valid_base64_json', status: 'FAIL', detail: 'PAYMENT-REQUIRED is not valid base64-encoded JSON.' });
    fixes.push('Base64-encode the JSON PaymentRequired object: Buffer.from(JSON.stringify(obj)).toString("base64").');
    return summarizeAudit(checks, fixes, null);
  }

  // 4. x402Version === 2
  if (decoded?.x402Version === 2) {
    checks.push({ id: 'x402_version_v2', status: 'PASS', detail: 'x402Version === 2 verified.' });
  } else {
    checks.push({
      id: 'x402_version_v2',
      status: 'FAIL',
      detail: `Found x402Version=${JSON.stringify(decoded?.x402Version)}; expected 2.`,
    });
    fixes.push('Upgrade to @x402/core v2 so x402Version is 2 and retries use PAYMENT-SIGNATURE.');
  }

  // 5. Accepts[], CAIP-2 rails, EIP-712 Base mainnet "USD Coin" domain hygiene, Solana feePayer
  const accepts = Array.isArray(decoded?.accepts) ? decoded.accepts : [];
  if (accepts.length === 0) {
    checks.push({ id: 'payment_rails', status: 'FAIL', detail: 'accepts[] array is missing or empty.' });
    fixes.push('Include at least one CAIP-2 payment offer in accepts[].');
    return summarizeAudit(checks, fixes, null);
  }

  const networks = accepts.map((a) => String(a?.network || ''));
  const hasBase = networks.includes(BASE_CAIP2);
  const hasSolana = networks.includes(SOLANA_CAIP2);
  let hasBaseUsdcOffer = false;
  let hasValidBaseUsdc = false;
  let hasValidSolanaUsdc = false;
  const badOffers = [];
  const eip712Issues = [];
  let maxUsd6DecAtomic = 0;
  let pricedUsdOfferCount = 0;
  let maxTimeout = 0;

  for (const offer of accepts) {
    const netId = String(offer?.network || '');
    const payTo = String(offer?.payTo || '');
    const asset = String(offer?.asset || '');
    const hasLegacyField = offer?.amount === undefined && offer?.maxAmountRequired !== undefined;
    const amtNum = Number(offer?.amount ?? offer?.maxAmountRequired ?? '');
    let offerBad = false;

    if (Number.isFinite(amtNum) && amtNum > 0 && isCanonical6DecStablecoin(netId, asset)) {
      maxUsd6DecAtomic = Math.max(maxUsd6DecAtomic, amtNum);
      pricedUsdOfferCount += 1;
    }
    const timeout = Number(offer?.maxTimeoutSeconds || 0);
    if (Number.isFinite(timeout)) maxTimeout = Math.max(maxTimeout, timeout);

    if (hasLegacyField) {
      badOffers.push(`${netId}: uses legacy v1 maxAmountRequired instead of v2 amount`);
      offerBad = true;
    }
    if (!offer?.scheme) {
      badOffers.push(`${netId}: missing scheme`);
      offerBad = true;
    }
    if (!Number.isFinite(amtNum) || amtNum <= 0) {
      badOffers.push(`${netId}: invalid atomic amount`);
      offerBad = true;
    }

    if (netId === BASE_CAIP2) {
      if (!EVM_ADDRESS_RE.test(payTo)) {
        badOffers.push('Base payTo is not a valid 0x EVM address');
        offerBad = true;
      }
      if (!EVM_ADDRESS_RE.test(asset)) {
        badOffers.push('Base asset is not a valid 0x ERC-20 address');
        offerBad = true;
      }
      if (asset.toLowerCase() === BASE_USDC_ADDRESS.toLowerCase()) {
        hasBaseUsdcOffer = true;
        if (!offerBad) hasValidBaseUsdc = true;
        if (offer?.extra?.name && offer.extra.name !== 'USD Coin') {
          eip712Issues.push(`Base mainnet USDC extra.name is "${offer.extra.name}" instead of "USD Coin" (causes invalid_exact_evm_payload_signature)`);
        }
        if (offer?.extra?.version && String(offer.extra.version) !== '2') {
          eip712Issues.push(`Base mainnet USDC extra.version is "${offer.extra.version}" instead of "2"`);
        }
      }
    } else if (netId === SOLANA_CAIP2) {
      if (!SOLANA_BASE58_RE.test(payTo)) {
        badOffers.push('Solana payTo is not a valid base58 public key');
        offerBad = true;
      }
      if (!SOLANA_BASE58_RE.test(asset)) {
        badOffers.push('Solana asset is not a valid base58 SPL mint');
        offerBad = true;
      }
      if (offer?.extra?.feePayer && !SOLANA_BASE58_RE.test(String(offer.extra.feePayer))) {
        badOffers.push('Solana extra.feePayer is not a valid base58 public key');
        offerBad = true;
      }
      if (asset === SOLANA_USDC_MINT && !offerBad) {
        hasValidSolanaUsdc = true;
      }
    }
  }

  if (badOffers.length > 0) {
    checks.push({ id: 'payment_rails', status: 'FAIL', detail: badOffers.join('; ') });
    fixes.push('Use CAIP-2 network IDs, v2 atomic amount strings, and valid payTo/asset values in accepts[].');
  } else if (hasValidBaseUsdc && hasValidSolanaUsdc) {
    checks.push({ id: 'payment_rails', status: 'PASS', detail: 'Dual-chain Base (eip155:8453) + Solana mainnet USDC rails verified.' });
  } else if (hasValidBaseUsdc) {
    checks.push({ id: 'payment_rails', status: 'PASS', detail: 'Base mainnet (eip155:8453) USDC rail verified.' });
  } else if (hasValidSolanaUsdc) {
    checks.push({ id: 'payment_rails', status: 'PASS', detail: 'Solana mainnet USDC rail verified.' });
  } else if (hasBase || hasSolana) {
    const missing = [];
    if (hasBase) missing.push('Base mainnet (eip155:8453) has no canonical USDC offer');
    if (hasSolana) missing.push('Solana mainnet has no canonical USDC offer');
    checks.push({ id: 'payment_rails', status: 'FAIL', detail: missing.join('; ') });
    fixes.push('Include at least one canonical USDC offer on Base (eip155:8453) or Solana mainnet alongside any additional ERC-20/SPL tokens.');
  } else {
    checks.push({ id: 'payment_rails', status: 'WARN', detail: `Networks [${networks.join(', ')}] verified (Base eip155:8453 or Solana mainnet USDC not present).` });
    fixes.push('Consider adding Base mainnet (eip155:8453) or Solana mainnet USDC alongside other chains for widest buyer coverage.');
  }

  if (eip712Issues.length > 0) {
    checks.push({ id: 'eip712_domain_hygiene', status: 'FAIL', detail: eip712Issues.join('; ') });
    fixes.push('Set extra: { name: "USD Coin", version: "2" } for Base mainnet USDC (Sepolia uses "USDC").');
  } else if (hasBaseUsdcOffer) {
    checks.push({ id: 'eip712_domain_hygiene', status: 'PASS', detail: 'No Base mainnet EIP-712 domain mismatch detected.' });
  }

  // 6. Timeout bounds & agent auto-approve band (computed from canonical 6-decimal USDC/USDT offers only)
  const hasUsd6DecPrice = maxUsd6DecAtomic > 0;
  const priceUsd = hasUsd6DecPrice ? Number((maxUsd6DecAtomic / 1e6).toFixed(6)) : null;
  const priceOk = hasUsd6DecPrice ? maxUsd6DecAtomic <= 50_000 : true;
  const timeoutOk = maxTimeout > 0 && maxTimeout <= 300;
  const mixedPriceCue = hasUsd6DecPrice && pricedUsdOfferCount < accepts.length
    ? ` (${pricedUsdOfferCount} of ${accepts.length} offers priced)`
    : '';
  if (priceOk && timeoutOk) {
    const priceDetail = hasUsd6DecPrice
      ? `Offer $${priceUsd}${mixedPriceCue} (<= $0.05 auto-approve band)`
      : 'No recognized USDC/USDT price, dollar check skipped';
    checks.push({
      id: 'agent_auto_approve_bounds',
      status: 'PASS',
      detail: `${priceDetail} and maxTimeoutSeconds=${maxTimeout} (<= 300s).`,
    });
  } else {
    const notes = [];
    if (!priceOk) notes.push(`offer $${priceUsd}${mixedPriceCue} exceeds typical $0.05 autonomous agent auto-approve ceiling`);
    if (!timeoutOk) notes.push(`maxTimeoutSeconds=${maxTimeout} outside 1..300s recommended window`);
    checks.push({ id: 'agent_auto_approve_bounds', status: 'WARN', detail: notes.join('; ') });
    if (!timeoutOk) fixes.push('Set maxTimeoutSeconds between 60 and 300 seconds.');
  }

  // 7. Bazaar discovery extension
  const bazaar = decoded?.extensions?.bazaar;
  const hasBazaar = Boolean(bazaar?.info);
  if (hasBazaar) {
    checks.push({ id: 'bazaar_discovery_extension', status: 'PASS', detail: 'Bazaar discovery extension (extensions.bazaar.info) present.' });
  } else {
    checks.push({ id: 'bazaar_discovery_extension', status: 'WARN', detail: 'Missing extensions.bazaar discovery metadata.' });
    fixes.push('Use declareDiscoveryExtension() from @x402/extensions/bazaar so facilitators can index your route after settlement.');
  }

  // 8. Browser CORS header check (informational WARN only when live probe lacks expose header)
  if (corsExposeHeaders !== null) {
    const lower = String(corsExposeHeaders || '').toLowerCase();
    const exposesReq = lower.includes('payment-required');
    const exposesRes = lower.includes('payment-response');
    if (exposesReq && exposesRes) {
      checks.push({ id: 'browser_cors_headers', status: 'PASS', detail: 'Access-Control-Expose-Headers exposes PAYMENT-REQUIRED and PAYMENT-RESPONSE.' });
    } else {
      checks.push({
        id: 'browser_cors_headers',
        status: 'PASS',
        detail: 'CORS expose headers not advertised (fine for server-to-server APIs; add Access-Control-Expose-Headers for browser clients).',
      });
    }
  }

  return summarizeAudit(checks, fixes, {
    x402Version: decoded?.x402Version ?? null,
    resourceUrl: decoded?.resource?.url ?? null,
    networks,
    priceUsd,
    maxTimeoutSeconds: maxTimeout || null,
    headerBytes: wireBytes,
    hasBazaarExtension: hasBazaar,
    offersCount: accepts.length,
  });
}

/**
 * Send one unpaid GET request directly to a target URL and audit its x402 v2 challenge.
 * Contacts ONLY the target URL supplied by the caller.
 */
export async function auditEndpointUrl(
  rawUrl,
  { fetchImpl = fetch, lookupImpl = dns.lookup, timeoutMs = 8_000, allowHttpLocal = false } = {},
) {
  const valid = validatePublicTargetUrl(rawUrl, { allowHttpLocal });
  if (!valid.ok) {
    return { ok: false, error: valid.error, detail: valid.detail };
  }

  if (!allowHttpLocal && fetchImpl === fetch && !net.isIP(valid.parsed.hostname)) {
    try {
      const records = await lookupImpl(valid.parsed.hostname, { all: true });
      if (!Array.isArray(records) || records.length === 0 || records.some((r) => isPrivateOrReservedIp(r.address))) {
        return { ok: false, error: 'ssrf_blocked', detail: 'Hostname resolved to a private, loopback, or reserved IP address' };
      }
    } catch {
      return { ok: false, error: 'dns_resolution_failed', detail: 'Hostname could not be resolved' };
    }
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();
  const t0 = Date.now();

  try {
    const resp = await fetchImpl(valid.url, {
      method: 'GET',
      redirect: 'manual',
      signal: ctrl.signal,
      headers: {
        Accept: 'application/json, text/plain, */*',
        'User-Agent': 'x402-help-cli/1.0',
      },
    });
    const latencyMs = Date.now() - t0;
    const rawPrHeader = resp.headers.get('payment-required');
    const prHeader = rawPrHeader && rawPrHeader.length <= MAX_AUDIT_HEADER_BYTES ? rawPrHeader : null;
    const legacyV1 = resp.headers.get('x-payment-required') || resp.headers.get('x-payment');
    const location = resp.headers.get('location');
    const corsExpose = resp.headers.get('access-control-expose-headers') || '';
    await resp.body?.cancel?.().catch(() => {});

    const audit = auditPaymentRequiredHeader(prHeader, {
      httpStatus: resp.status,
      targetUrl: valid.url,
      redirectLocation: location,
      corsExposeHeaders: corsExpose,
    });
    if (legacyV1 && !prHeader) {
      audit.fixes.push('Detected legacy v1 header; emit the x402 v2 PAYMENT-REQUIRED header instead.');
    }
    return {
      ok: true,
      url: valid.url,
      httpStatus: resp.status,
      latencyMs,
      ...audit,
    };
  } catch (err) {
    return {
      ok: false,
      url: valid.url,
      error: err?.name === 'AbortError' ? 'timeout' : 'network_error',
      detail: err?.message || 'Request failed',
    };
  } finally {
    clearTimeout(timer);
  }
}
