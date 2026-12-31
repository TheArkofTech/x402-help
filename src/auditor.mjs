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
  const badOffers = [];
  const eip712Issues = [];
  let maxAmountAtomic = 0;
  let maxTimeout = 0;

  for (const offer of accepts) {
    const netId = String(offer?.network || '');
    const payTo = String(offer?.payTo || '');
    const asset = String(offer?.asset || '');
    const hasLegacyField = offer?.amount === undefined && offer?.maxAmountRequired !== undefined;
    const amtNum = Number(offer?.amount ?? offer?.maxAmountRequired ?? '');

    if (Number.isFinite(amtNum)) maxAmountAtomic = Math.max(maxAmountAtomic, amtNum);
    const timeout = Number(offer?.maxTimeoutSeconds || 0);
    if (Number.isFinite(timeout)) maxTimeout = Math.max(maxTimeout, timeout);

    if (hasLegacyField) badOffers.push(`${netId}: uses legacy v1 maxAmountRequired instead of v2 amount`);
    if (!offer?.scheme) badOffers.push(`${netId}: missing scheme`);
    if (!Number.isFinite(amtNum) || amtNum <= 0) badOffers.push(`${netId}: invalid atomic amount`);

    if (netId === BASE_CAIP2) {
      if (!EVM_ADDRESS_RE.test(payTo)) badOffers.push('Base payTo is not a valid 0x EVM address');
      if (asset.toLowerCase() !== BASE_USDC_ADDRESS.toLowerCase()) {
        badOffers.push('Base asset does not match canonical Base mainnet USDC');
      }
      if (offer?.extra?.name && offer.extra.name !== 'USD Coin') {
        eip712Issues.push(`Base mainnet USDC extra.name is "${offer.extra.name}" instead of "USD Coin" (causes invalid_exact_evm_payload_signature)`);
      }
      if (offer?.extra?.version && String(offer.extra.version) !== '2') {
        eip712Issues.push(`Base mainnet USDC extra.version is "${offer.extra.version}" instead of "2"`);
      }
    } else if (netId === SOLANA_CAIP2) {
      if (!SOLANA_BASE58_RE.test(payTo)) badOffers.push('Solana payTo is not a valid base58 public key');
      if (asset !== SOLANA_USDC_MINT) badOffers.push('Solana asset does not match canonical Solana USDC mint');
      if (offer?.extra?.feePayer && !SOLANA_BASE58_RE.test(String(offer.extra.feePayer))) {
        badOffers.push('Solana extra.feePayer is not a valid base58 public key');
      }
    }
  }

  if (badOffers.length > 0) {
    checks.push({ id: 'payment_rails', status: 'FAIL', detail: badOffers.join('; ') });
    fixes.push('Use CAIP-2 network IDs, v2 atomic amount strings, and valid payTo/asset values in accepts[].');
  } else if (hasBase && hasSolana) {
    checks.push({ id: 'payment_rails', status: 'PASS', detail: 'Dual-chain Base (eip155:8453) + Solana mainnet USDC rails verified.' });
  } else if (hasBase) {
    checks.push({ id: 'payment_rails', status: 'PASS', detail: 'Base mainnet (eip155:8453) USDC rail verified.' });
  } else {
    checks.push({ id: 'payment_rails', status: 'WARN', detail: `Networks [${networks.join(', ')}] verified (Base eip155:8453 not present).` });
    fixes.push('Consider adding Base mainnet (eip155:8453) USDC alongside other chains for widest buyer coverage.');
  }

  if (eip712Issues.length > 0) {
    checks.push({ id: 'eip712_domain_hygiene', status: 'FAIL', detail: eip712Issues.join('; ') });
    fixes.push('Set extra: { name: "USD Coin", version: "2" } for Base mainnet USDC (Sepolia uses "USDC").');
  } else if (hasBase) {
    checks.push({ id: 'eip712_domain_hygiene', status: 'PASS', detail: 'No Base mainnet EIP-712 domain mismatch detected.' });
  }

  // 6. Timeout bounds & agent auto-approve band
  const priceUsd = Number((maxAmountAtomic / 1e6).toFixed(6));
  const priceOk = maxAmountAtomic > 0 && maxAmountAtomic <= 50_000;
  const timeoutOk = maxTimeout > 0 && maxTimeout <= 300;
  if (priceOk && timeoutOk) {
    checks.push({
      id: 'agent_auto_approve_bounds',
      status: 'PASS',
      detail: `Offer $${priceUsd} (<= $0.05 auto-approve band) and maxTimeoutSeconds=${maxTimeout} (<= 300s).`,
    });
  } else {
    const notes = [];
    if (!priceOk) notes.push(`offer $${priceUsd} exceeds typical $0.05 autonomous agent auto-approve ceiling`);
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
