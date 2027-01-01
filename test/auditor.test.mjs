import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BASE_CAIP2,
  BASE_USDC_ADDRESS,
  SOLANA_CAIP2,
  SOLANA_USDC_MINT,
  SOLANA_USDT_MINT,
  auditEndpointUrl,
  auditPaymentRequiredHeader,
  renderBadgeSvg,
  validatePublicTargetUrl,
} from '../src/index.mjs';

function makeValidChallenge(overrides = {}) {
  const payload = {
    x402Version: 2,
    resource: { url: 'https://api.example.com/v1/quote', description: 'Live quote' },
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '10000',
        asset: BASE_USDC_ADDRESS,
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '10000',
        asset: SOLANA_USDC_MINT,
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
        extra: { feePayer: '2wKupLR9q6wXYppw8Gr2NvWxKBUqm4PPJKkQfoxHDBg4' },
      },
    ],
    extensions: {
      bazaar: {
        info: { input: { type: 'http', method: 'GET' }, output: { type: 'json' } },
        schema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
      },
    },
    ...overrides,
  };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

test('grades a valid dual-chain v2 PAYMENT-REQUIRED challenge A (100)', () => {
  const res = auditPaymentRequiredHeader(makeValidChallenge(), {
    httpStatus: 402,
    targetUrl: 'https://api.example.com/v1/quote',
  });
  assert.equal(res.grade, 'A');
  assert.equal(res.score, 100);
  assert.equal(res.fixes.length, 0);
});

test('flags Base mainnet EIP-712 "USDC" Sepolia copy-paste mismatch', () => {
  const bad = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '10000',
        asset: BASE_USDC_ADDRESS,
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'USDC', version: '2' },
      },
    ],
  });
  const res = auditPaymentRequiredHeader(bad, { httpStatus: 402 });
  const check = res.checks.find((c) => c.id === 'eip712_domain_hygiene');
  assert.equal(check?.status, 'FAIL');
});

test('warns when PAYMENT-REQUIRED exceeds 8,190-byte aiohttp single-header cap', () => {
  const bloated = makeValidChallenge({
    extensions: {
      bazaar: {
        info: { note: 'x'.repeat(7000) },
      },
    },
  });
  const res = auditPaymentRequiredHeader(bloated, { httpStatus: 402 });
  const check = res.checks.find((c) => c.id === 'header_wire_size');
  assert.equal(check?.status, 'WARN');
});

test('blocks private, loopback, and non-443 targets by default', () => {
  assert.equal(validatePublicTargetUrl('http://127.0.0.1:4021/test').ok, false);
  assert.equal(validatePublicTargetUrl('https://169.254.169.254/latest').ok, false);
  assert.equal(validatePublicTargetUrl('https://localhost/test').ok, false);
  assert.equal(validatePublicTargetUrl('https://api.example.com:8443/test').ok, false);
  assert.equal(validatePublicTargetUrl('https://api.example.com/test').ok, true);
});

test('auditEndpointUrl reads payment-required header directly from mocked endpoint', async () => {
  const headerB64 = makeValidChallenge();
  const mockFetch = async () => ({
    status: 402,
    headers: new Headers({
      'payment-required': headerB64,
      'access-control-expose-headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
    }),
    body: { cancel: async () => {} },
  });
  const res = await auditEndpointUrl('https://api.example.com/v1/quote', { fetchImpl: mockFetch });
  assert.equal(res.ok, true);
  assert.equal(res.grade, 'A');
  assert.equal(res.score, 100);
});

test('renderBadgeSvg produces escaped Grade A SVG', () => {
  const svg = renderBadgeSvg({ grade: 'A', score: 100 });
  assert.match(svg, /^<svg /);
  assert.match(svg, /Grade A \(100\)/);
  assert.match(svg, /x402 v2/);
});

test('passes multi-asset Base USDC + cbBTC + WETH as Grade A (100)', () => {
  const challenge = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '10000',
        asset: BASE_USDC_ADDRESS,
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '15',
        asset: '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf',
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'Coinbase Wrapped BTC', version: '2' },
      },
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '5000000000000',
        asset: '0x4200000000000000000000000000000000000006',
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
      },
    ],
  });
  const res = auditPaymentRequiredHeader(challenge, {
    httpStatus: 402,
    targetUrl: 'https://api.example.com/v1/quote',
  });
  assert.equal(res.grade, 'A');
  assert.equal(res.score, 100);
  assert.equal(res.checks.find((c) => c.id === 'payment_rails')?.status, 'PASS');
  assert.equal(res.checks.find((c) => c.id === 'eip712_domain_hygiene')?.status, 'PASS');
  assert.equal(res.checks.find((c) => c.id === 'agent_auto_approve_bounds')?.status, 'PASS');
  assert.equal(res.summary.priceUsd, 0.01);
});

test('passes multi-asset Solana USDC + USDT as Grade A (100)', () => {
  const challenge = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '10000',
        asset: SOLANA_USDC_MINT,
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
        extra: { feePayer: '2wKupLR9q6wXYppw8Gr2NvWxKBUqm4PPJKkQfoxHDBg4' },
      },
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '10000',
        asset: SOLANA_USDT_MINT,
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
        extra: { feePayer: '2wKupLR9q6wXYppw8Gr2NvWxKBUqm4PPJKkQfoxHDBg4' },
      },
    ],
  });
  const res = auditPaymentRequiredHeader(challenge, {
    httpStatus: 402,
    targetUrl: 'https://api.example.com/v1/quote',
  });
  assert.equal(res.grade, 'A');
  assert.equal(res.score, 100);
  assert.equal(res.checks.find((c) => c.id === 'payment_rails')?.status, 'PASS');
  assert.equal(res.checks.find((c) => c.id === 'agent_auto_approve_bounds')?.status, 'PASS');
  assert.equal(res.summary.priceUsd, 0.01);
});

test('ignores 18-decimal BSC token atomic amounts when computing priceUsd alongside Base USDC', () => {
  const challenge = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '10000',
        asset: BASE_USDC_ADDRESS,
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: 'eip155:56',
        amount: '10000000000000000',
        asset: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
      },
    ],
  });
  const res = auditPaymentRequiredHeader(challenge, {
    httpStatus: 402,
    targetUrl: 'https://api.example.com/v1/quote',
  });
  assert.equal(res.grade, 'A');
  assert.equal(res.score, 100);
  assert.equal(res.summary.priceUsd, 0.01);
  assert.equal(res.checks.find((c) => c.id === 'agent_auto_approve_bounds')?.status, 'PASS');
  assert.equal(res.checks.find((c) => c.id === 'payment_rails')?.status, 'PASS');
});

test('still fails payment_rails when Base offers include zero canonical USDC or malformed payTo', () => {
  const noUsdc = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '15',
        asset: '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf',
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'Coinbase Wrapped BTC', version: '2' },
      },
    ],
  });
  const resNoUsdc = auditPaymentRequiredHeader(noUsdc, { httpStatus: 402 });
  assert.equal(resNoUsdc.checks.find((c) => c.id === 'payment_rails')?.status, 'FAIL');

  const badPayTo = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '10000',
        asset: BASE_USDC_ADDRESS,
        payTo: '0x66999517c519eDE00e6092ec066D1D8194023f22',
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: '15',
        asset: '0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf',
        payTo: 'not-an-evm-address',
        maxTimeoutSeconds: 300,
      },
    ],
  });
  const resBadPayTo = auditPaymentRequiredHeader(badPayTo, { httpStatus: 402 });
  assert.equal(resBadPayTo.checks.find((c) => c.id === 'payment_rails')?.status, 'FAIL');
});

test('notes partial pricing cue when mixing a 6-decimal project token with Solana USDC (Issue #1)', () => {
  const mixed = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '50000',
        asset: 'So11111111111111111111111111111111111111112',
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
        extra: { decimals: 6 },
      },
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '50000',
        asset: SOLANA_USDC_MINT,
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
      },
    ],
  });
  const res = auditPaymentRequiredHeader(mixed, { httpStatus: 402 });
  assert.equal(res.summary.priceUsd, 0.05);
  const check = res.checks.find((c) => c.id === 'agent_auto_approve_bounds');
  assert.equal(check?.status, 'PASS');
  assert.match(check?.detail || '', /\$0\.05 \(1 of 2 offers priced\)/);
});

test('uses accurate skipped-price message when only a non-stablecoin 6-decimal token is offered (Issue #1)', () => {
  const tokenOnly = makeValidChallenge({
    accepts: [
      {
        scheme: 'exact',
        network: SOLANA_CAIP2,
        amount: '50000',
        asset: 'So11111111111111111111111111111111111111112',
        payTo: 'GFJi5pZX5TDsSh8bZM2wo4WaCYabzZw16G17VqiSNGnh',
        maxTimeoutSeconds: 300,
        extra: { decimals: 6 },
      },
    ],
  });
  const res = auditPaymentRequiredHeader(tokenOnly, { httpStatus: 402 });
  assert.equal(res.summary.priceUsd, null);
  const check = res.checks.find((c) => c.id === 'agent_auto_approve_bounds');
  assert.equal(check?.status, 'PASS');
  assert.match(check?.detail || '', /No recognized USDC\/USDT price, dollar check skipped/);
  assert.doesNotMatch(check?.detail || '', /Non-6-decimal/);
});
