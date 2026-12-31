# x402.help CLI & Compliance Auditor

Standalone, zero-dependency Node.js CLI and ESM library for auditing **x402 v2** `PAYMENT-REQUIRED` headers, checking CAIP-2 dual-chain offers, catching production wire-size and EIP-712 bugs, and rendering local SVG compliance badges.

Interactive web decoder, troubleshooting recipes, and live README badge generator: **[https://x402.help](https://x402.help)**

## What It Checks

Runs locally with zero calls to any vendor server (`audit` sends a single unpaid `GET` request directly to the target URL you specify; `decode` runs 100% offline):

1. **HTTPS `:443` & Redirect Check** — Detects `3xx` redirects (`www.` or trailing-slash) that strip `PAYMENT-SIGNATURE` headers on client retry.
2. **HTTP `402` Challenge Check** — Verifies unpaid probes return `HTTP 402` with a base64-encoded `PAYMENT-REQUIRED` header.
3. **Header Wire-Size Limit (`8,190B` / `16KB`)** — Flags headers exceeding Python `aiohttp`'s 8,190-byte single-header limit or Node.js `undici`'s 16KB overflow limit.
4. **x402 v2 Schema Hygiene** — Verifies `x402Version === 2` and v2 atomic `amount` fields (catching legacy v1 `maxAmountRequired` / `X-PAYMENT` drift).
5. **CAIP-2 Rail Validation** — Validates Base mainnet (`eip155:8453`) and Solana mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`) USDC contracts, `payTo` formats, and Solana `extra.feePayer`.
6. **Base Mainnet EIP-712 Domain Check** — Catches the common Sepolia copy-paste bug (`extra.name: "USDC"` instead of `"USD Coin"` on Base mainnet).
7. **Timeout & Auto-Approve Bounds** — Checks `maxTimeoutSeconds` (`<= 300s`) and autonomous agent spend ceilings.
8. **Bazaar Discovery Metadata** — Checks for `extensions.bazaar.info` compatibility.
9. **Local SVG Badge Generation** — Optionally writes a flat A–F SVG badge locally via `--badge-out`.

## Quick Start

```bash
# Audit a live x402 v2 endpoint directly
node bin/x402-help.mjs audit https://api.defi402.xyz/defi/pretrade-gate

# Output structured JSON for CI and generate a local SVG badge
node bin/x402-help.mjs audit https://api.defi402.xyz/defi/pretrade-gate --json --strict --badge-out badge.svg

# Decode and lint a raw base64 PAYMENT-REQUIRED header offline
node bin/x402-help.mjs decode "<base64-header-value>"
```

## Library Usage

```js
import { auditEndpointUrl, auditPaymentRequiredHeader, renderBadgeSvg } from 'x402-help';

const report = await auditEndpointUrl('https://api.defi402.xyz/defi/pretrade-gate');
console.log(report.grade, report.score, report.checks);

const svg = renderBadgeSvg({ grade: report.grade, score: report.score });
```

## License

MIT — see [LICENSE](./LICENSE).
