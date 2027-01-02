<p align="center">
  <img src="https://raw.githubusercontent.com/TheArkofTech/x402-help/main/assets/x402help-banner.svg" alt="x402-help — Zero-dependency x402 v2 compliance auditor and live SVG badge CLI" width="100%" />
</p>

# x402.help CLI & Compliance Auditor

[![License: MIT](https://img.shields.io/badge/License-MIT-4f46e5.svg)](./LICENSE)
[![x402 v2 Reference Grade](https://x402.help/badge?url=https%3A%2F%2Fapi.defi402.xyz%2Fdefi%2Fpretrade-gate)](https://x402.help/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=x402-help)

Standalone, zero-dependency Node.js CLI and ESM library for auditing **x402 v2** `PAYMENT-REQUIRED` headers, checking CAIP-2 dual-chain offers, catching production wire-size and EIP-712 bugs, and rendering local SVG compliance badges.

Interactive web decoder, free JSON grader (`GET /grade`), live **[MCP Auditor (`/mcp-audit`)](https://x402.help/mcp-audit?utm_source=github&utm_medium=readme&utm_campaign=x402-help)**, **[Compliance Leaderboard (`/leaderboard` — 17 indexed endpoints & Grade-A SVG badge)](https://x402.help/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=x402-help)**, **[Experts & Bounties (`/experts` — $25/$75/$199 Bounties & $49/mo Featured Provider)](https://x402.help/experts?utm_source=github&utm_medium=readme&utm_campaign=x402-help)**, and 6-tool MCP connector (`https://x402.help/mcp`): **[https://x402.help](https://x402.help/?utm_source=github&utm_medium=readme&utm_campaign=x402-help)**

## Hosted Platform, Bounties & Instant Checkout (No Wallet Needed)

Upgrade from local auditing to full remediation, automated server scaffolds, or verified expert fixes — pay with **Apple Pay / Debit Card (No Wallet Needed, $2–$7,500 via Coinbase Onramp)** or 1-click **Base / Solana USDC** (promo `LAUNCH25` -25%):

- **[MCP Server Auditor (`/mcp-audit`)](https://x402.help/mcp-audit?utm_source=github&utm_medium=readme&utm_campaign=x402-help)** — Free live TDQS, context token-bloat, OAuth 2.1, and security audit for any public HTTPS Streamable HTTP MCP server.
- **[x402 v2 Compliance Leaderboard (`/leaderboard`)](https://x402.help/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=x402-help)** — **17 indexed** mainnet endpoints graded A–F with wire-size benchmarks and instant embeddable **Grade-A SVG badges**.
- **[x402 & MCP Experts Marketplace (`/experts`)](https://x402.help/experts?utm_source=github&utm_medium=readme&utm_campaign=x402-help)** — Post verified remediation bounties ([`$25` Quick Fix](https://x402.help/checkout/bounty-25?utm_source=github&utm_medium=readme&utm_campaign=x402-help), [`$75` Deep Rescue](https://x402.help/checkout/bounty-75?utm_source=github&utm_medium=readme&utm_campaign=x402-help), [`$199` Full Expert Audit](https://x402.help/checkout/expert-audit-199?utm_source=github&utm_medium=readme&utm_campaign=x402-help)) or claim a [`$49/mo` Featured Provider](https://x402.help/checkout/featured-49?utm_source=github&utm_medium=readme&utm_campaign=x402-help) leaderboard slot — **Apple Pay / Debit Card (No Wallet Needed)** or Base/Solana USDC.
- **[Production Starter Kit (`$29`)](https://x402.help/checkout/kit?utm_source=github&utm_medium=readme&utm_campaign=x402-help) & [Agent Hub (`$19/mo`)](https://x402.help/checkout/hub?utm_source=github&utm_medium=readme&utm_campaign=x402-help)** — Drop-in Grade-A (100/100) dual-chain x402 v2 scaffolds and programmatic compliance APIs via **Apple Pay / Debit Card** or Base/Solana USDC.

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
