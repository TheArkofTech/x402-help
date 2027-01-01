#!/usr/bin/env node
import fs from 'node:fs';
import { auditEndpointUrl, auditPaymentRequiredHeader } from '../src/auditor.mjs';
import { renderBadgeSvg } from '../src/badge.mjs';

const args = process.argv.slice(2);
const cmd = args[0];

function usage() {
  console.error([
    'Usage:',
    '  x402-help audit <https-url> [--json] [--strict] [--allow-local] [--badge-out <file.svg>]',
    '  x402-help decode <base64-or-json> [--json] [--strict] [--badge-out <file.svg>]',
  ].join('\n'));
  process.exit(2);
}

function getFlagValue(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function printHuman(result) {
  console.log(`x402 v2 Compliance Audit -> Grade ${result.grade} (${result.score}/100)`);
  if (result.url) console.log(`Target: ${result.url} (HTTP ${result.httpStatus}, ${result.latencyMs}ms)`);
  for (const c of result.checks) {
    console.log(`  [${c.status}] ${c.id}: ${c.detail}`);
  }
  if (result.fixes?.length) {
    console.log('\nRecommended Fixes:');
    for (const f of result.fixes) console.log(`  - ${f}`);
  }
}

const asJson = args.includes('--json');
const strict = args.includes('--strict');
const allowHttpLocal = args.includes('--allow-local');
const badgeOut = getFlagValue('--badge-out');

if (cmd === 'audit') {
  const target = args[1];
  if (!target || target.startsWith('-')) usage();
  const result = await auditEndpointUrl(target, { allowHttpLocal });
  if (!result.ok) {
    console.error(asJson ? JSON.stringify(result, null, 2) : `Error (${result.error}): ${result.detail}`);
    process.exit(1);
  }
  if (badgeOut) {
    fs.writeFileSync(badgeOut, renderBadgeSvg({ grade: result.grade, score: result.score }), 'utf8');
  }
  if (asJson) console.log(JSON.stringify(result, null, 2));
  else printHuman(result);
  const failed = strict ? result.grade !== 'A' : result.checks.some((c) => c.status === 'FAIL');
  process.exit(failed ? 1 : 0);
} else if (cmd === 'decode') {
  const raw = args[1];
  if (!raw || raw.startsWith('-')) usage();
  const result = auditPaymentRequiredHeader(raw, { httpStatus: 402 });
  if (badgeOut) {
    fs.writeFileSync(badgeOut, renderBadgeSvg({ grade: result.grade, score: result.score }), 'utf8');
  }
  if (asJson) console.log(JSON.stringify(result, null, 2));
  else printHuman(result);
  const failed = strict ? result.grade !== 'A' : result.checks.some((c) => c.status === 'FAIL');
  process.exit(failed ? 1 : 0);
} else {
  usage();
}
