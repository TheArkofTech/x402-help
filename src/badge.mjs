/**
 * Zero-dependency flat SVG compliance badge renderer (`x402 v2 | Grade A (100) | x402.help`).
 */

export const BADGE_COLORS = Object.freeze({
  A: '#10b981',
  B: '#38bdf8',
  C: '#f59e0b',
  D: '#f43f5e',
  F: '#f43f5e',
  error: '#64748b',
});

export function escapeXml(value) {
  return String(value ?? '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function estimateWidth(text) {
  let width = 0;
  for (const ch of String(text || '')) {
    if (/[ijlI1.,:|! ]/.test(ch)) width += 4.4;
    else if (/[mwMW@]/.test(ch)) width += 9.2;
    else if (/[A-Z]/.test(ch)) width += 7.4;
    else width += 6.5;
  }
  return Math.ceil(width);
}

export function renderBadgeSvg({
  grade = null,
  score = null,
  statusText = null,
  leftLabel = 'x402 v2',
  rightLabel = 'x402.help',
} = {}) {
  const validGrade = typeof grade === 'string' && Object.hasOwn(BADGE_COLORS, grade) && grade !== 'error'
    ? grade
    : null;
  const safeScore = typeof score === 'number' && Number.isFinite(score)
    ? Math.max(0, Math.min(100, Math.round(score)))
    : null;

  const midText = statusText
    ? String(statusText).slice(0, 32)
    : validGrade
      ? `Grade ${validGrade}${safeScore !== null ? ` (${safeScore})` : ''}`
      : 'Unavailable';

  const midColor = validGrade ? BADGE_COLORS[validGrade] : BADGE_COLORS.error;
  const leftText = String(leftLabel || 'x402 v2').slice(0, 24);
  const rightText = String(rightLabel || 'x402.help').slice(0, 24);

  const padX = 12;
  const leftW = Math.max(58, estimateWidth(leftText) + padX * 2);
  const midW = Math.max(88, estimateWidth(midText) + padX * 2);
  const rightW = Math.max(66, estimateWidth(rightText) + padX * 2);
  const totalW = leftW + midW + rightW;
  const height = 22;

  const leftCx = Math.round((leftW / 2) * 10);
  const midCx = Math.round((leftW + midW / 2) * 10);
  const rightCx = Math.round((leftW + midW + rightW / 2) * 10);

  const escLeft = escapeXml(leftText);
  const escMid = escapeXml(midText);
  const escRight = escapeXml(rightText);
  const ariaLabel = escapeXml(`${leftText}: ${midText} (${rightText})`);
  const midInk = validGrade === 'B' || validGrade === 'C' ? '#090d16' : '#ffffff';

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${height}" viewBox="0 0 ${totalW} ${height}" role="img" aria-label="${ariaLabel}">`,
    `  <title>${ariaLabel}</title>`,
    `  <clipPath id="r"><rect width="${totalW}" height="${height}" rx="4" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${leftW}" height="${height}" fill="#0f172a"/>`,
    `    <rect x="${leftW}" width="${midW}" height="${height}" fill="${midColor}"/>`,
    `    <rect x="${leftW + midW}" width="${rightW}" height="${height}" fill="#1e293b"/>`,
    `  </g>`,
    `  <g text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">`,
    `    <text x="${leftCx}" y="145" fill="#f8fafc" transform="scale(.1)">${escLeft}</text>`,
    `    <text x="${midCx}" y="145" fill="${midInk}" font-weight="700" transform="scale(.1)">${escMid}</text>`,
    `    <text x="${rightCx}" y="145" fill="#cbd5e1" transform="scale(.1)">${escRight}</text>`,
    `  </g>`,
    `</svg>`,
  ].join('\n');
}
