/**
 * TruthHash Proof Badge SVG Generator (v1.0.0)
 *
 * Generates a self-contained, zero-dependency SVG verification seal
 * embedding the file's Merkle root, signer fingerprint, timestamp,
 * and a deterministic 17x17 SHA-256 visual identicon matrix.
 */

import { shortHash, sha256, hexToBytes } from "./crypto-core.js";

function escapeXml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

/**
 * Generate a deterministic 17x17 symmetric visual matrix SVG fragment from a SHA-256 hash.
 */
async function buildMatrixSvg(seedHex, xOffset, yOffset, size, color) {
  const bytes = /^[0-9a-fA-F]{64}$/.test(seedHex)
    ? hexToBytes(seedHex)
    : await sha256(new TextEncoder().encode(String(seedHex || "")));

  const grid = 17;
  const half = Math.ceil(grid / 2);
  const cell = size / grid;
  const rects = [];

  for (let row = 0; row < grid; row++) {
    for (let col = 0; col < half; col++) {
      // Corner finder-style markers for crisp instant recognition
      const isTopLeft = row < 4 && col < 4;
      let filled = false;
      if (isTopLeft) {
        filled =
          row === 0 ||
          row === 3 ||
          col === 0 ||
          col === 3 ||
          (row >= 1 && row <= 2 && col >= 1 && col <= 2);
      } else {
        const bitIndex = row * half + col;
        const byte = bytes[Math.floor(bitIndex / 8) % bytes.length];
        filled = ((byte >> (bitIndex % 8)) & 1) === 1;
      }

      if (filled) {
        const x1 = (xOffset + col * cell).toFixed(2);
        const y1 = (yOffset + row * cell).toFixed(2);
        const w = (cell + 0.15).toFixed(2);
        rects.push(`<rect x="${x1}" y="${y1}" width="${w}" height="${w}" rx="1.2" fill="${color}"/>`);

        const mirrorCol = grid - 1 - col;
        if (mirrorCol !== col) {
          const x2 = (xOffset + mirrorCol * cell).toFixed(2);
          rects.push(`<rect x="${x2}" y="${y1}" width="${w}" height="${w}" rx="1.2" fill="${color}"/>`);
        }
      }
    }
  }
  return rects.join("");
}

/**
 * Render a downloadable, print-ready TruthHash Proof Badge SVG string.
 */
export async function generateProofBadgeSvg({
  fileName,
  merkleRoot,
  signerFingerprint,
  issuedAt,
  verified = true,
}) {
  const accent = verified ? "#10b981" : "#ef4444";
  const accentSoft = verified ? "rgba(16,185,129,0.16)" : "rgba(239,68,68,0.16)";
  const statusText = verified ? "VERIFIED BY TRUTHHASH" : "TAMPER ALERT — INVALID";
  const matrix = await buildMatrixSvg(merkleRoot || "", 20, 22, 96, verified ? "#38bdf8" : "#ef4444");

  const safeName = escapeXml(
    (fileName || "unnamed-file").length > 36
      ? `${String(fileName).slice(0, 33)}...`
      : fileName || "unnamed-file"
  );
  const safeRoot = escapeXml(shortHash(merkleRoot || "", 14, 12));
  const safeFp = escapeXml(shortHash(signerFingerprint || "", 12, 10));
  const safeDate = escapeXml(issuedAt || new Date().toISOString());

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="520" height="140" viewBox="0 0 520 140" role="img" aria-label="TruthHash Proof Badge">
  <rect x="1" y="1" width="518" height="138" rx="14" fill="#0f172a" stroke="${accent}" stroke-width="2"/>
  <rect x="12" y="14" width="112" height="112" rx="10" fill="#0b101b" stroke="#25304a" stroke-width="1"/>
  ${matrix}
  <rect x="140" y="18" width="196" height="22" rx="11" fill="${accentSoft}" stroke="${accent}" stroke-width="1"/>
  <text x="152" y="33" fill="${accent}" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="10.5" font-weight="700" letter-spacing="0.06em">${statusText}</text>
  <text x="140" y="61" fill="#f8fafc" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="14" font-weight="700">${safeName}</text>
  <text x="140" y="83" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5">ROOT: ${safeRoot}</text>
  <text x="140" y="100" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5">SIGN: ${safeFp}</text>
  <text x="140" y="117" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10">UTC:  ${safeDate}</text>
  <text x="498" y="124" text-anchor="end" fill="#475569" font-family="ui-sans-serif, system-ui, sans-serif" font-size="9.5" font-weight="600">truthhash.v1</text>
</svg>`;
}
