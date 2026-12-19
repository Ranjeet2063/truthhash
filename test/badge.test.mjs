import test from "node:test";
import assert from "node:assert/strict";
import { generateProofBadgeSvg } from "../src/badge.js";

test("generateProofBadgeSvg returns deterministic valid SVG with escaped XML metadata", async () => {
  const root = "a1b2c3d4e5f6".repeat(5) + "abcd";
  const fp = "1234567890ab".repeat(5) + "cdef";
  const svg1 = await generateProofBadgeSvg({
    fileName: "invoice <final> & \"signed\".pdf",
    merkleRoot: root,
    signerFingerprint: fp,
    issuedAt: "2026-12-19T15:00:00.000Z",
    verified: true,
  });
  const svg2 = await generateProofBadgeSvg({
    fileName: "invoice <final> & \"signed\".pdf",
    merkleRoot: root,
    signerFingerprint: fp,
    issuedAt: "2026-12-19T15:00:00.000Z",
    verified: true,
  });

  assert.equal(svg1, svg2);
  assert.ok(svg1.includes("<svg"));
  assert.ok(svg1.includes("VERIFIED BY TRUTHHASH"));
  assert.ok(svg1.includes("&lt;final&gt;"));
  assert.ok(svg1.includes("&amp;"));
  assert.ok(!svg1.includes("<final>"));
});

test("generateProofBadgeSvg renders red tamper alert state when verified is false", async () => {
  const svg = await generateProofBadgeSvg({
    fileName: "altered.pdf",
    merkleRoot: "f".repeat(64),
    signerFingerprint: "0".repeat(64),
    issuedAt: "2026-12-19T15:00:00.000Z",
    verified: false,
  });

  assert.ok(svg.includes("TAMPER ALERT"));
  assert.ok(svg.includes("#ef4444"));
});
