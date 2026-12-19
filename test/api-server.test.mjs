import test from "node:test";
import assert from "node:assert/strict";
import { createTruthHashServer } from "../src/api-server.mjs";

async function startServer(opts = {}) {
  const server = createTruthHashServer(opts);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

test("REST API /health, /v1/identity, /v1/sign, and /v1/verify round-trip + tamper detection", async () => {
  const { server, baseUrl } = await startServer({ apiKey: "test-secret-key" });
  try {
    const health = await fetch(`${baseUrl}/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.service, "truthhash-api");

    // Unauthorized request without API key is rejected
    const unauth = await fetch(`${baseUrl}/v1/identity`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: "Blocked" }),
    });
    assert.equal(unauth.status, 401);

    const headers = {
      "Content-Type": "application/json",
      "x-api-key": "test-secret-key",
    };

    // Create identity
    const idRes = await fetch(`${baseUrl}/v1/identity`, {
      method: "POST",
      headers,
      body: JSON.stringify({ label: "Acme API Signer" }),
    }).then((r) => r.json());
    assert.equal(idRes.ok, true);
    assert.ok(idRes.identity.fingerprint);

    // Sign content + generate badge SVG
    const contentText = "Invoice #99100 — Verified escrow amount $14,500.00";
    const signRes = await fetch(`${baseUrl}/v1/sign`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        fileName: "invoice-99100.txt",
        contentText,
        identity: idRes.identity,
        chunkSize: 16,
        includeBadgeSvg: true,
      }),
    }).then((r) => r.json());
    assert.equal(signRes.ok, true);
    assert.ok(signRes.badgeSvg.includes("VERIFIED BY TRUTHHASH"));

    // Verify authentic content
    const verifyOk = await fetch(`${baseUrl}/v1/verify`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contentText,
        certificate: signRes.certificate,
        pinnedFingerprint: idRes.identity.fingerprint,
      }),
    }).then((r) => r.json());
    assert.equal(verifyOk.result.verified, true);
    assert.equal(verifyOk.result.status, "VERIFIED");

    // Verify altered content triggers TAMPERED_FILE with chunk localization
    const verifyBad = await fetch(`${baseUrl}/v1/verify`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        contentText: contentText.replace("14,500", "94,500"),
        certificate: signRes.certificate,
      }),
    }).then((r) => r.json());
    assert.equal(verifyBad.result.verified, false);
    assert.equal(verifyBad.result.status, "TAMPERED_FILE");
    assert.ok(verifyBad.result.tamperedChunks.length >= 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
