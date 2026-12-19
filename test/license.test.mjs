import test from "node:test";
import assert from "node:assert/strict";
import { generateIdentity } from "../src/crypto-core.js";
import { issueLicenseKey, verifyLicenseKey } from "../src/license.js";

test("active trial/pro license passes verification with accurate remaining days", async () => {
  const issuer = await generateIdentity("TruthHash Authority");
  const now = Date.parse("2026-12-19T12:00:00.000Z");
  const key = await issueLicenseKey({
    identity: issuer,
    issuedTo: "buyer@acmetitle.com",
    plan: "trial",
    daysValid: 7,
    issuedAtMs: now,
  });

  const res = await verifyLicenseKey({
    licenseKey: key,
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    nowMs: now + 2 * 24 * 60 * 60 * 1000,
  });

  assert.equal(res.valid, true);
  assert.equal(res.status, "ACTIVE");
  assert.equal(res.payload.plan, "trial");
  assert.equal(res.daysRemaining, 5);
});

test("expired license is strictly blocked with EXPIRED status", async () => {
  const issuer = await generateIdentity("TruthHash Authority");
  const now = Date.parse("2026-12-19T12:00:00.000Z");
  const key = await issueLicenseKey({
    identity: issuer,
    issuedTo: "expired@firm.com",
    plan: "trial",
    daysValid: 7,
    issuedAtMs: now,
  });

  const res = await verifyLicenseKey({
    licenseKey: key,
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    nowMs: now + 8 * 24 * 60 * 60 * 1000,
  });

  assert.equal(res.valid, false);
  assert.equal(res.status, "EXPIRED");
  assert.equal(res.daysRemaining, 0);
});

test("tampered expiry date and wrong issuer key are strictly rejected", async () => {
  const issuer = await generateIdentity("TruthHash Authority");
  const attacker = await generateIdentity("Other Signer");
  const now = Date.parse("2026-12-19T12:00:00.000Z");
  const key = await issueLicenseKey({
    identity: issuer,
    issuedTo: "user@example.com",
    plan: "pro",
    daysValid: 30,
    issuedAtMs: now,
  });

  // Tamper payload expiry year from 2027 to 2099
  const [prefix, payloadB64, sigB64] = key.split(".");
  const json = Buffer.from(payloadB64.replaceAll("-", "+").replaceAll("_", "/"), "base64").toString("utf8");
  const forged = json.replace("2027", "2099");
  const forgedB64 = Buffer.from(forged, "utf8").toString("base64url");
  const badKey = `${prefix}.${forgedB64}.${sigB64}`;

  const resTampered = await verifyLicenseKey({
    licenseKey: badKey,
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    nowMs: now,
  });
  assert.equal(resTampered.valid, false);
  assert.equal(resTampered.status, "INVALID_SIGNATURE");

  const resWrongIssuer = await verifyLicenseKey({
    licenseKey: key,
    issuerPublicKeyJwk: attacker.publicKeyJwk,
    nowMs: now,
  });
  assert.equal(resWrongIssuer.valid, false);
  assert.equal(resWrongIssuer.status, "INVALID_ISSUER");
});
