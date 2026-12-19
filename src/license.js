/**
 * TruthHash Signed Trial & License Engine (v1.0.0)
 *
 * Pure zero-dependency ES Module using Web Crypto API (ECDSA P-256 / SHA-256).
 * Format: TH1.<base64url(canonicalJson(payload))>.<base64url(signature)>
 *
 * Mathematical guarantees:
 *   - Customers cannot extend `expiresAt` or upgrade `plan` without the issuer's private key.
 *   - Exact expiry check against `nowMs` (server UTC clock recommended for API enforcement).
 */

import {
  ALGORITHM_NAME,
  canonicalJson,
  computeKeyFingerprint,
  constantTimeEqualHex,
  importPrivateKey,
  importPublicKey,
  bytesToBase64,
  base64ToBytes,
} from "./crypto-core.js";

export const LICENSE_PREFIX = "TH1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes) {
  return bytesToBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + "=".repeat(padLen));
}

function getSubtle() {
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error("Web Crypto API is unavailable.");
}

/**
 * Issue a cryptographically signed Trial or Paid License key.
 */
export async function issueLicenseKey({
  identity,
  issuedTo,
  plan = "pro",
  daysValid = 30,
  issuedAtMs = Date.now(),
}) {
  if (!identity?.privateKeyJwk || !identity?.publicKeyJwk) {
    throw new Error("Valid issuer identity is required to issue a license key.");
  }
  if (!Number.isFinite(daysValid) || daysValid <= 0) {
    throw new Error("daysValid must be a positive number.");
  }

  const fingerprint = await computeKeyFingerprint(identity.publicKeyJwk);
  const expiresAtMs = issuedAtMs + Math.round(daysValid * 24 * 60 * 60 * 1000);

  const payload = {
    v: LICENSE_PREFIX,
    alg: ALGORITHM_NAME,
    plan: String(plan).toLowerCase(),
    issuedTo: String(issuedTo || "customer").trim(),
    issuerFingerprint: fingerprint,
    issuedAt: new Date(issuedAtMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
  };

  const payloadBytes = encoder.encode(canonicalJson(payload));
  const privKey = await importPrivateKey(identity.privateKeyJwk);
  const sig = new Uint8Array(
    await getSubtle().sign({ name: "ECDSA", hash: "SHA-256" }, privKey, payloadBytes)
  );

  return `${LICENSE_PREFIX}.${toBase64Url(payloadBytes)}.${toBase64Url(sig)}`;
}

/**
 * Verify a signed license key against the issuer's public key and current time.
 */
export async function verifyLicenseKey({
  licenseKey,
  issuerPublicKeyJwk,
  nowMs = Date.now(),
}) {
  if (typeof licenseKey !== "string" || !licenseKey.trim()) {
    return { valid: false, status: "MISSING", message: "No license key provided.", payload: null, daysRemaining: 0 };
  }

  const parts = licenseKey.trim().split(".");
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, status: "INVALID_FORMAT", message: "Malformed license key format.", payload: null, daysRemaining: 0 };
  }

  let payload;
  let payloadBytes;
  let sigBytes;
  try {
    payloadBytes = fromBase64Url(parts[1]);
    sigBytes = fromBase64Url(parts[2]);
    payload = JSON.parse(decoder.decode(payloadBytes));
  } catch {
    return { valid: false, status: "INVALID_FORMAT", message: "License key could not be decoded.", payload: null, daysRemaining: 0 };
  }

  if (
    !payload ||
    payload.v !== LICENSE_PREFIX ||
    payload.alg !== ALGORITHM_NAME ||
    !payload.expiresAt ||
    !payload.issuerFingerprint
  ) {
    return { valid: false, status: "INVALID_FORMAT", message: "License key header is invalid.", payload: null, daysRemaining: 0 };
  }

  try {
    const expectedFp = await computeKeyFingerprint(issuerPublicKeyJwk);
    if (!constantTimeEqualHex(expectedFp, payload.issuerFingerprint)) {
      return { valid: false, status: "INVALID_ISSUER", message: "License was not issued by the trusted authority.", payload, daysRemaining: 0 };
    }

    const pubKey = await importPublicKey(issuerPublicKeyJwk);
    const canonicalBytes = encoder.encode(canonicalJson(payload));
    const sigOk = await getSubtle().verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      sigBytes,
      canonicalBytes
    );
    if (!sigOk) {
      return { valid: false, status: "INVALID_SIGNATURE", message: "License key signature is invalid or tampered.", payload, daysRemaining: 0 };
    }
  } catch {
    return { valid: false, status: "INVALID_SIGNATURE", message: "Failed to verify license signature.", payload, daysRemaining: 0 };
  }

  const expiresMs = Date.parse(payload.expiresAt);
  if (!Number.isFinite(expiresMs)) {
    return { valid: false, status: "INVALID_FORMAT", message: "Invalid expiry timestamp.", payload, daysRemaining: 0 };
  }

  if (nowMs >= expiresMs) {
    return {
      valid: false,
      status: "EXPIRED",
      message: `License expired on ${payload.expiresAt}. Renew with USDT/USDC to continue.`,
      payload,
      daysRemaining: 0,
    };
  }

  const daysRemaining = Math.max(0, Math.ceil((expiresMs - nowMs) / (24 * 60 * 60 * 1000)));
  return {
    valid: true,
    status: "ACTIVE",
    message: `${payload.plan.toUpperCase()} active (${daysRemaining} day(s) remaining).`,
    payload,
    daysRemaining,
  };
}
