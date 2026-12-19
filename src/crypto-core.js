/**
 * TruthHash Cryptographic Core (v1.0.0)
 *
 * Pure ES Module using standard Web Crypto API (SubtleCrypto).
 * Works identically in modern browsers and Node.js >= 20 with zero dependencies.
 *
 * Mathematical guarantees:
 *   - Domain-separated SHA-256 Merkle tree (RFC 6962 style):
 *       leaf(chunk)        = SHA-256(0x00 || chunk)
 *       parent(left,right) = SHA-256(0x01 || left || right)
 *   - Empty file root      = SHA-256(0x00)
 *   - Canonical sorted-key JSON payload signed with ECDSA P-256 / SHA-256
 *   - Exact chunk & byte-range tamper localization when chunkHashes are included
 *   - Merkle inclusion proof generation and verification
 */

export const FORMAT_VERSION = "truthhash.v1";
export const DEFAULT_CHUNK_SIZE = 65536; // 64 KiB
export const ALGORITHM_NAME = "ECDSA-P256-SHA256";
export const MERKLE_ALGORITHM = "SHA256-DS-MERKLE-RFC6962";

const LEAF_PREFIX = 0x00;
const NODE_PREFIX = 0x01;
const encoder = new TextEncoder();

function getSubtle() {
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error("Web Crypto API (crypto.subtle) is not available in this runtime.");
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(arr).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string") {
    throw new Error("Invalid base64 string.");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Constant-time string/byte equality check to avoid timing side-channels.
 */
export function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Deterministic canonical JSON serialization with recursively sorted object keys.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function concatPrefixed(prefix, a, b) {
  const len = 1 + a.length + (b ? b.length : 0);
  const out = new Uint8Array(len);
  out[0] = prefix;
  out.set(a, 1);
  if (b) {
    out.set(b, 1 + a.length);
  }
  return out;
}

export async function sha256(bytes) {
  const subtle = getSubtle();
  const digest = await subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function hashLeaf(chunk) {
  return sha256(concatPrefixed(LEAF_PREFIX, chunk));
}

export async function hashNode(left, right) {
  return sha256(concatPrefixed(NODE_PREFIX, left, right));
}

/**
 * Build a domain-separated SHA-256 Merkle tree from raw bytes.
 * Odd nodes at any level are promoted upward without duplication (RFC 6962 style
 * prevents CVE-2012-2459-style duplicate-leaf ambiguity).
 */
export async function buildMerkleTree(rawBytes, chunkSize = DEFAULT_CHUNK_SIZE) {
  const data = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
    throw new Error("chunkSize must be a positive integer.");
  }

  const leaves = [];
  if (data.length === 0) {
    leaves.push(await hashLeaf(new Uint8Array(0)));
  } else {
    for (let offset = 0; offset < data.length; offset += chunkSize) {
      const end = Math.min(offset + chunkSize, data.length);
      const chunk = data.subarray(offset, end);
      leaves.push(await hashLeaf(chunk));
    }
  }

  const levels = [leaves];
  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(await hashNode(current[i], current[i + 1]));
      } else {
        // Promote lone odd node to prevent duplicate-leaf collision
        next.push(current[i]);
      }
    }
    levels.push(next);
    current = next;
  }

  return {
    root: bytesToHex(current[0]),
    chunkSize,
    byteLength: data.length,
    leafCount: leaves.length,
    leafHashes: leaves.map(bytesToHex),
    levels,
  };
}

/**
 * Generate a Merkle inclusion proof for a given chunk index.
 */
export function generateInclusionProof(tree, leafIndex) {
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= tree.leafCount) {
    throw new Error("leafIndex out of range.");
  }
  const steps = [];
  let idx = leafIndex;
  for (let level = 0; level < tree.levels.length - 1; level++) {
    const nodes = tree.levels[level];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < nodes.length) {
      steps.push({
        position: isRight ? "left" : "right",
        hash: bytesToHex(nodes[siblingIdx]),
      });
    }
    idx = Math.floor(idx / 2);
  }
  return {
    leafIndex,
    leafHash: tree.leafHashes[leafIndex],
    root: tree.root,
    steps,
  };
}

/**
 * Verify a Merkle inclusion proof against an expected root hash.
 */
export async function verifyInclusionProof(proof) {
  if (!proof || typeof proof.leafHash !== "string" || typeof proof.root !== "string" || !Array.isArray(proof.steps)) {
    return false;
  }
  let current = hexToBytes(proof.leafHash);
  for (const step of proof.steps) {
    const sibling = hexToBytes(step.hash);
    if (step.position === "left") {
      current = await hashNode(sibling, current);
    } else if (step.position === "right") {
      current = await hashNode(current, sibling);
    } else {
      return false;
    }
  }
  return constantTimeEqualHex(bytesToHex(current), proof.root);
}

export function validatePublicKeyJwk(publicKeyJwk) {
  if (
    !publicKeyJwk ||
    typeof publicKeyJwk !== "object" ||
    publicKeyJwk.kty !== "EC" ||
    publicKeyJwk.crv !== "P-256" ||
    typeof publicKeyJwk.x !== "string" ||
    !publicKeyJwk.x ||
    typeof publicKeyJwk.y !== "string" ||
    !publicKeyJwk.y
  ) {
    throw new Error("Invalid EC P-256 publicKeyJwk.");
  }
}

/**
 * Compute SHA-256 fingerprint of an exported public key (canonical JWK JSON).
 */
export async function computeKeyFingerprint(publicKeyJwk) {
  validatePublicKeyJwk(publicKeyJwk);
  const normalized = {
    crv: publicKeyJwk.crv,
    kty: publicKeyJwk.kty,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
  };
  const digest = await sha256(encoder.encode(canonicalJson(normalized)));
  return bytesToHex(digest);
}

/**
 * Generate a new ECDSA P-256 signing identity.
 */
export async function generateIdentity(label = "TruthHash Signer") {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicKeyJwk = await subtle.exportKey("jwk", keyPair.publicKey);
  const privateKeyJwk = await subtle.exportKey("jwk", keyPair.privateKey);
  const fingerprint = await computeKeyFingerprint(publicKeyJwk);

  return {
    label,
    algorithm: ALGORITHM_NAME,
    fingerprint,
    createdAt: new Date().toISOString(),
    publicKeyJwk: {
      crv: publicKeyJwk.crv,
      ext: true,
      key_ops: ["verify"],
      kty: publicKeyJwk.kty,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
    privateKeyJwk,
  };
}

export async function importPublicKey(publicKeyJwk) {
  const subtle = getSubtle();
  return subtle.importKey(
    "jwk",
    {
      crv: publicKeyJwk.crv,
      ext: true,
      key_ops: ["verify"],
      kty: publicKeyJwk.kty,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
}

export async function importPrivateKey(privateKeyJwk) {
  const subtle = getSubtle();
  return subtle.importKey(
    "jwk",
    privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign"]
  );
}

/**
 * Sign a file and produce a self-contained .truthhash.json certificate.
 */
export async function signFile({
  bytes,
  fileName,
  mimeType = "application/octet-stream",
  identity,
  chunkSize = DEFAULT_CHUNK_SIZE,
  includeChunkHashes = true,
  note = "",
  timestamp = new Date().toISOString(),
}) {
  if (!identity || !identity.privateKeyJwk || !identity.publicKeyJwk) {
    throw new Error("A valid signing identity with publicKeyJwk and privateKeyJwk is required.");
  }

  const subtle = getSubtle();
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const tree = await buildMerkleTree(data, chunkSize);
  const expectedFingerprint = await computeKeyFingerprint(identity.publicKeyJwk);

  const payload = {
    version: FORMAT_VERSION,
    algorithm: ALGORITHM_NAME,
    merkleAlgorithm: MERKLE_ALGORITHM,
    issuedAt: timestamp,
    issuer: {
      label: identity.label || "TruthHash Signer",
      fingerprint: expectedFingerprint,
    },
    file: {
      name: fileName || "unnamed-file",
      mimeType: mimeType || "application/octet-stream",
      byteLength: tree.byteLength,
      chunkSize: tree.chunkSize,
      leafCount: tree.leafCount,
      merkleRoot: tree.root,
    },
    note: note || "",
    chunkHashes: includeChunkHashes ? tree.leafHashes : null,
  };

  const payloadBytes = encoder.encode(canonicalJson(payload));
  const privateKey = await importPrivateKey(identity.privateKeyJwk);
  const sigBuffer = await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    payloadBytes
  );

  return {
    payload,
    publicKeyJwk: identity.publicKeyJwk,
    signature: bytesToBase64(new Uint8Array(sigBuffer)),
  };
}

/**
 * Verify a live file against a .truthhash.json certificate.
 * Returns detailed verdict including exact tampered chunk indices and byte ranges.
 */
export async function verifyFile({ bytes, certificate, pinnedFingerprint = null }) {
  const checks = {
    formatValid: false,
    fingerprintValid: false,
    pinnedKeyMatch: pinnedFingerprint ? false : null,
    signatureValid: false,
    byteLengthMatch: false,
    merkleRootMatch: false,
  };

  try {
    if (
      !certificate ||
      typeof certificate !== "object" ||
      !certificate.payload ||
      !certificate.publicKeyJwk ||
      typeof certificate.signature !== "string"
    ) {
      return {
        status: "INVALID_FORMAT",
        verified: false,
        summary: "Certificate structure is missing required fields.",
        checks,
        tamperedChunks: [],
        computedRoot: null,
      };
    }

    const { payload, publicKeyJwk, signature } = certificate;
    if (
      payload.version !== FORMAT_VERSION ||
      payload.algorithm !== ALGORITHM_NAME ||
      payload.merkleAlgorithm !== MERKLE_ALGORITHM ||
      !payload.file ||
      !payload.issuer ||
      typeof payload.file.merkleRoot !== "string" ||
      !Number.isInteger(payload.file.chunkSize) ||
      payload.file.chunkSize <= 0
    ) {
      return {
        status: "INVALID_FORMAT",
        verified: false,
        summary: "Unsupported or malformed TruthHash certificate header.",
        checks,
        tamperedChunks: [],
        computedRoot: null,
      };
    }
    checks.formatValid = true;

    const computedFingerprint = await computeKeyFingerprint(publicKeyJwk);
    checks.fingerprintValid = constantTimeEqualHex(computedFingerprint, payload.issuer.fingerprint);

    if (pinnedFingerprint) {
      checks.pinnedKeyMatch = constantTimeEqualHex(computedFingerprint, pinnedFingerprint.toLowerCase());
    }

    const subtle = getSubtle();
    const publicKey = await importPublicKey(publicKeyJwk);
    const payloadBytes = encoder.encode(canonicalJson(payload));
    const sigBytes = base64ToBytes(signature);
    checks.signatureValid = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      sigBytes,
      payloadBytes
    );

    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const tree = await buildMerkleTree(data, payload.file.chunkSize);
    checks.byteLengthMatch = data.length === payload.file.byteLength;
    checks.merkleRootMatch = constantTimeEqualHex(tree.root, payload.file.merkleRoot);

    const tamperedChunks = [];
    if (!checks.merkleRootMatch && Array.isArray(payload.chunkHashes)) {
      const maxLen = Math.max(tree.leafHashes.length, payload.chunkHashes.length);
      for (let i = 0; i < maxLen; i++) {
        const expected = payload.chunkHashes[i] || null;
        const actual = tree.leafHashes[i] || null;
        if (!expected || !actual || !constantTimeEqualHex(expected, actual)) {
          const startByte = i * payload.file.chunkSize;
          const endByte = Math.min(startByte + payload.file.chunkSize - 1, Math.max(data.length, payload.file.byteLength) - 1);
          tamperedChunks.push({
            index: i,
            startByte,
            endByte: Math.max(startByte, endByte),
            reason: !actual ? "missing" : !expected ? "appended" : "modified",
          });
        }
      }
    }

    const pinOk = pinnedFingerprint ? checks.pinnedKeyMatch : true;
    if (!checks.fingerprintValid) {
      return {
        status: "INVALID_IDENTITY",
        verified: false,
        summary: "Issuer fingerprint does not match the embedded public key.",
        checks,
        tamperedChunks,
        computedRoot: tree.root,
        computedFingerprint,
      };
    }
    if (!checks.signatureValid) {
      return {
        status: "FORGED_CERTIFICATE",
        verified: false,
        summary: "ECDSA cryptographic signature is invalid. The certificate was altered or forged.",
        checks,
        tamperedChunks,
        computedRoot: tree.root,
        computedFingerprint,
      };
    }
    if (!pinOk) {
      return {
        status: "UNTRUSTED_SIGNER",
        verified: false,
        summary: "Signature is valid, but signer fingerprint does not match your pinned trusted key.",
        checks,
        tamperedChunks,
        computedRoot: tree.root,
        computedFingerprint,
      };
    }
    if (!checks.merkleRootMatch || !checks.byteLengthMatch) {
      return {
        status: "TAMPERED_FILE",
        verified: false,
        summary:
          tamperedChunks.length > 0
            ? `File was modified! Detected ${tamperedChunks.length} altered chunk(s) out of ${payload.file.leafCount}.`
            : "File Merkle root does not match the signed certificate.",
        checks,
        tamperedChunks,
        computedRoot: tree.root,
        computedFingerprint,
      };
    }

    return {
      status: "VERIFIED",
      verified: true,
      summary: "Authentic & unmodified. Cryptographic signature, issuer identity, and Merkle root all match.",
      checks,
      tamperedChunks: [],
      computedRoot: tree.root,
      computedFingerprint,
    };
  } catch (err) {
    return {
      status: "ERROR",
      verified: false,
      summary: `Verification failed: ${err.message}`,
      checks,
      tamperedChunks: [],
      computedRoot: null,
    };
  }
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function shortHash(hash, head = 10, tail = 8) {
  if (!hash || hash.length <= head + tail + 3) return hash || "";
  return `${hash.slice(0, head)}...${hash.slice(-tail)}`;
}
