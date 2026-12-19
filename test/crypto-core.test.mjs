import test from "node:test";
import assert from "node:assert/strict";
import {
  buildMerkleTree,
  canonicalJson,
  computeKeyFingerprint,
  generateIdentity,
  generateInclusionProof,
  hashLeaf,
  hashNode,
  signFile,
  verifyFile,
  verifyInclusionProof,
  bytesToHex,
  FORMAT_VERSION,
} from "../src/crypto-core.js";

test("canonicalJson produces deterministic sorted output regardless of key order", () => {
  const a = { z: 1, a: { d: 4, b: [3, { y: 2, x: 1 }] }, m: undefined };
  const b = { a: { b: [3, { x: 1, y: 2 }], d: 4 }, z: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(canonicalJson(a), '{"a":{"b":[3,{"x":1,"y":2}],"d":4},"z":1}');
});

test("domain separation guarantees leaf hash != internal node hash for identical byte payload", async () => {
  const left = new Uint8Array(32).fill(0xaa);
  const right = new Uint8Array(32).fill(0xbb);
  const combined = new Uint8Array(64);
  combined.set(left, 0);
  combined.set(right, 32);

  const asLeaf = bytesToHex(await hashLeaf(combined));
  const asNode = bytesToHex(await hashNode(left, right));
  assert.notEqual(asLeaf, asNode);
});

test("Merkle tree handles empty, single-byte, exact-boundary, and odd multi-chunk files", async () => {
  const emptyTree = await buildMerkleTree(new Uint8Array(0), 16);
  assert.equal(emptyTree.byteLength, 0);
  assert.equal(emptyTree.leafCount, 1);

  const oneByte = await buildMerkleTree(new Uint8Array([42]), 16);
  assert.equal(oneByte.leafCount, 1);
  assert.notEqual(oneByte.root, emptyTree.root);

  const exact = await buildMerkleTree(new Uint8Array(32).fill(7), 16);
  assert.equal(exact.leafCount, 2);

  const odd = await buildMerkleTree(new Uint8Array(49).fill(9), 16);
  assert.equal(odd.leafCount, 4);

  const fiveChunks = await buildMerkleTree(new Uint8Array(70).fill(5), 16);
  assert.equal(fiveChunks.leafCount, 5);
  assert.equal(fiveChunks.levels.length, 4);
});

test("Merkle inclusion proofs verify every leaf and reject tampered proof nodes", async () => {
  const data = new Uint8Array(100);
  for (let i = 0; i < data.length; i++) data[i] = i;
  const tree = await buildMerkleTree(data, 16);

  for (let i = 0; i < tree.leafCount; i++) {
    const proof = generateInclusionProof(tree, i);
    assert.equal(await verifyInclusionProof(proof), true);
  }

  const badProof = generateInclusionProof(tree, 2);
  badProof.leafHash = tree.leafHashes[0];
  assert.equal(await verifyInclusionProof(badProof), false);
});

test("signFile + verifyFile round-trip passes for authentic file", async () => {
  const identity = await generateIdentity("Acme Insurance QA");
  const content = new TextEncoder().encode("Policy #88412 — Inspection verified on site.");
  const cert = await signFile({
    bytes: content,
    fileName: "inspection-report.txt",
    mimeType: "text/plain",
    identity,
    chunkSize: 16,
    note: "Initial claim submission",
  });

  assert.equal(cert.payload.version, FORMAT_VERSION);
  const res = await verifyFile({
    bytes: content,
    certificate: cert,
    pinnedFingerprint: identity.fingerprint,
  });

  assert.equal(res.verified, true);
  assert.equal(res.status, "VERIFIED");
  assert.equal(res.tamperedChunks.length, 0);
  assert.equal(res.checks.signatureValid, true);
  assert.equal(res.checks.merkleRootMatch, true);
  assert.equal(res.checks.pinnedKeyMatch, true);
});

test("single-bit flip is caught with exact tampered chunk and byte range localization", async () => {
  const identity = await generateIdentity("Legal Evidence Team");
  const original = new Uint8Array(64).fill(0x41);
  const cert = await signFile({
    bytes: original,
    fileName: "contract.bin",
    identity,
    chunkSize: 16,
  });

  const tampered = original.slice();
  tampered[35] ^= 0x01; // Flip 1 single bit in chunk index 2 (bytes 32..47)

  const res = await verifyFile({ bytes: tampered, certificate: cert });
  assert.equal(res.verified, false);
  assert.equal(res.status, "TAMPERED_FILE");
  assert.equal(res.tamperedChunks.length, 1);
  assert.equal(res.tamperedChunks[0].index, 2);
  assert.equal(res.tamperedChunks[0].startByte, 32);
  assert.equal(res.tamperedChunks[0].endByte, 47);
  assert.equal(res.tamperedChunks[0].reason, "modified");
});

test("appended and truncated bytes are detected accurately", async () => {
  const identity = await generateIdentity("Escrow Signer");
  const original = new Uint8Array(32).fill(0x55);
  const cert = await signFile({
    bytes: original,
    fileName: "wire.pdf",
    identity,
    chunkSize: 16,
  });

  const appended = new Uint8Array(40).fill(0x55);
  const resAppended = await verifyFile({ bytes: appended, certificate: cert });
  assert.equal(resAppended.status, "TAMPERED_FILE");
  assert.equal(resAppended.tamperedChunks[0].reason, "appended");

  const truncated = original.subarray(0, 16);
  const resTruncated = await verifyFile({ bytes: truncated, certificate: cert });
  assert.equal(resTruncated.status, "TAMPERED_FILE");
  assert.equal(resTruncated.tamperedChunks[0].reason, "missing");
});

test("forged certificate fields and pinned-key mismatch are strictly rejected", async () => {
  const identity = await generateIdentity("Issuer A");
  const other = await generateIdentity("Issuer B");
  const content = new TextEncoder().encode("Invoice $14,500.00");
  const cert = await signFile({
    bytes: content,
    fileName: "invoice-101.txt",
    identity,
  });

  // Alter timestamp inside certificate payload
  const forged = structuredClone(cert);
  forged.payload.issuedAt = "2020-01-01T00:00:00.000Z";
  const resForged = await verifyFile({ bytes: content, certificate: forged });
  assert.equal(resForged.verified, false);
  assert.equal(resForged.status, "FORGED_CERTIFICATE");

  // Alter issuer fingerprint without matching public key
  const badFp = structuredClone(cert);
  badFp.payload.issuer.fingerprint = await computeKeyFingerprint(other.publicKeyJwk);
  const resBadFp = await verifyFile({ bytes: content, certificate: badFp });
  assert.equal(resBadFp.verified, false);
  assert.equal(resBadFp.status, "INVALID_IDENTITY");

  // Valid signature, but wrong pinned signer
  const resUntrusted = await verifyFile({
    bytes: content,
    certificate: cert,
    pinnedFingerprint: other.fingerprint,
  });
  assert.equal(resUntrusted.verified, false);
  assert.equal(resUntrusted.status, "UNTRUSTED_SIGNER");
});
