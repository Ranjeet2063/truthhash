# TruthHash v1.0.0

**Zero-server cryptographic authenticity & byte-level tamper-detection engine.**

Sign any file (PDF, image, invoice, legal document, video) locally using **RFC 6962 style domain-separated SHA-256 Merkle Trees** and **ECDSA P-256** signatures. Detect tampering down to the exact chunk and byte range — files never leave the user's device.

## Quick Start

```bash
# Run automated cryptographic invariant tests (Node.js >= 20)
npm test

# Serve locally on http://localhost:8080
npm run serve
```

## Cryptographic Design

- **Leaf Hash**: `SHA-256(0x00 || chunk)` (prevents leaf/node confusion)
- **Parent Hash**: `SHA-256(0x01 || left || right)` (domain separation)
- **Odd-Node Promotion**: Promoted upward without duplication (prevents duplicate-leaf ambiguity)
- **Canonical Payload**: Recursively sorted-key UTF-8 JSON signed with `ECDSA P-256 / SHA-256`
- **Tamper Localization**: Optional `chunkHashes` identify exact modified, missing, or appended byte ranges
- **Pinned Signer Mode**: Verifiers can enforce a specific SHA-256 issuer key fingerprint

## Project Structure

- `src/crypto-core.js` — Zero-dependency Web Crypto ES Module (browser + Node.js)
- `src/app.js` — Interactive browser workbench (Sign, Verify, Identity, 1-Click Tamper Demo)
- `index.html` & `styles.css` — US-market SaaS landing page + printable audit certificate support
- `test/crypto-core.test.mjs` — Automated cryptographic test suite

## US Market Monetization Plan

- **Free ($0/mo)**: Unlimited local verification & single-bit tamper detection (viral PLG loop)
- **Pro ($29/mo)**: Unlimited signed certificates, branded PDF/QR audit reports, pinned signers
- **Business API ($499/mo)**: Batch signing/verify REST API, webhooks, team key registry
- **Enterprise ($2,500+/mo)**: HSM/KMS custody, SOC 2 / HIPAA exports, SLA

Recommended Day-1 payment setup: **Paddle** or **Lemon Squeezy** (Merchant of Record handles US sales tax & global payouts).
