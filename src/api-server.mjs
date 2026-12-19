/**
 * TruthHash Business REST API Server (v1.0.0)
 *
 * Zero-dependency Node.js HTTP server exposing signing, verification,
 * identity generation, and SVG proof badge endpoints for B2B integrations.
 *
 * Endpoints:
 *   GET  /health         — Service health & cryptographic spec
 *   POST /v1/identity    — Generate a new ECDSA P-256 signing identity
 *   POST /v1/sign        — Sign base64/text payload & return certificate (+ optional SVG badge)
 *   POST /v1/verify      — Verify payload against certificate & localize tampered chunks
 */

import http from "node:http";
import { timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  ALGORITHM_NAME,
  DEFAULT_CHUNK_SIZE,
  FORMAT_VERSION,
  MERKLE_ALGORITHM,
  base64ToBytes,
  generateIdentity,
  signFile,
  verifyFile,
} from "./crypto-core.js";
import { generateProofBadgeSvg } from "./badge.js";

const MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB

function timingEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function sendJson(res, statusCode, payload, allowedOrigin = "*") {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Headers": "Content-Type, x-api-key",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.pause();
        const err = new Error("Request payload exceeds maximum allowed size.");
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error("Invalid JSON request body.");
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function decodePayloadBytes(body) {
  if (typeof body.contentBase64 === "string") {
    return base64ToBytes(body.contentBase64);
  }
  if (typeof body.contentText === "string") {
    return new TextEncoder().encode(body.contentText);
  }
  const err = new Error("Provide either 'contentBase64' or 'contentText'.");
  err.statusCode = 400;
  throw err;
}

export function createTruthHashServer({
  apiKey = process.env.TRUTHHASH_API_KEY || "",
  allowedOrigin = process.env.ALLOWED_ORIGIN || "*",
} = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": allowedOrigin,
        "Access-Control-Allow-Headers": "Content-Type, x-api-key",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      });
      res.end();
      return;
    }

    const url = new URL(req.url || "/", "http://127.0.0.1");
    const path = url.pathname;

    if (req.method === "GET" && path === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "truthhash-api",
        version: FORMAT_VERSION,
        algorithm: ALGORITHM_NAME,
        merkleAlgorithm: MERKLE_ALGORITHM,
      }, allowedOrigin);
      return;
    }

    if (apiKey) {
      const provided = typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : "";
      if (!timingEqualStrings(provided, apiKey)) {
        sendJson(res, 401, { ok: false, error: "Unauthorized: invalid or missing x-api-key header." }, allowedOrigin);
        return;
      }
    }

    try {
      if (req.method === "POST" && path === "/v1/identity") {
        const body = await readJsonBody(req);
        const identity = await generateIdentity(
          typeof body.label === "string" && body.label.trim() ? body.label.trim() : "TruthHash API Signer"
        );
        sendJson(res, 201, { ok: true, identity }, allowedOrigin);
        return;
      }

      if (req.method === "POST" && path === "/v1/sign") {
        const body = await readJsonBody(req);
        const bytes = decodePayloadBytes(body);
        if (!body.identity || !body.identity.privateKeyJwk || !body.identity.publicKeyJwk) {
          sendJson(res, 400, { ok: false, error: "Missing valid 'identity' object with publicKeyJwk and privateKeyJwk." }, allowedOrigin);
          return;
        }
        const chunkSize =
          Number.isInteger(body.chunkSize) && body.chunkSize > 0
            ? body.chunkSize
            : DEFAULT_CHUNK_SIZE;
        const certificate = await signFile({
          bytes,
          fileName: typeof body.fileName === "string" ? body.fileName : "unnamed-file",
          mimeType: typeof body.mimeType === "string" ? body.mimeType : "application/octet-stream",
          identity: body.identity,
          chunkSize,
          includeChunkHashes: body.includeChunkHashes !== false,
          note: typeof body.note === "string" ? body.note : "",
        });

        let badgeSvg = null;
        if (body.includeBadgeSvg === true) {
          badgeSvg = await generateProofBadgeSvg({
            fileName: certificate.payload.file.name,
            merkleRoot: certificate.payload.file.merkleRoot,
            signerFingerprint: certificate.payload.issuer.fingerprint,
            issuedAt: certificate.payload.issuedAt,
            verified: true,
          });
        }

        sendJson(res, 200, { ok: true, certificate, badgeSvg }, allowedOrigin);
        return;
      }

      if (req.method === "POST" && path === "/v1/verify") {
        const body = await readJsonBody(req);
        const bytes = decodePayloadBytes(body);
        if (!body.certificate) {
          sendJson(res, 400, { ok: false, error: "Missing 'certificate' object." }, allowedOrigin);
          return;
        }
        const result = await verifyFile({
          bytes,
          certificate: body.certificate,
          pinnedFingerprint:
            typeof body.pinnedFingerprint === "string" && body.pinnedFingerprint.trim()
              ? body.pinnedFingerprint.trim()
              : null,
        });
        sendJson(res, 200, { ok: true, result }, allowedOrigin);
        return;
      }

      sendJson(res, 404, { ok: false, error: "Not found." }, allowedOrigin);
    } catch (err) {
      const code = Number.isInteger(err?.statusCode) ? err.statusCode : 500;
      sendJson(res, code, { ok: false, error: err?.message || "Internal server error." }, allowedOrigin);
    }
  });
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || "127.0.0.1";
  const server = createTruthHashServer();
  server.listen(port, host, () => {
    console.log(`TruthHash Business API listening on http://${host}:${port}`);
  });
}
