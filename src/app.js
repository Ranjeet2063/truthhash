import {
  formatBytes,
  generateIdentity,
  shortHash,
  signFile,
  verifyFile,
} from "./crypto-core.js";
import { generateProofBadgeSvg } from "./badge.js";
import { verifyLicenseKey } from "./license.js";

const IDENTITY_STORAGE_KEY = "truthhash.identity.v1";
const TRIAL_STORAGE_KEY = "truthhash.trial.v1";
const LICENSE_STORAGE_KEY = "truthhash.license.v1";
const TRIAL_MAX_DAYS = 7;
const TRIAL_MAX_SIGNS = 3;

const state = {
  identity: null,
  signFileBytes: null,
  signFileName: "",
  signFileType: "application/octet-stream",
  lastCert: null,
  verifyFileBytes: null,
  verifyFileName: "",
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function downloadBlob(content, filename, mimeType = "application/json") {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${tabName}`);
  });
}

function wireDropzone(zoneEl, inputEl, onFile) {
  zoneEl.addEventListener("dragover", (e) => {
    e.preventDefault();
    zoneEl.classList.add("dragover");
  });
  zoneEl.addEventListener("dragleave", () => zoneEl.classList.remove("dragover"));
  zoneEl.addEventListener("drop", async (e) => {
    e.preventDefault();
    zoneEl.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) await onFile(file);
  });
  inputEl.addEventListener("change", async () => {
    const file = inputEl.files?.[0];
    if (file) await onFile(file);
  });
}

function renderIdentity() {
  const el = $("identity-info");
  if (!state.identity) {
    el.innerHTML = `<div class="muted">Initializing signing identity...</div>`;
    return;
  }
  el.innerHTML = `
    <div class="kv-label">Label</div><div>${escapeHtml(state.identity.label)}</div>
    <div class="kv-label">Algorithm</div><div class="mono">${escapeHtml(state.identity.algorithm)}</div>
    <div class="kv-label">Fingerprint</div><div class="mono">${escapeHtml(state.identity.fingerprint)}</div>
    <div class="kv-label">Created (UTC)</div><div class="mono">${escapeHtml(state.identity.createdAt)}</div>
  `;
}

async function ensureIdentity() {
  try {
    const saved = localStorage.getItem(IDENTITY_STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed?.publicKeyJwk && parsed?.privateKeyJwk && parsed?.fingerprint) {
        state.identity = parsed;
        renderIdentity();
        return;
      }
    }
  } catch {
    // Regenerate cleanly if localStorage is unavailable or corrupted
  }
  state.identity = await generateIdentity("Local TruthHash Signer");
  try {
    localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(state.identity));
  } catch {
    // Ignore storage quota errors
  }
  renderIdentity();
}

async function renderSignOutput(cert, elapsedMs) {
  const { payload } = cert;
  const box = $("sign-output");
  const badgeSvg = await generateProofBadgeSvg({
    fileName: payload.file.name,
    merkleRoot: payload.file.merkleRoot,
    signerFingerprint: payload.issuer.fingerprint,
    issuedAt: payload.issuedAt,
    verified: true,
  });
  state.lastBadgeSvg = badgeSvg;
  box.className = "result-box verified";
  box.innerHTML = `
    <div class="result-title">✅ Certified &amp; Signed in ${elapsedMs.toFixed(1)} ms</div>
    <div style="margin: 12px 0; max-width: 100%; overflow: hidden; border-radius: 10px;">
      ${badgeSvg.replace('width="520" height="140"', 'style="width:100%;height:auto;display:block;"')}
    </div>
    <div class="kv">
      <div class="kv-label">File</div><div>${escapeHtml(payload.file.name)} (${formatBytes(payload.file.byteLength)})</div>
      <div class="kv-label">Merkle Root</div><div class="mono">${escapeHtml(payload.file.merkleRoot)}</div>
      <div class="kv-label">Chunks</div><div>${payload.file.leafCount} × ${formatBytes(payload.file.chunkSize)}</div>
      <div class="kv-label">Issued At</div><div class="mono">${escapeHtml(payload.issuedAt)}</div>
      <div class="kv-label">Signer FP</div><div class="mono">${escapeHtml(shortHash(payload.issuer.fingerprint, 14, 10))}</div>
      <div class="kv-label">Audit Note</div><div>${escapeHtml(payload.note || "—")}</div>
    </div>
  `;
  $("download-cert-btn").disabled = false;
  $("download-badge-btn").disabled = false;
  $("send-to-verify-btn").disabled = false;
  $("tamper-test-btn").disabled = false;
  $("print-cert-btn").disabled = false;
}

function renderVerifyOutput(result, cert) {
  const box = $("verify-output");
  const isOk = result.verified;
  box.className = `result-box ${isOk ? "verified" : "failed"}`;

  const pills = [
    ["Format", result.checks.formatValid],
    ["Issuer Key", result.checks.fingerprintValid],
    ["ECDSA Signature", result.checks.signatureValid],
    ["File Size", result.checks.byteLengthMatch],
    ["Merkle Root", result.checks.merkleRootMatch],
  ];
  if (result.checks.pinnedKeyMatch !== null) {
    pills.push(["Pinned Signer", result.checks.pinnedKeyMatch]);
  }

  const pillsHtml = pills
    .map(([label, ok]) => `<span class="pill ${ok ? "ok" : "bad"}">${ok ? "✓" : "✕"} ${escapeHtml(label)}</span>`)
    .join("");

  let chunkMapHtml = "";
  const totalChunks = cert?.payload?.file?.leafCount || 0;
  if (totalChunks > 0 && totalChunks <= 64) {
    const badSet = new Set(result.tamperedChunks.map((c) => c.index));
    const displayCount = Math.max(
      totalChunks,
      result.tamperedChunks.reduce((m, c) => Math.max(m, c.index + 1), 0)
    );
    chunkMapHtml = `
      <div style="margin-top:14px; font-size:0.84rem; color: var(--text-muted);">
        Chunk Integrity Map (green = unmodified, red = tampered):
      </div>
      <div class="chunk-map">
        ${Array.from({ length: Math.min(displayCount, 64) }, (_, idx) => {
          const isBad = badSet.has(idx);
          return `<span class="chunk-cell ${isBad ? "tampered" : "clean"}" title="Chunk #${idx}">#${idx}</span>`;
        }).join("")}
      </div>
    `;
  }

  let tamperDetailsHtml = "";
  if (result.tamperedChunks.length > 0) {
    tamperDetailsHtml = `
      <div style="margin-top:12px; font-size:0.84rem;">
        <strong>Localized Tampered Regions:</strong>
        <ul style="margin:6px 0 0; padding-left:18px;">
          ${result.tamperedChunks
            .slice(0, 10)
            .map(
              (c) =>
                `<li class="mono">Chunk #${c.index} (${escapeHtml(c.reason)}): bytes ${c.startByte}–${c.endByte}</li>`
            )
            .join("")}
        </ul>
      </div>
    `;
  }

  box.innerHTML = `
    <div class="result-title">${isOk ? "✅" : "⚠️"} ${escapeHtml(result.status)}</div>
    <div>${escapeHtml(result.summary)}</div>
    <div class="checklist">${pillsHtml}</div>
    ${
      result.computedRoot
        ? `<div class="kv">
             <div class="kv-label">Computed Root</div><div class="mono">${escapeHtml(result.computedRoot)}</div>
             <div class="kv-label">Signed Root</div><div class="mono">${escapeHtml(cert?.payload?.file?.merkleRoot || "—")}</div>
           </div>`
        : ""
    }
    ${tamperDetailsHtml}
    ${chunkMapHtml}
  `;
}

function getTrialState() {
  try {
    const raw = localStorage.getItem(TRIAL_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Number.isFinite(parsed?.startedAtMs) && Number.isFinite(parsed?.signsUsed)) {
        return parsed;
      }
    }
  } catch {
    // Ignore storage errors
  }
  const fresh = { startedAtMs: Date.now(), signsUsed: 0 };
  try {
    localStorage.setItem(TRIAL_STORAGE_KEY, JSON.stringify(fresh));
  } catch {
    // Ignore storage errors
  }
  return fresh;
}

function saveTrialState(trial) {
  try {
    localStorage.setItem(TRIAL_STORAGE_KEY, JSON.stringify(trial));
  } catch {
    // Ignore storage errors
  }
}

async function checkSigningAccess() {
  const savedKey = (() => {
    try {
      return localStorage.getItem(LICENSE_STORAGE_KEY) || "";
    } catch {
      return "";
    }
  })();

  if (savedKey && state.identity?.publicKeyJwk) {
    // Note: in production, replace with the pinned TruthHash authority publicKeyJwk.
    const issuerPub = state.licenseIssuerPublicKeyJwk || state.identity.publicKeyJwk;
    const lic = await verifyLicenseKey({ licenseKey: savedKey, issuerPublicKeyJwk: issuerPub });
    if (lic.valid) {
      return { allowed: true, mode: "licensed", message: `✅ ${lic.message}`, daysRemaining: lic.daysRemaining };
    }
    if (lic.status === "EXPIRED") {
      return { allowed: false, mode: "expired", message: `🔒 ${lic.message}` };
    }
  }

  const trial = getTrialState();
  const elapsedDays = (Date.now() - trial.startedAtMs) / (24 * 60 * 60 * 1000);
  const daysLeft = Math.max(0, Math.ceil(TRIAL_MAX_DAYS - elapsedDays));
  const signsLeft = Math.max(0, TRIAL_MAX_SIGNS - trial.signsUsed);

  if (elapsedDays >= TRIAL_MAX_DAYS || signsLeft <= 0) {
    return {
      allowed: false,
      mode: "expired",
      message: "🔒 Free Trial Expired — Pay 19 USDT/mo to continue signing certificates.",
    };
  }
  return {
    allowed: true,
    mode: "trial",
    message: `Free Trial: ${daysLeft} day(s) & ${signsLeft} certificate(s) remaining`,
  };
}

async function refreshLicenseBar() {
  const bar = $("license-bar");
  const txt = $("license-status-text");
  if (!bar || !txt) return;
  const access = await checkSigningAccess();
  bar.classList.remove("expired", "licensed");
  if (access.mode === "expired") bar.classList.add("expired");
  if (access.mode === "licensed") bar.classList.add("licensed");
  txt.textContent = access.message;
  return access;
}

async function runSign({ isDemo = false } = {}) {
  if (!state.signFileBytes) {
    $("sign-output").className = "result-box failed";
    $("sign-output").innerHTML = `<div class="result-title">⚠️ Select a file first</div><div class="muted">Upload a file or click "Use Sample Invoice".</div>`;
    return;
  }
  await ensureIdentity();

  if (!isDemo) {
    const access = await refreshLicenseBar();
    if (!access.allowed) {
      $("sign-output").className = "result-box failed";
      $("sign-output").innerHTML = `<div class="result-title">🔒 Trial / License Expired</div><div>${escapeHtml(access.message)}</div>`;
      $("download-cert-btn").disabled = true;
      $("download-badge-btn").disabled = true;
      const modal = $("checkout-modal");
      if (modal) modal.hidden = false;
      return;
    }
  }

  const chunkSize = Number($("sign-chunk-size").value) || 65536;
  const note = $("sign-note").value.trim();

  const t0 = performance.now();
  const cert = await signFile({
    bytes: state.signFileBytes,
    fileName: state.signFileName,
    mimeType: state.signFileType,
    identity: state.identity,
    chunkSize,
    includeChunkHashes: true,
    note,
  });
  const elapsed = performance.now() - t0;

  if (!isDemo) {
    const trial = getTrialState();
    trial.signsUsed += 1;
    saveTrialState(trial);
    await refreshLicenseBar();
  }

  state.lastCert = cert;
  await renderSignOutput(cert, elapsed);
}

function loadSampleInvoice() {
  const sampleText = [
    "ACME ESCROW & TITLE SERVICES (USA)",
    "Invoice #: INV-2026-88412",
    "Date: 2026-12-19",
    "Beneficiary: Acme Title Escrow Trust",
    "Amount Due: $14,500.00 USD",
    "Routing Ref: Verified Wire Instructions",
    "",
    "--- Padding for multi-chunk visual demo ---",
    "A".repeat(20000),
    "B".repeat(20000),
    "C".repeat(20000),
  ].join("\n");
  state.signFileBytes = new TextEncoder().encode(sampleText);
  state.signFileName = "acme-escrow-invoice-88412.txt";
  state.signFileType = "text/plain";
  $("sign-file-label").textContent = `${state.signFileName} (${formatBytes(state.signFileBytes.length)})`;
  if (!$("sign-note").value) {
    $("sign-note").value = "Invoice #INV-2026-88412 — Verified wire instructions";
  }
}

async function runVerify() {
  const output = $("verify-output");
  if (!state.verifyFileBytes) {
    output.className = "result-box failed";
    output.innerHTML = `<div class="result-title">⚠️ Missing file</div><div>Please upload the file you want to verify.</div>`;
    return;
  }
  const rawJson = $("verify-cert-json").value.trim();
  if (!rawJson) {
    output.className = "result-box failed";
    output.innerHTML = `<div class="result-title">⚠️ Missing certificate</div><div>Please upload or paste the .truthhash.json certificate.</div>`;
    return;
  }
  let cert;
  try {
    cert = JSON.parse(rawJson);
  } catch {
    output.className = "result-box failed";
    output.innerHTML = `<div class="result-title">⚠️ Invalid JSON</div><div>Certificate text could not be parsed as valid JSON.</div>`;
    return;
  }
  const pinned = $("pinned-fp-input").value.trim() || null;
  const result = await verifyFile({
    bytes: state.verifyFileBytes,
    certificate: cert,
    pinnedFingerprint: pinned,
  });
  renderVerifyOutput(result, cert);
}

async function runLiveTamperDemo() {
  $("sign-chunk-size").value = "16384";
  loadSampleInvoice();
  await runSign({ isDemo: true });
  if (!state.signFileBytes || !state.lastCert) return;

  // Flip 1 single bit in chunk #1 (around byte 22000) to simulate invoice tampering
  const tampered = state.signFileBytes.slice();
  const tamperOffset = Math.min(22000, tampered.length - 1);
  tampered[tamperOffset] ^= 0x01;

  state.verifyFileBytes = tampered;
  state.verifyFileName = `${state.signFileName} (1-bit altered)`;
  $("verify-file-label").textContent = `${state.verifyFileName} (${formatBytes(tampered.length)})`;
  $("verify-cert-json").value = JSON.stringify(state.lastCert, null, 2);
  $("verify-cert-label").textContent = `${state.signFileName}.truthhash.json`;

  switchTab("verify");
  $("workbench").scrollIntoView({ behavior: "smooth", block: "start" });
  await runVerify();
}

function init() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  wireDropzone($("sign-dropzone"), $("sign-file-input"), async (file) => {
    state.signFileBytes = new Uint8Array(await file.arrayBuffer());
    state.signFileName = file.name;
    state.signFileType = file.type || "application/octet-stream";
    $("sign-file-label").textContent = `${file.name} (${formatBytes(file.size)})`;
  });

  wireDropzone($("verify-file-dropzone"), $("verify-file-input"), async (file) => {
    state.verifyFileBytes = new Uint8Array(await file.arrayBuffer());
    state.verifyFileName = file.name;
    $("verify-file-label").textContent = `${file.name} (${formatBytes(file.size)})`;
  });

  wireDropzone($("verify-cert-dropzone"), $("verify-cert-input"), async (file) => {
    const text = await file.text();
    $("verify-cert-json").value = text;
    $("verify-cert-label").textContent = `${file.name} (${formatBytes(file.size)})`;
  });

  $("sign-sample-btn").addEventListener("click", loadSampleInvoice);
  $("sign-action-btn").addEventListener("click", () => runSign());
  $("verify-action-btn").addEventListener("click", runVerify);

  $("download-cert-btn").addEventListener("click", () => {
    if (!state.lastCert) return;
    downloadBlob(
      JSON.stringify(state.lastCert, null, 2),
      `${state.signFileName || "file"}.truthhash.json`
    );
  });

  $("download-badge-btn").addEventListener("click", () => {
    if (!state.lastBadgeSvg) return;
    downloadBlob(
      state.lastBadgeSvg,
      `${state.signFileName || "file"}.truthhash-badge.svg`,
      "image/svg+xml"
    );
  });

  $("send-to-verify-btn").addEventListener("click", async () => {
    if (!state.signFileBytes || !state.lastCert) return;
    state.verifyFileBytes = state.signFileBytes.slice();
    state.verifyFileName = state.signFileName;
    $("verify-file-label").textContent = `${state.signFileName} (${formatBytes(state.signFileBytes.length)})`;
    $("verify-cert-json").value = JSON.stringify(state.lastCert, null, 2);
    $("verify-cert-label").textContent = `${state.signFileName}.truthhash.json`;
    switchTab("verify");
    await runVerify();
  });

  $("tamper-test-btn").addEventListener("click", async () => {
    if (!state.signFileBytes || !state.lastCert) return;
    const tampered = state.signFileBytes.slice();
    const mid = Math.floor(tampered.length / 2);
    tampered[mid] ^= 0x01;
    state.verifyFileBytes = tampered;
    state.verifyFileName = `${state.signFileName} (1-bit altered)`;
    $("verify-file-label").textContent = `${state.verifyFileName} (${formatBytes(tampered.length)})`;
    $("verify-cert-json").value = JSON.stringify(state.lastCert, null, 2);
    $("verify-cert-label").textContent = `${state.signFileName}.truthhash.json`;
    switchTab("verify");
    await runVerify();
  });

  $("print-cert-btn").addEventListener("click", () => window.print());
  $("hero-demo-btn").addEventListener("click", runLiveTamperDemo);
  $("hero-demo-btn-nav").addEventListener("click", runLiveTamperDemo);

  $("new-identity-btn").addEventListener("click", async () => {
    const label = $("identity-label-input").value.trim() || "Local TruthHash Signer";
    state.identity = await generateIdentity(label);
    try {
      localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(state.identity));
    } catch {
      // Ignore storage quota errors
    }
    renderIdentity();
  });

  $("copy-fp-btn").addEventListener("click", async () => {
    if (!state.identity) return;
    try {
      await navigator.clipboard.writeText(state.identity.fingerprint);
      $("copy-fp-btn").textContent = "Copied!";
      setTimeout(() => ($("copy-fp-btn").textContent = "Copy Fingerprint"), 1500);
    } catch {
      // Clipboard fallback ignored
    }
  });

  $("export-pub-btn").addEventListener("click", () => {
    if (!state.identity) return;
    downloadBlob(
      JSON.stringify(
        {
          label: state.identity.label,
          algorithm: state.identity.algorithm,
          fingerprint: state.identity.fingerprint,
          publicKeyJwk: state.identity.publicKeyJwk,
        },
        null,
        2
      ),
      `truthhash-public-key-${state.identity.fingerprint.slice(0, 12)}.json`
    );
  });

  const CHECKOUT_CONFIG = {
    salesEmail: "guptakumarranjeet150@gmail.com",
    // Account 1 PUBLIC receiving wallet addresses ONLY (never private keys or recovery phrases):
    cryptoWallets: {
      base: "0xb0CAfcDaC8bcC240D473b2260aD891354245AD84",
      erc20: "0xb0CAfcDaC8bcC240D473b2260aD891354245AD84",
      stellar: "GAP5YJSTB6RJ3IH76KPYSRH435G5GPV4EAX5B2NF4HA3THMSGENCHTW2",
      trc20: "",
    },
    networkLabels: {
      trc20: "USDT (TRC20 — Tron)",
      base: "USDT / USDC (Base)",
      erc20: "USDT (ERC20 — Ethereum)",
      stellar: "USDC (Stellar Network)",
    },
    plans: {
      pro: {
        title: "TruthHash Pro — Crypto Checkout",
        price: "19 USDT / month (Founding Offer, reg. 29 USDT)",
        desc: "Crypto-only payment (USDT / USDC). Send the exact amount on your chosen network, then submit your Transaction Hash below.",
      },
      api: {
        title: "TruthHash Business API — Crypto Checkout",
        price: "499 USDT / month",
        desc: "Batch signing & verification REST API, webhooks, team key registry, and tamper audit logs. Paid in USDT / USDC.",
      },
      enterprise: {
        title: "TruthHash Enterprise — Crypto Checkout",
        price: "2,500+ USDT / month",
        desc: "HSM / KMS key custody, SOC 2 & HIPAA compliance exports, dedicated onboarding, and SLA. Paid in USDT / USDC.",
      },
    },
  };

  let activePlanKey = "pro";
  const modal = $("checkout-modal");
  const networkSelect = $("checkout-network");
  const walletInput = $("checkout-wallet");

  function syncWalletDisplay() {
    const net = networkSelect.value;
    const addr = (CHECKOUT_CONFIG.cryptoWallets[net] || "").trim();
    walletInput.value = addr || "Pending wallet setup — click Confirm to request address";
    $("checkout-copy-wallet-btn").disabled = !addr;
  }

  function openCheckout(planKey) {
    activePlanKey = CHECKOUT_CONFIG.plans[planKey] ? planKey : "pro";
    const plan = CHECKOUT_CONFIG.plans[activePlanKey];
    $("checkout-title").textContent = plan.title;
    $("checkout-price").textContent = plan.price;
    $("checkout-desc").textContent = plan.desc;
    $("checkout-status").textContent = "";
    syncWalletDisplay();
    modal.hidden = false;
  }

  function closeCheckout() {
    modal.hidden = true;
  }

  networkSelect.addEventListener("change", syncWalletDisplay);

  document.querySelectorAll("[data-plan]").forEach((btn) => {
    btn.addEventListener("click", () => openCheckout(btn.dataset.plan));
  });

  $("checkout-close-btn").addEventListener("click", closeCheckout);
  modal.addEventListener("click", (e) => {
    if (e.target === modal) closeCheckout();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !modal.hidden) closeCheckout();
  });

  $("checkout-copy-wallet-btn").addEventListener("click", async () => {
    const addr = (CHECKOUT_CONFIG.cryptoWallets[networkSelect.value] || "").trim();
    if (!addr) return;
    try {
      await navigator.clipboard.writeText(addr);
      $("checkout-status").textContent = `Copied ${CHECKOUT_CONFIG.networkLabels[networkSelect.value]} address!`;
    } catch {
      $("checkout-status").textContent = `Address: ${addr}`;
    }
  });

  $("checkout-submit-btn").addEventListener("click", () => {
    const plan = CHECKOUT_CONFIG.plans[activePlanKey];
    const net = networkSelect.value;
    const netLabel = CHECKOUT_CONFIG.networkLabels[net] || net;
    const buyerEmail = $("checkout-email").value.trim() || "Not specified";
    const txHash = $("checkout-txhash").value.trim() || "Requesting receiving wallet address";
    const subject = encodeURIComponent(`TruthHash Crypto Payment — ${plan.title} (${netLabel})`);
    const body = encodeURIComponent(
      `Hi Ranjeet,\n\nI am activating ${plan.title} (${plan.price}) via crypto only.\n\nNetwork: ${netLabel}\nWork Email: ${buyerEmail}\nTx Hash / Status: ${txHash}\n\nPlease confirm and activate my license.\n`
    );
    window.location.href = `mailto:${CHECKOUT_CONFIG.salesEmail}?subject=${subject}&body=${body}`;
    $("checkout-status").textContent = `Opening your email client to confirm payment with ${CHECKOUT_CONFIG.salesEmail}.`;
  });

  $("checkout-copy-btn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(CHECKOUT_CONFIG.salesEmail);
      $("checkout-status").textContent = `Copied: ${CHECKOUT_CONFIG.salesEmail}`;
    } catch {
      $("checkout-status").textContent = `Email: ${CHECKOUT_CONFIG.salesEmail}`;
    }
  });

  $("apply-license-btn").addEventListener("click", async () => {
    const key = $("license-key-input").value.trim();
    if (!key) {
      $("license-status-text").textContent = "⚠️ Paste a TH1... license key first.";
      return;
    }
    try {
      localStorage.setItem(LICENSE_STORAGE_KEY, key);
    } catch {
      // Ignore storage errors
    }
    await ensureIdentity();
    const access = await refreshLicenseBar();
    if (access.mode === "trial") {
      try {
        localStorage.removeItem(LICENSE_STORAGE_KEY);
      } catch {
        // Ignore
      }
      $("license-bar").classList.add("expired");
      $("license-status-text").textContent = "⚠️ Invalid or unrecognized license key.";
    }
  });

  ensureIdentity().then(refreshLicenseBar);
}

init();
