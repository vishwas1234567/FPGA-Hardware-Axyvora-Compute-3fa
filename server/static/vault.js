"use strict";
/* ShrikeFi Vault: an authenticator whose secrets live on the Shrike-fi board.
 * No server involved: this page only talks to the board (USB or Bluetooth). */

const $ = (id) => document.getElementById(id);
const dev = new ShrikeKey({ log });
let accounts = [];          // [{ idx, label, issuer, digits, period, algorithm }]
let codes = {};             // idx -> { code, left, at }
let refreshTimer = null;
let refreshing = false;

function log(text) {
  const el = $("log");
  el.textContent += text + "\n";
  if (el.textContent.length > 20000) el.textContent = el.textContent.slice(-15000);
}

function msg(text, kind = "err") {
  const m = $("msg");
  m.hidden = !text;
  m.textContent = text || "";
  m.className = `msg ${kind}`;
}

async function guarded(btn, fn) {
  if (btn) btn.disabled = true;
  try { await fn(); } catch (e) { msg(e.message); } finally { if (btn) btn.disabled = false; }
}

// ============================================================ board state ==
function renderDevice() {
  const pill = $("devPill");
  pill.className = "pill " + (!dev.connected ? "off" : dev.ready ? "ready" : "on");
  pill.textContent = !dev.connected ? "board: not connected" : `${dev.name}: ${dev.ready ? "unlocked" : "locked"}`;
  $("btnConnect").hidden = dev.connected || !ShrikeKey.supportsSerial();
  $("btnConnectBle").hidden = dev.connected || !ShrikeKey.supportsBluetooth();
  $("devInfo").hidden = !dev.connected;
  $("f-pin").hidden = !dev.connected || dev.ready;
  $("devName").textContent = dev.name;
  $("devLink").textContent = dev.transport === "ble" ? "Bluetooth LE" : "USB";
  $("devState").textContent = dev.ready ? "unlocked (60 s, renew with PIN)" : dev.starting ? "starting…" : "locked";
  $("vs-conn").className = dev.connected ? "done" : "cur";
  $("vs-unlock").className = dev.ready ? "done" : dev.connected ? "cur" : "";
  $("v-locked").hidden = dev.ready;
  $("v-codes").hidden = !dev.ready;
}

let wasReady = false;
dev.addEventListener("state", () => {
  renderDevice();
  if (dev.ready && !wasReady) loadVault();
  if (!dev.ready) { stopRefresh(); codes = {}; }
  if (dev.connected && !dev.ready) $("f-pin").querySelector("input").focus();
  wasReady = dev.ready;
});
dev.addEventListener("press", () => { $("pressHint").hidden = false; });
dev.addEventListener("error", (e) => msg(e.detail.message));

$("btnConnect").addEventListener("click", (ev) => guarded(ev.currentTarget, () => dev.connect()));
$("btnConnectBle").addEventListener("click", (ev) => guarded(ev.currentTarget, () => dev.connectBluetooth()));
$("f-pin").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const input = ev.target.querySelector("input");
  const pin = input.value;
  input.value = "";
  guarded(ev.submitter, async () => {
    try { await dev.unlock(pin); } finally { $("pressHint").hidden = true; }
    msg("");
  });
});

// ================================================================ codes ==
async function loadVault() {
  try {
    accounts = await dev.otpList();
    renderList();
    await refreshCodes();
    startRefresh();
  } catch (e) {
    msg(e.message);
  }
}

function startRefresh() {
  stopRefresh();
  refreshTimer = setInterval(tick, 1000);
}
function stopRefresh() { clearInterval(refreshTimer); refreshTimer = null; }

async function refreshCodes() {
  if (refreshing || !dev.ready || !accounts.length) return;
  refreshing = true;
  try {
    const r = await dev.otpCodes();
    const now = Date.now();
    codes = {};
    for (const [idx, c] of Object.entries(r.codes)) codes[idx] = { ...c, at: now };
    $("clockBox").hidden = true;
    renderCodes();
  } catch (e) {
    if (e.reason === "clock-not-set") $("clockBox").hidden = false;
    else if (dev.ready) msg(e.message);
  } finally {
    refreshing = false;
  }
}

function tick() {
  if (!dev.ready) return;
  let expired = false;
  for (const a of accounts) {
    const c = codes[a.idx];
    if (!c || c.left - (Date.now() - c.at) / 1000 <= 0) expired = true;
  }
  if (expired) refreshCodes();
  renderCodes();
}

function fmt(code) {
  if (!code) return "••• •••";
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;
}

function renderList() {
  const ul = $("otpList");
  ul.textContent = "";
  const q = $("filter").value.trim().toLowerCase();
  const shown = accounts.filter((a) => !q || `${a.issuer} ${a.label}`.toLowerCase().includes(q));
  $("emptyHint").hidden = accounts.length > 0;
  for (const a of shown) {
    const li = document.createElement("li");
    li.dataset.idx = a.idx;
    const who = document.createElement("div");
    who.className = "who";
    const iss = document.createElement("b"); iss.textContent = a.issuer || a.label;
    const lab = document.createElement("small"); lab.textContent = a.issuer ? a.label : "";
    who.append(iss, lab);
    const code = document.createElement("button");
    code.className = "code"; code.type = "button"; code.title = "Copy";
    code.onclick = () => copy(a.idx);
    const ring = document.createElement("span"); ring.className = "ring";
    const del = document.createElement("button");
    del.className = "link danger"; del.type = "button"; del.textContent = "Remove";
    del.onclick = () => guarded(del, async () => {
      if (!confirm(`Remove ${a.issuer || ""} ${a.label} from the board? This cannot be undone.`)) return;
      await dev.otpDelete(a.idx);
      await loadVault();
      msg("Removed.", "ok");
    });
    li.append(who, code, ring, del);
    ul.appendChild(li);
  }
  renderCodes();
}

function renderCodes() {
  for (const li of $("otpList").children) {
    const a = accounts.find((x) => String(x.idx) === li.dataset.idx);
    const c = codes[li.dataset.idx];
    const left = c ? Math.max(0, Math.ceil(c.left - (Date.now() - c.at) / 1000)) : 0;
    li.querySelector(".code").textContent = fmt(c && left > 0 ? c.code : "");
    const ring = li.querySelector(".ring");
    ring.textContent = c ? `${left}s` : "";
    ring.style.setProperty("--p", a && c ? String(left / a.period) : "0");
    ring.classList.toggle("low", left <= 5);
  }
}

async function copy(idx) {
  const c = codes[idx];
  if (!c) return;
  try {
    await navigator.clipboard.writeText(c.code);
    msg("Code copied.", "ok");
    setTimeout(() => msg(""), 1500);
  } catch (_) {
    msg("Could not copy - select the code by hand.");
  }
}

$("filter").addEventListener("input", renderList);
$("btnSetClock").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  $("pressHint").hidden = false;
  try { await dev.otpSetTime(Date.now() / 1000); } finally { $("pressHint").hidden = true; }
  await refreshCodes();
}));

// ============================================================== adding ==
async function addAll(list) {
  const totp = list.filter((a) => a.type !== "hotp");
  const skipped = list.length - totp.length;
  if (!totp.length) throw new Error("Only counter-based (HOTP) accounts found; the vault stores time-based (TOTP) ones.");
  let added = 0;
  for (const a of totp) {
    msg(`Adding ${a.issuer || a.label} (${added + 1}/${totp.length}) - press the board's button…`, "ok");
    $("pressHint").hidden = false;
    try { await dev.otpAdd(a); added++; } finally { $("pressHint").hidden = true; }
  }
  await loadVault();
  msg(`${added} account${added === 1 ? "" : "s"} added to the board.${skipped ? ` ${skipped} HOTP account(s) skipped.` : ""} ` +
      "You can now delete them from your phone's authenticator once you've checked the codes match.", "ok");
}

$("f-paste").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    await addAll(OtpAuth.parse(ev.target.uri.value));
    ev.target.reset();
  });
});

$("f-manual").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  guarded(ev.submitter, async () => {
    await addAll([{ type: "totp", label: f.label.value.trim(), issuer: f.issuer.value.trim(),
                    secret: OtpAuth.normSecret(f.secret.value), digits: Number(f.digits.value),
                    period: Number(f.period.value), algorithm: f.algorithm.value }]);
    f.reset();
  });
});

document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t === tab));
  $("f-paste").hidden = tab.dataset.tab !== "paste";
  $("f-scan").hidden = tab.dataset.tab !== "scan";
  $("f-manual").hidden = tab.dataset.tab !== "manual";
  if (tab.dataset.tab !== "scan") stopCamera();
}));

// ------------------------------------------------------------ QR scanning --
let stream = null;
function detector() {
  if (!("BarcodeDetector" in window)) return null;
  try { return new window.BarcodeDetector({ formats: ["qr_code"] }); } catch (_) { return null; }
}

async function onQr(text) {
  stopCamera();
  await addAll(OtpAuth.parse(text));
}

$("btnCam").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  const det = detector();
  if (!det) throw new Error("This browser cannot read QR codes. Paste the link instead, or use Chrome on Android or macOS.");
  stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  const v = $("cam");
  v.srcObject = stream;
  v.hidden = false;
  await v.play();
  const loop = async () => {
    if (!stream) return;
    try {
      const found = await det.detect(v);
      if (found.length) return guarded(null, () => onQr(found[0].rawValue));
    } catch (_) { /* next frame */ }
    requestAnimationFrame(loop);
  };
  loop();
}));

function stopCamera() {
  if (stream) for (const t of stream.getTracks()) t.stop();
  stream = null;
  $("cam").hidden = true;
}

$("qrFile").addEventListener("change", (ev) => guarded(null, async () => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  const det = detector();
  if (!det) throw new Error("This browser cannot read QR codes from images. Paste the link instead.");
  const found = await det.detect(await createImageBitmap(file));
  if (!found.length) throw new Error("No QR code found in that image.");
  await onQr(found[0].rawValue);
}));

// ================================================================ start ==
if (!ShrikeKey.supported()) {
  $("devHint").textContent = "This browser cannot reach the board over USB or Bluetooth (for example Safari on iPhone). Open the vault in Chrome on a computer or Android phone.";
}
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
renderDevice();
dev.autoConnect().catch(() => {});
