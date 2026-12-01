"use strict";
/* ShrikeFi 3FA web client.
 * Talks to the server over fetch(), to the Shrike-fi board over Web Serial (USB) or
 * Web Bluetooth, to passkeys / FIDO2 keys over WebAuthn, and to Ethereum wallets
 * over EIP-1193 (window.ethereum).
 * Protocol: server/sk_protocol.py. The board only sees hashes; the server
 * verifies every signature, so this page can never forge a factor. */

const $ = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fmtCode = (c) => (c && c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c || "");

// ======================================================== server API ==
async function api(path, body) {
  const opt = body === undefined
    ? { method: "GET" }
    : { method: "POST", headers: { "Content-Type": "application/json", "X-Shrike": "1" }, body: JSON.stringify(body) };
  const r = await fetch(path, { ...opt, credentials: "same-origin" });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(j.error || `${r.status} ${r.statusText}`);
    e.status = r.status; e.data = j;
    throw e;
  }
  return j;
}

// ===================================================== Shrike-fi board ==
// The board driver (Web Serial, reconnects, reply matching) lives in shrike-key.js
// so other 3FA apps can reuse it unchanged.
const dev = new ShrikeKey({ log });
let onApprove = null;
let wasConnected = false;

dev.addEventListener("state", () => {
  ui.device();
  if (dev.connected && !wasConnected) onBoardConnected();
  wasConnected = dev.connected;
});
dev.addEventListener("approve", (e) => { if (onApprove) onApprove(e.detail.code); });
dev.addEventListener("press", () => ui.pressHint(true));
dev.addEventListener("error", (e) => ui.msg(e.detail.message));
dev.addEventListener("boot", (e) => {
  ui.msg(`The board restarted with a new random boot key (${e.detail.id || "?"}). Sessions bound to the old one end.`);
  if (presenceTimer) presenceTick();
});

function log(text) {
  const el = $("log");
  el.textContent += text + "\n";
  if (el.textContent.length > 20000) el.textContent = el.textContent.slice(-15000);
  el.scrollTop = el.scrollHeight;
}

// ================================================================ UI ==
const DEVICE_NAME = "axyvoracomputelabs";
const USER_KEY = "shrike.lastUser";
let keyAfterUnlock = false;
let keyRunning = false;

function rememberUser(u) { try { localStorage.setItem(USER_KEY, u); } catch (_) { /* private mode */ } }
function lastUser() { try { return localStorage.getItem(USER_KEY) || ""; } catch (_) { return ""; } }

// plugging in / connecting the board takes you straight to the right sign-in step
function onBoardConnected() {
  const view = VIEWS.find((v) => !$(v).hidden);
  if (view === "v-home") {
    document.querySelector('.tab[data-tab="login"]').click();
    const f = $("f-login");
    const u = lastUser();
    if (u && !f.username.value) f.username.value = u;
    (f.username.value ? f.password : f.username).focus();
    ui.msg(`${dev.name} connected - sign in with your password, authenticator code and this board.`, "ok");
  } else if (view === "v-totp" || view === "v-reg-totp") {
    $(view).querySelector("input").focus();
  } else if (view === "v-key") {
    if (dev.ready) startKey();
    else { keyAfterUnlock = true; $("f-pin").hidden = false; $("f-pin").querySelector("input").focus(); }
  } else if (view === "v-account") {
    openAccount().catch(() => {});
  }
}   // "Use security key" pressed while locked: continue right after PIN + button
const VIEWS = ["v-home", "v-totp", "v-reg-totp", "v-key", "v-codes", "v-account"];
const state = { stage: null, username: null, keyMode: null, codesNext: null, keyKinds: null };

const ui = {
  show(id) {
    for (const v of VIEWS) $(v).hidden = v !== id;
    this.msg();
    const f = { "v-home": 0, "v-totp": 1, "v-reg-totp": 1, "v-key": 2, "v-codes": 3, "v-account": 3 }[id];
    document.querySelectorAll("#factors li").forEach((li, i) => {
      li.classList.toggle("done", i < f);
      li.classList.toggle("active", i === f);
    });
    document.querySelectorAll(".uname").forEach((e) => { e.textContent = state.username || ""; });
    const first = $(id).querySelector("input:not([type=hidden])");
    if (first) setTimeout(() => first.focus(), 50);
  },
  msg(text, kind = "err") {
    const m = $("msg");
    m.hidden = !text;
    m.textContent = text || "";
    m.className = `msg ${kind}`;
  },
  device() {
    const pill = $("devPill");
    pill.className = "pill " + (!dev.connected ? "off" : dev.ready ? "ready" : "on");
    pill.textContent = !dev.connected ? "board: not connected"
      : `${dev.name}${dev.transport === "ble" ? " (BT)" : ""}: ${dev.ready ? "unlocked" : dev.starting ? "starting…" : "locked"}`;
    $("btnConnect").hidden = dev.connected || !ShrikeKey.supportsSerial();
    $("btnConnectBle").hidden = dev.connected || !ShrikeKey.supportsBluetooth();
    $("devInfo").hidden = !dev.connected;
    $("f-pin").hidden = !dev.connected || dev.ready;
    if (dev.info) {
      $("devId").textContent = dev.info.device === "none" ? "(created on first use)" : dev.info.device;
      $("devFw").textContent = dev.info.fw;
      $("devName").textContent = dev.info.name || DEVICE_NAME;
    }
    $("devState").textContent = dev.ready ? "unlocked (60 s session)" : dev.starting ? "starting… (loading FPGA)" : "locked";
    $("btnSwitch").hidden = !dev.connected;
    $("ks-conn").className = dev.connected ? "done" : "cur";
    $("ks-unlock").className = dev.ready ? "done" : dev.connected ? "cur" : "";
    $("ks-match").className = dev.ready ? "cur" : "";
  },
  pressHint(on) { $("pressHint").hidden = !on; },
};

function busy(btn, on) { if (btn) btn.disabled = on; }

async function guarded(btn, fn) {
  busy(btn, true);
  try { await fn(); } catch (e) {
    ui.msg(e.message);
    if (e.data && e.data.restart) await route();
  } finally { busy(btn, false); }
}

function formData(form) { return Object.fromEntries(new FormData(form).entries()); }

// ============================================================ routing ==
async function route() {
  const s = await api("/api/session");
  state.stage = s.stage;
  state.username = s.username || null;
  if (s.stage !== "full") stopPresence();
  if (s.ended) { ui.show("v-home"); ui.msg(s.ended); return; }
  switch (s.stage) {
    case "pw": return ui.show("v-totp");
    case "totp": return openKey("login");
    case "reg_key": return openKey("register");
    case "full": return openAccount();
    case "reg_totp":                                         // QR is not recoverable after reload
      await api("/api/logout", {});
      return ui.show("v-home");
    default: return ui.show("v-home");
  }
}

// ======================================================= login flow ==
$("f-login").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const btn = ev.submitter;
  guarded(btn, async () => {
    const d = formData(ev.target);
    await api("/api/login/password", { username: d.username, password: d.password });
    ev.target.reset();
    state.username = d.username.trim().toLowerCase();
    rememberUser(state.username);
    ui.show("v-totp");
  });
});

$("f-totp").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    try {
      const r = await api("/api/login/totp", { code: formData(ev.target).code });
      state.keyKinds = r.keyKinds || null;
    } catch (e) {
      ev.target.reset();
      if (e.status === 403 || e.status === 429) { await route(); }
      throw e;
    }
    ev.target.reset();
    openKey("login");
  });
});

$("f-recovery").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    const r = await api("/api/login/recovery", { code: formData(ev.target).code });
    ev.target.reset();
    await openAccount();
    ui.msg(`Signed in with a recovery code. ${r.recoveryLeft} left - register a new board now.`, "ok");
  });
});

// ================================================= registration flow ==
$("f-register").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    const d = formData(ev.target);
    if (d.password !== d.password2) throw new Error("passwords do not match");
    const r = await api("/api/register/start", { username: d.username, password: d.password });
    ev.target.reset();
    state.username = d.username.trim().toLowerCase();
    $("qr").textContent = "";
    if (window.QRCode) new window.QRCode($("qr"), { text: r.uri, width: 200, height: 200, correctLevel: window.QRCode.CorrectLevel.M });
    else $("qr").textContent = "QR library missing - use the manual key";
    $("totpSecret").textContent = r.secret.replace(/(.{4})/g, "$1 ").trim();
    ui.show("v-reg-totp");
  });
});

$("f-reg-totp").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    await api("/api/register/totp", { code: formData(ev.target).code });
    ev.target.reset();
    $("qr").textContent = "";
    $("totpSecret").textContent = "";
    openKey("register");
  });
});

// ======================================================= security key ==
function openKey(mode) {
  state.keyMode = mode;
  const reg = mode !== "login";
  $("keyTitle").textContent = mode === "add" ? "Add another security key" : reg ? "Register your Shrike-fi key" : "Use your Shrike-fi key";
  $("keyIntro").textContent = reg
    ? "The board creates a new key pair for this site. Only its public key leaves the board."
    : "The board signs a one-time challenge from the server with the key you registered.";
  $("keyNameWrap").hidden = !reg;
  $("keyName").value = (dev.info && dev.info.name) || DEVICE_NAME;
  $("btnRecovery").hidden = mode !== "login";
  $("f-recovery").hidden = true;
  $("matchBox").hidden = true;
  $("btnUseKey").textContent = reg ? "Register Shrike board" : "Use Shrike board";
  $("btnPasskey").textContent = reg ? "Register passkey or FIDO2 key" : "Use passkey or FIDO2 key";
  const kinds = state.keyKinds;
  const hasBoard = reg || !kinds || kinds.includes("shrike");
  $("btnUseKey").hidden = !hasBoard || !ShrikeKey.supported();
  $("btnPasskey").hidden = !Passkey.supported() || (!reg && kinds && !kinds.includes("webauthn"));
  $("passkeyHint").hidden = $("btnPasskey").hidden;
  if ($("btnUseKey").hidden && $("btnPasskey").hidden) {
    $("keyIntro").textContent = "This browser cannot reach your board or passkeys. Open this page in Chrome, Edge, Safari or Firefox, or use a recovery code.";
  }
  ui.device();
  ui.show("v-key");
  // board already unlocked: start straight away, no extra click
  if (mode === "login" && hasBoard && dev.connected && dev.ready) startKey();
  else if (mode === "login" && dev.connected) { keyAfterUnlock = true; $("f-pin").querySelector("input").focus(); }
}

function showMatch(serverCode) {
  $("matchBox").hidden = false;
  $("codeServer").textContent = fmtCode(serverCode);
  $("codeDevice").textContent = "waiting…";
  $("matchVerdict").textContent = "";
  onApprove = (code) => {
    $("codeDevice").textContent = fmtCode(code);
    const ok = code === serverCode;
    $("matchVerdict").textContent = ok
      ? "✓ Codes match - press the button on the board to approve"
      : "✗ Codes DIFFER - do NOT press the button. Something is relaying a different request.";
    $("matchVerdict").className = `verdict ${ok ? "good" : "bad"}`;
    ui.pressHint(ok);
  };
}

function startKey() { if (!keyRunning) $("btnUseKey").click(); }

async function ensureBoard() {
  if (!dev.connected) {
    if (ShrikeKey.supportsSerial()) await dev.connect();
    else if (ShrikeKey.supportsBluetooth()) await dev.connectBluetooth();
    else throw new Error("This browser cannot reach the board directly. Use 'passkey or FIDO2 key' (the board in FIDO2 mode over USB-C).");
  }
  if (!dev.info) await dev.refreshInfo();
  if (!dev.ready) {
    keyAfterUnlock = true;
    $("f-pin").hidden = false;
    $("f-pin").querySelector("input").focus();
    throw new Error("Enter the device PIN on the right and press the board's button - sign-in continues automatically.");
  }
}

$("btnUseKey").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  if (keyRunning) return;
  keyRunning = true;
  try {
    await ensureBoard();
    const ch = await api("/api/key/begin", {});
    showMatch(ch.matchCode);
    if (ch.kind === "shrike.create") await doRegister(ch);
    else await doAuth(ch);
  } finally {
    keyRunning = false;
    onApprove = null;
    ui.pressHint(false);
  }
}));

async function doRegister(ch) {
  const r = await dev.register(ch.rpIdHash, ch.clientDataHash);
  const out = await api("/api/key/register/finish", {
    cred: r.cred, pub: r.pub, attpub: r.attpub, attsig: r.attsig, sig: r.sig, code: r.code,
    name: $("keyName").value,
  });
  if (out.recoveryCodes) {
    showCodes(out.recoveryCodes, "account");
  } else {
    await openAccount();
    ui.msg(out.note ? `Key added. Note: ${out.note}.` : "Security key added.", out.note ? "err" : "ok");
  }
}

async function doAuth(ch) {
  const r = await dev.authenticate(ch.rpIdHash, ch.clientDataHash, ch.allow.map((k) => k.credId));
  await api("/api/key/auth/finish", {
    cred: r.cred, counter: Number(r.counter), sig: r.sig, code: r.code, bootpub: r.bootpub,
  });
  await openAccount();
  ui.msg(`Signed in with ${dev.name}. All three factors verified.`, "ok");
}

$("btnRecovery").addEventListener("click", () => {
  $("f-recovery").hidden = !$("f-recovery").hidden;
  if (!$("f-recovery").hidden) $("f-recovery").querySelector("input").focus();
});

// ================================================= recovery codes ==
function showCodes(codes, next) {
  state.codesNext = next;
  const ul = $("codeList");
  ul.textContent = "";
  for (const c of codes) { const li = document.createElement("li"); li.textContent = c; ul.appendChild(li); }
  $("btnDlCodes").onclick = () => {
    const txt = `ShrikeFi 3FA recovery codes for ${state.username}\nEach works once.\n\n${codes.join("\n")}\n`;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([txt], { type: "text/plain" }));
    a.download = `shrikefi-recovery-${state.username}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  ui.show("v-codes");
}

$("btnCodesDone").addEventListener("click", () => {
  $("codeList").textContent = "";
  openAccount();
});

// ============================================================ account ==
function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

async function openAccount() {
  const a = await api("/api/keys");
  state.username = a.username;
  const tb = $("keyRows");
  tb.textContent = "";
  for (const k of a.keys) {
    const tr = document.createElement("tr");
    const mine = k.kind === "shrike" && dev.info && dev.info.device === k.deviceId;
    const label = k.kind === "webauthn" ? `${k.name} · passkey` : k.name;
    const cells = [mine ? `${label} (this board)` : label, null, String(k.counter), ago(k.lastUsed)];
    cells.forEach((txt, i) => {
      const td = document.createElement("td");
      if (i === 1) { const c = document.createElement("code"); c.textContent = k.deviceId.slice(0, 12) + "…"; c.title = k.deviceId; td.appendChild(c); }
      else td.textContent = txt;
      tr.appendChild(td);
    });
    const td = document.createElement("td");
    const ren = document.createElement("button"); ren.className = "link"; ren.textContent = "Rename";
    ren.onclick = () => guarded(ren, async () => {
      const name = prompt("New name", k.name);
      if (name) { await api("/api/keys/rename", { id: k.id, name }); await openAccount(); }
    });
    const del = document.createElement("button"); del.className = "link danger"; del.textContent = "Remove";
    del.disabled = a.keys.length <= 1;
    del.title = a.keys.length <= 1 ? "Add another key before removing your last one" : "";
    del.onclick = () => guarded(del, async () => {
      if (!confirm(`Remove "${k.name}"? That board will no longer sign you in.`)) return;
      await api("/api/keys/delete", { id: k.id });
      await openAccount();
      ui.msg("Key removed.", "ok");
    });
    td.append(ren, " ", del);
    tr.appendChild(td);
    tb.appendChild(tr);
  }
  $("recLeft").textContent = `${a.recoveryLeft} of 10`;
  renderWallets(a.wallets || []);
  if (a.auth === "webauthn") {
    stopPresence();
    presenceView("good", "Signed in with a passkey / FIDO2 key. This session follows the normal 15-minute idle timeout.");
  } else if (a.bootId) {
    presenceView("good", `Bound to this power-on of your board (boot key ${a.bootId}). Unplugging or restarting the board signs you out.`);
    startPresence();
  } else {
    stopPresence();
    presenceView("warn", `Not bound to a board (signed in during registration or with a recovery code). This session ends in ${Math.ceil((a.unboundLeft || 0) / 60)} min. Sign in with your board for a bound session.`);
  }
  const ev = $("events");
  ev.textContent = "";
  for (const e of a.events) {
    const li = document.createElement("li");
    li.textContent = `${new Date(e.ts * 1000).toLocaleString()} · ${e.event} · ${e.ip || ""}`;
    if (e.event.startsWith("fail")) li.className = "bad";
    ev.appendChild(li);
  }
  ui.show("v-account");
}

// ================================================ board presence ==
// Every ~25 s the board signs a fresh server nonce with this power-on's boot key.
// The server ends the session after PRESENCE_TTL (75 s) without a valid proof.
let presenceTimer = null;
let presenceBusy = false;

function presenceView(kind, text) {
  const p = $("presence");
  p.className = `presence ${kind}`;
  p.textContent = text;
}

function startPresence() {
  if (presenceTimer) return;
  presenceTimer = setInterval(presenceTick, 25000);
  presenceTick();
}

function stopPresence() {
  clearInterval(presenceTimer);
  presenceTimer = null;
}

async function presenceTick() {
  if (presenceBusy) return;
  presenceBusy = true;
  try {
    if (!dev.connected) {
      presenceView("warn", "Board not connected - reconnect it within a minute or you will be signed out.");
      return;
    }
    const b = await api("/api/presence/begin", {});
    const r = await dev.ping(b.rpIdHash, b.nonce);
    if (r.boot !== b.bootId) {
      presenceView("warn", `This board's boot key (${r.boot}) is not the one this session is bound to (${b.bootId}).`);
    }
    await api("/api/presence/finish", { sig: r.sig });
    if (r.boot === b.bootId) {
      presenceView("good", `Board present · boot key ${b.bootId} · checked ${new Date().toLocaleTimeString()}`);
    }
  } catch (e) {
    if (e.data && e.data.restart) {
      stopPresence();
      state.username = null;
      ui.show("v-home");
      ui.msg(e.message);
    } else {
      presenceView("warn", `Presence check failed: ${e.message}`);
    }
  } finally {
    presenceBusy = false;
  }
}

$("btnAddKey").addEventListener("click", () => openKey("add"));

$("btnRegen").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  if (!confirm("Replace all recovery codes? The old ones stop working.")) return;
  const r = await api("/api/recovery/regenerate", {});
  showCodes(r.recoveryCodes, "account");
}));

document.addEventListener("click", (ev) => {
  const t = ev.target.closest("[data-action=logout]");
  if (!t) return;
  guarded(t, async () => {
    stopPresence();
    await api("/api/logout", {});
    state.username = null;
    ui.show("v-home");
  });
});

// ============================================================== tabs ==
document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t === tab));
  $("f-login").hidden = tab.dataset.tab !== "login";
  $("f-register").hidden = tab.dataset.tab !== "register";
  ui.msg();
}));

// ======================================================= board panel ==
$("btnConnect").addEventListener("click", (ev) => guarded(ev.currentTarget, () => dev.connect()));
$("btnConnectBle").addEventListener("click", (ev) => guarded(ev.currentTarget, () => dev.connectBluetooth()));
$("btnSwitch").addEventListener("click", (ev) => guarded(ev.currentTarget, () => dev.connect()));

$("f-pin").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const input = ev.target.querySelector("input");
  const pin = input.value;
  input.value = "";
  guarded(ev.submitter, async () => {
    try { await dev.unlock(pin); } finally { ui.pressHint(false); }
    if (!$("v-key").hidden && (keyAfterUnlock || state.keyMode === "login")) {
      keyAfterUnlock = false;
      startKey();                                   // continue the key step without another click
    } else if (!$("v-home").hidden) {
      ui.msg("Board unlocked for 60 s - sign in now and the key step runs by itself.", "ok");
    } else {
      ui.msg("Board unlocked. Now use the security key.", "ok");
    }
  });
});

if (!ShrikeKey.supported()) {
  $("devHint").textContent = "This browser cannot talk to the board over USB or Bluetooth (for example Safari on iPhone). "
    + "Use 'passkey or FIDO2 key' instead: plug the board in over USB-C in FIDO2 mode, or use your phone's passkey.";
}
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});

ui.device();
route().then(() => (ShrikeKey.supported() ? dev.autoConnect() : null)).catch((e) => ui.msg(e.message));

// ================================================== passkeys / FIDO2 ==
$("btnPasskey").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  const opts = await api("/api/webauthn/begin", {});
  let out;
  try {
    out = opts.mode === "create" ? await Passkey.create(opts.publicKey) : await Passkey.get(opts.publicKey);
  } catch (e) {
    throw new Error(Passkey.friendlyError(e));
  }
  if (opts.mode === "create") {
    const r = await api("/api/webauthn/register/finish", { ...out, name: $("keyName").value === DEVICE_NAME ? "" : $("keyName").value });
    if (r.recoveryCodes) return showCodes(r.recoveryCodes, "account");
    await openAccount();
    return ui.msg("Passkey added.", "ok");
  }
  await api("/api/webauthn/auth/finish", out);
  await openAccount();
  ui.msg("Signed in with your passkey. All three factors verified.", "ok");
}));

$("btnAddPasskey").addEventListener("click", () => {
  state.keyKinds = null;
  openKey("add");
  $("keyName").value = "Passkey";
});

// ======================================== Sign-In with Ethereum (EIP-4361) ==
async function siwe(mode, useBoard) {
  let address, chainId = 1, sign;
  if (useBoard) {
    await ensureBoard().catch((e) => { if (!dev.connected) throw e; });
    if (!dev.ready) {
      keyAfterUnlock = false;
      $("f-pin").hidden = false;
      $("f-pin").querySelector("input").focus();
      throw new Error("Unlock the board first (device PIN on the right, then the button), then press this again.");
    }
    address = await dev.ethAddress();
    sign = async (msg) => (await dev.ethSignMessage(msg)).signature;
  } else {
    if (!Wallet.available()) {
      if (/Android|iPhone|iPad/i.test(navigator.userAgent)) { location.href = Wallet.mobileDeepLink(); return null; }
      throw new Error("No Ethereum wallet found in this browser. Install MetaMask, Rabby or Coinbase Wallet, or use the Shrike board's wallet.");
    }
    try { ({ address, chainId } = await Wallet.account()); } catch (e) { throw new Error(Wallet.friendlyError(e)); }
    sign = async (msg) => { try { return await Wallet.personalSign(msg, address); } catch (e) { throw new Error(Wallet.friendlyError(e)); } };
  }
  const b = await api("/api/siwe/begin", { mode, address, chainId });
  if (useBoard) ui.pressHint(true);
  try {
    const signature = await sign(b.message);
    return await api("/api/siwe/finish", { signature, name: useBoard ? DEVICE_NAME : "Wallet" });
  } finally {
    ui.pressHint(false);
  }
}

async function siweLogin(useBoard) {
  const r = await siwe("login", useBoard);
  if (!r) return;
  state.username = r.username;
  rememberUser(r.username);
  ui.show("v-totp");
  ui.msg("Wallet verified. Now the authenticator code, then your security key.", "ok");
}
$("btnSiwe").addEventListener("click", (ev) => guarded(ev.currentTarget, () => siweLogin(false)));
$("btnSiweBoard").addEventListener("click", (ev) => guarded(ev.currentTarget, () => siweLogin(true)));

function renderWallets(list) {
  const tb = $("walletRows");
  tb.textContent = "";
  if (!list.length) {
    const tr = document.createElement("tr"), td = document.createElement("td");
    td.colSpan = 4; td.className = "hint"; td.textContent = "No wallet linked yet.";
    tr.appendChild(td); tb.appendChild(tr);
    return;
  }
  for (const w of list) {
    const tr = document.createElement("tr");
    for (const [txt, cls] of [[w.name, ""], [`${w.address.slice(0, 8)}…${w.address.slice(-6)}`, "addr"], [ago(w.lastUsed), ""]]) {
      const td = document.createElement("td"); td.textContent = txt; if (cls) { td.className = cls; td.title = w.address; } tr.appendChild(td);
    }
    const td = document.createElement("td");
    const del = document.createElement("button"); del.className = "link danger"; del.textContent = "Unlink";
    del.onclick = () => guarded(del, async () => {
      if (!confirm(`Unlink ${w.address}? It will no longer replace your password.`)) return;
      await api("/api/wallets/delete", { id: w.id });
      await openAccount();
    });
    td.appendChild(del); tr.appendChild(td); tb.appendChild(tr);
  }
}
$("btnLinkWallet").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  if (await siwe("link", false)) { await openAccount(); ui.msg("Wallet linked.", "ok"); }
}));
$("btnLinkBoardWallet").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  if (await siwe("link", true)) { await openAccount(); ui.msg("Board wallet linked.", "ok"); }
}));
