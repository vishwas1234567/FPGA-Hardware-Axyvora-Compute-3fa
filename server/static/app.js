"use strict";
/* ShrikeFi 3FA web client.
 * Talks to the server over fetch() and to the Shrike-fi board over Web Serial.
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
function parseSk(line) {
  const parts = line.trim().split(/\s+/);
  if (parts[0] !== "SK" || parts.length < 2) return null;
  const out = { status: parts[1] };
  const rest = parts.slice(2);
  if (out.status === "ERR") { out.reason = rest.join(" "); return out; }
  if (rest.length && !rest[0].includes("=")) out.op = rest.shift();
  for (const kv of rest) { const i = kv.indexOf("="); out[kv.slice(0, i)] = kv.slice(i + 1); }
  return out;
}

const dev = {
  port: null, writer: null, buf: "", waiters: [], busy: Promise.resolve(),
  connected: false, ready: false, info: null, onApprove: null,

  supported() { return "serial" in navigator; },

  // after a page reload, reopen a board the user already granted (no prompt)
  async autoConnect() {
    if (!this.supported() || this.connected) return;
    const ports = await navigator.serial.getPorts();
    if (ports.length === 1) {
      try { await this.connect(ports[0]); } catch (e) { log(`! auto-connect failed: ${e.message}`); }
    }
  },

  async connect(existing) {
    if (!this.supported()) throw new Error("This browser has no Web Serial. Use Chrome or Edge on desktop.");
    this.port = existing || await navigator.serial.requestPort();
    await this.port.open({ baudRate: 115200 });
    // keep DTR/RTS low so the ESP32 is not reset (which would re-flash the FPGA and drop the session)
    try { await this.port.setSignals({ dataTerminalReady: false, requestToSend: false }); } catch (_) { /* not all adapters */ }
    this.writer = this.port.writable.getWriter();
    this.connected = true;
    this.readLoop();
    this.port.addEventListener("disconnect", () => this.lost());
    await sleep(200);
    await this.refreshInfo();
  },

  lost() {
    this.connected = false; this.ready = false; this.info = null;
    for (const w of this.waiters.splice(0)) w.reject(new Error("board disconnected"));
    ui.device();
  },

  async readLoop() {
    const dec = new TextDecoder();
    const reader = this.port.readable.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        this.buf += dec.decode(value, { stream: true });
        let i;
        while ((i = this.buf.indexOf("\n")) >= 0) {
          const line = this.buf.slice(0, i).replace(/\r$/, "");
          this.buf = this.buf.slice(i + 1);
          if (line) this.onLine(line);
        }
      }
    } catch (e) {
      log(`! read error: ${e.message}`);
    } finally {
      reader.releaseLock();
      this.lost();
    }
  },

  onLine(line) {
    log(line);
    const p = parseSk(line);
    if (!p) return;
    if (p.status === "EVT") {
      if (p.op === "ready") { this.ready = true; ui.device(); }
      if (p.op === "locked" || p.op === "boot") { this.ready = false; ui.device(); }
      if (p.op === "boot") {
        ui.msg(`The board restarted with a new random boot key (${p.id || "?"}). Sessions bound to the old one end.`);
        if (presenceTimer) presenceTick();
      }
      if (p.op === "approve" && this.onApprove) this.onApprove(p.code);
      if (p.op === "press") ui.pressHint(true);
      return;
    }
    const w = this.waiters.shift();
    if (w) w.resolve(p);
  },

  async send(line, logAs) {
    log(`> ${logAs || line}`);
    await this.writer.write(new TextEncoder().encode(line + "\n"));
  },

  // one request at a time; resolves with the next SK OK / SK ERR line
  request(line, timeoutMs = 30000, logAs) {
    const run = async () => {
      if (!this.connected) throw new Error("board not connected");
      const p = new Promise((resolve, reject) => {
        const w = { resolve, reject };
        this.waiters.push(w);
        setTimeout(() => {
          const i = this.waiters.indexOf(w);
          if (i >= 0) { this.waiters.splice(i, 1); reject(new Error("board did not answer in time")); }
        }, timeoutMs);
      });
      await this.send(line, logAs);
      return p;
    };
    const next = this.busy.then(run, run);
    this.busy = next.catch(() => {});
    return next;
  },

  async refreshInfo() {
    const r = await this.request("sk info", 5000);
    if (r.status !== "OK") throw new Error(`board: ${r.reason}`);
    this.info = r;
    this.ready = r.ready === "1";
    ui.device();
    return r;
  },

  async unlock(pin) {
    const r = await this.request(`pin ${pin}`, 8000, "pin ******");
    if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
    ui.pressHint(true);
    for (let t = 0; t < 480 && !this.ready; t++) await sleep(25);    // 12 s button window
    ui.pressHint(false);
    if (!this.ready) throw new Error("button was not pressed in time - unlock again");
  },
};

function log(text) {
  const el = $("log");
  el.textContent += text + "\n";
  if (el.textContent.length > 20000) el.textContent = el.textContent.slice(-15000);
  el.scrollTop = el.scrollHeight;
}

// ================================================================ UI ==
const DEVICE_NAME = "axyvoracomputelabs";
let keyAfterUnlock = false;   // "Use security key" pressed while locked: continue right after PIN + button
const VIEWS = ["v-home", "v-totp", "v-reg-totp", "v-key", "v-codes", "v-account"];
const state = { stage: null, username: null, keyMode: null, codesNext: null };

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
    pill.textContent = !dev.connected ? "board: not connected" : dev.ready ? "board: unlocked" : "board: locked";
    $("btnConnect").hidden = dev.connected;
    $("devInfo").hidden = !dev.connected;
    $("f-pin").hidden = !dev.connected || dev.ready;
    if (dev.info) {
      $("devId").textContent = dev.info.device === "none" ? "(created on first use)" : dev.info.device;
      $("devFw").textContent = dev.info.fw;
      $("devName").textContent = dev.info.name || DEVICE_NAME;
    }
    $("devState").textContent = dev.ready ? "unlocked (60 s session)" : "locked";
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
    ui.show("v-totp");
  });
});

$("f-totp").addEventListener("submit", (ev) => {
  ev.preventDefault();
  guarded(ev.submitter, async () => {
    try {
      await api("/api/login/totp", { code: formData(ev.target).code });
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
  $("btnUseKey").textContent = reg ? "Register security key" : "Use security key";
  ui.device();
  ui.show("v-key");
  // board already unlocked: start straight away, no extra click
  if (mode === "login" && dev.connected && dev.ready) $("btnUseKey").click();
}

function showMatch(serverCode) {
  $("matchBox").hidden = false;
  $("codeServer").textContent = fmtCode(serverCode);
  $("codeDevice").textContent = "waiting…";
  $("matchVerdict").textContent = "";
  dev.onApprove = (code) => {
    $("codeDevice").textContent = fmtCode(code);
    const ok = code === serverCode;
    $("matchVerdict").textContent = ok
      ? "✓ Codes match - press the button on the board to approve"
      : "✗ Codes DIFFER - do NOT press the button. Something is relaying a different request.";
    $("matchVerdict").className = `verdict ${ok ? "good" : "bad"}`;
    ui.pressHint(ok);
  };
}

async function ensureBoard() {
  if (!dev.connected) await dev.connect();
  if (!dev.ready) {
    keyAfterUnlock = true;
    $("f-pin").hidden = false;
    $("f-pin").querySelector("input").focus();
    throw new Error("Enter the device PIN on the right and press the board's button - sign-in continues automatically.");
  }
}

$("btnUseKey").addEventListener("click", (ev) => guarded(ev.currentTarget, async () => {
  await ensureBoard();
  const ch = await api("/api/key/begin", {});
  showMatch(ch.matchCode);
  try {
    if (ch.kind === "shrike.create") await doRegister(ch);
    else await doAuth(ch);
  } finally {
    dev.onApprove = null;
    ui.pressHint(false);
  }
}));

async function doRegister(ch) {
  const r = await dev.request(`sk register ${ch.rpIdHash} ${ch.clientDataHash}`, 40000);
  if (r.status !== "OK") throw new Error(`board refused: ${r.reason}`);
  const out = await api("/api/key/register/finish", {
    cred: r.cred, pub: r.pub, attpub: r.attpub, attsig: r.attsig, sig: r.sig, code: r.code,
    name: $("keyName").value,
  });
  await dev.refreshInfo().catch(() => {});
  if (out.recoveryCodes) {
    showCodes(out.recoveryCodes, "account");
  } else {
    await openAccount();
    ui.msg(out.note ? `Key added. Note: ${out.note}.` : "Security key added.", out.note ? "err" : "ok");
  }
}

async function doAuth(ch) {
  if (!ch.allow.length) throw new Error("no security keys on this account");
  let last = null;
  for (const k of ch.allow) {
    const r = await dev.request(`sk auth ${ch.rpIdHash} ${ch.clientDataHash} ${k.credId}`, 40000);
    if (r.status === "OK") {
      await api("/api/key/auth/finish", {
        cred: r.cred, counter: Number(r.counter), sig: r.sig, code: r.code, bootpub: r.bootpub,
      });
      return openAccount();
    }
    last = r.reason;
    if (r.reason !== "unknown-credential") break;            // board owns it but refused: stop
  }
  throw new Error(last === "unknown-credential"
    ? "This board holds none of the keys registered to this account. Use another board or a recovery code."
    : `board refused: ${last}`);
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
    const cells = [k.name, null, String(k.counter), ago(k.lastUsed)];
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
  if (a.bootId) {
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
    const r = await dev.request(`sk ping ${b.rpIdHash} ${b.nonce}`, 8000);
    if (r.status !== "OK") throw new Error(`board: ${r.reason}`);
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
if (dev.supported()) dev.autoConnect();

$("f-pin").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const input = ev.target.querySelector("input");
  const pin = input.value;
  input.value = "";
  guarded(ev.submitter, async () => {
    if (!/^\d{6}$/.test(pin)) throw new Error("device PIN is 6 digits");
    await dev.unlock(pin);
    if (!$("v-key").hidden && (keyAfterUnlock || state.keyMode === "login")) {
      keyAfterUnlock = false;
      $("btnUseKey").click();                       // continue the key step without another click
    } else {
      ui.msg("Board unlocked. Now use the security key.", "ok");
    }
  });
});

if (!dev.supported()) {
  $("devHint").textContent = "This browser has no Web Serial. Open this page in Chrome or Edge on a desktop to use the board.";
  $("btnConnect").disabled = true;
}

ui.device();
route().catch((e) => ui.msg(e.message));
