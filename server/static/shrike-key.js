"use strict";
/* ShrikeKey: browser driver for the Shrike-fi board ("axyvoracomputelabs") as a
 * hardware security key over Web Serial. Drop this one file into any web app.
 *
 *   const key = new ShrikeKey({ log: console.log });
 *   key.addEventListener("state",   () => render(key.connected, key.ready, key.info));
 *   key.addEventListener("approve", (e) => showBoardCode(e.detail.code));
 *   await key.autoConnect();                 // or: await key.connect()  (user gesture)
 *   await key.unlock("123456");              // PIN, then the user presses the board button
 *   const reg  = await key.register(rpIdHash, clientDataHash);
 *   const auth = await key.authenticate(rpIdHash, clientDataHash, [credId, ...]);
 *   const p    = await key.ping(rpIdHash, nonce);
 *
 * The wire protocol and the server-side checks are in server/sk_protocol.py.
 *
 * Reliability:
 *  - Replies are matched to requests by op name. After a timeout, or when a port
 *    is opened, the driver sends "sk sync <n>" and drops every line until the board
 *    echoes n. A late reply can therefore never be handed to the next request.
 *  - Unplug, replug, a board reset or a closed stream are all detected. The driver
 *    reconnects by itself to a port this site was already granted.
 *  - With several granted boards it uses the first one that answers. "Port busy"
 *    (another tab, the Arduino Serial Monitor) is reported clearly.
 *  - Two links to the board: USB (Web Serial: desktop Chrome/Edge) and Bluetooth LE
 *    (Web Bluetooth: Android Chrome, desktop Chrome/Edge). Same line protocol on both.
 * Events: state, approve {code}, press, boot {id}, line {text}, error {message}
 */
(function (root) {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const LINE_MAX = 2047;                                    // firmware lineBuf[2048]
  const NUS = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";       // Nordic-UART-style service
  const NUS_RX = "6e400002-b5a3-f393-e0a9-e50e24dcca9e";    // page -> board (write)
  const NUS_TX = "6e400003-b5a3-f393-e0a9-e50e24dcca9e";    // board -> page (notify)
  const BLE_CHUNK = 180;
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

  function parseSk(line) {
    const parts = line.trim().split(/\s+/);
    if (parts[0] !== "SK" || parts.length < 2) return null;
    const out = { status: parts[1] };
    const rest = parts.slice(2);
    if (out.status === "ERR") { out.reason = rest.join(" "); return out; }
    if (rest.length && !rest[0].includes("=")) out.op = rest.shift();
    for (const kv of rest) {
      const i = kv.indexOf("=");
      if (i > 0) out[kv.slice(0, i)] = kv.slice(i + 1);
    }
    return out;
  }

  function friendlyOpenError(e) {
    const m = String((e && e.message) || e);
    if (/already open/i.test(m)) return null;                       // ours, fine
    if (e && (e.name === "NetworkError" || /failed to open/i.test(m)))
      return "The board's port is busy. Close the Arduino Serial Monitor or the other browser tab using the board, then connect again.";
    if (e && e.name === "NotFoundError") return "No board was selected.";
    if (e && e.name === "SecurityError") return "Web Serial is blocked here. Use Chrome or Edge on http://localhost or https.";
    return m;
  }

  class ShrikeKey extends EventTarget {
    constructor(opts = {}) {
      super();
      this.serial = opts.serial || (typeof navigator !== "undefined" ? navigator.serial : undefined);
      this.bluetooth = opts.bluetooth || (typeof navigator !== "undefined" ? navigator.bluetooth : undefined);
      this.ble = null;              // { device, rx, tx, onNotify, onGone }
      this.bleDevice = null;        // remembered for reconnects
      this.transport = null;        // "usb" | "ble"
      this.lineBuf = "";
      this.dec = new TextDecoder();
      this.baudRate = opts.baudRate || 115200;
      this.logFn = opts.log || (() => {});
      this.reconnectMs = opts.reconnectMs || 1500;
      this.port = null; this.writer = null; this.reader = null;
      this.connected = false; this.ready = false; this.info = null; this.starting = false;
      this.waiters = [];            // { ops, resolve, reject, timer }
      this.needSync = true;         // re-align replies before the next command
      this.syncWait = null;         // { id, resolve }
      this.busy = Promise.resolve();
      this.manualClose = false;
      this.connecting = null;
      this.reconnectTimer = null;
      if (this.serial && this.serial.addEventListener) {
        this.serial.addEventListener("connect", () => { if (!this.connected) this.autoConnect(); });
      }
    }

    static supportsSerial() { return typeof navigator !== "undefined" && "serial" in navigator; }
    static supportsBluetooth() { return typeof navigator !== "undefined" && "bluetooth" in navigator; }
    static supported() { return ShrikeKey.supportsSerial() || ShrikeKey.supportsBluetooth(); }
    get name() { return (this.info && this.info.name) || "axyvoracomputelabs"; }

    log(t) { try { this.logFn(t); } catch (_) { /* ignore */ } }
    emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
    setState(patch) { Object.assign(this, patch); this.emit("state", { connected: this.connected, ready: this.ready, info: this.info }); }

    // ---------------------------------------------------------------- connect --
    // reopen a board this site was already granted, without a prompt
    async autoConnect() {
      if (this.connected) return true;
      if (!this.serial && !this.bluetooth) return false;
      if (this.connecting) return this.connecting;
      this.connecting = (async () => {
        if (!this.serial) return this.autoConnectBle();
        const ports = await this.serial.getPorts();
        for (const p of ports) {
          try {
            if (await this.open(p, { probe: ports.length > 1 })) return true;
          } catch (e) {
            const msg = friendlyOpenError(e);
            if (msg) { this.log(`! ${msg}`); this.emit("error", { message: msg }); }
          }
        }
        return this.autoConnectBle();
      })().finally(() => { this.connecting = null; });
      return this.connecting;
    }

    async autoConnectBle() {
      if (!this.bluetooth) return false;
      let devices = this.bleDevice ? [this.bleDevice] : [];
      if (!devices.length && this.bluetooth.getDevices) {
        try { devices = await this.bluetooth.getDevices(); } catch (_) { devices = []; }
      }
      for (const d of devices) {
        try { if (await this.openBle(d)) return true; } catch (e) { this.log(`! bluetooth: ${e.message}`); }
      }
      return false;
    }

    // user gesture: pick a board over Bluetooth LE
    async connectBluetooth() {
      if (!this.bluetooth) throw new Error("This browser has no Web Bluetooth. Use Chrome on Android, Windows, macOS or Linux.");
      let device;
      try {
        device = await this.bluetooth.requestDevice({
          filters: [{ services: [NUS] }, { namePrefix: "axyvora" }, { namePrefix: "Shrike" }],
          optionalServices: [NUS],
        });
      } catch (e) {
        throw new Error(e && e.name === "NotFoundError" ? "No board was selected." : (e.message || String(e)));
      }
      if (this.connected) await this.disconnect();
      return this.openBle(device);
    }

    async openBle(device) {
      this.manualClose = false;
      const server = await device.gatt.connect();
      const svc = await server.getPrimaryService(NUS);
      const rx = await svc.getCharacteristic(NUS_RX);
      const tx = await svc.getCharacteristic(NUS_TX);
      const onNotify = (ev) => this.feed(this.dec.decode(ev.target.value, { stream: true }));
      const onGone = () => this.onBleGone(device);
      tx.addEventListener("characteristicvaluechanged", onNotify);
      device.addEventListener("gattserverdisconnected", onGone);
      await tx.startNotifications();          // the first encrypted access triggers pairing
      this.ble = { device, rx, tx, onNotify, onGone };
      this.bleDevice = device;
      this.transport = "ble";
      this.lineBuf = "";
      this.needSync = true;
      this.setState({ connected: true, ready: false, info: null, starting: true });
      await this.write("\n");
      await this.refreshInfo({ attempts: 6 }).catch(() => null);
      return true;
    }

    async onBleGone(device) {
      if (!this.ble || this.ble.device !== device) return;
      this.log("! bluetooth link lost");
      await this.teardown();
      this.scheduleReconnect();
    }

    // user gesture: pick a board (or switch to another one)
    async connect() {
      if (!this.serial) throw new Error("This browser has no Web Serial. Use Chrome or Edge on desktop.");
      let port;
      try { port = await this.serial.requestPort(); } catch (e) { throw new Error(friendlyOpenError(e)); }
      if (this.connected && port === this.port) return true;
      if (this.connected) await this.disconnect();
      try { return await this.open(port, { probe: false }); } catch (e) {
        throw new Error(friendlyOpenError(e) || "could not open the board");
      }
    }

    async open(port, { probe }) {
      this.manualClose = false;
      try {
        await port.open({ baudRate: this.baudRate, bufferSize: 4096 });
      } catch (e) {
        if (friendlyOpenError(e) !== null) throw e;                    // not "already open"
      }
      this.port = port;
      this.writer = port.writable.getWriter();
      this.transport = "usb";
      this.lineBuf = "";
      this.needSync = true;
      this.setState({ connected: true, ready: false, info: null, starting: true });
      this.readLoop(port);
      await this.write("\n");                                          // flush any half line
      const info = await this.refreshInfo({ attempts: probe ? 2 : 8 }).catch(() => null);
      if (!info && probe) {                                            // not a Shrike board
        this.log("! no answer on this port, trying the next one");
        await this.disconnect();
        return false;
      }
      return true;
    }

    async disconnect() {
      this.manualClose = true;
      clearTimeout(this.reconnectTimer);
      await this.teardown();
    }

    async teardown() {
      const port = this.port;
      this.port = null;
      for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.reject(new Error("board disconnected")); }
      this.needSync = true;
      try { if (this.reader) await this.reader.cancel(); } catch (_) { /* gone */ }
      try { if (this.writer) { this.writer.releaseLock(); } } catch (_) { /* gone */ }
      this.writer = null;
      try { if (port) await port.close(); } catch (_) { /* gone */ }
      const ble = this.ble;
      this.ble = null;
      if (ble) {
        try { ble.tx.removeEventListener("characteristicvaluechanged", ble.onNotify); } catch (_) { /* gone */ }
        try { ble.device.removeEventListener("gattserverdisconnected", ble.onGone); } catch (_) { /* gone */ }
        try { if (this.manualClose && ble.device.gatt.connected) ble.device.gatt.disconnect(); } catch (_) { /* gone */ }
      }
      this.transport = null;
      if (this.connected || this.ready) this.setState({ connected: false, ready: false, info: null, starting: false });
    }

    async readLoop(port) {
      const dec = new TextDecoder();
      let buf = "";
      // a non-fatal error (framing, parity, buffer overrun) gives a fresh readable stream
      while (this.port === port && port.readable) {
        this.reader = port.readable.getReader();
        try {
          for (;;) {
            const { value, done } = await this.reader.read();
            if (done) break;
            this.feed(dec.decode(value, { stream: true }));
          }
        } catch (e) {
          this.log(`! serial: ${e.message}`);
        } finally {
          try { this.reader.releaseLock(); } catch (_) { /* already */ }
          this.reader = null;
        }
        if (this.port !== port) return;                                 // closed on purpose
        await sleep(50);
        if (!port.readable) break;                                      // fatal: unplugged
      }
      if (this.port !== port) return;
      this.log("! board connection lost");
      await this.teardown();
      this.scheduleReconnect();
    }

    scheduleReconnect(tries = 40) {
      if (this.manualClose || tries <= 0) return;
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = setTimeout(async () => {
        if (this.connected || this.manualClose) return;
        const ok = await this.autoConnect().catch(() => false);
        if (!ok) this.scheduleReconnect(tries - 1);
      }, this.reconnectMs);
    }

    // ---------------------------------------------------------------- lines --
    feed(text) {
      this.lineBuf += text;
      if (this.lineBuf.length > 65536) this.lineBuf = this.lineBuf.slice(-4096);
      let i;
      while ((i = this.lineBuf.indexOf("\n")) >= 0) {
        const line = this.lineBuf.slice(0, i).replace(/\r$/, "");
        this.lineBuf = this.lineBuf.slice(i + 1);
        if (line) this.onLine(line);
      }
    }

    onLine(line) {
      this.log(line);
      this.emit("line", { text: line });
      const p = parseSk(line);
      if (!p) return;
      if (p.status === "EVT") return this.onEvent(p);
      if (this.syncWait) {
        if (p.status === "OK" && p.op === "sync" && p.n === this.syncWait.id) this.syncWait.resolve();
        else this.log("  (stale reply dropped)");
        return;
      }
      const w = this.waiters[0];
      if (!w) return;
      if (p.status === "OK" && w.ops && !w.ops.includes(p.op)) { this.log("  (unexpected reply ignored)"); return; }
      this.waiters.shift();
      clearTimeout(w.timer);
      w.resolve(p);
    }

    onEvent(p) {
      if (p.op === "ready") this.setState({ ready: true });
      else if (p.op === "locked") this.setState({ ready: false });
      else if (p.op === "boot") {
        // the board restarted: a new random boot key, and it is locked again
        this.needSync = false;                                          // nothing is pending on a fresh boot
        for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.reject(new Error("the board restarted")); }
        this.setState({ ready: false });
        this.emit("boot", { id: p.id });
        this.refreshInfo({ attempts: 3 }).catch(() => {});
      } else if (p.op === "approve") this.emit("approve", { code: p.code });
      else if (p.op === "press") this.emit("press", {});
    }

    async write(text) {
      const bytes = new TextEncoder().encode(text);
      if (this.ble) {
        for (let i = 0; i < bytes.length; i += BLE_CHUNK) {
          const part = bytes.slice(i, i + BLE_CHUNK);
          if (this.ble.rx.writeValueWithResponse) await this.ble.rx.writeValueWithResponse(part);
          else await this.ble.rx.writeValue(part);
        }
        return;
      }
      if (!this.writer) throw new Error("board not connected");
      await this.writer.write(bytes);
    }

    // one command at a time; resolves with its SK OK <op> / SK ERR reply
    request(line, { ops = null, timeoutMs = 30000, logAs } = {}) {
      const run = async () => {
        if (!this.connected) throw new Error("board not connected");
        if (line.length > LINE_MAX) throw new Error("command too long for the board");
        if (this.needSync) await this.resync();
        const reply = new Promise((resolve, reject) => {
          const w = { ops, resolve, reject };
          w.timer = setTimeout(() => {
            const i = this.waiters.indexOf(w);
            if (i >= 0) { this.waiters.splice(i, 1); this.needSync = true; reject(new Error("board did not answer in time")); }
          }, timeoutMs);
          this.waiters.push(w);
        });
        this.log(`> ${logAs || line}`);
        await this.write(line + "\n");
        return reply;
      };
      const next = this.busy.then(run, run);
      this.busy = next.catch(() => {});
      return next;
    }

    // drop everything the board still owes to earlier (timed-out) commands
    async resync(timeoutMs = 1200) {
      const id = Math.random().toString(36).slice(2, 10);
      let timer;
      const done = new Promise((resolve, reject) => {
        this.syncWait = { id, resolve };
        timer = setTimeout(() => reject(new Error("board did not answer (sync)")), timeoutMs);
      });
      try {
        await this.write(`sk sync ${id}\n`);
        await done;
        this.needSync = false;
      } finally {
        clearTimeout(timer);
        this.syncWait = null;
      }
    }

    // ------------------------------------------------------------- commands --
    async refreshInfo({ attempts = 3 } = {}) {
      for (let a = 0; a < attempts && this.connected; a++) {
        try {
          const r = await this.request("sk info", { ops: ["info"], timeoutMs: 2000 });
          if (r.status !== "OK") throw new Error(`board: ${r.reason}`);
          this.setState({ info: r, ready: r.ready === "1", starting: false });
          return r;
        } catch (e) {
          if (!this.connected) break;
          this.log(`  board still starting (${e.message})`);
          await sleep(500);                                             // FPGA load / Wi-Fi time sync
        }
      }
      throw new Error("the board does not answer - is the ShrikeFi firmware flashed?");
    }

    async unlock(pin, { buttonMs = 12000 } = {}) {
      if (!/^\d{6}$/.test(pin)) throw new Error("device PIN is 6 digits");
      if (this.ready) return true;
      const r = await this.request(`pin ${pin}`, { ops: ["pin"], timeoutMs: 8000, logAs: "pin ******" });
      if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
      this.emit("press", {});
      const t0 = Date.now();
      while (!this.ready && this.connected && Date.now() - t0 < buttonMs) await sleep(25);
      if (!this.ready) throw new Error("the button was not pressed in time - unlock again");
      return true;
    }

    async register(rpIdHash, clientDataHash) {
      const r = await this.request(`sk register ${rpIdHash} ${clientDataHash}`, { ops: ["reg"], timeoutMs: 40000 });
      if (r.status !== "OK") throw Object.assign(new Error(`board refused: ${r.reason}`), { reason: r.reason });
      this.refreshInfo({ attempts: 1 }).catch(() => {});
      return r;
    }

    // tries each allowed credential; returns the first one this board owns
    async authenticate(rpIdHash, clientDataHash, credIds) {
      if (!credIds.length) throw new Error("no security keys on this account");
      let last = null;
      for (const id of credIds) {
        const r = await this.request(`sk auth ${rpIdHash} ${clientDataHash} ${id}`, { ops: ["auth"], timeoutMs: 40000 });
        if (r.status === "OK") return r;
        last = r.reason;
        if (r.reason !== "unknown-credential") break;
      }
      throw Object.assign(new Error(last === "unknown-credential"
        ? "This board holds none of the keys registered to this account. Use another board or a recovery code."
        : `board refused: ${last}`), { reason: last });
    }

    // ------------------------------------------------ Ethereum (Sign-In with Ethereum) --
    async ethAddress() {
      const r = await this.request("eth addr", { ops: ["eth"], timeoutMs: 4000 });
      if (r.status !== "OK") throw new Error(r.reason === "no-wallet"
        ? "this board has no wallet yet - create one with 'create' in the serial console"
        : `board: ${r.reason}`);
      return r.addr;
    }

    // EIP-191 personal_sign of a text message; the board hashes it itself, so it can
    // never be tricked into signing a transaction hash. Needs unlock + a button press.
    async ethSignMessage(text) {
      const hex = toHex(new TextEncoder().encode(text));
      const r = await this.request(`eth sign ${hex}`, { ops: ["eth"], timeoutMs: 40000 });
      if (r.status !== "OK") throw new Error(`board refused: ${r.reason.replace(/-/g, " ")}`);
      return { signature: r.sig, address: r.addr };
    }

    // ------------------------------------------------------ authenticator vault --
    async otpList() {
      const r = await this.request("otp list", { ops: ["otp"], timeoutMs: 8000 });
      if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
      return ShrikeKey.parseOtpList(r.list || "");
    }

    async otpCodes() {
      const r = await this.request("otp code all", { ops: ["otp"], timeoutMs: 8000 });
      if (r.status !== "OK") throw Object.assign(new Error(`board: ${r.reason.replace(/-/g, " ")}`), { reason: r.reason });
      const out = {};
      for (const part of (r.codes || "").split(",").filter(Boolean)) {
        const [idx, code, left] = part.split(":");
        out[idx] = { code, left: Number(left) };
      }
      return { codes: out, time: Number(r.t) };
    }

    async otpAdd({ label, issuer = "", secret, digits = 6, period = 30, algorithm = "SHA1" }) {
      const b = (s) => ShrikeKey.b64u(new TextEncoder().encode(s || "-"));
      const line = `otp add ${b(label)} ${b(issuer)} ${secret} ${digits} ${period} ${algorithm}`;
      const r = await this.request(line, { ops: ["otp"], timeoutMs: 40000, logAs: "otp add (secret hidden)" });
      if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
      return Number(r.added);
    }

    async otpDelete(idx) {
      const r = await this.request(`otp del ${idx}`, { ops: ["otp"], timeoutMs: 40000 });
      if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
    }

    async otpSetTime(unix) {
      const r = await this.request(`otp time ${Math.floor(unix)}`, { ops: ["otp"], timeoutMs: 40000 });
      if (r.status !== "OK") throw new Error(`board: ${r.reason.replace(/-/g, " ")}`);
    }

    static b64u(bytes) {
      let s = "";
      for (const b of bytes) s += String.fromCharCode(b);
      return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    static unb64u(s) {
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
      return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    }

    // "0:<b64u label>:<b64u issuer>:6:30:SHA1,1:..."
    static parseOtpList(list) {
      return list.split(",").filter(Boolean).map((e) => {
        const [idx, label, issuer, digits, period, algorithm] = e.split(":");
        const l = ShrikeKey.unb64u(label), i = ShrikeKey.unb64u(issuer);
        return { idx: Number(idx), label: l === "-" ? "" : l, issuer: i === "-" ? "" : i,
                 digits: Number(digits), period: Number(period), algorithm };
      });
    }

    async ping(rpIdHash, nonce) {
      const r = await this.request(`sk ping ${rpIdHash} ${nonce}`, { ops: ["ping"], timeoutMs: 8000 });
      if (r.status !== "OK") throw new Error(`board: ${r.reason}`);
      return r;
    }
  }

  ShrikeKey.parseSk = parseSk;
  root.ShrikeKey = ShrikeKey;
  if (typeof module !== "undefined" && module.exports) module.exports = ShrikeKey;
})(typeof globalThis !== "undefined" ? globalThis : this);
