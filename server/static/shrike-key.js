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
 * Events: state, approve {code}, press, boot {id}, line {text}, error {message}
 */
(function (root) {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

    static supported() { return typeof navigator !== "undefined" && "serial" in navigator; }
    get name() { return (this.info && this.info.name) || "axyvoracomputelabs"; }

    log(t) { try { this.logFn(t); } catch (_) { /* ignore */ } }
    emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
    setState(patch) { Object.assign(this, patch); this.emit("state", { connected: this.connected, ready: this.ready, info: this.info }); }

    // ---------------------------------------------------------------- connect --
    // reopen a board this site was already granted, without a prompt
    async autoConnect() {
      if (!this.serial || this.connected) return this.connected;
      if (this.connecting) return this.connecting;
      this.connecting = (async () => {
        const ports = await this.serial.getPorts();
        for (const p of ports) {
          try {
            if (await this.open(p, { probe: ports.length > 1 })) return true;
          } catch (e) {
            const msg = friendlyOpenError(e);
            if (msg) { this.log(`! ${msg}`); this.emit("error", { message: msg }); }
          }
        }
        return false;
      })().finally(() => { this.connecting = null; });
      return this.connecting;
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
            buf += dec.decode(value, { stream: true });
            if (buf.length > 65536) buf = buf.slice(-4096);
            let i;
            while ((i = buf.indexOf("\n")) >= 0) {
              const line = buf.slice(0, i).replace(/\r$/, "");
              buf = buf.slice(i + 1);
              if (line) this.onLine(line);
            }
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
      if (!this.writer) throw new Error("board not connected");
      await this.writer.write(new TextEncoder().encode(text));
    }

    // one command at a time; resolves with its SK OK <op> / SK ERR reply
    request(line, { ops = null, timeoutMs = 30000, logAs } = {}) {
      const run = async () => {
        if (!this.connected) throw new Error("board not connected");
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
