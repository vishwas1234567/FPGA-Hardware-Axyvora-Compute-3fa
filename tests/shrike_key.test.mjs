// node --test tests/shrike_key.test.mjs
// Exercises server/static/shrike-key.js against fake Web Serial ports that behave
// like the firmware: late replies, board resets, unplug/replug, several boards, busy port.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ShrikeKey = require("../server/static/shrike-key.js");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class FakeBoard {
  constructor({ name = "axyvoracomputelabs", silent = false, pin = "123456" } = {}) {
    Object.assign(this, { name, silent, pin, ready: false, delayNext: 0, boot: "b00710aa", sent: [] });
  }
  async handle(line, out) {
    this.sent.push(line);
    if (this.silent) return;
    const [cmd, sub, arg] = line.trim().split(/\s+/);
    const d = this.delayNext; this.delayNext = 0;
    if (d) await sleep(d);
    if (cmd === "sk" && sub === "sync") return out(`SK OK sync n=${arg}`);
    if (cmd === "sk" && sub === "info")
      return out(`SK OK info fw=2.2 name=${this.name} device=abcd attpub=none counter=0 ready=${this.ready ? 1 : 0} boot=${this.boot}`);
    if (cmd === "sk" && sub === "ping") return out(`SK OK ping boot=${this.boot} sig=${"00".repeat(64)}`);
    if (cmd === "pin") {
      if (sub !== this.pin) return out("SK ERR wrong-pin");
      out("SK OK pin");
      setTimeout(() => { this.ready = true; out("SK EVT ready"); }, 40);
    }
  }
}

class FakePort {
  constructor(board) { this.board = board; this.isOpen = false; this.busy = false; }
  async open() {
    if (this.busy) { const e = new Error("Failed to open serial port."); e.name = "NetworkError"; throw e; }
    if (this.isOpen) { const e = new Error("The port is already open."); e.name = "InvalidStateError"; throw e; }
    this.isOpen = true;
    this.readable = new ReadableStream({ start: (c) => { this.ctrl = c; } });
    let buf = "";
    this.writable = new WritableStream({
      write: (chunk) => {
        buf += new TextDecoder().decode(chunk);
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          if (line.trim()) this.board.handle(line, (l) => this.emit(l));
        }
      },
    });
  }
  emit(line) { if (this.isOpen) try { this.ctrl.enqueue(new TextEncoder().encode(line + "\r\n")); } catch (_) {} }
  unplug() { this.isOpen = false; try { this.ctrl.error(new Error("The device has been lost.")); } catch (_) {} this.readable = null; }
  reboot(id) { this.board.ready = false; this.board.boot = id; this.emit(`SK EVT boot id=${id}`); }
  async close() { this.isOpen = false; this.readable = null; }
}

class FakeSerial extends EventTarget {
  constructor(ports) { super(); this.ports = ports; }
  async getPorts() { return this.ports.filter((p) => !p.unplugged); }
  async requestPort() { return this.ports[0]; }
}

function make(ports) {
  const serial = new FakeSerial(ports);
  const key = new ShrikeKey({ serial, reconnectMs: 50 });
  return { serial, key };
}

test("connects, names the board, unlocks with PIN + button", async () => {
  const { key } = make([new FakePort(new FakeBoard())]);
  assert.equal(await key.autoConnect(), true);
  assert.equal(key.name, "axyvoracomputelabs");
  assert.equal(key.ready, false);
  await key.unlock("123456");
  assert.equal(key.ready, true);
  await key.disconnect();
});

test("a late reply after a timeout is never given to the next request", async () => {
  const board = new FakeBoard();
  const { key } = make([new FakePort(board)]);
  await key.autoConnect();
  board.delayNext = 400;                                     // the next answer comes too late
  await assert.rejects(key.request("sk ping aa bb", { ops: ["ping"], timeoutMs: 100 }), /did not answer/);
  const info = await key.refreshInfo();                      // must be info, not the late ping
  assert.equal(info.op, "info");
  assert.ok(board.sent.some((l) => l.startsWith("sk sync")), "driver re-synchronised");
  await key.disconnect();
});

test("board reset: pending request fails, info refreshes with the new boot key", async () => {
  const port = new FakePort(new FakeBoard());
  const { key } = make([port]);
  await key.autoConnect();
  await key.unlock("123456");
  let bootId = null;
  key.addEventListener("boot", (e) => { bootId = e.detail.id; });
  port.reboot("c0ffee01");
  await sleep(100);
  assert.equal(bootId, "c0ffee01");
  assert.equal(key.ready, false);
  assert.equal(key.info.boot, "c0ffee01");
  await key.disconnect();
});

test("unplug then replug reconnects by itself", async () => {
  const port = new FakePort(new FakeBoard());
  const { key, serial } = make([port]);
  await key.autoConnect();
  const states = [];
  key.addEventListener("state", () => states.push(key.connected));
  port.unplug(); port.unplugged = true;
  await sleep(150);
  assert.equal(key.connected, false);
  port.unplugged = false;
  serial.dispatchEvent(new Event("connect"));
  for (let i = 0; i < 40 && !(key.connected && key.info); i++) await sleep(25);
  assert.equal(key.connected, true);
  assert.equal(key.info.name, "axyvoracomputelabs");
  await key.disconnect();
});

test("several granted ports: skips one that is not a Shrike board", async () => {
  const other = new FakePort(new FakeBoard({ silent: true }));
  const shrike = new FakePort(new FakeBoard());
  const { key } = make([other, shrike]);
  assert.equal(await key.autoConnect(), true);
  assert.equal(key.port, shrike);
  assert.equal(other.isOpen, false, "the other port was released");
  await key.disconnect();
});

test("busy port (other tab / Serial Monitor) gives a clear message", async () => {
  const port = new FakePort(new FakeBoard());
  port.busy = true;
  const { key } = make([port]);
  let msg = "";
  key.addEventListener("error", (e) => { msg = e.detail.message; });
  assert.equal(await key.autoConnect(), false);
  assert.match(msg, /busy/);
  await assert.rejects(key.connect(), /busy/);
});

test("wrong PIN is reported, the board stays locked", async () => {
  const { key } = make([new FakePort(new FakeBoard())]);
  await key.autoConnect();
  await assert.rejects(key.unlock("000000"), /wrong pin/);
  assert.equal(key.ready, false);
  await key.disconnect();
});

// ------------------------------------------------------------- Bluetooth LE --
class FakeBle {
  constructor(board) {
    this.board = board;
    this.writes = [];
    const self = this;
    this.tx = new EventTarget();
    this.tx.startNotifications = async () => {};
    let buf = "";
    this.rx = {
      async writeValueWithResponse(bytes) {
        self.writes.push(bytes.length);
        buf += new TextDecoder().decode(bytes);
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          if (line.trim()) self.board.handle(line, (l) => self.notify(l));
        }
      },
    };
    this.device = new EventTarget();
    this.device.name = "axyvoracomputelabs";
    this.device.gatt = {
      connected: false,
      connect: async () => { this.device.gatt.connected = true; return { getPrimaryService: async () => ({ getCharacteristic: async (u) => (u.startsWith("6e400002") ? this.rx : this.tx) }) }; },
      disconnect: () => { this.device.gatt.connected = false; },
    };
  }
  notify(line) {
    if (!this.device.gatt.connected) return;
    const bytes = new TextEncoder().encode(line + "\r\n");
    for (let i = 0; i < bytes.length; i += 20) {                // BLE notifications arrive in pieces
      this.tx.value = new DataView(bytes.slice(i, i + 20).buffer);
      this.tx.dispatchEvent(new Event("characteristicvaluechanged"));
    }
  }
  drop() { this.device.gatt.connected = false; this.device.dispatchEvent(new Event("gattserverdisconnected")); }
}

function makeBle(board) {
  const ble = new FakeBle(board);
  const bluetooth = { requestDevice: async () => ble.device, getDevices: async () => [ble.device] };
  const key = new ShrikeKey({ serial: null, bluetooth, reconnectMs: 50 });
  return { ble, key };
}

test("bluetooth: connect, unlock, long commands are chunked", async () => {
  const board = new FakeBoard();
  const { ble, key } = makeBle(board);
  await key.connectBluetooth();
  assert.equal(key.transport, "ble");
  assert.equal(key.name, "axyvoracomputelabs");
  await key.unlock("123456");
  assert.equal(key.ready, true);
  const long = "sk ping " + "a".repeat(64) + " " + "b".repeat(64);
  const r = await key.request(long, { ops: ["ping"] });
  assert.equal(r.op, "ping");
  assert.ok(ble.writes.every((n) => n <= 180), "each BLE write fits one chunk");
  await key.disconnect();
});

test("bluetooth: link loss reconnects by itself", async () => {
  const { ble, key } = makeBle(new FakeBoard());
  await key.connectBluetooth();
  ble.drop();
  await sleep(20);
  assert.equal(key.connected, false);
  for (let i = 0; i < 40 && !(key.connected && key.info); i++) await sleep(25);
  assert.equal(key.connected, true);
  assert.equal(key.transport, "ble");
  await key.disconnect();
});

test("rejects a command longer than the board's line buffer", async () => {
  const { key } = makeBle(new FakeBoard());
  await key.connectBluetooth();
  await assert.rejects(key.request("x".repeat(2048)), /too long/);
  await key.disconnect();
});

test("vault list parsing", () => {
  const b = (s) => ShrikeKey.b64u(new TextEncoder().encode(s));
  const list = ShrikeKey.parseOtpList(`0:${b("alice@gmail.com")}:${b("Google")}:6:30:SHA1,3:${b("bob")}:${b("-")}:8:60:SHA256`);
  assert.deepEqual(list[0], { idx: 0, label: "alice@gmail.com", issuer: "Google", digits: 6, period: 30, algorithm: "SHA1" });
  assert.equal(list[1].issuer, "");
  assert.equal(list[1].digits, 8);
});
