// Real-browser end-to-end test: headless Chrome + the DevTools virtual FIDO2
// authenticator drive the actual pages through sign-up (password, authenticator
// QR secret, passkey) and a full three-factor sign-in.
//   node tests/browser_e2e.mjs            (needs Google Chrome; takes ~35 s because
//                                          a TOTP code may not be reused within 30 s)
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 8097, DEBUG = 9333;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = mkdtempSync(join(tmpdir(), "shrike-e2e-"));

function totp(b32, t = Date.now()) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, val = 0; const key = [];
  for (const c of b32.replace(/\s/g, "")) { val = (val << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { key.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac("sha1", Buffer.from(key)).update(msg).digest();
  const o = h[19] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0");
}

const server = spawn("python3", [join(ROOT, "server", "app.py")], {
  env: { ...process.env, SHRIKE_PORT: String(PORT), SHRIKE_DB: join(tmp, "e2e.db"), SHRIKE_ORIGIN: `http://localhost:${PORT}` },
  stdio: "ignore",
});
const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${DEBUG}`,
  `--user-data-dir=${join(tmp, "chrome")}`, "--no-first-run", "about:blank"], { stdio: "ignore" });

let ws, nextId = 1, session;
const pending = new Map();
function send(method, params = {}, sid = session) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params, ...(sid ? { sessionId: sid } : {}) }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}
async function evaluate(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, userGesture: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(`page error: ${JSON.stringify(r.exceptionDetails).slice(0, 400)}`);
  return r.result.value;
}
async function waitFor(expr, what, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (await evaluate(expr).catch(() => false)) return;
    await sleep(150);
  }
  const msg = await evaluate(`document.getElementById("msg") ? document.getElementById("msg").textContent : ""`).catch(() => "");
  throw new Error(`timed out waiting for ${what}. Page message: ${msg}`);
}
const visible = (id) => `!document.getElementById("${id}").hidden`;
function step(name) { console.log(`  ✔ ${name}`); }

async function main() {
  let info;
  for (let i = 0; i < 50 && !info; i++) {
    try { info = await (await fetch(`http://127.0.0.1:${DEBUG}/json/version`)).json(); } catch { await sleep(200); }
  }
  ws = new WebSocket(info.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));
  ws.addEventListener("message", (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id); pending.delete(m.id);
      m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result);
    }
  });
  const { targetId } = await send("Target.createTarget", { url: "about:blank" }, null);
  ({ sessionId: session } = await send("Target.attachToTarget", { targetId, flatten: true }, null));
  await send("Page.enable");
  await send("WebAuthn.enable");
  await send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true } });

  for (let i = 0; i < 50; i++) { try { await fetch(`http://localhost:${PORT}/healthz`); break; } catch { await sleep(200); } }
  await send("Page.navigate", { url: `http://localhost:${PORT}/` });
  await waitFor(`document.readyState === "complete" && typeof ShrikeKey === "function" && typeof Passkey === "object"`, "page load");
  step("page loaded (driver, passkey and wallet helpers present)");

  const user = `e2e${Date.now() % 100000}`;
  await evaluate(`(() => { document.querySelector('.tab[data-tab="register"]').click();
    const f = document.getElementById("f-register"); f.username.value = "${user}";
    f.password.value = "correct horse battery"; f.password2.value = "correct horse battery"; f.requestSubmit(); })()`);
  await waitFor(visible("v-reg-totp"), "authenticator QR step");
  const secret = await evaluate(`document.getElementById("totpSecret").textContent`);
  const qrDrawn = await evaluate(`!!document.querySelector("#qr canvas, #qr img")`);
  step(`account started, QR drawn: ${qrDrawn}`);

  const regStep = Math.floor(Date.now() / 30000);
  await evaluate(`(() => { const f = document.getElementById("f-reg-totp"); f.code.value = "${totp(secret)}"; f.requestSubmit(); })()`);
  await waitFor(visible("v-key") + ` && ${visible("btnPasskey")}`, "security-key step");
  step("authenticator code accepted");

  await evaluate(`document.getElementById("btnPasskey").click()`);
  await waitFor(visible("v-codes"), "recovery codes after passkey registration");
  const codes = await evaluate(`document.querySelectorAll("#codeList li").length`);
  step(`passkey registered through navigator.credentials.create, ${codes} recovery codes shown`);

  await evaluate(`document.getElementById("btnCodesDone").click()`);
  await waitFor(visible("v-account") + ` && document.getElementById("keyRows").textContent.includes("passkey")`, "account page");
  step("account page lists the passkey");

  await evaluate(`document.querySelector('#v-account [data-action=logout]').click()`);
  await waitFor(visible("v-home"), "signed out");
  while (Math.floor(Date.now() / 30000) === regStep) await sleep(500);   // codes are single use

  await evaluate(`(() => { const f = document.getElementById("f-login"); f.username.value = "${user}";
    f.password.value = "correct horse battery"; f.requestSubmit(); })()`);
  await waitFor(visible("v-totp"), "authenticator step");
  await evaluate(`(() => { const f = document.getElementById("f-totp"); f.code.value = "${totp(secret)}"; f.requestSubmit(); })()`);
  await waitFor(visible("v-key") + ` && ${visible("btnPasskey")}`, "key step");
  step("password + authenticator code accepted");

  await evaluate(`document.getElementById("btnPasskey").click()`);
  await waitFor(visible("v-account") + ` && document.getElementById("msg").textContent.includes("passkey")`, "signed in");
  const presence = await evaluate(`document.getElementById("presence").textContent`);
  step(`signed in with navigator.credentials.get: "${presence.slice(0, 60)}…"`);
}

try {
  await main();
  console.log("browser e2e: PASS");
  process.exitCode = 0;
} catch (e) {
  console.error("browser e2e: FAIL -", e.message);
  process.exitCode = 1;
} finally {
  try { ws && ws.close(); } catch {}
  chrome.kill();
  server.kill();
}
