// node --test tests/otpauth.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const OtpAuth = createRequire(import.meta.url)("../server/static/otpauth.js");

// protobuf writer for building a Google Authenticator export in the test
const varint = (n) => { const o = []; while (n > 127) { o.push((n & 127) | 128); n = Math.floor(n / 128); } o.push(n); return o; };
const field = (f, bytes) => [...varint(f * 8 + 2), ...varint(bytes.length), ...bytes];
const fint = (f, n) => [...varint(f * 8), ...varint(n)];
const str = (s) => [...new TextEncoder().encode(s)];

test("otpauth:// link", () => {
  const [a] = OtpAuth.parse("otpauth://totp/Google:alice%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=Google");
  assert.deepEqual(a, { type: "totp", label: "alice@gmail.com", issuer: "Google", secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" });
  const [b] = OtpAuth.parse("otpauth://totp/GitHub?secret=jbsw y3dp ehpk 3pxp&digits=8&period=60&algorithm=sha256");
  assert.equal(b.digits, 8); assert.equal(b.period, 60); assert.equal(b.algorithm, "SHA256"); assert.equal(b.secret, "JBSWY3DPEHPK3PXP");
});

test("rejects bad links", () => {
  assert.throws(() => OtpAuth.parse("https://example.com"));
  assert.throws(() => OtpAuth.parse("otpauth://totp/x?secret=1111"));
  assert.throws(() => OtpAuth.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"));
});

test("Google Authenticator export (otpauth-migration)", () => {
  const secret = Array.from({ length: 10 }, (_, i) => i + 1);
  const acct1 = [...field(1, secret), ...field(2, str("Binance:me@x.com")), ...field(3, str("Binance")), ...fint(4, 1), ...fint(5, 1), ...fint(6, 2)];
  const acct2 = [...field(1, secret), ...field(2, str("old-hotp")), ...fint(4, 2), ...fint(5, 2), ...fint(6, 1)];
  const payload = Uint8Array.from([...field(1, acct1), ...field(1, acct2), ...fint(2, 1), ...fint(3, 1)]);
  const data = encodeURIComponent(Buffer.from(payload).toString("base64"));
  const list = OtpAuth.parse(`otpauth-migration://offline?data=${data}`);
  assert.equal(list.length, 2);
  assert.deepEqual(list[0], { type: "totp", label: "me@x.com", issuer: "Binance", secret: OtpAuth.base32Encode(Uint8Array.from(secret)), digits: 6, period: 30, algorithm: "SHA1" });
  assert.equal(list[1].type, "hotp");
  assert.equal(list[1].digits, 8);
  assert.equal(list[1].algorithm, "SHA256");
});

test("base32 round trip", () => {
  const b = Uint8Array.from([0, 255, 1, 2, 3, 250, 99, 7, 8, 9, 10]);
  assert.deepEqual(OtpAuth.base32Decode(OtpAuth.base32Encode(b)), b);
});
