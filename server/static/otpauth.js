"use strict";
/* otpauth.js: read authenticator accounts so they can move onto the board.
 *   OtpAuth.parse("otpauth://totp/Google:alice@gmail.com?secret=...&issuer=Google")
 *   OtpAuth.parse("otpauth-migration://offline?data=...")   // Google Authenticator "Export accounts" QR
 * Both return a list of { label, issuer, secret (base32), digits, period, algorithm, type }.
 * HOTP (counter-based) accounts are reported with type "hotp" and skipped by the vault. */
(function (root) {
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  function base32Encode(bytes) {
    let bits = 0, val = 0, out = "";
    for (const b of bytes) {
      val = (val << 8) | b; bits += 8;
      while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(val << (5 - bits)) & 31];
    return out;
  }

  function base32Decode(str) {
    const s = String(str).toUpperCase().replace(/[\s=-]/g, "");
    if (!/^[A-Z2-7]+$/.test(s)) throw new Error("secret is not valid base32");
    let bits = 0, val = 0;
    const out = [];
    for (const c of s) {
      val = (val << 5) | B32.indexOf(c); bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
    }
    return Uint8Array.from(out);
  }

  function normSecret(secret) {
    const raw = base32Decode(secret);
    if (raw.length < 10 || raw.length > 64) throw new Error("secret must be 10-64 bytes (16-103 base32 characters)");
    return base32Encode(raw);
  }

  function clean(s, max) { return String(s || "").replace(/[\x00-\x1f]/g, "").trim().slice(0, max); }

  function parseUri(uri) {
    const u = new URL(uri);
    const type = u.host.toLowerCase();
    if (type !== "totp" && type !== "hotp") throw new Error("not a TOTP/HOTP link");
    let path = decodeURIComponent(u.pathname.replace(/^\//, ""));
    let issuer = u.searchParams.get("issuer") || "";
    let label = path;
    const i = path.indexOf(":");
    if (i >= 0) { if (!issuer) issuer = path.slice(0, i); label = path.slice(i + 1); }
    const algorithm = (u.searchParams.get("algorithm") || "SHA1").toUpperCase();
    if (!["SHA1", "SHA256", "SHA512"].includes(algorithm)) throw new Error(`unsupported algorithm ${algorithm}`);
    const digits = Number(u.searchParams.get("digits") || 6);
    const period = Number(u.searchParams.get("period") || 30);
    if (![6, 7, 8].includes(digits)) throw new Error("digits must be 6, 7 or 8");
    if (!(period >= 10 && period <= 300)) throw new Error("period must be 10-300 s");
    return { type, label: clean(label, 48), issuer: clean(issuer, 32),
             secret: normSecret(u.searchParams.get("secret") || ""), digits, period, algorithm };
  }

  // --- minimal protobuf reader for Google Authenticator's MigrationPayload ---
  function readVarint(buf, pos) {
    let v = 0, shift = 0, b;
    do {
      if (pos.i >= buf.length) throw new Error("truncated export data");
      b = buf[pos.i++];
      v += (b & 0x7f) * 2 ** shift; shift += 7;
    } while (b & 0x80 && shift < 64);
    return v;
  }

  function readFields(buf) {
    const pos = { i: 0 }, out = [];
    while (pos.i < buf.length) {
      const key = readVarint(buf, pos), field = Math.floor(key / 8), wire = key & 7;
      if (wire === 0) out.push([field, readVarint(buf, pos)]);
      else if (wire === 2) {
        const n = readVarint(buf, pos);
        if (pos.i + n > buf.length) throw new Error("truncated export data");
        out.push([field, buf.subarray(pos.i, pos.i + n)]); pos.i += n;
      } else if (wire === 1) pos.i += 8;
      else if (wire === 5) pos.i += 4;
      else throw new Error("bad export data");
    }
    return out;
  }

  function parseMigration(uri) {
    const u = new URL(uri);
    const data = u.searchParams.get("data");
    if (!data) throw new Error("export link has no data");
    const bin = atob(data.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, ""));
    const buf = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const dec = new TextDecoder();
    const ALG = { 0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512", 4: "MD5" };
    const DIG = { 0: 6, 1: 6, 2: 8 };
    const accounts = [];
    for (const [f, v] of readFields(buf)) {
      if (f !== 1) continue;
      const p = { secret: null, name: "", issuer: "", algorithm: 1, digits: 1, type: 2 };
      for (const [g, w] of readFields(v)) {
        if (g === 1) p.secret = w;
        else if (g === 2) p.name = dec.decode(w);
        else if (g === 3) p.issuer = dec.decode(w);
        else if (g === 4) p.algorithm = w;
        else if (g === 5) p.digits = w;
        else if (g === 6) p.type = w;
      }
      if (!p.secret) continue;
      let label = p.name, issuer = p.issuer;
      const i = label.indexOf(":");
      if (i >= 0) { if (!issuer) issuer = label.slice(0, i); label = label.slice(i + 1); }
      accounts.push({ type: p.type === 1 ? "hotp" : "totp", label: clean(label, 48), issuer: clean(issuer, 32),
                      secret: normSecret(base32Encode(p.secret)), digits: DIG[p.digits] || 6, period: 30,
                      algorithm: ALG[p.algorithm] || "SHA1" });
    }
    if (!accounts.length) throw new Error("no accounts found in the export");
    return accounts;
  }

  function parse(text) {
    const t = String(text).trim();
    if (/^otpauth-migration:/i.test(t)) return parseMigration(t);
    if (/^otpauth:/i.test(t)) return [parseUri(t)];
    throw new Error("paste an otpauth:// or otpauth-migration:// link");
  }

  const OtpAuth = { parse, parseUri, parseMigration, base32Encode, base32Decode, normSecret };
  root.OtpAuth = OtpAuth;
  if (typeof module !== "undefined" && module.exports) module.exports = OtpAuth;
})(typeof globalThis !== "undefined" ? globalThis : this);
