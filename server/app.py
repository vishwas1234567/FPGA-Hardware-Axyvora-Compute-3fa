#!/usr/bin/env python3
"""ShrikeFi 3FA server: three-factor login with the Shrike-fi board as a hardware security key.

    Factor 1  KNOWLEDGE   password (scrypt-hashed)
    Factor 2  POSSESSION  TOTP from Google Authenticator / Authy (checked here)
    Factor 3  POSSESSION + PRESENCE  Shrike-fi board: device PIN checked in the FPGA,
              a physical button press, then a P-256 challenge signature from a
              per-site credential. An account can hold several keys, and each one
              must match by credential id, public key, device id and counter.

    Boot binding: every power-on the board makes a fresh random boot key per site.
    The credential vouches for it at login, the page proves presence with it
    every ~25 s, and a reboot, unplug or swap ends the session.

Standard library only:   python3 server/app.py      then open http://localhost:8080
Configuration (environment variables):
    SHRIKE_HOST / SHRIKE_PORT      bind address (default 127.0.0.1:8080)
    SHRIKE_RP_ID                   relying-party id (default "localhost")
    SHRIKE_ORIGIN                  expected browser origin (default http://localhost:<port>)
    SHRIKE_DB                      SQLite path (default server/shrike3fa.db)
    SHRIKE_ALLOWED_DEVICES         comma list of device ids allowed to register (empty = any)
    SHRIKE_EXTRA_ORIGINS           more allowed browser origins (comma list)
    SHRIKE_TRUST_PROXY=1           take the client IP from X-Forwarded-For (behind Caddy/nginx)
    SHRIKE_REQUIRE_UV=1            WebAuthn keys must also verify a PIN/biometric
    SHRIKE_BACKUP_DIR              hourly online SQLite backups go here (keeps 48)
    SHRIKE_SIWE_STATEMENT          text shown in the Sign-In with Ethereum message

Factor 3 can be any of: the Shrike-fi board over USB serial / Bluetooth (with
the per-power-on boot-key binding), or a WebAuthn authenticator (the board in
FIDO2 mode, a YubiKey, or a phone/laptop passkey). Factor 1 can be the password
or Sign-In with Ethereum (EIP-4361) with a wallet linked to the account.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sqlite3
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eth                     # noqa: E402
import p256                    # noqa: E402
import sk_protocol as skp      # noqa: E402
import webauthn as wa          # noqa: E402

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/shrike-key.js": ("shrike-key.js", "text/javascript; charset=utf-8"),
    "/webauthn-client.js": ("webauthn-client.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/vendor/qrcode.min.js": ("vendor/qrcode.min.js", "text/javascript; charset=utf-8"),
    "/vault": ("vault.html", "text/html; charset=utf-8"),
    "/vault.html": ("vault.html", "text/html; charset=utf-8"),
    "/vault.js": ("vault.js", "text/javascript; charset=utf-8"),
    "/otpauth.js": ("otpauth.js", "text/javascript; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/sw.js": ("sw.js", "text/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}

CHALLENGE_TTL = 120          # s, security-key challenge lifetime
PARTIAL_TTL = 300            # s, half-finished login / registration
IDLE_TTL = 15 * 60           # s, full session idle timeout
ABSOLUTE_TTL = 8 * 3600      # s, full session hard limit
FRESH_TTL = 10 * 60          # s, sensitive changes need a recent full login;
                             #    also the lifetime of sessions NOT bound to a boot key
PRESENCE_TTL = 75            # s, a boot-bound session dies without a fresh board ping
PING_TTL = 30                # s, presence nonce lifetime
MAX_FAILS = 5                # per-account failures before lock-out
PW_MIN = 10
RECOVERY_COUNT = 10
SIWE_TTL = 300               # s, Sign-In with Ethereum message lifetime
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")


# ============================================================== config ==
class Config:
    def __init__(self, **overrides):
        self.host = os.environ.get("SHRIKE_HOST", "127.0.0.1")
        self.port = int(os.environ.get("SHRIKE_PORT", "8080"))
        self.rp_id = os.environ.get("SHRIKE_RP_ID", "localhost")
        self.origin = os.environ.get("SHRIKE_ORIGIN", "")
        self.db = os.environ.get("SHRIKE_DB", str(HERE / "shrike3fa.db"))
        self.allowed_devices = {d.strip().lower() for d in
                                os.environ.get("SHRIKE_ALLOWED_DEVICES", "").split(",") if d.strip()}
        self.issuer = "ShrikeFi"
        self.trust_proxy = os.environ.get("SHRIKE_TRUST_PROXY", "") == "1"
        self.require_uv = os.environ.get("SHRIKE_REQUIRE_UV", "") == "1"
        self.backup_dir = os.environ.get("SHRIKE_BACKUP_DIR", "")
        self.siwe_statement = os.environ.get(
            "SHRIKE_SIWE_STATEMENT", "Sign in to ShrikeFi 3FA. This request costs nothing and sends no transaction.")
        self.__dict__.update(overrides)
        self.siwe_statement = re.sub(r"[\r\n]", " ", self.siwe_statement)[:120]   # must fit the board's line buffer
        if not self.origin:
            self.origin = f"http://localhost:{self.port}"
        self.secure_cookie = self.origin.startswith("https://")
        self.cookie = "__Host-shrike_sid" if self.secure_cookie else "shrike_sid"
        # localhost and 127.0.0.1 are the same machine: accept both, plus SHRIKE_EXTRA_ORIGINS
        self.origins = {self.origin} | {o.strip() for o in
                                        os.environ.get("SHRIKE_EXTRA_ORIGINS", "").split(",") if o.strip()}
        if self.origin.startswith("http://localhost:"):
            self.origins.add(self.origin.replace("localhost", "127.0.0.1", 1))


class ApiError(Exception):
    def __init__(self, status: int, msg: str, **extra):
        super().__init__(msg)
        self.status, self.msg, self.extra = status, msg, extra


# ============================================================ crypto ==
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt$32768$8$1${b64u(salt)}${b64u(h)}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
        calc = hashlib.scrypt(pw.encode(), salt=pad(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(calc, pad(h))
    except (ValueError, TypeError):
        return False


def totp_at(secret: bytes, step: int) -> str:
    h = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(int.from_bytes(h[o:o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_match(secret: bytes, code: str, last_step: int, now: float):
    """Returns the matched time step, or None. +-1 step drift; a step is never accepted twice."""
    if not isinstance(code, str) or not re.fullmatch(r"\d{6}", code):
        return None
    cur, found = int(now // 30), None
    for d in (-1, 0, 1):
        st = cur + d
        ok = hmac.compare_digest(totp_at(secret, st), code)
        if ok and st > last_step and found is None:
            found = st
    return found


def norm_recovery(code: str) -> str:
    return re.sub(r"[^a-z2-7]", "", str(code).lower())


def hash_recovery(code: str) -> bytes:
    return hashlib.sha256(b"ShrikeFi-recovery" + norm_recovery(code).encode()).digest()


def new_recovery_codes():
    out = []
    for _ in range(RECOVERY_COUNT):
        s = base64.b32encode(os.urandom(7)).decode().lower().rstrip("=")[:10]
        out.append(f"{s[:5]}-{s[5:]}")
    return out


def hexarg(body: dict, key: str, nbytes: int) -> bytes:
    v = body.get(key)
    if not isinstance(v, str) or len(v) != nbytes * 2:
        raise ApiError(400, f"'{key}' must be {nbytes * 2} hex characters")
    try:
        return bytes.fromhex(v)
    except ValueError:
        raise ApiError(400, f"'{key}' is not hex")


# ============================================================= store ==
class Store:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
        totp_secret BLOB NOT NULL, totp_last_step INTEGER NOT NULL DEFAULT 0,
        failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
        created REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS keys(
        id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL, cred_id BLOB UNIQUE NOT NULL, pubkey BLOB NOT NULL,
        device_id TEXT NOT NULL, att_pub BLOB NOT NULL, counter INTEGER NOT NULL DEFAULT 0,
        created REAL NOT NULL, last_used REAL);
    CREATE TABLE IF NOT EXISTS recovery(
        id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER, event TEXT NOT NULL, ip TEXT);
    CREATE TABLE IF NOT EXISTS wallets(
        id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        address TEXT UNIQUE NOT NULL, name TEXT NOT NULL, created REAL NOT NULL, last_used REAL);
    CREATE INDEX IF NOT EXISTS audit_user ON audit(user_id, id);
    CREATE INDEX IF NOT EXISTS keys_user ON keys(user_id);
    """
    MIGRATIONS = [   # (table, column, definition) added to databases made by older versions
        ("keys", "kind", "TEXT NOT NULL DEFAULT 'shrike'"),
        ("keys", "transports", "TEXT NOT NULL DEFAULT '[]'"),
        ("users", "handle", "BLOB"),
    ]

    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(self.SCHEMA)
        for table, col, ddl in self.MIGRATIONS:
            cols = {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def q1(self, sql, *a):
        return self.db.execute(sql, a).fetchone()

    def qa(self, sql, *a):
        return self.db.execute(sql, a).fetchall()

    def ex(self, sql, *a):
        return self.db.execute(sql, a)

    def audit(self, uid, event, ip, now):
        self.ex("INSERT INTO audit(ts,user_id,event,ip) VALUES(?,?,?,?)", now, uid, event, ip)


# ========================================================== sessions ==
class Sessions:
    def __init__(self):
        self.data = {}

    def new(self, now) -> tuple[str, dict]:
        sid = secrets.token_urlsafe(32)
        s = {"stage": None, "created": now, "last": now, "stage_at": now}
        self.data[sid] = s
        return sid, s

    def get(self, sid, now):
        s = self.data.get(sid) if sid else None
        if not s:
            return None
        dead = (now - s["last"] > IDLE_TTL or now - s["created"] > ABSOLUTE_TTL or
                (s["stage"] not in (None, "full") and now - s["stage_at"] > PARTIAL_TTL))
        if dead:
            self.data.pop(sid, None)
            return None
        s["last"] = now
        return s

    def rotate(self, sid, now) -> str:
        """New id for the same session state (prevents session fixation on privilege change)."""
        s = self.data.pop(sid, None) or {"stage": None}
        nsid = secrets.token_urlsafe(32)
        s.update(created=now, last=now)
        self.data[nsid] = s
        return nsid

    def drop(self, sid):
        self.data.pop(sid, None)

    def purge(self, now):
        for sid in [k for k in self.data if self.get(k, now) is None]:
            self.data.pop(sid, None)


# =============================================================== app ==
class App:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg.db)
        self.sessions = Sessions()
        self.lock = threading.RLock()
        self.now = time.time                       # tests replace this clock
        self.rp_hash = skp.rp_id_hash(cfg.rp_id)
        self.dummy_hash = hash_password(secrets.token_hex(16))
        self.ip_hits = {}
        self.requests = 0

    # ------------------------------------------------------------ helpers
    def rate_limit(self, ip: str, limit=60, window=60):
        now = self.now()
        hits = [t for t in self.ip_hits.get(ip, []) if now - t < window]
        if len(hits) >= limit:
            raise ApiError(429, "too many requests, slow down")
        hits.append(now)
        self.ip_hits[ip] = hits

    def user(self, uid):
        return self.store.q1("SELECT * FROM users WHERE id=?", uid)

    def check_locked(self, u):
        left = u["locked_until"] - self.now()
        if left > 0:
            raise ApiError(429, f"account locked for {int(left) + 1} s after repeated failures")

    def fail(self, u, ip, event, sid=None):
        f = u["failures"] + 1
        locked = 0.0
        if f >= MAX_FAILS:
            locked = self.now() + min(3600, 60 * 2 ** (f - MAX_FAILS))
            if sid:
                self.sessions.drop(sid)
        self.store.ex("UPDATE users SET failures=?, locked_until=? WHERE id=?", f, locked, u["id"])
        self.store.audit(u["id"], f"fail:{event}", ip, self.now())

    def set_stage(self, s, stage):
        s["stage"], s["stage_at"] = stage, self.now()
        if stage == "full":
            s["full_at"] = self.now()

    def require_stage(self, s, *stages):
        if not s or s.get("stage") not in stages:
            raise ApiError(403, "wrong step - start again")

    def require_fresh(self, s):
        self.require_stage(s, "full")
        if self.now() - s.get("full_at", 0) > FRESH_TTL:
            raise ApiError(403, "please log in again to change security settings")

    def make_challenge(self, s, kind):
        challenge = os.urandom(32)
        cd = skp.client_data(kind, b64u(challenge), self.cfg.origin, self.cfg.rp_id)
        cdh = skp.sha256(cd)
        code = skp.match_code(self.rp_hash, cdh)
        s["chal"] = {"kind": kind, "cdh": cdh.hex(), "exp": self.now() + CHALLENGE_TTL, "code": code}
        return {"kind": kind, "rpId": self.cfg.rp_id, "rpIdHash": self.rp_hash.hex(),
                "clientData": cd.decode(), "clientDataHash": cdh.hex(), "matchCode": code}

    def take_challenge(self, s, kind):
        c = s.pop("chal", None)                     # single use, always consumed
        if not c or c["kind"] != kind or self.now() > c["exp"]:
            raise ApiError(400, "challenge missing or expired - try again")
        return c

    def key_rows(self, uid):
        return [{"id": k["id"], "name": k["name"], "deviceId": k["device_id"], "kind": k["kind"],
                 "credId": k["cred_id"].hex(), "counter": k["counter"],
                 "created": k["created"], "lastUsed": k["last_used"]}
                for k in self.store.qa("SELECT * FROM keys WHERE user_id=? ORDER BY id", uid)]

    def wallet_rows(self, uid):
        return [{"id": w["id"], "address": eth.checksum(w["address"]), "name": w["name"],
                 "created": w["created"], "lastUsed": w["last_used"]}
                for w in self.store.qa("SELECT * FROM wallets WHERE user_id=? ORDER BY id", uid)]

    def iso(self, t):
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def take_wa(self, s, kind):
        w = s.pop("wa", None)                       # single use, always consumed
        if not w or w["kind"] != kind or self.now() > w["exp"]:
            raise ApiError(400, "passkey request missing or expired - try again")
        return bytes.fromhex(w["chal"])

    def add_key(self, s, ctx, ip, now, *, cred, pub, dev, attpub, kind, transports, name):
        """Store a new factor-3 credential; on first registration also creates the account."""
        if self.store.q1("SELECT 1 FROM keys WHERE cred_id=?", cred):
            raise ApiError(409, "credential already registered")
        name = re.sub(r"[^\w .-]", "", str(name or ""))[:40].strip() or (
            "axyvoracomputelabs" if kind == "shrike" else "Passkey")
        codes = note = None
        with self.store.db:
            self.store.ex("BEGIN")
            if s["stage"] == "reg_key":
                p = s["pending"]
                if self.store.q1("SELECT 1 FROM users WHERE username=?", p["username"]):
                    raise ApiError(409, "username was taken meanwhile - start again", restart=True)
                cur = self.store.ex(
                    "INSERT INTO users(username,pw_hash,totp_secret,totp_last_step,created,handle)"
                    " VALUES(?,?,?,?,?,?)", p["username"], p["pw_hash"],
                    bytes.fromhex(p["secret"]), p["last_step"], now, bytes.fromhex(p["handle"]))
                uid = cur.lastrowid
                codes = new_recovery_codes()
                for rc in codes:
                    self.store.ex("INSERT INTO recovery(user_id,code_hash) VALUES(?,?)", uid, hash_recovery(rc))
            else:
                uid = s["uid"]
                same = self.store.q1("SELECT name FROM keys WHERE user_id=? AND device_id=? AND kind='shrike'",
                                     uid, dev) if kind == "shrike" else None
                if same:
                    note = (f"this credential lives on the same board as '{same['name']}', "
                            f"so it is not a backup if that board is lost")
            cur = self.store.ex(
                "INSERT INTO keys(user_id,name,cred_id,pubkey,device_id,att_pub,counter,created,kind,transports)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)", uid, name, cred, pub, dev, attpub,
                0, now, kind, json.dumps(transports))
            self.store.ex("COMMIT")
        self.store.audit(uid, f"key-registered:{kind}:{cur.lastrowid}:{dev}", ip, now)
        if s["stage"] == "reg_key":
            s.pop("pending", None)
            s["uid"] = uid
            ctx["rotate"]()
            self.set_stage(ctx["s"], "full")
            ctx["s"]["auth"] = "webauthn" if kind == "webauthn" else "register"
        out = {"ok": True, "deviceId": dev, "keys": self.key_rows(uid)}
        if codes:
            out["recoveryCodes"] = codes
        if note:
            out["note"] = note
        return 200, out, ctx["set_sid"], False

    def otpauth(self, username, secret):
        b32 = base64.b32encode(secret).decode().rstrip("=")
        iss = quote(self.cfg.issuer)
        return b32, (f"otpauth://totp/{iss}:{quote(username)}?secret={b32}&issuer={iss}"
                     f"&algorithm=SHA1&digits=6&period=30")

    # ------------------------------------------------------------ routes
    def handle(self, method, path, body, sid, ip):
        """Returns (status, payload, sid_to_set_or_None, clear_cookie)."""
        with self.lock:
            now = self.now()
            self.requests += 1
            if self.requests % 256 == 0:                # housekeeping: bounded memory
                self.sessions.purge(now)
                self.ip_hits = {k: v for k, v in self.ip_hits.items() if v and now - v[-1] < 60}
            if (method, path) == ("GET", "/healthz"):
                self.store.q1("SELECT 1")
                return 200, {"ok": True, "sessions": len(self.sessions.data)}, None, False
            s = self.sessions.get(sid, now)
            if s is None:
                sid = None
            ended = None
            if s and s.get("stage") == "full":
                if s.get("boot_pub"):
                    if now - s["presence_at"] > PRESENCE_TTL:
                        ended = "signed out: the board was unplugged, restarted or stopped answering"
                elif s.get("auth") != "webauthn" and now - s.get("full_at", 0) > FRESH_TTL:
                    ended = "signed out: sessions without a security-key binding last 10 minutes"
                if ended:
                    self.store.audit(s.get("uid"), "session-ended:presence", ip, now)
                    self.sessions.drop(sid)
                    s, sid = None, None
            if ended and path != "/api/session":
                raise ApiError(401, ended, restart=True)
            ctx = {"sid": sid, "s": s, "ip": ip, "set_sid": None, "clear": False}

            def ensure_session():
                if ctx["s"] is None:
                    ctx["sid"], ctx["s"] = self.sessions.new(now)
                    ctx["set_sid"] = ctx["sid"]
                return ctx["s"]

            def rotate():
                ctx["sid"] = self.sessions.rotate(ctx["sid"], now)
                ctx["s"] = self.sessions.data[ctx["sid"]]
                ctx["set_sid"] = ctx["sid"]

            ctx["rotate"] = rotate
            route = (method, path)
            if method == "POST" and path in ("/api/register/start", "/api/login/password",
                                             "/api/login/totp", "/api/login/recovery",
                                             "/api/register/totp", "/api/key/auth/finish",
                                             "/api/webauthn/auth/finish", "/api/siwe/begin",
                                             "/api/siwe/finish"):
                self.rate_limit(ip)

            if route == ("GET", "/api/session"):
                st = s.get("stage") if s else None
                out = {"stage": st, "rpId": self.cfg.rp_id, "origin": self.cfg.origin}
                if ended:
                    out["ended"] = ended
                if s and s.get("uid"):
                    out["username"] = self.user(s["uid"])["username"]
                elif s and s.get("pending"):
                    out["username"] = s["pending"]["username"]
                return 200, out, ctx["set_sid"], False

            # -------------------------------------------- registration
            if route == ("POST", "/api/register/start"):
                username = str(body.get("username", "")).strip().lower()
                password = body.get("password", "")
                if not USERNAME_RE.fullmatch(username):
                    raise ApiError(400, "username: 3-32 of a-z 0-9 _ . -")
                if not isinstance(password, str) or not PW_MIN <= len(password) <= 256:
                    raise ApiError(400, f"password must be {PW_MIN}-256 characters")
                if password.lower() == username:
                    raise ApiError(400, "password must differ from username")
                if self.store.q1("SELECT 1 FROM users WHERE username=?", username):
                    raise ApiError(409, "username already taken")
                s = ensure_session()
                rotate()
                s = ctx["s"]
                s.clear()
                s.update(created=now, last=now)
                secret = os.urandom(20)
                s["pending"] = {"username": username, "pw_hash": hash_password(password),
                                "secret": secret.hex(), "tries": 0, "handle": os.urandom(16).hex()}
                self.set_stage(s, "reg_totp")
                b32, uri = self.otpauth(username, secret)
                return 200, {"secret": b32, "uri": uri}, ctx["set_sid"], False

            if route == ("POST", "/api/register/totp"):
                self.require_stage(s, "reg_totp")
                p = s["pending"]
                st = totp_match(bytes.fromhex(p["secret"]), str(body.get("code", "")), 0, now)
                if st is None:
                    p["tries"] += 1
                    if p["tries"] >= MAX_FAILS:
                        self.sessions.drop(sid)
                        raise ApiError(400, "too many wrong codes - registration cancelled", restart=True)
                    raise ApiError(400, "code does not match - check the app and your clock")
                p["last_step"] = st
                self.set_stage(s, "reg_key")
                return 200, {"ok": True}, None, False

            # -------------------------------------------- login
            if route == ("POST", "/api/login/password"):
                username = str(body.get("username", "")).strip().lower()
                password = body.get("password", "")
                if not isinstance(password, str):
                    password = ""
                u = self.store.q1("SELECT * FROM users WHERE username=?", username)
                if u:
                    self.check_locked(u)
                ok = check_password(password, u["pw_hash"] if u else self.dummy_hash)
                if not (u and ok):
                    if u:
                        self.fail(u, ip, "password")
                    raise ApiError(401, "invalid username or password")
                s = ensure_session()
                rotate()
                s = ctx["s"]
                s.clear()
                s.update(created=now, last=now, uid=u["id"], factor1="password")
                self.set_stage(s, "pw")
                self.store.audit(u["id"], "password-ok", ip, now)
                return 200, {"next": "totp"}, ctx["set_sid"], False

            if route == ("POST", "/api/login/totp"):
                self.require_stage(s, "pw")
                u = self.user(s["uid"])
                self.check_locked(u)
                st = totp_match(u["totp_secret"], str(body.get("code", "")), u["totp_last_step"], now)
                if st is None:
                    self.fail(u, ip, "totp", sid)
                    raise ApiError(401, "wrong or already-used code")
                self.store.ex("UPDATE users SET totp_last_step=? WHERE id=?", st, u["id"])
                self.set_stage(s, "totp")
                self.store.audit(u["id"], "totp-ok", ip, now)
                kinds = sorted({k["kind"] for k in self.key_rows(u["id"])})
                return 200, {"next": "key", "keyKinds": kinds}, None, False

            # -------------------------------------------- security key
            if route == ("POST", "/api/key/begin"):
                self.require_stage(s, "reg_key", "totp", "full")
                if s["stage"] == "full":
                    self.require_fresh(s)
                if s["stage"] == "totp":
                    out = self.make_challenge(s, "shrike.get")
                    out["allow"] = [{"credId": k["credId"], "name": k["name"]}
                                    for k in self.key_rows(s["uid"]) if k["kind"] == "shrike"]
                else:
                    out = self.make_challenge(s, "shrike.create")
                return 200, out, None, False

            if route == ("POST", "/api/key/register/finish"):
                self.require_stage(s, "reg_key", "full")
                if s["stage"] == "full":
                    self.require_fresh(s)
                c = self.take_challenge(s, "shrike.create")
                cred = hexarg(body, "cred", 32)
                pub = hexarg(body, "pub", 65)
                attpub = hexarg(body, "attpub", 65)
                attsig = hexarg(body, "attsig", 64)
                sig = hexarg(body, "sig", 64)
                if not hmac.compare_digest(str(body.get("code", "")), c["code"]):
                    raise ApiError(400, "match code mismatch - the device signed a different challenge")
                dig = skp.register_digest(self.rp_hash, bytes.fromhex(c["cdh"]), cred, pub)
                if not p256.verify(attpub, dig, attsig):
                    raise ApiError(400, "device attestation signature invalid")
                if not p256.verify(pub, dig, sig):
                    raise ApiError(400, "credential proof-of-possession signature invalid")
                dev = skp.device_id(attpub)
                if self.cfg.allowed_devices and dev not in self.cfg.allowed_devices:
                    raise ApiError(403, f"device {dev} is not on the allowed list")
                return self.add_key(s, ctx, ip, now, cred=cred, pub=pub, dev=dev, attpub=attpub,
                                    kind="shrike", transports=["usb", "ble"], name=body.get("name"))

            if route == ("POST", "/api/key/auth/finish"):
                self.require_stage(s, "totp")
                u = self.user(s["uid"])
                self.check_locked(u)
                c = self.take_challenge(s, "shrike.get")
                cred = hexarg(body, "cred", 32)
                sig = hexarg(body, "sig", 64)
                boot_pub = hexarg(body, "bootpub", 65)
                try:
                    p256.decode_point(boot_pub)
                except ValueError:
                    raise ApiError(400, "boot key is not a valid P-256 point")
                try:
                    counter = int(body.get("counter"))
                    assert 0 < counter < 2 ** 32
                except (TypeError, ValueError, AssertionError):
                    raise ApiError(400, "bad counter")
                k = self.store.q1("SELECT * FROM keys WHERE cred_id=? AND user_id=? AND kind='shrike'",
                                  cred, u["id"])
                if not k:
                    self.fail(u, ip, "unknown-key", sid)
                    raise ApiError(401, "this security key is not registered to the account")
                if not hmac.compare_digest(str(body.get("code", "")), c["code"]):
                    self.fail(u, ip, "match-code", sid)
                    raise ApiError(401, "match code mismatch")
                # the registered credential vouches for this power-on's boot key
                dig = skp.auth_digest(self.rp_hash, counter, bytes.fromhex(c["cdh"]), boot_pub)
                if not p256.verify(k["pubkey"], dig, sig):
                    self.fail(u, ip, "key-signature", sid)
                    raise ApiError(401, "security key signature invalid")
                if counter <= k["counter"]:
                    self.fail(u, ip, f"counter-regression:{k['id']}", sid)
                    raise ApiError(401, "signature counter went backwards - possible cloned key; "
                                        "key use blocked, contact admin")
                self.store.ex("UPDATE keys SET counter=?, last_used=? WHERE id=?", counter, now, k["id"])
                self.store.ex("UPDATE users SET failures=0, locked_until=0 WHERE id=?", u["id"])
                bid = skp.boot_id(boot_pub)
                self.store.audit(u["id"], f"login-ok:key:{k['id']}:boot:{bid}", ip, now)
                rotate()
                self.set_stage(ctx["s"], "full")
                ctx["s"].update(boot_pub=boot_pub.hex(), boot_id=bid, presence_at=now, auth="shrike")
                return 200, {"ok": True, "key": k["name"], "bootId": bid}, ctx["set_sid"], False

            # -------------------------------------------- board presence
            if route == ("POST", "/api/presence/begin"):
                self.require_stage(s, "full")
                if not s.get("boot_pub"):
                    raise ApiError(400, "this session is not bound to a board")
                nonce = os.urandom(32)
                s["ping"] = {"nonce": nonce.hex(), "exp": now + PING_TTL}
                return 200, {"rpIdHash": self.rp_hash.hex(), "nonce": nonce.hex(),
                             "bootId": s["boot_id"]}, None, False

            if route == ("POST", "/api/presence/finish"):
                self.require_stage(s, "full")
                p = s.pop("ping", None)
                if not p or now > p["exp"] or not s.get("boot_pub"):
                    raise ApiError(400, "presence challenge missing or expired")
                sig = hexarg(body, "sig", 64)
                ok = p256.verify(bytes.fromhex(s["boot_pub"]),
                                 skp.ping_digest(self.rp_hash, bytes.fromhex(p["nonce"])), sig)
                if not ok:
                    # different boot key: the board was power-cycled or swapped
                    self.store.audit(s["uid"], "session-ended:boot-key-mismatch", ip, now)
                    self.sessions.drop(sid)
                    raise ApiError(401, "signed out: the board's boot key changed "
                                        "(restarted or a different board)", restart=True)
                s["presence_at"] = now
                return 200, {"ok": True, "bootId": s["boot_id"], "ttl": PRESENCE_TTL}, None, False

            if route == ("POST", "/api/login/recovery"):
                self.require_stage(s, "totp")
                u = self.user(s["uid"])
                self.check_locked(u)
                h = hash_recovery(str(body.get("code", "")))
                rows = self.store.qa("SELECT id, code_hash FROM recovery WHERE user_id=? AND used=0", u["id"])
                hit = None
                for r in rows:
                    if hmac.compare_digest(r["code_hash"], h) and hit is None:
                        hit = r["id"]
                if hit is None:
                    self.fail(u, ip, "recovery", sid)
                    raise ApiError(401, "invalid or used recovery code")
                self.store.ex("UPDATE recovery SET used=1 WHERE id=?", hit)
                self.store.ex("UPDATE users SET failures=0, locked_until=0 WHERE id=?", u["id"])
                self.store.audit(u["id"], "login-ok:recovery", ip, now)
                rotate()
                self.set_stage(ctx["s"], "full")
                ctx["s"]["auth"] = "recovery"
                return 200, {"ok": True, "recoveryLeft": len(rows) - 1}, ctx["set_sid"], False

            # -------------------------------------------- WebAuthn (FIDO2 board, security keys, passkeys)
            if route == ("POST", "/api/webauthn/begin"):
                self.require_stage(s, "reg_key", "totp", "full")
                if s["stage"] == "full":
                    self.require_fresh(s)
                challenge = os.urandom(32)
                s["wa"] = {"chal": challenge.hex(), "exp": now + CHALLENGE_TTL,
                           "kind": "get" if s["stage"] == "totp" else "create"}
                creds = []
                if s.get("uid"):
                    creds = [{"type": "public-key", "id": wa.b64u(r["cred_id"]),
                              "transports": json.loads(r["transports"] or "[]")}
                             for r in self.store.qa("SELECT cred_id, transports FROM keys "
                                                    "WHERE user_id=? AND kind='webauthn'", s["uid"])]
                uv = "required" if self.cfg.require_uv else "preferred"
                if s["stage"] == "totp":
                    if not creds:
                        raise ApiError(400, "no passkeys or FIDO2 keys on this account - "
                                            "use the Shrike board or a recovery code")
                    return 200, {"mode": "get", "publicKey": {
                        "challenge": wa.b64u(challenge), "rpId": self.cfg.rp_id, "timeout": 120000,
                        "userVerification": uv, "allowCredentials": creds}}, None, False
                if s["stage"] == "reg_key":
                    uname, handle = s["pending"]["username"], bytes.fromhex(s["pending"]["handle"])
                else:
                    u = self.user(s["uid"])
                    uname, handle = u["username"], u["handle"]
                    if not handle:
                        handle = os.urandom(16)
                        self.store.ex("UPDATE users SET handle=? WHERE id=?", handle, u["id"])
                return 200, {"mode": "create", "publicKey": {
                    "challenge": wa.b64u(challenge),
                    "rp": {"id": self.cfg.rp_id, "name": self.cfg.issuer},
                    "user": {"id": wa.b64u(handle), "name": uname, "displayName": uname},
                    "pubKeyCredParams": [{"type": "public-key", "alg": wa.ALG_ES256}],
                    "timeout": 120000, "attestation": "none",
                    "authenticatorSelection": {"residentKey": "preferred", "userVerification": uv},
                    "excludeCredentials": creds}}, None, False

            if route == ("POST", "/api/webauthn/register/finish"):
                self.require_stage(s, "reg_key", "full")
                if s["stage"] == "full":
                    self.require_fresh(s)
                chal = self.take_wa(s, "create")
                try:
                    r = wa.verify_registration(self.cfg.rp_id, self.cfg.origins, chal,
                                               wa.b64u_dec(body.get("clientDataJSON")),
                                               wa.b64u_dec(body.get("attestationObject")),
                                               require_uv=self.cfg.require_uv)
                except wa.WebAuthnError as e:
                    raise ApiError(400, f"passkey not accepted: {e}")
                tr = [t for t in body.get("transports") or [] if t in
                      ("usb", "nfc", "ble", "internal", "hybrid", "smart-card")] if isinstance(
                    body.get("transports"), list) else []
                return self.add_key(s, ctx, ip, now, cred=r["credId"], pub=r["publicKey"],
                                    dev=r["aaguid"], attpub=b"", kind="webauthn", transports=tr,
                                    name=body.get("name"))

            if route == ("POST", "/api/webauthn/auth/finish"):
                self.require_stage(s, "totp")
                u = self.user(s["uid"])
                self.check_locked(u)
                chal = self.take_wa(s, "get")
                try:
                    cred = wa.b64u_dec(body.get("id"))
                    cdj = wa.b64u_dec(body.get("clientDataJSON"))
                    adata = wa.b64u_dec(body.get("authenticatorData"))
                    sig = wa.b64u_dec(body.get("signature"))
                except wa.WebAuthnError as e:
                    raise ApiError(400, str(e))
                k = self.store.q1("SELECT * FROM keys WHERE cred_id=? AND user_id=? AND kind='webauthn'",
                                  cred, u["id"])
                if not k:
                    self.fail(u, ip, "unknown-passkey", sid)
                    raise ApiError(401, "this passkey is not registered to the account")
                try:
                    r = wa.verify_assertion(self.cfg.rp_id, self.cfg.origins, chal, k["pubkey"], k["counter"],
                                            cdj, adata, sig, require_uv=self.cfg.require_uv)
                except wa.WebAuthnError as e:
                    self.fail(u, ip, "passkey", sid)
                    raise ApiError(401, f"passkey check failed: {e}")
                self.store.ex("UPDATE keys SET counter=?, last_used=? WHERE id=?", r["signCount"], now, k["id"])
                self.store.ex("UPDATE users SET failures=0, locked_until=0 WHERE id=?", u["id"])
                self.store.audit(u["id"], f"login-ok:passkey:{k['id']}", ip, now)
                rotate()
                self.set_stage(ctx["s"], "full")
                ctx["s"]["auth"] = "webauthn"
                return 200, {"ok": True, "key": k["name"]}, ctx["set_sid"], False

            # -------------------------------------------- Sign-In with Ethereum (EIP-4361)
            if route == ("POST", "/api/siwe/begin"):
                mode = body.get("mode", "login")
                if mode not in ("login", "link"):
                    raise ApiError(400, "mode must be login or link")
                addr = body.get("address")
                if not eth.valid_address(addr):
                    raise ApiError(400, "not a valid Ethereum address")
                try:
                    chain = int(body.get("chainId", 1))
                    assert 1 <= chain < 2 ** 53
                except (TypeError, ValueError, AssertionError):
                    raise ApiError(400, "bad chainId")
                if mode == "link":
                    self.require_fresh(s)
                else:
                    s = ensure_session()
                addr = eth.checksum(addr)
                msg = eth.siwe_message(urlparse(self.cfg.origin).netloc, addr, self.cfg.origin, chain,
                                       secrets.token_hex(12), self.iso(now), self.iso(now + SIWE_TTL),
                                       self.cfg.siwe_statement)
                s["siwe"] = {"msg": msg, "addr": addr, "exp": now + SIWE_TTL, "mode": mode}
                return 200, {"message": msg}, ctx["set_sid"], False

            if route == ("POST", "/api/siwe/finish"):
                w = s.pop("siwe", None) if s else None
                if not w or now > w["exp"]:
                    raise ApiError(400, "sign-in message missing or expired - try again")
                sig_hex = str(body.get("signature", "")).removeprefix("0x")
                try:
                    sig = bytes.fromhex(sig_hex)
                    assert len(sig) == 65
                except (ValueError, AssertionError):
                    raise ApiError(400, "signature must be 65 bytes hex")
                got = eth.recover_personal(w["msg"].encode(), sig)
                if not got or got.lower() != w["addr"].lower():
                    raise ApiError(401, "the signature does not come from this wallet")
                a = w["addr"].lower()
                if w["mode"] == "link":
                    self.require_fresh(s)
                    if self.store.q1("SELECT 1 FROM wallets WHERE address=?", a):
                        raise ApiError(409, "this wallet is already linked to an account")
                    name = re.sub(r"[^\w .-]", "", str(body.get("name", "")))[:40].strip() or "Wallet"
                    self.store.ex("INSERT INTO wallets(user_id,address,name,created) VALUES(?,?,?,?)",
                                  s["uid"], a, name, now)
                    self.store.audit(s["uid"], f"wallet-linked:{w['addr']}", ip, now)
                    return 200, {"wallets": self.wallet_rows(s["uid"])}, None, False
                row = self.store.q1("SELECT * FROM wallets WHERE address=?", a)
                if not row:
                    raise ApiError(401, "this wallet is not linked to an account - sign in with your "
                                        "password once and link it on the account page")
                u = self.user(row["user_id"])
                self.check_locked(u)
                self.store.ex("UPDATE wallets SET last_used=? WHERE id=?", now, row["id"])
                rotate()
                s = ctx["s"]
                s.clear()
                s.update(created=now, last=now, uid=u["id"], factor1="wallet")
                self.set_stage(s, "pw")
                self.store.audit(u["id"], f"wallet-ok:{w['addr']}", ip, now)
                return 200, {"next": "totp", "username": u["username"]}, ctx["set_sid"], False

            if route == ("POST", "/api/wallets/delete"):
                self.require_fresh(s)
                cur = self.store.ex("DELETE FROM wallets WHERE id=? AND user_id=?", body.get("id"), s["uid"])
                if cur.rowcount != 1:
                    raise ApiError(404, "no such wallet")
                self.store.audit(s["uid"], f"wallet-removed:{body.get('id')}", ip, now)
                return 200, {"wallets": self.wallet_rows(s["uid"])}, None, False

            # -------------------------------------------- account
            if route == ("GET", "/api/keys"):
                self.require_stage(s, "full")
                u = self.user(s["uid"])
                left = self.store.q1("SELECT COUNT(*) n FROM recovery WHERE user_id=? AND used=0", u["id"])["n"]
                events = [dict(r) for r in self.store.qa(
                    "SELECT ts, event, ip FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 15", u["id"])]
                return 200, {"username": u["username"], "keys": self.key_rows(u["id"]),
                             "wallets": self.wallet_rows(u["id"]), "auth": s.get("auth"),
                             "recoveryLeft": left, "events": events,
                             "bootId": s.get("boot_id"),
                             "presenceAgo": (now - s["presence_at"]) if s.get("boot_pub") else None,
                             "presenceTtl": PRESENCE_TTL,
                             "unboundLeft": None if s.get("boot_pub") or s.get("auth") == "webauthn"
                             else max(0, FRESH_TTL - (now - s.get("full_at", now)))}, None, False

            if route == ("POST", "/api/keys/delete"):
                self.require_fresh(s)
                uid = s["uid"]
                n = self.store.q1("SELECT COUNT(*) n FROM keys WHERE user_id=?", uid)["n"]
                k = self.store.q1("SELECT * FROM keys WHERE id=? AND user_id=?", body.get("id"), uid)
                if not k:
                    raise ApiError(404, "no such key")
                if n <= 1:
                    raise ApiError(400, "cannot remove your last security key - add another first")
                self.store.ex("DELETE FROM keys WHERE id=?", k["id"])
                self.store.audit(uid, f"key-removed:{k['id']}", ip, now)
                return 200, {"keys": self.key_rows(uid)}, None, False

            if route == ("POST", "/api/keys/rename"):
                self.require_stage(s, "full")
                name = re.sub(r"[^\w .-]", "", str(body.get("name", "")))[:40].strip()
                if not name:
                    raise ApiError(400, "name required")
                cur = self.store.ex("UPDATE keys SET name=? WHERE id=? AND user_id=?", name, body.get("id"), s["uid"])
                if cur.rowcount != 1:
                    raise ApiError(404, "no such key")
                return 200, {"keys": self.key_rows(s["uid"])}, None, False

            if route == ("POST", "/api/recovery/regenerate"):
                self.require_fresh(s)
                uid = s["uid"]
                codes = new_recovery_codes()
                with self.store.db:
                    self.store.ex("BEGIN")
                    self.store.ex("DELETE FROM recovery WHERE user_id=?", uid)
                    for rc in codes:
                        self.store.ex("INSERT INTO recovery(user_id,code_hash) VALUES(?,?)", uid, hash_recovery(rc))
                    self.store.ex("COMMIT")
                self.store.audit(uid, "recovery-regenerated", ip, now)
                return 200, {"recoveryCodes": codes}, None, False

            if route == ("POST", "/api/logout"):
                if sid:
                    self.sessions.drop(sid)
                return 200, {"ok": True}, None, True

            raise ApiError(404, "not found")


# =========================================================== http ==
def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ShrikeFi3FA"
        sys_version = ""
        timeout = 20                                  # slow clients cannot hold a thread forever
        protocol_version = "HTTP/1.1"

        def client_ip(self):
            ip = self.client_address[0]
            if app.cfg.trust_proxy:                   # the proxy appends the real client last
                xff = self.headers.get("X-Forwarded-For", "")
                if xff:
                    ip = xff.split(",")[-1].strip() or ip
            return ip

        def log_message(self, fmt, *args):           # never log bodies (passwords, codes)
            sys.stderr.write(f"{self.address_string()} {self.command} {self.path.split('?')[0]} "
                             f"{args[1] if len(args) > 1 else ''}\n")

        def headers_common(self):
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; "
                             "manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'")
            self.send_header("Permissions-Policy",
                             "camera=(self), serial=(self), bluetooth=(self), usb=(), microphone=(), "
                             "geolocation=(), publickey-credentials-get=(self), "
                             "publickey-credentials-create=(self)")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            if app.cfg.secure_cookie:
                self.send_header("Strict-Transport-Security", "max-age=31536000")

        def send_json(self, status, payload, set_sid=None, clear=False):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.headers_common()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            attrs = "; HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if app.cfg.secure_cookie else "")
            if set_sid:
                self.send_header("Set-Cookie", f"{app.cfg.cookie}={set_sid}{attrs}")
            elif clear:
                self.send_header("Set-Cookie", f"{app.cfg.cookie}=; Max-Age=0{attrs}")
            self.end_headers()
            self.wfile.write(data)

        def sid(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return c[app.cfg.cookie].value if app.cfg.cookie in c else None

        def api(self, method):
            path = urlparse(self.path).path
            body = {}
            if method == "POST":
                origin = self.headers.get("Origin")
                if origin and origin not in app.cfg.origins:
                    return self.send_json(403, {"error": "bad origin"})
                if self.headers.get("X-Shrike") != "1" or \
                        not self.headers.get("Content-Type", "").startswith("application/json"):
                    return self.send_json(403, {"error": "missing CSRF header"})
                n = int(self.headers.get("Content-Length") or 0)
                if n > 16384:
                    return self.send_json(413, {"error": "body too large"})
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                    assert isinstance(body, dict)
                except (ValueError, AssertionError):
                    return self.send_json(400, {"error": "invalid JSON"})
            try:
                st, out, set_sid, clear = app.handle(method, path, body, self.sid(), self.client_ip())
                self.send_json(st, out, set_sid, clear)
            except ApiError as e:
                self.send_json(e.status, {"error": e.msg, **e.extra})

        def do_GET(self):
            path = urlparse(self.path).path
            if path.startswith("/api/") or path == "/healthz":
                return self.api("GET")
            f = STATIC_FILES.get(path)
            if not f or not (STATIC / f[0]).is_file():
                return self.send_json(404, {"error": "not found"})
            data = (STATIC / f[0]).read_bytes()
            self.send_response(200)
            self.headers_common()
            self.send_header("Content-Type", f[1])
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if not urlparse(self.path).path.startswith("/api/"):
                return self.send_json(404, {"error": "not found"})
            self.api("POST")

    return Handler


def make_server(cfg: Config):
    app = App(cfg)
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.allow_reuse_address = True
    httpd = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(app))
    return httpd, app


def backup_once(db_path: str, out_dir: str, keep: int = 48) -> str:
    """Consistent online copy of the live database (SQLite backup API)."""
    os.makedirs(out_dir, exist_ok=True)
    name = os.path.join(out_dir, time.strftime("shrike-%Y%m%d-%H%M%S.db", time.gmtime()))
    src = sqlite3.connect(db_path)
    dst = sqlite3.connect(name)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(name, 0o600)
    old = sorted(f for f in os.listdir(out_dir) if f.startswith("shrike-") and f.endswith(".db"))
    for f in old[:-keep]:
        os.remove(os.path.join(out_dir, f))
    return name


def backup_loop(cfg: Config, stop: threading.Event, every_s: int = 3600):
    delay = 60                                         # first copy a minute after start, then hourly
    while not stop.wait(delay):
        delay = every_s
        try:
            print(f"backup: {backup_once(cfg.db, cfg.backup_dir)}", flush=True)
        except (OSError, sqlite3.Error) as e:
            print(f"backup FAILED: {e}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    cfg = Config()
    httpd, app = make_server(cfg)
    print(f"ShrikeFi 3FA server on http://{cfg.host}:{cfg.port}  (origin {cfg.origin}, rpId {cfg.rp_id})")
    if cfg.allowed_devices:
        print(f"allowed devices: {', '.join(sorted(cfg.allowed_devices))}")
    stop = threading.Event()
    if cfg.backup_dir:
        threading.Thread(target=backup_loop, args=(cfg, stop), daemon=True).start()
        print(f"hourly backups -> {cfg.backup_dir}")

    def graceful(*_):                                  # docker stop / systemd: finish requests, exit
        stop.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, graceful)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.store.db.close()
