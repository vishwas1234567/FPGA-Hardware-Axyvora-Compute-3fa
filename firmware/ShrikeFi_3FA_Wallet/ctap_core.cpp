// ctap_core.cpp - see ctap_core.h
#include "ctap_core.h"

#include <string.h>

namespace {

CtapPlatform* P = nullptr;

// ================================================================== CBOR ==
struct CborR {
  const uint8_t* p;
  const uint8_t* end;
  bool err;
};

bool cr_head(CborR& r, uint8_t& major, uint64_t& val) {
  if (r.err || r.p >= r.end) { r.err = true; return false; }
  uint8_t ib = *r.p++;
  major = ib >> 5;
  uint8_t info = ib & 0x1F;
  if (info < 24) { val = info; return true; }
  int n = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : info == 27 ? 8 : 0;
  if (!n || r.end - r.p < n) { r.err = true; return false; }   // no indefinite lengths in CTAP2
  val = 0;
  for (int i = 0; i < n; i++) val = (val << 8) | *r.p++;
  return true;
}

bool cr_skip(CborR& r, int depth = 0) {
  uint8_t m; uint64_t v;
  if (depth > 8 || !cr_head(r, m, v)) { r.err = true; return false; }
  switch (m) {
    case 0: case 1: case 7: return true;
    case 2: case 3:
      if ((uint64_t)(r.end - r.p) < v) { r.err = true; return false; }
      r.p += v; return true;
    case 4:
      for (uint64_t i = 0; i < v; i++) if (!cr_skip(r, depth + 1)) return false;
      return true;
    case 5:
      for (uint64_t i = 0; i < 2 * v; i++) if (!cr_skip(r, depth + 1)) return false;
      return true;
    default: r.err = true; return false;            // tags not allowed
  }
}

bool cr_int(CborR& r, int64_t& out) {
  uint8_t m; uint64_t v;
  if (!cr_head(r, m, v)) return false;
  if (m == 0 && v <= INT64_MAX) { out = (int64_t)v; return true; }
  if (m == 1 && v < INT64_MAX) { out = -1 - (int64_t)v; return true; }
  r.err = true; return false;
}

bool cr_str(CborR& r, uint8_t major, const uint8_t*& s, size_t& n) {
  uint8_t m; uint64_t v;
  if (!cr_head(r, m, v) || m != major || (uint64_t)(r.end - r.p) < v) { r.err = true; return false; }
  s = r.p; n = (size_t)v; r.p += v;
  return true;
}

bool cr_bool(CborR& r, bool& b) {
  if (r.err || r.p >= r.end) { r.err = true; return false; }
  if (*r.p == 0xF5) { b = true; r.p++; return true; }
  if (*r.p == 0xF4) { b = false; r.p++; return true; }
  r.err = true; return false;
}

bool cr_container(CborR& r, uint8_t major, uint64_t& n) {
  uint8_t m;
  if (!cr_head(r, m, n) || m != major || n > 64) { r.err = true; return false; }
  return true;
}

bool txt_eq(const uint8_t* s, size_t n, const char* lit) {
  return n == strlen(lit) && memcmp(s, lit, n) == 0;
}

struct CborW {
  uint8_t* buf;
  size_t cap;
  size_t n;
  bool err;
};

void cw_raw(CborW& w, const void* d, size_t len) {
  if (w.err || w.cap - w.n < len) { w.err = true; return; }
  memcpy(w.buf + w.n, d, len);
  w.n += len;
}

void cw_head(CborW& w, uint8_t major, uint64_t v) {
  uint8_t h[9];
  size_t k;
  if (v < 24) { h[0] = (uint8_t)(major << 5 | v); k = 1; }
  else if (v < 0x100) { h[0] = major << 5 | 24; h[1] = (uint8_t)v; k = 2; }
  else if (v < 0x10000) { h[0] = major << 5 | 25; h[1] = v >> 8; h[2] = (uint8_t)v; k = 3; }
  else { h[0] = major << 5 | 26; h[1] = v >> 24; h[2] = v >> 16; h[3] = v >> 8; h[4] = (uint8_t)v; k = 5; }
  cw_raw(w, h, k);
}

void cw_int(CborW& w, int64_t v) { if (v >= 0) cw_head(w, 0, (uint64_t)v); else cw_head(w, 1, (uint64_t)(-1 - v)); }
void cw_bytes(CborW& w, const uint8_t* d, size_t n) { cw_head(w, 2, n); cw_raw(w, d, n); }
void cw_text(CborW& w, const char* s) { size_t n = strlen(s); cw_head(w, 3, n); cw_raw(w, s, n); }
void cw_bool(CborW& w, bool b) { uint8_t v = b ? 0xF5 : 0xF4; cw_raw(w, &v, 1); }

// ============================================================ credentials ==
bool cred_is_ours(const uint8_t rpIdHash[32], const uint8_t* id, size_t n) {
  if (n != CTAP_CRED_ID_LEN) return false;
  uint8_t mac[16];
  P->credMac(P->ctx, rpIdHash, id, mac);
  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) diff |= mac[i] ^ id[16 + i];
  return diff == 0;
}

// a zero-length pinUvAuthParam is the browser asking "touch to pick this key"
uint8_t touch_probe() {
  uint8_t st = P->userPresence(P->ctx);
  return st ? st : CTAP2_ERR_PIN_NOT_SET;
}

struct CredList {          // allowList / excludeList: pointers into the request
  const uint8_t* id[16];
  size_t len[16];
  int n;
};

bool parse_cred_list(CborR& r, CredList& out) {
  uint64_t n;
  if (!cr_container(r, 4, n)) return false;
  out.n = 0;
  for (uint64_t i = 0; i < n; i++) {
    uint64_t m;
    if (!cr_container(r, 5, m)) return false;
    const uint8_t* id = nullptr; size_t idn = 0; bool pk = false;
    for (uint64_t j = 0; j < m; j++) {
      const uint8_t* k; size_t kn;
      if (!cr_str(r, 3, k, kn)) return false;
      if (txt_eq(k, kn, "id")) { if (!cr_str(r, 2, id, idn)) return false; }
      else if (txt_eq(k, kn, "type")) {
        const uint8_t* t; size_t tn;
        if (!cr_str(r, 3, t, tn)) return false;
        pk = txt_eq(t, tn, "public-key");
      } else if (!cr_skip(r)) return false;
    }
    if (id && pk && out.n < 16) { out.id[out.n] = id; out.len[out.n] = idn; out.n++; }
  }
  return true;
}

bool parse_options(CborR& r, int& rk, int& uv, int& up) {
  uint64_t m;
  if (!cr_container(r, 5, m)) return false;
  for (uint64_t j = 0; j < m; j++) {
    const uint8_t* k; size_t kn; bool b;
    if (!cr_str(r, 3, k, kn)) return false;
    if (txt_eq(k, kn, "rk")) { if (!cr_bool(r, b)) return false; rk = b; }
    else if (txt_eq(k, kn, "uv")) { if (!cr_bool(r, b)) return false; uv = b; }
    else if (txt_eq(k, kn, "up")) { if (!cr_bool(r, b)) return false; up = b; }
    else if (!cr_skip(r)) return false;
  }
  return true;
}

void put_be32(uint8_t* o, uint32_t v) { o[0] = v >> 24; o[1] = v >> 16; o[2] = v >> 8; o[3] = (uint8_t)v; }

// --------------------------------------------------------------- getInfo --
size_t get_info(uint8_t* resp, size_t max) {
  CborW w{resp + 1, max - 1, 0, false};
  cw_head(w, 5, 6);
  cw_int(w, 1); cw_head(w, 4, 1); cw_text(w, "FIDO_2_0");               // versions
  cw_int(w, 3); cw_bytes(w, P->aaguid, 16);                             // aaguid
  cw_int(w, 4); cw_head(w, 5, 3);                                       // options
  cw_text(w, "rk"); cw_bool(w, false);
  cw_text(w, "up"); cw_bool(w, true);
  cw_text(w, "plat"); cw_bool(w, false);
  cw_int(w, 5); cw_int(w, CTAP_MAX_MSG);                                // maxMsgSize
  cw_int(w, 9); cw_head(w, 4, 1); cw_text(w, "usb");                    // transports
  cw_int(w, 10); cw_head(w, 4, 1); cw_head(w, 5, 2);                    // algorithms
  cw_text(w, "alg"); cw_int(w, -7); cw_text(w, "type"); cw_text(w, "public-key");
  if (w.err) { resp[0] = CTAP1_ERR_OTHER; return 1; }
  resp[0] = CTAP2_OK;
  return 1 + w.n;
}

// -------------------------------------------------------- makeCredential --
size_t make_credential(const uint8_t* req, size_t len, uint8_t* resp, size_t max) {
  CborR r{req, req + len, false};
  uint64_t n;
  if (!cr_container(r, 5, n)) { resp[0] = CTAP2_ERR_INVALID_CBOR; return 1; }
  const uint8_t* cdh = nullptr; size_t cdhn = 0;
  const uint8_t* rpId = nullptr; size_t rpIdn = 0;
  bool haveUser = false, es256 = false, haveAlgs = false, pinProbe = false;
  int rk = 0, uv = 0, up = 1;
  CredList exclude{{}, {}, 0};
  for (uint64_t i = 0; i < n; i++) {
    int64_t key;
    if (!cr_int(r, key)) break;
    if (key == 1) cr_str(r, 2, cdh, cdhn);
    else if (key == 2) {
      uint64_t m;
      if (!cr_container(r, 5, m)) break;
      for (uint64_t j = 0; j < m; j++) {
        const uint8_t* k; size_t kn;
        if (!cr_str(r, 3, k, kn)) break;
        if (txt_eq(k, kn, "id")) cr_str(r, 3, rpId, rpIdn); else cr_skip(r);
      }
    } else if (key == 3) { haveUser = true; cr_skip(r); }
    else if (key == 4) {
      uint64_t m;
      haveAlgs = true;
      if (!cr_container(r, 4, m)) break;
      for (uint64_t j = 0; j < m; j++) {
        uint64_t mm;
        if (!cr_container(r, 5, mm)) break;
        int64_t alg = 0; bool pk = false;
        for (uint64_t q = 0; q < mm; q++) {
          const uint8_t* k; size_t kn;
          if (!cr_str(r, 3, k, kn)) break;
          if (txt_eq(k, kn, "alg")) cr_int(r, alg);
          else if (txt_eq(k, kn, "type")) { const uint8_t* t; size_t tn; cr_str(r, 3, t, tn); if (!r.err) pk = txt_eq(t, tn, "public-key"); }
          else cr_skip(r);
        }
        if (alg == -7 && pk) es256 = true;
      }
    } else if (key == 5) parse_cred_list(r, exclude);
    else if (key == 7) parse_options(r, rk, uv, up);
    else if (key == 8) { const uint8_t* s; size_t sn; if (cr_str(r, 2, s, sn) && sn == 0) pinProbe = true; }
    else cr_skip(r);
  }
  if (r.err) { resp[0] = CTAP2_ERR_INVALID_CBOR; return 1; }
  if (pinProbe) { resp[0] = touch_probe(); return 1; }
  if (!cdh || cdhn != 32 || !rpId || !haveUser || !haveAlgs) { resp[0] = CTAP2_ERR_MISSING_PARAMETER; return 1; }
  if (!es256) { resp[0] = CTAP2_ERR_UNSUPPORTED_ALGORITHM; return 1; }
  if (rk || uv || !up) { resp[0] = CTAP2_ERR_UNSUPPORTED_OPTION; return 1; }

  uint8_t rpIdHash[32];
  P->sha256(P->ctx, rpId, rpIdn, rpIdHash);
  for (int i = 0; i < exclude.n; i++) {
    if (cred_is_ours(rpIdHash, exclude.id[i], exclude.len[i])) {
      uint8_t st = P->userPresence(P->ctx);                 // confirm before revealing it
      resp[0] = st ? st : CTAP2_ERR_CREDENTIAL_EXCLUDED;
      return 1;
    }
  }
  uint8_t st = P->userPresence(P->ctx);
  if (st) { resp[0] = st; return 1; }

  uint8_t credId[CTAP_CRED_ID_LEN], pub[65];
  P->random(P->ctx, credId, 16);
  P->credMac(P->ctx, rpIdHash, credId, credId + 16);
  if (!P->credPublic(P->ctx, rpIdHash, credId, pub)) { resp[0] = CTAP1_ERR_OTHER; return 1; }

  // authenticatorData: rpIdHash | flags UP+AT | counter | aaguid | len | credId | COSE key
  uint8_t ad[32 + 1 + 4 + 16 + 2 + CTAP_CRED_ID_LEN + 90];
  size_t adn = 0;
  memcpy(ad, rpIdHash, 32); adn = 32;
  ad[adn++] = 0x41;
  put_be32(ad + adn, P->nextCounter(P->ctx)); adn += 4;
  memcpy(ad + adn, P->aaguid, 16); adn += 16;
  ad[adn++] = 0; ad[adn++] = CTAP_CRED_ID_LEN;
  memcpy(ad + adn, credId, CTAP_CRED_ID_LEN); adn += CTAP_CRED_ID_LEN;
  CborW k{ad + adn, sizeof(ad) - adn, 0, false};
  cw_head(k, 5, 5);
  cw_int(k, 1); cw_int(k, 2);             // kty EC2
  cw_int(k, 3); cw_int(k, -7);            // alg ES256
  cw_int(k, -1); cw_int(k, 1);            // crv P-256
  cw_int(k, -2); cw_bytes(k, pub + 1, 32);
  cw_int(k, -3); cw_bytes(k, pub + 33, 32);
  if (k.err) { resp[0] = CTAP1_ERR_OTHER; return 1; }
  adn += k.n;

  // packed self-attestation: signature by the new credential over authData || clientDataHash
  uint8_t tbs[sizeof(ad) + 32];
  memcpy(tbs, ad, adn); memcpy(tbs + adn, cdh, 32);
  uint8_t sig[80];
  size_t sn = P->credSign(P->ctx, rpIdHash, credId, tbs, adn + 32, sig, sizeof(sig));
  if (!sn) { resp[0] = CTAP1_ERR_OTHER; return 1; }

  CborW w{resp + 1, max - 1, 0, false};
  cw_head(w, 5, 3);
  cw_int(w, 1); cw_text(w, "packed");
  cw_int(w, 2); cw_bytes(w, ad, adn);
  cw_int(w, 3); cw_head(w, 5, 2); cw_text(w, "alg"); cw_int(w, -7); cw_text(w, "sig"); cw_bytes(w, sig, sn);
  if (w.err) { resp[0] = CTAP1_ERR_OTHER; return 1; }
  resp[0] = CTAP2_OK;
  return 1 + w.n;
}

// ---------------------------------------------------------- getAssertion --
size_t get_assertion(const uint8_t* req, size_t len, uint8_t* resp, size_t max) {
  CborR r{req, req + len, false};
  uint64_t n;
  if (!cr_container(r, 5, n)) { resp[0] = CTAP2_ERR_INVALID_CBOR; return 1; }
  const uint8_t* rpId = nullptr; size_t rpIdn = 0;
  const uint8_t* cdh = nullptr; size_t cdhn = 0;
  CredList allow{{}, {}, 0};
  bool pinProbe = false;
  int rk = 0, uv = 0, up = 1;
  for (uint64_t i = 0; i < n; i++) {
    int64_t key;
    if (!cr_int(r, key)) break;
    if (key == 1) cr_str(r, 3, rpId, rpIdn);
    else if (key == 2) cr_str(r, 2, cdh, cdhn);
    else if (key == 3) parse_cred_list(r, allow);
    else if (key == 5) parse_options(r, rk, uv, up);
    else if (key == 6) { const uint8_t* s; size_t sn; if (cr_str(r, 2, s, sn) && sn == 0) pinProbe = true; }
    else cr_skip(r);
  }
  if (r.err) { resp[0] = CTAP2_ERR_INVALID_CBOR; return 1; }
  if (pinProbe) { resp[0] = touch_probe(); return 1; }
  if (!rpId || !cdh || cdhn != 32) { resp[0] = CTAP2_ERR_MISSING_PARAMETER; return 1; }
  if (uv || rk) { resp[0] = CTAP2_ERR_UNSUPPORTED_OPTION; return 1; }

  uint8_t rpIdHash[32];
  P->sha256(P->ctx, rpId, rpIdn, rpIdHash);
  int hit = -1;
  for (int i = 0; i < allow.n && hit < 0; i++)
    if (cred_is_ours(rpIdHash, allow.id[i], allow.len[i])) hit = i;
  if (hit < 0) { resp[0] = CTAP2_ERR_NO_CREDENTIALS; return 1; }

  if (up) {
    uint8_t st = P->userPresence(P->ctx);
    if (st) { resp[0] = st; return 1; }
  }
  uint8_t tbs[37 + 32];
  memcpy(tbs, rpIdHash, 32);
  tbs[32] = up ? 0x01 : 0x00;
  put_be32(tbs + 33, P->nextCounter(P->ctx));
  memcpy(tbs + 37, cdh, 32);
  uint8_t sig[80];
  size_t sn = P->credSign(P->ctx, rpIdHash, allow.id[hit], tbs, sizeof(tbs), sig, sizeof(sig));
  if (!sn) { resp[0] = CTAP1_ERR_OTHER; return 1; }

  CborW w{resp + 1, max - 1, 0, false};
  cw_head(w, 5, 3);
  cw_int(w, 1); cw_head(w, 5, 2);
  cw_text(w, "id"); cw_bytes(w, allow.id[hit], allow.len[hit]);
  cw_text(w, "type"); cw_text(w, "public-key");
  cw_int(w, 2); cw_bytes(w, tbs, 37);
  cw_int(w, 3); cw_bytes(w, sig, sn);
  if (w.err) { resp[0] = CTAP1_ERR_OTHER; return 1; }
  resp[0] = CTAP2_OK;
  return 1 + w.n;
}

// =============================================================== CTAPHID ==
enum : uint8_t {
  HID_PING = 0x81, HID_MSG = 0x83, HID_LOCK = 0x84, HID_INIT = 0x86, HID_WINK = 0x88,
  HID_CBOR = 0x90, HID_CANCEL = 0x91, HID_KEEPALIVE = 0xBB, HID_ERROR = 0xBF,
};
enum : uint8_t {
  ERR_INVALID_CMD = 0x01, ERR_INVALID_PAR = 0x02, ERR_INVALID_LEN = 0x03, ERR_INVALID_SEQ = 0x04,
  ERR_MSG_TIMEOUT = 0x05, ERR_CHANNEL_BUSY = 0x06, ERR_INVALID_CHANNEL = 0x0B, ERR_OTHER = 0x7F,
};
const uint32_t BROADCAST = 0xFFFFFFFF;
const uint32_t RX_TIMEOUT_MS = 750;

struct Rx {
  bool active;
  uint32_t cid;
  uint8_t cmd;
  uint16_t total, got;
  uint8_t seq;
  uint32_t lastMs;
  uint8_t buf[CTAP_MAX_MSG];
} rx;

uint32_t nextCid = 1;
uint32_t busyCid = 0;          // channel whose request is being processed
bool cancelled = false;
uint32_t lastKeepalive = 0;
uint8_t respBuf[CTAP_MAX_MSG];

uint32_t rd_cid(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
void wr_cid(uint8_t* p, uint32_t c) { put_be32(p, c); }

void send_msg(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len) {
  uint8_t pkt[CTAP_PKT];
  memset(pkt, 0, sizeof(pkt));
  wr_cid(pkt, cid);
  pkt[4] = cmd;
  pkt[5] = (uint8_t)(len >> 8);
  pkt[6] = (uint8_t)len;
  size_t k = len < 57 ? len : 57;
  if (k) memcpy(pkt + 7, data, k);
  P->send(P->ctx, pkt);
  uint8_t seq = 0;
  while (k < len) {
    memset(pkt, 0, sizeof(pkt));
    wr_cid(pkt, cid);
    pkt[4] = seq++ & 0x7F;
    size_t c = len - k < 59 ? len - k : 59;
    memcpy(pkt + 5, data + k, c);
    k += c;
    P->send(P->ctx, pkt);
  }
}

void send_err(uint32_t cid, uint8_t code) { send_msg(cid, HID_ERROR, &code, 1); }

void handle_msg(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len) {
  switch (cmd) {
    case HID_INIT: {
      if (len != 8) return send_err(cid, ERR_INVALID_LEN);
      uint8_t out[17];
      memcpy(out, data, 8);
      uint32_t nc = cid;
      if (cid == BROADCAST) { nc = nextCid++; if (nextCid == BROADCAST || nextCid == 0) nextCid = 1; }
      wr_cid(out + 8, nc);
      out[12] = 2;      // CTAPHID protocol version
      out[13] = 2; out[14] = 3; out[15] = 0;   // device version
      out[16] = 0x01 | 0x04 | 0x08;           // WINK | CBOR | NMSG (no U2F)
      return send_msg(cid, HID_INIT, out, sizeof(out));
    }
    case HID_PING: return send_msg(cid, HID_PING, data, len);
    case HID_WINK:
      if (P->wink) P->wink(P->ctx);
      return send_msg(cid, HID_WINK, nullptr, 0);
    case HID_CANCEL: return;                       // nothing in progress: no reply
    case HID_CBOR: {
      if (!len) return send_err(cid, ERR_INVALID_LEN);
      busyCid = cid;
      cancelled = false;
      lastKeepalive = P->millis(P->ctx);
      size_t n = ctap2_process(data, len, respBuf, sizeof(respBuf));
      busyCid = 0;
      return send_msg(cid, HID_CBOR, respBuf, n);
    }
    default: return send_err(cid, ERR_INVALID_CMD);
  }
}

void on_packet(const uint8_t* pkt, bool whileBusy) {
  uint32_t cid = rd_cid(pkt);
  if (cid == 0) return;
  if (pkt[4] & 0x80) {                                   // initialization packet
    uint8_t cmd = pkt[4];
    uint16_t bcnt = (uint16_t)(pkt[5] << 8 | pkt[6]);
    if (whileBusy) {
      if (cmd == HID_CANCEL && cid == busyCid) cancelled = true;
      else if (cid != busyCid) send_err(cid, ERR_CHANNEL_BUSY);
      return;
    }
    if (cmd != HID_INIT && cid == BROADCAST) return send_err(cid, ERR_INVALID_CHANNEL);
    if (rx.active && cid != rx.cid) {
      if (cmd == HID_INIT) { /* INIT always allowed */ }
      else return send_err(cid, ERR_CHANNEL_BUSY);
    }
    if (bcnt > CTAP_MAX_MSG) return send_err(cid, ERR_INVALID_LEN);
    rx.active = false;                                   // INIT on the same cid aborts too
    uint16_t k = bcnt < 57 ? bcnt : 57;
    if (k == bcnt) return handle_msg(cid, cmd, pkt + 7, bcnt);
    rx.active = true; rx.cid = cid; rx.cmd = cmd; rx.total = bcnt; rx.got = k; rx.seq = 0;
    rx.lastMs = P->millis(P->ctx);
    memcpy(rx.buf, pkt + 7, k);
    return;
  }
  // continuation packet
  if (whileBusy) { if (cid != busyCid) send_err(cid, ERR_CHANNEL_BUSY); return; }
  if (!rx.active || cid != rx.cid) return;               // stray: ignore
  if (pkt[4] != rx.seq) { rx.active = false; return send_err(cid, ERR_INVALID_SEQ); }
  rx.seq++;
  uint16_t k = rx.total - rx.got < 59 ? rx.total - rx.got : 59;
  memcpy(rx.buf + rx.got, pkt + 5, k);
  rx.got += k;
  rx.lastMs = P->millis(P->ctx);
  if (rx.got == rx.total) {
    rx.active = false;
    handle_msg(rx.cid, rx.cmd, rx.buf, rx.total);
  }
}

}  // namespace

// ============================================================== public ==
void ctap_init(CtapPlatform* p) {
  P = p;
  memset(&rx, 0, sizeof(rx));
  busyCid = 0;
}

void ctap_on_packet(const uint8_t pkt[CTAP_PKT]) { on_packet(pkt, false); }

void ctap_poll(void) {
  if (!P) return;
  uint8_t pkt[CTAP_PKT];
  while (P->recv(P->ctx, pkt)) on_packet(pkt, false);
  if (rx.active && P->millis(P->ctx) - rx.lastMs > RX_TIMEOUT_MS) {
    rx.active = false;
    send_err(rx.cid, ERR_MSG_TIMEOUT);
  }
}

uint8_t ctap_wait_tick(void) {
  if (!P || !busyCid) return 0;
  uint8_t pkt[CTAP_PKT];
  while (P->recv(P->ctx, pkt)) on_packet(pkt, true);
  uint32_t now = P->millis(P->ctx);
  if (now - lastKeepalive >= 100) {
    lastKeepalive = now;
    uint8_t status = 2;                                  // STATUS_UPNEEDED
    send_msg(busyCid, HID_KEEPALIVE, &status, 1);
  }
  return cancelled ? CTAP2_ERR_KEEPALIVE_CANCEL : 0;
}

size_t ctap2_process(const uint8_t* req, size_t len, uint8_t* resp, size_t respMax) {
  if (!len || respMax < 2) { resp[0] = CTAP1_ERR_INVALID_LENGTH; return 1; }
  switch (req[0]) {
    case 0x04: return get_info(resp, respMax);
    case 0x01: return make_credential(req + 1, len - 1, resp, respMax);
    case 0x02: return get_assertion(req + 1, len - 1, resp, respMax);
    case 0x0B: {                                         // authenticatorSelection
      uint8_t st = P->userPresence(P->ctx);
      resp[0] = st;
      return 1;
    }
    default: resp[0] = CTAP1_ERR_INVALID_COMMAND; return 1;
  }
}
