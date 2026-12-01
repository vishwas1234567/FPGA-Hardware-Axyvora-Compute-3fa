// Host harness for firmware/ShrikeFi_3FA_Wallet/ctap_core.cpp and keccak.c (macOS).
// Real P-256 keys and signatures come from Apple's Security framework, so the
// Python test can verify every response with the server's own WebAuthn code.
//
// stdin commands (one per line), each answered by output lines then "end":
//   msg <cid8hex> <cmd2hex> <payloadhex>   fragment into HID reports and feed them
//   raw <128 hex>                          feed one raw 64-byte report
//   up approve|cancel|timeout              what the "button" does next
//   tick <ms>                              advance the clock, run ctap_poll()
//   keccak <hex>                           print keccak256
// output: "resp <cid> <cmd> <hex>" per reassembled device->host message,
//         "keepalives <n>"
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/Security.h>

#include <cstdio>
#include <cstring>
#include <deque>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "../../firmware/ShrikeFi_3FA_Wallet/ctap_core.h"
extern "C" {
#include "../../firmware/ShrikeFi_3FA_Wallet/keccak.h"
}

static uint32_t clockMs = 1000;
static std::deque<std::vector<uint8_t>> inbox;      // host -> device, pending
static std::vector<std::vector<uint8_t>> outbox;    // device -> host
static std::string upMode = "approve";
static uint8_t master[32];
static uint32_t counter = 0;
static std::map<std::string, SecKeyRef> keys;

static std::string hex(const uint8_t* d, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; }
  return s;
}
static std::vector<uint8_t> unhex(const std::string& s) {
  std::vector<uint8_t> v;
  for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16));
  return v;
}

static void p_send(void*, const uint8_t pkt[CTAP_PKT]) { outbox.emplace_back(pkt, pkt + CTAP_PKT); }
static bool p_recv(void*, uint8_t pkt[CTAP_PKT]) {
  if (inbox.empty()) return false;
  memcpy(pkt, inbox.front().data(), CTAP_PKT);
  inbox.pop_front();
  return true;
}
static uint32_t p_millis(void*) { return clockMs; }
static void p_random(void*, uint8_t* o, size_t n) { arc4random_buf(o, n); }
static void p_sha256(void*, const uint8_t* in, size_t n, uint8_t out[32]) { CC_SHA256(in, (CC_LONG)n, out); }
static void p_mac(void*, const uint8_t rp[32], const uint8_t nonce[16], uint8_t mac16[16]) {
  uint8_t msg[7 + 32 + 16], out[32];
  memcpy(msg, "FIDO-id", 7); memcpy(msg + 7, rp, 32); memcpy(msg + 39, nonce, 16);
  CCHmac(kCCHmacAlgSHA256, master, 32, msg, sizeof(msg), out);
  memcpy(mac16, out, 16);
}
static SecKeyRef keyFor(const uint8_t rp[32], const uint8_t nonce[16]) {
  std::string id = hex(rp, 32) + hex(nonce, 16);
  auto it = keys.find(id);
  if (it != keys.end()) return it->second;
  int bits = 256;
  CFNumberRef nb = CFNumberCreate(nullptr, kCFNumberIntType, &bits);
  const void* k[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
  const void* v[] = {kSecAttrKeyTypeECSECPrimeRandom, nb};
  CFDictionaryRef attrs = CFDictionaryCreate(nullptr, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  SecKeyRef key = SecKeyCreateRandomKey(attrs, nullptr);
  CFRelease(attrs); CFRelease(nb);
  keys[id] = key;
  return key;
}
static bool p_pub(void*, const uint8_t rp[32], const uint8_t nonce[16], uint8_t pub[65]) {
  SecKeyRef pk = SecKeyCopyPublicKey(keyFor(rp, nonce));
  CFDataRef d = SecKeyCopyExternalRepresentation(pk, nullptr);
  bool ok = d && CFDataGetLength(d) == 65;
  if (ok) memcpy(pub, CFDataGetBytePtr(d), 65);
  if (d) CFRelease(d);
  CFRelease(pk);
  return ok;
}
static size_t p_sign(void*, const uint8_t rp[32], const uint8_t nonce[16], const uint8_t* msg, size_t len,
                     uint8_t* der, size_t max) {
  CFDataRef m = CFDataCreate(nullptr, msg, (CFIndex)len);
  CFDataRef s = SecKeyCreateSignature(keyFor(rp, nonce), kSecKeyAlgorithmECDSASignatureMessageX962SHA256, m, nullptr);
  CFRelease(m);
  if (!s) return 0;
  size_t n = (size_t)CFDataGetLength(s);
  if (n > max) { CFRelease(s); return 0; }
  memcpy(der, CFDataGetBytePtr(s), n);
  CFRelease(s);
  return n;
}
static uint32_t p_counter(void*) { return ++counter; }
static int keepalives = 0;
static uint8_t p_up(void*) {
  if (upMode == "timeout") return CTAP2_ERR_USER_ACTION_TIMEOUT;
  for (int i = 0; i < 4; i++) {                  // the "user" takes ~400 ms
    clockMs += 100;
    if (upMode == "cancel" && i == 2) {          // host sends CANCEL meanwhile
      uint8_t pkt[CTAP_PKT] = {0};
      memcpy(pkt, inbox.empty() ? pkt : pkt, 0);
      // cancel on the channel the test used last; the harness remembers it
      extern uint32_t lastCid;
      pkt[0] = lastCid >> 24; pkt[1] = lastCid >> 16; pkt[2] = lastCid >> 8; pkt[3] = lastCid;
      pkt[4] = 0x91;
      inbox.emplace_back(pkt, pkt + CTAP_PKT);
    }
    uint8_t st = ctap_wait_tick();
    if (st) return st;
  }
  return CTAP2_OK;
}
uint32_t lastCid = 0;

static void flush_out() {
  // reassemble device->host messages
  size_t i = 0;
  while (i < outbox.size()) {
    auto& p = outbox[i];
    uint32_t cid = (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
    uint8_t cmd = p[4];
    size_t len = (size_t)p[5] << 8 | p[6];
    std::vector<uint8_t> data(p.begin() + 7, p.begin() + 7 + std::min<size_t>(len, 57));
    i++;
    uint8_t seq = 0;
    while (data.size() < len && i < outbox.size()) {
      auto& c = outbox[i++];
      if (c[4] != seq++) { std::cout << "bad-seq\n"; break; }
      size_t k = std::min<size_t>(len - data.size(), 59);
      data.insert(data.end(), c.begin() + 5, c.begin() + 5 + k);
    }
    if (cmd == 0xBB) { keepalives++; continue; }
    char cb[9];
    snprintf(cb, sizeof(cb), "%08x", cid);
    std::cout << "resp " << cb << " " << hex(&cmd, 1) << " " << hex(data.data(), data.size()) << "\n";
  }
  outbox.clear();
  std::cout << "keepalives " << keepalives << "\n";
  keepalives = 0;
}

int main() {
  arc4random_buf(master, sizeof(master));
  static CtapPlatform P{};
  P.send = p_send; P.recv = p_recv; P.millis = p_millis; P.userPresence = p_up; P.wink = nullptr;
  P.random = p_random; P.sha256 = p_sha256; P.credMac = p_mac; P.credPublic = p_pub; P.credSign = p_sign;
  P.nextCounter = p_counter; P.ctx = nullptr;
  memcpy(P.aaguid, "SHRKAFI-3FA1\x00\x00\x00\xa1", 16);
  ctap_init(&P);

  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    std::string op;
    in >> op;
    if (op == "msg") {
      std::string cidh, cmdh, payh;
      in >> cidh >> cmdh >> payh;
      uint32_t cid = (uint32_t)std::stoul(cidh, nullptr, 16);
      lastCid = cid;
      uint8_t cmd = (uint8_t)std::stoi(cmdh, nullptr, 16);
      std::vector<uint8_t> pay = unhex(payh);
      uint8_t pkt[CTAP_PKT] = {0};
      pkt[0] = cid >> 24; pkt[1] = cid >> 16; pkt[2] = cid >> 8; pkt[3] = cid;
      pkt[4] = cmd; pkt[5] = pay.size() >> 8; pkt[6] = pay.size() & 255;
      size_t k = std::min<size_t>(pay.size(), 57);
      memcpy(pkt + 7, pay.data(), k);
      inbox.emplace_back(pkt, pkt + CTAP_PKT);
      uint8_t seq = 0;
      while (k < pay.size()) {
        uint8_t c[CTAP_PKT] = {0};
        memcpy(c, pkt, 4);
        c[4] = seq++;
        size_t n = std::min<size_t>(pay.size() - k, 59);
        memcpy(c + 5, pay.data() + k, n);
        k += n;
        inbox.emplace_back(c, c + CTAP_PKT);
      }
      ctap_poll();
      flush_out();
    } else if (op == "raw") {
      std::string h; in >> h;
      auto v = unhex(h); v.resize(CTAP_PKT);
      inbox.push_back(v);
      ctap_poll();
      flush_out();
    } else if (op == "up") {
      in >> upMode;
    } else if (op == "tick") {
      uint32_t ms; in >> ms; clockMs += ms;
      ctap_poll();
      flush_out();
    } else if (op == "keccak") {
      std::string h; in >> h;
      auto v = unhex(h);
      uint8_t out[32];
      keccak256(v.data(), v.size(), out);
      std::cout << hex(out, 32) << "\n";
    }
    std::cout << "end" << std::endl;
  }
  return 0;
}
