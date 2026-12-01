// web3_vault.ino - Sign-In with Ethereum and the authenticator vault.
// (Arduino joins every .ino tab of the sketch into one file, after the main tab.)
//
//  eth addr                 -> SK OK eth addr=0x<EIP-55 address of the board wallet>
//  eth sign <hex>           -> SK OK eth sig=0x<r||s||v> addr=0x...
//      Only EIP-4361 "Sign-In with Ethereum" messages for this wallet's address are
//      signed (EIP-191 personal_sign). The board hashes the text itself, so it can
//      never be tricked into signing a transaction. Needs unlock + a button press.
//
//  otp list                 -> SK OK otp n=<k> list=<idx>:<b64u label>:<b64u issuer>:<digits>:<period>:<alg>,...
//  otp code all             -> SK OK otp codes=<idx>:<code>:<seconds left>,... t=<unix>
//  otp add <b64u label> <b64u issuer> <base32 secret> <digits> <period> <SHA1|SHA256|SHA512>
//                           -> SK OK otp added=<idx>          (button press)
//  otp del <idx>            -> SK OK otp deleted=<idx>        (button press)
//  otp time <unix>          -> SK OK otp time=<unix>          (button press; only if no NTP)
//  Every otp command needs the board unlocked (PIN + button). Secrets are stored
//  AES-256-GCM encrypted under a key derived from the PIN-sealed master secret.

// =================================================================== Ethereum ==
static const char HEXCH[] = "0123456789abcdef";

static bool walletAddress(char out[43]) {
  uint8_t pub[65], h[32];
  if (!walletExists() || prefs.getBytes("pub", pub, 65) != 65) return false;
  keccak256(pub + 1, 64, h);
  char lower[41];
  for (int i = 0; i < 20; i++) { lower[2 * i] = HEXCH[h[12 + i] >> 4]; lower[2 * i + 1] = HEXCH[h[12 + i] & 15]; }
  lower[40] = 0;
  uint8_t ch[32];                                   // EIP-55 checksum casing
  keccak256((const uint8_t*)lower, 40, ch);
  out[0] = '0'; out[1] = 'x';
  for (int i = 0; i < 40; i++) {
    char c = lower[i];
    uint8_t nib = (ch[i / 2] >> (i % 2 ? 0 : 4)) & 15;
    out[2 + i] = (c >= 'a' && nib >= 8) ? (char)(c - 32) : c;
  }
  out[42] = 0;
  return true;
}

static bool hexDecodeAny(const char* h, uint8_t* out, size_t max, size_t* len) {
  size_t n = strlen(h);
  if (n % 2 || n / 2 > max) return false;
  for (size_t i = 0; i < n / 2; i++) {
    int a = hexNib(h[2 * i]), b = hexNib(h[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = (uint8_t)(a << 4 | b);
  }
  *len = n / 2;
  return true;
}

// "<domain> wants you to sign in with your Ethereum account:\n<address>\n..."
static bool siweCheck(const uint8_t* msg, size_t len, const char* addr, char* domain, size_t dmax) {
  static const char MARK[] = " wants you to sign in with your Ethereum account:\n";
  const size_t ml = sizeof(MARK) - 1;
  const uint8_t* p = (const uint8_t*)memchr(msg, ' ', len);
  if (!p) return false;
  size_t dl = p - msg;
  if (dl == 0 || dl >= dmax || len < dl + ml + 42) return false;
  if (memcmp(p, MARK, ml) != 0) return false;
  for (size_t i = 0; i < dl; i++) if (msg[i] < 0x21 || msg[i] > 0x7e) return false;
  const char* a = (const char*)p + ml;
  if (strncasecmp(a, addr, 42) != 0 || (len > dl + ml + 42 && a[42] != '\n')) return false;
  for (size_t i = 0; i < len; i++) if (msg[i] == 0) return false;
  memcpy(domain, msg, dl);
  domain[dl] = 0;
  return true;
}

static void ethSign(char* hex) {
  if (!devLive(fpgaStatus())) return skErr("device-locked");
  char addr[43];
  if (!walletAddress(addr)) return skErr("no-wallet");
  static uint8_t msg[1024];
  size_t len = 0;
  if (!hexDecodeAny(hex, msg, sizeof(msg), &len) || len == 0) return skErr("bad-args");
  char domain[128];
  if (!siweCheck(msg, len, addr, domain, sizeof(domain))) {
    Out.println("! the board only signs Sign-In with Ethereum messages for its own address");
    return skErr("not-a-sign-in-message");
  }
  if (!keyLoaded && !unsealKey(pendingPin)) return skErr("wallet-locked");
  char what[200];
  snprintf(what, sizeof(what), "sign in to %s as %.10s...%.4s", domain, addr, addr + 38);
  Out.println("SK EVT press");
  if (!buttonConfirm(what)) return skErr("not-approved");

  keccak_ctx kc;
  char pre[40];
  int pl = snprintf(pre, sizeof(pre), "\x19" "Ethereum Signed Message:\n%u", (unsigned)len);
  uint8_t hash[32];
  keccak256_init(&kc);
  keccak256_update(&kc, (const uint8_t*)pre, (size_t)pl);
  keccak256_update(&kc, msg, len);
  keccak256_final(&kc, hash);
  wipe(msg, sizeof(msg));

  mbedtls_mpi r, s, half;
  mbedtls_mpi_init(&r); mbedtls_mpi_init(&s); mbedtls_mpi_init(&half);
  bool ok = mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &privD, hash, 32, MBEDTLS_MD_SHA256, hwRng, nullptr) == 0;
  int v = -1;
  uint8_t sig[64];
  if (ok) {
    mbedtls_mpi_copy(&half, &grp.N);
    mbedtls_mpi_shift_r(&half, 1);
    if (mbedtls_mpi_cmp_mpi(&s, &half) > 0) mbedtls_mpi_sub_mpi(&s, &grp.N, &s);   // low-S (EIP-2)
    ok = mbedtls_mpi_write_binary(&r, sig, 32) == 0 && mbedtls_mpi_write_binary(&s, sig + 32, 32) == 0;
    v = ok ? recoveryId(&r, &s, hash) : -1;
  }
  mbedtls_mpi_free(&r); mbedtls_mpi_free(&s); mbedtls_mpi_free(&half);
  if (!ok || v < 0) return skErr("crypto-failed");
  Out.print("SK OK eth sig=0x");
  hexOut(sig, 64);
  Out.printf("%02x addr=%s\n", 27 + v, addr);
}

void cmdEth(char* a) {
  char* t[2];
  int n = splitArgs(a, t, 2);
  if (n >= 1 && !strcmp(t[0], "addr")) {
    char addr[43];
    if (!walletAddress(addr)) return skErr("no-wallet");
    Out.printf("SK OK eth addr=%s\n", addr);
  } else if (n == 2 && !strcmp(t[0], "sign")) {
    ethSign(t[1]);
  } else {
    skErr("bad-args");
  }
}

// ================================================================ OTP vault ==
// VaultEntry is declared in shrike_types.h
static const size_t VBLOB = 1 + 12 + sizeof(VaultEntry) + 16;   // ver | nonce | ct | tag
static const char* const ALG_NAMES[] = {"?", "SHA1", "SHA256", "SHA512"};

static int64_t clockBase = 0;       // set by 'otp time' when NTP is unavailable
static uint32_t clockSetMs = 0;

static int64_t vaultNow() {
  if (timeValid()) return (int64_t)time(nullptr);
  if (clockBase) return clockBase + (int64_t)((millis() - clockSetMs) / 1000);
  return 0;
}

static void vaultKeyName(int idx, char out[5]) { snprintf(out, 5, "v%02d", idx); }

static bool vaultKey(uint8_t key[32]) {
  if (!skEnsureMaster()) return false;
  const char* label = "OTP-vault";
  const uint8_t* parts[1] = {(const uint8_t*)label};
  size_t lens[1] = {strlen(label)};
  hmac256(skMaster, 32, parts, lens, 1, key);
  return true;
}

static bool vaultLoad(int idx, VaultEntry* e) {
  char name[5];
  vaultKeyName(idx, name);
  uint8_t blob[VBLOB], key[32], aad[8];
  if (prefs.getBytes(name, blob, VBLOB) != VBLOB || blob[0] != 1) return false;
  if (!vaultKey(key)) return false;
  int al = snprintf((char*)aad, sizeof(aad), "otp%02d", idx);
  mbedtls_gcm_context g; mbedtls_gcm_init(&g);
  bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_auth_decrypt(&g, sizeof(VaultEntry), blob + 1, 12, aad, al,
                                     blob + 1 + 12 + sizeof(VaultEntry), 16, blob + 13, (uint8_t*)e) == 0;
  mbedtls_gcm_free(&g);
  wipe(key, sizeof(key)); wipe(blob, sizeof(blob));
  if (!ok) wipe(e, sizeof(*e));
  return ok;
}

static bool vaultStore(int idx, const VaultEntry* e) {
  char name[5];
  vaultKeyName(idx, name);
  uint8_t blob[VBLOB], key[32], aad[8];
  if (!vaultKey(key)) return false;
  blob[0] = 1;
  esp_fill_random(blob + 1, 12);
  int al = snprintf((char*)aad, sizeof(aad), "otp%02d", idx);
  mbedtls_gcm_context g; mbedtls_gcm_init(&g);
  bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, sizeof(VaultEntry), blob + 1, 12, aad, al,
                                      (const uint8_t*)e, blob + 13, 16, blob + 1 + 12 + sizeof(VaultEntry)) == 0;
  mbedtls_gcm_free(&g);
  ok = ok && prefs.putBytes(name, blob, VBLOB) == VBLOB;
  wipe(key, sizeof(key)); wipe(blob, sizeof(blob));
  return ok;
}

static uint32_t totpCode(const VaultEntry& e, uint64_t step) {
  uint8_t msg[8], h[64];
  for (int i = 7; i >= 0; i--) { msg[i] = step & 0xFF; step >>= 8; }
  mbedtls_md_type_t t = e.alg == 2 ? MBEDTLS_MD_SHA256 : e.alg == 3 ? MBEDTLS_MD_SHA512 : MBEDTLS_MD_SHA1;
  const mbedtls_md_info_t* mi = mbedtls_md_info_from_type(t);
  size_t hl = mbedtls_md_get_size(mi);
  mbedtls_md_hmac(mi, e.secret, e.secretLen, msg, 8, h);
  int o = h[hl - 1] & 0x0F;
  uint32_t bin = ((uint32_t)(h[o] & 0x7F) << 24) | ((uint32_t)h[o + 1] << 16) | ((uint32_t)h[o + 2] << 8) | h[o + 3];
  wipe(h, sizeof(h));
  uint32_t mod = 1;
  for (int i = 0; i < e.digits; i++) mod *= 10;
  return bin % mod;
}

static int b64uDecode(const char* s, uint8_t* out, size_t max) {
  static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  uint32_t acc = 0; int bits = 0; size_t n = 0;
  for (; *s; s++) {
    const char* p = strchr(A, *s);
    if (!p || !*s) return -1;
    acc = acc << 6 | (uint32_t)(p - A); bits += 6;
    if (bits >= 8) { bits -= 8; if (n >= max) return -1; out[n++] = (uint8_t)(acc >> bits); }
  }
  return (int)n;
}

static void b64uOut(const uint8_t* d, size_t n) {
  static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  uint32_t acc = 0; int bits = 0;
  for (size_t i = 0; i < n; i++) {
    acc = acc << 8 | d[i]; bits += 8;
    while (bits >= 6) { bits -= 6; Out.write(A[(acc >> bits) & 63]); }
  }
  if (bits) Out.write(A[(acc << (6 - bits)) & 63]);
}

static int base32Decode(const char* s, uint8_t* out, size_t max) {
  uint32_t acc = 0; int bits = 0; size_t n = 0;
  for (; *s; s++) {
    char c = *s;
    int v = (c >= 'A' && c <= 'Z') ? c - 'A' : (c >= 'a' && c <= 'z') ? c - 'a' : (c >= '2' && c <= '7') ? c - '2' + 26 : -1;
    if (c == '=') break;
    if (v < 0) return -1;
    acc = acc << 5 | (uint32_t)v; bits += 5;
    if (bits >= 8) { bits -= 8; if (n >= max) return -1; out[n++] = (uint8_t)(acc >> bits); }
  }
  return (int)n;
}

static bool vaultReady() {
  if (!devLive(fpgaStatus())) { skErr("device-locked"); return false; }
  if (!skEnsureMaster()) { skErr("master-unavailable"); return false; }
  return true;
}

static void otpList() {
  if (!vaultReady()) return;
  int n = 0;
  for (int i = 0; i < VAULT_SLOTS; i++) { char k[5]; vaultKeyName(i, k); if (prefs.isKey(k)) n++; }
  Out.printf("SK OK otp n=%d list=", n);
  bool first = true;
  for (int i = 0; i < VAULT_SLOTS; i++) {
    VaultEntry e;
    if (!vaultLoad(i, &e)) continue;
    if (!first) Out.write(',');
    first = false;
    Out.printf("%d:", i);
    b64uOut((const uint8_t*)e.label, strlen(e.label));
    Out.write(':');
    b64uOut((const uint8_t*)(e.issuer[0] ? e.issuer : "-"), e.issuer[0] ? strlen(e.issuer) : 1);
    Out.printf(":%u:%u:%s", e.digits, e.period, ALG_NAMES[e.alg <= 3 ? e.alg : 0]);
    wipe(&e, sizeof(e));
  }
  Out.println();
}

static void otpCodes() {
  if (!vaultReady()) return;
  int64_t now = vaultNow();
  if (now < 1700000000) return skErr("clock-not-set");
  Out.print("SK OK otp codes=");
  bool first = true;
  for (int i = 0; i < VAULT_SLOTS; i++) {
    VaultEntry e;
    if (!vaultLoad(i, &e)) continue;
    uint32_t code = totpCode(e, (uint64_t)now / e.period);
    unsigned left = e.period - (unsigned)(now % e.period);
    if (!first) Out.write(',');
    first = false;
    Out.printf("%d:%0*lu:%u", i, (int)e.digits, (unsigned long)code, left);
    wipe(&e, sizeof(e));
    code = 0;
  }
  Out.printf(" t=%lld\n", (long long)now);
}

static void otpAdd(char* args) {
  char* t[6];
  if (splitArgs(args, t, 6) != 6) return skErr("bad-args");
  if (!vaultReady()) return;
  VaultEntry e;
  memset(&e, 0, sizeof(e));
  int ll = b64uDecode(t[0], (uint8_t*)e.label, sizeof(e.label) - 1);
  int il = b64uDecode(t[1], (uint8_t*)e.issuer, sizeof(e.issuer) - 1);
  int sl = base32Decode(t[2], e.secret, sizeof(e.secret));
  int digits = atoi(t[3]), period = atoi(t[4]);
  uint8_t alg = !strcmp(t[5], "SHA1") ? 1 : !strcmp(t[5], "SHA256") ? 2 : !strcmp(t[5], "SHA512") ? 3 : 0;
  if (ll <= 0 || il < 0 || sl < 10 || digits < 6 || digits > 8 || period < 10 || period > 300 || !alg) {
    wipe(&e, sizeof(e));
    return skErr("bad-args");
  }
  if (il == 1 && e.issuer[0] == '-') e.issuer[0] = 0;
  for (char* c = e.label; *c; c++) if ((uint8_t)*c < 0x20) *c = ' ';
  for (char* c = e.issuer; *c; c++) if ((uint8_t)*c < 0x20) *c = ' ';
  e.secretLen = (uint8_t)sl; e.digits = (uint8_t)digits; e.period = (uint16_t)period; e.alg = alg;
  int slot = -1;
  for (int i = 0; i < VAULT_SLOTS && slot < 0; i++) { char k[5]; vaultKeyName(i, k); if (!prefs.isKey(k)) slot = i; }
  if (slot < 0) { wipe(&e, sizeof(e)); return skErr("vault-full"); }
  char what[120];
  snprintf(what, sizeof(what), "add %s%s%s to the authenticator vault", e.issuer, e.issuer[0] ? " / " : "", e.label);
  Out.println("SK EVT press");
  if (!buttonConfirm(what)) { wipe(&e, sizeof(e)); return skErr("not-approved"); }
  bool ok = vaultStore(slot, &e);
  wipe(&e, sizeof(e));
  if (!ok) return skErr("nvs-failed");
  Out.printf("SK OK otp added=%d\n", slot);
}

static void otpDel(const char* arg) {
  int idx = atoi(arg);
  char k[5];
  if (idx < 0 || idx >= VAULT_SLOTS || !*arg) return skErr("bad-args");
  vaultKeyName(idx, k);
  if (!vaultReady()) return;
  if (!prefs.isKey(k)) return skErr("no-such-entry");
  Out.println("SK EVT press");
  if (!buttonConfirm("DELETE an authenticator account from the vault")) return skErr("not-approved");
  prefs.remove(k);
  Out.printf("SK OK otp deleted=%d\n", idx);
}

static void otpTime(const char* arg) {
  long long t = atoll(arg);
  if (t < 1700000000LL || t > 4102444800LL) return skErr("bad-args");
  if (!devLive(fpgaStatus())) return skErr("device-locked");
  if (timeValid()) { Out.printf("SK OK otp time=%lld\n", (long long)time(nullptr)); return; }   // NTP wins
  Out.println("SK EVT press");
  if (!buttonConfirm("set the vault clock from the connected device")) return skErr("not-approved");
  clockBase = t;
  clockSetMs = millis();
  Out.printf("SK OK otp time=%lld\n", t);
}

void cmdOtp(char* a) {
  char* rest = a;
  while (*rest == ' ') rest++;
  char* sub = rest;
  while (*rest && *rest != ' ') rest++;
  if (*rest) *rest++ = 0;
  if      (!strcmp(sub, "list")) otpList();
  else if (!strcmp(sub, "code")) otpCodes();
  else if (!strcmp(sub, "add"))  otpAdd(rest);
  else if (!strcmp(sub, "del"))  otpDel(rest);
  else if (!strcmp(sub, "time")) otpTime(rest);
  else skErr("bad-args");
}
