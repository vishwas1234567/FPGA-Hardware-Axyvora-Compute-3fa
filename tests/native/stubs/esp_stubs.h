// Declaration-only stand-ins for the Arduino-ESP32 / ESP-IDF / mbedtls APIs the sketch
// uses, so `clang++ -fsyntax-only` can type-check the firmware on a computer
// (tests/test_firmware_syntax.py). Nothing here is linked or run.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <time.h>
#include <ctype.h>

// ------------------------------------------------------------------ Arduino --
#define HIGH 1
#define LOW 0
#define OUTPUT 1
#define INPUT 0
#define MSBFIRST 1
#define SPI_MODE0 0
typedef bool boolean;
uint32_t millis();
void delay(uint32_t);
void yield();
void delayMicroseconds(uint32_t);
void pinMode(int, int);
void digitalWrite(int, int);
int digitalRead(int);
class String {
 public:
  String(const char* s = "");
  String& operator+=(char);
  String& operator+=(const char*);
  String& operator+=(const String&);
  size_t length() const;
  const char* c_str() const;
};
class Print {
 public:
  virtual ~Print() {}
  virtual size_t write(uint8_t) = 0;
  virtual size_t write(const uint8_t* b, size_t n);
  size_t write(const char* s);
  size_t printf(const char* fmt, ...) __attribute__((format(printf, 2, 3)));
  size_t print(const char*);
  size_t print(char);
  size_t print(int, int = 10);
  size_t print(unsigned, int = 10);
  size_t print(long, int = 10);
  size_t print(unsigned long, int = 10);
  size_t print(const String&);
  size_t println(const char*);
  size_t println(char);
  size_t println(int, int = 10);
  size_t println(unsigned, int = 10);
  size_t println(long, int = 10);
  size_t println(unsigned long, int = 10);
  size_t println(const String&);
  size_t println();
};
class HardwareSerial : public Print {
 public:
  void begin(unsigned long);
  int available();
  int read();
  size_t write(uint8_t) override;
  using Print::write;
  explicit operator bool() const;
};
extern HardwareSerial Serial;
class EspClass { public: [[noreturn]] void restart(); };
extern EspClass ESP;

// --------------------------------------------------------------------- SPI --
class SPISettings { public: SPISettings(uint32_t, uint8_t, uint8_t); };
class SPIClass {
 public:
  void begin(int8_t sck = -1, int8_t miso = -1, int8_t mosi = -1, int8_t ss = -1);
  void end();
  void beginTransaction(SPISettings);
  void endTransaction();
  uint8_t transfer(uint8_t);
  void transfer(void*, uint32_t);
};
extern SPIClass SPI;

// --------------------------------------------------------- LittleFS / WiFi --
class File {
 public:
  explicit operator bool() const;
  int read(uint8_t*, size_t);
  size_t size();
  void close();
};
class LittleFSFS {
 public:
  bool begin(bool formatOnFail = false);
  File open(const char*, const char* mode = "r");
  bool exists(const char*);
};
extern LittleFSFS LittleFS;
enum wifi_mode_t { WIFI_OFF = 0, WIFI_STA = 1 };
class WiFiClass {
 public:
  bool mode(wifi_mode_t);
  int begin(const char*, const char*);
  bool disconnect(bool wifioff = false);
};
extern WiFiClass WiFi;
void configTime(long, int, const char*, const char* = nullptr, const char* = nullptr);
typedef enum { SNTP_SYNC_STATUS_RESET, SNTP_SYNC_STATUS_COMPLETED, SNTP_SYNC_STATUS_IN_PROGRESS } sntp_sync_status_t;
sntp_sync_status_t sntp_get_sync_status(void);

// ------------------------------------------------------------ Preferences --
class Preferences {
 public:
  bool begin(const char*, bool readOnly = false);
  bool clear();
  bool remove(const char*);
  bool isKey(const char*);
  size_t putBytes(const char*, const void*, size_t);
  size_t getBytes(const char*, void*, size_t);
  size_t putUInt(const char*, uint32_t);
  uint32_t getUInt(const char*, uint32_t defaultValue = 0);
  size_t putBool(const char*, bool);
  bool getBool(const char*, bool defaultValue = false);
  size_t putULong64(const char*, uint64_t);
  uint64_t getULong64(const char*, uint64_t defaultValue = 0);
};

// ------------------------------------------------------------- ShrikeFlash --
class ShrikeFlash {
 public:
  template <typename... A> explicit ShrikeFlash(A...) {}
  bool begin();
  bool flash(const char*);
};

// ----------------------------------------------------------------- ESP-IDF --
typedef int esp_err_t;
#define ESP_OK 0
void esp_fill_random(void*, size_t);
uint32_t esp_random(void);
typedef enum { HMAC_KEY0, HMAC_KEY1, HMAC_KEY2, HMAC_KEY3, HMAC_KEY4, HMAC_KEY5 } hmac_key_id_t;
esp_err_t esp_hmac_calculate(hmac_key_id_t, const void*, size_t, uint8_t*);

// ---------------------------------------------------------------- FreeRTOS --
typedef void* QueueHandle_t;
typedef void* StreamBufferHandle_t;
typedef int BaseType_t;
#define pdTRUE 1
QueueHandle_t xQueueCreate(unsigned, unsigned);
BaseType_t xQueueSend(QueueHandle_t, const void*, uint32_t);
BaseType_t xQueueReceive(QueueHandle_t, void*, uint32_t);
StreamBufferHandle_t xStreamBufferCreate(size_t, size_t);
size_t xStreamBufferSend(StreamBufferHandle_t, const void*, size_t, uint32_t);
size_t xStreamBufferReceive(StreamBufferHandle_t, void*, size_t, uint32_t);

// ----------------------------------------------------------------- mbedtls --
typedef struct { int s; size_t n; uint64_t* p; } mbedtls_mpi;
typedef struct { mbedtls_mpi X, Y, Z; } mbedtls_ecp_point;
typedef enum { MBEDTLS_ECP_DP_NONE, MBEDTLS_ECP_DP_SECP256R1, MBEDTLS_ECP_DP_SECP256K1 } mbedtls_ecp_group_id;
typedef struct { mbedtls_ecp_group_id id; mbedtls_mpi P, A, B; mbedtls_ecp_point G; mbedtls_mpi N; size_t pbits, nbits; } mbedtls_ecp_group;
#define MBEDTLS_ECP_PF_UNCOMPRESSED 0
typedef enum { MBEDTLS_MD_NONE, MBEDTLS_MD_SHA1, MBEDTLS_MD_SHA256, MBEDTLS_MD_SHA512 } mbedtls_md_type_t;
typedef struct mbedtls_md_info_t mbedtls_md_info_t;
typedef struct { const mbedtls_md_info_t* info; void* ctx; void* hmac; } mbedtls_md_context_t;
typedef struct { uint32_t total[2], state[8]; uint8_t buffer[64]; int is224; } mbedtls_sha256_context;
typedef struct { uint8_t opaque[400]; } mbedtls_gcm_context;
typedef enum { MBEDTLS_CIPHER_ID_NONE, MBEDTLS_CIPHER_ID_AES } mbedtls_cipher_id_t;
#define MBEDTLS_GCM_ENCRYPT 1
#define MBEDTLS_GCM_DECRYPT 0
typedef int (*rng_t)(void*, unsigned char*, size_t);

void mbedtls_platform_zeroize(void*, size_t);
void mbedtls_mpi_init(mbedtls_mpi*);
void mbedtls_mpi_free(mbedtls_mpi*);
int mbedtls_mpi_copy(mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_read_binary(mbedtls_mpi*, const unsigned char*, size_t);
int mbedtls_mpi_write_binary(const mbedtls_mpi*, unsigned char*, size_t);
int mbedtls_mpi_cmp_mpi(const mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_shift_r(mbedtls_mpi*, size_t);
int mbedtls_mpi_sub_mpi(mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_add_int(mbedtls_mpi*, const mbedtls_mpi*, long);
int mbedtls_mpi_mul_mpi(mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_mod_mpi(mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_inv_mod(mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*);
int mbedtls_mpi_exp_mod(mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*, const mbedtls_mpi*, mbedtls_mpi*);
int mbedtls_mpi_get_bit(const mbedtls_mpi*, size_t);
void mbedtls_ecp_group_init(mbedtls_ecp_group*);
int mbedtls_ecp_group_load(mbedtls_ecp_group*, mbedtls_ecp_group_id);
void mbedtls_ecp_point_init(mbedtls_ecp_point*);
void mbedtls_ecp_point_free(mbedtls_ecp_point*);
int mbedtls_ecp_check_privkey(const mbedtls_ecp_group*, const mbedtls_mpi*);
int mbedtls_ecp_gen_privkey(const mbedtls_ecp_group*, mbedtls_mpi*, rng_t, void*);
int mbedtls_ecp_mul(mbedtls_ecp_group*, mbedtls_ecp_point*, const mbedtls_mpi*, const mbedtls_ecp_point*, rng_t, void*);
int mbedtls_ecp_muladd(mbedtls_ecp_group*, mbedtls_ecp_point*, const mbedtls_mpi*, const mbedtls_ecp_point*, const mbedtls_mpi*, const mbedtls_ecp_point*);
int mbedtls_ecp_point_cmp(const mbedtls_ecp_point*, const mbedtls_ecp_point*);
int mbedtls_ecp_point_read_binary(const mbedtls_ecp_group*, mbedtls_ecp_point*, const unsigned char*, size_t);
int mbedtls_ecp_point_write_binary(const mbedtls_ecp_group*, const mbedtls_ecp_point*, int, size_t*, unsigned char*, size_t);
int mbedtls_ecdsa_sign_det_ext(mbedtls_ecp_group*, mbedtls_mpi*, mbedtls_mpi*, const mbedtls_mpi*, const unsigned char*, size_t, mbedtls_md_type_t, rng_t, void*);
const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t);
unsigned char mbedtls_md_get_size(const mbedtls_md_info_t*);
void mbedtls_md_init(mbedtls_md_context_t*);
void mbedtls_md_free(mbedtls_md_context_t*);
int mbedtls_md_setup(mbedtls_md_context_t*, const mbedtls_md_info_t*, int);
int mbedtls_md_hmac(const mbedtls_md_info_t*, const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*);
int mbedtls_md_hmac_starts(mbedtls_md_context_t*, const unsigned char*, size_t);
int mbedtls_md_hmac_update(mbedtls_md_context_t*, const unsigned char*, size_t);
int mbedtls_md_hmac_finish(mbedtls_md_context_t*, unsigned char*);
int mbedtls_md_hmac_reset(mbedtls_md_context_t*);
void mbedtls_sha256_init(mbedtls_sha256_context*);
void mbedtls_sha256_free(mbedtls_sha256_context*);
int mbedtls_sha256_starts(mbedtls_sha256_context*, int);
int mbedtls_sha256_update(mbedtls_sha256_context*, const unsigned char*, size_t);
int mbedtls_sha256_finish(mbedtls_sha256_context*, unsigned char*);
void mbedtls_gcm_init(mbedtls_gcm_context*);
void mbedtls_gcm_free(mbedtls_gcm_context*);
int mbedtls_gcm_setkey(mbedtls_gcm_context*, mbedtls_cipher_id_t, const unsigned char*, unsigned int);
int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context*, int, size_t, const unsigned char*, size_t, const unsigned char*, size_t, const unsigned char*, unsigned char*, size_t, unsigned char*);
int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context*, size_t, const unsigned char*, size_t, const unsigned char*, size_t, const unsigned char*, size_t, const unsigned char*, unsigned char*);

// --------------------------------------------------------------------- BLE --
typedef int esp_ble_sec_act_t;
#define ESP_BLE_SEC_ENCRYPT 1
#define ESP_LE_AUTH_REQ_SC_BOND 0x0d
#define ESP_IO_CAP_NONE 3
#define ESP_BLE_ENC_KEY_MASK 1
#define ESP_BLE_ID_KEY_MASK 2
#define ESP_GATT_PERM_READ_ENCRYPTED 0x02
#define ESP_GATT_PERM_WRITE_ENCRYPTED 0x20
class BLEServer;
class BLECharacteristic;
class BLEDescriptor { public: void setAccessPermissions(uint16_t); };
class BLE2902 : public BLEDescriptor { public: BLE2902(); };
class BLECharacteristicCallbacks { public: virtual ~BLECharacteristicCallbacks() {} virtual void onWrite(BLECharacteristic*); };
class BLECharacteristic {
 public:
  static const uint32_t PROPERTY_READ = 1, PROPERTY_WRITE = 2, PROPERTY_NOTIFY = 4, PROPERTY_WRITE_NR = 8;
  void setAccessPermissions(uint16_t);
  void addDescriptor(BLEDescriptor*);
  void setCallbacks(BLECharacteristicCallbacks*);
  void setValue(uint8_t*, size_t);
  String getValue();
  void notify(bool is_notification = true);
};
class BLEService { public: BLECharacteristic* createCharacteristic(const char*, uint32_t); void start(); };
class BLEServerCallbacks { public: virtual ~BLEServerCallbacks() {} virtual void onConnect(BLEServer*); virtual void onDisconnect(BLEServer*); };
class BLEServer {
 public:
  void setCallbacks(BLEServerCallbacks*);
  BLEService* createService(const char*);
  void startAdvertising();
};
class BLEAdvertising { public: void addServiceUUID(const char*); void setScanResponse(bool); };
class BLESecurity {
 public:
  void setAuthenticationMode(int);
  void setCapability(int);
  void setInitEncryptionKey(uint8_t);
};
class BLEDevice {
 public:
  static void init(String);
  static void setEncryptionLevel(esp_ble_sec_act_t);
  static BLEServer* createServer();
  static BLEAdvertising* getAdvertising();
  static void startAdvertising();
};

// --------------------------------------------------------------------- USB --
class USBHIDDevice {
 public:
  virtual ~USBHIDDevice() {}
  virtual uint16_t _onGetDescriptor(uint8_t*);
  virtual void _onOutput(uint8_t, const uint8_t*, uint16_t);
};
class USBHID {
 public:
  static bool addDevice(USBHIDDevice*, uint16_t);
  void begin();
  bool SendReport(uint8_t, const void*, size_t, uint32_t timeout_ms = 100);
};
class ESPUSB { public: void productName(const char*); void manufacturerName(const char*); bool begin(); };
extern ESPUSB USB;
