// ble_link.ino - Bluetooth LE link to the web app (Web Bluetooth: Chrome on Android,
// Windows, macOS, Linux). Same text protocol as USB serial, carried over a
// Nordic-UART-style GATT service:
//   service 6e400001-b5a3-f393-e0a9-e50e24dcca9e
//   RX      6e400002-...  page -> board (write)
//   TX      6e400003-...  board -> page (notify)
// Both characteristics need an ENCRYPTED link: the first access makes the phone or
// PC pair with the board (LE Secure Connections, bonded), so the device PIN never
// crosses the air in the clear. Commands that reveal keys are refused over
// Bluetooth (see usbOnly() in the main tab); replies to USB commands are never sent.

#if SHRIKE_BLE
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <BLE2902.h>
#include <BLESecurity.h>
#include "freertos/stream_buffer.h"

#define NUS_UUID "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
#define NUS_RX   "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
#define NUS_TX   "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
#define BLE_CHUNK 20                 // safe for the minimum ATT MTU (23)

static BLEServer* bleServer = nullptr;
static BLECharacteristic* bleTx = nullptr;
static volatile bool bleConnected = false;
static StreamBufferHandle_t bleRx = nullptr;
static char bleLine[2048];
static size_t bleLen = 0;
static bool bleOverflow = false;

class BleServerCb : public BLEServerCallbacks {
  void onConnect(BLEServer*) override { bleConnected = true; }
  void onDisconnect(BLEServer* s) override {
    bleConnected = false;
    s->startAdvertising();                 // ready for the next phone / PC
  }
};

class BleRxCb : public BLECharacteristicCallbacks {
  // runs on the Bluetooth task: only queue the bytes, the main loop parses them
  void onWrite(BLECharacteristic* c) override {
    String v = c->getValue();
    if (bleRx && v.length()) xStreamBufferSend(bleRx, v.c_str(), v.length(), 0);
  }
};

bool bleLinkUp() { return bleConnected; }

void bleSendLine(const char* s, size_t n) {
  if (!bleConnected || !bleTx) return;
  for (size_t i = 0; i < n; i += BLE_CHUNK) {
    size_t k = n - i < BLE_CHUNK ? n - i : BLE_CHUNK;
    bleTx->setValue((uint8_t*)s + i, k);
    bleTx->notify();
    delay(4);                              // let the stack drain its queue
  }
}

void bleBegin() {
  bleRx = xStreamBufferCreate(4096, 1);
  BLEDevice::init(DEVICE_NAME);
  BLEDevice::setEncryptionLevel(ESP_BLE_SEC_ENCRYPT);
  BLESecurity* sec = new BLESecurity();
  sec->setAuthenticationMode(ESP_LE_AUTH_REQ_SC_BOND);   // LE Secure Connections + bonding
  sec->setCapability(ESP_IO_CAP_NONE);                   // no screen/keypad on the board
  sec->setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);

  bleServer = BLEDevice::createServer();
  bleServer->setCallbacks(new BleServerCb());
  BLEService* svc = bleServer->createService(NUS_UUID);
  bleTx = svc->createCharacteristic(NUS_TX, BLECharacteristic::PROPERTY_NOTIFY);
  bleTx->setAccessPermissions(ESP_GATT_PERM_READ_ENCRYPTED);
  BLE2902* cccd = new BLE2902();
  cccd->setAccessPermissions(ESP_GATT_PERM_READ_ENCRYPTED | ESP_GATT_PERM_WRITE_ENCRYPTED);
  bleTx->addDescriptor(cccd);
  BLECharacteristic* rx = svc->createCharacteristic(
      NUS_RX, BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
  rx->setAccessPermissions(ESP_GATT_PERM_WRITE_ENCRYPTED);
  rx->setCallbacks(new BleRxCb());
  svc->start();

  BLEAdvertising* adv = BLEDevice::getAdvertising();
  adv->addServiceUUID(NUS_UUID);
  adv->setScanResponse(true);
  BLEDevice::startAdvertising();
  Out.printf("* Bluetooth LE: advertising as %s (pairing required)\n", DEVICE_NAME);
}

void blePoll() {
  if (!bleRx) return;
  uint8_t buf[128];
  size_t n;
  while ((n = xStreamBufferReceive(bleRx, buf, sizeof(buf), 0)) > 0) {
    for (size_t i = 0; i < n; i++) {
      char c = (char)buf[i];
      if (c == '\r' || c == '\n') {
        if (bleLen == 0 && !bleOverflow) continue;
        bleLine[bleLen] = 0;
        bool ok = !bleOverflow;
        bleLen = 0;
        bleOverflow = false;
        cmdSource = SRC_BLE;
        if (ok) dispatch(bleLine);
        else { Out.println("! line too long"); skErr("line-too-long"); }
        cmdSource = SRC_USB;
        wipe(bleLine, sizeof(bleLine));
        continue;
      }
      if (bleLen < sizeof(bleLine) - 1) bleLine[bleLen++] = c;
      else bleOverflow = true;
    }
  }
}

#else   // Bluetooth disabled at build time
bool bleLinkUp() { return false; }
void bleSendLine(const char*, size_t) {}
void bleBegin() {}
void blePoll() {}
#endif
