/*
 * miscale-bridge — Xiaomi Smart Scale S200 -> phone bridge.
 *
 * The ESP32 logs in to the scale the way the Xiaomi Home app does (using the
 * token from the Xiaomi cloud), reads the weight straight over BLE and passes
 * it on: to the console, over Wi-Fi, or by impersonating a standard BLE scale.
 *
 * The scale stays paired with Xiaomi Home and keeps working normally — we do
 * not hijack the pairing, we log in alongside it.
 *
 * The protocol was captured from Xiaomi Home itself (btsnoop); see
 * docs/PROTOCOL.md. Registration and ECDH are not needed: only HKDF-SHA256,
 * HMAC-SHA256 and AES-CCM.
 */
#include <Arduino.h>
#include <NimBLEDevice.h>
#include "mbedtls/ccm.h"
#include "mbedtls/md.h"

#include "config.h"

#if DELIVER_WIFI
#include <HTTPClient.h>
#include <WiFi.h>
#endif

// ─────────── protocol constants ───────────
static const NimBLEUUID SVC_MI((uint16_t)0xFE95);
static const NimBLEUUID CHR_UPNP((uint16_t)0x0010);   // control channel
static const NimBLEUUID CHR_AVDTP((uint16_t)0x0019);  // auth channel
static const NimBLEUUID CHR_DATA((uint16_t)0x001B);   // encrypted data channel

static const uint8_t CMD_LOGIN[] = {0x24, 0x00, 0x00, 0x00};
static const uint8_t RCV_RDY[]   = {0x00, 0x00, 0x01, 0x01};
static const uint8_t RCV_OK[]    = {0x00, 0x00, 0x01, 0x00};
static const uint8_t ACK_NEW[]   = {0x00, 0x00, 0x03, 0x00};
static const uint8_t LOGIN_OK[]  = {0x21, 0x00, 0x00, 0x00};
static const uint8_t LOGIN_ERR[] = {0x23, 0x00, 0x00, 0x00};

enum Chan : uint8_t { CH_UPNP = 0, CH_AVDTP, CH_DATA, CH_UNKNOWN };

struct Pkt {
  uint8_t ch;
  uint8_t len;
  uint8_t d[96];
};

static QueueHandle_t g_q;
static NimBLEClient *g_cl = nullptr;
static NimBLERemoteCharacteristic *g_chr[3] = {nullptr, nullptr, nullptr};
static volatile bool g_connected = false;

// session keys
static uint8_t g_devKey[16], g_appKey[16], g_devIv[4], g_appIv[4];
static uint8_t g_token[12];

// result
static float g_lastWeight = 0;
static float g_finalWeight = 0;
static uint32_t g_finalTs = 0;
static bool g_haveFinal = false;

// ─────────── small helpers ───────────
static bool hexToBytes(const char *hex, uint8_t *out, size_t n) {
  if (strlen(hex) != n * 2) return false;
  for (size_t i = 0; i < n; i++) {
    char b[3] = {hex[i * 2], hex[i * 2 + 1], 0};
    char *end = nullptr;
    out[i] = (uint8_t)strtol(b, &end, 16);
    if (end != b + 2) return false;
  }
  return true;
}

static void beep(int count, int ms = 80) {
#if BUZZER_PIN >= 0
  for (int i = 0; i < count; i++) {
    ledcWriteTone(0, 2400);
    delay(ms);
    ledcWriteTone(0, 0);
    delay(ms);
  }
#else
  (void)count; (void)ms;
#endif
}

// ─────────── crypto ───────────
static void hmacSha256(const uint8_t *key, size_t klen,
                       const uint8_t *msg, size_t mlen, uint8_t out[32]) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(info, key, klen, msg, mlen, out);
}

// HKDF-SHA256 by hand: the hkdf module is not always enabled in the mbedtls build
static void hkdfSha256(const uint8_t *salt, size_t saltLen,
                       const uint8_t *ikm, size_t ikmLen,
                       const uint8_t *info, size_t infoLen,
                       uint8_t *out, size_t outLen) {
  uint8_t prk[32];
  static const uint8_t zeros[32] = {0};
  hmacSha256(salt ? salt : zeros, salt ? saltLen : 32, ikm, ikmLen, prk);

  uint8_t t[32];
  size_t tLen = 0, done = 0;
  for (uint8_t i = 1; done < outLen; i++) {
    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mi, 1);
    mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk));
    if (tLen) mbedtls_md_hmac_update(&ctx, t, tLen);
    mbedtls_md_hmac_update(&ctx, info, infoLen);
    mbedtls_md_hmac_update(&ctx, &i, 1);
    mbedtls_md_hmac_finish(&ctx, t);
    mbedtls_md_free(&ctx);
    tLen = 32;
    size_t take = min((size_t)32, outLen - done);
    memcpy(out + done, t, take);
    done += take;
  }
}

// Data channel: AES-CCM, key = dev_key, 4-byte tag, no AAD,
// nonce = dev_iv(4) + zeros(4) + counter LE(2) + zeros(2)
static bool decryptData(const uint8_t *payload, size_t len, uint8_t *out, size_t *outLen) {
  if (len < 7) return false;
  uint8_t nonce[12] = {0};
  memcpy(nonce, g_devIv, 4);
  nonce[8] = payload[0];
  nonce[9] = payload[1];

  const uint8_t *ct = payload + 2;
  size_t ctLen = len - 2 - 4;
  const uint8_t *tag = payload + len - 4;

  mbedtls_ccm_context ctx;
  mbedtls_ccm_init(&ctx);
  int rc = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, g_devKey, 128);
  if (rc == 0)
    rc = mbedtls_ccm_auth_decrypt(&ctx, ctLen, nonce, sizeof(nonce),
                                  nullptr, 0, ct, out, tag, 4);
  mbedtls_ccm_free(&ctx);
  if (rc != 0) return false;
  *outLen = ctLen;
  return true;
}

// ─────────── BLE transport ───────────
static void notifyCB(NimBLERemoteCharacteristic *chr, uint8_t *data, size_t len, bool) {
  Pkt p;
  p.ch = CH_UNKNOWN;
  for (uint8_t i = 0; i < 3; i++)
    if (g_chr[i] == chr) p.ch = i;
  p.len = (uint8_t)min(len, sizeof(p.d));
  memcpy(p.d, data, p.len);
  xQueueSend(g_q, &p, 0);
}

class CliCB : public NimBLEClientCallbacks {
  void onConnect(NimBLEClient *) override { g_connected = true; }
  void onDisconnect(NimBLEClient *) override {
    g_connected = false;
    Serial.println("  scale disconnected");
  }
};

static bool recvPkt(Pkt *p, uint32_t timeoutMs) {
  return xQueueReceive(g_q, p, pdMS_TO_TICKS(timeoutMs)) == pdTRUE;
}

static bool writeCh(uint8_t ch, const uint8_t *d, size_t n) {
  if (ch > CH_DATA || !g_chr[ch]) return false;
  return g_chr[ch]->writeValue((uint8_t *)d, n, false);
}

// Receive a block in either framing style. Returns channel, type and data.
static bool recvBlock(uint8_t *chOut, uint8_t *typeOut,
                      uint8_t *buf, size_t *bufLen, uint32_t timeoutMs) {
  Pkt p;
  uint32_t deadline = millis() + timeoutMs;
  while ((int32_t)(deadline - millis()) > 0) {
    if (!recvPkt(&p, deadline - millis())) return false;

    // modern style: 00 00 02 <type> + the whole payload at once
    if (p.len > 4 && p.d[0] == 0 && p.d[1] == 0 && p.d[2] == 2) {
      writeCh(p.ch, ACK_NEW, sizeof(ACK_NEW));
      *chOut = p.ch;
      *typeOut = p.d[3];
      *bufLen = p.len - 4;
      memcpy(buf, p.d + 4, *bufLen);
      return true;
    }

    // legacy style: announce 00 00 00 <type> <frames:2>, then the frames
    if (p.len == 6 && p.d[0] == 0 && p.d[1] == 0 && p.d[2] == 0) {
      uint8_t ch = p.ch, type = p.d[3];
      uint16_t frames = p.d[4] | (p.d[5] << 8);
      writeCh(ch, RCV_RDY, sizeof(RCV_RDY));
      size_t n = 0;
      bool ok = true;
      while (true) {
        if (!recvPkt(&p, 8000)) { ok = false; break; }
        if (p.len < 2) continue;
        size_t take = min((size_t)(p.len - 2), (size_t)(160 - n));
        memcpy(buf + n, p.d + 2, take);
        n += take;
        if ((p.d[0] | (p.d[1] << 8)) >= frames) break;
      }
      if (!ok) return false;
      writeCh(ch, RCV_OK, sizeof(RCV_OK));
      *chOut = ch;
      *typeOut = type;
      *bufLen = n;
      return true;
    }

    // pass the login verdict up to the caller
    if (p.len == 4 && (memcmp(p.d, LOGIN_OK, 4) == 0 || memcmp(p.d, LOGIN_ERR, 4) == 0)) {
      *chOut = p.ch;
      *typeOut = 0xFF;
      *bufLen = 4;
      memcpy(buf, p.d, 4);
      return true;
    }
  }
  return false;
}

// Send a block: announce, then the data as a single frame.
static bool sendBlock(uint8_t type, const uint8_t *data, size_t len) {
  uint8_t ann[6] = {0, 0, 0, type, 1, 0};
  if (!writeCh(CH_AVDTP, ann, sizeof(ann))) return false;

  Pkt p;
  if (!recvPkt(&p, 8000) || p.len != 4 || memcmp(p.d, RCV_RDY, 4) != 0) {
    Serial.println("  !! no RCV_RDY");
    return false;
  }
  uint8_t frame[2 + 64];
  frame[0] = 1;
  frame[1] = 0;
  memcpy(frame + 2, data, len);
  if (!writeCh(CH_AVDTP, frame, len + 2)) return false;

  if (!recvPkt(&p, 8000) || p.len != 4 || memcmp(p.d, RCV_OK, 4) != 0) {
    Serial.println("  !! no RCV_OK");
    return false;
  }
  return true;
}

// ─────────── login ───────────
static bool loginToScale() {
  Serial.println("[login] starting");
  uint8_t appRandom[16];
  esp_fill_random(appRandom, sizeof(appRandom));

  if (!writeCh(CH_UPNP, CMD_LOGIN, sizeof(CMD_LOGIN))) return false;
  if (!sendBlock(0x0B, appRandom, sizeof(appRandom))) return false;

  uint8_t ch, type, buf[192];
  size_t n;

  if (!recvBlock(&ch, &type, buf, &n, LOGIN_TIMEOUT_MS) || type != 0x0D || n != 16) {
    Serial.println("  !! no random from the scale");
    return false;
  }
  uint8_t devRandom[16];
  memcpy(devRandom, buf, 16);

  uint8_t salt[32], saltInv[32];
  memcpy(salt, appRandom, 16);      memcpy(salt + 16, devRandom, 16);
  memcpy(saltInv, devRandom, 16);   memcpy(saltInv + 16, appRandom, 16);

  uint8_t derived[64];
  hkdfSha256(salt, sizeof(salt), g_token, sizeof(g_token),
             (const uint8_t *)"mible-login-info", 16, derived, sizeof(derived));
  memcpy(g_devKey, derived, 16);
  memcpy(g_appKey, derived + 16, 16);
  memcpy(g_devIv, derived + 32, 4);
  memcpy(g_appIv, derived + 36, 4);

  if (!recvBlock(&ch, &type, buf, &n, LOGIN_TIMEOUT_MS) || type != 0x0C || n != 32) {
    Serial.println("  !! no HMAC from the scale");
    return false;
  }
  uint8_t expected[32];
  hmacSha256(g_devKey, 16, saltInv, sizeof(saltInv), expected);
  if (memcmp(expected, buf, 32) != 0) {
    Serial.println("  !! device HMAC mismatch — wrong token");
    return false;
  }
  Serial.println("[login] scale authenticated");

  uint8_t appInfo[32];
  hmacSha256(g_appKey, 16, salt, sizeof(salt), appInfo);
  if (!sendBlock(0x0A, appInfo, sizeof(appInfo))) return false;

  uint32_t deadline = millis() + LOGIN_TIMEOUT_MS;
  while ((int32_t)(deadline - millis()) > 0) {
    if (!recvBlock(&ch, &type, buf, &n, deadline - millis())) break;
    if (type == 0xFF && n == 4) {
      if (memcmp(buf, LOGIN_OK, 4) == 0) {
        Serial.println("[login] OK");
        return true;
      }
      Serial.println("[login] rejected");
      return false;
    }
  }
  Serial.println("  !! login was never confirmed");
  return false;
}

// ─────────── payload parsing ───────────
static void handlePlain(const uint8_t *pt, size_t n) {
  // live weight: 02 30 <weight LE16>, in hundredths of a kilogram
  for (size_t i = 0; i + 4 <= n; i++) {
    if (pt[i] == 0x02 && pt[i + 1] == 0x30) {
      uint16_t raw = pt[i + 2] | (pt[i + 3] << 8);
      if (raw > 0 && raw < 30000) {
        float kg = raw / 100.0f;
        if (kg != g_lastWeight) {
          g_lastWeight = kg;
          Serial.printf("  weight: %6.2f kg\n", kg);
        }
      }
    }
  }
  // strings: <length> a0 <ascii> — the final record arrives this way
  for (size_t i = 1; i + 1 < n; i++) {
    if (pt[i] != 0xA0) continue;
    uint8_t len = pt[i - 1];
    if (len < 8 || i + 1 + len > n) continue;
    char s[64];
    if (len >= sizeof(s)) continue;
    memcpy(s, pt + i + 1, len);
    s[len] = 0;
    bool printable = true;
    for (uint8_t k = 0; k < len; k++)
      if (s[k] < 32 || s[k] > 126) { printable = false; break; }
    if (!printable) continue;

    int commas = 0;
    for (uint8_t k = 0; k < len; k++) if (s[k] == ',') commas++;
    if (commas >= 3) {
      // format: <record>,<?>,<weight*100>,<?>,<timestamp>
      char *f[8];
      int nf = 0;
      char *tok = strtok(s, ",");
      while (tok && nf < 8) { f[nf++] = tok; tok = strtok(nullptr, ","); }
      if (nf >= 5) {
        g_finalWeight = atol(f[2]) / 100.0f;
        g_finalTs = (uint32_t)strtoul(f[nf - 1], nullptr, 10);
        g_haveFinal = true;
        Serial.printf("\n*** MEASUREMENT: %.2f kg, ts %u ***\n\n", g_finalWeight, g_finalTs);
      }
    } else {
      Serial.printf("  device: %s\n", s);
    }
  }
}

// ─────────── delivery ───────────
#if DELIVER_WIFI
static bool deliverWifi(float kg, uint32_t ts) {
  Serial.printf("[wifi] connecting to \"%s\"\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < WIFI_TIMEOUT_MS) {
    delay(250);
    if ((millis() - t0) % 3000 < 250) Serial.printf("[wifi] status %d\n", WiFi.status());
  }
  if (WiFi.status() != WL_CONNECTED) {
    Serial.printf("[wifi] failed, status %d\n", WiFi.status());
    // Show what is actually on air: most often the network is 5 GHz only,
    // and the ESP32-C3 is 2.4 GHz only.
    int n = WiFi.scanNetworks();
    Serial.printf("[wifi] networks visible: %d\n", n);
    for (int i = 0; i < n && i < 12; i++)
      Serial.printf("   \"%s\" rssi=%d ch=%d\n",
                    WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i));
    return false;
  }
  Serial.printf("[wifi] up, ip=%s\n", WiFi.localIP().toString().c_str());

  char body[128];
  snprintf(body, sizeof(body),
           "{\"weight_kg\":%.2f,\"timestamp\":%u,\"source\":\"mi-scale-s200\"}", kg, ts);

  for (int attempt = 1; attempt <= POST_RETRIES; attempt++) {
    HTTPClient http;
    http.setTimeout(8000);
    http.begin(POST_URL);
    http.addHeader("Content-Type", "application/json");
    int code = http.POST((uint8_t *)body, strlen(body));
    Serial.printf("[wifi] attempt %d: HTTP %d\n", attempt, code);
    http.end();
    if (code >= 200 && code < 300) return true;   // the phone confirmed the write
    delay(1000);
  }
  return false;
}
#endif

#if DELIVER_BLE
static NimBLECharacteristic *g_wsMeas = nullptr;

static void startBleScale() {
  NimBLEServer *srv = NimBLEDevice::createServer();
  NimBLEService *ws = srv->createService(NimBLEUUID((uint16_t)0x181D));
  g_wsMeas = ws->createCharacteristic(NimBLEUUID((uint16_t)0x2A9D), NIMBLE_PROPERTY::INDICATE);
  NimBLECharacteristic *feat =
      ws->createCharacteristic(NimBLEUUID((uint16_t)0x2A9E), NIMBLE_PROPERTY::READ);
  uint32_t f = (1u << 0) | (1u << 2) | (7u << 3);
  feat->setValue((uint8_t *)&f, 4);
  ws->start();

  NimBLEAdvertising *adv = NimBLEDevice::getAdvertising();
  adv->addServiceUUID(NimBLEUUID((uint16_t)0x181D));
  adv->setAppearance(0x0C80);
  NimBLEDevice::startAdvertising();
  Serial.println("[ble] serving weight as a standard 0x181D scale");
}

static void deliverBle(float kg) {
  if (!g_wsMeas) return;
  uint8_t buf[3];
  uint16_t raw = (uint16_t)lroundf(kg / 0.005f);
  buf[0] = 0x00;                 // SI units, no timestamp
  buf[1] = raw & 0xFF;
  buf[2] = raw >> 8;
  g_wsMeas->setValue(buf, sizeof(buf));
  g_wsMeas->indicate();
}
#endif

static bool deliver(float kg, uint32_t ts) {
  bool ok = false;
#if DELIVER_SERIAL
  Serial.printf("[deliver] %.2f kg, ts %u\n", kg, ts);
  ok = true;
#endif
#if DELIVER_WIFI
  ok = deliverWifi(kg, ts) || ok;
#endif
#if DELIVER_BLE
  deliverBle(kg);
  ok = true;
#endif
  return ok;
}

// ─────────── power ───────────
static void powerHold() {
#if POWER_LATCH_PIN >= 0
  pinMode(POWER_LATCH_PIN, OUTPUT);
  digitalWrite(POWER_LATCH_PIN, HIGH);   // keep ourselves powered
#endif
}

static void powerOff() {
  Serial.println("[power] shutting down");
  Serial.flush();
#if POWER_LATCH_PIN >= 0
  digitalWrite(POWER_LATCH_PIN, LOW);    // cut our own power
  delay(2000);
#endif
#if DEEP_SLEEP_AFTER
  esp_sleep_enable_timer_wakeup((uint64_t)DEEP_SLEEP_SEC * 1000000ULL);
  esp_deep_sleep_start();
#endif
}

// ─────────── main work cycle ───────────
static bool connectScale() {
  if (g_cl && g_cl->isConnected()) return true;
  if (!g_cl) {
    g_cl = NimBLEDevice::createClient();
    g_cl->setClientCallbacks(new CliCB(), false);
    g_cl->setConnectTimeout(SCALE_CONNECT_TIMEOUT_S);
  }
  // Find the scale by scanning: this gives us the correct address type and
  // avoids hammering a device that is not on air at all.
  Serial.println("[ble] scanning for the scale");
  NimBLEScan *scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  NimBLEScanResults res = scan->start(6, false);

  NimBLEAdvertisedDevice *target = nullptr;
  for (int i = 0; i < res.getCount(); i++) {
    NimBLEAdvertisedDevice d = res.getDevice(i);
    if (d.getAddress().toString() == std::string(SCALE_MAC)) {
      static NimBLEAdvertisedDevice found;
      found = d;
      target = &found;
      break;
    }
  }
  scan->clearResults();
  if (!target) {
    Serial.println("[ble] scale not on air (asleep?)");
    return false;
  }

  Serial.printf("[ble] found, rssi=%d, connecting\n", target->getRSSI());
  if (!g_cl->connect(target)) {
    Serial.println("[ble] connection failed");
    return false;
  }

  NimBLERemoteService *svc = g_cl->getService(SVC_MI);
  if (!svc) { Serial.println("  !! no FE95 service"); return false; }

  const NimBLEUUID *uuids[3] = {&CHR_UPNP, &CHR_AVDTP, &CHR_DATA};
  for (uint8_t i = 0; i < 3; i++) {
    g_chr[i] = svc->getCharacteristic(*uuids[i]);
    if (!g_chr[i]) { Serial.printf("  !! characteristic %u missing\n", i); return false; }
    g_chr[i]->subscribe(true, notifyCB);
  }
  Serial.printf("[ble] connected, MTU=%u\n", g_cl->getMTU());
  return true;
}

static void runSession() {
  xQueueReset(g_q);
  if (!connectScale()) return;
  if (!loginToScale()) { if (g_cl) g_cl->disconnect(); return; }

  beep(1);
  Serial.println("[data] listening");

  uint8_t ch, type, buf[192], plain[192];
  size_t n, pn;
  uint32_t lastData = millis();

  while (g_connected && millis() - lastData < IDLE_TIMEOUT_MS) {
    if (!recvBlock(&ch, &type, buf, &n, 5000)) continue;
    lastData = millis();
    if (decryptData(buf, n, plain, &pn)) {
      handlePlain(plain, pn);
    }
    if (g_haveFinal) break;
  }

  if (g_haveFinal) {
    // The C3 shares one antenna between BLE and Wi-Fi. Disconnecting the client
    // is not enough: while the BLE controller is up, Wi-Fi will not even scan
    // (scanNetworks returns -2). So tear the stack down and bring it back after.
    bool bleWasUp = false;
#if DELIVER_WIFI
    if (g_cl && g_cl->isConnected()) g_cl->disconnect();
    delay(300);
    Serial.println("[ble] tearing down the stack to free the radio for Wi-Fi");
    NimBLEDevice::deinit(true);
    g_cl = nullptr;
    g_chr[0] = g_chr[1] = g_chr[2] = nullptr;
    bleWasUp = true;
    delay(300);
#endif

    bool ok = deliver(g_finalWeight, g_finalTs);

#if DELIVER_WIFI
    WiFi.disconnect(true, true);
    delay(200);
    if (bleWasUp) {
      NimBLEDevice::init("miscale-bridge");
      NimBLEDevice::setPower(ESP_PWR_LVL_P9);
      NimBLEDevice::setMTU(247);
    }
#endif
    beep(ok ? 2 : 5);
    if (!ok) Serial.println("[deliver] FAILED");

    // only power down once the scale itself has dropped the link
    uint32_t t0 = millis();
    while (g_connected && millis() - t0 < AFTER_DELIVERY_WAIT_MS) delay(200);
    if (g_cl && g_cl->isConnected()) g_cl->disconnect();
    if (ok) powerOff();
  } else if (g_lastWeight > 0) {
    Serial.printf("[data] no final record, last live weight %.2f kg\n", g_lastWeight);
  }

  if (g_cl && g_cl->isConnected()) g_cl->disconnect();
  g_haveFinal = false;
  g_lastWeight = 0;
}

void setup() {
  powerHold();
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== miscale-bridge :: Xiaomi Scale S200 bridge ===");

  if (!hexToBytes(MI_TOKEN_HEX, g_token, sizeof(g_token))) {
    Serial.println("!! MI_TOKEN_HEX must be 24 hex characters");
    while (true) delay(1000);
  }
  Serial.println("token loaded");

#if BUZZER_PIN >= 0
  ledcSetup(0, 2400, 8);
  ledcAttachPin(BUZZER_PIN, 0);
#endif

#if DELIVER_WIFI && WIFI_SELFTEST
  // Wi-Fi self-test before any BLE: shows whether the radio works at all and
  // whether the board can see the network (the C3 is 2.4 GHz only).
  {
    Serial.println("\n[selftest] Wi-Fi before BLE init");
    WiFi.mode(WIFI_STA);
    delay(300);
    int n = WiFi.scanNetworks();
    Serial.printf("[selftest] networks found: %d\n", n);
    for (int i = 0; i < n && i < 15; i++)
      Serial.printf("   \"%s\" rssi=%d ch=%d\n",
                    WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i));

    Serial.printf("[selftest] trying \"%s\"\n", WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) delay(250);
    if (WiFi.status() == WL_CONNECTED)
      Serial.printf("[selftest] CONNECTED, ip=%s\n", WiFi.localIP().toString().c_str());
    else
      Serial.printf("[selftest] failed, status %d\n", WiFi.status());
    WiFi.disconnect(true, true);
    delay(300);
    Serial.println("[selftest] done\n");
  }
#endif

  g_q = xQueueCreate(24, sizeof(Pkt));

#if STARTUP_DELAY_MS > 0
  Serial.printf("[pause] staying quiet for %u s — weigh yourself \"into the void\"\n",
                STARTUP_DELAY_MS / 1000);
  for (uint32_t left = STARTUP_DELAY_MS / 1000; left > 0; left--) {
    if (left % 15 == 0) Serial.printf("[pause] %u s left\n", left);
    delay(1000);
  }
  Serial.println("[pause] done, going on air");
#endif

  NimBLEDevice::init("miscale-bridge");
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);
  NimBLEDevice::setMTU(247);

#if DELIVER_BLE
  startBleScale();
#endif
}

void loop() {
  runSession();
  delay(3000);
}
