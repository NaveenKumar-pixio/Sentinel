/*
 * ╔══════════════════════════════════════════════════════╗
 * ║          SENTINEL v2.0 — WiFi & 2.4GHz Monitor      ║
 * ║   ESP32-S3 + ILI9341 TFT + nRF24L01 Spectrum        ║
 * ╚══════════════════════════════════════════════════════╝
 *
 * PINOUT:
 *  TFT ILI9341 (VSPI):
 *    MOSI → GPIO 11 | MISO → GPIO 13 | SCLK → GPIO 12
 *    CS   → GPIO 10 | DC   → GPIO  9 | RST  → GPIO 46
 *    LED  → 3.3V or GPIO 3 (PWM backlight)
 *    Touch CS (XPT2046) → GPIO 8
 *
 *  nRF24L01 (HSPI):
 *    MOSI → GPIO 35 | MISO → GPIO 37 | SCLK → GPIO 36
 *    CSN  → GPIO 34 | CE   → GPIO 33
 *    VCC  → 3.3V (100µF decoupling cap recommended)
 *
 *  BUZZER → GPIO 2 (active buzzer)
 *
 * LIBRARIES NEEDED (install via Arduino Library Manager):
 *   - Adafruit GFX Library
 *   - Adafruit ILI9341
 *   - RF24 by TMRh20
 *   - XPT2046_Touchscreen (optional, for touch)
 */

#include <WiFi.h>
#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <RF24.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>

// ─── PIN DEFINITIONS ────────────────────────────────────
// TFT (VSPI)
#define TFT_CS    10
#define TFT_DC     9
#define TFT_RST   46
#define TFT_MOSI  11
#define TFT_MISO  13
#define TFT_SCLK  12
#define TFT_BL     3   // backlight

// nRF24 (HSPI)
#define NRF_CE    33
#define NRF_CSN   34
#define NRF_MOSI  35
#define NRF_MISO  37
#define NRF_SCLK  36

// Other
#define BUZZER_PIN 2

// ─── COLORS ─────────────────────────────────────────────
#define C_BG        0x0841   // very dark navy
#define C_PANEL     0x10A2   // dark panel
#define C_ACCENT    0x07FF   // cyan
#define C_GREEN     0x07E0
#define C_YELLOW    0xFFE0
#define C_RED       0xF800
#define C_ORANGE    0xFC00
#define C_WHITE     0xFFFF
#define C_GRAY      0x4A49
#define C_DARKGRAY  0x2104
#define C_TAB_ACT   0x0438   // active tab dark teal
#define C_TAB_INACT 0x10A2

// ─── OBJECTS ────────────────────────────────────────────
SPIClass vspi(VSPI);
SPIClass hspi(HSPI);

Adafruit_ILI9341 tft = Adafruit_ILI9341(&vspi, TFT_DC, TFT_CS, TFT_RST);
RF24 radio(NRF_CE, NRF_CSN);

// ─── GLOBALS ────────────────────────────────────────────
enum Tab { TAB_WIFI = 0, TAB_SPECTRUM, TAB_THREATS, TAB_INFO };
Tab currentTab = TAB_WIFI;

// WiFi scan
struct APInfo {
  String ssid;
  int32_t rssi;
  uint8_t channel;
  wifi_auth_mode_t encType;
  uint8_t bssid[6];
};
APInfo apList[20];
int apCount = 0;
unsigned long lastWifiScan = 0;
#define WIFI_SCAN_INTERVAL 8000

// nRF24 Spectrum
uint8_t nrfChannels[126] = {0};
uint8_t nrfPeak[126]     = {0};
bool nrfOk = false;
#define NRF_SWEEP_DWELL 130  // µs per channel

// Threat detection
struct ThreatEvent {
  String description;
  unsigned long timestamp;
  uint8_t severity; // 1=low,2=med,3=high
};
#define MAX_THREATS 10
ThreatEvent threats[MAX_THREATS];
int threatHead = 0;
int threatCount = 0;

int deauthCount    = 0;
int lastDeauthCount = 0;
unsigned long deauthWindowStart = 0;
bool alertActive = false;
unsigned long alertStart = 0;

// Touch / tab buttons (y positions on screen)
#define TAB_Y      0
#define TAB_H     28
#define CONTENT_Y (TAB_H + 2)
#define CONTENT_H (320 - CONTENT_Y)

// Promiscuous sniffer
bool snifferActive = false;

// Forward declarations
void drawTabs();
void drawWifiTab();
void drawSpectrumTab();
void drawThreatsTab();
void drawInfoTab();
void scanWifi();
void sweepNRF();
void addThreat(String desc, uint8_t sev);
void checkDeauthFlood();
void buzzAlert(int times);
uint16_t rssiColor(int rssi);
String encTypeStr(wifi_auth_mode_t enc);
void drawRSSIBar(int x, int y, int w, int h, int rssi);

// ─── PROMISCUOUS SNIFFER ────────────────────────────────
// Detect deauth / disassociation frames (type=0, subtype=12 or 10)
void IRAM_ATTR wifiSnifferCB(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  uint8_t frameType    = pkt->payload[0] & 0x0C;
  uint8_t frameSubtype = (pkt->payload[0] & 0xF0) >> 4;
  // Subtype 10 = Disassoc, 12 = Deauth
  if (frameType == 0x00 && (frameSubtype == 10 || frameSubtype == 12)) {
    deauthCount++;
  }
}

// ─── SETUP ──────────────────────────────────────────────
void setup() {
  Serial.begin(115200);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
  pinMode(TFT_BL, OUTPUT);
  digitalWrite(TFT_BL, HIGH);

  // Init VSPI for TFT
  vspi.begin(TFT_SCLK, TFT_MISO, TFT_MOSI, TFT_CS);
  tft.begin(40000000, vspi);
  tft.setRotation(3); // Landscape 320×240

  // Splash screen
  tft.fillScreen(C_BG);
  tft.setTextColor(C_ACCENT);
  tft.setTextSize(3);
  tft.setCursor(30, 80);
  tft.print("SENTINEL");
  tft.setTextSize(1);
  tft.setTextColor(C_GRAY);
  tft.setCursor(70, 120);
  tft.print("v2.0  WiFi & 2.4GHz Monitor");
  tft.setCursor(90, 140);
  tft.print("ESP32-S3 by NAVII");
  delay(1500);

  // Init HSPI for nRF24
  hspi.begin(NRF_SCLK, NRF_MISO, NRF_MOSI, NRF_CSN);
  radio.begin(&hspi);
  if (radio.isChipConnected()) {
    nrfOk = true;
    radio.setAutoAck(false);
    radio.setPALevel(RF24_PA_MIN);
    radio.setDataRate(RF24_2MBPS);
    radio.startListening();
    Serial.println("nRF24 OK");
  } else {
    Serial.println("nRF24 NOT FOUND — spectrum disabled");
  }

  // WiFi station + promiscuous
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCB);
  snifferActive = true;

  deauthWindowStart = millis();
  scanWifi();
  drawTabs();
  drawWifiTab();
}

// ─── LOOP ───────────────────────────────────────────────
void loop() {
  unsigned long now = millis();

  // Periodic WiFi scan
  if (now - lastWifiScan > WIFI_SCAN_INTERVAL) {
    esp_wifi_set_promiscuous(false);
    scanWifi();
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCB);
    lastWifiScan = now;
    if (currentTab == TAB_WIFI) drawWifiTab();
  }

  // nRF24 spectrum sweep
  if (nrfOk) {
    sweepNRF();
    if (currentTab == TAB_SPECTRUM) drawSpectrumTab();
  }

  // Check for deauth flood
  checkDeauthFlood();

  // Alert overlay
  if (alertActive) {
    if (now - alertStart < 3000) {
      // Flashing red border
      if ((now / 300) % 2 == 0) {
        tft.drawRect(0, 0, 320, 240, C_RED);
        tft.drawRect(1, 1, 318, 238, C_RED);
      } else {
        tft.drawRect(0, 0, 320, 240, C_BG);
        tft.drawRect(1, 1, 318, 238, C_BG);
      }
    } else {
      alertActive = false;
      drawTabs();
      redrawCurrentTab();
    }
  }

  // Tab switching via Serial (debug / placeholder for touch)
  if (Serial.available()) {
    char c = Serial.read();
    if (c == '1') { currentTab = TAB_WIFI;     drawTabs(); drawWifiTab(); }
    if (c == '2') { currentTab = TAB_SPECTRUM; drawTabs(); drawSpectrumTab(); }
    if (c == '3') { currentTab = TAB_THREATS;  drawTabs(); drawThreatsTab(); }
    if (c == '4') { currentTab = TAB_INFO;     drawTabs(); drawInfoTab(); }
  }
}

// ─── REDRAW HELPER ──────────────────────────────────────
void redrawCurrentTab() {
  switch (currentTab) {
    case TAB_WIFI:     drawWifiTab();     break;
    case TAB_SPECTRUM: drawSpectrumTab(); break;
    case TAB_THREATS:  drawThreatsTab();  break;
    case TAB_INFO:     drawInfoTab();     break;
  }
}

// ─── TABS ───────────────────────────────────────────────
const char* tabLabels[] = {"WiFi", "2.4GHz", "Threats", "Info"};
#define TAB_COUNT 4
#define TAB_W     80   // 320/4

void drawTabs() {
  for (int i = 0; i < TAB_COUNT; i++) {
    uint16_t bg = (i == currentTab) ? C_TAB_ACT : C_TAB_INACT;
    uint16_t fg = (i == currentTab) ? C_ACCENT  : C_GRAY;
    tft.fillRect(i * TAB_W, TAB_Y, TAB_W - 1, TAB_H, bg);
    if (i == currentTab) {
      tft.drawRect(i * TAB_W, TAB_Y, TAB_W - 1, TAB_H, C_ACCENT);
    }
    tft.setTextColor(fg);
    tft.setTextSize(1);
    int tx = i * TAB_W + TAB_W / 2 - strlen(tabLabels[i]) * 3;
    int ty = TAB_Y + 10;
    tft.setCursor(tx, ty);
    tft.print(tabLabels[i]);
  }
  // Divider line
  tft.drawFastHLine(0, TAB_H, 320, C_ACCENT);
}

// ─── WIFI SCAN ──────────────────────────────────────────
void scanWifi() {
  int n = WiFi.scanNetworks(false, true); // async=false, show_hidden=true
  apCount = min(n, 20);
  for (int i = 0; i < apCount; i++) {
    apList[i].ssid    = WiFi.SSID(i);
    apList[i].rssi    = WiFi.RSSI(i);
    apList[i].channel = WiFi.channel(i);
    apList[i].encType = (wifi_auth_mode_t)WiFi.encryptionType(i);
    WiFi.BSSID(i, apList[i].bssid);
  }
  WiFi.scanDelete();
  // Sort by RSSI desc
  for (int i = 0; i < apCount - 1; i++) {
    for (int j = i + 1; j < apCount; j++) {
      if (apList[j].rssi > apList[i].rssi) {
        APInfo tmp = apList[i];
        apList[i]  = apList[j];
        apList[j]  = tmp;
      }
    }
  }
}

// ─── WIFI TAB ───────────────────────────────────────────
void drawWifiTab() {
  tft.fillRect(0, CONTENT_Y, 320, CONTENT_H, C_BG);

  // Header row
  tft.fillRect(0, CONTENT_Y, 320, 14, C_PANEL);
  tft.setTextColor(C_ACCENT);
  tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("SSID");
  tft.setCursor(152, CONTENT_Y + 3);
  tft.print("CH");
  tft.setCursor(170, CONTENT_Y + 3);
  tft.print("RSSI");
  tft.setCursor(220, CONTENT_Y + 3);
  tft.print("SIGNAL");
  tft.setCursor(280, CONTENT_Y + 3);
  tft.print("ENC");

  int yOff = CONTENT_Y + 16;
  int maxRows = 11; // (240 - CONTENT_Y - 16) / 18
  for (int i = 0; i < min(apCount, maxRows); i++) {
    uint16_t rowBg = (i % 2 == 0) ? C_PANEL : C_BG;
    tft.fillRect(0, yOff, 320, 17, rowBg);

    // SSID (truncated)
    String ssid = apList[i].ssid;
    if (ssid.length() == 0) ssid = "(hidden)";
    if (ssid.length() > 18) ssid = ssid.substring(0, 17) + "~";
    tft.setTextColor(C_WHITE);
    tft.setTextSize(1);
    tft.setCursor(4, yOff + 5);
    tft.print(ssid);

    // Channel
    tft.setTextColor(C_YELLOW);
    tft.setCursor(152, yOff + 5);
    tft.print(apList[i].channel);

    // RSSI value
    tft.setTextColor(rssiColor(apList[i].rssi));
    tft.setCursor(170, yOff + 5);
    tft.print(apList[i].rssi);

    // Signal bar
    drawRSSIBar(220, yOff + 3, 54, 11, apList[i].rssi);

    // Encryption
    tft.setTextColor(apList[i].encType == WIFI_AUTH_OPEN ? C_RED : C_GREEN);
    tft.setCursor(280, yOff + 5);
    tft.print(encTypeStr(apList[i].encType));

    yOff += 17;
  }

  // Footer: count + threat indicator
  tft.fillRect(0, 220, 320, 20, C_PANEL);
  tft.setTextColor(C_GRAY);
  tft.setTextSize(1);
  tft.setCursor(4, 225);
  tft.print("Found: ");
  tft.setTextColor(C_ACCENT);
  tft.print(apCount);
  tft.setTextColor(C_GRAY);
  tft.print(" APs  |  Deauth alerts: ");
  tft.setTextColor(threatCount > 0 ? C_RED : C_GREEN);
  tft.print(threatCount);
}

// ─── nRF24 SPECTRUM SWEEP ───────────────────────────────
void sweepNRF() {
  radio.stopListening();
  for (int ch = 0; ch < 126; ch++) {
    radio.setChannel(ch);
    radio.startListening();
    delayMicroseconds(NRF_SWEEP_DWELL);
    if (radio.testCarrier()) {
      nrfChannels[ch] = min(255, nrfChannels[ch] + 30);
    } else {
      if (nrfChannels[ch] > 3) nrfChannels[ch] -= 3;
      else nrfChannels[ch] = 0;
    }
    if (nrfChannels[ch] > nrfPeak[ch]) nrfPeak[ch] = nrfChannels[ch];
    radio.stopListening();
  }
  radio.startListening();
}

// ─── SPECTRUM TAB ───────────────────────────────────────
void drawSpectrumTab() {
  tft.fillRect(0, CONTENT_Y, 320, CONTENT_H, C_BG);

  if (!nrfOk) {
    tft.setTextColor(C_RED);
    tft.setTextSize(1);
    tft.setCursor(60, 120);
    tft.print("nRF24 not detected!");
    tft.setCursor(30, 138);
    tft.setTextColor(C_GRAY);
    tft.print("Check wiring — MISO may be open");
    return;
  }

  // Title
  tft.setTextColor(C_ACCENT);
  tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("2.4GHz SPECTRUM  ch 0-125 (2400-2525 MHz)");

  // Axes
  int graphX = 6;
  int graphY = CONTENT_Y + 15;
  int graphW = 308;
  int graphH = 140;
  int graphBottom = graphY + graphH;

  tft.drawFastHLine(graphX, graphBottom, graphW, C_GRAY);
  tft.drawFastVLine(graphX, graphY, graphH, C_GRAY);

  // WiFi channel markers (2.4GHz WiFi: ch1=2412MHz→nRF ch12, ch6=ch37, ch11=ch62, etc.)
  int wifiMarkers[] = {12, 17, 22, 27, 32, 37, 42, 47, 52, 57, 62};
  for (int m : wifiMarkers) {
    int mx = graphX + (int)((float)m / 125.0f * graphW);
    tft.drawFastVLine(mx, graphY, graphH, C_DARKGRAY);
  }

  // Bluetooth occupies ch37–ch79 roughly — label it
  tft.setTextColor(0x435C); // dim blue
  tft.setCursor(graphX + (int)(37.0f / 125.0f * graphW), graphBottom + 4);
  tft.print("BT");

  // Spectrum bars
  float barW = (float)graphW / 126.0f;
  for (int ch = 0; ch < 126; ch++) {
    int bx = graphX + (int)(ch * barW);
    int bw = max(1, (int)barW);
    int bh = (int)((float)nrfChannels[ch] / 255.0f * graphH);
    int ph = (int)((float)nrfPeak[ch] / 255.0f * graphH);

    // Erase old bar area
    tft.fillRect(bx, graphY, bw, graphH, C_BG);

    // Peak line
    if (ph > 0) {
      tft.drawFastHLine(bx, graphBottom - ph, bw, C_RED);
    }

    // Bar
    if (bh > 0) {
      // Color by activity level
      uint16_t col;
      if (nrfChannels[ch] > 180) col = C_RED;
      else if (nrfChannels[ch] > 80) col = C_ORANGE;
      else col = C_GREEN;
      tft.fillRect(bx, graphBottom - bh, bw, bh, col);
    }
  }

  // Channel number labels bottom
  tft.setTextColor(C_GRAY);
  tft.setCursor(graphX, graphBottom + 4);
  tft.print("0");
  tft.setCursor(graphX + graphW / 4, graphBottom + 4);
  tft.print("31");
  tft.setCursor(graphX + graphW / 2 - 4, graphBottom + 4);
  tft.print("62");
  tft.setCursor(graphX + 3 * graphW / 4, graphBottom + 4);
  tft.print("93");
  tft.setCursor(graphX + graphW - 14, graphBottom + 4);
  tft.print("125");

  // Congestion summary bar
  int y2 = graphBottom + 22;
  tft.fillRect(0, y2, 320, 40, C_PANEL);
  tft.setTextColor(C_ACCENT);
  tft.setCursor(4, y2 + 2);
  tft.print("BUSY CHANNELS: ");

  // Find top 3 busy channels
  int topCh[3] = {0, 0, 0};
  uint8_t topVal[3] = {0, 0, 0};
  for (int ch = 0; ch < 126; ch++) {
    if (nrfChannels[ch] > topVal[0]) {
      topVal[2] = topVal[1]; topCh[2] = topCh[1];
      topVal[1] = topVal[0]; topCh[1] = topCh[0];
      topVal[0] = nrfChannels[ch]; topCh[0] = ch;
    } else if (nrfChannels[ch] > topVal[1]) {
      topVal[2] = topVal[1]; topCh[2] = topCh[1];
      topVal[1] = nrfChannels[ch]; topCh[1] = ch;
    } else if (nrfChannels[ch] > topVal[2]) {
      topVal[2] = nrfChannels[ch]; topCh[2] = ch;
    }
  }
  tft.setTextColor(C_WHITE);
  tft.setCursor(4, y2 + 14);
  for (int k = 0; k < 3; k++) {
    if (topVal[k] > 0) {
      tft.print("ch");
      tft.print(topCh[k]);
      tft.print("(");
      tft.print(2400 + topCh[k]);
      tft.print("MHz) ");
    }
  }
  tft.setTextColor(C_GRAY);
  tft.setCursor(4, y2 + 26);
  tft.print("RED=peak hold  |  nRF24 sweep dwell 130us/ch");
}

// ─── THREAT DETECTION ───────────────────────────────────
void checkDeauthFlood() {
  unsigned long now = millis();
  // Check deauths every 5 seconds
  if (now - deauthWindowStart > 5000) {
    int delta = deauthCount - lastDeauthCount;
    lastDeauthCount = deauthCount;
    deauthWindowStart = now;

    if (delta > 10) {
      String msg = "DEAUTH FLOOD! ";
      msg += delta;
      msg += " frames/5s";
      addThreat(msg, 3);
      triggerAlert();
    } else if (delta > 3) {
      String msg = "Deauth burst: ";
      msg += delta;
      msg += " frames/5s";
      addThreat(msg, 2);
    }
  }

  // Check for new open networks (potential evil twin / honeypot)
  static int lastApCount = 0;
  if (apCount != lastApCount) {
    for (int i = 0; i < apCount; i++) {
      if (apList[i].encType == WIFI_AUTH_OPEN && apList[i].rssi > -60) {
        String msg = "Strong open AP: ";
        msg += apList[i].ssid;
        addThreat(msg, 1);
      }
    }
    lastApCount = apCount;
  }
}

void addThreat(String desc, uint8_t sev) {
  threats[threatHead].description = desc;
  threats[threatHead].timestamp   = millis();
  threats[threatHead].severity    = sev;
  threatHead = (threatHead + 1) % MAX_THREATS;
  if (threatCount < MAX_THREATS) threatCount++;
  Serial.print("[THREAT] ");
  Serial.println(desc);
}

void triggerAlert() {
  alertActive = true;
  alertStart  = millis();
  buzzAlert(3);
  if (currentTab == TAB_THREATS) drawThreatsTab();
}

// ─── THREATS TAB ────────────────────────────────────────
void drawThreatsTab() {
  tft.fillRect(0, CONTENT_Y, 320, CONTENT_H, C_BG);

  // Header
  tft.fillRect(0, CONTENT_Y, 320, 14, C_PANEL);
  tft.setTextColor(C_RED);
  tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("THREAT LOG — Deauth/Evil-twin/Open AP");

  if (threatCount == 0) {
    tft.setTextColor(C_GREEN);
    tft.setCursor(80, 120);
    tft.print("No threats detected");
    tft.setTextColor(C_GRAY);
    tft.setCursor(40, 138);
    tft.print("Monitoring for deauth attacks...");
    return;
  }

  int yOff = CONTENT_Y + 18;
  // Display newest first
  int idx = (threatHead - 1 + MAX_THREATS) % MAX_THREATS;
  int shown = 0;
  int maxShow = min(threatCount, 10);
  while (shown < maxShow) {
    ThreatEvent& t = threats[idx];
    uint16_t bg  = (shown % 2 == 0) ? C_PANEL : C_BG;
    uint16_t sev_col = (t.severity == 3) ? C_RED :
                       (t.severity == 2) ? C_ORANGE : C_YELLOW;
    tft.fillRect(0, yOff, 320, 17, bg);
    // Severity dot
    tft.fillCircle(8, yOff + 8, 4, sev_col);
    // Time (seconds ago)
    unsigned long ago = (millis() - t.timestamp) / 1000;
    tft.setTextColor(C_GRAY);
    tft.setTextSize(1);
    tft.setCursor(16, yOff + 5);
    tft.print(ago);
    tft.print("s ");
    // Description
    tft.setTextColor(C_WHITE);
    tft.setCursor(46, yOff + 5);
    String desc = t.description;
    if (desc.length() > 33) desc = desc.substring(0, 32) + "~";
    tft.print(desc);
    yOff += 17;
    idx = (idx - 1 + MAX_THREATS) % MAX_THREATS;
    shown++;
  }

  // Stats bar
  tft.fillRect(0, 218, 320, 22, C_PANEL);
  tft.setTextColor(C_GRAY);
  tft.setCursor(4, 223);
  tft.print("Total events: ");
  tft.setTextColor(C_RED);
  tft.print(threatCount);
  tft.setTextColor(C_GRAY);
  tft.print("  |  Deauth total: ");
  tft.setTextColor(C_ORANGE);
  tft.print(deauthCount);
}

// ─── INFO TAB ───────────────────────────────────────────
void drawInfoTab() {
  tft.fillRect(0, CONTENT_Y, 320, CONTENT_H, C_BG);

  // Device info
  tft.fillRect(0, CONTENT_Y, 320, 14, C_PANEL);
  tft.setTextColor(C_ACCENT);
  tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("SENTINEL v2.0 — Device Info");

  int y = CONTENT_Y + 20;
  auto infoRow = [&](String label, String value, uint16_t vc) {
    tft.setTextColor(C_GRAY);
    tft.setCursor(4, y);
    tft.print(label);
    tft.setTextColor(vc);
    tft.setCursor(130, y);
    tft.print(value);
    y += 16;
  };

  infoRow("Chip:", "ESP32-S3", C_WHITE);
  infoRow("CPU Freq:", String(ESP.getCpuFreqMHz()) + " MHz", C_WHITE);
  infoRow("Free Heap:", String(ESP.getFreeHeap() / 1024) + " KB", C_GREEN);
  infoRow("Flash:", String(ESP.getFlashChipSize() / (1024 * 1024)) + " MB", C_WHITE);
  infoRow("nRF24:", nrfOk ? "Connected" : "Not found", nrfOk ? C_GREEN : C_RED);
  infoRow("WiFi Mode:", "STA + Promiscuous", C_YELLOW);

  // MAC
  uint8_t mac[6];
  esp_wifi_get_mac(WIFI_IF_STA, mac);
  char macStr[18];
  sprintf(macStr, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
  infoRow("MAC:", String(macStr), C_ACCENT);

  y += 6;
  tft.drawFastHLine(4, y, 312, C_DARKGRAY);
  y += 8;

  // Monitoring status
  tft.setTextColor(C_ACCENT);
  tft.setCursor(4, y); y += 14;
  tft.print("Monitoring Status");
  tft.setTextColor(C_GREEN);
  tft.setCursor(4, y); y += 14;
  tft.print("[*] Deauth frame detection: ACTIVE");
  tft.setTextColor(nrfOk ? C_GREEN : C_GRAY);
  tft.setCursor(4, y); y += 14;
  tft.print("[*] 2.4GHz spectrum: ");
  tft.print(nrfOk ? "ACTIVE" : "DISABLED");
  tft.setTextColor(C_GREEN);
  tft.setCursor(4, y); y += 14;
  tft.print("[*] Evil-twin / open AP scan: ACTIVE");
  tft.setTextColor(C_YELLOW);
  tft.setCursor(4, y); y += 14;
  tft.print("[*] Auto-alert (buzzer): ENABLED");

  y += 4;
  tft.setTextColor(C_DARKGRAY);
  tft.setCursor(4, y);
  tft.print("Send 1/2/3/4 over Serial to switch tabs");
}

// ─── HELPERS ────────────────────────────────────────────
void drawRSSIBar(int x, int y, int w, int h, int rssi) {
  // rssi typically -30 (strong) to -90 (weak)
  int pct = constrain(map(rssi, -90, -30, 0, 100), 0, 100);
  int filled = (pct * w) / 100;
  uint16_t col = rssiColor(rssi);
  tft.fillRect(x, y, w, h, C_DARKGRAY);
  if (filled > 0) tft.fillRect(x, y, filled, h, col);
}

uint16_t rssiColor(int rssi) {
  if (rssi > -50) return C_GREEN;
  if (rssi > -70) return C_YELLOW;
  return C_RED;
}

String encTypeStr(wifi_auth_mode_t enc) {
  switch (enc) {
    case WIFI_AUTH_OPEN:          return "OPEN";
    case WIFI_AUTH_WEP:           return "WEP";
    case WIFI_AUTH_WPA_PSK:       return "WPA";
    case WIFI_AUTH_WPA2_PSK:      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:  return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:      return "WPA3";
    default:                      return "?";
  }
}

void buzzAlert(int times) {
  for (int i = 0; i < times; i++) {
    digitalWrite(BUZZER_PIN, HIGH);
    delay(120);
    digitalWrite(BUZZER_PIN, LOW);
    delay(80);
  }
}
