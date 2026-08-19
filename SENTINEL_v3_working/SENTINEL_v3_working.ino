/*
 * ╔══════════════════════════════════════════════════════════════╗
 * ║            SENTINEL v3.1 — WiFi & 2.4GHz Monitor            ║
 * ║   ESP32-S3 + ILI9341 TFT + XPT2046 Touch + nRF24L01         ║
 * ╠══════════════════════════════════════════════════════════════╣
 * ║  NEW IN v3.0:                                                ║
 * ║  • XPT2046 capacitive touch — tap tabs, buttons, rows        ║
 * ║  • Tab 5: CHANNEL MAP — per-WiFi-channel AP density + color  ║
 * ║  • Tab 6: SIGNAL GRAPH — live RSSI history line graph        ║
 * ║  • AP Detail popup — tap any AP row for full details         ║
 * ║  • Channel hop sniffer — rotates promiscuous across channels ║
 * ║  • Probe request counter — detects scanning devices          ║
 * ║  • RSSI history ring buffer per AP (last 30 readings)        ║
 * ║  • Buzzer mute toggle button (touch)                         ║
 * ║  • Scan NOW button on WiFi tab (touch)                       ║
 * ║  • Clear threats button on Threats tab (touch)               ║
 * ║  • Uptime clock on Info tab                                  ║
 * ╠══════════════════════════════════════════════════════════════╣
 * ║  PINOUT:                                                     ║
 * ║  TFT ILI9341 (VSPI / SPI2):                                  ║
 * ║    MOSI → GPIO 11 | MISO → GPIO 13 | SCLK → GPIO 12         ║
 * ║    CS   → GPIO 10 | DC   → GPIO  9 | RST  → GPIO 46         ║
 * ║    BL   → GPIO  3 (PWM backlight)                            ║
 * ║  XPT2046 Touch (shares VSPI):                                ║
 * ║    T_CS → GPIO  8 | T_IRQ → GPIO  7 (optional)              ║
 * ║  nRF24L01 (HSPI / SPI3):                                     ║
 * ║    MOSI → GPIO 35 | MISO → GPIO 37 | SCLK → GPIO 36         ║
 * ║    CSN  → GPIO 34 | CE   → GPIO  4  (was 33 — no such pin!) ║
 * ║    VCC  → 3.3V (100µF cap across VCC-GND!)                   ║
 * ║  NOTE: GPIO 35/36/37 are INPUT-ONLY on many S3 boards.       ║
 * ║    Connect them only as MISO/SCLK/MOSI (nRF reads them).    ║
 * ║    If your S3 board only has pins up to GPIO 21, use the     ║
 * ║    alternate HSPI map below (uncomment ALT_HSPI block).      ║
 * ║  BUZZER → GPIO 2 (active buzzer)                             ║
 * ╠══════════════════════════════════════════════════════════════╣
 * ║  LIBRARIES (Arduino Library Manager):                        ║
 * ║    • Adafruit GFX Library                                    ║
 * ║    • Adafruit ILI9341                                        ║
 * ║    • XPT2046_Touchscreen  (by Paul Stoffregen)               ║
 * ║    • RF24  (by TMRh20)                                       ║
 * ╚══════════════════════════════════════════════════════════════╝
 */

#include <WiFi.h>
#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <XPT2046_Touchscreen.h>
#include <RF24.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>

// ════════════════════════════════════════════════════════════════
//  PIN DEFINITIONS
// ════════════════════════════════════════════════════════════════
#define TFT_CS    10
#define TFT_DC     9
#define TFT_RST   46
#define TFT_MOSI  11
#define TFT_MISO  13
#define TFT_SCLK  12
#define TFT_BL     3

#define TOUCH_CS   8
#define TOUCH_IRQ  7   // set to -1 if not wired

// GPIO 35/36/37 exist only on 44-pin ESP32-S3-DevKitC-1 boards.
// They are INPUT-ONLY hardware pins — acceptable for nRF MISO/SCLK
// because in spectrum-scan mode the ESP32 only listens on those lines.
// CE and CSN must be normal bidirectional GPIOs.
#define NRF_CE    14
#define NRF_CSN   15
#define NRF_MOSI  16
#define NRF_MISO  17
#define NRF_SCLK  18    // input-only OK

// ─── ALTERNATE HSPI (if your board only has pins 0–21) ───────────
// Uncomment and use these instead of the block above:
// #define NRF_CE    4
// #define NRF_CSN   5
// #define NRF_MOSI  23
// #define NRF_MISO  19
// #define NRF_SCLK  18

#define BUZZER_PIN 2

// ════════════════════════════════════════════════════════════════
//  TOUCH CALIBRATION  (adjust for your screen — run calibration
//  sketch first and update these 4 values)
// ════════════════════════════════════════════════════════════════
#define TS_MINX  350
#define TS_MAXX  3750
#define TS_MINY  300
#define TS_MAXY  3800
// Screen size after rotation=3 (landscape): 320 × 240
#define SCREEN_W 320
#define SCREEN_H 240

// ════════════════════════════════════════════════════════════════
//  COLOR PALETTE
// ════════════════════════════════════════════════════════════════
#define C_BG        0x0841
#define C_PANEL     0x10A2
#define C_PANEL2    0x18C3
#define C_ACCENT    0x07FF   // cyan
#define C_ACCENT2   0x03EF   // darker cyan
#define C_GREEN     0x07E0
#define C_YELLOW    0xFFE0
#define C_RED       0xF800
#define C_ORANGE    0xFD00
#define C_PURPLE    0xC01F
#define C_WHITE     0xFFFF
#define C_GRAY      0x4A49
#define C_DARKGRAY  0x2104
#define C_TAB_ACT   0x0557
#define C_TAB_INACT 0x10A2

// ════════════════════════════════════════════════════════════════
//  LAYOUT
// ════════════════════════════════════════════════════════════════
#define TAB_Y        0
#define TAB_H       26
#define CONTENT_Y   (TAB_H + 1)
#define CONTENT_H   (SCREEN_H - CONTENT_Y)
#define TAB_COUNT    6
#define TAB_W        (SCREEN_W / TAB_COUNT)   // 53px each

// ════════════════════════════════════════════════════════════════
//  TABS
// ════════════════════════════════════════════════════════════════
enum Tab {
  TAB_WIFI = 0,
  TAB_SPECTRUM,
  TAB_CHANMAP,
  TAB_RSSIGRAPH,
  TAB_THREATS,
  TAB_INFO
};
Tab currentTab = TAB_WIFI;

const char* tabLabels[] = {"WiFi", "Spec", "ChanMap", "Graph", "Threats", "Info"};

// ════════════════════════════════════════════════════════════════
//  WIFI AP STRUCTURES
// ════════════════════════════════════════════════════════════════
#define MAX_APS      25
#define RSSI_HISTORY 30

struct APInfo {
  String          ssid;
  int32_t         rssi;
  uint8_t         channel;
  wifi_auth_mode_t encType;
  uint8_t         bssid[6];
  int16_t         rssiHistory[RSSI_HISTORY];
  uint8_t         rssiHistIdx;
  bool            rssiHistFull;
};
APInfo  apList[MAX_APS];
int     apCount        = 0;
int     wifiScrollOff  = 0;   // scroll offset for WiFi list
int     selectedAP     = -1;  // -1 = no detail popup
unsigned long lastWifiScan = 0;
#define WIFI_SCAN_INTERVAL 9000

// ════════════════════════════════════════════════════════════════
//  nRF24 SPECTRUM
// ════════════════════════════════════════════════════════════════
uint8_t nrfChannels[126] = {0};
uint8_t nrfPeak[126]     = {0};
bool    nrfOk            = false;
#define NRF_SWEEP_DWELL  128

// ════════════════════════════════════════════════════════════════
//  THREAT / SNIFFER
// ════════════════════════════════════════════════════════════════
struct ThreatEvent {
  String        description;
  unsigned long timestamp;
  uint8_t       severity;  // 1=low 2=med 3=high
};
#define MAX_THREATS 15
ThreatEvent   threats[MAX_THREATS];
int           threatHead        = 0;
int           threatCount       = 0;
volatile int  deauthCount       = 0;
volatile int  probeCount        = 0;   // NEW: probe request counter
int           lastDeauthCount   = 0;
int           lastProbeCount    = 0;
unsigned long deauthWindowStart = 0;
bool          alertActive       = false;
unsigned long alertStart        = 0;
bool          buzzerMuted       = false;   // NEW: mute toggle

// Channel hopper for promiscuous sniffer
uint8_t       sniffChannel      = 1;
unsigned long lastChannelHop    = 0;
#define CHANNEL_HOP_MS  500   // hop every 500ms

// ════════════════════════════════════════════════════════════════
//  OBJECTS
// ════════════════════════════════════════════════════════════════

SPIClass hspi(HSPI);
Adafruit_ILI9341    tft(&SPI, TFT_DC, TFT_CS, TFT_RST);
XPT2046_Touchscreen touch = XPT2046_Touchscreen(TOUCH_CS, TOUCH_IRQ);
RF24                radio(NRF_CE, NRF_CSN);

// ════════════════════════════════════════════════════════════════
//  PROMISCUOUS SNIFFER CALLBACK
// ════════════════════════════════════════════════════════════════
void IRAM_ATTR wifiSnifferCB(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  uint8_t subtype = (pkt->payload[0] & 0xF0) >> 4;
  uint8_t ftype   = (pkt->payload[0] & 0x0C);
  if (ftype == 0x00) {
    if (subtype == 10 || subtype == 12) deauthCount++;  // Deauth/Disassoc
    if (subtype == 4)                   probeCount++;   // Probe Request
  }
}

// ════════════════════════════════════════════════════════════════
//  FORWARD DECLARATIONS
// ════════════════════════════════════════════════════════════════
void drawTabs();
void drawWifiTab();
void drawSpectrumTab();
void drawChanMapTab();
void drawRssiGraphTab();
void drawThreatsTab();
void drawInfoTab();
void redrawCurrentTab();
void scanWifi();
void sweepNRF();
void addThreat(String desc, uint8_t sev);
void checkDeauthFlood();
void triggerAlert();
void buzzAlert(int times, int dur=120);
uint16_t rssiColor(int rssi);
String   encTypeStr(wifi_auth_mode_t enc);
void drawRSSIBar(int x, int y, int w, int h, int rssi);
void drawDetailPopup(int idx);
void handleTouch(int tx, int ty);
void drawButton(int x, int y, int w, int h, uint16_t bg, uint16_t fg, const char* label);
bool inRect(int tx, int ty, int x, int y, int w, int h);
String formatBSSID(uint8_t* b);
String formatUptime(unsigned long ms);

// ════════════════════════════════════════════════════════════════
//  SETUP
// ════════════════════════════════════════════════════════════════
void setup() {
  Serial.begin(115200);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
  pinMode(TFT_BL, OUTPUT);
  digitalWrite(TFT_BL, HIGH);

  // Assert ALL CS pins HIGH before SPI starts — prevents bus contention
pinMode(TFT_CS,   OUTPUT); digitalWrite(TFT_CS,   HIGH);
pinMode(TOUCH_CS, OUTPUT); digitalWrite(TOUCH_CS, HIGH);
pinMode(NRF_CSN,  OUTPUT); digitalWrite(NRF_CSN,  HIGH);
pinMode(NRF_CE,   OUTPUT); digitalWrite(NRF_CE,   LOW);  // ADD THIS
delay(10);

  // TFT — global SPI bus with custom pins
  SPI.begin(TFT_SCLK, TFT_MISO, TFT_MOSI, -1);
  delay(20);
  tft.begin();
  tft.setRotation(3);

  // XPT2046 touch — shares SPI bus, separate CS
  touch.begin();
  touch.setRotation(3);

  // ── Splash ──────────────────────────────────────────────────
  tft.fillScreen(C_BG);
  // Animated border
  for (int i = 0; i < 4; i++) {
    tft.drawRect(i, i, 320 - i*2, 240 - i*2, C_ACCENT2);
    delay(50);
  }
  tft.setTextColor(C_ACCENT);
  tft.setTextSize(4);
  tft.setCursor(22, 70);
  tft.print("SENTINEL");
  tft.setTextSize(1);
  tft.setTextColor(C_GRAY);
  tft.setCursor(60, 120);
  tft.print("v3.0  WiFi & 2.4GHz Threat Monitor");
  tft.setCursor(85, 136);
  tft.print("ESP32-S3  |  Touch Enabled");
  tft.setCursor(95, 152);
  tft.print("by NAVII  [ SENTINEL PROJECT ]");

  // Progress bar
  for (int p = 0; p <= 100; p += 5) {
    int bw = (int)(p / 100.0f * 220);
    tft.fillRect(50, 175, bw, 6, C_ACCENT);
    delay(30);
  }

  // ── nRF24 init (HSPI) ─────────────────────────────────────
  hspi.begin(NRF_SCLK, NRF_MISO, NRF_MOSI, -1); // CS managed by RF24
  radio.begin(&hspi);
  if (radio.isChipConnected()) {
    nrfOk = true;
    radio.setAutoAck(false);
    radio.setPALevel(RF24_PA_MIN);
    radio.setDataRate(RF24_2MBPS);
    radio.startListening();
    tft.setTextColor(C_GREEN);
  } else {
    tft.setTextColor(C_RED);
  }
  tft.setTextSize(1);
  tft.setCursor(50, 188);
  tft.print(nrfOk ? "nRF24: OK" : "nRF24: NOT FOUND");

  delay(600);

  // ── WiFi promiscuous ──────────────────────────────────────
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_channel(sniffChannel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCB);

  deauthWindowStart = millis();
  scanWifi();
  drawTabs();
  drawWifiTab();
}

// ════════════════════════════════════════════════════════════════
//  MAIN LOOP
// ════════════════════════════════════════════════════════════════
void loop() {
  unsigned long now = millis();

  // ── Touch handling ────────────────────────────────────────
  if (touch.tirqTouched() || touch.touched()) {
    TS_Point p = touch.getPoint();
    // Map raw touch coords → screen coords (landscape)
    int tx = map(p.x, TS_MINX, TS_MAXX, 0, SCREEN_W);
    int ty = map(p.y, TS_MINY, TS_MAXY, 0, SCREEN_H);
    tx = constrain(tx, 0, SCREEN_W - 1);
    ty = constrain(ty, 0, SCREEN_H - 1);
    handleTouch(tx, ty);
    delay(180);  // debounce
  }

  // ── Periodic WiFi scan ────────────────────────────────────
  if (now - lastWifiScan > WIFI_SCAN_INTERVAL) {
    esp_wifi_set_promiscuous(false);
    scanWifi();
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCB);
    lastWifiScan = now;
    if (selectedAP == -1) {
      if (currentTab == TAB_WIFI)      drawWifiTab();
      if (currentTab == TAB_CHANMAP)   drawChanMapTab();
      if (currentTab == TAB_RSSIGRAPH) drawRssiGraphTab();
    }
  }

  // ── Channel hop for sniffer ───────────────────────────────
  if (now - lastChannelHop > CHANNEL_HOP_MS) {
    sniffChannel = (sniffChannel % 13) + 1;
    esp_wifi_set_channel(sniffChannel, WIFI_SECOND_CHAN_NONE);
    lastChannelHop = now;
  }

  // ── nRF24 spectrum sweep ──────────────────────────────────
  if (nrfOk) {
    sweepNRF();
    if (currentTab == TAB_SPECTRUM) drawSpectrumTab();
  }

  // ── Threat detection ──────────────────────────────────────
  checkDeauthFlood();

  // ── Alert overlay ─────────────────────────────────────────
  if (alertActive) {
    if (now - alertStart < 4000) {
      uint16_t flashCol = ((now / 250) % 2 == 0) ? C_RED : C_BG;
      tft.drawRect(0, 0, SCREEN_W, SCREEN_H, flashCol);
      tft.drawRect(1, 1, SCREEN_W-2, SCREEN_H-2, flashCol);
      tft.drawRect(2, 2, SCREEN_W-4, SCREEN_H-4, flashCol);
    } else {
      alertActive = false;
      drawTabs();
      redrawCurrentTab();
    }
  }

  // ── Spectrum tab auto-refresh ─────────────────────────────
  // (spectrum draws inside sweepNRF block above)

  // ── Serial shortcut (debug) ───────────────────────────────
  if (Serial.available()) {
    char c = Serial.read();
    if (c >= '1' && c <= '6') {
      selectedAP  = -1;
      currentTab  = (Tab)(c - '1');
      drawTabs();
      redrawCurrentTab();
    }
  }
}

// ════════════════════════════════════════════════════════════════
//  TOUCH HANDLER
// ════════════════════════════════════════════════════════════════
void handleTouch(int tx, int ty) {
  Serial.printf("Touch: %d,%d\n", tx, ty);

  // ── Close popup on any touch ─────────────────────────────
  if (selectedAP != -1) {
    selectedAP = -1;
    drawTabs();
    redrawCurrentTab();
    return;
  }

  // ── Tab bar (top 26 px) ───────────────────────────────────
  if (ty < TAB_H) {
    int tapped = tx / TAB_W;
    if (tapped >= 0 && tapped < TAB_COUNT) {
      currentTab = (Tab)tapped;
      drawTabs();
      redrawCurrentTab();
    }
    return;
  }

  // ── Per-tab button areas ──────────────────────────────────
  switch (currentTab) {

    case TAB_WIFI: {
      // "SCAN NOW" button area: bottom right (264,222) 52×16
      if (inRect(tx, ty, 264, 222, 52, 16)) {
        tft.fillRect(264, 222, 52, 16, C_ACCENT2);
        tft.setTextColor(C_BG);
        tft.setTextSize(1);
        tft.setCursor(268, 226);
        tft.print("SCANNING");
        esp_wifi_set_promiscuous(false);
        scanWifi();
        esp_wifi_set_promiscuous(true);
        esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCB);
        lastWifiScan = millis();
        drawWifiTab();
        return;
      }
      // Scroll up: top row area (27–44)
      if (inRect(tx, ty, 0, 27, 320, 18) && wifiScrollOff > 0) {
        wifiScrollOff--;
        drawWifiTab();
        return;
      }
      // Tap AP row → detail popup
      if (ty >= CONTENT_Y + 16) {
        int rowH   = 17;
        int rowIdx = (ty - CONTENT_Y - 16) / rowH + wifiScrollOff;
        if (rowIdx >= 0 && rowIdx < apCount) {
          selectedAP = rowIdx;
          drawDetailPopup(rowIdx);
        }
      }
      break;
    }

    case TAB_SPECTRUM: {
      // "RESET PEAK" button: bottom right (240,222) 76×16
      if (inRect(tx, ty, 240, 222, 76, 16)) {
        memset(nrfPeak, 0, sizeof(nrfPeak));
        drawButton(240, 222, 76, 16, C_ORANGE, C_BG, "PEAK RESET");
        delay(300);
        drawSpectrumTab();
      }
      break;
    }

    case TAB_THREATS: {
      // "CLEAR" button: bottom right (264,222) 52×16
      if (inRect(tx, ty, 264, 222, 52, 16)) {
        threatCount = 0;
        threatHead  = 0;
        drawThreatsTab();
      }
      // "MUTE" toggle: (200,222) 60×16
      if (inRect(tx, ty, 200, 222, 60, 16)) {
        buzzerMuted = !buzzerMuted;
        drawThreatsTab();
      }
      break;
    }

    case TAB_RSSIGRAPH: {
      // Tap AP name chip to cycle tracked AP
      static int graphAP = 0;
      if (inRect(tx, ty, 4, CONTENT_Y + 2, 140, 14)) {
        graphAP = (graphAP + 1) % max(1, apCount);
        drawRssiGraphTab();
      }
      break;
    }

    default: break;
  }
}

// ════════════════════════════════════════════════════════════════
//  TABS BAR
// ════════════════════════════════════════════════════════════════
void drawTabs() {
  for (int i = 0; i < TAB_COUNT; i++) {
    uint16_t bg = (i == currentTab) ? C_TAB_ACT  : C_TAB_INACT;
    uint16_t fg = (i == currentTab) ? C_ACCENT    : C_GRAY;
    int x = i * TAB_W;
    tft.fillRect(x, TAB_Y, TAB_W - 1, TAB_H, bg);
    if (i == currentTab) {
      tft.drawRect(x, TAB_Y, TAB_W - 1, TAB_H, C_ACCENT);
      tft.drawFastHLine(x, TAB_H - 1, TAB_W - 1, C_ACCENT);
    }
    tft.setTextColor(fg);
    tft.setTextSize(1);
    int lw = strlen(tabLabels[i]) * 6;
    tft.setCursor(x + (TAB_W - lw) / 2, TAB_Y + 9);
    tft.print(tabLabels[i]);
  }
  tft.drawFastHLine(0, TAB_H, SCREEN_W, C_ACCENT);
}

// ════════════════════════════════════════════════════════════════
//  WIFI TAB
// ════════════════════════════════════════════════════════════════
void drawWifiTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  // Header row
  tft.fillRect(0, CONTENT_Y, SCREEN_W, 15, C_PANEL2);
  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 4);   tft.print("SSID");
  tft.setCursor(148, CONTENT_Y + 4); tft.print("CH");
  tft.setCursor(163, CONTENT_Y + 4); tft.print("RSSI");
  tft.setCursor(204, CONTENT_Y + 4); tft.print("SIG");
  tft.setCursor(256, CONTENT_Y + 4); tft.print("ENC");
  tft.setCursor(287, CONTENT_Y + 4); tft.print("PRB");

  int rowH   = 17;
  int maxRow = 10;
  int yOff   = CONTENT_Y + 16;

  for (int i = wifiScrollOff; i < min(apCount, wifiScrollOff + maxRow); i++) {
    uint16_t bg = (i % 2 == 0) ? C_PANEL : C_BG;
    tft.fillRect(0, yOff, SCREEN_W, rowH - 1, bg);

    // SSID
    String ssid = apList[i].ssid;
    if (ssid.length() == 0) ssid = "(hidden)";
    if (ssid.length() > 17) ssid = ssid.substring(0, 16) + "~";
    tft.setTextColor(C_WHITE); tft.setTextSize(1);
    tft.setCursor(4, yOff + 5); tft.print(ssid);

    // Channel
    tft.setTextColor(C_YELLOW);
    tft.setCursor(148, yOff + 5); tft.print(apList[i].channel);

    // RSSI
    tft.setTextColor(rssiColor(apList[i].rssi));
    tft.setCursor(163, yOff + 5); tft.print(apList[i].rssi);

    // Signal bar
    drawRSSIBar(204, yOff + 4, 48, 9, apList[i].rssi);

    // Enc
    tft.setTextColor(apList[i].encType == WIFI_AUTH_OPEN ? C_RED : C_GREEN);
    tft.setCursor(256, yOff + 5);
    tft.print(encTypeStr(apList[i].encType).substring(0, 4));

    // Probe mini indicator (placeholder — marks if BSSID seen in probes)
    tft.setTextColor(C_GRAY);
    tft.setCursor(287, yOff + 5); tft.print("-");

    yOff += rowH;
  }

  // Scroll arrows
  if (wifiScrollOff > 0) {
    tft.setTextColor(C_ACCENT); tft.setCursor(306, CONTENT_Y + 4); tft.print("^");
  }
  if (apCount > wifiScrollOff + maxRow) {
    tft.setTextColor(C_ACCENT); tft.setCursor(306, CONTENT_Y + 180); tft.print("v");
  }

  // Footer bar
  tft.fillRect(0, 220, SCREEN_W, 20, C_PANEL2);
  tft.setTextColor(C_GRAY); tft.setTextSize(1);
  tft.setCursor(4, 225);
  tft.print("APs:");
  tft.setTextColor(C_ACCENT); tft.print(apCount);
  tft.setTextColor(C_GRAY);   tft.print(" Prb:");
  tft.setTextColor(C_YELLOW); tft.print(probeCount);
  tft.setTextColor(C_GRAY);   tft.print(" Dauth:");
  tft.setTextColor(deauthCount > 0 ? C_RED : C_GREEN);
  tft.print(deauthCount);

  // Scan button
  drawButton(264, 222, 52, 16, C_ACCENT2, C_BG, "SCAN NOW");
}

// ════════════════════════════════════════════════════════════════
//  AP DETAIL POPUP  (touch any row)
// ════════════════════════════════════════════════════════════════
void drawDetailPopup(int idx) {
  if (idx < 0 || idx >= apCount) return;
  APInfo& ap = apList[idx];

  // Semi-opaque overlay box
  int bx = 14, by = 34, bw = 292, bh = 172;
  tft.fillRect(bx, by, bw, bh, C_PANEL2);
  tft.drawRect(bx, by, bw, bh, C_ACCENT);
  tft.drawRect(bx+1, by+1, bw-2, bh-2, C_ACCENT2);

  // Title
  tft.fillRect(bx+2, by+2, bw-4, 16, C_TAB_ACT);
  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(bx + 8, by + 6);
  String t = "AP Detail  [tap to close]";
  tft.print(t);

  int y = by + 24;
  auto row = [&](String lbl, String val, uint16_t vc) {
    tft.setTextColor(C_GRAY); tft.setCursor(bx+8, y); tft.print(lbl);
    tft.setTextColor(vc);     tft.setCursor(bx+100, y); tft.print(val);
    y += 14;
  };

  String ssid = ap.ssid.length() ? ap.ssid : "(hidden)";
  row("SSID:", ssid, C_WHITE);
  row("BSSID:", formatBSSID(ap.bssid), C_ACCENT);
  row("Channel:", String(ap.channel) + "  (" + String(2407 + ap.channel * 5) + " MHz)", C_YELLOW);
  row("RSSI:", String(ap.rssi) + " dBm", rssiColor(ap.rssi));
  row("Security:", encTypeStr(ap.encType), ap.encType == WIFI_AUTH_OPEN ? C_RED : C_GREEN);

  // Signal quality text
  String quality;
  if      (ap.rssi > -50) quality = "Excellent";
  else if (ap.rssi > -60) quality = "Good";
  else if (ap.rssi > -70) quality = "Fair";
  else                    quality = "Poor";
  row("Quality:", quality, rssiColor(ap.rssi));

  // Threat flag
  String flag = "None";
  uint16_t fc = C_GREEN;
  if (ap.encType == WIFI_AUTH_OPEN && ap.rssi > -60) { flag = "! Possible Honeypot"; fc = C_RED; }
  else if (ap.encType == WIFI_AUTH_WEP)               { flag = "! WEP (crackable)";   fc = C_ORANGE; }
  row("Threat:", flag, fc);

  // Mini RSSI sparkline (last readings)
  tft.setTextColor(C_GRAY); tft.setCursor(bx+8, y); tft.print("History:");
  int sx = bx + 100, sy = y + 9;
  int sCount = ap.rssiHistFull ? RSSI_HISTORY : ap.rssiHistIdx;
  for (int k = 0; k < sCount; k++) {
    int hidx = (ap.rssiHistIdx - sCount + k + RSSI_HISTORY) % RSSI_HISTORY;
    int hrssi = ap.rssiHistory[hidx];
    int hx = sx + k * (int)(180.0f / RSSI_HISTORY);
    int hy = sy - constrain(map(hrssi, -90, -30, 0, 20), 0, 20);
    tft.drawPixel(hx, hy, rssiColor(hrssi));
    tft.drawPixel(hx, hy+1, rssiColor(hrssi));
  }
  // Baseline
  tft.drawFastHLine(sx, sy, 180, C_DARKGRAY);
}

// ════════════════════════════════════════════════════════════════
//  nRF24 SWEEP
// ════════════════════════════════════════════════════════════════
void sweepNRF() {
  radio.stopListening();
  for (int ch = 0; ch < 126; ch++) {
    radio.setChannel(ch);
    radio.startListening();
    delayMicroseconds(NRF_SWEEP_DWELL);
    bool carrier = radio.testCarrier();
    radio.stopListening();
    if (carrier) {
      nrfChannels[ch] = min(255, nrfChannels[ch] + 28);
    } else {
      if (nrfChannels[ch] > 4) nrfChannels[ch] -= 4;
      else nrfChannels[ch] = 0;
    }
    if (nrfChannels[ch] > nrfPeak[ch]) nrfPeak[ch] = nrfChannels[ch];
  }
  radio.startListening();
}

// ════════════════════════════════════════════════════════════════
//  SPECTRUM TAB
// ════════════════════════════════════════════════════════════════
void drawSpectrumTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  if (!nrfOk) {
    tft.setTextColor(C_RED);    tft.setTextSize(1);
    tft.setCursor(60, 120);     tft.print("nRF24 not detected!");
    tft.setTextColor(C_GRAY);   tft.setCursor(30, 138);
    tft.print("Check wiring (MISO shorted?)");
    return;
  }

  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("2.4GHz SPECTRUM  |  0-125 ch  (2400-2525 MHz)");

  int gX = 8, gY = CONTENT_Y + 14, gW = 304, gH = 135;
  int gBot = gY + gH;

  tft.drawFastHLine(gX,   gBot, gW, C_GRAY);
  tft.drawFastVLine(gX,   gY,   gH, C_GRAY);

  // WiFi channel markers (ch1=nRF12, ch6=37, ch11=62)
  const int wMarkers[] = {12, 37, 62};
  for (int m : wMarkers) {
    int mx = gX + (int)(m / 125.0f * gW);
    tft.drawFastVLine(mx, gY, gH, C_DARKGRAY);
    tft.setTextColor(0x03EF); tft.setCursor(mx - 2, gY);
    tft.print("W");
  }

  // dB scale lines
  for (int lvl = 64; lvl <= 192; lvl += 64) {
    int ly = gBot - (int)(lvl / 255.0f * gH);
    tft.drawFastHLine(gX, ly, gW, C_DARKGRAY);
  }

  float barW = (float)gW / 126.0f;
  for (int ch = 0; ch < 126; ch++) {
    int bx = gX + (int)(ch * barW);
    int bw = max(1, (int)barW);
    int bh = (int)(nrfChannels[ch] / 255.0f * gH);
    int ph = (int)(nrfPeak[ch]     / 255.0f * gH);
    tft.fillRect(bx, gY, bw, gH, C_BG);
    if (ph > 0) tft.drawFastHLine(bx, gBot - ph, bw, C_RED);
    if (bh > 0) {
      uint16_t col = nrfChannels[ch] > 180 ? C_RED :
                     nrfChannels[ch] > 80  ? C_ORANGE : C_GREEN;
      tft.fillRect(bx, gBot - bh, bw, bh, col);
    }
  }

  // X-axis labels
  tft.setTextColor(C_GRAY);
  tft.setCursor(gX,          gBot + 3); tft.print("0");
  tft.setCursor(gX + gW/4,   gBot + 3); tft.print("31");
  tft.setCursor(gX + gW/2,   gBot + 3); tft.print("62");
  tft.setCursor(gX + 3*gW/4, gBot + 3); tft.print("93");
  tft.setCursor(gX + gW - 14,gBot + 3); tft.print("125");

  // Bottom summary
  int sy = gBot + 18;
  tft.fillRect(0, sy, SCREEN_W, SCREEN_H - sy, C_PANEL2);
  tft.setTextColor(C_ACCENT); tft.setCursor(4, sy + 2); tft.print("TOP:");
  int top[3]={0,0,0}; uint8_t topV[3]={0,0,0};
  for (int c = 0; c < 126; c++) {
    if (nrfChannels[c] > topV[0]) { topV[2]=topV[1]; top[2]=top[1]; topV[1]=topV[0]; top[1]=top[0]; topV[0]=nrfChannels[c]; top[0]=c; }
    else if (nrfChannels[c] > topV[1]) { topV[2]=topV[1]; top[2]=top[1]; topV[1]=nrfChannels[c]; top[1]=c; }
    else if (nrfChannels[c] > topV[2]) { topV[2]=nrfChannels[c]; top[2]=c; }
  }
  tft.setTextColor(C_WHITE); tft.setCursor(32, sy + 2);
  for (int k = 0; k < 3; k++) {
    if (topV[k]) { tft.print("ch"); tft.print(top[k]); tft.print("("); tft.print(2400+top[k]); tft.print("MHz) "); }
  }
  tft.setTextColor(C_GRAY); tft.setCursor(4, sy + 14);
  tft.print("RED=peak  W=WiFi ch overlap  BT=2402-2480MHz");
  drawButton(240, 222, 76, 16, C_ORANGE, C_BG, "RESET PEAK");
}

// ════════════════════════════════════════════════════════════════
//  CHANNEL MAP TAB  (NEW)
// ════════════════════════════════════════════════════════════════
void drawChanMapTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 3);
  tft.print("WiFi CHANNEL MAP  (2.4GHz ch 1-13)");

  // Count APs per channel
  int chCount[14] = {0};
  int chMinRSSI[14]; int chMaxRSSI[14];
  for (int i = 1; i <= 13; i++) { chMinRSSI[i] = -100; chMaxRSSI[i] = -100; }
  for (int i = 0; i < apCount; i++) {
    int ch = apList[i].channel;
    if (ch >= 1 && ch <= 13) {
      chCount[ch]++;
      if (apList[i].rssi > chMaxRSSI[ch]) chMaxRSSI[ch] = apList[i].rssi;
      chMinRSSI[ch] = apList[i].rssi; // last seen
    }
  }

  // Find max count for scaling
  int maxCnt = 1;
  for (int i = 1; i <= 13; i++) if (chCount[i] > maxCnt) maxCnt = chCount[i];

  // Draw channel bars (1–13) as overlapping Gaussian blobs
  int gX = 10, gY = CONTENT_Y + 16, gW = 298, gH = 110, gBot = gY + gH;

  tft.drawFastHLine(gX, gBot, gW, C_GRAY);
  // Channel position markers (ch N = 2401+5N MHz → pixel position)
  for (int ch = 1; ch <= 13; ch++) {
    int cx = gX + (int)((ch - 1) / 12.0f * gW);
    tft.drawFastVLine(cx, gBot, 4, C_GRAY);
    tft.setTextColor(C_GRAY); tft.setCursor(cx - 2, gBot + 6);
    tft.print(ch);
  }

  // Draw each channel's "blob" — WiFi ch span is ~22 MHz wide = ~4.4 channels wide
  for (int ch = 1; ch <= 13; ch++) {
    if (chCount[ch] == 0) continue;
    int cx = gX + (int)((ch - 1) / 12.0f * gW);
    int bh = (int)((float)chCount[ch] / maxCnt * (gH - 8));
    // Color by congestion
    uint16_t col;
    if      (chCount[ch] >= 4) col = C_RED;
    else if (chCount[ch] >= 2) col = C_ORANGE;
    else                       col = C_GREEN;

    // Draw Gaussian-ish blob spanning ~±18px
    int blobW = 36;
    for (int dx = -blobW; dx <= blobW; dx++) {
      float g = exp(-(float)(dx*dx) / (float)(blobW * blobW / 3.0f));
      int bpx = cx + dx;
      int bpy = (int)(bh * g);
      if (bpx >= gX && bpx < gX + gW && bpy > 0) {
        // Blend with existing — just draw with partial alpha by dithering
        if (bpy > 2)
          tft.drawFastVLine(bpx, gBot - bpy, bpy, col);
      }
    }
    // AP count label
    tft.setTextColor(C_WHITE); tft.setCursor(cx - 2, gBot - bh - 10);
    tft.print(chCount[ch]);
  }

  // Recommended channels highlight (1, 6, 11)
  for (int rc : {1, 6, 11}) {
    int cx = gX + (int)((rc - 1) / 12.0f * gW);
    tft.setTextColor(C_ACCENT); tft.setCursor(cx - 2, gY + 2);
    tft.print("*");
  }

  // Summary table
  int sy = gBot + 22;
  tft.fillRect(0, sy, SCREEN_W, SCREEN_H - sy, C_PANEL2);
  tft.setTextColor(C_ACCENT); tft.setCursor(4, sy + 2);
  tft.print("CONGESTION:");
  int tx2 = 80;
  for (int ch = 1; ch <= 13; ch++) {
    if (chCount[ch] > 0) {
      tft.setTextColor(chCount[ch] >= 3 ? C_RED : (chCount[ch] >= 2 ? C_ORANGE : C_GREEN));
      tft.setCursor(tx2, sy + 2);
      tft.print("ch"); tft.print(ch); tft.print(":"); tft.print(chCount[ch]);
      tft.print(" ");
      tx2 += 38;
      if (tx2 > 280) { tx2 = 80; sy += 10; }
    }
  }
  tft.setTextColor(C_GRAY); tft.setCursor(4, sy + 14);
  tft.print("* = recommended non-overlapping (1,6,11)");
}

// ════════════════════════════════════════════════════════════════
//  RSSI GRAPH TAB  (NEW)
// ════════════════════════════════════════════════════════════════
void drawRssiGraphTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  static int graphAP = 0;
  if (apCount == 0) {
    tft.setTextColor(C_GRAY); tft.setCursor(60, 130);
    tft.print("No APs found yet. Scanning...");
    return;
  }
  if (graphAP >= apCount) graphAP = 0;
  APInfo& ap = apList[graphAP];

  // Header: AP name chip (tap to cycle)
  tft.fillRect(0, CONTENT_Y, SCREEN_W, 16, C_PANEL2);
  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 4);
  tft.print("RSSI GRAPH: ");
  tft.setTextColor(C_WHITE);
  tft.print(ap.ssid.length() ? ap.ssid.substring(0, 18) : "(hidden)");
  tft.setTextColor(C_GRAY);
  tft.print("  [tap name to switch]");

  // Graph area
  int gX = 26, gY = CONTENT_Y + 22, gW = 288, gH = 110, gBot = gY + gH;
  tft.drawFastHLine(gX,   gBot, gW, C_GRAY);
  tft.drawFastVLine(gX,   gY,   gH, C_GRAY);

  // Y-axis labels (-30 to -90)
  tft.setTextColor(C_GRAY); tft.setTextSize(1);
  for (int db = -30; db >= -90; db -= 15) {
    int yl = gBot - (int)(map(db, -90, -30, 0, gH));
    tft.drawFastHLine(gX, yl, gW, C_DARKGRAY);
    tft.setCursor(0, yl - 4); tft.print(db);
  }

  // Plot history
  int sCount = ap.rssiHistFull ? RSSI_HISTORY : ap.rssiHistIdx;
  if (sCount > 1) {
    float xStep = (float)gW / (RSSI_HISTORY - 1);
    int prevX = -1, prevY = -1;
    for (int k = 0; k < sCount; k++) {
      int hidx = (ap.rssiHistIdx - sCount + k + RSSI_HISTORY) % RSSI_HISTORY;
      int r    = constrain(ap.rssiHistory[hidx], -90, -30);
      int px   = gX + (int)(k * xStep);
      int py   = gBot - (int)(map(r, -90, -30, 0, gH));
      uint16_t col = rssiColor(r);
      tft.fillCircle(px, py, 2, col);
      if (prevX != -1) tft.drawLine(prevX, prevY, px, py, col);
      prevX = px; prevY = py;
    }
  } else {
    tft.setTextColor(C_GRAY); tft.setCursor(gX + 60, gY + gH/2);
    tft.print("Collecting data...");
  }

  // Current reading large display
  int sy = gBot + 10;
  tft.fillRect(0, sy, SCREEN_W, SCREEN_H - sy, C_PANEL2);
  tft.setTextColor(C_GRAY); tft.setCursor(4, sy + 4);
  tft.print("NOW:");
  tft.setTextColor(rssiColor(ap.rssi)); tft.setTextSize(2);
  tft.setCursor(34, sy + 1);
  tft.print(ap.rssi); tft.print("dBm");
  tft.setTextSize(1);
  tft.setTextColor(C_GRAY); tft.setCursor(140, sy + 4);
  tft.print("CH:"); tft.setTextColor(C_YELLOW); tft.print(ap.channel);
  tft.setTextColor(C_GRAY); tft.print("  Pts:"); tft.setTextColor(C_ACCENT); tft.print(sCount);
  tft.setTextColor(C_GRAY); tft.setCursor(140, sy + 14);
  tft.print("AP "); tft.print(graphAP+1); tft.print("/"); tft.print(apCount);
  tft.setTextColor(C_GRAY); tft.print("  Sec:");
  tft.setTextColor(C_ACCENT); tft.print(apList[graphAP].encType == WIFI_AUTH_OPEN ? "OPEN" : "SECURE");
}

// ════════════════════════════════════════════════════════════════
//  THREATS TAB
// ════════════════════════════════════════════════════════════════
void drawThreatsTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  // Header
  tft.fillRect(0, CONTENT_Y, SCREEN_W, 15, C_PANEL2);
  tft.setTextColor(C_RED); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 4);
  tft.print("THREAT LOG  —  Deauth / Probe / Evil-Twin");

  // Stats row
  tft.fillRect(0, CONTENT_Y + 16, SCREEN_W, 14, C_PANEL);
  tft.setTextColor(C_GRAY); tft.setCursor(4, CONTENT_Y + 20);
  tft.print("Deauths:");
  tft.setTextColor(deauthCount > 20 ? C_RED : C_ORANGE);
  tft.print(deauthCount);
  tft.setTextColor(C_GRAY); tft.print("  Probes:");
  tft.setTextColor(C_YELLOW); tft.print(probeCount);
  tft.setTextColor(C_GRAY); tft.print("  Sniff-ch:");
  tft.setTextColor(C_ACCENT); tft.print(sniffChannel);
  tft.setTextColor(C_GRAY); tft.print("  Mute:");
  tft.setTextColor(buzzerMuted ? C_RED : C_GREEN);
  tft.print(buzzerMuted ? "ON" : "OFF");

  if (threatCount == 0) {
    tft.setTextColor(C_GREEN); tft.setCursor(90, 130); tft.print("No threats detected");
    tft.setTextColor(C_GRAY);  tft.setCursor(50, 146); tft.print("Channel hopping sniffer active...");
  } else {
    int yOff = CONTENT_Y + 33;
    int idx  = (threatHead - 1 + MAX_THREATS) % MAX_THREATS;
    int shown = 0, maxShow = min(threatCount, 9);
    while (shown < maxShow) {
      ThreatEvent& t = threats[idx];
      uint16_t bg      = shown % 2 == 0 ? C_PANEL : C_BG;
      uint16_t sevCol  = t.severity == 3 ? C_RED : t.severity == 2 ? C_ORANGE : C_YELLOW;
      tft.fillRect(0, yOff, SCREEN_W, 16, bg);
      tft.fillCircle(8, yOff + 8, 4, sevCol);
      unsigned long ago = (millis() - t.timestamp) / 1000;
      tft.setTextColor(C_GRAY); tft.setCursor(16, yOff + 5); tft.print(ago); tft.print("s");
      tft.setTextColor(C_WHITE); tft.setCursor(48, yOff + 5);
      String desc = t.description;
      if (desc.length() > 33) desc = desc.substring(0, 32) + "~";
      tft.print(desc);
      yOff += 16;
      idx = (idx - 1 + MAX_THREATS) % MAX_THREATS;
      shown++;
    }
  }

  // Button row
  tft.fillRect(0, 218, SCREEN_W, 22, C_PANEL2);
  drawButton(4,   220, 60, 16, buzzerMuted ? C_ORANGE : C_PANEL, C_WHITE, buzzerMuted ? "UNMUTE" : "MUTE BUZ");
  drawButton(70,  220, 60, 16, C_PANEL,  C_YELLOW, "CLR PROB");
  drawButton(200, 220, 60, 16, C_PANEL,  C_GRAY,   "CLR LOG");
  drawButton(264, 220, 52, 16, C_RED,    C_WHITE,  "CLEAR ALL");
}

// ════════════════════════════════════════════════════════════════
//  INFO TAB
// ════════════════════════════════════════════════════════════════
void drawInfoTab() {
  tft.fillRect(0, CONTENT_Y, SCREEN_W, CONTENT_H, C_BG);

  tft.fillRect(0, CONTENT_Y, SCREEN_W, 15, C_PANEL2);
  tft.setTextColor(C_ACCENT); tft.setTextSize(1);
  tft.setCursor(4, CONTENT_Y + 4);
  tft.print("SENTINEL v3.1  —  Device Info");

  int y = CONTENT_Y + 22;
  auto row = [&](const char* lbl, String val, uint16_t vc) {
    tft.setTextColor(C_GRAY);  tft.setCursor(4,   y); tft.print(lbl);
    tft.setTextColor(vc);      tft.setCursor(120, y); tft.print(val);
    y += 15;
  };

  row("Chip:",        "ESP32-S3",                                   C_WHITE);
  row("CPU Freq:",    String(ESP.getCpuFreqMHz()) + " MHz",         C_WHITE);
  row("Free Heap:",   String(ESP.getFreeHeap() / 1024) + " KB",     C_GREEN);
  row("Flash Size:",  String(ESP.getFlashChipSize()/1048576) + " MB", C_WHITE);
  row("nRF24:",       nrfOk ? "Connected" : "Not found",            nrfOk ? C_GREEN : C_RED);
  row("Touch:",       "XPT2046 active",                             C_GREEN);
  row("Uptime:",      formatUptime(millis()),                       C_YELLOW);

  // MAC
  uint8_t mac[6]; esp_wifi_get_mac(WIFI_IF_STA, mac);
  char ms[18]; sprintf(ms, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
  row("MAC:", String(ms), C_ACCENT);

  y += 4;
  tft.drawFastHLine(4, y, 312, C_DARKGRAY); y += 8;

  // Monitoring status
  tft.setTextColor(C_ACCENT); tft.setCursor(4, y); y += 13; tft.print("Active Monitors:");

  auto mon = [&](const char* lbl, bool active) {
    tft.drawCircle(10, y + 4, 3, active ? C_GREEN : C_GRAY);
    if (active) tft.fillCircle(10, y + 4, 2, C_GREEN);
    tft.setTextColor(active ? C_GREEN : C_GRAY);
    tft.setCursor(18, y); tft.print(lbl);
    y += 13;
  };

  mon("Deauth flood detection",  true);
  mon("Probe request counter",   true);
  mon("Channel-hopping sniffer", true);
  mon("Evil-twin / open AP scan",true);
  mon("2.4GHz spectrum (nRF24)", nrfOk);
  mon("Buzzer alert",            !buzzerMuted);
}

// ════════════════════════════════════════════════════════════════
//  WIFI SCAN
// ════════════════════════════════════════════════════════════════
void scanWifi() {
  int n = WiFi.scanNetworks(false, true);
  int cnt = min(n, MAX_APS);

  // Merge into existing list (preserve history)
  APInfo newList[MAX_APS];
  int newCount = 0;

  for (int i = 0; i < cnt && newCount < MAX_APS; i++) {
    newList[newCount] = {};
    newList[newCount].ssid    = WiFi.SSID(i);
    newList[newCount].rssi    = WiFi.RSSI(i);
    newList[newCount].channel = WiFi.channel(i);
    newList[newCount].encType = (wifi_auth_mode_t)WiFi.encryptionType(i);
    WiFi.BSSID(i, newList[newCount].bssid);

    // Look for existing entry to carry over history
    for (int j = 0; j < apCount; j++) {
      if (memcmp(apList[j].bssid, newList[newCount].bssid, 6) == 0) {
        memcpy(newList[newCount].rssiHistory, apList[j].rssiHistory,
               sizeof(apList[j].rssiHistory));
        newList[newCount].rssiHistIdx  = apList[j].rssiHistIdx;
        newList[newCount].rssiHistFull = apList[j].rssiHistFull;
        break;
      }
    }
    // Append new RSSI reading to history
    int hi = newList[newCount].rssiHistIdx;
    newList[newCount].rssiHistory[hi] = (int16_t)newList[newCount].rssi;
    newList[newCount].rssiHistIdx = (hi + 1) % RSSI_HISTORY;
    if (newList[newCount].rssiHistIdx == 0) newList[newCount].rssiHistFull = true;
    newCount++;
  }
  WiFi.scanDelete();

  // Sort by RSSI desc
  for (int i = 0; i < newCount - 1; i++)
    for (int j = i+1; j < newCount; j++)
      if (newList[j].rssi > newList[i].rssi) {
        APInfo tmp = newList[i]; newList[i] = newList[j]; newList[j] = tmp;
      }

  memcpy(apList, newList, sizeof(APInfo) * newCount);
  apCount = newCount;
}

// ════════════════════════════════════════════════════════════════
//  THREAT LOGIC
// ════════════════════════════════════════════════════════════════
void checkDeauthFlood() {
  unsigned long now = millis();
  if (now - deauthWindowStart > 5000) {
    int dDelta = deauthCount - lastDeauthCount;
    int pDelta = probeCount  - lastProbeCount;
    lastDeauthCount = deauthCount;
    lastProbeCount  = probeCount;
    deauthWindowStart = now;

    if (dDelta > 10) {
      addThreat("DEAUTH FLOOD " + String(dDelta) + " frm/5s", 3);
      triggerAlert();
    } else if (dDelta > 3) {
      addThreat("Deauth burst: " + String(dDelta) + " frm/5s", 2);
    }
    if (pDelta > 50) {
      addThreat("Probe storm: " + String(pDelta) + " req/5s", 2);
    }

    // Check open APs
    static int lastApC = 0;
    if (apCount != lastApC) {
      for (int i = 0; i < apCount; i++) {
        if (apList[i].encType == WIFI_AUTH_OPEN && apList[i].rssi > -65)
          addThreat("Strong open AP: " + (apList[i].ssid.length() ? apList[i].ssid : "hidden"), 1);
        if (apList[i].encType == WIFI_AUTH_WEP)
          addThreat("WEP AP: " + apList[i].ssid, 1);
      }
      lastApC = apCount;
    }
  }
  if (currentTab == TAB_THREATS) drawThreatsTab();
}

void addThreat(String desc, uint8_t sev) {
  threats[threatHead] = {desc, millis(), sev};
  threatHead = (threatHead + 1) % MAX_THREATS;
  if (threatCount < MAX_THREATS) threatCount++;
  Serial.println("[THREAT] " + desc);
}

void triggerAlert() {
  alertActive = true;
  alertStart  = millis();
  if (!buzzerMuted) buzzAlert(3);
  // Auto-switch to threats tab
  currentTab = TAB_THREATS;
  drawTabs();
  drawThreatsTab();
}

// ════════════════════════════════════════════════════════════════
//  REDRAW HELPER
// ════════════════════════════════════════════════════════════════
void redrawCurrentTab() {
  switch (currentTab) {
    case TAB_WIFI:      drawWifiTab();      break;
    case TAB_SPECTRUM:  drawSpectrumTab();  break;
    case TAB_CHANMAP:   drawChanMapTab();   break;
    case TAB_RSSIGRAPH: drawRssiGraphTab(); break;
    case TAB_THREATS:   drawThreatsTab();   break;
    case TAB_INFO:      drawInfoTab();      break;
  }
}

// ════════════════════════════════════════════════════════════════
//  HELPERS
// ════════════════════════════════════════════════════════════════
void drawRSSIBar(int x, int y, int w, int h, int rssi) {
  int pct    = constrain(map(rssi, -95, -25, 0, 100), 0, 100);
  int filled = pct * w / 100;
  tft.fillRect(x, y, w, h, C_DARKGRAY);
  if (filled > 0) tft.fillRect(x, y, filled, h, rssiColor(rssi));
}

uint16_t rssiColor(int rssi) {
  if (rssi > -50) return C_GREEN;
  if (rssi > -70) return C_YELLOW;
  return C_RED;
}

String encTypeStr(wifi_auth_mode_t enc) {
  switch (enc) {
    case WIFI_AUTH_OPEN:         return "OPEN";
    case WIFI_AUTH_WEP:          return "WEP";
    case WIFI_AUTH_WPA_PSK:      return "WPA";
    case WIFI_AUTH_WPA2_PSK:     return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:     return "WPA3";
    default:                     return "?";
  }
}

void drawButton(int x, int y, int w, int h, uint16_t bg, uint16_t fg, const char* label) {
  tft.fillRect(x, y, w, h, bg);
  tft.drawRect(x, y, w, h, fg);
  tft.setTextColor(fg); tft.setTextSize(1);
  int lw = strlen(label) * 6;
  tft.setCursor(x + (w - lw) / 2, y + (h - 8) / 2);
  tft.print(label);
}

bool inRect(int tx, int ty, int x, int y, int w, int h) {
  return tx >= x && tx <= x + w && ty >= y && ty <= y + h;
}

String formatBSSID(uint8_t* b) {
  char s[18];
  sprintf(s, "%02X:%02X:%02X:%02X:%02X:%02X", b[0],b[1],b[2],b[3],b[4],b[5]);
  return String(s);
}

String formatUptime(unsigned long ms) {
  unsigned long s  = ms / 1000;
  unsigned long m  = s / 60;  s %= 60;
  unsigned long h  = m / 60;  m %= 60;
  char buf[16];
  sprintf(buf, "%02lu:%02lu:%02lu", h, m, s);
  return String(buf);
}

void buzzAlert(int times, int dur) {
  if (buzzerMuted) return;
  for (int i = 0; i < times; i++) {
    digitalWrite(BUZZER_PIN, HIGH); delay(dur);
    digitalWrite(BUZZER_PIN, LOW);  delay(80);
  }
}
