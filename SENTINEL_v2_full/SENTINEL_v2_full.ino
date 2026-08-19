/*
 ╔══════════════════════════════════════════════════════════╗
 ║          SENTINEL v2.0 — WiFi & Threat Monitor           ║
 ║   ESP32-S3 + ILI9341 2.4" SPI TFT (240x320) + Touch     ║
 ╠══════════════════════════════════════════════════════════╣
 ║  PINOUT (ILI9341 → ESP32-S3):                            ║
 ║   TFT_CS   → GPIO 10                                     ║
 ║   TFT_RST  → GPIO 9                                      ║
 ║   TFT_DC   → GPIO 8                                      ║
 ║   MOSI     → GPIO 11                                     ║
 ║   SCK      → GPIO 12                                     ║
 ║   MISO     → GPIO 13                                     ║
 ║   LED/BL   → 3.3V (or GPIO for PWM dimming)              ║
 ║   T_CS     → GPIO 7   (XPT2046 Touch)                    ║
 ║   T_IRQ    → GPIO 6   (optional)                         ║
 ╠══════════════════════════════════════════════════════════╣
 ║  REQUIRED LIBRARIES:                                     ║
 ║   - Adafruit ILI9341                                     ║
 ║   - Adafruit GFX                                         ║
 ║   - XPT2046_Touchscreen                                  ║
 ║   - ESP32 Arduino Core (v2.x)                            ║
 ╚══════════════════════════════════════════════════════════╝

 FEATURES:
   [TAB 1] WiFi Scanner  – All SSIDs, RSSI bar, channel, encryption
   [TAB 2] Threat Alerts – Deauth sniffer, evil twin, rogue AP
   [TAB 3] Channel Map   – Channel 1–13 congestion heatmap
   [TAB 4] BLE Scanner   – Nearby BLE device count & names
   [TAB 5] Web Dashboard – Live browser UI over AP mode
*/

#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <XPT2046_Touchscreen.h>
#include <WiFi.h>
#include <WebServer.h>
#include <esp_wifi.h>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

// ─── TFT PINS ────────────────────────────────────────────
#define TFT_CS    10
#define TFT_RST   46
#define TFT_DC     9
#define TFT_MOSI  11
#define TFT_CLK   12
#define TFT_MISO  13

// ─── TOUCH PINS ──────────────────────────────────────────
#define TOUCH_CS   8
#define TOUCH_IRQ  7

// ─── DISPLAY DIMENSIONS ──────────────────────────────────
#define TFT_WIDTH  240
#define TFT_HEIGHT 320

// ─── COLOR PALETTE ───────────────────────────────────────
#define C_BG       0x0841   // Dark navy background
#define C_PANEL    0x10A2   // Slightly lighter panel
#define C_ACCENT   0x07FF   // Cyan accent
#define C_GREEN    0x07E0
#define C_YELLOW   0xFFE0
#define C_RED      0xF800
#define C_ORANGE   0xFD20
#define C_WHITE    0xFFFF
#define C_GRAY     0x7BEF
#define C_DARKGRAY 0x39E7
#define C_TAB_ACT  0x0454   // Active tab bg
#define C_TAB_INACT 0x0208  // Inactive tab bg

// ─── TAB DEFINITIONS ─────────────────────────────────────
#define TAB_WIFI    0
#define TAB_THREAT  1
#define TAB_CHANNEL 2
#define TAB_BLE     3
#define TAB_WEB     4
#define TAB_COUNT   5

const char* TAB_NAMES[TAB_COUNT] = {"WIFI", "THREAT", "CH MAP", "BLE", "WEB"};

// ─── OBJECTS ─────────────────────────────────────────────
SPIClass mySPI(FSPI);
Adafruit_ILI9341 tft = Adafruit_ILI9341(&mySPI, TFT_DC, TFT_CS, TFT_RST);
XPT2046_Touchscreen touch(TOUCH_CS, TOUCH_IRQ);
WebServer server(80);

// ─── GLOBAL STATE ────────────────────────────────────────
int currentTab = TAB_WIFI;
int prevTab = -1;
bool needsRedraw = true;

// ─── WiFi SCAN DATA ──────────────────────────────────────
struct APEntry {
  String ssid;
  int32_t rssi;
  uint8_t channel;
  wifi_auth_mode_t encryption;
  uint8_t bssid[6];
};

#define MAX_APS 20
APEntry apList[MAX_APS];
int apCount = 0;
int wifiScrollOffset = 0;
unsigned long lastScanTime = 0;
#define SCAN_INTERVAL 5000

// ─── THREAT DATA ─────────────────────────────────────────
struct ThreatEntry {
  String msg;
  String detail;
  uint32_t color;
  unsigned long timestamp;
};

#define MAX_THREATS 8
ThreatEntry threats[MAX_THREATS];
int threatCount = 0;
int deauthCount = 0;
unsigned long deauthWindowStart = 0;
bool threatAlert = false;
unsigned long lastAlertFlash = 0;

// ─── CHANNEL MAP DATA ────────────────────────────────────
int channelCount[14] = {0}; // channels 1–13 (index 0 unused)

// ─── BLE DATA ────────────────────────────────────────────
struct BLEEntry {
  String name;
  int rssi;
};
#define MAX_BLE 10
BLEEntry bleList[MAX_BLE];
int bleCount = 0;
BLEScan* pBLEScan = nullptr;
bool bleScanDone = false;
unsigned long lastBLEScan = 0;
#define BLE_SCAN_INTERVAL 10000

// ─── AP MODE ─────────────────────────────────────────────
const char* AP_SSID = "SENTINEL-Monitor";
const char* AP_PASS = "sentinel123";
String apIP = "192.168.4.1";

// ─── RSSI HISTORY (for sparkline on WiFi tab) ─────────────
#define HISTORY_LEN 30
int rssiHistory[HISTORY_LEN];
int histIdx = 0;

// ═══════════════════════════════════════════════════════════
//   PROMISCUOUS MODE (Deauth Sniffer)
// ═══════════════════════════════════════════════════════════
typedef struct {
  unsigned frame_ctrl : 16;
  unsigned duration   : 16;
  uint8_t  addr1[6];
  uint8_t  addr2[6];
  uint8_t  addr3[6];
  unsigned seq_ctrl   : 16;
} wifi_ieee80211_mac_hdr_t;

typedef struct {
  wifi_ieee80211_mac_hdr_t hdr;
  uint8_t payload[0];
} wifi_ieee80211_packet_t;

volatile int sniffedDeauths = 0;

void IRAM_ATTR snifferCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  wifi_ieee80211_packet_t* ipkt = (wifi_ieee80211_packet_t*)pkt->payload;
  uint8_t frame_type = (ipkt->hdr.frame_ctrl >> 2) & 0x3F;
  // Deauth = 0x0A, Disassoc = 0x0A type 1 — frame subtype 12 (deauth)
  uint8_t subtype = (ipkt->hdr.frame_ctrl >> 4) & 0x0F;
  uint8_t ftype   = (ipkt->hdr.frame_ctrl >> 2) & 0x03;
  if (ftype == 0 && (subtype == 0x0C || subtype == 0x0A)) { // Deauth or Disassoc
    sniffedDeauths++;
  }
}

// ═══════════════════════════════════════════════════════════
//   BLE SCAN CALLBACK
// ═══════════════════════════════════════════════════════════
class BLECallbacks : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice advertisedDevice) {
    if (bleCount < MAX_BLE) {
      bleList[bleCount].name = advertisedDevice.haveName()
        ? advertisedDevice.getName().c_str()
        : "Unknown";
      bleList[bleCount].rssi = advertisedDevice.getRSSI();
      bleCount++;
    }
  }
};

// ═══════════════════════════════════════════════════════════
//   WEB DASHBOARD HTML
// ═══════════════════════════════════════════════════════════
const char WEB_PAGE[] PROGMEM = R"rawhtml(
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SENTINEL v2.0</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#050d14;color:#00ffcc;font-family:'Share Tech Mono',monospace;min-height:100vh}
  header{border-bottom:1px solid #00ffcc22;padding:16px 24px;display:flex;justify-content:space-between;align-items:center}
  .logo{font-size:1.4rem;letter-spacing:4px;color:#00ffcc}
  .status-dot{width:10px;height:10px;border-radius:50%;background:#00ff88;box-shadow:0 0 8px #00ff88;display:inline-block;margin-right:8px;animation:blink 1.5s infinite}
  @keyframes blink{0%,100%{opacity:1}50%{opacity:0.3}}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:20px}
  .card{background:#0a1a24;border:1px solid #00ffcc22;border-radius:8px;padding:16px}
  .card h3{font-size:0.75rem;letter-spacing:3px;color:#00ffcc88;margin-bottom:12px;text-transform:uppercase}
  table{width:100%;border-collapse:collapse;font-size:0.8rem}
  th{color:#00ffcc66;font-weight:normal;text-align:left;padding:4px 6px;border-bottom:1px solid #00ffcc11}
  td{padding:5px 6px;border-bottom:1px solid #0d2030;color:#aee}
  .rssi-bar{height:8px;background:#0d2030;border-radius:4px;overflow:hidden}
  .rssi-fill{height:100%;border-radius:4px;transition:width 0.5s}
  .enc-open{color:#f87171}.enc-wpa2{color:#4ade80}.enc-wpa3{color:#60a5fa}
  .threat-item{padding:8px;border-left:3px solid #f87171;background:#1a0808;margin-bottom:8px;border-radius:0 4px 4px 0;font-size:0.8rem}
  .threat-item.warn{border-color:#fbbf24;background:#1a1408}
  .threat-item.info{border-color:#60a5fa;background:#08101a}
  .ch-bar{display:inline-block;width:14px;margin:0 2px;background:#0d3040;border-radius:2px 2px 0 0;vertical-align:bottom;transition:height 0.5s}
  .ch-label{display:inline-block;width:14px;margin:0 2px;text-align:center;font-size:9px;color:#00ffcc66;vertical-align:top}
  .ble-entry{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #0d2030;font-size:0.8rem}
  .summary-row{display:flex;gap:12px;margin-bottom:14px;flex-wrap:wrap}
  .stat-box{background:#0d2030;border-radius:6px;padding:8px 14px;text-align:center;flex:1}
  .stat-val{font-size:1.6rem;color:#00ffcc}
  .stat-lbl{font-size:0.65rem;color:#00ffcc66;letter-spacing:2px}
  @media(max-width:600px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <div class="logo">⬡ SENTINEL v2.0</div>
  <div><span class="status-dot"></span><span id="uptime" style="font-size:0.8rem;color:#00ffcc88">Loading...</span></div>
</header>
<div class="grid">
  <div class="card" style="grid-column:1/-1">
    <h3>Overview</h3>
    <div class="summary-row">
      <div class="stat-box"><div class="stat-val" id="sv-aps">--</div><div class="stat-lbl">APs FOUND</div></div>
      <div class="stat-box"><div class="stat-val" id="sv-threats" style="color:#f87171">--</div><div class="stat-lbl">THREATS</div></div>
      <div class="stat-box"><div class="stat-val" id="sv-ble">--</div><div class="stat-lbl">BLE DEVICES</div></div>
      <div class="stat-box"><div class="stat-val" id="sv-deauth">--</div><div class="stat-lbl">DEAUTHS</div></div>
    </div>
  </div>
  <div class="card">
    <h3>WiFi Networks</h3>
    <table><thead><tr><th>SSID</th><th>CH</th><th>Signal</th><th>ENC</th></tr></thead>
    <tbody id="wifi-table"></tbody></table>
  </div>
  <div class="card">
    <h3>Threat Log</h3>
    <div id="threat-log"></div>
  </div>
  <div class="card">
    <h3>Channel Map</h3>
    <div style="padding:8px 0">
      <div id="ch-bars" style="height:80px;display:flex;align-items:flex-end;padding:0 4px"></div>
      <div id="ch-labels" style="display:flex;margin-top:4px"></div>
    </div>
  </div>
  <div class="card">
    <h3>BLE Devices</h3>
    <div id="ble-list"></div>
  </div>
</div>
<script>
function rssiColor(r){if(r>-60)return'#4ade80';if(r>-75)return'#fbbf24';return'#f87171';}
function rssiPct(r){return Math.max(0,Math.min(100,((r+100)/60)*100));}
async function fetchData(){
  try{
    const r=await fetch('/data');
    const d=await r.json();
    document.getElementById('sv-aps').textContent=d.aps.length;
    document.getElementById('sv-threats').textContent=d.threats.length;
    document.getElementById('sv-ble').textContent=d.ble.length;
    document.getElementById('sv-deauth').textContent=d.deauthCount;
    document.getElementById('uptime').textContent='UP '+Math.floor(d.uptime/1000)+'s';
    // WiFi table
    let wt='';
    d.aps.forEach(a=>{
      const pct=rssiPct(a.rssi);
      const col=rssiColor(a.rssi);
      const enc=a.enc==0?'<span class="enc-open">OPEN</span>':'<span class="enc-wpa2">WPA</span>';
      wt+=`<tr><td>${a.ssid||'<hidden>'}</td><td>${a.ch}</td><td><div class="rssi-bar"><div class="rssi-fill" style="width:${pct}%;background:${col}"></div></div></td><td>${enc}</td></tr>`;
    });
    document.getElementById('wifi-table').innerHTML=wt;
    // Threats
    let tl='';
    d.threats.forEach(t=>{
      const cls=t.level=='CRITICAL'?'threat-item':t.level=='WARN'?'threat-item warn':'threat-item info';
      tl+=`<div class="${cls}"><b>${t.level}</b> ${t.msg}<br><small style="color:#aaa">${t.detail}</small></div>`;
    });
    document.getElementById('threat-log').innerHTML=tl||'<div style="color:#00ffcc44;font-size:0.8rem">No threats detected</div>';
    // Channel bars
    let bars='',labels='';
    const maxC=Math.max(...d.channels,1);
    for(let i=1;i<=13;i++){
      const h=Math.round((d.channels[i]/maxC)*70)+4;
      const col=d.channels[i]>3?'#f87171':d.channels[i]>1?'#fbbf24':'#00ffcc';
      bars+=`<div class="ch-bar" style="height:${h}px;background:${col};flex:1"></div>`;
      labels+=`<div class="ch-label" style="flex:1">${i}</div>`;
    }
    document.getElementById('ch-bars').innerHTML=bars;
    document.getElementById('ch-labels').innerHTML=labels;
    // BLE
    let bl='';
    d.ble.forEach(b=>{
      bl+=`<div class="ble-entry"><span>${b.name}</span><span style="color:${rssiColor(b.rssi)}">${b.rssi} dBm</span></div>`;
    });
    document.getElementById('ble-list').innerHTML=bl||'<div style="color:#00ffcc44;font-size:0.8rem">No BLE devices found</div>';
  }catch(e){console.log(e);}
}
fetchData();
setInterval(fetchData,3000);
</script>
</body>
</html>
)rawhtml";

// ═══════════════════════════════════════════════════════════
//   UTILITY FUNCTIONS
// ═══════════════════════════════════════════════════════════
String encryptionName(wifi_auth_mode_t enc) {
  switch(enc) {
    case WIFI_AUTH_OPEN:         return "OPEN";
    case WIFI_AUTH_WEP:          return "WEP";
    case WIFI_AUTH_WPA_PSK:      return "WPA";
    case WIFI_AUTH_WPA2_PSK:     return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:     return "WPA3";
    default:                     return "?";
  }
}

uint16_t rssiColor_tft(int32_t rssi) {
  if (rssi > -60) return C_GREEN;
  if (rssi > -75) return C_YELLOW;
  return C_RED;
}

int rssiBarWidth(int32_t rssi, int maxW) {
  int pct = constrain(map(rssi, -100, -30, 0, 100), 0, 100);
  return (pct * maxW) / 100;
}

void addThreat(const char* msg, const char* detail, uint32_t color, bool critical = false) {
  if (threatCount >= MAX_THREATS) {
    // Shift oldest out
    for (int i = 0; i < MAX_THREATS - 1; i++) threats[i] = threats[i + 1];
    threatCount = MAX_THREATS - 1;
  }
  threats[threatCount].msg = String(msg);
  threats[threatCount].detail = String(detail);
  threats[threatCount].color = color;
  threats[threatCount].timestamp = millis();
  threatCount++;
  if (critical) { threatAlert = true; needsRedraw = true; }
}

// ═══════════════════════════════════════════════════════════
//   TFT DRAWING HELPERS
// ═══════════════════════════════════════════════════════════
void drawTabBar() {
  int tabW = TFT_WIDTH / TAB_COUNT; // 48px each
  for (int i = 0; i < TAB_COUNT; i++) {
    uint16_t bg = (i == currentTab) ? C_TAB_ACT : C_TAB_INACT;
    uint16_t fg = (i == currentTab) ? C_ACCENT : C_GRAY;
    tft.fillRect(i * tabW, 0, tabW, 22, bg);
    if (i == currentTab) tft.drawFastHLine(i * tabW, 0, tabW, C_ACCENT);
    tft.setTextSize(1);
    tft.setTextColor(fg, bg);
    int tx = i * tabW + (tabW - strlen(TAB_NAMES[i]) * 6) / 2;
    tft.setCursor(tx, 7);
    tft.print(TAB_NAMES[i]);
  }
  // Separator
  tft.drawFastHLine(0, 22, TFT_WIDTH, C_ACCENT);
}

void drawHeader(const char* title, const char* subtitle = "") {
  tft.fillRect(0, 23, TFT_WIDTH, 20, C_PANEL);
  tft.setTextColor(C_ACCENT, C_PANEL);
  tft.setTextSize(1);
  tft.setCursor(6, 29);
  tft.print(title);
  if (strlen(subtitle) > 0) {
    tft.setTextColor(C_GRAY, C_PANEL);
    tft.setCursor(TFT_WIDTH - strlen(subtitle) * 6 - 4, 29);
    tft.print(subtitle);
  }
  tft.drawFastHLine(0, 43, TFT_WIDTH, C_DARKGRAY);
}

void clearContent() {
  tft.fillRect(0, 44, TFT_WIDTH, TFT_HEIGHT - 44, C_BG);
}

// ─── WiFi TAB ────────────────────────────────────────────
void drawWifiTab() {
  char buf[32];
  snprintf(buf, sizeof(buf), "%d APs found", apCount);
  drawHeader("WiFi SCANNER", buf);
  clearContent();

  // Sparkline for best RSSI history
  int gx = 6, gy = 48, gw = TFT_WIDTH - 12, gh = 30;
  tft.drawRect(gx, gy, gw, gh, C_DARKGRAY);
  tft.setTextColor(C_GRAY, C_BG);
  tft.setTextSize(1);
  tft.setCursor(gx + 2, gy + 2);
  tft.print("Signal History (best AP)");
  int step = gw / HISTORY_LEN;
  for (int i = 1; i < HISTORY_LEN; i++) {
    int v1 = constrain(map(rssiHistory[(histIdx + i - 1) % HISTORY_LEN], -100, -30, gh - 4, 2), 2, gh - 4);
    int v2 = constrain(map(rssiHistory[(histIdx + i) % HISTORY_LEN], -100, -30, gh - 4, 2), 2, gh - 4);
    tft.drawLine(gx + (i - 1) * step, gy + v1, gx + i * step, gy + v2, C_ACCENT);
  }

  // AP List
  int y = 82;
  int listH = TFT_HEIGHT - y - 2;
  int rowH = 22;
  int maxVisible = listH / rowH;

  for (int i = wifiScrollOffset; i < min(apCount, wifiScrollOffset + maxVisible); i++) {
    int row = i - wifiScrollOffset;
    int ry = y + row * rowH;
    bool isEven = (row % 2 == 0);
    tft.fillRect(0, ry, TFT_WIDTH, rowH - 1, isEven ? 0x0841 : 0x0A52);

    // SSID (truncated)
    tft.setTextColor(C_WHITE, isEven ? 0x0841 : 0x0A52);
    tft.setTextSize(1);
    String ssid = apList[i].ssid.length() == 0 ? "[hidden]" : apList[i].ssid;
    if (ssid.length() > 13) ssid = ssid.substring(0, 12) + "~";
    tft.setCursor(4, ry + 4);
    tft.print(ssid);

    // Channel
    tft.setTextColor(C_GRAY, isEven ? 0x0841 : 0x0A52);
    tft.setCursor(4, ry + 13);
    tft.print("CH:");
    tft.setTextColor(C_YELLOW, isEven ? 0x0841 : 0x0A52);
    tft.print(apList[i].channel);

    // RSSI bar
    int barX = 100, barW = 80;
    int filled = rssiBarWidth(apList[i].rssi, barW);
    tft.fillRect(barX, ry + 6, barW, 8, C_DARKGRAY);
    tft.fillRect(barX, ry + 6, filled, 8, rssiColor_tft(apList[i].rssi));
    tft.setTextColor(C_GRAY, isEven ? 0x0841 : 0x0A52);
    tft.setCursor(barX, ry + 14);
    snprintf(buf, sizeof(buf), "%ddBm", apList[i].rssi);
    tft.print(buf);

    // Encryption badge
    uint16_t encCol = (apList[i].encryption == WIFI_AUTH_OPEN) ? C_RED : C_GREEN;
    tft.setTextColor(encCol, isEven ? 0x0841 : 0x0A52);
    tft.setCursor(188, ry + 8);
    String enc = encryptionName(apList[i].encryption);
    tft.print(enc.substring(0, 4));
  }

  // Scroll indicator
  if (apCount > maxVisible) {
    tft.setTextColor(C_GRAY, C_BG);
    tft.setCursor(TFT_WIDTH - 30, TFT_HEIGHT - 14);
    snprintf(buf, sizeof(buf), "%d/%d", wifiScrollOffset + 1, apCount);
    tft.print(buf);
  }
}

// ─── THREAT TAB ──────────────────────────────────────────
void drawThreatTab() {
  char buf[32];
  snprintf(buf, sizeof(buf), "DEAUTH:%d", deauthCount);
  drawHeader("THREAT MONITOR", buf);
  clearContent();

  if (threatAlert) {
    // Flashing RED alert banner
    uint32_t now = millis();
    bool flashOn = ((now / 400) % 2 == 0);
    tft.fillRect(0, 45, TFT_WIDTH, 18, flashOn ? C_RED : C_PANEL);
    tft.setTextColor(C_WHITE, flashOn ? C_RED : C_PANEL);
    tft.setTextSize(1);
    tft.setCursor(12, 51);
    tft.print("!! ACTIVE THREAT DETECTED !!");
  }

  int y = threatAlert ? 65 : 46;
  int rowH = 33;
  for (int i = max(0, threatCount - 7); i < threatCount; i++) {
    int row = i - max(0, threatCount - 7);
    int ry = y + row * rowH;
    tft.fillRect(1, ry, TFT_WIDTH - 2, rowH - 2, C_PANEL);
    tft.drawFastVLine(1, ry, rowH - 2, (uint16_t)threats[i].color);
    tft.drawFastVLine(2, ry, rowH - 2, (uint16_t)threats[i].color);
    tft.drawFastVLine(3, ry, rowH - 2, (uint16_t)threats[i].color);
    tft.setTextColor((uint16_t)threats[i].color, C_PANEL);
    tft.setTextSize(1);
    tft.setCursor(7, ry + 4);
    tft.print(threats[i].msg.substring(0, 30));
    tft.setTextColor(C_GRAY, C_PANEL);
    tft.setCursor(7, ry + 15);
    tft.print(threats[i].detail.substring(0, 32));
    // Time ago
    uint32_t ago = (millis() - threats[i].timestamp) / 1000;
    snprintf(buf, sizeof(buf), "%lus ago", ago);
    tft.setTextColor(C_DARKGRAY, C_PANEL);
    tft.setCursor(TFT_WIDTH - 50, ry + 4);
    tft.print(buf);
  }

  if (threatCount == 0) {
    tft.setTextColor(C_GREEN, C_BG);
    tft.setTextSize(1);
    tft.setCursor(40, 140);
    tft.print("[+] No threats detected");
    tft.setCursor(30, 155);
    tft.setTextColor(C_GRAY, C_BG);
    tft.print("Monitoring deauth packets");
  }
}

// ─── CHANNEL MAP TAB ─────────────────────────────────────
void drawChannelTab() {
  drawHeader("CHANNEL MAP", "CH 1-13");
  clearContent();

  int maxCount = 1;
  for (int i = 1; i <= 13; i++) if (channelCount[i] > maxCount) maxCount = channelCount[i];

  int barW = 14;
  int spacing = 4;
  int totalW = 13 * (barW + spacing) - spacing; // ~210px
  int startX = (TFT_WIDTH - totalW) / 2;
  int maxBarH = 160;
  int baseY = 240;
  char buf[8];

  tft.setTextColor(C_GRAY, C_BG);
  tft.setTextSize(1);
  tft.setCursor(10, 50);
  tft.print("Channel congestion (APs per channel)");

  for (int i = 1; i <= 13; i++) {
    int x = startX + (i - 1) * (barW + spacing);
    int h = (channelCount[i] * maxBarH) / maxCount;
    if (h < 2 && channelCount[i] > 0) h = 4;

    // Color by congestion
    uint16_t col;
    if (channelCount[i] == 0) col = C_DARKGRAY;
    else if (channelCount[i] <= 1) col = C_GREEN;
    else if (channelCount[i] <= 3) col = C_YELLOW;
    else col = C_RED;

    // Background track
    tft.fillRect(x, baseY - maxBarH, barW, maxBarH, C_PANEL);
    // Bar
    if (h > 0) tft.fillRect(x, baseY - h, barW, h, col);
    // Count label above bar
    if (channelCount[i] > 0) {
      tft.setTextColor(col, C_BG);
      tft.setCursor(x + (barW - 6) / 2, baseY - h - 10);
      tft.print(channelCount[i]);
    }
    // Channel number
    tft.setTextColor(i == 1 || i == 6 || i == 11 ? C_ACCENT : C_GRAY, C_BG);
    tft.setCursor(x + (barW - 6) / 2, baseY + 2);
    tft.print(i);
  }

  // Best channel suggestion
  int bestCh = 1;
  for (int c : {1, 6, 11}) if (channelCount[c] < channelCount[bestCh]) bestCh = c;
  tft.setTextColor(C_GREEN, C_BG);
  tft.setCursor(10, 258);
  snprintf(buf, sizeof(buf), "Least congested: CH %d", bestCh);
  tft.print(buf);

  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(10, 270);
  tft.print("(Non-overlap: 1, 6, 11)");
}

// ─── BLE TAB ─────────────────────────────────────────────
void drawBLETab() {
  char buf[32];
  snprintf(buf, sizeof(buf), "%d devices", bleCount);
  drawHeader("BLE SCANNER", buf);
  clearContent();

  if (!bleScanDone) {
    tft.setTextColor(C_YELLOW, C_BG);
    tft.setTextSize(1);
    tft.setCursor(30, 150);
    tft.print("Scanning BLE... please wait");
    return;
  }

  int y = 48, rowH = 24;
  for (int i = 0; i < min(bleCount, 11); i++) {
    int ry = y + i * rowH;
    tft.fillRect(0, ry, TFT_WIDTH, rowH - 1, i % 2 == 0 ? 0x0841 : 0x0A52);

    // BLE icon
    tft.setTextColor(0x539F, i % 2 == 0 ? 0x0841 : 0x0A52); // Bluetooth blue
    tft.setCursor(4, ry + 7);
    tft.print("BT");

    // Name
    tft.setTextColor(C_WHITE, i % 2 == 0 ? 0x0841 : 0x0A52);
    tft.setCursor(22, ry + 7);
    String name = bleList[i].name;
    if (name.length() > 18) name = name.substring(0, 17) + "~";
    tft.print(name);

    // RSSI
    uint16_t rCol = rssiColor_tft(bleList[i].rssi);
    tft.setTextColor(rCol, i % 2 == 0 ? 0x0841 : 0x0A52);
    snprintf(buf, sizeof(buf), "%d dBm", bleList[i].rssi);
    tft.setCursor(TFT_WIDTH - strlen(buf) * 6 - 4, ry + 7);
    tft.print(buf);
  }

  if (bleCount == 0) {
    tft.setTextColor(C_GRAY, C_BG);
    tft.setCursor(50, 150);
    tft.print("No BLE devices found");
  }
}

// ─── WEB TAB ─────────────────────────────────────────────
void drawWebTab() {
  drawHeader("WEB DASHBOARD", "AP MODE");
  clearContent();

  tft.setTextColor(C_ACCENT, C_BG);
  tft.setTextSize(2);
  tft.setCursor(20, 70);
  tft.print("WiFi AP Active");

  tft.setTextSize(1);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(10, 100);
  tft.print("SSID: "); tft.setTextColor(C_YELLOW, C_BG); tft.print(AP_SSID);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(10, 116);
  tft.print("PASS: "); tft.setTextColor(C_YELLOW, C_BG); tft.print(AP_PASS);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(10, 132);
  tft.print("URL:  "); tft.setTextColor(C_GREEN, C_BG); tft.print("http://"); tft.print(apIP);

  // QR-like visual hint box
  tft.drawRect(80, 155, 80, 80, C_ACCENT);
  tft.setTextColor(C_GRAY, C_BG);
  tft.setCursor(88, 188);
  tft.print("Open browser");
  tft.setCursor(88, 202);
  tft.print("& visit URL");

  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(10, 250);
  tft.print("Live data refreshes every 3s");
}

// ═══════════════════════════════════════════════════════════
//   WEB SERVER HANDLERS
// ═══════════════════════════════════════════════════════════
void handleRoot() {
  server.send(200, "text/html", WEB_PAGE);
}

void handleData() {
  String json = "{";
  // APs
  json += "\"aps\":[";
  for (int i = 0; i < apCount; i++) {
    if (i > 0) json += ",";
    json += "{\"ssid\":\"" + apList[i].ssid + "\"";
    json += ",\"rssi\":" + String(apList[i].rssi);
    json += ",\"ch\":" + String(apList[i].channel);
    json += ",\"enc\":" + String((int)apList[i].encryption) + "}";
  }
  json += "],";
  // Threats
  json += "\"threats\":[";
  for (int i = 0; i < threatCount; i++) {
    if (i > 0) json += ",";
    String lv = (threats[i].color == (uint32_t)C_RED) ? "CRITICAL" :
                (threats[i].color == (uint32_t)C_YELLOW) ? "WARN" : "INFO";
    json += "{\"level\":\"" + lv + "\"";
    json += ",\"msg\":\"" + threats[i].msg + "\"";
    json += ",\"detail\":\"" + threats[i].detail + "\"}";
  }
  json += "],";
  // Channels
  json += "\"channels\":[0";
  for (int i = 1; i <= 13; i++) json += "," + String(channelCount[i]);
  json += "],";
  // BLE
  json += "\"ble\":[";
  for (int i = 0; i < bleCount; i++) {
    if (i > 0) json += ",";
    json += "{\"name\":\"" + bleList[i].name + "\",\"rssi\":" + String(bleList[i].rssi) + "}";
  }
  json += "],";
  json += "\"deauthCount\":" + String(deauthCount);
  json += ",\"uptime\":" + String(millis());
  json += "}";
  server.send(200, "application/json", json);
}

// ═══════════════════════════════════════════════════════════
//   WIFI SCAN PROCESSING
// ═══════════════════════════════════════════════════════════
void processWiFiScan() {
  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) return;
  if (n <= 0) {
    WiFi.scanNetworks(true, true);
    return;
  }

  apCount = min(n, MAX_APS);
  int bestRSSI = -110;

  // Reset channel counts
  memset(channelCount, 0, sizeof(channelCount));

  for (int i = 0; i < apCount; i++) {
    apList[i].ssid       = WiFi.SSID(i);
    apList[i].rssi       = WiFi.RSSI(i);
    apList[i].channel    = WiFi.channel(i);
    apList[i].encryption = WiFi.encryptionType(i);
    WiFi.BSSID(i, apList[i].bssid);

    int ch = apList[i].channel;
    if (ch >= 1 && ch <= 13) channelCount[ch]++;
    if (apList[i].rssi > bestRSSI) bestRSSI = apList[i].rssi;

    // Evil twin / open network detection
    if (apList[i].encryption == WIFI_AUTH_OPEN) {
      // Check if same SSID exists with WPA too
      for (int j = 0; j < apCount; j++) {
        if (j != i && apList[j].ssid == apList[i].ssid && apList[j].encryption != WIFI_AUTH_OPEN) {
          char detail[48];
          snprintf(detail, sizeof(detail), "BSSID: %02X:%02X:%02X...",
            apList[i].bssid[0], apList[i].bssid[1], apList[i].bssid[2]);
          addThreat("Evil Twin AP Detected!", detail, C_RED, true);
        }
      }
    }
  }

  // Sort by RSSI
  for (int i = 0; i < apCount - 1; i++)
    for (int j = i + 1; j < apCount; j++)
      if (apList[j].rssi > apList[i].rssi) {
        APEntry tmp = apList[i]; apList[i] = apList[j]; apList[j] = tmp;
      }

  // Update RSSI history
  rssiHistory[histIdx] = bestRSSI;
  histIdx = (histIdx + 1) % HISTORY_LEN;

  WiFi.scanDelete();
  WiFi.scanNetworks(true, true);

  if (currentTab == TAB_WIFI || currentTab == TAB_CHANNEL) needsRedraw = true;
}

// ═══════════════════════════════════════════════════════════
//   DEAUTH MONITORING
// ═══════════════════════════════════════════════════════════
void checkDeauths() {
  if (sniffedDeauths == 0) return;

  deauthCount += sniffedDeauths;
  sniffedDeauths = 0;

  unsigned long now = millis();
  // Reset window every 5 seconds
  if (now - deauthWindowStart > 5000) {
    deauthWindowStart = now;
  }

  // Threshold: 5 deauths in 5 seconds → attack
  if (deauthCount > 5) {
    char detail[48];
    snprintf(detail, sizeof(detail), "Total deauth pkts: %d", deauthCount);
    addThreat("Deauth Attack!", detail, C_RED, true);
    deauthCount = 0; // Reset after alert
  }
}

// ═══════════════════════════════════════════════════════════
//   TOUCH HANDLING
// ═══════════════════════════════════════════════════════════
void handleTouch() {
  if (!touch.touched()) return;
  TS_Point p = touch.getPoint();

  // Calibrate raw touch coords to screen (adjust these for your module):
  // Typical XPT2046 raw: X ~200–3900, Y ~200–3900
  int tx = map(p.x, 200, 3900, 0, TFT_WIDTH);
  int ty = map(p.y, 200, 3900, 0, TFT_HEIGHT);

  // Tab touch zone: y < 22
  if (ty < 22) {
    int tabW = TFT_WIDTH / TAB_COUNT;
    int tapped = tx / tabW;
    if (tapped >= 0 && tapped < TAB_COUNT && tapped != currentTab) {
      currentTab = tapped;
      needsRedraw = true;
      threatAlert = (currentTab == TAB_THREAT) ? false : threatAlert;
    }
    return;
  }

  // WiFi tab: scroll
  if (currentTab == TAB_WIFI) {
    if (ty > TFT_HEIGHT - 30) { // Bottom area → scroll down
      if (wifiScrollOffset + 1 < apCount) { wifiScrollOffset++; needsRedraw = true; }
    } else if (ty > TFT_HEIGHT / 2) {
      if (wifiScrollOffset > 0) { wifiScrollOffset--; needsRedraw = true; }
    }
  }
}

// ═══════════════════════════════════════════════════════════
//   SETUP
// ═══════════════════════════════════════════════════════════
void setup() {
  Serial.begin(115200);

  // ── SPI + TFT INIT ──
  mySPI.begin(TFT_CLK, TFT_MISO, TFT_MOSI, TFT_CS);
  tft.begin();
  tft.setRotation(0); // Portrait: 240x320
  tft.fillScreen(C_BG);

  // ── TOUCH INIT ──
  touch.begin();
  touch.setRotation(0);

  // ── SPLASH SCREEN ──
  tft.setTextColor(C_ACCENT, C_BG);
  tft.setTextSize(3);
  tft.setCursor(20, 90);
  tft.print("SENTINEL");
  tft.setTextSize(2);
  tft.setCursor(60, 120);
  tft.print("v2.0");
  tft.setTextSize(1);
  tft.setTextColor(C_GRAY, C_BG);
  tft.setCursor(30, 155);
  tft.print("WiFi & Threat Monitor");
  tft.setCursor(50, 175);
  tft.print("ESP32-S3 Edition");
  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(10, 260);
  tft.print("Initializing systems...");
  delay(800);

  // ── RSSI HISTORY INIT ──
  memset(rssiHistory, -80, sizeof(rssiHistory));

  // ── WiFi: AP + STA DUAL MODE ──
  tft.setCursor(10, 275);
  tft.setTextColor(C_YELLOW, C_BG);
  tft.print("Starting WiFi AP...");
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS);
  apIP = WiFi.softAPIP().toString();
  WiFi.scanNetworks(true, true);

  // ── PROMISCUOUS SNIFFER ──
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);

  // ── WEB SERVER ──
  server.on("/", handleRoot);
  server.on("/data", handleData);
  server.begin();

  // ── BLE INIT ──
  tft.setCursor(10, 290);
  tft.setTextColor(C_ACCENT, C_BG);
  tft.print("Starting BLE scan...");
  BLEDevice::init("SENTINEL");
  pBLEScan = BLEDevice::getScan();
  pBLEScan->setAdvertisedDeviceCallbacks(new BLECallbacks());
  pBLEScan->setActiveScan(true);
  pBLEScan->setInterval(100);
  pBLEScan->setWindow(99);
  pBLEScan->start(5, false); // 5-second BLE scan async
  bleScanDone = false;
  lastBLEScan = millis();

  delay(500);

  // ── DRAW INITIAL UI ──
  tft.fillScreen(C_BG);
  drawTabBar();
  drawWifiTab();
}

// ═══════════════════════════════════════════════════════════
//   MAIN LOOP
// ═══════════════════════════════════════════════════════════
void loop() {
  unsigned long now = millis();

  // ── Web server ──
  server.handleClient();

  // ── Touch input ──
  handleTouch();

  // ── WiFi scan processing ──
  if (now - lastScanTime > SCAN_INTERVAL) {
    processWiFiScan();
    lastScanTime = now;
  }

  // ── Deauth check ──
  checkDeauths();

  // ── BLE rescan ──
  if (now - lastBLEScan > BLE_SCAN_INTERVAL) {
    bleCount = 0;
    pBLEScan->clearResults();
    pBLEScan->start(5, false);
    bleScanDone = false;
    lastBLEScan = now;
  }
  // Mark BLE done after 5.5s
  if (!bleScanDone && (now - lastBLEScan > 5500)) {
    bleScanDone = true;
    if (currentTab == TAB_BLE) needsRedraw = true;
  }

  // ── Threat alert flash (redraw threat tab periodically) ──
  if (currentTab == TAB_THREAT && threatAlert && (now - lastAlertFlash > 400)) {
    needsRedraw = true;
    lastAlertFlash = now;
  }

  // ── Tab redraw ──
  if (needsRedraw) {
    needsRedraw = false;
    // Redraw tab bar if tab changed
    if (prevTab != currentTab) {
      drawTabBar();
      prevTab = currentTab;
    }
    switch (currentTab) {
      case TAB_WIFI:    drawWifiTab();    break;
      case TAB_THREAT:  drawThreatTab();  break;
      case TAB_CHANNEL: drawChannelTab(); break;
      case TAB_BLE:     drawBLETab();     break;
      case TAB_WEB:     drawWebTab();     break;
    }
  }

  // ── Periodic refresh for active tab ──
  static unsigned long lastRefresh = 0;
  if (now - lastRefresh > 2000) {
    lastRefresh = now;
    needsRedraw = true;
  }

  delay(20);
}
