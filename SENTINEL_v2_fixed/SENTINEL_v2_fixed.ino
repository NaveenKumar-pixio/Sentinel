/*
 ╔══════════════════════════════════════════════════════════╗
 ║          SENTINEL v2.0 — WiFi & Threat Monitor           ║
 ║   ESP32-S3 + ILI9341 2.4" SPI TFT (240x320) + Touch     ║
 ╠══════════════════════════════════════════════════════════╣
 ║  PINOUT (verified working):                              ║
 ║   TFT_CS   → GPIO 10                                     ║
 ║   TFT_DC   → GPIO 9                                      ║
 ║   TFT_RST  → GPIO 46                                     ║
 ║   MOSI     → GPIO 11                                     ║
 ║   SCK      → GPIO 12                                     ║
 ║   MISO     → GPIO 13                                     ║
 ║   BL/LED   → GPIO 3  (driven HIGH in code)               ║
 ║   T_CS     → GPIO 7   (XPT2046 Touch)                    ║
 ║   T_IRQ    → GPIO 6   (optional)                         ║
 ╠══════════════════════════════════════════════════════════╣
 ║  LIBRARIES REQUIRED:                                     ║
 ║   - Adafruit ILI9341                                     ║
 ║   - Adafruit GFX                                         ║
 ║   - XPT2046_Touchscreen                                  ║
 ╚══════════════════════════════════════════════════════════╝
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

// ─── TFT PINS (verified) ──────────────────────────────────
#define TFT_CS    10
#define TFT_DC     9
#define TFT_RST   46
#define TFT_MOSI  11
#define TFT_SCLK  12
#define TFT_MISO  13
#define TFT_BL     3   // Backlight — driven HIGH in setup

// ─── TOUCH PINS ──────────────────────────────────────────
#define TOUCH_CS   7
#define TOUCH_IRQ  6

// ─── DISPLAY DIMENSIONS ──────────────────────────────────
#define TFT_WIDTH  320   // After setRotation(3) landscape = 320x240
#define TFT_HEIGHT 240

// ─── COLOR PALETTE ───────────────────────────────────────
#define C_BG        0x0841
#define C_PANEL     0x10A2
#define C_ACCENT    0x07FF   // Cyan
#define C_GREEN     0x07E0
#define C_YELLOW    0xFFE0
#define C_RED       0xF800
#define C_ORANGE    0xFD20
#define C_WHITE     0xFFFF
#define C_GRAY      0x7BEF
#define C_DARKGRAY  0x39E7
#define C_TAB_ACT   0x0454
#define C_TAB_INACT 0x0208

// ─── TABS ────────────────────────────────────────────────
#define TAB_WIFI    0
#define TAB_THREAT  1
#define TAB_CHANNEL 2
#define TAB_BLE     3
#define TAB_WEB     4
#define TAB_COUNT   5
const char* TAB_NAMES[TAB_COUNT] = {"WIFI", "THREAT", "CH MAP", "BLE", "WEB"};

// ─── OBJECTS ─────────────────────────────────────────────
// Use default SPI with explicit begin() — matches working diagnostic
Adafruit_ILI9341 tft = Adafruit_ILI9341(&SPI, TFT_DC, TFT_CS, TFT_RST);
XPT2046_Touchscreen touch(TOUCH_CS, TOUCH_IRQ);
WebServer server(80);

// ─── STATE ───────────────────────────────────────────────
int  currentTab  = TAB_WIFI;
int  prevTab     = -1;
bool needsRedraw = true;

// ─── WiFi SCAN ───────────────────────────────────────────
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

// ─── THREATS ─────────────────────────────────────────────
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
bool threatAlert = false;
unsigned long lastAlertFlash = 0;
unsigned long deauthWindowStart = 0;

// ─── CHANNEL MAP ─────────────────────────────────────────
int channelCount[14] = {0};

// ─── BLE ─────────────────────────────────────────────────
struct BLEEntry { String name; int rssi; };
#define MAX_BLE 10
BLEEntry bleList[MAX_BLE];
int bleCount = 0;
BLEScan* pBLEScan = nullptr;
bool bleScanDone = false;
unsigned long lastBLEScan = 0;
#define BLE_SCAN_INTERVAL 12000

// ─── AP MODE ─────────────────────────────────────────────
const char* AP_SSID = "SENTINEL-Monitor";
const char* AP_PASS = "sentinel123";
String apIP = "192.168.4.1";

// ─── RSSI HISTORY ────────────────────────────────────────
#define HISTORY_LEN 40
int rssiHistory[HISTORY_LEN];
int histIdx = 0;

// ═══════════════════════════════════════════════════════════
//  PROMISCUOUS SNIFFER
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
  uint8_t subtype = (ipkt->hdr.frame_ctrl >> 4) & 0x0F;
  uint8_t ftype   = (ipkt->hdr.frame_ctrl >> 2) & 0x03;
  if (ftype == 0 && (subtype == 0x0C || subtype == 0x0A)) {
    sniffedDeauths++;
  }
}

// ═══════════════════════════════════════════════════════════
//  BLE CALLBACKS
// ═══════════════════════════════════════════════════════════
class BLECallbacks : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice dev) {
    if (bleCount < MAX_BLE) {
      bleList[bleCount].name = dev.haveName() ? dev.getName().c_str() : "Unknown";
      bleList[bleCount].rssi = dev.getRSSI();
      bleCount++;
    }
  }
};

// ═══════════════════════════════════════════════════════════
//  WEB DASHBOARD
// ═══════════════════════════════════════════════════════════
const char WEB_PAGE[] PROGMEM = R"rawhtml(
<!DOCTYPE html><html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SENTINEL v2.0</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#050d14;color:#00ffcc;font-family:'Share Tech Mono',monospace}
  header{border-bottom:1px solid #00ffcc22;padding:14px 20px;display:flex;justify-content:space-between;align-items:center}
  .logo{font-size:1.3rem;letter-spacing:4px}
  .dot{width:9px;height:9px;border-radius:50%;background:#00ff88;box-shadow:0 0 8px #00ff88;display:inline-block;margin-right:6px;animation:blink 1.5s infinite}
  @keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:16px}
  .card{background:#0a1a24;border:1px solid #00ffcc22;border-radius:8px;padding:14px}
  .card h3{font-size:.7rem;letter-spacing:3px;color:#00ffcc66;margin-bottom:10px;text-transform:uppercase}
  table{width:100%;border-collapse:collapse;font-size:.78rem}
  th{color:#00ffcc55;font-weight:normal;text-align:left;padding:3px 5px;border-bottom:1px solid #00ffcc11}
  td{padding:4px 5px;border-bottom:1px solid #0d2030;color:#aee}
  .bar{height:7px;background:#0d2030;border-radius:3px;overflow:hidden}
  .fill{height:100%;border-radius:3px;transition:width .5s}
  .threat{padding:7px;border-left:3px solid #f87171;background:#1a0808;margin-bottom:7px;border-radius:0 4px 4px 0;font-size:.78rem}
  .threat.warn{border-color:#fbbf24;background:#1a1408}
  .threat.info{border-color:#60a5fa;background:#08101a}
  .stat-row{display:flex;gap:10px;margin-bottom:12px}
  .stat{background:#0d2030;border-radius:6px;padding:8px 12px;text-align:center;flex:1}
  .sv{font-size:1.5rem;color:#00ffcc}
  .sl{font-size:.6rem;color:#00ffcc55;letter-spacing:2px}
  .ble{display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #0d2030;font-size:.78rem}
  @media(max-width:560px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <div class="logo">⬡ SENTINEL v2.0</div>
  <div><span class="dot"></span><span id="up" style="font-size:.78rem;color:#00ffcc66"></span></div>
</header>
<div class="grid">
  <div class="card" style="grid-column:1/-1">
    <h3>Overview</h3>
    <div class="stat-row">
      <div class="stat"><div class="sv" id="s-ap">-</div><div class="sl">APs</div></div>
      <div class="stat"><div class="sv" id="s-th" style="color:#f87171">-</div><div class="sl">THREATS</div></div>
      <div class="stat"><div class="sv" id="s-bl">-</div><div class="sl">BLE</div></div>
      <div class="stat"><div class="sv" id="s-da">-</div><div class="sl">DEAUTHS</div></div>
    </div>
  </div>
  <div class="card">
    <h3>WiFi Networks</h3>
    <table><thead><tr><th>SSID</th><th>CH</th><th>Signal</th><th>Enc</th></tr></thead>
    <tbody id="wt"></tbody></table>
  </div>
  <div class="card">
    <h3>Threats</h3>
    <div id="tl"></div>
  </div>
  <div class="card">
    <h3>Channel Map</h3>
    <div id="cb" style="height:70px;display:flex;align-items:flex-end;gap:3px;padding:0 2px"></div>
    <div id="cl" style="display:flex;gap:3px;margin-top:3px"></div>
  </div>
  <div class="card">
    <h3>BLE Devices</h3>
    <div id="bl"></div>
  </div>
</div>
<script>
function rc(r){return r>-60?'#4ade80':r>-75?'#fbbf24':'#f87171'}
function rp(r){return Math.max(0,Math.min(100,((r+100)/60)*100))}
async function load(){
  try{
    const d=await(await fetch('/data')).json();
    document.getElementById('s-ap').textContent=d.aps.length;
    document.getElementById('s-th').textContent=d.threats.length;
    document.getElementById('s-bl').textContent=d.ble.length;
    document.getElementById('s-da').textContent=d.deauthCount;
    document.getElementById('up').textContent='UP '+Math.floor(d.uptime/1000)+'s';
    let wt='';
    d.aps.forEach(a=>{
      const c=rc(a.rssi),p=rp(a.rssi);
      const e=a.enc==0?'<span style="color:#f87171">OPEN</span>':'<span style="color:#4ade80">WPA</span>';
      wt+=`<tr><td>${a.ssid||'<hidden>'}</td><td>${a.ch}</td><td><div class="bar"><div class="fill" style="width:${p}%;background:${c}"></div></div></td><td>${e}</td></tr>`;
    });
    document.getElementById('wt').innerHTML=wt;
    let tl='';
    d.threats.forEach(t=>{
      const cls=t.level=='CRITICAL'?'threat':t.level=='WARN'?'threat warn':'threat info';
      tl+=`<div class="${cls}"><b>${t.level}</b> ${t.msg}<br><small style="color:#aaa">${t.detail}</small></div>`;
    });
    document.getElementById('tl').innerHTML=tl||'<div style="color:#00ffcc33;font-size:.78rem">No threats</div>';
    const mx=Math.max(...d.channels,1);
    let bars='',labs='';
    for(let i=1;i<=13;i++){
      const h=Math.round((d.channels[i]/mx)*60)+3;
      const col=d.channels[i]>3?'#f87171':d.channels[i]>1?'#fbbf24':'#00ffcc';
      bars+=`<div style="flex:1;height:${h}px;background:${col};border-radius:2px 2px 0 0"></div>`;
      labs+=`<div style="flex:1;text-align:center;font-size:9px;color:#00ffcc55">${i}</div>`;
    }
    document.getElementById('cb').innerHTML=bars;
    document.getElementById('cl').innerHTML=labs;
    let bl='';
    d.ble.forEach(b=>{bl+=`<div class="ble"><span>${b.name}</span><span style="color:${rc(b.rssi)}">${b.rssi}dBm</span></div>`;});
    document.getElementById('bl').innerHTML=bl||'<div style="color:#00ffcc33;font-size:.78rem">No BLE devices</div>';
  }catch(e){}
}
load();setInterval(load,3000);
</script>
</body></html>
)rawhtml";

// ═══════════════════════════════════════════════════════════
//  HELPERS
// ═══════════════════════════════════════════════════════════
String encName(wifi_auth_mode_t e) {
  switch(e) {
    case WIFI_AUTH_OPEN:         return "OPEN";
    case WIFI_AUTH_WEP:          return "WEP";
    case WIFI_AUTH_WPA_PSK:      return "WPA";
    case WIFI_AUTH_WPA2_PSK:     return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:     return "WPA3";
    default:                     return "?";
  }
}
uint16_t rssiCol(int32_t r) {
  if (r > -60) return C_GREEN;
  if (r > -75) return C_YELLOW;
  return C_RED;
}
int rssiBar(int32_t r, int w) {
  return (constrain(map(r, -100, -30, 0, 100), 0, 100) * w) / 100;
}
void addThreat(const char* msg, const char* det, uint32_t col, bool crit = false) {
  if (threatCount >= MAX_THREATS) {
    for (int i = 0; i < MAX_THREATS - 1; i++) threats[i] = threats[i+1];
    threatCount = MAX_THREATS - 1;
  }
  threats[threatCount] = {String(msg), String(det), col, millis()};
  threatCount++;
  if (crit) { threatAlert = true; needsRedraw = true; }
}

// ═══════════════════════════════════════════════════════════
//  TFT DRAWING
// ═══════════════════════════════════════════════════════════
void drawTabBar() {
  // Landscape 320x240 → tab bar along TOP, 5 tabs
  int tabW = TFT_WIDTH / TAB_COUNT; // 64px each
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
  tft.drawFastHLine(0, 22, TFT_WIDTH, C_ACCENT);
}

void drawHeader(const char* title, const char* sub = "") {
  tft.fillRect(0, 23, TFT_WIDTH, 18, C_PANEL);
  tft.setTextColor(C_ACCENT, C_PANEL);
  tft.setTextSize(1);
  tft.setCursor(6, 28);
  tft.print(title);
  if (strlen(sub)) {
    tft.setTextColor(C_GRAY, C_PANEL);
    tft.setCursor(TFT_WIDTH - strlen(sub)*6 - 4, 28);
    tft.print(sub);
  }
  tft.drawFastHLine(0, 41, TFT_WIDTH, C_DARKGRAY);
}

void clearContent() {
  tft.fillRect(0, 42, TFT_WIDTH, TFT_HEIGHT - 42, C_BG);
}

// ── WiFi Tab ──────────────────────────────────────────────
void drawWifiTab() {
  char buf[32];
  snprintf(buf, sizeof(buf), "%d APs", apCount);
  drawHeader("WiFi SCANNER", buf);
  clearContent();

  // RSSI sparkline
  int gx=4, gy=45, gw=TFT_WIDTH-8, gh=26;
  tft.drawRect(gx, gy, gw, gh, C_DARKGRAY);
  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(gx+2, gy+2); tft.print("Signal history");
  int step = gw / HISTORY_LEN;
  for (int i = 1; i < HISTORY_LEN; i++) {
    int v1 = constrain(map(rssiHistory[(histIdx+i-1)%HISTORY_LEN], -100, -30, gh-3, 3), 3, gh-3);
    int v2 = constrain(map(rssiHistory[(histIdx+i)%HISTORY_LEN],   -100, -30, gh-3, 3), 3, gh-3);
    tft.drawLine(gx+(i-1)*step, gy+v1, gx+i*step, gy+v2, C_ACCENT);
  }

  // AP list — landscape: 320px wide
  int y=75, rowH=21;
  int maxVis = (TFT_HEIGHT - y) / rowH;
  for (int i = wifiScrollOffset; i < min(apCount, wifiScrollOffset+maxVis); i++) {
    int row = i - wifiScrollOffset;
    int ry  = y + row * rowH;
    uint16_t rowBg = (row%2==0) ? 0x0841 : 0x0A52;
    tft.fillRect(0, ry, TFT_WIDTH, rowH-1, rowBg);

    // SSID
    tft.setTextColor(C_WHITE, rowBg);
    tft.setTextSize(1);
    String ssid = apList[i].ssid.length()==0 ? "[hidden]" : apList[i].ssid;
    if (ssid.length() > 16) ssid = ssid.substring(0,15)+"~";
    tft.setCursor(4, ry+6);
    tft.print(ssid);

    // Channel
    tft.setTextColor(C_YELLOW, rowBg);
    tft.setCursor(130, ry+6);
    snprintf(buf, sizeof(buf), "CH%d", apList[i].channel);
    tft.print(buf);

    // RSSI bar
    int bx=165, bw=90;
    tft.fillRect(bx, ry+5, bw, 9, C_DARKGRAY);
    tft.fillRect(bx, ry+5, rssiBar(apList[i].rssi, bw), 9, rssiCol(apList[i].rssi));

    // dBm
    tft.setTextColor(C_GRAY, rowBg);
    snprintf(buf, sizeof(buf), "%d", apList[i].rssi);
    tft.setCursor(260, ry+6);
    tft.print(buf);

    // Enc
    uint16_t encCol = (apList[i].encryption==WIFI_AUTH_OPEN) ? C_RED : C_GREEN;
    tft.setTextColor(encCol, rowBg);
    tft.setCursor(288, ry+6);
    tft.print(encName(apList[i].encryption).substring(0,4));
  }
}

// ── Threat Tab ────────────────────────────────────────────
void drawThreatTab() {
  char buf[32];
  snprintf(buf, sizeof(buf), "DEAUTH:%d", deauthCount);
  drawHeader("THREAT MONITOR", buf);
  clearContent();

  if (threatAlert) {
    bool flash = ((millis()/350)%2==0);
    tft.fillRect(0, 43, TFT_WIDTH, 16, flash ? C_RED : C_PANEL);
    tft.setTextColor(C_WHITE, flash ? C_RED : C_PANEL);
    tft.setTextSize(1);
    tft.setCursor(30, 48);
    tft.print("!! ACTIVE THREAT DETECTED !!");
  }

  int y = threatAlert ? 61 : 44;
  int rowH = 30;
  for (int i = max(0, threatCount-6); i < threatCount; i++) {
    int ry = y + (i - max(0,threatCount-6)) * rowH;
    tft.fillRect(1, ry, TFT_WIDTH-2, rowH-2, C_PANEL);
    for (int v=0;v<3;v++) tft.drawFastVLine(1+v, ry, rowH-2, (uint16_t)threats[i].color);
    tft.setTextColor((uint16_t)threats[i].color, C_PANEL);
    tft.setTextSize(1);
    tft.setCursor(7, ry+4);
    tft.print(threats[i].msg.substring(0,38));
    tft.setTextColor(C_GRAY, C_PANEL);
    tft.setCursor(7, ry+14);
    tft.print(threats[i].detail.substring(0,40));
    tft.setTextColor(C_DARKGRAY, C_PANEL);
    snprintf(buf, sizeof(buf), "%lus", (millis()-threats[i].timestamp)/1000);
    tft.setCursor(TFT_WIDTH-36, ry+4);
    tft.print(buf);
  }
  if (threatCount == 0) {
    tft.setTextColor(C_GREEN, C_BG);
    tft.setCursor(80, 110);
    tft.print("[+] All clear - no threats");
    tft.setTextColor(C_DARKGRAY, C_BG);
    tft.setCursor(70, 128);
    tft.print("Monitoring 802.11 mgmt frames");
  }
}

// ── Channel Tab ───────────────────────────────────────────
void drawChannelTab() {
  drawHeader("CHANNEL MAP", "802.11 CH 1-13");
  clearContent();

  int maxC = 1;
  for (int i=1;i<=13;i++) if(channelCount[i]>maxC) maxC=channelCount[i];

  // Landscape: more horizontal space
  int barW=16, spacing=4;
  int totalW = 13*(barW+spacing)-spacing; // 224px
  int startX = (TFT_WIDTH-totalW)/2;
  int maxBarH = 120;
  int baseY   = 200;
  char buf[8];

  tft.setTextColor(C_GRAY, C_BG);
  tft.setTextSize(1);
  tft.setCursor(8, 46);
  tft.print("APs per channel (congestion heatmap)");

  for (int i=1;i<=13;i++) {
    int x = startX+(i-1)*(barW+spacing);
    int h = channelCount[i] ? max(4, (channelCount[i]*maxBarH)/maxC) : 0;
    uint16_t col = channelCount[i]==0 ? C_DARKGRAY :
                   channelCount[i]<=1 ? C_GREEN :
                   channelCount[i]<=3 ? C_YELLOW : C_RED;
    tft.fillRect(x, baseY-maxBarH, barW, maxBarH, C_PANEL);
    if (h) tft.fillRect(x, baseY-h, barW, h, col);
    if (channelCount[i]) {
      tft.setTextColor(col, C_BG);
      tft.setCursor(x+(barW-6)/2, baseY-h-10);
      tft.print(channelCount[i]);
    }
    // Highlight non-overlapping channels
    tft.setTextColor((i==1||i==6||i==11) ? C_ACCENT : C_GRAY, C_BG);
    tft.setCursor(x+(barW-6)/2, baseY+2);
    tft.print(i);
  }

  // Best channel
  int best=1;
  for (int c : {1,6,11}) if(channelCount[c]<channelCount[best]) best=c;
  tft.setTextColor(C_GREEN, C_BG);
  tft.setCursor(8, 218);
  snprintf(buf, sizeof(buf), "Best: CH%d", best);
  tft.print(buf);
  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(80, 218);
  tft.print("(Non-overlap: 1, 6, 11 highlighted)");
}

// ── BLE Tab ───────────────────────────────────────────────
void drawBLETab() {
  char buf[24];
  snprintf(buf, sizeof(buf), "%d devices", bleCount);
  drawHeader("BLE SCANNER", buf);
  clearContent();

  if (!bleScanDone) {
    tft.setTextColor(C_YELLOW, C_BG);
    tft.setTextSize(1);
    tft.setCursor(80, 120);
    tft.print("Scanning BLE...");
    return;
  }

  int y=44, rowH=22;
  for (int i=0; i<min(bleCount,9); i++) {
    int ry = y+i*rowH;
    uint16_t bg = (i%2==0) ? 0x0841 : 0x0A52;
    tft.fillRect(0, ry, TFT_WIDTH, rowH-1, bg);
    tft.setTextColor(0x539F, bg); // BT blue
    tft.setCursor(4, ry+7); tft.print("BT");
    tft.setTextColor(C_WHITE, bg);
    String name = bleList[i].name;
    if (name.length()>28) name=name.substring(0,27)+"~";
    tft.setCursor(22, ry+7); tft.print(name);
    tft.setTextColor(rssiCol(bleList[i].rssi), bg);
    snprintf(buf, sizeof(buf), "%ddBm", bleList[i].rssi);
    tft.setCursor(TFT_WIDTH-46, ry+7); tft.print(buf);
  }
  if (bleCount == 0) {
    tft.setTextColor(C_GRAY, C_BG);
    tft.setCursor(90, 120); tft.print("No BLE devices");
  }
}

// ── Web Tab ───────────────────────────────────────────────
void drawWebTab() {
  drawHeader("WEB DASHBOARD", "AP MODE");
  clearContent();
  tft.setTextColor(C_ACCENT, C_BG);
  tft.setTextSize(2);
  tft.setCursor(60, 65);
  tft.print("WiFi AP Active");
  tft.setTextSize(1);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(20, 100); tft.print("SSID: ");
  tft.setTextColor(C_YELLOW, C_BG); tft.print(AP_SSID);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(20, 116); tft.print("PASS: ");
  tft.setTextColor(C_YELLOW, C_BG); tft.print(AP_PASS);
  tft.setTextColor(C_WHITE, C_BG);
  tft.setCursor(20, 132); tft.print("URL : ");
  tft.setTextColor(C_GREEN, C_BG); tft.print("http://"); tft.print(apIP);
  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(20, 170); tft.print("Connect to AP, then open URL");
  tft.setCursor(20, 184); tft.print("Dashboard refreshes every 3s");
}

// ═══════════════════════════════════════════════════════════
//  WEB SERVER
// ═══════════════════════════════════════════════════════════
void handleRoot() { server.send(200, "text/html", WEB_PAGE); }
void handleData() {
  String j = "{\"aps\":[";
  for (int i=0;i<apCount;i++) {
    if(i) j+=",";
    j+="{\"ssid\":\""+apList[i].ssid+"\",\"rssi\":"+apList[i].rssi+
       ",\"ch\":"+apList[i].channel+",\"enc\":"+(int)apList[i].encryption+"}";
  }
  j+="],\"threats\":[";
  for (int i=0;i<threatCount;i++) {
    if(i) j+=",";
    String lv=(threats[i].color==(uint32_t)C_RED)?"CRITICAL":
              (threats[i].color==(uint32_t)C_YELLOW)?"WARN":"INFO";
    j+="{\"level\":\""+lv+"\",\"msg\":\""+threats[i].msg+"\",\"detail\":\""+threats[i].detail+"\"}";
  }
  j+="],\"channels\":[0";
  for(int i=1;i<=13;i++) j+=","+String(channelCount[i]);
  j+="],\"ble\":[";
  for(int i=0;i<bleCount;i++) {
    if(i) j+=",";
    j+="{\"name\":\""+bleList[i].name+"\",\"rssi\":"+bleList[i].rssi+"}";
  }
  j+="],\"deauthCount\":"+String(deauthCount)+",\"uptime\":"+String(millis())+"}";
  server.send(200,"application/json",j);
}

// ═══════════════════════════════════════════════════════════
//  WiFi SCAN PROCESSING
// ═══════════════════════════════════════════════════════════
void processWiFiScan() {
  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) return;
  if (n <= 0) { WiFi.scanNetworks(true,true); return; }

  apCount = min(n, MAX_APS);
  memset(channelCount, 0, sizeof(channelCount));
  int bestR = -110;

  for (int i=0;i<apCount;i++) {
    apList[i].ssid       = WiFi.SSID(i);
    apList[i].rssi       = WiFi.RSSI(i);
    apList[i].channel    = WiFi.channel(i);
    apList[i].encryption = WiFi.encryptionType(i);
    WiFi.BSSID(i, apList[i].bssid);
    int ch = apList[i].channel;
    if (ch>=1&&ch<=13) channelCount[ch]++;
    if (apList[i].rssi > bestR) bestR = apList[i].rssi;

    // Evil twin check
    if (apList[i].encryption == WIFI_AUTH_OPEN) {
      for (int j=0;j<apCount;j++) {
        if (j!=i && apList[j].ssid==apList[i].ssid && apList[j].encryption!=WIFI_AUTH_OPEN) {
          char det[48];
          snprintf(det,sizeof(det),"BSSID:%02X:%02X:%02X...",
            apList[i].bssid[0],apList[i].bssid[1],apList[i].bssid[2]);
          addThreat("Evil Twin AP!", det, C_RED, true);
        }
      }
    }
  }

  // Sort by RSSI
  for (int i=0;i<apCount-1;i++)
    for(int j=i+1;j<apCount;j++)
      if(apList[j].rssi>apList[i].rssi){APEntry t=apList[i];apList[i]=apList[j];apList[j]=t;}

  rssiHistory[histIdx] = bestR;
  histIdx = (histIdx+1) % HISTORY_LEN;
  WiFi.scanDelete();
  WiFi.scanNetworks(true,true);
  if (currentTab==TAB_WIFI||currentTab==TAB_CHANNEL) needsRedraw=true;
}

// ═══════════════════════════════════════════════════════════
//  DEAUTH CHECK
// ═══════════════════════════════════════════════════════════
void checkDeauths() {
  if (!sniffedDeauths) return;
  deauthCount += sniffedDeauths;
  sniffedDeauths = 0;
  if (deauthCount > 5) {
    char det[40];
    snprintf(det, sizeof(det), "Total deauth pkts: %d", deauthCount);
    addThreat("Deauth Attack!", det, C_RED, true);
    deauthCount = 0;
  }
}

// ═══════════════════════════════════════════════════════════
//  TOUCH
// ═══════════════════════════════════════════════════════════
void handleTouch() {
  if (!touch.touched()) return;
  TS_Point p = touch.getPoint();
  // Adjust these calibration values for your specific touch panel:
  int tx = map(p.x, 200, 3900, 0, TFT_WIDTH);
  int ty = map(p.y, 200, 3900, 0, TFT_HEIGHT);

  if (ty < 22) {
    int tabW = TFT_WIDTH / TAB_COUNT;
    int tapped = tx / tabW;
    if (tapped>=0 && tapped<TAB_COUNT && tapped!=currentTab) {
      currentTab = tapped;
      needsRedraw = true;
      if (currentTab==TAB_THREAT) threatAlert = false;
    }
    return;
  }
  if (currentTab==TAB_WIFI) {
    if (ty > TFT_HEIGHT-30 && wifiScrollOffset+1 < apCount) { wifiScrollOffset++; needsRedraw=true; }
    else if (ty < 80 && wifiScrollOffset > 0) { wifiScrollOffset--; needsRedraw=true; }
  }
}

// ═══════════════════════════════════════════════════════════
//  SETUP
// ═══════════════════════════════════════════════════════════
void setup() {
  Serial.begin(115200);
  delay(500);

  // ── Backlight ON first ──
  pinMode(TFT_BL, OUTPUT);
  digitalWrite(TFT_BL, HIGH);

  // ── SPI + TFT (matches working diagnostic) ──
  SPI.begin(TFT_SCLK, TFT_MISO, TFT_MOSI, -1);
  tft.begin();
  tft.setRotation(3); // Landscape 320x240
  tft.fillScreen(C_BG);

  // ── Touch ──
  touch.begin();
  touch.setRotation(1);

  // ── Splash ──
  tft.setTextColor(C_ACCENT, C_BG);
  tft.setTextSize(3);
  tft.setCursor(60, 50);
  tft.print("SENTINEL");
  tft.setTextSize(1);
  tft.setTextColor(C_GRAY, C_BG);
  tft.setCursor(110, 95);
  tft.print("v2.0  ESP32-S3");
  tft.setCursor(80, 115);
  tft.print("WiFi & Threat Monitor");

  tft.setTextColor(C_DARKGRAY, C_BG);
  tft.setCursor(10, 155); tft.print("[ ] Starting WiFi AP...");
  delay(300);

  // ── WiFi AP + STA ──
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS);
  apIP = WiFi.softAPIP().toString();
  WiFi.scanNetworks(true, true);

  tft.fillRect(10, 155, 8, 8, C_GREEN);
  tft.setCursor(10, 168); tft.print("[ ] Promiscuous sniffer...");

  // ── Promiscuous mode ──
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);

  tft.fillRect(10, 168, 8, 8, C_GREEN);
  tft.setCursor(10, 181); tft.print("[ ] Web server...");

  // ── Web server ──
  server.on("/", handleRoot);
  server.on("/data", handleData);
  server.begin();

  tft.fillRect(10, 181, 8, 8, C_GREEN);
  tft.setCursor(10, 194); tft.print("[ ] BLE scanner...");

  // ── BLE ──
  BLEDevice::init("SENTINEL");
  pBLEScan = BLEDevice::getScan();
  pBLEScan->setAdvertisedDeviceCallbacks(new BLECallbacks());
  pBLEScan->setActiveScan(true);
  pBLEScan->setInterval(100);
  pBLEScan->setWindow(99);
  pBLEScan->start(4, false);
  lastBLEScan = millis();

  tft.fillRect(10, 194, 8, 8, C_GREEN);

  // ── RSSI history init ──
  memset(rssiHistory, -80, sizeof(rssiHistory));

  delay(600);

  // ── Go! ──
  tft.fillScreen(C_BG);
  drawTabBar();
  drawWifiTab();

  Serial.println("SENTINEL v2.0 ready.");
  Serial.print("AP IP: "); Serial.println(apIP);
}

// ═══════════════════════════════════════════════════════════
//  LOOP
// ═══════════════════════════════════════════════════════════
void loop() {
  unsigned long now = millis();

  server.handleClient();
  handleTouch();

  if (now - lastScanTime > SCAN_INTERVAL) {
    processWiFiScan();
    lastScanTime = now;
  }

  checkDeauths();

  // BLE rescan
  if (now - lastBLEScan > BLE_SCAN_INTERVAL) {
    bleCount = 0;
    pBLEScan->clearResults();
    pBLEScan->start(4, false);
    bleScanDone = false;
    lastBLEScan = now;
  }
  if (!bleScanDone && now - lastBLEScan > 4500) {
    bleScanDone = true;
    if (currentTab == TAB_BLE) needsRedraw = true;
  }

  // Threat flash
  if (currentTab==TAB_THREAT && threatAlert && now-lastAlertFlash>350) {
    needsRedraw = true;
    lastAlertFlash = now;
  }

  // Redraw
  if (needsRedraw) {
    needsRedraw = false;
    if (prevTab != currentTab) { drawTabBar(); prevTab = currentTab; }
    switch(currentTab) {
      case TAB_WIFI:    drawWifiTab();    break;
      case TAB_THREAT:  drawThreatTab();  break;
      case TAB_CHANNEL: drawChannelTab(); break;
      case TAB_BLE:     drawBLETab();     break;
      case TAB_WEB:     drawWebTab();     break;
    }
  }

  // Periodic refresh
  static unsigned long lastRefresh = 0;
  if (now - lastRefresh > 2000) { lastRefresh = now; needsRedraw = true; }

  delay(15);
}
