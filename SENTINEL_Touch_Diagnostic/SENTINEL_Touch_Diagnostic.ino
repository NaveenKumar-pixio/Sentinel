/*
 ╔══════════════════════════════════════════════════════════╗
 ║    SENTINEL — TOUCH DIAGNOSTIC + CALIBRATION             ║
 ║    ESP32-S3 + ILI9341 + XPT2046                          ║
 ║                                                          ║
 ║  PURPOSE:                                                ║
 ║    1. Confirms touch works without crashing TFT          ║
 ║    2. Prints raw X/Y so you can calibrate map() values   ║
 ║    3. Shows touch point as dot on screen                 ║
 ╚══════════════════════════════════════════════════════════╝

  PINOUT:
   TFT_CS   → GPIO 10  |  TFT_DC  → GPIO 9
   TFT_RST  → GPIO 46  |  TFT_BL  → GPIO 3
   MOSI     → GPIO 11  |  SCK     → GPIO 12  |  MISO → GPIO 13
   T_CS     → GPIO 7   |  T_IRQ   → GPIO 6
*/

#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <XPT2046_Touchscreen.h>

#define TFT_CS   10
#define TFT_DC    9
#define TFT_RST  46
#define TFT_BL    3
#define TFT_MOSI 11
#define TFT_SCLK 12
#define TFT_MISO 13

#define TOUCH_CS   8
#define TOUCH_IRQ  7   // set to 255 if not wired

Adafruit_ILI9341 tft = Adafruit_ILI9341(&SPI, TFT_DC, TFT_CS, TFT_RST);

// KEY: Pass the SAME SPI object and explicit IRQ pin
XPT2046_Touchscreen touch(TOUCH_CS, TOUCH_IRQ);

// Touch debounce
unsigned long lastTouch = 0;
#define TOUCH_DEBOUNCE_MS 80

// Calibration bounds (update after running this sketch)
// Touch corners and note min/max raw values in Serial Monitor
int raw_x_min = 200,  raw_x_max = 3900;
int raw_y_min = 200,  raw_y_max = 3900;

// Screen size (landscape rotation 3)
#define SCR_W 320
#define SCR_H 240

void setup() {
  Serial.begin(115200);
  delay(500);

  pinMode(TFT_BL, OUTPUT);
  digitalWrite(TFT_BL, HIGH);

  // KEY: explicitly set T_CS high before SPI init
  pinMode(TOUCH_CS, OUTPUT);
  digitalWrite(TOUCH_CS, HIGH);

  SPI.begin(TFT_SCLK, TFT_MISO, TFT_MOSI, -1);

  tft.begin();
  tft.setRotation(3);
  tft.fillScreen(ILI9341_BLACK);

  // Touch must begin AFTER SPI.begin()
  touch.begin(SPI);  // share same SPI bus
  touch.setRotation(1);

  tft.setTextColor(ILI9341_CYAN, ILI9341_BLACK);
  tft.setTextSize(2);
  tft.setCursor(20, 30);
  tft.print("Touch Calibration");
  tft.setTextSize(1);
  tft.setTextColor(ILI9341_WHITE, ILI9341_BLACK);
  tft.setCursor(10, 70);
  tft.print("Touch all 4 corners and center.");
  tft.setCursor(10, 85);
  tft.print("Watch Serial Monitor for raw X/Y.");
  tft.setCursor(10, 100);
  tft.print("Note the min/max values.");

  // Draw corner targets
  drawTarget(10,  10,  ILI9341_GREEN);   // TL
  drawTarget(305, 10,  ILI9341_GREEN);   // TR
  drawTarget(10,  225, ILI9341_GREEN);   // BL
  drawTarget(305, 225, ILI9341_GREEN);   // BR
  drawTarget(160, 120, ILI9341_YELLOW);  // Center

  Serial.println("\n=== TOUCH CALIBRATION ===");
  Serial.println("Touch each corner target and note raw values.");
  Serial.println("Format: rawX, rawY -> mappedX, mappedY");
}

void drawTarget(int x, int y, uint16_t col) {
  tft.drawCircle(x, y, 8, col);
  tft.drawFastHLine(x-5, y, 10, col);
  tft.drawFastVLine(x, y-5, 10, col);
}

void loop() {
  if (!touch.tirqTouched()) return;   // fast IRQ check — no SPI unless touched
  if (!touch.touched()) return;

  unsigned long now = millis();
  if (now - lastTouch < TOUCH_DEBOUNCE_MS) return;
  lastTouch = now;

  TS_Point p = touch.getPoint();

  // Map to screen
  int mx = map(p.x, raw_x_min, raw_x_max, 0, SCR_W);
int my = map(p.y, raw_y_min, raw_y_max, SCR_H, 0);
  mx = constrain(mx, 0, SCR_W-1);
  my = constrain(my, 0, SCR_H-1);

  // Print raw + mapped
  Serial.print("Raw: X="); Serial.print(p.x);
  Serial.print("  Y=");    Serial.print(p.y);
  Serial.print("  Z=");    Serial.print(p.z);
  Serial.print("  →  Mapped: X="); Serial.print(mx);
  Serial.print("  Y=");            Serial.println(my);

  // Draw dot on screen at mapped position
  tft.fillCircle(mx, my, 4, ILI9341_RED);

  // Show raw values on screen
  tft.fillRect(0, 130, 320, 30, ILI9341_BLACK);
  tft.setTextColor(ILI9341_YELLOW, ILI9341_BLACK);
  tft.setTextSize(1);
  tft.setCursor(10, 133);
  tft.print("Raw X="); tft.print(p.x);
  tft.print("  Y=");   tft.print(p.y);
  tft.print("  Z=");   tft.print(p.z);
  tft.setCursor(10, 145);
  tft.setTextColor(ILI9341_CYAN, ILI9341_BLACK);
  tft.print("Map X="); tft.print(mx);
  tft.print("  Y=");   tft.print(my);
}
