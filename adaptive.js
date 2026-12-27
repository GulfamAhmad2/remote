'use strict';
// Rayeen Remote v1.1.0 - adaptive quality engine.
// Steps from best to weakest. In Auto mode the server steps down when frame
// acknowledgements from the viewer get slow (slow network) and steps back up
// only after several fast windows in a row (hysteresis, no flapping).
const STEPS = [
  { scale: 100, quality: 80, fps: 15 },
  { scale: 75,  quality: 72, fps: 12 },
  { scale: 50,  quality: 62, fps: 10 },
  { scale: 35,  quality: 52, fps: 8 },
  { scale: 25,  quality: 42, fps: 6 },
  { scale: 18,  quality: 35, fps: 4 }
];
const MANUAL = { high: 0, balanced: 2, low: 4, ultralow: 5 };

class AdaptiveController {
  constructor(opts) {
    opts = opts || {};
    this.mode = 'auto';
    this.index = 1; // start at 75% so Auto can step up or down visibly
    this.cooldownMs = opts.cooldownMs != null ? opts.cooldownMs : 2000;
    this.windowSize = opts.windowSize || 5;
    this.samples = [];
    this.goodWindows = 0;
    this.lastChange = 0;
  }
  current() {
    const s = STEPS[this.index];
    return { mode: this.mode, step: this.index, scale: s.scale, quality: s.quality, fps: s.fps };
  }
  setMode(mode) {
    if (mode === 'auto') { this.mode = 'auto'; this.goodWindows = 0; this.samples = []; }
    else if (Object.prototype.hasOwnProperty.call(MANUAL, mode)) {
      this.mode = mode; this.index = MANUAL[mode]; this.samples = []; this.goodWindows = 0;
    } else return null;
    this.lastChange = Date.now();
    return this.current();
  }
  // Feed one measured ack delay (ms). Returns new settings if a step changed, else null.
  onAck(delayMs, now) {
    if (this.mode !== 'auto') return null;
    now = now || Date.now();
    this.samples.push(delayMs);
    if (this.samples.length < this.windowSize) return null;
    const avg = this.samples.reduce((a, b) => a + b, 0) / this.samples.length;
    this.samples = [];
    if (now - this.lastChange < this.cooldownMs) return null;
    if (avg > 700 && this.index < STEPS.length - 1) {
      this.index++; this.goodWindows = 0; this.lastChange = now;
      return this.current();
    }
    if (avg < 250) {
      this.goodWindows++;
      if (this.goodWindows >= 3 && this.index > 0) {
        this.index--; this.goodWindows = 0; this.lastChange = now;
        return this.current();
      }
    } else {
      this.goodWindows = 0;
    }
    return null;
  }
}

// Map a normalized viewer point (0..1) to host pixels. Used by tests; the
// Windows/Android hosts implement the same math natively.
function mapPoint(nx, ny, hostW, hostH) {
  const cx = Math.min(1, Math.max(0, nx));
  const cy = Math.min(1, Math.max(0, ny));
  return { x: Math.round(cx * (hostW - 1)), y: Math.round(cy * (hostH - 1)) };
}

module.exports = { STEPS, MANUAL, AdaptiveController, mapPoint };
