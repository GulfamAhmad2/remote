'use strict';
/*
 * Rayeen Remote v1.1.0 - Server + Dashboard (worldwide / Render free cloud)
 * Node.js standard library only. No npm install, no downloads.
 * Admin password: ADMIN_PASSWORD env var on Render (survives restarts),
 * or first-run setup page for local use. Devices auto-register with a
 * permanent ID + device secret stored only on the device - there is no
 * enrollment key anywhere. On Render free tier the data file is ephemeral,
 * so devices simply re-register with the same ID after a restart.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { handleUpgrade } = require('./ws');
const { AdaptiveController } = require('./adaptive');

const VERSION = '1.1.0';
const PORT = parseInt(process.env.PORT || '8890', 10);
const DATA_DIR = process.env.RR_DATA_DIR || path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const ADAPT_COOLDOWN = parseInt(process.env.RR_ADAPT_COOLDOWN_MS || '2000', 10);
const ENV_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

// ---------- persistent store ----------
function randomId() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const part = () => Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join('');
  return 'RR-' + part() + '-' + part();
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function adminPasswordSet() {
  return !!ENV_ADMIN_PASSWORD || !!(store && store.adminHash);
}
function checkAdminPassword(password) {
  if (ENV_ADMIN_PASSWORD) {
    const a = crypto.createHash('sha256').update(String(password)).digest();
    const b = crypto.createHash('sha256').update(ENV_ADMIN_PASSWORD).digest();
    return crypto.timingSafeEqual(a, b);
  }
  if (!store.adminHash) return false;
  const candidate = hashPassword(String(password), store.adminSalt);
  return crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(store.adminHash, 'hex'));
}
function clientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}
// Login rate limit: 5 wrong attempts from one IP locks login for 5 minutes.
const loginFails = new Map(); // ip -> { count, lockedUntil }
function loginLocked(ip) {
  const rec = loginFails.get(ip);
  return !!(rec && rec.lockedUntil > Date.now());
}
function noteLoginFail(ip) {
  const rec = loginFails.get(ip) || { count: 0, lockedUntil: 0 };
  rec.count++;
  if (rec.count >= 5) { rec.lockedUntil = Date.now() + 5 * 60 * 1000; rec.count = 0; }
  loginFails.set(ip, rec);
}
let store;
function loadStore() {
  try {
    store = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) {
    store = null;
  }
  if (!store || typeof store !== 'object') {
    store = {
      adminSalt: null,
      adminHash: null,
      devices: {},   // deviceId -> record (includes secretHash, never sent to dashboard)
      removed: {},   // deviceId -> secretHash tombstone for deleted devices
      audit: []
    };
    saveStore();
  }
  if (!store.devices) store.devices = {};
  if (!store.removed) store.removed = {};
  if (!store.audit) store.audit = [];
  delete store.enrollmentKey; // v1.1.0: no enrollment key anywhere
}
let saveTimer = null;
function saveStore() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
function saveSoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; try { saveStore(); } catch (e) { log('save failed: ' + e.message); } }, 300);
}
function log(msg) {
  console.log('[' + new Date().toISOString() + '] ' + msg);
}
function audit(event, detail) {
  store.audit.push({ ts: new Date().toISOString(), event, detail: detail || '' });
  if (store.audit.length > 500) store.audit = store.audit.slice(-500);
  saveSoon();
  broadcastState();
}

// ---------- runtime state ----------
const hosts = new Map();    // deviceId -> WsConnection
const viewers = new Set();  // viewer WsConnections (dashboard)
const sessions = new Map(); // deviceId -> { viewer, controller, startedAt, frameSentAt:Map, bytesWindow }
const adminSessions = new Map(); // token -> expiry

function devicePublic(rec) {
  const online = hosts.has(rec.id);
  const sess = sessions.get(rec.id);
  return {
    id: rec.id, name: rec.name, type: rec.type, os: rec.os || '',
    ip: rec.ip || '', online, paused: !!rec.paused,
    inSession: !!sess, lastSeen: rec.lastSeen || null,
    screen: rec.screen || null,
    battery: rec.battery != null ? rec.battery : null,
    agentVersion: rec.agentVersion || '',
    enrolledAt: rec.enrolledAt || null
  };
}
function statePayload() {
  const devices = Object.values(store.devices).map(devicePublic)
    .sort((a, b) => (b.online - a.online) || String(a.name).localeCompare(String(b.name)));
  return {
    version: VERSION,
    needsSetup: !adminPasswordSet(),
    devices,
    stats: {
      total: devices.length,
      online: devices.filter(d => d.online).length,
      offline: devices.filter(d => !d.online).length,
      windows: devices.filter(d => d.type === 'windows').length,
      android: devices.filter(d => d.type === 'android').length
    },
    audit: store.audit.slice(-100).reverse()
  };
}
function broadcastState() {
  const msg = JSON.stringify({ type: 'state', state: statePayload() });
  for (const v of viewers) v.send(msg);
}

// ---------- http helpers ----------
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1024 * 1024) req.destroy(); });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function isAdmin(req) {
  const token = cookies(req).rr_session;
  if (!token) return false;
  const exp = adminSessions.get(token);
  if (!exp || exp < Date.now()) { adminSessions.delete(token); return false; }
  return true;
}
function startAdminSession(res, req) {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, Date.now() + 7 * 24 * 3600 * 1000);
  const https = req && (String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' || req.socket.encrypted);
  res.setHeader('Set-Cookie', 'rr_session=' + token + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800' + (https ? '; Secure' : ''));
}
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml' };

async function handleHttp(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  if (p === '/' || p === '/index.html') {
    const file = path.join(PUBLIC_DIR, 'index.html');
    fs.readFile(file, (err, data) => {
      if (err) { res.writeHead(500); res.end('Dashboard file missing'); return; }
      res.writeHead(200, { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-store' });
      res.end(data);
    });
    return;
  }
  if (p === '/api/health') return sendJson(res, 200, { ok: true, version: VERSION, needsSetup: !adminPasswordSet() });

  if (p === '/api/setup' && req.method === 'POST') {
    if (adminPasswordSet()) return sendJson(res, 400, { error: 'Admin password is already set. Log in instead.' });
    const body = await readBody(req);
    const password = String(body.password || '');
    if (password.length < 6) return sendJson(res, 400, { error: 'Password must be at least 6 characters.' });
    store.adminSalt = crypto.randomBytes(16).toString('hex');
    store.adminHash = hashPassword(password, store.adminSalt);
    saveStore();
    startAdminSession(res, req);
    audit('admin_setup', 'Admin password created (first run)');
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/login' && req.method === 'POST') {
    if (!adminPasswordSet()) return sendJson(res, 400, { error: 'First run: set the admin password first.' });
    const ip = clientIp(req);
    if (loginLocked(ip)) return sendJson(res, 429, { error: 'Too many wrong attempts. Wait 5 minutes and try again.' });
    const body = await readBody(req);
    if (!checkAdminPassword(String(body.password || ''))) {
      noteLoginFail(ip);
      audit('login_failed', 'Wrong admin password from ' + ip);
      return sendJson(res, 401, { error: 'Wrong password.' });
    }
    loginFails.delete(ip);
    startAdminSession(res, req);
    audit('login', 'Admin logged in from ' + ip);
    return sendJson(res, 200, { ok: true });
  }
  if (p === '/api/logout' && req.method === 'POST') {
    const token = cookies(req).rr_session;
    if (token) adminSessions.delete(token);
    res.setHeader('Set-Cookie', 'rr_session=; HttpOnly; Path=/; Max-Age=0');
    return sendJson(res, 200, { ok: true });
  }

  // Everything below needs admin login.
  if (p.startsWith('/api/')) {
    if (!isAdmin(req)) return sendJson(res, 401, { error: 'Not logged in.' });
    if (p === '/api/state') return sendJson(res, 200, statePayload());
    if (p === '/api/settings') return sendJson(res, 200, { version: VERSION, passwordFromEnv: !!ENV_ADMIN_PASSWORD });
    if (p === '/api/settings/password' && req.method === 'POST') {
      if (ENV_ADMIN_PASSWORD) {
        return sendJson(res, 400, { error: 'Password is set from the ADMIN_PASSWORD environment variable (Render dashboard > Environment). Change it there.' });
      }
      const body = await readBody(req);
      if (!checkAdminPassword(String(body.current || ''))) {
        return sendJson(res, 401, { error: 'Current password is wrong.' });
      }
      const next = String(body.next || '');
      if (next.length < 6) return sendJson(res, 400, { error: 'New password must be at least 6 characters.' });
      store.adminSalt = crypto.randomBytes(16).toString('hex');
      store.adminHash = hashPassword(next, store.adminSalt);
      saveStore();
      audit('password_changed', 'Admin password changed');
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/remove' && req.method === 'POST') {
      const body = await readBody(req);
      const rec = store.devices[body.deviceId];
      if (!rec) return sendJson(res, 404, { error: 'Device not found.' });
      endSession(rec.id, 'device removed');
      const host = hosts.get(rec.id);
      if (host) { host.sendJson({ type: 'removed' }); host.close(1000); hosts.delete(rec.id); }
      // Tombstone: the same device (same ID + secret) cannot silently
      // re-register after deletion. Reinstall / clear app data to return.
      store.removed[rec.id] = rec.secretHash || rec.tokenHash || '';
      delete store.devices[rec.id];
      saveStore();
      audit('device_removed', rec.name + ' (' + rec.id + ') removed from dashboard');
      return sendJson(res, 200, { ok: true });
    }
    return sendJson(res, 404, { error: 'Unknown API.' });
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
}

// ---------- sessions ----------
function endSession(deviceId, reason) {
  const sess = sessions.get(deviceId);
  if (!sess) return;
  sessions.delete(deviceId);
  const host = hosts.get(deviceId);
  if (host) host.sendJson({ type: 'session_stop', reason: reason || '' });
  const rec = store.devices[deviceId];
  audit('session_end', (rec ? rec.name : deviceId) + ' (' + deviceId + ')' + (reason ? ' - ' + reason : ''));
  broadcastState();
}
function sendQuality(deviceId) {
  const sess = sessions.get(deviceId);
  const host = hosts.get(deviceId);
  if (!sess || !host) return;
  const q = sess.controller.current();
  host.sendJson({ type: 'quality', mode: q.mode, scale: q.scale, quality: q.quality, fps: q.fps });
  if (sess.viewer.open) sess.viewer.sendJson({ type: 'quality', deviceId, mode: q.mode, scale: q.scale, quality: q.quality, fps: q.fps });
}

// ---------- host connections ----------
function handleHost(conn) {
  let deviceId = null;
  let helloDone = false;
  const helloTimer = setTimeout(() => { if (!helloDone) conn.close(1008); }, 10000);

  conn.on('message', (text) => {
    let msg;
    try { msg = JSON.parse(text); } catch (e) { return; }

    if (!helloDone) {
      if (msg.type !== 'hello') { conn.close(1008); return; }
      clearTimeout(helloTimer);
      const name = String(msg.name || 'Unnamed device').slice(0, 80);
      const type = msg.deviceType === 'android' ? 'android' : 'windows';
      // Auto-registration: host presents its permanent ID + a device secret
      // stored only on the device. No enrollment key, no setup fields.
      // (deviceToken accepted as the secret for v1.0.x hosts.)
      const deviceIdIn = String(msg.deviceId || '');
      const secret = String(msg.deviceSecret || msg.deviceToken || '');
      if (!/^RR-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(deviceIdIn) || secret.length < 32) {
        conn.sendJson({ type: 'error', error: 'Device identity missing. Update the host app to v1.1.0.' });
        audit('register_rejected', name + ' sent no valid device identity from ' + conn.remoteAddress);
        conn.close(1008);
        return;
      }
      const secretHash = crypto.createHash('sha256').update(secret).digest('hex');
      if (store.removed[deviceIdIn]) {
        conn.sendJson({ type: 'error', error: 'This device was removed from the dashboard.' });
        audit('register_rejected', name + ' (' + deviceIdIn + ') was removed from the dashboard');
        conn.close(1008);
        return;
      }
      let rec = store.devices[deviceIdIn] || null;
      if (rec) {
        const knownHash = rec.secretHash || rec.tokenHash || '';
        if (knownHash !== secretHash) {
          conn.sendJson({ type: 'error', error: 'Device identity does not match this ID.' });
          audit('register_rejected', name + ' (' + deviceIdIn + ') presented a wrong device secret from ' + conn.remoteAddress);
          conn.close(1008);
          return;
        }
        rec.secretHash = secretHash;
        delete rec.tokenHash;
      } else {
        rec = {
          id: deviceIdIn, name, type, secretHash,
          enrolledAt: new Date().toISOString()
        };
        store.devices[deviceIdIn] = rec;
        audit('device_enrolled', name + ' (' + deviceIdIn + ', ' + type + ') registered automatically');
      }
      // Same device reconnecting replaces the old socket.
      const old = hosts.get(rec.id);
      if (old && old !== conn) { endSession(rec.id, 'device reconnected'); old.close(1000); }

      rec.name = name; rec.type = type;
      rec.os = String(msg.os || '').slice(0, 120);
      rec.ip = conn.remoteAddress.replace(/^::ffff:/, '');
      rec.screen = msg.screen && msg.screen.w ? { w: msg.screen.w | 0, h: msg.screen.h | 0 } : rec.screen;
      rec.battery = msg.battery != null ? (msg.battery | 0) : rec.battery;
      rec.agentVersion = String(msg.agentVersion || '').slice(0, 20);
      rec.paused = !!msg.paused;
      rec.lastSeen = new Date().toISOString();
      saveSoon();
      deviceId = rec.id;
      helloDone = true;
      hosts.set(deviceId, conn);
      conn.sendJson({ type: 'welcome', deviceId, version: VERSION });
      log('Host online: ' + rec.name + ' (' + deviceId + ')');
      audit('device_online', rec.name + ' (' + deviceId + ')');
      broadcastState();
      return;
    }

    const rec = store.devices[deviceId];
    if (!rec) return;
    rec.lastSeen = new Date().toISOString();

    if (msg.type === 'heartbeat') {
      if (msg.battery != null) rec.battery = msg.battery | 0;
      if (msg.screen && msg.screen.w) rec.screen = { w: msg.screen.w | 0, h: msg.screen.h | 0 };
      if (msg.paused != null && !!msg.paused !== !!rec.paused) {
        rec.paused = !!msg.paused;
        if (rec.paused) endSession(deviceId, 'paused on host');
        broadcastState();
      }
      saveSoon();
      conn.sendJson({ type: 'heartbeat_ack', ts: Date.now() });
    } else if (msg.type === 'frame') {
      const sess = sessions.get(deviceId);
      if (!sess || !sess.viewer.open) return;
      sess.frameSentAt.set(msg.seq, Date.now());
      if (sess.frameSentAt.size > 60) {
        const first = sess.frameSentAt.keys().next().value;
        sess.frameSentAt.delete(first);
      }
      sess.bytesWindow.push({ ts: Date.now(), bytes: String(msg.jpeg || '').length * 0.75 });
      sess.viewer.sendJson({
        type: 'frame', deviceId, seq: msg.seq, w: msg.w, h: msg.h,
        scale: msg.scale, quality: msg.quality, fps: msg.fps,
        hostTs: msg.ts, jpeg: msg.jpeg
      });
    } else if (msg.type === 'screenshot' || msg.type === 'action_result' || msg.type === 'info') {
      const sess = sessions.get(deviceId);
      if (sess && sess.viewer.open) sess.viewer.sendJson(Object.assign({}, msg, { deviceId }));
      if (msg.type === 'action_result') {
        audit('host_action', rec.name + ' (' + deviceId + '): ' + String(msg.action || '') + ' -> ' + (msg.ok ? 'OK' : 'FAILED') + (msg.message ? ' (' + msg.message + ')' : ''));
      }
    }
  });

  conn.on('close', () => {
    clearTimeout(helloTimer);
    if (deviceId && hosts.get(deviceId) === conn) {
      hosts.delete(deviceId);
      endSession(deviceId, 'device went offline');
      const rec = store.devices[deviceId];
      if (rec) { rec.lastSeen = new Date().toISOString(); saveSoon(); }
      log('Host offline: ' + deviceId);
      audit('device_offline', (rec ? rec.name : deviceId) + ' (' + deviceId + ')');
      broadcastState();
    }
  });
}

// ---------- viewer (dashboard) connections ----------
function handleViewer(conn) {
  viewers.add(conn);
  conn.sendJson({ type: 'state', state: statePayload() });
  let myDevice = null;

  conn.on('message', (text) => {
    let msg;
    try { msg = JSON.parse(text); } catch (e) { return; }

    if (msg.type === 'ping') { conn.sendJson({ type: 'pong', ts: msg.ts, serverTs: Date.now() }); return; }

    if (msg.type === 'connect') {
      const rec = store.devices[msg.deviceId];
      if (!rec || !hosts.has(msg.deviceId)) {
        conn.sendJson({ type: 'error', error: 'Device is offline.' }); return;
      }
      if (rec.paused) {
        conn.sendJson({ type: 'error', error: 'Remote access is paused on that device.' }); return;
      }
      if (myDevice && myDevice !== msg.deviceId) endSession(myDevice, 'viewer switched device');
      const existing = sessions.get(msg.deviceId);
      if (existing && existing.viewer !== conn) {
        if (existing.viewer.open) existing.viewer.sendJson({ type: 'session_taken', deviceId: msg.deviceId });
        endSession(msg.deviceId, 'taken over by another dashboard');
      }
      const controller = new AdaptiveController({ cooldownMs: ADAPT_COOLDOWN });
      sessions.set(msg.deviceId, {
        viewer: conn, controller, startedAt: Date.now(),
        frameSentAt: new Map(), bytesWindow: []
      });
      myDevice = msg.deviceId;
      const q = controller.current();
      hosts.get(msg.deviceId).sendJson({
        type: 'session_start', mode: q.mode, scale: q.scale, quality: q.quality, fps: q.fps
      });
      conn.sendJson({ type: 'connected', deviceId: msg.deviceId, device: devicePublic(rec), quality: q });
      audit('session_start', 'Remote session started: ' + rec.name + ' (' + rec.id + ')');
      broadcastState();
      return;
    }

    const deviceId = msg.deviceId || myDevice;
    const sess = deviceId ? sessions.get(deviceId) : null;
    const host = deviceId ? hosts.get(deviceId) : null;
    const rec = deviceId ? store.devices[deviceId] : null;

    if (msg.type === 'disconnect') {
      if (deviceId) endSession(deviceId, 'viewer disconnected');
      if (myDevice === deviceId) myDevice = null;
      return;
    }
    if (!sess || sess.viewer !== conn || !host || !rec) return;

    if (msg.type === 'ack') {
      const sentAt = sess.frameSentAt.get(msg.seq);
      if (sentAt) {
        sess.frameSentAt.delete(msg.seq);
        const changed = sess.controller.onAck(Date.now() - sentAt);
        if (changed) {
          log('Adaptive ' + deviceId + ' -> scale ' + changed.scale + '% q' + changed.quality + ' fps ' + changed.fps);
          sendQuality(deviceId);
        }
      }
      // measured bandwidth over the last 3 seconds
      const cutoff = Date.now() - 3000;
      sess.bytesWindow = sess.bytesWindow.filter(b => b.ts > cutoff);
      const bytes = sess.bytesWindow.reduce((a, b) => a + b.bytes, 0);
      conn.sendJson({ type: 'stats', deviceId, kbps: Math.round(bytes / 3 / 1024), quality: sess.controller.current() });
    } else if (msg.type === 'input') {
      host.sendJson({ type: 'input', event: msg.event });
    } else if (msg.type === 'quality') {
      const q = sess.controller.setMode(String(msg.mode || 'auto'));
      if (q) {
        sendQuality(deviceId);
        audit('quality_changed', rec.name + ' (' + deviceId + ') quality mode: ' + q.mode);
      }
    } else if (msg.type === 'power') {
      const action = String(msg.action || '');
      if (!['lock', 'restart', 'shutdown'].includes(action)) return;
      host.sendJson({ type: 'power', action });
      audit('power', rec.name + ' (' + deviceId + '): ' + action + ' requested from dashboard');
    } else if (msg.type === 'clipboard') {
      host.sendJson({ type: 'clipboard', text: String(msg.text || '').slice(0, 10000) });
      audit('clipboard_sent', rec.name + ' (' + deviceId + '): clipboard text sent (' + String(msg.text || '').length + ' chars)');
    } else if (msg.type === 'screenshot') {
      host.sendJson({ type: 'screenshot_request' });
    } else if (msg.type === 'global_action') {
      const action = String(msg.action || '');
      if (!['back', 'home', 'recents', 'lock'].includes(action)) return;
      host.sendJson({ type: 'global_action', action });
      audit('global_action', rec.name + ' (' + deviceId + '): ' + action);
    }
  });

  conn.on('close', () => {
    viewers.delete(conn);
    if (myDevice) {
      const sess = sessions.get(myDevice);
      if (sess && sess.viewer === conn) endSession(myDevice, 'dashboard closed');
    }
  });
}

// ---------- boot ----------
loadStore();
const server = http.createServer((req, res) => {
  handleHttp(req, res).catch((e) => { log('HTTP error: ' + e.message); try { sendJson(res, 500, { error: 'Server error.' }); } catch (_) {} });
});
server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/ws/host') {
    handleUpgrade(req, socket, (conn) => handleHost(conn));
  } else if (url.pathname === '/ws/viewer') {
    if (!isAdmin(req)) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); socket.destroy(); return; }
    handleUpgrade(req, socket, (conn) => handleViewer(conn));
  } else {
    socket.destroy();
  }
});
// Keepalive pings so dead sockets are noticed.
setInterval(() => {
  const now = Date.now();
  for (const conn of hosts.values()) {
    if (now - conn.lastSeen > 70000) conn.close(1001); // dead connection
    else conn.ping();
  }
  for (const conn of viewers) {
    if (now - conn.lastSeen > 70000) conn.close(1001);
    else conn.ping();
  }
}, 25000);

server.listen(PORT, '0.0.0.0', () => {
  const nets = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(nets)) {
    for (const n of nets[name] || []) {
      if (n.family === 'IPv4' && !n.internal) ips.push(n.address);
    }
  }
  console.log('');
  console.log('  Rayeen Remote v' + VERSION + ' - Server + Dashboard');
  console.log('  ------------------------------------------------');
  console.log('  This computer : http://localhost:' + PORT);
  ips.forEach((ip) => console.log('  Same Wi-Fi/LAN: http://' + ip + ':' + PORT + '   <- use this on phone / other devices'));
  if (!adminPasswordSet()) {
    console.log('');
    console.log('  FIRST RUN: open the dashboard and set your admin password,');
    console.log('  or set the ADMIN_PASSWORD environment variable (Render).');
  }
  console.log('  Keep this window open. Press Ctrl+C to stop the server.');
  console.log('');
});
