'use strict';
/*
 * Remote v1.3.1 - Server + Dashboard (worldwide / Render free cloud)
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

const VERSION = '1.3.1';
const PORT = parseInt(process.env.PORT || '8890', 10);
const DATA_DIR = process.env.RR_DATA_DIR || path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const ADAPT_COOLDOWN = parseInt(process.env.RR_ADAPT_COOLDOWN_MS || '2000', 10);
const ENV_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
// v1.3.1 limits / session resume
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;      // reject file_upload_start above this
const MAX_CHUNK_DATA_CHARS = 256 * 1024;        // base64 chars per file chunk (64KB raw ~= 87K chars)
const SESSION_RESUME_MS = parseInt(process.env.RR_SESSION_RESUME_MS || String(10 * 60 * 1000), 10);
const CAPABILITY_KEYS = ['screen', 'control', 'files', 'cameraFront', 'cameraBack', 'mic', 'allFiles'];
// Viewer -> host relay types. Relayed verbatim + stamped deviceId,
// only while that viewer has an active session with the device.
const VIEWER_RELAY_TYPES = new Set([
  'file_list', 'file_download', 'file_upload_start', 'file_upload_chunk',
  'file_upload_end', 'file_mkdir', 'file_rename', 'file_delete',
  'camera_start', 'camera_stop', 'mic_start', 'mic_stop',
  'unlock_pin', 'unlock_password', 'wake_screen'
]);
// Host -> viewer relay types. Relayed verbatim + stamped deviceId.
const HOST_RELAY_TYPES = new Set([
  'file_list_result', 'file_download_start', 'file_download_chunk',
  'file_download_end', 'file_result', 'camera_frame', 'mic_chunk',
  'lock_state', 'capability_update'
]);

function sanitizeCapabilities(input) {
  if (!input || typeof input !== 'object') return null;
  const out = {};
  for (const k of CAPABILITY_KEYS) out[k] = !!input[k];
  return out;
}
function sanitizePermissions(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const out = {};
  for (const k of Object.keys(input).slice(0, 40)) {
    const v = input[k];
    if (typeof v === 'boolean') out[String(k).slice(0, 60)] = v;
    else if (typeof v === 'string') out[String(k).slice(0, 60)] = v.slice(0, 120);
  }
  return out;
}

// ---------- Connect Key (v1.3.1) ----------
// Short key shown on the device screen next to its ID. Derived from the
// SHA-256 of the device secret, so the host (knows the secret) and the
// server (stores only the secret hash, including for removed devices)
// compute the same key. The raw secret and the key are never sent to the
// dashboard, logged, or audited.
const CONNECT_KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function connectKeyForSecretHash(secretHash) {
  if (!secretHash) return '';
  const digest = crypto.createHash('sha256')
    .update('remote-connect-key-v1:' + String(secretHash)).digest();
  let key = '';
  for (let i = 0; i < 8; i++) key += CONNECT_KEY_ALPHABET[digest[i] % CONNECT_KEY_ALPHABET.length];
  return key.slice(0, 4) + '-' + key.slice(4);
}
function normalizeConnectKey(value) {
  return String(value || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function connectKeyMatches(secretHash, supplied) {
  const expected = normalizeConnectKey(connectKeyForSecretHash(secretHash));
  const given = normalizeConnectKey(supplied);
  if (!expected || given.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(given));
}
// Removed-device tombstones used to be a bare secretHash string; v1.3.1
// keeps name/type/dates too so the dashboard can list removed devices and
// add them back with ID + Connect Key. Normalise old records on load/use.
function normalizeRemovedRecord(id, value) {
  if (!value) return null;
  if (typeof value === 'string') {
    return { id, secretHash: value, name: 'Removed device', type: 'windows',
      removedAt: null, lastAttemptAt: null };
  }
  if (typeof value === 'object') {
    return {
      id,
      secretHash: value.secretHash || value.tokenHash || '',
      name: String(value.name || 'Removed device').slice(0, 80),
      type: value.type === 'android' ? 'android' : 'windows',
      os: String(value.os || '').slice(0, 120),
      screen: value.screen && value.screen.w ? { w: value.screen.w | 0, h: value.screen.h | 0 } : null,
      battery: value.battery != null ? (value.battery | 0) : null,
      agentVersion: String(value.agentVersion || '').slice(0, 20),
      capabilities: value.capabilities || null,
      permissions: value.permissions || null,
      enrolledAt: value.enrolledAt || null,
      lastSeen: value.lastSeen || null,
      removedAt: value.removedAt || null,
      lastAttemptAt: value.lastAttemptAt || null,
      lastAuditAt: value.lastAuditAt || null
    };
  }
  return null;
}
function removedPublic(rec) {
  // Never expose secretHash (or anything the Connect Key derives from).
  return {
    id: rec.id, name: rec.name, type: rec.type, os: rec.os || '',
    removedAt: rec.removedAt || null,
    lastAttemptAt: rec.lastAttemptAt || null,
    lastSeen: rec.lastSeen || null
  };
}
// Add-back key attempts: 5 wrong tries for one IP+device locks for 5 min.
const addKeyFails = new Map(); // ip|deviceId -> { count, lockedUntil }
function addKeyLocked(key) {
  const rec = addKeyFails.get(key);
  return !!(rec && rec.lockedUntil > Date.now());
}
function noteAddKeyFail(key) {
  const rec = addKeyFails.get(key) || { count: 0, lockedUntil: 0 };
  rec.count++;
  if (rec.count >= 5) { rec.lockedUntil = Date.now() + 5 * 60 * 1000; rec.count = 0; }
  addKeyFails.set(key, rec);
}

// Apply capabilities/locked/permissions from hello, heartbeat or
// capability_update. Returns true when anything visible changed.
// Missing fields keep the previous value; old hosts that never send them
// keep capabilities=null, which the dashboard treats as "feature hidden"
// (screen/control assumed, files/camera/mic hidden).
function applyDeviceMeta(rec, msg) {
  let changed = false;
  if (msg.capabilities != null) {
    const caps = sanitizeCapabilities(msg.capabilities);
    if (caps && JSON.stringify(caps) !== JSON.stringify(rec.capabilities || null)) {
      rec.capabilities = caps; changed = true;
    }
  }
  if (msg.permissions != null) {
    const perms = sanitizePermissions(msg.permissions);
    if (perms && JSON.stringify(perms) !== JSON.stringify(rec.permissions || null)) {
      rec.permissions = perms; changed = true;
    }
  }
  if (msg.locked != null && !!msg.locked !== !!rec.locked) {
    rec.locked = !!msg.locked; changed = true;
  }
  return changed;
}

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
  for (const id of Object.keys(store.removed)) {
    const rec = normalizeRemovedRecord(id, store.removed[id]);
    if (rec && rec.secretHash) store.removed[id] = rec; else delete store.removed[id];
  }
  if (!store.audit) store.audit = [];
  delete store.enrollmentKey; // no enrollment key anywhere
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
const sessions = new Map(); // deviceId -> { viewer, controller, startedAt, frameSentAt:Map, bytesWindow, pending, pendingTimer }
const adminSessions = new Map(); // token -> expiry

function devicePublic(rec) {
  const online = hosts.has(rec.id);
  const sess = sessions.get(rec.id);
  return {
    id: rec.id, name: rec.name, type: rec.type, os: rec.os || '',
    ip: rec.ip || '', online, paused: !!rec.paused,
    inSession: !!sess, sessionPending: !!(sess && sess.pending),
    capabilities: rec.capabilities || null,
    locked: !!rec.locked,
    permissions: rec.permissions || null,
    lastSeen: rec.lastSeen || null,
    screen: rec.screen || null,
    battery: rec.battery != null ? rec.battery : null,
    agentVersion: rec.agentVersion || '',
    enrolledAt: rec.enrolledAt || null
  };
}
function statePayload() {
  const devices = Object.values(store.devices).map(devicePublic)
    .sort((a, b) => (b.online - a.online) || String(a.name).localeCompare(String(b.name)));
  const removedDevices = Object.values(store.removed)
    .map(removedPublic)
    .sort((a, b) => String(b.removedAt || '').localeCompare(String(a.removedAt || '')));
  return {
    version: VERSION,
    needsSetup: !adminPasswordSet(),
    devices,
    removedDevices,
    stats: {
      total: devices.length,
      online: devices.filter(d => d.online).length,
      offline: devices.filter(d => !d.online).length,
      windows: devices.filter(d => d.type === 'windows').length,
      android: devices.filter(d => d.type === 'android').length,
      removed: removedDevices.length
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
  if (p === '/viewer-math.js') {
    fs.readFile(path.join(PUBLIC_DIR, 'viewer-math.js'), (err, data) => {
      if (err) { res.writeHead(404); res.end('Not found'); return; }
      res.writeHead(200, { 'Content-Type': MIME['.js'], 'Cache-Control': 'no-store' });
      res.end(data);
    });
    return;
  }
  if (p === '/favicon.png' || p === '/favicon.ico') {
    fs.readFile(path.join(PUBLIC_DIR, 'favicon.png'), (err, data) => {
      if (err) { res.writeHead(404); res.end('Not found'); return; }
      res.writeHead(200, { 'Content-Type': MIME['.png'], 'Cache-Control': 'public, max-age=86400' });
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
      if (host) {
        host.sendJson({ type: 'removed',
          error: 'Removed from dashboard - waiting to be added' });
        host.close(1000); hosts.delete(rec.id);
      }
      // Tombstone: the same device (same ID + secret) cannot silently
      // re-register after deletion. It can be added back from the
      // dashboard with its ID + Connect Key (shown on the device screen);
      // the host keeps retrying, so it reconnects by itself after that.
      store.removed[rec.id] = normalizeRemovedRecord(rec.id, {
        secretHash: rec.secretHash || rec.tokenHash || '',
        name: rec.name, type: rec.type, os: rec.os || '',
        screen: rec.screen || null, battery: rec.battery,
        agentVersion: rec.agentVersion || '',
        capabilities: rec.capabilities || null,
        permissions: rec.permissions || null,
        enrolledAt: rec.enrolledAt || null,
        lastSeen: rec.lastSeen || null,
        removedAt: new Date().toISOString(),
        lastAttemptAt: null, lastAuditAt: null
      });
      delete store.devices[rec.id];
      saveStore();
      audit('device_removed', rec.name + ' (' + rec.id + ') removed from dashboard');
      return sendJson(res, 200, { ok: true });
    }
    if (p === '/api/devices/add' && req.method === 'POST') {
      // Add a removed device back with the ID + Connect Key from its
      // screen. Admin login required (checked above). The key is verified
      // against the stored secret hash and is never logged or audited.
      const body = await readBody(req);
      const deviceId = String(body.deviceId || '').trim().toUpperCase();
      const suppliedKey = String(body.connectKey || '');
      const failKey = clientIp(req) + '|' + deviceId;
      const genericError = 'Device not found - check the ID and key on the device screen.';
      if (addKeyLocked(failKey)) {
        return sendJson(res, 429, { error: 'Too many wrong attempts. Wait 5 minutes and try again.' });
      }
      const fail = () => {
        noteAddKeyFail(failKey);
        audit('device_add_failed', 'Add device failed for ' + (deviceId || '(no ID)'));
        return sendJson(res, 404, { error: genericError });
      };
      if (!/^RR-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(deviceId)) return fail();
      const existing = store.devices[deviceId];
      if (existing) {
        if (!connectKeyMatches(existing.secretHash || existing.tokenHash || '', suppliedKey)) return fail();
        addKeyFails.delete(failKey);
        return sendJson(res, 200, { ok: true, alreadyAdded: true,
          device: devicePublic(existing) });
      }
      const removedRec = normalizeRemovedRecord(deviceId, store.removed[deviceId]);
      if (!removedRec || !removedRec.secretHash) return fail();
      if (!connectKeyMatches(removedRec.secretHash, suppliedKey)) return fail();
      addKeyFails.delete(failKey);
      delete store.removed[deviceId];
      // Restore an offline placeholder right away; the host is retrying
      // registration and will come Online by itself within a minute.
      const restored = {
        id: deviceId, name: removedRec.name, type: removedRec.type,
        secretHash: removedRec.secretHash,
        os: removedRec.os || '', ip: '',
        screen: removedRec.screen || null,
        battery: removedRec.battery,
        agentVersion: removedRec.agentVersion || '',
        capabilities: removedRec.capabilities || null,
        permissions: removedRec.permissions || null,
        locked: false, paused: false,
        enrolledAt: removedRec.enrolledAt || new Date().toISOString(),
        lastSeen: removedRec.lastSeen || removedRec.removedAt || null
      };
      store.devices[deviceId] = restored;
      saveStore();
      audit('device_added_back', restored.name + ' (' + deviceId + ') added back with Connect Key');
      broadcastState();
      return sendJson(res, 200, { ok: true, alreadyAdded: false,
        device: devicePublic(restored) });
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
  if (sess.pendingTimer) { clearTimeout(sess.pendingTimer); sess.pendingTimer = null; }
  sessions.delete(deviceId);
  const host = hosts.get(deviceId);
  if (host) host.sendJson({ type: 'session_stop', reason: reason || '' });
  const rec = store.devices[deviceId];
  audit('session_end', (rec ? rec.name : deviceId) + ' (' + deviceId + ')' + (reason ? ' - ' + reason : ''));
  broadcastState();
}
// Host dropped mid-session: keep the session pending so it resumes
// automatically when the same device reconnects. Viewer disconnect (or the
// resume timeout) ends it for real.
function markSessionPending(deviceId, silent) {
  const sess = sessions.get(deviceId);
  if (!sess || sess.pending) return;
  if (!sess.viewer.open) { endSession(deviceId, 'dashboard closed'); return; }
  sess.pending = true;
  sess.pendingSince = Date.now();
  if (!silent) sess.viewer.sendJson({ type: 'host_away', deviceId });
  if (sess.pendingTimer) clearTimeout(sess.pendingTimer);
  sess.pendingTimer = setTimeout(() => {
    const s = sessions.get(deviceId);
    if (s && s.pending) {
      if (s.viewer.open) s.viewer.sendJson({ type: 'error', deviceId, error: 'Device did not reconnect in time. Session ended.' });
      endSession(deviceId, 'device did not reconnect in time');
    }
  }, SESSION_RESUME_MS);
  if (sess.pendingTimer.unref) sess.pendingTimer.unref();
  broadcastState();
}
// Same device reconnected (hello, same ID + secret) with a pending session:
// restart streaming on the host and tell the viewer it is back.
function resumeSessionIfPending(deviceId) {
  const sess = sessions.get(deviceId);
  const host = hosts.get(deviceId);
  const rec = store.devices[deviceId];
  if (!sess || !host || !rec) return false;
  if (rec.paused) { endSession(deviceId, 'paused on host'); return false; }
  if (!sess.viewer.open) { endSession(deviceId, 'dashboard closed'); return false; }
  const wasPending = !!sess.pending;
  if (sess.pendingTimer) { clearTimeout(sess.pendingTimer); sess.pendingTimer = null; }
  sess.pending = false;
  sess.pendingSince = null;
  const q = sess.controller.current();
  host.sendJson({ type: 'session_start', mode: q.mode, scale: q.scale, quality: q.quality, fps: q.fps, resumed: wasPending });
  if (wasPending) {
    sess.viewer.sendJson({ type: 'host_back', deviceId, device: devicePublic(rec), quality: q });
    audit('session_resumed', 'Remote session resumed after reconnect: ' + rec.name + ' (' + deviceId + ')');
  }
  broadcastState();
  return wasPending;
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
        conn.sendJson({ type: 'error', error: 'Device identity missing. Update the host app to v1.3.1.' });
        audit('register_rejected', name + ' sent no valid device identity from ' + conn.remoteAddress);
        conn.close(1008);
        return;
      }
      const secretHash = crypto.createHash('sha256').update(secret).digest('hex');
      const removedRec = normalizeRemovedRecord(deviceIdIn, store.removed[deviceIdIn]);
      if (removedRec) {
        if (removedRec.secretHash !== secretHash) {
          conn.sendJson({ type: 'error', error: 'Device identity does not match this ID.' });
          audit('register_rejected', name + ' (' + deviceIdIn + ') presented a wrong device secret from ' + conn.remoteAddress);
          conn.close(1008);
          return;
        }
        // Correct device, but removed: stay out until the admin adds it
        // back with ID + Connect Key. The host retries periodically, so
        // re-adding takes effect without touching the device. Audit at
        // most once per 10 minutes so retries do not flood the log.
        removedRec.name = name;
        removedRec.type = type;
        removedRec.lastAttemptAt = new Date().toISOString();
        store.removed[deviceIdIn] = removedRec;
        const lastAudit = removedRec.lastAuditAt ? Date.parse(removedRec.lastAuditAt) : 0;
        if (Date.now() - lastAudit > 10 * 60 * 1000) {
          removedRec.lastAuditAt = new Date().toISOString();
          saveSoon();
          audit('register_rejected', name + ' (' + deviceIdIn + ') was removed from the dashboard');
        } else {
          saveSoon();
          broadcastState();
        }
        conn.sendJson({ type: 'removed',
          error: 'Removed from dashboard - waiting to be added' });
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
      // Same device reconnecting replaces the old socket. An active viewer
      // session is kept (marked pending) and resumed below, not ended.
      const old = hosts.get(rec.id);
      if (old && old !== conn) { markSessionPending(rec.id, true); old.close(1000); }

      rec.name = name; rec.type = type;
      rec.os = String(msg.os || '').slice(0, 120);
      rec.ip = conn.remoteAddress.replace(/^::ffff:/, '');
      rec.screen = msg.screen && msg.screen.w ? { w: msg.screen.w | 0, h: msg.screen.h | 0 } : rec.screen;
      rec.battery = msg.battery != null ? (msg.battery | 0) : rec.battery;
      rec.agentVersion = String(msg.agentVersion || '').slice(0, 20);
      rec.paused = !!msg.paused;
      applyDeviceMeta(rec, msg);
      rec.lastSeen = new Date().toISOString();
      saveSoon();
      deviceId = rec.id;
      helloDone = true;
      hosts.set(deviceId, conn);
      conn.sendJson({ type: 'welcome', deviceId, version: VERSION });
      log('Host online: ' + rec.name + ' (' + deviceId + ')');
      audit('device_online', rec.name + ' (' + deviceId + ')');
      broadcastState();
      resumeSessionIfPending(deviceId);
      return;
    }

    const rec = store.devices[deviceId];
    if (!rec) return;
    rec.lastSeen = new Date().toISOString();

    if (msg.type === 'heartbeat') {
      if (msg.battery != null) rec.battery = msg.battery | 0;
      if (msg.screen && msg.screen.w) rec.screen = { w: msg.screen.w | 0, h: msg.screen.h | 0 };
      let changed = applyDeviceMeta(rec, msg);
      if (msg.paused != null && !!msg.paused !== !!rec.paused) {
        rec.paused = !!msg.paused;
        if (rec.paused) endSession(deviceId, 'paused on host');
        changed = true;
      }
      if (changed) broadcastState();
      saveSoon();
      conn.sendJson({ type: 'heartbeat_ack', ts: Date.now() });
    } else if (HOST_RELAY_TYPES.has(msg.type)) {
      // v1.3.1 host -> viewer relay. Chunk size cap protects the viewer
      // and this server; file contents are never logged or audited.
      const dataCap = msg.type === 'file_download_chunk' ? MAX_CHUNK_DATA_CHARS : MAX_CHUNK_DATA_CHARS * 4;
      if ((msg.type === 'file_download_chunk' || msg.type === 'camera_frame' || msg.type === 'mic_chunk') &&
          typeof msg.data === 'string' && msg.data.length > dataCap) {
        log('Dropped oversized ' + msg.type + ' from ' + deviceId);
        return;
      }
      const metaChanged = applyDeviceMeta(rec, msg);
      if (metaChanged) { saveSoon(); broadcastState(); }
      const sess = sessions.get(deviceId);
      if (sess && sess.viewer.open) sess.viewer.sendJson(Object.assign({}, msg, { deviceId }));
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
      // Keep an active viewer session pending for automatic resume.
      markSessionPending(deviceId);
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
      if (existing && existing.pendingTimer) { clearTimeout(existing.pendingTimer); existing.pendingTimer = null; }
      if (existing && existing.viewer !== conn) {
        if (existing.viewer.open) existing.viewer.sendJson({ type: 'session_taken', deviceId: msg.deviceId });
        endSession(msg.deviceId, 'taken over by another dashboard');
      }
      const controller = new AdaptiveController({ cooldownMs: ADAPT_COOLDOWN });
      sessions.set(msg.deviceId, {
        viewer: conn, controller, startedAt: Date.now(),
        frameSentAt: new Map(), bytesWindow: [],
        pending: false, pendingTimer: null, pendingSince: null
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

    // v1.3.1 viewer -> host relay (files / camera / mic / unlock / wake).
    // Only with an active session owned by this viewer. PIN/password values
    // are relayed once and NEVER stored, logged or audited.
    if (VIEWER_RELAY_TYPES.has(msg.type)) {
      if (!sess || sess.viewer !== conn || !rec) return;
      const fileError = (error, action) => conn.sendJson({
        type: 'file_result', deviceId, reqId: msg.reqId, ok: false, error, action: action || msg.type
      });
      if (!host) {
        if (msg.type.indexOf('file_') === 0) fileError('Device is offline. Wait for it to reconnect.');
        else conn.sendJson({ type: 'error', deviceId, error: 'Device is offline. Wait for it to reconnect.' });
        return;
      }
      if (msg.type === 'file_upload_start' && Number(msg.size) > MAX_UPLOAD_BYTES) {
        fileError('File is too large. Maximum upload size is 50 MB.', 'upload');
        audit('file_upload_rejected', rec.name + ' (' + deviceId + '): upload over 50 MB rejected (' + String(msg.name || '').slice(0, 120) + ')');
        return;
      }
      if (msg.type === 'file_upload_chunk' && typeof msg.data === 'string' && msg.data.length > MAX_CHUNK_DATA_CHARS) {
        fileError('Upload chunk too large.', 'upload');
        return;
      }
      if (msg.type === 'camera_start' && msg.facing !== 'front' && msg.facing !== 'back') return;
      host.sendJson(Object.assign({}, msg, { deviceId }));
      // Audit trail: paths are fine, file contents and secrets never are.
      const where = rec.name + ' (' + deviceId + ')';
      if (msg.type === 'file_download') audit('file_download', where + ': download ' + String(msg.path || '').slice(0, 300));
      else if (msg.type === 'file_upload_start') audit('file_upload', where + ': upload ' + String(msg.name || '').slice(0, 120) + ' (' + (Number(msg.size) || 0) + ' bytes) to ' + String(msg.path || '').slice(0, 300));
      else if (msg.type === 'file_delete') audit('file_delete', where + ': delete ' + String(msg.path || '').slice(0, 300));
      else if (msg.type === 'file_mkdir') audit('file_mkdir', where + ': new folder ' + String(msg.name || '').slice(0, 120) + ' in ' + String(msg.path || '').slice(0, 300));
      else if (msg.type === 'file_rename') audit('file_rename', where + ': rename ' + String(msg.path || '').slice(0, 300) + ' to ' + String(msg.newName || '').slice(0, 120));
      else if (msg.type === 'unlock_pin' || msg.type === 'unlock_password') audit('unlock_attempted', where + ': unlock attempted');
      else if (msg.type === 'wake_screen') audit('wake_screen', where + ': wake screen requested');
      else if (msg.type === 'camera_start') audit('camera_start', where + ': camera started (' + msg.facing + ')');
      else if (msg.type === 'camera_stop') audit('camera_stop', where + ': camera stopped');
      else if (msg.type === 'mic_start') audit('mic_start', where + ': microphone started');
      else if (msg.type === 'mic_stop') audit('mic_stop', where + ': microphone stopped');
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
  console.log('  Remote v' + VERSION + ' - Server + Dashboard');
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
