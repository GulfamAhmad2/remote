'use strict';
// Minimal WebSocket (RFC 6455) server on Node stdlib only - no npm installs.
// Supports text messages, fragmentation reassembly, ping/pong, close,
// and large frames (screen JPEGs sent as base64 JSON).
const crypto = require('crypto');
const { EventEmitter } = require('events');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_PAYLOAD = 32 * 1024 * 1024; // 32 MB hard cap per message

class WsConnection extends EventEmitter {
  constructor(socket, req) {
    super();
    this.socket = socket;
    this.req = req;
    this.remoteAddress = (req.socket && req.socket.remoteAddress) || '';
    this.open = true;
    this.buffer = Buffer.alloc(0);
    this.fragments = [];
    this.fragmentOpcode = 0;
    this.lastSeen = Date.now();
    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('end', () => { try { socket.destroy(); } catch (e) {} this._closed(); });
    socket.on('close', () => this._closed());
    socket.on('error', () => this._closed());
  }
  _closed() {
    if (!this.open) return;
    this.open = false;
    this.emit('close');
  }
  _onData(chunk) {
    this.lastSeen = Date.now();
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const frame = this._parseFrame();
      if (!frame) break;
      if (frame.error) { this.close(1002); return; }
      this._handleFrame(frame);
      if (!this.open) return;
    }
  }
  _parseFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const fin = (buf[0] & 0x80) !== 0;
    const opcode = buf[0] & 0x0f;
    const masked = (buf[1] & 0x80) !== 0;
    let len = buf[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (buf.length < offset + 2) return null;
      len = buf.readUInt16BE(offset); offset += 2;
    } else if (len === 127) {
      if (buf.length < offset + 8) return null;
      const big = buf.readBigUInt64BE(offset); offset += 8;
      if (big > BigInt(MAX_PAYLOAD)) return { error: true };
      len = Number(big);
    }
    if (len > MAX_PAYLOAD) return { error: true };
    let mask = null;
    if (masked) {
      if (buf.length < offset + 4) return null;
      mask = buf.slice(offset, offset + 4); offset += 4;
    }
    if (buf.length < offset + len) return null;
    let payload = buf.slice(offset, offset + len);
    this.buffer = buf.slice(offset + len);
    if (mask) {
      const unmasked = Buffer.alloc(payload.length);
      for (let i = 0; i < payload.length; i++) unmasked[i] = payload[i] ^ mask[i % 4];
      payload = unmasked;
    }
    return { fin, opcode, payload };
  }
  _handleFrame(frame) {
    const { fin, opcode, payload } = frame;
    if (opcode === 0x8) { // close
      this._sendFrame(0x8, Buffer.alloc(0));
      try { this.socket.end(); } catch (e) {}
      this._closed();
      return;
    }
    if (opcode === 0x9) { this._sendFrame(0xA, payload); return; } // ping -> pong
    if (opcode === 0xA) { this.emit('pong'); return; }
    if (opcode === 0x1 || opcode === 0x2) {
      if (fin) { this.emit('message', payload.toString('utf8')); }
      else { this.fragments = [payload]; this.fragmentOpcode = opcode; }
      return;
    }
    if (opcode === 0x0) { // continuation
      this.fragments.push(payload);
      const total = this.fragments.reduce((a, b) => a + b.length, 0);
      if (total > MAX_PAYLOAD) { this.close(1009); return; }
      if (fin) {
        const full = Buffer.concat(this.fragments);
        this.fragments = [];
        this.emit('message', full.toString('utf8'));
      }
    }
  }
  _sendFrame(opcode, payload) {
    if (!this.open || this.socket.destroyed) return false;
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    header[0] = 0x80 | opcode;
    try {
      this.socket.write(Buffer.concat([header, payload]));
      return true;
    } catch (e) { return false; }
  }
  send(text) { return this._sendFrame(0x1, Buffer.from(text, 'utf8')); }
  sendJson(obj) { return this.send(JSON.stringify(obj)); }
  ping() { return this._sendFrame(0x9, Buffer.alloc(0)); }
  close(code) {
    if (!this.open) return;
    const payload = Buffer.alloc(2);
    payload.writeUInt16BE(code || 1000, 0);
    this._sendFrame(0x8, payload);
    try { this.socket.end(); } catch (e) {}
    this._closed();
  }
}

function handleUpgrade(req, socket, onConnection) {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  socket.setNoDelay(true);
  onConnection(new WsConnection(socket, req), req);
}

module.exports = { handleUpgrade, WsConnection };
