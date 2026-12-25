/**
 * 本地开发/验收用 Node 运行时垫片（不用于生产）。
 *
 * 本脚本在 Node 中加载未修改的业务代码 (
 * src/room.js + wasm/pkg)，用最小的 Durable Object/WebSocket 垫片暴露
 * 127.0.0.1:8787，行为与 Workers Hibernation API 对齐：
 * - state.acceptWebSocket / getWebSockets / serializeAttachment / deserializeAttachment；
 * - state.storage.get/put/delete/getAlarm/setAlarm（alarm 触发 room.alarm()）；
 * - 任意路径 WS 升级 -> RelayRoom._acceptSocket（Secure Mode 同上）；
 * - POST /__dev/rehydrate -> room._devForceRehydrate()（仅 DEV_FORCE_REHYDRATE=1）；
 * - GET /__dev/stats -> 当前连接数（本地验收用）。
 *
 * 运行：node --import ./tools/node_wasm_register.mjs tools/dev_server.mjs [log-file]
 */
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { WebSocketServer } from 'ws';
import { RelayRoom } from '../src/room.js';
import { createSecureSession } from '../src/wasm_secure.js';

function loadDevVars(path = '.dev.vars') {
  const env = {};
  let text = '';
  try { text = readFileSync(path, 'utf8'); } catch { return env; }
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    let v = line.slice(idx + 1);
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    env[k] = v;
  }
  return env;
}

class FakeStorage {
  constructor() {
    this.map = new Map();
    this.alarmAt = null;
    this._timer = null;
    this.onAlarm = null;
  }
  _clone(v) {
    try { return structuredClone(v); } catch { return JSON.parse(JSON.stringify(v)); }
  }
  async get(key) {
    if (!this.map.has(key)) return undefined;
    return this._clone(this.map.get(key));
  }
  async put(key, value) {
    this.map.set(key, this._clone(value));
  }
  async delete(key) { this.map.delete(key); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(ts) {
    this.alarmAt = Number(ts);
    if (this._timer) clearTimeout(this._timer);
    this._timer = null;
    if (this.alarmAt === null || !this.onAlarm) return;
    const delay = Math.max(0, this.alarmAt - Date.now());
    this._timer = setTimeout(async () => {
      this._timer = null;
      this.alarmAt = null;
      try { await this.onAlarm(); } catch (e) { console.error('[dev-server] alarm error', e); }
    }, delay);
    this._timer.unref?.();
  }
}

class CloudflareWS {
  constructor(raw, room, state) {
    this.raw = raw;
    this.room = room;
    this.state = state;
    this.attachment = null;
    this._chain = Promise.resolve();
    this._closed = false;
    raw.on('message', (data) => {
      const buf = new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
      this._chain = this._chain.then(() => room.webSocketMessage(this, buf)).catch((e) => {
        console.error('[dev-server] message handler error', e);
      });
    });
    raw.on('close', (code, reasonBuf) => {
      if (this._closed) return;
      this._closed = true;
      const reason = reasonBuf ? reasonBuf.toString() : '';
      state.sockets.delete(this);
      this._chain = this._chain.then(() => room.webSocketClose(this, code, reason, true)).catch(() => {});
    });
    raw.on('error', () => {
      this._chain = this._chain.then(() => room.webSocketError(this)).catch(() => {});
    });
  }
  get readyState() { return this.raw.readyState; }
  send(data) {
    if (this.raw.readyState !== 1) throw new Error('WebSocket is not open');
    const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    this.raw.send(buf, { binary: true });
  }
  close(code, reason) {
    try { this.raw.close(code, String(reason || '').slice(0, 120)); } catch { /* ignore */ }
  }
  serializeAttachment(obj) {
    const s = JSON.stringify(obj);
    if (Buffer.byteLength(s) > 16384) throw new Error('attachment exceeds 16384 bytes');
    this.attachment = s;
  }
  deserializeAttachment() {
    if (!this.attachment) return null;
    return JSON.parse(this.attachment);
  }
}

class FakeState {
  constructor() {
    this.storage = new FakeStorage();
    this.sockets = new Set();
  }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}

const host = process.env.DEV_HOST || '127.0.0.1';
const port = Number(process.env.DEV_PORT || 8787);
const env = loadDevVars(process.env.DEV_VARS || '.dev.vars');
const state = new FakeState();
const room = new RelayRoom(state, env);
state.storage.onAlarm = () => room.alarm();
await room._initPromise;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || `${host}:${port}`}`);
  const sendJson = (status, obj) => {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
  };
  if (url.pathname === '/health') return sendJson(200, { ok: true });
  if ((url.pathname === '/__dev/rehydrate'
      || url.pathname === '/__dev/evict'
      || url.pathname === '/__dev/secure-send'
      || url.pathname === '/__dev/route-push') && req.method === 'POST') {
    if (String(env.DEV_FORCE_REHYDRATE || '0') !== '1'
        || !['127.0.0.1', 'localhost', '::1', '[::1]'].includes(url.hostname)) {
      return sendJson(404, { ok: false, error: 'not found' });
    }
    if (url.pathname === '/__dev/rehydrate') {
      return sendJson(200, await room._devForceRehydrate());
    }
    if (url.pathname === '/__dev/evict') {
      return sendJson(200, await room._devForceEvict());
    }
    if (url.pathname === '/__dev/secure-send') {
      const body = await new Promise((resolve) => {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => resolve(raw));
      });
      let parsed = {};
      try { parsed = JSON.parse(raw || '{}'); } catch { parsed = {}; }
      room._devPauseSecureSend = parsed.paused === true;
      room.log.info(`dev secure send paused=${room._devPauseSecureSend}`);
      return sendJson(200, { ok: true, paused: room._devPauseSecureSend });
    }
    let pushed = 0;
    for (const ws of state.getWebSockets()) {
      if (ws._peerId != null && ws._groupKey && ws._securePhase === 'ready') {
        room._pushRoute(ws, true);
        pushed += 1;
      }
    }
    return sendJson(200, { ok: true, pushed });
  }
  if (url.pathname === '/__dev/stats' && req.method === 'GET') {
    const sockets = state.getWebSockets();
    return sendJson(200, {
      ok: true,
      sockets: sockets.length,
      ready: sockets.filter((ws) => ws._securePhase === 'ready').length,
    });
  }
  res.writeHead(404, { 'content-type': 'text/plain' });
  res.end('Not found');
});

const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, `http://${req.headers.host || `${host}:${port}`}`);
  if (['/health', '/__dev/rehydrate', '/__dev/evict', '/__dev/secure-send', '/__dev/route-push', '/__dev/stats'].includes(url.pathname)) {
    socket.destroy();
    return;
  }
  // Secure Mode 配置校验（与 room.fetch 相同的 fail-closed 语义）
  let secureSession = null;
  if (room.config.requireSecureMode) {
    if (!room.config.localPrivateKey || !room.config.localPublicKey) {
      socket.write('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n');
      socket.destroy();
      return;
    }
    try {
      secureSession = createSecureSession(
        room.config.localPrivateKey, room.config.localPublicKey, room.config.serverPeerId
      );
    } catch (e) {
      console.error(`[dev-server] secure init failed: ${e && e.message ? e.message : e}`);
      socket.write('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n');
      socket.destroy();
      return;
    }
  }
  wss.handleUpgrade(req, socket, head, (raw) => {
    const fake = new CloudflareWS(raw, room, state);
    const ip = (req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '').toString();
    room._acceptSocket(fake, ip, secureSession);
  });
});

server.listen(port, host, () => {
  console.log(`[dev-server] listening on http://${host}:${port} (RelayRoom + wasm, Node shim)`);
});
process.on('SIGTERM', () => { server.close(); process.exit(0); });
process.on('SIGINT', () => { server.close(); process.exit(0); });
