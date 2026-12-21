import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { buildPacket } from '../src/packet.js';
import { PacketType } from '../src/constants.js';
import { randomU64Long } from '../src/proto.js';

const SERVER_ID = 4294967294;
const A = 4143451330;
const B = 2542698854;
const C = 726354590;
const NETWORK = 'unit-keepalive';
const DIGEST = 'b'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

class MemStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; }
  async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
  async put(k, v) { this.map.set(k, structuredClone(v)); }
  async delete(k) { this.map.delete(k); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(t) { this.alarmAt = t; }
}
class FakeState {
  constructor() { this.storage = new MemStorage(); this.sockets = new Set(); }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}
class FakeWs {
  constructor() { this.readyState = 1; this.sent = []; this.closed = null; this.attachment = null; }
  serializeAttachment(o) { this.attachment = JSON.stringify(o); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(b) { this.sent.push(Buffer.from(b)); }
  close(c, r) { this.readyState = 3; this.closed = { code: c, reason: r }; }
}

const ENV = {
  SERVER_PEER_ID: String(SERVER_ID),
  REQUIRE_SECURE_MODE: '0',
  LOG_LEVEL: 'error',
  PEER_IDLE_TIMEOUT_MS: '75000',
  SERVER_PING_IDLE_MS: '40000',
  HANDSHAKE_TIMEOUT_MS: '15000',
};

async function newRoom(state) {
  const room = new RelayRoom(state, ENV);
  await room._initPromise;
  await room._ensureAuditInit();
  return room;
}

function register(room, state, peerId) {
  const ws = new FakeWs();
  state.acceptWebSocket(ws);
  ws._serverSessionId = randomU64Long();
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  return ws;
}

function pingPacket(peerId) {
  return buildPacket(peerId, SERVER_ID, PacketType.Ping, new Uint8Array(40));
}

test('secure.6 idle: active ping devices survive DO rebuilds and stale secure.5 lastSeen is not kicked', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    let room = await newRoom(state);
    const wsA = register(room, state, A);
    const wsB = register(room, state, B);
    await room._flushState();
    // 复现 secure.5 现场：attachment 的 lastSeen 因 5s 节流在每次恢复被重置而长期未更新
    const metaA = JSON.parse(wsA.attachment);
    const metaB = JSON.parse(wsB.attachment);
    metaA.lastSeen = t0 - 120_000;
    metaB.lastSeen = t0 - 120_000;
    wsA.attachment = JSON.stringify(metaA);
    wsB.attachment = JSON.stringify(metaB);
    now = t0 + 5_000;

    // DO 重建：恢复时对陈旧 lastSeen 给一次探活宽限（而不是直接 idle timeout 踢掉）
    room = await newRoom(state);
    assert.equal(wsA.readyState, 1);
    assert.equal(wsB.readyState, 1);
    await room.alarm();
    assert.equal(wsA.readyState, 1, 'online A must not be idle-kicked after restore');
    assert.equal(wsB.readyState, 1, 'online B must not be idle-kicked after restore');
    assert.ok(room.pm.getPeer(GK, A));
    assert.ok(room.pm.getPeer(GK, B));

    // 10 分钟、每 25s 双方 Ping + 每 50s 模拟一次 DO 重建 + alarm；
    // 每次恢复后首条入站消息必须立即把 lastSeen 写入 attachment。
    let rebuilt = 0;
    for (let i = 0; i < 24; i++) {
      now += 25_000;
      await room.webSocketMessage(wsA, pingPacket(A));
      await room.webSocketMessage(wsB, pingPacket(B));
      const attA = JSON.parse(wsA.attachment);
      assert.equal(attA.lastSeen, now, `A lastSeen must persist on first message after restore (i=${i})`);
      if (i % 2 === 1) {
        room = await newRoom(state);
        rebuilt += 1;
        assert.equal(wsA.readyState, 1);
        assert.equal(wsB.readyState, 1);
      }
      await room.alarm();
      assert.equal(wsA.readyState, 1, `A must stay online (i=${i})`);
      assert.equal(wsB.readyState, 1, `B must stay online (i=${i})`);
      assert.ok(room.pm.getPeer(GK, A));
      assert.ok(room.pm.getPeer(GK, B));
    }
    assert.ok(rebuilt >= 10);
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 idle: dead half-open connection ping failures persist across DO rebuild and close after 5', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    let room = await newRoom(state);
    const ws = register(room, state, C);
    await room._flushState();
    const meta = JSON.parse(ws.attachment);
    meta.lastSeen = t0 - 120_000;
    ws.attachment = JSON.stringify(meta);
    now = t0 + 5_000;
    room = await newRoom(state);
    await room.alarm(); // 恢复宽限后立即发 Ping（pending=true 落盘）
    assert.equal(ws.readyState, 1);
    assert.equal(JSON.parse(ws.attachment).serverPingPending, true);
    // 死连接不回应：每次 alarm 前模拟 DO 重建，pending/failCount 必须从 attachment 恢复
    for (let i = 0; i < 6 && ws.readyState === 1; i++) {
      now += 15_000;
      room = await newRoom(state);
      await room.alarm();
    }
    assert.equal(ws.readyState, 3, 'half-open connection must be closed after 5 failed pings');
    assert.equal(ws.closed.reason, 'ping timeout');
    assert.equal(room.pm.getPeer(GK, C), undefined);
  } finally {
    Date.now = realNow;
  }
});
