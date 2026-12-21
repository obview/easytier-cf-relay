import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { PacketType, WS_CLOSE } from '../src/constants.js';

const SERVER_ID = 4294967294;
const NAS = 4143451330;
const NETWORK = 'unit-hs-restore';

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

function fakeSecure() {
  return {
    readMsg1() {
      return { peerId: NAS, networkName: NETWORK, clientEncryptionAlgorithm: 'aes-gcm' };
    },
    buildMsg2() { return new Uint8Array([0x4d, 0x53, 0x47, 0x32]); },
    finishMsg3() { throw new Error('msg3 must not be processed after DO rebuild'); },
    decryptPacket() { throw new Error('unexpected'); },
    encryptPacket(f) { return f; },
    exportState() { return '{}'; },
    free() {},
  };
}

function env(extra = {}) {
  return {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1',
    ALLOWED_NETWORKS: JSON.stringify([{ network_name: NETWORK, digest_hex: 'c'.repeat(64) }]),
    LOG_LEVEL: 'error',
    ...extra,
  };
}

async function makeRoom(state, extra = {}) {
  const room = new RelayRoom(state, env(extra));
  await room._initPromise;
  await room._ensureAuditInit();
  return room;
}

const MSG1 = buildPacket(NAS, SERVER_ID, PacketType.NoiseHandshakeMsg1, new Uint8Array(0));
const MSG3 = buildPacket(NAS, SERVER_ID, PacketType.NoiseHandshakeMsg3, new Uint8Array(0));

test('secure.6 handshake: msg1 persists half-handshake attachment; DO rebuild between msg1/msg3 actively closes zombie', async () => {
  const state = new FakeState();
  const room1 = await makeRoom(state);
  const ws = new FakeWs();
  room1._acceptSocket(ws, '', fakeSecure());
  const h1 = parseHeader(MSG1);
  await room1._handleSecureHandshake(ws, h1, MSG1);
  assert.equal(ws._securePhase, 'msg3');
  assert.equal(ws.sent.length, 1, 'msg2 sent');
  const att = JSON.parse(ws.attachment);
  assert.equal(att.secure, true);
  assert.equal(att.securePhase, 'msg3');
  assert.equal(att.secureState, null);
  assert.equal(att.securePendingPeerId, NAS);
  assert.equal(att.securePendingNetwork, NETWORK);

  // 模拟 DO 在 msg1 与 msg3 之间被驱逐重建：同一 sockets/storage 新建实例
  const room2 = await makeRoom(state);
  assert.equal(ws.readyState, 3, 'half-handshake socket must be actively closed on restore');
  assert.equal(ws.closed.code, WS_CLOSE.UNSUPPORTED);
  assert.equal(ws.closed.reason, 'secure handshake interrupted');
  assert.equal(ws._restoreClosed, true);
  assert.equal(room2.counters.secureAborted, 1);
  assert.equal(room2.pm.totalPeers(), 0, 'must not register zombie peer');
  // 重建瞬间缓冲的 msg3 必须被丢弃，不能再走旧明文握手路径/覆盖关闭原因
  await room2.webSocketMessage(ws, MSG3);
  assert.equal(ws.readyState, 3);
  assert.equal(ws.closed.reason, 'secure handshake interrupted');
  assert.equal(room2.pm.totalPeers(), 0);
  assert.equal(room2.counters.secureHandshakes || 0, 0);
  // 客户端重连（新连接）可正常重新开始 msg1：新 socket 仍能进入 msg3 阶段
  const ws2 = new FakeWs();
  room2._acceptSocket(ws2, '', fakeSecure());
  await room2._handleSecureHandshake(ws2, h1, MSG1);
  assert.equal(ws2.readyState, 1);
  assert.equal(ws2._securePhase, 'msg3');
});

test('secure.6 handshake: /__dev/rehydrate closes half-handshake socket and drops buffered msg3', async () => {
  const state = new FakeState();
  const room = await makeRoom(state);
  const ws = new FakeWs();
  room._acceptSocket(ws, '', fakeSecure());
  await room._handleSecureHandshake(ws, parseHeader(MSG1), MSG1);
  const res = await room._devForceRehydrate();
  assert.equal(res.ok, true);
  assert.equal(ws.readyState, 3);
  assert.equal(ws.closed.reason, 'secure handshake interrupted');
  assert.equal(ws._restoreClosed, true);
  await room.webSocketMessage(ws, MSG3);
  assert.equal(room.pm.totalPeers(), 0);
});
