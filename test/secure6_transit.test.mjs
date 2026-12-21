import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { PacketType, HeaderFlags } from '../src/constants.js';
import { randomU64Long } from '../src/proto.js';

const SERVER_ID = 4294967294;
const A = 4143451330; // NAS：直接连接中继
const B = 2542698854; // K70：转发 A 的包
const C = 2094273272; // ThinkBook：目标在线成员
const D = 776655443;  // 离线/未知成员
const X = 999999;
const NETWORK = 'unit-transit';
const DIGEST = 'a'.repeat(64);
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

function makeFakeSecure() {
  return {
    decryptPacket() { throw new Error('transit must not decrypt'); },
    encryptPacket(frame) { return frame; },
    exportState() { return '{}'; },
    free() {},
  };
}

async function makeRoom() {
  const state = new FakeState();
  const room = new RelayRoom(state, {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    LOG_LEVEL: 'error',
  });
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

function register(room, state, peerId, { secure = true } = {}) {
  const ws = new FakeWs();
  state.acceptWebSocket(ws);
  ws._serverSessionId = randomU64Long();
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  if (secure) {
    ws._secure = makeFakeSecure();
    ws._securePhase = 'ready';
    ws._secureState = '{}';
  }
  return ws;
}

function transitPacket(from, to, type, payload, flags = 0) {
  return buildPacket(from, to, type, payload, { flags, forwardCounter: 1 });
}

test('secure.6 transit: legal multi-hop forward from known online member via another member is forwarded unchanged', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, A);
  const wsB = register(room, state, B);
  const wsC = register(room, state, C);
  // A/C 的 RoutePeerInfo（真实成员条目 version>0）
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'nas' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'thinkbook' }, null, 'direct');

  // 线上 34 条被误丢类型：RelayHandshakeAck (21)
  const payload21 = new Uint8Array([1, 2, 3, 4, 5]);
  const frames = [
    { zc: transitPacket(A, C, 21, payload21), type: 21, flags: 0 },
    // 端到端 ENCRYPTED RPC / 数据面也必须原样透传（不解密、不改密文/标志）
    { zc: transitPacket(A, C, PacketType.RpcReq, new Uint8Array([9, 8, 7, 6]), HeaderFlags.ENCRYPTED), type: 8, flags: HeaderFlags.ENCRYPTED },
    { zc: transitPacket(A, C, PacketType.Data, new Uint8Array([0xaa, 0xbb, 0xcc]), HeaderFlags.ENCRYPTED), type: 1, flags: HeaderFlags.ENCRYPTED },
  ];
  for (const { zc, type, flags } of frames) {
    wsC.sent.length = 0;
    const before = room.counters.forgeries;
    await room._handleSecureMessage(wsB, parseHeader(zc), zc);
    assert.equal(room.counters.forgeries, before, `type=${type} must not count forgery`);
    assert.equal(room.counters.secureForgedTransit, 0);
    assert.equal(wsC.sent.length, 1, `type=${type} must be forwarded to online target C`);
    const out = wsC.sent[0];
    const h = parseHeader(out);
    assert.equal(h.fromPeerId, A, 'original from preserved');
    assert.equal(h.toPeerId, C, 'original to preserved');
    assert.equal(h.packetType, type);
    assert.equal(h.flags, flags, 'encryption/other flags preserved');
    assert.equal(h.forwardCounter, 2, 'forward_counter incremented (official bump)');
    assert.deepEqual(Array.from(out.subarray(16)),
      Array.from(zc.subarray(16)), 'payload bytes forwarded byte-for-byte');
  }
  assert.ok(room.counters.forwardedFrom >= frames.length);
  assert.equal(wsA.sent.length, 0);
  // 其它连接未受影响
  assert.equal(wsA.readyState, 1);
  assert.equal(wsB.readyState, 1);
});

test('secure.6 transit R5: forged/unknown/offline boundary rejects and counts', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, A);
  const wsB = register(room, state, B);
  const wsC = register(room, state, C);
  const wsD = register(room, state, D);
  // 只给 A/C 真实 version>0 info；X 是仅 version=0 占位；D 离线（不在 peers）
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'nas' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'thinkbook' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: X, version: 0, hostname: 'placeholder' }, null, 'transit', B);
  room.pm.removePeer(GK, D);

  const badFrom = [
    { name: 'from=server', from: SERVER_ID, to: C },
    { name: 'from unknown', from: X, to: C },
    { name: 'from offline non-member', from: D, to: C },
  ];
  for (const c of badFrom) {
    const zc = transitPacket(c.from, c.to, 21, new Uint8Array([1]));
    const f0 = room.counters.forgeries;
    const t0 = room.counters.secureForgedTransit;
    wsC.sent.length = 0; wsD.sent.length = 0;
    await room._handleSecureMessage(wsB, parseHeader(zc), zc);
    assert.equal(room.counters.forgeries, f0 + 1, `${c.name}: forgeries++`);
    assert.equal(room.counters.secureForgedTransit, t0 + 1, `${c.name}: secureForgedTransit++`);
    assert.equal(wsC.sent.length + wsD.sent.length, 0, `${c.name}: nothing forwarded`);
  }
  // 目标离线/不可达属正常业务丢包：不污染伪造计数，不刷 warn（自审 #10）
  const badTo = [
    { name: 'to unknown', from: A, to: X },
    { name: 'to offline member', from: A, to: D },
  ];
  for (const c of badTo) {
    const zc = transitPacket(c.from, c.to, 21, new Uint8Array([1]));
    const f0 = room.counters.forgeries;
    const d0 = room.counters.secureTransitDropped;
    wsC.sent.length = 0; wsD.sent.length = 0;
    await room._handleSecureMessage(wsB, parseHeader(zc), zc);
    assert.equal(room.counters.forgeries, f0, `${c.name}: not forgery`);
    assert.equal(room.counters.secureTransitDropped, d0 + 1, `${c.name}: dropped target++`);
    assert.equal(wsC.sent.length + wsD.sent.length, 0, `${c.name}: nothing forwarded`);
  }
  // 未注册/未认证连接：ready 但 peerId/groupKey 为空，转发放弃
  const wsE = new FakeWs();
  wsE._peerId = null;
  wsE._groupKey = null;
  wsE._secure = makeFakeSecure();
  wsE._securePhase = 'ready';
  const zc = transitPacket(A, C, 21, new Uint8Array([1]));
  const f1 = room.counters.forgeries;
  await room._handleSecureMessage(wsE, parseHeader(zc), zc);
  assert.equal(room.counters.forgeries, f1 + 1);
  // 认证前（phase msg1）不允许 transit 转发
  const wsF = new FakeWs();
  state.acceptWebSocket(wsF);
  wsF._secure = makeFakeSecure();
  wsF._securePhase = 'msg1';
  const f2 = room.counters.forgeries;
  await room._handleSecureMessage(wsF, parseHeader(zc), zc);
  assert.equal(room.counters.forgeries, f2);
  assert.equal(wsF.readyState, 3, 'unexpected packet before auth closes connection');
  // 合法 from 但目标在线成员 A/C 仍可用（边界后验证未误伤）
  const ok = transitPacket(A, C, 21, new Uint8Array([2]));
  wsC.sent.length = 0;
  await room._handleSecureMessage(wsB, parseHeader(ok), ok);
  assert.equal(wsC.sent.length, 1);
});

test('secure.6 transit: relayData=false drops Data but forwards control', async () => {
  const { room, state } = await makeRoom();
  room.config.relayData = false;
  const wsA = register(room, state, A);
  const wsB = register(room, state, B);
  const wsC = register(room, state, C);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: C, version: 1 }, null, 'direct');
  const data = transitPacket(A, C, PacketType.Data, new Uint8Array([1, 2]));
  await room._handleSecureMessage(wsB, parseHeader(data), data);
  assert.equal(wsC.sent.length, 0);
  const ctrl = transitPacket(A, C, 21, new Uint8Array([3]));
  await room._handleSecureMessage(wsB, parseHeader(ctrl), ctrl);
  assert.equal(wsC.sent.length, 1);
  assert.equal(wsA.readyState, 1);
});

test('secure.6 transit: reachable transit-only member target allowed; unreachable/placeholder target rejected', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, A);
  const wsB = register(room, state, B);
  const wsC = register(room, state, C);
  const T = 123456789;
  const U = 987654321;
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'nas' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'phone' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: T, version: 1, hostname: 'transit' }, null, 'transit', B);
  room.pm.updatePeerInfo(GK, { peerId: U, version: 1, hostname: 'unreachable' }, null, 'transit', B);
  // B 的在线连接行声明 B 直连 T（relay 路由表第一跳 -> B）；U 无 conn 边不可达
  room.pm.updateConnInfo(GK, [
    { peerId: B, version: 1, connectedPeerIds: [T, SERVER_ID] },
  ], B);
  // A 的连接经 B 转发到 transit 成员 T：应经下一跳 B 转发给 wsB
  wsB.sent.length = 0;
  const p = transitPacket(A, T, 21, new Uint8Array([7, 8]));
  await room._handleSecureMessage(wsA, parseHeader(p), p);
  assert.equal(room.counters.forgeries, 0);
  assert.equal(wsB.sent.length, 1, 'transit target reachable via online next hop must forward');
  const h = parseHeader(wsB.sent[0]);
  assert.equal(h.fromPeerId, A);
  assert.equal(h.toPeerId, T);
  // 不可达/仅占位的目标仍拒绝
  room.pm.updatePeerInfo(GK, { peerId: U, version: 0, hostname: 'placeholder' }, null, 'transit', B);
  const p2 = transitPacket(A, U, 21, new Uint8Array([9]));
  const f0 = room.counters.forgeries;
  const d0 = room.counters.secureTransitDropped;
  wsC.sent.length = 0; wsB.sent.length = 0;
  await room._handleSecureMessage(wsA, parseHeader(p2), p2);
  assert.equal(room.counters.forgeries, f0);
  assert.equal(room.counters.secureTransitDropped, d0 + 1);
  assert.equal(wsB.sent.length + wsC.sent.length, 0);
});
