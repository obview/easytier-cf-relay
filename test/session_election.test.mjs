import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager, INITIATOR_LIVENESS_TIMEOUT_MS } from '../src/peer_manager.js';
import { RelayRoom } from '../src/room.js';
import { parseHeader } from '../src/packet.js';
import { buildPacket } from '../src/packet.js';
import { PacketType } from '../src/constants.js';
import { toU64Long, protoTypes } from '../src/proto.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const NETWORK = 'unit-elect';
const DIGEST = 'c'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

function makePm() {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
}

class MemStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; }
  async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
  async put(k, v) { this.map.set(k, structuredClone(v)); }
  async delete(k) { this.map.delete(k); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(t) { this.alarmAt = t; }
}
class FakeState {
  constructor(storage = new MemStorage()) { this.storage = storage; this.sockets = new Set(); }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}
class FakeWs {
  constructor(meta = null) {
    this.attachment = meta ? JSON.stringify(meta) : null;
    this.readyState = 1; this.sent = []; this.closed = null;
  }
  serializeAttachment(o) { this.attachment = JSON.stringify(o); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(b) { this.sent.push(Buffer.from(b)); }
  close(c, r) { this.readyState = 3; this.closed = { code: c, reason: r }; }
}

async function makeRoom(extraEnv = {}) {
  const env = {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1',
    LOG_LEVEL: 'error',
    ...extraEnv,
  };
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

function register(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  ws._serverSessionId = toU64Long(peerId * 10 + 1);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  return ws;
}

test('E3: electInitiator prefers NoPAT/OpenInternet, then smallest id; excludes dst initiators', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.addPeer(GK, C, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, udpNatType: 4 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1, udpNatType: 2 }, null, 'direct'); // NoPAT
  pm.updatePeerInfo(GK, { peerId: C, version: 1, udpNatType: 1 }, null, 'direct'); // OpenInternet
  let el = pm.electInitiator(GK, 1000);
  assert.equal(el.changed, true);
  assert.equal(el.current, B, 'NoPAT/OpenInternet preferred, smallest among them');
  assert.equal(pm.getSession(GK, B, false).weAreInitiator, true);
  // 只有一个 initiator
  for (const pid of [A, C]) {
    const s = pm.getSession(GK, pid, false);
    assert.equal(s ? s.weAreInitiator : false, false);
  }
  // B 成为对端 initiator（dstIsInitiator=true）后，候选只剩 A/C，选 C（OpenInternet）
  pm.getSession(GK, B, false).dstIsInitiator = true;
  el = pm.electInitiator(GK, 2000);
  assert.equal(el.changed, true);
  assert.equal(el.current, C);
  assert.equal(pm.getSession(GK, B, false).weAreInitiator, false, 'old initiator cleared');
  assert.equal(pm.getSession(GK, C, false).weAreInitiator, true);
});

test('E3: no candidates when all peers already initiators (dst_is_initiator=true)', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  const s = pm.getSession(GK, A, true);
  s.dstIsInitiator = true;
  const el = pm.electInitiator(GK, 1000);
  assert.equal(el.changed, false);
  assert.equal(s.weAreInitiator, false);
});

test('E5/REVIEW R2: relay default is responder-only (no election, no periodic initiator push)', async () => {
  const { room, state } = await makeRoom();
  assert.equal(room.config.relayInitiatorEnabled, false);
  const wsA = register(room, state, new FakeWs(), A);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  await room.alarm();
  const g = room.pm.getGroup(GK);
  for (const s of g.sessions.values()) assert.equal(s.weAreInitiator, false);
  assert.equal(wsA._weAreInitiator, false);
  // 首次 alarm 可能因服务端自身 RoutePeerInfo 首次生成而推送，但角色必须是 responder
  const types = protoTypes();
  // secure.6：默认仍不选举/不周期推送；但中继主动推送时若对端尚未声明
  // initiator（无 session 或双方均 responder），官方客户端
  // peer_ospf_route.rs:4058-4071 会把 is_initiator=false 的推送判为 Stopped，
  // 因此推送 RPC 必须按 sessionWireIsInitiator 声明 initiator=true；
  // 对端已声明 initiator（dstIsInitiator=true）时仍以 responder=false 推送。
  let sawPush = false;
  for (const frame of wsA.sent) {
    const h = parseHeader(frame);
    if (!h || h.packetType !== PacketType.RpcReq) continue;
    const rpc = types.RpcPacket.decode(frame.subarray(16, 16 + h.len));
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    const req = types.SyncRouteInfoRequest.decode(body);
    sawPush = true;
    assert.equal(req.isInitiator, true, 'push to client without session must claim initiator');
  }
  assert.ok(sawPush, 'first alarm serverInfo push expected');
  // 对端已声明 initiator 时，中继保持 responder 角色
  const sA0 = room.pm.getSession(GK, A, true);
  sA0.dstIsInitiator = true;
  sA0.weAreInitiator = false;
  sA0.pendingTxn = null;
  wsA.sent.length = 0;
  await room._pushRoute(wsA, true);
  for (const frame of wsA.sent) {
    const h = parseHeader(frame);
    if (!h || h.packetType !== PacketType.RpcReq) continue;
    const rpc = types.RpcPacket.decode(frame.subarray(16, 16 + h.len));
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    const req = types.SyncRouteInfoRequest.decode(body);
    assert.equal(req.isInitiator, false, 'client initiator => relay pushes as responder');
  }
  // 稳定后再次 alarm：不应有周期性 initiator 推送
  const sA = room.pm.getSession(GK, A, false);
  if (sA) sA.pendingTxn = null;
  wsA.sent.length = 0;
  await room.alarm();
  const pushes = wsA.sent.filter((f) => {
    const h = parseHeader(f); return h && h.packetType === PacketType.RpcReq;
  });
  assert.equal(pushes.length, 0, 'responder-only relay must not send periodic initiator pushes');
});

test('E5: relayInitiatorEnabled=1 elects one initiator and forces 10s sync; attachment role persisted (G6)', async () => {
  const { room, state } = await makeRoom({ RELAY_INITIATOR_ENABLED: '1' });
  const wsA = register(room, state, new FakeWs(), A);
  const wsB = register(room, state, new FakeWs(), B);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  await room.alarm();
  const g = room.pm.getGroup(GK);
  const initiators = Array.from(g.sessions.entries())
    .filter(([, s]) => s.weAreInitiator).map(([pid]) => pid);
  assert.equal(initiators.length, 1, 'exactly one initiator session');
  assert.equal(initiators[0], A);
  assert.equal(wsA._weAreInitiator, true);
  assert.equal(wsB._weAreInitiator, false);
  const push1 = wsA.sent.map((f) => parseHeader(f))
    .filter((h) => h && h.packetType === PacketType.RpcReq);
  assert.ok(push1.length >= 1, 'election triggers immediate initiator sync push');
  // 模拟确认并推进 11s，下一次 alarm 应触发强制同步（即使无新数据）
  const sA = room.pm.getSession(GK, A, false);
  sA.pendingTxn = null;
  sA.lastInitiatorSyncAt = Date.now() - 11_000;
  wsA.sent.length = 0;
  await room.alarm();
  const push2 = wsA.sent.map((f) => parseHeader(f))
    .filter((h) => h && h.packetType === PacketType.RpcReq);
  assert.ok(push2.length >= 1, '10s forced initiator sync must fire');

  // G6：角色持久化到 attachment，dev rehydrate 后仍保留
  const res = await room._devForceRehydrate();
  assert.equal(res.ok, true);
  assert.equal(wsA._weAreInitiator, true, 'weAreInitiator restored from attachment');
  const restoredSession = room.pm.getSession(GK, A, false);
  assert.ok(restoredSession && restoredSession.weAreInitiator === true);
});

test('E7: 45s responder liveness timeout clears stale dst initiator', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  const s = pm.getSession(GK, A, true);
  s.dstIsInitiator = true;
  s.weAreInitiator = false;
  s.lastContact = 1_000_000;
  assert.equal(pm.clearStaleDstInitiator(s, 1_000_000 + INITIATOR_LIVENESS_TIMEOUT_MS - 1), false);
  assert.equal(s.dstIsInitiator, true);
  assert.equal(pm.clearStaleDstInitiator(s, 1_000_000 + INITIATOR_LIVENESS_TIMEOUT_MS + 1), true);
  assert.equal(s.dstIsInitiator, false);
  // maintenance 路径也清理（随后空闲会话按 E12 可被回收）
  const s2 = pm.getSession(GK, A, true);
  s2.dstIsInitiator = true;
  s2.lastContact = 1_000_000;
  pm.addPeer(GK, B, { readyState: 1 });
  const sB = pm.getSession(GK, B, true);
  sB.dstIsInitiator = true;
  sB.lastContact = 1_000_000;
  const warns = [];
  pm.onWarn = (m) => warns.push(m);
  pm.routeSyncMaintenance(1_000_000 + INITIATOR_LIVENESS_TIMEOUT_MS + 1000);
  assert.ok(warns.some((w) => w.includes('liveness timeout')));
});

test('E12: idle sessions with no role and no pending work are cleaned up', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  const idle = pm.getSession(GK, A, true);
  // secure.5：在线已认证直连对端的 responder-only 会话保留（避免周期非
  // initiator 推送因中继清 session 被拒；REPORT §13）
  assert.deepEqual(pm.cleanupIdleSessions(GK), []);
  assert.ok(pm.getSession(GK, A, false));
  // 已不在线的会话仍按 E12 清理
  pm.getGroup(GK).peers.delete(A);
  assert.deepEqual(pm.cleanupIdleSessions(GK), [A]);
  assert.equal(pm.getSession(GK, A, false), undefined);
  // 离线会话有角色/pending/need_sync 时仍保留
  const s = pm.getSession(GK, A, true);
  s.dstIsInitiator = true;
  assert.deepEqual(pm.cleanupIdleSessions(GK), []);
  assert.ok(pm.getSession(GK, A, false));
  // pending 事务保留
  s.dstIsInitiator = false;
  s.pendingTxn = { txnId: 'x' };
  assert.deepEqual(pm.cleanupIdleSessions(GK), []);
  assert.ok(pm.getSession(GK, A, false));
  // need_sync 保留
  s.pendingTxn = null;
  s.needSyncInitiatorInfo = true;
  assert.deepEqual(pm.cleanupIdleSessions(GK), []);
});

test('E12: removePeer deletes only session, route entries remain until aging', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  const s = pm.getSession(GK, A, true);
  s.dstIsInitiator = true;
  pm.removePeer(GK, A);
  assert.ok(pm.getGroup(GK).infos.has(A));
  assert.equal(pm.getGroup(GK).sessions.has(A), false);
});

test('F5(审核): needSyncInitiatorInfo consumed once via existing alarm; no infinite retry', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  // 手工建立会话并标记 needSync；清空 saved 模拟失败后待补发数据
  const s = room.pm.getSession(GK, A, true);
  s.dstSessionId = '100';
  s.dstIsInitiator = true;
  s.savedPeerInfo.clear();
  s.pendingTxn = null;
  s.needSyncInitiatorInfo = true;
  s.lastNeedSyncAt = 0;
  wsA.sent.length = 0;
  await room.alarm();
  assert.ok(wsA.sent.some((f) => {
    const h = parseHeader(f); return h && h.packetType === PacketType.RpcReq;
  }), 'alarm must resend pending route data for needSync session');
  assert.equal(s.needSyncInitiatorInfo, false, 'needSync flag consumed');
  // 无未确认数据时：set needSync -> alarm 不发送且清标
  s.pendingTxn = null;
  // 把所有信息标记为已 saved，模拟无数据可发
  s.savedPeerInfo.set(SERVER_ID, { version: 999, touchAt: Date.now() });
  const g = room.pm.getGroup(GK);
  const serverRow = room.pm._serverConnRow(g);
  s.savedConn.set(SERVER_ID, { version: serverRow.version, touchAt: Date.now() });
  s.lastNeedSyncAt = 0;
  s.needSyncAttempts = 0;
  s.needSyncInitiatorInfo = true;
  wsA.sent.length = 0;
  await room.alarm();
  assert.equal(wsA.sent.filter((f) => {
    const h = parseHeader(f); return h && h.packetType === PacketType.RpcReq;
  }).length, 0, 'no data -> no resync request');
  assert.equal(s.needSyncInitiatorInfo, false);
});
