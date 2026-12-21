import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { sessionWireIsInitiator } from '../src/peer_manager.js';
import { handleRpcRequest, handleRpcResponse, buildRpcRequest } from '../src/rpc.js';
import { parseHeader } from '../src/packet.js';
import { protoTypes, toU64Long, longToString } from '../src/proto.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const D = 444444;
const E = 555555;
const T = 123456789;
const NETWORK = 'unit-r6';
const DIGEST = 'f'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;
const HOUR = 3_600_000;

class MemStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; this.puts = []; this.failPuts = 0; }
  async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
  async put(k, v) {
    this.puts.push(k);
    if (this.failPuts > 0) { this.failPuts -= 1; throw new Error('injected storage failure'); }
    this.map.set(k, structuredClone(v));
  }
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
  constructor() { this.readyState = 1; this.sent = []; this.closed = null; this.attachment = null; }
  serializeAttachment(o) { this.attachment = JSON.stringify(o); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(b) { this.sent.push(Buffer.from(b)); }
  close(c, r) { this.readyState = 3; this.closed = { code: c, reason: r }; }
}

const BASE_ENV = {
  SERVER_PEER_ID: String(SERVER_ID),
  REQUIRE_SECURE_MODE: '0',
  DEV_FORCE_REHYDRATE: '1',
  LOG_LEVEL: 'error',
};
async function newRoom(state, extra = {}) {
  const room = new RelayRoom(state, { ...BASE_ENV, ...extra });
  await room._initPromise;
  await room._ensureAuditInit();
  return room;
}
function register(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  ws._serverSessionId = toU64Long(peerId * 10 + 1);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
}
function syncBody(peerId, sessionId, items, isInitiator = true, connRows = null) {
  const message = {
    myPeerId: peerId,
    mySessionId: toU64Long(sessionId),
    isInitiator,
  };
  if (items && items.length) message.peerInfos = { items };
  if (connRows) {
    message.connPeerList = {
      peerConnInfos: connRows.map((r) => ({
        peerId: { peerId: r.peerId, version: r.version },
        connectedPeerIds: r.connectedPeerIds,
      })),
    };
  }
  return buildRpcRequest({
    fromPeer: peerId,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1, domainName: NETWORK,
    },
    innerMessage: { type: 'SyncRouteInfoRequest', message },
    domainName: NETWORK,
  });
}
function decodePushes(ws, toPeerId = null) {
  const types = protoTypes();
  const out = [];
  for (const frame of ws.sent) {
    const h = parseHeader(frame);
    if (!h || h.packetType !== PacketType.RpcReq) continue;
    if (toPeerId != null && h.toPeerId !== toPeerId) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + h.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc' || !rpc.isRequest) continue;
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    try {
      out.push({ txn: longToString(rpc.transactionId), raw: rpc, req: types.SyncRouteInfoRequest.decode(body) });
    } catch { /* ignore */ }
  }
  return out;
}
function responseRpcForPush(responderId, push, sessionId, isInitiator) {
  const types = protoTypes();
  const inner = types.SyncRouteInfoResponse.encode({
    isInitiator, sessionId: toU64Long(sessionId),
  }).finish();
  const wrapper = types.RpcResponse.encode({ response: inner, runtimeUs: 0 }).finish();
  return types.RpcPacket.encode({
    fromPeer: responderId, toPeer: SERVER_ID, transactionId: push.raw.transactionId,
    descriptor: push.raw.descriptor, body: wrapper, isRequest: false,
    totalPieces: 1, pieceIdx: 0, compressionInfo: { algo: 1, acceptedAlgo: 1 },
  }).finish();
}

test('secure.6 self-review #1: broadcast to N peers shares a single flush/storage.put', async () => {
  const state = new FakeState();
  const room = await newRoom(state);
  const sockets = [];
  for (const pid of [A, B, C, D, E]) {
    const ws = new FakeWs();
    register(room, state, ws, pid);
    sockets.push(ws);
  }
  // 让拓扑变化（新成员信息）触发连接行版本更新与广播
  room.pm.updatePeerInfo(GK, { peerId: T, version: 1, hostname: 't' }, null, 'transit', A);
  state.storage.puts.length = 0;
  await room._broadcast(GK, null);
  const statePuts = state.storage.puts.filter((k) => k === 'room_state').length;
  assert.equal(statePuts, 1, `5-peer broadcast must perform 1 shared storage.put (got ${statePuts})`);
  for (const ws of sockets) {
    assert.ok(ws.sent.some((f) => { const h = parseHeader(f); return h && h.packetType === PacketType.RpcReq; }));
  }
});

test('secure.6 self-review #2: relay-claimed initiator keepalive uses existing alarm (<45s), configurable off; role persists across rebuild', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    let room = await newRoom(state);
    const wsA = new FakeWs();
    register(room, state, wsA, A);
    // 客户端非 initiator：中继推送声明 initiator=true
    await room._pushRoute(wsA, true);
    let pushes = decodePushes(wsA);
    assert.ok(pushes.length >= 1);
    assert.equal(pushes[pushes.length - 1].req.isInitiator, true);
    const sA = room.pm.getSession(GK, A, false);
    assert.equal(sessionWireIsInitiator(sA), true);
    // 清除在途事务，模拟客户端已确认；推进 30s（两个 alarm 节拍）应触发保活
    sA.pendingTxn = null;
    sA.lastInitiatorSyncAt = t0;
    wsA.sent.length = 0;
    now = t0 + 30_000;
    wsA._lastSeen = now;
    wsA._serverPingPending = false;
    await room.alarm();
    pushes = decodePushes(wsA);
    assert.ok(pushes.length >= 1, 'keepalive push must fire within <45s on existing alarm');
    assert.equal(pushes[pushes.length - 1].req.isInitiator, true);
    assert.ok(now - sA.lastInitiatorSyncAt <= 30_000);

    // 配置 0 可关闭保活
    const stateOff = new FakeState();
    const roomOff = await newRoom(stateOff, { RELAY_INITIATOR_KEEPALIVE_MS: '0' });
    const wsOff = new FakeWs();
    register(roomOff, stateOff, wsOff, A);
    await roomOff._pushRoute(wsOff, true);
    const sOff = roomOff.pm.getSession(GK, A, false);
    sOff.pendingTxn = null;
    sOff.lastInitiatorSyncAt = t0;
    wsOff.sent.length = 0;
    now = t0 + 30_000;
    wsOff._lastSeen = now;
    wsOff._serverPingPending = false;
    await roomOff.alarm();
    assert.equal(decodePushes(wsOff).length, 0, 'keepalive must be disabled when config=0');

    // 角色持久化：客户端作为 initiator 的会话跨 DO 重建不丢 dstIsInitiator，
    // 中继重建后继续作 responder(false)，不翻转角色。
    const stateRole = new FakeState();
    let roomRole = await newRoom(stateRole);
    const wsR = new FakeWs();
    register(roomRole, stateRole, wsR, A);
    await handleRpcRequest(roomRole._rpcCtx(), wsR,
      { fromPeerId: A, toPeerId: SERVER_ID },
      syncBody(A, 100, [{ peerId: A, version: 1, hostname: 'a' }], true));
    const sR = roomRole.pm.getSession(GK, A, false);
    assert.equal(sR.dstIsInitiator, true);
    assert.equal(sessionWireIsInitiator(sR), false);
    const att = JSON.parse(wsR.attachment);
    assert.equal(att.routeDstIsInitiator, true);
    await roomRole._flushState();
    wsR.sent.length = 0;
    roomRole = await newRoom(stateRole);
    const restored = roomRole.pm.getSession(GK, A, false);
    assert.ok(restored, 'session restored from attachment metadata');
    assert.equal(restored.dstIsInitiator, true, 'dstIsInitiator survives DO rebuild');
    assert.equal(sessionWireIsInitiator(restored), false);
    await roomRole._pushRoute(wsR, true);
    pushes = decodePushes(wsR);
    assert.ok(pushes.length >= 1);
    assert.equal(pushes[pushes.length - 1].req.isInitiator, false,
      'rebuild must not flip client-initiator session to relay-initiator');
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 self-review #3: route info change marks dirty and is persisted before rebuild (client need not resend)', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    let room = await newRoom(state);
    const wsB = new FakeWs();
    register(room, state, wsB, B);
    wsB.sent.length = 0;
    await handleRpcRequest(room._rpcCtx(), wsB,
      { fromPeerId: B, toPeerId: SERVER_ID },
      syncBody(B, 200, [
        { peerId: B, version: 1, hostname: 'b' },
        { peerId: C, version: 1, hostname: 'c' },
      ], true, [{ peerId: B, version: 1, connectedPeerIds: [C, SERVER_ID] }]));
    assert.ok((room._dirtySeq || 0) > 0, 'route/conn change must mark state dirty immediately');
    wsB.sent.length = 0;
    room = await newRoom(state);
    let g = room.pm.getGroup(GK);
    assert.equal(g.infos.get(C)?.version, 1, 'C info persisted across rebuild without client resend');
    assert.equal(g.connMap.get(B)?.version, 1, 'B conn row persisted across rebuild');

    // round2 #1：30s 节流窗口内的路由变化也要在既有 alarm 落盘（_routeDirty 绕过节流）
    await room._flushState(); // _storageFlushAt=now，30s 节流生效
    const wsB2 = new FakeWs();
    // 复用同一 B 连接/attachment（重建后 state 中已有 wsB）
    const peerWs = state.getWebSockets()[0];
    peerWs._lastSeen = now;
    peerWs._serverPingPending = false;
    room.pm.updatePeerInfo(GK, { peerId: C, version: 2, hostname: 'c2' }, null, 'direct', B);
    room._rpcCtx().markRouteDirty();
    state.storage.puts.length = 0;
    await room.alarm(); // 距上次 flush <30s，但路由脏必须落盘
    assert.ok(state.storage.puts.includes('room_state'), 'routeDirty alarm must bypass 30s flush throttle');
    room = await newRoom(state);
    g = room.pm.getGroup(GK);
    assert.equal(g.infos.get(C)?.version, 2, 'C v2 persisted across rebuild via alarm routeDirty flush');
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 self-review round2 #2: keepalive only direct online sessions; offline/transit-only not pushed and are TTL-cleaned', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    const room = await newRoom(state);
    const wsB = new FakeWs();
    register(room, state, wsB, B);
    room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
    room.pm.updatePeerInfo(GK, { peerId: T, version: 1, hostname: 'transit' }, null, 'transit', B);
    room.pm.updateConnInfo(GK, [
      { peerId: B, version: 1, connectedPeerIds: [T, SERVER_ID] },
    ], B);
    // 预热 serverInfo（t0 时刻），避免 alarm 首次初始化 bump 干扰保活断言
    room.pm.maintainServerInfo(GK, t0);
    const wsB0 = room.pm.getSession(GK, B, false);
    if (wsB0) wsB0.pendingTxn = null;
    // transit-only 会话：不应收到保活
    const sT = room.pm.getSession(GK, T, true);
    sT.weAreInitiator = false;
    sT.dstIsInitiator = false;
    sT.lastInitiatorSyncAt = t0;
    sT.lastTouch = t0;
    // 离线直连会话：从中继 peers 移除，同样不应被保活
    const wsD = new FakeWs();
    register(room, state, wsD, D);
    room.pm.updatePeerInfo(GK, { peerId: D, version: 1, hostname: 'd' }, null, 'direct');
    room.pm.removePeer(GK, D);
    const sD = room.pm.getSession(GK, D, true);
    sD.weAreInitiator = false;
    sD.dstIsInitiator = false;
    sD.lastInitiatorSyncAt = t0;
    sD.lastTouch = t0;
    wsB.sent.length = 0;
    for (let i = 1; i <= 3; i++) {
      now = t0 + i * 30_000;
      wsB._lastSeen = now;
      wsB._serverPingPending = false;
      await room.alarm();
    }
    assert.equal(decodePushes(wsB, T).length, 0, 'transit-only session must not receive keepalive');
    assert.equal(decodePushes(wsD, D).length, 0, 'offline direct session must not receive keepalive');
    // 超过 TTL 后离线/transit 会话被 _maybeCleanSessions 清理
    now = t0 + 4 * 60_000;
    room.pm._lastSessionClean = 0;
    room.pm.getSession(GK, B, false); // 触发清理
    assert.equal(room.pm.getSession(GK, T, false), undefined, 'transit-only idle session cleaned after TTL');
    assert.equal(room.pm.getSession(GK, D, false), undefined, 'offline idle session cleaned after TTL');
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 self-review #5: transit-only session receives hourly serverInfo bump even with in-flight pendingTxn', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    const room = await newRoom(state);
    const wsB = new FakeWs();
    register(room, state, wsB, B);
    // B 在线且上报 A(transit-only) 与自身连接行
    room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
    room.pm.updatePeerInfo(GK, { peerId: T, version: 1, hostname: 'transit' }, null, 'transit', B);
    room.pm.updateConnInfo(GK, [
      { peerId: B, version: 1, connectedPeerIds: [T, SERVER_ID] },
    ], B);
    wsB.sent.length = 0;
    await room._pushRouteToPeer(GK, T, true);
    let pushesToT = decodePushes(wsB, T);
    assert.ok(pushesToT.length >= 1, 'initial transit push sent via online next hop B');
    const sT = room.pm.getSession(GK, T, false);
    assert.ok(sT.pendingTxn, 'transit session has pending txn');
    const oldTxn = sT.pendingTxn.txnId;
    const oldServerVer = pushesToT[pushesToT.length - 1].req.peerInfos.items
      .find((i) => Number(i.peerId) === SERVER_ID).version;
    wsB.sent.length = 0;
    now = t0 + HOUR;
    wsB._lastSeen = now;
    wsB._serverPingPending = false;
    await room.alarm();
    pushesToT = decodePushes(wsB, T);
    assert.ok(pushesToT.length >= 1, 'transit-only session must not be skipped by pendingTxn');
    const newVer = pushesToT[pushesToT.length - 1].req.peerInfos.items
      .find((i) => Number(i.peerId) === SERVER_ID).version;
    assert.ok(Number(newVer) > Number(oldServerVer), 'new serverInfo version delivered to transit-only member');
    assert.notEqual(sT.pendingTxn.txnId, oldTxn, 'newer push supersedes old pending txn');
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 self-review #6: flush failure defers push, marks needSync and resends on next alarm', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    const room = await newRoom(state);
    const wsA = new FakeWs();
    register(room, state, wsA, A);
    wsA.sent.length = 0;
    // 首次推送会 bump serverInfo 并需要落盘；让本次 flush 的 3 档 put 全部失败
    state.storage.failPuts = 3;
    await room._pushRoute(wsA, true);
    assert.equal(decodePushes(wsA).length, 0, 'push must be deferred while version baseline not persisted');
    const sA = room.pm.getSession(GK, A, false);
    assert.equal(sA.needSyncInitiatorInfo, true, 'failure marks needSync for bounded alarm resend');
    state.storage.failPuts = 0;
    wsA.sent.length = 0;
    now = t0 + 10_000;
    wsA._lastSeen = now;
    wsA._serverPingPending = false;
    await room.alarm();
    const pushes = decodePushes(wsA);
    assert.ok(pushes.length >= 1, 'next alarm must resend after storage recovers');
  } finally {
    Date.now = realNow;
  }
});
