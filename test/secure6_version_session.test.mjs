import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { PeerManager, VERSION_RESTORE_TIGHT } from '../src/peer_manager.js';
import { handleRpcRequest, buildRpcRequest } from '../src/rpc.js';
import { parseHeader } from '../src/packet.js';
import { protoTypes, toU64Long, longToString } from '../src/proto.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const NETWORK = 'unit-v6';
const DIGEST = 'd'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;
const MIN = 60_000;
const HOUR = 3_600_000;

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
  DEV_FORCE_REHYDRATE: '1',
  LOG_LEVEL: 'error',
};

async function newRoom(state) {
  const room = new RelayRoom(state, ENV);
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

function syncBody(peerId, sessionId, items, isInitiator = true) {
  return buildRpcRequest({
    fromPeer: peerId,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1, domainName: NETWORK,
    },
    innerMessage: {
      type: 'SyncRouteInfoRequest',
      message: {
        myPeerId: peerId,
        mySessionId: toU64Long(sessionId),
        isInitiator,
        ...(items && items.length ? { peerInfos: { items } } : {}),
      },
    },
    domainName: NETWORK,
  });
}

function decodePushes(ws) {
  const types = protoTypes();
  const out = [];
  for (const frame of ws.sent) {
    const h = parseHeader(frame);
    if (!h || h.packetType !== PacketType.RpcReq) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + h.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc' || !rpc.isRequest) continue;
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    try {
      out.push({ txn: longToString(rpc.transactionId), req: types.SyncRouteInfoRequest.decode(body) });
    } catch { /* ignore */ }
  }
  return out;
}

function serverVersions(pushes) {
  return pushes.flatMap((p) => (p.req.peerInfos?.items || [])
    .filter((i) => Number(i.peerId) === SERVER_ID)
    .map((i) => Number(i.version) || 0));
}

test('secure.6 version: repeated DO rebuilds/rehydrate keep serverInfo version stable and do not re-add 64/32768 margins', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    let room = await newRoom(state);
    const wsA = new FakeWs();
    register(room, state, wsA, A);
    await handleRpcRequest(room._rpcCtx(), wsA,
      { fromPeerId: A, toPeerId: SERVER_ID },
      syncBody(A, 100, [{ peerId: A, version: 1, hostname: 'a' }]));
    const v0 = room.pm.getGroup(GK).serverInfo.version;
    const stored0 = await state.storage.get('room_state');
    assert.equal(stored0.versionRestoreMode, VERSION_RESTORE_TIGHT);
    assert.equal(stored0.serverInfoBaselines[GK].version, v0);
    assert.ok(v0 >= 1);
    const hw0 = stored0.connVersionHighWater;

    for (let i = 0; i < 20; i++) {
      now += 20_000; // 20 次唤醒共 400s，未到 3600s 周期
      room = await newRoom(state);
      assert.equal(room.pm.getGroup(GK).serverInfo.version, v0,
        `wake ${i}: serverInfo version must not grow per rebuild`);
      const stored = await state.storage.get('room_state');
      assert.equal(stored.serverInfoBaselines[GK].version, v0);
      // conn 高水位只可能随真实时间基增长，不得每次 +32768
      const delta = stored.connVersionHighWater - hw0;
      assert.ok(delta < 20 * 25, `wake ${i}: conn highWater inflated by margin (delta=${delta})`);
    }
    // dev rehydrate 也不得再加 64 余量
    for (let i = 0; i < 5; i++) {
      await room._devForceRehydrate();
      assert.equal(room.pm.getGroup(GK).serverInfo.version, v0);
    }
    assert.equal((await state.storage.get('room_state')).serverInfoBaselines[GK].version, v0);
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 version: legacy secure.5 (no versionRestoreMode) gets one-time margin then stays tight', () => {
  const pm = new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
  const t0 = 1_800_000_000_000;
  pm.maintainServerInfo(GK, t0);
  pm.maintainServerInfo(GK, t0 + HOUR + 1);
  const legacy = pm.toPersisted();
  delete legacy.versionRestoreMode; // 模拟 secure.5 持久化状态
  const oldVer = legacy.serverInfoBaselines[GK].version;
  const oldHw = legacy.connVersionHighWater;

  const pm1 = new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
  pm1.loadPersisted(legacy);
  pm1.restoreConnVersionHighWater();
  const restored1 = pm1.restoreServerInfoHighWater();
  assert.equal(restored1[0].version, oldVer + 64, 'legacy first restore applies margin once');
  assert.ok(pm1.connVersionHighWater >= oldHw + 32768, 'legacy conn margin once');
  const saved1 = pm1.toPersisted();
  assert.equal(saved1.versionRestoreMode, VERSION_RESTORE_TIGHT);
  assert.ok(saved1.serverInfoBaselines[GK].version >= oldVer + 64);

  // 第二次恢复（TIGHT）不再重复加余量
  const w1 = saved1.connVersionHighWater;
  const pm2 = new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
  pm2.loadPersisted(saved1);
  pm2.restoreConnVersionHighWater();
  const restored2 = pm2.restoreServerInfoHighWater();
  assert.equal(restored2[0].version, oldVer + 64, 'tight restore must not add margin again');
  assert.equal(pm2.connVersionHighWater, w1, 'tight conn restore must not add margin again');
  const next = pm2.maintainServerInfo(GK, t0 + 2 * HOUR + 10);
  assert.ok(next.info.version > oldVer + 64, 'version still advances monotonically on bump');
});

test('secure.6 version: hourly bump delivered even when a prior push txn is pending, and +1 not +64', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let now = t0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    const room = await newRoom(state);
    const wsA = new FakeWs();
    const wsB = new FakeWs();
    register(room, state, wsA, A);
    register(room, state, wsB, B);
    await handleRpcRequest(room._rpcCtx(), wsA,
      { fromPeerId: A, toPeerId: SERVER_ID },
      syncBody(A, 100, [{ peerId: A, version: 1, hostname: 'a' }]));
    await handleRpcRequest(room._rpcCtx(), wsB,
      { fromPeerId: B, toPeerId: SERVER_ID },
      syncBody(B, 200, [{ peerId: B, version: 1, hostname: 'b' }]));
    const before = room.pm.getGroup(GK).serverInfo.version;
    const sA = room.pm.getSession(GK, A, false);
    assert.ok(sA.pendingTxn, 'simulate in-flight push txn that used to swallow the bump');
    const oldTxn = sA.pendingTxn.txnId;
    wsA.sent.length = 0;

    now = t0 + HOUR; // 3600s 周期到达
    wsA._lastSeen = now;
    wsB._lastSeen = now;
    wsA._serverPingPending = false;
    wsB._serverPingPending = false;
    await room.alarm();
    const after = room.pm.getGroup(GK).serverInfo.version;
    assert.equal(after, before + 1, 'periodic bump must be exactly +1 (no +64 margin)');
    const stored = await state.storage.get('room_state');
    assert.ok(stored.serverInfoBaselines[GK].version >= after,
      'bumped version must be persisted by alarm before broadcast');
    const pushes = decodePushes(wsA);
    const versions = serverVersions(pushes);
    assert.ok(versions.includes(after),
      `device must receive bumped serverInfo version ${after} even with prior pending txn (got ${versions})`);
    const sAfter = room.pm.getSession(GK, A, false);
    assert.ok(sAfter && sAfter.pendingTxn, 'newer push creates a fresh pending txn');
    assert.notEqual(sAfter.pendingTxn.txnId, oldTxn, 'newer push supersedes old pending txn');
    assert.ok(now - t0 <= 2 * HOUR);
  } finally {
    Date.now = realNow;
  }
});

test('secure.6 route session: mySessionId stable across DO rebuild and wire initiator role matches client admission', async () => {
  const state = new FakeState();
  let room = await newRoom(state);
  const wsA = new FakeWs();
  register(room, state, wsA, A);
  // 场景 1：客户端未声明 initiator（无路由 session）：中继推送必须声明 initiator=true
  await room._pushRoute(wsA, true);
  let pushes = decodePushes(wsA);
  assert.ok(pushes.length >= 1);
  const sid1 = longToString(pushes[pushes.length - 1].req.mySessionId);
  assert.equal(pushes[pushes.length - 1].req.isInitiator, true,
    'push to client without initiator session must claim initiator=true (official client rejects non-initiator without session)');

  // DO 重建：内存 session 丢失，但稳定派生的 mySessionId 必须一致（客户端仍持有旧 dst_session_id）
  await room._flushState();
  wsA.sent.length = 0;
  room = await newRoom(state);
  await room._pushRoute(wsA, true);
  pushes = decodePushes(wsA);
  assert.ok(pushes.length >= 1);
  const sid2 = longToString(pushes[pushes.length - 1].req.mySessionId);
  assert.equal(sid2, sid1, 'mySessionId must be stable across DO rebuild for the same peer/group');
  assert.equal(pushes[pushes.length - 1].req.isInitiator, true);

  // 场景 2：客户端自己作为 initiator 发请求 → 中继回包/推送作 responder(false)
  wsA.sent.length = 0;
  await handleRpcRequest(room._rpcCtx(), wsA,
    { fromPeerId: A, toPeerId: SERVER_ID },
    syncBody(A, 100, [{ peerId: A, version: 1, hostname: 'a' }], true));
  const session = room.pm.getSession(GK, A, false);
  assert.equal(session.dstIsInitiator, true);
  pushes = decodePushes(wsA);
  assert.ok(pushes.length >= 1, 'initiator request triggers reverse route push');
  assert.equal(pushes[pushes.length - 1].req.isInitiator, false,
    'when client is initiator, relay pushes as responder=false');
  assert.equal(longToString(pushes[pushes.length - 1].req.mySessionId), sid1);
});
