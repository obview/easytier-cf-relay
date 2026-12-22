import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { handleRpcRequest, buildRpcRequest } from '../src/rpc.js';
import { parseHeader } from '../src/packet.js';
import { protoTypes, toU64Long } from '../src/proto.js';
import { PacketType } from '../src/constants.js';
import { CONN_VERSION_PERSIST_WINDOW } from '../src/peer_manager.js';

const SERVER_ID = 10000001;
const PEER_A = 111111;
const PEER_B = 222222;
const PEER_B_OLD = 333333;
const DIGEST = 'd'.repeat(64);
const NETWORK = 'unit-route-restore';

function makeEnv() {
  return {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1',
    LOG_LEVEL: 'error',
  };
}

class MemStorage {
  constructor() {
    this.map = new Map();
    this.alarmAt = null;
  }
  async get(key) {
    if (!this.map.has(key)) return undefined;
    return structuredClone(this.map.get(key));
  }
  async put(key, value) { this.map.set(key, structuredClone(value)); }
  async delete(key) { this.map.delete(key); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(ts) { this.alarmAt = ts; }
}

class FakeState {
  constructor(storage = new MemStorage()) {
    this.storage = storage;
    this.sockets = new Set();
  }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}

class FakeWs {
  constructor(meta = null) {
    this.attachment = meta ? JSON.stringify(meta) : null;
    this.readyState = 1;
    this.sent = [];
    this.closed = null;
  }
  serializeAttachment(obj) {
    const s = JSON.stringify(obj);
    if (Buffer.byteLength(s) > 16384) throw new Error('attachment exceeds 16384 bytes');
    this.attachment = s;
  }
  deserializeAttachment() {
    return this.attachment ? JSON.parse(this.attachment) : null;
  }
  send(bytes) { this.sent.push(Buffer.from(bytes)); }
  close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
}

let activeRoom = null;

async function makeRoom(state) {
  const room = new RelayRoom(state, makeEnv());
  await room._initPromise;
  await room._ensureAuditInit();
  activeRoom = room;
  return room;
}

function peerInfo(peerId, { version = 1, hostname = `et-${peerId}` } = {}) {
  return {
    peerId,
    cost: 0,
    version,
    hostname,
    easytierVersion: '2.7.0-custom-0fefd3bb',
  };
}

function syncRequestBytes(myPeerId, mySessionId, items, isInitiator = true) {
  return buildRpcRequest({
    fromPeer: myPeerId,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc',
      serviceName: 'OspfRouteRpc',
      methodIndex: 1,
      domainName: NETWORK,
    },
    innerMessage: {
      type: 'SyncRouteInfoRequest',
      message: {
        myPeerId,
        mySessionId: toU64Long(mySessionId),
        isInitiator,
        ...(items.length ? { peerInfos: { items } } : {}),
        // 真实客户端同步时上报自己的连接行（官方语义）
        connPeerList: {
          peerConnInfos: [{
            peerId: { peerId: myPeerId, version: 1 },
            connectedPeerIds: [myPeerId, SERVER_ID],
          }],
        },
      },
    },
    domainName: NETWORK,
  });
}

/** 提取 RelayRoom 发出的 OspfRouteRpc.SyncRouteInfo 路由推送（RpcReq） */
function decodeRoutePushes(frames) {
  const types = protoTypes();
  const out = [];
  for (const frame of frames) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcReq) continue;
    let rpc;
    try {
      rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len));
    } catch { continue; }
    const svc = rpc.descriptor && rpc.descriptor.serviceName;
    if (svc !== 'OspfRouteRpc' || !rpc.isRequest) continue;
    let inner = rpc.body;
    try {
      const wrapper = types.RpcRequest.decode(rpc.body);
      if (wrapper.request && wrapper.request.length) inner = wrapper.request;
    } catch { /* unwrapped */ }
    try {
      out.push(types.SyncRouteInfoRequest.decode(inner));
    } catch { /* ignore */ }
  }
  return out;
}

/**
 * 模拟 EasyTier 客户端 A 的 synced_route_info（peer_ospf_route.rs 语义）：
 * - peer_infos 仅在 version 更大时覆盖（route_id 变化忽略，测试不模拟）；
 * - conn_map 行仅在 version 严格大于旧版本时覆盖（update_conn_info_one_peer）；
 * - foreign_network 仅在 version 严格大于旧版本时覆盖（update_foreign_network）。
 */
class ClientRouteState {
  constructor(myPeerId) {
    this.myPeerId = myPeerId;
    this.peerInfos = new Map();
    this.connRows = new Map();
    this.foreign = new Map();
    this.pushCount = 0;
  }

  apply(req) {
    this.pushCount += 1;
    const items = (req.peerInfos && req.peerInfos.items) || [];
    for (const info of items) {
      const pid = Number(info.peerId);
      if (!Number.isInteger(pid) || pid <= 0) continue;
      const old = this.peerInfos.get(pid);
      const ver = Number(info.version) || 0;
      if (!old || ver > (Number(old.version) || 0)) this.peerInfos.set(pid, info);
    }
    const bm = req.connBitmap || (req.connInfo && req.connInfo.connBitmap);
    if (bm) {
      const ids = (bm.peerIds || []).map((p) => ({ peerId: Number(p.peerId), version: Number(p.version) || 0 }));
      const n = ids.length;
      const bytes = bm.bitmap || new Uint8Array(0);
      for (let i = 0; i < n; i++) {
        const pv = ids[i];
        const connected = new Set();
        for (let j = 0; j < n; j++) {
          const bitIdx = i * n + j;
          if ((bytes[(bitIdx / 8) | 0] || 0) & (1 << (bitIdx % 8))) connected.add(ids[j].peerId);
        }
        for (const pid of [pv.peerId, ...connected]) {
          if (!this.peerInfos.has(pid)) {
            this.peerInfos.set(pid, { peerId: pid, version: 0, cost: 0, hostname: '' });
          }
        }
        const old = this.connRows.get(pv.peerId);
        if (!old || pv.version > old.version) {
          this.connRows.set(pv.peerId, { version: pv.version, connected });
        }
      }
    }
    const fni = req.foreignNetworkInfos;
    if (fni && fni.infos) {
      for (const item of fni.infos) {
        const k = `${item.key.peerId}:${item.key.networkName}`;
        const old = this.foreign.get(k);
        const ver = Number(item.value.version) || 0;
        if (!old || ver > old.version) {
          this.foreign.set(k, { version: ver, foreignPeerIds: (item.value.foreignPeerIds || []).map(Number) });
        }
      }
    }
  }

  /** 按客户端有向图语义判断 start -> target 可达（仅 version!=0 的节点/边） */
  reachable(target) {
    if ((Number((this.peerInfos.get(target) || {}).version) || 0) === 0) return false;
    const seen = new Set([this.myPeerId]);
    const queue = [this.myPeerId];
    while (queue.length) {
      const cur = queue.shift();
      const row = this.connRows.get(cur);
      if (!row) continue;
      for (const next of row.connected) {
        if (seen.has(next)) continue;
        if ((Number((this.peerInfos.get(next) || {}).version) || 0) === 0) continue;
        if (next === target) return true;
        seen.add(next);
        queue.push(next);
      }
    }
    return false;
  }
}

function drainPushes(ws, client) {
  for (const req of decodeRoutePushes(ws.sent)) client.apply(req);
  ws.sent.length = 0;
  if (activeRoom && ws._groupKey != null && ws._peerId != null) {
    const s = activeRoom.pm.getSession(ws._groupKey, ws._peerId, false);
    if (s && s.pendingTxn) {
      const pending = s.pendingTxn;
      const sid = s.dstSessionId || '1001';
      const isInit = s.dstIsInitiator;
      activeRoom.pm.updateRemoteState(s, sid, isInit);
      if (!s.pendingTxn) s.pendingTxn = pending;
      activeRoom.pm.commitPendingPush(ws._groupKey, ws._peerId, pending.txnId, {}, Date.now());
    }
  }
}

async function seedPreRestoreRoom() {
  const storage = new MemStorage();
  const state = new FakeState(storage);
  const room = await makeRoom(state);

  const wsA = new FakeWs();
  room._acceptSocket(wsA);
  assert.equal(room._registerHandshakedPeer(wsA, {
    peerId: PEER_A, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  await handleRpcRequest(
    room._rpcCtx(), wsA, { fromPeerId: PEER_A, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_A, 1001n, [peerInfo(PEER_A, { hostname: 'et-cfr-a' })])
  );
  const client = new ClientRouteState(PEER_A);
  drainPushes(wsA, client);

  // 旧节点先加入再离开：制造恢复前较高的连接行版本（真实故障中为 4）
  const wsOldB = new FakeWs();
  room._acceptSocket(wsOldB);
  assert.equal(room._registerHandshakedPeer(wsOldB, {
    peerId: PEER_B_OLD, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  await handleRpcRequest(
    room._rpcCtx(), wsOldB, { fromPeerId: PEER_B_OLD, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_B_OLD, 2002n, [peerInfo(PEER_B_OLD, { hostname: 'et-old-b' })])
  );
  drainPushes(wsA, client);
  drainPushes(wsOldB, new ClientRouteState(PEER_B_OLD));
  room._cleanupPeer(wsOldB, 'close');
  wsOldB.readyState = 3;
  state.sockets.delete(wsOldB);
  drainPushes(wsA, client);

  const oldServerRowVersion = client.connRows.get(SERVER_ID)?.version;
  const oldForeignVersion = client.foreign.get(`${SERVER_ID}:public_server`)?.version;
  assert.ok(oldServerRowVersion > 0, 'A must have a saved relay conn row before restore');

  await room._flushState();
  const meta = JSON.parse(wsA.attachment);
  assert.equal(meta.peerId, PEER_A);
  return {
    storage, meta, client, oldServerRowVersion, oldForeignVersion,
    highWaterBefore: room.pm.connVersionHighWater,
  };
}

test('restore: new node B join pushes conn row with server<->B edge whose version beats old client state', async () => {
  const { storage, meta, client, oldServerRowVersion, oldForeignVersion, highWaterBefore } =
    await seedPreRestoreRoom();

  // 模拟 DO 驱逐：同一 storage + 仅保留 A 的 attachment（无内存 SecurePeer/房间状态）
  const state2 = new FakeState(storage);
  const wsA = new FakeWs(meta);
  state2.acceptWebSocket(wsA);
  const room2 = await makeRoom(state2);
  // secure.6：TIGHT 模式下落盘高水位已覆盖所有已发出版本，恢复不再重复 +32768
  // 余量（避免每次 DO 唤醒版本号膨胀）；下一次推送生成的新 conn 行版本仍严格
  // 大于恢复前客户端已见版本（下方断言）。
  assert.equal(room2.pm.connVersionHighWater, highWaterBefore,
    'TIGHT restore must not add a per-wake margin to connVersionHighWater');
  assert.equal(room2.pm.connVersionHighWater, (await storage.get('room_state')).connVersionHighWater,
    'restored highWater must match persisted state before serving');
  assert.equal((await storage.get('room_state')).v, 9); // v9: restoreGrace 字段

  // 恢复后 A 的下一次 OSPF 同步请求：中继应发送版本严格大于恢复前的新 conn 行
  await handleRpcRequest(
    room2._rpcCtx(), wsA, { fromPeerId: PEER_A, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_A, 1001n, [], true)
  );
  const restorePushes = decodeRoutePushes(wsA.sent);
  assert.ok(restorePushes.length > 0, 'A must receive route push after restore');
  drainPushes(wsA, client);
  const restoredServerRowVersion = client.connRows.get(SERVER_ID)?.version;
  assert.ok(restoredServerRowVersion > oldServerRowVersion,
    `restored conn row version ${restoredServerRowVersion} must be > old ${oldServerRowVersion}`);
  assert.equal(restorePushes.some((p) => p.foreignNetworkInfos && p.foreignNetworkInfos.infos?.length),
    false, 'D1: relay must not fabricate foreignNetworkInfos');

  // 新节点 B 加入并自报 RoutePeerInfo
  const wsB = new FakeWs();
  room2._acceptSocket(wsB);
  assert.equal(room2._registerHandshakedPeer(wsB, {
    peerId: PEER_B, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  await handleRpcRequest(
    room2._rpcCtx(), wsB, { fromPeerId: PEER_B, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_B, 3003n, [peerInfo(PEER_B, { hostname: 'et-cfr-b' })])
  );

  const framesForA = wsA.sent;
  const pushes = decodeRoutePushes(framesForA);
  assert.ok(pushes.length > 0, 'old node A must receive broadcast route update on B join');
  drainPushes(wsA, client);

  const last = pushes[pushes.length - 1];
  const peerIds = (last.peerInfos && last.peerInfos.items || []).map((p) => Number(p.peerId));
  assert.ok(peerIds.includes(PEER_B), 'route update to A must include new node B peer_info');
  const bm = last.connBitmap || (last.connInfo && last.connInfo.connBitmap);
  assert.ok(bm, 'route update to A must carry conn bitmap with relay<->B relation');
  const ids = (bm.peerIds || []).map((p) => Number(p.peerId));
  assert.ok(ids.includes(PEER_B), 'conn bitmap must include new node B');
  const idxServer = ids.indexOf(SERVER_ID);
  const idxB = ids.indexOf(PEER_B);
  assert.ok(idxServer >= 0 && idxB >= 0);
  const n = ids.length;
  const bit = (r, c) => ((bm.bitmap[(r * n + c) / 8 | 0] || 0) & (1 << ((r * n + c) % 8))) !== 0;
  assert.ok(bit(idxServer, idxB) && bit(idxB, idxServer),
    'conn bitmap must contain relay<->new-node edge');
  const serverRow = bm.peerIds.find((p) => Number(p.peerId) === SERVER_ID);
  assert.ok(Number(serverRow.version) > restoredServerRowVersion,
    'relay conn row version must advance when B joins');

  assert.ok(client.reachable(PEER_B),
    'client A must see new node B reachable via relay after restore + B join');
  assert.ok(client.peerInfos.has(PEER_B));
});

test('dev rehydrate: highWater advances and later new node C is visible to old node A', async () => {
  const { storage, meta, client, oldServerRowVersion } =
    await seedPreRestoreRoom();
  const state = new FakeState(storage);
  const wsA = new FakeWs(meta);
  state.acceptWebSocket(wsA);
  const room = await makeRoom(state);
  const highWaterBeforeRehydrate = room.pm.connVersionHighWater;

  const res = await room._devForceRehydrate();
  assert.equal(res.ok, true);
  assert.equal(room.pm.connVersionHighWater, highWaterBeforeRehydrate,
    'TIGHT dev rehydrate must not add a per-wake margin to connVersionHighWater');
  assert.equal((await storage.get('room_state')).connVersionHighWater, room.pm.connVersionHighWater);
  // fake ws 无 _secure，_devForceRehydrate 不自动推送；手动触发全量推送模拟恢复后同步
  await room._pushRoute(wsA, true);
  drainPushes(wsA, client);
  assert.ok((client.connRows.get(SERVER_ID)?.version || 0) > oldServerRowVersion);

  const PEER_C = 444444;
  const wsC = new FakeWs();
  room._acceptSocket(wsC);
  assert.equal(room._registerHandshakedPeer(wsC, {
    peerId: PEER_C, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  await handleRpcRequest(
    room._rpcCtx(), wsC, { fromPeerId: PEER_C, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_C, 4004n, [peerInfo(PEER_C, { hostname: 'et-cfr-c' })])
  );
  drainPushes(wsA, client);
  assert.ok(client.reachable(PEER_C),
    'old node A must see node C joined after dev rehydrate');
});

test('route push flushes highWater before sending when unsaved window would be exceeded', async () => {
  const storage = new MemStorage();
  const state = new FakeState(storage);
  const room = await makeRoom(state);
  const wsA = new FakeWs();
  room._acceptSocket(wsA);
  assert.equal(room._registerHandshakedPeer(wsA, {
    peerId: PEER_A, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  await handleRpcRequest(
    room._rpcCtx(), wsA, { fromPeerId: PEER_A, toPeerId: SERVER_ID },
    syncRequestBytes(PEER_A, 1001n, [peerInfo(PEER_A, { hostname: 'et-cfr-a' })])
  );
  const sentBefore = wsA.sent.length;
  {
    const s = room.pm.getSession(wsA._groupKey, wsA._peerId, false);
    if (s && s.pendingTxn) {
      const pending = s.pendingTxn;
      const sid = s.dstSessionId || '1001';
      const isInit = s.dstIsInitiator;
      room.pm.updateRemoteState(s, sid, isInit);
      if (!s.pendingTxn) s.pendingTxn = pending;
      room.pm.commitPendingPush(wsA._groupKey, wsA._peerId, pending.txnId, {}, Date.now());
    }
  }
  const persistedBefore = (await storage.get('room_state')).connVersionHighWater;
  // 模拟未落盘窗口刚好达到上限：下一次推送若不先落盘就会越界
  room.pm.connVersionHighWater = persistedBefore + CONN_VERSION_PERSIST_WINDOW;
  await room._pushRoute(wsA, true);
  const saved = await storage.get('room_state');
  assert.ok(saved.connVersionHighWater > persistedBefore,
    'push path must flush highWater before sending when window is exhausted');
  const pushes = decodeRoutePushes(wsA.sent.slice(sentBefore));
  assert.ok(pushes.length > 0, 'push must be sent after flush');
  let maxSent = 0;
  for (const req of pushes) {
    const bm = req.connBitmap || (req.connInfo && req.connInfo.connBitmap);
    for (const p of (bm && bm.peerIds) || []) maxSent = Math.max(maxSent, Number(p.version) || 0);
    for (const it of (req.foreignNetworkInfos && req.foreignNetworkInfos.infos) || []) {
      maxSent = Math.max(maxSent, Number(it.value && it.value.version) || 0);
    }
  }
  assert.ok(maxSent > 0);
  assert.ok(maxSent <= saved.connVersionHighWater + CONN_VERSION_PERSIST_WINDOW,
    `sent version ${maxSent} must stay within persisted highWater + window`);
});
