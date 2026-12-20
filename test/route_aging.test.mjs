import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager } from '../src/peer_manager.js';
import { ROUTE_INFO_TTL_MS, ROUTE_INFO_UNREACHABLE_MS } from '../src/constants.js';
import { RelayRoom } from '../src/room.js';
import { handleRpcRequest, buildRpcRequest, encodeRoutePush } from '../src/rpc.js';
import { toU64Long } from '../src/proto.js';
import { protoTypes } from '../src/proto.js';
import { buildPacket } from '../src/packet.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const X = 444444;
const NETWORK = 'unit-aging';
const DIGEST = 'f'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

function makePm(extra = {}) {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
    ...extra,
  });
}

function edge(push, fromId, toId) {
  const bm = push.connBitmap;
  if (!bm) return 0;
  const ids = bm.peerIds.map((p) => p.peerId);
  const n = ids.length;
  const r = ids.indexOf(fromId);
  const c = ids.indexOf(toId);
  if (r < 0 || c < 0) return 0;
  const i = r * n + c;
  return (bm.bitmap[(i / 8) | 0] >> (i % 8)) & 1;
}

test('B1/B12: equal/lower version rejected and does not refresh updatedAt; higher accepted', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  const t0 = Date.now() - 5000;
  const info1 = { peerId: A, version: 1, hostname: 'a1' };
  assert.equal(pm.updatePeerInfo(GK, info1, null, 'direct').changed, true);
  const g = pm.getGroup(GK);
  g.infoUpdatedAt.set(A, t0);
  // 等版本、低版本：拒绝且不刷新 infoUpdatedAt
  assert.equal(pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a-eq' }, null, 'direct').changed, false);
  assert.equal(pm.updatePeerInfo(GK, { peerId: A, version: 0, hostname: 'a-low' }, null, 'direct').changed, false);
  assert.equal(g.infoUpdatedAt.get(A), t0);
  assert.equal(g.infos.get(A).hostname, 'a1');
  // 严格更高版本：接受
  assert.equal(pm.updatePeerInfo(GK, { peerId: A, version: 2, hostname: 'a2' }, null, 'direct').changed, true);
  assert.equal(g.infos.get(A).hostname, 'a2');
  assert.notEqual(g.infoUpdatedAt.get(A), t0);
});

test('B3/K2/B2/B4: any sender with higher version updates; peer_route_id change alone cannot roll back', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 5, hostname: 'a5', peerRouteId: 7 }, null, 'direct');
  // transit 以更高版本更新在线直连成员 A（K2 现网日志路径）
  const r1 = pm.updatePeerInfo(
    GK, { peerId: A, version: 6, hostname: 'a6', peerRouteId: 7 }, null, 'transit', B
  );
  assert.equal(r1.changed, true);
  assert.equal(pm.getGroup(GK).infos.get(A).hostname, 'a6');
  // 同 peer_route_id 变化但版本更低：不得覆盖（B2/B4）
  const r2 = pm.updatePeerInfo(
    GK, { peerId: A, version: 3, hostname: 'a3', peerRouteId: 99 }, null, 'direct'
  );
  assert.equal(r2.changed, false);
  assert.equal(pm.getGroup(GK).infos.get(A).hostname, 'a6');
  // direct 低版本也不能覆盖高版本 transit 条目
  pm.updatePeerInfo(GK, { peerId: C, version: 10, hostname: 'c10' }, null, 'transit', B);
  assert.equal(pm.updatePeerInfo(GK, { peerId: C, version: 2, hostname: 'c2' }, null, 'direct').changed, false);
  assert.equal(pm.getGroup(GK).infos.get(C).version, 10);
});

test('B6/G7: disconnect/reconnect keeps route+conn entries; aging removes at 90s unreachable / 3660s death', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
  pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [B, SERVER_ID] }], B);
  pm.removePeer(GK, B);
  const g = pm.getGroup(GK);
  assert.ok(g.infos.has(B), 'B info must be kept after disconnect');
  assert.ok(g.connMap.has(B), 'B conn row must be kept after disconnect');
  pm.addPeer(GK, B, { readyState: 1 });
  assert.ok(g.infos.has(B), 'reconnect must not delete B info');
  assert.ok(g.connMap.has(B), 'reconnect must not delete B conn row');

  // B 重新在线（直接连 server 可达）；A 也在线；把 B 断开且把 server 直连移除 -> 90s 后不可达删除
  const now = Date.now();
  pm.removePeer(GK, B);
  // 让 B 的 infoUpdatedAt 超出 90s：因为 B 不在 g.peers 且无入边（B 行 B->server 不能从 server 到达 B）
  g.infoUpdatedAt.set(B, now - ROUTE_INFO_UNREACHABLE_MS - 1000);
  const out1 = pm.cleanupExpiredRouteInfos(now);
  const removed1 = out1.flatMap((x) => x.removed);
  assert.ok(removed1.includes(B), 'unreachable B must be removed after 90s');
  assert.equal(g.connMap.has(B), false, 'conn row removed with peer');
  // secure.5（REPORT §13）：在线已认证直连 A 的 info 不因本地时间判断被删
  g.infoUpdatedAt.set(A, now - ROUTE_INFO_TTL_MS - 1000);
  const out2 = pm.cleanupExpiredRouteInfos(now);
  assert.equal(out2.flatMap((x) => x.removed).includes(A), false,
    'online peer info must not be removed by relay time check');
  assert.ok(g.infos.has(A));
  // 断线时刷新本地接收时间基线，按官方 90s 不可达/3660s 死亡清理
  // （secure.5 审核 #6：避免在线豁免期间积旧的 updatedAt 导致断线即删）
  pm.removePeer(GK, A);
  assert.equal(pm.cleanupExpiredRouteInfos(now).flatMap((x) => x.removed).includes(A), false,
    'just-disconnected peer gets unreachable grace window');
  const out3 = pm.cleanupExpiredRouteInfos(now + ROUTE_INFO_UNREACHABLE_MS + 1000);
  assert.ok(out3.flatMap((x) => x.removed).includes(A),
    'offline peer removed after 90s unreachable window');
});

test('B7: reachable multi-hop transit entry survives 90s, dies at 3660s', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'c' }, null, 'transit', A);
  // A 上报连接行 A -> C，使 C 经 A 在拓扑上可达
  pm.updateConnInfo(GK, [{ peerId: A, version: 1, connectedPeerIds: [C] }], A);
  const g = pm.getGroup(GK);
  const now = Date.now();
  g.infoUpdatedAt.set(C, now - ROUTE_INFO_UNREACHABLE_MS - 5000);
  let out = pm.cleanupExpiredRouteInfos(now);
  assert.equal(out.flatMap((x) => x.removed).includes(C), false,
    'topologically reachable C must not be removed at 90s');
  g.infoUpdatedAt.set(C, now - ROUTE_INFO_TTL_MS - 5000);
  out = pm.cleanupExpiredRouteInfos(now);
  assert.ok(out.flatMap((x) => x.removed).includes(C), 'C removed after 3660s death');
});

test('C11: connMap-only legacy row is aged and cleaned', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  const g = pm.getGroup(GK);
  const now = Date.now();
  g.connMap.set(X, {
    connected: new Set([X]), version: 3, updatedAt: now - ROUTE_INFO_UNREACHABLE_MS - 1000,
    selfReported: false,
  });
  const out = pm.cleanupExpiredRouteInfos(now);
  assert.ok(out.flatMap((x) => x.removed).includes(X));
  assert.equal(g.connMap.has(X), false);
});

test('C1: connected set preserved as reported (no auto self/diagonal) and no forced diagonal bit', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [C] }], B);
  const g = pm.getGroup(GK);
  assert.deepEqual(Array.from(g.connMap.get(B).connected), [C]);
  const push = pm.buildRoutePush(GK, A, true, true, null);
  assert.equal(edge(push, B, B), 0, 'no forced diagonal bit');
  assert.equal(edge(push, B, C), 1, 'reported edge preserved');
});

test('C5/C6: unreachable conn rows and info-only nodes are excluded from bitmap', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'transit', A); // B 不可达（无入边）
  pm.updateConnInfo(GK, [{ peerId: B, version: 4, connectedPeerIds: [C] }], B);
  const push = pm.buildRoutePush(GK, A, true, true, null);
  const ids = push.connBitmap.peerIds.map((p) => p.peerId);
  assert.equal(ids.includes(B), false, 'unreachable conn row must not be in bitmap');
  assert.equal(ids.includes(C), false, 'neighbor of unreachable row must not be in bitmap');
  // 仅 info、无 conn 行的节点不进入 bitmap
  pm.updateConnInfo(GK, [{ peerId: A, version: 2, connectedPeerIds: [A, SERVER_ID] }], A);
  pm.updatePeerInfo(GK, { peerId: X, version: 1 }, null, 'transit', A);
  const push2 = pm.buildRoutePush(GK, A, true, true, null);
  assert.equal(push2.connBitmap.peerIds.some((p) => p.peerId === X), false);
});

test('C7: connPeerList chosen when target supports it and is smaller; bitmap otherwise', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.updatePeerInfo(GK, {
    peerId: A, version: 1, featureFlag: { supportConnListSync: true },
  }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  pm.updateConnInfo(GK, [{ peerId: B, version: 2, connectedPeerIds: [B, SERVER_ID, A] }], B);
  // 放大节点集合使 bitmap（N^2/8）明显大于 peerList，触发 C7 选择条件
  for (let i = 0; i < 10; i++) pm.addPeer(GK, 5000 + i, { readyState: 1 });
  const pushList = pm.buildRoutePush(GK, A, true, true, null);
  assert.ok(pushList.connPeerList, 'target supports conn list -> peer list used');
  assert.equal(pushList.connBitmap, null);
  // 回归：protoTypes 必须导出 RouteConnPeerList，encodeRoutePush 能编码 peerList
  const encoded = encodeRoutePush(pushList);
  const decoded = protoTypes().SyncRouteInfoRequest.decode(encoded);
  assert.ok(decoded.connPeerList, 'encoded SyncRouteInfoRequest must carry connPeerList');
  assert.equal(decoded.connPeerList.peerConnInfos.length,
    pushList.connPeerList.peerConnInfos.length);
  assert.deepEqual(
    pushList.connPeerList.peerConnInfos.map((r) => r.peerId.peerId).sort(),
    [SERVER_ID, B].sort()
  );
  // 目标不支持 supportConnListSync -> bitmap
  pm.updatePeerInfo(GK, {
    peerId: A, version: 2, featureFlag: { supportConnListSync: false },
  }, null, 'direct');
  const pushBitmap = pm.buildRoutePush(GK, A, true, true, null);
  assert.ok(pushBitmap.connBitmap);
  assert.equal(pushBitmap.connPeerList, null);
});

test('B10/C4: default caps accept 1000B entry and 129 route entries', () => {
  const pm = makePm();
  const raw = new Uint8Array(1000);
  raw[0] = 0x08;
  const r = pm.updatePeerInfo(GK, {
    peerId: A, version: 1, hostname: 'a', proxyCidrs: ['10.0.0.0/8'],
  }, raw, 'direct');
  assert.equal(r.changed, true);
  assert.equal(r.oversized, undefined);
  for (let i = 0; i < 129; i++) {
    const pid = 10000 + i;
    const res = pm.updatePeerInfo(GK, { peerId: pid, version: 1, hostname: `p${i}` }, null, 'transit', A);
    assert.equal(res.changed, true, `entry ${i} should be accepted under default cap`);
  }
  assert.ok(pm.getGroup(GK).infos.size >= 129);
});

test('K6: oversized sync frame is truncated with warning, connection is not closed', async () => {
  const env = {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    MAX_SYNC_ITEMS: '2',
    LOG_LEVEL: 'error',
  };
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
    constructor() { this.attachment = null; this.readyState = 1; this.sent = []; this.closed = null; }
    serializeAttachment(o) { this.attachment = JSON.stringify(o); }
    deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
    send(b) { this.sent.push(Buffer.from(b)); }
    close(c, r) { this.readyState = 3; this.closed = { code: c, reason: r }; }
  }
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  const ws = new FakeWs();
  state.acceptWebSocket(ws);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId: A, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  const rpc = buildRpcRequest({
    fromPeer: A,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1, domainName: NETWORK,
    },
    innerMessage: {
      type: 'SyncRouteInfoRequest',
      message: {
        myPeerId: A,
        mySessionId: toU64Long(100),
        isInitiator: true,
        peerInfos: {
          items: [
            { peerId: A, version: 1, hostname: 'a' },
            { peerId: B, version: 1, hostname: 'b' },
            { peerId: X, version: 1, hostname: 'x' },
          ],
        },
      },
    },
    domainName: NETWORK,
  });
  const zc = buildPacket(A, SERVER_ID, PacketType.RpcReq, rpc);
  await room.webSocketMessage(ws, zc);
  assert.equal(ws.closed, null, 'connection must stay open');
  assert.equal(room.counters.routeFlooded, 1);
  const g = room.pm.getGroup(GK);
  assert.ok(g.infos.has(A) && g.infos.has(B));
  assert.equal(g.infos.has(X), false, 'excess items truncated');
});

test('F2 round2: aggregate conn neighbors and derived bitmap nodes are hard-bounded', () => {
  const pm = makePm({ maxRoutesPerGroup: 50 });
  const rowPids = [];
  for (let i = 0; i < 50; i++) {
    const pid = 1000 + i;
    rowPids.push(pid);
    pm.addPeer(GK, pid, { readyState: 1 });
    pm.updatePeerInfo(GK, { peerId: pid, version: 1, hostname: `p${i}` }, null, 'direct');
  }
  // 50 行 × 256 个不同未知邻居：要求聚合存储与派生 bitmap 均被硬上限约束
  const rows = [];
  let neighborBase = 50000;
  for (const pid of rowPids) {
    const connected = [];
    for (let c = 0; c < 256; c++) connected.push(neighborBase++);
    rows.push({ peerId: pid, version: 1, connectedPeerIds: connected });
  }
  pm.updateConnInfo(GK, rows, rowPids[0]);
  const g = pm.getGroup(GK);
  let totalConnected = 0;
  for (const row of g.connMap.values()) totalConnected += row.connected.size;
  assert.ok(totalConnected <= Math.max(4096, 50 * 16),
    `aggregate connected budget exceeded: ${totalConnected}`);
  let push;
  assert.doesNotThrow(() => {
    push = pm.buildRoutePush(GK, rowPids[0], true, true, 1n);
  });
  assert.ok(push && push.connBitmap);
  assert.ok(push.connBitmap.peerIds.length <= 2048,
    `bitmap nodes bounded, got ${push.connBitmap.peerIds.length}`);
  assert.ok(push.connBitmap.bitmap.length <= Math.ceil((2048 * 2048) / 8),
    `bitmap bytes bounded, got ${push.connBitmap.bitmap.length}`);
});
