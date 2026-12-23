import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager, UPDATE_PEER_INFO_PERIOD_MS } from '../src/peer_manager.js';
import {
  ROUTE_INFO_TTL_MS, ROUTE_INFO_UNREACHABLE_MS, ROUTE_INFO_RESTORE_GRACE_MS,
} from '../src/constants.js';
import { buildConfig, RelayRoom } from '../src/room.js';

const SERVER_ID = 4294967294;
const A = 111001;
const B = 222002;
const X = 333003;
const C = 444004;
const NETWORK = 'unit-online-baseline';
const DIGEST = 'e'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;
const T0 = 1_800_000_000_000;

function makePm(extra = {}) {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'easytier-cf-relay/test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
    routeInfoTtlMs: ROUTE_INFO_TTL_MS,
    routeInfoUnreachableMs: ROUTE_INFO_UNREACHABLE_MS,
    routeRestoreGraceMs: ROUTE_INFO_RESTORE_GRACE_MS,
    updatePeerInfoPeriodMs: UPDATE_PEER_INFO_PERIOD_MS,
    ...extra,
  });
}

function withClock(nowRef, fn) {
  const orig = Date.now;
  Date.now = () => nowRef.t;
  try {
    return fn();
  } finally {
    Date.now = orig;
  }
}

function addInfo(pm, pid, version, hostname = `et-${pid}`) {
  const r = pm.updatePeerInfo(GK, { peerId: pid, version, hostname }, null, 'direct');
  assert.equal(r.changed, true);
}

test('secure.7 dev clock scale: only with DEV_FORCE_REHYDRATE, never scales client-side 90s/45s constants', () => {
  const prod = buildConfig({ DEV_CLOCK_SCALE: '10' });
  assert.equal(prod.devClockScale, 1);
  assert.equal(prod.routeInfoTtlMs, ROUTE_INFO_TTL_MS);
  assert.equal(prod.updatePeerInfoPeriodMs, UPDATE_PEER_INFO_PERIOD_MS);
  const off = buildConfig({ DEV_FORCE_REHYDRATE: '0', DEV_CLOCK_SCALE: '10' });
  assert.equal(off.devClockScale, 1);
  assert.equal(off.routeInfoTtlMs, ROUTE_INFO_TTL_MS);
  const dev = buildConfig({
    DEV_FORCE_REHYDRATE: '1', DEV_CLOCK_SCALE: '10', REQUIRE_SECURE_MODE: '0',
  });
  assert.equal(dev.devClockScale, 10);
  assert.equal(dev.updatePeerInfoPeriodMs, 360_000);
  assert.equal(dev.routeInfoTtlMs, 366_000);
  // 客户端未缩的常数保持原值
  assert.equal(dev.routeInfoUnreachableMs, 90_000);
  assert.equal(dev.routeRestoreGraceMs, 120_000);
  assert.equal(dev.relayInitiatorKeepaliveMs, 25_000);
  assert.equal(dev.serverPingIdleMs, 40_000);
  assert.equal(dev.peerIdleTimeoutMs, 75_000);
  assert.equal(dev.sweepIntervalMs, 15_000);
  const bad = buildConfig({ DEV_FORCE_REHYDRATE: '1', DEV_CLOCK_SCALE: 'nope' });
  assert.equal(bad.devClockScale, 1);
});

test('secure.7: online devices cross >=2 expiry lines; persisted baseline stays fresh; versions monotonic across rebuild', () => {
  const now = { t: T0 };
  const cfg = {
    routeInfoTtlMs: 366_000,
    updatePeerInfoPeriodMs: 360_000,
    routeRestoreGraceMs: 120_000,
  };
  withClock(now, () => {
    let pm = makePm(cfg);
    pm.addPeer(GK, A, { id: 'a' });
    pm.addPeer(GK, B, { id: 'b' });
    addInfo(pm, A, 1);
    addInfo(pm, B, 1);
    pm.updateConnInfo(GK, [{ peerId: A, version: 1, connectedPeerIds: [SERVER_ID] }], A);
    let saved = pm.toPersisted();
    let maxServerVer = pm.buildServerInfo(GK, now.t).version;
    assert.equal(maxServerVer, 1);
    const bumpTimes = [];
    for (let i = 0; i < 54; i++) { // 54 * 15s = 810s > 2 * 366s
      now.t += 15_000;
      const changed = pm.refreshOnlinePeerBaselines(now.t);
      if (changed) pm._invalidateRouteTable(pm.getGroup(GK));
      const st = pm.maintainServerInfo(GK, now.t);
      if (st.bumped) {
        bumpTimes.push(now.t - T0);
        maxServerVer = Math.max(maxServerVer, st.info.version);
      }
      const out = pm.cleanupExpiredRouteInfos(now.t);
      assert.equal(out.flatMap((x) => x.removed).includes(A), false);
      assert.equal(out.flatMap((x) => x.removed).includes(B), false);
      // 定期模拟 DO 重建：只按持久化快照恢复后（无 live socket）先清扫再重连
      if (i % 9 === 8) {
        saved = pm.toPersisted();
        const g = pm.getGroup(GK);
        assert.ok(now.t - g.infoUpdatedAt.get(A) <= 25_000,
          'online baseline must be persisted fresh while online');
        const rebuilt = makePm(cfg);
        rebuilt.loadPersisted(saved);
        const before = rebuilt.cleanupExpiredRouteInfos(now.t + 1000)
          .flatMap((x) => x.removed);
        assert.equal(before.includes(A), false, 'no online id expiry right after DO rebuild');
        assert.equal(before.includes(B), false, 'no online id expiry right after DO rebuild');
        // 设备重连（同 peerId 新 socket，不 bump 版本也应刷新基线并清宽限）
        rebuilt.addPeer(GK, A, { id: 'a2' });
        rebuilt.addPeer(GK, B, { id: 'b2' });
        rebuilt.refreshOnlinePeerBaselines(now.t);
        const gb = rebuilt.getGroup(GK);
        assert.equal(gb.restoreGrace.has(A), false, 'online refresh clears restore grace');
        const after = rebuilt.cleanupExpiredRouteInfos(now.t + 20_000)
          .flatMap((x) => x.removed);
        assert.equal(after.length, 0);
        const st2 = rebuilt.maintainServerInfo(GK, now.t);
        assert.ok(st2.info.version >= maxServerVer, 'server version never regresses across rebuild');
        assert.ok(now.t - gb.infoUpdatedAt.get(A) <= 20_000);
        pm = rebuilt;
        pm.addPeer(GK, A, { id: 'a3' });
        pm.addPeer(GK, B, { id: 'b3' });
      }
    }
    assert.deepEqual(bumpTimes.slice(0, 2), [360_000, 720_000], 'server bump period scaled/periodic');
  });
});

test('secure.7: DO rebuild with storage lag (unflushed close/last update) + reconnect grace', () => {
  const now = { t: T0 };
  const cfg = { routeRestoreGraceMs: 120_000 };
  withClock(now, () => {
    const pm = makePm(cfg);
    pm.addPeer(GK, A, { id: 'a' });
    addInfo(pm, A, 1);
    pm.refreshOnlinePeerBaselines(now.t);
    const snap = pm.toPersisted();
    // 模拟在线期间 30s 内的内存更新（close refresh/新版本）尚未落盘就被驱逐。
    now.t += 30_000;
    pm.removePeer(GK, A); // 内存刷新 infoUpdatedAt=now
    assert.equal(pm.getGroup(GK).infoUpdatedAt.get(A), now.t);
    const rebuilt = makePm(cfg);
    rebuilt.loadPersisted(snap); // 恢复点是 30s 前的 storage 快照
    assert.equal(rebuilt.getGroup(GK).infoUpdatedAt.get(A), T0,
      'storage recovery point keeps pre-throttle persisted timestamp');
    assert.equal(rebuilt.getGroup(GK).peers.size, 0);
    // 重建后、设备重连前清扫：不得删除（onlinePeers 快照给重连宽限）
    let out = rebuilt.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false);
    assert.ok(rebuilt.getGroup(GK).restoreGrace.has(A));
    // 宽限内 90s 不可达线也不得删已恢复的在线设备
    now.t += 80_000; // 距快照 110s > 90s
    out = rebuilt.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false);
    // 设备重连刷新基线并清宽限
    now.t += 5_000;
    rebuilt.addPeer(GK, A, { id: 'a2' });
    rebuilt.refreshOnlinePeerBaselines(now.t);
    assert.equal(rebuilt.getGroup(GK).restoreGrace.has(A), false);
    out = rebuilt.cleanupExpiredRouteInfos(now.t + 60_000);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false);
  });
});

test('secure.7: rebuild grace also protects stale persisted entries (death line) but expires -> true offline cleaned', () => {
  const now = { t: T0 };
  const cfg = { routeRestoreGraceMs: 120_000 };
  withClock(now, () => {
    const pm = makePm(cfg);
    pm.addPeer(GK, A, { id: 'a' });
    addInfo(pm, A, 1);
    // 构造「DO 驱逐前在线、但 storage 时间基线陈旧」的最坏情况
    const snap = pm.toPersisted();
    snap.groups[GK].infos[String(A)].updated = NOW_STALE();
    function NOW_STALE() { return now.t - ROUTE_INFO_TTL_MS - 10_000; }
    const rebuilt = makePm(cfg);
    now.t += 30_000; // 设备尚未重连
    rebuilt.loadPersisted(snap);
    const g = rebuilt.getGroup(GK);
    assert.ok(g.restoreGrace.get(A) > now.t);
    let out = rebuilt.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false,
      'reconnect grace suppresses death/unreachable cleanup of restored online entry');
    // 超过宽限仍未重连：真下线设备照常清理（不会永不清理）
    now.t += ROUTE_INFO_RESTORE_GRACE_MS + 5_000;
    out = rebuilt.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(A), true,
      'offline entry is cleaned after restore grace expires');
    assert.equal(g.infos.has(A), false);
  });
});

test('secure.7: legacy v8 stale entries get one-time restore grace; grace is persisted and never re-armed', () => {
  const now = { t: T0 };
  const cfg = { routeRestoreGraceMs: 120_000 };
  withClock(now, () => {
    const seed = makePm(cfg);
    seed.addPeer(GK, A, { id: 'a' });
    addInfo(seed, A, 1);
    const legacy = seed.toPersisted();
    legacy.v = 8;
    delete legacy.groups[GK].restoreGrace;
    delete legacy.groups[GK].onlinePeers;
    legacy.groups[GK].infos[String(A)].updated = now.t - ROUTE_INFO_TTL_MS - 10_000;
    const p1 = makePm(cfg);
    p1.loadPersisted(legacy);
    const g1 = p1.getGroup(GK);
    assert.equal(g1.restoreGrace.get(A), now.t + ROUTE_INFO_RESTORE_GRACE_MS);
    assert.equal(p1.cleanupExpiredRouteInfos(now.t + 1000).flatMap((x) => x.removed).length, 0);
    const v9 = p1.toPersisted();
    assert.equal(v9.v, 9);
    assert.equal(v9.groups[GK].restoreGrace[String(A)], now.t + ROUTE_INFO_RESTORE_GRACE_MS);
    // 下一次 DO 唤醒（v9 快照）：沿用同一 deadline，不重新武装
    now.t += 50_000;
    const p2 = makePm(cfg);
    p2.loadPersisted(v9);
    assert.equal(p2.getGroup(GK).restoreGrace.get(A), T0 + ROUTE_INFO_RESTORE_GRACE_MS,
      'v9 load must not extend persisted grace deadline');
    assert.equal(p2.cleanupExpiredRouteInfos(now.t).flatMap((x) => x.removed).length, 0);
    // 到期后照常清理
    now.t = T0 + ROUTE_INFO_RESTORE_GRACE_MS + 1;
    const out = p2.cleanupExpiredRouteInfos(now.t);
    assert.ok(out.flatMap((x) => x.removed).includes(A));
    // 已过期的 v9 grace 也不会在再次加载时重新武装
    const expiredSnap = seed.toPersisted();
    expiredSnap.groups[GK].infos[String(A)].updated = T0 - ROUTE_INFO_TTL_MS - 10_000;
    expiredSnap.groups[GK].restoreGrace = { [String(A)]: T0 - 1 };
    expiredSnap.groups[GK].onlinePeers = [];
    const p3 = makePm(cfg);
    p3.loadPersisted(expiredSnap);
    const out3 = p3.cleanupExpiredRouteInfos(T0);
    assert.ok(out3.flatMap((x) => x.removed).includes(A),
      'expired persisted grace must not re-arm on v9 reload');
  });
});

test('secure.7: true offline old ids still cleaned (90s unreachable / death), online ids kept', () => {
  const now = { t: T0 };
  withClock(now, () => {
    const pm = makePm({ routeInfoTtlMs: 366_000 });
    pm.addPeer(GK, A, { id: 'a' });
    addInfo(pm, A, 1);
    // X 为睡眠旧 id：已离线、不在 g.peers、不在 onlinePeers 快照
    addInfo(pm, X, 1);
    pm.removePeer(GK, X);
    let out = pm.cleanupExpiredRouteInfos(now.t + ROUTE_INFO_UNREACHABLE_MS + 1000);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false);
    assert.equal(out.flatMap((x) => x.removed).includes(X), true,
      'offline old id removed after 90s unreachable');
    // 经 A 可达的 transit C 只在死亡线（366s）删除
    addInfo(pm, C, 1);
    pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'c' }, null, 'transit', A);
    pm.updateConnInfo(GK, [{ peerId: A, version: 2, connectedPeerIds: [C] }], A);
    const g = pm.getGroup(GK);
    g.infoUpdatedAt.set(C, now.t - 200_000);
    out = pm.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(C), false, 'reachable transit survives 90s');
    g.infoUpdatedAt.set(C, now.t - 366_001);
    out = pm.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(C), true, 'transit dies at death line');
  });
});

test('secure.7: dev clock scale end-to-end (366s death line / 360s bump) in PeerManager', () => {
  const now = { t: T0 };
  const dev = buildConfig({
    DEV_FORCE_REHYDRATE: '1', DEV_CLOCK_SCALE: '10', REQUIRE_SECURE_MODE: '0',
  });
  withClock(now, () => {
    const pm = new PeerManager(dev);
    pm.addPeer(GK, B, { id: 'b' });
    addInfo(pm, B, 1);
    // 经在线 B 可达的 transit 条目 A：90s 不可达层不删，只受 3660s 死亡层约束
    pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'transit', B);
    pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [A] }], B);
    let out = pm.cleanupExpiredRouteInfos(now.t + 365_000);
    assert.equal(out.flatMap((x) => x.removed).includes(A), false);
    // 360s 周期 bump 生效
    let bumped = null;
    let ver = pm.buildServerInfo(GK, now.t).version;
    for (let s = 0; s <= 365; s += 15) {
      const st = pm.maintainServerInfo(GK, now.t + s * 1000);
      if (st.bumped && s > 0) { bumped = s; ver = st.info.version; break; }
    }
    assert.equal(bumped, 360, 'dev clock scales server bump to 360s');
    assert.ok(ver >= 2);
    out = pm.cleanupExpiredRouteInfos(now.t + 366_001);
    assert.equal(out.flatMap((x) => x.removed).includes(A), true,
      'dev clock scales death line to 366s');
  });
});

test('secure.7: /__dev/evict closes sockets, drops unflushed memory, reloads storage, cleans before reconnect', async () => {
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
    constructor() { this.readyState = 1; this.attachment = null; this.closed = null; }
    serializeAttachment(o) { this.attachment = JSON.stringify(o); }
    deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
    send() {}
    close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
  }
  const state = new FakeState();
  const env = {
    SERVER_PEER_ID: String(SERVER_ID), REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1', DEV_CLOCK_SCALE: '10', LOG_LEVEL: 'error',
  };
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  const wsa = new FakeWs();
  const wsb = new FakeWs();
  state.acceptWebSocket(wsa);
  state.acceptWebSocket(wsb);
  assert.equal(room._registerHandshakedPeer(wsa, { peerId: A, networkName: NETWORK, digestHex: DIGEST }), true);
  assert.equal(room._registerHandshakedPeer(wsb, { peerId: B, networkName: NETWORK, digestHex: DIGEST }), true);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
  await room._flushState();
  // 落盘后的内存变更（尚未 flush）必须在驱逐中丢弃
  room.pm.updatePeerInfo(GK, { peerId: A, version: 2, hostname: 'a-unflushed' }, null, 'direct');
  const res = await room._devForceEvict();
  assert.equal(res.ok, true);
  assert.equal(res.loaded, true);
  assert.equal(res.expired.includes(A), false);
  assert.equal(res.expired.includes(B), false);
  assert.equal(res.groups, 1);
  assert.equal(res.routes, 2);
  assert.equal(res.peers, 0, 'closed sockets are not registered after eviction');
  assert.equal(wsa.readyState, 3);
  assert.equal(wsb.readyState, 3);
  assert.ok(wsa.closed && wsb.closed);
  const g = room.pm.getGroup(GK);
  assert.equal(g.infos.get(A).version, 1, 'unflushed memory change dropped (storage recovery point)');
  assert.ok(g.restoreGrace.has(A) && g.restoreGrace.has(B), 'restored online peers get reconnect grace');
});

test('secure.7: alarm refreshes online baseline, flushes within 30s throttle, and adds no short alarm (R2)', async () => {
  class MemStorage {
    constructor() { this.map = new Map(); this.alarmAt = null; this.puts = []; }
    async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
    async put(k, v) { this.puts.push(k); this.map.set(k, structuredClone(v)); }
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
    constructor() { this.readyState = 1; this.attachment = null; this.sent = []; this.closed = null; }
    serializeAttachment(o) { this.attachment = JSON.stringify(o); }
    deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
    send(b) { this.sent.push(Buffer.from(b)); }
    close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
  }
  const realNow = Date.now;
  let now = T0;
  Date.now = () => now;
  try {
    const state = new FakeState();
    const env = {
      SERVER_PEER_ID: String(SERVER_ID), REQUIRE_SECURE_MODE: '0', LOG_LEVEL: 'error',
    };
    const room = new RelayRoom(state, env);
    await room._initPromise;
    await room._ensureAuditInit();
    const wsa = new FakeWs();
    const wsb = new FakeWs();
    state.acceptWebSocket(wsa);
    state.acceptWebSocket(wsb);
    assert.equal(room._registerHandshakedPeer(wsa, { peerId: A, networkName: NETWORK, digestHex: DIGEST }), true);
    assert.equal(room._registerHandshakedPeer(wsb, { peerId: B, networkName: NETWORK, digestHex: DIGEST }), true);
    room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
    room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
    await room._flushState();
    const saved0 = await state.storage.get('room_state');
    assert.equal(saved0.groups[GK].infos[String(A)].updated, T0);
    state.storage.puts.length = 0;
    state.storage.alarmAt = null;
    const alarmTimes = [];
    for (let i = 0; i < 4; i++) { // 4 × 15s = 60s
      now += 15_000;
      alarmTimes.push(now);
      for (const ws of [wsa, wsb]) {
        ws._lastSeen = now;
        ws._serverPingPending = false;
        ws._serverPingFailCount = 0;
        ws._peerId = ws._peerId ?? null;
      }
      // 保持在线身份（alarm 会读取 _peerId）
      if (wsa._peerId == null) wsa._peerId = A;
      if (wsb._peerId == null) wsb._peerId = B;
      wsa._groupKey = GK; wsb._groupKey = GK;
      await room.alarm();
      await new Promise((r) => setTimeout(r, 0));
    }
    // 不新增 2s 短 alarm：末尾排程应约为 now + 15s（sweepIntervalMs）
    assert.ok(state.storage.alarmAt >= now + 14_000,
      `alarm must not schedule an extra short wakeup (got ${state.storage.alarmAt - now}ms)`);
    // 30s 节流下已把新鲜基线落盘（第 2/3/4 次 alarm 触发 flush）
    const saved = await state.storage.get('room_state');
    assert.equal(saved.groups[GK].infos[String(A)].updated, alarmTimes[2],
      'persisted online baseline refreshed by alarm (30s flush throttle)');
    assert.equal(saved.groups[GK].onlinePeers.includes(A), true);
    // 在线期间不做 3600s bump（只有基线刷新）
    assert.equal(saved.groups[GK].serverInfo.version, 1);
  } finally {
    Date.now = realNow;
  }
});

test('secure.7 review#1: transit entry reachable via online peer survives DO rebuild before reconnect', () => {
  const now = { t: T0 };
  const cfg = { routeRestoreGraceMs: 120_000 };
  withClock(now, () => {
    const pm = makePm(cfg);
    pm.addPeer(GK, A, { id: 'a' });
    addInfo(pm, A, 1);
    // C 为经在线 A 可达的 transit（C 自己无直连连接），其 updated 已超 90s 不可达线
    pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'c' }, null, 'transit', A);
    pm.updateConnInfo(GK, [{ peerId: A, version: 1, connectedPeerIds: [C] }], A);
    const g0 = pm.getGroup(GK);
    g0.infoUpdatedAt.set(C, now.t - 1000_000);
    // connMap-only 行（仅连接行无 info）同样在恢复范围内
    const snap = pm.toPersisted();
    assert.deepEqual(snap.groups[GK].onlinePeers, [A]);
    // DO 被驱逐：新实例从 storage 恢复，g.peers 为空、拓扑为空
    const rebuilt = makePm(cfg);
    rebuilt.loadPersisted(snap);
    const g = rebuilt.getGroup(GK);
    assert.equal(g.peers.size, 0);
    // 设备 A 重连前的首轮清扫：C 不得被 90s 不可达层删除
    let out = rebuilt.cleanupExpiredRouteInfos(now.t);
    assert.equal(out.flatMap((x) => x.removed).includes(C), false,
      'transit reachable via online peer must not be removed before reconnect');
    assert.ok(g.infos.has(C));
    assert.ok(g.restoreGrace.has(C));
    // 宽限内 A 重连并刷新基线（C 经 A 再次可达，清宽限后仍按可达保留）
    now.t += 30_000;
    rebuilt.addPeer(GK, A, { id: 'a2' });
    rebuilt.refreshOnlinePeerBaselines(now.t);
    assert.equal(g.restoreGrace.has(A), false);
    out = rebuilt.cleanupExpiredRouteInfos(now.t + 1000);
    assert.equal(out.flatMap((x) => x.removed).includes(C), false);
    // 另一场景：宽限到期仍无任何设备重连（真下线）→ 照常清理
    const rebuilt2 = makePm(cfg);
    rebuilt2.loadPersisted(snap);
    const out2 = rebuilt2.cleanupExpiredRouteInfos(now.t + ROUTE_INFO_RESTORE_GRACE_MS + 1000);
    assert.equal(out2.flatMap((x) => x.removed).includes(C), true,
      'after restore grace expires, offline transit entry is cleaned normally');
    assert.equal(out2.flatMap((x) => x.removed).includes(A), true);
  });
});

test('secure.7 T9fast new2: expired persisted grace must not block re-arming; plain hibernation wake does not extend', () => {
  const now = { t: T0 };
  const cfg = { routeRestoreGraceMs: 120_000 };
  withClock(now, () => {
    const seed = makePm(cfg);
    seed.addPeer(GK, A, { id: 'a' });
    addInfo(seed, A, 1);
    seed.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'c' }, null, 'transit', A);
    seed.updateConnInfo(GK, [{ peerId: A, version: 1, connectedPeerIds: [C] }], A);
    const snap = seed.toPersisted();
    // rehydrate 临时武装的 transit 宽限已过期（仍在线可达），onlinePeers 记录直连在线设备
    snap.groups[GK].infos[String(C)].updated = T0 - 500_000;
    snap.groups[GK].onlinePeers = [A];
    snap.groups[GK].restoreGrace = { [String(C)]: T0 - 1 };
    // 全部连接丢失的驱逐恢复：过期的旧宽限不得挡住重新武装
    const rebuilt = makePm(cfg);
    rebuilt.loadPersisted(snap);
    const g = rebuilt.getGroup(GK);
    assert.equal(g.peers.size, 0);
    assert.equal(g.restoreGrace.get(C), T0 + ROUTE_INFO_RESTORE_GRACE_MS,
      'expired persisted grace is ignored and re-armed on all-connections-lost rebuild');
    assert.equal(rebuilt.cleanupExpiredRouteInfos(now.t).flatMap((x) => x.removed).includes(C), false);
    // 普通休眠唤醒：socket 随 attachment 先恢复（g.peers 非空）→ 不延长既有 deadline
    const snap2 = seed.toPersisted();
    snap2.groups[GK].infos[String(C)].updated = T0;
    snap2.groups[GK].onlinePeers = [A];
    snap2.groups[GK].restoreGrace = { [String(C)]: T0 + 50_000 };
    const hibernated = makePm(cfg);
    hibernated.addPeer(GK, A, { id: 'a-live' }); // loadPersisted 前 socket 已恢复
    hibernated.loadPersisted(snap2);
    assert.equal(hibernated.getGroup(GK).restoreGrace.get(C), T0 + 50_000,
      'plain hibernation wake (peers restored) keeps saved deadline, no extension');
  });
});

test('secure.7: transit entry reachable via online direct peer refreshes baseline and survives death line', () => {
  const now = { t: T0 };
  withClock(now, () => {
    const pm = makePm({ routeInfoTtlMs: 366_000 });
    pm.addPeer(GK, A, { id: 'a' });
    addInfo(pm, A, 1);
    // C 为只经在线 A 可达的 transit；其自身上报的 updated 已超过 366s 死亡线
    pm.updatePeerInfo(GK, { peerId: C, version: 1, hostname: 'c' }, null, 'transit', A);
    pm.updateConnInfo(GK, [{ peerId: A, version: 1, connectedPeerIds: [C] }], A);
    const g = pm.getGroup(GK);
    g.infoUpdatedAt.set(C, now.t - 370_000);
    // 不刷新时会被死亡层删（对照）
    // 先验证刷新：在线可达包含 C，刷新后基线=now
    const changed = pm.refreshOnlinePeerBaselines(now.t);
    assert.equal(changed, true);
    assert.equal(g.infoUpdatedAt.get(C), now.t, 'reachable transit baseline refreshed while online');
    assert.equal(pm.cleanupExpiredRouteInfos(now.t).flatMap((x) => x.removed).includes(C), false);
    // A 也不再在线：A 的 updated 同样被刷新过；C 只靠 A 的陈旧连接行「可达」，
    // 但没有在线设备后不再刷新，366s 死亡层到期照常删除（不会永不清理）
    pm.removePeer(GK, A);
    const out = pm.cleanupExpiredRouteInfos(now.t + 366_001);
    assert.ok(out.flatMap((x) => x.removed).includes(C));
  });
});
