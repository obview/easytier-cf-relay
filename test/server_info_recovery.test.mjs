import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { PeerManager } from '../src/peer_manager.js';
import { handleRpcRequest, buildRpcRequest } from '../src/rpc.js';
import { protoTypes, toU64Long, longToString } from '../src/proto.js';
import { parseHeader } from '../src/packet.js';
import { PacketType, ROUTE_INFO_TTL_MS } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const NETWORK = 'unit-recovery';
const DIGEST = '7'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;
const MIN = 60_000;
const PERIOD = 3_600_000;

class MemStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; }
  async get(key) { return this.map.has(key) ? structuredClone(this.map.get(key)) : undefined; }
  async put(key, value) { this.map.set(key, structuredClone(value)); }
  async delete(key) { this.map.delete(key); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(ts) { this.alarmAt = ts; }
}
class FakeState {
  constructor(storage = new MemStorage()) { this.storage = storage; this.sockets = new Set(); }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}
class FakeWs {
  constructor() {
    this.attachment = null;
    this.readyState = 1;
    this.sent = [];
    this.closed = null;
  }
  serializeAttachment(obj) { this.attachment = JSON.stringify(obj); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(bytes) { this.sent.push(Buffer.from(bytes)); }
  close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
}

function makeEnv() {
  return {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1',
    LOG_LEVEL: 'error',
  };
}

function makePm() {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'easytier-cf-relay/1.7.0-secure.5',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
}

function registerPeer(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  ws._serverSessionId = toU64Long(peerId * 10 + 1);
}

function syncRequest(peerId, sessionId, infoVersion, isInitiator) {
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
        peerInfos: { items: [{ peerId, version: infoVersion, hostname: `et-${peerId}` }] },
      },
    },
    domainName: NETWORK,
  });
}

async function deliver(room, ws, pid, sid, infoVersion, isInitiator) {
  const frame = syncRequest(pid, sid, infoVersion, isInitiator);
  await handleRpcRequest(
    room._rpcCtx(), ws,
    { fromPeerId: pid, toPeerId: SERVER_ID },
    frame
  );
}

function ackAllPending(room, nowMs) {
  for (const g of room.pm.groups.values()) {
    for (const [pid, s] of Array.from(g.sessions)) {
      if (!s.pendingTxn) continue;
      const p = s.pendingTxn;
      room.pm.commitPendingPush(GK, pid, p.txnId, {}, nowMs);
      // 确保 pending 被清掉（commit 只在 txn 匹配时清）
      if (s.pendingTxn === p) s.pendingTxn = null;
    }
  }
}

function decodeServerInfoPushes(frames) {
  const types = protoTypes();
  const out = [];
  for (const frame of frames) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcReq) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc') continue;
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    let req;
    try { req = types.SyncRouteInfoRequest.decode(body); } catch { continue; }
    const items = (req.peerInfos && req.peerInfos.items) || [];
    for (const it of items) {
      if (Number(it.peerId) === SERVER_ID) out.push(Number(it.version) || 0);
    }
  }
  return out;
}

test('secure.5: 3 online devices + 2×3660s + wake/deserialize: monotonic version, info kept, bump+push ≤3600s', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let nowMs = t0;
  Date.now = () => nowMs;
  try {
    const state = new FakeState();
    const room = new RelayRoom(state, makeEnv());
    await room._initPromise;
    await room._ensureAuditInit();

    const wsA = new FakeWs();
    const wsB = new FakeWs();
    const wsC = new FakeWs();
    registerPeer(room, state, wsA, A);
    registerPeer(room, state, wsB, B);
    registerPeer(room, state, wsC, C);
    const devices = [
      { ws: wsA, pid: A, sid: 1001, isInitiator: true, ver: 1, nextBump: t0 + PERIOD },
      // B/C 模拟生产里中继的 responder-only 对端：周期推送 isInitiator=false
      { ws: wsB, pid: B, sid: 2002, isInitiator: false, ver: 1, nextBump: t0 + PERIOD },
      { ws: wsC, pid: C, sid: 3003, isInitiator: false, ver: 1, nextBump: t0 + PERIOD },
    ];
    for (const d of devices) {
      await deliver(room, d.ws, d.pid, d.sid, d.ver, d.isInitiator);
    }
    ackAllPending(room, t0);

    // 初始 alarm 建立 version=1 并广播
    for (const d of devices) { d.ws._lastSeen = nowMs; }
    await room.alarm();
    ackAllPending(room, nowMs);
    const initialVersion = room.pm.getGroup(GK).serverInfo.version;
    assert.equal(initialVersion, 1);

    // 生产事故复现：持久化快照里的 infoUpdatedAt 已超过 3660s，DO 唤醒加载后 alarm 不得删除在线设备
    const g0 = room.pm.getGroup(GK);
    for (const d of devices) g0.infoUpdatedAt.set(d.pid, nowMs - ROUTE_INFO_TTL_MS - 1000);

    const wakeSteps = new Set([10, 45, 80, 110]);
    const bumpTimes = [];
    let maxServerVer = initialVersion;
    let lastVersionIncreaseAt = t0;
    let maxIncreaseGap = 0;
    const perDeviceLastPush = new Map(devices.map((d) => [d.pid, 0]));
    const perDeviceGap = new Map(devices.map((d) => [d.pid, 0]));
    const perDeviceLastPushAt = new Map(devices.map((d) => [d.pid, t0]));
    const sentCursor = new Map(devices.map((d) => [d.pid, d.ws.sent.length]));

    // 130 分钟（7800s）> 2×3660s，每 60s 一步（模拟既有 alarm 节奏）
    const steps = 130;
    for (let step = 1; step <= steps; step++) {
      nowMs = t0 + step * MIN;
      const prevLastUpdateStep = room.pm.getGroup(GK)
        ? room.pm.getGroup(GK).serverInfo.lastUpdate : 0;
      const verBeforeStep = room.pm.getGroup(GK)
        ? room.pm.getGroup(GK).serverInfo.version : 0;
      if (wakeSteps.has(step)) {
        const res = await room._devForceRehydrate();
        assert.equal(res.ok, true);
        // 测试用旧明文 FakeWs 没有 secure 状态，_devForceRehydrate 不会自动向
        // 其推全量路由（真实 Secure 连接 ready 时会推）；这里显式补一次全量
        // 推送，等价于恢复后的路由同步。
        for (const d of devices) {
          d.ws._lastSeen = nowMs;
          await room._pushRoute(d.ws, true);
        }
        ackAllPending(room, nowMs);
      }
      // 设备侧每 3600s 只做自身 RoutePeerInfo 周期 bump 并推送（无拓扑变化）
      for (const d of devices) {
        if (nowMs >= d.nextBump) {
          d.ver += 1;
          d.nextBump += PERIOD;
          await deliver(room, d.ws, d.pid, d.sid, d.ver, d.isInitiator);
          ackAllPending(room, nowMs);
        }
      }
      // 模拟客户端周期 Ping 保活（不改路由状态）
      for (const d of devices) {
        d.ws._lastSeen = nowMs;
        d.ws._serverPingPending = false;
        d.ws._serverPingFailCount = 0;
      }
      await room.alarm();
      ackAllPending(room, nowMs);
      const g = room.pm.getGroup(GK);
      if (g.serverInfo.lastUpdate !== prevLastUpdateStep) {
        bumpTimes.push(nowMs);
        // 审核 #1：本步结束前版本必须已落盘（alarm flush 保证；窗口内另有余量兜底）
        const persisted = await state.storage.get('room_state');
        assert.ok(persisted.serverInfoBaselines[GK].version >= g.serverInfo.version,
          `step ${step}: bumped version must be persisted by step end`);
      }
      // 在线设备 RoutePeerInfo 全程不得被删
      for (const d of devices) {
        assert.ok(g.infos.has(d.pid), `step ${step}: online peer ${d.pid} info must stay`);
        if (nowMs >= d.nextBump - PERIOD) {
          assert.equal(g.infos.get(d.pid).version, d.ver,
            `step ${step}: periodic route info bump must be accepted for ${d.pid}`);
        }
      }
      const verNow = g.serverInfo.version;
      assert.ok(verNow >= verBeforeStep, `step ${step}: server version must not regress`);
      assert.ok(verNow >= initialVersion);
      if (verNow > verBeforeStep) {
        maxIncreaseGap = Math.max(maxIncreaseGap, nowMs - lastVersionIncreaseAt);
        lastVersionIncreaseAt = nowMs;
        maxServerVer = Math.max(maxServerVer, verNow);
      } else {
        // 仍可能在恢复/推送后收到同一版本；保持上限记录
        maxServerVer = Math.max(maxServerVer, verNow);
      }
      // 每台设备：解码本步新收到的 serverInfo 推送，验证 ≤3600s 内收到新版本
      const stepPushedVers = new Map();
      for (const d of devices) {
        const from = sentCursor.get(d.pid);
        const frames = d.ws.sent.slice(from);
        sentCursor.set(d.pid, d.ws.sent.length);
        const pushedVers = decodeServerInfoPushes(frames);
        stepPushedVers.set(d.pid, pushedVers);
        if (pushedVers.length) {
          const mx = Math.max(...pushedVers);
          if (mx > perDeviceLastPush.get(d.pid)) {
            perDeviceGap.set(d.pid,
              Math.max(perDeviceGap.get(d.pid), nowMs - perDeviceLastPushAt.get(d.pid)));
            perDeviceLastPush.set(d.pid, mx);
            perDeviceLastPushAt.set(d.pid, nowMs);
          }
        }
      }
      // 版本推进（bump 或休眠/唤醒恢复推进）的当步必须推给每台设备
      if (verNow > verBeforeStep) {
        for (const d of devices) {
          const pushed = stepPushedVers.get(d.pid) || [];
          assert.ok(pushed.some((v) => v >= verNow),
            `step ${step}: device ${d.pid} must receive promoted server version ${verNow}`);
        }
      }
    }
    // 每个 3600s 周期都应有版本推进；总时长 130 分钟跨过两次 3600s
    assert.ok(maxIncreaseGap <= PERIOD,
      `serverInfo version must advance at least once per ${PERIOD}ms (max gap=${maxIncreaseGap})`);
    assert.ok(bumpTimes.length >= 2,
      `periodic maintainServerInfo bump must occur at least twice (got ${bumpTimes})`);
    assert.equal(bumpTimes[0], t0 + PERIOD);
    assert.equal(bumpTimes[1], t0 + 2 * PERIOD);
    assert.ok(bumpTimes[1] - bumpTimes[0] <= PERIOD);
    assert.ok(maxServerVer >= initialVersion + 2,
      'two periodic refreshes must raise version beyond initial');
    for (const d of devices) {
      assert.ok(perDeviceLastPush.get(d.pid) >= initialVersion + 1,
        `device ${d.pid} must receive updated server info pushes`);
      assert.ok(perDeviceGap.get(d.pid) <= PERIOD,
        `device ${d.pid} must receive a new server info push within 3600s`);
    }
    // 在线设备 info 的版本也随设备周期 bump 前进（3 次周期：3600/7200/…）
    assert.equal(room.pm.getGroup(GK).infos.get(A).version, 1 + Math.floor(7800 / 3600));
    // 至少经历 3 次休眠/唤醒且版本单调递增
    assert.ok(room.counters.rehydrates >= 3);
  } finally {
    Date.now = realNow;
  }
});

test('secure.5: without wake, 2×3660s periodic bumps happen every ≤3600s and push to all devices', async () => {
  const realNow = Date.now;
  const t0 = 1_800_000_000_000;
  let nowMs = t0;
  Date.now = () => nowMs;
  try {
    const state = new FakeState();
    const room = new RelayRoom(state, makeEnv());
    await room._initPromise;
    await room._ensureAuditInit();
    const devices = [
      { pid: A, sid: 1001, isInitiator: true, ver: 1, nextBump: t0 + PERIOD },
      { pid: B, sid: 2002, isInitiator: false, ver: 1, nextBump: t0 + PERIOD },
      { pid: C, sid: 3003, isInitiator: false, ver: 1, nextBump: t0 + PERIOD },
    ];
    for (const d of devices) {
      d.ws = new FakeWs();
      registerPeer(room, state, d.ws, d.pid);
      await deliver(room, d.ws, d.pid, d.sid, d.ver, d.isInitiator);
    }
    ackAllPending(room, t0);
    for (const d of devices) d.ws._lastSeen = nowMs;
    await room.alarm();
    ackAllPending(room, nowMs);
    assert.equal(room.pm.getGroup(GK).serverInfo.version, 1);
    const cursors = new Map(devices.map((d) => [d.pid, d.ws.sent.length]));
    const bumpTimes = [];
    const versionsPushed = new Map(devices.map((d) => [d.pid, 0]));
    for (let step = 1; step <= 130; step++) {
      nowMs = t0 + step * MIN;
      const prevLastUpdateStep = room.pm.getGroup(GK).serverInfo.lastUpdate;
      for (const d of devices) {
        if (nowMs >= d.nextBump) {
          d.ver += 1;
          d.nextBump += PERIOD;
          await deliver(room, d.ws, d.pid, d.sid, d.ver, d.isInitiator);
          ackAllPending(room, nowMs);
        }
        d.ws._lastSeen = nowMs;
        d.ws._serverPingPending = false;
        d.ws._serverPingFailCount = 0;
      }
      await room.alarm();
      ackAllPending(room, nowMs);
      const g = room.pm.getGroup(GK);
      const bumped = g.serverInfo.lastUpdate !== prevLastUpdateStep;
      const persisted = await state.storage.get('room_state');
      if (bumped) {
        bumpTimes.push(nowMs);
        assert.ok(persisted.serverInfoBaselines[GK].version >= g.serverInfo.version,
          `step ${step}: bumped version persisted before broadcast`);
      }
      for (const d of devices) {
        assert.ok(g.infos.has(d.pid), `step ${step}: online peer ${d.pid} info kept`);
        const frames = d.ws.sent.slice(cursors.get(d.pid));
        cursors.set(d.pid, d.ws.sent.length);
        const pushed = decodeServerInfoPushes(frames);
        if (pushed.length) {
          versionsPushed.set(d.pid, Math.max(versionsPushed.get(d.pid), ...pushed));
        }
        if (bumped) {
          assert.ok(pushed.some((v) => v >= g.serverInfo.version),
            `step ${step}: periodic bump must be pushed to device ${d.pid}`);
        }
      }
      if (bumped) {
        assert.equal(versionsPushed.get(A), g.serverInfo.version);
      }
    }
    assert.deepEqual(bumpTimes, [t0 + PERIOD, t0 + 2 * PERIOD]);
    assert.ok(bumpTimes[1] - bumpTimes[0] <= PERIOD);
    assert.equal(room.pm.getGroup(GK).serverInfo.version, 3);
    for (const d of devices) {
      assert.ok(versionsPushed.get(d.pid) >= 3,
        `device ${d.pid} must have received up to date server version`);
    }
    // 设备周期 push（含 responder non-initiator）被接受
    assert.equal(room.pm.getGroup(GK).infos.get(A).version, 3);
    assert.equal(room.pm.getGroup(GK).infos.get(B).version, 3);
    assert.equal(room.pm.getGroup(GK).infos.get(C).version, 3);
  } finally {
    Date.now = realNow;
  }
});

test('secure.5: responder session rebinds new session generation for direct peer (review #3)', async () => {
  const state = new FakeState();
  const room = new RelayRoom(state, makeEnv());
  await room._initPromise;
  await room._ensureAuditInit();
  const ws = new FakeWs();
  registerPeer(room, state, ws, A);
  // 先由中继推送预建 responder 会话（双方无角色、dstSessionId=null）
  await room._pushRoute(ws, true);
  ackAllPending(room, Date.now());
  await deliver(room, ws, A, 111, 1, false);
  let s = room.pm.getSession(GK, A, false);
  assert.ok(s);
  assert.equal(s.dstSessionId, '111');
  assert.equal(room.pm.getGroup(GK).infos.get(A).version, 1);
  // 设备侧会话重建换了新 generation，仍以 non-initiator 发周期推送：应重绑接纳
  await deliver(room, ws, A, 222, 2, false);
  s = room.pm.getSession(GK, A, false);
  assert.equal(s.dstSessionId, '222');
  assert.equal(room.pm.getGroup(GK).infos.get(A).version, 2);
  assert.equal(s.dstIsInitiator, false);
});

test('secure.5: group cleared/rebuilt keeps version strictly greater (baseline persisted outside group)', () => {
  const pm = makePm();
  const t0 = 1_800_000_000_000;
  assert.equal(pm.maintainServerInfo(GK, t0).info.version, 1);
  assert.equal(pm.maintainServerInfo(GK, t0 + PERIOD).info.version, 2);
  const identityBefore = longToString(
    pm.ensureGroupServerIdentity(pm.getGroup(GK)).peerRouteId
  );
  pm.clearGroup(GK);
  assert.equal(pm.groups.has(GK), false);
  const rebuilt = pm.maintainServerInfo(GK, t0 + PERIOD + 1);
  assert.equal(rebuilt.bumped, true);
  assert.ok(rebuilt.info.version > 2, 'rebuilt group version must exceed previous max');
  assert.equal(longToString(rebuilt.info.peerRouteId), identityBefore,
    'group identity preserved by baseline');

  // 持久化「空组」状态后再恢复（分组清扫后已删除）版本仍不得回退
  pm.clearGroup(GK);
  const saved = pm.toPersisted();
  assert.equal(saved.v, 9); // v9: restoreGrace 字段
  assert.ok(saved.serverInfoBaselines[GK].version >= rebuilt.info.version);
  const pm2 = makePm();
  pm2.loadPersisted(saved);
  pm2.restoreConnVersionHighWater();
  pm2.restoreServerInfoHighWater();
  const after = pm2.maintainServerInfo(GK, t0 + 2 * PERIOD);
  assert.ok(after.info.version > rebuilt.info.version);
});

test('secure.5: deserialize failure fallback keeps persisted version baseline and never regresses', () => {
  const pm = makePm();
  const t0 = 1_800_000_000_000;
  pm.maintainServerInfo(GK, t0);
  pm.maintainServerInfo(GK, t0 + PERIOD);
  pm.maintainServerInfo(GK, t0 + 2 * PERIOD);
  const saved = pm.toPersisted();
  const prevVer = saved.serverInfoBaselines[GK].version;
  const prevIdentity = saved.serverInfoBaselines[GK].peerRouteId;
  assert.ok(prevVer >= 3);

  // 模拟分组数据损坏触发 loadPersisted catch（保留休眠前已登记连接组）
  const pm2 = makePm();
  pm2.addPeer(GK, A, { readyState: 1 });
  const corrupt = structuredClone(saved);
  corrupt.groups = { [GK]: null };
  assert.throws(() => pm2.loadPersisted(corrupt));
  const g = pm2.getGroup(GK);
  assert.ok(g);
  assert.equal(g.serverInfo.version, prevVer, 'fallback must keep persisted version baseline');
  assert.equal(longToString(g.serverIdentity.peerRouteId), prevIdentity,
    'fallback keeps persisted group identity baseline');
  const next = pm2.maintainServerInfo(GK, t0 + 2 * PERIOD + 1);
  assert.equal(next.bumped, true);
  assert.ok(next.info.version > prevVer, 'version after corrupt state fallback must strictly grow');
});

test('secure.5: secure.4 (v7) persisted state migrates and restore advances version above max sent', () => {
  const pm = makePm();
  const t0 = 1_800_000_000_000;
  pm.maintainServerInfo(GK, t0);
  pm.maintainServerInfo(GK, t0 + PERIOD);
  pm.maintainServerInfo(GK, t0 + 2 * PERIOD);
  const v8 = pm.toPersisted();
  // 构造 v7 快照：去掉顶层基线字段
  const v7 = structuredClone(v8);
  v7.v = 7;
  delete v7.serverInfoBaselines;
  const pm2 = makePm();
  pm2.loadPersisted(v7);
  assert.ok(pm2.getGroup(GK).serverInfo.version >= 3);
  const restored = pm2.restoreServerInfoHighWater();
  assert.equal(restored.length, 1);
  assert.ok(restored[0].version > 3);
  const after = pm2.maintainServerInfo(GK, t0 + 3 * PERIOD + 1);
  assert.ok(after.info.version > restored[0].version);
});

test('secure.5: unflushed consecutive bumps then restore still exceeds max sent (review #1)', () => {
  const pm = makePm();
  const t0 = 1_800_000_000_000;
  pm.maintainServerInfo(GK, t0); // v1
  const persisted = pm.toPersisted(); // 持久基线 1
  pm.maintainServerInfo(GK, t0 + PERIOD); // v2（未落盘）
  pm.maintainServerInfo(GK, t0 + 2 * PERIOD); // v3（未落盘）
  assert.equal(pm.getGroup(GK).serverInfo.version, 3);
  const pm2 = makePm();
  pm2.loadPersisted(persisted);
  const restored = pm2.restoreServerInfoHighWater();
  assert.ok(restored[0].version > 3,
    `restored baseline ${restored[0].version} must exceed max sent 3`);
  const next = pm2.maintainServerInfo(GK, t0 + 3 * PERIOD + 1);
  assert.ok(next.info.version > 3);
});

test('secure.5: v7 snapshot with lost group (empty-group skip bug) gets time-floor baseline (review #2)', () => {
  const saved = {
    v: 7,
    connVersionHighWater: 1234,
    server: {
      instId: { part1: 1, part2: 2, part3: 3, part4: 4 },
      peerRouteId: '42',
      startedAt: 123,
    },
    digests: { [NETWORK]: DIGEST },
    groups: {}, // secure.4 曾因空组跳过落盘：分组/版本/身份全丢
  };
  const pm = makePm();
  pm.loadPersisted(saved);
  pm.restoreConnVersionHighWater();
  const restored = pm.restoreServerInfoHighWater();
  assert.equal(restored.length, 1);
  assert.equal(restored[0].groupKey, GK);
  assert.ok(restored[0].version > 3,
    `v7 lost-group migration baseline ${restored[0].version} must exceed old sent version 3`);
  const st = pm.maintainServerInfo(GK, Date.now());
  assert.ok(st.info.version > 3);
  assert.ok(st.info.version > restored[0].version,
    'first maintain after lost-group restoration bumps above baseline');
});
