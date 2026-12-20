import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PeerManager,
  CONN_VERSION_BASE_SEC,
  CONN_VERSION_MAX,
  CONN_VERSION_PERSIST_WINDOW,
  CONN_VERSION_RESTORE_MARGIN,
} from '../src/peer_manager.js';

const SERVER_ID = 10000001;
const PEER_A = 111111;
const DIGEST = 'a'.repeat(64);
const GROUP_KEY = `unit-hw:${DIGEST}`;

function makeConfig() {
  return {
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'easytier-cf-relay/1.7.0',
    serverNetworkName: 'public_server',
    avoidRelayData: false,
    routeInfoTtlMs: 3_660_000,
    routeInfoUnreachableMs: 90_000,
    maxRoutesPerGroup: 128,
    maxRouteInfoBytes: 768,
  };
}

function maxIssuedInPush(push) {
  let max = 0;
  for (const p of (push.connBitmap && push.connBitmap.peerIds) || []) {
    max = Math.max(max, Number(p.version) || 0);
  }
  const infos = (push.foreignNetworkInfos && push.foreignNetworkInfos.infos) || [];
  for (const it of infos) max = Math.max(max, Number(it.value && it.value.version) || 0);
  return max;
}

function collectVersions(push) {
  const versions = [];
  for (const p of (push.connBitmap && push.connBitmap.peerIds) || []) {
    versions.push(Number(p.version) || 0);
  }
  const infos = (push.foreignNetworkInfos && push.foreignNetworkInfos.infos) || [];
  for (const it of infos) versions.push(Number(it.value && it.value.version) || 0);
  return versions;
}

test('70000 simulated DO restores: every version strictly increases over all previously issued', () => {
  let persisted = null;
  let maxIssued = 0;
  let round = 0;
  const RESTORES = 70000;
  for (; round < RESTORES; round++) {
    const pm = new PeerManager(makeConfig());
    if (persisted) pm.loadPersisted(persisted);
    pm.restoreConnVersionHighWater();
    // 模拟 room._init：恢复后先落盘 highWater，再处理推送
    const restoredState = pm.toPersisted();
    pm.markConnVersionPersisted(restoredState.connVersionHighWater);
    assert.equal(pm.connVersionNeedsFlushBeforePush(10), false);

    pm.addPeer(GROUP_KEY, PEER_A, {});
    const push = pm.buildRoutePush(GROUP_KEY, PEER_A, true, false, 1n);
    assert.ok(push && push.connBitmap, `round ${round} must produce conn bitmap`);
    const versions = collectVersions(push);
    assert.ok(versions.length >= 3, 'conn rows + foreign version expected');
    const previousMax = maxIssued;
    for (const v of versions) {
      assert.ok(Number.isInteger(v) && v >= 1 && v <= CONN_VERSION_MAX);
      assert.ok(v > previousMax,
        `round ${round}: version ${v} must be strictly greater than previous max ${previousMax}`);
      if (v > maxIssued) maxIssued = v;
    }
    persisted = pm.toPersisted();
    pm.markConnVersionPersisted(persisted.connVersionHighWater);
  }
  assert.equal(round, RESTORES);
  assert.ok(maxIssued > RESTORES * CONN_VERSION_RESTORE_MARGIN,
    '70k restores with margin must stay within uint32 without saturation');
});

test('same instance >65536 topology changes: conn rows and foreign versions never regress/wrap', () => {
  const pm = new PeerManager(makeConfig());
  pm.restoreConnVersionHighWater();
  pm.addPeer(GROUP_KEY, PEER_A, {});
  const g = pm.getGroup(GROUP_KEY);
  let prevServer = g.connVersions.get(SERVER_ID);
  let prevPeer = g.connVersions.get(PEER_A);
  let prevForeign = pm._nextForeignVersion(g, PEER_A);
  assert.ok(prevServer > 0 && prevPeer > 0 && prevForeign > 0);

  const CHANGES = 70000; // > 65536：旧“高16位代次+低16位计数”布局会在 65535 溢出回绕
  for (let i = 0; i < CHANGES; i++) {
    pm.bumpAllConnVersions(GROUP_KEY);
    const foreign = pm._nextForeignVersion(g, PEER_A);
    const server = g.connVersions.get(SERVER_ID);
    const peer = g.connVersions.get(PEER_A);
    assert.ok(server > prevServer, `change ${i}: server row ${server} <= ${prevServer}`);
    assert.ok(peer > prevPeer, `change ${i}: peer row ${peer} <= ${prevPeer}`);
    assert.ok(foreign > prevForeign, `change ${i}: foreign ${foreign} <= ${prevForeign}`);
    prevServer = server;
    prevPeer = peer;
    prevForeign = foreign;
  }
  assert.ok(prevServer > 65536 + 1);
  assert.ok(prevForeign > 65536 + 1);
  assert.ok(prevServer <= CONN_VERSION_MAX);
  assert.ok(pm.connVersionHighWater >= prevServer);
});

test('legacy v5 state migrates: highWater starts at max(known old max, (epoch<<16)|0xffff) and never regresses', () => {
  const oldEpoch = 7;
  const oldEpochCeil = (((oldEpoch << 16) | 0xffff) >>> 0);
  const savedV5 = {
    v: 5,
    connVersionEpoch: oldEpoch,
    server: {
      instId: { part1: 1, part2: 2, part3: 3, part4: 4 },
      peerRouteId: '12345',
      startedAt: 1_700_000_000_000,
    },
    digests: {},
    groups: {},
  };
  const pm = new PeerManager(makeConfig());
  pm.loadPersisted(savedV5);
  assert.equal(pm.connVersionHighWater, oldEpochCeil);
  assert.equal(pm.connVersionPersistedHighWater, oldEpochCeil);

  // 已知最大旧版本高于代次上界时取二者较大值
  const pm2 = new PeerManager(makeConfig());
  pm2.loadPersisted({
    ...savedV5,
    connVersionEpoch: 1,
    connVersionMax: oldEpochCeil + 12345,
  });
  assert.equal(pm2.connVersionHighWater, oldEpochCeil + 12345);

  // 迁移后恢复 + 推送：新版本严格大于旧代次所有可能已发版本
  pm.restoreConnVersionHighWater();
  assert.ok(pm.connVersionHighWater >= oldEpochCeil + CONN_VERSION_RESTORE_MARGIN);
  pm.addPeer(GROUP_KEY, PEER_A, {});
  const push = pm.buildRoutePush(GROUP_KEY, PEER_A, true, false, 1n);
  for (const v of collectVersions(push)) {
    assert.ok(v > oldEpochCeil, `migrated version ${v} must exceed legacy epoch ceiling ${oldEpochCeil}`);
  }
  const persisted = pm.toPersisted();
  assert.equal(persisted.v, 6);
  assert.equal(persisted.connVersionHighWater, pm.connVersionHighWater);
  assert.equal(Object.prototype.hasOwnProperty.call(persisted, 'connVersionEpoch'), false);
});

test('version persistence window guard and uint32 saturation handling', () => {
  const pm = new PeerManager(makeConfig());
  pm.restoreConnVersionHighWater();
  const baseHw = pm.connVersionHighWater;
  pm.markConnVersionPersisted(baseHw);
  assert.equal(pm.connVersionNeedsFlushBeforePush(1), false);
  pm.connVersionHighWater = baseHw + CONN_VERSION_PERSIST_WINDOW;
  assert.equal(pm.connVersionNeedsFlushBeforePush(0), false);
  assert.equal(pm.connVersionNeedsFlushBeforePush(1), true,
    'flush required before a push could exceed persisted highWater + window');
  pm.markConnVersionPersisted(pm.connVersionHighWater);
  assert.equal(pm.connVersionNeedsFlushBeforePush(1), false);

  const warnings = [];
  const pmMax = new PeerManager(makeConfig());
  pmMax.onWarn = (m) => warnings.push(m);
  pmMax.connVersionHighWater = CONN_VERSION_MAX - 1;
  pmMax.connVersionPersistedHighWater = CONN_VERSION_MAX - 1;
  const first = pmMax._nextConnVersion(null);
  assert.equal(first, CONN_VERSION_MAX);
  const second = pmMax._nextConnVersion(null);
  assert.equal(second, CONN_VERSION_MAX, 'saturated highWater must pin at max, never wrap to 0');
  assert.ok(pmMax._nextConnVersion(CONN_VERSION_MAX) >= CONN_VERSION_MAX);
  assert.equal(pmMax.connVersionHighWater, CONN_VERSION_MAX);
  assert.ok(warnings.some((w) => /uint32|saturat/i.test(w)), 'overflow/saturation must be logged');

  const pmRestore = new PeerManager(makeConfig());
  pmRestore.onWarn = (m) => warnings.push(m);
  pmRestore.connVersionHighWater = CONN_VERSION_MAX - 100;
  const restored = pmRestore.restoreConnVersionHighWater();
  assert.equal(restored, CONN_VERSION_MAX, 'restore margin saturates instead of wrapping');
  assert.equal(pmRestore._nextConnVersion(null), CONN_VERSION_MAX);
});
