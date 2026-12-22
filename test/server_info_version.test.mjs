import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PeerManager, UPDATE_PEER_INFO_PERIOD_MS } from '../src/peer_manager.js';
import { RelayRoom } from '../src/room.js';
import { handleRpcRequest, buildRpcRequest } from '../src/rpc.js';
import { protoTypes, toU64Long } from '../src/proto.js';
import { parseHeader, buildPacket } from '../src/packet.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const GK = 'unit-net:' + 'a'.repeat(64);
const NETWORK = 'unit-net';

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  return { priv, pub };
}
const KEYPAIR = makeKeypair();

function makeManager(extra = {}) {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'easytier-cf-relay/1.7.0-secure.4',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
    localPublicKey: KEYPAIR.pub,
    ...extra,
  });
}

test('server info version: no bump before 3600s, bump after 3600s and on field change', () => {
  const pm = makeManager();
  const t0 = 1_800_000_000_000;
  const first = pm.maintainServerInfo(GK, t0);
  assert.equal(first.bumped, true);
  assert.equal(first.info.version, 1);
  const last1 = first.info.lastUpdate.seconds.toString();

  // 3599s 后重新构造：内容未变且未到周期 → 不 bump，lastUpdate 不变
  const second = pm.maintainServerInfo(GK, t0 + UPDATE_PEER_INFO_PERIOD_MS - 1000);
  assert.equal(second.bumped, false);
  assert.equal(second.info.version, 1);
  assert.equal(second.info.lastUpdate.seconds.toString(), last1);

  // 3600s+1ms：周期到时 → version+1 且 lastUpdate 刷新
  const third = pm.maintainServerInfo(GK, t0 + UPDATE_PEER_INFO_PERIOD_MS + 1);
  assert.equal(third.bumped, true);
  assert.equal(third.info.version, 2);
  assert.notEqual(third.info.lastUpdate.seconds.toString(), last1);

  // 字段变化（hostname）→ 立即 bump
  pm.config.serverHostname = 'easytier-cf-relay-v2';
  const fourth = pm.maintainServerInfo(GK, t0 + UPDATE_PEER_INFO_PERIOD_MS + 2);
  assert.equal(fourth.bumped, true);
  assert.equal(fourth.info.version, 3);
  assert.equal(fourth.info.hostname, 'easytier-cf-relay-v2');
});

test('server info fields: cost=0, full feature flags, noise pubkey, hostname unchanged', () => {
  const pm = makeManager();
  const { info } = pm.maintainServerInfo(GK, Date.now());
  assert.equal(info.cost, 0);
  assert.equal(info.hostname, 'easytier-cf-relay');
  assert.equal(info.featureFlag.isPublicServer, true);
  assert.equal(info.featureFlag.avoidRelayData, true);
  assert.equal(info.featureFlag.supportConnListSync, true);
  assert.equal(info.featureFlag.kcpInput, false);
  assert.equal(info.featureFlag.noRelayKcp, true);
  assert.equal(info.featureFlag.quicInput, false);
  assert.equal(info.featureFlag.noRelayQuic, true);
  assert.equal(info.featureFlag.needP2p, false);
  assert.equal(info.featureFlag.disableP2p, true);
  assert.equal(info.featureFlag.isCredentialPeer, false);
  assert.deepEqual(Array.from(info.noiseStaticPubkey), Array.from(Buffer.from(KEYPAIR.pub, 'base64')));
});

test('server info version persists across restore and never regresses (v7)', () => {
  const pm = makeManager();
  const t0 = 1_800_000_000_000;
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  pm.maintainServerInfo(GK, t0);
  pm.maintainServerInfo(GK, t0 + UPDATE_PEER_INFO_PERIOD_MS + 1);
  const saved = pm.toPersisted();
  assert.equal(saved.v, 9); // v9: restoreGrace 字段

  const pm2 = makeManager();
  pm2.loadPersisted(saved);
  pm2.restoreConnVersionHighWater();
  assert.ok(pm2.groups.has(GK), 'group must be restored');
  const restored = pm2.maintainServerInfo(GK, t0 + UPDATE_PEER_INFO_PERIOD_MS + 2);
  assert.equal(restored.bumped, false);
  assert.equal(restored.info.version, 2);

  const next = pm2.maintainServerInfo(GK, t0 + 2 * UPDATE_PEER_INFO_PERIOD_MS + 10);
  assert.equal(next.bumped, true);
  assert.ok(next.info.version > 2);
});

test('secure.3 (v6) persisted state migrates smoothly: version starts at 1 then bumps to 2', () => {
  // 模拟 secure.3 状态：v:6，顶层 server 身份，组内无 serverIdentity/serverInfo
  const pm = makeManager();
  const saved = {
    v: 6,
    connVersionHighWater: 1234,
    server: {
      instId: { part1: 1, part2: 2, part3: 3, part4: 4 },
      peerRouteId: '42',
      startedAt: 123,
    },
    digests: {},
    groups: {
      [GK]: { infos: {}, connMap: {}, networkName: NETWORK, emptySince: null },
    },
  };
  pm.loadPersisted(saved);
  pm.restoreConnVersionHighWater();
  // 旧身份保留，版本从 1 起（不倒退），首轮内容变化（新增字段/成本/featureFlag）→ 2
  const st = pm.maintainServerInfo(GK, Date.now());
  assert.equal(st.bumped, true);
  assert.equal(st.info.version, 2);
  assert.deepEqual(st.info.instId, { part1: 1, part2: 2, part3: 3, part4: 4 });
  assert.equal(st.info.peerRouteId.toString(), '42');
});

test('two network groups get independent server identities and versions', () => {
  const pm = makeManager();
  const gk2 = 'other-net:' + 'b'.repeat(64);
  const a = pm.maintainServerInfo(GK, Date.now());
  const b = pm.maintainServerInfo(gk2, Date.now());
  assert.notEqual(a.info.peerRouteId.toString(), b.info.peerRouteId.toString());
  assert.notDeepEqual(a.info.instId, b.info.instId);
});

// ---------------------------------------------------------------------------
// E14：既有成员 RoutePeerInfo 版本更新会触发向其他成员的广播
// ---------------------------------------------------------------------------
class MemStorage {
  constructor() { this.map = new Map(); this.alarmAt = null; }
  async get(key) { return this.map.has(key) ? structuredClone(this.map.get(key)) : undefined; }
  async put(key, value) { this.map.set(key, structuredClone(value)); }
  async delete(key) { this.map.delete(key); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(ts) { this.alarmAt = ts; }
}
class FakeState {
  constructor() { this.storage = new MemStorage(); this.sockets = new Set(); }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}
class FakeWs {
  constructor(meta = null) {
    this.attachment = meta ? JSON.stringify(meta) : null;
    this.readyState = 1; this.sent = []; this.closed = null;
  }
  serializeAttachment(obj) { this.attachment = JSON.stringify(obj); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(bytes) { this.sent.push(Buffer.from(bytes)); }
  close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
}

function decodeSyncPushes(frames) {
  const types = protoTypes();
  const out = [];
  for (const frame of frames) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcReq) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc') continue;
    let inner = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) inner = w.request;
    } catch { /* ignore */ }
    try { out.push(types.SyncRouteInfoRequest.decode(inner)); } catch { /* ignore */ }
  }
  return out;
}

function syncReq(peerId, sessionId, info, isInitiator = true) {
  const rpc = buildRpcRequest({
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
        ...(info ? { peerInfos: { items: [info] } } : {}),
      },
    },
    domainName: NETWORK,
  });
  return buildPacket(peerId, SERVER_ID, PacketType.RpcReq, rpc);
}

test('E14: existing member info update (v1 -> v2) is broadcast to other members', async () => {
  const env = { SERVER_PEER_ID: String(SERVER_ID), REQUIRE_SECURE_MODE: '0', LOG_LEVEL: 'error' };
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  const gk = 'unit-net:' + 'a'.repeat(64);

  // 直接登记两个已握手连接（绕过 Noise，仅测路由同步逻辑）
  const wsA = new FakeWs();
  const wsB = new FakeWs();
  state.acceptWebSocket(wsA); state.acceptWebSocket(wsB);
  const reg = (ws, pid) => {
    ws._peerId = pid; ws._groupKey = gk; ws._networkName = NETWORK; ws._domainName = NETWORK;
    ws._serverSessionId = toU64Long(pid * 10);
    ws._securePhase = null;
    room.pm.addPeer(gk, pid, ws);
  };
  reg(wsA, A);
  reg(wsB, B);

  const ctx = room._rpcCtx();
  const handler = (ws, header, payload) => handleRpcRequest(ctx, ws, header, payload);

  // A 首次上报 v1
  const deliver = async (ws, frame) => {
    const hdr = parseHeader(frame);
    await handler(ws, hdr, frame.subarray(16, 16 + hdr.len));
  };
  const ackAll = () => {
    for (const ws of [wsA, wsB]) {
      const s = room.pm.getSession(ws._groupKey, ws._peerId, false);
      if (!s || !s.pendingTxn) continue;
      const pending = s.pendingTxn;
      const sid = s.dstSessionId || '1';
      const isInit = s.dstIsInitiator;
      room.pm.updateRemoteState(s, sid, isInit);
      if (!s.pendingTxn) s.pendingTxn = pending;
      room.pm.commitPendingPush(ws._groupKey, ws._peerId, pending.txnId, {}, Date.now());
    }
  };
  await deliver(wsA, syncReq(A, 1001, { peerId: A, version: 1, hostname: 'a' }));
  ackAll();
  wsB.sent.length = 0;

  // A 再次上报 v1（等版本）→ 不应广播
  await deliver(wsA, syncReq(A, 1001, { peerId: A, version: 1, hostname: 'a' }));
  ackAll();
  assert.equal(decodeSyncPushes(wsB.sent).filter((r) => (r.peerInfos?.items || []).some((i) => i.peerId === A)).length, 0);
  wsB.sent.length = 0;

  // A 上报 v2 → 应立即向 B 推送 A v2
  await deliver(wsA, syncReq(A, 1001, { peerId: A, version: 2, hostname: 'a-v2' }));
  ackAll();
  const pushes = decodeSyncPushes(wsB.sent);
  const found = pushes.some((r) => (r.peerInfos?.items || []).some((i) => i.peerId === A && i.version === 2));
  assert.ok(found, 'B should receive A v2 update immediately');
});
