import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import {
  handleRpcRequest, handleRpcResponse, buildRpcRequest,
} from '../src/rpc.js';
import { parseHeader } from '../src/packet.js';
import { protoTypes, toU64Long, longToString } from '../src/proto.js';
import { PacketType } from '../src/constants.js';
import { PeerManager, DST_SAVED_TOUCH_MS } from '../src/peer_manager.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const DIGEST = 'e'.repeat(64);
const NETWORK = 'unit-sync';
const GK = `${NETWORK}:${DIGEST}`;

function makeEnv() {
  return {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    DEV_FORCE_REHYDRATE: '1',
    LOG_LEVEL: 'error',
  };
}
function makePmConfig() {
  return {
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  };
}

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
  constructor(meta = null) {
    this.attachment = meta ? JSON.stringify(meta) : null;
    this.readyState = 1; this.sent = []; this.closed = null;
  }
  serializeAttachment(obj) { this.attachment = JSON.stringify(obj); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(bytes) { this.sent.push(Buffer.from(bytes)); }
  close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
}

async function makeRoom(state = new FakeState()) {
  const room = new RelayRoom(state, makeEnv());
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

function registerPeer(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  ws._serverSessionId = toU64Long(peerId * 10 + 1);
}

function syncRequestRpc(peerId, sessionId, {
  items = [], connRows = null, bitmap = null, isInitiator = true,
} = {}) {
  const message = {
    myPeerId: peerId,
    mySessionId: toU64Long(sessionId),
    isInitiator,
  };
  if (items.length) message.peerInfos = { items };
  if (bitmap) message.connBitmap = bitmap;
  else if (connRows) {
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

async function deliverReq(room, ws, rpcBytes, headerOverride = null) {
  const header = headerOverride || { fromPeerId: ws._peerId, toPeerId: SERVER_ID };
  await handleRpcRequest(room._rpcCtx(), ws, header, rpcBytes);
}

function decodedResponses(ws) {
  const types = protoTypes();
  const out = [];
  for (const frame of ws.sent) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcResp) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc') continue;
    let body = rpc.body;
    try {
      const wrapper = types.RpcResponse.decode(rpc.body);
      if (wrapper.response && wrapper.response.length) body = wrapper.response;
    } catch { /* ignore */ }
    try {
      out.push({
        txn: longToString(rpc.transactionId),
        resp: types.SyncRouteInfoResponse.decode(body),
      });
    } catch { /* ignore */ }
  }
  return out;
}

function decodedPushes(ws) {
  const types = protoTypes();
  const out = [];
  for (const frame of ws.sent) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcReq) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'OspfRouteRpc' || !rpc.isRequest) continue;
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    try {
      out.push({
        txn: longToString(rpc.transactionId),
        req: types.SyncRouteInfoRequest.decode(body),
        raw: rpc,
      });
    } catch { /* ignore */ }
  }
  return out;
}

function responseRpcForPush(responderId, push, sessionId, isInitiator, extra = {}) {
  const types = protoTypes();
  const inner = types.SyncRouteInfoResponse.encode({
    isInitiator,
    sessionId: toU64Long(sessionId),
    ...extra,
  }).finish();
  const wrapper = types.RpcResponse.encode({ response: inner, runtimeUs: 0 }).finish();
  return types.RpcPacket.encode({
    fromPeer: responderId,
    toPeer: SERVER_ID,
    transactionId: push.raw.transactionId,
    descriptor: push.raw.descriptor,
    body: wrapper,
    isRequest: false,
    totalPieces: 1,
    pieceIdx: 0,
    compressionInfo: { algo: 1, acceptedAlgo: 1 },
  }).finish();
}

// ---------------------------------------------------------------------------

test('E1/F4: multi-hop non-initiator without session gets Stopped; direct peer calls recover responder session', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  const wsB = new FakeWs();
  registerPeer(room, state, wsA, A);
  registerPeer(room, state, wsB, B);
  // 多跳逻辑源 B 经 A 的连接发来非 initiator 请求且无 session：仍按官方 stale 规则拒绝
  await deliverReq(
    room, wsA, syncRequestRpc(B, 100, { isInitiator: false }),
    { fromPeerId: A, toPeerId: SERVER_ID }
  );
  const resps = decodedResponses(wsB);
  assert.equal(resps.length, 1);
  assert.equal(resps[0].resp.error, 1);
  assert.equal(room.pm.getSession(GK, B, false), undefined);
  // secure.5：已认证直连身份（source == conn == header.from）的非 initiator
  // 周期推送在 DO 唤醒丢会话后可重建 responder 会话并接纳（REPORT §13）
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: false,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  const respsA = decodedResponses(wsA);
  assert.ok(respsA.length >= 1);
  assert.equal(respsA[respsA.length - 1].resp.error ?? null, null);
  const sA = room.pm.getSession(GK, A, false);
  assert.ok(sA);
  assert.equal(sA.dstSessionId, '100');
  assert.equal(room.pm.getGroup(GK).infos.get(A).version, 1);
});

test('E1/F7: initiator creates session; response carries local role and session id', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
    connRows: [{ peerId: A, version: 1, connectedPeerIds: [A, SERVER_ID] }],
  }));
  const resps = decodedResponses(wsA);
  assert.equal(resps.length, 1);
  assert.equal(resps[0].resp.error ?? null, null);
  assert.equal(resps[0].resp.isInitiator, false);
  const session = room.pm.getSession(GK, A, false);
  assert.ok(session);
  // F3（审核）：session id 归 per-peer 会话所有（随机），不再绑定连接 id
  assert.equal(longToString(resps[0].resp.sessionId), longToString(session.mySessionId));
  assert.equal(session.dstSessionId, '100');
  assert.equal(session.dstIsInitiator, true);
  assert.equal(session.weAreInitiator, false);
});

test('E2: stale session generation rejected with Stopped; same generation accepted', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  wsA.sent.length = 0;
  // 旧 generation 已被另一个 initiator 占位，非 initiator 新 sid 被拒
  await deliverReq(room, wsA, syncRequestRpc(A, 200, { isInitiator: false }));
  assert.equal(decodedResponses(wsA)[0].resp.error, 1);
  wsA.sent.length = 0;
  // 相同 session id 正常接受
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 2, hostname: 'a2' }],
  }));
  assert.equal(decodedResponses(wsA)[0].resp.error ?? null, null);
});

test('E2 admitInbound: responder first reverse sync accepted when we are initiator', () => {
  const pm = new PeerManager(makePmConfig());
  const s = pm._newSession(A);
  s.weAreInitiator = true;
  assert.equal(pm.admitInbound(s, '77', false), true);
  assert.equal(s.dstSessionId, '77');
  assert.equal(s.dstIsInitiator, false);
  // 再次新 generation 非 initiator 拒绝
  assert.equal(pm.admitInbound(s, '88', false), false);
  // 新 generation initiator 且当前 dst 非 initiator：接受
  assert.equal(pm.admitInbound(s, '88', true), true);
  assert.equal(s.dstSessionId, '88');
  assert.equal(s.dstIsInitiator, true);
});

test('F11: session id change clears dst_saved immediately (no 1s cooldown)', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  const pushes = decodedPushes(wsA);
  assert.equal(pushes.length, 1);
  const push = pushes[0];
  const session = room.pm.getSession(GK, A, false);
  // 成功响应（session id 与当前相同）提交 saved
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push, 100, true)
  );
  assert.ok(session.savedPeerInfo.size > 0);
  // 立刻（远小于 1s）再来一次同连接的响应且 session id 变化：必须清空 saved
  // 先制造一个新的 pending push
  wsA.sent.length = 0;
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'transit', A);
  room.pm.updateConnInfo(GK, [
    { peerId: A, version: 2, connectedPeerIds: [A, SERVER_ID, B] },
  ], A);
  await room._pushRoute(wsA, false);
  const push2 = decodedPushes(wsA)[0];
  assert.ok(push2);
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push2, 101, true)
  );
  assert.equal(session.dstSessionId, '101');
  // saved 已被 session id 变化清空，只剩本次 sent 提交项（server 行）
  assert.equal(session.savedPeerInfo.has(A), false);
  assert.ok(session.savedPeerInfo.has(B));
});

test('B8/F6: conn bitmap referencing unknown C yields missing lists; missing response triggers resend', async () => {
  const { room, state } = await makeRoom();
  const wsB = new FakeWs();
  registerPeer(room, state, wsB, B);
  const bitmap = {
    peerIds: [
      { peerId: B, version: 1 },
      { peerId: C, version: 0 },
      { peerId: SERVER_ID, version: 0 },
    ],
    bitmap: new Uint8Array(Math.ceil((3 * 3) / 8)),
  };
  // B 行连 B、C、server
  for (const c of [0, 1, 2]) {
    const i = 0 * 3 + c;
    bitmap.bitmap[(i / 8) | 0] |= 1 << (i % 8);
  }
  wsB.sent.length = 0;
  await deliverReq(room, wsB, syncRequestRpc(B, 200, {
    isInitiator: true,
    items: [{ peerId: B, version: 1, hostname: 'b' }],
    bitmap,
  }));
  const resp = decodedResponses(wsB)[0].resp;
  assert.deepEqual((resp.missingPeerIds || []).map(Number), [C]);
  assert.deepEqual((resp.missingConnPeerIds || []).map(Number), [C]);
  // 占位 peer info / conn 行存在且 version=0（fill_empty_peer_info）
  const g = room.pm.getGroup(GK);
  assert.equal(room.pm.ensureGroup(GK).infos.get(C).version, 0);
  assert.equal(g.connMap.get(C).version, 0);

  // relay 向 B 推送后收到 missing_peer_ids=[A?]: 注册 A 并制造推送
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 300, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
    connRows: [{ peerId: A, version: 1, connectedPeerIds: [A, SERVER_ID] }],
  }));
  const pushA = decodedPushes(wsA).pop();
  assert.ok(pushA);
  assert.ok((pushA.req.peerInfos?.items || []).some((i) => i.peerId === B));
  // 客户端 A 回 missing_peer_ids=[B], missing_conn_peer_ids=[B]
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, pushA, 300, true, {
      missingPeerIds: [B], missingConnPeerIds: [B],
    })
  );
  const sessionA = room.pm.getSession(GK, A, false);
  assert.equal(sessionA.savedPeerInfo.has(B), false);
  assert.equal(sessionA.savedConn.has(B), false);
  assert.ok(sessionA.unreachablePeerInfo.has(B));
  assert.ok(sessionA.unreachableConn.has(B));
  wsA.sent.length = 0;
  const built = room.pm.buildRoutePush(GK, A, false, false, wsA._serverSessionId, Date.now());
  assert.ok(built);
  assert.ok((built.sent.peerInfos || []).some((it) => it.peerId === B));
});

test('E10/E6: push requires response to commit; alarm retries max 3 attempts then gives up', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  const push = decodedPushes(wsA)[0];
  assert.ok(push, 'initial push must be sent');
  const session = room.pm.getSession(GK, A, false);
  assert.equal(session.pendingTxn.attempts, 1);
  const t0 = session.pendingTxn.lastAttemptAt;
  // 未超时不重试
  let m = room.pm.routeSyncMaintenance(t0 + 1000);
  assert.equal(m.retries.length, 0);
  // 3s 超时重试 attempt 2
  m = room.pm.routeSyncMaintenance(t0 + 4000);
  assert.equal(m.retries.length, 1);
  assert.equal(m.retries[0].attempt, 2);
  // attempt 3
  m = room.pm.routeSyncMaintenance(t0 + 8000);
  assert.equal(m.retries.length, 1);
  assert.equal(m.retries[0].attempt, 3);
  // 第 4 次不再重试，放弃并清除 pending
  m = room.pm.routeSyncMaintenance(t0 + 12000);
  assert.equal(m.retries.length, 0);
  assert.equal(session.pendingTxn, null);

  // 成功响应路径：提交 saved，之后 build 不再重复发送
  wsA.sent.length = 0;
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 2, hostname: 'a2' }],
  }));
  const push2 = decodedPushes(wsA).pop();
  assert.ok(push2);
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push2, 100, true)
  );
  assert.equal(session.pendingTxn, null);
  const noPush = room.pm.buildRoutePush(GK, A, false, false, wsA._serverSessionId, Date.now());
  assert.equal(noPush, null);
});

test('F5/F6: error=Stopped for our non-initiator request clears dst initiator', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  const session = room.pm.getSession(GK, A, true);
  session.dstSessionId = '100';
  session.dstIsInitiator = true;
  session.weAreInitiator = false;
  // 手工制造在途非 initiator 推送
  const built = { isInitiator: false, sent: { peerInfos: [], connRows: [], foreign: [] } };
  room.pm.recordPendingPush(GK, A, 'txnS', new Uint8Array([1]), built, Date.now());
  const types = protoTypes();
  const inner = types.SyncRouteInfoResponse.encode({
    isInitiator: false, sessionId: toU64Long(100), error: 1,
  }).finish();
  const wrapper = types.RpcResponse.encode({ response: inner, runtimeUs: 0 }).finish();
  const rpc = types.RpcPacket.encode({
    fromPeer: A, toPeer: SERVER_ID, transactionId: 1,
    descriptor: {
      domainName: NETWORK, protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1,
    },
    body: wrapper, isRequest: false, totalPieces: 1, pieceIdx: 0,
    compressionInfo: { algo: 1, acceptedAlgo: 1 },
  }).finish();
  await handleRpcResponse(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, rpc);
  // txn id 不匹配（1 != 'txnS'）时不提交；清除 pending 需匹配，改用 txnS 编码
  // 直接调用 failPendingPush 验证语义
  session.pendingTxn = {
    txnId: 'txnS', rpcBytes: new Uint8Array([1]), createdAt: Date.now(),
    lastAttemptAt: Date.now(), attempts: 1, isInitiator: false,
    expectedDstSessionId: '100', cursorAt: Date.now(),
    sent: { peerInfos: [], connRows: [], foreign: [] },
  };
  const action = room.pm.failPendingPush(GK, A, 'txnS', 1, Date.now());
  assert.equal(action, 'stopped');
  assert.equal(session.dstIsInitiator, false);
  assert.equal(session.pendingTxn, null);
});

test('E8/E13: dst_saved expires after 60s without touch and entry is resent', () => {
  const pm = new PeerManager(makePmConfig());
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'transit', A);
  const sess = pm.getSession(GK, A, true);
  sess.dstSessionId = '100';
  sess.dstIsInitiator = true;
  sess.mySessionId = 1n;
  // B 的 info 存在但不可达（未连中继且无 conn 边）
  const t0 = 1_800_000_000_000;
  const p1 = pm.buildRoutePush(GK, A, true, false, 1n, t0);
  assert.ok(p1);
  assert.ok((p1.sent.peerInfos || []).some((x) => x.peerId === SERVER_ID));
  pm.recordPendingPush(GK, A, 'txn1', new Uint8Array(1), p1, t0);
  pm.commitPendingPush(GK, A, 'txn1', { missingPeerIds: [], missingConnPeerIds: [] }, t0);
  // 30s 后（未过期）：不重发
  const p2 = pm.buildRoutePush(GK, A, false, false, 1n, t0 + 30_000);
  assert.equal(p2, null, 'saved versions still fresh -> no push');
  // 距上次 touch (30s) 再过 61s：过期重发
  const p3 = pm.buildRoutePush(GK, A, false, false, 1n, t0 + 91_000);
  assert.ok(p3, 'expired dst_saved must be resent');
  assert.ok((p3.sent.peerInfos || []).some((x) => x.peerId === SERVER_ID));
});

test('E9: request versions are marked dst-saved and not echoed back to the same peer', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [
      { peerId: A, version: 1, hostname: 'a' },
      { peerId: C, version: 5, hostname: 'c' },
    ],
    connRows: [{ peerId: A, version: 1, connectedPeerIds: [A, SERVER_ID] }],
  }));
  const session = room.pm.getSession(GK, A, false);
  assert.equal(session.savedPeerInfo.get(C)?.version, 5);
  const pushes = decodedPushes(wsA);
  for (const p of pushes) {
    const infos = p.req.peerInfos?.items || [];
    assert.equal(infos.some((i) => i.peerId === C && i.version === 5), false,
      'relay must not echo back C v5 already known by A');
  }
});

test('F2/B9: raw/decoded peer info mismatch is rejected and state unchanged', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  const types = protoTypes();
  const part1 = types.SyncRouteInfoRequest.encode({
    myPeerId: A,
    mySessionId: toU64Long(100),
    isInitiator: true,
    peerInfos: { items: [{ peerId: A, version: 1, hostname: 'a' }] },
  }).finish();
  const part2 = types.SyncRouteInfoRequest.encode({
    myPeerId: A,
    mySessionId: toU64Long(100),
    isInitiator: true,
    peerInfos: { items: [{ peerId: C, version: 4, hostname: 'c' }] },
  }).finish();
  const inner = new Uint8Array(part1.length + part2.length);
  inner.set(part1, 0); inner.set(part2, part1.length);
  const rpc = buildRpcRequest({
    fromPeer: A,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1, domainName: NETWORK,
    },
    innerBytes: inner,
    domainName: NETWORK,
  });
  await deliverReq(room, wsA, rpc);
  const resp = decodedResponses(wsA)[0].resp;
  assert.equal(resp.error, 1);
  const g = room.pm.getGroup(GK);
  assert.equal(g.infos.has(C), false);
  assert.equal(room.pm.getSession(GK, A, false), undefined);
});

test('F3/B5: duplicate peer id reported as error=DuplicatePeerId (server id spoof & self downgrade)', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  // 冒充中继自身 id 且更高版本、不同 route id
  wsA.sent.length = 0;
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{
      peerId: SERVER_ID, version: 999999, hostname: 'fake', peerRouteId: 12345,
    }],
  }));
  let resps = decodedResponses(wsA);
  assert.equal(resps.length, 1);
  assert.equal(resps[0].resp.error, 0);

  // 正常上报自身 v5 routeId=7
  wsA.sent.length = 0;
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 5, hostname: 'a5', peerRouteId: 7 }],
  }));
  assert.equal(decodedResponses(wsA)[0].resp.error ?? null, null);
  // 同 peer id / 不同 routeId / 更低版本 → DuplicatePeerId
  wsA.sent.length = 0;
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 3, hostname: 'a3', peerRouteId: 8 }],
  }));
  resps = decodedResponses(wsA);
  assert.equal(resps[0].resp.error, 0);
  assert.equal(room.pm.getGroup(GK).infos.get(A).version, 5);
});

test('B8: updateConnInfo fills empty version=0 placeholders for referenced peers', () => {
  const pm = new PeerManager(makePmConfig());
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updateConnInfo(GK, [{ peerId: A, version: 2, connectedPeerIds: [A, C] }], A);
  const g = pm.getGroup(GK);
  assert.equal(g.infos.get(C).version, 0);
  assert.equal(g.connMap.get(C).version, 0);
  assert.equal(g.infos.get(C).peerId, C);
});

test('F1(审核): pre-created session + reconnect first initiator request triggers reverse route push', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  // 模拟 relay 已有（持久化/重连前）A 的同版本 info/conn，客户端新连接上报版本不更高
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'a' }, null, 'direct');
  room.pm.updateConnInfo(GK, [
    { peerId: A, version: 1, connectedPeerIds: [A, SERVER_ID] },
  ], A);
  wsA.sent.length = 0;
  // 握手阶段初始推送：会话已预建、对端无 session → 客户端回 Stopped
  await room._pushRoute(wsA, true, { forceSend: true });
  const push0 = decodedPushes(wsA)[0];
  assert.ok(push0, 'handshake push creates session and pending txn');
  const session = room.pm.getSession(GK, A, false);
  assert.ok(session);
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push0, 0, false, { error: 1 })
  );
  assert.equal(session.pendingTxn, null, 'Stopped clears pending');
  wsA.sent.length = 0;
  // 重连后首个 initiator 请求：内容版本完全没变，但 session generation 由 null→500
  await deliverReq(room, wsA, syncRequestRpc(A, 500, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
    connRows: [{ peerId: A, version: 1, connectedPeerIds: [A, SERVER_ID] }],
  }));
  const pushes = decodedPushes(wsA);
  assert.ok(pushes.length >= 1, 'stateChanged must trigger reverse push even without version change');
  const req = pushes[0].req;
  assert.ok((req.peerInfos?.items || []).some((i) => i.peerId === SERVER_ID),
    'reverse push must include relay RoutePeerInfo');
  assert.ok(req.connBitmap || req.connPeerList, 'reverse push must include conn table');
});

test('F2(审核): placeholder fill and conn rows are bounded by maxRoutesPerGroup', async () => {
  const { room, state } = await makeRoom();
  // 用较小上限验证：构造 30 个未知 id 的连接表，不得无界灌入 infos/connMap
  const prevCap = room.pm.config.maxRoutesPerGroup;
  room.pm.config.maxRoutesPerGroup = 8;
  try {
    const wsA = new FakeWs();
    registerPeer(room, state, wsA, A);
    const ids = [A];
    for (let i = 0; i < 30; i++) ids.push(50000 + i);
    const n = ids.length;
    const bitmap = new Uint8Array(Math.ceil((n * n) / 8));
    for (let c = 0; c < n; c++) {
      const i = 0 * n + c;
      bitmap[(i / 8) | 0] |= 1 << (i % 8);
    }
    wsA.sent.length = 0;
    await deliverReq(room, wsA, syncRequestRpc(A, 100, {
      isInitiator: true,
      items: [{ peerId: A, version: 1, hostname: 'a' }],
      bitmap: {
        peerIds: ids.map((pid) => ({ peerId: pid, version: 1 })),
        bitmap,
      },
    }));
    const g = room.pm.getGroup(GK);
    assert.ok(g.infos.size <= 8, `infos bounded, got ${g.infos.size}`);
    assert.ok(g.connMap.size <= 8, `connMap bounded, got ${g.connMap.size}`);
  } finally {
    room.pm.config.maxRoutesPerGroup = prevCap;
  }
});

test('F2(审核): malformed conn bitmap (short bytes / too many ids) rejected without state change', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  wsA.sent.length = 0;
  const ids = [];
  for (let i = 0; i < 10; i++) ids.push(60000 + i);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1 }],
    bitmap: {
      peerIds: ids.map((pid) => ({ peerId: pid, version: 1 })),
      bitmap: new Uint8Array(1), // 需要 ceil(100/8)=13 字节
    },
  }));
  const resp = decodedResponses(wsA)[0].resp;
  assert.equal(resp.error, 1);
  assert.equal(room.pm.getGroup(GK)?.infos?.has(A) ?? false, false, 'no state updated on malformed');
  assert.equal(wsA.readyState, 1);
});

test('F4(审核): unmatched/stale response txn must not mutate session or clear pending', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  const push = decodedPushes(wsA)[0];
  assert.ok(push);
  const session = room.pm.getSession(GK, A, false);
  const txnBefore = session.pendingTxn.txnId;
  assert.ok(session.savedPeerInfo.size === 0);
  // 用一个不匹配的事务号响应（伪造/迟到），且带新的 session id：应完全忽略
  const types = protoTypes();
  const inner = types.SyncRouteInfoResponse.encode({
    isInitiator: false, sessionId: toU64Long(999),
  }).finish();
  const wrapper = types.RpcResponse.encode({ response: inner, runtimeUs: 0 }).finish();
  const rpc = types.RpcPacket.encode({
    fromPeer: A, toPeer: SERVER_ID, transactionId: 424242,
    descriptor: push.raw.descriptor, body: wrapper, isRequest: false,
    totalPieces: 1, pieceIdx: 0, compressionInfo: { algo: 1, acceptedAlgo: 1 },
  }).finish();
  await handleRpcResponse(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, rpc);
  assert.equal(session.dstSessionId, '100', 'session id unchanged');
  assert.equal(session.pendingTxn.txnId, txnBefore, 'pending txn kept');
  assert.equal(session.savedPeerInfo.size, 0);
});

test('F8(审核): missing_peer_ids=[relay] clears saved server info and resends it', async () => {
  const { room, state } = await makeRoom();
  const wsA = new FakeWs();
  registerPeer(room, state, wsA, A);
  const wsB = new FakeWs();
  registerPeer(room, state, wsB, B);
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
  await deliverReq(room, wsA, syncRequestRpc(A, 100, {
    isInitiator: true,
    items: [{ peerId: A, version: 1, hostname: 'a' }],
  }));
  const push1 = decodedPushes(wsA)[0];
  assert.ok(push1);
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push1, 100, true)
  );
  const session = room.pm.getSession(GK, A, false);
  assert.ok(session.savedPeerInfo.has(SERVER_ID));
  // 需要先有一个新 pending 才能带 missing 响应：制造一次增量
  room.pm.updatePeerInfo(GK, { peerId: B, version: 2, hostname: 'b2' }, null, 'direct');
  wsA.sent.length = 0;
  await room._pushRoute(wsA, false);
  const push2 = decodedPushes(wsA)[0];
  assert.ok(push2);
  wsA.sent.length = 0;
  await handleRpcResponse(
    room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID },
    responseRpcForPush(A, push2, 100, true, { missingPeerIds: [SERVER_ID] })
  );
  assert.equal(session.savedPeerInfo.has(SERVER_ID), false);
  assert.ok(session.unreachablePeerInfo.has(SERVER_ID));
  // 成功响应处理发现 missing 后会立即补发（handleRpcResponse triggerPush）
  const pushes3 = decodedPushes(wsA);
  assert.ok(pushes3.length >= 1);
  assert.ok((pushes3[0].req.peerInfos?.items || []).some((i) => i.peerId === SERVER_ID));
});
