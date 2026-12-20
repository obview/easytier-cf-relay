import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { buildRpcRequest, handleRpcRequest, handleRpcResponse } from '../src/rpc.js';
import { protoTypes, toU64Long, longToString } from '../src/proto.js';
import { randomU64Long } from '../src/proto.js';
import { PacketType, HeaderFlags } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111; // NAS 类节点：有连接但经 B 的连接转发 RPC
const B = 222222; // ThinkBook 类节点：直连 relay
const C = 333333; // 后续加入的新节点
const X = 999999;
const NETWORK = 'unit-multihop';
const DIGEST = 'b'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;
const ENCRYPTED = HeaderFlags.ENCRYPTED;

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

function makeFakeSecure({ decryptImpl = null } = {}) {
  const stats = { encCalls: 0, decCalls: 0 };
  return {
    stats,
    decryptPacket(frame) { stats.decCalls += 1; return decryptImpl ? decryptImpl(frame, stats.decCalls) : null; },
    encryptPacket(frame, before) { if (typeof before === 'function') before(); stats.encCalls += 1; return frame; },
    exportState() { return '{}'; },
    free() {},
  };
}

async function makeRoom() {
  const env = {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    LOG_LEVEL: 'error',
  };
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

function register(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  ws._serverSessionId = randomU64Long();
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  return ws;
}

function syncRequestRpc(peerId, sessionId, items) {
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
        isInitiator: true,
        peerInfos: { items },
      },
    },
    domainName: NETWORK,
  });
}

function decodeResponses(frames) {
  const types = protoTypes();
  const out = [];
  for (const frame of frames) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcResp) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    let body = rpc.body;
    try {
      const w = types.RpcResponse.decode(rpc.body);
      if (w.response && w.response.length) body = w.response;
    } catch { /* ignore */ }
    try { out.push(types.SyncRouteInfoResponse.decode(body)); } catch { /* ignore */ }
  }
  return out;
}

test('K1/R5: plaintext direct RPC from known member A via B connection is accepted and replied via route', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';

  const inner = syncRequestRpc(A, 100, [{ peerId: A, version: 1, hostname: 'nas' }]);
  const zc = buildPacket(A, SERVER_ID, PacketType.RpcReq, inner);
  await room._handleSecureMessage(wsB, parseHeader(zc), zc);

  assert.equal(room.counters.forgeries, 0, 'must not be rejected as forged');
  assert.ok(room.counters.forwardedFrom >= 1);
  const sessionA = room.pm.getSession(GK, A, false);
  assert.ok(sessionA, 'session created for logical source A');
  assert.equal(room.pm.getGroup(GK).infos.get(A)?.version, 1);
  // 响应按路由表直接送达 A 的连接（A 直连 wsA）
  const resps = decodeResponses(wsA.sent);
  assert.equal(resps.length, 1);
  assert.equal(resps[0].error ?? null, null);
  // F3：会话 id 归 per-peer 会话所有（随机），不绑定连接 id
  assert.equal(longToString(resps[0].sessionId), longToString(sessionA.mySessionId));
});

test('K1/R5: forged plaintext direct packets rejected (server id, unknown member, unregistered)', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';

  // from=server id
  let zc = buildPacket(SERVER_ID, SERVER_ID, PacketType.RpcReq,
    syncRequestRpc(SERVER_ID, 100, [{ peerId: SERVER_ID, version: 1 }]));
  await room._handleSecureMessage(wsB, parseHeader(zc), zc);
  assert.equal(room.counters.forgeries, 1);
  // from=unknown
  zc = buildPacket(X, SERVER_ID, PacketType.RpcReq,
    syncRequestRpc(X, 100, [{ peerId: X, version: 1 }]));
  await room._handleSecureMessage(wsB, parseHeader(zc), zc);
  assert.equal(room.counters.forgeries, 2);
  // ready but not registered (no groupKey)
  const wsD = new FakeWs();
  wsD._peerId = null;
  wsD._groupKey = null;
  wsD._secure = makeFakeSecure();
  wsD._securePhase = 'ready';
  zc = buildPacket(A, SERVER_ID, PacketType.RpcReq,
    syncRequestRpc(A, 100, [{ peerId: A, version: 1 }]));
  await room._handleSecureMessage(wsD, parseHeader(zc), zc);
  assert.equal(room.counters.forgeries, 3);
  assert.equal(room.counters.secureForgedDirect, 3);
  // 未认证连接（phase msg1）发送 RPC -> 拒绝并关闭
  const wsE = new FakeWs();
  state.acceptWebSocket(wsE);
  wsE._secure = makeFakeSecure();
  wsE._securePhase = 'msg1';
  await room._handleSecureMessage(wsE, parseHeader(zc), zc);
  assert.equal(wsE.readyState, 3);
  assert.equal(room.pm.getSession(GK, A, false), undefined);
  assert.equal(wsA.sent.length, 0);
});

test('J7/K1: unencrypted direct RPC dropped without closing; encrypted direct RPC decrypts and works', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  const inner = syncRequestRpc(B, 200, [{ peerId: B, version: 1, hostname: 'b' }]);
  const clearZc = buildPacket(B, SERVER_ID, PacketType.RpcReq, inner);
  wsB._secure = makeFakeSecure({
    decryptImpl: (frame) => frame, // 由测试直接提供解密结果
  });
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';

  // 未加密直达 RPC：丢弃单包、不断连、不处理
  const plain = buildPacket(B, SERVER_ID, PacketType.RpcReq, inner);
  await room._handleSecureMessage(wsB, parseHeader(plain), plain);
  assert.equal(wsB.readyState, 1);
  assert.equal(wsB.closed, null);
  assert.equal(room.counters.secureDropped, 1);
  assert.equal(room.pm.getGroup(GK)?.infos?.get(B)?.version ?? undefined, undefined);

  // 加密直达 RPC：解密后正常处理并响应
  const encFrame = buildPacket(B, SERVER_ID, PacketType.RpcReq, inner, { flags: ENCRYPTED });
  wsB._secure = makeFakeSecure({ decryptImpl: () => clearZc });
  wsB._securePhase = 'ready';
  await room._handleSecureMessage(wsB, parseHeader(encFrame), encFrame);
  assert.equal(wsB.readyState, 1);
  assert.equal(room.counters.secureDecrypted, 1);
  assert.equal(room.pm.getGroup(GK).infos.get(B)?.version, 1);
  assert.ok(decodeResponses(wsB.sent).length >= 1);
});

test('K1: consecutive decrypt failures drop packets and only close after 10', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  const inner = syncRequestRpc(B, 200, [{ peerId: B, version: 1, hostname: 'b' }]);
  const encFrame = buildPacket(B, SERVER_ID, PacketType.RpcReq, inner, { flags: ENCRYPTED });
  let counter = 0;
  wsB._secure = makeFakeSecure({
    decryptImpl: () => {
      counter += 1;
      if (counter < 3) return null; // 重放/瞬时失败：静默丢弃
      throw new Error('decrypt failed');
    },
  });
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';
  await room._handleSecureMessage(wsB, parseHeader(encFrame), encFrame);
  await room._handleSecureMessage(wsB, parseHeader(encFrame), encFrame);
  assert.equal(wsB.readyState, 1);
  assert.equal(room.counters.secureDropped, 2);
  // 连续抛错 1..10 次，第 10 次才关闭
  for (let i = 1; i <= 10; i++) {
    await room._handleSecureMessage(wsB, parseHeader(encFrame), encFrame);
    if (i < 10) assert.equal(wsB.readyState, 1, `must stay open after ${i} failures`);
  }
  assert.equal(wsB.readyState, 3);
  assert.equal(wsB.closed.code, 4002);
});

test('J7: encrypted Ping/Pong dropped without closing (pre-auth and post-auth); plain Ping still Pong', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  const before = room.counters.secureDropped;
  let ping = buildPacket(B, SERVER_ID, PacketType.Ping, new Uint8Array(40), { flags: ENCRYPTED });
  await room._handleSecureMessage(wsB, parseHeader(ping), ping);
  let pong = buildPacket(B, SERVER_ID, PacketType.Pong, new Uint8Array(40), { flags: ENCRYPTED });
  await room._handleSecureMessage(wsB, parseHeader(pong), pong);
  assert.equal(wsB.readyState, 1);
  assert.equal(wsB.closed, null);
  assert.equal(room.counters.secureDropped, before + 2);

  // 明文 Ping 正常回 Pong（未加密）
  const plainPing = buildPacket(B, SERVER_ID, PacketType.Ping, new Uint8Array(8).fill(7));
  await room._handleSecureMessage(wsB, parseHeader(plainPing), plainPing);
  assert.equal(wsB.sent.length, 1);
  assert.equal(parseHeader(wsB.sent[0]).packetType, PacketType.Pong);

  // 认证前加密 Ping：丢弃不断连
  const wsE = new FakeWs();
  state.acceptWebSocket(wsE);
  wsE._secure = makeFakeSecure();
  wsE._securePhase = 'msg1';
  const preEnc = buildPacket(B, SERVER_ID, PacketType.Ping, new Uint8Array(40), { flags: ENCRYPTED });
  await room._handleSecureMessage(wsE, parseHeader(preEnc), preEnc);
  assert.equal(wsE.readyState, 1);
  assert.equal(wsE.closed, null);
});

test('K1: decrypted envelope mismatch is dropped without processing', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  const inner = syncRequestRpc(B, 200, [{ peerId: B, version: 1, hostname: 'b' }]);
  // 解密结果 envelope from/to 不匹配（from 改成 A）
  const badClear = buildPacket(A, SERVER_ID, PacketType.RpcReq, inner);
  const encFrame = buildPacket(B, SERVER_ID, PacketType.RpcReq, inner, { flags: ENCRYPTED });
  wsB._secure = makeFakeSecure({ decryptImpl: () => badClear });
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';
  await room._handleSecureMessage(wsB, parseHeader(encFrame), encFrame);
  assert.equal(wsB.readyState, 1);
  assert.equal(room.pm.getGroup(GK)?.infos?.get(B)?.version ?? undefined, undefined);
});

test('F3(审核): multihop logical source receives reply + reverse route push via next hop', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';
  // A 未直连中继，仅通过 B 的连接可达：A info v1 + B 连接行 B->A
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'nas' }, null, 'transit', B);
  room.pm.updateConnInfo(GK, [
    { peerId: B, version: 1, connectedPeerIds: [A, SERVER_ID] },
  ], B);
  wsB.sent.length = 0;
  const inner = syncRequestRpc(A, 100, [{ peerId: A, version: 2, hostname: 'nas2' }]);
  const zc = buildPacket(A, SERVER_ID, PacketType.RpcReq, inner);
  await room._handleSecureMessage(wsB, parseHeader(zc), zc);
  const toA = wsB.sent.map((f) => ({ f, h: parseHeader(f) }))
    .filter(({ h }) => h && h.toPeerId === A);
  assert.ok(toA.some(({ h }) => h.packetType === PacketType.RpcResp),
    'SyncRouteInfoResponse routed to next hop B toward A');
  const pushFrames = toA.filter(({ h }) => h.packetType === PacketType.RpcReq);
  assert.ok(pushFrames.length >= 1, 'reverse route push also routed via B to A');
  const sessionA = room.pm.getSession(GK, A, false);
  assert.ok(sessionA);
  const types = protoTypes();
  const rpc = types.RpcPacket.decode(
    pushFrames[0].f.subarray(16, 16 + pushFrames[0].h.len)
  );
  let body = rpc.body;
  try {
    const w = types.RpcRequest.decode(rpc.body);
    if (w.request && w.request.length) body = w.request;
  } catch { /* ignore */ }
  const pushReq = types.SyncRouteInfoRequest.decode(body);
  assert.equal(longToString(pushReq.mySessionId), longToString(sessionA.mySessionId));
  assert.equal(pushReq.isInitiator, false);
});

test('F6(审核): encrypted multihop direct RPC dropped; placeholder-only member rejected', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  const inner = syncRequestRpc(A, 100, [{ peerId: A, version: 1, hostname: 'nas' }]);
  const encZc = buildPacket(A, SERVER_ID, PacketType.RpcReq, inner, { flags: ENCRYPTED });
  const droppedBefore = room.counters.secureDropped;
  await room._handleSecureMessage(wsB, parseHeader(encZc), encZc);
  assert.equal(room.counters.secureDropped, droppedBefore + 1);
  assert.equal(room.pm.getSession(GK, A, false), undefined);
  assert.equal(room.pm.getGroup(GK)?.infos?.get(A) ?? null, null);

  // 仅 version=0 占位条目的 X 不构成已知成员
  const g = room.pm.ensureGroup(GK);
  room.pm._fillEmptyPeerInfo(g, X, Date.now());
  assert.equal(g.infos.get(X).version, 0);
  const forgeBefore = room.counters.forgeries;
  const zcX = buildPacket(X, SERVER_ID, PacketType.RpcReq,
    syncRequestRpc(X, 100, [{ peerId: X, version: 1, hostname: 'x' }]));
  await room._handleSecureMessage(wsB, parseHeader(zcX), zcX);
  assert.equal(room.counters.forgeries, forgeBefore + 1);
  assert.equal(room.pm.getSession(GK, X, false), undefined);
});

test('F6(审核): Ping addressed to a non-relay peer is not answered/reflected', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  const wsA = register(room, state, new FakeWs(), A);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  wsB.sent.length = 0;
  const ping = buildPacket(B, A, PacketType.Ping, new Uint8Array(8).fill(1));
  await room._handleSecureMessage(wsB, parseHeader(ping), ping);
  assert.equal(wsB.sent.length, 0);
  assert.equal(wsA.sent.length, 0);
  // 直达中继的超大 Ping payload 不回显
  const big = buildPacket(B, SERVER_ID, PacketType.Ping, new Uint8Array(512).fill(2));
  await room._handleSecureMessage(wsB, parseHeader(big), big);
  assert.equal(wsB.sent.length, 0);
});

test('F3 residual(round2): non-direct multihop source receives later relay topology updates', async () => {
  const { room, state } = await makeRoom();
  const wsB = register(room, state, new FakeWs(), B);
  wsB._secure = makeFakeSecure();
  wsB._securePhase = 'ready';
  wsB._secureState = '{}';
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1, hostname: 'b' }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1, hostname: 'nas' }, null, 'transit', B);
  room.pm.updateConnInfo(GK, [
    { peerId: B, version: 1, connectedPeerIds: [A, SERVER_ID] },
  ], B);
  wsB.sent.length = 0;
  // A 首包（经 B 转发到中继）
  const first = syncRequestRpc(A, 100, [{ peerId: A, version: 2, hostname: 'nas2' }]);
  const zc = buildPacket(A, SERVER_ID, PacketType.RpcReq, first);
  await room._handleSecureMessage(wsB, parseHeader(zc), zc);
  // 找到中继发给 A 的推送并模拟 A 响应确认（txn 匹配）
  const types = protoTypes();
  const pushFrames = wsB.sent.map((f) => ({ f, h: parseHeader(f) }))
    .filter(({ h }) => h && h.toPeerId === A && h.packetType === PacketType.RpcReq);
  assert.ok(pushFrames.length >= 1);
  const pushRpc = types.RpcPacket.decode(
    pushFrames[0].f.subarray(16, 16 + pushFrames[0].h.len)
  );
  const respInner = types.SyncRouteInfoResponse.encode({
    isInitiator: true, sessionId: toU64Long(100),
  }).finish();
  const respWrapper = types.RpcResponse.encode({ response: respInner, runtimeUs: 0 }).finish();
  const respRpc = types.RpcPacket.encode({
    fromPeer: A, toPeer: SERVER_ID, transactionId: pushRpc.transactionId,
    descriptor: pushRpc.descriptor, body: respWrapper, isRequest: false,
    totalPieces: 1, pieceIdx: 0, compressionInfo: { algo: 1, acceptedAlgo: 1 },
  }).finish();
  await handleRpcResponse(
    room._rpcCtx(), wsB, { fromPeerId: A, toPeerId: SERVER_ID }, respRpc
  );
  // 之后 relay 新增成员 C（由 B 的同步请求上报 B 新连接行 B->C）
  wsB.sent.length = 0;
  const bReq = buildRpcRequest({
    fromPeer: B,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'OspfRouteRpc', serviceName: 'OspfRouteRpc', methodIndex: 1, domainName: NETWORK,
    },
    innerMessage: {
      type: 'SyncRouteInfoRequest',
      message: {
        myPeerId: B,
        mySessionId: toU64Long(200),
        isInitiator: true,
        peerInfos: {
          items: [
            { peerId: B, version: 2, hostname: 'b2' },
            { peerId: C, version: 1, hostname: 'c' },
          ],
        },
        connPeerList: {
          peerConnInfos: [{
            peerId: { peerId: B, version: 2 },
            connectedPeerIds: [A, C, SERVER_ID],
          }],
        },
      },
    },
    domainName: NETWORK,
  });
  await handleRpcRequest(room._rpcCtx(), wsB, { fromPeerId: B, toPeerId: SERVER_ID }, bReq);
  // 广播应把新增成员 C 推给非直连逻辑源 A（经 B 连接转发）
  const laterPushes = wsB.sent.map((f) => ({ f, h: parseHeader(f) }))
    .filter(({ h }) => h && h.toPeerId === A && h.packetType === PacketType.RpcReq);
  assert.ok(laterPushes.length >= 1, 'later topology update must be pushed to non-direct A');
  let foundC = false;
  for (const { f, h } of laterPushes) {
    const rpc = types.RpcPacket.decode(f.subarray(16, 16 + h.len));
    let body = rpc.body;
    try {
      const w = types.RpcRequest.decode(rpc.body);
      if (w.request && w.request.length) body = w.request;
    } catch { /* ignore */ }
    const req = types.SyncRouteInfoRequest.decode(body);
    if ((req.peerInfos?.items || []).some((i) => i.peerId === C)) foundC = true;
  }
  assert.equal(foundC, true, 'incremental push to A must include new member C');
});
