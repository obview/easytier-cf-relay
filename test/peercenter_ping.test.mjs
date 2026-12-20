import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { handleRpcRequest, buildRpcRequest } from '../src/rpc.js';
import { buildPacket, parseHeader, payloadOf } from '../src/packet.js';
import { protoTypes, toU64Long } from '../src/proto.js';
import { PacketType } from '../src/constants.js';
import { encodeWindowReport, decodeWindowReport } from '../src/bandwidth.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const NETWORK = 'unit-pc-ping';
const DIGEST = '9'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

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

async function makeRoom(extraEnv = {}) {
  const env = {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    LOG_LEVEL: 'error',
    ...extraEnv,
  };
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

function register(room, state, ws, peerId) {
  state.acceptWebSocket(ws);
  ws._serverSessionId = toU64Long(peerId * 10 + 1);
  assert.equal(room._registerHandshakedPeer(ws, {
    peerId, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  return ws;
}

function pcRpc(fromPeer, methodIndex, innerMessage) {
  return buildRpcRequest({
    fromPeer,
    toPeer: SERVER_ID,
    descriptor: {
      protoName: 'PeerCenterRpc', serviceName: 'PeerCenterRpc', methodIndex, domainName: NETWORK,
    },
    innerMessage,
    domainName: NETWORK,
  });
}

function decodePeerCenterResponses(frames, typeName) {
  const types = protoTypes();
  const out = [];
  for (const frame of frames) {
    const hdr = parseHeader(frame);
    if (!hdr || hdr.packetType !== PacketType.RpcResp) continue;
    let rpc;
    try { rpc = types.RpcPacket.decode(frame.subarray(16, 16 + hdr.len)); } catch { continue; }
    if (!rpc.descriptor || rpc.descriptor.serviceName !== 'PeerCenterRpc') continue;
    let body = rpc.body;
    try {
      const w = types.RpcResponse.decode(rpc.body);
      if (w.response && w.response.length) body = w.response;
    } catch { /* ignore */ }
    try { out.push(types[typeName].decode(body)); } catch { /* ignore */ }
  }
  return out;
}

test('H1/H2/H3: ReportPeers keyed by req.myPeerId, no 64 cap, invalid latency dropped', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  // header from=A, req.myPeerId=B（多跳/代报场景）
  const directPeers = {};
  for (let i = 0; i < 65; i++) directPeers[String(1000 + i)] = { latencyMs: 10 + i };
  directPeers['9001'] = { latencyMs: 0 };
  directPeers['9002'] = { latencyMs: 99_999_999 };
  const rpc = pcRpc(A, 1, {
    type: 'ReportPeersRequest',
    message: { myPeerId: B, peerInfos: { directPeers } },
  });
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, rpc);
  const pc = room.pm.getPeerCenter(GK);
  assert.ok(pc.globalPeerMap.has(String(B)), 'entry keyed by request.myPeerId');
  assert.equal(pc.globalPeerMap.has(String(A)), false);
  const stored = pc.globalPeerMap.get(String(B)).directPeers;
  assert.equal(Object.keys(stored).length, 65, '65 valid direct peers must all be kept');
  assert.equal(stored['9001'], undefined, 'latency 0 dropped');
  assert.equal(stored['9002'], undefined, 'huge latency dropped');

  // 非法 my_peer_id（中继自身）被拒绝
  wsA.sent.length = 0;
  const bad = pcRpc(A, 1, {
    type: 'ReportPeersRequest',
    message: { myPeerId: SERVER_ID, peerInfos: { directPeers: { '1': { latencyMs: 5 } } } },
  });
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, bad);
  assert.equal(pc.globalPeerMap.has(String(SERVER_ID)), false);
});

test('H7/H5: GetGlobalPeerMap always responds (no 1s cooldown drop); digest cache hit returns empty', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  // 上报一条数据
  const report = pcRpc(A, 1, {
    type: 'ReportPeersRequest',
    message: { myPeerId: A, peerInfos: { directPeers: { [String(B)]: { latencyMs: 12 } } } },
  });
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, report);
  wsA.sent.length = 0;
  // 1s 内连续两次全量请求：都必须有响应
  const get1 = pcRpc(A, 2, {
    type: 'GetGlobalPeerMapRequest', message: { digest: toU64Long(0) },
  });
  const get2 = pcRpc(A, 2, {
    type: 'GetGlobalPeerMapRequest', message: { digest: toU64Long(0) },
  });
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, get1);
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, get2);
  const resps = decodePeerCenterResponses(wsA.sent, 'GetGlobalPeerMapResponse');
  assert.equal(resps.length, 2, 'both GetGlobalPeerMap requests must be answered');
  assert.ok(resps[0].globalPeerMap && resps[0].globalPeerMap[String(A)]);
  // 用返回的 digest 再请求：缓存命中返回空响应（仍有响应）
  const d1 = resps[0].digest;
  wsA.sent.length = 0;
  const get3 = pcRpc(A, 2, {
    type: 'GetGlobalPeerMapRequest', message: { digest: d1 },
  });
  await handleRpcRequest(room._rpcCtx(), wsA, { fromPeerId: A, toPeerId: SERVER_ID }, get3);
  const hit = decodePeerCenterResponses(wsA.sent, 'GetGlobalPeerMapResponse');
  assert.equal(hit.length, 1);
  assert.equal(Object.keys(hit[0].globalPeerMap || {}).length, 0);
});

test('H4: PeerCenter expired entries are cleaned via alarm (180s TTL)', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  room.pm.reportPeers(GK, A, { directPeers: { [String(B)]: { latencyMs: 5 } } });
  const pc = room.pm.getPeerCenter(GK);
  // 手工回拨 lastSeen 到 181s 前，强制节流标记归零后由 alarm 清理
  pc.globalPeerMap.get(String(A)).lastSeen = Date.now() - 181_000;
  room.pm._lastPeerCenterClean = 0;
  await room.alarm();
  assert.equal(pc.globalPeerMap.has(String(A)), false);
});

test('J2: relay Pong replies with reply=true window report preserving seq; invalid payload echoed', async () => {
  const { room, state } = await makeRoom();
  const wsA = register(room, state, new FakeWs(), A);
  wsA.sent.length = 0;
  const report = {
    estimatedTxBps: 1000n, txBps: 2000n, rxBps: 3000n, sampleWindowUs: 500000,
  };
  const pingPayload = encodeWindowReport(7, report, false);
  const ping = buildPacket(A, SERVER_ID, PacketType.Ping, pingPayload);
  await room.webSocketMessage(wsA, ping);
  const pongFrames = wsA.sent.filter((f) => {
    const h = parseHeader(f); return h && h.packetType === PacketType.Pong;
  });
  assert.equal(pongFrames.length, 1);
  const hdr = parseHeader(pongFrames[0]);
  const payload = payloadOf(pongFrames[0], hdr.len);
  const decoded = decodeWindowReport(payload, true);
  assert.ok(decoded, 'Pong payload must be reply=true window report');
  assert.equal(decoded.seq, 7);
  assert.deepEqual(
    { est: decoded.estimatedTxBps, tx: decoded.txBps, rx: decoded.rxBps },
    { est: 0n, tx: 0n, rx: 0n }
  );
  // 非法 payload 原样回显
  wsA.sent.length = 0;
  const junk = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const ping2 = buildPacket(A, SERVER_ID, PacketType.Ping, junk);
  await room.webSocketMessage(wsA, ping2);
  const pong2 = wsA.sent.map((f) => ({ f, h: parseHeader(f) }))
    .find(({ h }) => h && h.packetType === PacketType.Pong);
  assert.deepEqual(Array.from(payloadOf(pong2.f, pong2.h.len)), Array.from(junk));
});

test('J2/F9: bandwidth 40B ETBW layout matches Rust encode_window_report vector', () => {
  const payload = encodeWindowReport(7, {
    estimatedTxBps: 80_000_000n,
    txBps: 100_000_000n,
    rxBps: 20_000_000n,
    sampleWindowUs: 1_000_000,
  }, false);
  // 官方 tunnel/bandwidth.rs 测试向量（seq=7, est=80M, tx=100M, rx=20M, window=1s）
  const expected = [
    7, 0, 0, 0,
    0x45, 0x54, 0x42, 0x57,
    2, 0, 0, 0,
    0x00, 0xb4, 0xc4, 0x04, 0, 0, 0, 0,
    0x00, 0xe1, 0xf5, 0x05, 0, 0, 0, 0,
    0x00, 0x2d, 0x31, 0x01, 0, 0, 0, 0,
    0x40, 0x42, 0x0f, 0x00,
  ];
  assert.equal(payload.length, 40);
  assert.deepEqual(Array.from(payload), expected);
  const dec = decodeWindowReport(payload, false);
  assert.equal(dec.seq, 7);
  assert.equal(dec.estimatedTxBps, 80_000_000n);
  assert.equal(dec.txBps, 100_000_000n);
  assert.equal(dec.rxBps, 20_000_000n);
  assert.equal(dec.sampleWindowUs, 1_000_000);
  assert.equal(decodeWindowReport(payload, true), null, 'reply flag must match');
  // reply=true 变体仅 bit9 不同
  const reply = encodeWindowReport(7, {
    estimatedTxBps: 80_000_000n, txBps: 100_000_000n, rxBps: 20_000_000n, sampleWindowUs: 1_000_000,
  }, true);
  assert.equal(reply[9], 1);
  const expReply = expected.slice(); expReply[9] = 1;
  assert.deepEqual(Array.from(reply), expReply);
});

test('J3/J4: relay idle Ping uses 40B window report; matching Pong clears pending; 5 failures close', async () => {
  const { room, state } = await makeRoom({
    SERVER_PING_IDLE_MS: '1000',
    PEER_IDLE_TIMEOUT_MS: '999999999',
  });
  const wsA = register(room, state, new FakeWs(), A);
  wsA.sent.length = 0;
  wsA._lastSeen = Date.now() - 100_000;
  await room.alarm();
  const pingFrames = wsA.sent.map((f) => ({ f, h: parseHeader(f) }))
    .filter(({ h }) => h && h.packetType === PacketType.Ping);
  assert.ok(pingFrames.length >= 1, 'idle relay must send Ping');
  const ping = pingFrames[pingFrames.length - 1];
  const pingPayload = payloadOf(ping.f, ping.h.len);
  assert.equal(pingPayload.length, 40);
  const report = decodeWindowReport(pingPayload, false);
  assert.ok(report, 'relay Ping payload must be a valid 40B window report request');
  const seq = report.seq;
  assert.equal(wsA._serverPingPending, true);
  // 先回一个错误 seq 的 Pong：不得清除 pending（F9：seq 校验真正生效）
  const wrongPongPayload = encodeWindowReport((seq + 1) >>> 0, {
    estimatedTxBps: 0n, txBps: 0n, rxBps: 0n, sampleWindowUs: 0,
  }, true);
  await room.webSocketMessage(wsA,
    buildPacket(A, SERVER_ID, PacketType.Pong, wrongPongPayload));
  assert.equal(wsA._serverPingPending, true, 'wrong seq must not clear pending');
  // 回 Pong（reply=true 同 seq）→ 清除 pending/fail
  const pongPayload = encodeWindowReport(seq, {
    estimatedTxBps: 0n, txBps: 0n, rxBps: 0n, sampleWindowUs: 0,
  }, true);
  const pong = buildPacket(A, SERVER_ID, PacketType.Pong, pongPayload);
  await room.webSocketMessage(wsA, pong);
  assert.equal(wsA._serverPingPending, false);
  assert.equal(wsA._serverPingFailCount, 0);

  // 连续无 Pong：累计 5 次失败关闭连接
  wsA._lastSeen = Date.now() - 100_000;
  wsA._serverPingPending = false;
  wsA._serverPingFailCount = 0;
  let closed = false;
  for (let i = 0; i < 8 && !closed; i++) {
    wsA._lastSeen = Date.now() - 100_000; // 无任何入站消息
    await room.alarm();
    if (wsA.readyState === 3) closed = true;
    // 阻止 alarm 内 server info/路由推送影响 lastSeen 判定
  }
  assert.equal(closed, true, 'connection must close after 5 failed pings');
  assert.equal(wsA.closed.code, 4001);
});
