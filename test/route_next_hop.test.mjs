import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager } from '../src/peer_manager.js';
import { RelayRoom } from '../src/room.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { PacketType, HeaderFlags } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const C = 333333;
const D = 444444;
const X = 555555;
const NETWORK = 'unit-nexthop';
const DIGEST = 'a'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

function makePm(extra = {}) {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: false,
    ...extra,
  });
}

test('C10: multi-hop next hop C via B when C is not directly connected', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.addPeer(GK, B, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: C, version: 1 }, null, 'transit', B);
  pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [B, SERVER_ID, C] }], B);
  assert.equal(pm.getGatewayPeerId(GK, C), B);
  assert.equal(pm.getGatewayPeerId(GK, C, 'least-cost'), B);
  assert.equal(pm.getGatewayPeerId(GK, A), A, 'direct peer preferred');
  assert.equal(pm.getGatewayPeerId(GK, X), null, 'unknown peer has no route');
});

test('C10/H9: avoid_relay_data and PeerCenter latency influence next hop', () => {
  // 同跳数两条路径 server->B->D 与 server->C->D；B avoid_relay_data=true 时选 C
  const pm = makePm();
  pm.addPeer(GK, B, { readyState: 1 });
  pm.addPeer(GK, C, { readyState: 1 });
  pm.updatePeerInfo(GK, {
    peerId: B, version: 1, featureFlag: { avoidRelayData: true },
  }, null, 'direct');
  pm.updatePeerInfo(GK, {
    peerId: C, version: 1, featureFlag: { avoidRelayData: false },
  }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: D, version: 1, featureFlag: { avoidRelayData: false } }, null, 'transit', B);
  pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [B, SERVER_ID, D] }], B);
  pm.updateConnInfo(GK, [{ peerId: C, version: 1, connectedPeerIds: [C, SERVER_ID, D] }], C);
  assert.equal(pm.getGatewayPeerId(GK, D), C, 'avoid-relay path must lose to normal path');

  // 两边都无 avoid：PeerCenter 延迟低的 C 胜出（least-cost）
  pm.updatePeerInfo(GK, {
    peerId: B, version: 2, featureFlag: { avoidRelayData: false },
  }, null, 'direct');
  pm.reportPeers(GK, B, { directPeers: { [String(D)]: { latencyMs: 500 } } });
  pm.reportPeers(GK, C, { directPeers: { [String(D)]: { latencyMs: 10 } } });
  assert.equal(pm.getGatewayPeerId(GK, D, 'least-cost'), C);
});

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

async function makeRoomWithTopology() {
  const env = { SERVER_PEER_ID: String(SERVER_ID), REQUIRE_SECURE_MODE: '0', LOG_LEVEL: 'error' };
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  await room._ensureAuditInit();
  const wsA = new FakeWs(); const wsB = new FakeWs();
  state.acceptWebSocket(wsA); state.acceptWebSocket(wsB);
  assert.equal(room._registerHandshakedPeer(wsA, {
    peerId: A, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  assert.equal(room._registerHandshakedPeer(wsB, {
    peerId: B, networkName: NETWORK, digestHex: DIGEST,
  }), true);
  room.pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  room.pm.updatePeerInfo(GK, { peerId: C, version: 1 }, null, 'transit', B);
  room.pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [B, SERVER_ID, C] }], B);
  wsA.sent.length = 0; wsB.sent.length = 0;
  return { room, wsA, wsB };
}

test('C10: _forward resolves next hop via route table and preserves header.to / bumps forward_counter', async () => {
  const { room, wsA, wsB } = await makeRoomWithTopology();
  const frame = buildPacket(A, C, PacketType.Data, new Uint8Array([1, 2, 3, 4]));
  const hdr = parseHeader(frame);
  room._forward(wsA, hdr, frame);
  assert.equal(wsB.sent.length, 1, 'packet to C must be sent to next hop B');
  const out = wsB.sent[0];
  const outHdr = parseHeader(out);
  assert.equal(outHdr.toPeerId, C, 'header.to must stay C');
  assert.equal(outHdr.fromPeerId, A);
  assert.equal(outHdr.forwardCounter, 2, 'forward_counter incremented from initial 1');
  assert.equal(room.counters.forwards, 1);

  // 无路由目标丢弃并计数
  const frameX = buildPacket(A, X, PacketType.Data, new Uint8Array([9]));
  room._forward(wsA, parseHeader(frameX), frameX);
  assert.equal(wsB.sent.length, 1);
  assert.equal(room.counters.routeDropped, 1);
});

test('C10: server-originated reply is routed to next hop without encrypting/forward bump', async () => {
  const { room, wsA, wsB } = await makeRoomWithTopology();
  const reply = buildPacket(SERVER_ID, C, PacketType.Data, new Uint8Array([7, 8]));
  const ok = room._sendToPeerByRoute(GK, C, reply);
  assert.equal(ok, true);
  assert.equal(wsB.sent.length, 1);
  const outHdr = parseHeader(wsB.sent[0]);
  assert.equal(outHdr.toPeerId, C);
  assert.equal(outHdr.fromPeerId, SERVER_ID);
  assert.equal(outHdr.forwardCounter, 1, 'originator keeps initial forward counter 1');
  // 直连目标走直连 socket
  const replyA = buildPacket(SERVER_ID, A, PacketType.Data, new Uint8Array([1]));
  assert.equal(room._sendToPeerByRoute(GK, A, replyA), true);
  assert.equal(wsA.sent.length, 1);
});

test('C10: LATENCY_FIRST flag switches to least-cost policy', async () => {
  const pm = makePm();
  const E = 666666;
  pm.addPeer(GK, B, { readyState: 1 });
  pm.addPeer(GK, C, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: B, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: C, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: E, version: 1 }, null, 'transit', C);
  pm.updatePeerInfo(GK, { peerId: D, version: 1 }, null, 'transit', B);
  pm.updateConnInfo(GK, [{ peerId: B, version: 1, connectedPeerIds: [D] }], B);
  pm.updateConnInfo(GK, [
    { peerId: C, version: 1, connectedPeerIds: [E] },
    { peerId: E, version: 1, connectedPeerIds: [D] },
  ], C);
  // B->D 延迟高（2 跳路径），C->E->D 延迟低（3 跳路径）
  pm.reportPeers(GK, B, { directPeers: { [String(D)]: { latencyMs: 400 } } });
  pm.reportPeers(GK, C, { directPeers: { [String(E)]: { latencyMs: 1 } } });
  pm.reportPeers(GK, E, { directPeers: { [String(D)]: { latencyMs: 1 } } });
  assert.equal(pm.getGatewayPeerId(GK, D, 'least-hop'), B, 'least-hop prefers 2-hop path');
  assert.equal(pm.getGatewayPeerId(GK, D, 'least-cost'), C, 'least-cost prefers low latency 3-hop path');
});

test('F7(审核): least-cost can bypass direct peer when alternate path is cheaper', () => {
  const pm = makePm();
  pm.addPeer(GK, C, { readyState: 1 });
  pm.addPeer(GK, D, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: C, version: 1 }, null, 'direct');
  pm.updatePeerInfo(GK, { peerId: D, version: 1 }, null, 'direct');
  pm.updateConnInfo(GK, [{ peerId: C, version: 1, connectedPeerIds: [D] }], C);
  // server->D 延迟高（500ms），server->C 1ms + C->D 1ms 更便宜
  pm.reportPeers(GK, SERVER_ID, {
    directPeers: { [String(C)]: { latencyMs: 1 }, [String(D)]: { latencyMs: 500 } },
  });
  pm.reportPeers(GK, C, { directPeers: { [String(D)]: { latencyMs: 1 } } });
  assert.equal(pm.getGatewayPeerId(GK, D, 'least-hop'), D, 'least-hop keeps direct short-circuit');
  assert.equal(pm.getGatewayPeerId(GK, D, 'least-cost'), C, 'least-cost chooses cheaper 2-hop path');
});
