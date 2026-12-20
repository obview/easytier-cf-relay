import test from 'node:test';
import assert from 'node:assert/strict';
import { RelayRoom } from '../src/room.js';
import { buildPacket } from '../src/packet.js';
import { protoTypes } from '../src/proto.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const A = 111111;
const B = 222222;
const NETWORK = 'unit-obs';
const DIGEST = '1'.repeat(64);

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

async function makeRoom(env) {
  const state = new FakeState();
  const room = new RelayRoom(state, {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '0',
    LOG_LEVEL: 'warn',
    ...env,
  });
  await room._initPromise;
  await room._ensureAuditInit();
  return { room, state };
}

test('K4: room full logs warn + network/peer/phase, increments counter, closes 4029', async () => {
  const logs = [];
  const orig = console.log;
  console.log = (...args) => logs.push(args.join(' '));
  try {
    const { room, state } = await makeRoom({ MAX_PEERS_PER_ROOM: '1' });
    const wsA = new FakeWs();
    state.acceptWebSocket(wsA);
    assert.equal(room._registerHandshakedPeer(wsA, {
      peerId: A, networkName: NETWORK, digestHex: DIGEST,
    }), true);
    const wsB = new FakeWs();
    state.acceptWebSocket(wsB);
    assert.equal(room._registerHandshakedPeer(wsB, {
      peerId: B, networkName: NETWORK, digestHex: DIGEST,
    }), false);
    assert.equal(room.counters.roomFull, 1);
    assert.equal(wsB.closed.code, 4029);
    const line = logs.find((l) => l.includes('room full'));
    assert.ok(line, 'room full must be logged');
    assert.ok(line.includes(`peer=${B}`));
    assert.ok(line.includes(`network="${NETWORK}"`));
    assert.ok(line.includes('phase=register'));
  } finally {
    console.log = orig;
  }
});

test('Step 9: legacy handshake failure branches log peer/phase', async () => {
  const logs = [];
  const orig = console.log;
  console.log = (...args) => logs.push(args.join(' '));
  try {
    const { room, state } = await makeRoom({});
    const ws = new FakeWs();
    state.acceptWebSocket(ws);
    const types = protoTypes();
    const payload = types.HandshakeRequest.encode({
      magic: 123, myPeerId: A, version: 1, networkName: NETWORK,
      networkSecretDigest: new Uint8Array(32),
    }).finish();
    const frame = buildPacket(A, SERVER_ID, PacketType.HandShake, payload);
    await room.webSocketMessage(ws, frame);
    assert.equal(ws.closed.code, 4002);
    const line = logs.find((l) => l.includes('bad magic'));
    assert.ok(line && line.includes(`peer=${A}`) && line.includes('phase=legacy'));
  } finally {
    console.log = orig;
  }
});
