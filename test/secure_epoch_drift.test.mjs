import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { RelayRoom } from '../src/room.js';
import { buildPacket } from '../src/packet.js';
import { preservePersistedSendState } from '../src/secure.js';

const SERVER_ID = 10000001;
const CLIENT_ID = 123456;
const DIGEST = 'c'.repeat(64);
const NETWORK = 'unit-epoch-drift';
const ENCRYPTED = 0x01;

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  return { priv, pub };
}

const KEYPAIR = makeKeypair();

function emptyWindow() {
  return { max_seq: 0, bitmap_hex: '0'.repeat(64), valid: false };
}
function emptySlot() {
  return { epoch: 0, window: emptyWindow(), last_rx_ms: 0, valid: false };
}
function emptySlots() {
  return [[emptySlot(), emptySlot()], [emptySlot(), emptySlot()]];
}

function initialState(rootKey, { sendEpoch = 1, sendSeq = [0, 1] } = {}) {
  return {
    version: 1,
    peer_id: CLIENT_ID,
    network_name: NETWORK,
    client_algorithm: 'aes-gcm',
    root_key_base64: rootKey.toString('base64'),
    session_generation: 1,
    send_epoch: sendEpoch,
    send_seq: sendSeq,
    send_epoch_started_ms: 0,
    send_packets_since_epoch: 0,
    rx_slots: emptySlots(),
    sync_rx_grace: { slots: emptySlots(), expires_at_ms: 0, valid: false },
    decrypt_fail_count: 0,
    remote_public_key_base64: null,
  };
}

function makeEnv() {
  return {
    SERVER_PEER_ID: String(SERVER_ID),
    LOCAL_PRIVATE_KEY: KEYPAIR.priv,
    LOCAL_PUBLIC_KEY: KEYPAIR.pub,
    ALLOWED_NETWORKS: JSON.stringify([{ network_name: NETWORK, digest_hex: DIGEST }]),
    REQUIRE_SECURE_MODE: '1',
    DEV_FORCE_REHYDRATE: '0',
    LOG_LEVEL: 'error',
  };
}

class MemStorage {
  constructor() {
    this.map = new Map();
    this.alarmAt = null;
  }
  async get(key) {
    if (!this.map.has(key)) return undefined;
    return structuredClone(this.map.get(key));
  }
  async put(key, value) { this.map.set(key, structuredClone(value)); }
  async delete(key) { this.map.delete(key); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(ts) { this.alarmAt = ts; }
}

class FakeState {
  constructor() {
    this.storage = new MemStorage();
    this.sockets = new Set();
  }
  acceptWebSocket(ws) { this.sockets.add(ws); }
  getWebSockets() { return Array.from(this.sockets); }
}

class FakeWs {
  constructor(meta) {
    this.attachment = JSON.stringify(meta);
    this.readyState = 1;
    this.sent = [];
    this.closed = null;
    this.serializeWrites = 0;
  }
  serializeAttachment(obj) {
    const s = JSON.stringify(obj);
    if (Buffer.byteLength(s) > 16384) throw new Error('attachment exceeds 16384 bytes');
    this.attachment = s;
    this.serializeWrites += 1;
  }
  deserializeAttachment() {
    return this.attachment ? JSON.parse(this.attachment) : null;
  }
  send(bytes) { this.sent.push(Buffer.from(bytes)); }
  close(code, reason) { this.readyState = 3; this.closed = { code, reason }; }
}

function makeMeta(secureStateJson) {
  const now = Date.now();
  return {
    peerId: CLIENT_ID,
    groupKey: `${NETWORK}:${DIGEST}`,
    networkName: NETWORK,
    domainName: NETWORK,
    clientIp: '127.0.0.1',
    serverSessionId: '123456789',
    connectedAt: now,
    handshakedAt: now,
    lastSeen: now,
    lastFullPeerMapAt: 0,
    lastSessionResetAt: 0,
    secure: true,
    securePhase: 'ready',
    secureState: secureStateJson,
  };
}

async function makeRoom(env) {
  const state = new FakeState();
  const room = new RelayRoom(state, env);
  await room._initPromise;
  return room;
}

function persistedSecureState(ws) {
  return JSON.parse(JSON.parse(ws.attachment).secureState);
}

function plainControlPacket() {
  return buildPacket(SERVER_ID, CLIENT_ID, 8, new TextEncoder().encode('route-push'));
}

function nonceOfEncryptedFrame(frame) {
  const payload = frame.subarray(16);
  const nonce = payload.subarray(payload.length - 12);
  const dv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  return {
    epoch: dv.getUint32(0, false),
    seq: Number(dv.getBigUint64(4, false)),
    hex: Buffer.from(nonce).toString('hex'),
  };
}

function nonceHex(epoch, seq) {
  const buf = Buffer.alloc(12);
  buf.writeUInt32BE(epoch, 0);
  buf.writeBigUInt64BE(BigInt(seq), 4);
  return buf.toString('hex');
}

test('10x restore without encrypted send keeps persisted epoch unchanged; next send uses valid new epoch and never reuses a nonce', async () => {
  const env = makeEnv();
  const rootKey = crypto.randomBytes(32);
  const initial = initialState(rootKey, { sendEpoch: 1, sendSeq: [0, 1] });
  let attachment = JSON.stringify(makeMeta(JSON.stringify(initial)));
  const historyNonces = new Set([nonceHex(1, 0)]);
  let lastRoom = null;
  let lastWs = null;

  for (let i = 0; i < 10; i++) {
    lastRoom = await makeRoom(env);
    lastWs = new FakeWs(JSON.parse(attachment));
    lastRoom._restoreSocket(lastWs);
    assert.equal(lastWs._securePhase, 'ready');
    assert.equal(lastWs._secureEpochPending, true, 'restore must wait for first encrypted send');

    // 恢复后不立即写回 attachment：持久化 epoch 仍是进入恢复前的 E
    assert.equal(persistedSecureState(lastWs).send_epoch, 1,
      `cycle ${i}: restore must not persist bumped epoch`);

    // 模拟周期 attachment 保存（_touch）与仅接收加密 RPC 后的状态同步（_syncSecureState）
    // 都不能把“已 bump 但未使用”的 epoch 提前写盘
    lastRoom._touch(lastWs, Date.now() + 60_000);
    assert.equal(lastRoom._syncSecureState(lastWs), true);
    assert.equal(persistedSecureState(lastWs).send_epoch, 1,
      `cycle ${i}: other persistence paths must preserve persisted epoch`);
    attachment = lastWs.attachment;

    if (i < 9) {
      lastWs._secure.free();
      lastWs._secure = null;
    }
  }

  // 随后发一个包：先持久化新 epoch 再加密，epoch 合法（相对旧持久化 epoch +1）且 nonce 不重复
  assert.equal(lastWs.sent.length, 0);
  lastRoom._send(lastWs, plainControlPacket());
  assert.equal(lastWs.sent.length, 1, 'one encrypted frame must be sent');
  const frame = lastWs.sent[0];
  assert.equal(frame[8], 8);
  assert.equal(frame[9] & ENCRYPTED, ENCRYPTED);
  const nonce = nonceOfEncryptedFrame(frame);
  assert.equal(nonce.epoch, 2, 'first used epoch after restore is E+1');
  assert.equal(nonce.seq, 0);
  assert.ok(nonce.epoch > 1 && nonce.epoch <= 1 + 3, 'epoch must stay within MAX_ACCEPTED_RX_EPOCH_AHEAD');
  assert.equal(historyNonces.has(nonce.hex), false, 'nonce must not repeat history');
  assert.equal(lastWs._secureEpochPending, false);
  const persisted = persistedSecureState(lastWs);
  assert.equal(persisted.send_epoch, 2);
  assert.equal(persisted.send_seq[1], 1);
  lastWs._secure.free();
});

test('restore -> send N packets with unsaved sequence -> restore bumps strictly above used epoch and reuses no nonce', async () => {
  const env = makeEnv();
  const rootKey = crypto.randomBytes(32);
  const initial = initialState(rootKey, { sendEpoch: 1, sendSeq: [0, 1] });
  const initialAttachment = JSON.stringify(makeMeta(JSON.stringify(initial)));

  const room1 = await makeRoom(env);
  const ws1 = new FakeWs(JSON.parse(initialAttachment));
  room1._restoreSocket(ws1);
  assert.equal(ws1._secureEpochPending, true);

  // 第一次 _send 的第一次 attachment 写入即“新 epoch 加密前预留”状态（seq=0）
  let preSaveAttachment = null;
  const origSerialize = ws1.serializeAttachment.bind(ws1);
  ws1.serializeAttachment = (obj) => {
    origSerialize(obj);
    if (preSaveAttachment == null) preSaveAttachment = ws1.attachment;
  };

  const N = 5;
  for (let i = 0; i < N; i++) room1._send(ws1, plainControlPacket());
  assert.equal(ws1.sent.length, N);
  const nonces = ws1.sent.map(nonceOfEncryptedFrame);
  // 第一次发送前预留的 attachment 状态只包含 epoch=2, seq=[0,0]（未保存后续序号）
  assert.ok(preSaveAttachment, 'pre-encrypt persistence must happen');
  const preState = JSON.parse(JSON.parse(preSaveAttachment).secureState);
  assert.equal(preState.send_epoch, 2);
  assert.deepEqual(preState.send_seq, [0, 0]);

  const historyNonces = new Set([nonceHex(1, 0)]);
  for (let i = 0; i < N; i++) {
    assert.equal(nonces[i].epoch, 2);
    assert.equal(nonces[i].seq, i);
    assert.equal(historyNonces.has(nonces[i].hex), false);
    historyNonces.add(nonces[i].hex);
  }
  ws1._secure.free();

  // 模拟逐出时只留下“加密前预留”的 attachment（后面的 seq 未保存）
  const room2 = await makeRoom(env);
  const ws2 = new FakeWs(JSON.parse(preSaveAttachment));
  room2._restoreSocket(ws2);
  assert.equal(ws2._secureEpochPending, true);
  assert.equal(persistedSecureState(ws2).send_epoch, 2);

  room2._send(ws2, plainControlPacket());
  assert.equal(ws2.sent.length, 1);
  const next = nonceOfEncryptedFrame(ws2.sent[0]);
  assert.equal(next.epoch, 3, 'new epoch must be strictly greater than the used epoch 2');
  assert.equal(next.seq, 0);
  assert.equal(historyNonces.has(next.hex), false, 'nonce must not collide with any used nonce');
  const persistedAfter = persistedSecureState(ws2);
  assert.equal(persistedAfter.send_epoch, 3);
  assert.equal(persistedAfter.send_seq[1], 1);
  ws2._secure.free();
});

test('preservePersistedSendState keeps persisted send counters and rejects malformed state', () => {
  const live = JSON.stringify({
    send_epoch: 5, send_seq: [0, 0], send_epoch_started_ms: 99,
    send_packets_since_epoch: 0, rx_slots: { updated: true },
  });
  const persisted = JSON.stringify({
    send_epoch: 4, send_seq: [0, 7], send_epoch_started_ms: 11,
    send_packets_since_epoch: 8,
  });
  const merged = JSON.parse(preservePersistedSendState(live, persisted));
  assert.equal(merged.send_epoch, 4);
  assert.deepEqual(merged.send_seq, [0, 7]);
  assert.equal(merged.send_epoch_started_ms, 11);
  assert.equal(merged.send_packets_since_epoch, 8);
  assert.deepEqual(merged.rx_slots, { updated: true });
  assert.throws(() => preservePersistedSendState(live, '{}'), /send fields/);
  assert.throws(() => preservePersistedSendState('not-json', persisted), /not valid JSON/);
});
