import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createSecureSession } from '../src/wasm_secure.js';
import { buildPacket, parseHeader } from '../src/packet.js';

const SERVER_ID = 10000001;
const CLIENT_ID = 123456;
const ENCRYPTED = 0x01;

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  return { priv, pub };
}

function emptyWindow() {
  return { max_seq: 0, bitmap_hex: '0'.repeat(64), valid: false };
}
function emptySlot() {
  return { epoch: 0, window: emptyWindow(), last_rx_ms: 0, valid: false };
}
function emptySlots() {
  return [[emptySlot(), emptySlot()], [emptySlot(), emptySlot()]];
}

function initialState(rootKey) {
  return {
    version: 1,
    peer_id: CLIENT_ID,
    network_name: 'unit-test',
    client_algorithm: 'aes-gcm',
    root_key_base64: rootKey.toString('base64'),
    session_generation: 1,
    send_epoch: 0,
    send_seq: [0, 0],
    send_epoch_started_ms: 0,
    send_packets_since_epoch: 0,
    rx_slots: emptySlots(),
    sync_rx_grace: { slots: emptySlots(), expires_at_ms: 0, valid: false },
    decrypt_fail_count: 0,
    remote_public_key_base64: null,
  };
}

function trafficKey(rootKey, epoch, direction) {
  const prk = crypto.createHmac('sha256', Buffer.alloc(32)).update(rootKey).digest();
  const info = Buffer.concat([
    Buffer.from('et-traffic'),
    Buffer.from([(epoch >>> 24) & 0xff, (epoch >>> 16) & 0xff, (epoch >>> 8) & 0xff, epoch & 0xff]),
    Buffer.from([direction]),
  ]);
  return crypto.createHmac('sha256', prk).update(info).update(Buffer.from([1])).digest();
}

function encryptClientPacket(rootKey, epoch, seq, plaintext) {
  const direction = CLIENT_ID >= SERVER_ID ? 1 : 0;
  const key = trafficKey(rootKey, epoch, direction);
  const nonce = Buffer.alloc(12);
  nonce.writeUInt32BE(epoch, 0);
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  const cipher = crypto.createCipheriv('aes-128-gcm', key.subarray(0, 16), nonce, { authTagLength: 16 });
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = Buffer.concat([ct, tag, nonce]);
  // buildPacket 返回 header+payload；这里只取 16 字节头（len=len(plaintext)）
  const header = Buffer.from(
    buildPacket(CLIENT_ID, SERVER_ID, 8, plaintext, { flags: ENCRYPTED }).subarray(0, 16)
  );
  return Buffer.concat([header, payload]);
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

test('export_state / import_state roundtrip bumps send epoch and never reuses nonces', () => {
  const { priv, pub } = makeKeypair();
  const rootKey = crypto.randomBytes(32);
  const s1 = createSecureSession(priv, pub, SERVER_ID);
  s1.importState(JSON.stringify(initialState(rootKey)));
  assert.equal(s1.isAuthenticated(), true);

  const st1 = JSON.parse(s1.exportState());
  assert.equal(st1.send_epoch, 1, 'import must bump epoch by 1');
  assert.deepEqual(st1.send_seq, [0, 0], 'import must reset send sequence counters');
  assert.ok(s1.exportState().length < 16384, 'attachment state must fit 16KB limit');

  const plain = buildPacket(SERVER_ID, CLIENT_ID, 8, new TextEncoder().encode('hello'));
  const usedNonces = new Set();
  for (let i = 0; i < 4; i++) {
    const enc = s1.encryptPacket(plain);
    const hdr = parseHeader(enc);
    assert.equal(hdr.flags & ENCRYPTED, ENCRYPTED);
    const nonce = nonceOfEncryptedFrame(enc);
    assert.equal(nonce.epoch, 1);
    assert.equal(nonce.seq, i);
    assert.equal(usedNonces.has(nonce.hex), false);
    usedNonces.add(nonce.hex);
  }

  const exported = s1.exportState();
  const s2 = createSecureSession(priv, pub, SERVER_ID);
  s2.importState(exported);
  const st2 = JSON.parse(s2.exportState());
  assert.equal(st2.send_epoch, 2, 'second import bumps epoch again');
  assert.deepEqual(st2.send_seq, [0, 0]);

  const firstAfterRestore = s2.encryptPacket(plain);
  const n = nonceOfEncryptedFrame(firstAfterRestore);
  assert.equal(n.epoch, 2);
  assert.equal(n.seq, 0);
  assert.equal(usedNonces.has(n.hex), false,
    'first packet after restore must not reuse any pre-restore nonce');
  for (const old of usedNonces) assert.notEqual(n.hex, old);
  s1.free();
  s2.free();
});

test('import_state restores crypto + replay window: payload decrypts, replay is rejected', () => {
  const { priv, pub } = makeKeypair();
  const rootKey = crypto.randomBytes(32);
  const s1 = createSecureSession(priv, pub, SERVER_ID);
  s1.importState(JSON.stringify(initialState(rootKey)));

  const plaintext = Buffer.from('direct-control-payload');
  const frame = encryptClientPacket(rootKey, 0, 7, plaintext);
  const clear = s1.decryptPacket(frame);
  assert.ok(clear.length > 0, 'valid encrypted packet must decrypt');
  const ch = parseHeader(clear);
  assert.equal(ch.flags & ENCRYPTED, 0);
  assert.equal(ch.packetType, 8);
  assert.deepEqual(Buffer.from(clear.subarray(16, 16 + ch.len)), plaintext);

  // 导出-恢复后重放同一帧必须被拒（接收防重放窗口持久化正确）
  const exported = s1.exportState();
  const s2 = createSecureSession(priv, pub, SERVER_ID);
  s2.importState(exported);
  const replay = s2.decryptPacket(frame);
  assert.equal(replay.length, 0, 'replayed packet after restore must be dropped');

  // 同一 epoch 的下一序号仍可通过
  const frame2 = encryptClientPacket(rootKey, 0, 8, Buffer.from('next'));
  const clear2 = s2.decryptPacket(frame2);
  assert.ok(clear2.length > 0);
  s1.free();
  s2.free();
});

test('import_state rejects malformed or already-initialized peers', () => {
  const { priv, pub } = makeKeypair();
  const rootKey = crypto.randomBytes(32);
  const state = initialState(rootKey);
  const s1 = createSecureSession(priv, pub, SERVER_ID);
  assert.throws(() => s1.importState('not json'));
  const badVersion = { ...state, version: 2 };
  assert.throws(() => s1.importState(JSON.stringify(badVersion)));
  const badRoot = { ...state, root_key_base64: 'AA==' };
  assert.throws(() => s1.importState(JSON.stringify(badRoot)));

  s1.importState(JSON.stringify(state));
  assert.throws(() => s1.importState(JSON.stringify(state)), /already initialized/);
  s1.free();
});
