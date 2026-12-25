import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { RelayRoom } from '../src/room.js';
import { createSecureSession } from '../src/wasm_secure.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { typeOf } from '../src/proto.js';
import { PacketType } from '../src/constants.js';

// 会话复用绑定设备公钥回归：msg1 声明公钥与已绑定公钥不一致时不许
// Join/Sync 复用旧 root，改走隔离 pending；绑定/晋升只在摘要校验后。

const SERVER_ID = 4294967294;
const DIGEST = 'a'.repeat(64);
const WRONG_DIGEST = 'b'.repeat(64);
const ACTION = { Join: 0, Sync: 1, Create: 2 };

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const privRaw = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
  const pubRaw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  return {
    privateKey,
    privRaw,
    pubRaw,
    privB64: privRaw.toString('base64'),
    pubB64: pubRaw.toString('base64'),
  };
}

const serverKp = makeKeypair();

function dh(privKeyObj, remotePubRaw) {
  const pubKey = crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'X25519', x: remotePubRaw.toString('base64url') },
    format: 'jwk',
  });
  return crypto.diffieHellman({ privateKey: privKeyObj, publicKey: pubKey });
}

class NoiseState {
  constructor(protocol, prologue) {
    const name = Buffer.from(protocol);
    // Noise InitializeSymmetric：len(name) <= 32 时补零到 32 字节，不哈希
    this.h = name.length <= 32
      ? Buffer.concat([name, Buffer.alloc(32 - name.length)])
      : crypto.createHash('sha256').update(name).digest();
    this.ck = this.h;
    this.k = null;
    this.n = 0n;
    this.mixHash(prologue);
  }
  mixHash(data) {
    this.h = crypto.createHash('sha256').update(this.h).update(data).digest();
  }
  mixKey(ikm) {
    const out = Buffer.from(crypto.hkdfSync('sha256', ikm, this.ck, Buffer.alloc(0), 64));
    this.ck = out.subarray(0, 32);
    this.k = out.subarray(32, 64);
    this.n = 0n;
  }
  nonce() {
    const b = Buffer.alloc(12);
    b.writeBigUInt64LE(this.n, 4);
    return b;
  }
  encryptAndHash(pt) {
    let ct;
    if (!this.k) {
      ct = Buffer.from(pt);
    } else {
      const c = crypto.createCipheriv('chacha20-poly1305', this.k, this.nonce(), { authTagLength: 16 });
      c.setAAD(this.h);
      ct = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
      this.n += 1n;
    }
    this.mixHash(ct);
    return ct;
  }
  decryptAndHash(ct) {
    let pt;
    if (!this.k) {
      pt = Buffer.from(ct);
    } else {
      const d = crypto.createDecipheriv('chacha20-poly1305', this.k, this.nonce(), { authTagLength: 16 });
      d.setAAD(this.h);
      d.setAuthTag(ct.subarray(ct.length - 16));
      pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
      this.n += 1n;
    }
    this.mixHash(ct);
    return pt;
  }
}

function uuidBytes(u) {
  const b = Buffer.alloc(16);
  b.writeUInt32BE(u.part1 >>> 0, 0);
  b.writeUInt32BE(u.part2 >>> 0, 4);
  b.writeUInt32BE(u.part3 >>> 0, 8);
  b.writeUInt32BE(u.part4 >>> 0, 12);
  return b;
}

let connSeq = 0;

/** 最小官方语义 Noise XX 客户端：msg1 声明公钥、msg2 解 root、msg3 带摘要 */
class SecureClient {
  constructor({ peerId, network, keypair, declared = true, aSessionGeneration = undefined }) {
    this.peerId = peerId;
    this.network = network;
    this.kp = keypair;
    this.declared = declared;
    this.aSessionGeneration = aSessionGeneration;
    connSeq += 1;
    this.aConnId = { part1: connSeq, part2: 2, part3: 3, part4: 4 };
    this.noise = new NoiseState(
      'Noise_XX_25519_ChaChaPoly_SHA256',
      Buffer.from('easytier-peerconn-noise'),
    );
    this.eph = crypto.generateKeyPairSync('x25519');
    this.ephPub = Buffer.from(this.eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
    this.msg1Hash = null;
    this.msg2 = null;
    this.root = null;
  }

  msg1Frame() {
    this.noise.mixHash(this.ephPub);
    const Msg1Pb = typeOf('peer_rpc.PeerConnNoiseMsg1Pb');
    const fields = {
      version: 1,
      aNetworkName: this.network,
      aConnId: this.aConnId,
      clientEncryptionAlgorithm: 'aes-gcm',
      features: this.declared
        ? ['liveness-echo-v1', 'encrypted-root-v1']
        : ['liveness-echo-v1'],
    };
    if (this.aSessionGeneration !== undefined) {
      fields.aSessionGeneration = this.aSessionGeneration;
    }
    if (this.declared) fields.clientStaticPubkey = this.kp.pubRaw;
    const payload = Msg1Pb.encode(fields).finish();
    const noiseMsg = Buffer.concat([
      this.ephPub,
      this.noise.encryptAndHash(Buffer.from(payload)),
    ]);
    this.msg1Hash = Buffer.from(this.noise.h);
    return buildPacket(
      this.peerId, SERVER_ID, PacketType.NoiseHandshakeMsg1, new Uint8Array(noiseMsg),
    );
  }

  readMsg2(frame) {
    const hdr = parseHeader(frame);
    assert.equal(hdr.packetType, PacketType.NoiseHandshakeMsg2);
    const noise2 = Buffer.from(frame.subarray(16, 16 + hdr.len));
    let off = 0;
    this.re = noise2.subarray(off, off + 32); off += 32;
    this.noise.mixHash(this.re);
    this.noise.mixKey(dh(this.eph.privateKey, this.re));
    const sEnc = noise2.subarray(off, off + 48); off += 48;
    const serverStaticPub = this.noise.decryptAndHash(sEnc);
    assert.deepEqual(serverStaticPub, serverKp.pubRaw);
    this.noise.mixKey(dh(this.eph.privateKey, serverStaticPub));
    const payload = this.noise.decryptAndHash(noise2.subarray(off));
    this.msg2 = typeOf('peer_rpc.PeerConnNoiseMsg2Pb').decode(payload);
    this.root = this.decryptRoot(this.msg2);
    return this.msg2;
  }

  decryptRoot(msg2) {
    if (msg2.rootKey_32 && msg2.rootKey_32.length) return Buffer.from(msg2.rootKey_32);
    if (!msg2.encryptedRootKey || !msg2.encryptedRootKey.length) return null;
    const prologue = Buffer.concat([
      Buffer.from('easytier-peerconn-root-v1/server-to-client'),
      this.msg1Hash,
      (() => { const b = Buffer.alloc(4); b.writeUInt32BE(Buffer.byteLength(this.network)); return b; })(),
      Buffer.from(this.network),
      (() => { const b = Buffer.alloc(4); b.writeUInt32BE(this.peerId >>> 0); return b; })(),
      (() => { const b = Buffer.alloc(4); b.writeUInt32BE(SERVER_ID >>> 0); return b; })(),
      uuidBytes(this.aConnId),
      uuidBytes(msg2.bConnId),
      this.kp.pubRaw,
      (() => { const b = Buffer.alloc(4); b.writeInt32BE(msg2.action); return b; })(),
      (() => { const b = Buffer.alloc(4); b.writeUInt32BE(msg2.bSessionGeneration >>> 0); return b; })(),
      (() => { const b = Buffer.alloc(4); b.writeUInt32BE(msg2.initialEpoch >>> 0); return b; })(),
    ]);
    const st = new NoiseState('Noise_N_25519_ChaChaPoly_SHA256', prologue);
    st.mixHash(this.kp.pubRaw);
    const ct = Buffer.from(msg2.encryptedRootKey);
    const e = ct.subarray(0, 32);
    st.mixHash(e);
    st.mixKey(dh(this.kp.privateKey, e));
    return st.decryptAndHash(ct.subarray(32));
  }

  msg3Frame(digestHex) {
    const sEnc = this.noise.encryptAndHash(this.kp.pubRaw);
    this.noise.mixKey(dh(this.kp.privateKey, this.re));
    const Msg3Pb = typeOf('peer_rpc.PeerConnNoiseMsg3Pb');
    const payload = Msg3Pb.encode({
      aConnIdEcho: this.aConnId,
      bConnIdEcho: this.msg2.bConnId,
      secretDigest: Buffer.from(digestHex, 'hex'),
    }).finish();
    const noiseMsg = Buffer.concat([sEnc, this.noise.encryptAndHash(Buffer.from(payload))]);
    return buildPacket(
      this.peerId, SERVER_ID, PacketType.NoiseHandshakeMsg3, new Uint8Array(noiseMsg),
    );
  }
}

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
  constructor() { this.readyState = 1; this.sent = []; this.closed = null; this.attachment = null; }
  serializeAttachment(o) { this.attachment = JSON.stringify(o); }
  deserializeAttachment() { return this.attachment ? JSON.parse(this.attachment) : null; }
  send(b) { this.sent.push(Buffer.from(b)); }
  close(c, r) { this.readyState = 3; this.closed = { code: c, reason: r }; }
}

async function makeRoom(network) {
  const room = new RelayRoom(new FakeState(), {
    SERVER_PEER_ID: String(SERVER_ID),
    REQUIRE_SECURE_MODE: '1',
    LOCAL_PRIVATE_KEY: serverKp.privB64,
    LOCAL_PUBLIC_KEY: serverKp.pubB64,
    ALLOWED_NETWORKS: JSON.stringify([{ network_name: network, digest_hex: DIGEST }]),
    LOG_LEVEL: 'error',
  });
  await room._initPromise;
  return room;
}

/** 驱动一轮完整握手，返回 { ws, client, msg2 } */
async function handshake(room, client, digestHex = DIGEST) {
  const ws = new FakeWs();
  room._acceptSocket(
    ws, '', createSecureSession(serverKp.privB64, serverKp.pubB64, SERVER_ID),
  );
  const frame1 = client.msg1Frame();
  await room._handleSecureHandshake(ws, parseHeader(frame1), frame1);
  assert.equal(ws.sent.length, 1, 'msg2 must be sent');
  const msg2 = client.readMsg2(ws.sent[0]);
  const frame3 = client.msg3Frame(digestHex);
  await room._handleSecureHandshake(ws, parseHeader(frame3), frame3);
  return { ws, client, msg2 };
}

function exportedState(ws) {
  return JSON.parse(ws._secure.exportState());
}

test('binding: impersonator with different key gets isolated pending, old root/epoch/binding untouched', async () => {
  const network = 'unit-bind-impersonate';
  const peerId = 700001;
  const victimKp = makeKeypair();
  const attackerKp = makeKeypair();
  const room = await makeRoom(network);

  const victim = await handshake(room, new SecureClient({
    peerId, network, keypair: victimKp,
  }));
  assert.equal(victim.ws._securePhase, 'ready');
  assert.equal(victim.msg2.action, ACTION.Create);
  assert.equal(victim.msg2.bSessionGeneration, 1);
  const victimRoot = victim.client.root;
  assert.ok(victimRoot && victimRoot.length === 32);
  const before = exportedState(victim.ws);
  assert.equal(before.send_epoch, 0);
  assert.equal(before.remote_public_key_base64, victimKp.pubB64);

  // 攻击者同 peer_id、不同钥匙、谎报 generation=1 想 Join，摘要错误
  const attacker = await handshake(room, new SecureClient({
    peerId, network, keypair: attackerKp, aSessionGeneration: 1,
  }), WRONG_DIGEST);
  assert.equal(attacker.msg2.action, ACTION.Create, 'must not Join old session');
  assert.equal(attacker.msg2.bSessionGeneration, 2, 'pending generation is old+1');
  assert.ok(attacker.client.root, 'attacker receives only its pending root');
  assert.notDeepEqual(attacker.client.root, victimRoot, 'old root must not leak');
  assert.equal(attacker.ws.readyState, 3, 'wrong digest rejected');
  assert.equal(attacker.ws._secure, null, 'pending discarded on digest failure');

  // 受害者会话原样：root/epoch/绑定不变，仍 ready
  assert.equal(victim.ws._securePhase, 'ready');
  const after = exportedState(victim.ws);
  assert.equal(after.root_key_base64, before.root_key_base64);
  assert.equal(after.send_epoch, before.send_epoch);
  assert.deepEqual(after.send_seq, before.send_seq);
  assert.equal(after.remote_public_key_base64, victimKp.pubB64);

  // 受害者随后重连仍 Join 旧会话（失败尝试没有推进 generation）
  const again = await handshake(room, new SecureClient({
    peerId, network, keypair: victimKp, aSessionGeneration: 1,
  }));
  assert.equal(again.msg2.action, ACTION.Join);
  assert.equal(again.msg2.bSessionGeneration, 1);
  assert.equal(again.client.root, null, 'Join carries no root');
  assert.equal(again.ws._securePhase, 'ready');
  assert.equal(exportedState(again.ws).root_key_base64, before.root_key_base64);
});

test('binding: first wrong-digest attempt does not occupy binding; true device then enters', async () => {
  const network = 'unit-bind-first';
  const peerId = 700002;
  const attackerKp = makeKeypair();
  const trueKp = makeKeypair();
  const room = await makeRoom(network);

  const attacker = await handshake(room, new SecureClient({
    peerId, network, keypair: attackerKp,
  }), WRONG_DIGEST);
  assert.equal(attacker.ws.readyState, 3);

  const truth = await handshake(room, new SecureClient({
    peerId, network, keypair: trueKp,
  }));
  assert.equal(truth.ws._securePhase, 'ready');
  assert.equal(truth.msg2.action, ACTION.Create);
  assert.equal(truth.msg2.bSessionGeneration, 1, 'failed attempt must not advance generation');
  assert.equal(exportedState(truth.ws).remote_public_key_base64, trueKp.pubB64);

  const again = await handshake(room, new SecureClient({
    peerId, network, keypair: trueKp, aSessionGeneration: 1,
  }));
  assert.equal(again.msg2.action, ACTION.Join);
  assert.equal(again.ws._securePhase, 'ready');
});

test('binding: legitimate key change with correct digest replaces binding; failed attempt does not advance', async () => {
  const network = 'unit-bind-rotate';
  const peerId = 700003;
  const oldKp = makeKeypair();
  const newKp = makeKeypair();
  const room = await makeRoom(network);

  const first = await handshake(room, new SecureClient({
    peerId, network, keypair: oldKp,
  }));
  assert.equal(first.ws._securePhase, 'ready');

  // 旧钥匙错摘要尝试：pending generation=2 但失败不生效
  const failed = await handshake(room, new SecureClient({
    peerId, network, keypair: makeKeypair(), aSessionGeneration: 1,
  }), WRONG_DIGEST);
  assert.equal(failed.msg2.bSessionGeneration, 2);
  assert.equal(failed.ws.readyState, 3);

  // 合法换钥匙 + 正确摘要：Create generation=2 并替换绑定
  const rotated = await handshake(room, new SecureClient({
    peerId, network, keypair: newKp, aSessionGeneration: 1,
  }));
  assert.equal(rotated.msg2.action, ACTION.Create);
  assert.equal(rotated.msg2.bSessionGeneration, 2);
  assert.notDeepEqual(rotated.client.root, first.client.root);
  assert.equal(rotated.ws._securePhase, 'ready');
  assert.equal(exportedState(rotated.ws).remote_public_key_base64, newKp.pubB64);

  const again = await handshake(room, new SecureClient({
    peerId, network, keypair: newKp, aSessionGeneration: 2,
  }));
  assert.equal(again.msg2.action, ACTION.Join);
  assert.equal(again.msg2.bSessionGeneration, 2);
  assert.equal(again.ws._securePhase, 'ready');
});

test('binding: same-key reconnect Sync reuses root and bumps epoch only after digest passes', async () => {
  const network = 'unit-bind-sync';
  const peerId = 700004;
  const kp = makeKeypair();
  const room = await makeRoom(network);

  const first = await handshake(room, new SecureClient({
    peerId, network, keypair: kp,
  }));
  assert.equal(first.ws._securePhase, 'ready');

  // 同钥匙但错摘要的 Sync 尝试：msg2 虽带旧 root（加密给本设备公钥），
  // 摘要失败后旧会话 epoch 不得被推进
  const failedSync = await handshake(room, new SecureClient({
    peerId, network, keypair: kp,
  }), WRONG_DIGEST);
  assert.equal(failedSync.msg2.action, ACTION.Sync);
  assert.deepEqual(failedSync.client.root, first.client.root);
  assert.equal(failedSync.msg2.initialEpoch, 1);
  assert.equal(failedSync.ws.readyState, 3);
  assert.equal(exportedState(first.ws).send_epoch, 0, 'unconfirmed Sync must not bump stored epoch');

  // 正确摘要 Sync：复用旧 root，epoch 推进到 1
  const synced = await handshake(room, new SecureClient({
    peerId, network, keypair: kp,
  }));
  assert.equal(synced.msg2.action, ACTION.Sync);
  assert.deepEqual(synced.client.root, first.client.root);
  assert.equal(synced.ws._securePhase, 'ready');
  assert.equal(exportedState(synced.ws).send_epoch, 1);
});

test('binding: legacy client without declared key never reuses old root but can re-enter', async () => {
  const network = 'unit-bind-legacy';
  const peerId = 700005;
  const kp = makeKeypair();
  const room = await makeRoom(network);

  const first = await handshake(room, new SecureClient({
    peerId, network, keypair: kp, declared: false,
  }));
  assert.equal(first.ws._securePhase, 'ready');
  assert.equal(first.msg2.action, ACTION.Create);
  assert.ok(first.client.root, 'legacy msg2 carries plaintext pending root');
  assert.equal(exportedState(first.ws).remote_public_key_base64, kp.pubB64);

  // 旧客户端重连谎报 generation=1：无声明公钥无法核对，不许 Join 旧 root
  const again = await handshake(room, new SecureClient({
    peerId, network, keypair: kp, declared: false, aSessionGeneration: 1,
  }));
  assert.equal(again.msg2.action, ACTION.Create);
  assert.equal(again.msg2.bSessionGeneration, 2);
  assert.notDeepEqual(again.client.root, first.client.root);
  assert.equal(again.ws._securePhase, 'ready');

  // 升级到声明公钥的客户端后同钥匙可 Join
  const upgraded = await handshake(room, new SecureClient({
    peerId, network, keypair: kp, declared: true, aSessionGeneration: 2,
  }));
  assert.equal(upgraded.msg2.action, ACTION.Join);
  assert.equal(upgraded.ws._securePhase, 'ready');
});
