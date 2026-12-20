import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createSecureSession } from '../src/wasm_secure.js';
import { buildPacket, parseHeader } from '../src/packet.js';
import { typeOf } from '../src/proto.js';
import { PacketType } from '../src/constants.js';

const SERVER_ID = 4294967294;
const CLIENT_ID = 123456;
const NETWORK = 'unit-noise-features';
const PROTOCOL = 'Noise_XX_25519_ChaChaPoly_SHA256';
const PROLOGUE = Buffer.from('easytier-peerconn-noise');

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  return { priv, pub };
}

class NoiseXXInitiator {
  constructor() {
    const name = Buffer.from(PROTOCOL);
    // Noise InitializeSymmetric：len(name) <= 32 时补零到 32 字节，不哈希
    this.h = name.length === 32
      ? name
      : crypto.createHash('sha256').update(name).digest();
    this.ck = this.h;
    this.k = null;
    this.n = 0n;
    this.mixHash(PROLOGUE);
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

function dh(privKeyObj, remotePub) {
  const pubKey = crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'X25519', x: remotePub.toString('base64url') },
    format: 'jwk',
  });
  return crypto.diffieHellman({ privateKey: privKeyObj, publicKey: pubKey });
}

test('J5: Noise msg2 advertises liveness-echo-v1 feature and shared-node role_hint=2', () => {
  const serverKp = makeKeypair();
  const session = createSecureSession(serverKp.priv, serverKp.pub, SERVER_ID);

  // 构造并发送 Noise msg1（XX：e + plaintext payload）
  const init = new NoiseXXInitiator();
  const eph = crypto.generateKeyPairSync('x25519');
  const ephPub = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
  init.mixHash(ephPub);
  const Msg1Pb = typeOf('peer_rpc.PeerConnNoiseMsg1Pb');
  const msg1Pb = Msg1Pb.encode({
    version: 1,
    aNetworkName: NETWORK,
    aSessionGeneration: 1,
    aConnId: { part1: 1, part2: 2, part3: 3, part4: 4 },
    clientEncryptionAlgorithm: 'aes-gcm',
    features: ['liveness-echo-v1'],
  }).finish();
  const msg1Noise = Buffer.concat([ephPub, init.encryptAndHash(Buffer.from(msg1Pb))]);
  const frame1 = buildPacket(CLIENT_ID, SERVER_ID, PacketType.NoiseHandshakeMsg1, new Uint8Array(msg1Noise));
  const info = session.readMsg1(frame1);
  assert.equal(info.peerId, CLIENT_ID);
  assert.equal(info.networkName, NETWORK);

  // 服务端生成 msg2
  const frame2 = session.buildMsg2('public_server');
  const hdr2 = parseHeader(frame2);
  assert.equal(hdr2.packetType, PacketType.NoiseHandshakeMsg2);
  const noise2 = Buffer.from(frame2.subarray(16, 16 + hdr2.len));

  // 客户端解析 msg2（XX：re, ee, s, es + encrypted payload）
  let off = 0;
  const re = noise2.subarray(off, off + 32); off += 32;
  init.mixHash(re);
  init.mixKey(dh(eph.privateKey, re));
  const sEnc = noise2.subarray(off, off + 48); off += 48;
  const serverStaticPub = init.decryptAndHash(sEnc);
  assert.deepEqual(serverStaticPub, Buffer.from(serverKp.pub, 'base64'));
  init.mixKey(dh(eph.privateKey, serverStaticPub));
  const payload = init.decryptAndHash(noise2.subarray(off));
  const Msg2Pb = typeOf('peer_rpc.PeerConnNoiseMsg2Pb');
  const msg2 = Msg2Pb.decode(payload);
  assert.equal(msg2.roleHint, 2, 'shared node responds role_hint=2');
  assert.equal(msg2.bNetworkName, `fg-${NETWORK}`);
  assert.ok((msg2.features || []).includes('liveness-echo-v1'),
    'msg2 features must include liveness-echo-v1 (J5)');
  assert.equal(msg2.secretProof32 ?? null, null, 'shared node carries no network secret proof');
  session.free();
});
