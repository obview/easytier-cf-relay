import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PeerManager } from '../src/peer_manager.js';
import { buildConfig } from '../src/room.js';
import { encodeRoutePush } from '../src/rpc.js';
import { protoTypes } from '../src/proto.js';
import { buildSyncRouteInfoRequestBytes } from '../src/wire.js';

const SERVER_ID = 4294967294;
const A = 111111;
const NETWORK = 'unit-fields';
const DIGEST = 'd'.repeat(64);
const GK = `${NETWORK}:${DIGEST}`;

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  return { priv, pub };
}
const KEYPAIR = makeKeypair();

function makePm(extra = {}) {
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

test('R3/A7/A8/A9/I3-I6: server RoutePeerInfo fields match official public-server/fork context', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  const push = pm.buildRoutePush(GK, A, true, false, 1n);
  const types = protoTypes();
  const serverItem = push.items.find((it) => it.info.peerId === SERVER_ID);
  assert.ok(serverItem);
  const decoded = types.RoutePeerInfo.decode(types.RoutePeerInfo.encode(serverItem.info).finish());
  assert.equal(decoded.cost, 0);
  assert.equal(decoded.hostname, 'easytier-cf-relay', 'REVIEW R3: hostname unchanged');
  assert.equal(decoded.version, 1);
  assert.equal(decoded.networkLength, 24);
  assert.equal(decoded.ipv4Addr, null);
  assert.equal((decoded.proxyCidrs || []).length, 0);
  assert.equal((decoded.groups || []).length, 0);
  assert.equal((decoded.trustedCredentialPubkeys || []).length, 0);
  assert.deepEqual(Array.from(decoded.noiseStaticPubkey), Array.from(Buffer.from(KEYPAIR.pub, 'base64')));
  const ff = decoded.featureFlag;
  assert.equal(ff.isPublicServer, true);
  assert.equal(ff.avoidRelayData, true);
  assert.equal(ff.supportConnListSync, true);
  assert.equal(ff.kcpInput, false);
  assert.equal(ff.noRelayKcp, true);
  assert.equal(ff.quicInput, false);
  assert.equal(ff.noRelayQuic, true);
  assert.equal(ff.needP2p, false);
  assert.equal(ff.disableP2p, true);
  assert.equal(ff.isCredentialPeer, false);
  assert.equal(ff.ipv6PublicAddrProvider, false);
});

test('D1-D5: relay does not fabricate foreignNetworkInfos in route pushes', () => {
  const pm = makePm();
  pm.addPeer(GK, A, { readyState: 1 });
  pm.updatePeerInfo(GK, { peerId: A, version: 1 }, null, 'direct');
  const push = pm.buildRoutePush(GK, A, true, false, 1n);
  assert.equal(push.foreignNetworkInfos, null);
  assert.deepEqual(push.sent.foreign, []);
  const inner = encodeRoutePush(push);
  const types = protoTypes();
  const req = types.SyncRouteInfoRequest.decode(inner);
  assert.equal(req.foreignNetworkInfos ?? null, null);
  // wire 层也不写入 field 6（RouteForeignNetworkInfos）
  const minimal = buildSyncRouteInfoRequestBytes({
    myPeerId: SERVER_ID, mySessionId: 1n, isInitiator: false, peerInfoItems: [],
  });
  const emptyReq = types.SyncRouteInfoRequest.decode(minimal);
  assert.equal(emptyReq.foreignNetworkInfos ?? null, null);
});

test('A12/I11: independent instId/peerRouteId per network group (decoded wire)', () => {
  const pm = makePm();
  const gk2 = 'other-net:' + 'e'.repeat(64);
  for (const gk of [GK, gk2]) {
    pm.addPeer(gk, A, { readyState: 1 });
    pm.updatePeerInfo(gk, { peerId: A, version: 1 }, null, 'direct');
  }
  const types = protoTypes();
  const decodeServer = (gk) => {
    const push = pm.buildRoutePush(gk, A, true, false, 1n);
    const it = push.items.find((x) => x.info.peerId === SERVER_ID);
    return types.RoutePeerInfo.decode(types.RoutePeerInfo.encode(it.info).finish());
  };
  const s1 = decodeServer(GK);
  const s2 = decodeServer(gk2);
  assert.notDeepEqual(s1.instId, s2.instId);
  assert.notEqual(s1.peerRouteId.toString(), s2.peerRouteId.toString());
});

test('R3/config: room buildConfig defaults keep hostname and secure.4 version, relay responder-only', () => {
  const cfg = buildConfig({
    LOCAL_PRIVATE_KEY: KEYPAIR.priv,
    LOCAL_PUBLIC_KEY: KEYPAIR.pub,
    ALLOWED_NETWORKS: JSON.stringify([{ network_name: NETWORK, digest_hex: DIGEST }]),
    SERVER_VERSION_STR: 'easytier-cf-relay/1.7.0-secure.4',
  });
  assert.equal(cfg.serverHostname, 'easytier-cf-relay');
  assert.equal(cfg.serverVersionStr, 'easytier-cf-relay/1.7.0-secure.4');
  assert.equal(cfg.serverPeerId, SERVER_ID);
  assert.equal(cfg.relayInitiatorEnabled, false);
  assert.equal(cfg.avoidRelayData, true);
});
