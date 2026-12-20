import test from 'node:test';
import assert from 'node:assert/strict';
import { protoTypes, typeOf } from '../src/proto.js';

test('regenerated custom proto_gen loads and round-trips HandshakeRequest', () => {
  const t = protoTypes();
  const bytes = t.HandshakeRequest.encode({
    magic: 0xd1e1a5e1, myPeerId: 42, version: 1,
    features: ['liveness-echo-v1'], networkName: 'net',
    networkSecretDigest: new Uint8Array(32).fill(7),
  }).finish();
  const d = t.HandshakeRequest.decode(bytes);
  assert.equal(d.magic, 0xd1e1a5e1);
  assert.equal(d.myPeerId, 42);
  assert.equal(d.version, 1);
  assert.equal(d.networkName, 'net');
  assert.equal(d.features[0], 'liveness-echo-v1');
  assert.equal(d.networkSecretDigest.length, 32);
});

test('custom fork proto fields exist (SyncRouteInfoResponse / PeerFeatureFlag / noise features)', () => {
  const SyncResp = typeOf('peer_rpc.SyncRouteInfoResponse');
  const bytes = SyncResp.encode({
    isInitiator: true, sessionId: '123456789012345',
    missingPeerIds: [1, 2], missingConnPeerIds: [3],
  }).finish();
  const d = SyncResp.decode(bytes);
  assert.deepEqual(d.missingPeerIds, [1, 2]);
  assert.deepEqual(d.missingConnPeerIds, [3]);

  const Flag = typeOf('common.PeerFeatureFlag');
  const f = Flag.decode(Flag.encode({
    isPublicServer: true, preferWssHttp3ForP2p: true,
  }).finish());
  assert.equal(f.isPublicServer, true);
  assert.equal(f.preferWssHttp3ForP2p, true);

  const Msg2 = typeOf('peer_rpc.PeerConnNoiseMsg2Pb');
  const m = Msg2.decode(Msg2.encode({
    bNetworkName: 'fg-net', roleHint: 2, action: 2,
    bSessionGeneration: 1, initialEpoch: 0,
    serverEncryptionAlgorithm: 'aes-gcm', features: ['x'],
  }).finish());
  assert.equal(m.roleHint, 2);
  assert.equal(m.features[0], 'x');
});
