import test from 'node:test';
import assert from 'node:assert/strict';
import { protoTypes, typeOf } from '../src/proto.js';

test('regenerated official v2.7.2 proto_gen loads and round-trips HandshakeRequest', () => {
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

test('official v2.7.2 proto fields exist and custom fork fields are gone', () => {
  const SyncResp = typeOf('peer_rpc.SyncRouteInfoResponse');
  const bytes = SyncResp.encode({
    isInitiator: true, sessionId: '123456789012345',
    missingPeerIds: [1, 2], missingConnPeerIds: [3],
  }).finish();
  const d = SyncResp.decode(bytes);
  assert.deepEqual(d.missingPeerIds, [1, 2]);
  assert.deepEqual(d.missingConnPeerIds, [3]);

  // 官方 PeerFeatureFlag：disable_relay_data(13)/overlay_owner_peer_id(14) 在，
  // 魔改版 prefer_wss_http3_for_p2p(50012) 等 50000 号段字段不在
  const Flag = typeOf('common.PeerFeatureFlag');
  const f = Flag.decode(Flag.encode({
    isPublicServer: true, disableRelayData: true, overlayOwnerPeerId: 42,
  }).finish());
  assert.equal(f.isPublicServer, true);
  assert.equal(f.disableRelayData, true);
  assert.equal(f.overlayOwnerPeerId, 42);
  assert.equal('preferWssHttp3ForP2p' in Flag.prototype, false);

  // 官方 Noise 握手新字段：msg1 client_static_pubkey / msg2 encrypted_root_key
  const Msg1 = typeOf('peer_rpc.PeerConnNoiseMsg1Pb');
  const m1 = Msg1.decode(Msg1.encode({
    version: 1, aNetworkName: 'net', clientStaticPubkey: new Uint8Array(32).fill(3),
  }).finish());
  assert.equal(m1.clientStaticPubkey.length, 32);

  const Msg2 = typeOf('peer_rpc.PeerConnNoiseMsg2Pb');
  const m = Msg2.decode(Msg2.encode({
    bNetworkName: 'fg-net', roleHint: 2, action: 2,
    bSessionGeneration: 1, initialEpoch: 0,
    serverEncryptionAlgorithm: 'aes-gcm', features: ['x'],
    encryptedRootKey: new Uint8Array(48).fill(5),
  }).finish());
  assert.equal(m.roleHint, 2);
  assert.equal(m.features[0], 'x');
  assert.equal(m.encryptedRootKey.length, 48);

  // 官方 RelayNoise protected_session 字段在
  const RelayMsg2 = typeOf('peer_rpc.RelayNoiseMsg2Pb');
  const r = RelayMsg2.decode(RelayMsg2.encode({
    action: 2, protectedSession: true,
  }).finish());
  assert.equal(r.protectedSession, true);
});
