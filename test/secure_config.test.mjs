import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseAllowedNetworks, isNetworkNameAllowed, isDigestAllowed, SecureSession,
} from '../src/secure.js';

const D1 = 'a'.repeat(64);
const D2 = 'b'.repeat(64);

test('ALLOWED_NETWORKS parses name + digest pairs (case-insensitive hex)', () => {
  const warnings = [];
  const map = parseAllowedNetworks(JSON.stringify([
    { network_name: 'team', digest_hex: D1.toUpperCase() },
    { network_name: 'team', digest_hex: D2 },
    { network_name: 'lab', digest_hex: D1 },
  ]), warnings, 'public_server');
  assert.equal(warnings.length, 0);
  assert.equal(map.size, 2);
  assert.equal(isNetworkNameAllowed(map, 'team'), true);
  assert.equal(isNetworkNameAllowed(map, 'nope'), false);
  assert.equal(isDigestAllowed(map, 'team', D1), true);
  assert.equal(isDigestAllowed(map, 'team', D2), true);
  assert.equal(isDigestAllowed(map, 'team', 'c'.repeat(64)), false);
  assert.equal(isDigestAllowed(map, 'lab', D2), false);
  assert.equal(isDigestAllowed(map, 'team', 'not-hex'), false);
});

test('invalid ALLOWED_NETWORKS fails closed with warning', () => {
  for (const raw of ['', 'not json', '{}', '[]']) {
    const warnings = [];
    const map = parseAllowedNetworks(raw, warnings, 'public_server');
    assert.equal(map.size, 0);
    assert.ok(warnings.length >= 1);
  }
});

test('malformed entries are skipped; relay network name entries ignored', () => {
  const warnings = [];
  const map = parseAllowedNetworks(JSON.stringify([
    { network_name: 'ok', digest_hex: D1 },
    { network_name: 'ok', digest_hex: 'short' },
    null,
    { network_name: 'public_server', digest_hex: D1 },
  ]), warnings, 'public_server');
  assert.equal(map.size, 1);
  assert.equal(map.has('ok'), true);
  assert.equal(map.has('public_server'), false);
  assert.ok(warnings.some((w) => w.includes('SERVER_NETWORK_NAME')));
});

test('SecureSession validates msg1/msg3 JSON from impl', () => {
  const calls = [];
  const impl = {
    read_msg1: (f) => JSON.stringify({ peer_id: 7, network_name: 'n', client_encryption_algorithm: 'aes-gcm' }),
    build_msg2: (name) => { calls.push(name); return new Uint8Array([1, 2]); },
    finish_msg3: () => JSON.stringify({
      peer_id: 7, network_name: 'n', remote_public_key_base64: 'AA==',
      secret_digest_hex: D1.toUpperCase(), auth_level: 'EncryptedUnauthenticated',
    }),
    is_authenticated: () => true,
    export_state: () => '{}',
    import_state: () => {},
  };
  const s = new SecureSession(impl);
  assert.deepEqual(s.readMsg1(new Uint8Array()), {
    peerId: 7, networkName: 'n', clientEncryptionAlgorithm: 'aes-gcm',
  });
  assert.deepEqual(Array.from(s.buildMsg2('public_server')), [1, 2]);
  assert.deepEqual(calls, ['public_server']);
  assert.equal(s.finishMsg3(new Uint8Array()).secretDigestHex, D1);
  assert.equal(s.isAuthenticated(), true);
  assert.equal(s.exportState(), '{}');
});

test('SecureSession rejects malformed msg3 digest', () => {
  const impl = {
    finish_msg3: () => JSON.stringify({
      peer_id: 7, network_name: 'n', remote_public_key_base64: 'AA==', secret_digest_hex: 'zz',
    }),
  };
  const s = new SecureSession(impl);
  assert.throws(() => s.finishMsg3(new Uint8Array()), /secret_digest/);
});
