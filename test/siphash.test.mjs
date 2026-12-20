import test from 'node:test';
import assert from 'node:assert/strict';
import { generateNetworkDigest, bytesToHex } from '../src/siphash.js';

// 参考向量由 Rust std::collections::hash_map::DefaultHasher（SipHash-1-3）
// 按 easytier-core config/mod.rs::generate_digest_from_str 算法生成。
const VECTORS = [
  ['net', 'secret', 'aa5d4c9d51dad76c940518e9cba13dd7ae5e01dafbc4bdbb678abeb24c34c164'],
  ['network-a', 'secret-a', 'e812469f43aa70cd140941e8f5916012517c6b9f6d5732bd1a388315364f46a5'],
  ['', '', 'd1fba762150c532c4cf426633e76377d6d62dd773d5a8878106c97eb71091f4f'],
  ['cfr-vector', 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
    '074d328dedcc550b3e89efd2c5c43ffd0eeaac4e5cd9d61fdebb07d9d46d1cbb'],
];

for (const [name, secret, expected] of VECTORS) {
  test(`siphash digest matches Rust reference: ${JSON.stringify(name)}`, () => {
    assert.equal(bytesToHex(generateNetworkDigest(name, secret, 32)), expected);
  });
}

test('digest length must be a multiple of 8', () => {
  assert.throws(() => generateNetworkDigest('a', 'b', 12));
});
