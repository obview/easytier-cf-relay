import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.js';

const ENV = {
  RELAY_ROOM: {}, // 未知路径不触碰 DO 绑定
  TARPIT_UNKNOWN: '1',
};

test('secure.7: unknown path tarpit returns a closed zero-length body (no hung stream)', async () => {
  const res = await worker.fetch(new Request('https://relay.example/.env'), ENV, {});
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/octet-stream');
  // 旧实现对空 ReadableStream 永不关闭，这里会在超时后失败（CF 线上报 had hung）。
  const body = await Promise.race([
    res.arrayBuffer(),
    new Promise((_, reject) => setTimeout(
      () => reject(new Error('unknown-path response body hung (stream never closed)')), 500
    )),
  ]);
  assert.equal(body.byteLength, 0);
});

test('secure.7: TARPIT_UNKNOWN=0 still returns 404 for unknown paths', async () => {
  const res = await worker.fetch(
    new Request('https://relay.example/.env'),
    { RELAY_ROOM: {}, TARPIT_UNKNOWN: '0' },
    {}
  );
  assert.equal(res.status, 404);
});

test('secure.7: known health endpoint still responds JSON', async () => {
  const res = await worker.fetch(new Request('https://relay.example/health'), ENV, {});
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
});
