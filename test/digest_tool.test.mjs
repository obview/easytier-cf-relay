import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('tools/digest.mjs reads network name and secret from stdin only', () => {
  const r = spawnSync(process.execPath, ['tools/digest.mjs'], {
    cwd: root,
    input: 'net\nsecret\n',
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'aa5d4c9d51dad76c940518e9cba13dd7ae5e01dafbc4bdbb678abeb24c34c164');
});

test('tools/digest.mjs rejects missing stdin lines', () => {
  const r = spawnSync(process.execPath, ['tools/digest.mjs'], {
    cwd: root, input: 'onlyname\n', encoding: 'utf8',
  });
  assert.notEqual(r.status, 0);
});
