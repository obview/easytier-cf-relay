#!/usr/bin/env node
/**
 * 本地 CI：语法检查 + 单测（含 WASM 状态/nonce 测试）+ proto/digest 冒烟
 * + wrangler deploy --dry-run（构建校验）。不联网、不部署。
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
let failed = 0;

function run(label, cmd, args, opts = {}) {
  console.log(`\n== ${label} ==`);
  const r = spawnSync(cmd, args, { cwd: root, stdio: 'inherit', ...opts });
  if (r.status !== 0) {
    failed += 1;
    console.error(`FAILED: ${label} (exit ${r.status})`);
  }
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) {
      if (name === 'node_modules' || name === 'logs' || name === 'pkg' || name === 'target') continue;
      walk(p, out);
    } else if (/\.(mjs|js)$/.test(name)) out.push(p);
  }
  return out;
}

const files = [
  ...walk(resolve(root, 'src')),
  ...walk(resolve(root, 'tools')),
  ...walk(resolve(root, 'scripts')),
  ...walk(resolve(root, 'test')),
].filter((p) => !p.endsWith('proto_gen.js')); // 生成文件体积大，生成后已单独 node --check 过

for (const f of files) {
  const rel = f.slice(root.length + 1);
  run(`syntax: ${rel}`, process.execPath, ['--check', f]);
}

run('proto_gen syntax', process.execPath, ['--check', 'src/proto_gen.js']);
run('unit tests (node:test + real WASM)', process.execPath,
  ['--import', './tools/node_wasm_register.mjs', '--test', ...readdirSync(resolve(root, 'test'))
    .filter((f) => f.endsWith('.test.mjs')).map((f) => `test/${f}`)]);

run('wrangler deploy --dry-run', process.execPath,
  [resolve(root, 'node_modules/wrangler/bin/wrangler.js'),
    'deploy', '--dry-run', '--env=', '--outdir', 'dist-check']);

if (failed > 0) {
  console.error(`\nCI FAILED: ${failed} step(s)`);
  process.exit(1);
}
console.log('\nCI PASSED');
