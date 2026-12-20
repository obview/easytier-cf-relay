#!/usr/bin/env node
/**
 * 构建 EasyTier Secure Mode WASM 核心（wasm-pack --target web）。
 *
 * 输出到 wasm/pkg/（Wrangler CompiledWasm 静态导入，见 src/wasm_secure.js）。
 * 构建产物包含 JS glue + .wasm + d.ts；Rust 源码在 wasm/，proto 随仓库 vendored
 * 在 wasm/protos/（魔改版 2.7.0-custom-0fefd3bb）。
 *
 * 环境：需 Rust 1.95 + wasm32-unknown-unknown 目标（本机用 `. /opt/data/repos/et-env.sh`，
 * 并把 CARGO_TARGET_DIR 指向仓库外层 target-wasm，避免污染共享 target 目录）。
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, rmSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const crateDir = resolve(root, 'wasm');
const outDir = resolve(crateDir, 'pkg');
const wasmPack = process.platform === 'win32' ? 'wasm-pack.cmd' : 'wasm-pack';
const env = {
  ...process.env,
  CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR_OVERRIDE
    || resolve(root, '..', 'target-wasm'),
};

function findWasmPack() {
  const local = resolve(root, 'node_modules', '.bin', wasmPack);
  try { if (statSync(local).isFile()) return local; } catch { /* fallthrough */ }
  return wasmPack;
}

const args = [
  'build', crateDir,
  '--release',
  '--target', 'web',
  '--out-dir', outDir,
  '--out-name', 'easytier_cf_relay_wasm',
];
const r = spawnSync(findWasmPack(), args, { cwd: root, env, stdio: 'inherit' });
if (r.status !== 0) {
  console.error(`build-wasm failed (exit ${r.status})`);
  process.exit(r.status || 1);
}
// wasm-pack 写入 pkg/.gitignore（内容为 *）：移除以便产物可随仓库分发
try { rmSync(resolve(outDir, '.gitignore'), { force: true }); } catch { /* ignore */ }
console.log(`built wasm pkg: ${outDir}`);
console.log(readdirSync(outDir).map((f) => ` - ${f}`).join('\n'));
