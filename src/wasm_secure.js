/**
 * WASM 加载入口（Wrangler CompiledWasm 模块）。
 *
 * 顶层 await init(wasmModule)：Wrangler 在部署/开发构建时把 .wasm 作为
 * WebAssembly.Module 导入，init 只做实例化（参考 easytier-edge src/wasm/index.ts）。
 * 构建产物在 wasm/pkg/，由 `npm run build:wasm` 生成。
 */
import init, { SecurePeer } from '../wasm/pkg/easytier_cf_relay_wasm.js';
import wasmModule from '../wasm/pkg/easytier_cf_relay_wasm_bg.wasm';
import { SecureSession } from './secure.js';

await init({ module_or_path: wasmModule });

export { SecurePeer };

/** 创建一条连接的 SecureSession（每条 WebSocket 独立 SecurePeer） */
export function createSecureSession(privateKeyBase64, publicKeyBase64, serverPeerId) {
  return new SecureSession(new SecurePeer(privateKeyBase64, publicKeyBase64, serverPeerId));
}

/** 从 attachment 状态恢复 SecureSession（休眠唤醒） */
export function restoreSecureSession(privateKeyBase64, publicKeyBase64, serverPeerId, stateJson) {
  const peer = new SecurePeer(privateKeyBase64, publicKeyBase64, serverPeerId);
  try {
    peer.import_state(stateJson);
  } catch (e) {
    peer.free();
    throw e;
  }
  return new SecureSession(peer);
}
