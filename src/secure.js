/**
 * Secure Mode（EasyTier Noise XX，共享节点身份）JS 桥接与白名单解析。
 *
 * 本模块不直接 import WASM，便于在 Node 单测中注入真实/测试实现；
 * 生产加载入口见 src/wasm_secure.js（Wrangler CompiledWasm 规则）。
 *
 * 协议语义（以官方 EasyTier v2.7.2 为准）：
 * - 中继以 SharedNode 身份应答 msg2（role_hint=2、不携带网络密钥证明）；
 * - Worker 不持有网络密钥：只按 ALLOWED_NETWORKS（network_name + digest_hex）
 *   校验客户端 msg3 携带的 secret_digest；
 * - 直达中继的 RpcReq/RpcResp 必须加密，Ping/Pong/Noise/RelayHandshake 不加密，
 *   其余节点间转发包原样转发、不解密不加密（PeerSessionTunnelFilter 同款）。
 */

/** 不参与 PeerSession 加密的 PacketType（与 PeerSessionTunnelFilter::should_skip_encrypt 对齐） */
export const SECURE_SKIP_ENCRYPT_TYPES = Object.freeze(new Set([
  4,  // Ping
  5,  // Pong
  13, // NoiseHandshakeMsg1
  14, // NoiseHandshakeMsg2
  15, // NoiseHandshakeMsg3
  20, // RelayHandshake
  21, // RelayHandshakeAck
]));

/** Wire 层 PacketType 值（与 constants.js PacketType 对齐，避免循环依赖） */
export const SECURE_PACKET_TYPE = Object.freeze({
  Ping: 4,
  Pong: 5,
  RpcReq: 8,
  RpcResp: 9,
  NoiseHandshakeMsg1: 13,
  NoiseHandshakeMsg2: 14,
  NoiseHandshakeMsg3: 15,
});

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * 解析 ALLOWED_NETWORKS（JSON 数组，按 Secret 注入）：
 *   [{"network_name":"team","digest_hex":"<64 hex>"}]
 * @param {string} raw
 * @param {string[]} warnings 追加解析告警（不回显密钥/摘要原文）
 * @param {string} [relayNetworkName] 中继自身网络名（必须与客户端网络名不同）
 * @returns {Map<string, Set<string>>} networkName -> Set<digestHex>
 */
export function parseAllowedNetworks(raw, warnings = [], relayNetworkName = '') {
  const out = new Map();
  const text = String(raw ?? '').trim();
  if (!text) {
    warnings.push('ALLOWED_NETWORKS 未配置：Secure Mode 将拒绝所有网络（fail-closed）');
    return out;
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    warnings.push('ALLOWED_NETWORKS 不是合法 JSON：Secure Mode 将拒绝所有网络（fail-closed）');
    return out;
  }
  if (!Array.isArray(parsed)) {
    warnings.push('ALLOWED_NETWORKS 必须是 JSON 数组：已忽略，Secure Mode 将拒绝所有网络');
    return out;
  }
  let skipped = 0;
  for (const item of parsed) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      skipped += 1;
      continue;
    }
    const name = typeof item.network_name === 'string' ? item.network_name : '';
    const digest = typeof item.digest_hex === 'string' ? item.digest_hex.trim().toLowerCase() : '';
    if (!name || name.length > 255 || !HEX64.test(digest)) {
      skipped += 1;
      continue;
    }
    if (relayNetworkName && name === relayNetworkName) {
      warnings.push(
        `ALLOWED_NETWORKS 条目与 SERVER_NETWORK_NAME 同名（${name}）：共享节点模式下已忽略该条目`
      );
      continue;
    }
    let set = out.get(name);
    if (!set) {
      set = new Set();
      out.set(name, set);
    }
    set.add(digest);
  }
  if (skipped > 0) {
    warnings.push(`ALLOWED_NETWORKS 有 ${skipped} 条非法条目（需 network_name + 64 位 hex digest_hex），已忽略`);
  }
  if (out.size === 0) {
    warnings.push('ALLOWED_NETWORKS 无有效网络条目：Secure Mode 将拒绝所有网络（fail-closed）');
  }
  return out;
}

/** 网络名是否在白名单（仅检查网络名；摘要校验在 msg3 阶段） */
export function isNetworkNameAllowed(allowed, networkName) {
  return allowed instanceof Map && allowed.has(String(networkName ?? ''));
}

/** msg3 摘要是否与该网络名在白名单中的任一摘要匹配（常数时间逐字符比较） */
export function isDigestAllowed(allowed, networkName, digestHex) {
  if (!(allowed instanceof Map)) return false;
  const set = allowed.get(String(networkName ?? ''));
  if (!set) return false;
  const target = String(digestHex ?? '').toLowerCase();
  if (!HEX64.test(target)) return false;
  let matched = false;
  for (const candidate of set) {
    matched = safeEqualHex(candidate, target) || matched;
  }
  return matched;
}

function safeEqualHex(a, b) {
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function parseJsonObject(text, context) {
  let value;
  try {
    value = JSON.parse(String(text));
  } catch (e) {
    throw new Error(`${context} is not valid JSON: ${e.message}`);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${context} must be a JSON object`);
  }
  return value;
}

const PERSISTED_SEND_STATE_FIELDS = Object.freeze([
  'send_epoch',
  'send_seq',
  'send_epoch_started_ms',
  'send_packets_since_epoch',
]);

/**
 * 休眠恢复后、新 epoch 尚未产出一个加密包之前，导出的 attachment 状态必须保留
 * 上次已持久化的发送 epoch/计数器（而不是把内存里已 bump 但未使用的新 epoch
 * 提前写盘）。接收防重放窗口等其它字段仍使用 live 状态，保证解密推进的防重放
 * 窗口照常落盘。
 *
 * 不变量：持久化状态里的发送 epoch 只在该 epoch 已被用来加密至少一个包之后
 * 才推进；恢复时不写回 bump 后的状态，后续任何 _saveAttachment/_syncSecureState
 * 都通过本函数保持旧发送侧字段。
 *
 * @param {string} liveStateJson 当前内存 SecurePeer.export_state()
 * @param {string} persistedStateJson 当前 attachment 中已持久化的状态 JSON
 * @returns {string}
 */
export function preservePersistedSendState(liveStateJson, persistedStateJson) {
  const live = parseJsonObject(liveStateJson, 'live secure state');
  const persisted = parseJsonObject(persistedStateJson, 'persisted secure state');
  if (!Number.isInteger(persisted.send_epoch) || persisted.send_epoch < 0
      || !Array.isArray(persisted.send_seq) || persisted.send_seq.length !== 2) {
    throw new Error('persisted secure state send fields invalid');
  }
  for (const field of PERSISTED_SEND_STATE_FIELDS) {
    if (!(field in persisted)) {
      throw new Error(`persisted secure state missing field: ${field}`);
    }
    live[field] = persisted[field];
  }
  return JSON.stringify(live);
}

function validPeerId(value) {
  return Number.isInteger(value) && value > 0 && value <= 0xffffffff;
}

/**
 * SecureSession —— 对 WASM SecurePeer 的薄包装（校验 JSON 返回值与字段类型）。
 * 底层 impl 需实现 wasm-bindgen 导出的方法（snake_case 名称）。
 */
export class SecureSession {
  /** @param {any} impl WASM SecurePeer（或单测 mock） */
  constructor(impl) {
    this.impl = impl;
  }

  /** 解析 msg1，返回 { peerId, networkName, clientEncryptionAlgorithm } */
  readMsg1(frame) {
    const info = parseJsonObject(this.impl.read_msg1(frame), 'NoiseHandshakeMsg1 result');
    if (!validPeerId(info.peer_id)) throw new Error('NoiseHandshakeMsg1 peer_id invalid');
    if (typeof info.network_name !== 'string' || !info.network_name) {
      throw new Error('NoiseHandshakeMsg1 network_name invalid');
    }
    if (typeof info.client_encryption_algorithm !== 'string'
        || !info.client_encryption_algorithm) {
      throw new Error('NoiseHandshakeMsg1 client_encryption_algorithm invalid');
    }
    return {
      peerId: info.peer_id,
      networkName: info.network_name,
      clientEncryptionAlgorithm: info.client_encryption_algorithm,
    };
  }

  /** 生成 msg2（共享节点：fg- 前缀名 + role_hint=2 + 无 proof，不需要网络密钥） */
  buildMsg2(serverNetworkName) {
    return this.impl.build_msg2(String(serverNetworkName));
  }

  /** 完成 msg3，返回 { peerId, networkName, remotePublicKeyBase64, secretDigestHex } */
  finishMsg3(frame) {
    const info = parseJsonObject(this.impl.finish_msg3(frame), 'NoiseHandshakeMsg3 result');
    if (!validPeerId(info.peer_id)) throw new Error('NoiseHandshakeMsg3 peer_id invalid');
    if (typeof info.network_name !== 'string' || !info.network_name) {
      throw new Error('NoiseHandshakeMsg3 network_name invalid');
    }
    const digest = typeof info.secret_digest_hex === 'string'
      ? info.secret_digest_hex.trim().toLowerCase()
      : '';
    if (!HEX64.test(digest)) {
      throw new Error('NoiseHandshakeMsg3 secret_digest is missing or malformed');
    }
    if (typeof info.remote_public_key_base64 !== 'string') {
      throw new Error('NoiseHandshakeMsg3 remote_public_key_base64 invalid');
    }
    return {
      peerId: info.peer_id,
      networkName: info.network_name,
      remotePublicKeyBase64: info.remote_public_key_base64,
      secretDigestHex: digest,
    };
  }

  /**
   * 摘要校验通过后确认认证：WASM 把 pending 会话晋升进共享会话表并
   * 绑定设备公钥。摘要失败时不要调用，直接 free() 丢弃 pending。
   * 旧版 WASM 无此接口时 fail-closed 抛错，绝不静默降级。
   */
  confirmAuthenticated() {
    if (!this.impl || typeof this.impl.confirm_authenticated !== 'function') {
      throw new Error('wasm confirm_authenticated is missing');
    }
    this.impl.confirm_authenticated();
  }

  isAuthenticated() {
    return !!this.impl.is_authenticated();
  }

  decryptPacket(frame) {
    return this.impl.decrypt_packet(frame);
  }

  /**
   * 加密发给节点的控制包。
   * `beforeEncrypt` 在真正调用 WASM 加密前执行：休眠恢复后第一次使用新 epoch
   * 发送前，宿主用它先 exportState() + 持久化 attachment（预留新 epoch），失败
   * 抛错则不会继续加密，避免 nonce 在未落盘状态下被使用。
   */
  encryptPacket(frame, beforeEncrypt) {
    if (typeof beforeEncrypt === 'function') beforeEncrypt();
    return this.impl.encrypt_packet(frame);
  }

  exportState() {
    return this.impl.export_state();
  }

  importState(stateJson) {
    this.impl.import_state(String(stateJson));
  }

  free() {
    try {
      if (this.impl && typeof this.impl.free === 'function') this.impl.free();
    } catch { /* ignore double free */ }
  }
}
