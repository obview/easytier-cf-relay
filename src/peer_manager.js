/**
 * 房间状态管理（每个 Durable Object 实例独立持有，非模块级单例）。
 *
 * 修复的既有开源实现问题：
 * 1. icesoulhanxi 将 PeerManager 放在模块级 —— 同一 isolate 内多个 DO 实例共享状态，
 *    存在跨房间数据污染风险。本实现挂在 DO 实例上。
 * 2. 路由同步采用「版本 + 会话」增量机制（对齐官方 OSPF 行为）：
 *    - RoutePeerInfo.version 增量推送；
 *    - peer_route_id 变化视为新路由实例（官方语义，处理客户端重启后版本回退）；
 *    - conn bitmap / foreign network 基于签名去重，仅在变化时携带。
 * 3. RoutePeerInfo 原始字节保留（对齐官方 route_peer_wire.rs raw_peer_infos）：
 *    客户端上报的信息以原始 wire 字节存储，转发给其他客户端时逐字节原样搬运，
 *    本端 descriptor 未覆盖的新字段（17+）不会丢失。
 * 4. 只推送真实存在的 peer 信息（server 自身 + 客户端上报），不发 version=0 的
 *    stub（官方 build_route_info 语义：仅发送版本更新且可达的 peer）。
 */
import Long from 'long';
import {
  PEER_CENTER_TTL_MS, PEER_CENTER_MAX_ENTRIES, SESSION_TTL_MS,
  ROUTE_INFO_TTL_MS, ROUTE_INFO_UNREACHABLE_MS, ROUTE_INFO_RESTORE_GRACE_MS,
  MAX_ROUTES_PER_GROUP, MAX_ROUTE_INFO_BYTES,
} from './constants.js';
import { randomU64Long, longToString } from './proto.js';
import { generateNetworkDigest, bytesToHex, randomBytes } from './siphash.js';
function tsFromMs(ms) {
  return { seconds: Long.fromNumber(Math.floor(ms / 1000)), nanos: (ms % 1000) * 1e6 };
}
function nowTs() {
  return tsFromMs(Date.now());
}

// 连接行（RouteConnBitmap 的 PeerIdVersion.version）与 foreignNetworkInfos
// 版本号统一采用「时间基 + 持久化高水位」uint32 单调递增方案（详见 REPORT.md §10）：
//   next = max(prev + 1, highWater + 1, nowSec - BASE)
// 原因：EasyTier 客户端跨中继休眠/恢复保留已接收的 conn_map，且
// peer_ospf_route.rs::update_conn_info_one_peer 仅接受严格大于旧值的版本
// （async 版本号不会因 session 变化而重置）。旧方案把 uint32 拆成
// 「高 16 位恢复代次 + 低 16 位计数」，代次到 0xffff 回绕或低 16 位溢出都会
// 造成版本倒退，长期在线客户端会再次忽略中继的新连接行。新方案：
//   - BASE 固定为 2026-01-01T00:00:00Z 的 Unix 秒（约 136 年不溢出 uint32）；
//   - highWater 是本房间已生成（并可能已发出）的最大版本号，随房间状态持久化；
//   - 允许最多 CONN_VERSION_PERSIST_WINDOW 个版本号尚未落盘；房间在路由推送前
//     若预计会超出该窗口会先 _flushState；恢复时在已持久化 highWater 上再加
//     CONN_VERSION_RESTORE_MARGIN（> 窗口），保证恢复后新版本严格大于恢复前
//     所有已发出版本，且任意已发送版本 ≤ 已持久化 highWater + 窗口。
export const CONN_VERSION_BASE_SEC = 1767225600; // 2026-01-01T00:00:00Z
export const CONN_VERSION_MAX = 0xffffffff;
export const CONN_VERSION_PERSIST_WINDOW = 16384;
export const CONN_VERSION_RESTORE_MARGIN = 32768;
// 接近 uint32 上限（剩余不足 0xffff）时记录一次告警；真正饱和后绝不回绕到 0。
export const CONN_VERSION_WARN_THRESHOLD = CONN_VERSION_MAX - 0xffff;

/** 官方 peer_ospf_route.rs:718 UPDATE_PEER_INFO_PERIOD = 3600s */
export const UPDATE_PEER_INFO_PERIOD_MS = 3600_000;
/**
 * 在线设备 RoutePeerInfo 接收时间基线的持久化刷新间隔：在线（已认证活连接）
 * 设备的条目不会因本地时间判断被删，若不刷新持久化的 infoUpdatedAt，DO 被
 * 驱逐后从 storage 恢复的旧时间基线会在设备重连前被清扫。既有 alarm（≤15s）
 * 顺带刷新并落盘；10s 节流避免同一秒重复写，跨 DO 重建也由 init 落盘。
 */
export const ONLINE_PEER_BASELINE_REFRESH_MS = 10_000;
/**
 * 中继自身 RoutePeerInfo 版本恢复余量（同 connVersion high-water 机制）：
 * 版本推进后到 alarm `_flushState()` 之间可能尚未落盘，恢复时在
 * max(持久基线, 当前) 上额外加该余量，保证新分配版本严格大于已发出过的最大值。
 * 每组每小时最多自然推进 1 次（异常/配置变化也远小于该余量）。
 */
export const SERVER_INFO_RESTORE_MARGIN = 64;
/**
 * 持久化版本恢复模式：
 * - LEGACY(1)：secure.5 及更早持久化快照（没有 versionRestoreMode 字段）。
 *   这些版本的推送/落盘窗口内可能已有未落盘版本，首次恢复时加一次余量兜底；
 *   同时 room._init 会立刻 flush 标记为 TIGHT，后续唤醒不再重复加余量。
 * - TIGHT(2)：每个版本在发出前已确保落盘（room 推送路径发现未落盘基线即
 *   先 _flushState 再发送），因此恢复时无需再加任何余量（仅当当前内存版本
 *   意外大于持久基线时 +1 兜底，且立即落盘后不再重复）。
 */
export const VERSION_RESTORE_LEGACY = 1;
export const VERSION_RESTORE_TIGHT = 2;

/** 安全模式下中继对某路由同步会话应使用的 initiator 角色位：
 * 对端已声明为 initiator（dstIsInitiator）时中继作 responder（false）；
 * 否则中继必须作为 initiator（true）发起推送，否则官方客户端
 * （peer_ospf_route.rs:4058-4071 do_sync_route_info / :2232-2253
 * admit_inbound_locked）会以「non-initiator without session」返回 Stopped，
 * 导致休眠重建/对等网存在其他直连节点时客户端收不到中继的 RoutePeerInfo。 */
export function sessionWireIsInitiator(session) {
  if (!session) return true;
  return !!session.weAreInitiator || !session.dstIsInitiator;
}
/** 官方 VersionAndTouchTime::is_expired（peer_ospf_route.rs:1974-1976）= 60s */
export const DST_SAVED_TOUCH_MS = 60_000;
/** 官方 BaseController timeout_ms(3000)（peer_ospf_route.rs:3530-3532） */
export const ROUTE_RETRY_TIMEOUT_MS = 3_000;
/** REVIEW R2：每事务最多 3 次尝试（首发送 + 最多 2 次重试） */
export const ROUTE_MAX_ATTEMPTS = 3;
/** 官方 INITIATOR_SESSION_LIVENESS_TIMEOUT = 45s（peer_ospf_route.rs:1984） */
export const INITIATOR_LIVENESS_TIMEOUT_MS = 45_000;
/** 官方 peer_ospf_route.rs:86 AVOID_RELAY_COST = i32::MAX */
export const AVOID_RELAY_COST = 2147483647;

/** base64 -> Uint8Array（Workers 与 Node 均有 atob；非法输入返回 null） */
function base64ToBytes(b64) {
  const s = String(b64 ?? '').trim();
  if (!s) return null;
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** 摘要注册表：同名网络不同摘要的处理 */
export function resolveGroupKey(config, digestRegistry, networkName, digestHex) {
  const name = String(networkName || '');
  if (config.networkSecrets && Object.prototype.hasOwnProperty.call(config.networkSecrets, name)) {
    const expected = bytesToHex(
      generateNetworkDigest(name, String(config.networkSecrets[name] ?? ''))
    );
    if (expected !== digestHex) {
      return { error: 'digest_mismatch' };
    }
    // 加固：已登记密钥的网络以服务端摘要为准（自愈注册表），
    // 先占者写入的错误摘要无法封锁持正确密钥的后来者。
    digestRegistry.set(name, expected);
    return { groupKey: `${name}:${expected}` };
  }
  if (config.strictDigest) {
    const existing = digestRegistry.get(name);
    if (existing && existing !== digestHex) {
      return { error: 'digest_mismatch' };
    }
    if (!existing) digestRegistry.set(name, digestHex);
  }
  return { groupKey: `${name}:${digestHex}` };
}

export class PeerManager {
  /**
   * @param {object} config 已归一化的运行配置
   */
  constructor(config) {
    this.config = config;
    // 老化配置兜底（直接构造 PeerManager 的场景，如单元测试）
    if (!Number.isFinite(this.config.routeInfoTtlMs) || !(this.config.routeInfoTtlMs > 0)) {
      this.config.routeInfoTtlMs = ROUTE_INFO_TTL_MS;
    }
    if (!Number.isFinite(this.config.routeInfoUnreachableMs) || !(this.config.routeInfoUnreachableMs > 0)) {
      this.config.routeInfoUnreachableMs = ROUTE_INFO_UNREACHABLE_MS;
    }
    if (!Number.isFinite(this.config.updatePeerInfoPeriodMs) || !(this.config.updatePeerInfoPeriodMs > 0)) {
      this.config.updatePeerInfoPeriodMs = UPDATE_PEER_INFO_PERIOD_MS;
    }
    if (!Number.isFinite(this.config.routeRestoreGraceMs) || this.config.routeRestoreGraceMs < 0) {
      this.config.routeRestoreGraceMs = ROUTE_INFO_RESTORE_GRACE_MS;
    }
    // 资源滥用防线兜底（直接构造 PeerManager 的场景，如单元测试）；undefined
    // 取默认值，0 = 显式关闭（buildConfig 的 intOrZero 语义）
    if (this.config.maxRoutesPerGroup === undefined) this.config.maxRoutesPerGroup = MAX_ROUTES_PER_GROUP;
    if (this.config.maxRouteInfoBytes === undefined) this.config.maxRouteInfoBytes = MAX_ROUTE_INFO_BYTES;
    /** @type {Map<string, {peers:Map<number,WebSocket>, infos:Map<number,object>, rawInfos:Map<number,Uint8Array>, connVersions:Map<number,number>, sessions:Map<number,object>, peerCenter:object}>} */
    this.groups = new Map();
    /** @type {Map<string,string>} networkName -> digestHex（仅 strictDigest 模式使用） */
    this.digestRegistry = new Map();
    /** 服务端身份（持久化，重启稳定） */
    this.serverIdentity = null;
    /**
     * 每组中继自身 RoutePeerInfo 版本基线（持久化到 state v8 顶层，不随分组
     * 清扫/重建/空组跳过落盘而丢失）。secure.4 线上事故复盘（REPORT §13）：
     * 分组在 infos/connMap 全空时被 toPersisted 跳过，DO 休眠唤醒后重建分组
     * 导致 serverInfo.version 从 3 回退到 1；这里把版本高水位与分组服务端身份
     * 放到独立顶层 Map，恢复时取 max(持久值, 当前)+1，保证永不回退。
     */
    this.serverInfoBaselines = new Map();
    /** 连接行/foreign 版本已生成的最大值（uint32；持久化到 state v6） */
    this.connVersionHighWater = 0;
    /** 最近一次成功落盘的 highWater（未落盘窗口 = highWater - 此值） */
    this.connVersionPersistedHighWater = 0;
    /** 最近一次落盘后各组 serverInfo 基线版本（用于判断推送前是否需要先落盘） */
    this.serverInfoPersisted = new Map();
    /** 当前实例加载的持久化状态是否来自 secure.5 及更早（无 versionRestoreMode） */
    this.versionRestoreMode = VERSION_RESTORE_LEGACY;
    /** 旧状态首次恢复时 serverInfo 仍需要补一次余量（两个 restore 依次调用） */
    this.legacyServerInfoMarginPending = true;
    this._versionOverflowWarned = false;
    this._versionSaturationWarned = false;
    /** 可选告警回调（room 层挂接日志；纯逻辑层不依赖日志实现） */
    this.onWarn = null;
    this._lastSessionClean = 0;
    this._lastPeerCenterClean = 0;
    /**
     * 可选事件回调（room 层挂接，用于 KV 审计记录；纯逻辑层不依赖审计）：
     * onEvent({kind, ...}) kind ∈ route-add|route-remove|group-remove|
     *   pc-report|pc-remove
     */
    this.onEvent = null;
  }

  /** 发射事件（无回调时为无操作，保持纯逻辑可测性） */
  _emit(ev) {
    if (typeof this.onEvent === 'function') {
      try { this.onEvent(ev); } catch { /* 审计失败不影响协议行为 */ }
    }
  }

  // ---------- 服务端身份 ----------

  ensureServerIdentity() {
    if (this.serverIdentity) return this.serverIdentity;
    // instId 使用 CSPRNG：instId 会广播
    // 给分组内所有客户端、本身不是秘密，但弱随机的会话/实例标识没有存在理由，
    // 项目内已有 randomBytes 封装（crypto.getRandomValues），替换零成本。
    const rb = randomBytes(16);
    const rdv = new DataView(rb.buffer, rb.byteOffset, rb.byteLength);
    this.serverIdentity = {
      instId: {
        part1: rdv.getUint32(0),
        part2: rdv.getUint32(4),
        part3: rdv.getUint32(8),
        part4: rdv.getUint32(12),
      },
      peerRouteId: randomU64Long(),
      startedAt: Date.now(),
    };
    return this.serverIdentity;
  }

  /** 服务端 RoutePeerInfo（不含虚拟 IP —— 外部网络中继模式下无需 IP） */
  ensureGroupServerIdentity(g) {
    if (!g.serverIdentity) {
      // 官方 foreign_network/mod.rs:101-105 每个外部网络 entry 独立 UUID；
      // peer_ospf_route.rs:2412 每个 RoutePeer 实例独立随机 peer_route_id。
      const rb = randomBytes(16);
      const rdv = new DataView(rb.buffer, rb.byteOffset, rb.byteLength);
      g.serverIdentity = {
        instId: {
          part1: rdv.getUint32(0),
          part2: rdv.getUint32(4),
          part3: rdv.getUint32(8),
          part4: rdv.getUint32(12),
        },
        peerRouteId: randomU64Long(),
      };
    }
    return g.serverIdentity;
  }

  /**
   * 构造当前服务端 RoutePeerInfo（字段对齐官方 new_updated_self_route_peer_info
   * peer_ospf_route.rs:773-836：cost=0，noise_static_pubkey，feature_flags 全量）。
   * 版本/时间戳由 maintainServerInfo 维护（只在内容变化或距上次更新 >3600s 时推进）。
   */
  _composeServerInfo(g, version, lastUpdate) {
    const id = this.ensureGroupServerIdentity(g);
    const pub = base64ToBytes(this.config.localPublicKey);
    const avoidRelayData = this.config.avoidRelayData;
    const info = {
      peerId: this.config.serverPeerId,
      instId: id.instId,
      // 官方 peer_ospf_route.rs:790 cost = 0
      cost: 0,
      version,
      lastUpdate,
      hostname: this.config.serverHostname,
      easytierVersion: this.config.serverVersionStr,
      // 官方 peers/context.rs:139-152 + foreign_network/mod.rs:92-99：
      // support_conn_list_sync 继承父固定 true；中继无 KCP/QUIC 输入与 P2P 能力，
      // 显式置 noRelayKcp/noRelayQuic/disableP2p=true、needP2p=false；
      // 共享节点不持网络密钥 → isCredentialPeer=false（REVIEW R5 安全边界保持）。
      featureFlag: {
        isPublicServer: true,
        avoidRelayData,
        kcpInput: false,
        noRelayKcp: true,
        supportConnListSync: true,
        quicInput: false,
        noRelayQuic: true,
        isCredentialPeer: false,
        needP2p: false,
        disableP2p: true,
      },
      networkLength: 24,
      peerRouteId: id.peerRouteId,
      groups: [],
    };
    if (pub && pub.length > 0) info.noiseStaticPubkey = pub;
    return info;
  }

  /** 比较用规范化快照：剔除 version / last_update（官方 peer_ospf_route.rs:801-803,852-857） */
  _serverInfoSnapshot(info) {
    const { version, lastUpdate, ...rest } = info;
    return JSON.stringify(rest, (k, v) => {
      if (v && typeof v === 'object' && typeof v.low === 'number' && typeof v.high === 'number'
          && typeof v.unsigned === 'boolean') {
        return longToString(v); // Long
      }
      if (v instanceof Uint8Array) return Array.from(v);
      return v;
    });
  }

  /** secure.3（state v6）时代服务端 RoutePeerInfo 的字段快照（用于无缝迁移 bump） */
  _legacyServerInfoSnapshot(g, identity) {
    const avoidRelayData = this.config.avoidRelayData;
    return JSON.stringify({
      peerId: this.config.serverPeerId,
      instId: identity.instId,
      cost: 1,
      hostname: this.config.serverHostname,
      easytierVersion: this.config.serverVersionStr,
      featureFlag: {
        isPublicServer: true,
        avoidRelayData,
        kcpInput: false,
        noRelayKcp: false,
      },
      networkLength: 24,
      peerRouteId: longToString(identity.peerRouteId),
      groups: [],
    });
  }

  /**
   * 官方 update_my_peer_info（peer_ospf_route.rs:1506-1551）+ try_update_new_peer_info
   * （843-862）：内容变化或距上次 last_update 达到 UPDATE_PEER_INFO_PERIOD 时
   * version+1 且 last_update=now；否则保持不变。
   * 版本号分配取 max(st.version+1, 持久基线+1)，uint32 饱和后钳制不回绕。
   * 注意：官方 847 行为 `d > UPDATE_PEER_INFO_PERIOD`；这里按任务硬约束
   * 「每 ≤3600s 至少 bump 一次」用 `>=`，在 alarm 粒度下仅提前 ≤1 个 tick，
   * 属于有意偏离并已记录在 REPORT §13.4。
   * @returns {{info:object, bumped:boolean}}
   */
  maintainServerInfo(groupKey, nowMs = Date.now()) {
    const g = this.ensureGroup(groupKey);
    if (!g.serverInfo) g.serverInfo = { version: 0, lastUpdate: 0, snapshot: null };
    const st = g.serverInfo;
    const baseline = this.serverInfoBaselines.get(groupKey);
    const baselineVer = baseline && Number.isFinite(baseline.version)
      ? Number(baseline.version) : 0;
    if (st.version < baselineVer) {
      // 恢复/重建后当前组版本不得低于持久基线；快照视为失效以触发一次 bump。
      st.version = baselineVer;
      st.snapshot = null;
    }
    const existing = st.version > 0
      ? this._composeServerInfo(g, st.version, tsFromMs(st.lastUpdate || nowMs))
      : null;
    const candidate = this._composeServerInfo(g, st.version, tsFromMs(nowMs));
    const snapshot = this._serverInfoSnapshot(candidate);
    const periodMs = Number.isFinite(this.config.updatePeerInfoPeriodMs)
      && this.config.updatePeerInfoPeriodMs > 0
      ? this.config.updatePeerInfoPeriodMs : UPDATE_PEER_INFO_PERIOD_MS;
    const periodicDue = st.version > 0
      && nowMs - (st.lastUpdate || 0) >= periodMs;
    if (st.version === 0 || periodicDue || snapshot !== st.snapshot) {
      const next = Math.max(st.version + 1, baselineVer + 1);
      st.version = next > CONN_VERSION_MAX ? CONN_VERSION_MAX : next;
      st.lastUpdate = nowMs;
      st.snapshot = snapshot;
      this._recordServerInfoBaseline(groupKey, g, st.version);
      this._invalidateRouteTable(g);
      const info = this._composeServerInfo(g, st.version, tsFromMs(st.lastUpdate));
      return { info, bumped: true };
    }
    // 未 bump 也保持基线覆盖当前版本（例如旧测试直接注入 group.serverInfo）
    if (st.version > baselineVer) this._recordServerInfoBaseline(groupKey, g, st.version);
    // 未变化：返回已保存版本与已保存 last_update（不刷新时间戳）
    const info = existing || this._composeServerInfo(g, st.version, tsFromMs(nowMs));
    return { info, bumped: false };
  }

  /** 当前服务端 RoutePeerInfo（必要时按官方规则刷新版本） */
  buildServerInfo(groupKey, nowMs = Date.now()) {
    return this.maintainServerInfo(groupKey, nowMs).info;
  }

  /** 记录/合并某组 serverInfo 版本基线与服务端身份（顶层持久化，不随分组清扫删除） */
  _recordServerInfoBaseline(groupKey, g, version) {
    if (!groupKey) return;
    const old = this.serverInfoBaselines.get(groupKey) || null;
    const v = Number.isFinite(Number(version)) ? Math.max(0, Number(version)) : 0;
    const id = g && g.serverIdentity
      ? { instId: { ...g.serverIdentity.instId }, peerRouteId: longToString(g.serverIdentity.peerRouteId) }
      : (old && old.instId
        ? { instId: { ...old.instId }, peerRouteId: old.peerRouteId }
        : null);
    this.serverInfoBaselines.set(groupKey, {
      version: Math.max(old ? Number(old.version) || 0 : 0, v),
      ...(id || {}),
    });
  }

  /**
   * DO 启动/休眠唤醒路径（与 restoreConnVersionHighWater 同款）：把每组版本
   * 基线抬到 max(持久值, 当前)+1，并同步回当前分组 serverInfo.version。
   * 原因：版本在推送时可能尚未落盘（alarm flush 30s 节流），恢复时 +1 保证
   * 新版本严格大于已发出过的最大值，同时保留快照不额外触发周期外推送。
   * 必须在任何 route push 之前调用（room._init / _devForceRehydrate 已先落盘）。
   * @returns {{groupKey:string, version:number}[]}
   */
  restoreServerInfoHighWater() {
    const keys = new Set(this.groups.keys());
    for (const gk of this.serverInfoBaselines.keys()) keys.add(gk);
    const legacy = this.legacyServerInfoMarginPending
      || this.versionRestoreMode !== VERSION_RESTORE_TIGHT;
    const advanced = [];
    for (const gk of keys) {
      const g = this.groups.get(gk) || null;
      const st = g && g.serverInfo ? g.serverInfo : null;
      const cur = st ? Math.max(0, Number(st.version) || 0) : 0;
      const base = this.serverInfoBaselines.get(gk) || null;
      const persisted = base ? Math.max(0, Number(base.version) || 0) : 0;
      const maxKnown = Math.max(cur, persisted);
      let next = maxKnown;
      if (legacy && maxKnown > 0) {
        // secure.5 旧状态可能已发出未落盘版本：仅升级后首次恢复加一次余量
        next = Math.min(CONN_VERSION_MAX, maxKnown + SERVER_INFO_RESTORE_MARGIN);
      } else if (cur > persisted) {
        // 理论上新代码在发送前已落盘；此处为异常路径兜底（严格大于当前已知）
        next = Math.min(CONN_VERSION_MAX, cur + 1);
      }
      // 分区身份也固定到基线，避免分组重建后换 route_id 造成客户端 DuplicatePeerId
      this._recordServerInfoBaseline(gk, g, next);
      if (g) {
        if (!g.serverIdentity) {
          const b = this.serverInfoBaselines.get(gk);
          if (b && b.instId) {
            g.serverIdentity = {
              instId: { ...b.instId },
              peerRouteId: Long.fromString(String(b.peerRouteId || '0'), true),
            };
          }
        }
        if (!g.serverInfo) g.serverInfo = { version: 0, lastUpdate: 0, snapshot: null };
        if (g.serverInfo.version < next) g.serverInfo.version = next;
      }
      advanced.push({ groupKey: gk, version: next });
    }
    this.legacyServerInfoMarginPending = false;
    this.versionRestoreMode = VERSION_RESTORE_TIGHT;
    return advanced;
  }

  /** 记录本次落盘的 serverInfo 基线版本（_flushState 成功后由 room 调用） */
  markServerInfoPersisted(saved) {
    this.serverInfoPersisted.clear();
    const baselines = saved && saved.serverInfoBaselines
      && typeof saved.serverInfoBaselines === 'object'
      ? saved.serverInfoBaselines : null;
    if (baselines) {
      for (const [gk, b] of Object.entries(baselines)) {
        const v = Number(b && b.version);
        if (Number.isInteger(v) && v >= 0 && v <= CONN_VERSION_MAX) {
          this.serverInfoPersisted.set(gk, v);
        }
      }
    } else {
      for (const [gk, b] of this.serverInfoBaselines) {
        const v = Number(b && b.version);
        if (Number.isInteger(v) && v >= 0 && v <= CONN_VERSION_MAX) {
          this.serverInfoPersisted.set(gk, v);
        }
      }
    }
  }

  /** 某组当前 serverInfo 版本是否尚未落盘（推送前需先 _flushState） */
  serverInfoNeedsFlush(groupKey) {
    const g = this.groups.get(groupKey);
    const b = this.serverInfoBaselines.get(groupKey);
    const cur = Math.max(
      g && g.serverInfo ? Number(g.serverInfo.version) || 0 : 0,
      b ? Number(b.version) || 0 : 0
    );
    const persisted = Number(this.serverInfoPersisted.get(groupKey)) || 0;
    return cur > persisted;
  }

  // ---------- 分组 ----------

  ensureGroup(groupKey, networkName) {
    let g = this.groups.get(groupKey);
    if (!g) {
      const base = this.serverInfoBaselines.get(groupKey) || null;
      const baseVersion = base && Number.isFinite(Number(base.version))
        ? Number(base.version) : 0;
      g = {
        peers: new Map(),
        infos: new Map(),
        rawInfos: new Map(),
        infoSource: new Map(), // pid -> 'direct'（自报）| 'transit'（他报）
        infoUpdatedAt: new Map(), // 幽灵防线：pid -> 最后接受该条目的服务端时间
        infoReporters: new Map(), // 幽灵防线：pid -> Set(上报该 transit 条目的在线节点)
        // DO 驱逐/重建后的重连宽限：pid -> graceUntil(ms)。只对恢复出来的
        // 条目生效；在线刷新/接受新版本/到期清理后移除（持久化于 state v9）。
        restoreGrace: new Map(),
        connVersions: new Map(), // 兼容旧状态/测试：仅服务端自身连接行版本
        // 官方语义 conn_map：pid -> {connected:Set<number>, version:number,
        // updatedAt:number, selfReported:boolean}。存设备上报的真实连接行，
        // 转发时原样合并（peer_ospf_route.rs::update_conn_info_one_peer /
        // update_route_table_and_cached_local_conn_bitmap），不再编星形表。
        connMap: new Map(),
        serverConnSig: null,
        // 每目标节点的 foreignNetworkInfos 版本（独立于 session，重连不倒退；
        // 恢复时由 restoreConnVersionHighWater 清空缓存并抬高 highWater）
        foreignVersions: new Map(),
        sessions: new Map(),
        // PeerCenter：digest 缓存 + 脏标——dirty=false 时
        // GetGlobalPeerMap 缓存命中不再重建快照/重算 SHA-256
        peerCenter: { globalPeerMap: new Map(), digest: '0', dirty: false },
        networkName: networkName || networkNameOfKey(groupKey),
        emptySince: Date.now(), // 在线节点归零的时刻（用于空分组自动删除）
        // Step 1：每个客户端网络独立的服务端身份与 RoutePeerInfo 版本状态
        // （官方 foreign_network/mod.rs:101-105 每 entry 独立 instance_id）
        serverIdentity: base && base.instId
          ? {
            instId: { ...base.instId },
            peerRouteId: Long.fromString(String(base.peerRouteId || '0'), true),
          }
          : null,
        // 基线存在而分组被重建时：版本从基线继续，快照置空触发下一次 bump（>基线）
        serverInfo: {
          version: baseVersion,
          lastUpdate: 0,
          snapshot: null,
        },
        routeTableCache: null,
      };
      this.groups.set(groupKey, g);
    } else if (networkName) {
      g.networkName = networkName;
    }
    return g;
  }

  getGroup(groupKey) {
    return this.groups.get(groupKey);
  }

  groupCount() {
    return this.groups.size;
  }

  totalPeers() {
    let n = 0;
    for (const g of this.groups.values()) n += g.peers.size;
    return n;
  }

  // ---------- 成员管理 ----------

  /**
   * 注册已握手 peer。返回被顶替的旧连接（同一 peerId 重连）。
   */
  addPeer(groupKey, peerId, ws) {
    const g = this.ensureGroup(groupKey);
    const old = g.peers.get(peerId);
    g.peers.set(peerId, ws);
    g.emptySince = null; // 分组重新有在线节点，撤销自动删除计时
    if (!old) this.bumpAllConnVersions(groupKey);
    // B6/G7（官方 peer_ospf_route.rs:3402-3416）：重连不删除该节点已有路由/连接
    // 条目，统一由 90s 不可达 / 3660s 死亡老化清理，避免重连风暴造成拓扑抖动。
    this._invalidateRouteTable(g);
    return old && old !== ws ? old : null;
  }

  /**
   * 休眠/恢复路径：重新登记存活连接到分组，但【保留】该节点已有路由条目
   * （addPeer 会清掉重连节点的遗留条目；休眠恢复不是重连，路由不应丢）。
   */
  restorePeer(groupKey, peerId, ws) {
    const g = this.ensureGroup(groupKey);
    const old = g.peers.get(peerId);
    g.peers.set(peerId, ws);
    g.emptySince = null;
    this._invalidateRouteTable(g);
    return old && old !== ws ? old : null;
  }

  /**
   * 移除 peer。返回是否确实移除（触发拓扑变化）。
   */
  removePeer(groupKey, peerId) {
    const g = this.groups.get(groupKey);
    if (!g) return false;
    const removed = g.peers.delete(peerId);
    // B6/G7：断线不立即删除 peer_infos/conn_map（官方由 clear_expired_peer 在
    // 90s 不可达或 3660s 死亡时统一 remove_peers）；只停止该 peer 的同步会话（E12）。
    g.sessions.delete(peerId);
    if (removed) {
      // secure.5（审核 #6）：在线豁免期间 infoUpdatedAt 可能已很旧；断线时刷新
      // 本地接收时间基线，让离线条目按官方 90s 不可达/3660s 死亡重新起算，
      // 避免断线后下一轮清扫立即删除（与 B6/G7 重连保留意图一致）。
      const now = Date.now();
      if (g.infoUpdatedAt.has(peerId)) g.infoUpdatedAt.set(peerId, now);
      const row = g.connMap && g.connMap.get(peerId);
      if (row) row.updatedAt = now;
      this.bumpAllConnVersions(groupKey);
    }
    this._invalidateRouteTable(g);
    if (g.peers.size === 0 && g.emptySince == null) {
      g.emptySince = Date.now(); // 启动空分组自动删除计时（含摘要注册一并解除）
    }
    return removed;
  }

  /** 删除一条路由条目的全部关联状态。reason 用于审计（peer-left/expire/...） */
  _removeInfoEntry(g, pid, reason = 'remove') {
    g.infos.delete(pid);
    if (g.connMap) g.connMap.delete(pid);
    g.rawInfos.delete(pid);
    g.infoSource.delete(pid);
    g.infoUpdatedAt.delete(pid);
    g.infoReporters.delete(pid);
    if (g.restoreGrace) g.restoreGrace.delete(pid);
    this._invalidateRouteTable(g);
    this._emit({ kind: 'route-remove', groupKey: this._keyOfGroup(g), peerId: pid, reason });
  }

  /** 从该分组所有 transit 条目的上报者集合中移除 reporterPid，清理失去来源的条目 */
  _removeReporterFromGroup(g, reporterPid) {
    const removed = [];
    for (const [pid, reporters] of g.infoReporters) {
      if (!reporters.delete(reporterPid)) continue;
      if (reporters.size === 0 && !g.peers.has(pid)) {
        this._removeInfoEntry(g, pid, 'reporter-gone'); // 唯一来源消失（幽灵防线）
        removed.push(pid);
      }
    }
    if (removed.length) {
      // g 恒为 this.groups 的值（_keyOfGroup 必命中；即使未命中，
      // bumpAllConnVersions 对未知 key 也是无操作）
      this.bumpAllConnVersions(this._keyOfGroup(g));
    }
    return removed;
  }

  /** 反查分组 key（线性扫描，仅在清理路径使用） */
  _keyOfGroup(target) {
    for (const [k, g] of this.groups) {
      if (g === target) return k;
    }
    return null;
  }

  getPeer(groupKey, peerId) {
    const g = this.groups.get(groupKey);
    return g ? g.peers.get(peerId) : undefined;
  }

  // ---------- 连接版本（conn bitmap 变更通知） ----------

  bumpAllConnVersions(groupKey) {
    // 官方语义：连接行版本归各设备自己所有，中继无权替别人 bump。
    // 本方法保留给既有调用点（成员变化通知），只推进服务端自身连接行：
    // 清除签名缓存，下次 buildRoutePush 按当前直连集合生成新版本。
    const g = this.getGroup(groupKey);
    if (!g) return;
    g.serverConnSig = null;
    this._serverConnRow(g);
    this._invalidateRouteTable(g);
  }

  /**
   * 接受设备上报的真实连接行（官方 update_conn_info_one_peer 语义）：
   * 仅当上报版本严格大于已存版本才更新；版本号原样保存、原样转发，
   * 中继不改写、不抬高（旧星形表的时间基大版本号会覆盖设备真实行，
   * 是拓扑断流的根源之一）。
   * 官方 update_conn_info_one_peer（peer_ospf_route.rs:1410-1432）：任意发送者
   * 上报的连接行只要 version 严格大于旧值就接受（C2/C3）；connected 集合原样
   * 保存，不自动加入自身/对角（C1）。
   * @param {string} groupKey
   * @param {{peerId:number, version:number, connectedPeerIds:number[]}[]} rows
   * @param {number} reporterPid 上报连接的 peerId（连接级身份）
   * @returns {boolean} 是否有连接行变化（需广播）
   */
  updateConnInfo(groupKey, rows, reporterPid) {
    if (!Array.isArray(rows) || rows.length === 0) return false;
    const g = this.ensureGroup(groupKey);
    if (!g.connMap) g.connMap = new Map();
    const nowMs = Date.now();
    const capRows = this.config.maxRoutesPerGroup;
    const rowList = capRows > 0 ? rows.slice(0, capRows) : rows;
    const roomCap = Number(this.config.maxPeersPerRoom) > 0
      ? Number(this.config.maxPeersPerRoom) : 256;
    const perRowConnectedCap = Math.min(capRows > 0 ? Math.max(capRows, 1024) : 4096,
      Math.max(256, roomCap));
    const maxTotalConnected = Math.max(4096, (capRows > 0 ? capRows : 512) * 16);
    let totalConnected = 0;
    for (const r of g.connMap.values()) totalConnected += r.connected ? r.connected.size : 0;
    let changed = false;
    for (const row of rowList) {
      const pid = Number(row && row.peerId);
      const version = Number(row && row.version);
      if (!Number.isInteger(pid) || pid <= 0 || pid === this.config.serverPeerId) continue;
      if (!Number.isInteger(version) || version < 0 || version > CONN_VERSION_MAX) continue;
      // B8（官方 fill_empty_peer_info，peer_ospf_route.rs:1282-1309,1434-1465）：
      // conn bitmap/list 引用的所有 peer（行自身 + connected）先建 version=0 占位
      // info/conn 行，后续可经 missing 列表向发送方补要详情。
      // F2（审核）：占位条目同样受 maxRoutesPerGroup 约束，且限制单行 connected
      // 处理量，防止单帧绕过条目上限灌爆内存/持久化。
      const connectedCap = capRows > 0 ? Math.max(capRows, 1024) : 4096;
      const rawConnected = row.connectedPeerIds || [];
      const list = rawConnected.slice(0, connectedCap);
      const fillCap = capRows > 0 ? capRows : 0;
      const saturated = () => fillCap > 0 && g.infos.size >= fillCap && g.connMap.size >= fillCap;
      this._fillEmptyPeerInfo(g, pid, nowMs, fillCap);
      if (!saturated()) {
        for (const rawCid of list) {
          const cid = Number(rawCid);
          if (!Number.isInteger(cid) || cid <= 0) continue;
          if (saturated()) break;
          this._fillEmptyPeerInfo(g, cid, nowMs, fillCap);
        }
      }
      const selfReported = pid === reporterPid;
      const existing = g.connMap.get(pid);
      if (existing && version <= existing.version) continue; // 官方：严格大于才接受
      if (!existing && capRows > 0 && g.connMap.size >= capRows) continue;
      const baseTotal = totalConnected - (existing && existing.connected ? existing.connected.size : 0);
      const budget = Math.max(0, maxTotalConnected - baseTotal);
      const connectedLimit = Math.min(list.length, perRowConnectedCap, budget);
      const connected = new Set();
      for (const raw of list.slice(0, connectedLimit)) {
        const cid = Number(raw);
        if (Number.isInteger(cid) && cid > 0) connected.add(cid);
      }
      g.connMap.set(pid, {
        connected,
        version,
        updatedAt: Date.now(),
        selfReported,
      });
      if (g.restoreGrace) g.restoreGrace.delete(pid);
      changed = true;
      totalConnected = baseTotal + connected.size;
      this._invalidateRouteTable(g);
    }
    return changed;
  }

  /** 官方 fill_empty_peer_info（peer_ospf_route.rs:1282-1309）：补 version=0 占位 */
  _fillEmptyPeerInfo(g, pid, nowMs = Date.now(), cap = 0) {
    if (!Number.isInteger(pid) || pid <= 0 || pid === this.config.serverPeerId) return;
    if (!g.connMap) g.connMap = new Map();
    if (!g.infos.has(pid)) {
      if (cap > 0 && g.infos.size >= cap) return;
      g.infos.set(pid, {
        peerId: pid,
        cost: 0,
        version: 0,
        lastUpdate: tsFromMs(nowMs),
        easytierVersion: '',
        networkLength: 24,
        peerRouteId: Long.fromNumber(0, true),
        groups: [],
      });
      g.infoSource.set(pid, 'transit');
      g.infoUpdatedAt.set(pid, nowMs);
      if (g.restoreGrace) g.restoreGrace.delete(pid);
    }
    if (!g.connMap.has(pid)) {
      if (cap > 0 && g.connMap.size >= cap) return;
      g.connMap.set(pid, {
        connected: new Set(),
        version: 0,
        updatedAt: nowMs,
        selfReported: false,
        placeholder: true,
      });
      this._invalidateRouteTable(g);
    }
  }

  /** 服务端自身连接行：只标真实直连的 peer；集合变化才推进版本。 */
  _serverConnRow(g) {
    // C1（官方 update_my_conn_info / build_conn_bitmap）：连接行只含真实直连
    // peers，不自动加入自身（对角线）
    const connected = new Set(g.peers.keys());
    const sig = Array.from(connected).sort((a, b) => a - b).join(',');
    if (g.serverConnSig !== sig) {
      g.serverConnSig = sig;
      // 服务端行版本用持久化高水位单调推进，保证 DO 休眠/恢复后
      // 客户端不因版本倒退忽略新行（仅服务端一行，不污染设备行）。
      const v = this._nextConnVersion(g.connVersions.get(this.config.serverPeerId));
      g.connVersions.set(this.config.serverPeerId, v);
    }
    return { connected, version: g.connVersions.get(this.config.serverPeerId) };
  }

  /** 平台告警（无回调时为无操作，保持纯逻辑可测性） */
  _warnVersion(msg) {
    if (typeof this.onWarn === 'function') {
      try { this.onWarn(msg); } catch { /* 日志失败不影响协议 */ }
    }
  }

  /** uint32 接近上限时记一次日志（避免刷屏） */
  _noteVersionHighWater() {
    const hw = this.connVersionHighWater || 0;
    if (hw >= CONN_VERSION_MAX) {
      if (!this._versionSaturationWarned) {
        this._versionSaturationWarned = true;
        this._warnVersion(
          `conn version highWater saturated at uint32 max (${CONN_VERSION_MAX}); ` +
          'versions are pinned and will no longer advance (never wrap to 0)'
        );
      }
      return;
    }
    if (hw >= CONN_VERSION_WARN_THRESHOLD && !this._versionOverflowWarned) {
      this._versionOverflowWarned = true;
      this._warnVersion(
        `conn version highWater approaching uint32 max: highWater=${hw} ` +
        `remaining=${CONN_VERSION_MAX - hw}`
      );
    }
  }

  /**
   * 时间基：2026-01-01T00:00:00Z 起的 Unix 秒（uint32 下约 136 年不溢出）。
   * 时钟早于 BASE 返回 0；超过 uint32 上限时记录告警并钳制。
   */
  _connVersionTimeFloor(nowMs = Date.now()) {
    const sec = Math.floor(nowMs / 1000) - CONN_VERSION_BASE_SEC;
    if (!Number.isFinite(sec) || sec <= 0) return 0;
    if (sec > CONN_VERSION_MAX) {
      this._warnVersion(
        `conn version time base overflow: nowSec-BASE=${sec} > uint32 max; ` +
        `clamping to ${CONN_VERSION_MAX}`
      );
      return CONN_VERSION_MAX;
    }
    return Math.floor(sec);
  }

  /**
   * DO 启动/恢复路径：在已持久化 highWater（已由 loadPersisted 读回）之上
   * 额外加上 CONN_VERSION_RESTORE_MARGIN（> 允许未落盘窗口），并清空各分组
   * 的连接行/foreign 版本缓存。调用方须在任何 route push 之前把新 highWater
   * 持久化（room._init / _devForceRehydrate 已先 _flushState）。
   */
  restoreConnVersionHighWater() {
    const floor = this._connVersionTimeFloor();
    const stored = Number.isInteger(this.connVersionHighWater) ? this.connVersionHighWater : 0;
    const base = Math.max(stored, floor);
    const legacy = this.versionRestoreMode !== VERSION_RESTORE_TIGHT;
    let next = base;
    if (legacy && base > 0) {
      // 旧状态首次恢复：加一次余量，覆盖旧代码可能已发出但未落盘窗口内的版本
      next = base + CONN_VERSION_RESTORE_MARGIN;
      if (next > CONN_VERSION_MAX) {
        this._warnVersion(
          `conn version restore margin saturated: base=${base} + ` +
          `margin=${CONN_VERSION_RESTORE_MARGIN} > uint32 max`
        );
        next = CONN_VERSION_MAX;
      }
    }
    if (legacy) this.legacyServerInfoMarginPending = true;
    this.versionRestoreMode = VERSION_RESTORE_TIGHT;
    this.connVersionHighWater = Math.max(stored, next);
    this._noteVersionHighWater();
    for (const g of this.groups.values()) {
      g.connVersions.clear();
      if (g.foreignVersions) g.foreignVersions.clear();
    }
    return this.connVersionHighWater;
  }

  /**
   * 生成严格递增的 uint32 版本号：
   *   next = max(prev + 1, highWater + 1, nowSec - BASE)
   * 接近/达到 0xffffffff 时记日志并钳制在 max：保持不倒退，绝不回绕到 0
   * （饱和后同一版本号重复，老客户端会忽略；这是 136 年后的极端退化，
   * 远好于回绕导致所有连接行被判为旧版本）。
   */
  _nextConnVersion(prev) {
    const prevNext = Number.isFinite(prev) && prev >= 0 ? prev + 1 : 0;
    const highNext = (this.connVersionHighWater || 0) + 1;
    const floor = this._connVersionTimeFloor();
    let next = Math.max(prevNext, highNext, floor);
    if (next > CONN_VERSION_MAX) {
      this._warnVersion(
        `conn version uint32 overflow (prev=${prev ?? 'null'} ` +
        `highWater=${this.connVersionHighWater} timeFloor=${floor}); ` +
        `pinning at ${CONN_VERSION_MAX} without wrapping backwards`
      );
      next = CONN_VERSION_MAX;
    }
    this.connVersionHighWater = Math.max(this.connVersionHighWater || 0, next);
    this._noteVersionHighWater();
    return next;
  }

  /** 读取/懒初始化某 peer 的当前连接行版本（用于未 bump 的首次全量推送） */
  _connVersionFor(g, peerId) {
    let v = g.connVersions.get(peerId);
    if (v == null || !Number.isInteger(v) || v < 1 || v > CONN_VERSION_MAX) {
      v = this._nextConnVersion(null);
      g.connVersions.set(peerId, v);
    }
    return v;
  }

  /** 下一 foreignNetworkInfos 版本（按目标节点维护，跨 session 重建不倒退） */
  _nextForeignVersion(g, targetPeerId) {
    const prev = g.foreignVersions ? g.foreignVersions.get(targetPeerId) : undefined;
    const next = this._nextConnVersion(prev);
    if (!g.foreignVersions) g.foreignVersions = new Map();
    g.foreignVersions.set(targetPeerId, next);
    return next;
  }

  /** 一次 buildRoutePush 最多可能新生成多少个版本号（连接行 + foreign） */
  connVersionPushEstimate(groupKey) {
    const g = this.groups.get(groupKey);
    if (!g) return 3;
    return g.peers.size + g.infos.size + 3;
  }

  /**
   * 推送前是否需要先落盘：保证「已发送版本 ≤ 已持久化 highWater + 窗口」。
   * 只要未落盘增量加上本次推送最坏新增量会超过窗口，就返回 true。
   */
  connVersionNeedsFlushBeforePush(extra = 0) {
    const persisted = Number.isInteger(this.connVersionPersistedHighWater)
      ? this.connVersionPersistedHighWater : 0;
    const high = Number.isInteger(this.connVersionHighWater) ? this.connVersionHighWater : 0;
    const delta = high - persisted;
    if (delta <= 0) return false;
    return delta + Math.max(0, Number(extra) || 0) > CONN_VERSION_PERSIST_WINDOW;
  }

  /** _flushState 成功落盘后调用：推进已知的已持久化 highWater 水位 */
  markConnVersionPersisted(highWater) {
    const hw = Number(highWater);
    if (!Number.isInteger(hw) || hw < 0 || hw > CONN_VERSION_MAX) return;
    this.connVersionPersistedHighWater = Math.max(
      Number.isInteger(this.connVersionPersistedHighWater)
        ? this.connVersionPersistedHighWater : 0,
      hw
    );
  }

  // ---------- peer 信息 ----------

  /**
   * 更新 peer 的 RoutePeerInfo（对象 + 原始字节同时保存）。
   * @param {string} groupKey
   * @param {object} info 已解码的 RoutePeerInfo
   * @param {Uint8Array|null} rawBytes 该条信息的原始 wire 字节（未知字段保留）
   * @param {'direct'|'transit'} source direct=该 peer 本人上报；transit=其他 peer 转述
   * @param {number|null} reporterPid 上报者 peerId（transit 时用于追踪来源）
   * @param {{deferBump?:boolean, deferEmit?:boolean}|null} [opts]
   *   批量处理路径（SyncRouteInfo 单帧多条目）使用：deferBump 把
   *   bumpAllConnVersions 上提为每帧一次（逐条调用为 O(n²)）；
   *   deferEmit 把 route-add 事件上提给调用方按帧聚合。两者缺省时行为不变。
   * @returns {{isNew:boolean, changed:boolean, rejected:boolean, oversized?:boolean, capped?:boolean}}
   */
  updatePeerInfo(groupKey, info, rawBytes = null, source = 'direct', reporterPid = null, opts = null) {
    if (!info || typeof info.peerId !== 'number') {
      return { isNew: false, changed: false, rejected: false };
    }
    const pid = info.peerId;
    if (pid === this.config.serverPeerId) return { isNew: false, changed: false, rejected: false };
    const g = this.ensureGroup(groupKey);
    const now = Date.now();

    // 单条条目体积上限：巨型条目（如超长 hostname）会同时膨胀内存状态、
    // 出站全量推送与落盘负载。超出丢弃该条（官方典型条目 ~100-300B，
    // 上限 768B 留 3× 余量）。
    const capBytes = this.config.maxRouteInfoBytes;
    if (capBytes > 0) {
      const oversize = (rawBytes != null && rawBytes.length > capBytes)
        || (info.hostname != null && String(info.hostname).length > capBytes);
      if (oversize) return { isNew: false, changed: false, rejected: true, oversized: true };
    }
    // 分组条目总量上限：transit/幽灵条目的总量闸门，同时
    // 是出站全量推送的体积上界。新增条目超限拒绝，已有条目的刷新不受影响。
    const capCount = this.config.maxRoutesPerGroup;
    const existing = g.infos.get(pid);
    if (capCount > 0 && !existing) {
      if (g.infos.size >= capCount) {
        return { isNew: false, changed: false, rejected: true, capped: true };
      }
    }
    // 官方 update_peer_infos（peer_ospf_route.rs:1363-1408）：
    // 发送者身份不限制，任意 peer 上报的 RoutePeerInfo 只要 version 严格大于旧值
    // 就接受（B3/K2，不再拒绝 transit 覆盖在线/直连成员）；不接受等版本/旧版本
    // 刷新 infoUpdatedAt（B1/B12），不再按 peer_route_id 或 direct/transit 无条件
    // 覆盖（B2/B4/K2）。只有 source 记录用于审计与展示。
    if (!existing) {
      g.infos.set(pid, info);
      g.infoSource.set(pid, source);
      g.infoUpdatedAt.set(pid, now);
      if (g.restoreGrace) g.restoreGrace.delete(pid);
      if (rawBytes) g.rawInfos.set(pid, rawBytes);
      if (source === 'transit') {
        g.infoReporters.set(pid, reporterPid != null ? new Set([reporterPid]) : new Set());
      }
      this._invalidateRouteTable(g);
      // 批量路径（deferBump/deferEmit）由调用方每帧统一 bump / 按帧聚合 emit
      if (!(opts && opts.deferBump)) this.bumpAllConnVersions(groupKey);
      if (!(opts && opts.deferEmit)) {
        this._emit({ kind: 'route-add', groupKey, peerId: pid, source });
      }
      return { isNew: true, changed: true, rejected: false };
    }

    const existingVer = Number(existing.version) || 0;
    const incomingVer = Number(info.version) || 0;
    if (incomingVer > existingVer) {
      g.infos.set(pid, info);
      g.infoSource.set(pid, source);
      g.infoUpdatedAt.set(pid, now);
      if (g.restoreGrace) g.restoreGrace.delete(pid);
      if (source === 'transit') {
        let reporters = g.infoReporters.get(pid);
        if (!reporters) {
          reporters = new Set();
          g.infoReporters.set(pid, reporters);
        }
        if (reporterPid != null) reporters.add(reporterPid);
      } else {
        g.infoReporters.delete(pid);
      }
      if (rawBytes) {
        g.rawInfos.set(pid, rawBytes);
      } else {
        g.rawInfos.delete(pid); // 无法保留原始字节时退回对象路径
      }
      this._invalidateRouteTable(g);
      return { isNew: false, changed: true, rejected: false };
    }
    return { isNew: false, changed: false, rejected: false, stale: true };
  }

  /**
   * 官方 check_duplicate_peer_id（peer_ospf_route.rs:1329-1361）：
   * - 收到自称本端（server）peer id、route_id 不同且版本更高 → DuplicatePeerId；
   * - 对端（逻辑源）自报自身条目 route_id 与本地已有不同且版本更低 → DuplicatePeerId。
   * 中继作为 public server 不 panic，返回错误码由响应带回（F3/B5）。
   */
  checkDuplicatePeerId(groupKey, sourcePeerId, info) {
    if (!info || typeof info.peerId !== 'number') return null;
    const g = this.ensureGroup(groupKey);
    const pid = info.peerId;
    const incomingVer = Number(info.version) || 0;
    const incomingRid = longToString(info.peerRouteId);
    if (pid === this.config.serverPeerId) {
      const id = this.ensureGroupServerIdentity(g);
      const currentVersion = g.serverInfo ? Number(g.serverInfo.version) || 0 : 0;
      if (incomingRid !== longToString(id.peerRouteId) && incomingVer > currentVersion) {
        return 'duplicate';
      }
      return null;
    }
    if (pid === sourcePeerId) {
      const existing = g.infos.get(pid);
      if (!existing) return null;
      const existingRid = longToString(existing.peerRouteId);
      const existingVer = Number(existing.version) || 0;
      if (incomingRid !== existingRid && incomingVer < existingVer) return 'duplicate';
    }
    return null;
  }

  /**
   * 官方 collect_missing_peer_ids（peer_ospf_route.rs:2972-3035）：
   * 基于接受的 conn_info 收集引用到的 peer id，报告本地缺失（无记录或 version=0）
   * 的 peer_info / conn 行。session.missingPeerIds 作为跨请求闩锁保留直到补齐。
   */
  collectMissingPeerIds(groupKey, session, connRows) {
    const g = this.ensureGroup(groupKey);
    const missing = session.missingPeerIds;
    for (const row of connRows || []) {
      if (!row) continue;
      if (Number.isInteger(row.peerId)) missing.add(Number(row.peerId));
      for (const cid of row.connectedPeerIds || []) {
        if (Number.isInteger(cid)) missing.add(Number(cid));
      }
    }
    if (missing.size === 0) return { missingPeerIds: [], missingConnPeerIds: [] };
    const missingPeerIds = [];
    const missingConnPeerIds = [];
    for (const pid of Array.from(missing)) {
      if (pid === this.config.serverPeerId) { missing.delete(pid); continue; }
      const info = g.infos.get(pid);
      const conn = g.connMap ? g.connMap.get(pid) : null;
      if (!info && !conn) { missing.delete(pid); continue; }
      const missingInfo = !info || (Number(info.version) || 0) === 0;
      const missingConn = !conn || (Number(conn.version) || 0) === 0;
      if (missingInfo) missingPeerIds.push(pid);
      if (missingConn) missingConnPeerIds.push(pid);
      if (!missingInfo && !missingConn) missing.delete(pid);
    }
    return { missingPeerIds, missingConnPeerIds };
  }

  // ---------- 路由条目老化（幽灵清除，官方 clear_expired_peer 语义） ----------

  /**
   * PeerCenter 可达判定：任一新鲜上报将 pid 列为其直连节点则视为可达。
   * （等价官方 topology_peer_reachable —— 本中继以 PeerCenter 直连表为拓扑）
   */
  _peerCenterReachable(g, pid, now) {
    for (const e of g.peerCenter.globalPeerMap.values()) {
      if (now - (e.lastSeen || 0) > PEER_CENTER_TTL_MS) continue;
      if (e.directPeers && Object.prototype.hasOwnProperty.call(e.directPeers, pid)) return true;
    }
    return false;
  }

  /**
   * 在线设备 RoutePeerInfo 持久化时间基线刷新（既有 alarm / DO init 顺带调用，
   * 不新增定时唤醒，R2）。
   * 不变量：只要一台设备在过期线之内有过在线连接（含 DO 驱逐前），其条目在
   * storage 里的 updated 就不会陈旧到被 90s/3660s 层删掉——在线（已认证活连接
   * g.peers）期间每次 alarm 顺带把其 RoutePeerInfo 接收时间与连接行时间刷新为
   * now 并标脏落盘；同时清除其恢复宽限（已重连上线）。
   * 经在线设备可达的 transit 条目（如只连 B、B 直连中继的 A）同样属于「在线」：
   * 从 g.peers 出发沿在线节点的 connMap 行（OSPF 拓扑边）做 BFS 得
   * `_onlineReachablePids`，其基线一并刷新——否则 transit 设备自己的周期 bump
   * 被跳过时会在 3660s（加速时钟 366s）死亡层被无条件删除（T9-fast 复现的
   * 同类形态；官方活跃 transit 条目同样靠周期刷新保鲜）。
   * 语义说明（自审 #6）：刷新的是接收方本地时间（官方 peer_ospf_route.rs:1390-1402
   * 同义），不改任何 version；buildRoutePush 的 lastSyncSuccAt 游标因此对这些
   * 在线条目不再早退，而是交给 checkSavedPeerInfo 判定（已确认版本不重发，
   * dst_saved 丢失/过期时补发是期望行为；saved 的 touch 随之持续刷新）。
   * @returns {boolean} 是否有状态变化（调用方需落盘）
   */
  refreshOnlinePeerBaselines(now = Date.now()) {
    const minInterval = Number.isFinite(this.config.onlineBaselineRefreshMs)
      && this.config.onlineBaselineRefreshMs >= 0
      ? this.config.onlineBaselineRefreshMs : ONLINE_PEER_BASELINE_REFRESH_MS;
    let changed = false;
    for (const g of this.groups.values()) {
      if (!g.peers || g.peers.size === 0) continue;
      for (const pid of this._onlineReachablePids(g)) {
        if (g.restoreGrace && g.restoreGrace.delete(pid)) changed = true;
        if (g.infos.has(pid)) {
          const prev = g.infoUpdatedAt.get(pid) ?? 0;
          if (now - prev >= minInterval) {
            g.infoUpdatedAt.set(pid, now);
            changed = true;
          }
        }
        const row = g.connMap && g.connMap.get(pid);
        if (row) {
          const prev = Number(row.updatedAt) || 0;
          if (now - prev >= minInterval) {
            row.updatedAt = now;
            changed = true;
          }
        }
      }
    }
    return changed;
  }

  /**
   * 「在线可达」集合：在线直连设备（g.peers）∪ 从它们出发沿 connMap 行
   * （connected 边）可达的真实成员（version>0 的 RoutePeerInfo）。
   * 只沿在线节点/可达节点的连接行 BFS（不通过已离线节点的陈旧行扩展），
   * 上限 4096 步防超大图；返回 Set<pid>。
   */
  _onlineReachablePids(g) {
    const targets = new Set(g.peers.keys());
    if (!g.connMap || g.connMap.size === 0) return targets;
    let frontier = Array.from(targets);
    let steps = 0;
    while (frontier.length > 0 && steps < 4096) {
      const next = [];
      for (const pid of frontier) {
        if (++steps > 4096) break;
        const row = g.connMap.get(pid);
        if (!row) continue;
        for (const cid of row.connected || []) {
          if (cid === this.config.serverPeerId || targets.has(cid)) continue;
          const info = g.infos.get(cid);
          if (!info || !(Number(info.version) > 0)) continue;
          targets.add(cid);
          next.push(cid);
        }
      }
      frontier = next;
    }
    return targets;
  }

  /**
   * 路由条目老化清理（由 alarm 周期调用）：
   * - 死亡层：条目超过 routeInfoTtlMs 未被刷新 → 无条件删除；
   * - 不可达层：条目超过 routeInfoUnreachableMs 未刷新、节点未连接且
   *   PeerCenter 无新鲜可达记录 → 删除。
   * 活跃节点（含经其他在线节点 P2P 可达的 transit 条目）会周期性刷新
   * （官方 UPDATE_PEER_INFO_PERIOD=3600s 强制 version+1），因此不受影响。
   * @returns {{groupKey:string, removed:number[]}[]} 被清理的条目（供上层广播）
   */
  cleanupExpiredRouteInfos(now = Date.now()) {
    const out = [];
    for (const [gk, g] of this.groups) {
      const removed = [];
      // secure.5（REPORT §13）：在线（已认证活连接，g.peers）设备的 RoutePeerInfo
      // 不得因中继自身清 session/本地时间判断而被判过期删除；离线条目的 3660s
      // 死亡层/90s 不可达层仍以「接收方本地最后接受该版本的时间」infoUpdatedAt 计
      // （官方 peer_ospf_route.rs:1390-1402,3402-3416；在线设备会由周期 bump 刷新）。
      // B7：不可达判定改用 OSPF 拓扑可达性（peer_ospf_route.rs:265-267）。
      const topo = this.buildTopology(g);
      for (const pid of g.infos.keys()) {
        if (g.peers.has(pid)) continue;
        // DO 驱逐/重建后的重连宽限期：恢复出来的条目在宽限内不跑死亡层与
        // 不可达层（gt 见 constants ROUTE_INFO_RESTORE_GRACE_MS）；到期后
        // 清除宽限并按正常 90s/3660s 清理，真下线设备不会永不清理。
        const graceUntil = g.restoreGrace ? g.restoreGrace.get(pid) : undefined;
        if (graceUntil !== undefined) {
          if (now < graceUntil) continue;
          g.restoreGrace.delete(pid);
        }
        const age = now - (g.infoUpdatedAt.get(pid) ?? now);
        if (age > this.config.routeInfoTtlMs) {
          removed.push(pid);
          continue;
        }
        if (age > this.config.routeInfoUnreachableMs && !topo.reachable.has(pid)) {
          removed.push(pid);
        }
      }
      // C11：只在 connMap 出现、无 info 的遗留行同样纳入老化清理
      const removedConn = [];
      if (g.connMap) {
        for (const [pid, row] of g.connMap) {
          if (g.infos.has(pid)) continue;
          if (g.peers.has(pid)) continue;
          const graceUntil = g.restoreGrace ? g.restoreGrace.get(pid) : undefined;
          if (graceUntil !== undefined) {
            if (now < graceUntil) continue;
            g.restoreGrace.delete(pid);
          }
          const age = now - (row.updatedAt ?? now);
          if (age > this.config.routeInfoTtlMs
              || (age > this.config.routeInfoUnreachableMs && !topo.reachable.has(pid))) {
            removedConn.push(pid);
          }
        }
      }
      if (removed.length) {
        for (const pid of removed) this._removeInfoEntry(g, pid, 'expire');
      }
      for (const pid of removedConn) {
        if (g.connMap) g.connMap.delete(pid);
        g.rawInfos.delete(pid);
      }
      if (removed.length || removedConn.length) {
        this.bumpAllConnVersions(gk);
        out.push({ groupKey: gk, removed: [...removed, ...removedConn] });
      }
    }
    return out;
  }

  /**
   * 空分组自动删除：在线节点归零持续超过宽限期的分组整组删除
   * （含路由条目与摘要注册，返回删除明细供上层落盘）。
   * 同时清理无对应分组的孤儿摘要注册项（分组已删而注册残留的场景）。
   * @param {number} graceMs 宽限期（<=0 关闭该功能）
   */
  autoDeleteEmptyGroups(graceMs, now = Date.now()) {
    if (!(graceMs > 0)) return [];
    const deleted = [];
    for (const [gk, g] of Array.from(this.groups)) {
      if (g.peers.size > 0) continue;
      const since = g.emptySince ?? now;
      if (now - since >= graceMs) {
        const info = this.clearGroup(gk);
        deleted.push({ groupKey: gk, networkName: info.networkName, routeInfos: 0 });
      }
    }
    // 孤儿摘要注册：只处理孤儿注册项（组分已被删但注册项残留）——仍存在的
    // 空分组由上方宽限期删除接管（clearGroup 会连同其注册项一并解除）
    for (const [name, digest] of Array.from(this.digestRegistry)) {
      const g = this.groups.get(`${name}:${digest}`);
      if (!g) {
        this.digestRegistry.delete(name);
      }
    }
    return deleted;
  }

  // ---------- 路由同步会话 ----------

  getSession(groupKey, peerId, create = false) {
    this._maybeCleanSessions();
    const g = this.ensureGroup(groupKey);
    let s = g.sessions.get(peerId);
    if (!s && create) {
      s = this._newSession(peerId, groupKey, g);
      g.sessions.set(peerId, s);
    }
    if (s) s.lastTouch = Date.now();
    return s;
  }

  /** 新建 per-peer 路由同步会话状态（对齐官方 SyncRouteSession 字段，
   *  peer_ospf_route.rs:1989-2030；只保留内存态，会话角色随重连重建） */
  /** 稳定的 64 位无符号路由同步会话 id（只依赖 groupKey/peerId/服务端固定 id，
   * 不依赖 loadPersisted 前后的 identity，DO 沉睡重建保持一致）。 */
  routeSessionIdFor(groupKey, peerId) {
    const txt = `${groupKey || ''}|${this.config.serverPeerId}|${peerId}`;
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < txt.length; i++) {
      const c = txt.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ c, 0x85ebca6b) >>> 0;
    }
    if (h1 === 0 && h2 === 0) h1 = 1;
    return Long.fromBits(h1 >>> 0, h2 >>> 0, true);
  }

  _newSession(peerId, groupKey = '', g = null) {
    const now = Date.now();
    // 会话 id 归 per-peer 会话所有（官方 SyncRouteSession:2050 节点级 id），
    // 不绑定到某条 ws 连接。DO 休眠唤醒会丢内存 session，但客户端仍持有
    // dst_session_id：若每次重建都换随机 id，官方客户端 admit_inbound_locked
    // (:2232-2253) 收到新 session_id 的非 initiator 推送会返回 Stopped，
    // 导致 3660s 后客户端把中继从 synced_route_info 删除（线上 10:55 事故）。
    return {
      peerId,
      mySessionId: this.routeSessionIdFor(groupKey, peerId),
      dstSessionId: null, // 对端会话 id（十进制字符串；null 等价官方 0）
      weAreInitiator: false,
      dstIsInitiator: false,
      stateRevision: 0,
      lastContact: now,
      lastTouch: now,
      lastInitiatorSyncAt: 0,
      lastSyncSuccAt: null,
      lastCleanAt: now,
      // dst_saved_*：VersionAndTouchTime（60s 未 touch 过期，E8）
      savedPeerInfo: new Map(),
      savedConn: new Map(),
      savedForeign: new Map(),
      // 不可达/缺失待补发队列（E11）
      unreachablePeerInfo: new Map(),
      unreachableConn: new Map(),
      // 因 saved 过期而需绕过 last_sync_succ_timestamp 游标的 peer（E8+E13）
      expiredPeerInfo: new Set(),
      expiredConn: new Set(),
      // 连接表引用但本地缺数据的 peer（F6）
      missingPeerIds: new Set(),
      // 在途出站 RPC 事务（F8/E10；单一在途，响应/超时重试后释放）
      pendingTxn: null,
      needSyncInitiatorInfo: false,
      needSyncAttempts: 0,
      lastNeedSyncAt: 0,
      // 兼容 Step 7 前保留的 foreign 签名去重
      lastForeignSig: null,
    };
  }

  /**
   * 官方 update_remote_state_locked（peer_ospf_route.rs:2203-2227）：
   * session_id 变化清空 dst_saved / 待补发 / missing；角色变化更新状态；
   * 两者任一变化递增 state_revision。
   */
  updateRemoteState(session, sessionIdStr, isInitiator) {
    const sid = sessionIdStr == null ? null : String(sessionIdStr);
    const sessionIdChanged = sid !== session.dstSessionId;
    const initiatorChanged = !!isInitiator !== session.dstIsInitiator;
    if (sessionIdChanged) {
      session.dstSessionId = sid;
      session.savedPeerInfo.clear();
      session.savedConn.clear();
      session.savedForeign.clear();
      session.unreachablePeerInfo.clear();
      session.unreachableConn.clear();
      session.expiredPeerInfo.clear();
      session.expiredConn.clear();
      session.missingPeerIds.clear();
      session.lastSyncSuccAt = null;
      session.pendingTxn = null;
    }
    if (initiatorChanged) session.dstIsInitiator = !!isInitiator;
    if (sessionIdChanged || initiatorChanged) session.stateRevision += 1;
    return { sessionIdChanged, initiatorChanged };
  }

  /** 官方 admit_inbound_locked（peer_ospf_route.rs:2232-2253） */
  admitInbound(session, sessionIdStr, isInitiator) {
    const current = session.dstSessionId;
    const sid = sessionIdStr == null ? null : String(sessionIdStr);
    if (sid === current && current != null) {
      this.updateRemoteState(session, sid, isInitiator);
      return true;
    }
    if ((current == null || current === '0') && !isInitiator && session.weAreInitiator) {
      this.updateRemoteState(session, sid, false);
      return true;
    }
    if (!isInitiator || session.dstIsInitiator) return false;
    this.updateRemoteState(session, sid, true);
    return true;
  }

  /** 官方 clear_dst_initiator_if_session_unchanged_locked（:2272-2282） */
  clearDstInitiatorIfSessionUnchanged(session, expectedDstSessionId) {
    if (session.dstSessionId !== expectedDstSessionId) return false;
    this.updateRemoteState(session, expectedDstSessionId, false);
    return true;
  }

  /** 官方 response 错误处理：Stopped 且我方非 initiator 时清对端 initiator 角色 */
  handleRouteResponseError(session, pending, errorCode) {
    if (errorCode === 1) { // SyncRouteInfoError.Stopped
      if (pending && !pending.isInitiator) {
        this.clearDstInitiatorIfSessionUnchanged(session, pending.expectedDstSessionId);
      }
      return 'stopped';
    }
    if (errorCode === 0) { // DuplicatePeerId（public server 容错，不 panic）
      return 'duplicate';
    }
    session.needSyncInitiatorInfo = true;
    return 'error';
  }

  // ----- dst_saved（VersionAndTouchTime，60s 过期） -----

  _savedSet(map, key, version, nowMs) {
    const v = Number(version) || 0;
    const old = map.get(key);
    if (!old) {
      map.set(key, { version: v, touchAt: nowMs });
    } else {
      if (v > old.version) old.version = v;
      old.touchAt = nowMs;
    }
  }

  _savedTouch(map, key, nowMs) {
    const e = map.get(key);
    if (e) e.touchAt = nowMs;
    return e;
  }

  checkSavedPeerInfo(session, peerId, version, nowMs) {
    if (!version || peerId === session.peerId) return true;
    const e = this._savedTouch(session.savedPeerInfo, peerId, nowMs);
    return !!e && e.version >= version;
  }

  checkSavedConn(session, peerId, version, nowMs) {
    if (!version || peerId === session.peerId) return true;
    const e = this._savedTouch(session.savedConn, peerId, nowMs);
    return !!e && e.version >= version;
  }

  checkSavedForeign(session, key, version, nowMs) {
    if (!version) return true;
    const e = this._savedTouch(session.savedForeign, key, nowMs);
    return !!e && e.version >= version;
  }

  /** 收到对端请求：对端已持有请求中数据的版本（E9，官方 :4158,4169,4186） */
  updateDstSavedFromRequest(session, peerInfos, connRows, foreignInfos, fromPeerId, nowMs) {
    for (const info of peerInfos || []) {
      if (!info || typeof info.peerId !== 'number' || info.peerId === fromPeerId) continue;
      this._savedSet(session.savedPeerInfo, info.peerId, Number(info.version) || 0, nowMs);
    }
    for (const row of connRows || []) {
      if (!row || row.peerId === fromPeerId || row.peerId === this.config.serverPeerId) continue;
      this._savedSet(session.savedConn, row.peerId, Number(row.version) || 0, nowMs);
    }
    const infos = foreignInfos && Array.isArray(foreignInfos.infos) ? foreignInfos.infos : [];
    for (const it of infos) {
      if (!it || !it.key || !it.value) continue;
      if (Number(it.key.peerId) === fromPeerId) continue;
      const key = `${Number(it.key.peerId)}:${String(it.key.networkName || '')}`;
      this._savedSet(session.savedForeign, key, Number(it.value.version) || 0, nowMs);
    }
  }

  /** 官方 clean_dst_saved_map（:2308-2320）：60s 未 touch 的条目过期重发 */
  cleanDstSavedMap(session, nowMs) {
    for (const [pid, e] of session.savedPeerInfo) {
      if (nowMs - e.touchAt > DST_SAVED_TOUCH_MS) {
        session.savedPeerInfo.delete(pid);
        session.expiredPeerInfo.add(pid);
      }
    }
    for (const [pid, e] of session.savedConn) {
      if (nowMs - e.touchAt > DST_SAVED_TOUCH_MS) {
        session.savedConn.delete(pid);
        session.expiredConn.add(pid);
      }
    }
    for (const [k, e] of session.savedForeign) {
      if (nowMs - e.touchAt > DST_SAVED_TOUCH_MS) session.savedForeign.delete(k);
    }
    session.lastCleanAt = nowMs;
  }

  // ----- 在途事务 / 重试（F8/E10/E6；REVIEW R2：上限 3 次、仅待确认时） -----

  recordPendingPush(groupKey, peerId, txnId, rpcBytes, built, nowMs = Date.now()) {
    const session = this.getSession(groupKey, peerId, true);
    session.pendingTxn = {
      txnId: String(txnId),
      rpcBytes,
      createdAt: nowMs,
      lastAttemptAt: nowMs,
      attempts: 1,
      sent: built.sent || { peerInfos: [], connRows: [], foreign: [] },
      isInitiator: !!built.isInitiator,
      expectedDstSessionId: session.dstSessionId,
      cursorAt: nowMs,
      stateRevision: session.stateRevision,
      snapshotIsInitiator: session.weAreInitiator,
    };
    if (built && built.isInitiator) session.lastInitiatorSyncAt = nowMs;
    session.needSyncInitiatorInfo = false;
    return session.pendingTxn;
  }

  /** 成功响应：提交 dst_saved、推进 last_sync_succ_timestamp、处理 missing（F5/F6） */
  commitPendingPush(groupKey, peerId, txnId, resp, nowMs = Date.now()) {
    const g = this.groups.get(groupKey);
    const session = g ? g.sessions.get(peerId) : null;
    const result = { committed: false, needResend: false };
    if (!session || !session.pendingTxn) return result;
    if (String(session.pendingTxn.txnId) !== String(txnId)) return result;
    const pending = session.pendingTxn;
    session.pendingTxn = null;
    const sent = pending.sent || { peerInfos: [], connRows: [], foreign: [] };
    for (const it of sent.peerInfos || []) {
      if (!it || it.peerId === peerId) continue;
      this._savedSet(session.savedPeerInfo, it.peerId, it.version, nowMs);
      session.expiredPeerInfo.delete(it.peerId);
      const pendingVer = session.unreachablePeerInfo.get(it.peerId);
      if (pendingVer != null && (Number(it.version) || 0) >= pendingVer) {
        session.unreachablePeerInfo.delete(it.peerId);
      }
      session.missingPeerIds.delete(it.peerId);
    }
    for (const it of sent.connRows || []) {
      if (!it || it.peerId === peerId) continue;
      this._savedSet(session.savedConn, it.peerId, it.version, nowMs);
      session.expiredConn.delete(it.peerId);
      const pendingVer = session.unreachableConn.get(it.peerId);
      if (pendingVer != null && (Number(it.version) || 0) >= pendingVer) {
        session.unreachableConn.delete(it.peerId);
      }
    }
    for (const it of sent.foreign || []) {
      if (!it || !it.key) continue;
      this._savedSet(session.savedForeign, it.key, it.version, nowMs);
    }
    session.lastSyncSuccAt = pending.cursorAt;
    session.lastContact = nowMs;
    session.lastTouch = nowMs;
    session.needSyncAttempts = 0;
    result.committed = true;

    // F6：请求缺失数据（清 saved 入 pending 队列，绕过时间游标直到确认）
    const missingPeer = Array.isArray(resp.missingPeerIds) ? resp.missingPeerIds.map(Number) : [];
    const missingConn = Array.isArray(resp.missingConnPeerIds)
      ? resp.missingConnPeerIds.map(Number) : [];
    for (const pid of missingPeer) {
      if (!Number.isInteger(pid) || pid === peerId) continue;
      if (pid === this.config.serverPeerId) {
        const st = g.serverInfo;
        const ver = st ? Number(st.version) || 0 : 0;
        if (ver > 0) {
          session.savedPeerInfo.delete(pid);
          session.expiredPeerInfo.add(pid);
          session.unreachablePeerInfo.set(pid, ver);
          result.needResend = true;
        }
        continue;
      }
      const info = g.infos.get(pid);
      if (!info || !(Number(info.version) > 0)) continue;
      session.savedPeerInfo.delete(pid);
      session.expiredPeerInfo.add(pid);
      session.unreachablePeerInfo.set(pid, Number(info.version));
      result.needResend = true;
    }
    for (const pid of missingConn) {
      if (!Number.isInteger(pid) || pid === peerId) continue;
      const serverRow = pid === this.config.serverPeerId ? this._serverConnRow(g) : null;
      const row = serverRow || (g.connMap ? g.connMap.get(pid) : null);
      if (!row || !(Number(row.version) > 0)) continue;
      session.savedConn.delete(pid);
      session.expiredConn.add(pid);
      session.unreachableConn.set(pid, Number(row.version));
      result.needResend = true;
    }
    return result;
  }

  /** 处理错误响应（F5） */
  failPendingPush(groupKey, peerId, txnId, errorCode, nowMs = Date.now()) {
    const g = this.groups.get(groupKey);
    const session = g ? g.sessions.get(peerId) : null;
    if (!session || !session.pendingTxn) return null;
    if (String(session.pendingTxn.txnId) !== String(txnId)) return null;
    const pending = session.pendingTxn;
    const action = this.handleRouteResponseError(session, pending, errorCode);
    if (action === 'error') {
      // 非 Stopped/Duplicate 的失败：保留在途事务等待 alarm 重试（总上限 3 次）
      pending.lastAttemptAt = nowMs;
      return action;
    }
    session.pendingTxn = null;
    return action;
  }

  /**
   * alarm 周期维护：
   * - 超时未确认的推送最多重试到 ROUTE_MAX_ATTEMPTS（3 次），超限放弃；
   * - 60s 过期清理 dst_saved_map（E8）；
   * - 响应方 45s 无交互清 stale dst initiator（E7，Step 6 启用）。
   * @returns {{retries:{groupKey:string,peerId:number,rpcBytes:Uint8Array,attempt:number}[]}}
   */
  routeSyncMaintenance(nowMs = Date.now()) {
    const retries = [];
    for (const [gk, g] of this.groups) {
      for (const [pid, session] of g.sessions) {
        if (session.pendingTxn) {
          const p = session.pendingTxn;
          if (nowMs - p.lastAttemptAt > ROUTE_RETRY_TIMEOUT_MS) {
            if (p.attempts >= ROUTE_MAX_ATTEMPTS) {
              session.pendingTxn = null;
              session.needSyncInitiatorInfo = true;
              this._warnVersion(
                `route push txn=${p.txnId} peer=${pid} group=${gk} failed after ${p.attempts} attempts`
              );
            } else {
              p.attempts += 1;
              p.lastAttemptAt = nowMs;
              retries.push({
                groupKey: gk, peerId: pid, rpcBytes: p.rpcBytes, attempt: p.attempts,
              });
            }
          }
        }
        if (nowMs - (session.lastCleanAt || 0) > DST_SAVED_TOUCH_MS) {
          this.cleanDstSavedMap(session, nowMs);
        }
        if (this.clearStaleDstInitiator(session, nowMs)) {
          this._warnVersion(
            `initiator route sync liveness timeout peer=${pid} group=${gk} ` +
            '(45s without contact, clearing stale initiator role)'
          );
        }
      }
      // E12：角色不变量清理（官方 maintain_sessions:3963-3975）
      const idle = this.cleanupIdleSessions(gk);
      if (idle.length) {
        this._warnVersion(`route sync idle sessions cleared group=${gk} peers=[${idle.join(',')}]`);
      }
    }
    return { retries };
  }

  /** 官方 clear_stale_dst_initiator（peer_ospf_route.rs:2291-2306） */
  clearStaleDstInitiator(session, nowMs) {
    if (!session.dstIsInitiator || session.weAreInitiator) return false;
    if (nowMs - (session.lastContact || 0) < INITIATOR_LIVENESS_TIMEOUT_MS) return false;
    this.updateRemoteState(session, session.dstSessionId, false);
    return true;
  }

  /**
   * 官方 maintain_sessions 的 initiator 选举（peer_ospf_route.rs:3854-3979）：
   * 每节点全局最多一个 initiator 会话；候选=直连 peer 中尚未被对端作为
   * initiator（dst_is_initiator=false）者；优先 NoPAT/OpenInternet（udp_nat_type
   * =2/1），否则最小编号；切换时清旧会话 weAreInitiator 并置新会话。
   * REVIEW R2：中继默认不启用（房间配置 relayInitiatorEnabled=false，只当响应方）。
   */
  electInitiator(groupKey, nowMs = Date.now()) {
    const g = this.groups.get(groupKey);
    if (!g) return { changed: false, current: null, previous: null };
    const current = g.initiatorPeerId ?? null;
    const candidates = [];
    for (const pid of Array.from(g.peers.keys()).sort((a, b) => a - b)) {
      const session = g.sessions.get(pid);
      if (session && session.dstIsInitiator) continue;
      const info = g.infos.get(pid);
      const nat = Number(info && info.udpNatType) || 0;
      const preferred = (nat === 2 || nat === 1) ? 0 : 1; // NoPAT=2 / OpenInternet=1
      candidates.push({ pid, preferred, nat });
    }
    if (candidates.length === 0) return { changed: false, current, previous: current };
    candidates.sort((a, b) => a.preferred - b.preferred || a.pid - b.pid);
    const next = candidates[0].pid;
    if (next === current) {
      // 确保角色标志仍与选择一致
      const s = g.sessions.get(next);
      if (s && !s.weAreInitiator) {
        s.weAreInitiator = true;
        s.needSyncInitiatorInfo = true;
        s.stateRevision += 1;
        return { changed: true, current: next, previous: current };
      }
      return { changed: false, current, previous: current };
    }
    if (current != null) {
      const old = g.sessions.get(current);
      if (old && old.weAreInitiator) {
        old.weAreInitiator = false;
        old.needSyncInitiatorInfo = true;
        old.stateRevision += 1;
      }
    }
    g.initiatorPeerId = next;
    const session = this.getSession(groupKey, next, true);
    session.peerId = next;
    session.weAreInitiator = true;
    session.needSyncInitiatorInfo = true;
    session.stateRevision += 1;
    session.lastContact = nowMs;
    return { changed: true, current: next, previous: current };
  }

  /** E12：清理既非 dst_initiator 也非 weAreInitiator 且无待同步/在途事务的会话 */
  cleanupIdleSessions(groupKey) {
    const g = this.groups.get(groupKey);
    if (!g) return [];
    const removed = [];
    for (const [pid, s] of Array.from(g.sessions)) {
      // secure.5：中继默认只当 responder（RELAY_INITIATOR_ENABLED=0），
      // 对端设备可能也是 responder；只要对端仍有已认证活连接就保留会话，
      // 否则被清掉后对端周期非 initiator 推送会因无 session 被拒（线上
      // 事故根因之一），破坏 responder-only 模式下的合法同步通道。
      if (g.peers.has(pid)) continue;
      if (s.dstIsInitiator || s.weAreInitiator) continue;
      if (s.needSyncInitiatorInfo || s.pendingTxn) continue;
      g.sessions.delete(pid);
      removed.push(pid);
      if (g.initiatorPeerId === pid) g.initiatorPeerId = null;
    }
    return removed;
  }

  _maybeCleanSessions() {
    const now = Date.now();
    if (now - this._lastSessionClean < 60_000) return;
    this._lastSessionClean = now;
    for (const g of this.groups.values()) {
      for (const [pid, s] of g.sessions) {
        if (now - s.lastTouch <= SESSION_TTL_MS) continue;
        // 仅保留在线直连或有在途事务的会话；离线的 transit-only 会话允许
        // 按 TTL 清理（自审 round2 #2：保活不再触碰 transit-only，避免永不过期）
        if (g.peers.has(pid) || s.pendingTxn) continue;
        g.sessions.delete(pid);
      }
    }
  }

  // ---------- 路由推送构造 ----------

  _invalidateRouteTable(g) {
    if (g) g.routeTableCache = null;
  }

  /**
   * 带权 OSPF 有向路由表（官方 peer_ospf_route.rs:296-350 build_peer_graph_from_snapshot
   * + :378-447 least-hop/least-cost next hop + peer_center 代价）：
   * 节点 = 服务端自身 + peer_infos 中 version != 0 的 peer；边 = conn_map 行
   * （服务端自身行取当前直连 peers）中指向已存在节点的 connected_peers；
   * 边权 = PeerCenter 上报的延迟（无则 1），源节点 avoid_relay_data 时加
   * AVOID_RELAY_COST。
   * @returns {{nodes:Set, adj:Map, reachable:Set, nextHop:Map, nextHopCost:Map}}
   */
  buildRouteTable(g) {
    if (g.routeTableCache) return g.routeTableCache;
    const myId = this.config.serverPeerId;
    const nodes = new Set([myId]);
    for (const [pid, info] of g.infos) {
      if ((Number(info && info.version) || 0) !== 0) nodes.add(pid);
    }
    const latencyOf = (src, dst) => {
      const pc = g.peerCenter && g.peerCenter.globalPeerMap;
      if (!pc) return 1;
      const e = pc.get(String(src));
      if (!e || !e.directPeers) return 1;
      const dp = e.directPeers[String(dst)] || e.directPeers[dst];
      const ms = dp && Number(dp.latencyMs);
      if (Number.isFinite(ms) && ms > 0) return Math.min(Math.max(1, Math.round(ms)), 3_600_000);
      return 1;
    };
    const avoidOf = (pid) => {
      if (pid === myId) return !!this.config.avoidRelayData;
      const info = g.infos.get(pid);
      return !!(info && info.featureFlag && info.featureFlag.avoidRelayData);
    };
    const adj = new Map();
    const addEdge = (src, dst) => {
      if (dst === src || !nodes.has(dst)) return;
      const base = latencyOf(src, dst);
      const weight = avoidOf(src) ? AVOID_RELAY_COST + base : base;
      const norm = weight >= AVOID_RELAY_COST ? AVOID_RELAY_COST + 1 : 1;
      let list = adj.get(src);
      if (!list) { list = []; adj.set(src, list); }
      if (!list.some((e) => e.to === dst)) list.push({ to: dst, weight, norm });
    };
    const serverRow = this._serverConnRow(g);
    for (const cid of serverRow.connected) addEdge(myId, cid);
    if (g.connMap) {
      for (const [pid, row] of g.connMap) {
        if (!nodes.has(pid)) continue;
        for (const cid of row.connected) addEdge(pid, cid);
      }
    }
    const dijkstra = (edgesOf, wfn) => {
      const dist = new Map();
      const first = new Map();
      const done = new Set();
      dist.set(myId, 0);
      for (;;) {
        let u = null;
        let best = Infinity;
        for (const [k, d] of dist) {
          if (done.has(k)) continue;
          if (d < best || (d === best && (u === null || k < u))) { best = d; u = k; }
        }
        if (u === null) break;
        done.add(u);
        for (const e of edgesOf(u)) {
          if (done.has(e.to)) continue;
          const alt = dist.get(u) + wfn(e);
          const prev = dist.get(e.to);
          const fh = u === myId ? e.to : first.get(u);
          if (prev == null || alt < prev
              || (alt === prev && (first.get(e.to) ?? Infinity) > fh)) {
            dist.set(e.to, alt);
            first.set(e.to, fh);
          }
        }
      }
      return { dist, first };
    };
    // Phase 1：least-hop（avoid 边归一为 AVOID_RELAY_COST+1，普通边为 1）
    const hop = dijkstra((u) => adj.get(u) || [], (e) => e.norm);
    const reachable = new Set(hop.dist.keys());
    // Phase 2：在最短跳子图上求 least-cost（官方 :402-427）
    const adjCost = new Map();
    for (const [u, list] of adj) {
      if (hop.dist.get(u) == null) continue;
      const keep = [];
      for (const e of list) {
        const dv = hop.dist.get(e.to);
        if (dv == null) continue;
        if (hop.dist.get(u) + e.norm === dv) keep.push(e);
      }
      if (keep.length) adjCost.set(u, keep);
    }
    const hopCost = dijkstra((u) => adjCost.get(u) || [], (e) => e.weight);
    // 纯 least-cost（LATENCY_FIRST 标志，官方 get_next_hop_policy）
    const costOnly = dijkstra((u) => adj.get(u) || [], (e) => e.weight);
    const nextHop = new Map();
    const nextHopCost = new Map();
    for (const [dst, fh] of hop.first) if (dst !== myId) nextHop.set(dst, fh);
    for (const [dst, fh] of hopCost.first) if (dst !== myId) nextHop.set(dst, fh);
    for (const [dst, fh] of costOnly.first) if (dst !== myId) nextHopCost.set(dst, fh);
    const table = {
      nodes,
      adj: new Map(Array.from(adj, ([k, list]) => [k, new Set(list.map((e) => e.to))])),
      reachable,
      nextHop,
      nextHopCost,
    };
    g.routeTableCache = table;
    return table;
  }

  /** 官方 PeerMap::get_gateway_peer_id（peers/conn/peer_map.rs:303-332） */
  getGatewayPeerId(groupKey, dstPeerId, policy = 'least-hop') {
    const g = this.groups.get(groupKey);
    if (!g) return null;
    if (dstPeerId === this.config.serverPeerId) return dstPeerId;
    // F7（审核）：官方仅 LeastHop 策略直连短路（peer_map.rs:312-318）；
    // LeastCost（LATENCY_FIRST）按路由表代价选择（直连无路由节点才回落直连）。
    if (g.peers.has(dstPeerId)) {
      if (policy !== 'least-cost') return dstPeerId;
      const directTable = this.buildRouteTable(g);
      const directNext = directTable.nextHopCost.get(dstPeerId);
      return directNext ?? dstPeerId;
    }
    const table = this.buildRouteTable(g);
    const map = policy === 'least-cost' ? table.nextHopCost : table.nextHop;
    return map.get(dstPeerId) ?? null;
  }

  buildTopology(g) {
    const t = this.buildRouteTable(g);
    return { nodes: t.nodes, adj: t.adj, reachable: t.reachable };
  }

  /** 官方 OspfRouteTable::topology_peer_reachable（peer_ospf_route.rs:265-267） */
  topologyPeerReachable(g, peerId, topo = null) {
    if (peerId === this.config.serverPeerId) return true;
    const t = topo || this.buildTopology(g);
    return t.reachable.has(peerId);
  }

  /**
   * 构造发往 targetPeerId 的路由推送中间结构（由上层 wire 重组为字节）。
   * 对齐官方 build_route_info/build_conn_info/build_foreign_network_info
   * （peer_ospf_route.rs:3073-3237）：
   * - 发送前不提交 dst_saved（E10），只返回本次携带版本供调用方在 RPC 成功后提交；
   * - 跳过已确认版本（60s touch 过期，E8）与不可达节点（记录待补发，E11）；
   * - 新于上次成功同步游标的条目才随增量发送（E13）；
   * - 不发 version=0 的占位 peer info（check_saved_peer_info_update_to_date）。
   *
   * @param {string} groupKey
   * @param {number} targetPeerId
   * @param {boolean} forceFull
   * @param {boolean} weAreInitiator 本端在该会话中的角色
   * @param {Long} serverSessionId 本端（服务端）在该连接上的会话 id
   * @param {number} [nowMs]
   */
  buildRoutePush(
    groupKey, targetPeerId, forceFull, weAreInitiator, serverSessionId,
    nowMs = Date.now(), opts = null
  ) {
    const g = this.ensureGroup(groupKey);
    const session = this.getSession(groupKey, targetPeerId, true);
    session.peerId = targetPeerId;
    const ignoreSaved = !!forceFull || !session.dstSessionId;
    if (!ignoreSaved && nowMs - (session.lastCleanAt || 0) > DST_SAVED_TOUCH_MS) {
      this.cleanDstSavedMap(session, nowMs);
    }
    const serverInfoState = this.maintainServerInfo(groupKey);
    if (session.mySessionId == null) session.mySessionId = serverSessionId || randomU64Long();

    const topo = this.buildTopology(g);
    const reachable = topo.reachable;

    // 1) 增量 peer_infos（server 自身 + 客户端信息；不发 version=0 stub）
    const items = [];
    const sentPeerInfos = [];
    const includedPids = new Set();
    const tryIncludeInfo = (pid, info, raw, localUpdate) => {
      if (!info) return;
      const ver = Number(info.version) || 0;
      if (ver <= 0 || pid === targetPeerId) return;
      if (!ignoreSaved) {
        const bypassCursor = session.unreachablePeerInfo.has(pid)
          || session.expiredPeerInfo.has(pid) || session.missingPeerIds.has(pid);
        if (session.lastSyncSuccAt != null && !bypassCursor
            && (Number(localUpdate) || 0) < session.lastSyncSuccAt) {
          return;
        }
        if (this.checkSavedPeerInfo(session, pid, ver, nowMs)) return;
      }
      if (!reachable.has(pid)) {
        session.unreachablePeerInfo.set(pid, ver);
        return;
      }
      if (includedPids.has(pid)) return;
      includedPids.add(pid);
      items.push({ info, raw });
      sentPeerInfos.push({ peerId: pid, version: ver });
    };
    tryIncludeInfo(
      this.config.serverPeerId, serverInfoState.info, null,
      g.serverInfo ? g.serverInfo.lastUpdate : nowMs
    );
    const sortedInfoPids = Array.from(g.infos.keys()).sort((a, b) => a - b);
    for (const pid of sortedInfoPids) {
      tryIncludeInfo(pid, g.infos.get(pid), g.rawInfos.get(pid) ?? null,
        g.infoUpdatedAt.get(pid) || 0);
    }
    // E11：此前因不可达/缺失未发送的条目，恢复可达或补发时重新尝试
    for (const [pid] of Array.from(session.unreachablePeerInfo)) {
      const info = pid === this.config.serverPeerId
        ? serverInfoState.info : g.infos.get(pid);
      if (!info) {
        session.unreachablePeerInfo.delete(pid);
        continue;
      }
      if (!ignoreSaved && this.checkSavedPeerInfo(session, pid, Number(info.version) || 0, nowMs)) {
        session.unreachablePeerInfo.delete(pid);
        continue;
      }
      tryIncludeInfo(pid, info, pid === this.config.serverPeerId ? null : (g.rawInfos.get(pid) ?? null),
        pid === this.config.serverPeerId ? (g.serverInfo ? g.serverInfo.lastUpdate : nowMs)
          : (g.infoUpdatedAt.get(pid) || 0));
    }

    // 2) conn bitmap：只包含可达的 conn_map 行及其 connected peers（C5/C6），
    // 版本号原样转发（C2/C3）；仅在存在未确认变更或全量时携带（E10）。
    const serverRow = this._serverConnRow(g);
    const ids = new Set([this.config.serverPeerId]);
    const reachableRows = new Map();
    reachableRows.set(this.config.serverPeerId, serverRow);
    if (g.connMap) {
      for (const [pid, row] of g.connMap) {
        if (!reachable.has(pid)) {
          if ((Number(row.version) || 0) > 0) session.unreachableConn.set(pid, row.version);
          continue;
        }
        reachableRows.set(pid, row);
      }
    }
    // F2 残余（审核 round2）：派生 bitmap 的节点集合加硬上限，先纳入可达行自身，
    // 再纳入已知节点邻居（infos/connMap/可达行），最后才用剩余预算纳入未知邻居，
    // 避免单帧构造数十万节点导致 N² bitmap 内存放大。
    const maxBitmapNodes = Math.min(3072, Math.max(2048,
      (this.config.maxRoutesPerGroup > 0 ? this.config.maxRoutesPerGroup : 512) * 4));
    const addId = (pid) => {
      if (ids.size >= maxBitmapNodes || ids.has(pid)) return;
      ids.add(pid);
    };
    for (const pid of reachableRows.keys()) addId(pid);
    for (const [, row] of reachableRows) {
      for (const cid of row.connected) {
        if (cid <= 0) continue;
        if (reachableRows.has(cid) || (g.infos && g.infos.has(cid))
            || (g.connMap && g.connMap.has(cid))) addId(cid);
      }
    }
    for (const [, row] of reachableRows) {
      for (const cid of row.connected) if (cid > 0) addId(cid);
    }
    const allIds = Array.from(ids).sort((a, b) => a - b);
    const N = allIds.length;
    if (N * N / 8 > 3072 * 3072 / 8 + 1) {
      // 防御性兜底：理论上 maxBitmapNodes 已保证不会到这里
      this._warnVersion(`route bitmap node cap exceeded N=${N}, truncating`);
    }
    const bitmap = new Uint8Array(Math.ceil((N * N) / 8));
    const idx = new Map(allIds.map((p, i) => [p, i]));
    const setBit = (r, c) => {
      const i = r * N + c;
      bitmap[(i / 8) | 0] |= 1 << (i % 8);
    };
    const peerIdVersions = allIds.map((pid) => {
      const row = reachableRows.get(pid) || null;
      const r = idx.get(pid);
      if (row) {
        for (const cid of row.connected) {
          const c = idx.get(cid);
          if (c != null) setBit(r, c);
        }
      }
      return { peerId: pid, version: row ? row.version : 0 };
    });
    let connDirty = ignoreSaved;
    for (const pid of reachableRows.keys()) {
      if (pid === targetPeerId) continue;
      const row = reachableRows.get(pid);
      const ver = Number(row.version) || 0;
      if (ver <= 0) continue;
      if (ignoreSaved || !this.checkSavedConn(session, pid, ver, nowMs)
          || session.unreachableConn.has(pid) || session.expiredConn.has(pid)) {
        connDirty = true;
      }
    }
    for (const [pid] of Array.from(session.unreachableConn)) {
      if (!reachableRows.has(pid)) continue;
      connDirty = true;
      const row = reachableRows.get(pid);
      if (!ignoreSaved && this.checkSavedConn(session, pid, Number(row.version) || 0, nowMs)) {
        session.unreachableConn.delete(pid);
      }
    }
    let connBitmap = null;
    let connPeerList = null;
    const sentConn = [];
    if (connDirty) {
      // C7（官方 peer_ospf_route.rs:3374-3400）：目标支持 support_conn_list_sync
      // 且 peerList 体积估算小于 bitmap 时，改用 RouteConnPeerList 增量行
      const targetInfo = g.infos.get(targetPeerId);
      const targetSupportsList = !!(
        targetInfo && targetInfo.featureFlag && targetInfo.featureFlag.supportConnListSync
      ) || this.config.forceConnListSync === true;
      let listRows = null;
      let listSize = 0;
      if (targetSupportsList) {
        listRows = [];
        for (const [pid, row] of reachableRows) {
          const ver = Number(row.version) || 0;
          if (ver <= 0 || pid === targetPeerId) continue;
          if (!ignoreSaved && this.checkSavedConn(session, pid, ver, nowMs)
              && !session.unreachableConn.has(pid) && !session.expiredConn.has(pid)) {
            continue;
          }
          listRows.push({
            peerId: { peerId: pid, version: ver },
            connectedPeerIds: Array.from(row.connected),
          });
          listSize += 8 + row.connected.size * 4;
        }
      }
      const bitmapSize = bitmap.length + allIds.length * 8;
      if (listRows && listRows.length > 0 && listSize < bitmapSize) {
        connPeerList = { peerConnInfos: listRows };
        for (const r of listRows) {
          sentConn.push({ peerId: Number(r.peerId.peerId), version: Number(r.peerId.version) });
        }
      } else {
        connBitmap = { peerIds: peerIdVersions, bitmap };
        for (const p of peerIdVersions) {
          if (p.peerId === targetPeerId || !(Number(p.version) > 0)) continue;
          sentConn.push({ peerId: p.peerId, version: Number(p.version) });
        }
      }
    }

    // 3) D1-D5（官方 foreign_network/mod.rs:199-244,521-543 + route/mod.rs:54-56）：
    // 公共服务器在客户端网络里以 foreign context 身份出现，其 RouteInterface
    // 未覆盖 list_foreign_networks（默认空），因此官方 foreign context 永远不发
    // foreignNetworkInfos。中继照官方不再伪造该条（原实现每次都推
    // networkName=public_server / 摘要全 0 的假条目，误导客户端 foreign network 表）。
    const foreignNetworkInfos = null;
    const sentForeign = [];

    const forceSend = !!(opts && opts.forceSend);
    if (items.length === 0 && !connBitmap && !connPeerList && !foreignNetworkInfos
        && !forceSend) return null;

    return {
      myPeerId: this.config.serverPeerId,
      mySessionId: session.mySessionId,
      isInitiator: !!weAreInitiator,
      items,
      connBitmap,
      connPeerList,
      foreignNetworkInfos,
      sent: { peerInfos: sentPeerInfos, connRows: sentConn, foreign: sentForeign },
      serverInfoBumped: !!serverInfoState.bumped,
    };
  }

  // ---------- PeerCenter（全局 peer 图） ----------

  getPeerCenter(groupKey) {
    this._maybeCleanPeerCenter();
    const g = this.ensureGroup(groupKey);
    g.peerCenter.lastTouch = Date.now();
    return g.peerCenter;
  }

  _maybeCleanPeerCenter(now = Date.now()) {
    if (now - this._lastPeerCenterClean < 60_000) return;
    this._lastPeerCenterClean = now;
    // 仅清理过期的 PeerCenter 上报条目；空分组的删除统一由
    // autoDeleteEmptyGroups 处理（含摘要注册解除，避免孤儿注册项）
    for (const g of this.groups.values()) {
      for (const [pid, e] of g.peerCenter.globalPeerMap) {
        if (now - (e.lastSeen || 0) > PEER_CENTER_TTL_MS) {
          g.peerCenter.globalPeerMap.delete(pid);
          g.peerCenter.dirty = true; // 缓存失效（脏标）
          this._emit({ kind: 'pc-remove', groupKey: this._keyOfGroup(g), peerId: Number(pid), cause: 'expire' });
        }
      }
    }
  }

  reportPeers(groupKey, myPeerId, peerInfo) {
    const pc = this.getPeerCenter(groupKey);
    const isNew = !pc.globalPeerMap.has(String(myPeerId));
    pc.globalPeerMap.set(String(myPeerId), {
      directPeers: (peerInfo && peerInfo.directPeers) || {},
      lastSeen: Date.now(),
    });
    // v1.7 复核修复：条目总数上限——超出按 lastSeen 最旧淘汰（B10 后会话态
    // 路径可从任意非直连身份持续建条目，此裁剪兜底内存放大面）
    if (pc.globalPeerMap.size > PEER_CENTER_MAX_ENTRIES) {
      const entries = [...pc.globalPeerMap.entries()]
        .sort((a, b) => (a[1].lastSeen || 0) - (b[1].lastSeen || 0));
      const drop = entries.length - PEER_CENTER_MAX_ENTRIES;
      for (let i = 0; i < drop; i++) pc.globalPeerMap.delete(entries[i][0]);
    }
    pc.digest = '0'; // 失效缓存
    pc.dirty = true; // 脏标：下次 GetGlobalPeerMap 重建快照与摘要
    this._invalidateRouteTable(this.getGroup(groupKey));
    // 审计：仅记录新增/移除，周期性刷新不记录（避免刷屏）
    if (isNew) this._emit({ kind: 'pc-report', groupKey, peerId: Number(myPeerId) });
  }

  /**
   * 构造全局 peer map 快照。
   * 官方语义（peer_center/server.rs::get_global_peer_map）：直接返回各端
   * ReportPeers 上报的直连表，服务端不做合成/推断 —— 客户端的
   * RouteCostCalculator 用 latency_ms 计算路由代价，合成数据会污染代价计算。
   */
  buildGlobalPeerMapSnapshot(groupKey) {
    const g = this.ensureGroup(groupKey);
    const pc = g.peerCenter;
    const out = {};
    for (const [key, entry] of pc.globalPeerMap) {
      out[key] = { directPeers: { ...(entry.directPeers || {}) } };
    }
    return out;
  }

  // ---------- 管理端：删除操作与状态快照 ----------

  /**
   * 删除整个分组（管理端 / 自动清理）。清除路由/会话/PeerCenter 数据；
   * 若摘要注册表条目属于该分组且无同网络其他分组，则一并删除（解除抢占封锁）。
   * 返回被关闭的 peer 列表，由 room 层负责关闭 socket。
   * @param {string} cause admin | auto | digest-delete（审计用）
   */
  clearGroup(groupKey, cause = 'admin') {
    const g = this.groups.get(groupKey);
    if (!g) return { existed: false, peerIds: [], networkName: networkNameOfKey(groupKey) };
    const networkName = g.networkName || networkNameOfKey(groupKey);
    const peerIds = Array.from(g.peers.keys());
    this.groups.delete(groupKey);
    const regDigest = this.digestRegistry.get(networkName);
    if (regDigest && `${networkName}:${regDigest}` === groupKey) {
      // 同网络名下没有其他分组时才删注册表（strictDigest=false 时可能存在多摘要分组）
      let hasSibling = false;
      for (const otherKey of this.groups.keys()) {
        if (otherKey !== groupKey && networkNameOfKey(otherKey) === networkName) {
          hasSibling = true;
          break;
        }
      }
      if (!hasSibling) this.digestRegistry.delete(networkName);
    }
    this._emit({ kind: 'group-remove', groupKey, networkName, cause, routeInfos: g.infos.size });
    return { existed: true, peerIds, networkName };
  }

  /**
   * 删除指定路由条目（管理端，支持批量）。
   * 在线节点的条目由连接生命周期管理，跳过并归入 skipped。
   * @returns {{ok:boolean, removed:number[], skipped:number[]}}
   */
  clearRouteInfos(groupKey, peerIds) {
    const g = this.groups.get(groupKey);
    if (!g) return { ok: false, error: 'not_found', removed: [], skipped: [] };
    const removed = [];
    const skipped = [];
    for (const raw of peerIds || []) {
      const pid = Number(raw);
      if (!Number.isInteger(pid) || pid <= 0) continue;
      if (!g.infos.has(pid)) continue;
      if (g.peers.has(pid)) { skipped.push(pid); continue; }
      this._removeInfoEntry(g, pid, 'admin');
      removed.push(pid);
    }
    if (removed.length) this.bumpAllConnVersions(groupKey);
    return { ok: true, removed, skipped };
  }

  /**
   * 删除摘要注册项（管理端，支持批量）：解除网络名注册，
   * 并清除使用该摘要的分组（其注册已被撤销；返回 peerIds 由 room 层关闭连接）。
   */
  deleteDigests(networkNames) {
    const results = [];
    for (const rawName of networkNames || []) {
      const name = String(rawName);
      const digest = this.digestRegistry.get(name);
      if (!digest) {
        results.push({ networkName: name, existed: false });
        continue;
      }
      this.digestRegistry.delete(name);
      const cleared = this.clearGroup(`${name}:${digest}`, 'digest-delete');
      results.push({
        networkName: name,
        existed: true,
        digest,
        clearedGroup: cleared.existed,
        peerIds: cleared.peerIds,
      });
    }
    return { ok: true, results };
  }

  /**
   * 删除 PeerCenter 互联表条目（管理端，支持批量）。
   * @returns {{ok:boolean, removed:number[]}}
   */
  clearPeerCenter(groupKey, peerIds) {
    const g = this.groups.get(groupKey);
    if (!g) return { ok: false, error: 'not_found', removed: [] };
    const removed = [];
    for (const raw of peerIds || []) {
      const pid = Number(raw);
      if (!Number.isInteger(pid) || pid <= 0) continue;
      if (g.peerCenter.globalPeerMap.delete(String(pid))) {
        removed.push(pid);
        this._emit({ kind: 'pc-remove', groupKey, peerId: pid, cause: 'admin' });
      }
    }
    g.peerCenter.digest = '0'; // 失效缓存
    g.peerCenter.dirty = true; // 脏标
    return { ok: true, removed };
  }

  // ---------- 管理端：分页状态快照 ----------

  /**
   * 分页状态快照（管理端按 tab 拉取，防止数据量大时响应爆炸）。
   * @param {object} opts {tab, offset, limit, groupKey, getLastSeen}
   *   - tab: overview|groups|peers|routes|peercenter|digests
   *   - getLastSeen(ws): 可选，room 层提供的 lastSeen 解析（含 attachment 兜底）
   */
  snapshotState(opts = {}) {
    const tab = String(opts.tab || 'overview');
    const offset = Number.isInteger(opts.offset) && opts.offset > 0 ? opts.offset : 0;
    const limit = Number.isInteger(opts.limit) && opts.limit > 0 ? Math.min(200, opts.limit) : 50;
    const groupFilter = opts.groupKey ? String(opts.groupKey) : '';
    const now = Date.now();
    // 缺省 lambda 仅供直接构造 PeerManager 的测试便利；生产调用点（room）恒显式传入 getLastSeen
    const getLastSeen = opts.getLastSeen || ((ws) => ws?._lastSeen ?? ws?._connectedAt ?? null);

    const page = (items) => ({
      total: items.length,
      offset,
      limit,
      items: items.slice(offset, offset + limit),
    });

    if (tab === 'groups') {
      const items = [];
      for (const [gk, g] of this.groups) {
        items.push({
          key: gk,
          networkName: g.networkName || networkNameOfKey(gk),
          peerCount: g.peers.size,
          routeCount: g.infos.size,
          peerCenterCount: g.peerCenter.globalPeerMap.size,
          emptyForMs: g.peers.size === 0 ? now - (g.emptySince ?? now) : null,
        });
      }
      items.sort((a, b) => a.networkName.localeCompare(b.networkName) || a.key.localeCompare(b.key));
      return {
        tab,
        ...page(items),
        stats: {
          total: items.length,
          empty: items.filter((i) => i.peerCount === 0).length,
          peersTotal: this.totalPeers(),
        },
      };
    }

    if (tab === 'peers') {
      const items = [];
      for (const [gk, g] of this.groups) {
        if (groupFilter && gk !== groupFilter) continue;
        const networkName = g.networkName || networkNameOfKey(gk);
        for (const [pid, ws] of g.peers) {
          items.push({
            groupKey: gk,
            networkName,
            peerId: pid,
            connectedAt: ws?._connectedAt ?? null,
            lastSeen: ws ? getLastSeen(ws) : null,
          });
        }
      }
      items.sort((a, b) => a.groupKey.localeCompare(b.groupKey) || a.peerId - b.peerId);
      return {
        tab,
        ...page(items),
        stats: { total: items.length, groups: this.groups.size },
      };
    }

    if (tab === 'routes') {
      const items = [];
      let direct = 0;
      let transit = 0;
      let offline = 0;
      let ghost = 0;
      for (const [gk, g] of this.groups) {
        if (groupFilter && gk !== groupFilter) continue;
        const networkName = g.networkName || networkNameOfKey(gk);
        for (const [pid, info] of g.infos) {
          const source = g.infoSource.get(pid) || 'direct';
          const connected = g.peers.has(pid);
          const ageMs = now - (g.infoUpdatedAt.get(pid) ?? now);
          const reachable = connected || this.topologyPeerReachable(g, pid);
          const isGhost = !connected && !reachable
            && ageMs > this.config.routeInfoUnreachableMs;
          if (source === 'direct') direct += 1; else transit += 1;
          if (!connected) offline += 1;
          if (isGhost) ghost += 1;
          items.push({
            groupKey: gk,
            networkName,
            peerId: pid,
            hostname: info.hostname || '',
            version: Number(info.version) || 0,
            source,
            connected,
            reachable,
            ageMs,
            ghost: isGhost,
            easytierVersion: info.easytierVersion || '',
          });
        }
      }
      items.sort((a, b) => a.groupKey.localeCompare(b.groupKey) || a.peerId - b.peerId);
      return {
        tab,
        ...page(items),
        stats: { total: items.length, direct, transit, offline, ghost },
      };
    }

    if (tab === 'peercenter') {
      const items = [];
      for (const [gk, g] of this.groups) {
        if (groupFilter && gk !== groupFilter) continue;
        const networkName = g.networkName || networkNameOfKey(gk);
        for (const [pidStr, e] of g.peerCenter.globalPeerMap) {
          const directPeers = e.directPeers || {};
          items.push({
            groupKey: gk,
            networkName,
            myPeerId: Number(pidStr),
            directPeerIds: Object.keys(directPeers).map(Number),
            lastSeen: e.lastSeen || null,
          });
        }
      }
      items.sort((a, b) => a.groupKey.localeCompare(b.groupKey) || a.myPeerId - b.myPeerId);
      return {
        tab,
        ...page(items),
        stats: { total: items.length },
      };
    }

    if (tab === 'digests') {
      const items = [];
      for (const [name, digest] of this.digestRegistry) {
        items.push({
          networkName: name,
          digest,
          groupExists: this.groups.has(`${name}:${digest}`),
        });
      }
      items.sort((a, b) => a.networkName.localeCompare(b.networkName));
      return {
        tab,
        ...page(items),
        stats: { total: items.length },
      };
    }

    // overview（默认）：仅统计 + 计数器，不含明细列表
    let routesTotal = 0;
    let routesDirect = 0;
    let routesTransit = 0;
    let routesGhost = 0;
    let peerCenterTotal = 0;
    let emptyGroups = 0;
    for (const g of this.groups.values()) {
      if (g.peers.size === 0) emptyGroups += 1;
      peerCenterTotal += g.peerCenter.globalPeerMap.size;
      for (const pid of g.infos.keys()) {
        routesTotal += 1;
        if (g.infoSource.get(pid) === 'direct') routesDirect += 1; else routesTransit += 1;
        if (!g.peers.has(pid)
          && !this.topologyPeerReachable(g, pid)
          && now - (g.infoUpdatedAt.get(pid) ?? now) > this.config.routeInfoUnreachableMs) {
          routesGhost += 1;
        }
      }
    }
    return {
      tab: 'overview',
      stats: {
        groups: { total: this.groups.size, empty: emptyGroups },
        peers: { total: this.totalPeers() },
        routes: { total: routesTotal, direct: routesDirect, transit: routesTransit, ghost: routesGhost },
        peerCenter: { total: peerCenterTotal },
        digests: { total: this.digestRegistry.size },
      },
    };
  }

  // ---------- 持久化 ----------

  /**
   * 序列化为可持久化结构。
   * @param {{dropRaw?:boolean, trimEntries?:number}|null} [opts]
   *   落盘预算降级选项（由 room._flushState 在 storage.put 失败时使用，
   *   正常路径 opts=null 零开销）：dropRaw 丢弃原始 wire 字节（JSON 数字数组
   *   持久化 4-5× 膨胀的主要来源，丢弃后退对象路径）；trimEntries 为每组保留
   *   的最大条目数（按 updated 保留最新）。
   */
  toPersisted(opts = null) {
    const dropRaw = !!(opts && opts.dropRaw);
    const trim = opts && Number.isInteger(opts.trimEntries) && opts.trimEntries > 0
      ? opts.trimEntries : 0;
    const id = this.ensureServerIdentity();
    const groups = {};
    for (const [gk, g] of this.groups) {
      // secure.5：即使 infos/connMap 暂空，只要分组已有 serverInfo 版本或服务端
      // 身份也必须落盘，避免休眠唤醒后分组连同版本/身份一起丢失（§13 根因二）。
      if (g.infos.size === 0 && !(g.connMap && g.connMap.size)
          && !(g.serverInfo && g.serverInfo.version > 0)
          && !g.serverIdentity) continue;
      let entries = Array.from(g.infos);
      if (trim && entries.length > trim) {
        entries.sort((a, b) =>
          (g.infoUpdatedAt.get(b[0]) ?? 0) - (g.infoUpdatedAt.get(a[0]) ?? 0));
        entries = entries.slice(0, trim);
      }
      const infos = {};
      for (const [pid, info] of entries) {
        const raw = dropRaw ? null : g.rawInfos.get(pid);
        const entry = raw ? { info, raw: Array.from(raw) } : { info };
        const source = g.infoSource.get(pid);
        if (source) entry.source = source;
        const updated = g.infoUpdatedAt.get(pid);
        if (updated != null) entry.updated = updated;
        const reporters = g.infoReporters.get(pid);
        if (reporters && reporters.size) entry.reporters = Array.from(reporters);
        infos[String(pid)] = entry;
      }
      const connMap = {};
      if (g.connMap) {
        for (const [pid, row] of g.connMap) {
          connMap[String(pid)] = {
            connected: Array.from(row.connected),
            version: row.version,
            updatedAt: row.updatedAt,
            selfReported: !!row.selfReported,
          };
        }
      }
      groups[gk] = {
        infos,
        connMap,
        networkName: g.networkName || networkNameOfKey(gk),
        emptySince: g.peers.size === 0 ? (g.emptySince ?? Date.now()) : null,
        // v9：写盘时尚在线的已认证连接（DO 被驱逐/重建后若这些连接也丢了，
        // 仅对这些条目给一次重连宽限——真下线旧 id 不在名单内，按时清理）。
        onlinePeers: Array.from(g.peers.keys()),
        // v9：DO 驱逐/重建后的重连宽限（pid -> graceUntil ms）。宽限 deadline
        // 随状态持久化，本次加载不会重新武装（避免频繁唤醒续命）。
        ...(g.restoreGrace && g.restoreGrace.size
          ? {
            restoreGrace: Object.fromEntries(
              Array.from(g.restoreGrace.entries())
                .filter(([, until]) => Number.isFinite(until) && until > 0)
            ),
          }
          : {}),
        ...(g.serverIdentity
          ? {
            serverIdentity: {
              instId: g.serverIdentity.instId,
              peerRouteId: longToString(g.serverIdentity.peerRouteId),
            },
          }
          : {}),
        ...(g.serverInfo && g.serverInfo.version > 0
          ? {
            serverInfo: {
              version: g.serverInfo.version,
              lastUpdate: g.serverInfo.lastUpdate,
              snapshot: g.serverInfo.snapshot,
            },
          }
          : {}),
      };
    }
    const digests = {};
    for (const [name, hex] of this.digestRegistry) digests[name] = hex;
    const serverInfoBaselines = {};
    for (const [gk, b] of this.serverInfoBaselines) {
      if (!b) continue;
      if (!(Number(b.version) > 0) && !b.instId) continue;
      serverInfoBaselines[gk] = {
        version: Number(b.version) || 0,
        ...(b.instId ? { instId: b.instId, peerRouteId: String(b.peerRouteId || '0') } : {}),
      };
    }
    return {
      v: 9,
      // 版本恢复模式：secure.5 旧状态没有此字段（按 LEGACY 处理，仅首次恢复加余量）
      versionRestoreMode: this.versionRestoreMode === VERSION_RESTORE_TIGHT
        ? VERSION_RESTORE_TIGHT : VERSION_RESTORE_LEGACY,
      // 连接行/foreign 版本高水位（uint32）：每次生成版本推进，随房间状态落盘；
      // TIGHT 模式下恢复不再重复加余量（先落盘后发送由 room 推送路径保证）
      connVersionHighWater: this.connVersionHighWater || 0,
      // 中继自身 RoutePeerInfo 版本基线/组身份（顶层持久化，不随分组清扫丢失）
      serverInfoBaselines,
      server: {
        instId: id.instId,
        peerRouteId: longToString(id.peerRouteId),
        startedAt: id.startedAt,
      },
      digests,
      groups,
    };
  }

  loadPersisted(saved) {
    if (!saved) return;
    const version = saved.v || 1;
    const nowMs = Date.now();
    const restoreGraceMs = Number.isFinite(this.config.routeRestoreGraceMs)
      && this.config.routeRestoreGraceMs > 0
      ? this.config.routeRestoreGraceMs : 0;
    this.versionRestoreMode = saved.versionRestoreMode === VERSION_RESTORE_TIGHT
      ? VERSION_RESTORE_TIGHT : VERSION_RESTORE_LEGACY;
    this.legacyServerInfoMarginPending = this.versionRestoreMode !== VERSION_RESTORE_TIGHT;
    this.serverInfoPersisted.clear();
    // secure.5：在解析分组前先恢复顶层 serverInfo 基线（并兼容 v7 组内字段迁移）。
    // 放在 try 之外/之前，确保后续分组数据损坏进入 fail-safe 时版本基线仍在。
    try {
      if (version >= 8 && saved.serverInfoBaselines
          && typeof saved.serverInfoBaselines === 'object') {
        for (const [gk, b] of Object.entries(saved.serverInfoBaselines)) {
          if (!b || typeof b !== 'object') continue;
          const v = Number(b.version);
          if (!Number.isInteger(v) || v < 0 || v > CONN_VERSION_MAX) continue;
          const old = this.serverInfoBaselines.get(gk) || null;
          const ident = b.instId && typeof b.instId === 'object'
            ? { instId: { ...b.instId }, peerRouteId: String(b.peerRouteId || '0') }
            : (old && old.instId
              ? { instId: { ...old.instId }, peerRouteId: old.peerRouteId }
              : null);
          this.serverInfoBaselines.set(gk, {
            version: Math.max(old ? Number(old.version) || 0 : 0, v),
            ...(ident || {}),
          });
        }
      }
      // v6/v7 迁移：从已持久化分组提取版本/身份（不超过 uint32）
      for (const [gk, g] of Object.entries(saved.groups || {})) {
        if (!g || typeof g !== 'object') continue;
        const gv = Number(g.serverInfo && g.serverInfo.version);
        if (Number.isInteger(gv) && gv >= 1 && gv <= CONN_VERSION_MAX) {
          const old = this.serverInfoBaselines.get(gk) || null;
          let ident = null;
          if (g.serverIdentity && g.serverIdentity.instId) {
            ident = {
              instId: { ...g.serverIdentity.instId },
              peerRouteId: String(g.serverIdentity.peerRouteId || '0'),
            };
          } else if (version < 7 && saved.server && saved.server.instId) {
            // v6 及更早：顶层 server 身份即该组身份（loadPersisted 原迁移逻辑）
            ident = {
              instId: { ...saved.server.instId },
              peerRouteId: String(saved.server.peerRouteId || '0'),
            };
          }
          this.serverInfoBaselines.set(gk, {
            version: Math.max(old ? Number(old.version) || 0 : 0, gv),
            ...((ident || (old && old.instId ? {
              instId: { ...old.instId }, peerRouteId: old.peerRouteId,
            } : null)) || {}),
          });
        }
      }
      // secure.4（v7）事故迁移兜底：旧版 toPersisted 可能把 infos/connMap 全空的
      // 分组整组跳过（REPORT §13 根因二），导致 saved.groups 无该组、设备却仍
      // 缓存旧版本（线上为 3）。对 v7→v8 迁移中「有摘要登记/已恢复连接分组但
      // 没有版本基线」的组，用时间基下限（复用 conn 版本时间基）首次建立基线，
      // 保证任何丢失场景下新版本远大于旧值，不会回退。
      if (version >= 7 && version < 8) {
        const floor = Math.min(CONN_VERSION_MAX, Math.max(1, this._connVersionTimeFloor()));
        const seedKeys = new Set();
        for (const [name, hex] of Object.entries(saved.digests || {})) {
          seedKeys.add(`${name}:${String(hex)}`);
        }
        for (const gk of this.groups.keys()) seedKeys.add(gk);
        for (const gk of seedKeys) {
          const cur = this.serverInfoBaselines.get(gk);
          if (cur && Number(cur.version) > 0) continue;
          this.serverInfoBaselines.set(gk, {
            ...(cur || {}),
            version: floor,
          });
        }
      }
    } catch { /* 基线预载失败不阻断原有迁移逻辑 */ }
    // 记录持久化基线水位（用于推送前判断是否需要先落盘；旧状态没有基线时为 0，
    // room._init 恢复后立即 flush 会写入新基线并刷新该水位）
    this.serverInfoPersisted.clear();
    if (version >= 8 && saved.serverInfoBaselines
        && typeof saved.serverInfoBaselines === 'object') {
      for (const [gk, b] of Object.entries(saved.serverInfoBaselines)) {
        const v = Number(b && b.version);
        if (Number.isInteger(v) && v >= 0 && v <= CONN_VERSION_MAX) {
          this.serverInfoPersisted.set(gk, v);
        }
      }
    }
    try {
      // v6：读取持久化 highWater；旧状态（v5 及更早）兼容迁移：
      // 若含 connVersionEpoch，旧方案已发出版本上界为 (epoch<<16)|0xffff，
      // 同时考虑任何可解析出的已知最大旧版本，取二者较大值作为 highWater 起点。
      const savedHw = Number(saved.connVersionHighWater);
      let loadedHighWater = 0;
      if (version >= 6 && Number.isInteger(savedHw)
          && savedHw >= 0 && savedHw <= CONN_VERSION_MAX) {
        loadedHighWater = savedHw;
      } else {
        const knownOldMax = legacyMaxKnownVersion(saved);
        let epochCeil = 0;
        if (version < 6) {
          const savedEpoch = Number(saved.connVersionEpoch);
          if (Number.isInteger(savedEpoch) && savedEpoch >= 1 && savedEpoch <= 0xffff) {
            epochCeil = (((savedEpoch & 0xffff) << 16) | 0xffff) >>> 0;
          }
        }
        loadedHighWater = Math.max(knownOldMax, epochCeil);
      }
      this.connVersionHighWater = loadedHighWater;
      this.connVersionPersistedHighWater = loadedHighWater;
      this._noteVersionHighWater();
      this.serverIdentity = {
        instId: saved.server?.instId || {
          part1: 0, part2: 0, part3: 0, part4: 0,
        },
        peerRouteId: Long.fromString(String(saved.server?.peerRouteId || '0'), true),
        startedAt: Number(saved.server?.startedAt) || Date.now(),
      };
      for (const [name, hex] of Object.entries(saved.digests || {})) {
        this.digestRegistry.set(name, String(hex));
      }
      for (const [gk, g] of Object.entries(saved.groups || {})) {
        const group = this.ensureGroup(gk, g.networkName);
        if (!group.restoreGrace) group.restoreGrace = new Map();
        // Step 1（R6 状态迁移）：v7 起每组持久化独立服务端身份与 RoutePeerInfo
        // 版本状态；旧 v6 及更早状态没有这些字段时，沿用旧的顶层 serverIdentity
        // （保证老客户端看到的 inst_id/peer_route_id 不变）并把版本从旧值 1 起算，
        // 快照填旧格式，使首次内容变化（cost/featureFlag/noise pubkey）立即 bump 到
        // 2（客户端严格大于才接受，不会版本倒退）。
        const baseline = this.serverInfoBaselines.get(gk) || null;
        if (version >= 7 && g.serverIdentity && g.serverIdentity.instId) {
          group.serverIdentity = {
            instId: g.serverIdentity.instId,
            peerRouteId: Long.fromString(String(g.serverIdentity.peerRouteId || '0'), true),
          };
        } else if (baseline && baseline.instId) {
          group.serverIdentity = {
            instId: { ...baseline.instId },
            peerRouteId: Long.fromString(String(baseline.peerRouteId || '0'), true),
          };
        } else {
          const legacy = this.serverIdentity || this.ensureServerIdentity();
          group.serverIdentity = {
            instId: { ...legacy.instId },
            peerRouteId: legacy.peerRouteId,
          };
        }
        if (version >= 7 && g.serverInfo && Number.isInteger(Number(g.serverInfo.version))
            && Number(g.serverInfo.version) >= 1) {
          group.serverInfo = {
            version: Number(g.serverInfo.version),
            lastUpdate: Number(g.serverInfo.lastUpdate) || Date.now(),
            snapshot: typeof g.serverInfo.snapshot === 'string' ? g.serverInfo.snapshot : null,
          };
        } else if (version >= 8 && baseline && Number(baseline.version) >= 1) {
          // v8 状态分组级 serverInfo 缺失（旧 bug 丢组）时用顶层基线恢复，快照置空触发 bump
          group.serverInfo = {
            version: Number(baseline.version),
            lastUpdate: Date.now(),
            snapshot: null,
          };
        } else {
          group.serverInfo = {
            version: 1,
            lastUpdate: Date.now(),
            snapshot: this._legacyServerInfoSnapshot(group, group.serverIdentity),
          };
        }
        this._recordServerInfoBaseline(gk, group, group.serverInfo.version);
        for (const [pidStr, entry] of Object.entries(g.infos || {})) {
          const pid = Number(pidStr);
          if (!Number.isInteger(pid)) continue;
          // v1 格式：直接是 info；v2+ 格式：{info, raw, source?}
          const info = version >= 2 ? entry?.info : entry;
          const raw = version >= 2 && Array.isArray(entry?.raw)
            ? Uint8Array.from(entry.raw)
            : null;
          const source = version >= 3 && entry?.source === 'transit' ? 'transit' : 'direct';
          if (!info) continue;
          group.infos.set(pid, reviveInfo(info));
          group.infoSource.set(pid, source);
          if (raw) group.rawInfos.set(pid, raw);
          // v4：恢复老化时间戳与上报者（无则视为刚加载，宽限一个周期）
          if (version >= 4 && Number.isFinite(entry?.updated)) {
            group.infoUpdatedAt.set(pid, Number(entry.updated));
          } else {
            group.infoUpdatedAt.set(pid, Date.now());
          }
          if (source === 'transit' && version >= 4 && Array.isArray(entry?.reporters)) {
            group.infoReporters.set(pid, new Set(entry.reporters.map(Number)));
          } else if (source === 'transit') {
            group.infoReporters.set(pid, new Set());
          }
        }
        // 真实连接行恢复（官方 conn_map 跨休眠保留；旧状态无此字段则空）
        if (g?.connMap && typeof g.connMap === 'object') {
          for (const [pidStr, row] of Object.entries(g.connMap)) {
            const pid = Number(pidStr);
            if (!Number.isInteger(pid) || pid <= 0 || pid === this.config.serverPeerId) continue;
            const version = Number(row?.version);
            if (!Number.isInteger(version) || version < 0) continue;
            const connected = new Set(
              (Array.isArray(row.connected) ? row.connected : [])
                .map(Number).filter((x) => Number.isInteger(x) && x > 0)
            );
            group.connMap.set(pid, {
              connected,
              version,
              updatedAt: Number(row.updatedAt) || Date.now(),
              selfReported: !!row.selfReported,
            });
          }
        }
        // v9（DO 驱逐/重建重连宽限）：
        // - v9 快照：读取已持久化的宽限（即使已过期也不重新武装），并对
        //   「写盘时仍在线（onlinePeers）但恢复时连接已不在」的恢复条目给
        //   一次重连宽限（deadline 随状态落盘，后续唤醒不会延长）；
        // - v8 及更早迁移：对恢复出来的条目一次性武装宽限
        //   routeRestoreGraceMs（90s 不可达 + 30s 重连余量），并随 v9 落盘。
        const restoredPids = new Set([
          ...group.infos.keys(),
          ...(group.connMap ? group.connMap.keys() : []),
        ]);
        if (version >= 9) {
          const savedGrace = g.restoreGrace && typeof g.restoreGrace === 'object'
            ? g.restoreGrace : null;
          if (savedGrace) {
            for (const [pidStr, untilRaw] of Object.entries(savedGrace)) {
              const pid = Number(pidStr);
              const until = Number(untilRaw);
              if (Number.isInteger(pid) && restoredPids.has(pid)
                  // 已过期的持久宽限视为不存在：否则会挡住下一次
                  // 「全部连接丢失」重建时的一次性（重新）武装（T9-fast new2：
                  // rehydrate 临时武装的 transit 宽限到期后，evict 恢复被它
                  // 阻塞而误删在线 transit 设备）。
                  && Number.isFinite(until) && until > nowMs) {
                group.restoreGrace.set(pid, until);
              }
            }
          }
          if (restoreGraceMs > 0 && Array.isArray(g.onlinePeers)) {
            const until = nowMs + restoreGraceMs;
            const onlineAtSave = g.onlinePeers
              .map(Number).filter((x) => Number.isInteger(x) && x > 0);
            for (const pid of onlineAtSave) {
              if (restoredPids.has(pid) && !group.restoreGrace.has(pid)) {
                group.restoreGrace.set(pid, until);
              }
            }
            // 自审 #1（中）：写盘时组内有在线设备、恢复时却一个活连接都没有
            // （DO 驱逐/平台关闭全部连接）：新实例拓扑为空，经这些在线设备
            // 可达的 transit 条目与 connMap-only 行会被 90s 不可达层误删
            // （稳定 session id 让客户端不补发，要等下一次 hourly bump）。
            // 因此对该组全部恢复条目给一次重连宽限（deadline = 本次加载 + 宽限，
            // 大于残留的旧 deadline 时覆盖）。每次「全部连接丢失」的驱逐是
            // 一个新事件，窗口从本次驱逐起算；普通休眠唤醒（socket 随
            // attachment 存活，group.peers 非空）不走本分支，不会延长宽限；
            // 到期后照常按 90s/3660s 清理。
            if (onlineAtSave.length > 0 && group.peers.size === 0) {
              for (const pid of restoredPids) {
                const cur = group.restoreGrace.get(pid);
                if (cur === undefined || cur < until) group.restoreGrace.set(pid, until);
              }
            }
          }
        } else if (restoreGraceMs > 0) {
          const until = nowMs + restoreGraceMs;
          for (const pid of restoredPids) group.restoreGrace.set(pid, until);
        }
        // v4：恢复空分组计时（该分组若当前无在线节点）
        if (group.peers.size === 0) {
          group.emptySince = version >= 4 && Number.isFinite(g?.emptySince)
            ? Number(g.emptySince)
            : Date.now();
        }
      }
    } catch (e) {
      // 持久化数据损坏：丢弃全部持久化派生状态（身份/摘要/路由条目），等待客户端重新同步；
      // 但必须保留 groups 里休眠唤醒时已登记的存活连接（peers/connVersions/sessions/peerCenter），
      // 全清会让这些 socket 因 _peerId 已非空而无法重新握手，成为收不到转发的僵尸连接。
      // 抛给上层（room._init 的 catch）感知并记录——此前静默吞掉，故障不可见。
      this.serverIdentity = null;
      this.digestRegistry.clear();
      for (const g of this.groups.values()) {
        g.infos.clear();
        g.rawInfos.clear();
        g.infoSource.clear();
        g.infoUpdatedAt.clear();
        g.infoReporters.clear();
        if (g.restoreGrace) g.restoreGrace.clear();
        if (g.connMap) g.connMap.clear();
        g.serverConnSig = null;
        // 兜底：保留该组持久版本基线/身份，版本不得回退（下次 bump 严格大于旧值）
        const gk = this._keyOfGroup(g);
        const base = gk ? this.serverInfoBaselines.get(gk) : null;
        g.serverInfo = {
          version: base ? Number(base.version) || 0 : 0,
          lastUpdate: 0,
          snapshot: null,
        };
        g.serverIdentity = base && base.instId
          ? {
            instId: { ...base.instId },
            peerRouteId: Long.fromString(String(base.peerRouteId || '0'), true),
          }
          : null;
        // 空分组计时归一（有存活连接的组不允许再被空组清扫）
        g.emptySince = g.peers.size === 0 ? Date.now() : null;
      }
      throw e;
    }
  }
}

/** 从 groupKey 还原网络名：key = "<网络名>:<hex 摘要>"，hex 不含冒号 */
function networkNameOfKey(groupKey) {
  const idx = groupKey.lastIndexOf(':');
  return idx > 0 ? groupKey.slice(0, idx) : groupKey;
}

/**
 * 旧状态中可能出现的「已知最大版本号」：旧 v5 的 toPersisted 只存了
 * connVersionEpoch，没有逐 peer 版本；这里额外兼容可能被写入/注入的
 * connVersions / foreignVersions / connVersionMax 字段，取最大值参与迁移。
 */
function legacyMaxKnownVersion(saved) {
  let max = 0;
  const consider = (v) => {
    const n = Number(v);
    if (Number.isInteger(n) && n > max && n >= 0 && n <= CONN_VERSION_MAX) max = n;
  };
  if (!saved || typeof saved !== 'object') return 0;
  consider(saved.connVersionMax);
  const groups = saved.groups && typeof saved.groups === 'object' ? saved.groups : {};
  for (const g of Object.values(groups)) {
    if (!g || typeof g !== 'object') continue;
    if (g.connVersions && typeof g.connVersions === 'object') {
      for (const v of Object.values(g.connVersions)) consider(v);
    }
    if (g.foreignVersions && typeof g.foreignVersions === 'object') {
      for (const v of Object.values(g.foreignVersions)) consider(v);
    }
  }
  return max;
}

/** JSON 反序列化后恢复 Long 字段 */
function reviveInfo(info) {
  const out = { ...info };
  if (out.peerRouteId != null && !Long.isLong(out.peerRouteId)) {
    out.peerRouteId = Long.fromValue(out.peerRouteId, true);
  }
  if (out.lastUpdate && out.lastUpdate.seconds != null && !Long.isLong(out.lastUpdate.seconds)) {
    out.lastUpdate = {
      ...out.lastUpdate,
      seconds: Long.fromValue(out.lastUpdate.seconds, true),
    };
  }
  return out;
}
