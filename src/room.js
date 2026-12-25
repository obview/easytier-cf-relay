/**
 * RelayRoom —— 承载 EasyTier WebSocket 中继的 Durable Object。
 *
 * 核心设计（针对旧实现的修复）：
 * 1. WebSocket Hibernation API：acceptWebSocket + alarm 清扫，全程无 setInterval。
 *    DO 可在无事件时休眠，时长计费趋近于零；这是 teleseon/icesoulhanxi 未做到的
 *    （teleseon 用 setInterval 心跳导致 DO 永不休眠）。
 * 2. 幽灵节点三重防线：
 *    a) 握手超时：连接后 HANDSHAKE_TIMEOUT_MS 内未完成握手 -> 关闭；
 *    b) 空闲超时：PEER_IDLE_TIMEOUT_MS（> 客户端最大 ping 间隔 32s）无任何消息 -> 关闭；
 *    c) 主动探活：空闲超过 SERVER_PING_IDLE_MS 时服务端发 Ping，半开连接会因
 *       写失败触发 close 事件而被立即清理（比等超时快得多）。
 * 3. 同 peerId 重连：旧连接被新连接顶替时立即关闭旧连接（4000）。
 * 4. lastSeen 双通道：运行时 auto-timestamp（若可用）+ 节流 attachment 同步兜底，
 *    休眠唤醒后仍能正确判定空闲。
 * 5. 房间状态（peer 信息、摘要注册表、服务端身份）持久化到 DO storage，
 *    休眠/重启后路由信息立即恢复。
 */
import {
  PacketType, HeaderFlags, MAX_FORWARD_COUNTER, MAGIC, VERSION,
  SERVER_FEATURES, LIVENESS_ECHO_FEATURE,
  ROUTE_INFO_TTL_MS, ROUTE_INFO_UNREACHABLE_MS, ROUTE_INFO_RESTORE_GRACE_MS, GROUP_AUTO_DELETE_MS,
  MAX_SYNC_ITEMS, MAX_ROUTE_INFO_BYTES, MAX_ROUTES_PER_GROUP, MAX_DIRECT_PEERS_REPORT,
  FULL_RESYNC_COOLDOWN_MS, MAX_NETWORK_NAME_BYTES, WS_CLOSE,
  RPC_MERGER_TTL_MS,
} from './constants.js';
import { parseHeader, buildPacket, bumpForward, payloadOf } from './packet.js';
import { encodeWindowReport, decodeWindowReport, EMPTY_TRAFFIC_REPORT } from './bandwidth.js';
import {
  PeerManager, resolveGroupKey, sessionWireIsInitiator, UPDATE_PEER_INFO_PERIOD_MS,
} from './peer_manager.js';
import {
  protoTypes, buildRpcRequest, encodeRoutePush, handleRpcRequest, handleRpcResponse,
} from './rpc.js';
import { toU64Long, randomU64Long, longToString } from './proto.js';
import { bytesToHex, randomBytes } from './siphash.js';
import { createSecureSession, restoreSecureSession } from './wasm_secure.js';
import {
  parseAllowedNetworks, isNetworkNameAllowed, isDigestAllowed,
  preservePersistedSendState,
  SECURE_SKIP_ENCRYPT_TYPES, SECURE_PACKET_TYPE,
} from './secure.js';

const WS_OPEN = 1;
const STATE_KEY = 'room_state';
const BOOT_KEY = 'room_boot';
const ATTACH_SYNC_INTERVAL_MS = 5000;
const RETRY_AFTER_SEC = '60'; // 403/429 响应建议客户端退避时长（秒）

function str(env, key, def) {
  const v = env && env[key];
  return v === undefined || v === null || v === '' ? def : String(v);
}

function bool(env, key, def) {
  const v = str(env, key, def ? '1' : '0');
  return v === '1' || v === 'true' || v === 'yes';
}

function int(env, key, def) {
  const v = Number(str(env, key, String(def)));
  return Number.isFinite(v) && v > 0 ? v : def;
}

/** 同 int，但允许 0（用于"0=禁用"类配置） */
function intOrZero(env, key, def) {
  const raw = str(env, key, '');
  if (raw === '') return def;
  const v = Number(raw);
  return Number.isFinite(v) && v >= 0 ? v : def;
}

export function buildConfig(env) {
  // 启动期可感知的问题（如配置项解析失败）：由 RelayRoom 构造器在 logger 就绪后逐条 warn
  const warnings = [];
  // 仅 dev（必须同时 DEV_FORCE_REHYDRATE=1）生效的时钟缩放：把与客户端
  // 3600s/3660s 配对的周期（中继自身 RoutePeerInfo bump 周期、3660s 死亡层）
  // 按同一倍数缩短，用于加速时钟真机测试（T9-fast）。生产缺省 DEV_CLOCK_SCALE=1，
  // 且 DEV_FORCE_REHYDRATE 未开时即使误配也强制按 1 处理。
  // 客户端没缩的常数（90s 不可达、45s initiator 活性/保活、75s 空闲、40s Ping 探活、
  // 15s alarm 等）不缩放。
  const devForceRehydrate = bool(env, 'DEV_FORCE_REHYDRATE', false);
  const rawDevClockScale = Number(str(env, 'DEV_CLOCK_SCALE', '1'));
  const devClockScale = devForceRehydrate
    && Number.isFinite(rawDevClockScale) && rawDevClockScale > 1
    ? Math.min(rawDevClockScale, 100)
    : 1;
  const scaleClock = (ms) => Math.max(1, Math.round(ms / devClockScale));
  const serverNetworkName = str(env, 'SERVER_NETWORK_NAME', 'public_server');
  const allowedNetworks = parseAllowedNetworks(
    str(env, 'ALLOWED_NETWORKS', ''), warnings, serverNetworkName
  );
  const localPrivateKey = str(env, 'LOCAL_PRIVATE_KEY', '');
  const localPublicKey = str(env, 'LOCAL_PUBLIC_KEY', '');
  const requireSecureMode = bool(env, 'REQUIRE_SECURE_MODE', true);
  if (requireSecureMode && (!localPrivateKey || !localPublicKey)) {
    warnings.push(
      'REQUIRE_SECURE_MODE=1 但未配置 LOCAL_PRIVATE_KEY/LOCAL_PUBLIC_KEY：所有 WebSocket 升级将被拒绝（503，fail-closed）'
    );
  }
  return {
    // 官方语义：设备只跟编号最小（或 NoPAT/OpenInternet）的邻居同步路由，
    // PeerCenter 也选最小编号（public server 已被排除）。旧值 10000001
    // 是全网最小，中继霸占全网同步、真实拓扑断流；改大到接近 u32 上限，
    // 同步对象回到设备彼此之间，中继只当普通节点转发真实连接行。
    serverPeerId: int(env, 'SERVER_PEER_ID', 4294967294) >>> 0,
    serverNetworkName,
    serverHostname: str(env, 'SERVER_HOSTNAME', 'easytier-cf-relay'),
    serverVersionStr: str(env, 'SERVER_VERSION_STR', 'easytier-cf-relay/2.0.0-personal.2'),
    // ---- EasyTier Secure Mode（SharedNode / 共享节点身份）----
    // 中继不持有网络密钥：ALLOWED_NETWORKS = [{"network_name","digest_hex"}]
    // 按 Secret 注入；白名单按「网络名 + 摘要」双校验（msg1 查名、msg3 查摘要）。
    requireSecureMode,
    allowedNetworks,
    localPrivateKey,
    localPublicKey,
    // 仅 dev 生效的休眠恢复强制演练开关（生产默认 0；index.js 仅回环地址可触发）
    devForceRehydrate,
    // 仅 dev 生效的时钟缩放倍数（生产恒 1；见 buildConfig 顶部注释）
    devClockScale,
    avoidRelayData: bool(env, 'AVOID_RELAY_DATA', true),
    relayData: bool(env, 'RELAY_DATA', true),
    // Step 6 / REVIEW R2：中继默认只当响应方（responder），不主动作为 initiator
    // 每 10s 推送；需要时可显式开启（复用现有 alarm 节奏，不新增请求路径）。
    relayInitiatorEnabled: bool(env, 'RELAY_INITIATOR_ENABLED', false),
    // secure.6：中继在无客户端 initiator 的会话上按官方角色声明 initiator 时，
    // 官方客户端 45s（INITIATOR_SESSION_LIVENESS_TIMEOUT）无入站 sync 会清角色并
    // stop_session；这里在既有 alarm 内定期发空 SyncRouteInfo 保活（不新增定时器），
    // 默认 25s（随 15s alarm 约每 30s 一次，<45s），0 可关闭。R2 额度评估见 REPORT。
    relayInitiatorKeepaliveMs: intOrZero(env, 'RELAY_INITIATOR_KEEPALIVE_MS', 25000),
    maxPeersPerRoom: int(env, 'MAX_PEERS_PER_ROOM', 64),
    // 单 IP 并发连接上限（v1.4.1）：防单 IP 用普通握手占满房间（0 = 关闭）。
    // 仅 DO 升级层权威检查（边缘层无状态无法计数）；同 NAT 多节点共享出口 IP，
    // 默认 6 兼顾绝大多数场景。
    maxConnsPerIp: intOrZero(env, 'MAX_CONNS_PER_IP', 6),
    // 单连接消息速率上限（v1.5，事前限流）：每连接每秒消息数，持续超限断开
    // （4008 rate limited）。EasyTier 心跳 8s 1 个、路由同步爆发每秒数十个，
    // 默认 50 非常宽裕；0 = 关闭
    msgRateLimitPerSec: intOrZero(env, 'MSG_RATE_LIMIT_PER_SEC', 50),
    // 每分组 peer 上限（v1.5）：单个网络分组的在线节点数上限，防单网络吃满
    // 整个房间影响其它网络；0 = 不限（仅受房间总上限约束）
    maxPeersPerGroup: intOrZero(env, 'MAX_PEERS_PER_GROUP', 32),
    // v1.7.0-secure.4（COMPARE B10/C4/K6）：默认出/入站消息上限放宽到 2 MiB，
    // 与 maxRoutesPerGroup(512) × maxRouteInfoBytes(2048) = 1 MiB 的自洽不变量配合。
    maxMessageBytes: int(env, 'MAX_MESSAGE_BYTES', 2 * 1024 * 1024),
    handshakeTimeoutMs: int(env, 'HANDSHAKE_TIMEOUT_MS', 15000),
    peerIdleTimeoutMs: int(env, 'PEER_IDLE_TIMEOUT_MS', 75000),
    serverPingIdleMs: int(env, 'SERVER_PING_IDLE_MS', 40000),
    sweepIntervalMs: int(env, 'SWEEP_INTERVAL_MS', 15000),
    // 空闲退避（v1.4.0）：房间无连接且无脏数据时的 alarm 间隔（0 = 关闭，退回 sweepIntervalMs）
    sweepIdleIntervalMs: intOrZero(env, 'SWEEP_IDLE_INTERVAL_MS', 300_000),
    strictDigest: bool(env, 'STRICT_DIGEST', true),
    logLevel: str(env, 'LOG_LEVEL', 'info'),
    // 幽灵节点老化（官方 clear_expired_peer 语义，见 constants.js 注释）
    // 中继自身 RoutePeerInfo 周期 bump（官方 UPDATE_PEER_INFO_PERIOD=3600s）。
    // 固定用常数（仅随 DEV_CLOCK_SCALE 缩放）：不对外暴露 env，避免误配成
    // 大于死亡层导致客户端 3660s 后删除中继自身条目（自审 #2）。
    updatePeerInfoPeriodMs: scaleClock(UPDATE_PEER_INFO_PERIOD_MS),
    // 3660s 死亡层（与客户端 REMOVE_DEAD_PEER_INFO_AFTER 配对，随 devClockScale 缩放）
    routeInfoTtlMs: scaleClock(int(env, 'ROUTE_INFO_TTL_MS', ROUTE_INFO_TTL_MS)),
    // 90s 不可达层（客户端未缩，中继也不缩）
    routeInfoUnreachableMs: int(env, 'ROUTE_INFO_UNREACHABLE_MS', ROUTE_INFO_UNREACHABLE_MS),
    // DO 驱逐/重建后恢复条目的重连宽限（90s 不可达 + 30s 余量；客户端未缩，不缩放；0 关闭）
    routeRestoreGraceMs: intOrZero(env, 'ROUTE_RESTORE_GRACE_MS', ROUTE_INFO_RESTORE_GRACE_MS),
    // 空分组自动删除宽限（0 = 关闭）
    groupAutoDeleteMs: intOrZero(env, 'GROUP_AUTO_DELETE_MS', GROUP_AUTO_DELETE_MS),
    // ---- 资源滥用防线（语义见 constants.js；0 = 关闭该防线）----
    // 上限自洽不变量：maxRoutesPerGroup × maxRouteInfoBytes < maxMessageBytes，
    // 违反时构造函数日志 warn（合法全量推送可能被出站硬闸丢弃）。
    maxSyncItems: intOrZero(env, 'MAX_SYNC_ITEMS', MAX_SYNC_ITEMS),
    maxRouteInfoBytes: intOrZero(env, 'MAX_ROUTE_INFO_BYTES', MAX_ROUTE_INFO_BYTES),
    maxRoutesPerGroup: intOrZero(env, 'MAX_ROUTES_PER_GROUP', MAX_ROUTES_PER_GROUP),
    maxDirectPeersReport: intOrZero(env, 'MAX_DIRECT_PEERS_REPORT', MAX_DIRECT_PEERS_REPORT),
    fullResyncCooldownMs: intOrZero(env, 'FULL_RESYNC_COOLDOWN_MS', FULL_RESYNC_COOLDOWN_MS),
    maxNetworkNameBytes: intOrZero(env, 'MAX_NETWORK_NAME_BYTES', MAX_NETWORK_NAME_BYTES),
    warnings,
  };
}

const LOG_LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

function makeLogger(level) {
  const threshold = LOG_LEVELS[level] ?? 20;
  const log = (lv, prefix, msg) => {
    if (LOG_LEVELS[lv] >= threshold) console.log(`[${prefix}] ${msg}`);
  };
  return {
    debug: (m) => log('debug', 'debug', m),
    info: (m) => log('info', 'info', m),
    warn: (m) => log('warn', 'warn', m),
    error: (m) => log('error', 'err', m),
  };
}

export class RelayRoom {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.config = buildConfig(env);
    this.log = makeLogger(this.config.logLevel);
    for (const w of this.config.warnings || []) this.log.warn(w);
    // 上限自洽检查（资源滥用防线，见 constants.js 注释）：仅提醒不阻断，
    // 防止运维改大条目上限后合法全量推送被出站硬闸误丢
    if (this.config.maxRoutesPerGroup > 0 && this.config.maxRouteInfoBytes > 0
        && this.config.maxRoutesPerGroup * this.config.maxRouteInfoBytes >= this.config.maxMessageBytes) {
      this.log.warn(
        `cap mismatch: MAX_ROUTES_PER_GROUP(${this.config.maxRoutesPerGroup}) x ` +
        `MAX_ROUTE_INFO_BYTES(${this.config.maxRouteInfoBytes}) >= ` +
        `MAX_MESSAGE_BYTES(${this.config.maxMessageBytes}) — 合法全量推送可能触发出站硬闸，请调小前两者或调大 MAX_MESSAGE_BYTES`
      );
    }
    this.pm = new PeerManager(this.config);
    this.pm.onWarn = (msg) => this.log.warn(msg);
    this.types = protoTypes();
    this.counters = {
      msgsIn: 0, msgsOut: 0, bytesIn: 0, bytesOut: 0,
      forwards: 0, connsTotal: 0, errors: 0, forgeries: 0,
      // 单 IP 并发上限拦截次数（v1.4.1，DO 升级层口径）
      ipLimited: 0,
      // 单连接速率限制断开次数（v1.5，DO 层口径）
      rateLimited: 0,
      // 分组节点上限拒绝次数（v1.5，DO 层口径）
      groupLimited: 0,
      // Step 9（K4）：房间满拒绝次数 + 握手拒绝可观测（房间满不再静默关闭）
      roomFull: 0,
      // Step 9（K1）：安全直达中继包 from 非法/非已知成员被丢弃次数
      secureForgedDirect: 0,
      // secure.6：安全模式 transit（中继作为中间一跳）包 from/to 非法被丢弃次数
      secureForgedTransit: 0,
      // secure.6：安全 transit 目标离线/不可达被丢弃次数（非伪造，普通业务丢包）
      secureTransitDropped: 0,
      // Step 9：路由条目被拒绝次数（超限/畸形等）
      routeRejected: 0,
      // ---- 资源滥用防线计数（全部为内存计数，零写入开销）----
      // 路由表无下一跳丢弃次数（Step 4 C10：官方 send_msg_internal RouteError(None)）
      routeDropped: 0,
      // 单帧路由条目数超限整帧拒绝次数（MAX_SYNC_ITEMS，4009）
      routeFlooded: 0,
      // 单条条目超字节上限丢弃次数（MAX_ROUTE_INFO_BYTES）
      routeOversized: 0,
      // 分组条目总数超限拒绝次数（MAX_ROUTES_PER_GROUP）
      routeCapped: 0,
      // 出站单帧超过 MAX_MESSAGE_BYTES 丢弃次数（触发即说明状态被异常注入）
      outboundDropped: 0,
      // GetGlobalPeerMap 全量响应冷却拦截次数（每连接 1s 一次）
      peerMapCooled: 0,
      // 会话重置（强制全量重推）冷却拦截次数（每连接 1s 一次）
      resyncCooled: 0,
      // 摘要抢占嫌疑次数（同网络名不同摘要；记录按「网络名+IP」去重节流）
      squatSuspect: 0,
      // 落盘降级次数（超预算丢 raw / 裁剪条目）
      flushDegraded: 0,
      // 转发放行次数（v1.7 B10：from ≠ 连接身份且被声称身份非直连——官方多跳
      // 转发语义；确证伪造走 forgeries，本计数只记合法转发放行）
      forwardedFrom: 0,
      // ---- EasyTier Secure Mode（Noise XX / SharedNode）----
      secureHandshakes: 0,      // 完成 Noise 三步 + 白名单校验的会话数
      secureRejected: 0,        // 白名单/握手/明文旧握手等拒绝次数
      secureEncrypted: 0,       // 中继发往节点的控制包加密次数
      secureDecrypted: 0,       // 节点直达中继的加密包解密成功次数
      secureDecryptFailed: 0,   // 解密抛错（AEAD 连续失败/状态异常）次数
      secureDropped: 0,         // 重放/瞬时解密失败被静默丢弃次数
      secureStateErrors: 0,     // attachment 状态持久化失败次数（fail-closed 断连）
      secureAborted: 0,         // 认证完成前客户端主动断开的次数（如 pinned pubkey mismatch）
      rehydrates: 0,            // DEV_FORCE_REHYDRATE 演练次数
      secureSendPaused: 0,      // 仅 dev 暂停中继加密发送时被抑制的帧数
    };
    // 仅 dev：暂停中继加密发送（由 /__dev/secure-send + 回环请求设置；生产恒 false）
    this._devPauseSecureSend = false;
    this.startedAt = Date.now();
    this._dirty = false;
    this._dirtySeq = 0;
    this._routeDirty = false;
    this._flushInFlight = null;
    this._storageFlushAt = 0;
    // v1.7 B9：RPC 分片重组在途事务表（官方 PacketMerger；经 _rpcCtx 供 rpc 层读写）
    this.rpcMerger = new Map();
    this._initPromise = this._init().catch((e) => {
      this.log.error(`init failed: ${e && e.stack || e}`);
    });
  }

  async _init() {
    // 1) 恢复休眠前已存在的 socket（attachment 带回元数据）
    for (const ws of this.state.getWebSockets()) {
      this._restoreSocket(ws);
    }
    // 2) 载入持久化状态
    try {
      const saved = await this.state.storage.get(STATE_KEY);
      if (saved) this.pm.loadPersisted(saved);
    } catch (e) {
      this.log.warn(`load state failed: ${e.message}`);
    }
    // 2b) 每次 DO 启动/恢复在已持久化 highWater 上加安全余量（> 允许未落盘窗口），
    // 并先落盘再处理任何请求。客户端跨 DO 驱逐保留已接收的 conn_map 且只接受
    // 严格更大的版本；恢复后新版本严格大于恢复前所有已发出版本（详见 REPORT.md §10）。
    this.pm.restoreConnVersionHighWater();
    // secure.5（REPORT §13）：中继自身 serverInfo 版本基线取 max(持久值, 当前)+1，
    // 保证分组重建/DO 唤醒/坏状态兜底后版本永不回退（先于下方首次 flush）。
    for (const b of this.pm.restoreServerInfoHighWater()) {
      this.log.info(
        `server route info baseline restored group=${b.groupKey} version=${b.version}`
      );
    }
    // 恢复出来的存活连接（attachment 已由 _restoreSocket 登记进 g.peers）：
    // 立即刷新其在线时间基线并随下面的初始 flush 落盘（不新增唤醒，R2）。
    this.pm.refreshOnlinePeerBaselines(Date.now());
    this._dirty = true;
    if (!await this._flushState()) {
      this.log.warn(
        'initial state flush failed; conn version highWater will be flushed before first route push'
      );
    }
    // 3) 运行时长：持久化房间创建时间（DO 休眠唤醒/重建后不重置）
    try {
      const boot = await this.state.storage.get(BOOT_KEY);
      if (boot && Number(boot.bootAt) > 0) {
        this.startedAt = Number(boot.bootAt);
      } else {
        await this.state.storage.put(BOOT_KEY, { bootAt: this.startedAt });
      }
    } catch (e) {
      this.log.warn(`load boot time failed: ${e.message}`);
    }
    // 5) 确保清扫 alarm 存在
    await this._ensureAlarm();
  }

  async _ensureAlarm() {
    try {
      const current = await this.state.storage.getAlarm();
      if (current === null) {
        await this.state.storage.setAlarm(Date.now() + this.config.sweepIntervalMs);
      }
    } catch (e) {
      this.log.warn(`set alarm failed: ${e.message}`);
    }
  }

  // -------------------------------------------------------------------
  // HTTP 入口（来自 Worker fetch 转发）
  // -------------------------------------------------------------------

  async fetch(request) {
    await this._initPromise;
    const url = new URL(request.url);
    const path = url.pathname;

    // 安全守卫：内部端点（仅 dev 演练）只接受 Worker 入口改写转发（无 Upgrade 头）。
    // Worker 入口会把带 Upgrade 头的任意路径请求原样转发到 DO——若不拦截，
    // 攻击者可用「Upgrade: websocket 头 + /internal/* 路径」直达内部端点。
    if (path.startsWith('/internal/') && request.headers.get('Upgrade') === 'websocket') {
      return new Response('Not found', { status: 404 });
    }

    // 仅 dev：强制丢弃内存 SecurePeer/房间状态并按 attachment + DO storage 重建
    // （用于本地模拟 Hibernation 唤醒；Worker 入口已限制仅回环 + env 开关 + 内部头）。
    if (path === '/internal/dev/rehydrate' && request.method === 'POST') {
      if (!this.config.devForceRehydrate
          || request.headers.get('x-etcf-dev-loopback') !== '1') {
        return new Response('Not found', { status: 404 });
      }
      return Response.json(await this._devForceRehydrate());
    }
    // 仅 dev：模拟 DO 被驱逐（所有 WS 关闭 + 内存丢弃 + 只按 storage 恢复 +
    // 在客户端重连前跑一轮过期清扫，复现生产 13:51/19:25 形态）。
    if (path === '/internal/dev/evict' && request.method === 'POST') {
      if (!this.config.devForceRehydrate
          || request.headers.get('x-etcf-dev-loopback') !== '1') {
        return new Response('Not found', { status: 404 });
      }
      return Response.json(await this._devForceEvict());
    }
    // 仅 dev：暂停/恢复中继加密发送（加密前返回，不消耗 epoch/seq）
    if (path === '/internal/dev/secure-send' && request.method === 'POST') {
      if (!this.config.devForceRehydrate
          || request.headers.get('x-etcf-dev-loopback') !== '1') {
        return new Response('Not found', { status: 404 });
      }
      const body = await this._readBody(request);
      this._devPauseSecureSend = body && body.paused === true;
      this.log.info(`dev secure send paused=${this._devPauseSecureSend}`);
      return Response.json({ ok: true, paused: this._devPauseSecureSend });
    }
    // 仅 dev：主动对全部已认证连接强制全量路由推送（模拟路由变化/RPC 触发）
    if (path === '/internal/dev/route-push' && request.method === 'POST') {
      if (!this.config.devForceRehydrate
          || request.headers.get('x-etcf-dev-loopback') !== '1') {
        return new Response('Not found', { status: 404 });
      }
      let pushed = 0;
      for (const ws of this.state.getWebSockets()) {
        if (ws._peerId != null && ws._groupKey && ws._securePhase === 'ready') {
          await this._pushRoute(ws, true);
          pushed += 1;
        }
      }
      return Response.json({ ok: true, pushed });
    }

    // 官方客户端使用用户配置的 URL 路径（默认 /），官方服务端接受任意路径的
    // WebSocket 升级；这里保持一致 —— 路径过滤由 Worker 入口（index.js）负责。
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Expected WebSocket upgrade', { status: 400 });
    }
    const clientIp = request.headers.get('CF-Connecting-IP') || '';
    // 房间满拒绝统一在握手层（4029）：升级层无法识别「同 peerId 重连顶替」，
    // 若在此 429 会把已有节点的重连恢复也一并挡死（v1.5 修复）；握手层有
    // 顶替豁免，且握手超时/速率限制在升级前已兜住滥用。
    // 单 IP 并发连接上限（v1.4.1）：事前限流——
    // 攻击者无需触发任何警报即可用普通握手占满房间，此检查补上该缺口。
    if (this.config.maxConnsPerIp > 0 && clientIp) {
      let same = 0;
      for (const s of this.state.getWebSockets()) {
        if (s.readyState !== WS_OPEN) continue;
        const ip = s._clientIp ?? this._loadAttachment(s).clientIp;
        if (ip === clientIp) same += 1;
      }
      if (same >= this.config.maxConnsPerIp) {
        this.counters.ipLimited += 1;
        this.log.warn(`connection rejected (per-ip limit): ip=${clientIp} open=${same}`);
        return new Response('Too many connections', {
          status: 429,
          headers: { 'retry-after': RETRY_AFTER_SEC },
        });
      }
    }

    // Secure Mode：每条连接一个独立 SecurePeer（Noise XX 握手态 + 会话密码学态）。
    // 中继密钥缺失/非法时 fail-closed（503），绝不降级到明文旧握手。
    let secureSession = null;
    if (this.config.requireSecureMode) {
      if (!this.config.localPrivateKey || !this.config.localPublicKey) {
        this.log.error('secure mode enabled but LOCAL_PRIVATE_KEY/LOCAL_PUBLIC_KEY missing; rejecting upgrade');
        return new Response('Secure mode is not configured', { status: 503 });
      }
      try {
        secureSession = createSecureSession(
          this.config.localPrivateKey, this.config.localPublicKey, this.config.serverPeerId
        );
      } catch (e) {
        this.counters.errors += 1;
        this.log.error(`secure peer init failed: ${e && e.message ? e.message : e}`);
        return new Response('Secure mode configuration is invalid', { status: 503 });
      }
    }
    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    this._acceptSocket(server, clientIp, secureSession);
    return new Response(null, { status: 101, webSocket: client });
  }

  /** 读取 JSON 请求体（解析失败回退空对象——管理端薄路由的既有约定） */
  async _readBody(request) {
    return request.json().catch(() => ({}));
  }

  // -------------------------------------------------------------------
  // Socket 生命周期
  // -------------------------------------------------------------------

  _acceptSocket(ws, clientIp = '', secureSession = null) {
    this.state.acceptWebSocket(ws);
    const now = Date.now();
    this._socketSeq = (this._socketSeq || 0) + 1;
    ws._socketId = this._socketSeq; // 连接标识（DO 生命周期内唯一）
    ws._peerId = null;
    ws._groupKey = null;
    ws._networkName = null;
    ws._domainName = null;
    ws._clientIp = clientIp || null;
    ws._connectedAt = now;
    ws._serverSessionId = randomU64Long();
    ws._weAreInitiator = false;
    ws._lastSeen = now;
    ws._handshakedAt = null;
    ws._lastAttachSync = now;
    ws._serverPingSent = false;
    ws._serverPingPending = false;
    ws._serverPingFailCount = 0;
    ws._serverPingSeq = 0;
    // Secure Mode 连接态：msg1 -> msg3 -> ready；secureState 为 attachment 持久化的
    // 会话密码学状态（root key/epoch/计数器/防重放窗口），每次加解密/握手后刷新。
    ws._secure = secureSession;
    ws._securePhase = secureSession ? 'msg1' : null;
    ws._secureNetworkName = null;
    ws._securePeerId = null;
    ws._secureState = null;
    // 休眠恢复后内存已 import（epoch+1）但尚未用新 epoch 发过包：标记 pending，
    // 在第一次加密前才把新 epoch 写入 attachment（见 _syncSecureState/_send）。
    ws._secureEpochPending = false;
    ws._restoreClosed = false;
    this._saveAttachment(ws, now);
    this.counters.connsTotal += 1;
    this.log.info(`socket accepted (total conns=${this.counters.connsTotal})`);
  }

  _restoreSocket(ws) {
    const meta = this._loadAttachment(ws);
    const now = Date.now();
    this._socketSeq = (this._socketSeq || 0) + 1;
    ws._socketId = this._socketSeq;
    ws._peerId = meta.peerId ?? null;
    ws._groupKey = meta.groupKey ?? null;
    ws._networkName = meta.networkName ?? null;
    ws._domainName = meta.domainName ?? null;
    ws._clientIp = meta.clientIp ?? null; // v1.4.1：随 attachment 恢复（per-IP 计数依赖）
    ws._connectedAt = Number(meta.connectedAt) || now;
    ws._serverSessionId = meta.serverSessionId
      ? toU64Long(meta.serverSessionId)
      : randomU64Long();
    ws._weAreInitiator = !!meta.weAreInitiator;
    // secure.6（idle timeout 修复）：休眠前已持久化的 lastSeen 是最后一次入站消息时间；
    // 旧版 secure.5 的 attachment 可能长期未同步（5s 节流在每次恢复后被 _lastAttachSync=now
    // 重置，首条消息不会写盘），在线设备会被误判 >75s 空闲。对「仍存活于
    // getWebSockets() 但 lastSeen 已超空闲阈值」的旧状态，恢复时给一次探活宽限
    // （按 serverPingIdleMs 重置，下一次 alarm 立即探活而不是直接踢掉）。
    const cfg = this.config;
    const rawLastSeen = Number.isFinite(Number(meta.lastSeen))
      ? Number(meta.lastSeen) : (Number(meta.connectedAt) || now);
    ws._lastSeen = rawLastSeen;
    let lastSeenClamped = false;
    if (ws._peerId != null && cfg && now - ws._lastSeen > cfg.peerIdleTimeoutMs) {
      const grace = cfg.serverPingIdleMs > 0
        ? Math.min(cfg.serverPingIdleMs, Math.max(0, cfg.peerIdleTimeoutMs - 1000))
        : 0;
      // -1ms 让下一次 alarm 立即触发服务端探活（now-lastSeen > serverPingIdleMs），
      // 而不是等满 15s 节拍或直接按 75s 空闲关闭。
      ws._lastSeen = now - grace - 1;
      lastSeenClamped = true;
    }
    ws._handshakedAt = meta.handshakedAt ?? null;
    // secure.6：置 0 使恢复后第一条入站消息必然立即持久化 lastSeen（修复节流重置 bug）
    ws._lastAttachSync = 0;
    ws._serverPingSent = false;
    ws._serverPingPending = !!meta.serverPingPending;
    ws._serverPingFailCount = Number(meta.serverPingFailCount) || 0;
    ws._serverPingSeq = Number(meta.serverPingSeq) || 0;
    ws._routeWeAreInitiator = !!(meta.routeWeAreInitiator ?? meta.weAreInitiator);
    ws._routeDstIsInitiator = !!meta.routeDstIsInitiator;
    ws._routeDstSessionId = meta.routeDstSessionId != null
      ? String(meta.routeDstSessionId) : null;
    ws._restoreClosed = false;
    // 冷却戳随 attachment 恢复（休眠唤醒后防线不失效）
    ws._lastFullPeerMapAt = Number(meta.lastFullPeerMapAt) || 0;
    ws._lastSessionResetAt = Number(meta.lastSessionResetAt) || 0;
    ws._secure = null;
    ws._securePhase = meta.secure ? 'closed' : null;
    ws._secureNetworkName = meta.securePendingNetwork ?? meta.networkName ?? null;
    ws._securePeerId = meta.securePendingPeerId ?? meta.peerId ?? null;
    ws._secureState = meta.secureState ?? null;

    if (meta.secure) {
      if (!meta.secureState) {
        // secure.6（半程握手修复）：msg1 已处理但 msg3 尚未完成时 DO 被重建，
        // Noise 握手中途态不可从 attachment 恢复（WASM 仅导出会话态）。这里的
        // 连接仍是半程僵尸，必须主动关闭让官方客户端立刻重连，绝不能留着
        // 「WS Connected 但不注册」；同时标记 _restoreClosed 防止本次唤醒里
        // 缓存的 msg3 继续走旧明文路径。
        const pendingPeer = meta.securePendingPeerId ?? meta.peerId ?? '?';
        this.counters.secureAborted = (this.counters.secureAborted || 0) + 1;
        this.log.warn(
          `secure half-handshake socket closed on restore peer=${pendingPeer} ` +
          `phase=${meta.securePhase ?? 'unknown'} (DO rebuilt between msg1 and msg3; client will reconnect)`
        );
        ws._restoreClosed = true;
        ws._secure = null;
        ws._securePhase = 'closed';
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure handshake interrupted');
        ws._peerId = null;
        ws._groupKey = null;
        return;
      }
      if (!this.config.localPrivateKey || !this.config.localPublicKey) {
        this.log.error('cannot restore secure socket: secure keys missing');
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure config missing');
        ws._peerId = null;
        ws._groupKey = null;
        ws._securePhase = 'closed';
        return;
      }
      try {
        const session = restoreSecureSession(
          this.config.localPrivateKey, this.config.localPublicKey,
          this.config.serverPeerId, meta.secureState
        );
        ws._secure = session;
        ws._securePhase = ws._peerId != null ? 'ready' : 'msg1';
        // import_state 已把发送 epoch +1、序号清零，但绝不立即写回 attachment：
        // 持久化状态中的发送 epoch 只有在该 epoch 实际加密过包之后才推进。
        // pending 期间其它持久化路径（_touch/rpc saveAttachment/解密后的
        // _syncSecureState）都会通过 preservePersistedSendState 保留旧发送侧字段。
        ws._secureState = meta.secureState;
        ws._secureEpochPending = true;
        let persistedEpoch = null;
        let memoryEpoch = null;
        try { persistedEpoch = JSON.parse(ws._secureState).send_epoch; } catch { /* ignore */ }
        try { memoryEpoch = JSON.parse(session.exportState()).send_epoch; } catch { /* ignore */ }
        this.log.info(
          `secure state restored from attachment peer=${ws._peerId ?? '?'} ` +
          `phase=${ws._securePhase} persisted_epoch=${persistedEpoch ?? '?'} ` +
          `memory_epoch=${memoryEpoch ?? '?'} (send epoch bumped in memory only; persisted on first encrypted send)`
        );
      } catch (e) {
        this.counters.secureStateErrors += 1;
        this.log.error(`restore secure state failed: ${e && e.message ? e.message : e}`);
        ws._restoreClosed = true;
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure state invalid');
        ws._peerId = null;
        ws._groupKey = null;
        ws._securePhase = 'closed';
        return;
      }
    }

    // 重新注册到分组（未完成握手的 socket 不注册，等待握手或超时清理）。
    // 使用 restorePeer：不删除已持久化/已恢复的该节点路由条目（休眠后路由不丢）
    if (ws._peerId != null && ws._groupKey) {
      this.pm.restorePeer(ws._groupKey, ws._peerId, ws);
      // G6：会话角色随 attachment 恢复，不让休眠恢复静默把角色改回 responder；
      // secure.6：连同 dstIsInitiator/dstSessionId 一并恢复，避免 DO 重建后对
      // 客户端已是 initiator 的会话误报 initiator=true（角色翻转/state_revision）。
      const hasRouteMeta = !!meta.weAreInitiator || !!meta.routeWeAreInitiator
        || !!meta.routeDstIsInitiator || meta.routeDstSessionId != null;
      if (hasRouteMeta) {
        const s = this.pm.getSession(ws._groupKey, ws._peerId, true);
        s.peerId = ws._peerId;
        if (ws._weAreInitiator || ws._routeWeAreInitiator) s.weAreInitiator = true;
        if (meta.routeDstIsInitiator != null) s.dstIsInitiator = !!meta.routeDstIsInitiator;
        if (meta.routeDstSessionId != null) s.dstSessionId = String(meta.routeDstSessionId);
        s.restoreSyncPending = true;
      }
    }
    // 恢复期间修正了 lastSeen 时立即写回，避免下一次唤醒重复宽限
    if (lastSeenClamped) this._saveAttachment(ws);
  }

  _saveAttachment(ws, lastSeenOverride) {
    try {
      ws.serializeAttachment({
        peerId: ws._peerId ?? null,
        groupKey: ws._groupKey ?? null,
        networkName: ws._networkName ?? null,
        domainName: ws._domainName ?? null,
        // clientIp 持久化（v1.4.1）：休眠重启后 per-IP 并发计数与连接列表 IP 展示依赖
        clientIp: ws._clientIp ?? null,
        serverSessionId: ws._serverSessionId ? ws._serverSessionId.toString() : null,
        connectedAt: ws._connectedAt ?? Date.now(),
        handshakedAt: ws._handshakedAt ?? null,
        lastSeen: lastSeenOverride ?? ws._lastSeen ?? Date.now(),
        // 资源滥用防线的每连接冷却戳：随 attachment 持久化，
        // 休眠唤醒后冷却仍然有效（内存戳会随 DO 重启丢失）
        lastFullPeerMapAt: ws._lastFullPeerMapAt ?? 0,
        lastSessionResetAt: ws._lastSessionResetAt ?? 0,
        // Step 6 / G6：会话角色随 attachment 持久化
        weAreInitiator: !!ws._weAreInitiator,
        // EasyTier Secure Mode：指示 + 完整密码学会话状态（受 16,384 字节上限约束）
        secure: !!ws._secure || ws._securePhase != null,
        securePhase: ws._securePhase ?? null,
        secureState: ws._secureState ?? null,
        // secure.6：半程握手身份与服务器 Ping 状态随 attachment 持久化，
        // 使 DO 休眠重建后可准确关闭半程连接、且半开检测不被重建重置。
        securePendingPeerId: ws._securePeerId ?? null,
        securePendingNetwork: ws._secureNetworkName ?? null,
        serverPingPending: !!ws._serverPingPending,
        serverPingFailCount: Number(ws._serverPingFailCount) || 0,
        serverPingSeq: Number(ws._serverPingSeq) || 0,
        // secure.6：路由同步会话角色随 attachment 持久化，DO 重建后不误翻转
        // 客户端已声明/已有的 initiator 角色（官方 peer_ospf_route.rs:2203-2227）。
        routeWeAreInitiator: !!ws._routeWeAreInitiator,
        routeDstIsInitiator: !!ws._routeDstIsInitiator,
        routeDstSessionId: ws._routeDstSessionId ?? null,
      });
      return true;
    } catch (e) {
      // attachment 不可用/超过 16KB：安全会话无法可靠恢复 -> 记错误，调用方决定断连
      if (ws && ws._secure && ws._securePhase === 'ready') {
        this.counters.secureStateErrors += 1;
        this.log.error(`serialize attachment failed for secure peer=${ws._peerId}: ${e && e.message ? e.message : e}`);
      }
      return false;
    }
  }

  /**
   * 导出并持久化 SecurePeer 状态到 attachment。
   * 安全关键：任何改变 epoch/序号/防重放窗口的加解密或握手后都必须调用；
   * 导出或持久化失败时 fail-closed（返回 false，调用方关闭连接，绝不在
   * 状态未落盘的情况下继续发送导致未来恢复复用 nonce）。
   */
  _syncSecureState(ws, opts = {}) {
    if (!ws || !ws._secure || ws._securePhase !== 'ready') return true;
    const useLiveSendEpoch = opts.useLiveSendEpoch === true;
    try {
      let exported = ws._secure.exportState();
      if (ws._secureEpochPending && !useLiveSendEpoch) {
        // 恢复后尚未发过加密包：保留上次持久化的发送 epoch/计数器，只落盘
        // 接收防重放窗口等其它状态，防止无发送唤醒把 epoch 无谓推进。
        exported = preservePersistedSendState(exported, ws._secureState);
      }
      ws._secureState = exported;
    } catch (e) {
      this.counters.secureStateErrors += 1;
      this.log.error(`export secure state failed for peer=${ws._peerId}: ${e && e.message ? e.message : e}`);
      return false;
    }
    if (!this._saveAttachment(ws)) return false;
    // 只有确认新发送状态已持久化后才清除 pending（调用方在加密前先调用）
    if (useLiveSendEpoch && ws._secureEpochPending) ws._secureEpochPending = false;
    return true;
  }

  _loadAttachment(ws) {
    try {
      return ws.deserializeAttachment() || {};
    } catch {
      return {};
    }
  }

  _getLastSeen(ws) {
    if (typeof ws._lastSeen === 'number') return ws._lastSeen;
    const meta = this._loadAttachment(ws);
    return meta.lastSeen ?? meta.connectedAt ?? 0;
  }

  _touch(ws, now) {
    ws._lastSeen = now;
    ws._serverPingSent = false;
    // 节流同步 lastSeen 到 attachment（休眠唤醒后仍可判定空闲）。
    // 说明：EasyTier 的 Ping payload 带自增 seq，无法用 setWebSocketAutoResponse
    // 做精确匹配的自动应答（该 API 仅支持固定字节的请求-应答模板），
    // 每条消息都会唤醒 DO 执行 webSocketMessage，内存 _lastSeen 即为权威值。
    if (now - (ws._lastAttachSync || 0) >= ATTACH_SYNC_INTERVAL_MS) {
      ws._lastAttachSync = now;
      this._saveAttachment(ws, now);
    }
  }

  // -------------------------------------------------------------------
  // WebSocket 事件（Hibernation API）
  // -------------------------------------------------------------------

  async webSocketMessage(ws, message) {
    await this._initPromise;
    let buf;
    if (message instanceof ArrayBuffer) {
      buf = new Uint8Array(message);
    } else if (message instanceof Uint8Array) {
      buf = message;
    } else if (ArrayBuffer.isView(message)) {
      buf = new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
    } else {
      this.log.warn(`unsupported message type: ${typeof message}`);
      return;
    }

    // 恢复时已判定不可恢复并主动关闭的 socket（半程握手/非法安全状态）：
    // 丢弃唤醒瞬间可能已投递的缓冲帧，绝不走旧明文握手路径留下僵尸连接。
    if (ws._restoreClosed === true) return;
    const now = Date.now();
    this._touch(ws, now);
    this.counters.msgsIn += 1;
    this.counters.bytesIn += buf.length;

    // 单连接消息速率限制（v1.5，事前限流）：固定 1s 窗口计数，持续超限断开。
    // 计数包含全部消息类型（任何包都消耗 DO 唤醒与处理）。
    if (this.config.msgRateLimitPerSec > 0) {
      if (now - (ws._rateWindowStart || 0) >= 1000) {
        ws._rateWindowStart = now;
        ws._rateCount = 0;
      }
      ws._rateCount = (ws._rateCount || 0) + 1;
      if (ws._rateCount > this.config.msgRateLimitPerSec) {
        // v1.7 C4：断开指令发出后，运行时仍会投递该连接缓冲的残余消息——不去重
        // 会把「一次断开」重复记账（rateLimited/killsToday/C4 观察窗各爆表，
        // 观察窗会从 1 次断开瞬间凑满 AUTO_BLACKLIST_KILLS 触发误拉黑）
        if (ws._rateKilled) return;
        ws._rateKilled = true;
        this.counters.rateLimited += 1;
        this.log.warn(
          `rate limit exceeded: peer=${ws._peerId} count=${ws._rateCount}/${this.config.msgRateLimitPerSec}/s`
        );
        this._close(ws, WS_CLOSE.RATE_LIMITED, 'rate limited');
        await this._cleanupPeer(ws, 'rate-limited');
        return;
      }
    }

    if (buf.length > this.config.maxMessageBytes) {
      this.log.warn(`oversized message (${buf.length}) from socket, closing`);
      this._close(ws, WS_CLOSE.OVERSIZED, 'oversized');
      return;
    }

    const header = parseHeader(buf);
    if (!header) {
      this.log.warn(`malformed packet (len=${buf.length})`);
      this.counters.errors += 1;
      this._close(ws, WS_CLOSE.MALFORMED, 'malformed');
      return;
    }
    // 官方 PeerConnPinger：非 Pong 的入站消息证明连接活跃，清 Pong 等待/失败计数；
    // Pong 交给 _handlePong 校验 seq 后再清（F9 审核）。
    if (header.packetType !== PacketType.Pong) {
      if (ws._serverPingPending || ws._serverPingFailCount) {
        ws._serverPingPending = false;
        ws._serverPingFailCount = 0;
        this._saveAttachment(ws);
      }
    }

    // EasyTier Secure Mode（Noise XX，SharedNode 身份）：本连接一律走安全桥。
    // 认证前只允许 NoiseHandshakeMsg1/Msg3 与 Ping（其余一律断开）；
    // 认证后直达中继包解密、中继控制包加密、节点间转发包原样透传。
    if (ws._secure) {
      await this._handleSecureMessage(ws, header, buf);
      return;
    }

    // 加密负载：本端不支持与客户端的加密会话（纯中继模式下转发不受影响）。
    if (header.packetType !== PacketType.HandShake &&
        header.packetType !== PacketType.Ping &&
        header.packetType !== PacketType.Pong &&
        (header.flags & HeaderFlags.ENCRYPTED)) {
      // 目标为本端却加密 -> 无法处理；转发场景不受影响（原样透传）
      if (header.toPeerId === this.config.serverPeerId) {
        this.log.debug(`drop encrypted packet addressed to server (type=${header.packetType})`);
        return;
      }
    }

    // v1.4.2 安全修复（外部安全加固）：未握手不处理任何 RPC（V-03 不退，
    // 匿名连接既不能驱动路由会话状态机、也不允许经其转发）；from ≡ 连接身份校验
    // 按 v1.7 B10 改为【直连在线判据】：fromPeerId ≠ 连接身份时——
    // a) 被声称身份在本组【直连在线】（有自己的连接）→ 确证伪造：该身份不可能
    //    经由他人连接发话，丢弃 + forgeries（冒名 SyncRouteInfo / 冒名
    //    ReportPeers / 伪造 RpcResp 清会话 防线不退）；
    // b) 被声称身份【非直连】→ 官方多跳转发语义放行（转发保持原始 from，官方
    //    非 secure 模式无连接身份校验）：生产 2026-11-21 实锤的父节点替子节点
    //    转发形态（drop forged rpc ×63，conn_peer 6 连接、claims 9+ PeerId）
    //    即此类，v1.4.2 的无差别校验把子节点密集网络的 RPC 全部丢弃。
    //    残余暴露面 = 非直连身份可被同组连接冒名（与官方语义等同，端到端加密
    //    在客户端层；收紧路径 secure mode——技术文档安全边界）。
    if (header.packetType === PacketType.RpcReq || header.packetType === PacketType.RpcResp) {
      if (ws._peerId == null) return;
      // v1.7 复核修复：本地会话态 RPC 路径同步补冒充中继自身 / 非法 from 的硬拒
      //（v1.4.2 的 from≡身份防线被 B10 放宽后，serverPeerId 恒非直连会被当成
      // 「非直连多跳」放行，可注入 PeerCenter/伪路由；_forward 侧本已有硬拒）
      if (header.fromPeerId !== ws._peerId
          && (header.fromPeerId === this.config.serverPeerId
            || header.fromPeerId <= 0
            || this._isDirectlyConnected(ws, header.fromPeerId))) {
        this.counters.forgeries += 1;
        this.log.warn(`drop forged rpc: conn_peer=${ws._peerId} claims from=${header.fromPeerId} type=${header.packetType}`);
        return;
      }
      if (header.fromPeerId !== ws._peerId) {
        this.counters.forwardedFrom += 1;
        this.log.info(`forward-from rpc: conn_peer=${ws._peerId} claims from=${header.fromPeerId} type=${header.packetType}`);
      }
    }

    // v1.7 B4：官方 liveness 数据面语义（peer_conn_liveness.rs:132-176）——
    // PROBE/ECHO 共用 header reserved 字节作 token，标记消费即清除、不跨跳传播：
    // 收到 PROBE → 在本连接排队 echo（附着到下一个经 _send 的出站包，官方
    // before_send 同款）；收到 ECHO → 客户端确认探针（服务端无动作）。
    // 两标记位与 reserved 在缓冲区一并清除——本地分发与 _forward 透传均不再
    // 携带（官方 after_received 同款，转发的包不向下游传播探针）。
    const lvMask = HeaderFlags.LIVENESS_PROBE | HeaderFlags.LIVENESS_ECHO;
    if (header.flags & lvMask) {
      if (header.flags & HeaderFlags.LIVENESS_PROBE) {
        ws._pendingEchoToken = header.reserved & 0xff;
        ws._pendingEchoValid = true;
      }
      buf[9] = header.flags & ~lvMask;
      buf[11] = 0;
      header.flags = buf[9];
      header.reserved = 0;
    }

    // 按 header.len 截断——官方语义 len = payload 长度，
    // len < 实际负载的部分视为填充；本地解析不再吞入填充字节。
    // 转发路径（_forward）仍逐字节搬运原帧，透传行为不变。
    const payload = payloadOf(buf, header.len);
    this.log.debug(
      `msg type=${header.packetType} from=${header.fromPeerId} to=${header.toPeerId} ` +
      `flags=${header.flags} len=${buf.length}`
    );

    switch (header.packetType) {
      case PacketType.HandShake:
        await this._handleHandshake(ws, header, payload);
        return;
      case PacketType.Ping:
        this._handlePing(ws, header, payload);
        return;
      case PacketType.Pong:
        // 活性信号（_touch 已更新）+ J4：匹配 seq 清 Ping 失败计数
        this._handlePong(ws, payload);
        return;
      case PacketType.RpcReq:
        if (header.toPeerId === this.config.serverPeerId || header.toPeerId === 0) {
          const ctx = this._rpcCtx();
          await handleRpcRequest(ctx, ws, header, payload);
          return;
        }
        this._forward(ws, header, buf);
        return;
      case PacketType.RpcResp:
        if (header.toPeerId === this.config.serverPeerId || header.toPeerId === 0) {
          await handleRpcResponse(this._rpcCtx(), ws, header, payload);
          return;
        }
        this._forward(ws, header, buf);
        return;
      case PacketType.Data:
      case PacketType.KcpSrc:
      case PacketType.KcpDst:
        if (!this.config.relayData) {
          // 严格纯 P2P：丢弃数据面转发（控制面仍正常）
          return;
        }
        this._forward(ws, header, buf);
        return;
      case PacketType.NoiseHandshakeMsg1:
      case PacketType.NoiseHandshakeMsg2:
      case PacketType.NoiseHandshakeMsg3:
        // secure-mode（Noise）为官方较新的可选功能，本中继不支持；
        // 客户端需以普通模式连接（默认配置即为普通握手 + 可选 AES-GCM 透传）。
        this.log.info(`secure-mode handshake (type=${header.packetType}) not supported, closing`);
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure mode unsupported');
        return;
      default:
        // ForeignNetworkPacket / Relay* / deprecated 类型：原样转发
        this._forward(ws, header, buf);
    }
  }

  async webSocketClose(ws, code, reason, wasClean) {
    await this._initPromise;
    this._noteSecureAbort(ws, code, reason, 'close');
    await this._cleanupPeer(ws, 'close');
    this._releaseSecure(ws);
  }

  async webSocketError(ws) {
    await this._initPromise;
    this._noteSecureAbort(ws, null, 'error', 'error');
    await this._cleanupPeer(ws, 'error');
    this._releaseSecure(ws);
  }

  /** Secure 连接认证完成前断开（如客户端 pinned pubkey mismatch 后主动关闭） */
  _noteSecureAbort(ws, code, reason, where) {
    if (!ws || !ws._secure) return;
    if (ws._securePhase === 'ready' || ws._securePhase === 'closed') return;
    this.counters.secureAborted += 1;
    this.log.warn(
      `secure handshake aborted before authentication peer=${ws._securePeerId ?? '?'} ` +
      `network="${ws._secureNetworkName ?? ''}" phase=${ws._securePhase} via=${where} ` +
      `code=${code ?? '-'} reason="${reason || ''}" ` +
      `(client may have rejected relay pinned public key or aborted Noise handshake)`
    );
    ws._securePhase = 'closed';
  }

  /** 释放 SecurePeer WASM 资源（幂等） */
  _releaseSecure(ws) {
    if (!ws || !ws._secure) return;
    try { ws._secure.free(); } catch { /* ignore */ }
    ws._secure = null;
    ws._securePhase = 'closed';
  }

  // -------------------------------------------------------------------
  // EasyTier Secure Mode（Noise XX / SharedNode 桥接）
  // -------------------------------------------------------------------

  /** 发送不经会话加密的原始帧（Noise 握手帧）并记账 */
  _sendRaw(ws, bytes) {
    if (!ws || ws.readyState !== WS_OPEN) return;
    try {
      ws.send(bytes);
      this.counters.msgsOut += 1;
      this.counters.bytesOut += bytes.length;
    } catch (e) {
      this.log.warn(`send to peer=${ws._peerId} failed: ${e.message}`);
      this._cleanupPeer(ws, 'send-failed');
    }
  }

  _rejectSecure(ws, logMessage, reason = 'secure handshake rejected', code = WS_CLOSE.UNSUPPORTED) {
    this.counters.secureRejected += 1;
    this.log.warn(logMessage);
    // 释放 SecurePeer 丢弃未晋升的 pending 会话，不扰动旧会话与绑定
    this._releaseSecure(ws);
    this._close(ws, code, reason);
  }

  /**
   * 认证后（ready）安全包分发。
   * 判定逻辑照 easytier-edge src/server.ts + PeerSessionTunnelFilter：
   * - 直达中继（to == serverPeerId）：RpcReq/RpcResp 必须加密，解密后进原 RPC 处理；
   *   Ping/Pong 必须保持未加密；其余直达包忽略（中继无本地 TUN）。
   * - 发往其他节点：原样转发（不解密、不加密），含端到端加密的 ENCRYPTED 包。
   */
  async _handleSecureMessage(ws, header, buf) {
    if (ws._securePhase === 'closed') return;
    const lvMask = HeaderFlags.LIVENESS_PROBE | HeaderFlags.LIVENESS_ECHO;
    if (header.flags & lvMask) {
      if (header.flags & HeaderFlags.LIVENESS_PROBE) {
        ws._pendingEchoToken = header.reserved & 0xff;
        ws._pendingEchoValid = true;
      }
      buf[9] = header.flags & ~lvMask;
      buf[11] = 0;
      header.flags = buf[9];
      header.reserved = 0;
    }

    if (ws._securePhase !== 'ready') {
      await this._handleSecureHandshake(ws, header, buf);
      return;
    }

    const type = header.packetType;
    const serverPeerId = this.config.serverPeerId;

    if (type === SECURE_PACKET_TYPE.NoiseHandshakeMsg1
        || type === SECURE_PACKET_TYPE.NoiseHandshakeMsg2
        || type === SECURE_PACKET_TYPE.NoiseHandshakeMsg3) {
      this._rejectSecure(ws, `secure protocol error: Noise handshake after auth (type=${type}) peer=${ws._peerId}`, 'unexpected noise handshake');
      return;
    }
    if (type === PacketType.HandShake) {
      this._rejectSecure(ws, `legacy plaintext handshake rejected after secure auth (peer=${ws._peerId})`, 'legacy handshake rejected');
      return;
    }

    if (header.toPeerId === serverPeerId) {
      // 直达中继
      const fromId = Number(header.fromPeerId);
      if (ws._peerId == null || ws._groupKey == null) {
        this.counters.forgeries += 1;
        this.counters.secureForgedDirect = (this.counters.secureForgedDirect || 0) + 1;
        this.log.warn(
          `drop secure direct packet from unregistered peer conn_peer=${ws._peerId} ` +
          `claims from=${header.fromPeerId} type=${type}`
        );
        return;
      }
      if (fromId !== ws._peerId) {
        // Step 5（K1/R5）：from != 连接身份时按官方多跳语义——官方隧道过滤器只对
        // from==连接对端且 to==对端 加密（peer_conn.rs:161-164），经他人连接转发到
        // 中继的明文 RPC 保持明文到达并被本地处理（peer_manager.rs:3259-3405）。
        // 安全边界（R5）：from 必须是本组已知成员 peer id，且不得为中继自身/非法值。
        // F6（审核）：已知成员收紧为在线连接或 version>0 的真实条目，占位不算；
        // 多跳明文包若带 ENCRYPTED 标志（官方过滤器不会加密此类包）直接丢弃。
        if (header.flags & HeaderFlags.ENCRYPTED) {
          this.counters.secureDropped += 1;
          this.log.debug(
            `drop encrypted multihop direct packet conn_peer=${ws._peerId} ` +
            `from=${fromId} type=${type}`
          );
          return;
        }
        const g = this.pm.getGroup(ws._groupKey);
        const knownInfo = g ? g.infos.get(fromId) : null;
        const knownConn = g && g.connMap ? g.connMap.get(fromId) : null;
        const known = !!(g && (g.peers.has(fromId)
          || (knownInfo && (Number(knownInfo.version) || 0) > 0)
          || (knownConn && (Number(knownConn.version) || 0) > 0)));
        if (!Number.isInteger(fromId) || fromId <= 0 || fromId === serverPeerId || !known) {
          this.counters.forgeries += 1;
          this.counters.secureForgedDirect = (this.counters.secureForgedDirect || 0) + 1;
          this.log.warn(
            `drop forged secure direct packet: conn_peer=${ws._peerId} ` +
            `claims from=${header.fromPeerId} type=${type}`
          );
          return;
        }
        this.counters.forwardedFrom = (this.counters.forwardedFrom || 0) + 1;
        this.log.info(
          `forward-from secure direct packet: conn_peer=${ws._peerId} ` +
          `claims from=${fromId} type=${type}`
        );
        if (type === SECURE_PACKET_TYPE.Ping) {
          if (header.flags & HeaderFlags.ENCRYPTED) return;
          this._handlePing(ws, header, payloadOf(buf, header.len));
          return;
        }
        if (type === SECURE_PACKET_TYPE.Pong) return;
        if (type === SECURE_PACKET_TYPE.RpcReq) {
          await handleRpcRequest(this._rpcCtx(), ws, header, payloadOf(buf, header.len));
          return;
        }
        if (type === SECURE_PACKET_TYPE.RpcResp) {
          await handleRpcResponse(this._rpcCtx(), ws, header, payloadOf(buf, header.len));
          return;
        }
        return;
      }
      // 连接自身身份：Ping/Pong 保持未加密；加密 Ping/Pong 按 J7 丢弃单包不立刻断连
      if (type === SECURE_PACKET_TYPE.Ping) {
        if (header.flags & HeaderFlags.ENCRYPTED) {
          this.counters.secureDropped += 1;
          this.log.debug(`drop encrypted Ping peer=${ws._peerId} (J7: keep connection)`);
          return;
        }
        this._handlePing(ws, header, payloadOf(buf, header.len));
        return;
      }
      if (type === SECURE_PACKET_TYPE.Pong) {
        if (header.flags & HeaderFlags.ENCRYPTED) {
          this.counters.secureDropped += 1;
          this.log.debug(`drop encrypted Pong peer=${ws._peerId} (J7: keep connection)`);
        } else {
          this._handlePong(ws, payloadOf(buf, header.len));
        }
        return; // 活性信号（_touch 已更新）
      }
      if (type === SECURE_PACKET_TYPE.RpcReq || type === SECURE_PACKET_TYPE.RpcResp) {
        if (!(header.flags & HeaderFlags.ENCRYPTED)) {
          // COMPARE K1/J7 + 官方 after_received（peer_conn.rs:224-235）：未加密直达
          // RPC 按瞬时解密失败丢弃单包并计数，不首次即断连。
          this.counters.secureDropped += 1;
          this.log.debug(
            `drop unencrypted direct rpc type=${type} peer=${ws._peerId} (transient drop)`
          );
          return;
        }
        let clear;
        try {
          clear = ws._secure.decryptPacket(buf);
          ws._secureDirectFailCount = 0;
        } catch (e) {
          this.counters.secureDecryptFailed += 1;
          ws._secureDirectFailCount = (ws._secureDirectFailCount || 0) + 1;
          this.log.warn(
            `secure decrypt failed peer=${ws._peerId} type=${type} ` +
            `consecutive=${ws._secureDirectFailCount}: ${e && e.message ? e.message : e}`
          );
          // 官方 PeerConn：单包失败先丢弃，累计 10 次连续失败才使会话失效并断连
          // （peer_conn.rs:224-235；secure_datagram.rs:728-740 DECRYPT_FAIL_THRESHOLD=10）
          if (ws._secureDirectFailCount < 10) return;
          ws._securePhase = 'closed';
          this._close(ws, WS_CLOSE.MALFORMED, 'secure decrypt failed');
          await this._cleanupPeer(ws, 'secure-decrypt-failed');
          return;
        }
        if (!clear || clear.length === 0) {
          this.counters.secureDropped += 1;
          this.log.debug(`secure replay/failed packet dropped peer=${ws._peerId} type=${type}`);
          return;
        }
        this.counters.secureDecrypted += 1;
        // 解密推进了接收防重放窗口：先持久化状态再处理 RPC（fail-closed）
        if (!this._syncSecureState(ws)) {
          ws._securePhase = 'closed';
          this._close(ws, WS_CLOSE.MALFORMED, 'secure state not persisted');
          await this._cleanupPeer(ws, 'secure-state-error');
          return;
        }
        const clearHeader = parseHeader(clear);
        if (!clearHeader || clearHeader.packetType !== type
            || clearHeader.fromPeerId !== ws._peerId
            || clearHeader.toPeerId !== serverPeerId
            || (clearHeader.flags & HeaderFlags.ENCRYPTED)) {
          this.log.warn(`secure direct rpc envelope mismatch after decrypt peer=${ws._peerId} type=${type}`);
          return;
        }
        const clearPayload = payloadOf(clear, clearHeader.len);
        this.log.debug(
          `secure direct rpc type=${type} from=${clearHeader.fromPeerId} to=${clearHeader.toPeerId} len=${clear.length}`
        );
        if (type === SECURE_PACKET_TYPE.RpcReq) {
          await handleRpcRequest(this._rpcCtx(), ws, clearHeader, clearPayload);
        } else {
          await handleRpcResponse(this._rpcCtx(), ws, clearHeader, clearPayload);
        }
        return;
      }
      // 其他直达类型：中继无本地 TUN，忽略（与 easytier-edge server.ts 一致）
      return;
    }

    // 发往其他节点：中继作中间一跳（transit）逐字节透传（不解密/不加密）。
    // 官方语义（peer_manager.rs:3259-3405 handle_packet to!=my_peer_id 分支：
    // 不校验 from≡入站连接身份，按 to 查下一跳并保留原 from/密文；peer_conn.rs:130-238
    // PeerSessionTunnelFilter 仅对 from==连接对端且 to==本端加解密，其它包原样透传）。
    // secure.5 的 _forward 把「from 直连本组」当伪造，误丢 NAS→手机→中继→ThinkBook
    // 这类合法 transit 包（线上 34 条 RelayHandshakeAck type=21 被丢）。
    // R5 安全边界：入站连接必须已完成认证；from 必须是本组已知成员（在线连接或
    // version>0 真实条目，排除占位/中继自身/非法值）；to 必须是本组在线成员；
    // 不解密、不改包内容（仅按官方 bump forward_counter / liveness 标记语义搬运）。
    // F6（审核）：Ping/Pong 是物理连接级活性包，to!=server 直接丢弃，避免反射/放大。
    if (type === SECURE_PACKET_TYPE.Ping || type === SECURE_PACKET_TYPE.Pong) return;
    if (ws._peerId == null || ws._groupKey == null) {
      this.counters.forgeries += 1;
      this.counters.secureForgedTransit = (this.counters.secureForgedTransit || 0) + 1;
      this.log.warn(
        `drop forged secure transit packet: conn_peer=${ws._peerId} ` +
        `claims from=${header.fromPeerId} to=${header.toPeerId} type=${type}`
      );
      return;
    }
    const transitGroup = this.pm.getGroup(ws._groupKey);
    const fromId = Number(header.fromPeerId);
    const toId = Number(header.toPeerId);
    const knownInfo = transitGroup ? transitGroup.infos.get(fromId) : null;
    const knownConn = transitGroup && transitGroup.connMap
      ? transitGroup.connMap.get(fromId) : null;
    const fromKnown = !!(transitGroup && (
      transitGroup.peers.has(fromId)
      || (knownInfo && (Number(knownInfo.version) || 0) > 0)
      || (knownConn && (Number(knownConn.version) || 0) > 0)
    ));
    // to 必须是同组在线成员：直连在线（g.peers），或 transit 在线成员
    // （有 version>0 真实 RoutePeerInfo 且按 OSPF 路由表第一跳是某个在线直连成员，
    // 例如只连手机 B 的 NAS/transit 节点；否则回程包/RelayHandshake 无法送达）。
    let toOnline = !!(transitGroup && transitGroup.peers.has(toId));
    if (!toOnline && transitGroup) {
      const toInfo = transitGroup.infos.get(toId);
      if (toInfo && (Number(toInfo.version) || 0) > 0) {
        const policy = (header.flags & HeaderFlags.LATENCY_FIRST) ? 'least-cost' : 'least-hop';
        const nh = this.pm.getGatewayPeerId(ws._groupKey, toId, policy);
        if (nh && nh !== toId && transitGroup.peers.has(nh)) toOnline = true;
      }
    }
    if (!Number.isInteger(fromId) || fromId <= 0 || fromId === serverPeerId || !fromKnown) {
      this.counters.forgeries += 1;
      this.counters.secureForgedTransit = (this.counters.secureForgedTransit || 0) + 1;
      this.log.warn(
        `drop forged secure transit packet: conn_peer=${ws._peerId} ` +
        `claims from=${header.fromPeerId} to=${header.toPeerId} type=${type}`
      );
      return;
    }
    if (!Number.isInteger(toId) || toId <= 0 || toId === serverPeerId || !toOnline) {
      // 目标离线/不可达属正常业务丢包（例如设备刚下线后的回程包），不计伪造、
      // 不刷 warn（避免污染 forgeries/日志）。
      this.counters.secureTransitDropped = (this.counters.secureTransitDropped || 0) + 1;
      this.log.debug(
        `drop secure transit for offline/unreachable target: conn_peer=${ws._peerId} ` +
        `from=${header.fromPeerId} to=${header.toPeerId} type=${type}`
      );
      return;
    }
    if (type === PacketType.Data || type === PacketType.KcpSrc || type === PacketType.KcpDst) {
      if (!this.config.relayData) return;
      this._forward(ws, header, buf, { identityVerified: true });
      return;
    }
    // RpcReq/RpcResp（端到端）、Quic/Relay/Foreign 及非官方类型 18/19/22/23/24：
    // 原样转发（_forward 内递增 forward_counter 并附着 liveness echo）
    this._forward(ws, header, buf, { identityVerified: true });
  }

  /** 认证前：只接受 NoiseHandshakeMsg1 / Msg3 与 Ping，其余一律断开 */
  async _handleSecureHandshake(ws, header, buf) {
    const type = header.packetType;
    const phase = ws._securePhase;

    if (type === SECURE_PACKET_TYPE.NoiseHandshakeMsg1 && phase === 'msg1') {
      let info;
      try {
        info = ws._secure.readMsg1(buf);
      } catch (e) {
        this._rejectSecure(ws, `secure msg1 rejected: ${e && e.message ? e.message : e}`, 'bad msg1', WS_CLOSE.MALFORMED);
        return;
      }
      if (!info.networkName || info.networkName.length > this.config.maxNetworkNameBytes) {
        this._rejectSecure(ws, `secure msg1 rejected: bad network name length peer=${info.peerId} phase=${phase}`, 'bad network name');
        return;
      }
      if (!isNetworkNameAllowed(this.config.allowedNetworks, info.networkName)) {
        this._rejectSecure(
          ws,
          `secure handshake rejected: network not allowed network="${info.networkName}" peer=${info.peerId} phase=${phase}`,
          'network not allowed'
        );
        return;
      }
      if (info.networkName === this.config.serverNetworkName) {
        this._rejectSecure(
          ws,
          `secure handshake rejected: client network equals relay network name network="${info.networkName}" peer=${info.peerId} phase=${phase}`,
          'network name conflict'
        );
        return;
      }
      let msg2;
      try {
        msg2 = ws._secure.buildMsg2(this.config.serverNetworkName);
      } catch (e) {
        this._rejectSecure(ws, `secure msg2 build failed peer=${info.peerId} network="${info.networkName}" phase=msg1: ${e && e.message ? e.message : e}`, 'secure config error');
        return;
      }
      ws._securePeerId = info.peerId;
      ws._secureNetworkName = info.networkName;
      ws._securePhase = 'msg3';
      // secure.6：把半程握手阶段/身份写入 attachment。若 msg3 前 DO 被重建，
      // restore 能识别半程连接并主动关闭（而非留下不注册僵尸连接）。
      if (!this._saveAttachment(ws)) {
        ws._securePhase = 'closed';
        this._close(ws, WS_CLOSE.MALFORMED, 'secure attachment not persisted');
        return;
      }
      this._sendRaw(ws, msg2);
      this.log.info(
        `secure msg1 ok peer=${info.peerId} network="${info.networkName}" agent=${info.clientEncryptionAlgorithm}`
      );
      return;
    }

    if (type === SECURE_PACKET_TYPE.NoiseHandshakeMsg3 && phase === 'msg3') {
      let auth;
      try {
        auth = ws._secure.finishMsg3(buf);
      } catch (e) {
        this._rejectSecure(ws, `secure msg3 rejected: ${e && e.message ? e.message : e}`, 'bad msg3', WS_CLOSE.MALFORMED);
        return;
      }
      if (auth.peerId !== ws._securePeerId || auth.networkName !== ws._secureNetworkName) {
        this._rejectSecure(
          ws,
          `secure msg3 identity mismatch expected=${ws._securePeerId} got=${auth.peerId} network="${auth.networkName}" phase=msg3`,
          'identity mismatch'
        );
        return;
      }
      if (!isDigestAllowed(this.config.allowedNetworks, auth.networkName, auth.secretDigestHex)) {
        this.counters.secureRejected += 1;
        this.log.warn(
          `secure handshake rejected: digest mismatch network="${auth.networkName}" peer=${auth.peerId} phase=msg3`
        );
        // 摘要失败：丢弃 pending 会话（不晋升、不绑定），旧会话原样保留
        this._releaseSecure(ws);
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'digest mismatch');
        return;
      }
      // 摘要通过后才晋升 pending 会话并绑定设备公钥；失败 fail-closed
      try {
        ws._secure.confirmAuthenticated();
      } catch (e) {
        this.counters.secureRejected += 1;
        this.log.error(
          `secure confirm failed peer=${auth.peerId} network="${auth.networkName}": ${e && e.message ? e.message : e}`
        );
        this._releaseSecure(ws);
        this._close(ws, WS_CLOSE.MALFORMED, 'secure confirm failed');
        return;
      }
      const registered = this._registerHandshakedPeer(ws, {
        peerId: auth.peerId,
        networkName: auth.networkName,
        digestHex: auth.secretDigestHex,
      });
      if (!registered) {
        ws._securePhase = 'closed';
        return;
      }
      // 注册成功后 _registerHandshakedPeer 已把 phase 置 ready 并导出 secureState
      this.counters.secureHandshakes += 1;
      this.log.info(
        `secure handshake ok peer=${auth.peerId} network="${auth.networkName}" group=${ws._groupKey} ` +
        `peers=${this.pm.getGroup(ws._groupKey).peers.size}`
      );
      await this._pushRoute(ws, true);
      await this._broadcast(ws._groupKey, auth.peerId);
      return;
    }

    if (type === SECURE_PACKET_TYPE.Ping) {
      if (header.flags & HeaderFlags.ENCRYPTED) {
        this.counters.secureDropped += 1;
        this.log.debug('drop encrypted Ping before auth (keep connection)');
        return;
      }
      this._handlePing(ws, header, payloadOf(buf, header.len));
      return;
    }

    if (type === PacketType.HandShake) {
      this._rejectSecure(
        ws,
        `legacy plaintext handshake rejected (REQUIRE_SECURE_MODE=1) peer=${header.fromPeerId} network_phase=${phase}`,
        'secure mode required'
      );
      return;
    }

    this._rejectSecure(
      ws,
      `secure handshake rejected: unexpected packet type=${type} phase=${phase} from=${header.fromPeerId}`,
      'secure handshake required'
    );
  }

  // -------------------------------------------------------------------
  // 协议处理
  // -------------------------------------------------------------------

  async _handleHandshake(ws, header, payload) {
    if (this.config.requireSecureMode) {
      // 双保险：requireSecureMode=1 时旧版明文握手一律拒绝（正常不会走到这里，
      // 因为 fetch 已为每条连接创建 SecurePeer 并进入安全分支）
      this.log.warn(
        `legacy plaintext handshake rejected (REQUIRE_SECURE_MODE=1) ` +
        `peer=${header.fromPeerId} network_phase=legacy`
      );
      this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure mode required');
      return;
    }
    if (ws._peerId != null) {
      this.log.warn(`duplicate handshake from peer=${ws._peerId}, ignore`);
      return;
    }
    let req;
    try {
      req = this.types.HandshakeRequest.decode(payload);
    } catch (e) {
      this.log.warn(`handshake decode failed peer=${header.fromPeerId} phase=legacy: ${e.message}`);
      this._close(ws, WS_CLOSE.MALFORMED, 'bad handshake');
      return;
    }
    if (Number(req.magic) !== MAGIC) {
      this.log.warn(`handshake rejected: bad magic peer=${req.myPeerId} phase=legacy`);
      this._close(ws, WS_CLOSE.MALFORMED, 'bad magic');
      return;
    }
    if (Number(req.version) !== VERSION) {
      this.log.warn(`handshake rejected: bad version peer=${req.myPeerId} phase=legacy`);
      this._close(ws, WS_CLOSE.MALFORMED, 'bad version');
      return;
    }
    const peerId = Number(req.myPeerId);
    if (!Number.isInteger(peerId) || peerId <= 0 || peerId === this.config.serverPeerId) {
      this.log.warn(`handshake rejected: bad peer id peer=${req.myPeerId} phase=legacy`);
      this._close(ws, WS_CLOSE.MALFORMED, 'bad peer id');
      return;
    }

    const networkName = String(req.networkName || '');
    const digestHex = bytesToHex(req.networkSecretDigest || new Uint8Array(0));
    if (!networkName || networkName.length > this.config.maxNetworkNameBytes) {
      this.log.warn(
        `handshake rejected: bad network name (len=${networkName.length}) peer=${peerId} phase=legacy`
      );
      this._close(ws, WS_CLOSE.MALFORMED, 'bad network name');
      return;
    }

    const registered = this._registerHandshakedPeer(ws, { peerId, networkName, digestHex });
    if (!registered) return;

    // 握手响应（镜像 features，包含 liveness-echo-v1）——仅旧版明文模式发送；
    // Secure Mode 客户端在本地构建 HandshakeRequest，不等待本包。
    const features = Array.isArray(req.features)
      ? req.features.filter((f) => typeof f === 'string')
      : [];
    const respFeatures = features.includes(LIVENESS_ECHO_FEATURE)
      ? [LIVENESS_ECHO_FEATURE]
      : SERVER_FEATURES;
    const respPayload = this.types.HandshakeRequest.encode({
      magic: MAGIC,
      myPeerId: this.config.serverPeerId,
      version: VERSION,
      features: respFeatures,
      networkName: this.config.serverNetworkName,
      networkSecretDigest: new Uint8Array(32),
    }).finish();
    this._send(ws, buildPacket(
      this.config.serverPeerId, peerId, PacketType.HandShake, respPayload
    ));

    this.log.info(
      `handshake ok peer=${peerId} network="${networkName}" group=${ws._groupKey} ` +
      `peers=${this.pm.getGroup(ws._groupKey).peers.size}`
    );

    // 初始路由推送（全量）+ 通知组内其他成员（增量）
    await this._pushRoute(ws, true);
    await this._broadcast(ws._groupKey, peerId);
  }

  /**
   * 握手完成后的统一注册路径（旧版明文握手与 Secure Mode msg3 共用）：
   * 分组解析（networkName:digestHex）→ 房间/分组上限
   * → 同 peerId 顶替 → 注册 → attachment 保存。
   * 返回 true 表示注册成功；false 表示已拒绝/关闭连接。
   */
  _registerHandshakedPeer(ws, { peerId, networkName, digestHex }) {
    const digestRegisteredBefore = this.pm.digestRegistry.get(networkName);
    const groupExisted = this.pm.groups.has(`${networkName}:${digestHex}`);
    const resolved = resolveGroupKey(this.config, this.pm.digestRegistry, networkName, digestHex);
    if (resolved.error) {
      this.log.warn(
        `handshake rejected: digest mismatch network="${networkName}" peer=${peerId} phase=register`
      );
      this.counters.squatSuspect += 1;
      this._close(ws, WS_CLOSE.UNSUPPORTED, 'digest mismatch');
      return false;
    }
    const groupKey = resolved.groupKey;

    // 房间满 / 每分组 peer 上限（同 peerId 重连顶替豁免）
    if (this.pm.totalPeers() >= this.config.maxPeersPerRoom) {
      const existing = this.pm.getPeer(groupKey, peerId);
      if (!existing) {
        // Step 9（K4）：房间满不再静默关闭，补 warn + 计数 + 明确 close reason
        this.counters.roomFull = (this.counters.roomFull || 0) + 1;
        this.log.warn(
          `handshake rejected: room full network="${networkName}" peer=${peerId} ` +
          `phase=register peers=${this.pm.totalPeers()}/${this.config.maxPeersPerRoom} ` +
          `code=${WS_CLOSE.ROOM_FULL}`
        );
        this._close(ws, WS_CLOSE.ROOM_FULL, 'room full');
        return false;
      }
    }
    if (this.config.maxPeersPerGroup > 0) {
      const g = this.pm.groups.get(groupKey);
      const isReconnect = g && g.peers.has(peerId);
      if (g && !isReconnect && g.peers.size >= this.config.maxPeersPerGroup) {
        this.counters.groupLimited = (this.counters.groupLimited || 0) + 1;
        this.log.warn(
          `handshake rejected: group full network="${networkName}" peer=${peerId} ` +
          `phase=register peers=${g.peers.size}/${this.config.maxPeersPerGroup}`
        );
        this._close(ws, WS_CLOSE.GROUP_FULL, 'group full');
        return false;
      }
    }

    // Secure 连接：注册前导出密码学状态（失败 fail-closed，不注册）
    if (ws._secure) {
      ws._securePhase = 'ready';
      ws._secureEpochPending = false;
      try {
        ws._secureState = ws._secure.exportState();
      } catch (e) {
        this.counters.secureStateErrors += 1;
        this.log.error(`export secure state at handshake failed: ${e && e.message ? e.message : e}`);
        ws._securePhase = 'closed';
        this._close(ws, WS_CLOSE.MALFORMED, 'secure state error');
        return false;
      }
    }

    // 注册。顶替（同 peerId 重连）先清理旧连接、再注册新连接（同既有语义）
    ws._peerId = peerId;
    ws._groupKey = groupKey;
    ws._networkName = networkName;
    ws._domainName = networkName;
    ws._weAreInitiator = false;
    ws._handshakedAt = Date.now();
    const prior = this.pm.getPeer(groupKey, peerId);
    const isReplace = !!(prior && prior !== ws);
    if (isReplace) {
      this.log.info(`peer=${peerId} reconnected, closing stale socket`);
      this._close(prior, WS_CLOSE.REPLACED, 'replaced');
      this._cleanupPeer(prior, 'replaced');
      this._releaseSecure(prior);
    }
    this.pm.addPeer(groupKey, peerId, ws);
    // 连接上线即刷新该设备持久化时间基线（若其 RoutePeerInfo 已存在），
    // 避免刚重连即被驱逐时旧时间基线被当成离线条目（REPORT §15）。
    if (this.pm.refreshOnlinePeerBaselines(Date.now())) this._routeDirty = true;
    if (!this._saveAttachment(ws) && ws._secure) {
      this.log.error(`secure attachment not persisted at handshake peer=${peerId}; closing`);
      this.pm.removePeer(groupKey, peerId);
      ws._peerId = null;
      ws._groupKey = null;
      ws._securePhase = 'closed';
      this._close(ws, WS_CLOSE.MALFORMED, 'secure state not persisted');
      return false;
    }
    this._markDirty();

    return true;
  }

  _handlePing(ws, header, payload) {
    // J2（官方 peer_conn.rs:1492-1508 + tunnel/bandwidth.rs）：合法 40B 窗口报告
    // 请求 Ping 用同 seq 生成 reply=true 响应（中继带 0 统计）；其它 payload 原样回显。
    // liveness 探针回显由 _send/_forward 统一附着（v1.7 B4）。
    // F6（审核）：限制回显 payload 大小，防放大/反射
    if (payload && payload.length > 256) {
      this.log.debug(`drop oversized Ping payload len=${payload.length} from=${header.fromPeerId}`);
      return;
    }
    let replyPayload = payload;
    const report = decodeWindowReport(payload, false);
    if (report) {
      replyPayload = encodeWindowReport(report.seq, EMPTY_TRAFFIC_REPORT, true);
    }
    const reply = buildPacket(
      this.config.serverPeerId, header.fromPeerId, PacketType.Pong, replyPayload
    );
    if (ws._groupKey && header.fromPeerId !== ws._peerId) {
      // Step 5：多跳来源（from != 连接身份）的 Pong 按路由表送达逻辑来源
      this._sendToPeerByRoute(ws._groupKey, header.fromPeerId, reply);
      return;
    }
    this._send(ws, reply);
  }

  /** J4：校验 Pong 窗口报告 seq，匹配则清除 Ping 等待与失败计数 */
  _handlePong(ws, payload) {
    if (!payload || payload.length === 0) return;
    const report = decodeWindowReport(payload, true) || decodeWindowReport(payload, false);
    if (!report) return;
    if (ws._serverPingSeq != null && report.seq === ws._serverPingSeq) {
      const hadPending = ws._serverPingPending || ws._serverPingFailCount;
      ws._serverPingPending = false;
      ws._serverPingFailCount = 0;
      if (hadPending) this._saveAttachment(ws);
    }
  }

  /**
   * v1.7 B10：直连在线判据——被声称身份是否在本组有自己的连接。
   * 在线 → from ≠ 连接身份的包必属伪造（该身份有直连，不经他人连接发话）；
   * 非在线 → 官方多跳转发语义放行（父节点替子节点转发，原始 from 保持）。
   */
  _isDirectlyConnected(ws, peerId) {
    if (peerId == null) return false;
    return !!this.pm.getPeer(ws._groupKey, peerId);
  }

  _forward(ws, header, fullMessage, opts = null) {
    if (ws._groupKey == null) return; // 未握手连接不允许转发
    // 加固：转发前源身份校验。from ≡ 连接身份照常转发；
    // from ≠ 连接身份时——冒充中继自身（from=serverPeerId）或被声称身份在本组
    // 直连在线 → 确证伪造（丢弃 + forgeries， 防线不退）；否则按官方
    // 多跳转发语义放行（原始 from 保持，转发不产生额外身份改写——官方行为）。
    // opts.identityVerified：安全模式 transit 分支已按 R5 校验过同组来源/在线目标，
    // 此处跳过「from 直连在线即伪造」的旧判据（该判据会误丢合法 transit 包）。
    const identityVerified = !!(opts && opts.identityVerified === true);
    if (header.fromPeerId !== ws._peerId) {
      if (!identityVerified
          && (header.fromPeerId === this.config.serverPeerId || header.fromPeerId <= 0
            || this._isDirectlyConnected(ws, header.fromPeerId))) {
        this.counters.forgeries += 1;
        this.log.warn(
          `drop forged packet: conn_peer=${ws._peerId} claims from=${header.fromPeerId} ` +
          `to=${header.toPeerId} type=${header.packetType}`
        );
        return;
      }
      this.counters.forwardedFrom += 1;
      this.log.info(
        `forward-from packet: conn_peer=${ws._peerId} claims from=${header.fromPeerId} ` +
        `to=${header.toPeerId} type=${header.packetType}`
      );
    }
    // Step 4（C10/H9）：照官方 PeerMap::get_gateway_peer_id / send_msg_internal
    // （peers/peer_manager.rs:3259-3348,3688-3723；peers/conn/peer_map.rs:303-332）
    // 计算下一跳：目标直连则直达，否则按 OSPF 路由表发往 next hop；
    // header.to 保持原目标不变，forward_counter 由 bumpForward 递增。
    const policy = (header.flags & HeaderFlags.LATENCY_FIRST) ? 'least-cost' : 'least-hop';
    const nextHop = this.pm.getGatewayPeerId(ws._groupKey, header.toPeerId, policy);
    if (!nextHop) {
      this.counters.routeDropped = (this.counters.routeDropped || 0) + 1;
      this.log.debug(
        `drop packet: no route to=${header.toPeerId} from=${header.fromPeerId} type=${header.packetType}`
      );
      return;
    }
    const target = this.pm.getPeer(ws._groupKey, nextHop);
    if (!target || target === ws) return;
    if (target.readyState !== WS_OPEN) return;
    const out = bumpForward(fullMessage, MAX_FORWARD_COUNTER);
    if (!out) {
      this.log.debug(`drop packet: forward counter exceeded (type=${header.packetType})`);
      return;
    }
    // v1.7 复核修复：转发出站同样经 _attachEcho 附着待回显 token（官方
    // before_send 覆盖该连接的一切出站包，含转发的数据/控制帧）
    const framed = this._attachEcho(target, out);
    try {
      target.send(framed);
      this.counters.forwards += 1;
      this.counters.msgsOut += 1;
      this.counters.bytesOut += framed.length;
    } catch (e) {
      this.log.warn(`forward to ${header.toPeerId} failed: ${e.message}`);
      this._cleanupPeer(target, 'send-failed');
    }
  }

  /**
   * 服务端发起的包按路由表送达逻辑目标（Step 4/5）：目标直连走 _send
   * （加密边界同 PeerSessionTunnelFilter，from=server 且 to=peer 时加密）；
   * 非直连则原样发往 next hop 连接（下一跳连接上 from=server 但 to!=下一跳，
   * 官方过滤器不加密，保持明文由下一跳继续转发）。
   */
  _sendToPeerByRoute(groupKey, toPeerId, bytes) {
    const direct = this.pm.getPeer(groupKey, toPeerId);
    if (direct) {
      this._send(direct, bytes);
      return true;
    }
    const nextHop = this.pm.getGatewayPeerId(groupKey, toPeerId, 'least-hop');
    if (!nextHop || nextHop === toPeerId) {
      this.counters.routeDropped = (this.counters.routeDropped || 0) + 1;
      return false;
    }
    const target = this.pm.getPeer(groupKey, nextHop);
    if (!target || target.readyState !== WS_OPEN) return false;
    const framed = this._attachEcho(target, bytes);
    try {
      target.send(framed);
      this.counters.forwards += 1;
      this.counters.msgsOut += 1;
      this.counters.bytesOut += framed.length;
      return true;
    } catch (e) {
      this.log.warn(`route send to next hop=${nextHop} dst=${toPeerId} failed: ${e.message}`);
      this._cleanupPeer(target, 'send-failed');
      return false;
    }
  }

  /**
   * v1.7 B4 / 复核修复：liveness echo 附着（官方 peer_conn_liveness.rs before_send
   * 同款）——本连接有待回显 token 时，将其附到下一个出站包（ECHO 位 + reserved
   * 字节），一次性消费。_send 与 _forward 共用，覆盖一切出站路径。
   */
  _attachEcho(ws, bytes) {
    if (!ws || ws._pendingEchoValid !== true) return bytes;
    ws._pendingEchoValid = false;
    const out = bytes.slice();
    out[9] = (out[9] & ~(HeaderFlags.LIVENESS_PROBE | HeaderFlags.LIVENESS_ECHO))
      | HeaderFlags.LIVENESS_ECHO;
    out[11] = ws._pendingEchoToken & 0xff;
    return out;
  }

  _send(ws, bytes) {
    if (!ws || ws.readyState !== WS_OPEN) return;
    // 出站硬闸：入站有 MAX_MESSAGE_BYTES，出站同样收口。正常路由推送受
    // 「分组条目上限 × 单条字节上限 < 本上限」自洽不变量保护（128×768B=96KB），
    // 永不触发本闸；触发即说明状态被异常注入，丢弃并计数（不关闭连接：
    // 毒状态由分组条目上限与老化负责清除）。
    // v1.7 复核修复：大小闸前移——echo 附着会消费 token，若先附着后丢帧，
    // 探针回显会被吞掉（echo 不改变长度，重排无副作用）
    if (bytes.length > this.config.maxMessageBytes) {
      this.counters.outboundDropped += 1;
      this.log.warn(
        `outbound frame dropped: ${bytes.length} > ${this.config.maxMessageBytes} (peer=${ws._peerId})`
      );
      return;
    }
    // Secure Mode：中继发出的控制包（路由推送/ RPC 响应等）加密后再发；
    // Ping/Pong/Noise/RelayHandshake 保持未加密（PeerSessionTunnelFilter 同款）。
    // 注意仅 _send 路径加密；_forward 的节点间转发包原样透传。
    if (ws._secure && ws._securePhase === 'ready') {
      const pktType = bytes.length >= 16 ? bytes[8] : 0;
      if (!SECURE_SKIP_ENCRYPT_TYPES.has(pktType)) {
        // 仅 dev：暂停中继加密发送（在加密前返回，不推进 epoch/seq，不产生出站）
        if (this._devPauseSecureSend) {
          this.counters.secureSendPaused += 1;
          return;
        }
        try {
          const beforeEncrypt = ws._secureEpochPending ? () => {
            if (!this._syncSecureState(ws, { useLiveSendEpoch: true })) {
              const err = new Error('secure state not persisted before encrypt');
              err.code = 'SECURE_STATE_NOT_PERSISTED';
              throw err;
            }
          } : undefined;
          bytes = ws._secure.encryptPacket(bytes, beforeEncrypt);
        } catch (e) {
          if (e && e.code === 'SECURE_STATE_NOT_PERSISTED') {
            ws._securePhase = 'closed';
            this._close(ws, WS_CLOSE.MALFORMED, 'secure state not persisted');
            this._cleanupPeer(ws, 'secure-state-error');
            return;
          }
          this.counters.secureStateErrors += 1;
          this.log.error(`secure encrypt failed peer=${ws._peerId} type=${pktType}: ${e && e.message ? e.message : e}`);
          ws._securePhase = 'closed';
          this._close(ws, WS_CLOSE.MALFORMED, 'secure encrypt failed');
          this._cleanupPeer(ws, 'secure-encrypt-failed');
          return;
        }
        this.counters.secureEncrypted += 1;
        // 加密推进发送 epoch/序号：先持久化 attachment（失败 fail-closed）
        if (!this._syncSecureState(ws)) {
          ws._securePhase = 'closed';
          this._close(ws, WS_CLOSE.MALFORMED, 'secure state not persisted');
          this._cleanupPeer(ws, 'secure-state-error');
          return;
        }
        // 加密扩展 28 字节（tag+nonce）；再次检查出站硬闸
        if (bytes.length > this.config.maxMessageBytes) {
          this.counters.outboundDropped += 1;
          this.log.warn(
            `outbound encrypted frame dropped: ${bytes.length} > ${this.config.maxMessageBytes} (peer=${ws._peerId})`
          );
          return;
        }
      }
    }
    // v1.7 B4：待回显 token 附着到本连接下一个出站包（探针后的第一个出站包
    // 通常就是 Pong）；旧实现（_handlePing 镜像 ECHO 位但不带 token）是残缺
    // 回显，本机制取代之
    bytes = this._attachEcho(ws, bytes);
    try {
      ws.send(bytes);
      this.counters.msgsOut += 1;
      this.counters.bytesOut += bytes.length;
    } catch (e) {
      this.log.warn(`send to peer=${ws._peerId} failed: ${e.message}`);
      this._cleanupPeer(ws, 'send-failed');
    }
  }

  _close(ws, code, reason) {
    try {
      ws.close(code, reason);
    } catch { /* ignore */ }
  }

  /** 当前 socket 汇总计数（连接列表 / 总览 / stats 共用同一口径） */
  _socketCounts() {
    let total = 0;
    let handshaked = 0;
    for (const ws of this.state.getWebSockets()) {
      total += 1;
      if (ws._peerId != null) handshaked += 1;
    }
    return { total, handshaked, pending: total - handshaked };
  }

  _cleanupPeer(ws, cause) {
    if (ws._peerId == null || ws._groupKey == null) return;
    const { _peerId: peerId, _groupKey: groupKey, _networkName: networkName } = ws;
    ws._peerId = null;
    ws._groupKey = null;
    const removed = this.pm.removePeer(groupKey, peerId);
    if (removed) {
      this._markDirty();
      // 断线 refresh 过的时间基线（removePeer）随既有 alarm 立即落盘
      this._routeDirty = true;
      const pushed = this._broadcast(groupKey, peerId);
      this.log.info(`peer=${peerId} left group=${groupKey} (${cause})`);
      return pushed;
    }
  }

  // -------------------------------------------------------------------
  // 路由推送
  // -------------------------------------------------------------------

  _pushRoute(ws, forceFull, opts = null) {
    if (ws._peerId == null || ws._groupKey == null) return;
    // 保证不变量：任何已发送给客户端的版本号 ≤ 已持久化 highWater + 窗口。
    // 若本次推送预计会让未落盘窗口超限，先异步落盘（失败则不发送，等 alarm 重试）。
    const estimate = this.pm.connVersionPushEstimate(ws._groupKey);
    if (this.pm.connVersionNeedsFlushBeforePush(estimate)) {
      return this._flushState().then((ok) => {
        if (!ok) {
          this.log.warn(
            `route push deferred: conn version highWater not persisted group=${ws._groupKey}`
          );
          return;
        }
        // flush 期间若有并发拓扑变更再次推高 highWater，重新评估窗口
        const recheck = this.pm.connVersionPushEstimate(ws._groupKey);
        if (this.pm.connVersionNeedsFlushBeforePush(recheck)) {
          return this._pushRoute(ws, forceFull, opts);
        }
        return this._pushRouteNow(ws, forceFull, opts);
      });
    }
    return this._pushRouteNow(ws, forceFull, opts);
  }

  /**
   * 按逻辑 peer id 推送路由（F3）：直连 peer 走其 socket（_send 加密边界），
   * 非直连（K1 多跳逻辑源）经 _sendToPeerByRoute 按下一跳转发。
   */
  _pushRouteToPeer(groupKey, peerId, forceFull, opts = null) {
    if (groupKey == null || peerId == null) return;
    const estimate = this.pm.connVersionPushEstimate(groupKey);
    if (this.pm.connVersionNeedsFlushBeforePush(estimate)) {
      return this._flushState().then((ok) => {
        if (!ok) {
          this.log.warn(
            `route push deferred: conn version highWater not persisted group=${groupKey}`
          );
          return;
        }
        const recheck = this.pm.connVersionPushEstimate(groupKey);
        if (this.pm.connVersionNeedsFlushBeforePush(recheck)) {
          return this._pushRouteToPeer(groupKey, peerId, forceFull, opts);
        }
        const direct = this.pm.getPeer(groupKey, peerId) || null;
        return this._pushRouteNowForPeer(groupKey, peerId, forceFull, opts, direct);
      });
    }
    const direct = this.pm.getPeer(groupKey, peerId) || null;
    return this._pushRouteNowForPeer(groupKey, peerId, forceFull, opts, direct);
  }

  _pushRouteNow(ws, forceFull, opts = null) {
    if (ws._peerId == null || ws._groupKey == null) return;
    return this._pushRouteNowForPeer(ws._groupKey, ws._peerId, forceFull, opts, ws);
  }

  _pushRouteNowForPeer(groupKey, peerId, forceFull, opts = null, directWs = null) {
    const now = Date.now();
    const existingSession = this.pm.getSession(groupKey, peerId, false);
    // secure.6：不再因已有 pendingTxn 直接 return 丢弃新推送。线上 10:39 的
    // 3600s serverInfo bump 广播正好撞上一条未确认事务，被静默吞掉；DO 很快
    // 休眠丢失 session 后该版本再也没推出去，客户端 3660s 后删除中继。
    // 新推送直接覆盖在途事务（旧响应按 transactionId 不匹配被忽略），保证
    // 最新拓扑/版本及时送达；仍保留单事务字段，不增加任何定时唤醒（R2）。
    const session = existingSession || this.pm.getSession(groupKey, peerId, true);
    const wireInitiator = sessionWireIsInitiator(session);
    const built = this.pm.buildRoutePush(
      groupKey, peerId, forceFull,
      wireInitiator, session.mySessionId, now,
      opts
    );
    if (!built) {
      if (session.needSyncInitiatorInfo) session.needSyncInitiatorInfo = false;
      return;
    }
    // secure.6：若已有在途事务，只有当本次推送包含**更新的版本**（例如
    // serverInfo 3600s bump 或新拓扑）才覆盖重发；否则保留原事务等待响应，
    // 避免重复发送同一快照/覆盖 txnId 导致客户端响应无法提交。
    const inFlight = existingSession && existingSession.pendingTxn;
    if (inFlight) {
      const prevInfo = new Map((inFlight.sent && inFlight.sent.peerInfos || [])
        .map((x) => [Number(x.peerId), Number(x.version) || 0]));
      const prevConn = new Map((inFlight.sent && inFlight.sent.connRows || [])
        .map((x) => [Number(x.peerId), Number(x.version) || 0]));
      let hasNewer = false;
      for (const it of built.sent && built.sent.peerInfos || []) {
        if ((Number(it.version) || 0) > (prevInfo.get(Number(it.peerId)) || 0)) hasNewer = true;
      }
      for (const it of built.sent && built.sent.connRows || []) {
        if ((Number(it.version) || 0) > (prevConn.get(Number(it.peerId)) || 0)) hasNewer = true;
      }
      const prevForeign = new Map(((inFlight.sent && inFlight.sent.foreign) || [])
        .map((x) => [String(x.key), Number(x.version) || 0]));
      for (const it of built.sent && built.sent.foreign || []) {
        if ((Number(it.version) || 0) > (prevForeign.get(String(it.key)) || 0)) hasNewer = true;
      }
      if (!hasNewer) return;
    }
    // secure.6：发送前确保本次新版本（serverInfo / conn 行）已经落盘；单飞
    // _flushState 让同一轮广播 N 个 peer 共享一次 storage.put（避免写入风暴）。
    const needsFlush = () => this.pm.serverInfoNeedsFlush(groupKey)
      || this.pm.connVersionHighWater > this.pm.connVersionPersistedHighWater;
    if (!needsFlush()) {
      this._sendBuiltRoutePush(groupKey, peerId, built, directWs, now);
      return;
    }
    // 已有单飞 flush 在途时不再递增 dirtySeq（否则刚完成的 flush 被误判
    // 「期间又有新变更」而重复 storage.put）；若本推送确有新版本，flush 完成后
    // 的 needsFlush() 复查会再刷一轮。
    if (!this._flushInFlight) this._markDirty();
    const flushThenSend = (tries) => this._flushState().then((ok) => {
      if (!ok) {
        // secure.6：落盘失败不能永久丢推送；标 needSyncInitiatorInfo 复用既有
        // alarm 有上限补发（每轮仍受 3 次事务重试约束），durable 恢复后再发。
        session.needSyncInitiatorInfo = true;
        this.log.warn(
          `route push deferred: version baseline not persisted group=${groupKey} peer=${peerId}`
        );
        return;
      }
      if (needsFlush() && tries > 0) return flushThenSend(tries - 1);
      if (needsFlush()) {
        session.needSyncInitiatorInfo = true;
        return;
      }
      this._sendBuiltRoutePush(groupKey, peerId, built, directWs, now);
    }).catch((e) => {
      session.needSyncInitiatorInfo = true;
      this.log.warn(`route push flush failed: ${e && e.message ? e.message : e}`);
    });
    return flushThenSend(2);
  }

  _sendBuiltRoutePush(groupKey, peerId, built, directWs, now) {
    // wire 层重组：有原始字节的 RoutePeerInfo 逐字节搬运（保留未知字段）
    const innerBytes = encodeRoutePush(built);
    const txnId = randomU64Long();
    const domain = (directWs && directWs._domainName)
      || (() => {
        const idx = String(groupKey).lastIndexOf(':');
        return idx > 0 ? String(groupKey).slice(0, idx) : String(groupKey);
      })();
    const rpcBytes = buildRpcRequest({
      fromPeer: this.config.serverPeerId,
      toPeer: peerId,
      transactionId: txnId,
      descriptor: {
        // 官方语义：proto_name = prost 服务短名，与 service_name 相同
        protoName: 'OspfRouteRpc',
        serviceName: 'OspfRouteRpc',
        methodIndex: 1, // 官方 1-based：SyncRouteInfo 是 OspfRouteRpc 的第 1 个方法
        domainName: domain,
      },
      innerBytes,
      domainName: domain || 'public_server',
    });
    if (!this._devPauseSecureSend) {
      // 覆盖旧 pendingTxn（若存在）：旧事务响应会因 txnId 不匹配被忽略
      this.pm.recordPendingPush(
        groupKey, peerId, longToString(txnId), rpcBytes, built, now
      );
    }
    const packet = buildPacket(
      this.config.serverPeerId, peerId, PacketType.RpcReq, rpcBytes
    );
    if (directWs && directWs._peerId === peerId) {
      this._send(directWs, packet);
    } else {
      this._sendToPeerByRoute(groupKey, peerId, packet);
    }
    // Step 1（A1/A3/E14）：服务端自身 RoutePeerInfo 内容变化或 3600s 周期刷新导致
    // 版本递增时，持久化新版本并通知组内其他连接（官方 update_my_infos →
    // sync_now 广播，peer_ospf_route.rs:4445-4455）。
    if (built.serverInfoBumped) {
      // 版本已在发送前由 _pushRouteNowForPeer 落盘，这里不再重复 _markDirty
      // （避免刚完成单飞 flush 又被标脏触发额外 storage.put）。
      this.log.info(
        `server route info bumped group=${groupKey} version=${this.pm.buildServerInfo(groupKey).version}`
      );
      Promise.resolve(this._broadcast(groupKey, peerId)).catch(() => {});
    }
  }

  _broadcast(groupKey, excludePeerId) {
    const g = this.pm.getGroup(groupKey);
    if (!g) return;
    const pending = [];
    for (const [pid, target] of g.peers) {
      if (pid === excludePeerId) continue;
      if (target.readyState !== WS_OPEN) continue;
      const r = this._pushRoute(target, false);
      if (r && typeof r.then === 'function') pending.push(r);
    }
    // F3 残余（审核 round2）：非直连的逻辑来源（经他人连接转发 RPC 的已知成员）
    // 同样有 per-peer 同步会话，拓扑变化时按路由表推送增量（buildRoutePush 会
    // 按 dst_saved/可达性裁剪，无数据时不产生请求，符合 R2）。
    for (const [pid, session] of g.sessions) {
      if (pid === excludePeerId) continue;
      if (g.peers.has(pid)) continue;
      // secure.6：不再因在途 pendingTxn 跳过 transit-only 会话；有新版本时
      // _pushRouteNowForPeer 会覆盖旧事务重发（修复同类 hourly bump 被吞）。
      const r = this._pushRouteToPeer(groupKey, pid, false);
      if (r && typeof r.then === 'function') pending.push(r);
    }
    if (pending.length) return Promise.all(pending);
  }

  /** Step 6：把 PeerManager 会话角色镜像到连接（并持久化到 attachment，G6） */
  _syncInitiatorMirrors(groupKey) {
    const g = this.pm.getGroup(groupKey);
    if (!g) return;
    for (const [pid, session] of g.sessions) {
      const target = this.pm.getPeer(groupKey, pid);
      if (!target) continue;
      const want = !!session.weAreInitiator;
      if (!!target._weAreInitiator !== want || !!target._routeWeAreInitiator !== want) {
        target._weAreInitiator = want;
        target._routeWeAreInitiator = want;
        this._saveAttachment(target);
      }
    }
  }

  _mirrorRouteSession(groupKey, peerId, session) {
    if (!session || peerId == null) return;
    const ws = this.pm.getPeer(groupKey, peerId);
    if (!ws) return;
    const w = !!session.weAreInitiator;
    const d = !!session.dstIsInitiator;
    const sid = session.dstSessionId ?? null;
    if (ws._routeWeAreInitiator === w && ws._routeDstIsInitiator === d
        && (ws._routeDstSessionId ?? null) === sid) return;
    ws._routeWeAreInitiator = w;
    ws._routeDstIsInitiator = d;
    ws._routeDstSessionId = sid;
    this._saveAttachment(ws);
  }

  _rpcCtx() {
    return {
      pm: this.pm,
      config: this.config,
      log: this.log,
      counters: this.counters,
      rpcMerger: this.rpcMerger, // v1.7 B9：RPC 分片重组在途事务表
      send: (ws, bytes) => this._send(ws, bytes),
      sendToPeer: (groupKey, toPeerId, bytes) => this._sendToPeerByRoute(groupKey, toPeerId, bytes),
      pushRoute: (ws, forceFull) => this._pushRoute(ws, forceFull),
      pushRouteToPeer: (groupKey, peerId, forceFull) =>
        this._pushRouteToPeer(groupKey, peerId, forceFull),
      broadcast: (groupKey, excludePeerId) => this._broadcast(groupKey, excludePeerId),
      close: (ws, code, reason) => this._close(ws, code, reason),
      // secure.6：路由信息/连接行变化尽快落盘（挂既有 2s alarm，不新增请求路径）
      markDirty: () => this._markDirty(),
      markRouteDirty: () => { this._routeDirty = true; this._markDirty(); },
      // 路由会话角色镜像到直连 attachment（跨 DO 重建保持）
      mirrorRouteSession: (groupKey, peerId, session) =>
        this._mirrorRouteSession(groupKey, peerId, session),
      // 冷却戳写入后由 RPC 层立即持久化（防休眠重启丢失）
      saveAttachment: (ws) => this._saveAttachment(ws),
      // 冷却戳读取：内存优先，缺失（跨隔离体/休眠唤醒）时回落 attachment——
      // 保证冷却判定与实例调度方式无关（确定性防线）
      getStamp: (ws, key) => {
        const v = ws[key];
        if (typeof v === 'number' && v > 0) return v;
        const meta = this._loadAttachment(ws);
        return Number(meta && meta[key]) || 0;
      },
    };
  }

  // -------------------------------------------------------------------
  // Alarm：清扫 + 持久化
  // -------------------------------------------------------------------

  async alarm() {
    await this._initPromise;
    const now = Date.now();
    const cfg = this.config;
    this.counters.alarmCount = (this.counters.alarmCount || 0) + 1;
    // 在线（已认证活连接）设备的 RoutePeerInfo 接收时间基线随既有 alarm
    // 刷新并落盘（≥10s 节流；不新增唤醒）。保证 DO 被驱逐后 storage 里的
    // 基线仍然新鲜，不会在设备重连前被 90s/3660s 层误删（REPORT §15）。
    // 注意：这里直接置脏标志而不调用 _markDirty()——后者会异步 setAlarm(now+2s)，
    // 在 alarm 内调用会让每次 alarm 多排一个 2s 后的唤醒（额度翻倍，违反 R2）。
    // 本 alarm 末尾已有 30s 节流落盘与重新排程，足够把基线写入 storage。
    if (this.pm.refreshOnlinePeerBaselines(now)) {
      this._dirty = true;
      this._dirtySeq = (this._dirtySeq || 0) + 1;
    }

    for (const ws of this.state.getWebSockets()) {
      if (ws.readyState !== WS_OPEN) continue;
      const lastSeen = this._getLastSeen(ws);

      // 防线 a：未握手超时
      if (ws._peerId == null) {
        const connectedAt = this._loadAttachment(ws).connectedAt ?? now;
        if (now - connectedAt > cfg.handshakeTimeoutMs) {
          this.log.info('closing un-handshaked socket (timeout)');
          this._close(ws, WS_CLOSE.TIMEOUT, 'handshake timeout');
        }
        continue;
      }

      // 防线 b：空闲超时（超过客户端最大 ping 间隔 32s 的安全余量）
      if (now - lastSeen > cfg.peerIdleTimeoutMs) {
        this.log.info(`peer=${ws._peerId} idle timeout, closing`);
        this._close(ws, WS_CLOSE.TIMEOUT, 'idle timeout');
        await this._cleanupPeer(ws, 'idle-timeout');
        continue;
      }

      // 防线 c：主动探活（半开连接会因写失败快速触发 close）
      if (cfg.serverPingIdleMs > 0 && now - lastSeen > cfg.serverPingIdleMs) {
        // J3/J4：合法 40B 窗口报告 Ping；连续无响应累计失败，5 次关闭
        // （官方 PeerConnPinger：间隔退避到 32s、2s 往返超时、5 次失败关闭；
        // DO 下复用现有 alarm 节奏近似，不新增更高频定时器，REVIEW R2）
        if (ws._serverPingPending) {
          ws._serverPingFailCount = (ws._serverPingFailCount || 0) + 1;
          if (ws._serverPingFailCount >= 5) {
            this.log.info(
              `peer=${ws._peerId} ping failed ${ws._serverPingFailCount} times, closing`
            );
            this._close(ws, WS_CLOSE.TIMEOUT, 'ping timeout');
            await this._cleanupPeer(ws, 'ping-timeout');
            continue;
          }
        }
        ws._serverPingSent = true;
        ws._serverPingPending = true;
        ws._serverPingSeq = ((ws._serverPingSeq || 0) + 1) >>> 0;
        // 半开检测状态随 attachment 持久化：DO 在两次 alarm 之间休眠重建时
        // pending/失败计数不丢，官方 5 次失败关闭语义得以跨重建生效。
        this._saveAttachment(ws);
        this._send(ws, buildPacket(
          this.config.serverPeerId, ws._peerId, PacketType.Ping,
          encodeWindowReport(ws._serverPingSeq, EMPTY_TRAFFIC_REPORT, false)
        ));
      }
    }

    // 幽灵节点老化（官方 clear_expired_peer 语义：不可达 90s / 死亡 3660s）
    // Step 1：服务端自身 RoutePeerInfo 的 3600s 周期/内容变化版本刷新
    // （官方 update_my_peer_info_routine，peer_ospf_route.rs:4445-4455）
    for (const gk of Array.from(this.pm.groups.keys())) {
      const st = this.pm.maintainServerInfo(gk, now);
      if (st.bumped) {
        this._markDirty();
        this.log.info(`server route info bumped group=${gk} version=${st.info.version}`);
        // secure.5（审核 #1）：版本推进后先落盘再广播，保证已发出的版本不超过
        // 持久化基线；即便落盘失败仍有 SERVER_INFO_RESTORE_MARGIN 兜底。
        const flushed = await this._flushState();
        if (!flushed) {
          this.log.warn(
            `server route info flush failed before broadcast group=${gk} version=${st.info.version}`
          );
        }
        await this._broadcast(gk, null);
      }
    }
    // Step 2：在途推送超时重试（每事务最多 3 次尝试，REVIEW R2 额度约束；
    // 另做 60s dst_saved 过期清理与 45s stale initiator 清理，官方
    // session_task/clean_dst_saved_map/clear_stale_dst_initiator 语义）
    const syncMaint = this.pm.routeSyncMaintenance(now);
    for (const r of syncMaint.retries) {
      this.log.info(
        `route push retry group=${r.groupKey} peer=${r.peerId} attempt=${r.attempt}`
      );
      this._sendToPeerByRoute(r.groupKey, r.peerId, buildPacket(
        this.config.serverPeerId, r.peerId, PacketType.RpcReq, r.rpcBytes
      ));
    }
    // Step 6（E3/E5/E7/E12，REVIEW R2）：中继默认只当响应方；仅在显式开启
    // relayInitiatorEnabled 时参与 initiator 选举与 10s 强制同步（复用本 alarm）。
    if (cfg.relayInitiatorEnabled) {
      for (const gk of Array.from(this.pm.groups.keys())) {
        const el = this.pm.electInitiator(gk, now);
        if (el.changed) {
          this._syncInitiatorMirrors(gk);
          this.log.warn(
            `relay initiator elected group=${gk} peer=${el.current} prev=${el.previous}`
          );
          if (el.current != null) {
            await this._pushRouteToPeer(gk, el.current, false, { forceSend: true });
          }
        }
      }
      for (const gk of Array.from(this.pm.groups.keys())) {
        const g = this.pm.getGroup(gk);
        if (!g) continue;
        for (const [pid, session] of Array.from(g.sessions)) {
          if (!session.weAreInitiator) continue;
          if (session.pendingTxn) continue;
          if (now - (session.lastInitiatorSyncAt || 0) < 10_000) continue;
          await this._pushRouteToPeer(gk, pid, false, { forceSend: true });
        }
      }
    }
    // secure.6（自审 #2）：中继在无客户端 initiator 的会话上声明 initiator 后，
    // 必须在官方 45s 活性窗口内保活（peer_ospf_route.rs:1984,2291-2300），否则
    // 客户端清角色并 stop_session。挂在既有 alarm，不新增定时唤醒；可用
    // RELAY_INITIATOR_KEEPALIVE_MS=0 关闭（R2 默认额度评估见 REPORT §14）。
    if (cfg.relayInitiatorKeepaliveMs > 0) {
      for (const gk of Array.from(this.pm.groups.keys())) {
        const g = this.pm.getGroup(gk);
        if (!g) continue;
        for (const [pid, session] of Array.from(g.sessions)) {
          // 保活仅针对在线直连会话（官方 OSPF 会话只存在于直连邻居之间：
          // peer_ospf_route.rs:3895-3915），避免对 transit-only/离线会话无限推送
          const target = g.peers.get(pid);
          if (!target || target.readyState !== WS_OPEN) continue;
          if (!sessionWireIsInitiator(session)) continue;
          if (cfg.relayInitiatorEnabled && session.weAreInitiator) continue; // 上面 10s 循环已覆盖
          if (session.pendingTxn) continue;
          if (now - (session.lastInitiatorSyncAt || 0) < cfg.relayInitiatorKeepaliveMs) continue;
          await this._pushRouteToPeer(gk, pid, false, { forceSend: true });
        }
      }
    }
    // F5（审核）：消费 needSyncInitiatorInfo——失败/超限后最多再补发 2 轮
    // （每轮仍受事务 3 次尝试约束），无未确认数据时 build 返回 null 即清标，
    // 不产生无限重试/额外高频唤醒（复用本 alarm，REVIEW R2）。
    for (const gk of Array.from(this.pm.groups.keys())) {
      const g = this.pm.getGroup(gk);
      if (!g) continue;
      for (const [pid, session] of Array.from(g.sessions)) {
        if (!session.needSyncInitiatorInfo || session.pendingTxn) continue;
        if (now - (session.lastNeedSyncAt || 0) < 3000) continue;
        if ((session.needSyncAttempts || 0) >= 2) {
          session.needSyncInitiatorInfo = false;
          this.log.warn(
            `route sync resync attempts exhausted group=${gk} peer=${pid}`
          );
          continue;
        }
        session.lastNeedSyncAt = now;
        session.needSyncAttempts = (session.needSyncAttempts || 0) + 1;
        await this._pushRouteToPeer(gk, pid, false, null);
        const cur = this.pm.getSession(gk, pid, false);
        if (cur && cur.needSyncInitiatorInfo && !cur.pendingTxn) {
          cur.needSyncInitiatorInfo = false;
        }
      }
    }
    const expiredRoutes = this.pm.cleanupExpiredRouteInfos(now);
    for (const { groupKey, removed } of expiredRoutes) {
      this._markDirty();
      this._routeDirty = true;
      this.log.info(`route info expired: group=${groupKey} peers=[${removed.join(',')}]`);
      await this._broadcast(groupKey, null);
    }

    // 空分组自动删除（含路由条目与摘要注册解除）
    const deletedGroups = this.pm.autoDeleteEmptyGroups(cfg.groupAutoDeleteMs, now);
    for (const dg of deletedGroups) {
      this._markDirty();
      this._routeDirty = true;
      this.log.info(`group auto-deleted (empty): key=${dg.groupKey} network=${dg.networkName}`);
    }
    // H4：PeerCenter 180s 过期条目清理（60s 节流，挂在既有 alarm，无新增请求路径）
    this.pm._maybeCleanPeerCenter(now);

    // 持久化（脏数据节流，至少间隔 30s）；路由/连接行变化标记 _routeDirty
    // 时绕过节流（自审 round2 #1：否则 2s alarm 会被 30s 节流跳过，重建窗口
    // 内未落盘的路由条目会丢失，而稳定 session id 使客户端不会自动补发）。
    if (this._dirty && (this._routeDirty || now - this._storageFlushAt >= 30_000)) {
      await this._flushState();
    }

    // v1.7 B9：RPC 重组事务 TTL 扫描（官方 server 10s 同款；feed 路径另有懒扫兜底）
    for (const [k, e] of this.rpcMerger) {
      if (now - e.lastAt > RPC_MERGER_TTL_MS) this.rpcMerger.delete(k);
    }

    // 重新挂 alarm（自适应排程：有连接时对齐最近的 socket 事件时刻，
    // 完全空闲时退避到 sweepIdleIntervalMs，见 _nextAlarmDelay）
    try {
      await this.state.storage.setAlarm(now + this._nextAlarmDelay(now));
    } catch (e) {
      this.log.warn(`re-arm alarm failed: ${e.message}`);
    }
  }

  /**
   * 自适应 alarm 排程（v1.4.0）：返回距下次 alarm 的毫秒数。
   * - 有连接：min(sweepIntervalMs, 最早的 socket 事件时刻)，事件 =
   *   未握手超时截止 / 探活触发 / 空闲超时截止（探活先于空闲超时发生）；
   * - 无连接但有脏数据：sweepIntervalMs（尽快走完清扫落盘路径）；
   * - 完全空闲：sweepIdleIntervalMs（0 则退回 sweepIntervalMs）。
   * 下限 1000ms：防止事件截止时刻密集导致的秒级连环唤醒。
   */
  _nextAlarmDelay(now) {
    const cfg = this.config;
    let earliest = Infinity;
    for (const ws of this.state.getWebSockets()) {
      if (ws.readyState !== WS_OPEN) continue;
      if (ws._peerId == null) {
        const meta = this._loadAttachment(ws);
        const connectedAt = meta.connectedAt ?? now;
        earliest = Math.min(earliest, connectedAt + cfg.handshakeTimeoutMs);
        continue;
      }
      const lastSeen = this._getLastSeen(ws);
      if (cfg.serverPingIdleMs > 0) {
        earliest = Math.min(earliest, lastSeen + cfg.serverPingIdleMs);
      }
      earliest = Math.min(earliest, lastSeen + cfg.peerIdleTimeoutMs);
    }
    if (earliest !== Infinity) {
      return Math.max(1_000, Math.min(cfg.sweepIntervalMs, earliest - now));
    }
    if (this._dirty) return cfg.sweepIntervalMs;
    const idle = cfg.sweepIdleIntervalMs > 0 ? cfg.sweepIdleIntervalMs : cfg.sweepIntervalMs;
    return idle;
  }

  /**
   * 仅 dev：模拟 Durable Object 被驱逐后从 attachment + DO storage 全量重建。
   * 1) 刷新所有连接 attachment（确保 secureState 为最新）；
   * 2) 丢弃内存里的 SecurePeer 与 PeerManager 房间/路由/摘要注册状态；
   * 3) 从 DO storage 重新载入持久化路由状态；
   * 4) 对每个存活 WebSocket 走 _restoreSocket：SecurePeer.import_state 恢复
   *    （发送 epoch +1、序号清零），并重建分组连接；
   * 5) 对每个 ready 连接强制全量路由推送，验证恢复后的加密通道可用。
   */
  async _devForceRehydrate() {
    await this._initPromise;
    if (!this.config.devForceRehydrate) {
      return { ok: false, error: 'disabled' };
    }
    const sockets = this.state.getWebSockets();
    // 先把当前状态落盘（模拟休眠前已持久化的房间状态）。
    // 注意：不导出/回写 live SecurePeer 状态——ws._secureState 已是最近一次
    // 合法持久化状态（恢复后 pending 期间保留旧发送 epoch），提前 export 会把
    // 已 bump 但未使用的 epoch 写回 attachment（epoch 漂移缺陷根源）。
    await this._flushState();
    for (const ws of sockets) {
      this._saveAttachment(ws);
    }
    // 丢弃全部内存 SecurePeer / 房间状态
    for (const ws of sockets) {
      if (ws._secure) {
        try { ws._secure.free(); } catch { /* ignore */ }
        ws._secure = null;
      }
      ws._securePhase = 'closed';
    }
    this.pm.groups.clear();
    this.pm.digestRegistry.clear();
    this.pm.serverIdentity = null;
    this.rpcMerger.clear();
    // 从 DO storage 重新载入持久化状态（server identity / digests / routes）
    try {
      const saved = await this.state.storage.get(STATE_KEY);
      if (saved) this.pm.loadPersisted(saved);
    } catch (e) {
      this.log.warn(`rehydrate load state failed: ${e.message}`);
    }
    // 模拟新一轮 DO 恢复：highWater 加恢复余量，先持久化再重建连接/推送
    this.pm.restoreConnVersionHighWater();
    for (const b of this.pm.restoreServerInfoHighWater()) {
      this.log.info(
        `server route info baseline restored group=${b.groupKey} version=${b.version}`
      );
    }
    this._dirty = true;
    if (!await this._flushState()) {
      this.log.warn(
        'dev rehydrate state flush failed; conn version highWater will be flushed before first route push'
      );
    }
    // 按 attachment 重建连接与 SecurePeer
    for (const ws of sockets) {
      const meta = this._loadAttachment(ws);
      if (meta.secure && !meta.secureState) {
        this.log.warn(
          `rehydrate closes secure half-handshake socket peer=${meta.securePendingPeerId ?? meta.peerId ?? '?'} ` +
          `phase=${meta.securePhase ?? 'unknown'}`
        );
        ws._restoreClosed = true;
        ws._securePhase = 'closed';
        ws._peerId = null;
        ws._groupKey = null;
        this._close(ws, WS_CLOSE.UNSUPPORTED, 'secure handshake interrupted');
        continue;
      }
      this._restoreSocket(ws);
    }
    // 对已认证连接强制全量路由推送（走新 epoch 加密通道）；仅 dev 暂停开关
    // 打开时跳过推送，用于验证“恢复但未加密发送”场景不推进持久化 epoch。
    let pushed = 0;
    for (const ws of sockets) {
      if (ws._peerId != null && ws._groupKey && ws._securePhase === 'ready') {
        if (!this._devPauseSecureSend) await this._pushRoute(ws, true);
        pushed += 1;
      }
    }
    this.counters.rehydrates = (this.counters.rehydrates || 0) + 1;
    const routes = Array.from(this.pm.groups.values())
      .reduce((n, g) => n + g.infos.size, 0);
    this.log.info(
      `dev rehydrate complete: sockets=${sockets.length} ready=${pushed} ` +
      `peers=${this.pm.totalPeers()} groups=${this.pm.groupCount()} routes=${routes}`
    );
    return {
      ok: true,
      sockets: sockets.length,
      ready: pushed,
      peers: this.pm.totalPeers(),
      groups: this.pm.groupCount(),
      routes,
    };
  }

  /**
   * 仅 dev：模拟 Durable Object 被平台驱逐后从一个全新的实例恢复。
   * 与 rehydrate 的差异（复现生产 13:51/19:25/23:23 的关键形态）：
   * 1) 不先把当前内存状态落盘——storage 保持上一次持久化点（节流落盘之前）；
   * 2) 关闭全部存活 WebSocket（客户端随后自动重连）；
   * 3) 丢弃全部内存状态，仅按 storage 快照 loadPersisted（g.peers 为空）；
   * 4) 在客户端重连前执行一轮 alarm 等价的过期清扫并记录/返回被删条目。
   */
  async _devForceEvict() {
    await this._initPromise;
    if (!this.config.devForceRehydrate) {
      return { ok: false, error: 'disabled' };
    }
    // 自审 #3：若有落盘在途，先等它结束再丢弃内存——否则它在 reload 之后
    // 才完成写回，会把驱逐前的内存快照写进 storage，演练不再忠实于生产形态。
    if (this._flushInFlight) {
      try { await this._flushInFlight; } catch { /* ignore */ }
    }
    const sockets = this.state.getWebSockets();
    // 模拟旧实例消失：丢弃所有内存状态前先断开连接；旧 socket 的 close 回调
    // 在新实例视角下不存在（清空身份 + _restoreClosed 使残留回调无副作用）。
    for (const ws of sockets) {
      ws._peerId = null;
      ws._groupKey = null;
      ws._restoreClosed = true;
      if (ws._secure) {
        try { ws._secure.free(); } catch { /* ignore */ }
        ws._secure = null;
      }
      ws._securePhase = 'closed';
      this._close(ws, 1012, 'dev evict');
    }
    // 丢弃内存（不调用 _flushState：保留节流落盘之前的 storage 恢复点）
    this.pm.groups.clear();
    this.pm.digestRegistry.clear();
    this.pm.serverIdentity = null;
    this.pm.serverInfoBaselines.clear();
    this.pm.serverInfoPersisted.clear();
    this.pm.connVersionHighWater = 0;
    this.pm.connVersionPersistedHighWater = 0;
    this.rpcMerger.clear();
    this._dirty = false;
    this._dirtySeq = 0;
    this._routeDirty = false;
    this._flushInFlight = null;
    this._storageFlushAt = 0;
    let loaded = false;
    try {
      const saved = await this.state.storage.get(STATE_KEY);
      if (saved) {
        this.pm.loadPersisted(saved);
        loaded = true;
      }
    } catch (e) {
      this.log.warn(`evict load state failed: ${e.message}`);
    }
    this.pm.restoreConnVersionHighWater();
    for (const b of this.pm.restoreServerInfoHighWater()) {
      this.log.info(
        `server route info baseline restored group=${b.groupKey} version=${b.version}`
      );
    }
    this._dirty = true;
    await this._flushState();
    // 新实例的首个 alarm 在客户端重连前运行：只做与本次事故相关的清扫路径
    const now = Date.now();
    const expiredRoutes = this.pm.cleanupExpiredRouteInfos(now);
    const expired = [];
    for (const { groupKey, removed } of expiredRoutes) {
      expired.push(...removed);
      this._markDirty();
      this.log.info(`route info expired: group=${groupKey} peers=[${removed.join(',')}]`);
    }
    const deletedGroups = this.pm.autoDeleteEmptyGroups(this.config.groupAutoDeleteMs, now);
    for (const dg of deletedGroups) {
      this._markDirty();
      this.log.info(`group auto-deleted (empty): key=${dg.groupKey} network=${dg.networkName}`);
    }
    this._routeDirty = true;
    await this._flushState();
    const routes = Array.from(this.pm.groups.values())
      .reduce((n, g) => n + g.infos.size, 0);
    this.log.info(
      `dev evict complete: sockets=${sockets.length} expired=${expired.length} ` +
      `loaded=${loaded} groups=${this.pm.groupCount()} routes=${routes}`
    );
    return {
      ok: true,
      sockets: sockets.length,
      loaded,
      expired,
      groups: this.pm.groupCount(),
      routes,
      peers: this.pm.totalPeers(),
    };
  }

  _markDirty() {
    this._dirty = true;
    this._dirtySeq = (this._dirtySeq || 0) + 1;
    // 成员变化尽快落盘：仅在「无 alarm 或已有 alarm 比目标更晚」时才安排短 alarm。
    // v1.4.0 修复：原版无条件 setAlarm(now+2000) 会（a）持续抖动时把闹钟无限推迟
    // 造成清扫饥饿（幽灵节点/路由老化/落盘停摆），（b）产生冗余 storage 写，
    // （c）破坏自适应排程把房间拽回 2s 一醒。现在绝不推迟已有更早的闹钟。
    const target = Date.now() + 2000;
    try {
      this.state.storage.getAlarm().then((cur) => {
        if (cur === null || cur > target) {
          return this.state.storage.setAlarm(target);
        }
      }).catch(() => {});
    } catch { /* ignore */ }
  }

  _flushState() {
    // 单飞：同一 DO 实例同一时刻只允许一个 storage.put；并发调用共享 in-flight
    // promise，完成后若期间又有 _markDirty 则自动再刷一轮。
    if (this._flushInFlight) {
      return this._flushInFlight.then((ok) => {
        if (!ok) return false;
        if (this._dirty) return this._flushState();
        return true;
      });
    }
    const p = this._flushStateOnce().finally(() => {
      if (this._flushInFlight === p) this._flushInFlight = null;
    });
    this._flushInFlight = p;
    return p;
  }

  async _flushStateOnce() {
    const dirtySeqAtStart = this._dirtySeq || 0;
    this._storageFlushAt = Date.now();
    // 落盘预算降级：DO storage 单值上限 128 KiB。raw 字节
    // 以 JSON 数字数组持久化（4-5× 膨胀），被注入的巨型状态曾估算可超限——
    // 超限后每次 flush 白写（浪费存储写入）、重启丢状态。失败即降级重试
    //（正常网络永不触发、零额外开销）：全量 → 丢 raw（退对象路径）→ 裁剪最老条目。
    try {
      let written = null;
      try {
        written = this.pm.toPersisted();
        await this.state.storage.put(STATE_KEY, written);
      } catch (e1) {
        this.counters.flushDegraded += 1;
        this.log.warn(`flush state over budget, retrying without raw bytes: ${e1.message}`);
        try {
          written = this.pm.toPersisted({ dropRaw: true });
          await this.state.storage.put(STATE_KEY, written);
        } catch (e2) {
          this.counters.flushDegraded += 1;
          this.log.warn(`flush state still over budget, trimming oldest entries: ${e2.message}`);
          written = this.pm.toPersisted({ dropRaw: true, trimEntries: 16 });
          await this.state.storage.put(STATE_KEY, written);
        }
      }
      // 仅在写盘成功后推进已持久化 highWater 并复位脏标记——
      // 三档全失败时保留脏标记，下个 alarm/推送前自动重试
      this.pm.markConnVersionPersisted(written && written.connVersionHighWater);
      this.pm.markServerInfoPersisted(written);
      // 写盘期间若有新变更（dirtySeq 变化）保留 dirty，由单飞链再刷一轮
      if ((this._dirtySeq || 0) === dirtySeqAtStart) {
        this._dirty = false;
        this._routeDirty = false;
      }
      return true;
    } catch (e) {
      this.log.warn(`flush state failed: ${e.message}`);
      return false;
    }
  }

}
