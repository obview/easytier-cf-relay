/**
 * EasyTier Peer RPC 层：RpcPacket 编解码 + OspfRouteRpc / PeerCenterRpc 处理。
 *
 * 分帧结构（对齐官方 rpc_types）：
 *   ZCPacket(payload = RpcPacket{ body = RpcRequest{ request = SyncRouteInfoRequest } })
 *   响应：RpcPacket{ is_request=false, body = RpcResponse{ response = <inner> } }
 *
 * 兼容性策略：
 * - transaction_id (int64) 全程以 Long 透传，杜绝精度丢失（旧实现的常见 bug）；
 * - 本端不启用压缩（algo=None），因此客户端发往本端的请求也始终未压缩；
 *   若收到 Zstd(algo=2) 请求（不可能发生于当前协商路径），记录并忽略。
 * - method_index 官方语义为服务内方法序号（1-based，easytier-proto/build/rpc.rs
 *   生成 Method::new((i + 1) as u8)）：OspfRouteRpc.SyncRouteInfo=1，
 *   PeerCenterRpc.ReportPeers=1 / GetGlobalPeerMap=2。
 * - SyncRouteInfoRequest 出站走 wire 层重组（wire.js），逐字节保留对端上报的
 *   RoutePeerInfo 原始内容（对齐官方 route_peer_wire.rs raw_peer_infos 机制）。
 */
import { PacketType, CompressionAlgo, RpcProtoName, MAX_SYNC_ITEMS, MAX_DIRECT_PEERS_REPORT, MAX_ROUTE_INFO_BYTES, FULL_RESYNC_COOLDOWN_MS, WS_CLOSE, RPC_MERGER_TTL_MS, RPC_MERGER_MAX_ENTRIES, RPC_MERGER_MAX_PIECES, RPC_MERGER_MAX_TOTAL_BYTES } from './constants.js';
import {
  protoTypes, toU64Long, randomU64Long, longToString,
} from './proto.js';
import { buildPacket } from './packet.js';
import { sessionWireIsInitiator } from './peer_manager.js';
import {
  extractRawPeerInfos, buildSyncRouteInfoRequestBytes,
} from './wire.js';

export { protoTypes };

/** 规范化服务名：剥离包前缀 */
function serviceNameOf(descriptor) {
  const raw = String((descriptor && descriptor.serviceName) || '');
  const idx = raw.lastIndexOf('.');
  return idx >= 0 ? raw.slice(idx + 1) : raw;
}

// ---------------------------------------------------------------------------
// 出站构造
// ---------------------------------------------------------------------------

/**
 * 构造 RpcPacket 字节。
 */
export function buildRpcPacket({ fromPeer, toPeer, transactionId, descriptor, body, isRequest }) {
  const types = protoTypes();
  const packet = {
    fromPeer: fromPeer,
    toPeer: toPeer,
    transactionId: toU64Long(transactionId),
    descriptor: {
      domainName: descriptor.domainName || '',
      // protoName 缺省回落服务短名（官方语义 proto_name = prost 服务短名，与
      // service_name 相同，如 "OspfRouteRpc"）；漏传时若落到 "peer_rpc"，
      // 官方客户端按服务键校验会拒绝该 descriptor
      protoName: descriptor.protoName || descriptor.serviceName || RpcProtoName,
      serviceName: descriptor.serviceName,
      // 官方 method_index 为 1-based（build/rpc.rs: (i + 1) as u8）
      methodIndex: descriptor.methodIndex ?? 1,
    },
    body: body,
    isRequest: !!isRequest,
    totalPieces: 1,
    pieceIdx: 0,
    traceId: 0,
    compressionInfo: { algo: CompressionAlgo.None, acceptedAlgo: CompressionAlgo.None },
  };
  return types.RpcPacket.encode(packet).finish();
}

/**
 * 构造一个 RPC 请求（RpcPacket 包 RpcRequest 包 inner 消息）。
 * innerMessage: {type, message} 走对象编码；innerBytes 直接使用原始字节。
 */
export function buildRpcRequest({
  fromPeer, toPeer, descriptor, innerMessage, innerBytes, domainName, transactionId,
}) {
  const types = protoTypes();
  let requestPayload = innerBytes;
  if (!requestPayload) {
    requestPayload = innerMessage
      ? types[innerMessage.type].encode(innerMessage.message).finish()
      : new Uint8Array(0);
  }
  const reqBytes = types.RpcRequest.encode({
    request: requestPayload,
    timeoutMs: 5000,
  }).finish();
  return buildRpcPacket({
    fromPeer,
    toPeer,
    transactionId: transactionId != null ? transactionId : randomU64Long(),
    descriptor: { ...descriptor, domainName: domainName || descriptor.domainName || '' },
    body: reqBytes,
    isRequest: true,
  });
}

/**
 * 构造对某个 RpcPacket 的响应。
 */
export function buildRpcResponse({ fromPeer, toPeer, reqPacket, innerMessage }) {
  const types = protoTypes();
  const innerBytes = innerMessage
    ? types[innerMessage.type].encode(innerMessage.message).finish()
    : new Uint8Array(0);
  const respBytes = types.RpcResponse.encode({ response: innerBytes, runtimeUs: 0 }).finish();
  return buildRpcPacket({
    fromPeer,
    toPeer,
    transactionId: reqPacket.transactionId, // Long 原样回传
    descriptor: reqPacket.descriptor,
    body: respBytes,
    isRequest: false,
  });
}

// ---------------------------------------------------------------------------
// 出站：路由推送（wire 层重组）
// ---------------------------------------------------------------------------

/**
 * 将 PeerManager.buildRoutePush 的中间结构编码为 SyncRouteInfoRequest 字节。
 * 有 raw 字节的条目逐字节搬运；否则用对象编码。
 */
export function encodeRoutePush(push) {
  const types = protoTypes();
  const items = [];
  for (const it of push.items) {
    if (it.raw && it.raw.length > 0) {
      items.push(it.raw);
    } else {
      items.push(types.RoutePeerInfo.encode(it.info).finish());
    }
  }
  const connBitmapBytes = push.connBitmap
    ? types.RouteConnBitmap.encode(push.connBitmap).finish()
    : null;
  const connPeerListBytes = push.connPeerList
    ? types.RouteConnPeerList.encode(push.connPeerList).finish()
    : null;
  const foreignBytes = push.foreignNetworkInfos
    ? types.RouteForeignNetworkInfos.encode(push.foreignNetworkInfos).finish()
    : null;
  return buildSyncRouteInfoRequestBytes({
    myPeerId: push.myPeerId,
    mySessionId: push.mySessionId,
    isInitiator: push.isInitiator,
    peerInfoItems: items,
    connBitmapBytes,
    connPeerListBytes,
    foreignNetworkInfosBytes: foreignBytes,
  });
}

// ---------------------------------------------------------------------------
// 入站处理
// ---------------------------------------------------------------------------

/**
 * RPC 分片重组（v1.7 B9，官方 PacketMerger 语义对齐 rpc/packet.rs:57-150）。
 *
 * 官方客户端对编码后 >1260 字节（RPC_PACKET_UDP_PAYLOAD_BUDGET=1300 − 40 开销）的
 * RPC 自动切片，每片都是完整 RpcPacket（未压缩时所有片带 descriptor，compression_info
 * 仅首片）。本端此前无重组逻辑——大路由表网络的 SyncRouteInfo 逐片解码全部失败
 * （生产 2026-11-21 实锤 SyncRouteInfo decode failed ×9，FAQ Q2 的一类未解释成因）。
 *
 * 校验与防护（官方同款 + 本端加码）：
 * - total_pieces > RPC_MERGER_MAX_PIECES(1024) 或 ==0 → 拒绝（官方为 32*1024，
 *   本端按字节预算收紧，见 constants.js 注释）；
 * - piece_idx >= total_pieces → 拒绝；首片缺 descriptor → 拒绝（官方 :110-114）；
 * - total_pieces==0 && piece_idx==0 → 原样放行（官方 legacy 直通 :106-108）；
 * - 片按索引存放：乱序可收、重复覆盖（官方 :138-140 同款，filled 计数防双计）；
 *   存片时拷贝 body（v1.7 复核修复：protobufjs body 是整帧 subarray，直接持有会
 *   让 1 字节片保留 128KB 帧缓冲——远程内存放大面）；
 * - 事务累计字节 ≤ MAX_MESSAGE_BYTES + 全局累计 ≤ RPC_MERGER_MAX_TOTAL_BYTES
 *   （v1.7 复核修复：跨事务总量兜底，超出按 lastAt 最旧淘汰）；
 * - 并发事务上限 + 10s TTL 淘汰（官方 server.rs:200-207 同款；room alarm 另有周期扫描；
 *   淘汰仅在插入新事务时执行且不淘汰当前键——续片不会误伤自身）。
 *
 * 出站不切片：官方接收方对 total_pieces=1 的大包零尺寸上限（server.rs/client.rs
 * 解码前无长度检查，仅传输层 UDP 数据报 ≤65535），本端出站维持单包即可。
 *
 * @returns {object|null|false} null=片已收下等后续片；false=校验拒绝；object=合并后的
 *   单包（或原样直通的 total_pieces==1 / legacy 包）
 */
export function mergeRpcPieces(ctx, header, p) {
  const total = Number(p.totalPieces) || 0;
  const idx = Number(p.pieceIdx) || 0;
  if (total === 0 && idx === 0) return p; // 官方 legacy 直通（packet.rs:106-108）
  if (total === 0 || total > RPC_MERGER_MAX_PIECES || idx >= total ||
      (idx === 0 && !p.descriptor)) {
    if (ctx.counters) ctx.counters.rpcPieceDropped += 1;
    ctx.log.warn(
      `rpc piece rejected from=${header.fromPeerId} total=${total} idx=${idx}` +
      `${idx === 0 && !p.descriptor ? ' (first piece missing descriptor)' : ''}`
    );
    return false;
  }
  if (total === 1) return p; // 单片直通（body 尺寸已由上层 4009 约束）

  const txn = longToString(p.transactionId);
  const key = header.fromPeerId + ':' + txn;
  const now = Date.now();
  const m = ctx.rpcMerger || (ctx.rpcMerger = new Map());
  // TTL 淘汰（官方 server 10s 同款），计入拒绝
  for (const [k, e] of m) {
    if (now - e.lastAt > RPC_MERGER_TTL_MS) {
      m.delete(k);
      if (ctx.counters) ctx.counters.rpcPieceDropped += 1;
    }
  }
  let e = m.get(key);
  // 事务延续校验（官方 packet.rs:129-136）：txn/total 与在途事务不符即重置
  if (!e || e.txn !== txn || e.total !== total) {
    // v1.7 复核修复：容量淘汰仅在新插入时执行（续片不触发、不误淘汰自身）
    while (m.size >= RPC_MERGER_MAX_ENTRIES) {
      let oldest = null;
      for (const [k, v] of m) if (!oldest || v.lastAt < oldest[1].lastAt) oldest = [k, v];
      m.delete(oldest[0]);
      if (ctx.counters) ctx.counters.rpcPieceDropped += 1;
    }
    e = { txn, total, pieces: new Array(total).fill(null), filled: 0, bytes: 0, lastAt: now };
    m.set(key, e);
  }
  e.lastAt = now;
  const body = p.body || new Uint8Array(0);
  // 事务累计字节 ≤ MAX_MESSAGE_BYTES（本端加码）：重复片按净变化计（覆盖扣旧值）
  const prev = e.pieces[idx];
  const prevLen = prev && prev.body ? prev.body.length : 0;
  // MAX_MESSAGE_BYTES 为 buildConfig 配置项（env 可调，缺省 131072），非常量导出
  if (e.bytes - prevLen + body.length > (ctx.config.maxMessageBytes || 131072)) {
    m.delete(key);
    if (ctx.counters) ctx.counters.rpcPieceDropped += 1;
    ctx.log.warn(`rpc piece stream over byte budget from=${header.fromPeerId} txn=${txn}, dropped`);
    return false;
  }
  // v1.7 复核修复：全局内存预算——跨全部在途事务 body 字节累计上限，超出按
  // lastAt 最旧淘汰（不计当前键），防「1024 事务 × 128KB」的聚合放大
  let totalBytes = 0;
  for (const v of m.values()) totalBytes += v.bytes;
  while (totalBytes - prevLen + body.length > RPC_MERGER_MAX_TOTAL_BYTES && m.size > 0) {
    let oldest = null;
    for (const [k, v] of m) if (k !== key && (!oldest || v.lastAt < oldest[1].lastAt)) oldest = [k, v];
    if (!oldest) break; // 仅剩当前事务（单事务已受 MAX_MESSAGE_BYTES 约束）
    totalBytes -= oldest[1].bytes;
    m.delete(oldest[0]);
    if (ctx.counters) ctx.counters.rpcPieceDropped += 1;
  }
  e.bytes = e.bytes - prevLen + body.length;
  if (!prev) e.filled += 1;
  // v1.7 复核修复：body 拷贝存片（原帧缓冲随解码结果释放，不随片长期持有）
  p.body = body.slice();
  e.pieces[idx] = p;
  if (e.filled < total) return null; // 等后续片

  // 收齐：按索引拼接 body（纯字节，无片间帧头）+ 模板取首片重置（官方 :78-100 同款）
  let mergedLen = 0;
  for (const piece of e.pieces) mergedLen += piece.body ? piece.body.length : 0;
  const out = new Uint8Array(mergedLen);
  let off = 0;
  for (const piece of e.pieces) {
    if (piece.body && piece.body.length) { out.set(piece.body, off); off += piece.body.length; }
  }
  const merged = e.pieces[0];
  merged.body = out;
  merged.totalPieces = 1;
  merged.pieceIdx = 0;
  m.delete(key);
  if (ctx.counters) ctx.counters.rpcPieceMerged += 1;
  ctx.log.debug(
    `rpc pieces merged from=${header.fromPeerId} txn=${txn} pieces=${total} bodyLen=${mergedLen}`
  );
  return merged;
}

/**
 * 处理发往本端的 RpcReq。
 * @param {object} ctx { pm, config, log, send(ws, bytes), pushRoute(ws, forceFull), broadcast(groupKey, excludePeerId) }
 * @returns {boolean} 是否被识别处理
 */
export async function handleRpcRequest(ctx, ws, header, payload) {
  const types = protoTypes();
  let rpcPacket;
  try {
    rpcPacket = types.RpcPacket.decode(payload);
  } catch (e) {
    ctx.log.warn(`rpc decode failed from=${header.fromPeerId}: ${e.message}`);
    return false;
  }

  // v1.7 B9：RPC 分片重组——null=片已收下等后续片；false=校验拒绝
  const mergedReq = mergeRpcPieces(ctx, header, rpcPacket);
  if (mergedReq === null) return true;
  if (mergedReq === false) return false;
  rpcPacket = mergedReq;

  if (rpcPacket.compressionInfo && Number(rpcPacket.compressionInfo.algo) > CompressionAlgo.None) {
    ctx.log.warn(
      `compressed rpc from=${header.fromPeerId} algo=${rpcPacket.compressionInfo.algo} unsupported, drop`
    );
    return false;
  }

  // 解 RpcRequest 包装
  let innerBody = rpcPacket.body;
  try {
    const wrapper = types.RpcRequest.decode(rpcPacket.body);
    if (wrapper.request && wrapper.request.length > 0) innerBody = wrapper.request;
  } catch {
    // 兼容未包装的 body（防御式）
  }

  const service = serviceNameOf(rpcPacket.descriptor);
  const protoName = String((rpcPacket.descriptor && rpcPacket.descriptor.protoName) || '');
  const methodIndex = Number((rpcPacket.descriptor && rpcPacket.descriptor.methodIndex) || 0);
  ctx.log.debug(
    `rpc req from=${header.fromPeerId} service=${service} proto=${protoName} ` +
    `methodIndex=${methodIndex} bodyLen=${innerBody.length}`
  );

  // 官方语义（service_registry.rs::ServiceKey）：proto_name = prost 服务短名
  // （如 "OspfRouteRpc"）；本实现历史用 "peer_rpc"，为兼容旧测试数据两者都接受。
  if (protoName && protoName !== service && protoName !== RpcProtoName) {
    ctx.log.debug(`drop rpc with unknown proto_name=${protoName}`);
    return false;
  }

  if (service === 'OspfRouteRpc') {
    if (methodIndex !== 1) {
      ctx.log.debug(`OspfRouteRpc unknown methodIndex=${methodIndex}`);
      return false;
    }
    await handleSyncRouteInfo(ctx, ws, header, rpcPacket, innerBody);
    return true;
  }

  if (service === 'PeerCenterRpc') {
    if (methodIndex === 1) {
      await handleReportPeers(ctx, ws, header, rpcPacket, innerBody);
      return true;
    }
    if (methodIndex === 2) {
      await handleGetGlobalPeerMap(ctx, ws, header, rpcPacket, innerBody);
      return true;
    }
    return false;
  }

  return false;
}

/**
 * 处理 OspfRouteRpc.SyncRouteInfo。
 */
async function handleSyncRouteInfo(ctx, ws, header, rpcPacket, innerBody) {
  const types = protoTypes();
  const groupKey = ws._groupKey;
  if (!groupKey) return;

  let req;
  try {
    req = types.SyncRouteInfoRequest.decode(innerBody);
  } catch (e) {
    ctx.log.warn(`SyncRouteInfo decode failed from=${header.fromPeerId}: ${e.message}`);
    return;
  }

  const pm = ctx.pm;
  const nowMs = Date.now();
  const headerFrom = Number(header.fromPeerId);
  const sourcePeerId = Number(req.myPeerId);
  const isInitiator = !!req.isInitiator;
  const reqSessionIdStr = longToString(req.mySessionId);
  const replyTo = Number.isInteger(sourcePeerId) && sourcePeerId > 0 ? sourcePeerId : headerFrom;

  const sendSyncResponse = (fields) => {
    const resp = buildRpcResponse({
      fromPeer: ctx.config.serverPeerId,
      toPeer: replyTo,
      reqPacket: rpcPacket,
      innerMessage: { type: 'SyncRouteInfoResponse', message: fields },
    });
    const packet = buildZC(ctx, replyTo, PacketType.RpcResp, resp);
    // 逻辑源非连接身份（多跳 RPC，K1）：回包按路由表送达逻辑来源
    if (ctx.sendToPeer && replyTo !== ws._peerId) {
      ctx.sendToPeer(groupKey, replyTo, packet);
    } else {
      ctx.send(ws, packet);
    }
  };

  // F1：逻辑源身份以 request.my_peer_id 为准（官方 peer_ospf_route.rs:3691-3692）。
  // REVIEW R5 保守边界：非连接身份（多跳）须为本组已知成员，header.from 也须合法；
  // 未认证（groupKey 为空）或无连接身份一律拒绝。
  if (ws._peerId == null) {
    if (ctx.counters) ctx.counters.forgeries += 1;
    ctx.log.warn(`drop unauthenticated SyncRouteInfo from=${headerFrom}`);
    return;
  }
  const g = pm.ensureGroup(groupKey);
  // F6（审核）：已知成员口径收紧——在线连接，或 version>0 的真实 info/conn 条目；
  // 仅 version=0 占位条目不构成「已知成员」（防先占位再冒名）。
  const knownMember = (pid) => {
    if (g.peers.has(pid)) return true;
    const info = g.infos.get(pid);
    if (info && (Number(info.version) || 0) > 0) return true;
    const conn = g.connMap && g.connMap.get(pid);
    return !!(conn && (Number(conn.version) || 0) > 0);
  };
  const validSource = Number.isInteger(sourcePeerId) && sourcePeerId > 0
    && sourcePeerId <= 0xffffffff && sourcePeerId !== ctx.config.serverPeerId;
  // secure.6（自审 #8）：错误响应与正常响应使用同一稳定路由会话 id，避免客户端
  // 在错误/重试路径看到与后续推送不同的 session_id。
  const stableSessionId = (pid) => (
    Number.isInteger(pid) && pid > 0 && typeof pm.routeSessionIdFor === 'function'
      ? pm.routeSessionIdFor(groupKey, pid)
      : toU64Long(ws._serverSessionId)
  );
  if (!validSource) {
    if (ctx.counters) ctx.counters.forgeries += 1;
    ctx.log.warn(
      `SyncRouteInfo rejected: bad my_peer_id=${req.myPeerId} conn_peer=${ws._peerId}`
    );
    sendSyncResponse({
      isInitiator: false,
      sessionId: stableSessionId(sourcePeerId),
      error: 1, // Stopped
    });
    return;
  }
  if (sourcePeerId !== ws._peerId) {
    if (headerFrom !== ws._peerId && headerFrom !== sourcePeerId) {
      if (ctx.counters) ctx.counters.forgeries += 1;
      ctx.log.warn(
        `drop forged SyncRouteInfo: conn_peer=${ws._peerId} from=${headerFrom} ` +
        `my_peer_id=${sourcePeerId}`
      );
      return;
    }
    if (headerFrom === ctx.config.serverPeerId || headerFrom <= 0
        || !knownMember(sourcePeerId) || (headerFrom !== ws._peerId && !knownMember(headerFrom))) {
      if (ctx.counters) ctx.counters.forgeries += 1;
      ctx.log.warn(
        `drop forged SyncRouteInfo: conn_peer=${ws._peerId} from=${headerFrom} ` +
        `my_peer_id=${sourcePeerId} (not a known group member)`
      );
      return;
    }
  } else if (headerFrom !== ws._peerId) {
    if (ctx.counters) ctx.counters.forgeries += 1;
    ctx.log.warn(
      `drop forged SyncRouteInfo: conn_peer=${ws._peerId} claims from=${headerFrom} ` +
      `type=${header.packetType}`
    );
    return;
  }

  // 提取原始 RoutePeerInfo 字节（未知字段保留），与解码后的 items 一一对应
  let rawItems = extractRawPeerInfos(innerBody);
  let items = (req.peerInfos && req.peerInfos.items) || [];

  // F2/B9（官方 peer_ospf_route.rs:3697-3718）：raw protobuf 输入与 decoded 条目
  // 必须一一对应且 peer_id 一致，否则拒绝且不更新状态。
  if (req.peerInfos && items.length > 0) {
    let rawOk = Array.isArray(rawItems) && rawItems.length === items.length;
    if (rawOk) {
      for (let i = 0; i < items.length; i++) {
        try {
          const decoded = types.RoutePeerInfo.decode(rawItems[i]);
          if (Number(decoded.peerId) !== Number(items[i].peerId)) { rawOk = false; break; }
        } catch {
          rawOk = false;
          break;
        }
      }
    }
    if (!rawOk) {
      if (ctx.counters) ctx.counters.routeMalformed = (ctx.counters.routeMalformed || 0) + 1;
      ctx.log.warn(`SyncRouteInfo raw/decoded mismatch from=${sourcePeerId}, reject`);
      sendSyncResponse({
        isInitiator: false,
        sessionId: stableSessionId(sourcePeerId),
        error: 1, // Stopped（状态不更新）
      });
      return;
    }
  }

  // K6/B10：单帧条目数上限改为可配置运维护栏——默认 1024；超出时告警+计数并
  // 截断处理，不再整帧断连（官方协议无此硬上限，安全上限只防滥用）。
  const maxSyncItems = ctx.config.maxSyncItems ?? MAX_SYNC_ITEMS;

  // F2（审核）：解析/校验连接表并限制规模（bitmap n² 长度校验、行数/邻居数上限），
  // 畸形帧在更新任何状态之前拒绝（官方 MalformatRpcPacket 同口径）。
  const maxConnRows = maxSyncItems > 0 ? maxSyncItems : 1024;
  const maxConnNeighbors = Math.max(
    Number(ctx.config.maxRoutesPerGroup) > 0 ? Number(ctx.config.maxRoutesPerGroup) : 0, 1024
  );
  const connParsed = extractConnRowsChecked(req, maxConnRows, maxConnNeighbors);
  if (connParsed.malformed) {
    if (ctx.counters) ctx.counters.routeMalformed = (ctx.counters.routeMalformed || 0) + 1;
    ctx.log.warn(`SyncRouteInfo malformed conn bitmap/list from=${sourcePeerId}, reject`);
    sendSyncResponse({
      isInitiator: false,
      sessionId: stableSessionId(sourcePeerId),
      error: 1,
    });
    return;
  }
  if (maxSyncItems > 0 && items.length > maxSyncItems) {
    if (ctx.counters) ctx.counters.routeFlooded = (ctx.counters.routeFlooded || 0) + 1;
    ctx.log.warn(
      `route items guard: ${items.length} items > ${maxSyncItems} from=${sourcePeerId}, ` +
      'truncating excess (connection kept)'
    );
    items = items.slice(0, maxSyncItems);
    if (rawItems) rawItems = rawItems.slice(0, maxSyncItems);
  }

  // E1/E2/F4：会话建立/准入（官方 do_sync_route_info:4067-4077,4103-4113）
  let session = pm.getSession(groupKey, sourcePeerId, false);
  let created = false;
  let recoveredResponder = false;
  const directPeer = sourcePeerId === ws._peerId
    && headerFrom === ws._peerId && sourcePeerId !== ctx.config.serverPeerId
    && g.peers.has(sourcePeerId);
  if (!session) {
    if (!isInitiator) {
      // secure.5（REPORT §13）：DO 休眠/驱逐会丢内存会话（官方是常驻进程无此问题），
      // 已认证直连设备的周期非 initiator 推送若因会话丢失被拒，中继就收不到
      // 设备自身的 RoutePeerInfo 周期 bump，3660s 后被误判过期。这里只对
      // 「已认证连接的直连身份」（sourcePeerId == ws._peerId == header.from）重建
      // responder 会话并接纳；多跳逻辑源仍按官方 stale session 规则返回 Stopped。
      if (!directPeer) {
        ctx.log.debug(`ignore stale route sync from non-initiator without session from=${sourcePeerId}`);
        sendSyncResponse({
          isInitiator: false,
          sessionId: stableSessionId(sourcePeerId),
          error: 1, // Stopped
        });
        return;
      }
      session = pm.getSession(groupKey, sourcePeerId, true);
      // 等价于已有 responder 会话首分支：把本端 dst_session_id 对准对端会话
      // 后走 admitInbound 接受（后续仍校验 session generation）。
      pm.updateRemoteState(session, reqSessionIdStr, false);
      created = true;
      recoveredResponder = true;
      ctx.log.debug(
        `recover responder route sync session from direct peer=${sourcePeerId} sid=${reqSessionIdStr}`
      );
    } else {
      session = pm.getSession(groupKey, sourcePeerId, true);
      created = true;
    }
  } else if (!isInitiator && directPeer && !session.weAreInitiator
      && !session.dstIsInitiator
      && (session.dstSessionId == null || session.dstSessionId === '0'
        || session.dstSessionId !== reqSessionIdStr)) {
    // 中继主动推送时会预建 responder 会话（dst_session_id 未建立），或设备侧
    // 会话重建后换了新 session id；对端以 non-initiator 发来周期推送时，只要
    // 双方都无 initiator 角色且来源是已认证直连身份，就按官方首分支语义把
    // dst_session_id 重绑到新 generation，再由 admitInbound 接纳，避免长期
    // 收到 Stopped（审核 #3）。已有 initiator 角色冲突仍按官方拒绝 stale。
    pm.updateRemoteState(session, reqSessionIdStr, false);
    recoveredResponder = true;
    ctx.log.debug(
      `bind responder route sync session from direct peer=${sourcePeerId} ` +
      `sid=${reqSessionIdStr} (both roles responder)`
    );
  }
  if (session.peerId == null) session.peerId = sourcePeerId;
  const beforeSessionId = session.dstSessionId;
  const beforeDstInitiator = session.dstIsInitiator;
  if (!pm.admitInbound(session, reqSessionIdStr, isInitiator)) {
    ctx.log.debug(
      `ignore route sync from stale session generation from=${sourcePeerId} ` +
      `sid=${reqSessionIdStr} is_initiator=${isInitiator}`
    );
    sendSyncResponse({
      isInitiator: !!session.weAreInitiator,
      sessionId: session.mySessionId,
      error: 1, // Stopped
    });
    return;
  }
  const restoredAwaitingSync = !!session.restoreSyncPending;
  if (restoredAwaitingSync) session.restoreSyncPending = false;
  const stateChanged = recoveredResponder || restoredAwaitingSync
    || beforeSessionId !== session.dstSessionId
    || beforeDstInitiator !== session.dstIsInitiator;
  session.rpc_rx_count = (session.rpc_rx_count || 0) + 1;
  session.lastContact = nowMs;
  if (ctx.mirrorRouteSession) ctx.mirrorRouteSession(groupKey, sourcePeerId, session);

  // 合并对端上报的 peer 信息。
  // 来源仅作审计（官方 update_peer_infos 不区分发送者，只按版本严格更大接受）。
  let hasNew = false;
  let hasChanged = false;
  let duplicate = false;
  const newEntries = [];
  let oversized = 0;
  let capped = 0;
  const ROUTE_ADD_AGGREGATE_THRESHOLD = 16;
  for (let i = 0; i < items.length; i++) {
    const info = items[i];
    if (typeof info.peerId === 'number') {
      // F3/B5：peer id 重号检测（DuplicatePeerId 错误码返回，relay 不 panic）
      if (pm.checkDuplicatePeerId(groupKey, sourcePeerId, info)) {
        duplicate = true;
        break;
      }
      const source = info.peerId === sourcePeerId ? 'direct' : 'transit';
      const r = pm.updatePeerInfo(groupKey, info, rawItems ? rawItems[i] : null, source, sourcePeerId,
        { deferBump: true, deferEmit: true });
      if (r.isNew) {
        hasNew = true;
        newEntries.push({ peerId: info.peerId, source });
      }
      if (r.changed) hasChanged = true;
      if (r.oversized) {
        oversized += 1;
        if (ctx.counters) ctx.counters.routeOversized = (ctx.counters.routeOversized || 0) + 1;
      } else if (r.capped) {
        capped += 1;
        if (ctx.counters) ctx.counters.routeCapped = (ctx.counters.routeCapped || 0) + 1;
      } else if (r.rejected) {
        if (ctx.counters) ctx.counters.routeRejected = (ctx.counters.routeRejected || 0) + 1;
        ctx.log.warn(
          `route info rejected peer=${info.peerId} from=${sourcePeerId} ` +
          `${r.oversized ? '(oversized)' : r.capped ? '(capped)' : '(rejected)'}`
        );
      }
    }
  }
  if (duplicate) {
    if (ctx.counters) ctx.counters.routeDuplicate = (ctx.counters.routeDuplicate || 0) + 1;
    sendSyncResponse({
      isInitiator: !!session.weAreInitiator,
      sessionId: session.mySessionId,
      error: 0, // DuplicatePeerId
    });
    return;
  }
  if (hasNew) pm.bumpAllConnVersions(groupKey);

  // 官方语义：存下并转发设备上报的真实连接行（connBitmap / connPeerList
  // 两种格式，魔改版 update_conn_info 双支持）。旧实现忽略该字段、自己编
  // 星形表，导致真实拓扑断流、没连中继的设备被黑洞。
  const connRows = connParsed.rows;
  const connChanged = pm.updateConnInfo(groupKey, connRows, sourcePeerId);
  // E9：对端请求中带来的版本记为对端已持有（不再回显）
  pm.updateDstSavedFromRequest(
    session, items, connRows, req.foreignNetworkInfos, sourcePeerId, nowMs
  );
  const { missingPeerIds, missingConnPeerIds } = pm.collectMissingPeerIds(
    groupKey, session, connRows
  );
  if (newEntries.length > ROUTE_ADD_AGGREGATE_THRESHOLD) {
    pm._emit({
      kind: 'routes-add-batch', groupKey, count: newEntries.length, reporter: sourcePeerId,
      direct: newEntries.filter((e) => e.source === 'direct').length,
    });
  } else {
    for (const e of newEntries) {
      pm._emit({ kind: 'route-add', groupKey, peerId: e.peerId, source: e.source });
    }
  }
  if (oversized > 0) {
    ctx.log.warn(
      `drop ${oversized} oversized route info entries (> ${ctx.config.maxRouteInfoBytes ?? MAX_ROUTE_INFO_BYTES}B) from=${sourcePeerId}`
    );
  }
  if (capped > 0) {
    ctx.log.warn(
      `drop ${capped} route info entries: group at route cap (${ctx.config.maxRoutesPerGroup}) from=${sourcePeerId}`
    );
  }

  // 响应 SyncRouteInfoResponse（F7：isInitiator=本端角色，sessionId=会话 id；
  // F6：携带 missing 列表）
  sendSyncResponse({
    // secure.6：与中继主动推送同一角色判定（对端未声明 initiator 时中继作
    // initiator，否则官方客户端会拒绝非 initiator 推送并清理 responder 会话）
    isInitiator: sessionWireIsInitiator(session),
    sessionId: session.mySessionId,
    ...(missingPeerIds.length ? { missingPeerIds } : {}),
    ...(missingConnPeerIds.length ? { missingConnPeerIds } : {}),
  });

  // secure.6（自审 #3）：路由信息/连接行变化立即标脏，挂既有 2s alarm 尽快落盘；
  // 否则 DO 在 30s 节流窗口内被驱逐会丢条目，而确定性 session id 又让客户端
  // 认为中继仍持有旧状态而不补发。
  if (hasNew || hasChanged || connChanged) {
    if (ctx.markRouteDirty) ctx.markRouteDirty();
    else if (ctx.markDirty) ctx.markDirty();
  }
  // 拓扑有新增成员、既有成员信息版本更新（E14：官方 do_sync_route_info:4229-4231
  // 更新后 sync_now 传播）或真实连接行变化时广播其余成员
  if (hasNew || hasChanged || connChanged) {
    await ctx.broadcast(groupKey, sourcePeerId);
  }

  // 需要向对端反推本端路由：仅在有新数据/新会话/missing 请求时（避免每次
  // 10s 周期请求都触发一次推送，REVIEW R2 额度约束）
  if (created || stateChanged || hasNew || hasChanged || connChanged
      || missingPeerIds.length > 0 || missingConnPeerIds.length > 0) {
    if (sourcePeerId === ws._peerId) {
      await ctx.pushRoute(ws, false);
    } else if (ctx.pushRouteToPeer) {
      await ctx.pushRouteToPeer(groupKey, sourcePeerId, false);
    }
  }
}


/**
 * 从 SyncRouteInfoRequest 提取连接行（官方双格式）：
 * - connBitmap: peerIds[{peerId,version}] + N×N bitmap，逐行展开；
 * - connPeerList: peerConnInfos[{peerId:{peerId,version}, connectedPeerIds}]。
 * 返回 [{peerId, version, connectedPeerIds}]，校验/防投毒在 PeerManager。
 */
export function extractConnRowsChecked(req, maxRows = 0, maxConnected = 0) {
  const rows = [];
  let malformed = false;
  if (!req) return { rows, malformed };
  if (maxRows <= 0) maxRows = 4096;
  if (maxConnected <= 0) maxConnected = 4096;
  if (req.connBitmap && Array.isArray(req.connBitmap.peerIds)) {
    const ids = req.connBitmap.peerIds;
    const bitmap = req.connBitmap.bitmap || new Uint8Array(0);
    const n = ids.length;
    const needBytes = Math.ceil((n * n) / 8);
    if (n > 2048 || (n > 0 && bitmap.length < needBytes)) {
      malformed = true;
    } else {
      const rowCap = Math.min(n, maxRows);
      for (let r = 0; r < rowCap; r++) {
        const connectedPeerIds = [];
        for (let c = 0; c < n; c++) {
          const i = r * n + c;
          const byte = bitmap[(i / 8) | 0] || 0;
          if ((byte >> (i % 8)) & 1) {
            connectedPeerIds.push(Number(ids[c].peerId));
            if (connectedPeerIds.length >= maxConnected) break;
          }
        }
        rows.push({
          peerId: Number(ids[r].peerId),
          version: Number(ids[r].version) || 0,
          connectedPeerIds,
        });
      }
    }
  }
  if (req.connPeerList && Array.isArray(req.connPeerList.peerConnInfos)) {
    const list = req.connPeerList.peerConnInfos;
    const rowCap = Math.min(list.length, maxRows);
    for (let i = 0; i < rowCap; i++) {
      const info = list[i];
      if (!info || !info.peerId) continue;
      rows.push({
        peerId: Number(info.peerId.peerId),
        version: Number(info.peerId.version) || 0,
        connectedPeerIds: (info.connectedPeerIds || []).slice(0, maxConnected).map(Number),
      });
    }
  }
  return { rows, malformed };
}

export function extractConnRows(req) {
  return extractConnRowsChecked(req).rows;
}

/**
 * 处理 PeerCenterRpc.ReportPeers (method 0)。
 */
async function handleReportPeers(ctx, ws, header, rpcPacket, innerBody) {
  const types = protoTypes();
  let req;
  try {
    req = types.ReportPeersRequest.decode(innerBody);
  } catch (e) {
    ctx.log.warn(`ReportPeers decode failed: ${e.message}`);
    return;
  }
  // 官方语义（peer_center/server.rs:103-117）：以 request.my_peer_id 为 key
  // 覆盖该上报者条目（H1）。加固：必须是合法 peer id 且不得为中继自身。
  const reporter = Number(req.myPeerId);
  if (!Number.isInteger(reporter) || reporter <= 0 || reporter > 0xffffffff
      || reporter === ctx.config.serverPeerId) {
    if (ctx.counters) ctx.counters.peerCenterInvalid = (ctx.counters.peerCenterInvalid || 0) + 1;
    ctx.log.warn(`ReportPeers rejected invalid my_peer_id=${req.myPeerId}`);
    return;
  }
  if (reporter !== header.fromPeerId) {
    ctx.log.info(
      `ReportPeers my_peer_id=${reporter} != conn peer=${header.fromPeerId}, keyed by request.my_peer_id`
    );
  }
  // H2/H3：不再按 64 截断（官方无此上限）；latency 只接受有限正值
  // （官方 direct_peer_info 只发布实测 >0 的延迟，peer_map.rs:618-655），
  // 非法值条目不进入全局图。
  const directPeers = {};
  const src = (req.peerInfos && req.peerInfos.directPeers) || {};
  const capDirect = ctx.config.maxDirectPeersReport ?? MAX_DIRECT_PEERS_REPORT;
  let truncated = 0;
  let invalidLatency = 0;
  for (const [pid, info] of Object.entries(src)) {
    if (capDirect > 0 && Object.keys(directPeers).length >= capDirect) {
      truncated = Object.keys(src).length - capDirect;
      break;
    }
    const lat = Number(info && info.latencyMs);
    if (!Number.isFinite(lat) || lat <= 0 || lat > 3_600_000) {
      invalidLatency += 1;
      continue;
    }
    directPeers[String(pid)] = { latencyMs: Math.round(lat) };
  }
  if (truncated > 0) {
    ctx.log.warn(
      `ReportPeers directPeers truncated (${truncated} entries > cap=${capDirect}) from=${reporter}`
    );
  }
  if (invalidLatency > 0) {
    ctx.log.debug(
      `ReportPeers dropped ${invalidLatency} entries with invalid latencyMs from=${reporter}`
    );
  }
  ctx.pm.reportPeers(ws._groupKey, reporter, { directPeers });
  const resp = buildRpcResponse({
    fromPeer: ctx.config.serverPeerId,
    toPeer: header.fromPeerId,
    reqPacket: rpcPacket,
    innerMessage: { type: 'ReportPeersResponse', message: {} },
  });
  ctx.send(ws, buildZC(ctx, header.fromPeerId, PacketType.RpcResp, resp));
}

/**
 * 处理 PeerCenterRpc.GetGlobalPeerMap (method 1)。
 * 摘要脏标缓存（命中回空）；H7：不再对请求静默丢弃/冷却，始终返回合法响应。
 */
async function handleGetGlobalPeerMap(ctx, ws, header, rpcPacket, innerBody) {
  const types = protoTypes();
  let req;
  try {
    req = types.GetGlobalPeerMapRequest.decode(innerBody);
  } catch (e) {
    ctx.log.warn(`GetGlobalPeerMap decode failed: ${e.message}`);
    return;
  }
  const groupKey = ws._groupKey;
  const pc = ctx.pm.getPeerCenter(groupKey);
  const clientDigest = longToString(req.digest);
  const cacheHit = !pc.dirty && clientDigest !== '0' && clientDigest === pc.digest;
  if (!cacheHit) {
    ws._lastFullPeerMapAt = Date.now();
  }

  // 摘要相同：回空响应（客户端保留本地缓存）
  if (cacheHit) {
    const resp = buildRpcResponse({
      fromPeer: ctx.config.serverPeerId,
      toPeer: header.fromPeerId,
      reqPacket: rpcPacket,
      innerMessage: { type: 'GetGlobalPeerMapResponse', message: {} },
    });
    ctx.send(ws, buildZC(ctx, header.fromPeerId, PacketType.RpcResp, resp));
    return;
  }

  let digest;
  let snapshot;
  if (pc.dirty) {
    snapshot = ctx.pm.buildGlobalPeerMapSnapshot(groupKey);
    digest = await computePeerCenterDigest(snapshot);
    pc.digest = digest;
    pc.dirty = false;
  } else {
    // 未脏：复用缓存摘要，快照浅拷贝仅用于编码
    snapshot = ctx.pm.buildGlobalPeerMapSnapshot(groupKey);
    digest = pc.digest;
  }
  let resp = buildRpcResponse({
    fromPeer: ctx.config.serverPeerId,
    toPeer: header.fromPeerId,
    reqPacket: rpcPacket,
    innerMessage: {
      type: 'GetGlobalPeerMapResponse',
      message: { globalPeerMap: snapshot, digest: toU64Long(digest) },
    },
  });
  let zc = buildZC(ctx, header.fromPeerId, PacketType.RpcResp, resp);
  // F9（审核）：超大 GetGlobalPeerMap 响应不能被出站硬闸静默丢弃（H7），
  // 必要时逐轮裁剪 directPeers 并重算摘要，保证始终有合法响应。
  for (let attempt = 0;
    zc.length > ctx.config.maxMessageBytes && attempt < 6;
    attempt++) {
    const trimmed = {};
    for (const [k, v] of Object.entries(snapshot)) {
      const dp = v.directPeers || {};
      const keys = Object.keys(dp);
      const keep = {};
      for (let i = 0; i < keys.length; i += 2) keep[keys[i]] = dp[keys[i]];
      trimmed[k] = { directPeers: keep };
    }
    snapshot = trimmed;
    digest = await computePeerCenterDigest(snapshot);
    resp = buildRpcResponse({
      fromPeer: ctx.config.serverPeerId,
      toPeer: header.fromPeerId,
      reqPacket: rpcPacket,
      innerMessage: {
        type: 'GetGlobalPeerMapResponse',
        message: { globalPeerMap: snapshot, digest: toU64Long(digest) },
      },
    });
    zc = buildZC(ctx, header.fromPeerId, PacketType.RpcResp, resp);
  }
  if (zc.length > ctx.config.maxMessageBytes) {
    if (ctx.counters) ctx.counters.peerMapOversized = (ctx.counters.peerMapOversized || 0) + 1;
    ctx.log.warn(`GetGlobalPeerMap response oversized after trim from=${header.fromPeerId}`);
    resp = buildRpcResponse({
      fromPeer: ctx.config.serverPeerId,
      toPeer: header.fromPeerId,
      reqPacket: rpcPacket,
      innerMessage: { type: 'GetGlobalPeerMapResponse', message: {} },
    });
    zc = buildZC(ctx, header.fromPeerId, PacketType.RpcResp, resp);
  }
  ctx.send(ws, zc);
}

/**
 * 处理发往本端的 RpcResp：SyncRouteInfoResponse 的完整语义（F5/F6/F8/F11）。
 * - error：Stopped 清对端 initiator（非 initiator 请求）、DuplicatePeerId 容错、其他置 need_sync；
 * - 成功：update_remote_state（session/角色变化清 dst_saved，不再 1s 冷却丢变化）、
 *   提交在途事务的 dst_saved、处理 missing_*（清 saved + 入 pending 重发）。
 */
export async function handleRpcResponse(ctx, ws, header, payload) {
  const types = protoTypes();
  let rpcPacket;
  try {
    rpcPacket = types.RpcPacket.decode(payload);
  } catch {
    return;
  }
  // v1.7 B9：RPC 分片重组（与请求路径同一语义；null=等后续片 / false=拒绝）
  const mergedResp = mergeRpcPieces(ctx, header, rpcPacket);
  if (mergedResp === null || mergedResp === false) return;
  rpcPacket = mergedResp;
  const service = serviceNameOf(rpcPacket.descriptor);
  if (service !== 'OspfRouteRpc') return;

  let body = rpcPacket.body;
  let wrapperError = null;
  try {
    const wrapper = types.RpcResponse.decode(body);
    if (wrapper.error != null) wrapperError = wrapper.error;
    if (wrapper.response && wrapper.response.length > 0) body = wrapper.response;
  } catch {
    return;
  }
  const groupKey = ws._groupKey;
  if (!groupKey) return;
  let resp;
  try {
    resp = types.SyncRouteInfoResponse.decode(body);
  } catch {
    return;
  }
  if (!resp) return;

  const responder = Number(header.fromPeerId) > 0 ? Number(header.fromPeerId) : Number(ws._peerId);
  if (!Number.isInteger(responder) || responder <= 0) return;
  const session = ctx.pm.getSession(groupKey, responder, false);
  if (!session) return;
  const txnId = longToString(rpcPacket.transactionId);
  const now = Date.now();
  const triggerPush = () => {
    if (responder === ws._peerId) {
      if (ctx.pushRoute && ws && (ws.readyState === undefined || ws.readyState === 1)) {
        Promise.resolve(ctx.pushRoute(ws, false)).catch(() => {});
      }
    } else if (ctx.pushRouteToPeer) {
      Promise.resolve(ctx.pushRouteToPeer(groupKey, responder, false)).catch(() => {});
    }
  };
  // F4（审核）：官方 sync_route_with_peer（peer_ospf_route.rs:3559-3567）只处理属于
  // 当前在途请求且请求快照仍有效的响应；迟到/重复/伪造事务号响应一律忽略，
  // 不得改写会话状态或清 pending。
  const pendingMatched = session.pendingTxn
    && String(session.pendingTxn.txnId) === txnId ? session.pendingTxn : null;
  if (!pendingMatched) {
    ctx.log.debug(`ignore unmatched route sync response from=${responder} txn=${txnId}`);
    return;
  }
  if (pendingMatched.stateRevision !== session.stateRevision
      || pendingMatched.snapshotIsInitiator !== session.weAreInitiator) {
    session.pendingTxn = null;
    ctx.log.debug(`discard stale route sync response snapshot from=${responder} txn=${txnId}`);
    triggerPush();
    return;
  }

  if (wrapperError != null) {
    ctx.pm.failPendingPush(groupKey, responder, txnId, 2, now);
    ctx.log.warn(
      `route sync rpc error from=${responder}: ${String(JSON.stringify(wrapperError)).slice(0, 160)}`
    );
    return;
  }
  if (resp.error != null) {
    const errCode = Number(resp.error);
    const action = ctx.pm.failPendingPush(groupKey, responder, txnId, errCode, now);
    if (action === 'stopped') {
      ctx.log.debug(`route sync rejected (Stopped) from=${responder}`);
    } else if (action === 'duplicate') {
      ctx.log.warn(`route sync duplicate peer id reported from=${responder} (public server tolerate)`);
    } else if (action === 'error') {
      ctx.log.warn(`route sync error response from=${responder} err=${errCode}, retry pending`);
    }
    return;
  }

  // F11：session id 变化立即清空 dst_saved（不再用 1s 冷却忽略会话变化）
  const pendingBefore = pendingMatched;
  ctx.pm.updateRemoteState(session, longToString(resp.sessionId), !!resp.isInitiator);
  session.lastContact = now;
  if (ctx.mirrorRouteSession) ctx.mirrorRouteSession(groupKey, responder, session);
  if (pendingBefore && !session.pendingTxn) session.pendingTxn = pendingBefore;
  const commit = ctx.pm.commitPendingPush(groupKey, responder, txnId, resp, now);
  if (commit.committed) {
    if (commit.needResend) {
      ctx.log.debug(`route sync response missing data from=${responder}, resending`);
    }
    triggerPush();
  }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

/** 组装 ZCPacket（header + payload） */
function buildZC(ctx, toPeerId, packetType, payload) {
  return buildPacket(ctx.config.serverPeerId, toPeerId, packetType, payload);
}

/**
 * 官方摘要算法：sha256(排序键 + 延迟) 前 8 字节 -> u64 字符串。
 * 键为十进制 peerId 字符串，按数值排序（显式比较器；摘要为服务端自比较
 * 语义，排序变化仅改变摘要常数，行为不变）。
 */
async function computePeerCenterDigest(snapshot) {
  const keys = Object.keys(snapshot).sort((a, b) => Number(a) - Number(b));
  const parts = [];
  for (const k of keys) {
    parts.push(k);
    const dp = snapshot[k].directPeers || {};
    for (const dk of Object.keys(dp).sort((a, b) => Number(a) - Number(b))) {
      parts.push(dk);
      parts.push(String(dp[dk].latencyMs ?? 0));
    }
  }
  const data = new TextEncoder().encode(parts.join('|'));
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  let x = 0n;
  for (let i = 0; i < 8; i++) x = (x << 8n) | BigInt(hash[i]);
  return (x & 0xffffffffffffffffn).toString();
}
