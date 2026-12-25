/**
 * Worker 入口：健康检查 + WebSocket 升级分发到单一 Durable Object 房间。
 *
 * 个人自用版路由（无管理面板、无统计端点、无审计/黑名单/额度系统）：
 * - GET <HEALTH_PATH>   健康检查（默认 /health；配置 HEALTH_PATH 后仅该路径
 *                       生效，原 /health 走未知路径处理，防指纹扫描）
 * - POST /__dev/*       仅 dev 演练端点（DEV_FORCE_REHYDRATE=1 且回环主机才生效）
 * - 任意路径 WebSocket 升级 -> DO（官方客户端用用户配置的 URL，路径不定）
 * - 其余请求：tar pit（200 + 零长度体，不泄露行为指纹）；TARPIT_UNKNOWN=0 时 404
 */
import { RelayRoom } from './room.js';

export { RelayRoom };

function str(env, key, def) {
  const v = env && env[key];
  return v === undefined || v === null || v === '' ? def : String(v);
}

/** 规范化自定义路径：确保以 / 开头、无尾斜杠 */
function normalizePath(p) {
  if (!p) return '';
  let v = String(p).trim();
  if (!v.startsWith('/')) v = '/' + v;
  if (v.length > 1 && v.endsWith('/')) v = v.slice(0, -1);
  return v;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const healthPath = normalizePath(env.HEALTH_PATH) || '/health';

    // 健康检查（无状态；仅返回 {"ok":true}，零指纹）
    if (url.pathname === healthPath) {
      return Response.json({ ok: true });
    }

    // 单一房间：个人自用只服务一个网络，不做房间分片。
    // 惰性取 stub：健康检查与未知路径不唤醒 DO。
    const getStub = () => env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName('global'));

    // 仅 dev 演练端点：强制 DO 丢弃内存状态并按 attachment 重建 / 模拟驱逐等。
    // 双重保护：必须 env.DEV_FORCE_REHYDRATE=1（生产默认不配置）且请求主机为回环；
    // 外部/生产域名即使误配环境变量也返回 404。
    if ((url.pathname === '/__dev/rehydrate'
        || url.pathname === '/__dev/evict'
        || url.pathname === '/__dev/secure-send'
        || url.pathname === '/__dev/route-push') && request.method === 'POST') {
      const host = url.hostname;
      const loopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
      if (str(env, 'DEV_FORCE_REHYDRATE', '0') !== '1' || !loopback) {
        return new Response('Not found', { status: 404 });
      }
      const devPath = url.pathname.slice('/__dev'.length);
      const init = {
        method: 'POST',
        headers: { 'x-etcf-dev-loopback': '1' },
      };
      if (url.pathname === '/__dev/secure-send') {
        init.headers['content-type'] = 'application/json';
        init.body = await request.text();
      }
      const res = await getStub().fetch(new Request(`https://do/internal/dev${devPath}`, init));
      return new Response(res.body, {
        status: res.status,
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
      });
    }

    // WebSocket 升级（EasyTier 客户端）。健康检查路径不接受升级。
    // 升级请求必须原样转发（构造副本会破坏升级流，workerd 不支持）；
    // 「Upgrade 头 + /internal/*」的鉴权绕过由 DO 层守卫统一拦截（room.js fetch）。
    if (request.headers.get('Upgrade') === 'websocket' && url.pathname !== healthPath) {
      if (!env.RELAY_ROOM) {
        return new Response('RELAY_ROOM binding missing', { status: 500 });
      }
      return getStub().fetch(request);
    }

    // 其余未知路径：不返回 404、不泄露服务器行为指纹，返回 200 + 零长度
    // 已关闭 body（旧实现用永不关闭的空 ReadableStream 会被生产边缘判 hung）。
    // 仅影响非 WS 升级请求；TARPIT_UNKNOWN="0" 关闭（恢复 404，排障用）。
    if (str(env, 'TARPIT_UNKNOWN', '1') !== '0') {
      return new Response(new Uint8Array(0), {
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
      });
    }
    return new Response('Not found', { status: 404 });
  },
};
