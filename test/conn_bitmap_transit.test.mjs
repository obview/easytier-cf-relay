import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager } from '../src/peer_manager.js';

const SERVER_ID = 10000001;
const PEER_A = 111111; // 直连中继
const PEER_B = 222222; // 直连中继，并转告 PEER_C
const PEER_C = 333333; // 只连在 B 那边，未直连中继（transit）

function makeManager() {
  return new PeerManager({
    serverPeerId: SERVER_ID,
    serverHostname: 'easytier-cf-relay',
    serverVersionStr: 'test',
    serverNetworkName: 'public_server',
    avoidRelayData: true,
  });
}

function edge(push, fromId, toId) {
  const ids = push.connBitmap.peerIds.map((p) => p.peerId);
  const n = ids.length;
  const r = ids.indexOf(fromId);
  const c = ids.indexOf(toId);
  assert.notEqual(r, -1, `peer ${fromId} missing from bitmap`);
  assert.notEqual(c, -1, `peer ${toId} missing from bitmap`);
  const i = r * n + c;
  return (push.connBitmap.bitmap[(i / 8) | 0] >> (i % 8)) & 1;
}

test('conn bitmap 只宣告服务端真实直连，transit peer 不冒充直连', () => {
  const pm = makeManager();
  const groupKey = 'net:digest';
  pm.addPeer(groupKey, PEER_A, { readyState: 1 });
  pm.addPeer(groupKey, PEER_B, { readyState: 1 });
  pm.updatePeerInfo(groupKey, { peerId: PEER_B, version: 1, hostname: 'b' }, null, 'direct');
  // B 转告 C 的存在；C 本人没有连到中继
  pm.updatePeerInfo(groupKey, { peerId: PEER_C, version: 1, hostname: 'c' }, null, 'transit', PEER_B);
  // B 上报自己的真实连接行：直连服务端与 C（官方语义，版本号归 B 自己）
  pm.updateConnInfo(groupKey, [
    { peerId: PEER_B, version: 3, connectedPeerIds: [PEER_B, SERVER_ID, PEER_C] },
  ], PEER_B);

  const push = pm.buildRoutePush(groupKey, PEER_A, true, true, null);
  assert.ok(push.connBitmap, '应有 conn bitmap');

  // 真直连的 B 照常宣告
  assert.equal(edge(push, SERVER_ID, PEER_B), 1);
  assert.equal(edge(push, PEER_B, SERVER_ID), 1);
  // transit 的 C 不得标成与服务端直连（否则客户端把包交给中继被黑洞）
  assert.equal(edge(push, SERVER_ID, PEER_C), 0);
  assert.equal(edge(push, PEER_C, SERVER_ID), 0);
  // B 上报的真实边 B-C 必须转发给 A（旧星形表会丢掉这条边）
  assert.equal(edge(push, PEER_B, PEER_C), 1);
  // B 行版本号原样转发，不被中继抬高覆盖
  const bRow = push.connBitmap.peerIds.find((p) => p.peerId === PEER_B);
  assert.equal(bRow.version, 3);
  // C 的 peer_info 仍转告，让全网知道它存在
  assert.ok(push.items.some((it) => it.info.peerId === PEER_C), 'C 的信息应被转告');
});
