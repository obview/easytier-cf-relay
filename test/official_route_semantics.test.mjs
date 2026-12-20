import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerManager } from '../src/peer_manager.js';
import { extractConnRows } from '../src/rpc.js';

// 官方语义回归（照魔改版 peer_ospf_route.rs）：
// 中继是普通节点——存/转发设备上报的真实连接行，版本号归设备自己，
// 只补自己一行；不再编星形表、不再用大版本号覆盖设备行。
const SERVER_ID = 4294967294;
const A = 111111; // 直连中继
const B = 222222; // 直连中继 + 直连 C（介绍人角色）
const C = 333333; // 只连 B，没连中继（transit）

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
  assert.notEqual(r, -1, `peer ${fromId} missing`);
  assert.notEqual(c, -1, `peer ${toId} missing`);
  const i = r * n + c;
  return (push.connBitmap.bitmap[(i / 8) | 0] >> (i % 8)) & 1;
}

function rowVersion(push, peerId) {
  return push.connBitmap.peerIds.find((p) => p.peerId === peerId).version;
}

test('部分网状：A 拿到的表有 B-C 真实边、无 server-C 假边、版本不覆盖', () => {
  const pm = makeManager();
  const gk = 'net:digest';
  pm.addPeer(gk, A, { readyState: 1 });
  pm.addPeer(gk, B, { readyState: 1 });
  pm.updatePeerInfo(gk, { peerId: A, version: 1 }, null, 'direct');
  pm.updatePeerInfo(gk, { peerId: B, version: 1 }, null, 'direct');
  pm.updatePeerInfo(gk, { peerId: C, version: 1 }, null, 'transit', B);
  // A、B 各自上报真实连接行（小版本号，官方 update_my_conn_info 递增）
  pm.updateConnInfo(gk, [
    { peerId: A, version: 2, connectedPeerIds: [A, SERVER_ID, B] },
  ], A);
  pm.updateConnInfo(gk, [
    { peerId: B, version: 5, connectedPeerIds: [B, SERVER_ID, A, C] },
    // B 转告 C 的行（C 只连 B）
    { peerId: C, version: 4, connectedPeerIds: [C, B] },
  ], B);

  const push = pm.buildRoutePush(gk, A, true, true, null);
  // 真实边完整转发：A 能算出 A->B->C 的路，不会被黑洞
  assert.equal(edge(push, B, C), 1);
  assert.equal(edge(push, C, B), 1);
  assert.equal(edge(push, A, B), 1);
  // 中继不冒充与 C 直连
  assert.equal(edge(push, SERVER_ID, C), 0);
  assert.equal(edge(push, C, SERVER_ID), 0);
  // 服务端行只标真直连的 A、B
  assert.equal(edge(push, SERVER_ID, A), 1);
  assert.equal(edge(push, SERVER_ID, B), 1);
  // 版本号原样转发（设备自己的小版本），不被时间基大版本覆盖
  assert.equal(rowVersion(push, A), 2);
  assert.equal(rowVersion(push, B), 5);
  assert.equal(rowVersion(push, C), 4);
});

test('连接行版本严格递增才接受；任意发送者高版本可更新（官方 update_conn_info_one_peer）', () => {
  const pm = makeManager();
  const gk = 'net:digest';
  pm.addPeer(gk, A, { readyState: 1 });
  pm.addPeer(gk, B, { readyState: 1 });
  pm.updatePeerInfo(gk, { peerId: A, version: 1 }, null, 'direct');
  pm.updatePeerInfo(gk, { peerId: B, version: 1 }, null, 'direct');
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: B, version: 5, connectedPeerIds: [B, C] },
  ], B), true);
  // 旧版本/同版本不接受（官方 update_conn_info_one_peer）
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: B, version: 5, connectedPeerIds: [B] },
  ], B), false);
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: B, version: 3, connectedPeerIds: [B] },
  ], B), false);
  // 官方 C3/B3：连接行更新同样只比版本，任意发送者更高版本都接受
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: B, version: 99, connectedPeerIds: [B, A] },
  ], A), true);
  // 等/低版本仍拒绝
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: B, version: 99, connectedPeerIds: [B, C] },
  ], B), false);
  // 服务端自身行不接受外部上报
  assert.equal(pm.updateConnInfo(gk, [
    { peerId: SERVER_ID, version: 99, connectedPeerIds: [SERVER_ID, C] },
  ], A), false);

  const push = pm.buildRoutePush(gk, A, true, true, null);
  assert.equal(edge(push, B, A), 1);
  // connected 集合原样保存、不自动补对角/自身：报告 [B,A] 时不含 B->C
  assert.equal(rowVersion(push, B), 99);
  // C6：仅作为占位 info / 无 conn 行的节点不进入 bitmap
  assert.equal(push.connBitmap.peerIds.some((p) => p.peerId === C), false);
});

test('extractConnRows 双格式：connBitmap 与 connPeerList', () => {
  // bitmap: ids [A,B,C]，B 行连 A、B、C
  const n = 3;
  const bitmap = new Uint8Array(Math.ceil((n * n) / 8));
  for (const c of [0, 1, 2]) {
    const i = 1 * n + c;
    bitmap[(i / 8) | 0] |= 1 << (i % 8);
  }
  const rows = extractConnRows({
    connBitmap: {
      peerIds: [
        { peerId: A, version: 1 },
        { peerId: B, version: 5 },
        { peerId: C, version: 4 },
      ],
      bitmap,
    },
  });
  assert.deepEqual(rows[1], { peerId: B, version: 5, connectedPeerIds: [A, B, C] });

  const listRows = extractConnRows({
    connPeerList: {
      peerConnInfos: [
        { peerId: { peerId: C, version: 4 }, connectedPeerIds: [C, B] },
      ],
    },
  });
  assert.deepEqual(listRows, [{ peerId: C, version: 4, connectedPeerIds: [C, B] }]);
  assert.deepEqual(extractConnRows({}), []);
  assert.deepEqual(extractConnRows(null), []);
});

test('真实连接行跨持久化恢复不丢（休眠/唤醒）', () => {
  const pm = makeManager();
  const gk = 'net:digest';
  pm.addPeer(gk, B, { readyState: 1 });
  pm.updatePeerInfo(gk, { peerId: B, version: 1 }, null, 'direct');
  pm.updateConnInfo(gk, [
    { peerId: B, version: 5, connectedPeerIds: [B, SERVER_ID, C] },
  ], B);
  const saved = pm.toPersisted();

  const pm2 = makeManager();
  pm2.loadPersisted(saved);
  pm2.addPeer(gk, A, { readyState: 1 });
  pm2.restorePeer(gk, B, { readyState: 1 });
  const push = pm2.buildRoutePush(gk, A, true, true, null);
  assert.equal(edge(push, B, C), 1);
  assert.equal(rowVersion(push, B), 5);
  assert.equal(edge(push, SERVER_ID, C), 0);
});
