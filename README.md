# EasyTier Cloudflare Relay（Secure Mode 改版）

> [!IMPORTANT]
> 本仓库 fork 自 [WWSTA/easytier-cf-relay](https://github.com/WWSTA/easytier-cf-relay) v1.7.0，
> 在原版基础上加入 **EasyTier Secure Mode（加密握手）支持**，让中继以共享节点身份接入开启了安全模式的网络。
> 原版功能保留不变；原作者的说明从下方「原版说明」开始。

## 和原版有什么不同

| | 原版 v1.7.0 | 本改版 1.7.0-secure.7 |
|---|---|---|
| EasyTier 安全模式（`secure_mode`） | 不支持，收到加密握手直接断开 | 支持（Noise XX），以共享节点身份接入 |
| 网络密钥放哪 | 需配置在 Worker（`NETWORK_SECRETS`） | **不进 Cloudflare**，Worker 只存网络名 + 密钥摘要白名单 |
| 防冒充 | 无 | 客户端用 `peer_public_key` 锁定 Worker 公钥 |
| 旧版明文握手 | 接受 | 默认拒绝（`REQUIRE_SECURE_MODE=1`） |
| 休眠恢复 | — | 加密会话状态随 WebSocket 持久化，休眠唤醒不断线 |

主要改动：

- 新增 `wasm/`：Rust 编译的 Secure Mode 核心（改编自 [fordes123/easytier-edge](https://github.com/fordes123/easytier-edge)，LGPL-3.0，见 `THIRD_PARTY_NOTICES.md`）
- `src/room.js`：握手白名单（网络名 + 摘要双校验）、控制包加解密、休眠恢复
- `src/peer_manager.js`：路由同步协议对齐官方魔改版（服务端 RoutePeerInfo 版本刷新、会话准入/确认/重试/missing、严格版本与老化清理、OSPF 路由表下一跳转发、多跳安全直达 RPC、公共服务器字段）；修复休眠恢复后「老节点看不到新加入节点」，版本号只增不减
- 新增单测与 CI（`npm test` / `npm run ci`）、摘要计算工具 `tools/digest.mjs`

`1.7.0-secure.4` 起路由同步行为对齐魔改版 `peer_ospf_route.rs` 等官方语义：中继默认只作响应方（`RELAY_INITIATOR_ENABLED=0`，不新增高频定时器；开启后可参与 initiator 选举并在既有 alarm 内做 10s 强制同步）；不再伪造 `foreignNetworkInfos`；Noise msg2 宣告 `liveness-echo-v1`；PeerCenter 以 `request.my_peer_id` 为键并按实测延迟过滤；Ping/Pong 使用官方 40 字节 `ETBW` 带宽窗口报告。

`1.7.0-secure.5` 修复线上中继自身 `RoutePeerInfo` 版本号回退到 1 与在线设备路由信息被误判过期：版本基线与分组服务端身份改为顶层持久化（state v8，不随分组清扫/空组跳过落盘丢失），恢复时取 `max(持久值, 当前)+1`；在线（有已认证活连接）设备的 `RoutePeerInfo` 不再被中继本地时间/会话清理判过期，并支持 DO 休眠唤醒后重建 responder 会话接纳设备的周期 `SyncRouteInfo` 非 initiator 推送。

`1.7.0-secure.6` 修 secure.5 线上问题：安全模式 transit 多跳转发按 R5 边界放行（from 同组已知成员、to 同组在线成员，不解密不改包，修复 `drop forged packet ... type=21` 误丢）；版本恢复余量改为旧状态一次性 + 新版本发送前先落盘（不再每次 DO 唤醒 +64/+32768）；`lastSeen` 首个恢复消息即落盘并按官方 Ping/Pong 活性语义跨休眠保留探活状态（在线设备不再被 idle timeout 误踢）；半程 Noise 握手在 DO 重建时主动关闭让客户端重连；路由同步 session id 稳定派生 + 按对端角色声明 initiator 推送 + 新版本覆盖在途事务（修复 hourly bump 被 pending 吞掉、客户端 3660s 后删除中继）。 自审加固：存储落盘单飞（避免同伴广播 N 次 storage.put）、`RELAY_INITIATOR_KEEPALIVE_MS`（默认 25000，0 关闭）在既有 alarm 内为「中继声明 initiator」的会话做 ≤45s 保活、路由会话角色随 attachment 持久化、路由/连接行变化立即标脏落盘、transit 可达 transit-only 目标校验。

`1.7.0-secure.7` 修 secure.6 线上两问题：① 在线设备 `RoutePeerInfo` 在 DO 驱逐/重建后、设备重连前被判过期（12-22 10:05/13:51/19:25/23:23）：在线期间由既有 alarm（≥10s 节流，不新增唤醒）顺带刷新并落盘设备的 RoutePeerInfo/连接行接收时间基线；state v9 持久化写盘时在线名单与重建重连宽限（`ROUTE_RESTORE_GRACE_MS`，默认 120000 = 官方 90s 不可达 + 30s 重连余量），DO 重建后宽限内不对恢复条目跑死亡层/不可达层，宽限 deadline 随状态落盘不重复延长，到期后真下线设备照常清理；过期/空组删除标 `routeDirty` 落盘。② Worker `had hung`（12-21/12-22 共 227 次，均为扫描器 GET 未知路径）：未知路径 tar pit 不再返回永不关闭的空 `ReadableStream`，改为已关闭的零长度 `Uint8Array` 响应体。另加仅 dev 生效的 `DEV_CLOCK_SCALE`（需 `DEV_FORCE_REHYDRATE=1`）与 `POST /__dev/evict` 驱逐演练端点，用于加速时钟真机测试。

## 适用范围

- 客户端：EasyTier 魔改版 `2.7.0-custom-0fefd3bb` 已实测；官方 2.6.4 / 2.7.x 与本改版的 Secure Mode 互通**未测**。
- 部署与配置：见下文「[Secure Mode（共享节点）](#secure-mode共享节点)」一节。

## 已知问题

- 中继休眠恢复后新加入的节点，偶发会在约 2 分钟后看不到某个老节点（真实部署 3 次测试出现 1 次，根因未定）；能直连的节点不受影响。
- 免费额度消耗只做过估算（空闲约 8.7k 请求/天，占 10 万的 8.7%），未做多日实测。

---

<details>
<summary><b>原版说明（WWSTA/easytier-cf-relay v1.7.0）</b>，点击展开</summary>

## 原版：EasyTier Cloudflare Relay V1.7.0

在 Cloudflare Workers 免费额度内运行 EasyTier 自建 WebSocket 节点——无需 VPS，
客户端 `-p wss://<你的域名>/` 即可组网。纯 P2P 优先（中继仅兜底），全 Hibernation API 空闲成本趋零。

已用 easytier-core 官方客户端实测（**2.6.4 / 2.7.0 / 2.7.1** 三版本探针结论一致）：握手、路由同步、双节点互见、数据中继全部通过。


<div align="center">
<img src="assets/icon.svg" width="110" alt="EasyTier Cloudflare Relay 图标"/>
</div>

[![版本](https://img.shields.io/badge/版本-v1.7.0-6699FF?style=flat-square)](docs/更新日志.md) [![Stars](https://img.shields.io/github/stars/WWSTA/easytier-cf-relay?style=flat-square&logo=github&label=Stars&color=ffcb2d)](https://github.com/WWSTA/easytier-cf-relay/stargazers) [![License](https://img.shields.io/github/license/WWSTA/easytier-cf-relay?style=flat-square&color=1a7f37)](LICENSE) [![平台](https://img.shields.io/badge/平台-Cloudflare_Workers-F6821F?style=flat-square&logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/) [![实测](https://img.shields.io/badge/官方实测-easytier--core_2.6.4~2.7.1-1a7f37?style=flat-square)](docs/技术文档.md) [![语言](https://img.shields.io/badge/语言-JavaScript-f7df1e?style=flat-square&logo=javascript&logoColor=black)](#) [![Wrangler](https://img.shields.io/badge/Wrangler-v4-0969da?style=flat-square)](#)

本项目使用了**国模**进行全栈开发。虽然与国模进行了不少友好交流，但是可能仍然有一些不影响使用的特性，下个版本会继续修，欢迎各位有想法的fork修理。（免费的白米饭真好吃！）

> [!TIP]
>
> V1.7.0版本缝缝补补（官方客户端 2.6.4/2.7.0/2.7.1 三版本实测通过；修复大路由表与多跳组网、新增额度触顶优雅降级与限流违规自动拉黑），视自己情况更新（后续更新会放缓，作者的大部分想法已实现，当然还有一些以后再说）（wrangler.toml 的配置项比较多，建议使用 wrangler.toml 配置生成器）


---

## 介绍站点

本项目配套一套 介绍网站 **(10.25全面更新，花了三周时间设计)**，包含：

- **项目主页** — 开始使用、功能特性、五分钟部署、架构图
- **wrangler.toml 配置生成器** — 分类表单调整全部配置项（默认值与仓库 `wrangler.toml` 逐项一致），实时预览与校验，一键复制 / 下载可直接部署的配置文件 **（建议使用）**
- **文档网页版** — 部署手册 / 技术文档 / 更新日志全文收录，支持「完整 / 精炼」双视图与明暗主题切换

**在线访问**：[easytier-cf-relay-web](https://wwsta.github.io/easytier-cf-relay-web/)

------

## 演示节点

这是作者使用本项目部署好的节点[wss://ouret.ccwu.cc](https://ouret.ccwu.cc/)（由于免费额度有限，为了让更多人使用，已禁中转）

> [!NOTE]
>
> 由于本作者的节点**域名**在"移动"的国际链路上可能被 **TLS SNI 黑名单拦截**，所以"移动"网络下可能会连接失败（只是作者用的域名有问题，服务器是没有问题，换一个域名其实就可以了，这段时间为了查明这个头疼了不久，所以更新慢了）（额。。。好像是作者本地运营商的问题 ——26.10.25）

---

## 功能

- **协议兼容**：字节级对齐官方实现（握手 / OSPF 路由同步 / PeerCenter / 包转发）
- **Secure Mode（共享节点）**：支持 EasyTier 魔改版 Noise XX 接入；Worker 不持有网络密钥，客户端用 `peer_public_key` 锁定中继公钥；`ALLOWED_NETWORKS` 按网络名+摘要双校验；旧版明文握手默认拒绝；休眠恢复发送 epoch+1 防 nonce 复用（见下文「Secure Mode（共享节点）」）
- **纯 P2P 优先**：宣告 `avoid_relay_data`，客户端优先直连，中继只做兜底（可完全关闭）
- **网络隔离**：网络名 + 密钥摘要（SipHash-1-3，与官方同算法）分组隔离，支持 `NETWORK_SECRETS` 服务端密钥校验
- **幽灵节点六重防线**：握手超时 / 空闲超时 / 主动探活（连接级）+
  direct 覆盖规则与 reporter 追踪 / 路由老化（对齐官方 `clear_expired_peer`）/ 空分组自动删除（路由级）——
  彻底解决多 PeerId 竞争残留的"幽灵路由条目"
- **安全加固**：`/health` 零指纹（`HEALTH_PATH` 可自定义，配置后原路径不再暴露）；
  `/metrics` 与管理端为自定义安全路径 + token 双门禁（fail-closed）；
  三层事前限流（单 IP 并发上限 v1.4.1 / 单连接消息速率 v1.5 / 每分组节点上限 v1.5）+
  未知路径挂起不响应（v1.4.1）；
  转发校验源身份（v1.4.2 起覆盖全部 RPC 路径）、防路由投毒、防摘要抢占（注册表自愈）
- **Web 管理端**：侧边栏列表式导航（总览/节点/路由/互联/连接/分组/摘要注册/记录/黑名单），
  服务端分页 + 列表独立滚动（节点多时不爆炸），各功能块自带统计，
  全部支持**单个与批量操作**（踢出/删除分组/删除路由/删除互联/断开连接/删除摘要注册）——
  列表「操作」列按钮针对单行直接生效，无需勾选
- **观测升级**（v1.6）：`/metrics?format=prometheus` 文本指标（35 个
  `easytier_` 指标，可接 Grafana/自托管 Prometheus）；可选配置
  `CF_ACCOUNT_ID`+`CF_API_TOKEN` 后额度卡切换**账号级真实请求数**（GraphQL
  Analytics API，服务端缓存，token 不下发浏览器）；可选绑定 Analytics
  Engine 后总览新增近 24h / 7 天**趋势折线**（纯 SVG，零图表库）
- **资源滥用防线**（v1.6）：路由洪泛 / 请求放大 / 出站与状态总量多维上限
  （全部 env 可调，0 = 关闭），均为处理途中同步检查——正常用户免费额度
  零开销，被恶意刷量时防御侧近乎零消耗；管理端新增防线计数与摘要抢占
  嫌疑记录（含来源 IP）
- **KV 审计记录**：网络分组 / 节点在线 / 路由信息 / 全局互联 / 连接列表 / 摘要注册六类事件
  记录进 Workers KV（**每类只占一条 KV 键**），管理页可单独开关各类记录并设置存储上限，
  记录查询支持**「全部」跨类型合并视图**；管理员登录（IP/时间）与操作为
  **硬设置**（wrangler.toml `ADMIN_AUDIT`，管理页不可关闭；查看事件不记录）
- **管理端黑名单**：分四类（节点 PeerId / 网络分组 / 摘要注册 / 客户端 IP），每类一条 KV 键；
  踢出节点、删除分组、删除摘要、断开连接的操作对象自动进入黑名单并被拦截接入——
  IP 黑名单在 **Worker 入口边缘层直接拒绝（KV 读取带 30s isolate 缓存，不唤醒 DO）**，
  重连风暴不消耗 DO 请求与审计写入，KV 读也与重连次数解耦；
  黑名单页支持手工添加 / 移除（解除封锁）/ 批量清空
- **免费额度内稳定运行**：Hibernation + alarm 驱动，典型小网络日请求量约为限额的 5%；
  alarm 自适应排程（有连接对齐最近事件、空房间退避 5 分钟）+ `_markDirty`
  闹钟抖动修复；管理页自动刷新 30s 且页面不可见时暂停；
  KV 审计经内存缓冲 + DO storage + 节流镜像三级写入，写入量可控（见部署手册成本章节）
  ![p](p.png)

---

## 快速开始

```bash
npm install
npx wrangler login        # 浏览器授权
npx wrangler deploy       # 部署
curl https://<worker域名>/health   # {"ok":true}
```

客户端接入（任意平台）：

```bash
easytier-core --network-name myteam --network-secret s3cret! \
  --hostname node-a -p wss://<你的域名>/
```

本地开发：`npm run dev`（修改配置见 `wrangler.toml`，敏感变量可用 `npx wrangler secret put`）启动 wrangler dev，用官方客户端连接 `ws://127.0.0.1:8787/` 验证。

</details>

---

## Secure Mode（共享节点）

本改版在保留原中继能力的基础上，支持 EasyTier 魔改版（`2.7.0-custom-0fefd3bb`）
客户端以 **Secure Mode（Noise XX）** 接入，中继以 **共享节点（SharedNode）** 身份出现：
**Worker 不持有网络密钥**，客户端通过 `peer_public_key` 锁定 Worker 的固定 X25519 公钥。

### 服务端配置（敏感项用 `wrangler secret put` 注入）

| 配置项 | 说明 |
|---|---|
| `LOCAL_PRIVATE_KEY` | Worker 的 X25519 私钥（base64，32 字节）。**只通过 Secret 注入**，不进仓库/日志 |
| `LOCAL_PUBLIC_KEY` | 对应 X25519 公钥（base64，32 字节），客户端 `peer_public_key` 填它 |
| `ALLOWED_NETWORKS` | JSON 数组 `[{"network_name":"...","digest_hex":"<64位hex>"}]`，按「网络名 + 密钥摘要」双校验；空/非法配置 fail-closed（拒绝所有网络） |
| `REQUIRE_SECURE_MODE` | 默认 `1`：只接 Secure Mode；旧版明文 `HandShake`（type 2）一律断开。设为 `0` 才回退旧模式（不推荐） |
| `SERVER_NETWORK_NAME` | 中继自身网络名（默认 `public_server`，必须与客户端白名单网络名不同；相等条目会被忽略且 msg2 拒绝同名客户端） |
| `DEV_FORCE_REHYDRATE` | 仅本地演练：`1` 时 `POST /__dev/rehydrate` 可强制丢弃内存 SecurePeer/房间状态并按 attachment 重建；`POST /__dev/evict` 模拟 DO 驱逐（关闭全部连接、丢弃未落盘内存、只按 storage 恢复并在重连前清扫）；`POST /__dev/secure-send`（body `{"paused":true|false}`）暂停/恢复中继加密发送、`POST /__dev/route-push` 强制全量路由推送；生产默认不配置，且 Worker 入口仅允许回环地址触发 |
| `DEV_CLOCK_SCALE` | 仅本地加速时钟测试：必须同时 `DEV_FORCE_REHYDRATE=1` 才生效（否则强制 1）；把中继自身 `RoutePeerInfo` 3600s 周期 bump 与 3660s 死亡层按倍数缩短（如 `10` → 360s/366s），90s 不可达/45s 活性/75s 空闲等客户端未缩常数不缩放；生产缺省 1 |

- 白名单摘要用本地工具计算（**只从 stdin 读网络名/密钥**，不接受命令行参数、不写文件、不打印密钥）：

  ```bash
  printf '%s\n%s\n' "$NETWORK_NAME" "$NETWORK_SECRET" | node tools/digest.mjs
  ```

- 本地开发在 `.dev.vars`（已 gitignore，chmod 600）中配置上述变量；生成 Worker 密钥对可运行
  `scripts/generate-keypair.mjs` 并重定向到权限 600 的文件（脚本会把私钥写到 stdout）。
- 中继行为：客户端 msg1 校验 `network_name` 白名单，msg2 按 `fg-<客户端网络名>` + `role_hint=2`
  + 无 proof 应答（不泄露中继真实网络名），msg3 取出 `secret_digest` 校验白名单；认证后
  直达中继的 `RpcReq/RpcResp` 必须加密并由 WASM 解密后再进原 RPC/路由处理，中继发出的控制包
  加密后发送，Ping/Pong/Noise/RelayHandshake 不加密，节点间转发包原样透传（不解密/不加密）。
- 休眠恢复：`SecurePeer.export_state()/import_state()` 把 root key、epoch、计数器与接收防重放
  窗口存入 WebSocket attachment（上限 16KB）；恢复时内存中发送 epoch +1、序号清零，但**不**立即
  写回 attachment——只有第一次用新 epoch 加密发送前才先持久化新状态再加密（其余持久化路径在
  新 epoch 未使用期间保留旧发送侧字段），保证持久化的发送 epoch 只在该 epoch 实际加密过包后
  才推进，同时绝不复用 (epoch, seq)/nonce。Worker 日志会打印
  `secure state restored from attachment ... persisted_epoch=... memory_epoch=...`。
- 本地 Node 垫片（仅当本机 workerd 无法启动时使用，例如 39-bit VA 内核）：`npm run dev:node`
  用 `tools/dev_server.mjs` 加载同一份 `src/room.js` + `wasm/pkg` 在 `127.0.0.1:8787` 提供服务。

### 客户端配置片段（TOML）

```toml
[network_identity]
network_name = "my-network"
network_secret = "<network secret>"

[secure_mode]
enabled = true

[[peer]]
uri = "wss://<your-worker>.workers.dev/"
peer_public_key = "<Worker LOCAL_PUBLIC_KEY>"

[flags]
private_mode = true
relay_network_whitelist = "my-network"
disable_p2p = true
bind_device = false
# dev_name = "et-cfr0"
```

### 第三方与许可

WASM 核心改编自 fordes123/easytier-edge（LGPL-3.0），详见 `THIRD_PARTY_NOTICES.md` 与
`wasm/LICENSE`。`wasm/` 下 Rust 源文件保留原作者版权头与许可声明。

---

## 文档

| 文档 | 内容 |
|---|---|
| [部署手册](docs/部署手册.md) | 快速部署、全部配置项（含 KV 审计）、域名绑定、成本额度、运维、FAQ |
| [技术文档](docs/技术文档.md) | 协议实现详解、幽灵节点六重防线、KV 审计与黑名单设计、与官方对比、Hibernation 设计 |
| [更新日志](docs/更新日志.md) | 各版本变更明细 |

---

## 项目结构

```
src/    index.js（入口路由/鉴权） room.js（DO） peer_manager.js（分组/路由）
        rpc.js wire.js packet.js siphash.js proto*.js admin_ui.js（管理端）
        audit.js（KV 记录 + 黑名单） prometheus.js（指标输出）
docs/   部署手册 / 技术文档 / 更新日志
```

生产敏感变量（`METRICS_TOKEN` / `ADMIN_TOKEN` 等）通过 `wrangler secret put` 或
Cloudflare 控制台设置；本地 `wrangler dev` 如需覆盖可用 `.dev.vars` 文件（已 gitignore，
不随 deploy 上传）。

---

## 另一种选择

[【教程】Cloudflare Tunnel 自建 EasyTier 共享节点（无Docker，自定义域名 wss:// 接入，客户端自建虚拟局域网，再也不怕公益服务器掉线）](https://github.com/orgs/EasyTier/discussions/2512)

---

## 致谢

本项目站在前人肩膀上，感谢以下项目：

- **[EasyTier](https://github.com/EasyTier/EasyTier)** — 官方去中心化 mesh VPN。本实现的协议行为全部以官方源码（tag v2.6.4）为基准逐项对齐，并以官方客户端实测验证兼容性。
- **[IceSoulHanxi/easytier-ws-relay](https://github.com/IceSoulHanxi/easytier-ws-relay)** — 最早的 Cloudflare Workers 版 EasyTier WS 中继之一。其"幽灵节点"痛点直接催生了本项目的六重防线设计（握手超时 / 空闲超时 / 主动探活 + 路由级老化管理）。
- **[Teleseon/cf-workers-et-ws](https://github.com/Teleseon/cf-workers-et-ws)** — 活跃改进的 fork。其 DO 计费与 protobuf 兼容性经验（setInterval 常驻计费、Workers 上的 eval 限制）直接影响了本项目"全 Hibernation + pbjs 静态代码生成"的技术路线。
- **[21paradox/easytier-wsrelay](https://github.com/21paradox/easytier-wsrelay)** 与 **[PIKACHUIM/easytier-worker](https://github.com/PIKACHUIM/easytier-worker)** — 社区多语言/带面板方向的探索，其踩过的协议细节坑（PacketType 枚举、method_index 基数等）为本项目"逐字段对照官方源码修正"提供了前车之鉴。

---

## 许可

[MIT License](https://github.com/WWSTA/easytier-cf-relay/blob/main/LICENSE)

---

## 免责声明

本项目仅供学习交流使用，请勿用于任何商业用途或非法用途。使用本项目代码造成的任何后果，原作者概不负责。
