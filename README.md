# easytier-cf-relay（个人版）

个人自用的 EasyTier 中继/介绍人，跑在 Cloudflare Workers + Durable Object 上。
只给自己用，不跟上游更新；协议对齐官方 EasyTier **v2.7.2**。

## 它干什么

- 设备以 `wss://` 连进来，中继帮它们互相介绍、同步路由；直连打不通时转发数据兜底。
- 中继以共享节点（SharedNode）身份出现：**不持有 network_secret**，
  Cloudflare 上只存网络名 + 密钥摘要白名单；客户端用 `peer_public_key` 锁中继公钥。
- 只接 Secure Mode（Noise XX），旧版明文握手一律断开。
- Worker 只能走 WSS，没有 UDP/TCP 监听口：定位是备用介绍人兼中继，
  不能替代香港/美西等原生介绍人，三路并行。
- 没有管理面板、没有指标端点。状态看 `/health` 和 Cloudflare 日志；
  设备状态以后靠 EasyTier 控制台看。

## 部署

前置：Cloudflare 账号、Node.js、wrangler 已登录。

```bash
npm install
npx wrangler deploy
```

敏感配置三项用 Secret 注入（不写进仓库）：

```bash
npx wrangler secret put LOCAL_PRIVATE_KEY
npx wrangler secret put LOCAL_PUBLIC_KEY
npx wrangler secret put ALLOWED_NETWORKS
```

| Secret | 内容 |
|---|---|
| `LOCAL_PRIVATE_KEY` | Worker 的 X25519 私钥，base64，32 字节 |
| `LOCAL_PUBLIC_KEY` | 对应公钥，base64；客户端 `peer_public_key` 填它 |
| `ALLOWED_NETWORKS` | JSON：`[{"network_name":"...","digest_hex":"<64 位 hex>"}]` |

摘要在本机算，密钥只走 stdin，不进命令行、不落文件：

```bash
printf '%s\n%s\n' "$NETWORK_NAME" "$NETWORK_SECRET" | node tools/digest.mjs
```

`ALLOWED_NETWORKS` 为空或格式非法时 fail-closed（拒绝所有网络）。
普通变量在 `wrangler.toml`，只留真会改的几项，注释里写了用途；
其余参数（限流、超时、路由老化等）用代码默认值，见 `src/room.js` 的 `buildConfig`。

自定义域名在 Cloudflare 面板给 Worker 绑路由即可，客户端连 `wss://<域名>/`。

## 客户端配置（占位示例）

```toml
[network_identity]
network_name = "<你的网络名>"
network_secret = "<你的网络密钥>"

[secure_mode]
enabled = true

[[peer]]
uri = "wss://<你的中继域名>/"
peer_public_key = "<LOCAL_PUBLIC_KEY 的值>"

[flags]
private_mode = true
relay_network_whitelist = "<你的网络名>"
```

## 协议对齐说明（官方 v2.7.2）

- `wasm/protos/` 四个 proto 文件来自官方 `EasyTier/EasyTier` tag `v2.7.2`
  的 `easytier-proto/proto/`；`src/proto_gen.js` 由 `tools/regen_proto.sh` 生成。
- 官方新字段已处理：`client_static_pubkey`（msg1 声明公钥，配对校验）、
  `encrypted_root_key`（msg2 用 Noise N 把 session root 加密到声明公钥，
  feature `encrypted-root-v1`；Join 时 root 为空、feature 照带；
  没声明的旧客户端走明文 `root_key_32`）、
  `disable_relay_data=false`（本职转发）、`overlay_owner_peer_id` 不填
  （专属同机 overlay 辅助身份）。
- `protected_session` 是同网两端 RelayNoise 的端到端标记，中继只原样转发，不填。
- `liveness-echo-v1` 是官方特性，msg2 照常宣告。
- 魔改版 50000 号段字段（http3/伪装等）已随 proto 换版全部移除。

注意降级防护：一旦客户端与本版（protected）建过 session，
再回退到不带 `encrypted-root-v1` 的旧版中继会被客户端拒绝，
直到该 session 过期或客户端清状态。灰度时先想好回滚路径。

## 回滚

- Cloudflare 面板 Workers & Pages → 本 Worker → Deployments，
  把上一版本设为当前部署即可；代码回滚用 git 切回旧提交重新部署。
- 注意上面的 protected session 降级防护：回退旧版后，
  已升级握手的客户端可能要等 session 过期才能连上旧版。

## 本地开发与验证

```bash
npm test                          # 全套单测
npx wrangler deploy --dry-run     # 打包检查，不部署
npm run dev:node                  # 本地 Node 版中继（tools/dev_server.mjs）
npm run build:wasm                # 重编 wasm/pkg（需 Rust + wasm-pack）
./tools/regen_proto.sh            # 改 proto 后重生成 src/proto_gen.js
```

dev 演练开关 `DEV_FORCE_REHYDRATE=1` 时开放 `/__dev/rehydrate`、
`/__dev/evict`、`/​__dev/secure-send`、`/​__dev/route-push`，
仅回环地址可触发；生产不要开。

## 已知限制

- 只有 WSS 入口：无 UDP/TCP 监听，不能当唯一介绍人。
- 单房间、单网络取向：内部保留分组结构，但配置层按单网络简化；
  白名单可放多条，行为未经多网络实测。
- 中继不持有 network_secret，固有限制是验不了官方的
  `secret_proof`（网络密钥证明），也没有管理员节点同步的受信任
  凭证公钥表，只能按网络名 + 密钥摘要白名单校验 msg3 摘要；摘要
  是固定值，Cloudflare 账号被攻破时攻击者可凭摘要冒充节点通过
  中继层（进不了设备本身，设备间仍验密钥证明）。会话复用已绑
  设备公钥：Join/Sync 复用旧 session root 的前提是 msg1 声明公钥
  与已绑定公钥一致，不一致或旧客户端无声明时改走隔离的新会话
  （新 root、generation 旧值 +1），公钥绑定与会话晋升只发生在
  摘要校验通过之后，错摘要尝试不占绑定、不扰动旧会话。访客凭证
  （无密钥临时入网）场景未经实测。
- 休眠恢复靠 WebSocket attachment 保存加密会话状态，唤醒不断线；
  发送 epoch +1 防 nonce 复用。

## 许可

见 `LICENSE` 与 `THIRD_PARTY_NOTICES.md`。
