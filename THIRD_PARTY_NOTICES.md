# Third-Party Notices

本仓库包含/改编了以下第三方作品，特此说明来源与许可：

## 1. fordes123/easytier-edge（LGPL-3.0）

- 项目：https://github.com/fordes123/easytier-edge
- 目录来源：`wasm/`（Rust → WebAssembly Secure Mode 核心）及其构建脚本
- 许可：GNU Lesser General Public License v3.0（LGPL-3.0）
- 本仓库对应位置：`wasm/`（`Cargo.toml`、`build.rs`、`src/*.rs`、`protos/*.proto` 来源、
  `LICENSE` 原文保留于 `wasm/LICENSE`）。所有取自该项目的 Rust 源文件均保留原作者
  版权头与 LGPL-3.0 声明。
- 改编内容（详见 `wasm/src/secure.rs` 文件头与 `REPORT.md`）：
  - 中继改为 EasyTier 共享节点（SharedNode）身份：`build_msg2` 不接收网络密钥，
    返回 `fg-<client network>` + `role_hint=2` + 无 `secret_proof_32`；
  - `finish_msg3` 不再验证 HMAC 网络密钥证明，改为返回 msg3 的 `secret_digest`
    给 JavaScript 白名单层校验；
  - 删除所有持有/接收网络密钥的字段与代码路径；
  - 新增 `export_state()` / `import_state()`（休眠恢复：发送 epoch +1、序号清零，
    保留接收防重放窗口）。
- 参考（未直接复制代码路径到本仓库）：`src/server.ts` 的握手顺序/直达中继包解密
  /中继控制包加密/转发包原样透传判定，桥接逻辑已按 EasyTier-Custom 2.7.0-custom-0fefd3bb
  语义移植到 `src/room.js` + `src/secure.js`。

## 2. EasyTier（上游）及其协议定义

- 项目：https://github.com/EasyTier/EasyTier （LGPL-3.0）
- 本仓库 `wasm/protos/{peer_rpc,common,error,annotations}.proto` 来自魔改版
  `EasyTier-Custom 2.7.0-custom-0fefd3bb` 的 `easytier-proto/proto/`（上游 EasyTier
  proto 的衍生版本），用于 Rust/WASM 与 `src/proto_gen.js`（pbjs 静态生成）的协议对齐。
- 协议行为（Noise XX、PeerSession Create/Sync/Join、SecureDatagram 密钥派生/防重放、
  OSPF/PeerCenter RPC 等）均以 EasyTier / EasyTier-Custom 源码语义为准。

## 3. 其他依赖

- Cloudflare `wrangler` / `workerd`（开发与部署工具，未随仓库分发源码）
- `protobufjs` / `long`（运行时）、`protobufjs-cli`（pbjs 静态生成）、`ws`（Node 本地
  开发垫片 `tools/dev_server.mjs` 使用，devDependency）
- `wasm-pack`（构建工具，devDependency）
- Rust crates（`snow`、`aes-gcm`、`chacha20poly1305`、`hmac`、`sha2`、`x25519-dalek`、
  `prost`、`protoc-bin-vendored` 等）按 `wasm/Cargo.lock` 由 Cargo 管理，各自遵循其
  crates.io 声明的许可证（主要为 MIT / Apache-2.0）。

## 4. 本仓库原有部分

`cf-relay` 其他源码版权归 WWSTA/easytier-cf-relay 原作者所有（MIT License，见
`LICENSE`）。
