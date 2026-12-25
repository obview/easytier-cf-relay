# 更新日志（个人版）

## 2.0.0-personal.1（2026-12-25）

个人版起头：不再跟上游，只给个人看、个人用。

- 协议对齐官方 EasyTier v2.7.2：proto 换官方版，魔改 50000 号段字段移除；
  新增 encrypted-root-v1（msg1 声明公钥校验、msg2 加密下发 session root、
  msg3 公钥一致性校验）；featureFlag 补 disable_relay_data=false。
- 精简：管理面板、审计/KV/黑名单、Prometheus 指标、CF API 额度与
  Analytics Engine 趋势、额度 shed、多房间分片、明文 NETWORK_SECRETS
  校验全部删除；固定单房间。
- README 重写为个人运维说明；wrangler.toml 只留真会改的变量。
