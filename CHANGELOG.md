# 更新日志（个人版）

## 2.0.0-personal.2（2026-12-25）

- 安全修复：会话复用绑定设备公钥。Join/Sync 复用旧 session root
  的前提是 msg1 声明公钥与已绑定公钥一致；不一致或旧客户端无声明
  时改走隔离 pending 会话（新 root、generation 旧值 +1，仅晋升时
  生效），msg2 不下发旧 root、不推进旧会话 epoch。公钥绑定与
  pending 晋升只在 msg3 摘要校验通过后发生，错摘要冒充不占绑定、
  不扰动旧会话；合法换钥匙凭正确摘要替换绑定。新增
  test/secure_session_binding.test.mjs 五项回归覆盖冒充、首次
  错摘要、合法换钥匙、同钥匙 Sync、旧客户端重连。

## 2.0.0-personal.1（2026-12-25）

个人版起头：不再跟上游，只给个人看、个人用。

- 协议对齐官方 EasyTier v2.7.2：proto 换官方版，魔改 50000 号段字段移除；
  新增 encrypted-root-v1（msg1 声明公钥校验、msg2 加密下发 session root、
  msg3 公钥一致性校验）；featureFlag 补 disable_relay_data=false。
- 精简：管理面板、审计/KV/黑名单、Prometheus 指标、CF API 额度与
  Analytics Engine 趋势、额度 shed、多房间分片、明文 NETWORK_SECRETS
  校验全部删除；固定单房间。
- README 重写为个人运维说明；wrangler.toml 只留真会改的变量。
