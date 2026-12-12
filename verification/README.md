# 有限域契约验证

- 实现提交 `b97c01171e6b138b3a51fae5eede204efb40a80f`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为面向服务账户的紧凑 JWS 验签，校验本地可信 kid、算法和公钥，支持 ES256 P-256 与 RS256 指数 65537。精确匹配发行者、受众、主体、命名空间、账户名和 UID，要求整数 iat、nbf、exp，按本地撤销标志拒绝。调用方负责密钥信任、时钟和最新撤销状态。不验证绑定 Pod 或节点是否存活，不代替 TokenReview 或 RBAC。实验密码实现未经独立审计。
- [独立判据及枚举](model.k) 生成 144 个观察值，期望为真的有 4 个，为假的有 140 个。
- 输入边界为cryptography 51.0.1 临时密钥签发并独立验签的合成样本，两个算法、四个时刻、六种策略、正确或错误 kid 与签名变动。端到端另测已签名的重复字段、算法不匹配、缺失到期时间及声明变化。未穷举 JSON、密码学性质和并发吊销。
- 契约文件 SHA-256 为 `f512c8186e299112af81cdda501f480f68fa6bd250b81a53b35e5aad1c147134`。

## 结果

```text
states: 287 generated, 144 distinct, 0 left on queue, depth 2
actions (times enabled): Done=143 Evaluate=143
VERDICT: PASS
states: 289 generated, 145 distinct, 0 left on queue, depth 2
actions (times enabled): Done=144 Evaluate=144
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `now >= exp` 改为 `now > exp` 后，第 54 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
