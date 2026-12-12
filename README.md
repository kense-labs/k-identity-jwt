# k-identity-jwt

K0483 · 令牌验证 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

面向服务账户的紧凑 JWS 验签，校验本地可信 kid、算法和公钥，支持 ES256 P-256 与 RS256 指数 65537。精确匹配发行者、受众、主体、命名空间、账户名和 UID，要求整数 iat、nbf、exp，按本地撤销标志拒绝。调用方负责密钥信任、时钟和最新撤销状态。不验证绑定 Pod 或节点是否存活，不代替 TokenReview 或 RBAC。实验密码实现未经独立审计。

## 使用与验证

在消费项目运行 `k add kense-labs/k-identity-jwt` 和 `k lock`，然后在源码中使用 `import identity_jwt;`。

[实现](identity_jwt.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

cryptography 51.0.1 临时密钥签发并独立验签的合成样本，两个算法、四个时刻、六种策略、正确或错误 kid 与签名变动。端到端另测已签名的重复字段、算法不匹配、缺失到期时间及声明变化。未穷举 JSON、密码学性质和并发吊销。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
