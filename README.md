# k-identity-jwt

K0483 · 令牌验证 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

面向服务账户的紧凑 JWS 验签，校验本地可信 kid、算法和公钥，支持 ES256 P-256 与 RS256 指数 65537。精确匹配发行者、受众、主体、命名空间、账户名和 UID，要求整数 iat、nbf、exp，按本地撤销标志拒绝。调用方负责密钥信任、时钟和最新撤销状态。不验证绑定 Pod 或节点是否存活，不代替 TokenReview 或 RBAC。实验密码实现未经独立审计。

## 架构与安装

根门面 [`identity_jwt.k`](identity_jwt.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import identity_jwt;`：

```sh
k add kense-labs/k-identity-jwt --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](identity_jwt.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：cryptography 51.0.1 临时密钥签发并独立验签的合成样本，两个算法、四个时刻、六种策略、正确或错误 kid 与签名变动。端到端另测已签名的重复字段、算法不匹配、缺失到期时间及声明变化。未穷举 JSON、密码学性质和并发吊销。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
