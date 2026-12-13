# Rust 身份服务演练

此 crate 独立于现有 IAM 的构建、数据库迁移和部署。它只绑定 127.0.0.1:9191，启动时只接受本机 native_rehearsal 数据库。禁止将线上凭据、密钥或真实用户导出到开发机。当前实现仅用于合成数据，不能替换生产 Keycloak。

## 边界

- IAM 继续负责 ABAC、管理员授权、资料和头像。应用主体仍以 issuer 和 sub 组合标识。新服务负责认证及会话。账号目录单独鉴权，目录读取、账号写入和应用鉴权的受众或调用者分开校验。
- 授权码只在匹配客户端、回调与 S256 验证器时消费。授权码和刷新令牌在同一个事务内兑换并轮换。授权码、刷新令牌和会话 Cookie 在服务端只存摘要。凭据计算限制为一个并发任务。使用同一 SSO 会话时沿用原始到期时间。
- 账号禁用和密码变更在同一事务删除关联会话。数据库触发器将退出事件写入待投递表，LISTEN 唤醒投递任务，异常时每 30 秒补查。单条通知尝试 20 次后保留记录供检查。应用必须独立处理已签发的短期令牌。
- 开发数据库的 OTP 密钥及绑定流程材料未做应用层加密。浏览器使用本机 HTTP。测试密钥不可用于生产。没有自动授权任何生产连接。

## 运行隔离测试

在临时 PostgreSQL 实例设置 DATABASE_URL，测试角色需能创建测试库。在本目录执行

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release -- --include-ignored --test-threads=1
```

SQLx 为每组数据库测试建立测试库。测试启动回环 HTTP 服务、临时签名密钥和模拟回调端，不访问线上客户端。回到仓库根目录运行 cargo test --locked -- --include-ignored 可独立回归已有 IAM。两套测试分别通过不代表跨系统联调通过。

本机交互演练使用 NATIVE_TEST_DATABASE_URL、NATIVE_TEST_KEY（测试用 RSA PKCS#8 PEM，至少 2048 位）、NATIVE_TEST_CLIENTS（测试客户端 JSON 文件路径）。先创建空库 native_rehearsal，再执行 cargo run --locked。客户端文件示例仅允许本地公开客户端

```json
{
  "sandbox": {
    "redirects": ["http://127.0.0.1:8800/callback"],
    "browser_scopes": ["profile"],
    "logout": ["http://127.0.0.1:8800/"]
  }
}
```

机密客户端的 secret_hash 使用不带填充的 Base64URL 编码 SHA-256 摘要。服务授权需额外填写 service_sub 和 service_scopes。回调不接受通配符。入口为 /identity/realms/maggot-iam/.well-known/openid-configuration。

可在注册任何测试用户前设置 NATIVE_FIXTURES 指向测试账号数组，执行 cargo run --locked -- import-fixtures。结构参照 src/tests.rs 的 legacy_credentials_and_rollback。只接受演练过的 Argon2id 参数、单个 TOTP 和 CONFIGURE_TOTP，遇到其他凭据、已有用户或标识冲突时整批失败。不要用此命令直接处理真实用户。

## 切换前必须验证的差异

1. 对原始数据库做受保护备份，在隔离环境恢复验证。核对账号状态、必做操作、客户端回调、密钥、服务主体、权限和头像关联。原库不执行此目录的迁移。
2. 现状没有生产签名密钥接续、多密钥 JWKS 轮换、旧会话兼容、离线授权、完整 Keycloak 控制台和扩展协议支持。补齐这些能力或保持原路径由原系统处理。所有已发布地址、issuer 和主体保持不变。
3. 在隔离环境做真实门户、石库、Maggot Drop、βChO 登录和服务授权回归。检查管理员强验证、TOTP 更换、邮件、过期重试、并发撤销和跨应用退出。完善错误页面、传输与静态密钥保护、限速和审计。运行 OIDC 一致性及资源压力测试。
4. 生产方案需处理旧令牌有效期和迁移期间新增注册、改密、2FA 变动。写入只能有一个权威来源。先演练增量对账和写入后的反向恢复。单纯切回代理不能恢复新写入。
5. 只有对账一致并完成故障回退演练后才允许切换。出现主体变化、权限差异或登录异常时保持原服务，暂停切换。现有生产自动部署不包含这个 crate。
