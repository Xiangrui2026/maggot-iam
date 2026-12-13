# Rust 身份服务

生产服务与 IAM 门户分别部署。认证服务通过 Docker 内网提供 HTTP，外部 HTTPS、认证域名与原路径由 Caddy 保持。公网拒绝 /identity/admin 及其子路径。管理入口为 /admin。个人资料和头像由门户维护，登录、邮箱、密码和验证器由此服务维护。生产用户数据不得复制到开发机。

## 边界

- IAM 继续负责 ABAC、管理员授权、资料和头像。应用主体仍以 issuer 和 sub 组合标识。新服务负责认证及会话。账号目录单独鉴权，目录读取、账号写入和应用鉴权的受众或调用者分开校验。
- 授权码只在匹配客户端、回调与 S256 验证器时消费。授权码和刷新令牌在同一个事务内兑换并轮换。授权码、刷新令牌和会话 Cookie 在服务端只存摘要。凭据计算限制为一个并发任务。使用同一 SSO 会话时沿用原始到期时间。
- 账号禁用和密码变更在同一事务删除关联会话。数据库触发器将退出事件写入待投递表，LISTEN 唤醒投递任务，异常时每 30 秒补查。单条通知尝试 20 次后保留记录供检查。应用必须独立处理已签发的短期令牌。
- OTP 和绑定流程中的密钥均通过 AES-256-GCM 加密。生产加密密钥和签名密钥独立保管。签名公钥必须与既有 JWKS 中的 RS256 密钥匹配，沿用原 kid。开发模式只绑定本机 9191 端口，使用本机 HTTP 和专用测试库。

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

## 生产运行

- NATIVE_MODE=production 时仅连接专用 native_identity 库。/run/identity 为只读挂载，含 database、clients.json、signing.pem、jwks.json 和 vault。密码摘要、签名密钥、客户端和 vault 均应随数据库一起做加密备份。丢失 vault 会导致已绑定的 OTP 无法恢复。
- import 从标准输入一次性读取账号数组，只允许空库。生产迁移在服务器内部直接传输。SQL 映射见 ops 目录。导入前排除服务账号并按服务主体另行配置，验证客户端白名单、回调、权限、用户数量和管理员绑定。禁止打印查询结果或写入 CI 日志。切换前需要在隔离库演练恢复并核对新旧记录。
- 已迁移主机在 /opt/maggot-iam/.native-active 记录实际运行的认证镜像 SHA。native 目录中的 release.env 和 compose.yaml 固定部署版本。运行中不得对原 compose.prod.yaml 直接执行全量 up，以免旧服务抢占同一网络别名。原数据库和旧容器保留用于灾难恢复，不再接收写入。
- 主分支 CI 构建独立镜像。部署脚本按代码差异更新门户或认证服务，跳过旧认证和 PostgreSQL 重建。认证库结构变更会暂停自动发布，须单独完成备份、恢复验证和升级。更新健康检查失败时恢复上一个 Rust 镜像，继续使用原有 Rust 数据库。
- 不得将写入过新账号、密码或验证器的服务直接切回旧库。需要回退数据时，先冻结写入、备份当前状态、完成新增和更新记录对账及恢复演练。

## 支持范围

支持授权码和 S256 PKCE、轮换刷新令牌、服务账户、UserInfo、JWKS、单点登录、签名后台退出及 IAM 目录接口。未实现 Keycloak 原生控制台、离线会话、任意扩展授权和自动密钥轮换。用户可在 IAM 门户管理资料、密码、邮箱和单个 TOTP 验证器。管理员要求双因素验证。客户端密钥和权限变更需要更新服务器端受限配置并重新加载服务。
