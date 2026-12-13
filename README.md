# Maggot IAM

面向石库和其他项目的统一身份与权限系统。Rust/Axum 提供个人资料与头像、管理员后台、ABAC 权限 API 和审计。已迁移的生产环境由独立的 [Rust 身份服务](native-idp/README.md) 管理 OIDC 登录、注册、邮箱、密码和 TOTP。下文 Keycloak 启动方式用于兼容性测试和未迁移环境。PostgreSQL 保存会话、资料、属性和授权规则。

## 本地启动

需要 Rust 1.88 或以上版本、Docker Compose，以及空闲的 `5432`、`8080` 和 `3000` 端口。Compose 启动 PostgreSQL 和 Keycloak，Rust 服务直接在宿主机运行。

在 PowerShell 中执行。示例为独立的本地开发环境，凭据在当前会话生成。保留数据库卷后重启时沿用原先设置的数据库密码。

```powershell
$env:IAM_DEV_DB_PASSWORD = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$env:IAM_DEV_KEYCLOAK_PASSWORD = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
docker compose up -d --wait

$env:DATABASE_URL = "postgres://maggot_iam:$env:IAM_DEV_DB_PASSWORD@127.0.0.1:5432/maggot_iam?sslmode=disable"
$env:IAM_OIDC_ISSUER = 'http://127.0.0.1:8080/realms/maggot-iam'
$env:IAM_WEB_ORIGIN = 'http://127.0.0.1:3000'
$env:IAM_ALLOW_LOOPBACK_HTTP = '1'
cargo run --locked
```

- [账号入口](http://127.0.0.1:3000/) 支持只用用户名和密码注册。登录时勾选「信任此设备」可保持登录 5 天，否则会话在 30 分钟后到期。登录后可修改显示名称、简介、头像、邮箱、密码和双因素验证器。
- [管理后台](http://127.0.0.1:3000/admin) 提供应用接入、主体属性赋值、授权规则和审计查询。
- [服务就绪](http://127.0.0.1:3000/health/ready) 检查 IAM 数据库和 OIDC 公钥端点。

本机已有 PostgreSQL 和 Keycloak 时，可以直接使用它们。为 IAM 创建独立数据库，把 [开发 realm](keycloak/maggot-iam-realm.json) 导入 Keycloak，再用实际地址设置上述环境变量并启动 Rust 服务。 [Keycloak OpenJDK 安装指南](https://www.keycloak.org/getting-started/getting-started-zip)

### 开通第一个平台管理员

1. 在账号入口注册用于管理的个人账号。使用独立的 Keycloak 管理员账号进入 [Keycloak 控制台](http://127.0.0.1:8080/admin/)，在 `maggot-iam` realm 的用户详情中复制该个人账号的 `ID`。开发环境的 Keycloak 管理员用户名默认为 `keycloak-admin`，密码是启动时设置的 `IAM_DEV_KEYCLOAK_PASSWORD`。
2. 在另一个已设置 `DATABASE_URL`、`IAM_OIDC_ISSUER`、`IAM_ALLOW_LOOPBACK_HTTP` 的 PowerShell 会话运行以下命令。将参数替换为复制的 OIDC `sub`，保留引号。

```powershell
cargo run --locked -- bootstrap-platform-admin '替换为用户 ID'
```

3. 打开 `/admin`。后端同时检查平台授权和 IdP 签发的 `acr=2`，管理员首次进入后台时可按页面提示绑定验证器。普通账号注册后在功能规则匹配前没有业务权限。

## 项目接入

1. 在 Keycloak 为项目登记 Web/OIDC 客户端、精确回调地址和专用 API 受众。项目使用授权码 + PKCE `S256`，后端限制有效令牌的 issuer、`aud`、有效期和类型。需要强制 TOTP 的客户端请求 `acr_values=2`，并在 Keycloak 配置 `Minimum ACR Value`。 [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/) · [OAuth 2.0 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700.html)
2. 在 IAM 管理后台登记应用、权限、属性和允许规则。示例 realm 提供 `shiku-authz-check` 和 `reports-authz-check`，两者有各自的服务账号。
3. 配置服务端 `client_credentials`，请求目标受众为 `maggot-authz-api` 的令牌。将服务账号 `sub`、`clientId` 登记至 IAM。项目后端验证用户身份后，从自己的数据库读取资源标识和属性，再调用 IAM。

石库权限清单示例。使用后台登记权限或通过 `POST /v1/admin/commands` 提交。

```json
{
  "operation": "publish_manifest",
  "appId": "shiku",
  "version": 1,
  "scopeTypes": ["workspace"],
  "permissions": [
    {"key": "shiku:sample.read", "targetTypes": ["workspace"]},
    {"key": "shiku:sample.export", "targetTypes": ["workspace"]}
  ]
}
```

登记鉴权客户端时，`subject` 是 Keycloak 服务账号的 `sub`。省略 `organizations` 即使用 ABAC。

```json
{
  "operation": "put_query_client",
  "appId": "shiku",
  "clientId": "shiku-authz-check",
  "subject": "替换为服务账号的 sub",
  "enabled": true
}
```

如需永久封存业务资源，调用 `PUT /v1/authorization/scopes`，传入 `scope` 和 `archived: true`。服务令牌需具有 `authz.scopes.write`。日常鉴权由应用后端读取真实资源，资源可直接参与决策。

项目发起 `POST /v1/authorization/check` 时，HTTP `Authorization` 头携带**项目服务令牌**。请求中的用户身份取自已验证会话，资源属性取自项目后端的可信数据源。

```json
{
  "subject": {"issuer": "http://127.0.0.1:8080/realms/maggot-iam", "subject": "已验证的用户 sub"},
  "permission": "shiku:sample.read",
  "target": {"type": "workspace", "id": "vault-a"},
  "resourceAttributes": {"published": true}
}
```

正常决策返回 `200`、`allowed` 和 `decisionId`。权限拒绝也返回 `200`，此时 `allowed=false`。服务凭据无效返回 `401`，服务试图查询其他应用时返回 `403`。项目应在 IAM 检查失败时中止受保护操作。批量接口 `POST /v1/authorization/batch-check` 在同一 `subject` 下接收 1–50 项 `checks`，按原顺序返回决策。

旧客户端仍按原登记和 `orgId` 检查，数据库迁移保留原授权。先建立同等 ABAC 规则，再使用 `put_query_client` 省略 `organizations` 切换。路由、既有字段和响应格式继续可用，ABAC 客户端可直接移除 `orgId`。详细规则及命令见 [ABAC 设计](docs/iam-design.md)。

## 配置与运行

| 配置项 | 作用 |
| --- | --- |
| `DATABASE_URL` | PostgreSQL 连接地址。运行服务时应用迁移。 |
| `IAM_OIDC_ISSUER` | 精确匹配的 OIDC issuer。发现文档提供 JWKS 与登录相关端点。 |
| `IAM_WEB_ORIGIN` | 启用浏览器页面并指定网站 origin。公开环境使用 HTTPS。 |
| `IAM_WEB_CLIENT_ID`、`IAM_WEB_CLIENT_SECRET` | 网站的 OIDC 客户端。默认 ID 为 `maggot-web`，HTTPS 部署使用保密客户端。 |
| `IAM_ADMIN_ACR` | 管理员后台要求的认证强度，默认 `2`。 |
| `IAM_WEB_REQUIRE_MFA` | 普通账号默认可选双因素。设为 `1` 可要求所有网页会话达到 `IAM_ADMIN_ACR`，包括注册后进入账号页之前。 |
| `IAM_KEYCLOAK_TOTP` | 设为 `0` 时隐藏 Keycloak 专用的密码、邮箱和验证器入口，适用于其他 OIDC 提供方。 |
| `IAM_ADMIN_CLIENT_ID`、`IAM_ADMIN_AUDIENCE`、`IAM_QUERY_AUDIENCE` | 管理 API 和项目鉴权的独立令牌边界。默认分别为 `maggot-admin`、`maggot-admin-api`、`maggot-authz-api`。 |
| `IAM_KEYCLOAK_SYNC_CLIENT_ID`、`IAM_KEYCLOAK_SYNC_CLIENT_SECRET` | 可选的账号状态同步服务账号。配置后，IAM 停用或启用的账号状态通过事务发件箱同步至 Keycloak。停用同时触发 Keycloak 注销，失败自动重试。 |
| `IAM_KEYCLOAK_DIRECTORY_ADMIN_BASE`、`IAM_KEYCLOAK_DIRECTORY_SECRET` | 启用 Keycloak 账号目录。生产部署在内部网络配置只读服务账号并自动补录，用户注册后即可进入后台账号列表。在现有账号列表中可按名称或 ID 搜索。 |
| `IAM_LISTEN`、`IAM_ALLOW_LOOPBACK_HTTP` | 默认监听 `127.0.0.1:3000`。HTTP issuer 和网站 origin 只在显式开启时允许使用回环地址。 |

授权查询在一条 SQL 里核验项目凭据、主体状态和权限，单条与批量使用同一规则。撤销属性、停用规则或停用账号提交后，新查询读取更新后的状态。Keycloak 公钥经缓存复用，登录和注册依赖 IdP。

生产环境使用 HTTPS 反向代理、独立的 Keycloak 和 PostgreSQL 实例，以及保密客户端凭据。将 Keycloak 客户端的回调和退出 URI 精确配置为网站的 `/oidc/callback` 和 `/`。要在其他应用发起统一退出时清理本网站会话，将 Keycloak Backchannel Logout URL 配置为网站的 `/oidc/backchannel-logout`。为公开注册配置邮件验证、登录保护及网关限流。账号同步服务账号仅授予更新和登出目标用户所需的 Keycloak 管理权限。 [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/) · [OIDC Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)

### 同一 VPS 上的生产部署

`main` 上的 GitHub Actions 通过测试和 Compose 验证后发布按提交 SHA 标记的 Rust 与 Keycloak 镜像，并在 GHCR 更新 `production` 标签。服务器每两分钟检查这个标签，核对镜像对应的 Git 提交和 Compose 文件，按提交版本部署，并检查公网就绪状态。首次获取 GHCR 镜像有权限限制时，可校验同版本 GitHub Release 的镜像归档后加载。首次配置服务器时，使用已发布版本的代码执行下列命令。服务器需安装 Docker Compose、Git、Python 3.10 或更新版本、jq 和 curl。

```bash
sudo bash deploy/install-release.sh "$(git rev-parse HEAD)" iam.shitpool.click
```

部署使用独立的 `maggot-iam` Compose 项目。配置及凭据存于服务器的 `/opt/maggot-iam`。PostgreSQL 与 Keycloak 的管理端口在 Docker 网络内使用。Rust 门户与 Keycloak 登录端点由石库现有的 Caddy 提供 HTTPS，OIDC issuer 为 `https://iam.shitpool.click/identity/realms/maggot-iam`。

域名 A 记录生效后启用入口同步，并验证对外服务：

```bash
sudo systemctl enable --now maggot-iam-ingress.timer
sudo systemctl start maggot-iam-ingress.service
curl --fail --retry 8 --retry-delay 5 https://iam.shitpool.click/health/ready
sudo systemctl enable --now maggot-iam-deploy.timer
```

用 `journalctl -u maggot-iam-deploy.service` 查看发布日志，`/opt/maggot-iam/current` 记录最后验证通过的版本。

入口同步预留独立的 Caddy 路由 ID，在石库的 Caddy 重建后恢复 IAM 路由。Keycloak 的管理路径由入口限制为内部使用。首次注册一位平台管理员后，从 Keycloak 内部管理接口取得该账号的 OIDC `sub`，在 `maggot-iam` 项目的运行容器内执行 `maggot-iam bootstrap-platform-admin <sub>`。开发预览账号与生产账号分别管理。 [Docker Compose 生产部署](https://docs.docker.com/compose/how-tos/production/) · [Keycloak 反向代理配置](https://www.keycloak.org/server/reverseproxy)

#### 已有 Keycloak Realm 的升级

Keycloak 启动时跳过已存在的 Realm。升级时，部署脚本通过内部管理接口添加已经配置 2FA 的用户所需的 OTP 步骤，保留管理员 LoA 2 分支和原有账号、签名密钥，并启用密码、邮箱及 2FA 自助管理所需的操作。姓名和邮箱改为可选。已有账号被单独分配的必做动作仍按账号处理。 [Keycloak Realm 导入](https://www.keycloak.org/server/importExport) · [Keycloak 认证流程](https://www.keycloak.org/docs/latest/server_admin/)

## 验证

```powershell
cargo fmt --all -- --check
cargo check --locked --all-targets
node --check web/admin.js
node --check web/account.js
```

集成测试使用真实 PostgreSQL 和临时 OIDC 签名服务。对独立测试库账号授予 `CREATEDB`，设置 `DATABASE_URL` 后执行以下命令。

```powershell
cargo test --locked policy_flow -- --ignored
```

数据模型和权限边界见 [IAM 架构设计](docs/iam-design.md)。
