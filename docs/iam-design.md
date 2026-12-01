# Maggot IAM 统一认证与权限管理设计

Maggot IAM 为石库和后续项目提供同一套登录入口、应用接入规范和权限管理后台。首版由 Keycloak 提供 OpenID Connect（OIDC）和 OAuth 2.0 服务，Maggot IAM 管理组织、项目角色和授权，业务后端负责执行授权结果和检查实际数据。单组织项目开通一个默认组织即可使用，多组织项目沿用同一套模型。

## 一、系统边界

```mermaid
flowchart LR
    User[用户] --> App[石库或其他项目]
    App -->|OIDC 登录| IdP[Keycloak]
    App -->|业务请求| API[项目后端]
    API -->|服务凭据和授权查询| IAM[Maggot IAM]
    API -->|读取资源归属与执行业务| Data[(项目数据库)]
    Admin[管理后台] -->|OIDC 登录| IdP
    Admin -->|应用接入和授权管理| IAM
    IAM --> DB[(IAM PostgreSQL)]
    IAM -->|应用配置与账号停用同步| IdP
```

| 组件 | 负责事项 |
| --- | --- |
| Keycloak | 登录、单点登录、会话、MFA、签发和刷新令牌、发布 OIDC Discovery 和 JWKS。需要企业账号时，可将上游身份源接入同一身份入口。 |
| Maggot IAM | 应用登记、身份映射、组织和成员关系、角色与授权、授权查询、管理审计。首版采用模块化单体和 PostgreSQL。 |
| 项目后端 | 验证本项目的访问令牌或应用会话，读取资源所属组织与范围，查询 IAM，并执行资源所有权、业务状态、数据过滤等规则。 |

开发、测试、生产使用各自的 issuer、客户端配置和密钥。每个环境默认使用一个 issuer，在应用和组织层隔离权限。需要独立登录策略、独立身份目录或独立运维边界的项目，可接入独立 issuer。接入方依赖 OIDC 和 IAM API，Keycloak 管理接口仅由 IAM 的配置与账号同步模块使用。 [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) · [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/)

## 二、登录与项目接入

| 场景 | 接入方式 |
| --- | --- |
| 有后端的 Web 项目 | 使用 Authorization Code + PKCE `S256`。项目后端处理回调并在服务端保存令牌，浏览器使用 `Secure`、`HttpOnly`、`SameSite=Lax` 的应用会话 Cookie。修改类请求做 CSRF 校验。 |
| 纯前端与原生应用 | 需要时注册各自的 public client，使用 Authorization Code + PKCE `S256`。纯前端优先接入项目后端管理会话，直连 OAuth 时访问令牌仅保存在内存中。原生应用使用系统浏览器和安全存储。 |
| 后台任务与服务 | 使用 Client Credentials。每个工作负载和用途拥有独立客户端，映射为 IAM 服务账号，通过显式授权访问指定应用和组织。 |

Web 登录回调校验 `state`、`nonce` 和 ID Token 的 issuer、签名、受众、有效期，回调 URL 预注册并精确匹配。关闭 Implicit 和密码授权模式。应用退出时先清理自己的会话，用户选择退出所有已接入应用时，调用 OIDC 退出入口，由已注册的 Back-Channel Logout 回调清理各应用会话。管理后台要求 MFA，会话建立时校验 IdP 签发的认证强度，已有低强度 SSO 会话须完成补充验证。 [OAuth 2.0 安全最佳实践 RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) · [原生应用接入 RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html) · [OIDC RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) · [OIDC Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)

每个项目独立登记 Web 客户端、API 受众和授权查询客户端。例如石库分别使用 `shiku-web`、`shiku-api`、`shiku-authz-check`。业务 API 只接受发给自己的 Access Token，校验签名、算法、issuer、受众、有效期和访问令牌类型。客户端与受众关系在 IdP 中明确配置，API 验证受信客户端及其获准的 OAuth scope。OAuth scope 控制客户端获准调用的 API 范围，组织与业务权限由 IAM 决策。以 RFC 9068 为参考，并按批准的 IdP 令牌配置验证实际类型和客户端声明。 [JWT Access Token Profile RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) · [Keycloak Audience Support](https://www.keycloak.org/docs/latest/server_admin/#_audience)

IAM 将经过验证的 `(iss, sub)` 映射到稳定的内部主体 ID。邮箱、用户名仅用于联系和展示。首版在同一 issuer 下使用跨接入客户端一致的用户标识，并在接入联调时验证 ID Token 与 Access Token 的用户映射。使用 pairwise subject 或迁移 issuer 时，新增身份链接并验证归属，保留原主体 ID 和授权。用户首次登录可建立身份记录，组织成员资格和应用访问权限通过邀请或受审计的导入开通。 [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)

## 三、权限模型

每笔授权由 **主体 × 组织 × 应用 × 角色 × 生效范围** 构成，可设置到期时间。一个用户可以同时属于多个组织，同一个应用也可以在多个组织开通。角色在单个「组织 × 应用」内定义，权限项由项目通过版本化清单声明，例如 `shiku:sample.read` 或 `shiku:sample.export`。项目管理员可复用预设模板，实例化后的角色由各组织独立维护。

首版支持两级授权范围。组织级授权覆盖该组织在此应用下的范围。范围级授权只覆盖一个应用定义的范围，例如石库的一个库区，其他项目的一间实验室或一个工作区。项目后端负责维护范围与业务资源的归属，使用受限服务凭据同步范围登记和停用。管理后台根据登记范围发放角色。权限项声明适用的目标类型，组织级配置操作须具备组织级授权。单条记录的所有权、共享关系和状态条件由项目后端在资源归属已确认后执行。

项目接入时提交应用键、范围类型、权限项和角色模板。以下是石库导出能力的清单片段：

```yaml
application: shiku
version: 1
scopeTypes: [workspace]
permissions:
  - key: "shiku:sample.read"
    targetTypes: [workspace]
  - key: "shiku:sample.export"
    targetTypes: [workspace]
roleTemplates:
  - key: exporter
    permissions: ["shiku:sample.read", "shiku:sample.export"]
```

清单升级保持已有权限键的含义。能力口径发生变化时发布新键，由组织显式迁移授权。IAM 在同一数据库快照内按顺序检查以下条件。

1. 主体有效，组织及组织成员关系有效，应用已经在该组织启用。
2. 目标范围有效并且归属于该组织和应用，请求权限项允许用于该目标类型。
3. 存在未撤销、未过期的有效角色绑定，角色包含所请求的权限，绑定覆盖该目标。多条有效绑定取允许权限的并集。缺少匹配绑定时默认拒绝。

| 管理角色 | 管理权限 |
| --- | --- |
| 平台管理员 | 注册应用和 OAuth 客户端、开通组织、初始化管理授权、处理账号和密钥事件。业务数据访问仍须获得相应业务授权。 |
| 应用维护者 | 发布本应用权限清单和模板。新增权限和模板版本由组织显式采用，已分配角色的权限集保持原版本。 |
| 组织管理员 | 管理本组织成员，在获准的应用和范围内分配或撤销白名单中的角色版本。管理授权单独授予，具备常规业务角色分配权的人员无权扩大授权白名单。 |

角色权限集按版本保存。创建新版本后，现有绑定继续指向原版本，迁移绑定按新授权重新校验分配权限并记录审计。管理端在数据库事务内校验组织、应用、范围与可授予角色约束，防止并发撤销和授权使权限重新扩大。停用组织成员时，在同一事务撤销该成员在此组织的授权与管理委派，恢复成员资格后重新分配。永久注销的业务范围保留归档记录，范围 ID 只使用一次。

## 四、数据与接口

### 核心实体

| 实体 | 关键字段或约束 |
| --- | --- |
| `principals`、`identity_links` | 主体类型为人或服务。`(issuer, subject)` 唯一，关联稳定的 `principal_id`。 |
| `applications`、`oauth_clients` | 应用键唯一。客户端记录环境、issuer、client ID、用途、API 受众以及授权查询责任域。 |
| `organizations`、`memberships`、`organization_apps` | 组织成员以 `(org_id, principal_id)` 唯一标识。应用按 `(org_id, app_id)` 开通。 |
| `application_scopes` | `(org_id, app_id, scope_type, scope_ref)` 唯一，范围 ID 使用业务系统提供的稳定标识。 |
| `permissions`、`role_versions`、`role_permissions` | 权限键在应用内唯一。角色版本归属于组织和应用。权限项与角色版本的关联跨表约束保持同一应用。 |
| `role_bindings`、`admin_delegations` | 业务角色绑定包含主体、角色版本、组织、应用、范围、有效期和授予者。管理委派独立存储，约束可授角色版本和范围。 |
| `audit_events`、`outbox_events` | 授权及成员变更与审计在同一事务写入。待同步至 IdP 的变更进入事务发件箱，异步重试、失败告警。 |

角色绑定通过复合外键约束成员、组织应用、角色版本和范围的一致性。组织级绑定使用专门的范围类型，范围级绑定引用实际登记范围。按 `(org_id, app_id, principal_id)` 索引有效授权。撤销时记录时间和操作者，授权历史可追踪。

### 服务端授权查询

项目后端完成用户会话或令牌校验后，以自己的 Client Credentials Access Token 调用 `POST /v1/authorization/check`。该令牌的受众为 `maggot-authz-api`，具备 `authz.check` scope，并在 IAM 中登记为特定应用、可服务组织的查询方。`subject` 取自已验证身份，`orgId` 和 `target` 取自服务端验证过的组织上下文和资源记录。IAM 检查调用方责任域后使用其登记的应用上下文计算决策，调用方无权通过请求体切换应用。终端用户的令牌只在业务 API 使用。

```json
{
  "subject": {
    "issuer": "https://login.example.org/realms/main",
    "subject": "issuer-assigned-user-id"
  },
  "orgId": "org_01",
  "permission": "shiku:sample.export",
  "target": { "type": "workspace", "id": "workspace_42" }
}
```

```json
{
  "allowed": false,
  "decisionId": "dec_01"
}
```

`200` 返回正常决策，包括权限拒绝。`400` 表示请求格式无效，`401` 表示调用方认证失败，`403` 表示查询方越权，`503` 表示暂时无法完成决策。业务端将用户认证失败映射为 `401`，无权执行映射为 `403`，授权服务不可用映射为 `503` 并中止操作。对需隐藏存在性的资源，业务端可统一返回 `404`。审计通过 `decisionId` 与请求追踪关联，业务响应仅返回业务所需信息。

`POST /v1/authorization/batch-check` 在同一组织和同一主体下批量判断多个权限或范围，并限制批量大小。列表先在项目数据库按组织和经校验的范围过滤。跨多个范围的列表结合候选范围的批量检查，过滤后再形成用户可见的分页与计数。单条读取、下载和导出同样进行独立鉴权。

管理 API 提供组织成员邀请和停用、应用启停、范围登记、角色版本、授权发放与撤销、审计查询。管理操作使用专用 OAuth 客户端、受众与服务端权限校验。重复提交授权操作支持幂等键，相同键和不同请求体返回冲突。管理后台提供按主体查看授权来源、范围、有效期和变更历史的界面，并支持批量撤销或停用。

## 五、石库接入示例

以下以石库是带后端的 Web 应用、样本和库区是业务资源为设计假设。实际接入时，将示例权限和范围替换为石库当前的业务模型。

| 角色 | 权限示例 | 授权位置 |
| --- | --- | --- |
| 查看者 | `shiku:sample.read` | 单库区或整个组织的石库 |
| 编辑者 | `shiku:sample.read`、`shiku:sample.write` | 单库区或整个组织的石库 |
| 导出员 | `shiku:sample.read`、`shiku:sample.export` | 单库区或整个组织的石库 |

例如，用户拥有甲库区的编辑者和乙库区的查看者，能编辑甲库区、浏览乙库区。调用乙库区的导出接口时，石库后端根据样本记录读取所属组织和库区，再查询 `shiku:sample.export`，IAM 因缺少相应授权而拒绝。另一个项目可在同一登录会话下使用自己的角色和权限，如 `reports:dashboard.read`。用户仍需获得该项目的授权。

若石库已有账号和角色，先清点账号、组织、角色及历史归属，验证旧账号与 IAM 主体的对应关系，再关联稳定主体 ID。导入有明确映射的角色，核对每类用户的权限差异，处理歧义后切换。石库业务记录继续使用现有主键并通过映射关联身份。

## 六、安全与运行约定

- **权限撤销。** 首版授权请求读取 PostgreSQL 主库，对允许结果禁用跨请求缓存。撤销角色、停用成员或停用应用的事务提交后，新发起的授权检查读取到变更。已通过检查且正在执行的业务请求按项目事务边界处理，敏感操作在执行前再次检查权限，业务状态和资源归属在项目事务内校验。
- **账号停用与同步。** 统一从 IAM 发起账号停用，先提交 IAM 主体状态和审计，再经发件箱同步 Keycloak 账号停用与会话注销。同步失败告警并重试。IAM 状态一经提交即阻断后续业务授权。重新启用和停用同步按主体版本串行处理，防止较旧事件覆盖当前状态。
- **令牌和会话。** Access Token 初始有效期设为 5 分钟。Web 应用在后端轮换并保存 Refresh Token，同一会话的刷新串行化。应用退出销毁本地会话。全局退出按 OIDC 通知清理各应用会话，已签发的 JWT 受有效期约束。应用配置、凭据与签名密钥纳入密钥管理，轮换签名密钥时保留旧验证公钥直至有效令牌过期。 [OAuth 2.0 安全最佳实践 RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) · [Keycloak 会话与令牌配置](https://www.keycloak.org/docs/latest/server_admin/)
- **审计。** 记录应用配置变更、角色和成员生命周期、管理操作拒绝，以及导出等敏感业务操作。记录操作者、组织、应用、目标、时间和请求 ID。敏感业务操作由实际执行的项目记录并关联 `decisionId`，日志排除令牌、密钥和完整业务内容。
- **可用性。** Keycloak 与 IAM 分别配置就绪检查、数据库备份和恢复演练。IAM 监控授权延迟、错误率、配置和账号同步积压。IAM 或数据库故障时，授权检查返回服务不可用。Keycloak 暂时不可用时，已签发且可用本地 JWKS 验证的令牌可继续使用至过期，登录和刷新依赖 Keycloak 恢复。

## 七、首版交付与验收

1. **打通身份接入。** 配置 Keycloak、OIDC 客户端与 API 受众，跑通石库和一个最小第二项目的 SSO。验证跨应用令牌拒绝、单应用退出和全局退出、管理 MFA，以及服务账号隔离。
2. **打通授权管理。** 实现组织、应用、成员、角色版本、范围、授权查询和审计。验证跨组织、跨应用、跨库区默认拒绝，角色可过期或撤销，成员停用后新请求被拒绝，受委派管理员无法超范围授予角色。
3. **完成石库联调。** 保护读取、编辑、列表和导出。验证更改请求中的组织或库区不能跨界，角色撤销后列表、下载与写入遵循新权限，授权服务不可用时敏感操作中止。通过第二个项目验证可使用相同接口独立注册权限和角色，接入过程仅需项目适配及配置。
