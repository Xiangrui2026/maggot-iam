# Maggot IAM 账号与属性授权设计

Maggot IAM 集中管理账号和授权规则。石库和其他项目共享登录身份，每个项目独立定义功能权限和用于鉴权的属性。新项目只需要登记应用、功能权限、鉴权客户端、属性和规则。

## 授权如何判定

| 输入 | 权威来源 | 石库示例 |
| --- | --- | --- |
| 主体身份 | 业务后端从经过验证的会话取得 `(iss, sub)` | 登录用户或项目服务账号 |
| 主体属性 | IAM 管理后台，按应用和稳定主体 ID 保存 | `clearance=3`，或 `collections=["organic","physical"]` |
| 资源属性 | 业务后端从自身数据库取得，随鉴权请求提交 | `published=true`，或 `sensitivity="internal"` |
| 权限与资源类型 | 应用清单登记，权限键用应用前缀限定 | `shiku:sample.read` 与 `workspace` |

IAM 先核对服务令牌受众、调用方、服务账号身份和所属应用。主体停用、权限键未登记、资源类型不匹配或资源已封存时拒绝。每条启用规则的所有条件都必须满足，同一权限匹配任一启用规则即可允许，缺少匹配规则时默认拒绝。平台管理员对所有应用自动满足规则中的主体属性条件，仍需通过调用方边界、资源条件和启用规则校验。 [NIST 属性访问控制指南](https://csrc.nist.gov/pubs/sp/800/162/upd2/final)

主体属性与个人资料独立保存。用户修改昵称、邮箱或头像时不会改变权限。项目服务必须自行核实发起请求的用户与资源，禁止将浏览器提交的主体或资源属性原样转发。权限判定在一个 SQL 语句的快照内完成，单次批量支持 50 项。配置变更提交后，新请求使用最新规则。

## 配置石库示例

先登记 `shiku` 及其功能 `shiku:sample.read`，目标类型为 `workspace`。权限清单使用既有 `publish_manifest`，`roleTemplates` 可省略。后台可填写表单，服务端可发送相同的管理命令。

| 操作 | 示例 |
| --- | --- |
| 定义管理员可分配的主体属性 | `{"operation":"put_attribute","appId":"shiku","source":"subject","key":"clearance","valueType":"number"}` |
| 定义项目后端可提交的资源属性 | `{"operation":"put_attribute","appId":"shiku","source":"resource","key":"published","valueType":"boolean"}` |
| 为用户赋值 | `{"operation":"put_subject_attribute","appId":"shiku","principalId":"替换为主体 UUID","key":"clearance","value":3}` |
| 撤销属性值 | 同一个 `put_subject_attribute`，将 `value` 设为 `null`。 |
| 停用规则 | `{"operation":"set_policy_enabled","appId":"shiku","key":"read-published","enabled":false}` |

```json
{
  "operation": "put_policy",
  "appId": "shiku",
  "key": "read-published",
  "permission": "shiku:sample.read",
  "enabled": true,
  "conditions": [
    {"source": "subject", "key": "clearance", "op": "gte", "value": 3},
    {"source": "resource", "key": "published", "op": "eq", "value": true}
  ]
}
```

| 属性值类型 | 可用条件 |
| --- | --- |
| `string` | `exists`、`eq` |
| `boolean` | `exists`、`eq` |
| `number` | `exists`、`eq`、`gte`、`lte` |
| `string_set` | `exists`、`contains`，后者检查集合里是否包含指定字符串。 |

`exists` 省略 `value`。规则每条支持 1–16 个条件，属性不存在或类型不匹配时对应条件失败。属性类型一经定义固定，改类型需要新属性键。应用级操作可以声明 `application` 为目标类型，请求发送 `{"type":"application"}`。

## API 兼容与迁移

- `POST /v1/authorization/check` 保留 `subject`、`permission`、`target` 和 `{allowed, decisionId}`。ABAC 模式下 `orgId` 可省略，可加 `resourceAttributes`。
- `POST /v1/authorization/batch-check` 保持输入顺序。每个 `checks` 项可单独携带 `resourceAttributes`。
- `POST /v1/authorization/check-subject-attribute` 接收 `{subject:{issuer,subject},key}`。已登记的 ABAC 鉴权客户端可检查所属应用的布尔主体属性。仅启用的用户主体被明确赋值为 JSON `true` 时返回 `allowed:true`，平台管理员也适用这项检查。
- `POST /v1/authorization/subject-avatar` 接收 `{subject:{issuer,subject}}`，要求已登记的 ABAC 鉴权客户端及单独的 `authz.avatar.read` 令牌 scope。应用后端从当前已验证会话取得主体。返回该用户头像 PNG 或 `204`。
- `PUT /v1/authorization/scopes` 继续支持 `scope` 和 `archived`。应用可用它永久封存资源 ID。普通资源可直接由可信业务端提供，无需逐条预登记。
- 既有的组织数据及授权接口保留用于兼容。已经开通的客户端继续执行原来的规则。迁移前按旧权限建立 ABAC 规则并对照验证，再用 `put_query_client` 省略 `organizations`，为该客户端切换到 ABAC。可以先用独立客户端做并行验证。迁移过程不会跨组织自动合并历史授权。

## 个人账号与安全设置

普通用户可只用用户名和密码注册。姓名、邮箱、昵称和简介允许留空。完成注册后可以上传自己的头像，或恢复默认头像。头像仅本人会话可读取，服务端验证文件格式和尺寸、裁剪并重新编码为 PNG。资料和头像写入均检查会话和 CSRF。

Keycloak 处理更改邮箱、密码以及添加和管理验证器。普通用户无需预先绑定 TOTP。已经绑定的用户在下一次从头登录时输入验证码。管理员访问 IAM 管理后台时重新检查 Keycloak 签发的认证强度。
