# PingWAF REST API 参考（关键章节中文镜像）

> **本文是英文 [`docs/api.md`](../api.md) 的同步镜像，只覆盖关键章节，不是全文翻译。**
> 两处不一致时，**以英文版为准**。章节标题保留英文原文，便于对照；小节内的
> 「详见」链接指向英文原文对应锚点。
>
> 注意：文中「证书链接幂等」「`cpu_source`」「`process_rss_bytes`」
> 「`site_hosts` 告警」以及响应替换的
> `br`/`zstd` 支持属于 **Unreleased**（见 [`CHANGELOG.md`](../../CHANGELOG.md)）
> 行为；英文版现已同步这些变更，本镜像与之保持一致。
>
> 所有端点的基址：`https://<host>:9080/api/v1`。

## Certificates（证书）

### Certificate `relation`

每个证书响应都带 `relation` 字段，说明该行数据从何而来：

| 取值 | 含义 |
|-------|---------|
| `owner` | 该站点拥有证书行（`site_certificates.site_id` 是本站点）。 |
| `linked` | 证书由另一站点拥有，通过 link 行共享给本站点。 |
| `available` | 仅由 [GET /sites/{site_id}/certificates/available](../api.md#get-sitessite_idcertificatesavailable) 返回：证书属于调用方可读的另一站点，且尚未与本站点建立链接。 |

`site_certificates.site_id` 始终是**属主**——它决定配置版本的作用域、备份/恢复
分层与 ACME 记账；link 只是允许另一站点使用该证书的授权。
详见：[Certificate `relation`](../api.md#certificate-relation)。

### Certificate sharing

一张证书可以服务多个站点：一张泛域名或多 SAN 证书，多个边缘节点。属主记录在
`site_certificates.site_id`，可以为 **null**——不带站点上传的证书在挂载之前处于
[未绑定](#unbound-certificates)状态；`site_certificate_links` 表记录哪些站点可以
使用它。详见：[Certificate sharing](../api.md#certificate-sharing)。

### POST /sites/{site_id}/certificate-links

把其他站点的证书共享给本站点。要求对本站点有**写权限**，且对属主站点有**读权限**
（共享等于授予使用他人证书的权利）。

**请求：**
```json
{ "certificate_id": "uuid" }
```

**响应（201）：** 证书对象，`relation: "linked"`，带完整装饰
（`bound_sites`/`bound_count`/`warnings`，口径见下文
[Unbound certificates](#unbound-certificates)），并**立即推送该站点的 agent
配置**——共享的 PEM 需要进入该站点的数据面配置。

**幂等语义（Unreleased，旧版本重复绑定返回 409）：** 同一证书已链接到本站点时
再调用，返回与
[`POST /certificates/{id}/bindings`](../api.md#post-certificatescert_idbindings)
相同的 **200**，响应体是同一份带装饰的证书对象。目标状态已达成即视为成功，
重试不再报冲突。

**错误：**

| 状态 | 场景 |
|--------|------|
| `404` | 证书不存在（`certificate {id} not found`），或调用方无法读取属主站点。 |
| `409` | 证书已由本站点**拥有**（`certificate already belongs to this site`）——属主是真实的冲突，站点对自己拥有的证书不需要也无法再建立共享授权。 |

详见：[POST /sites/{site_id}/certificate-links](../api.md#post-sitessite_idcertificate-links)。

### DELETE /sites/{site_id}/certificate-links/{cert_id}

移除一条证书链接。要求对该站点有写权限。

**响应：** `204`。

**错误：**

| 状态 | 场景 |
|--------|------|
| `409` | 证书是该站点当前的 TLS 证书（`certificate is the site's current TLS certificate; clear or replace it first`）——直接解除链接会静默丢掉 TLS，需先在 [PUT /sites/{site_id}/ssl-settings](../api.md#put-sitessite_idssl-settings) 中清除（`clear_certificate: true`）或更换选择。 |
| `404` | 该站点没有这条链接（`certificate link {cert_id} not found`）。 |

详见：[DELETE /sites/{site_id}/certificate-links/{cert_id}](../api.md#delete-sitessite_idcertificate-linkscert_id)。

### Certificate `warnings`

每个返回证书的响应（创建/更新响应，以及列表/详情读取）都可能携带 `warnings`
数组：

```json
"warnings": ["certificate domain api.other.com is not served by this site"]
```

条目列出证书的**属主站点**不服务的主机名（来自 `domain`，逗号分隔列表）：即既不
匹配站点 `domain` 也不匹配 `alternate_domains` 的主机名（通配符双向都只覆盖一层
标签，不区分大小写）。

**仅提示，不阻断任何操作。** 命名了站点不服务的主机名的证书仍然会保存，仍然返回
`200`/`201`：先上传证书再补域名、或站点经由其他边缘服务该域名，都是合法工作流。
空数组表示「已检查，无异常」。
详见：[Certificate `warnings`](../api.md#certificate-warnings)。

### Unbound certificates

每个证书响应都带 `site_id`（可空）、`bound_sites` 与 `bound_count`：

```json
{
  "id": "uuid",
  "site_id": null,
  "bound_sites": [{"id": "uuid", "domain": "a.example.com"}],
  "bound_count": 1,
  "domain": "example.com"
}
```

**`bound_count` 口径：** `bound_sites` 列出通过**共享绑定**（`site_certificate_links`
行）可以使用该证书的每个站点（id + domain，控制台无需二次请求即可渲染）；
`bound_count` 就是该列表的长度。两者**只**由链接行推导——**属主站点不计入**，
属主单独由 `site_id` 表达。站点 A 拥有、共享给 B 和 C 的证书报告
`site_id: A`、`bound_sites: [B, C]`、`bound_count: 2`。

不带站点上传的证书是**未绑定**状态：`site_id` 为 `null`、`bound_sites` 为空、
`bound_count` 为 `0`——字段始终存在，因此「已检查、无绑定」与「字段缺失」可区分；
其 `status` 跟随自身有效期，因为没有边缘节点服务它，也就没有边缘上报来修正状态。

未绑定行的限制：

- **不能用 ACME。** 签发与续期在边缘运行，由承载证书的站点配置驱动。不带站点的
  `POST /certificates` 对 ACME 请求返回 `400`；
  `POST /certificates/{cert_id}/renew` 在绑定之前返回 `400`。
- **不能用 `activate: true`。** 开启 HTTPS 是站点级设置，创建调用返回 `400`。
  先上传、绑定，再按站点开启。
- **删除是直接的 `204`**——没有站点在用它，见
  [DELETE /certificates/{cert_id}](#delete-certificatescert_id)。

详见：[Unbound certificates](../api.md#unbound-certificates)。

### POST /certificates

**不带站点**上传证书（仅管理员）。请求提交 PEM 证书和私钥。服务端从叶证书的 DNS SAN 提取域名，证书至少需要有一条 DNS SAN。

```json
{
  "cert_pem": "-----BEGIN CERTIFICATE-----\n...",
  "key_pem": "-----BEGIN PRIVATE KEY-----\n..."
}
```

**响应（201）：** 保存后的未绑定证书——`site_id: null`、空 `warnings`
数组（覆盖率是对站点主机名度量的，尚未绑定）。之后用
[`POST /certificates/{cert_id}/bindings`](../api.md#post-certificatescert_idbindings)
挂载站点。未绑定证书可以在投入使用前替换 PEM，域名会随证书更新。
详见：[POST /certificates](../api.md#post-certificates)。

### Hurricane Electric DNS-01

签发或续期关联站点的证书时，将 `acme_challenge_type` 设为 `dns-01`，
`acme_dns_provider` 设为 `he`，并提供下列 `acme_dns_config`。

```json
{"username":"user@example.com","password":"$ENV:HE_Password"}
```

请使用专用的 dns.he.net 账户。签发进程从自身环境读取 `HE_Password`。
直接提交的登录密码会以明文存入数据库，可能出现在 API 响应和备份中，
并随配置发送给签发 agent。启用双重验证（2FA）的账户无法使用此表单登录。
该提供商依赖管理页面的 HTML 结构，仅提供尽力支持。

### POST /certificates/{cert_id}/bindings

授予一个站点使用该证书的权利（`{"site_id": "uuid"}`）——这正是把 PEM 放入该站点
数据面配置的动作。该授权与站点侧
[certificate link](../api.md#post-sitessite_idcertificate-links) 创建的是同一行
`site_certificate_links`；提供证书优先的形式，是为了让「先上传、后绑定」的工作流
可用，也让多 SAN 证书能在一处绑定多个站点。

**响应（200）：** 重新计算绑定后的证书。幂等：重复绑定同一站点返回相同的 `200`，
不报冲突。

**错误：**

| 状态 | 场景 |
|--------|------|
| `400` | 证书不覆盖站点的主机名：`certificate {id} (issued for {domain}) does not cover site hostname(s) …` 列出证书无法校验的**站点**主机名——绑定一张覆盖不了的证书会让站点陷入无从察觉的 TLS 错误。证书覆盖了站点之外的主机名*不是*错误（与上传路径相同的提示性 warning），多 SAN 证书因此可以绑定到它覆盖的每个站点。 |
| `404` | 证书或站点不存在、调用方对该站点无写权限，或——对他人拥有的证书——对属主站点无读权限。 |
| `409` | 该站点已拥有该证书（`certificate already belongs to this site`）。 |

详见：[POST /certificates/{cert_id}/bindings](../api.md#post-certificatescert_idbindings)。

### DELETE /certificates/{cert_id}/bindings/{site_id}

移除一个站点的授权；证书本身保留。该站点回退到自身 SSL 设置提供的内容——当它
只依赖这条链接时就是「没有」——变更会立即推送到它的 agent。

**响应：** `204`。

**错误：**

| 状态 | 场景 |
|--------|------|
| `409` | 证书是该站点当前的 TLS 选择（`certificate is the site's current TLS certificate; clear or replace it first`）——先清除或更换选择。 |
| `404` | 该站点没有这条绑定（`certificate {id} is not bound to site {site_id}`）。 |

详见：[DELETE /certificates/{cert_id}/bindings/{site_id}](../api.md#delete-certificatescert_idbindingssite_id)。

### DELETE /certificates/{cert_id}

跨站点删除证书。两个阻塞条件，按此顺序，均为 `409`：

1. 仍有站点在 SSL 设置中**选择**它
   （`certificate is selected by site(s) …; clear or replace it there first`）；
2. 仍有**绑定**把它授予站点
   （`certificate is bound to site(s) …; unbind it there first`）——该站点的
   数据面配置携带这份 PEM，删除会让它的 TLS 下线。

未绑定证书（无属主、无绑定）直接以 `204` 删除。
详见：[DELETE /certificates/{cert_id}](../api.md#delete-certificatescert_id)。

### GET /certificates/{cert_id}/usage

一个证书由谁拥有、共享与使用——控制台的绑定、解绑、删除对话框在展示操作之前
会先取这个答案，让 `409` 得到解释（或被预防），而不是点击之后才出现。仅管理员。

**响应（200）：**
```json
{
  "owner": { "id": "uuid", "domain": "a.example.com" },
  "linked_sites": [
    { "id": "uuid", "domain": "b.example.com", "selected": true }
  ],
  "serving_sites": [ { "id": "uuid", "domain": "b.example.com" } ]
}
```

| 字段 | 含义 |
|-------|---------|
| `owner` | 拥有证书行的站点（`site_certificates.site_id`），证书[未绑定](#unbound-certificates)时为 `null`。把证书绑定到该站点会得到 `409 certificate already belongs to this site`。 |
| `linked_sites` | 与证书**共享**的每个站点——即 [DELETE /certificates/{cert_id}/bindings/{site_id}](../api.md#delete-certificatescert_idbindingssite_id) 移除的 `site_certificate_links` 授权行。当站点的当前 TLS 选择（`site_ssl.certificate_id`）是该证书时 `selected` 为 `true`——这正是解绑该站点返回 `409` 的条件。 |
| `serving_sites` | SSL 设置当前选择了该证书的站点（`site_ssl.certificate_id`）——第一个[删除](../api.md#delete-certificatescert_id)阻塞条件。由 `site_ssl` 推导，**不是**链接表：站点可以在没有任何授权行的情况下选择自己的证书，因此站点可能出现在这里而不在 `linked_sites` 里。 |

两个站点列表均按域名排序（id 兜底），相同请求产出相同输出。无论涉及多少站点，
答案固定由四次查询组装。未知证书 id 返回 `404`。

**建议操作顺序**（控制台引导的同一序列）：先在每个 serving 站点的 SSL 页清除或
更换选择（[PUT /sites/{site_id}/ssl-settings](../api.md#put-sitessite_idssl-settings)
带 `clear_certificate: true` 或另一 `certificate_id`），解绑剩余授权，再删除证书
——先切换/清除，再解绑，最后删除。
[GET /certificates/{cert_id}/usage](../api.md#get-certificatescert_idusage) 会在
开始前告诉你每个站点处于哪个桶里。
详见：[GET /certificates/{cert_id}/usage](../api.md#get-certificatescert_idusage)。

## Site Upstream Pools（上游池）

### GET /sites/{site_id}/upstream-pools

列出站点源站池，默认池在前。每个池：

```json
{
  "id": "uuid",
  "site_id": "uuid",
  "name": "default",
  "lb_algorithm": "round_robin",
  "sni": null,
  "verify_cert": null,
  "address_family": "auto",
  "is_default": true,
  "created_at": "2024-01-01T00:00:00Z",
  "upstreams": []
}
```

`address_family` —— agent 解析该池源站域名时允许的地址族：

| 取值 | 含义 |
|---|---|
| `auto`（默认） | 优先 IPv4，仅当主机没有 A 记录时回退 IPv6；IP 字面量源站忽略此设置 |
| `ipv4` | 固定 IPv4 |
| `ipv6` | 固定 IPv6 |

它是生成 agent 配置中旧布尔开关 `ipv4_only` 的三值替代（旧开关在配置中仍被接受
并由构建器保持同步；两者同时存在时 `address_family` 胜出）。池 API 本身只接受
`address_family`。创建与更新共用同一套三值校验——空值或未知值返回 `400`，而不是
当作「未设置」。

`upstreams` 是内联的成员数组：每个池的源站节点直接嵌入池对象，控制台渲染池成员
无需对每个池发起第二次请求。它也是删除前排查需要排空成员的方式——池内仍有源站
节点时，删除被 `409` 拒绝。

`sni: "$host"` 的补充：SNI 跟随每个请求的客户端 `Host`（去端口、小写；路由的
[upstream_host 覆盖](../api.md#upstream-host-override-upstream_host)优先生效）。
无法作为 TLS 名称的 `Host`（IP 字面量、缺失或格式非法）解析为**空 SNI**；不属于
站点域名集合（`domain` + `alternate_domains`）的 `Host` 仍会使用，但数据面会记录
warn 日志（见 [CHANGELOG Unreleased](../../CHANGELOG.md) 的 `site_hosts` 条目）。
**透明上游的行为变更：** 透明池（`discovery = "transparent"`——无静态节点，直接
转发到请求自身的目标）现在与静态池走同一 SNI 解析路径；此前它会把原始 `Host`
原样作为 SNI 发送（IP 字面量照发、大小写不变）。变更后 IP 字面量 `Host` 解析为
**空 SNI**，域名发送前会转小写：若客户端**以 IP 访问**经 TLS 透明池的源站，而源站
按 SNI 选择证书且没有默认证书，原先能完成的握手现在会失败——此类源站应改用域名访问。
详见：[GET /sites/{site_id}/upstream-pools](../api.md#get-sitessite_idupstream-pools)。

## IP Groups（IP 组）

> 英文原文见 [`docs/api.md`](../api.md#ip-groups)。

命名 IP 网段集合，可以是全局（`is_global`，对所有站点生效）或按站点关联。每个组带
`action`（`block` / `allow`），并可通过 `source_url` + `sync_interval_minutes` 订阅外部
列表（`null` 表示仅手动同步）。

`subscription_kind` 区分两类订阅：`builtin` 是控制面自带的静态快照（Google、Yandex、
DuckDuckGo、Cloudflare 的验证器/CDN 网段，首次启动时播种），`url` 通过 HTTP 拉取纯文本
或 CIDR 列表。两者都由每日后台任务刷新（`subscription_enabled: false` 可关闭），
`last_synced_at` / `last_sync_error` 报告上次结果；同步时无法解析为 IP/CIDR 的行会被跳过
而不是写入。组的网段变化会立即推送给把它用于访问规则、路由门控、Bot 验证、代理信任或
表达式的站点。

`IpGroup.group_key` 是服务端生成的只读标识，**重命名组不会改变它**。迁移 000114 为已有组
回填 key，并把该列设为必填、加唯一索引。

自定义 WAF 表达式、限速的过滤与例外表达式、缓存规则的匹配表达式都可以引用它：

```text
ip.src in ip.src.group("trusted_networks-123456781234")
ip.src not in ip.src.group("blocked_ranges-abcdef123456")
```

`ip.src.group(...)` 只能出现在 `in` / `not in` 的右侧、左侧必须是 `ip.src`；只有**启用**
的全局组或已关联到规则所在站点的启用组可用。组成员在 agent 编译规则时解析（没有每请求
查表）。组自身的 `action` 不决定规则的动作。

规则 API 在保存时拒绝引用缺失、禁用、超出作用域或内容非法的组。要删除、禁用某个组或把它
从站点解绑，必须先移除所有表达式引用，否则返回 `400`。若无效配置仍到达 agent，agent 会
记录编译错误并跳过**整条规则**（被跳过的拦截规则不再提供防护）；组未解析时 `not in` 永不
匹配，因此缺失的组不会放大放行范围。使用该语法前请先把所有受影响的 agent 升级到首个包含
该特性的版本：0.33.14 及更早的 agent 无法解析，会跳过该规则。

订阅拉取拒绝访问非公网地址（禁止重定向、对初始主机做完整 IP 黑名单校验、每次同步前再次
校验），详见：[IP Groups](../api.md#ip-groups)。

**权限：**读操作所有角色可用；变更类端点（`POST/PUT/DELETE /ip-groups`、
`PUT /ip-groups/{group_id}/sites`、`POST /ip-groups/{group_id}/sync`）需要写权限
（`admin`），viewer / auditor 返回 `403`。

### GET /sites/{site_id}/ip-groups

返回该站点可用的启用组，元素含 `name`、`group_key`、`is_global`。需要对该站点有读权限。
控制台的「命名 IP 组」插入器用它填充下拉框。

### GET /ip-groups

分页列出 IP 组，每项带 `site_count`。查询参数：`page`、`page_size`、`action`
（`block` / `allow`）、`is_global`、`enabled`。

```json
{
  "items": [
    {
      "id": "uuid",
      "name": "Cloudflare",
      "group_key": "cloudflare-123456781234",
      "ip_ranges": ["173.245.48.0/20"],
      "action": "block",
      "is_global": true,
      "subscription_kind": "builtin",
      "enabled": false,
      "site_count": 0
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 50
}
```

### POST /ip-groups

创建组（最多 250000 条网段），需要 `admin`。`ip_ranges` 每项会去空格、去重，且必须是合法
IP 或 CIDR（如 `203.0.113.7`、`198.51.100.0/24`）；`10.0.0.0/33`、`2001:db8::/129` 等
返回 `400` 并指明出错的值。`PUT /ip-groups/{group_id}` 使用同一套校验。

```json
{
  "name": "Office allowlist",
  "ip_ranges": ["203.0.113.7", "198.51.100.0/24"],
  "action": "allow",
  "is_global": false,
  "enabled": true
}
```

### GET /ip-groups/{group_id}

读取单个组（含 `site_count`）。

### PUT /ip-groups/{group_id}

更新组，字段均可选，需要 `admin`。重命名不会改变 `group_key`。省略 `ip_ranges` 时保留已存网段——控制台对订阅组正是这样处理的，其网段由同步调度器维护。

### DELETE /ip-groups/{group_id}

删除组，需要 `admin`。仍被表达式引用时返回 `400`（需先移除引用）；仍被路由门控引用时同样
被拒绝。

### GET /ip-groups/{group_id}/sites

列出按站点组的关联站点。

### PUT /ip-groups/{group_id}/sites

替换按站点组的关联站点；全局组返回 `400`；需要 `admin`。

```json
{ "site_ids": ["uuid"] }
```

### POST /ip-groups/{group_id}/sync

立即从 `source_url` 同步，需要 `admin`。成功时拉取到的网段替换已存值；失败时保留旧值、把
错误写入 `last_sync_error`，接口返回 `502`。来源返回超过 250000 条网段时同样按失败处理，
保证同步写入的组仍可编辑。

```json
{ "id": "uuid", "synced_at": "2024-01-01T12:00:00Z", "ip_count": 15 }
```

## Tunnels（隧道）

> 英文原文见 [`docs/api.md`](../api.md#tunnels)。

隧道让内网服务在不开放任何入站端口的情况下经数据面提供访问。连接器
（`pingwaf-tunnel`）主动连接控制面与边缘入口；边缘终止公网侧并通过回环桥接
转发，WAF、限流、缓存、日志与回源 TLS 等链路完全不变。

一个隧道有三个**相互独立**的状态，控制台分别展示：

| 字段 | 含义 |
| --- | --- |
| `paired` | 已有凭据，连接器**可以**连接 |
| `enabled` | 部署级开关打开且该隧道未被禁用 |
| `connector_online` | 连接器当前持有控制流 |

`targets` 是**推导值**：绑定到该隧道的源站池的节点地址去重后的集合；`sessions`
是当前持有会话的边缘节点（每个边缘一条）。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/tunnels` | 列表（`search` / `status` / 分页） |
| POST | `/tunnels` | 创建并返回**一次性**配对令牌与安装命令（需写权限） |
| GET | `/tunnels/{id}` | 单个隧道 |
| PATCH | `/tunnels/{id}` | 改名/描述/启停（`status` 仅 `active`/`disabled`） |
| DELETE | `/tunnels/{id}` | 删除；仍被源站池引用时返回 `409`，需 `?force=true` 才会清空绑定（池回退为直连源站） |
| POST | `/tunnels/{id}/pairing` | 重新配对（轮换凭据并断开当前连接器） |
| POST | `/tunnels/{id}/revoke` | 吊销凭据，隧道回到 `pending` |
| GET | `/tunnels/{id}/sessions` | 各边缘会话明细 |
| GET/PUT | `/settings/tunnel` | 部署级限制（仅管理员） |

`pairing_token` **只返回一次**，服务端仅保存其 SHA-256；令牌通过 gRPC
`PairTunnel` 兑换（不走 REST），按来源地址限流，并按
`tunnel_settings.pairing_ttl_seconds` 过期。

兑换返回两类凭据：长期 **credential**（只用于连接器与控制面之间的控制流认证，
不会下发到边缘）与短期 **会话令牌**（连接器向边缘出示）。边缘用规则包中的公钥
校验其 Ed25519 签名，永远拿不到 credential 本身。

源站池绑定：`POST /sites/{site_id}/upstream-pools` 与
`PUT …/upstream-pools/{pool_id}` 接受 `tunnel_id`（UUID 或 `null`）。更新时
**缺省表示保持不变**，空字符串表示解除绑定；未知隧道 id 返回 `400`。

## System（系统观测）

### GET /system/nodes

一次请求的机队视图：控制面进程自身的计数器，加上每个已注册 agent 一行。是唯一
一次调用回答「整个机队负载如何」的端点。

**响应（200）：**

```json
{
  "control": {
    "process_cpu_percent": 12.5,
    "host_cpu_percent": 8.1,
    "cores": 4,
    "rss_bytes": 120258048,
    "rss_peak_bytes": 154140467,
    "requests": 980,
    "avg_elapsed_ms": 0.4084
  },
  "agents": [
    {
      "id": "uuid",
      "name": "edge-01",
      "status": "online",
      "cpu_percent": 23.4,
      "cpu_source": "probe",
      "memory_bytes": 1073741824,
      "process_rss_bytes": 268435456,
      "connections": 128,
      "rps": null,
      "sites": 1,
      "last_seen": "2024-01-01T12:00:00Z"
    }
  ],
  "boots": [
    {
      "booted_at": "2026-10-22T12:31:05Z",
      "reason": "unclean",
      "version": "0.29.3",
      "hostname": "waf-1",
      "previous_uptime_seconds": 12
    }
  ]
}
```

（数值仅为示例。）

**`control`** —— 服务本请求的进程：

| 字段 | 含义 |
|-------|---------|
| `process_cpu_percent` | 本进程占用的 CPU，单核百分比（可超过 100） |
| `host_cpu_percent` | 整机 CPU 使用率，百分比 |
| `cores` | 机器核心数 |
| `rss_bytes` / `rss_peak_bytes` | 进程当前 / 启动以来峰值 RSS，字节（OS 不暴露峰值时为 `0`） |
| `requests` | 性能分析归因到 `control` 模块的请求数（自启动累计） |
| `avg_elapsed_ms` | 归因到 control 的请求平均耗时，毫秒 |

`control` 的 CPU 数据与 `GET /system/metrics` 同源（探针采样，约 5 s 间隔），
**不是** agent 心跳计数器——心跳携带的是自启动以来的平均值，口径不同。

**`agents[]`** —— 每个已注册 agent 一行，按 `name` 排序（轮询时表格不重排）：

| 字段 | 含义 |
|-------|---------|
| `id` | Agent id |
| `name` | 显示名——清单按节点保留一个身份，即其 `hostname` |
| `status` | `online` / `offline` / `degraded`，最近一次上报 |
| `cpu_percent` | 节点 CPU 负载，百分比；`null` = 尚无读数 |
| `cpu_source` | `cpu_percent` 的来源（Unreleased 新增）：`probe` = agent 主机探针的 5 秒区间差分样本，跨 agent 版本可比；`heartbeat` = 无探针样本时回退到心跳值（注意：0.28.3 之前的心跳值是自启动以来的平均，口径不同）；`none` = 两个来源都没有读数 |
| `memory_bytes` | 节点内存使用，字节；`null` = 尚无样本 |
| `process_rss_bytes`（Unreleased 新增） | agent 进程自身的 RSS——即二进制自身的内存占用，区别于节点的 `memory_bytes`——单位字节；`null` = 从未上报（早于该字段的 agent 版本），不等于 0 |
| `connections` | 边缘进程当前处理的连接数；`null` = 从未上报（如指标上报被禁用） |
| `rps` | 边缘每秒处理请求数；**当前所有节点均为 `null`**——心跳携带计数器但控制面不保留每 agent 副本，字段暂无数据源，保留在契约中因为它是最常被问到的数字 |
| `sites` | 该 agent 服务的站点数：绑定 agent 为 `1`；`all` 范围 agent 为部署内全部站点；`selected` / 标签匹配 agent 按共享可见性计算——与配置推送一致 |
| `last_seen` | 最近一次心跳，服务器时间；`null` = 从未收到 |

控制面尚不知道的字段以 `null` 而非 `0` 表达：从未心跳过的节点报「0 %」会被误读
为空闲节点而不是未知节点。

**`boots[]`** —— 最近的控制面启动记录，新的在前（至多五条）。两行之间的间隔
就是上一个进程存活的时间。

| 字段 | 含义 |
|-------|---------|
| `booted_at` | 进程启动时间，服务器时间 |
| `reason` | `fresh`（无在案的前次启动）、`after_stop`（前一进程存活至少 60 s，符合计划内停止）、`unclean`（存活更短——前进程几乎肯定是被杀死而未正常关闭） |
| `version` | 该次启动时控制面的版本 |
| `hostname` | 启动所在机器 |
| `previous_uptime_seconds` | 前一进程存活秒数；首次启动为 `null`，两次启动间时钟回拨时亦为 `null` |

**读取须知（行为未变的既知口径）：**

- 心跳的 `cpu_usage_percent` 是**自启动以来的平均**；此处的 `cpu_percent` 优先取
  agent 最新的探针样本（约 5 s 区间测量），两次轮询之间可能有剧烈波动——新增的
  `cpu_source` 字段明确标出来源，不再需要猜。
- `agents.memory_bytes` 有一次语义漂移：**首次心跳之前**携带主机*总*内存（注册
  清单值），之后是探针样本中的*使用*内存。尚未修复——对首次轮询值据此解读。

```bash
curl -k -H "Authorization: Bearer $TOKEN" \
  "https://localhost:9080/api/v1/system/nodes"
```

详见：[GET /system/nodes](../api.md#get-systemnodes)。

## Sites：response_replace（响应体替换）

### Response body replacement (`response_replace`)

`response_replace`（JSON 对象或 `null`）重写站点响应体中的字符串。省略该键保留
已存储的策略不变；`null` 清除；`rules: []` 的策略同样视为已清除。文档结构：

```json
{
  "path": "^/status",
  "status_codes": [200],
  "rules": [
    { "pattern": "Google", "replacement": "PingWAF", "is_regex": false }
  ]
}
```

- `path` —— 请求路径必须匹配的正则；空表示所有路径。
- `status_codes` —— 替换适用的状态码；空表示全部。每项须在 100–599。
- `rules` —— 按顺序应用，至多 20 条。`pattern`（1–512 字节）默认按字面量匹配，
  `is_regex: true` 时按正则编译，`replacement` 支持 `$1` / `$name` 捕获引用；
  `replacement` 为 1–2048 字节。两侧都**不能包含单引号**（数据面规则语法以 `'`
  界定 pattern 与 replacement），且都不能为空。

违反约束在写入时以 `400` 拒绝——否则数据面构建不了的规则会拖垮整个站点的 agent
配置。策略最终成为生成 agent 配置中的站点级 `sub_filter` 插件实例。

**压缩编码支持（Unreleased 扩展）：** 插件理解 `gzip` / `x-gzip`、`deflate`
（zlib 封装；raw deflate 作为回退）以及 **`br`（brotli）** 与 **`zstd`**：解压 →
应用替换 → 用同一算法重压缩，保留 `Content-Encoding`。语义一致的限制：

- 解压后明文上限 **8 MiB**，超限按原始压缩字节透传；
- 解压失败、重压缩失败或**无任何命中**时，输出原始压缩字节（无命中时与源字节
  逐位一致，ETag 与完整性摘要仍然有效）；头部调整在响应被插件接管时统一进行
  （见下一条），因此即使正文回退为原始字节，头部也已按下方规则处理；
- 头部处理一致：删除 `Content-Length`、响应改为 chunked、强 `ETag` 弱化为
  `W/`、删除 `Content-MD5` 与 `Digest`、添加 `Vary: Accept-Encoding`；
- 多值编码（如 `gzip, br`）仍按不支持透传，不做替换。

详见：[Response body replacement (`response_replace`)](../api.md#response-body-replacement-response_replace)。

## Sites：trusted_header（自定义信任头）

站点 `PUT /sites/{site_id}` 的 `trusted_header` 指定解析客户端 IP 的请求头。
`x-forwarded-for` 为默认值，`cf-connecting-ip` / `x-real-ip` / `true-client-ip`
是控制台预设，**其他任意请求头名**同样接受（如 `cdn-src-ip`）。

- 写入时去除首尾空白并转小写；必须是合法 HTTP 请求头名（RFC 7230 token 字符，
  最长 64 字符）；空字符串表示**重置为默认值** `x-forwarded-for`。
- 以下名称以 `400` 拒绝，因为它们无法承载客户端地址：
  - 逐跳 / 分帧头：`connection`、`keep-alive`、`proxy-authenticate`、
    `proxy-authorization`、`te`、`trailer`、`transfer-encoding`、`upgrade`、
    `host`、`content-length`、`expect`；
  - 凭证类头：`authorization`、`cookie`、`set-cookie`；
  - 标准 `forwarded` 头：数据面**不解析**其 `for=` 语法，配了也解析不出地址——
    请改用 `x-forwarded-for`。
- 非 `x-forwarded-for` 的头按**单值**读取：同一请求出现两次该头时回退为 TCP 对端
  地址；因此 `trust_last_hop` 只对 `x-forwarded-for` 生效（取最右一跳）。
- 信任仍是**严格**的：只有直连对端落在 `trusted_proxy_ranges`（或
  `trusted_proxy_group_ids` 引用组的范围）内才采信该头，范围为空表示不信任任何
  转发头。范围应尽量收窄，过宽（如 `0.0.0.0/0`）会让范围内任意主机伪造客户端 IP。

详见：[PUT /sites/{site_id}](../api.md#put-sitessite_id)。

## Site cache settings（站点缓存设置）

`GET /sites/{site_id}/cache/settings` 返回站点缓存设置，`PUT` 做局部更新（字段均可选）。其中：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `response_compression_enabled` | bool | 是否在边缘压缩该站点的响应；默认 `false`。与缓存规则无关，缓存命中时同样生效。`no-transform`、`206`/`Content-Range` 与 `text/event-stream` 不压缩。 |

其余字段（`max_file_size_mb`、`type_limits`、`cache_type_policy`、`image_optimization`）与英文 API 参考一致。

## MCP server（MCP 服务）

> 完整英文原文见 [`docs/api.md` → MCP server](../api.md#mcp-server)；本节为关键契约的中文镜像。

控制面在**根路径** `/mcp`（不在 `/api/v1` 下）提供 MCP 端点，使用 **Streamable HTTP**：
客户端 `POST` JSON-RPC 2.0 消息并获得 JSON 响应；`GET`/`DELETE` 返回 `405`。端点无状态，
不签发 `Mcp-Session-Id`。

### 认证与权限边界

- 复用控制台凭据：`Authorization: Bearer` + `pwk_…` API key 或用户 JWT。
- key 需带 `read` 或 `write` 权限才会被接受；写工具额外要求 key 自身带 `write`。
- **只有同时满足「key 带 `write`」且「key 属主是管理员」时才是 fleet-wide**（可见全部站点，
  并可调用 admin-only 工具：控制面审计日志、防御设置、站点暂停）。
- **`read` key（包括历史上 agent enroll key 曾携带的 `read`）只能看到其属主自己拥有的站点**。
- 被撤销/禁用的 key 一律拒绝；JWT 会话与 REST API 使用同一套账号校验（禁用账号、过期 token、
  强制改密账号均拒绝）。
- 端点不在 REST 凭据限流器内，另有约束：单批 JSON-RPC 最多 16 条，请求体上限 256 KiB。

### 数据边界

- `write` key 等同管理员凭据，**不要交给不受控的 AI 客户端**；
- 内置 AI 助手调用同一批工具，会把用户消息与工具结果（站点元数据、访问日志、WAF 事件，
  管理员还包括控制面审计条目）发送给 **Settings → AI assistant** 配置的 OpenAI 兼容
  provider。仅在该数据允许离开部署时启用，并审阅 provider 的保留与数据处理条款；
  `allow_write_tools` 默认关闭，非必要不要打开（提示注入可能改变线上配置）。

### 方法与资源

支持 `initialize`、`ping`、`tools/list`、`tools/call`、`resources/list`、`resources/read`、
`resources/templates/list`、`prompts/list`、`prompts/get`、`logging/setLevel`（接受但无操作）
以及 JSON-RPC 批量调用；通知返回 `202 Accepted`。

`/mcp` 挂在根路由上，因此 9080 的自保护栈（访问日志、IP 白名单、WAF）同样作用于它。
