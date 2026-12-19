---
title: WAF 引擎
description: 四阶段检测流水线、表达式规则、异常评分、判决与挑战流程。
minutes: 9
---

## 流水线

开启 WAF 的每个请求都会经过四个阶段：

```
归一化 → 签名 → 表达式规则 → 异常评分 → 判决
```

1. **归一化** —— 多层 URL 解码（默认 3 层，`max_decode_layers`）、HTML 实体解码、路径折叠、query 与 cookie 拆分；严格模式还会解码转义序列。
2. **签名** —— Aho-Corasick 多模式匹配，加上 libinjection 的 SQLi/XSS 启发式，对每个解码后的值求值；`Referer` 与 `User-Agent` 中的反射型命中会降级为弱信号。
3. **表达式规则** —— 编译后的条件，在 Allow 规则短路之后求值。
4. **异常评分** —— 命中聚合成分数，与阈值比较后产出唯一判决。

## 评分与判决

严重度按 OWASP 风格映射为分值：critical 5、high 4、medium 3、low 2、informational 1。默认聚合阈值是 **40**，paranoia 等级 **2**（范围 1–4）。

| 判决 | 产生条件 |
| --- | --- |
| `Pass` | 无命中，或评分为零 |
| `Monitor` | 评分非零但低于拦截阈值 |
| `Block` | 评分达到阈值，或 critical 签名命中快路径 |
| `Challenge` | 规则强制挑战，客户端必须先通过 |

规则强制动作优先于评分，且 `Block` 优先于 `Challenge`。开启 `fast_path_block_on_critical`（默认）时，critical 级 Stage-1 签名直接拦截并跳过 Stage 2。Monitor 模式（`WafMode::Monitor`）会把 Block 与 Challenge 降级为 Monitor，并在详情中标注 `would_enforce`，便于先观察再启用。

## 表达式

语法是一个小型递归下降解析器：`字段 运算符 值`，可用 `and`、`or`、`not` 组合，值可以是字符串、数字、布尔或集合。

```
http.request.uri.path starts_with "/admin"
  and not ip.src in {10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8}

cf.waf.score.sqli ge 60

user_agent matches "(?i)(nikto|sqlmap|nmap|masscan|acunetix)"

http.request.method in {"TRACE" "TRACK"}

http.request.headers["user-agent"] contains "${jndi:"
```

可用字段包括 `http.request.uri.path`、`http.request.uri.full`、`http.request.uri.query`、`http.request.method`、`http.request.headers[...]`、`http.request.cookies[...]`、`http.request.body`、`http.host`、`ip.src`、`ip.src.country`、`cf.waf.score`、`cf.waf.score.sqli`、`cf.waf.score.xss`、`cf.waf.score.rce`、`ssl` 与 `user_agent`。

运算符：`eq`/`=`/`==`、`ne`/`!=`、`contains`、`not_contains`、`matches`、`in`、`starts_with`、`ends_with`、`lt`、`gt`、`le`、`ge`，以及 `not <op>` 形式。

### 命名 IP 组

在自定义 WAF 规则、限速的过滤与例外表达式、以及缓存规则的匹配表达式中，可以用 IP 组的稳定 `group_key` 引用整组网段：

```text
ip.src in ip.src.group("trusted_networks-123456781234")
ip.src not in ip.src.group("blocked_ranges-abcdef123456")
```

该语法只允许 `ip.src` 配合 `in` / `not in` 使用。组必须处于启用状态，且为全局组或已关联到规则所在站点。重命名组不会改变 `group_key`；迁移 000114 为已有组回填 key，并把该列设为必填、加唯一索引。控制面在保存规则时校验引用，并在规则仍引用某组时拒绝删除、禁用或解绑该组。

使用前请把所有受影响的 agent 升级到首个包含该特性的版本。0.33.14 及更早的 agent 会跳过使用该语法的规则；无法编译组引用时，agent 同样会跳过并记录整条规则——被跳过的拦截规则不再提供任何防护。

## 托管规则

二进制内置 15 条 `PINGWAF-xxxx` 规则，按配置的级别装载。它们覆盖注入族、管理路径暴露、扫描器 UA、禁用方法、JNDI payload 与超长 URI。单条托管规则解析失败只会告警跳过，不会让整个规则包失效。

## 挑战与 CC 防护

| 配置项 | 默认值 |
| --- | --- |
| `enabled` | `true` |
| `under_attack_mode` | `false` |
| `default_level` | `NonInteractive`（JavaScript 5 秒盾） |
| `clearance_duration_secs` | `1800` |
| `rate_threshold` | 100 请求/分钟/IP |
| `exempt_paths` | `/health`、`/ping` |
| `browser_integrity_check` | `true` |
| `pow_difficulty` | `20` |
| `pow_max_difficulty` | `24` |
| `pow_issue_limit_per_min` | `120` |
| `pow_verify_limit_per_min` | `300` |
| `submission_max_age_secs` | `300` |

难度是自适应的：以 `pow_difficulty` 为起点，同一客户端验证失败或请求量超过 `rate_threshold` 时逐步提高（上限 `pow_max_difficulty`），验证通过后回到基础值。签发与验证同时受每 IP 每分钟上限约束（`pow_issue_limit_per_min`、`pow_verify_limit_per_min`）：超过签发上限返回 `429` 页面，超过验证上限则直接拒绝且不消耗待验证的挑战。

挑战等级为 `None`、`NonInteractive`、`Managed`（按请求风险自动选择）与 `Interactive`。工作量证明使用 SHA-256 前导零目标。通过结果存入 `__pingwaf_clearance` Cookie，值为 `base64(payload).base64(HMAC-SHA256)`，并绑定签发它的 Host，因此无法重放到其他域名；同一站点的备用域名也需要分别完成一次质询。

## Bot 策略

Bot 防护按站点配置：`ua_analysis`、`js_detection`、`tls_fingerprint`、`behavioral_analysis`、动作（`block`、`challenge`、`js_challenge`、`log`、`allow`）、已知 Bot 白名单、IP 与 DNS 校验，以及可选的已验证 IP 组。限流维度与之一致——`ip`、`ip_nat`、`host`、`path`、`asn`、`country`、`header:<name>`、`cookie:<name>`、`query:<name>`，动作为 `block`、`log`、`challenge`、`js_challenge` 与 `allow`。

## 在哪里调整阈值

站点级 WAF 设置通过 `PUT /api/v1/sites/{site_id}/waf/settings` 写入：`waf_enabled`、`mode`、`paranoia_level`、`advanced_mode`、monitor 开关与 `body_stage_timeout_secs`。这些值会随 `WafConfig` 的 `anomaly_threshold` 与 `paranoia_level` 下发给 Agent。

## 自适应 CC 和订阅

请先升级所有节点。站点自适应 CC 每 5 秒比较健康流量历史、源站延迟、错误率、重复访问和并发积压。持续异常时从观察逐步升级，恢复后自动降档。固定限流仍然有效。防护监控可按时段对比，或全屏展示来源、事件和实时流量。

在 Bot 防护中为自动上报填写来源 IP/CIDR、HTTP 方法和精确路径。默认仅免 Bot，可另选跳过固定和自适应 CC。黑名单、认证、显式限流和 WAF 照常执行。只用于可信代理或爬虫验证的 IP 组应设为仅供引用。

自定义规则支持公开 HTTPS JSON 和 [OWASP CRS](https://github.com/coreruleset/coreruleset) 订阅，默认先观察。CRS 每天检查稳定版 4.x 入站规则。设置中的 IP 数据库支持上传 ASN 与国家库，默认每日从 [P3TERX](https://github.com/P3TERX/GeoLite.mmdb) 校验更新。操作后可核对节点同步数。
