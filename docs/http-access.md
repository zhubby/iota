# 站点身份、权限与操作审计

IoTA 的 HTTP 服务支持一人一枚 Bearer 令牌。站点每次请求都校验身份、站点、角色及资源归属。工作台和直接 HTTP 调用遵守同一套规则。站点只支持启用 TimescaleDB 扩展的 PostgreSQL。静态账号来自配置，在线管理的账号、会话、审计和业务状态保存在站点数据库中。当前不提供密码登录或 SSO。

站点启动、审计导出和管理员恢复都要求在 `site.database_url`、`site.database_url_env` 和 `site.database_url_file` 中选一项。建议使用受限环境变量或凭据文件。三条路径都拒绝 `site.database_path`，数据库连接或结构检查失败时停止，不导入旧 SQLite 文件。

[单令牌](../examples/site.toml)、[静态多用户](../examples/site-users.toml)和[在线管理](../examples/site-managed.toml)示例都设置了 `database_url_env = "IOTA_TIMESCALE_URL"`。运行示例前，通过受限环境变量 `IOTA_TIMESCALE_URL` 提供目标站点的数据库 URL，并按下文设置对应的 HTTP 令牌。

当前[数据库适配器](../crates/iota-storage/src/timescaledb.rs)使用 `NoTls`。请将连接限制在本机或隔离的受信网络，跨不受信网络时使用经过认证的加密隧道。工作台的 HTTPS 和 Broker 的双向 TLS 不保护数据库链路。

## 存活与就绪探针

`GET /healthz` 检查进程存活。`GET /readyz` 还通过站点使用的 PostgreSQL 连接核对 `iota_schema` 版本。查询失败、连接断开或等待超过 2 秒时，就绪探针返回 503 和 `database_ready=false`。短时阻塞解除后可再次探测。若连接已断开，先排除数据库故障，再重启站点建立新连接。

就绪探针也检查站点、HTTP、MQTT 及已启用的 Broker 和 Linux Agent。返回 200 仍需分别核对设备报告和告警积压。见[站点进程故障测试](../crates/iota/tests/linux_agent_process.rs)。

## 在线账号管理

需要在线变更权限时，使用[在线管理示例](../examples/site-managed.toml)。默认关闭此功能。切换已有站点前备份 TimescaleDB，核对站点 ID、数据库 URL 来源和现有身份归属，避免把旧草稿或审批交给同名的其他人。示例只监听本机，关闭 Broker、MQTT、Linux Agent 和在线流程执行。

1. 在 `[http]` 中显式设置 `manage_accounts = true`，首次启动时用 `[[http.users]]` 提供至少一名启用的 `admin`。示例中 alice 和 bob 分别为管理员，chen 为查看者。分别生成独立的高熵随机令牌，通过服务管理器注入 `IOTA_HTTP_ALICE_TOKEN`、`IOTA_HTTP_BOB_TOKEN`、`IOTA_HTTP_CHEN_TOKEN`。建议每枚使用 32 个随机字节的十六进制表示。
2. 从仓库根目录运行 `cargo run --locked -q -p iota -- serve --config examples/site-managed.toml`。在 `http://127.0.0.1:8080/` 用站点 ID `lab` 和个人令牌登录。两位管理员分别核对「账号管理」列表，逐个为对方轮换引导令牌，每次先用新令牌验证登录。远程访问必须经过可信 TLS 入口，禁止代理缓存或记录授权头、请求和响应正文。
3. 首次导入在一个事务中完成，停用身份也会保留，但不导入其凭据。**导入成功后，本站账号以 TimescaleDB 为准。** 保留 `manage_accounts = true`，建议移除全部 `[[http.users]]` 和引导环境变量。保留列表时仍检查配置格式和管理员要求，重启不会重新读取引导令牌或覆盖在线变更。只移除环境变量不能撤销账号，需在工作台执行撤销。
4. 此后由管理员在「账号管理」新建、停用、启用其他账号，修改角色，撤销或签发令牌。管理员不能管理本人，建议始终保留两个由不同人员掌握的可用管理员账号。身份永久占用，不提供删除或改名。工作台在「操作审计」显示操作者、当时角色、目标账号和结果。

站点进程要求连接到已初始化或可初始化的 TimescaleDB。没有引导列表时只允许打开已初始化的本站账号库。同一站点初始化后，关闭开关或改回单用户配置会阻止启动。保护数据库和备份，防止意外删除、改用空库或恢复旧备份使已撤销的凭据再次有效。恢复备份后应隔离访问，核对备份时间之后的角色与撤销记录，完成必要轮换再开放服务。

### 管理接口与并发

路径以 `/api/v1/sites/{site_id}` 为前缀。仅在线模式的 `admin` 具备 `account_manage` 权限。下表用同一个账号演示，后续请求的 `expected_revision` 应从最新成功响应或列表读取。

| 接口 | JSON 请求体 | 成功结果 |
|---|---|---|
| `GET /accounts` | 无 | `items` 按账号 ID 排序，包含停用身份 |
| `POST /accounts` | `{"actor_id":"sam","roles":["viewer"]}` | 新建并启用，修订号 1，签发令牌 |
| `POST /accounts/sam/roles` | `{"expected_revision":1,"roles":["operator","auditor"]}` | 整体替换角色，保留原有令牌状态 |
| `POST /accounts/sam/revoke` | `{"expected_revision":2}` | 立即撤销当前令牌，保留启用状态和角色 |
| `POST /accounts/sam/issue` | `{"expected_revision":3}` | 为启用账号重新签发，有旧令牌时同时作废 |
| `POST /accounts/sam/disable` | `{"expected_revision":4}` | 停用账号并清除有效凭据 |
| `POST /accounts/sam/enable` | `{"expected_revision":5}` | 恢复停用账号并签发新令牌 |

成功的写请求返回 200 和操作编号，修改角色的响应示例如下。

```json
{
  "account": {
    "actor_id": "sam",
    "roles": ["operator", "auditor"],
    "enabled": true,
    "has_token": true,
    "token_expires_at_ms": 1801089000000,
    "revision": 2
  }
}
```

账号管理接口中，只有创建、签发、重新启用的成功响应额外包含顶层 `token`。站点用操作系统随机源生成 32 字节并编码成 64 位十六进制字符串。明文仅在该响应交付一次，工作台默认遮蔽，关闭弹窗、切到后台、离开账号页或 60 秒后清除。令牌到期自动失效，替换、撤销或停用会提前终止访问。请通过受限渠道交付。若响应中断或返回 `503 outcome_unknown`，先回读列表和审计，再按最新修订号轮换，无法查回原令牌。

- 请求体必须是 JSON 对象。未知或重复字段、空角色列表、未知或重复角色、无效 ID 返回 400。目标不存在返回 404。重复创建、修改本人、过期修订或非法状态转换返回 409。两个管理员使用同一修订号提交，只有一个能成功。
- 在线模式的 `GET /me` 增加顶层 `account_revision` 和 `permissions.account_manage`。站点在变更提交后立即用新权限处理请求。角色变化后原令牌继续有效，工作台在前台约每 3 秒核对身份，返回前台时立即核对。账号修订改变时会清理旧视图和未提交内容，重新加载允许访问的页面。撤销、停用或轮换后的旧令牌返回 401，工作台断开会话。
- 同一站点进程在接收完写请求正文后、进入业务操作前持锁复核身份。期间凭据失效返回 401，角色修订变化返回 403，并记录拒绝结果。已提交的操作、已签发的流程审批和已发布的流程不受令牌撤销追溯影响。流程审批撤销、流程暂停需分别操作。该机制只管理站点 HTTP 身份，不修改 MQTT 凭据。

## 令牌与会话

以下功能仅适用于在线管理。把这两个期限写进静态模式的配置会阻止启动。[示例](../examples/site-managed.toml)使用默认值。

```toml
[http]
manage_accounts = true
token_ttl_secs = 2592000
session_ttl_secs = 28800
```

- 个人令牌默认 30 天，允许 1 至 31536000 整秒。工作台会话默认 8 小时，允许 1 至 2592000 整秒。会话最迟在个人令牌到期时结束。请保证站点时钟准确，避免回拨。截止时间为 Unix 毫秒，到达该时间即失效，工作台按浏览器本地时间展示。
- 期限从引导导入或签发时计算。修改配置只影响后续签发，访问、重启及角色修改都不续期。账号的 `has_token` 表示保留了令牌摘要，过期后仍为 true。撤销和停用会清空当前摘要，`token_expires_at_ms` 变为 null。
- 工作台登录后用个人令牌换取独立会话，后续只在页面内存持有会话令牌。打开「会话安全」可查看登录时间、到期时间、当前会话和其他有效会话。主动断开会请求撤销当前会话。直接关页或断网只清理本页，服务端会话可能保留到撤销或到期。若无法确认注销结果，用个人令牌重新登录并核对列表。
- 同一账号的不同会话独立撤销。角色调整对现有会话立即生效。个人令牌过期、撤销、轮换、账号停用或本地恢复后，关联会话一并失效。会话泄露时撤销该会话，个人令牌泄露时请另一名管理员立即撤销或轮换个人令牌。会话到期后可用仍有效的个人令牌重新登录。

以下路径沿用本站前缀。两个 POST 都要求空 JSON 对象 `{}`，未知字段返回 400。服务端生成令牌，客户端不能指定身份、角色或时间。

| 接口 | 权限和结果 |
|---|---|
| `GET /me` | 在线模式返回 `token_expires_at_ms`、`session_id` 和 `session_expires_at_ms`。使用个人令牌直接访问时后两项为 null |
| `POST /sessions` | 仅个人令牌可换取会话。返回 `session` 和仅交付一次的 `token`。会话令牌再换会话返回 403 |
| `GET /sessions` | 返回有效会话的 `items`，按编号降序。管理员看全站，其他账号只看本人。每项包含 `id`、`actor_id`、`created_at_ms`、`expires_at_ms` |
| `POST /sessions/{id}/revoke` | 同一可见范围内撤销单个会话，返回 `{"revoked":true}`。越权、会话失效或不存在均返回 404 |
| `GET /auth/alerts` | 仅在线管理中具备 `audit_read` 的账号可查看本站异常认证告警、来源及生效策略 |

### 认证限流与来源追踪

在线管理默认启用以下策略。可将此表放入[站点配置](../examples/site-managed.toml)，或通过 `IOTA_CONFIG_HTTP__SECURITY__SOURCE_LIMIT` 等环境变量覆盖。站点在启动时加载配置，Unix 还支持[安全策略热更新](#安全策略热更新)。管理员和审计员可以在「会话安全」核对实际值。静态模式配置此表、字段名错误、非整数或数值越界都会阻止启动。

```toml
[http.security]
window_secs = 60
alert_threshold = 5
source_limit = 10
```

| 参数 | 范围 | 用途 |
|---|---|---|
| `window_secs` | 1 至 3600 秒 | 站点告警窗口和每个来源的限流窗口分别从各自首次失败开始，到期即结束 |
| `alert_threshold` | 1 至 10000 次 | 本站窗口内累计达到该次数就显示告警 |
| `source_limit` | 1 至 10000 次 | 同一来源在一个窗口内允许的失败次数，达到上限后暂停认证，直到该窗口结束 |

本站受保护接口出现凭据缺失、格式错误、重复、无效、过期或已撤销时，返回 401 并累计一次。成功请求不清空计数，也不延长窗口。在线模式在校验凭据前拒绝跨站路径，统一返回 404。权限不足的 403、健康检查和公开页面不计入。

**默认按直连 IP 限流。** 站点从 TCP 连接读取来源，默认忽略全部转发头。启用[可信反向代理](#可信反向代理)后，限流和告警共用同一解析结果。IPv4 映射地址归并到对应的 IPv4 地址。代理或 NAT 后的用户可能共用限额，告警里看到的也可能是代理地址。嵌入式调用未提供连接信息时共用未知来源限额。每站最多单独计数 4096 个活跃来源，超出的新来源共用一个窗口，直到该窗口结束。已有来源的独立计数优先。

例如，默认策略下同一 IP 第 10 次失败仍返回 401。后续来自该 IP 的受保护请求即使令牌正确也会收到 `429 rate_limited`。响应头 `Retry-After` 为向上取整的剩余秒数。受限请求不会验证令牌、追加失败次数、延长限流、创建操作记录或执行写入。工作台清除本页凭据，倒计时结束后需手动重新登录。遇到 429 时已登录会话可能仍有效，重新登录后请核对会话列表。读取限流状态或持久化失败计数出错时返回 `503 auth_unavailable`，请求不会进入业务处理。

计数保存在本站 PostgreSQL/TimescaleDB，重启后仍按原截止时间判断，新的 `source_limit` 作用于现有计数。调整窗口长度或告警阈值后，后续站点统计按新策略另起窗口，已有告警保留原阈值。请保持站点时钟准确。此功能覆盖在线管理的 HTTP 认证，不影响 MQTT 凭据或设备协议。

### 可信反向代理

在现有 `[http]` 中按需加入 `trusted_proxies`。仅在线管理支持该配置。省略或空列表会禁用转发头解析。最多 64 个明确的 IPv4、IPv6 地址或网络地址对齐的 CIDR，拒绝 `/0`、主机名、端口和网络号含主机位的写法。

```toml
[http]
manage_accounts = true
trusted_proxies = ["192.0.2.10", "2001:db8:1::/48"]
```

只在 TCP 对端受信时解析唯一一条 `X-Forwarded-For`。从右向左跳过受信代理，第一个不受信的 IP 即来源。假设对端是 `192.0.2.10`，头部为 `203.0.113.55, 198.51.100.5, 2001:db8:1::8`，则按 `198.51.100.5` 计数。缺失、重复、超过 1024 字节或 16 跳、列表含非 IP 项或全部跳均受信时，回退到 TCP 对端。始终忽略 `Forwarded` 与 `X-Real-IP`。

外部入口应覆盖客户端传入的转发头，内部受信代理逐跳追加实际对端。只信任专用代理地址，并限制谁能直连站点端口。把共享网段或本机回环地址加入信任范围，意味着该范围内能直连站点的进程均可声明来源。转发头只用于来源识别，身份与权限仍由站点校验。

### 异常认证告警

`GET /auth/alerts` 返回生效的 `policy`、运行配置摘要 `runtime` 和最近 100 个站点窗口中达到当时阈值的记录，按起始时间倒序。以下示例中，两个来源合计触发全站告警，各自仍未达到单独限额。

```json
{
  "runtime": {
    "revision": 1, "trusted_proxy_count": 0,
    "notifications_enabled": false, "archive": null
  },
  "policy": {
    "window_secs": 60, "alert_threshold": 5, "source_limit": 10,
    "token_ttl_secs": 2592000, "session_ttl_secs": 28800
  },
  "items": [{
    "first_at_ms": 1798497000000, "last_at_ms": 1798497020000, "failures": 5,
    "window_secs": 60, "alert_threshold": 5,
    "sources": [
      {"source": "192.0.2.10", "failures": 3},
      {"source": "2001:db8::1", "failures": 2}
    ],
    "other_failures": 0
  }]
}
```

「会话安全」在前台约每 15 秒刷新告警，也可手动刷新。每个窗口记录最先出现的 16 个不同 IP 和各自的失败次数。其他来源、未知来源和旧版缺失来源的次数合计在 `other_failures`。统计不保存请求头、提交的令牌或声称的账号。IP 可能关联到个人，数据库、备份和归档都应限制读取权限。默认仅在站内展示，主动通知需单独配置。出现告警时先核对来源、到期时间和使用旧凭据的客户端，必要时撤销会话或轮换个人令牌。

### 异常认证通知

在线管理站点可显式配置一个 HTTP Webhook。省略整张表时既不入队也不投递。接收方要支持幂等处理，先在隔离环境验证后再启用。

```toml
[http.auth_notification]
url = "https://alerts.example.org/iota"
token_env = "IOTA_AUTH_NOTIFICATION_TOKEN"
timeout_secs = 5
max_attempts = 5
```

- 正式使用 HTTPS。明文 HTTP 只允许显式回环 IP。禁止 URL 用户名、密码、查询参数和片段，不跟随跳转，不读取系统代理。路径中也不要放密钥。请求超时默认 5 秒，范围 1 至 30 整秒。
- `token_env` 可省略。填写时必须指向进程环境中的独立 Bearer 令牌，不能复用本站已配置的 HTTP、MQTT 或 Broker 凭据变量。缺失、空值或含空白的令牌会阻止启动或使本次重载失败。保护配置文件写权限，获准修改通知配置的人员可以改变投递地址和凭据引用。
- 同一站点窗口首次累计到告警阈值时，来源计数、窗口历史、`auth_failure` 事件和已启用的待发通知在同一 PostgreSQL 事务提交。同一窗口后续失败更新次数和时间，保留首次处置期限，不重复入队。启用时不补发历史告警。后台向配置地址 POST JSON，包含 `event`（`iota.auth_alert.v1`）、`event_id`、`site_id`、`first_at_ms`、`triggered_at_ms`、`window_secs`、`alert_threshold` 和触发时的 `failures`。消息不含 IP、账号、原始请求头或登录凭据。
- 接收方按 `Idempotency-Key` 去重，其值等于 `event_id`。2xx 确认后移除待发记录。超时、断线或其他响应按失败处理。响应丢失时可能重复送达。
- `max_attempts` 为每轮最多领取次数，含首次，默认 5，允许 1 至 100 的整数。失败后从尝试开始时间算起，按 5 秒、10 秒、20 秒依次翻倍退避，最多 1 小时。每次领取持有 60 秒租约。非末次租约到期可以重领，末次失败或未结算到期进入[通知死信](#通知死信与手动重试)。
- 上限按领取时的策略判断。热更新不改变在途租约的末次标记。降低上限至已尝试次数或以下时，仍允许下一次到期领取，作为本轮最后一次尝试。提高上限不会自动释放已有死信。
- 关闭通知只暂停投递。待发记录绑定本站和原目标 URL 的摘要，换地址不会把积压记录发给新地址。恢复原地址后，普通待发项可继续补发，死信仍需手动重试。永久停用会保留积压，可在[通知队列与归档告警](#通知队列与归档告警)核对积压和重试情况。

### 安全事件升级策略与通知

在线管理站点可在[站点配置](../examples/site-managed.toml)中设置时限。省略整张表或其中的字段时使用下列默认值。「会话安全」和 `GET /api/v1/sites/{site_id}/security/status` 显示生效值。

```toml
[http.escalation]
high_ack_secs = 300
warning_ack_secs = 900
resolution_secs = 3600
notify = false
```

- 确认时限须为整秒，满足 `1 ≤ high_ack_secs ≤ warning_ack_secs ≤ 86400`。结案时限 `resolution_secs` 为 1 至 2592000 整秒。事件建立时确定确认截止时间和结案时长。确认时才开始计算结案期限。重载、改派和重启均沿用原时限。
- `notify` 必须是布尔值。开启前先配置[异常认证通知](#异常认证通知)，确认同一接收方支持两种事件。未配置接收方却开启升级通知会导致启动或整次重载失败。升级通知默认关闭，站内仍记录超时。
- 每个站点、事件和阶段只入队一次。确认超时为 `ack`，结案超时为 `resolution`。后台向本站统一的 Webhook 投递以下八个字段。级别取超时时的值，时间为原截止时刻。消息不含 IP、值班人员、备注或凭据。

```json
{
  "event": "iota.security_escalation.v1",
  "event_id": "e84d3b40ee422a1d8fb5e29104ac354814e84b2ae3c2fa2cef0bdd228970b7e9",
  "site_id": "lab", "incident_id": 42, "kind": "archive_failure",
  "stage": "ack", "severity": "critical", "deadline_ms": 1798497300000
}
```

接收方按 `Idempotency-Key` 去重。其值等于 `event_id`，由事件类型、站点、事件编号、截止时刻和阶段确定。重试保持同一编号，两阶段各自独立。2xx 只确认送达，人工确认、结案和故障恢复各自独立。升级通知沿用认证通知的凭据、超时、退避、死信和手动重试机制，投递失败不再产生新的通知故障事件。

切换策略前，站点按原策略处理已到期事件。重启也会补记停机期间的超时。启用时不补发关闭期间已超时的事件。关闭升级通知只暂停已有升级消息，认证通知可继续投递。更换地址时积压不会转给新目标。重新启用原地址和升级通知后可继续投递，死信仍需人工重试，已经开始的投递可完成。

### 安全策略热更新

仅适用于 Unix 上通过 `iota serve --config FILE` 启动且 `manage_accounts = true` 的站点。将完整的新配置写入同目录临时文件，检查文件权限后原子替换原路径，再向已核对的站点进程发送 `kill -HUP "$IOTA_PID"`。静态模式和无配置文件的进程不注册此重载信号。站点没有远程策略写接口。

可更新 `http.token_ttl_secs`、`http.session_ttl_secs`、`http.trusted_proxies`、`[http.security]`、`[http.escalation]`、`[http.auth_notification]` 和 `[http.audit_archive]`。文件仍叠加原进程的 `IOTA_CONFIG_*` 覆盖，外部终端新设置的环境变量不会进入运行中的进程。站点、数据库、监听、账号引导列表、设备及其他有效配置改变时，整次重载会被拒绝。解析、策略校验或通知凭据准备失败同样保留上一版，日志只报告重载结果和版本。修正后可再次发送信号。

成功时整版切换。每个请求沿用认证时的快照，已开始的通知投递可完成。新期限用于后续签发，不改现有令牌、会话和来源窗口到期时间。代理信任变更会改变后续请求使用的来源键，旧计数仍按原截止时间生效。归档任务完成在途操作后按新策略检查执行时间。关闭自动归档会保留已有文件。归档沿用进程启动时解析的数据库 URL，变更连接目标或凭据文件内容后需重启站点。

在「会话安全」刷新或读取 `GET /auth/alerts` 核对 `runtime`。站点进程的 `revision` 从 1 起，每次重载成功递增，重启回到 1。`trusted_proxy_count` 是规则条数，`notifications_enabled` 表示已配置认证通知，升级通知开关另查 `/security/status` 的 `escalation.notify`。`archive` 为 null 或含 `interval_secs`、`keep_last`、`max_age_days` 的对象。该摘要不返回网段、目录、Webhook 地址和密钥，也不代表归档或通知已成功完成。实际结果用归档校验、站点日志与接收方回执核对。

### 通知队列与归档告警

在线管理站点在「会话安全」展示通知队列、自动归档结果、安全事件和策略变更审计。前台约每 15 秒更新，翻页查看历史时保留当前页。以下接口统一加前缀 `/api/v1/sites/{site_id}`。读取要求 `audit_read`，处置同时要求 `alert_handle`，可使用管理员或同时拥有 `auditor` 和 `operator` 的账号。静态账号和共享令牌均不能访问。所有时间均为 Unix 毫秒。

`GET /security/status` 读取本站的通知、归档和升级状态。以下示例中，一条通知正在投递，一条等待重试，一条因目标变更暂停，还有一条已转为死信。

```json
{
  "queue": {
    "total": 4, "due": 0, "in_flight": 1, "waiting": 1, "paused": 1, "dead_letters": 1,
    "retried": 1, "oldest_at_ms": 1798497000000,
    "next_due_at_ms": 1798497125000, "max_attempts": 5
  },
  "archive": {
    "last_success_at_ms": 1798497000000, "last_failure_at_ms": 1798496940000,
    "consecutive_failures": 0
  },
  "escalation": {
    "high_ack_secs": 300, "warning_ack_secs": 900, "resolution_secs": 3600, "notify": false
  }
}
```

- `total` 为认证和安全事件升级两类未完成通知的总数，等于 `due`、`in_flight`、`waiting`、`paused`、`dead_letters` 五项之和。前三项只统计当前目标，依次表示可以领取、投递中或待结算、等待重试。末次租约到期后，在后台回收前仍属待结算，不计入可领取、重试或下次到期时间。关闭通知或更换目标使原目标的普通条目计入暂停。死信始终单列。已在途的请求可以完成。
- `retried` 横跨上述分组，统计需重试或重试中的条目。首次投递中的条目、待回收的末次租约和死信不计入。`oldest_at_ms` 和 `max_attempts` 包含暂停项和死信，后者是单条通知跨轮次累计领取次数的最大值。每轮配置上限见策略审计。`next_due_at_ms` 只看当前目标非死信的最早领取或租约到期时间。无相应记录时，时间为 null，数量为 0。
- `archive` 记录最近一次自动归档成功时间、失败时间和连续失败次数。没有记录时两个时间都为 null，次数为 0。失败后站点记录 `archive_failure` 事件，60 秒后重试。成功生成快照并完成保留清理后，连续失败次数归零，保留上次失败时间和人工处置记录。未到期的检查与手工导出都不会标记恢复。
- 归档和认证通知故障先在站内记录，达到人工处置期限后按升级策略决定是否通知。PostgreSQL/TimescaleDB 同时不可写时，归档结果可能无法持久化，站点记录脱敏日志。值班时还需检查主机日志、目录权限、锁和可用空间。

### 通知死信与手动重试

在「会话安全」的「通知死信」核对失败原因、时间、累计尝试次数和关联事件。先确认原接收方恢复并检查其去重记录，再选择「手动重试」并确认。查询要求在线管理账号具有 `audit_read`，重试还需 `alert_handle`。每条死信只能成功重新排队一次。

`GET /security/dead-letters?limit=25` 只列出本站仍在等待人工处理的死信，按死信编号降序。使用 `before_id` 翻页，不含游标本身。`limit` 默认 25，范围 1 至 200。末页游标为 null。

```json
{
  "items": [{
    "id": 7, "incident_id": 43, "first_at_ms": 1798497000000,
    "triggered_at_ms": 1798497001000, "dead_at_ms": 1798497076000,
    "attempts": 5, "reason": "delivery_failed", "retryable": true
  }],
  "next_before_id": null
}
```

- `delivery_failed` 记录末次失败投递的领取时间，`lease_expired` 记录末次无人结算的租约到期时间。租约到期不代表接收端一定未收到消息。`attempts` 包含之前所有轮次。
- 升级死信额外返回 `escalation_stage`（`ack` 或 `resolution`）。此时 `incident_id` 关联原安全事件，`first_at_ms` 为事件建立时间，`triggered_at_ms` 为对应截止时刻。普通认证通知死信沿用上例。
- `retryable` 仅表示本站仍启用原目标且允许该类通知，无法证明接收方可达或当前账号可操作。列表不返回地址、凭据或消息正文。

向 `POST /security/dead-letters/7/retry` 提交以下 JSON。请求只接受 `request_id`，在本站通知重试中唯一，限 1 至 128 个 ASCII 字母、数字、点、下划线或连字符。

```json
{"request_id":"retry-7-01"}
```

成功返回 200 和首次重新排队的回执。实际投递由后台执行，需另行查看接收方回执。

```json
{"id":7,"incident_id":43,"request_id":"retry-7-01","actor_id":"on-call","recorded_at_ms":1798497120000}
```

- 重试仅释放原队列项，保留正文、目标、`event_id` 和 `Idempotency-Key`。本轮退避和尝试次数重新起算。再次耗尽产生新死信编号，仍关联原事件。普通认证通知成功投递标记投递故障恢复，升级通知仅记录该阶段的送达结果，人工处置状态独立保留。
- 响应丢失时，原操作人用同一死信编号和请求号重放，可取回原回执。即使通知已送达或已出现下一轮死信，重放也不会触发第二次入队。
- 新请求遇到目标已改变、通知关闭、死信已释放或请求号冲突时返回 409。参数错误返回 400，权限不足返回 403，找不到本站死信返回 404。可在[操作审计](#追踪操作)按 `notification.retry` 和成功记录的死信编号核对。

### 策略变更审计

`GET /security/policy-audit?limit=25` 返回 `items` 和 `next_before_id`。按审计 `id` 降序跨重启查询，`revision` 只表示本进程决定后的生效版本。启动接受策略时记录 `startup`，Unix 热更新记录 `sighup`。来源标识无法识别发送信号的自然人，操作人归属需结合主机审计核对。启动记录表示策略已通过初始化，站点就绪状态另查 `/readyz`。

- `outcome=applied` 时，`before` 为本站上一次接受的摘要，首次为 null，`after` 为新摘要，`reason` 为 null。首次载入和配置未变化时 `changed_fields` 为空。摘要包含 `window_secs`、`alert_threshold`、`source_limit`、`token_ttl_secs`、`session_ttl_secs`、`trusted_proxy_count`、`notifications_enabled`、`notification_timeout_secs` 和 `notification_authenticated`。`archive_interval_secs`、`archive_keep_last` 和 `archive_max_age_days` 记录自动归档策略，关闭时为 null。新版摘要另含 `high_ack_secs`、`warning_ack_secs`、`resolution_secs` 和 `escalation_notify`。启用通知时还包含每轮投递上限 `notification_max_attempts`，旧版摘要和关闭通知时省略此字段。其余未启用的可选数值为 null。
- 代理列表、通知目标、通知凭据变量名和归档目录只显示变更字段名 `trusted_proxies`、`notification_url`、`notification_token_env`、`archive_directory`。比较摘要仅保留在站点数据库。令牌值不参与比较，不能据此证明凭据轮换。
- `outcome=rejected` 时保留上次有效摘要，`after` 为 null，`changed_fields` 为空。拒绝原因只区分 `invalid_config`（读取、解析或校验失败）、`restart_required`（涉及不可热更新的设置）、`preparation_failed`（如通知凭据不可用）。拒绝记录与对应事件一起提交。加载失败的原文不会进入审计。
- 写入策略审计是发布新策略的前提。审计不可写时拒绝在线管理启动或保留当前版本，并记录本机错误日志。初始化前的配置错误和数据库写入失败无法产生本站审计记录。

### 安全事件分级与超时升级

「会话安全」可按处理状态、当前级别、是否曾超时和分派情况组合筛选。例如 `GET /security/incidents?status=open&severity=critical&escalated=true&limit=25` 查询仍待确认且已超时的紧急事件。服务先筛选再分页。可省略任一条件，`assignment=mine` 查询分给当前账号的事件，`assignment=unassigned` 查询未分派或已解除分派的事件。`escalated=false` 只看从未发生确认或结案超时的事件。

| 来源 | 初始级别 | 默认确认期限 | 到期仍未确认 |
|---|---|---|---|
| 认证失败达到阈值 | 高危 `high` | 达阈后 5 分钟 | 紧急 `critical` |
| 自动归档失败 | 高危 `high` | 首次失败后 5 分钟 | 紧急 `critical` |
| 通知投递失败、策略重载被拒绝 | 警告 `warning` | 首次失败或拒绝后 15 分钟 | 高危 `high` |
| 普通认证通知进入死信队列 | 立即升为紧急 `critical` | 沿用原投递故障的确认期限 | 保持紧急，另记超时 |

- 首次确认后默认在 1 小时内结案，逾期升至紧急。两阶段均可通过[升级策略](#安全事件升级策略与通知)配置，达到截止时刻即算超时。重复失败、补充备注和手动重试不重置期限，自动恢复不代替人工处置。结案停止后续计时，保留历史级别和超时记录。
- `ack_due_at_ms` 和 `resolution_due_at_ms` 分别是确认和结案期限，未确认时后者为 null。`escalated_at_ms`、`resolution_escalated_at_ms` 分别记录错过的原截止时刻，未超时为 null。进入死信本身不算超时。
- 站点启动时及运行中约每秒检查，人工操作也在事务内检查该事件的期限。停机期间错过的期限会在重启后补记。自动升级按配置决定是否通知，人工修订号和处置记录保持不变。

### 安全事件处置

`GET /security/incidents?status=open&limit=25` 按事件编号降序列出本站事件。省略 `status` 查看全部，也可选 `acknowledged` 或 `resolved`。每个事件有独立的人工处理状态，自动恢复只更新 `recovered_at_ms`。下面这条归档事件已恢复，仍待值班人员确认。

```json
{
  "items": [{
    "id": 42, "kind": "archive_failure", "reference": null,
    "first_at_ms": 1798497000000, "last_at_ms": 1798497060000,
    "opened_at_ms": 1798497000000, "assignee_id": null, "assignment_revision": 0,
    "occurrences": 2, "recovered_at_ms": 1798497120000,
    "severity": "high", "ack_due_at_ms": 1798497300000, "escalated_at_ms": null,
    "resolution_due_at_ms": null, "resolution_escalated_at_ms": null,
    "status": "open", "revision": 0
  }],
  "next_before_id": null
}
```

| 事件类型 | 关联依据和更新规则 |
|---|---|
| `auth_failure` | `reference` 为认证窗口起点。达到当时的全站阈值后建立事件，后续失败追加到该窗口计数。可在异常认证告警或归档核对来源 |
| `notification_failure` | 引用原认证窗口起点，合并同一条通知的失败尝试，接收方返回 2xx 后标记恢复。通常按尝试的领取时间记录，末次租约无人结算时按到期时间记录 |
| `archive_failure` | `reference` 为 null。一次持续故障共用同一事件，恢复后再次失败创建新事件 |
| `policy_rejected` | 每次拒绝单独建事件，`reference` 为对应的策略审计编号 |

1. 在「安全事件」打开详情，读取 `GET /security/incidents/42/audit?limit=25`。响应的 `items` 按修订号降序排列，`next_before_revision` 指向下一页。事件和策略列表用 `before_id`，处置记录用 `before_revision`，均为不含边界的正整数。三种分页默认 25 条，范围 1 至 200。末页游标为 null。
2. 确认事件时向 `POST /security/incidents/42/actions` 发送 JSON。操作人和记录时间由站点提供。

```json
{"action":"acknowledge","expected_revision":0,"request_id":"case-42-take","note":"接手核对归档结果"}
```

3. 成功返回 200 和一条不可改写的记录，含 `revision`、`action`、`actor_id`、`recorded_at_ms`、`request_id`、`note`、`status`。使用最新修订号提交 `note` 补充处理进度，复核结果后提交 `resolve` 结案。每次操作递增修订号。只能从待确认进入已确认，已确认后可反复补充说明或结案，已处理后禁止新操作。确认可省略备注，其余操作必须填写非空说明，最多 1000 字。备注会进入私有归档，请勿填写凭据或个人信息。
4. `request_id` 在本站所有安全事件中唯一，允许 1 至 128 个 ASCII 字母、数字、点、下划线或连字符。响应丢失时，原操作人按原事件、原内容和原修订号重试可取回首次结果。更改内容或复用他人请求号、修订冲突、非法状态转换返回 409，先回读最新记录。无效参数返回 400，权限不足返回 403，事件不存在或站点不符返回 404。写入审计失败遵循[操作审计](#追踪操作)契约。

人工处理只记录接手、进展和结果，不触发设备动作、清空队列、重载策略或更改自动恢复标志。处理后可在「操作审计」通过 `security.incident` 和成功记录的事件编号核对每次请求。

### 值班人员分派

在「会话安全」打开未结案事件详情，选择值班人员进行分派或交接，也可解除分派。候选人查询和手工分派均需在线管理模式及 `audit_read`、`alert_handle` 两项权限。分派会产生[个人通知](#个人通知)，不改变处置权限、确认状态或时限。人工分派和人工解除都优先于[自动排班](#自动排班与事件分派)，此后该事件需继续人工交接。

1. `GET /security/on-call` 返回按账号 ID 排序的候选人，例如 `{"items":["alice","bob"]}`。仅包含本站已启用、个人令牌仍有效的管理员或兼有 `auditor`、`operator` 的账号。人员权限改变后，已有分派历史仍保留，必要时手动交接。
2. 向 `POST /security/incidents/42/assignments` 提交下列 JSON。`expected_revision` 取事件的 `assignment_revision`，首次为 0，独立于处置的 `revision`。解除时须显式传 `"assignee_id":null`。

```json
{"assignee_id":"bob","expected_revision":0,"request_id":"handoff-42-1"}
```

3. 服务在写入时复核操作人和接手人，成功返回 200 和一条分派记录。账号与时间由站点确定。`request_id` 在本站分派操作中唯一，使用 1 至 128 个 ASCII 字母、数字、点、下划线或连字符。同一操作人按原参数重放返回原记录，即使之后已有交接也不会重复写入。

```json
{"revision":1,"actor_id":"alice","assignee_id":"bob","recorded_at_ms":1798497150000,"request_id":"handoff-42-1"}
```

4. `GET /security/incidents/42/assignments?limit=25` 需要 `audit_read`。响应含 `items` 和 `next_before_revision`，按修订号降序，用 `before_revision` 排除游标本身。每页默认 25 条，可选 1 至 200 条。末页游标为 null。操作审计按 `security.assign` 和事件编号核对。
5. 已结案、修订过期、重复指定当前人员、目标不可用或请求号冲突返回 409。输入无效返回 400，权限不足返回 403，本站没有该事件返回 404。

### 自动排班与事件分派

在线管理站点默认关闭自动排班。管理员在「会话安全」的「值班排班」中选择「编辑排班」，加入候选人并调整顺序，按浏览器本地时间填写第一班开始时间。勾选「启用轮班和自动分派」并保存后，核对当前值班、下一班和[交接审计](#交接审计)。排班保存在本站数据库，重启保留，修改无需重载配置文件。

1. 用 `GET /security/duty-schedule` 读取当前版本，要求 `audit_read`。首次返回 `revision=0`、`enabled=false`、`starts_at_ms=0`、`shift_secs=28800`、空的 `members`，以及均为 null 的 `current` 和 `next`。
2. 仅具备 `account_manage` 的管理员可向 `POST /security/duty-schedule` 提交完整排班。以下[请求示例](../examples/duty-schedule.json)采用[在线管理示例](../examples/site-managed.toml)中的两位管理员，从 2027 年 1 月 1 日 UTC 零时起每 8 小时轮换一次。使用前按本站实际时间、人员和当前版本调整。

```json
{
  "enabled": true,
  "starts_at_ms": 1798761600000,
  "shift_secs": 28800,
  "members": ["alice", "bob"],
  "expected_revision": 0,
  "request_id": "lab-roster-2027-01"
}
```

3. 成功返回 200 和一条排班变更记录，含 `revision`、`actor_id`、`recorded_at_ms` 及请求中除 `expected_revision` 外的字段。再次 GET 可查看生效情况。以下是第一班期间的响应。

```json
{
  "revision": 1, "enabled": true, "starts_at_ms": 1798761600000,
  "shift_secs": 28800, "members": ["alice", "bob"],
  "current": {"starts_at_ms":1798761600000,"ends_at_ms":1798790400000,"scheduled_id":"alice","assignee_id":"alice"},
  "next": {"starts_at_ms":1798790400000,"ends_at_ms":1798819200000,"scheduled_id":"bob","assignee_id":"bob"}
}
```

- `starts_at_ms` 为 0 至 253402300799999 的 Unix 毫秒整数，`shift_secs` 为 60 至 604800 的整秒数。班次包含开始时刻，不含结束时刻，按实际经过的秒数循环。夏令时切换可能改变本地交接时间。首班开始前 `current` 为 null，`next` 预览首班。停用时两者均为 null，现有责任人保持不变。
- `members` 按轮班顺序列出 1 至 64 个不同的[候选人](#值班人员分派)。停用时允许空数组，也可保留本站已有账号。每班从原定人员 `scheduled_id` 起循环寻找首位有效人员 `assignee_id`，跳过停用、令牌过期或已撤销、缺少处置权限的成员。下一班按当前已知的账号状态和届时的令牌有效期预估。无人可用时 `assignee_id` 为 null，自动分派的事件解除分派，待资格恢复后重新分派。
- `expected_revision` 使用最近读取的排班版本。`request_id` 在本站排班历史中唯一，长度 1 至 128，仅用 ASCII 字母、数字、点、下划线或连字符。响应丢失时，同一管理员保持请求内容不变即可取回原记录。版本过期、请求号冲突或候选人资格变化返回 409，先取消编辑并回读。字段、范围、名单格式错误返回 400，权限不足返回 403，站点不匹配返回 404。
- 发布时若已进入班次，首批分派与排班在同一事务提交。站点启动时检查一次，随后约每秒按当前班次检查一次，每次最多变更 200 条未结案事件。未分派的新事件由当班人员接手，自动分派过的事件随轮班或资格变化交接，责任人未变时不重复写入。已结案及最后一次由人工分派或解除的事件保持原状。重启只接续当前班次，不补造停机期间的轮班记录。

### 个人通知

在线管理账号需同时拥有 `audit_read` 和 `alert_handle` 才能在「会话安全」查看「我的通知」。站内通知与外部 Webhook 独立，关闭自动排班仍可收到人工分派及超时消息。每人只可查看和标记本人在本站的消息，管理员也遵守此限制。

- `GET /security/notifications?unread=true&limit=25` 仅看未读。省略 `unread` 或传 `false` 查看全部。响应中的 `unread_count` 覆盖本人的全部页面。列表按编号降序，下一页使用 `before_id`。读取列表不会标记已读。

```json
{
  "items": [{"id":9,"incident_id":43,"kind":"assigned","recorded_at_ms":1798790400123,"read_at_ms":null}],
  "next_before_id": null, "unread_count": 1
}
```

- 分派或交接时，接手者收到 `assigned`，原责任人收到 `handed_off`，解除分派只通知原责任人。站点先结算超时，再变更责任人。结算时如有责任人，该账号收到 `ack_overdue` 或 `resolution_overdue`，`recorded_at_ms` 为相应截止时刻。无人负责时不补发给后来接手的人。
- 选择「标为已读」或向 `POST /security/notifications/9/read` 提交空 JSON 对象 `{}`。成功返回该消息，`read_at_ms` 保留首次标记时间，重试或重启后不变。此操作不确认或结案。消息不存在或属于他人时返回 404，传入账号、时间或其他字段返回 400。可用操作审计的 `security.read` 和消息编号核对。

### 交接审计

在线管理站点中具备 `audit_read` 的账号可在「会话安全」核对「排班变更记录」及「交接审计」。

- `GET /security/duty-schedule/history?limit=25` 按版本降序返回已提交的排班变更记录。响应含 `items` 和 `next_before_revision`，下一页传入 `before_revision`。操作审计按 `security.schedule` 和排班版本核对人工修改。
- `GET /security/handovers?limit=25` 按交接编号降序返回本站所有事件的分派、交接和解除记录，下一页将 `next_before_id` 的值传入 `before_id`。以下为 `limit=1` 时第 43 号事件由第一班交给第二班的记录。

```json
{
  "items": [{
    "id": 6, "incident_id": 43, "revision": 2, "actor_id": "@rotation",
    "previous_assignee_id": "alice", "assignee_id": "bob", "reason": "rotation",
    "schedule_revision": 1, "shift_start_ms": 1798790400000,
    "recorded_at_ms": 1798790400123, "request_id": "@rotation/43/2"
  }],
  "next_before_id": 6
}
```

- `revision` 为该事件的分派修订。交接前无人负责时，`previous_assignee_id` 为 null，解除分派后 `assignee_id` 为 null。人工记录为 `manual`，排班版本和班次起点均为 null。自动记录的操作人为 `@rotation`，请求号由事件编号和分派修订组成，`reason` 区分首次自动分派 `automatic`、轮班或修改排班后的交接 `rotation`、人员不可用或恢复后的调整 `unavailable`。分派记录、交接索引与对应的个人通知在同一事务提交。
- 排班历史、交接审计及个人通知均默认每页 25 条，`limit` 可选 1 至 200。下一页沿用筛选条件，传入返回的正整数游标并排除该条记录。末页游标为 null。未知、重复或格式错误的参数返回 400。

### 处置时效统计

`GET /security/incident-stats?from_ms=1798410600000&to_ms=1798497000000` 需要在线管理和 `audit_read`。按本站事件建立时间 `opened_at_ms` 选取左闭右开区间，认证事件从达到阈值起算，其他事件从首次故障或拒绝起算。两端可分别省略，默认覆盖全部历史。时间必须是非负整数毫秒，指定结束时间时须晚于起点。工作台可切换全部、最近 24 小时、7 天或 30 天，统计独立于事件列表的筛选和分页。

```json
{
  "total": 6, "open": 2, "acknowledged": 1, "resolved": 3,
  "unassigned": 1, "ack_overdue": 2, "resolution_overdue": 1,
  "avg_ack_ms": 90000, "avg_resolution_ms": 720000
}
```

- 待确认、已确认未结案和已结案三项相加为总数。`unassigned` 只计尚未结案且当前无人接手的事件。
- 两项超时数分别计入历史超时和已到期尚未被后台扫描的事件。同一事件可以在两项中各计一次，结案后保留历史超时。
- 平均确认耗时从建立算到确认，平均结案耗时从确认算到结案。每项仅统计完成该阶段的事件，按毫秒截去小数，时钟回拨产生的负值按 0 处理。无样本时返回 null。

### 管理员恢复

仍有其他有效管理员时，优先请其在「账号管理」为目标账号重新签发。若所有管理员都无法登录，由有权读写本站数据库的 Unix 本机运维人员执行恢复。没有远程恢复接口。只可为**已存在且启用的管理员**换发个人令牌，无法新建账号、提权或解除停用。

1. 核对站点、TimescaleDB 备份、文件权限和系统时间。配置文件必须显式指定 `site.id`、唯一的数据库 URL 来源以及 `http.manage_accounts = true`。命令忽略 `IOTA_CONFIG_*` 覆盖，仍会读取配置指定的 URL 环境变量或文件，按配置中的期限签发令牌。请确认这些值指向目标站点。恢复只校验现有 TimescaleDB 的扩展、schema 版本、对象和 hypertable 时间列，不初始化、迁移或修复数据库，也不重放设备事件。
2. 选用仅运维人员可访问的目录和不存在的输出文件。以下命令以已安装的 `iota` 和管理员 alice 为例。

```sh
iota recover-admin --config /etc/iota/site.toml --actor-id alice --output /run/iota-private/alice.token
```

3. 命令以 0600 权限独占新建文件，标准输出和错误流不显示令牌。提交时重新核对管理员角色、启用状态和修订号，发生并发变更则拒绝恢复。账号修订、期限和 `account.recover` 审计结果在同一事务提交。失败时回滚并尝试清理新文件。进程异常中断时先核对文件与审计，不要仅凭文件存在判定成功。
4. 安全交付新令牌，登录后核对「操作审计」中 `@local-recovery` 的记录、目标账号与时间，并按站点的秘密管理流程清理交付文件。旧令牌与关联会话立即失效。恢复后请核对其他管理员的可用性。限制数据库、备份和恢复目录的系统权限，保留本机运维人员的访问记录。

## 静态个人账号

[多用户示例](../examples/site-users.toml)只监听本机，关闭 Broker、MQTT、Linux Agent 和已发布流程的在线运行。示例启用 alice、bob、chen，分别负责告警处理、处理兼审计、独立审计。dana 和 eli 默认停用。

1. 给每个启用的账号独立生成高熵随机令牌，建议将 32 个随机字节编码为十六进制。通过受限的凭据管理渠道分发。令牌仅允许非空、可见的 ASCII 字符，排除空白和逗号。请勿复用共享令牌或将同一身份重新分配给其他人。
2. 通过服务管理器把令牌注入站点进程的环境变量。示例需要 `IOTA_HTTP_ALICE_TOKEN`、`IOTA_HTTP_BOB_TOKEN`、`IOTA_HTTP_CHEN_TOKEN`。配置只保存变量名。保护进程环境、数据库和备份。受管 Mosquitto 的配置检查、启动和信号子进程会排除配置中的 HTTP 令牌变量、默认共享变量、`site.database_url_env` 指定的变量、`IOTA_TIMESCALE_URL` 和数据库 URL 配置覆盖变量。
3. 在仓库根目录运行 `cargo run --locked -q -p iota -- serve --config examples/site-users.toml`。用浏览器打开 `http://127.0.0.1:8080/`，输入站点 ID `lab` 和个人令牌，核对右上角的账号和角色。远程访问应由可信的 TLS 入口保护，避免把明文 HTTP 暴露到网络。代理应关闭 Authorization 头和请求体日志。
4. 停用时设置 `enabled = false` 并移除对应凭据。轮换时替换环境变量的值。**账号、角色和令牌变更都在重启站点后生效**。用新令牌回读身份，再验证旧令牌或停用账号返回 401。工作台断开连接会清除页面中的会话和交接信息，令牌本身仍由站点配置管理。

单个账号条目示例

```toml
[[http.users]]
actor_id = "bob"
token_env = "IOTA_HTTP_BOB_TOKEN"
roles = ["operator", "auditor"]
enabled = true
```

`actor_id` 区分大小写，长度为 1 至 128 字节。首字符为 ASCII 字母或数字，后续还允许 `._@-`。账号和变量名在整个列表内唯一，停用账号也保留这些标识。`enabled` 默认为 true，停用账号无需设置环境变量。变量名使用 ASCII 字母、数字和下划线，首字符不能是数字。使用专用变量名，避免占用 `PATH` 或 `IOTA_CONFIG_*` 等已有变量。

在未初始化在线管理且开关关闭时，只有省略 `http.users` 才沿用[单用户配置](../examples/site.toml)中的令牌、身份和权限。显式配置账号后，旧令牌和全局权限退出认证与授权。空列表、全员停用、重复账号或变量名、未知字段、非法或重复角色、空角色列表、启用账号令牌缺失或重复都会阻止启动。静态模式在打开数据库前完成凭据校验。切换为多人模式时，请另行处理原共享身份持有的草稿，旧记录保留原归属。

## 身份与权限

以下路径统一以 `/api/v1/sites/{site_id}` 为前缀。请求携带唯一的 `Authorization: Bearer <令牌>`，在线模式也可使用会话令牌。缺失、无效或重复凭据返回 401，站点不匹配返回 404，权限不足返回 403。前端传入的身份和角色不能授予权限。静态资源、`/healthz`、`/readyz` 公开。

`GET /me` 返回当前账号、角色和有效权限。单用户模式的 `roles` 是空数组，权限以服务端配置为准。工作台在登录后读取权限，令牌不会写入 URL 或浏览器本地存储。以下示例为静态多用户模式。

```json
{
  "site_id": "lab",
  "actor_id": "bob",
  "roles": ["operator", "auditor"],
  "permissions": {
    "alert_handle": true,
    "audit_read": true,
    "draft_read": false,
    "draft_edit": false,
    "approve": false,
    "publish": false
  }
}
```

所有已认证的本站账号都可查设备、事件、运行、命令状态、活动流程和 Linux Agent 告警概况、队列。多角色权限取并集。需要职责分离时，将编辑、审批、发布分配给不同账号，系统允许同一账号兼任多种角色。

| 角色 | 增加的权限 | 允许的操作 |
|---|---|---|
| viewer | 无 | 基础只读查询 |
| operator | alert_handle | 确认 Linux Agent 告警、写处理记录、标记已处理。处理安全事件、分派和使用个人通知另需在线管理和 audit_read |
| auditor | audit_read | 查看站点操作、告警处理说明、审批和草稿丢弃审计。在线管理还可查看认证告警、通知队列、归档状态、安全事件、排班及其变更记录、分派历史、交接审计、处置时效和策略审计 |
| editor | draft_read、draft_edit | 查看流程工作台，编排、保存、更新、试跑及丢弃本人草稿 |
| approver | draft_read、approve | 复核指定候选、审批、撤销本人未消费的审批 |
| publisher | draft_read、publish | 确认设备清单、发布已审批流程、暂停和恢复 |
| admin | 全部六项，在线管理模式另有 account_manage | 在线管理可修改排班，仍执行站点、消息归属、草稿归属、修订和审批消费检查 |

## 设备管理与自动化

连接时输入站点 ID 和令牌本身，省略 `Bearer` 前缀。工作台根据 `GET /me` 的权限显示导航。有 `draft_read` 的账号默认进入「设备管理」，其余账号默认进入「Linux Agent」，同样可以切到「设备管理」。在线管理账号可在「会话安全」跳转到当前有权查看的模块。

「设备管理」的机柜插图用于标识站点，在线数量按本站全部设备计算。列表优先显示清单顺序中的第一个数值点位，没有数值时显示布尔点位。展开设备可查看全部点位。

「会话趋势」按采样顺序展示本页本次登录期间读到的最近 60 个数值样本。重复读取同一报告不增加样本，至少两次不同的报告才绘制曲线。手动刷新或轮询可能跳过中间报告，曲线横轴不代表等长的时间。连接换代、清单升级、主要点位变化或重新登录会重新计数。

1. 在「设备管理」按在线或离线状态筛选，输入设备 ID 或点位名称搜索，也可按采样时间或点位数排序。状态按钮显示本站总数，列表显示筛选结果，每页 20 台。默认手动刷新，可选每 5、15 或 60 秒刷新。离开该视图或切到后台时暂停自动刷新。
2. 展开设备核对点位、连接代次、报告序号和命令证据。最近采样来自设备的 `sampled_at_ms`，按浏览器本地时间显示。「更新于」表示浏览器读取快照的时间。离线设备保留离线前的读数，连接换代或清单升级后等待新报告。连接在线也可能暂无采样。刷新失败时页面提示错误并保留上次快照，断开登录会清除列表和筛选条件。
3. 有 `draft_read` 时可筛选待确认的清单。持有 `publish` 的账号展开设备，核对点位和版本后点击「确认清单」。此操作只登记指定清单版本的确认记录。清单版本有变化时，刷新并重新核对。
4. 切到「自动化」，温控表单提供已确认的温度点和风扇候选。试跑结果列出读取点位、拟写入点位和审批条件。展开案例按虚拟时间检查节点和分支，可另行查看版本差异与路径 JSON。运行记录展示已保存的运行状态、事件编号和命令 ID。页面顶部的在线执行状态来自站点的 `run_published` 配置。

「未到终态」表示案例输入已经结束，流程尚未结束或触发告警。例如内置温控试跑每 15 秒提供一份温度报告，表单默认允许的最大间隔为 5 秒，连续高温的计时会重置。即使站点允许提交审批，也应核对具体案例是否覆盖了预期动作。

## 跨人复核与发布

1. 编辑者使用「生成并试跑」后，把「试跑引用」中的完整 JSON 交给本站审批人。引用包含 `draft_id`、`revision`、`report_id`。报告 ID 是内容指纹，授权来自审批人的角色。交接只需引用，双方各自保管令牌。
2. 审批人在「复核他人草稿」粘贴引用，点击「读取并试跑」。`POST /drafts/{id}/simulate` 接收 `revision` 和 `report_id`，返回草稿和试跑结果。普通草稿列表及详情始终按所属账号过滤。缺少跨人复核权限或引用不完整返回 403，修订或报告不匹配返回 409。
3. 核对流程图、读写点位和预览后点击「审批草稿」。`POST /drafts/{id}/approve` 使用 `draft_revision` 和 `report_id`，站点重新试跑并校验资格，记录审批人和签发时间。默认有效期一小时。编辑者已修改候选时，应重新获取引用并复核。
4. 发布人接收流程 ID 和审批 ID，在「发布已审批流程」中提交。`POST /flows/{id}/publish` 使用 `approval_id` 回读审批与持久化草稿。重复消费返回 409。软件发布与在线运行分别控制，示例的 `run_published` 保持关闭。

个人账号的审批与发布均拒绝内联 `draft`。兼容的 `POST /approvals` 接收 `draft_id` 和完整外部审批包，校验审批人、草稿、报告引用、策略及有效期。外部包中的报告与签发时间由提交方提供，此入口没有执行工作台的站点重跑。发布若携带完整审批包及 `draft_id`，必须与已存审批逐项匹配。个人账号的工作流时间校验用站点时钟，旧接口要求的 `now_ms` 字段仍需传入。单用户兼容接口保留离线虚拟时间和内联草稿路径。

## 追踪操作

审计员在「操作审计」按操作人 ID 精确筛选并翻页。也可以请求 `GET /audit/operations?actor_id=bob&limit=50`。按操作编号降序返回，`limit` 默认 50，范围 1 至 100。下一页保留筛选条件，传入 `before_id=<next_before_id>`，不包含该编号。末页游标为 null。未知参数、空操作人、无效游标或页大小返回 400。

```json
{
  "items": [{
    "id": 42,
    "site_id": "lab",
    "actor_id": "bob",
    "roles": ["operator", "auditor"],
    "action": "alert.handle",
    "resource": "/api/v1/sites/{site_id}/linux-agent/alerts/actions",
    "recorded_at_ms": 1798497000000,
    "status_code": 200,
    "target": "handoff-42"
  }],
  "next_before_id": null
}
```

已认证、站点匹配的写请求在授权和解析正文前追加开始记录，随后单独追加结果。范围包括会话创建与撤销、账号创建、角色修改、启停与令牌变更、告警处理、通知死信重试、排班变更、标记个人通知已读、安全事件人工分派与处置、清单确认、编排、草稿保存、更新和丢弃、审批签发与导入、撤销、发布、暂停和恢复。响应头 `X-IoTA-Operation-Id` 可与页面操作编号对应。通过认证后的拒绝、输入错误和冲突也有记录。读请求、只读试跑、认证失败和跨站点请求不进入这份操作审计。

- 角色按请求认证时的授权保存，时间为站点记录的 Unix 毫秒。资源使用固定路由模板。成功时 `target` 可关联会话编号、目标账号、告警 `request_id`、死信编号、安全事件编号、排班版本、个人通知编号、清单设备 ID、草稿 ID、审批 ID 或流程 ID。失败、标识过长或含控制字符时为空。不要把敏感信息写进业务标识。操作审计不保存令牌、请求正文或告警备注。
- 操作编号代表请求。重试会产生新编号。[告警处理历史](device-protocol.md#人工告警处理与审计)仍按原 `request_id` 幂等去重，业务变更以对应业务记录为准。
- 开始记录写入失败返回 503 `audit_unavailable`，业务未执行。结果写入失败返回 503 `outcome_unknown`。业务事务与操作记录分开提交，进程中断或请求仍在执行时也可能看到 `status_code: null`。先按操作号、时间及业务记录核对结果，避免直接重复提交。

## 审计归档

在 Unix 主机用 `iota archive-audit` 从现有 TimescaleDB 导出本站的操作审计、认证失败统计、策略审计、排班与交接历史、安全事件处置和通知死信重试记录。配置文件必须显式指定 `site.id` 和唯一的数据库 URL 来源。命令忽略 `IOTA_CONFIG_*` 覆盖，仍会解析配置指定的 URL 环境变量或文件。旧 SQLite 文件不能作为输入。已导出的 JSONL 版本 1 至 6 仍可用 `iota verify-audit` 离线校验，无需数据库或站点配置。

```sh
iota archive-audit --config /etc/iota/site.toml --output /var/lib/iota-private/lab-001.audit.jsonl
iota verify-audit --input /var/lib/iota-private/lab-001.audit.jsonl
```

- 手工与自动归档都使用独立的 PostgreSQL 连接，在同一个 `REPEATABLE READ READ ONLY` 事务内校验现有扩展、schema 和 hypertable，按站点分批读取记录。空库、结构不兼容或本站没有账号及审计证据时导出失败，不建表或迁移。请选用受信目录中的新路径。输出文件权限为 0600，拒绝覆盖已有文件或链接。
- 快照覆盖本站所有操作及其已提交结果，包括 `status_code` 为 null 的未决操作，还包括所有保留的认证失败窗口，含未达到告警阈值的窗口。正在累计的窗口与未决操作在下一次归档中可能更新。
- JSONL 格式 `iota.audit`。仅含原有审计与认证窗口证据时手工导出版本 1，自动归档版本 2。首行 `header` 包含站点、数据库版本和导出时间。新快照的 `schema_version` 为 TimescaleDB 站点表结构版本 1，`version` 为独立的 JSONL 格式版本。随后依次写入按编号升序的 `operation` 和按开始时间升序的 `auth_window`。最后一行 `summary` 包含 `operations`、`auth_windows` 计数和此前全部行的 SHA-256 校验值。单行最多 1 MiB。导出不包含令牌、凭据摘要、会话表、请求正文或业务表。完整业务恢复仍需站点数据库备份。
- 本站没有排班记录，已有策略审计、分派、处置、超时升级或认证异常以外的安全事件时导出版本 5。认证窗口后按编号写入 `policy_audit` 和 `incident`。事件的 `escalation` 包含建立时间、级别、确认与结案期限、结案时长和两次超时记录。每个事件后依次写入按阶段排序的 `escalation_event`、按编号升序的 `dead_letter`、各自按修订号升序的 `incident_assignment` 和 `incident_action`。
- `escalation_event` 保存截止时间、当时级别及成功投递的领取时间 `delivered_at_ms`，尚未确认送达时为 null。升级死信附带 `escalation_stage`。死信内的 `retry` 为 null 或含 `actor_id`、`request_id`、`recorded_at_ms` 的回执。末行增加 `policy_audits`、`incidents`、`escalation_events`、`dead_letters`、`notification_retries`、`incident_assignments` 和 `incident_actions` 计数。保留脱敏策略摘要、分派人员、恢复时间和人工处理说明，排除配置比较摘要和通知目标。后续变更在新快照中体现。
- 本站有排班历史时导出版本 6，即使当前已停用排班。策略审计后、事件前按版本升序写入 `duty_schedule`，末行增加 `duty_schedules` 计数。`incident_assignment` 增加交接原因，有原责任人时记录 `previous_assignee_id`，自动分派还记录排班版本和班次起点。校验器兼容版本 1 至 6，版本 6 还核对前后责任人与排班依据。个人收件箱及已读时间不导出，标记已读的 HTTP 操作审计仍保留。
- 两条命令成功时均输出 JSON 摘要。校验可离线执行，检查格式、顺序、计数和内容完整性，失败以非零状态退出。校验值无法证明文件出自可信人员，归档未加密、未签名。请在受保护的存储中保管文件和可信摘要。手工导出始终产生全量快照，原库持续保留记录。

### 自动归档与保留策略

自动归档默认关闭。Unix 站点启用 `http.manage_accounts = true` 后，可在[在线管理配置](../examples/site-managed.toml)加入以下设置，并用 SIGHUP 重载。请为不同数据库分配独立目录，避免同名站点共用保留记录。

```toml
[http.audit_archive]
directory = "/var/lib/iota-private/audit"
interval_secs = 86400
keep_last = 7
max_age_days = 30
```

- `directory` 必填。进程可按 0700 权限创建目录。已有目录须为真实目录，组和其他用户不可写。归档任务在站点服务锁外独立执行，使用目录锁协调并发导出。
- `interval_secs` 默认为 86400 秒，范围 1 至 31536000。启动或策略重载后，按当前目录中本站最近一次校验通过的自动快照计算剩余等待时间。没有有效快照或已经到期时立即尝试。
- 新快照完整写入、发布并通过回读校验后才轮换。按时间从新到旧保留最多 `keep_last` 份（默认 7，范围 1 至 1000），达到 `max_age_days` 个 24 小时的旧副本也会清理（默认 30，范围 1 至 3650）。两项上限在成功轮换时执行，始终保留刚校验的新快照。修改保留上限会在下次成功生成新快照时执行。
- 新自动快照使用 `iota.audit` 版本 2、5 或 6，轮换兼容已有版本 3 和 4，头部含 `automatic=true`，文件名包含站点摘要和时间戳。可用同一 `verify-audit` 命令校验。清理只处理文件名、站点、时间戳、自动标记和完整性均符合的普通单链接文件。跳过手工文件、其他站点、未来时间、损坏文件和软硬链接。切换目录后旧目录由运维人员管理。
- 保留策略仅适用于自动快照。源库的操作审计、策略审计、安全事件、排班与交接记录、个人通知、处置记录、升级通知证据、认证历史、通知队列、死信和重试历史不会因轮换被清理。请监控数据库和归档目录的可用空间。

## 数据库升级与验收

**升级前先备份站点数据库并验证可恢复性。** 使用 PostgreSQL/TimescaleDB 的备份工具，在禁止外发命令的隔离环境中验证恢复结果。IoTA 的审计导出只保留站内审计证据，`recover-admin` 只换发管理员令牌。两者均不提供整库恢复。站点启动可以初始化空库，归档与管理员恢复命令只接受已初始化且兼容的数据库。

[归档测试](../crates/iota/tests/audit_archive.rs)、[管理员恢复测试](../crates/iota/tests/admin_recovery.rs)、[归档故障事务测试](../crates/iota-storage/tests/postgres_archive.rs)和[自动归档进程测试](../crates/iota/tests/security_process.rs)使用独立的 TimescaleDB 测试环境，覆盖跨站隔离、只读快照、轮换、修订冲突、故障回滚，以及热重载和重启后的故障状态。运行方式见 [README](../README.md#开发验证)。

以下测试在本机运行，涉及持久化的用例使用独立的 TimescaleDB schema，不连接真实设备。

- [账号存储](../crates/iota-storage/tests/postgres/accounts.rs)、[在线账号接口](../crates/iota-http/tests/accounts.rs)、[权限矩阵](../crates/iota-http/tests/users.rs)和[启动检查](../crates/iota-site-runtime/tests/http_users.rs)覆盖账号引导、令牌轮换、重启和撤权。
- [安全策略](../crates/iota-storage/tests/postgres/security.rs)、[可信代理](../crates/iota-http/src/proxy.rs)、[通知队列](../crates/iota-storage/tests/postgres/security_ops.rs)、[通知投递](../crates/iota-site-runtime/tests/notifications.rs)和[死信重试](../crates/iota-storage/tests/postgres/dead_letters.rs)覆盖来源限制、策略变更、失败重试及并发领取。
- [升级策略与截止时间](../crates/iota-storage/tests/incident_escalation.rs)、[排班与交接](../crates/iota-storage/tests/incident_duty.rs)和[安全事件接口](../crates/iota-http/tests/security_ops.rs)覆盖超时升级、自动分派、跨连接并发发布排班和首次已读回执。
- [工作流接口](../crates/iota-http/tests/router.rs)、[操作审计](../crates/iota-storage/tests/postgres/operations.rs)和[告警审计](../crates/iota-storage/tests/postgres/alert_audit.rs)覆盖人员权限、审计回读及事务失败。

### 工作台浏览器回归

使用独立、可销毁的测试库，在 `public` 中预先启用 TimescaleDB 扩展。测试账号需要能创建和清理 schema。通过受限环境变量 `IOTA_TIMESCALE_TEST_URL` 提供测试库 URL，禁止使用生产连接。缺少该变量时，依赖数据库的 Rust 测试会提前返回，Python 脚本会报错。

安装本机 Chrome 并激活 Python 虚拟环境后，从工作区根目录执行以下命令。脚本通过 Playwright 启动无头 Chrome，使用独立的临时站点和本机回环端口。

```sh
: "${IOTA_TIMESCALE_TEST_URL:?请先配置独立的 TimescaleDB 测试库}"
python3 -m pip install playwright 'psycopg[binary]'
cargo build --locked -p iota -p iota-linux-agent
python3 -B crates/iota-http/tests/agent_workbench.py
python3 -B crates/iota-http/tests/monitoring_workbench.py
python3 -B crates/iota-http/tests/studio_workbench.py
```

[站点工作台](../crates/iota-http/tests/agent_workbench.py)检查身份、权限、值班交接、审计与重启恢复，在 Unix 上还会启动临时 Linux Agent。[监测工作台](../crates/iota-http/tests/monitoring_workbench.py)检查历史和告警，[流程画布](../crates/iota-http/tests/studio_workbench.py)检查编排、调试及草稿保存。
