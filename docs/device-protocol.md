# IoTA 设备接入协议 v1

**M1 设计草案。** 当前已实现 `iota-protocol` 的离线 JSON 解码、领域归一化、内存会话门控和命令生命周期边界。`iota-site` 提供纯领域事件投影和版本化恢复边界，`iota-storage` 已提供 TimescaleDB 事件与发件箱适配器，`iota-site-service` 已组合本地站点服务和有界 transport-neutral 发件箱处理，`iota-scheduler` 已将已提交适配事件重放结果与命令事件、发件箱、流程游标和运行记录原子提交，`iota-device` 与 `iota-mqtt` 已提供统一设备接入和 MQTT Broker 边界，`iota-mqtt` 使用 `rumqttc`，`iota-broker` 使用 `rumqttd`。站点配置装配、客户端 TLS 校验、环境变量凭据轮换、TLS 材料轮换和缺失材料的 fail-closed 撤销路径，以及外部 ACL 文件生成的本地前置已经完成。外部 ACL-capable Broker 的本机进程部署回读和模拟设备 preflight 已完成。[Q8B 实板](q8b-resident.md)已验证实验室 MQTT 只读上报、主题 ACL、Broker 侧 CRL 生效和证书换代。生产部署、生产凭据撤销与实板控制仍待验收。示例数值只用于协议测试，不能直接作为硬件安全阈值。

离线适配层拒绝未知字段、重复 JSON 键、未知主版本、非法标识、超出安全整数范围的计数器、错误类型或数值范围、只读点写入、旧清单版本、未登记设备、未上线报告、旧会话、重复或乱序报告。归一化时还要求报告或命令主题与清单主题拥有相同的站点和设备。拒绝路径不会推进内存中的会话游标。内存注册表会保留命令、回执和目标读回证据，并将状态区分为等待回执、拒绝、未知、等待读回、已确认和已过期。同一命令的相同重投与回执重投幂等，同一点位的未决写入互斥。达到截止时间后，未确认命令保持过期证据，迟到回执被拒绝，新的人工命令可以在新截止时间下重新提交。`iota-device` 已提供不依赖具体传输的帧解码、命令编码、来源身份和生命周期契约，串口/RS485 已提供固定网关/总线/从站地址映射与独立会话边界，Linux Agent 已提供预登记设备/点位只读清单和独立主机健康告警边界。`iota-site-service` 将验证后的设备帧接入同一 TimescaleDB 事件流，并把 Linux 主机告警持久化为不可写设备的站内告警。`iota-mqtt` 固定 QoS 1 并拒绝跨站点、跨设备、错误 QoS、非法 retained 控制消息和入站 command。`rumqttc`/`rumqttd` 第三方封装已接入。串口/RS485 已有具体传输边界。`iota-device` 使用 `serialport 4.10.1` 提供同步 OS 端口包装，同时保留可注入的 `SerialIo` 以便离线回放。当前只验证帧处理和地址路由，未打开现场端口、未验证收发器方向控制，也未执行实板联调。独立 Linux Agent 支持通过 MQTT 或 Unix socket 把只读磁盘报告和主机告警送入站点。测试覆盖进程重启、采集失败、权限、告警和恢复。Q8B 已验证进程重启、整板正常重启和断网重连后的会话换代，整板断电恢复与生产凭据运维仍待验收。

## 串口 / RS485 线缆帧

网关总线使用固定二进制帧承载已登记子设备的 IoTA JSON 报文。帧布局为 `0xaa 0x55 | version:u8 | address:u16 big-endian | kind:u8 | payload_len:u16 big-endian | payload | crc16:u16 little-endian`。CRC-16/MODBUS 从 `version` 开始覆盖到 payload 末尾，最大 payload 为 16 KiB。`kind` 取 `manifest`、`availability`、`report`、`ack` 和平台下行的 `command`。入站 command 直接拒绝，地址只从网关配置映射取得，payload 不能改变站点或设备身份。

`SerialGatewayTransport` 对输入流支持半帧重组、粘包、噪声同步字节跳过和未知地址后的继续处理。CRC、版本、长度、地址和类型错误在领域状态变化前拒绝。命令发布先经过清单、会话、点位和截止时间检查，再写入线缆帧，重复 `command_id` 保留原 payload 并返回 `AlreadyRecorded`。

`SerialPortConfig` 还显式记录数据位、校验位、停止位和流控，避免把主机默认线路参数误当成协议契约。它只校验路径、波特率和非零读超时，`SerialPortIo::open` 才会触碰操作系统设备。测试默认使用 `MemorySerialPort`，因此工作区验证不会访问真实 `/dev` 设备。RS485 DE/RE 方向控制依赖外部收发器或平台驱动，目前没有在 IoTA 内部假定或实现。

## Linux Agent MQTT

[Q8B 云端直连](q8b-cloud.md)采用 MQTT 3.1.1、QoS 1 和独立的客户端证书。磁盘 Agent 使用 `--mqtt-url mqtts://主机:端口`、`--agent-id q8b`、`--tls-ca`、`--tls-client-cert` 和 `--tls-client-key`。明文仅限回环 IP 测试。省略 MQTT 参数时继续使用 Unix IPC。两种模式共用磁盘采样、阈值、状态目录和告警队列。

站点启用 `[mqtt]` 和 `[linux_agent]`，设置 `linux_agent.transport = "mqtt"`。只允许绑定本站的一个设备。普通 MQTT 订阅须显式列出其他设备，排除该绑定，见[站点示例](../examples/q8b/mqtt/site.toml)。Agent 专用订阅使用追加 `-agent` 的站点客户端 ID，复用站点的 TLS 配置。设备端和站点专用订阅都使用清洁会话。Broker 按[证书身份及主题 ACL](../examples/q8b/mqtt/acl)限制消息方向。

下表主题均以 `iota/v1/lab/q8b-disk/` 开头。发布者关闭 retain，接收端拒绝带 retained 标志的消息和非 QoS 1 消息。设备没有命令订阅。

| 主题后缀 | 方向 | 载荷与时序 |
|---|---|---|
| `manifest`、`availability`、`report` | Agent → 站点 | 沿用 v1 只读设备 JSON。每次正常采样重发完整快照。失败时报告离线，连接异常断开时由 Broker 发送离线遗嘱 |
| `agent/q8b/queue` | Agent → 站点 | [七字段队列快照](#队列快照)，上线、入队和出队时发送，另有 5 秒心跳。独立使用递增的快照序号 |
| `agent/q8b/alert` | Agent → 站点 | 当前队首的连接代次、原始告警时间和告警码。一次只等待一条回执 |
| `agent/q8b/receipt` | 站点 → Agent | 成功提交 TimescaleDB 事务或确认同一记录已存在后，原样回传告警载荷 |

告警和回执使用相同的 JSON 对象，最多 256 字节。只接受以下三个字段。两个数值均为 1 至 `MAX_COUNTER` 的整数，告警码为 `disk_low`、`disk_recovered` 或 `degraded`。

```json
{"boot_id":7,"occurred_at_ms":1700000000100,"code":"disk_low"}
```

站点以合法队列心跳确认 Agent 连接。只接收当前代次的在线状态和报告，只确认与新鲜快照的最早待发时间匹配的告警。错误主题、旧代次、重复或倒序快照均不能刷新心跳。连续 15 秒无新快照或订阅断开时，站点将 Agent 标为未就绪并关闭绑定设备的在线状态。站点单独重启时，仍在运行的 Agent 可沿用当前代次，用新快照和递增的报告序号恢复。

**告警投递**　沿用[板端持久化和站点去重](#离线告警与断线补发)。MQTT PUBACK 只确认一段传输。Agent 将告警交给 MQTT 客户端后开始计时，只有在截止前从回执主题收到与在途告警三个字段完全匹配的回执，才持久化出队。错误回执不延长计时。默认 5 秒超时后重连并以新代次重投，保留原时间和告警码。普通读数不补发。数据库写入失败时站点不回执，修复后需重启站点。工作台的人工处理独立于投递回执。

## Linux Agent IPC

Linux Agent 使用站点主机上的 Unix domain socket 与站点进程通信。当前适配器提供 `UnixLinuxAgentIpc` 连接器和可注入的 `LinuxAgentIpcIo`。线上帧使用 `IA | version:u8 | kind:u8 | received_at_ms:u64 big-endian | topic_len:u16 | body_len:u32 | topic | payload | crc32:u32 big-endian`，CRC-32 覆盖 version 到 payload。多字节整数均使用大端序，`body_len` 为主题与载荷的字节长度之和。

| kind | 方向 | 内容 |
|---|---|---|
| 1 | Agent → 站点 | 设备主题与原始 JSON，沿用清单、上线和报告契约 |
| 2 | Agent → 站点 | 旧版健康事件，空主题、1 字节告警码，站点不回执 |
| 3 | Agent → 站点 | 需要确认的告警，空主题、1 字节告警码及 8 字节当前连接 `boot_id` |
| 4 | 站点 → Agent | 持久化回执，回显对应 kind 3 的时间戳、告警码和 `boot_id`，重新计算 CRC |
| 5 | Agent → 站点 | 队列状态快照，空主题、UTF-8 JSON 对象，站点不回执 |

告警码 1 为 `disk_low`，2 为 `disk_recovered`，3 为 `degraded`。kind 3 和 4 的 `received_at_ms` 保存告警首次入队的时间，时间戳和连接代次均需在 1 至 `MAX_COUNTER` 范围内。告警回执不进入设备命令或命令 ACK 路径。

IPC 不携带可改变归属的 `agent_id`，身份来自站点配置。设备帧进入 `LinuxAgentContract` 的只读白名单，未知 Agent、设备、点位、带有 `rw` 的清单、错误主题、旧会话以及重复或乱序报告在站点状态改变前拒绝。合法设备帧经 `SiteService::ingest_live_frame` 按站点提交顺序进入摄取事务，健康帧交给 `record_linux_agent_health`。健康告警不能产生命令。`LinuxAgentTransport` 支持半帧、粘包和 CRC 校验，拒绝的帧不会推进会话游标。

启用 Agent 时，站点在 HTTP 开始服务前检查绑定设备，并在 IPC 断开时再次核对。对仍在线的绑定设备补写同代次离线事件，保留原代次和序号。新连接的设备上线和报告必须使用更大的代次。未绑定的设备不受影响。详见[重启与断连测试](../crates/iota-site-runtime/tests/linux_agent_runtime.rs)。

### 独立进程与只读磁盘采集

工作区提供前台程序 [iota-linux-agent](../crates/iota-linux-agent/src/main.rs)。每个实例监测一个绝对路径所在的本地文件系统，服务一个站点连接。通过 `fs2::available_space` 查询普通用户可用字节数。采集不遍历目录、不读取文件内容、不写入被测目录。socket 和检查点使用各自的专用目录，需预先创建。若监测独立分区，应确认路径仍挂载到目标文件系统，路径本身不校验挂载身份。

配套 unit 的启动参数如下，等同于 CLI 默认值。

```sh
/usr/libexec/iota-linux-agent \
  --socket-path /run/iota/linux-agent.sock --socket-mode 0660 \
  --state-dir /var/lib/iota-linux-agent \
  --site-id lab --device-id host-disk --disk-path / \
  --interval-ms 5000 --ack-timeout-ms 5000 --low-bytes 1073741824 --recover-bytes 2147483648
```

站点在 `[linux_agent]` 设置 `enabled = true`，使用[示例绑定](../examples/site.toml)中的 `host-01`、`lab`、`host-disk` 和 `disk_available_bytes`。Agent 不携带站点令牌。连接后先发送版本 1 清单和队列快照，有积压时从队首开始补发。队列有空间时立即采样，成功后发送上线消息和完整报告。清单中只有一个只读点位。

```json
{"revision":1,"points":{"disk_available_bytes":{"type":"number","unit":"B","min":0,"access":"r"}}}
```

采样间隔允许 1 到 86400000 毫秒，错过周期时跳过积压。阈值为整数字节，要求 `0 < low_bytes < recover_bytes`。每次状态变化只产生一条对应告警。

| 采样结果 | 状态与站点证据 |
|---|---|
| 正常状态下可用字节数小于低阈值 | 记录 `disk_low`。读数为零也属于有效采样 |
| 两个阈值之间，含低阈值 | 保持原状态，继续上报读数 |
| 低空间状态下可用字节数大于等于恢复阈值 | 记录 `disk_recovered` |
| 无法获取统计值 | 首次失败记录 `degraded`。已上线的设备发离线消息，停止发送报告，保留原低空间状态 |
| 读取重新成功 | 上线并继续本会话序号，按实际读数判断是否触发低空间或恢复 |

站点把主机健康事件写入 `site_health_alerts`。连接正常时，磁盘告警本身不改变 `/readyz`。可在站点库中按时间回读告警。

```sql
SELECT occurred_at_ms, code FROM site_health_alerts
WHERE site_id = 'lab' AND agent_id = 'host-01'
  AND code IN ('disk_low', 'disk_recovered', 'degraded')
ORDER BY occurred_at_ms, code;
```

Agent 独占私有状态目录（0700），用临时文件原子替换 `state.json`，在对外发布前持久化递增的 `boot_id`。每次连接的报告序号从 1 开始。进程重启保留告警状态。目录被占用、状态损坏、设备主题或采样路径不匹配时拒绝启动。状态文件与该设备的历史会话配套，丢失后需要重新登记。

### 离线告警与断线补发

1. Agent 在站点离线期间继续采样。每次产生告警时，把告警状态、发生时间和待发队列一起写入 `state.json`，持久化成功后才发送。队列只保存三种健康告警，历史磁盘读数不补发。
2. 新告警使用当前毫秒时间和上一条告警时间加 1 的较大值。即使时钟回拨或同一毫秒发生多次变化，时间戳也严格递增。队列清空后仍保留上次时间，重试沿用原时间戳。
3. 每次只发送队首一条。站点在同一 PostgreSQL 事务内按 `(site_id, agent_id, code, occurred_at_ms)` 插入并核对记录，提交成功后释放站点锁，再发送回执。相同记录重投仍可得到确认。连接代次用于校验队列帧和回执，不参与去重。
4. Agent 只有在截止前收到完全匹配的回执才移除队首，保存成功后继续发送下一条。未确认时仍可采样和排队。重连或重启后使用新的 `boot_id` 从队首重试。IPC 模式遇到断线、错误或过期回执、意外下行数据、写入等待超过 2 秒时，关闭该连接并保留未确认队列。SIGINT 或 SIGTERM 时，已上线的 IPC Agent 尝试发送离线状态并清理自己的 socket。

`--ack-timeout-ms` 默认 5000，范围 1 至 86400000 毫秒。IPC 从告警帧写完后起算，分片到达不会延期。[MQTT 模式](#linux-agent-mqtt)从告警交给客户端后起算。提交失败时站点不回执，停止该接收线程并降低就绪状态，修复数据库后需重启站点。回执写入失败只触发重连。连接就绪时仍可能有积压，可通过[队列状态接口](#告警查询与队列状态)核对。

队列上限为 **1024 条**，包括正在等待回执的告警。满载时 Agent 写日志并暂停采样，继续监听和补发，收到有效回执腾出空间后立即恢复。未确认记录不会被覆盖，暂停期间发生并消失的变化无法追溯。状态目录需有足够空间写入临时文件，检查点写入失败会使进程退出。

**升级顺序**　先升级站点，再升级 Agent。新站点兼容只发送 kind 2 或 kind 3 的旧 Agent。不了解 kind 5 的旧站点会拒绝新 Agent 的连接。新 Agent 首次启动会把旧检查点中的 `last_alert` 按原时间加入待发队列并保存为版本 2。旧格式曾覆盖的告警无法找回。补发期间应保持站点配置中的 `agent_id` 和站点库不变，避免改变去重范围。

### 告警查询与队列状态

两个只读接口都使用站点 Bearer 令牌。下表以示例站点 `lab` 为例。站点会核对服务端 actor 和当前数据库服务的站点身份，无需审批审计或发布权限。成功返回 200 和 JSON，响应头为 `Cache-Control: no-store`。断线期间仍可查询。

| 路径 | 数据来源 | 适用问题 |
|---|---|---|
| `GET /api/v1/sites/lab/linux-agent/alerts` | 本站 TimescaleDB 已提交的健康告警和连接生命周期记录 | 哪些告警已入库，何时发生过断线 |
| `GET /api/v1/sites/lab/linux-agent/queue` | 当前配置的 Agent 通过 MQTT 或 IPC 上报的最近快照 | 还有多少条未确认，是否已暂停采样 |

#### 工作台只读监测

在站点首页连接后选择「Linux Agent」。当 `draft_read=false` 时，工作台直接进入监测页。查看队列和告警无需流程权限。人工处理和读取处理记录需要各自的权限，详见[人工告警处理与审计](#人工告警处理与审计)。

- **队列**　页面可见时约每 5 秒自动刷新一次，也可手动刷新。切换到流程页或隐藏浏览器标签页时暂停轮询。禁用 Agent、尚未收到快照和快照过期时，当前积压量未知。新鲜快照显示满载时，Agent 已暂停采样，等待队首告警确认出队。
- **历史告警**　按 Agent ID 和告警码精确筛选，可指定起止时间和每页条数。时间使用浏览器本地时区，起始和结束分钟内的记录均包含在内。例如起止都选当天 09:30，查询范围为 09:30:00.000 至 09:30:59.999。夏令时切换时，跳过的本地时间会提示无效，重复出现的时间按第一次出现计算。上一页和下一页使用已应用的筛选条件及游标。队列轮询不会改变告警页，手动刷新告警会回到第一页。

#### 告警分页

`alerts` 按 `occurred_at_ms`、`agent_id`、`code` 依次降序排列。补发告警沿用原发生时间，连接事件使用站点观察时间。可选参数如下。

| 参数 | 约束 |
|---|---|
| `agent_id`、`code` | 分别精确匹配，均不可为空或纯空白。无匹配时返回空页 |
| `from_ms`、`to_ms` | 毫秒时间，两端包含，允许单独指定。时间及游标时间均为 0 至 9223372036854775807 的整数，起点不能晚于终点 |
| `limit` | 每页 1 至 200 条，默认 50 条 |
| `before_ms`、`before_agent_id`、`before_code` | 三项同时提供，排除游标本身。首次查询全部省略 |
| `include_handling` | 默认 `false`，保留原响应。设为 `true` 时返回当前处理状态和修订号，以及当前身份和权限 |
| `status` | 仅在 `include_handling=true` 时可用。按 `open`、`acknowledged` 或 `resolved` 筛选后再分页 |

请求 `GET /api/v1/sites/lab/linux-agent/alerts?agent_id=host-01&limit=1` 的示例响应如下。

```json
{
  "items": [
    {"site_id":"lab","agent_id":"host-01","code":"disk_low","occurred_at_ms":1700000000100}
  ],
  "next_cursor": {"occurred_at_ms":1700000000100,"agent_id":"host-01","code":"disk_low"}
}
```

下一页保持筛选条件，追加 `&before_ms=1700000000100&before_agent_id=host-01&before_code=disk_low`。没有更多记录时 `next_cursor` 为 `null`。每页独立读取，补发可能在已浏览的时间范围内新增记录。核对断线期间的完整记录时，应在队列清空后重新查询该时间段。

#### 队列快照

Agent 在连接后、告警持久化入队和确认出队后发送 MQTT 队列消息或 IPC kind 5 帧。队列不变时每 5 秒再发送一次，独立于采样周期，满载暂停采样时仍可上报。载荷必须是下列 JSON 对象，七个字段都要提供。IPC 帧头时间表示生成快照的时间。

```json
{"boot_id":7,"seq":3,"pending_count":2,"capacity":1024,"oldest_pending_at_ms":1700000000100,"last_alert_at_ms":1700000000200,"ack_timeout_ms":5000}
```

同一连接的告警和快照必须使用相同的 `boot_id`。快照序号 `seq` 在连接内严格递增，允许跳号，独立于设备报告序号。站点校验范围、数量和时间关系，拒绝重复、倒序及旧代次帧。IPC 拒绝时关闭连接，保留上次有效快照并标为过期，重连要求更大的代次。MQTT 拒绝时丢弃该消息。快照不需要回执，不写入告警表、设备事件或命令发件箱。

`queue` 不接受查询参数。对应的 HTTP 响应示例如下。

```json
{
  "site_id":"lab","agent_id":"host-01","enabled":true,"connected":true,"stale":false,
  "queue":{
    "boot_id":7,"seq":3,"pending_count":2,"capacity":1024,
    "oldest_pending_at_ms":1700000000100,"last_alert_at_ms":1700000000200,
    "ack_timeout_ms":5000,"sampling_paused":false,
    "reported_at_ms":1700000000300,"received_at_ms":1700000000302
  }
}
```

- `pending_count` 包括已发出、尚未在 Agent 端确认出队的队首。站点发送回执后继续使用上次快照，直到 Agent 报告新数量。数量达到 `capacity` 时 `sampling_paused=true`。只有新鲜快照中的零才表示 Agent 上报队列已清空。
- `oldest_pending_at_ms` 在队列为空时为 `null`。`last_alert_at_ms` 在从未告警时为 `null`，队列清空后仍保留最近告警时间。逻辑告警时间可能因时钟回拨而领先于快照时间。`ack_timeout_ms` 为 Agent 实际采用的回执超时。
- `received_at_ms` 为站点收到快照的时间。IPC 的 `reported_at_ms` 来自帧头，MQTT 快照不含发送时间，两个时间均取站点接收时间。过期判断使用站点单调时钟。站点检测到断线或连续 15 秒无新快照时标记 `stale=true`，收到新快照才解除。MQTT 心跳超时还会使 Agent 未就绪。队列满载本身不改变 `/readyz`。
- 站点只在内存保留最后一份快照。启动后尚未收到快照或旧 Agent 从未上报时，`queue=null`、`stale=false` 表示未知。禁用时同时返回 `enabled=false`、`connected=false`、`agent_id=null`。已入库的历史记录仍可查。无需授予站点读取 Agent 私有目录的权限。

查询失败沿用 `{"error":{"code":"bad_request","message":"request is invalid"}}` 结构。令牌缺失或无效返回 401 `unauthorized`，站点不匹配返回 404 `not_found`，两项检查优先于参数校验。未知、重复、越界或不完整参数返回 400 `bad_request`。向 `alerts` 或 `queue` 查询路径写入返回 405 `method_not_allowed`。数据库查询失败返回 500 `service_error`，响应不含底层错误或路径。

[路由测试](../crates/iota-http/tests/linux_agent.rs)覆盖认证、站点隔离、筛选、同毫秒分页及错误码。[站点 HTTP 测试](../crates/iota-site-runtime/tests/linux_agent_runtime.rs)在本机通过 Unix socket 和 TCP 验证满载、回执、断线、重连与失效快照。

### 人工告警处理与审计

站点将 kind 3 告警提交到数据库后自动发出 IPC 回执。操作员可以稍后处理这条记录，即使 Agent 已断线或禁用。人工确认只表示有人接手，不会移除 Agent 队首、解除满载暂停、更新 `/readyz` 或向主机发令。`disk_recovered` 是独立的恢复事件，不会自动关闭先前的 `disk_low`。

在工作台「Linux Agent」的告警历史中，按处理状态筛选，从状态列打开详情。站点按[个人账号与角色](http-access.md)或[单用户配置](../examples/site.toml)提供操作。

| 权限 | 能做什么 |
|---|---|
| 有效的本站令牌 | 查看告警、处理状态、修订号和队列快照。告警列表不含处理说明 |
| `operator` 或单用户 `alert_handle = true` | 确认告警、添加记录和标记已处理。单用户默认关闭 |
| `auditor` 或单用户 `audit_read = true` | 查看处理历史和说明、操作审计、审批和草稿丢弃审计。单用户默认开启 |

这两项权限彼此独立，均无需 `draft_read`。每次操作的 `actor_id` 来自服务端绑定的令牌身份，`recorded_at_ms` 由站点记录。多角色取并集，`admin` 具备以上全部权限。共用令牌时无法区分实际操作人。请勿在处理说明中填写凭据或个人信息。

#### 确认与处理

以下请求均使用本站 Bearer 令牌，成功返回 200 和 JSON，响应头为 `Cache-Control: no-store`。以 `GET /api/v1/sites/lab/linux-agent/alerts?include_handling=true&status=open` 为例，若当前身份获准处理和查阅审计，响应可以是如下内容。

```json
{
  "items": [
    {"site_id":"lab","agent_id":"host-01","code":"disk_low","occurred_at_ms":1700000000100,"status":"open","revision":0}
  ],
  "next_cursor": null,
  "actor_id": "operator-1",
  "permissions": {"alert_handle":true,"audit_read":true}
}
```

将列表项的 `agent_id`、`code`、`occurred_at_ms` 和当前修订号原样用于操作。站点由路径指定。同一毫秒内不同 Agent 或不同告警码的记录独立处理。向 `POST /api/v1/sites/lab/linux-agent/alerts/actions` 发送 `application/json` 请求体即可确认该告警。

```json
{
  "agent_id": "host-01",
  "code": "disk_low",
  "occurred_at_ms": 1700000000100,
  "action": "acknowledge",
  "expected_revision": 0,
  "request_id": "lab-1700000000100-01",
  "note": "已接手，正在核对磁盘用量。"
}
```

| `action` | 允许的当前状态 | 操作后的状态 | `note` |
|---|---|---|---|
| `acknowledge` 确认告警 | `open` 待确认 | `acknowledged` 已确认 | 可省略 |
| `note` 添加记录 | `acknowledged` | `acknowledged`，可继续追加 | 必填，记录排查进展 |
| `resolve` 标记已处理 | `acknowledged` | `resolved` 已处理，终态 | 必填，记录处理结果 |

每次成功追加记录，修订号递增 1。继续处理时，使用最新的 `revision` 作为 `expected_revision`，为新操作生成新的 `request_id`。说明最多 1000 个 Unicode 字符，必填时不能仅含空白。控制字符仅允许换行、回车和制表符。`request_id` 在本站内唯一，长度 1 至 128，只允许 ASCII 字母、数字、点、下划线和连字符。

成功返回 200 和本次审计记录。若响应丢失，使用相同身份和原请求体重试，服务端返回原记录，保留原修订号和记录时间。重试返回的修订号可能早于当前版本，继续操作前请重新查询。

#### 追踪处理记录

请求 `GET /api/v1/sites/lab/linux-agent/alerts/audit?agent_id=host-01&code=disk_low&occurred_at_ms=1700000000100` 返回指定告警的处理历史。以下示例中的单条记录也是上方确认请求的成功响应体。

```json
{
  "items": [
    {
      "revision": 1,
      "action": "acknowledge",
      "status": "acknowledged",
      "actor_id": "operator-1",
      "recorded_at_ms": 1700000005000,
      "request_id": "lab-1700000000100-01",
      "note": "已接手，正在核对磁盘用量。"
    }
  ],
  "next_before_revision": null
}
```

记录按修订号降序返回，即使站点时钟回拨也能还原操作顺序。`limit` 默认为 50，范围 1 至 200。`next_before_revision` 非空时，保留告警身份并将该值作为下一页的 `before_revision`，只读取修订号更小的记录。`before_revision` 必须为正整数。告警已入库但尚无人处理时，返回空页。

处理与审计沿用站点 HTTP 错误结构。未认证返回 401，权限不足返回 403，站点不匹配或告警不存在返回 404。非法参数、未知字段或请求体中自行指定操作人、记录时间时返回 400。修订号过期、状态不允许或同一 `request_id` 用于其他身份或内容时返回 409，应刷新状态并核对历史。

写请求响应中的 `X-IoTA-Operation-Id` 对应[站点操作审计](http-access.md)的操作编号，成功记录的 `target` 关联告警的 `request_id`。同一请求重试可有多个操作编号，处理历史只追加一次。收到 `503 outcome_unknown` 时先核对处理记录，避免产生重复操作。

### systemd 生命周期与 socket 权限

[Agent unit](../examples/systemd/iota-linux-agent.service) 和[站点 unit](../examples/systemd/iota-site.service) 是配套的部署示例。用 `cargo build --locked --release -p iota -p iota-linux-agent` 构建。部署示例约定站点程序位于 `/usr/bin/iota`，Agent 位于 `/usr/libexec/iota-linux-agent`，并预先配置两个服务账号和专用组。站点读取 `/etc/iota/site.toml`。[示例配置](../examples/site.toml)通过受限的 `/etc/iota/site.env` 读取 `IOTA_SITE_TOKEN` 和 `IOTA_TIMESCALE_URL`，已提供磁盘绑定，默认关闭 Agent。启动前核对站点账号能连接目标 TimescaleDB，并能在所选 schema 初始化站点表和 hypertable。

- 站点通过 `Wants` 和 `After` 请求先启动 Agent。`Type=exec` 只确认进程已执行，socket 可能尚未出现。Agent 启动失败时站点仍能提供 HTTP 探针并记录连接故障。
- Agent 的 `PartOf=iota-site.service` 使站点停止或重启时同步处理 Agent。两者均使用 SIGTERM 停止，异常退出后按 `Restart=on-failure` 和 `RestartSec=2s` 重启。单独重启 Agent 时，站点保持运行并重连。
- Agent 使用 `iota-agent:iota`，独占 `/run/iota`（0750）。systemd 另为 Agent 管理 `/var/lib/iota-linux-agent`（0700）。Agent 拒绝组或其他用户可写的 socket 直属目录，不覆盖已有路径。创建 `linux-agent.sock` 后显式设为 0660 才监听。同账号部署也可使用 0600。退出时只删除设备号和 inode 均匹配的 socket。仅靠 `UMask=0007` 无法保证精确模式。站点使用 `iota:iota`，通过组权限连接，不创建、删除或修复 socket。站点工作目录为 `/var/lib/iota`（0700），数据库文件由 TimescaleDB 服务管理。禁止把凭据放入 Agent 的运行目录或向共享组开放私钥。
- TOML 写作 `socket_mode = 0o660`，等价十进制值为 `432`。省略或设为 `0` 只取消精确匹配。配置值不得超出 `0o777` 或允许其他用户写入。非法配置在进程装配前拒绝。
- 每次连接前后都检查路径末项，拒绝符号链接、非 socket、特殊权限位和其他用户可写的 socket。检查失败或设备号、inode 变化时丢弃连接，不摄取数据。父目录必须可信，路径检查不能认证对端进程身份。已建立连接的权限变化在下次连接时检查。

### 启动与重连告警

站点按 `timeout_ms` 限制连接和读写等待。连接失败或会话异常后间隔 250 ms 重试，停止信号可中断重试等待。每次连续不可用期间，每种故障码只写一次 `site_health_alerts`，连接成功后重新计数。告警仅反映站点观察到的 IPC 状态，systemd 的退出原因需查对应服务日志。

| 站点观察 | 告警码 |
|---|---|
| 首次连接前路径缺失、连接被拒绝或其他一般连接错误 | `agent_startup_failed` |
| 系统拒绝查询路径或建立连接 | `agent_socket_permission_denied` |
| 文件权限不安全或与配置不符 | `agent_socket_permissions_invalid` |
| 路径末项为普通文件、符号链接或其他非 socket 类型 | `agent_socket_not_socket` |
| 首次成功连接，包括启动重试后成功 | `agent_connected` |
| 已建立会话断开，或收到 CRC、旧会话等异常帧 | `agent_disconnected` |
| 断连后再次成功连接 | `agent_reconnected` |

已连接过的 Agent 在重试时缺席不会再触发启动失败告警。受控停止不会新增断连告警。启用后，未连接时 `/healthz` 仍返回 200，`/readyz` 返回 503。连接事件成功持久化且其他依赖就绪后，`/readyz` 恢复 200。告警写入失败会将数据库和 Agent 标记为未就绪并停止该 worker。

[进程集成测试](../crates/iota-linux-agent/tests/site.rs)在 Unix 上启动独立 Agent，使用临时目录和站点运行时，从隔离的 TimescaleDB schema 回读。运行前按[开发验证](../README.md#开发验证)设置 `IOTA_TIMESCALE_TEST_URL`。[站点确认测试](../crates/iota-site-runtime/tests/linux_agent_queue.rs)覆盖重复投递、回执丢失和提交失败。在 Linux 容器中用 8 MiB 的临时内存文件系统验证低空间、恢复、离线积压与断线补发。上述同机 unit 仅做静态检查。[Q8B 常驻部署](q8b-resident.md)另用两套板端 unit，已在目标机验收 systemd、服务账号、socket 权限、断线重连和跨进程重启恢复。

[Radxa Dragon Q8B 只读实测](docker-q8b.md)记录了存储切换前的现场结果。当时通过 Tailscale 上的 SSH 隧道将板端 Unix socket 接入本机 Docker。根文件系统报告与板端可用块数一致。临时调整阈值模拟低空间和恢复，验证离线两条告警在重连后各入库一次，换代和站点重启后无重复。未执行设备控制。

[Q8B 整板重启和断网实测](q8b-recovery.md)分别核对 Linux 内核启动标识与两路设备的协议 `boot_id`。正常重启后，内核启动标识变化。单独阻断业务流量 55 秒时，站点先观察到 Agent 队列快照过期，随后确认 IPC 断开，`/readyz` 返回 503。流量恢复后，磁盘和温度各以新代次上报，队列快照恢复有效且待回执数为零。协议代次可因连接重试跳号，不能据此推算整板重启次数。

## 接入和身份

每个站点分配稳定的 `site_id`，每块板分配站内唯一的 `device_id`。站点内使用 `device_id/point_key` 引用点位，例如 `sensor-01/temperature`。三个标识段都限定为 `^[a-z][a-z0-9_-]{0,47}$`。设备名称、IP、串口号和总线地址可变，修改它们应保留历史和规则绑定。

| 接入方式 | 谁负责发布和收命令 | 断连处理 |
|---|---|---|
| 直连 MCU | 固件持有单设备凭据 | 连接中断通过遗嘱及超时检测 |
| 串口或 RS485 子设备 | 网关以登记的地址映射表代理每块板，分别维护报告序号和命令记录 | 子设备失联单独标离线，网关整体失联按心跳超时处理 |
| Linux Agent | 主机进程只上报预先登记的点位和健康状态，不接收下行命令 | 重启后重发清单、当前快照和未确认告警 |

上线前为设备或网关配发独立凭据。通过 TLS 加密传输并校验服务端身份，Broker 按认证主体配置最小主题权限。IoTA 可生成外部 ACL-capable Broker 的最小主题策略。嵌入式 `rumqttd` 的静态认证不等同于 per-topic ACL。网关只能代理登记的设备集合，平台只接受登记过的设备及允许的写能力。禁止从消息正文变更设备归属，设备清单不能自行提升权限。设备转让或丢失后，撤销旧凭据并重新绑定。

## 主题与消息

统一前缀为 `iota/v1/{site_id}/{device_id}/`。例如 `iota/v1/lab/fan-01/command`。表中方向以设备或网关为起点，全部使用 QoS 1，接收端按可能重复投递处理。设备仅能发布上行主题、订阅自己的下行主题。平台控制服务使用相反权限。禁止保留命令或排队给离线设备，适配器不接受保留的控制消息。

| 后缀 | 方向 | Retain | 内容 |
|---|---|---|---|
| `manifest` | 上行 | 是 | 设备点位及能力，变更时更新 |
| `availability` | 上行 | 否 | 上线、心跳、离线和遗嘱 |
| `report` | 上行 | 否 | 本次完整采样，含读回状态 |
| `command` | 下行 | 否 | 设置单点的绝对值 |
| `ack` | 上行 | 否 | 命令结果，关联原请求 |

报文为 UTF-8 JSON 对象，建议首版限制每包 16 KiB、每设备 64 个点。主版本随主题变化。v1 可新增可忽略的说明字段。改变类型、单位或动作含义要分配新点位并迁移规则。接收方拒绝未知主版本、未知控制字段、重复键和无效值，记录原因并限流。所有 `*_ms` 时间使用 UTC Unix 毫秒。计数器使用 1 到 2⁵³−1 的整数，耗尽前重新登记，禁止回绕。

### 1. 发布能力清单

温度板在 `iota/v1/lab/sensor-01/manifest` 上声明只读温度。

```json
{"revision":1,"points":{"temperature":{"type":"number","unit":"°C","access":"r"}}}
```

风扇板在 `iota/v1/lab/fan-01/manifest` 上声明开关和转速反馈。

```json
{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}
```

`revision` 随定义变化递增。相同版本内容不同应隔离告警。平台按已接受的清单校验点名、类型、读写方向及数值范围。版本未知或回退时暂停写入和相关规则，直到确认新清单并收到新快照。保留的清单只用于识别能力。

### 2. 建立会话，发布采样

设备在每次连接前持久化递增的 `boot_id`，即使热重连也要换代。网关对每个子设备独立分配，子设备重新接入时也要递增。丢失计数器时进入重新登记流程。无法持久化的小板可交给网关代理。

先订阅命令，再发布清单、在线消息和首份完整报告。以下为风扇板的在线消息，离线时将 `online` 设为 `false`，遗嘱携带同一会话编号。

```json
{"boot_id":8,"online":true}
```

示例中温度板和风扇板分别向各自的 `report` 主题发送一份报告。

```json
{"boot_id":12,"seq":41,"revision":1,"sampled_at_ms":1790000000000,"values":{"temperature":36.5}}
```

```json
{"boot_id":8,"seq":1,"revision":1,"sampled_at_ms":1790000000000,"values":{"power":false,"rpm":0}}
```

- `seq` 从 1 开始，每次采样递增，重发沿用原序号。平台按站点和设备持久化最新会话编号、会话内最高序号与关闭标记。仅在线消息可开启新一代。同代离线后需换代，旧遗嘱、旧代数据和重复或倒序报告均不得更新状态或重新触发流程。
- `values` 必须包含清单内全部可读点位。先校验整包，再原子更新快照、最高序号和待处理事件。序号跳跃要计数，并中断依赖连续观测的计时。收到首份有效数据及断档恢复后重新评估当前条件。
- 建议心跳间隔 10 秒，连续 30 秒未收到心跳或有效报告时暂停控制，等待新的在线消息及新鲜快照。明确离线立即关闭该代。平台重启只展示带时间标记的缓存，重新接收心跳和新鲜报告后才恢复联动。
- 存活与点位新鲜度分开判断。温控示例每 5 秒采样，超过 15 秒未更新则中断计时。以平台单调接收时间判断超时，并拒绝采样时间超龄或异常超前的报告。设备无可信时钟时由网关现场采样并标时。禁止重放离线积压作为新读数。

### 3. 设置目标，分开确认动作与效果

温控规则请求开启风扇。平台校验权限、目标类型、可写性、在线与新鲜度后，先保存命令，再向 `fan-01` 下发。

```json
{"boot_id":8,"revision":1,"command_id":"cmd-fan-007","point":"power","value":true,"expires_at_ms":1790000035000}
```

设备必须在实际写入前复核会话、版本、能力和截止时间。示例中平台于 `1790000030000` 发令，有效期 5 秒。时钟不可信、已过期、会话不符或值越界时拒绝执行。无可靠时钟的设备通过网关执行截止时间检查，网关不得在断链后补发。

```json
{"boot_id":8,"command_id":"cmd-fan-007","status":"applied","report_seq":8}
```

```json
{"boot_id":8,"seq":8,"revision":1,"sampled_at_ms":1790000030500,"values":{"power":true,"rpm":1260}}
```

- 同一点位最多有一条在途写命令。以站点、设备和 `command_id` 标识一次动作，重投必须保持原请求不变。设备先记下请求，再执行并缓存结果至过期。重复请求返回原结果，同 ID 不同内容拒绝。重启后旧代命令失效。首版只接受设值，排除翻转、脉冲和任意脚本。
- `ack.status` 取 `applied`、`rejected`、`unknown`。已执行时用 `report_seq` 指向写入后的报告。拒绝时附 `reason`，例如 `expired` 或 `read_only`。无法判断动作是否发生时返回 `unknown`。平台按设备、会话编号和命令 ID 核对回执，允许报告先于回执到达。
- 传输成功只表示链路已受理。`applied` 说明控制器完成写入。只有同代且序号达到 `report_seq` 的新鲜读回符合目标才能确认开关状态。风扇实际转动还需检查转速。命令到期缺回执或断链时标记结果未知，先读回对账，禁止自动生成新命令再次执行。转速未达标单独告警。过温保护留在设备本地。

## 可选 Home Assistant 桥

桥接器从清单生成实体描述，使用站点、设备、点名组成稳定唯一标识。温度与转速暴露为传感器，开关默认只读展示。需要控制时由桥接器以独立受限身份调用平台命令入口，沿用相同校验、去重与审计。禁止直接向设备下发命令，避免两个自动化系统互相回写。

## M1 最低验收

| 场景 | 预期证据 |
|---|---|
| MCU、串口子设备、Linux Agent 分别上报 | 三份独立清单和完整读数，修改显示名后引用保持稳定 |
| 重复报告、热重连后迟到的离线遗嘱 | 同一样本只入库一次，旧遗嘱不影响新会话 |
| 旧命令、重复命令、越权写转速 | 设备执行计数只增加一次，拒绝原因可追踪 |
| 回执丢失、报告先到、风扇反馈异常 | 记录未知结果、对账状态和转速告警，分别可查 |
| 拔掉网关子设备或停止采样，随后重启平台 | 旧数据不会触发写入，其他设备仍可工作，新鲜快照后重新判断 |
| 尝试跨设备发布及跨站订阅 | Broker 拒绝并记录，平台无对应状态变化 |
