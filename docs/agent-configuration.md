# Linux Agent 多指标与采样配置

P36 和 P41 各有独立开关。原有服务不加参数时，仍只读取一个文件系统的可用字节数，保留[持久告警队列与站点入库回执](device-protocol.md#linux-agent-mqtt)。多指标支持 MQTT 与 Unix IPC。远程配置只在 MQTT 上提供，不能写点位、修改文件路径、执行脚本、重启设备、变更凭据或清空队列。

## P36 · 只读主机指标

先扩大站点 `linux_agent.bindings[].points` 的允许清单，再给 Agent 增加 `--host-metrics`。参见[完整点位示例](../examples/agent-configuration/site.toml)。只需要指标时，去掉示例的 `remote_configuration = true`，保留现有 Broker ACL 即可。

| 点位 | 单位与语义 |
|---|---|
| `disk_available_bytes` | 非特权进程可用字节，原有磁盘告警以它为准 |
| `disk_total_bytes`、`disk_used_percent` | 文件系统总字节、已用占比。使用总量减空闲量，因此文件系统预留块不算已用 |
| `cpu_cores`、`cpu_usage_percent` | 可见逻辑核数、相邻采样间的繁忙时间占比。首次或计数回退时采用开机以来的均值，空闲包括 iowait |
| `load_1m`、`load_5m`、`load_15m` | 内核 1、5、15 分钟平均负载 |
| `memory_total_bytes`、`memory_available_bytes`、`memory_used_percent` | MemTotal 和 MemAvailable 从 KiB 转为字节，使用率按不可用部分计算 |
| `network_rx_bytes`、`network_tx_bytes` | 除 lo 外各接口累计收发字节之和，含虚拟接口。接口变化时可能回退，不代表瞬时带宽 |
| `temperature_celsius` | 可读 thermal_zone 中的最高温度，毫摄氏度转 °C |
| `uptime_seconds`、`kernel_major`、`kernel_minor` | 开机秒数和内核主、次版本号。省略主机名、地址、序列号及发行版标识 |

Agent 从固定的 `/proc` 文件、`/sys/class/thermal/thermal_zone*/temp` 和文件系统统计读取数值，不扫描用户文件。某个可选数据源缺失或数值无效时，省略对应点位，其他可读点继续上报。点位集合变化时，Agent 先持久化递增的清单版本，再发布只读清单、在线状态和完整报告。恢复到仅磁盘模式也会产生新版本。变更后核对站点点位授权与已绑定的流程清单版本。

磁盘路径读取失败仍记录 degraded 并暂停本轮报告。普通采样不补发，低空间、恢复和采集失败保留原有可靠告警行为。满载时暂停采样，心跳与回执继续。Q8B 原独立温度服务仍可保留，它的监测热区可能与这里的最高温度不同。

## P41 · MQTT 配置通道

1. 先备份站点 TimescaleDB 和 Agent 私有目录。升级后新增的清单版本、配置版本与上一版保存在 `state.json`。旧格式可被新程序读取，旧程序可能无法读取扩展字段。回退前考虑未送达告警，禁止删除队列或覆盖较新的连接代次。
2. 对照[站点配置](../examples/agent-configuration/site.toml)启用 `[linux_agent]` 下的 `transport = "mqtt"`、`remote_configuration = true`，核对站点、设备及 Agent 身份，普通 MQTT 列表排除该设备。示例使用在线管理账号，并从 `/run/secrets/timescaledb_url` 读取数据库 URL。部署时仅向站点进程提供该凭据。工作台继续按部署环境仅向受信网络开放。
3. 使用支持精确主题授权的外部 Broker。对照[最小权限示例](../examples/agent-configuration/acl)授予站点发布 request、订阅 report 的权限，Agent 的权限相反。网络连接使用双向 TLS，明文只允许本机回环测试。生产 Broker 还应禁止在配置主题发布保留消息。MQTT 3.1.1 的在线转发可能清除 RETAIN 标志，客户端只能拒绝收到时仍带该标志的报文。
4. 在原 MQTT Agent 启动参数中增加 `--remote-configuration`。首次使用命令行默认值建立版本 1。再次启动时，以该身份持久化的最新配置为准。停止传入该参数后按本机命令行配置运行，保留已保存策略。重新开启时会恢复它。站点和设备需校时。
5. 在「采样配置」核对代次、配置版本、最近读回和当前三个参数。管理员可读回、立即采样、核对差异后下发或回滚。所有已登录用户可查看本站最近 25 项及结果。权限按服务端身份复核，旧单用户兼容模式无法发起配置。每次写请求独立记录 `agent.configure` 操作审计。

使用同一站点下的 `GET /api/v1/sites/lab/linux-agent/configuration`。未启用时 `target=null`，断开连接、重启后尚未收到新读回或最近读回已满 15 秒时 `ready=false`。只有处于就绪状态的当前代次可以提交新请求。

`POST` 使用同一路径。以下示例把间隔设为 5 秒，低于 1 GiB 告警，达到 2 GiB 恢复。代次和版本来自 GET，提交新操作必须生成新的请求号。

```json
{"request_id":"change-01","boot_id":7,"expected_revision":1,"action":{"kind":"apply","settings":{"interval_ms":5000,"low_bytes":1073741824,"recover_bytes":2147483648}}}
```

- `interval_ms` 为 1000 到 3600000 的整数。字节阈值满足 `0 < low_bytes < recover_bytes <= 9007199254740991`。只在开启远程配置时使用这组限制。原本机启动参数的阈值范围不变。
- `action` 也可为 `{"kind":"read"}`、`{"kind":"sample"}` 或 `{"kind":"rollback"}`。回滚重用上一次设置并增加版本号，无法回到更早的历史版本。配置变更会立即安排下一轮采样，可能触发原有阈值告警。
- 请求号由 1 至 64 个英文字母、数字、短横线或下划线组成。同站点、同操作者、同绑定和相同完整内容重放时返回原记录。请求号冲突、旧版本、旧代次、未就绪、已有待处理请求和无可回滚设置返回 409。越权返回 403，参数错误返回 400。
- 站点按单个绑定串行派发。HTTP 成功只表示请求已保存。核对 `jobs` 的 `verified`、`rejected`、`mismatch`、`session_changed` 或 `timeout` 终态。超时后实际生效情况可能未知，应先查看最新读回。迟到结果不改写终态。立即采样还要核对本代次最近 256 条已接受事件内有相同序号、接收时间不早于请求的设备报告。

### 报文

站点发布到 `iota/v1/lab/q8b-disk/agent/q8b/configuration/request`，Agent 发布到同一前缀的 `report`。两者使用 QoS 1，关闭 retained，单帧上限 2048 字节。参见[请求](../examples/agent-configuration/request.json)与[读回](../examples/agent-configuration/report.json)。示例使用虚拟时间，不能作为现场命令发送。

站点发件箱保存请求编号、请求人、预期完整结果、截止时间、尝试次数和终态证据，每秒最多重投一次。Agent 校验目标、代次、版本与绝对截止时间，剩余有效期必须大于 0 且不超过 15 秒。同一代次内重复当前请求只重发结果，旧编号直接丢弃。Agent 在启动或重连前持久化提高代次，旧请求不能重新绑定到新代次。新配置先落盘再更新采样参数。设备读回与队列心跳同时发布，独立确认最新设置。读回序号必须严格递增，重复、乱序、旧代次或回退版本不会覆盖有效状态。

## 本地验证

按[开发验证](../README.md#开发验证)配置可销毁的 TimescaleDB 测试库。未设置连接串时，依赖数据库的 Rust 测试会提前返回。

```sh
: "${IOTA_TIMESCALE_TEST_URL:?请先配置独立的 TimescaleDB 测试库}"
cargo test --locked -p iota-protocol --lib configuration
cargo test --locked -p iota-linux-agent
cargo test --locked -p iota-http -p iota-site-service --test configuration
cargo test --locked -p iota-site-runtime --lib mqtt_agent
npm --prefix web run check
npm --prefix web test
```

Linux 指标使用可控文件夹具覆盖。配置联调使用本地子进程、回环 MQTT Broker、隔离的 TimescaleDB schema 和站点服务，复现实际派发、即时报告、重启恢复与回滚。测试不更改 Q8B、云端或真实 Broker ACL。现有 Q8B 直连部署的验证记录见[云端直连](q8b-cloud.md)。
