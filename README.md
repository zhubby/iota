# IoTA

IoTA 是用 Rust 从头开发的本地物联网平台。目标是让自制单片机、串口子设备和 Linux 开发板用同一份能力清单接入，按点位编排跨设备动作，并保留动作是否生效的证据。

**当前里程碑 M0 可离线运行，M1a 离线协议契约、M1b 纯领域站点中枢前置和 M2a 流程图校验、纯领域离线试跑单元已实现，P06 助手证据答案校验器、P09 适配器契约前置、P10 调度事务前置、P11 命令事件桥接、P12 只读生态桥前置、P13 transport-neutral 在线调度前置、P14 MQTT 适配器契约、P15 站点 MQTT 运行时接入、P16 在线调度与运行追踪、P17 M2b 离线审批契约前置、P18 站点审批审计存储与发布前事务校验、P19 审批权限校验与草稿持久化接入、P20 草稿丢弃、审批撤销与 HTTP 错误契约、P21 草稿与审批审计重启恢复、幂等契约、P22 SQLite schema 迁移/并发冲突/发布幂等验证、P23 旧 SQLite 隔离迁移演练与回滚验证、M1c 串口/RS485 与 Linux Agent 软件契约以及 M2b 软件工作台闭环已实现。独立 Linux Agent 已能只读采集磁盘空间，通过 Unix socket 上报并由站点持久化低空间和恢复告警。** 离线演示用虚拟时间回放温度板和风扇板的消息。回放程序只读取场景文件并输出执行轨迹，不连接网络、串口或真实硬件。协议 crate 可以独立校验 v1 JSON 报文、连接代次和命令幂等边界，`iota-site` 可以接收已解码事件、输出只读快照并从版本化事件边界恢复，流程图 crate 可以独立校验和试跑温控图，`iota-assistant` 可以在不调用模型的情况下校验结构化答案的终态、事件引用、截止时间和缺失证据，并校验绑定图摘要、设备范围、策略版本和有效期的不可变审批记录，站点服务可将审批审计和软件活动版本切换放入同一事务，`iota-device` 提供传输中立的帧和来源契约，`iota-mqtt` 使用成熟的 `rumqttc` 客户端完成 ConnAck、QoS 1 SubAck、发布与接收事件循环，并提供站点和设备授权、重连重订阅、入站帧校验和命令交接，`iota-broker` 使用成熟的 `rumqttd` 提供嵌入式 Broker 配置边界，`iota-site-runtime` 提供站点级配置文件加载、TimescaleDB/HTTP/Broker 装配、真实 MQTT 接收循环、Linux Agent IPC 接收、上线/清单/报告/ACK 摄取、主机健康告警持久化、命令发件箱派发和受控停止，`iota-site-service` 可以原子提交事件、命令发件箱、流程游标和运行记录，`iota-scheduler` 可以重放已提交事件、生成确定性的命令事件，并在同一检查点提交命令、游标和运行证据，`iota-bridge` 可以生成只读实体和事件投影。Broker ACL 生成、TLS 契约、进程内凭据与 TLS 材料轮换以及缺失材料的 fail-closed 撤销路径已实现。本机外部 Mosquitto 部署器的配置检查、原子安装、启动、reload、停止、状态回读和失败回滚测试已完成，模拟设备只读联调也已完成。M2b 工作台已提供中文结构化编排、草稿保存、离线试跑、审批、发布、暂停、恢复和运行查询，运行开关由配置显式控制。真实模型、生产 Broker 部署与撤销、实板控制和双板联动仍待验收。具体串口适配器已提供 `serialport` OS 端口包装，Linux Agent 已通过本机子进程与站点的 TimescaleDB 回读测试和 Linux 容器内的磁盘阈值测试。串口端口和 RS485 收发器仍待实测。

## 从这里开始

**[Q8B 云端直连](docs/q8b-cloud.md)**　磁盘、热区温度、队列和告警经 Tailscale 直接通过 MQTT 双向 TLS 接入云端 IoTA。磁盘告警以站点入库回执为准。旧 SSH 数据通道与 Mac 上的站点、中继和续证任务已停用。下方 P34、P35 保留原本机部署的验收记录。

**[站点工作台](docs/http-access.md#设备管理与自动化)**　[启动站点](#启动站点)后，在浏览器输入站点 ID 和令牌。「设备管理」可以按设备 ID 或点位搜索，展开设备查看最近采样、清单版本和命令读回。「自动化」按权限提供编排、试跑、复核、发布和运行记录。[前端工程](web/README.md)使用 React、TypeScript、Vite 和 Tailwind CSS，工作台包含设备、历史、告警、诊断助手、流程画布、设备接入、软件升级、采样配置、Linux Agent、审计、账号和会话视图。工作台随 Rust 程序提供，运行时无需 Node.js。

**P35 已验证 [Q8B 整板重启和断网恢复](docs/q8b-recovery.md)。** 执行 `systemctl reboot` 后，磁盘和热区温度自动恢复上报。随后在保留 SSH 管理连接的情况下，将两条业务通道的流量阻断 55 秒，站点记录两路离线，解除阻断后两路自动重连。测试未断电或拔线。站点、Broker 和板端证书已通过自动续期演练，旧设备证书重连被拒，正常阈值复查无重复签发。

**P34 已完成 [Radxa Dragon Q8B 常驻接入与凭据撤销验收](docs/q8b-resident.md)。** 在[临时 Agent 只读采集和断线补发](docs/docker-q8b.md)基础上，Q8B 由 systemd 分别运行磁盘 Agent 和温度发布进程。本机 Docker 站点通过受限 SSH 接收磁盘报告，通过外部 Mosquitto 接收 mTLS 温度报告。实验室实测跨设备写入被拒，撤销证书后旧证书无法连接，换发新证书后恢复上报。工作台仅监听本机回环地址，未下发设备命令。

**P33 已完成[自动排班与事件分派](docs/http-access.md#自动排班与事件分派)、[个人通知](docs/http-access.md#个人通知)和[交接审计](docs/http-access.md#交接审计)。** 管理员在「会话安全」配置首班时间、每班时长和人员顺序。站点跳过失效账号，保留人工决定。接手、转出和两阶段超时消息进入个人收件箱。排班默认关闭，参见[排班请求](examples/duty-schedule.json)。

**P32 已完成[安全事件升级策略与通知](docs/http-access.md#安全事件升级策略与通知)、[值班人员分派](docs/http-access.md#值班人员分派)和[处置时效统计](docs/http-access.md#处置时效统计)。** 在「会话安全」查看生效策略、交接事件并核对两阶段耗时。默认高危事件 5 分钟内确认，警告事件 15 分钟内确认，确认后 1 小时内结案。升级通知默认关闭，启用时共用认证通知的 Webhook。参见[在线管理示例](examples/site-managed.toml)。

**P31 已完成[通知死信与手动重试](docs/http-access.md#通知死信与手动重试)、[安全事件分级与超时升级](docs/http-access.md#安全事件分级与超时升级)。** 通知默认每轮最多尝试 5 次，耗尽后等待有权限的值班人员在「会话安全」中向原目标重试。工作台可按级别和超时记录筛选事件。站点会在重启后补记超时，保留人工处理记录。

**P30 已完成[通知队列监控与归档失败告警](docs/http-access.md#通知队列与归档告警)、[策略变更审计](docs/http-access.md#策略变更审计)和[安全事件处置](docs/http-access.md#安全事件处置)。** 在线管理站点的「会话安全」可查看重试、暂停、归档故障和策略历史。管理员或兼具审计和操作权限的值班人员可确认事件、记录进展和结案，系统恢复时间独立保留。

**P29 已完成[可信反向代理](docs/http-access.md#可信反向代理)、[异常认证通知](docs/http-access.md#异常认证通知)、[审计自动归档与保留](docs/http-access.md#自动归档与保留策略)和[安全策略热更新](docs/http-access.md#安全策略热更新)。** 在线管理默认忽略转发头。自动归档默认关闭，可在 Unix 站点启用 `[http.audit_archive]`，按站点生成和轮换 TimescaleDB 审计快照。Unix 站点进程支持 SIGHUP 整版重载，在「会话安全」核对版本与生效配置。

**P28 已完成[认证限流、来源追踪和安全策略配置](docs/http-access.md#认证限流与来源追踪)及[审计归档](docs/http-access.md#审计归档)。** 在线管理默认在 60 秒内累计 5 次认证失败时告警，同一直连 IP 累计 10 次失败后限流至窗口结束。在「会话安全」查看生效策略和告警来源。在 Unix 主机用 `iota archive-audit` 从现有 TimescaleDB 只读导出本站审计。`iota verify-audit` 可离线校验新旧 JSONL 版本 1 至 6。

**P27 已完成[令牌有效期、会话管理、异常认证告警](docs/http-access.md#令牌与会话)和[管理员恢复](docs/http-access.md#管理员恢复)。** 在线管理模式默认个人令牌 30 天、会话 8 小时。工作台可撤销单个会话，管理员与审计员可查看认证失败告警。所有管理员都无法登录时，可在 Unix 主机通过 `iota recover-admin` 连接现有 TimescaleDB，为已启用的管理员签发新令牌。

**P26 已完成[在线账号管理、角色热更新和令牌即时撤销](docs/http-access.md#在线账号管理)。** 启用后，管理员可以在工作台管理其他账号，权限变更提交后立即生效，站点重启保留最新授权。

**P25 已完成[多用户认证、角色权限和操作审计](docs/http-access.md)。** 每个操作人使用独立令牌。工作台按权限显示告警处理、流程编排、复核、发布和操作审计，支持按操作人查询站点写请求。

P22 已完成 SQLite schema 迁移、并发冲突和发布幂等验证。旧 schema 的缺列迁移保留已有数据并支持重复打开，非法或未来版本会在创建应用表前拒绝。草稿更新使用乐观 revision 冲突，两个连接并发发布同一审批只允许一个消费，HTTP 路由重建后的重复发布稳定返回 409。这些是 P22 阶段的本地自动化证据，当时尚未进行生产数据库迁移演练，真实设备和实板写入继续跳过。

P23 曾在隔离副本上验证 SQLite 迁移与回滚。旧文件演练工具已移除。`iota-ops::RecoveryBundle` 仅在内存中校验隔离恢复的元数据。完整数据库备份和恢复由 PostgreSQL/TimescaleDB 运维工具负责。

| 想做什么 | 入口 |
|---|---|
| 了解产品目标、参考项目取舍和试点指标 | [项目计划书](docs/project-plan.md) |
| 查看阶段、周次、任务和验收门槛 | [交付路线图](docs/roadmap.md) |
| 了解 AI 能做什么、工具权限和模型验收 | [助手设计与验收](docs/ai-assistant.md) |
| 理解模块、数据流、存储、API 和交付顺序 | [技术架构](docs/architecture.md) |
| 写板端固件或网关适配 | [设备接入协议 v1 草案](docs/device-protocol.md) |
| 理解自动化语义与图格式 | [流程引擎设计](docs/flow-engine.md) |
| 理解纯领域站点事件与恢复边界 | [`iota-site`](crates/iota-site/src/lib.rs) 及其[契约测试](crates/iota-site/tests/hub.rs) |
| 将完整协议报告接入流程试跑 | [`iota-flow-adapter`](crates/iota-flow-adapter/src/lib.rs) 及其[契约测试](crates/iota-flow-adapter/tests/adapter.rs) |
| 查看设备适配器 SDK 契约 | [`iota-device`](crates/iota-device/src/lib.rs) 及其[契约测试](crates/iota-device/tests/contract.rs) |
| 查看 MQTT 适配器契约 | [`iota-mqtt`](crates/iota-mqtt/src/lib.rs)、[MQTT 说明](docs/mqtt-adapter.md) 及其[契约测试](crates/iota-mqtt/tests/contract.rs) |
| 校验离线助手证据答案与审批契约 | [`iota-assistant`](crates/iota-assistant/src/lib.rs) 及其[契约测试](crates/iota-assistant/tests/validator.rs) |
| 查看 TimescaleDB 事件存储适配器 | [`iota-storage`](crates/iota-storage/src/postgres_store.rs) 及其[契约测试](crates/iota-storage/tests/backend_contract.rs) |
| 查看本地站点应用服务 | [`iota-site-service`](crates/iota-site-service/src/lib.rs) 及其[契约测试](crates/iota-site-service/tests/service.rs) |
| 查看 HTTP 工作台与只读查询边界 | [`iota-http`](crates/iota-http/src/lib.rs) 及其[路由测试](crates/iota-http/tests/router.rs) |
| 验证独立 Linux Agent 和磁盘告警 | [采集进程](crates/iota-linux-agent/src/agent.rs)、[运行参数与阈值](docs/device-protocol.md#linux-agent-ipc)和[进程测试](crates/iota-linux-agent/tests/site.rs) |
| 查看站点进程装配 | [`iota-site-runtime`](crates/iota-site-runtime/src/lib.rs)、[配置示例](examples/site.toml) 及其[契约测试](crates/iota-site-runtime/tests/config.rs) |
| 进行真实设备只读联调 | [真实设备联调手册](docs/device-hil.md) |
| 查看确定性流程调度前置 | [`iota-scheduler`](crates/iota-scheduler/src/lib.rs) 及其[游标测试](crates/iota-scheduler/tests/replay.rs) |
| 复现实验 | [正常转动](examples/cooling.json) · [风扇堵转](examples/stalled.json) |

需要 Rust 2024 工具链，工作区声明的最低版本为 1.85。初次构建需要下载依赖或准备本地缓存。在仓库根目录运行以下命令。

```sh
cargo run --locked -q -p iota -- replay examples/cooling.json
```

温度板持续超过 35 °C 满 30 秒，风扇板在最近 15 秒内上报过状态。第 15 秒的重复序号被忽略。达到阈值后只产生一条开机意图，回执、开关和转速依次到达。

```text
30000 ms   command #1  fan-01/power ← true
30100 ms   applied #1  controller acknowledged
30200 ms   powered #1  switch readback confirmed
30500 ms   verified #1  fan-01/rpm >= 600
```

用下方反例检查命令已执行但风扇没有转动的情况。预期在 35000 ms 输出 `unverified #1` 并以状态码 1 退出。

```sh
cargo run --locked -q -p iota -- replay examples/stalled.json
```

固定案例的结构化助手答案可以在离线环境中校验。校验器会重新运行同一规则，只接受能由输入事件证明的命令、终态、引用和缺失证据，不会调用模型或产生设备写入。

```sh
cargo run --locked -q -p iota -- validate-answer examples/stalled.json answer.json
```

站点进程现在可以从 TOML 配置文件装配。配置文件保存站点、数据库、监听地址、Linux Agent 传输参数和凭据环境变量名，令牌与 Broker 密码仍从进程环境读取。`IOTA_CONFIG_*` 环境变量可以覆盖配置文件，层级使用双下划线，例如 `IOTA_CONFIG_HTTP__BIND=127.0.0.1:8081`。`[linux_agent]` 默认关闭，启用时须配置 `agent_id` 和只读 `bindings`。默认使用 Unix IPC，须有有效的 `socket_path` 和正的 `timeout_ms`。

**MQTT 部署**　参见 [Q8B 站点配置](examples/q8b/mqtt/site.toml)、[主题权限](examples/q8b/mqtt/acl)和[板端服务配置](examples/q8b/mqtt/90-mqtt.conf)。设置 `linux_agent.transport = "mqtt"`，绑定本站一个磁盘设备，普通 `mqtt.allowed_devices` 仅列出其他设备。板端通过 `--mqtt-url`、`--agent-id` 和证书参数启用 [MQTT 上报和应用层回执](docs/device-protocol.md#linux-agent-mqtt)。

独立进程 `iota-linux-agent` 默认每 5 秒读取一次根文件系统的可用字节数。低于 1 GiB 触发 `disk_low`，达到 2 GiB 才触发 `disk_recovered`。读取失败记录 `degraded` 并暂停报告。告警先写入 Agent 本地队列，重连后依次补发，站点提交 TimescaleDB 事务后逐条确认。采集进程没有命令执行入口。[站点示例](examples/site.toml)已绑定只读点位 `host-disk/disk_available_bytes`，仍需显式启用 Agent。

[离线告警契约](docs/device-protocol.md#离线告警与断线补发)规定队列最多保留 1024 条，满载暂停采样，收到站点入库回执并完成出队后恢复。回执超时默认 5 秒。升级时先更新站点，再更新 Agent。旧版检查点中保存的最后一条告警会自动迁移。

通过[告警与队列 HTTP 接口](docs/device-protocol.md#告警查询与队列状态)可在断线期间查询已入库告警和上次队列快照。使用站点 Bearer 令牌访问 `GET /api/v1/sites/lab/linux-agent/alerts?agent_id=host-01&limit=50` 和 `GET /api/v1/sites/lab/linux-agent/queue`。判断积压时先确认 `queue` 有值且 `stale=false`，再读取 `pending_count`。站点重启后等待新快照，历史告警保留。

按[示例配置](examples/site.toml)启动站点后，打开 `http://127.0.0.1:8080/`，用站点 ID `lab` 和本站 Bearer 令牌连接，选择「Linux Agent」。没有草稿读取权限时，工作台直接打开[监测页](docs/device-protocol.md#工作台只读监测)。示例默认禁用 Agent，仍可查询历史告警。启用后可同时查看连接状态、待回执数量和快照时间。

**人工处理**　在告警历史中按处理状态筛选，打开对应记录查看详情。多用户模式由 `operator` 处理，`auditor` 可查阅处理说明和操作审计。单用户模式下，`[http]` 中的 `alert_handle` 默认为 `false`。显式开启后可确认告警、追加处理记录并标记已处理。查看历史说明需要 `audit_read`。这些操作只写站内审计，不改变 Agent 的待发队列。详见[告警处理与审计](docs/device-protocol.md#人工告警处理与审计)。

**生产数据库切换说明。** 生产站点只接受 TimescaleDB/PostgreSQL URL。首次启动在空库中初始化当前 schema、扩展和 hypertable，缺失或不兼容时 fail closed，不会打开或回退到 SQLite。SQLite 历史文件不导入新库。旧文件可在站点外另行封存，当前的归档和恢复命令均不打开 SQLite 文件。`archive-audit` 和 `recover-admin` 要求配置文件显式指定 `site.id` 和唯一的 URL 来源，忽略 `IOTA_CONFIG_*` 覆盖，只校验现有数据库，不初始化或迁移。详见[迁移计划](docs/timescaledb-plan.md)。

在 Unix 主机上可以查看参数并运行独立子进程与站点的集成测试。测试使用临时目录和独立数据库，调整阈值以触发告警。

```sh
cargo run --locked -q -p iota-linux-agent -- --help
cargo test --locked -p iota-linux-agent
cargo test --locked -p iota-site-runtime --test linux_agent_queue --test linux_agent_runtime
cargo test --locked -p iota-http --test linux_agent --test alert_handling
```

[Unix IPC 生命周期与故障码](docs/device-protocol.md#linux-agent-ipc)列出了 [Agent unit](examples/systemd/iota-linux-agent.service) 和[站点 unit](examples/systemd/iota-site.service) 的部署约定。Agent 独占 `/run/iota`，示例使用 `socket_mode = 0o660`。每次连接时检查 socket 类型和权限。站点把健康事件、启动失败、权限异常、连接和断连写入 `site_health_alerts`。每次故障期间同一原因只记录一次，权限修复后自动重试。旧会话、重复或乱序报告和 CRC 异常帧会被拒绝并触发重连。

`/healthz` 是进程存活探针，`/readyz` 只有站点、TimescaleDB、HTTP listener、MQTT 条件、已配置的 Broker listener 和已启用的 Linux Agent 连接条件满足时才返回 200。禁用 Broker 或 Linux Agent 时对应条件视为满足，已配置的 Broker listener 未监听、Linux Agent 未连接或健康告警无法持久化时保持未就绪。Broker listener 就绪只表示端口可接受连接，不代表 MQTT 适配器已经完成认证和订阅。

```sh
export IOTA_TIMESCALE_URL="postgres://iota:secret@127.0.0.1:5432/iota"
export IOTA_SITE_TOKEN="$(cat /path/to/private-token)"
cargo run --locked -q -p iota -- serve --config examples/site.toml
```

### 如何调整回放

场景文件版本为 1。时间是从零开始的虚拟毫秒，可相等、不可倒退。规则参数为触发上限 `above`、复位下限 `reset_below`、持续时间 `hold_ms`、最大间隔 `max_gap_ms`。同一设备用 `boot_id` 区分连接代次，用 `seq` 标记报告顺序。

| 事件类型 | 作用 |
|---|---|
| `temperature` | 传入 `celsius`，模拟 sensor-01。即使数值不变也推进持续时间 |
| `fan` | 同时传入 `power` 和 `rpm`，模拟 fan-01 |
| `applied` | 传入风扇板的 `boot_id`、本次回放的数字 `command_id` 和写后报告序号 `report_seq` |
| `tick` | 仅推进时间。文件结束时自动结算在途命令 |

M0 的两个设备、开机目标、600 rpm 判据及 5 秒总时限固定。场景是本地测试输入，协议草案定义的线上命令 ID 是字符串。无动作的正常回放也可以退出 0。非法输入、动作被阻止或发令后缺少证据会退出 1。复位只允许再次触发，不自动关机。所有阈值均用于仿真。

## 开发验证

只构建 Rust 时使用仓库内的工作台产物。修改前端后请先在仓库根目录执行以下命令，更新嵌入资源。详见[前端开发与验收](web/README.md)。

```sh
npm --prefix web ci
npm --prefix web test
npm --prefix web run build
```

然后构建并检查工作区。

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

在 Unix 上验收站点进程、归档和管理员恢复时，先在独立、可销毁的 PostgreSQL 测试库的 `public` 中启用 TimescaleDB 扩展，授予测试账号创建 schema 的权限。通过受限环境变量 `IOTA_TIMESCALE_TEST_URL` 提供连接 URL。测试会创建和清理独立 schema、写入样例并注入数据库故障。站点和 Webhook 只监听本机回环地址。不要使用生产连接，也不要把连接串、数据库或临时文件提交到仓库。

运行以下专项测试或上面的工作区测试时，若未设置该变量，依赖真实库的测试会直接返回。即使测试汇总显示 `0 ignored`，也不能据此判断真实库验收通过。

```sh
: "${IOTA_TIMESCALE_TEST_URL:?请先配置独立的 TimescaleDB 测试库}"
cargo test --locked -p iota --test admin_recovery --test audit_archive
cargo test --locked -p iota-storage --test postgres_archive
cargo test --locked -p iota --test security_process --test linux_agent_process
cargo test --locked -p iota-site-runtime --test http_users
cargo test --locked -p iota-site-service --test service --test configuration
cargo test --locked -p iota-storage --test postgres_auth --test postgres_notifications --test postgres_escalation
```

构建后可另行运行[站点工作台浏览器回归测试](crates/iota-http/tests/agent_workbench.py)。测试需要 Python Playwright 和本机 Chrome。它用临时站点、模拟只读点位和离线兼容 fixture 验证设备搜索与分页、自动刷新与旧快照保护、窄屏布局、多用户登录、分角色审批发布、跨人交接告警、审计筛选与分页、并发冲突、在线升降权、令牌即时撤销、独立会话、认证失败告警、来源识别、限流倒计时、可信代理与归档配置热更新、策略回读、死信手动重试、事件分级及超时筛选、升级策略与通知、值班交接、时效统计、排班编辑和重试、自动分派、个人消息隔离、交接审计、管理员恢复和重启恢复，模拟满载、接口错误和提交响应丢失。在 Unix 上还会启动独立 Agent，通过调整临时目录的磁盘告警阈值验证断线和恢复，无需真实设备。

```sh
python3 crates/iota-http/tests/agent_workbench.py
```

T3 的 IoTA 项目在本地目录执行「温控联动演示」「工作区测试」「格式与静态检查」「构建工作区」。这些动作都可手动运行。正式名称为 **IoTA**，可执行文件、包名前缀和协议命名空间统一使用小写 `iota`。

### 启动站点

在线管理使用[在线账号示例](examples/site-managed.toml)。首次为 alice、bob、chen 分别注入独立的 `IOTA_HTTP_ALICE_TOKEN`、`IOTA_HTTP_BOB_TOKEN`、`IOTA_HTTP_CHEN_TOKEN`。示例中前两人为管理员，可以互相轮换令牌。先备份已有数据库，通过 `IOTA_TIMESCALE_URL` 指向目标 TimescaleDB，再启动服务。

```sh
cargo run --locked -q -p iota -- serve --config examples/site-managed.toml
```

在 `http://127.0.0.1:8080/` 使用站点 ID `lab` 和管理员令牌登录，打开「账号管理」。个人令牌仅在签发时交付。进入「会话安全」可查看期限并撤销会话。导入后保持 `[http]` 的 `manage_accounts = true`，后续启动可移除全部引导账号配置及环境变量。同一站点禁止回退至静态认证。详见[账号管理、撤权与恢复](docs/http-access.md#在线账号管理)。

静态多用户模式下，按[多用户示例](examples/site-users.toml)为 alice、bob、chen 分别设置 `IOTA_HTTP_ALICE_TOKEN`、`IOTA_HTTP_BOB_TOKEN`、`IOTA_HTTP_CHEN_TOKEN`，然后启动站点。示例关闭设备适配器和在线流程执行。

```sh
cargo run --locked -q -p iota -- serve --config examples/site-users.toml
```

在 `http://127.0.0.1:8080/` 使用站点 ID `lab` 和个人令牌登录。工作台通过 `GET /api/v1/sites/lab/me` 核对身份。审计员可在「操作审计」按账号筛选，或通过 `GET /api/v1/sites/lab/audit/operations` 查询。配置 `[[http.users]]` 后，旧共享令牌和全局权限失效。仅静态配置的改动需重启站点。详见[权限表、交接流程和失败处理](docs/http-access.md)。

单用户兼容模式沿用以下配置。

```sh
export IOTA_SITE_TOKEN="$(cat /path/to/private-token)"
cargo run --locked -q -p iota -- serve --config examples/site.toml
```

`examples/site.toml` 中的 `actor_id`、`audit_read`、`alert_handle`、`draft_read`、`draft_edit`、`approve`
和 `publish` 绑定 Bearer token 的服务端身份。示例默认只读，告警处理、草稿编辑、审批和发布必须
显式开启对应权限。审批与发布按持久化 `draft_id` 回读草稿，请求体中的 `actor_id` 不作为
可信身份。`DELETE /drafts/{id}` 要求 JSON 请求体中的 `now_ms`，丢弃会保留审计且永久封存
该 `draft_id`，后续重新创建同一 ID 返回 409。`GET /drafts/{id}/discard-audit` 可按
`audit_read` 权限回读丢弃记录。`POST /approvals/{id}/revoke` 只允许撤销
未消费审批。工作流错误统一返回 `error.code` 和 `error.message`。上述工作流测试使用临时数据库，不执行实板写入。

草稿和审批审计保存在 TimescaleDB 中，进程重启后按站点和 owner 恢复。相同完整草稿或审批记录
重放不会产生第二条业务记录，每次写请求分别计入操作审计，内容变化返回 409。重复撤销和重复发布继续返回 409，避免把已消费
或已撤销状态误当成成功。

`mqtts://` 连接要求 CA 并执行 Broker 主机名校验。嵌入 `rumqttd` 在设置 `require_client_certificate = true` 并提供客户端 CA 时强制 mTLS，集成测试覆盖缺少客户端证书失败和受信证书成功。MQTT 环境变量凭据和 TLS 文件变化会在下一轮重连时生效。`rumqttd 0.20` 只有静态连接认证，没有通用按主题 ACL。需要强制 per-topic ACL 时，使用 `external_config_path` 生成的 Mosquitto 配置和 ACL 文件，并保持嵌入 Broker 关闭。`rumqttd 0.20` 没有公开 cooperative stop API。收到 SIGINT 或 SIGTERM 时，IoTA 会先将 readiness 置为 false、停止 HTTP 接收并等待在途 HTTP 请求结束。Broker 线程的停止能力受第三方 API 限制，运行报告会明确标记该线程为 detached，不能把它当作完整 Broker 优雅关闭。
