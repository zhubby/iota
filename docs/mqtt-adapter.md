# MQTT 适配器契约

`iota-mqtt` 是 IoTA v1 的站点级 MQTT 适配器。它把 Broker 客户端限制在 `MqttConnection` trait 后面，负责主题范围、QoS、保留消息、连接生命周期和 `iota-device` 统一帧契约。生产连接由成熟的 `rumqttc` 提供，嵌入式 Broker 配置由 `iota-broker` 中的 `rumqttd` 封装提供。IoTA 不重新实现 MQTT 数据包、QoS 或 Broker 路由。

## 已实现边界

- `mqtt://` 和 `mqtts://` 站点配置。`mqtts://` 必须提供 CA，客户端证书和私钥必须成对配置。客户端会校验 Broker 的证书链和 hostname。嵌入式 `rumqttd` 只有在 `require_client_certificate = true` 且配置客户端 CA 时才强制 mTLS。`mqtt://` 搭配 TLS 文件会被拒绝，Broker URL 不能携带 userinfo。凭据只用不透明的 `credential_ref` 表示，适配器不会保存凭据内容。
- 只订阅 `iota/v1/{site_id}/{device_id}/{manifest|availability|report|ack}`。设备集合为空时使用站点内的单层通配符，收到的主题仍会再次做站点和设备授权。
- 订阅和发布固定使用 QoS 1，也就是 `AtLeastOnce`。重复投递交给设备契约的幂等和会话游标处理。
- `manifest` 可以是 retained 消息。`availability`、`report`、`ack` 和 `command` 的 retained 消息会拒绝。命令永远只允许出站。
- 通过 `AdapterFrame::decode` 和 `AdapterContract::ingest_from_source` 后才产生 `IngressFrame`。调用方可以把其中的原始已校验帧交给 `SiteService::ingest_adapter_frame`，再由 PostgreSQL 事务提交站点事件。
- 首次连接、重连和停止状态都有明确的生命周期。重连会重新安装全部订阅，保留既有设备契约，因此旧会话、重复报告和乱序报告继续按原规则拒绝。
- publish 的 `Accepted`、`Uncertain` 和 `Rejected` 只描述 Broker 客户端交接结果。设备是否执行仍要由 ACK、读回和效果验证证明。
- `RumqttcConnection::connect` 会轮询事件循环并等待 `ConnAck`，`subscribe` 会等待 QoS 1 `SubAck`。握手期间收到的发布暂存到连接对象中，交给后续 `receive`，避免把连接建立误报为设备上线。
- `iota-broker` 将 listener、TLS 路径、静态用户名密码和路由资源上限转换为 `rumqttd::Config`。调试输出会隐藏凭据，TLS 路径和资源限制在转换前做成组校验。非回环明文 listener 会被拒绝。
- MQTT 用户名和密码只通过 `username_env` / `password_env` 引用。站点 worker 按 `credential_refresh_interval_ms` 周期重新读取这两个环境变量，检测到成对变化后先更新下一次连接凭据，再断开并重连、重新订阅。TLS CA、客户端证书和私钥文件按同一周期计算指纹，变化后断开并重连以重新读取材料。已配置的凭据变量缺失、为空，或 TLS 文件在轮换检查时不可读，会被视为撤销，worker 立即断开、置 readiness 为失败并停止，不保留旧凭据继续在线。该机制覆盖进程内环境变量和文件轮换，不等同于密钥管理器、证书自动签发或 Broker 用户表热更新。

## 连接实现责任

站点装配仍需要提供网络监听地址、TLS 服务端身份校验、客户端凭据来源、重连退避、Broker ACL、接收时间来源和停止顺序。`rumqttc` 负责 MQTT 网络 I/O、协议包解析、ConnAck、SubAck 和 QoS 处理。适配器必须把 Broker 的 QoS 和 retained 标志如实填入 `MqttMessage`，不能把连接成功伪装成设备上线，也不能在断线后自动生成新的命令 ID。

本仓库同时提供 `RumqttcConnection` 生产封装、`rumqttd` Broker 配置封装、注入式 trait 和内存测试替身。`crates/iota-mqtt/tests/contract.rs` 已覆盖 QoS、重连重订阅、跨站点和跨设备拒绝、保留消息、入站 command、旧会话、停止态、发布不确定结果以及进入 `SiteService` 的帧边界。TLS 测试覆盖本地证书链与 hostname 校验，运行时测试覆盖本地 Broker 的完整消息路径。这些证据不能替代外部 Broker 的 ACL 强制部署、现场报文或实板验收。

## 推荐接入循环

1. 创建站点配置和真实 `MqttConnection`。
2. 调用 `connect`，确认连接和四类上行订阅都成功。
3. 以调用方提供的单调接收时间调用 `receive_frame`。
4. 将返回的 `IngressFrame.frame` 传给 `SiteService::ingest_adapter_frame`，失败时保留原始错误和拒绝原因，不推进站点事件。
5. 从站点发件箱领取已提交命令，用 `publish_command` 交接，并把 `PublishStatus` 写回发件箱状态。`Uncertain` 必须保留原命令 ID，等待对账。
6. 连接错误进入 `Reconnecting` 后调用 `reconnect`。重连前不得消费或发布，重连后必须重新订阅。
7. 停止时先停止上层领取，再调用 `stop`。停止后不再接收、发布或重连。

## 当前实现与待验收边界

站点级进程装配、配置文件加载和真实 MQTT 接收循环现在由 `iota-site-runtime` 提供。启用 MQTT 后，专用 worker 通过同一 `SharedSiteService` 将 `manifest`、`availability`、`report` 和 `ack` 写入 TimescaleDB，并按周期领取、发布和收敛发件箱状态。设备只有完成清单、上线和至少一份有效报告后才允许领取的命令继续发送。持久化失败会停止 worker 并让 readiness 失败，避免适配器内存状态和已提交事件分叉。[站点示例](../examples/site.toml)只保存凭据环境变量名，`IOTA_CONFIG_*` 可覆盖非敏感部署值。[站点运行时测试](../crates/iota-site-runtime/tests/mqtt_runtime.rs)使用 `IOTA_TIMESCALE_TEST_URL` 指向的隔离测试库和本地 `rumqttd` 验证 ConnAck、设备上线、报告摄取、命令实际到达设备、ACK 和读回入账。

MQTT 客户端的服务端 TLS 证书链和 hostname 校验、环境变量凭据轮换、TLS 文件轮换以及本地轮换重连测试已经完成。`rumqttd` 的 `verify-client-cert` 已启用，站点 Broker 配置支持 `require_client_certificate`，集成测试覆盖缺少客户端证书失败和提供受信客户端证书成功。`iota-broker` 可以生成 Mosquitto 风格的 ACL 文件和完整外部配置，配置强制 `allow_anonymous false`，可选 `password_file` 和 `crlfile`，并在 `external_require_client_certificate = true` 时要求客户端证书和 CA。`external_use_identity_as_username` 默认启用，要求 ACL username 与部署 PKI 的证书身份一致。关闭该映射时必须显式提供 `external_password_file`。`rumqttd 0.20` 只提供连接认证，不能执行通用 per-topic ACL，因此站点配置禁止把外部配置和嵌入 `rumqttd` 同时启用。本机进程测试已覆盖外部 Broker 配置加载回读、ACL/mTLS/CRL 行为和模拟设备只读联调。

[Q8B 实板](q8b-resident.md)通过独立 Mosquitto 和板端只读热区发布进程完成了实验室联调。删除主题授权后设备可建立连接，但无法写入。加载 CRL 并重启 Broker 后，旧证书握手失败，换用同一身份的新证书恢复报告。[Q8B 续期演练](q8b-recovery.md)已通过实验室自动签发、CRL 更新和旧证书拒绝验证。生产部署回读、密钥管理器、生产凭据撤销和实板命令仍待验收。只读联调入口和记录格式见 [`docs/device-hil.md`](device-hil.md)。`rumqttc`、`rumqttd` 和 Mosquitto 配置渲染封装已经完成。


## 站点运行时边界

先通过受限环境变量 `IOTA_TIMESCALE_URL` 和 `IOTA_SITE_TOKEN` 提供站点连接串与 HTTP 令牌。运行 `cargo run --locked -q -p iota -- serve --config examples/site.toml` 后，进程负责连接站点 TimescaleDB、绑定 HTTP、按配置启动嵌入式 `rumqttd` 并暴露 `/healthz` 与 `/readyz`。关闭时先让 readiness 失败，再停止 HTTP 接收并等待在途请求。`rumqttd 0.20` 没有公开 graceful stop API，因此运行报告会把 Broker 线程标为 detached。Broker listener 的 TCP 探测只表示端口已监听，不能代替 `rumqttc` 客户端 ConnAck、订阅和设备授权。

启用 `external_process_enabled` 后，站点运行时会通过 `iota-broker::MosquittoDeployer` 原子安装 ACL 与 Mosquitto 配置，执行 `mosquitto --test-config`，启动受控子进程并回读监听端口、PID 和配置 SHA-256 指纹。站点停止时向该子进程发送 TERM 并等待退出。配置检查、安装或启动失败会恢复部署前的 ACL 与配置文件。关闭该开关时只生成配置文件，由外部 supervisor 负责启动 Broker。

`credential_audit_path` 指向脱敏的 append-only JSONL 凭据审计文件。站点检测到 MQTT 凭据缺失、为空或 TLS 材料不可读时，会记录站点、主体、身份、撤销动作、结果、时间和原因。审计日志不保存密码、私钥、完整证书或原始设备报文，写入后同步数据，回读遇到损坏行会失败。
