# 真实设备联调手册

本文用于 IoTA 站点接入真实开发板或单片机前的受控联调。联调默认先做只读检查，只有完成设备、Broker、证书和硬件保护核对后，才可以单独批准命令动作。

Linux 主机只读采集和离线补发见[首次临时验收](docker-q8b.md)。[Q8B 常驻实测](q8b-resident.md)使用独立的 Agent IPC 和 MQTT 通道，记录了真实热区报告、mTLS、ACL、设备证书撤销和换代。后续[整板重启、业务断网和自动续期](q8b-recovery.md)已实测新旧证书握手与换证后恢复，范围限于存储切换前的实验室单板只读接入。

验收现版站点时，先核对 TimescaleDB 的扩展和四张 hypertable，再检查[存活与就绪探针](http-access.md#存活与就绪探针)。只读 preflight 独立订阅 Broker，不访问站点数据库。验收站点持久化还需通过认证接口 `/api/v1/sites/{site_id}/devices` 和 `/api/v1/sites/{site_id}/events` 回读设备代次、报告序号和收件时间，与现场收到的报文核对。

## 联调记录

每次联调单独记录以下信息。凭据、私钥和含个人数据的原始现场报文不写入仓库。

| 项目 | 记录内容 |
|---|---|
| 站点 | `site_id`、配置版本、运行时版本、TimescaleDB 扩展版本和就绪状态 |
| 设备 | `device_id`、板型、固件版本、硬件批次 |
| Broker | 地址、端口、Broker 版本、ACL 文件版本 |
| TLS | 服务端证书 SAN、客户端证书身份、CA 指纹和轮换时间 |
| 硬件保护 | 供电限制、负载限制、急停状态、看门狗和板端联锁 |
| 允许动作 | 只读检查，或经过人工批准的具体命令、点位和值 |
| 证据 | manifest、availability、report、ack 的时间、主题和脱敏摘要 |
| 结果 | 通过、拒绝、超时、拔线、重连、证书轮换或需要复查 |

## 外部 Broker 配置

生产或实验室网络中的 per-topic ACL 使用 Mosquitto 等 ACL-capable Broker。`rumqttd` 的嵌入模式不能执行通用的每用户 topic ACL。

站点配置使用 `external_acl_path` 和 `external_config_path` 生成 ACL 与 Mosquitto 配置。外部配置必须保持 `allow_anonymous false`。非回环监听必须使用 TLS。启用 mTLS 时至少设置以下字段：

```toml
external_tls_cert_path = "/etc/iota/credentials/server.pem"
external_tls_key_path = "/etc/iota/credentials/server.key"
external_client_ca_path = "/etc/iota/credentials/client-ca.pem"
external_tls_crl_path = "/etc/iota/credentials/client-crl.pem"
external_require_client_certificate = true
external_use_identity_as_username = true
```

启用 `external_use_identity_as_username` 后，Mosquitto 会把已验证客户端证书身份作为 MQTT username。ACL 中的 `acl_site_username` 和 `acl_device_usernames` 必须与部署 PKI 约定的证书身份完全一致。IoTA 不会从证书 CN 或 SAN 自动猜测 ACL username。若要使用密码文件中的 username，应显式设置 `external_use_identity_as_username = false`，同时提供 `external_password_file`，并确认 Broker 的认证链路和 ACL username 一致。

证书身份、ACL username 和设备 ID 不一致时，握手成功也不能视为设备已授权。应记录失败原因，撤销或更换证书后重新联调。

## 只读 preflight

`device-preflight` 只订阅一个设备的四类主题，不调用 publish。它要求在超时前收到并通过协议解码的 manifest、availability 和 report。ack 可以收到，但不是只读 preflight 的通过条件。

```sh
export IOTA_MQTT_USERNAME="site-service"
export IOTA_MQTT_PASSWORD="<private-value>"

cargo run --locked -q -p iota -- device-preflight \
  --broker-url mqtts://broker.example:8883 \
  --site lab \
  --device fan-01 \
  --ca /etc/iota/credentials/client-ca.pem \
  --client-cert /etc/iota/credentials/site-client.pem \
  --client-key /etc/iota/credentials/site-client.key \
  --username-env IOTA_MQTT_USERNAME \
  --password-env IOTA_MQTT_PASSWORD \
  --timeout-ms 10000
```

通过条件包括：

1. Broker TLS hostname 校验成功。
2. mTLS 客户端证书被 Broker 的 client CA 接受。
3. 站点客户端完成四类 QoS 1 订阅。
4. 收到的主题属于指定站点和设备。
5. manifest、availability 和 report 均通过 v1 协议解码。
6. 输出包含 `command_published=false`。

缺少任一必需报文、收到跨设备主题、主题类型与 payload 不匹配、证书不受信或 ACL 拒绝时，preflight 失败。失败时仍会尝试断开 MQTT 连接。

## 只读证据顺序

建议按以下顺序采集证据：

1. manifest，核对 revision、点位类型、单位和读写方向。
2. availability，核对 `boot_id` 和 online 状态。
3. report，核对同一 `boot_id`、递增 `seq`、revision 和完整点位集合。
4. 重连后再次采集 availability 和 report，确认旧会话报文不会恢复控制资格。
5. 证书轮换后重复连接，确认旧证书被拒绝、新证书通过，ACL 身份没有串到其他设备。

撤销验收还要覆盖以下路径：

- 从凭据管理器或环境注入中移除 username/password 任一项，站点 worker 在下一次刷新后必须断开并报告 MQTT readiness 失败。
- 移除或暂时不可读 CA、客户端证书或私钥任一文件，站点 worker 必须停止 MQTT worker，不能继续使用旧证书。
- 撤回设备的主题 ACL 后，验证该身份无法读写受限主题、站点没有摄取被拒绝的报告。Mosquitto 的主题 ACL 允许认证通过后再拒绝发布或过滤投递，不能仅凭 CONNACK 或 SUBACK 判定授权。需要拒绝重连时还要撤销凭据、断开存量连接并验证新的握手失败。
- 证书替换后，旧客户端证书必须完成 Broker 侧撤销或拒绝配置回读。仅替换 IoTA 本地文件不足以证明旧证书已经失效。

## 凭据撤销与证书轮换验收

撤销和轮换必须使用两份独立的现场记录。轮换完成前保留旧凭据的撤销时间和 Broker 日志引用，记录中只写指纹、身份和结果，不写私钥、密码或完整证书内容。

| 阶段 | 操作 | 必须观察到的结果 | 证据 |
|---|---|---|---|
| 基线 | 使用当前凭据完成一次只读 preflight | manifest、availability、report 通过，`command_published=false` | preflight 输出摘要、Broker 连接日志引用 |
| 撤销前 | 记录旧证书指纹、ACL username、设备和当前 `boot_id` | 身份映射一一对应 | 脱敏配置版本、证书指纹 |
| 撤销 | 从 Broker 的认证或信任配置撤销旧凭据，并回读生效状态 | Broker 已加载撤销后的配置 | 配置版本、加载时间、管理操作审计 ID |
| 撤销后 | 使用旧凭据重新连接 | TLS 握手或 MQTT 认证失败，不能收到任何设备主题 | 失败时间、Broker 拒绝原因、无主题读取证据 |
| 签发 | 为同一设备签发新凭据，确认新身份与 ACL username 的绑定 | 新凭据身份与预期设备一致 | 新证书指纹、签发记录、ACL 版本 |
| 轮换后 | 使用新凭据运行只读 preflight | 仅目标设备的 manifest、availability、report 通过 | preflight 输出摘要、Broker 日志引用 |
| 交叉检查 | 使用新凭据订阅或发布其他设备主题 | 其他设备主题被 Broker ACL 拒绝或不可见 | Broker ACL 拒绝日志 |

轮换期间不能降级到明文 MQTT、匿名连接或旧凭据继续运行。若新证书文件暂时不可读，站点应断开当前连接并报告轮换失败，不能保留旧凭据继续在线。恢复文件后必须重新连接并回读新的证书指纹。证书身份与 ACL username 不一致时，即使 TLS 握手成功，也必须把联调标记为失败。

现场完成后，把以下结果逐项勾选并由现场责任人签字或引用审计记录：

```text
[ ] 旧凭据撤销状态已由 Broker 回读确认
[ ] 旧凭据重新连接失败
[ ] 新凭据的证书链和 hostname 校验通过
[ ] 新凭据只获得目标站点和设备的最小 ACL
[ ] 旧会话报文不能恢复控制资格
[ ] 只读 preflight 通过且 command_published=false
[ ] 任何命令动作均有独立人工批准
[ ] 设备、固件、接线、负载和急停条件已记录
现场责任人：
记录时间：
审计或日志引用：
```

## 命令动作

命令动作需要单独的人工批准。批准记录必须包含设备、点位、目标值、有效期、硬件保护条件和回滚或急停方式。只读 preflight 通过不代表命令已经执行，也不能替代 ACK、写后 report 和效果验证。

对温控风扇实验，先使用低压、限流电源和独立硬件联锁。确认急停可用后，才允许批准 `fan-01/power` 的单次变更。平台收到 `Applied` 只代表设备确认处理命令，必须继续等待同一会话的写后 report 和转速证据。

## 失败与停止处理

- Broker 连接失败，记录 TLS、ACL 或网络错误，不切换到明文 MQTT。
- 设备掉线，停止领取新的命令，保留未决 command ID，等待人工对账。
- 旧会话、重复报告和乱序报告被拒绝时，保留拒绝原因和当前会话信息。
- 证书轮换过程中无法读取新文件时，立即断开当前连接并将 MQTT readiness 置为失败，不降级为匿名或明文连接。材料恢复后必须重新认证。
- 任何硬件保护条件不满足时，立即停止写入并执行现场急停流程。

## 验收边界

仓库中的 Mosquitto 进程测试、mTLS fixture 测试和本地 MQTT runtime 测试只能证明软件契约和本机替身路径。它们不能证明指定现场设备、实际固件、接线、负载、证书撤销或硬件保护已经通过。只有完成本手册的记录并由现场责任人确认后，才能把结果标记为真实设备联调通过。

## 本机外部 Broker 与模拟设备证据

在没有现场板卡和生产凭据的开发机上，可运行以下两项进程测试，验证部署生成物和只读联调路径：

```sh
cargo test -p iota-broker --test mosquitto_process --offline -- --nocapture
cargo test -p iota --test device_preflight_process --offline -- --nocapture
```

第一项启动本机 Mosquitto，回读 `Config loaded from` 和实际监听端口，并验证 ACL、mTLS 以及 CRL 撤销后的旧证书握手失败。第二项启动本机 Mosquitto 和协议模拟设备，使用真实 `rumqttc` 发布 manifest、availability、report，再运行 `device-preflight`。通过输出必须包含 `read_only=true`、`manifest=true availability=true report=true` 和 `command_published=false`。

这两项测试证明软件与本机外部 Broker 的进程契约。它们没有完成现场设备、实际固件、接线、负载、硬件联锁、生产凭据、生产 Broker 管理审计或物理命令动作验收。现场责任人仍须按本手册记录并签字后，才能把真实设备联调标记为通过。

站点级部署器还可在本机验证 Mosquitto 配置检查、原子安装、启动、监听回读、reload、TERM 停止和旧文件恢复。该证据仍不能替代生产 supervisor 的服务账户、文件权限、密钥管理器、生产 Broker 配置回读或真实设备现场验收。
