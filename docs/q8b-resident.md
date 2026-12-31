# P34 · Q8B 常驻接入与凭据撤销

> 本文记录原 Mac 站点。实板证据来自存储切换前的旧站点，重建步骤使用现版 TimescaleDB 配置。当前使用[云端直连](q8b-cloud.md)，请勿同时启动旧中继或还原旧检查点。

2026-12-29 在一台 Radxa Dragon Q8B（Ubuntu 26.04.1 LTS，Linux 7.0.11-10-qcom，aarch64）与 Apple Silicon 上的 OrbStack 完成实验室只读验收。站点为 `lab`。[工作台](http://127.0.0.1:18080/) 仅在本机回环地址开放。凭据、CA 台账、配置实例、数据库和验收记录保存在仓库外的私有目录。

| 逻辑设备 | 板端进程和数据来源 | 传输与接入 |
|---|---|---|
| `q8b-disk` | [Linux Agent](../examples/q8b/iota-linux-agent.service) 每 5 秒查询根文件系统的普通用户可用空间 | 板端 Unix socket → Tailscale 上的受限 SSH → 本机用户中继 → 站点容器内 Unix socket |
| `q8b-thermal` | [温度服务](../examples/q8b/iota-thermal.service)每 15 秒读取 `thermal_zone0/temp`，该板热区类型为 `aoss-2-thermal` | [只读发布进程](../crates/iota-mqtt/examples/q8b_thermal.rs) → Tailscale 上的 mTLS → Mosquitto 2.0.23 → 站点 MQTT worker |

两路使用各自的设备 ID 和持久化代次。热区数值按千分之一摄氏度换算，未确认它对应 CPU 核心。[站点](../examples/q8b/site.toml)禁用内嵌 Broker 和已发布流程执行。MQTT 每次发送清单、在线状态和一份报告，QoS 1，不保留消息。非正常断开时通过遗嘱报告离线。发布进程每次连接前递增并落盘代次，异常退出后交给 systemd 重启。仅磁盘 Agent 支持[离线告警补发](device-protocol.md#离线告警与断线补发)。

## 日常检查

本机需要 OrbStack、Tailscale 和已登录的 macOS 用户会话。磁盘通道依赖该用户的 LaunchAgent，退出登录后中继会停，重新登录后自动启动。MQTT 通道不经过 SSH。板端两个 systemd 服务已启用开机启动。[P35](q8b-recovery.md)已验证正常整板重启、业务断网恢复和自动续期，断电冷启动尚未实测。

在工作区根目录执行以下只读检查。若令牌已轮换，使用最新值对应的私有文件。

```sh
export IOTA_HOME="$HOME/.local/share/iota/q8b"
docker compose -p iota-q8b -f examples/docker/compose.yaml -f examples/q8b/compose.yaml \
  --env-file "$IOTA_HOME/compose.env" ps
launchctl print "gui/$(id -u)/net.iota.q8b-ipc" | grep 'state ='
curl --noproxy '*' -fsS http://127.0.0.1:18080/healthz
curl --noproxy '*' -fsS http://127.0.0.1:18080/readyz
for resource in devices linux-agent/queue; do
  printf 'Authorization: Bearer %s\n' "$(cat "$IOTA_HOME/duty.token")" |
    curl --noproxy '*' -fsS --header @- "http://127.0.0.1:18080/api/v1/sites/lab/$resource"
done
docker exec iota-q8b-site-1 /bin/iota device-preflight \
  --broker-url mqtts://broker:8883 --site lab --device q8b-thermal \
  --ca /etc/iota-tls/ca.pem --client-cert /etc/iota-tls/iota-site.pem \
  --client-key /etc/iota-tls/iota-site.key --timeout-ms 28000
```

两项探针应为 200。外部 Broker 由 Compose 独立运行，`broker_required=false` 时嵌入监听器的状态不参与就绪判断。还要核对 `database_ready`、`mqtt_ready` 和 `linux_agent_ready` 均为真、两路在线、序号持续递增和队列未过期。preflight 使用站点证书订阅，应看到 `manifest=true availability=true report=true ack=false command_published=false`。只读验收没有设备命令回执。

板端核对 `systemctl is-active iota-linux-agent iota-thermal` 和 `systemctl is-enabled iota-linux-agent iota-thermal`。用 `stat -f -c '%a %S' /` 的两项乘积及 `/sys/class/thermal/thermal_zone0/{type,temp}` 与相近采样时间的报告比对。告警排查见[设备协议](device-protocol.md#启动与重连告警)。

## 实板证据

本轮记录保存在 `$IOTA_HOME/receipts/`。事件号属于当时的实验室 SQLite 实例，未在 TimescaleDB 站点复测。保留独立的撤销、轮换记录以及测试时截取的脱敏日志。

| 检查 | 实测结果 | 记录 |
|---|---|---|
| 基线 | 旧证书 0x1002 成功连接。缺少客户端证书时 Broker 拒绝握手 | `baseline.log`、`broker.log` |
| 主题授权 | 写另一设备的 report 被拒。暂时撤下本设备的 ACL 并重载后仍能连接，但写自身 report 也被拒。恢复基线 ACL | `broker.log`、`acl.baseline` |
| 撤销 | 温度服务停机触发事件 382 离线。签发 CRL 后重启 Broker，旧证书握手失败，客户端收到 `certificate revoked`。事件 383 至 392 为连续 10 份磁盘报告，期间没有温度报告 | `revocation.json`、`device-check.log` |
| 轮换 | 同一 CN 换用独立私钥和证书 0x1003，事件 393 至 395 依次记录清单、上线和新一代首份报告。Broker 再重启后，第 3 代首份报告为事件 481，旧证书仍被拒 | `rotation.json`、`rotated.log`、`restarted.log` |
| 最小权限 | 新证书跨设备发布收到 MQTT 5 PUBACK 135。只写身份收到 SUBACK 后 20 秒内无消息，同一时段站点确实收到该主题报告 | `device-check.log`、`broker.log` |
| 自动恢复 | 重启 Agent 期间就绪探针从 503 恢复 200，磁盘进入第 9 代。重启站点后磁盘进入第 10 代，温度继续上报。再重启 Broker 后磁盘保持第 10 代。两个服务均为 active 和 enabled | `services.log`、`rotation.json` |
| 采样一致性 | 事件 613 与 614 分别对应热区、磁盘。板端另行读取和各自采样时刻相差 24 ms，两项值分别一致 | `measurements.json` |

测试只覆盖实验室单板。未做整板断电、生产证书和 Broker 验收、串口或 RS485、GPIO、负载和联锁、命令 ACK 与动作效果或双板联动。现场签字要求见[真实设备联调手册](device-hil.md)。

## 重建部署

已有环境只需执行上面的日常检查。以下说明供重新部署时使用，先核对板型、主机密钥、现有服务和检查点。避免让两个进程复用相同设备身份。

1. 按[基础站点](docker-q8b.md#启动独立站点)准备本机 ARM64 交叉工具链、`target/iota-docker/iota`、个人令牌、私有目录及数据库。仅复用该文档的构建与初始化部分。使用单独的实验室 CA，保留原有签发和撤销台账，禁止重新初始化已有 CA。配置目录权限 0700，私钥和令牌 0600。
2. 沿用基础站点的交叉编译环境变量，构建板端程序和容器中继。核对板端安装前后的 SHA-256。两个应用程序由 root 安装到 `/usr/local/libexec/`，分别命名为 `iota-linux-agent`、`iota-q8b-thermal`。

```sh
cargo build --locked --target aarch64-unknown-linux-musl -p iota-linux-agent
cargo build --locked --target aarch64-unknown-linux-musl -p iota-mqtt --example q8b_thermal
aarch64-linux-musl-strip -o target/q8b-agent target/aarch64-unknown-linux-musl/debug/iota-linux-agent
aarch64-linux-musl-strip -o target/q8b-thermal target/aarch64-unknown-linux-musl/debug/examples/q8b_thermal
rustc --edition 2024 --target aarch64-unknown-linux-musl \
  -C linker=aarch64-linux-musl-gcc -C opt-level=s -C strip=symbols \
  examples/docker/accept-ipc.rs -o target/accept-ipc
```

3. 板端磁盘服务使用无登录账号 `iota-agent:iota-q8b`，socket 为 `/run/iota-q8b/agent.sock`（0660），状态目录 `/var/lib/iota-q8b`（0700）。迁移已有身份时先停止原进程，迁移最新的 `state.json` 并保持 0600 和正确属主。本次从第 6 代继续。温度服务另用无登录账号 `iota-mqtt:iota-mqtt` 和 `/var/lib/iota-thermal`（0700），保留 `boot_id`。
4. 板端的 `iota-link` 加入 `iota-q8b` 组，锁定密码，使用支持强制命令的 shell。将专用公钥写入由 root 控制的 `/var/lib/iota-link/.ssh/authorized_keys`，只允许本机 Tailscale IPv4，公钥行前缀为 `from="<站点 IPv4>",restrict,command="/usr/bin/nc -N -U /run/iota-q8b/agent.sock"`。私钥仅保存在本机 `$IOTA_HOME/ipc/id_ed25519`。核验主机指纹后固定到 `$IOTA_HOME/q8b_known_hosts`。中继不需要管理员密码或 TCP 转发。
5. 使用 [CA 配置](../examples/q8b/ca.cnf)签发 Broker 证书（server，SAN 含 DNS 名 `broker` 和站点 Tailscale IPv4）及两种客户端证书（client，CN 分别为 `iota-site` 和 `q8b-thermal`）。设备在板端生成独立密钥，只将 CSR 交给签发端。板端 `/etc/iota-q8b/` 存放 `ca.pem`、`broker.env` 和版本目录。环境文件写入 `BROKER_HOST` 和 `BROKER_PORT=18883`。通过 `current` 链接选择含 `device.pem` 和 `device.key` 的版本目录，仅 root 与服务组可读。CA 私钥和台账留在本机 `$IOTA_HOME/ca`，不挂载到任一容器。
6. 将两个 [systemd unit](../examples/q8b/) 安装到板端 `/etc/systemd/system/`。执行 `systemctl daemon-reload`、`systemd-analyze verify iota-linux-agent.service iota-thermal.service`。服务各自设置了重启间隔。待 Broker 就绪后执行 `systemctl enable --now iota-linux-agent iota-thermal`。
7. 本机 `$IOTA_HOME/broker` 放置 [mosquitto.conf](../examples/q8b/mosquitto.conf)、[acl](../examples/q8b/acl)、`ca.pem`、`broker.pem`、`broker.key` 和签名的 `clients.crl`。`station-tls` 仅放置 `ca.pem`、`iota-site.pem` 和 `iota-site.key`。配置备份后将 [site.toml](../examples/q8b/site.toml) 和 `target/accept-ipc` 安装到 `config/`，后者模式 0500。私有 `compose.env` 定义绝对路径 `IOTA_HOME`、本机用户的 `IOTA_UID`、`IOTA_GID` 和站点的 `IOTA_TAIL_IP`，只将 Broker 的 18883 发布到该地址。站点容器在内部连接 `mqtts://broker:8883`。

```sh
docker compose -p iota-q8b -f examples/docker/compose.yaml -f examples/q8b/compose.yaml \
  --env-file "$IOTA_HOME/compose.env" up -d
```

8. macOS 使用 OrbStack Docker context、OpenSSH 和 socat。[中继](../examples/q8b/connect-agent.sh)把受限 SSH 连接与 `docker exec -i` 相接。[容器中继](../examples/docker/accept-ipc.rs)收到 IPC 帧头后才创建 0600 socket，避免 SSH 不可达时误报连接。首次安装时将 `Q8B_TAIL_IP` 设为核对过的**板端** Tailscale IPv4，使用[生成器](../examples/q8b/relay-plist.py)创建用户任务。

```sh
(
  set -eu
  umask 077
  job="$HOME/Library/LaunchAgents/net.iota.q8b-ipc.plist"
  mkdir -p "$HOME/Library/LaunchAgents" "$IOTA_HOME/ipc"
  test ! -e "$job"
  install -m 0500 examples/q8b/connect-agent.sh "$IOTA_HOME/ipc/connect-agent.sh"
  tmp="$(mktemp "$IOTA_HOME/ipc/relay.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  python3 examples/q8b/relay-plist.py "$Q8B_TAIL_IP" > "$tmp"
  plutil -lint "$tmp"
  install -m 0600 "$tmp" "$job"
  launchctl bootstrap "gui/$(id -u)" "$job"
)
```

若站点 Tailscale 地址变化，同步核对 Broker 发布地址、证书 IP SAN、板端环境文件和 SSH 来源限制。板端地址变化时核对主机密钥与用户任务。更换网络或证书后重新执行日常检查。

## 撤销、换证与 CRL 续期

[P35 自动续期与权限](q8b-recovery.md#续期与权限)已接管三张叶证书与 CRL 的日常更新。P34 记录中的旧证书名称和到期时间仅对应当时的部署。请以当前挂载的证书、板端 `current`、CA 台账和签名 CRL 为准，避免将已经撤销的历史版本恢复到现网。

## 停用和回退

需要撤下本次部署时，先按 [P35 停用步骤](q8b-recovery.md#核查和故障处理)卸载续期任务，再在板端停止并禁用上述两个 unit。本机用 `launchctl bootout "gui/$(id -u)/net.iota.q8b-ipc"` 卸载任务并将 plist 移出 LaunchAgents 目录，撤下专用 SSH 公钥。确认站点无在途写入后停站，备份当前 TimescaleDB，保留最新板端状态目录、CA 台账和两份验收记录。旧 SQLite 资料单独封存。

恢复配置前，核对 `$IOTA_HOME/site.pre-q8b.toml` 已关闭两路接入，且仅用 `database_url_file = "/run/secrets/timescaledb_url"` 指向当前 TimescaleDB。旧配置需先更新，再安装到 `config/site.toml`。用两份 Compose 文件停止独立 Broker，保留数据库服务并启动站点，核对探针、历史和设备离线状态。切勿恢复早期第 6 代状态或清空当前数据库。
