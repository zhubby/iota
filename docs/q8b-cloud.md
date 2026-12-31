# Q8B 云端直连

> 2026-12-29 的实板结果来自当时的 SQLite 站点。以下配置和排查步骤已按 TimescaleDB 更新，云端切换和实板复测仍需单独验收。

2026-12-29，实验室站点 `lab` 的磁盘、温度、告警和回执全部切换到 MQTT。Q8B 主动连接云端 Mosquitto，两个进程分别使用客户端证书和持久化的连接代次。云端通过 Tailscale Serve 提供 HTTPS 工作台（18443）和 MQTT 双向 TLS（18883），Docker 只将端口发布到主机回环地址。Mac 上的原站点、Broker、中继和续证任务均已停用。

| 设备 | 板端采集与权限 |
|---|---|
| `q8b-disk` | `iota-linux-agent` 每 5 秒查询根文件系统可用字节数。身份 `q8b-disk-direct` 可发布本设备清单、在线状态、报告、队列快照和告警，只订阅本站的告警回执。 |
| `q8b-thermal` | `iota-thermal` 每 15 秒读取内核热区温度。身份 `q8b-thermal-direct` 只能发布本设备清单、在线状态和报告。 |

## 配置与可靠投递

- 为站点准备 TimescaleDB，通过只读挂载的 `/run/secrets/timescaledb_url` 提供连接串。该文件仅允许站点账号读取，设备和 Broker 不需要数据库凭据。切换前独立封存历史库，现版站点从新库启动。
- [站点配置](../examples/q8b/mqtt/site.toml)将温度交给普通 MQTT 接收进程，将磁盘交给 `[linux_agent]` 的专用 MQTT 订阅。两者使用不同客户端 ID。磁盘只绑定 `disk_available_bytes`。站点关闭已发布流程的执行，[Mosquitto ACL](../examples/q8b/mqtt/acl) 只允许站点向指定回执主题写入。Broker 要求客户端证书、按证书 CN 识别用户并校验 CRL。
- 在[原磁盘服务](../examples/q8b/iota-linux-agent.service)基础上安装 [systemd 覆盖配置](../examples/q8b/mqtt/90-mqtt.conf)。将新程序安装为 `/usr/local/libexec/iota-linux-agent-mqtt`，在 `/etc/iota-q8b-disk/broker.env` 设置 `BROKER_HOST` 和 `BROKER_PORT=18883`。主机名或 IP 必须匹配服务端证书。该目录下的 `ca.pem` 和 `current/device.pem`、`current/device.key` 仅向必要的服务账号开放。保留原状态目录 `/var/lib/iota-q8b`。
- 磁盘告警先在板端持久化，站点提交 TimescaleDB 事务或核实重复记录后发送应用层回执。仅收到 MQTT PUBACK 时继续保留告警。超时换代重投，站点按原告警身份去重。队列上限 1024 条，满载时暂停采样，收到有效回执后恢复。板端不补发普通读数，已收件的报告保留在站点事件日志中。详见[主题与回执契约](device-protocol.md#linux-agent-mqtt)。
- 云端已停用 `iota-cloud-q8b-ipc.service`，板端已撤下旧的 socket 转发公钥。日常证书维护用单独的受限 SSH 身份，设备私钥留在板上，CA 私钥留在云端。云端续证任务覆盖 Broker、站点及两张设备证书。原 P34 脚本针对本机拓扑，不能直接替换当前云端任务。

## 日常核查

在云服务器检查站点、端口和定时任务。续证服务由定时器按天触发，执行结束后查看最近一次结果。

```sh
cd /opt/iota
docker compose ps
tailscale serve status
systemctl is-active iota-cloud-q8b-renew.timer
systemctl show iota-cloud-q8b-renew.service -p Result -p ExecMainStatus
systemctl show iota-cloud-q8b-ipc.service -p ActiveState -p UnitFileState
curl --noproxy '*' -fsS http://127.0.0.1:18080/readyz
```

1. 按[就绪探针](http-access.md#存活与就绪探针)检查外部 Broker 模式下的 `site_ready`、`mqtt_ready`、`database_ready` 和 `linux_agent_ready`。旧 IPC 服务应为 `inactive`、`disabled`。
2. 通过工作台或认证 API 间隔至少 20 秒读取两次 `/api/v1/sites/lab/devices`。核对两路在线、采样时间和序号前进。重连后比较 `(boot_id, seq)`。
3. 在 `/api/v1/sites/lab/linux-agent/queue` 确认 `connected=true`、`stale=false` 且快照存在，再核对积压数。持续积压时检查告警和回执 ACL、站点日志以及 TimescaleDB 的连通性、写入权限和可用空间。提交失败时站点停止 Agent 接收并降低就绪状态。修复数据库后重启站点，让板端重投。保留板端检查点。

## 切换与验收

先备份配置和数据库，检查告警队列与命令发件箱。先升级站点，再切换板端发布进程。订阅范围缩小时，清理普通客户端遗留的持久订阅，检查日志中同一磁盘报告只进入专用订阅。本次确认专用实验室 Broker 关闭了持久化后，重启该 Broker 清理历史会话。回退时恢复匹配的服务配置、授权和 ACL，保持单一发布者，沿用最新数据库、CA 台账、磁盘检查点和温度代次。

**历史实测（2026-12-29）**　两路只读预检均收到清单、在线状态和报告，未发布命令。重启云端 Broker 后磁盘从第 18 代恢复到第 19 代，温度从第 227 代恢复到第 228 代。单独重启板端磁盘服务后进入第 20 代。断开板端管理 SSH 后，云端 SQLite 在约 110 秒内新增磁盘报告 22 条（序号 34 至 55）、温度报告 7 条（序号 14 至 20），两路序号连续。磁盘可用空间与板端读数一致，告警队列和命令发件箱均为空。续证检查成功，未强制换证。

**本地故障测试**　[独立进程测试](../crates/iota-linux-agent/tests/mqtt.rs)与[站点测试](../crates/iota-site-runtime/src/mqtt_agent.rs)覆盖断线排队、重启补发、提交失败、回执丢失、旧回执拒绝、重复告警去重和站点单独重启。本次未在实板修改阈值制造告警，未做整板断电或 Mac 关机测试。

原本机部署与恢复演练见 [P34](q8b-resident.md) 和 [P35](q8b-recovery.md)。
