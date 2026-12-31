# IoTA 设备告警通知适配器

这个可选的 Python 3.12 程序只监听本机 IPv4 回环地址，使用 `psycopg` 连接 TimescaleDB。每个实例将站点的 `iota.metric.v1` 事件转发到一个企业微信群机器人、飞书群机器人或 SMTP_SSL 收件人。默认不启用。未设置站点变量 `IOTA_METRIC_WEBHOOK` 时，站点只记录本地事件。

## 先离线验证

在仓库根目录运行以下命令。测试使用 `IOTA_TIMESCALE_TEST_URL` 指向可销毁的 TimescaleDB schema 和本机回环 HTTP，机器人客户端及邮件客户端均被替换为测试对象，无需账号或外部通知服务。

```sh
python3 -B -m unittest discover -s examples/metric-notifier -v
```

## 启用一个目标

先确认站点、设备、规则名、指标值和发生时间可以发往选定的群或收件人。凭据只从进程环境读取，不放入启动参数、仓库、日志或配置示例。让部署工具为站点与适配器分别注入相同的随机 `IOTA_METRIC_TOKEN`。机器人地址、签名密钥和邮件密码只注入适配器进程。

| 进程 | 环境变量 | 用法 |
|---|---|---|
| 两端 | `IOTA_METRIC_TOKEN` | 必填的固定 Bearer 令牌，16 至 512 个可见 ASCII 字符，不含空格 |
| 站点 | `IOTA_METRIC_WEBHOOK` | 填写 `http://127.0.0.1:8787/metrics`，不加查询参数 |
| 适配器 | `IOTA_NOTIFY_DATABASE_URL` | 必填的 TimescaleDB/PostgreSQL URL，仅通过受限环境变量或凭据文件注入 |
| 适配器 | `IOTA_NOTIFY_PORT` | 默认 8787，覆盖后相应修改站点地址 |
| 适配器 | `IOTA_NOTIFY_CHANNEL` | 必填，单选 `wecom`、`feishu`、`smtp` |

按渠道补齐下列环境变量。

- 企业微信使用 `IOTA_ROBOT_WEBHOOK`。只接受 `qyapi.weixin.qq.com` 的 HTTPS 群机器人地址，路径为 `/cgi-bin/webhook/send`，查询参数只有 `key`。
- 飞书使用 `IOTA_ROBOT_WEBHOOK`。只接受 `open.feishu.cn` 的 HTTPS 自定义机器人地址，路径以 `/open-apis/bot/v2/hook/` 开头。启用签名校验时还须注入 `IOTA_FEISHU_SECRET` 并保持主机时钟同步。
- 邮件使用 `IOTA_SMTP_HOST`、`IOTA_SMTP_USER`、`IOTA_SMTP_PASSWORD`、`IOTA_SMTP_FROM`、`IOTA_SMTP_TO`。发件人和收件人均为单个普通邮箱地址。可用 `IOTA_SMTP_PORT` 修改默认的 465 端口。邮件连接从开始即使用 TLS，并校验证书和主机名。

完成凭据注入后，在仓库根目录启动一个实例。

```sh
python3 -B examples/metric-notifier/notifier.py
```

让适配器与站点共用网络命名空间。例如站点在 Docker 中时，可将适配器作为共享站点网络命名空间的独立容器，使用独立数据库 schema 保存回执。普通容器的回环地址不能直接访问宿主机。站点在启动时读取通知变量。更换目标时使用独立端口和独立数据库 schema，先核对旧队列，避免原有待发消息改投其他群组。

## 投递与排查

站点向 `POST /metrics` 提交 JSON，附带 Bearer 令牌及 `Idempotency-Key`。适配器按[站点发送代码](../../crates/iota-site-runtime/src/notify.rs)对原始请求体计算 SHA-256 并校验十六进制键，拒绝重编码、同键异文、重复 JSON 字段及超过 16 KiB 的载荷。消息只使用[站点事件](../../crates/iota-storage/src/monitoring.rs)中的必要字段。Agent 补发告警分别标出原始发生时间与站点收到时间，时间统一使用 UTC。

机器人地址固定，不读取请求体中的目标地址，不跟随重定向，也不转发站点令牌。企业微信要求 HTTP 200 且 `errcode=0`，飞书要求 HTTP 200 且 `code=0`。邮件以 SMTP 服务器接受收件人为准。渠道受理不代表有人已读。

| 返回值 | 处理方式 |
|---|---|
| 204 | 已获渠道确认且回执已提交，或相同键之前已成功 |
| 400、401、404、413、415 | 核对报文、身份、路径、大小和媒体类型 |
| 502、503 | 渠道拒绝、连接异常、超时或本地回执失败，站点按原键重试 |

适配器串行发送，网络读写超时为每次阻塞操作 3 秒。站点单次等待 5 秒，根据队列进度退避重试，最多尝试 5 次。可在设备告警记录中核对投递状态。回执库只记录已成功的键，重启后仍可去重。不要为同一目标并发启动多个实例。若渠道已接受而进程在回执落盘前退出，重试可能产生重复通知。邮件使用同一 Message-ID，群消息可按站点与事件编号复核。回执库不自动清理。

本地测试未连接真实企业微信、飞书或 SMTP 服务，未验证具体群组安全策略、邮件投递或凭据权限。
