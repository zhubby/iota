# P37–P40 历史、告警与通知

## 历史查询

IoTA 在 TimescaleDB 的 `site_events` 中保留完整事件日志。历史接口只读取已提交事件，不覆盖或删除原始数据。`GET /api/v1/sites/{site_id}/history` 接受 `device_id`、`point`、`from_ms`、`to_ms` 和可选的 `buckets`。时间口径是站点收件时间的半开区间 `[from_ms, to_ms)`。查询最多 31 天，默认分成 240 个桶，最多 1440 个。数值点返回最小值、最大值、平均值、首值、末值和按连接代次、清单版本、报告序号连续性切分的曲线。布尔点以 0、1 参与统计。

[HTTP 接口](../crates/iota-http/src/telemetry.rs)校验用户和站点后，通过站点服务查询。超出范围、跨站点、未知点位格式、错误的代次或超过 200 万行会拒绝。连接历史保留查询起点以前的最近状态，并把未知区间与离线区间分开显示。历史页支持 1 小时、6 小时、24 小时、7 天、30 天和自定义区间，多点位对比、在线率、告警叠加、实时刷新和 CSV 导出。

## 告警规则

P40 的规则只处理已经通过设备协议校验并新收件的报告与在线状态。支持高限、低限和离线秒数，分别配置滞回恢复值、严重性和静默截止时间。规则变更使用站点内修订号，规则事件保留发生时间、收件时间、设备代次、报告事件编号和当前值。回放、事件替换与历史查询不会触发外部通知。

站点在 `metric_rules` 保存规则和状态，在 `metric_journal` 保存告警与通知投递记录。相同 Linux Agent 告警身份只在首次入库时写入 `alert_arrivals`。

### 可选通知

站点默认不外发通知。配置 `IOTA_METRIC_WEBHOOK` 后，站点向固定的 HTTPS 或回环 HTTP 地址投递 JSON，使用幂等键、租约和重试退避，最多尝试 5 次。使用[通知适配器示例](../examples/metric-notifier/README.md)时，站点与适配器通过 `IOTA_METRIC_TOKEN` 共享独立的 Bearer 令牌。仅向适配器注入 `IOTA_NOTIFY_DATABASE_URL`，指向启用 TimescaleDB 扩展的回执库。适配器使用 `psycopg` 创建 `metric_delivery_receipts` 表，按投递键去重。不同目标应使用独立的回执表，切换前核对旧队列。

## 验收边界

[存储测试](../crates/iota-storage/tests/telemetry.rs)与 [HTTP 测试](../crates/iota-http/tests/telemetry.rs)使用隔离的 TimescaleDB schema，覆盖历史聚合、换代分段、乱序截止、滞回、静默、重启恢复、重复告警去重和陈旧回执拒绝。按[开发验证](../README.md#开发验证)准备测试库和 Python 虚拟环境后，在仓库根目录运行以下命令。

```sh
: "${IOTA_TIMESCALE_TEST_URL:?请先配置独立的 TimescaleDB 测试库}"
cargo test --locked -p iota-storage -p iota-http --test telemetry
python3 -B -m unittest discover -s examples/metric-notifier -v
```

[浏览器回归](http-access.md#工作台浏览器回归)另覆盖历史和告警页面。本地测试不连接企业微信、飞书或 SMTP。外部通知渠道、生产数据库保留策略和真实设备告警仍需现场验收。
