# P35 · Q8B 整板重启、断网恢复和自动续期

> 本文记录原 Mac 站点的演练。事件号和恢复用时来自存储切换前的实验室实例，未在 TimescaleDB 站点复测。当前[云端直连](q8b-cloud.md)使用云服务器的 systemd 定时器，原 Mac 续证任务已停用。

2026-12-29 在 [P34 常驻环境](q8b-resident.md)验收。以下时间均为 UTC。现场记录保存在站点主机的 `~/.local/share/iota/q8b/receipts/p35/`，汇总文件为 `acceptance.json`。站点设备事件的接收时间用于计算恢复时间。探针和队列每秒采样一次，恢复时间仅代表本次实测。

## 现场结果

| 项目 | 故障及观察 | 恢复证据 |
|---|---|---|
| 正常整板重启 | 06:11:33 执行 `systemctl reboot`。事件 1624、1625 记录离线，站点返回 503。重启前后内核启动标识不同 | systemd 自动启动两个服务。磁盘第 12 代首报 1628，温度首次连接失败后自动重试，第 5 代首报 1632。按各自离线到首报计，分别约 44 秒和 54 秒 |
| 业务断网 | 06:13:32 至 06:14:27，两条只匹配本站方向的临时规则在 Tailscale 接口丢弃 MQTT 和 IPC 的 SSH 流量，保留管理连接。两条规则均有丢包计数。事件 1658、1659 记录离线 | 板端定时器自动移除规则。06:14:29.653 温度第 8 代首报 1662，06:14:30.673 磁盘第 13 代首报 1665。两路约 4 秒内恢复，队列未过期、待回执为 0 |
| 自动续期 | 06:20:16 用一次性 launchd 任务将续期窗口提前到 365 天，实际签发并替换三张证书。没有改系统时钟 | 新设备证书接入后通过只读 preflight，撤销旧证书、更新 CRL、重启 Broker 后再通过。事件 1819 为温度第 10 代首报。两次正常检查均未重复签发，CA 台账未变 |

验收窗口内两台逻辑设备的报告按各自的 `(boot_id, seq)` 严格递增，命令列表为空。断网时先出现队列快照过期，约 36 秒后 IPC 断开才使 `/readyz` 返回 503。恢复时也可能先看到 200，随后才有温度报告。应核对两路新报告，不能只看探针。未切断整机电源或物理网卡，未拔线、下发控制命令或验收生产证书。

复测前核对板型、服务自启、检查点、SSH 指纹、Tailscale、升级任务和阻止关机的会话。先保存内核 `/proc/sys/kernel/random/boot_id` 和两路报告。断网测试需在板端预设独立于 SSH 会话的定时恢复，只删除本次规则，保留管理连接并核对端口，禁止清空全局规则。复测后检查计数器、规则和定时器已清理。对应记录为 `before.log`、`after.log`、`reboot.jsonl`、`network.jsonl` 和 `firewall.log`。

## 续期与权限

[站点续期程序](../examples/q8b/renew.py)通过用户任务 `net.iota.q8b-renew` 在加载时及每 86400 秒检查一次，证书提前 30 天续期，CRL 提前 14 天更新。**当前 CRL 的 nextUpdate 为 2027-03-29 06:20:40 UTC**。三张现用证书于 2027-12-29 UTC 到期。登录会话、OrbStack、Tailscale、OpenSSL 3 和可写的实验室 CA 台账必须可用。CA 自身不自动换代，剩余有效期不超过 366 天会停止自动签发并记录错误。不要在任务运行时手动修改 CA。

| 身份 | 本次序列号变化（十六进制） | 验证方式 |
|---|---|---|
| 站点 | 1001 → 1004 | 沿用站点密钥和 CSR，容器内证书与签发记录一致，旧证书实际握手收到 TLS alert 44 |
| Broker | 1000 → 1005 | 沿用 Broker 密钥和 CSR，验证 DNS 与 IP SAN、实际服务端序列号和 CRL 文件。旧序列号进入 CA 撤销台账。客户端未配置服务端 CRL 检查 |
| Q8B | 1003 → 1006 | 板上生成新密钥，只传 CSR。旧设备证书 1002、1003 均实测收到 TLS alert 44，1006 通过握手并持续上报 |

[板端程序](../examples/q8b/renew-board.py)仅允许固定操作。站点以独立 SSH 密钥读取当前证书、请求 CSR、送回新证书，在只读报告验证后提交。切换前校验证书链、身份、用途、有效期和公钥。失败时服务可自动回退，提交前的显式回退窗口为 10 分钟。提交后关闭回退，旧私钥由 root 保管。站点和板端分别加锁，未完成的版本记录用于下次重试。CRL 校验拒绝遗漏原有撤销项的台账。该实验室通过重启专用 Broker 加载新材料，期间 MQTT 和就绪探针可短暂中断，磁盘 IPC 持续运行。

### 首次安装

当前实例已安装。新环境先按 [P34](q8b-resident.md#重建部署)准备同一目录结构、站点、Broker 和固定主机密钥。签发目录需保留 OpenSSL 的 `index.txt`、`serial`、`crlnumber`、`issued/<序列号>.pem`、`broker.csr`、`iota-site.csr` 及 [CA 配置](../examples/q8b/ca.cnf)。当前角色证书必须与台账中的 PEM 一致。板端 `current` 起始指向 `new`，后续版本使用独立的 `renew-*` 目录。

1. 在站点私有目录下创建 0700 的 `renew/`，生成专用 Ed25519 密钥 `renew/id_ed25519`，不要复用磁盘中继密钥。仅将公钥和板端程序送至核验过的 Q8B。
2. 板端创建锁定密码的系统账号 `iota-renew`，使用 `/bin/sh` 和由 root 管理的 `/var/lib/iota-renew/.ssh/authorized_keys`。公钥前缀为 `from="<站点 Tailscale IPv4>",restrict,command="/usr/bin/sudo -n /usr/local/libexec/iota-renew"`。将板端程序以 root 属主和 0700 权限安装到该路径。使用 `visudo -cf` 校验专用 0440 规则 `iota-renew ALL=(root) NOPASSWD: /usr/local/libexec/iota-renew ""`，只允许无参数调用。
3. macOS 在工作区根目录首次安装用户任务。程序从现有磁盘中继 plist 取得 Q8B 地址，从 `compose.env` 读取本机地址。地址变化后重新核对证书 SAN、主机密钥和 SSH 来源限制。

```sh
(
  set -eu
  umask 077
  home="$HOME/.local/share/iota/q8b"
  job="$HOME/Library/LaunchAgents/net.iota.q8b-renew.plist"
  test ! -e "$job"
  install -m 0500 examples/q8b/renew.py "$home/renew/renew.py"
  /opt/homebrew/bin/python3 -I "$home/renew/renew.py" --plist > "$home/renew/job.plist"
  plutil -lint "$home/renew/job.plist"
  install -m 0600 "$home/renew/job.plist" "$job"
  launchctl bootstrap "gui/$(id -u)" "$job"
)
```

### 核查和故障处理

```sh
home="$HOME/.local/share/iota/q8b"
launchctl print "gui/$(id -u)/net.iota.q8b-renew" | grep -E 'last exit|runs =|interval'
tail -n 8 "$home/renew/audit.jsonl"
/opt/homebrew/opt/openssl@3/bin/openssl crl -in "$home/broker/clients.crl" \
  -CAfile "$home/ca/ca.pem" -noout -verify -nextupdate
```

任务运行后退出属正常现象。核对最近退出码为 0、`complete`、当前证书序列号和下次 CRL 更新时间，随后执行 [P34 日常检查](q8b-resident.md#日常检查)。现场证据包括 `renewal.jsonl`、`device.log`、`site-old.log`、`once.log` 和 `schedule.log`。只验证了实际换发和两次正常检查，未等待自然到期或完整的 24 小时间隔。

遇到失败时先查 `renew/error.log`、`audit.jsonl`、板端服务日志和 Broker 日志。保留 `*.pending`、CA 及现行 CRL，排除故障后用 `launchctl kickstart "gui/$(id -u)/net.iota.q8b-renew"` 按正常阈值重试。不要用旧台账覆盖撤销记录。停用时先确认任务已退出，再用 `launchctl bootout "gui/$(id -u)/net.iota.q8b-renew"` 卸载并移走用户 plist，撤下专用公钥和 sudo 规则，另行接管到期检查。仅授权演练时才可传入 `--rehearse`，该参数会真实换证并撤销旧证书，不能写进日常任务。

### 离线回归

从仓库根目录用 Python 3.11 以上及 OpenSSL 3 运行。测试使用临时 CA 和替代的 SSH、Docker、systemd 边界。

```sh
PATH="/opt/homebrew/opt/openssl@3/bin:$PATH" python3 -B -m unittest discover \
  -s examples/q8b -p 'test_renew*.py'
```
