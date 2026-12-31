# Linux 设备接入与软件升级

P39 的「设备接入」负责登记、分组、激活、证书轮换和退役，P44 的「软件升级」管理单个 Linux Agent 可执行文件。站点只保存版本包并分派任务。设备默认不自动拉取或执行更新，必须在设备端显式运行 `update`。工作台每 10 秒刷新一次，所有本站登录人可查，只有多用户模式下的 `admin` 可改。单令牌站点可查。

## 站点准备

站点和 Linux 设备均需 OpenSSL 3，设备还需 Python 3.9 以上版本。远端设备通过可信 HTTPS 入口访问站点，可使用 Tailscale HTTPS。仅允许回环地址 `127.0.0.1`、`::1` 使用 HTTP 做本机演练。反向代理应禁止记录激活请求体、限制请求速率并为上传放行 24 MiB。站点使用独立的设备 CA，禁止复用生产 Broker 的 CA。所有密钥和运行目录均放在仓库外。

下面的示例在**独立签名机**的空私有目录建立版本签名密钥。只分发公钥 `release.pub`，签名私钥应离线保管。

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out release.key
openssl pkey -in release.key -pubout -out release.pub
```

在**站点主机**的空私有目录准备设备 CA，另将上一步的公钥复制到该目录。启动站点前设置环境变量 `IOTA_FLEET_PKI`，值为此目录的绝对路径。容器要把目录只读挂载进去，确保进程可读文件并能执行 OpenSSL。未提供 CA 时不能签发，未提供版本公钥时不能验签上传。

```sh
umask 077
openssl req -new -x509 -newkey rsa:3072 -nodes -days 365 \
  -subj /CN=IoTA-Linux-Fleet -addext basicConstraints=critical,CA:TRUE \
  -keyout ca.key -out ca.pem
export IOTA_FLEET_PKI="$PWD"
```

设备端通过可信渠道预置 `ca.pem` 和 `release.pub`。CA 仍需人工维护与更新。工作台显示「已配置」只表示相应文件存在，签发和验签时会再次检查。

## 安装、激活和诊断

1. 管理员在「设备接入」填写稳定 ID、分组和目标架构。设备 ID 用小写字母开头，只含小写字母、数字、下划线或连字符，最长 48 位。分组和版本标签以字母或数字开头，可含点、下划线或连字符，最长 64 位。可选架构为 `aarch64`、`x86_64`、`armv7l`、`riscv64`。
2. 通过可信渠道交付仅显示一次的激活码。15 分钟后到期，TimescaleDB 只存摘要。丢失或超时可在设备详情重发。重发同时使旧身份失效、撤销待处理的任务，并暂停该设备 ID 的事件摄取，直至重新激活。使用已有 MQTT 设备 ID 前应预留维护窗口。
3. 在 Linux 设备用独立非 root 账号运行 [安装脚本](../examples/fleet/install.sh)。在仓库外按 [device.json](../examples/fleet/device.json) 填写真实站点地址与设备 ID。目标目录必须不存在，已有文件不会被替换。最后一个参数是已独立验证的初始可执行文件。

```sh
root="$HOME/iota-fleet"
examples/fleet/install.sh "$root" /private/device.json /private/ca.pem /private/release.pub /private/iota-linux-agent
"$root/fleet.py" --root "$root" activate
"$root/fleet.py" --root "$root" poll
```

`activate` 在终端交互读取激活码并在本机生成私钥。站点覆盖 CSR 的名称和用途，绑定站点与设备，仅签发 30 天的客户端证书。设备校验证书链、私钥对应的公钥与序列号。激活成功后 `identity` 指向当前凭据目录。轮换前先确认时钟准确，在证书有效期内执行以下命令。旧证书对应的请求会被拒绝。若轮换响应丢失，先核对工作台序列号，必要时重发激活码重新登记凭据。

```sh
"$root/fleet.py" --root "$root" rotate
```

「最近联系」来自激活或通过签名校验的设备请求。超过五分钟未联系时，先用 `poll` 检查 HTTPS、站点 ID、证书期限、客户端计数器和文件权限。脚本不安装计时器。需要持续显示联系状态时，可由本地调度器每分钟运行 `poll`。它只取任务元数据。采样质量和 MQTT 在线状态另见「设备管理」。

退役为不可逆操作，设备 ID 永久保留。站点拒绝其新签名请求、事件入库及调度命令，并停止派发尚未领取的命令。已经交给设备的操作可能继续执行。历史事件与上次采样保留。既有 MQTT 用户、主题 ACL 和 TLS 撤销仍由 Broker 独立维护，退役时须另行撤销。此通道不自动创建 Broker 用户，不替换原有的 MQTT 配置或签发 MQTT 证书。未登记的传统适配器沿用原授权。

## 签名、分批与回退

在离线签名机核对目标架构、来源和可执行文件，使用 [fleet.py](../examples/fleet/fleet.py) 生成签名版本包。原始文件限 16 MiB。下例以 ARM64 为例。

```sh
python3 examples/fleet/fleet.py sign --version 1.2.3 --arch aarch64 \
  --key /offline/release.key /staging/iota-linux-agent /staging/update.json
```

1. 管理员在「软件升级」上传 `update.json`。站点校验 SHA-256 和签名后将整个版本包保存到 TimescaleDB。已存在的版本与架构组合不能覆盖。版本号是不可变标签，不会校验语义版本的先后顺序。
2. 选择分组、架构匹配的版本和本批台数。默认先试一台，每次最多 100 台，按设备 ID 排序。仅未过期、已激活、没有在途任务且从未领取过该版本任务的设备可入选。有任务时禁止移动分组。同一设备同一版本只会分派一次，失败后须换新版本。没有候选时返回 409。再次提交会扩大到下一批，遇到网络超时先核对进度。
3. 设备侧执行 `"$root/fleet.py" --root "$root" update`。设备再次校验架构、版本、摘要和本机固定公钥的签名，通过后把文件写入同目录，保存恢复记录，以原子替换方式切换 `current` 链接。站点不提供命令字符串，版本包由签名方负责审核。仅在隔离的非特权账号下执行。
4. 默认启动检查只执行 `current --help`，验证程序可启动。已有守护进程需明确使用 `current` 作为启动路径，且需要额外的本机重启检查。对已配置的同一账号 systemd 用户服务，可审阅后把 [restart-and-check](../examples/fleet/restart-and-check) 安装为 `$root/restart-and-check`，权限 0700。它会重启固定的用户服务，检查活动状态及实际进程文件。现场还应增加新采样回读。不要把此脚本用于其他账号的系统服务。
5. 检查失败或超过 45 秒时恢复上一个链接并再次检查。旧版本可用时回报 `rolled_back`，旧版本检查也失败则回报 `failed`，停止扩批并人工排查。进程中断后再次运行 `update` 会核对安装记录，优先恢复未完成的切换或补报终态。历史二进制和身份目录保留在本地，按恢复策略清理。此机制不覆盖 MCU 固件、引导分区、数据库或配置文件回滚。

## 接口与持久化

统一前缀为 `/api/v1/sites/{site_id}`。人工写请求使用站点 Bearer 凭据，携带操作审计号。设备端使用独立凭据。

| 请求 | 数据与权限 |
|---|---|
| `GET /fleet` | 本站设备、证书序列号及期限、版本摘要、最近 200 条任务和 200 条变更，不含私钥、激活码或包内容 |
| `POST /fleet` | 管理员提交 `kind`，包括 `register`、`reissue`、`move`、`retire`、`rollout` |
| `POST /fleet/releases` | 管理员提交签名包 `version, arch, sha256, signature, payload`，后两项为标准 Base64 |
| `POST /fleet/activate` | 只接受本站设备 ID、单次激活码和 CSR。提交时再次核对期限和未消费状态 |
| `POST /fleet/agent` | 只接受签名请求 `device_id, serial, seq, body, signature`，支持 `poll, download, progress, rotate`。仅本设备可下载和更新其分派任务 |

版本签名使用 OpenSSL SHA-256 对 UTF-8 描述符 `iota-linux-agent-v1\n{version}\n{arch}\n{sha256}\n` 签名。设备使用当前证书对应的私钥签署 `iota-fleet-v1\n{site_id}\n{device_id}\n{serial}\n{seq}\n{body}`，其中 `body` 是原始 JSON 字符串。站点按签发时固定的公钥验签，再在同一事务中复查序列号、到期时间和严格递增计数器。轮换要求新公钥。设备凭证只授权上述四个动作。

`fleet_devices`、`fleet_releases`、`fleet_jobs`、`fleet_history` 随站点 TimescaleDB 初始化。升级前备份并规划空间，版本包以 Base64 保存。保留历史版本后数据库体积随包数量增长。

## 本地验证

按[开发验证](../README.md#开发验证)准备可销毁的 TimescaleDB 测试库。进程测试需要 Python 3.11 以上版本、OpenSSL 3 和 `psycopg[binary]`，浏览器回归还需要 Playwright 和 Chrome。使用已激活的 Python 虚拟环境，从仓库根目录运行以下检查。

```sh
: "${IOTA_TIMESCALE_TEST_URL:?请先配置独立的 TimescaleDB 测试库}"
cargo build --locked -p iota
cargo test --locked -p iota-storage --test fleet
PYTHONDONTWRITEBYTECODE=1 python3 examples/fleet/test_fleet.py
PYTHONDONTWRITEBYTECODE=1 python3 examples/fleet/test_browser.py
```

[存储测试](../crates/iota-storage/tests/fleet.rs)覆盖过期边界、站点隔离、重放、退役和事件回滚。[进程测试](../examples/fleet/test_fleet.py)使用独立的 TimescaleDB schema、OpenSSL 测试证书和本机可执行替身，覆盖安装防覆盖、激活、轮换、站点重启、跨设备拒绝、分组、验签、切换和回退。[浏览器测试](../examples/fleet/test_browser.py)使用 Python Playwright 和 Chrome，覆盖登录后登记、上传、分批、进度、退役及 360 像素宽度。实际 Linux systemd 重启、断电恢复、远程 HTTPS 和实板升级尚待单独验证。
