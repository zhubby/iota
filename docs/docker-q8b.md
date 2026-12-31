# 本机 Docker 站点与 Radxa Dragon Q8B 只读验收

> 下文的启动步骤使用现版 TimescaleDB 配置。首次临时接入和补发测试是存储切换前的历史记录。当前运行方式见[云端直连](q8b-cloud.md)。原 Mac 部署和演练分别见 [P34](q8b-resident.md)、[P35](q8b-recovery.md)。已部署常驻服务时不要重复启动临时 Agent、还原旧检查点或单独使用基础 Compose 文件重建站点。

2026-12-29 使用 IoTA 0.1.0、Apple Silicon 上的 OrbStack 和一台运行 Linux 7.0.11-10-qcom 的 ARM64 Q8B。先启动本机站点并核对登录，再通过 Tailscale 中的 SSH 连接核对主机名、设备树型号、CPU 架构及测试目录。站点 ID 为 `lab`，Agent 为 `q8b`，设备为 `q8b-disk`。仅采集根文件系统普通用户可用字节数。

## 启动独立站点

在独立的新目录准备站点，从工作区根目录执行。已有站点先备份并核对配置和凭据，避免覆盖原部署。以下示例适用于 ARM64 Docker 主机，需要 Rust 的 `aarch64-unknown-linux-musl` 目标、对应的 musl 交叉工具链、OpenSSL 和 Docker Compose。使用普通用户。配置和令牌保存在仓库外，[构建目录](../examples/docker/compose.yaml)中只放静态可执行文件。

```sh
set -eu
umask 077
export IOTA_HOME="$HOME/.local/share/iota/q8b"
export IOTA_UID="$(id -u)" IOTA_GID="$(id -g)"
mkdir -p "$IOTA_HOME"/config "$IOTA_HOME"/timescaledb "$IOTA_HOME"/ipc target/iota-docker
if [ ! -e "$IOTA_HOME/config/site.toml" ]; then
  install -m 0600 examples/docker/site.toml "$IOTA_HOME/config/site.toml"
fi
for actor in admin duty; do
  if [ ! -e "$IOTA_HOME/$actor.token" ]; then
    openssl rand -hex 32 > "$IOTA_HOME/$actor.token"
  fi
done
if [ ! -e "$IOTA_HOME/timescaledb.password" ]; then
  openssl rand -hex 32 > "$IOTA_HOME/timescaledb.password"
  chmod 0600 "$IOTA_HOME/timescaledb.password"
fi
printf 'postgresql://iota:%s@timescaledb:5432/iota\n' "$(cat "$IOTA_HOME/timescaledb.password")" > "$IOTA_HOME/timescaledb.url"
chmod 0600 "$IOTA_HOME/timescaledb.url"
cat > "$IOTA_HOME/compose.env" <<EOF
IOTA_HOME=$IOTA_HOME
IOTA_UID=$IOTA_UID
IOTA_GID=$IOTA_GID
EOF
chmod 0600 "$IOTA_HOME/compose.env"
test -s "$IOTA_HOME/admin.token" && test -s "$IOTA_HOME/duty.token" || exit 1

export CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc
export CXX_aarch64_unknown_linux_musl=aarch64-linux-musl-g++
export AR_aarch64_unknown_linux_musl=aarch64-linux-musl-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc
export CARGO_PROFILE_DEV_DEBUG=0
cargo build --target aarch64-unknown-linux-musl --locked -p iota -p iota-linux-agent
aarch64-linux-musl-strip -o target/iota-docker/iota target/aarch64-unknown-linux-musl/debug/iota
docker compose -p iota-q8b -f examples/docker/compose.yaml --env-file "$IOTA_HOME/compose.env" up -d --build --wait --wait-timeout 40
curl --noproxy '*' -fsS http://127.0.0.1:18080/healthz
curl --noproxy '*' -fsS http://127.0.0.1:18080/readyz
```

[镜像](../examples/docker/Dockerfile)默认从 Alpine 3.23 复制 BusyBox、musl 和 CA 根证书到空镜像。Compose 将数据库卷保存在 `$IOTA_HOME/timescaledb`，仅在内部网络提供数据库服务。站点从只读挂载的 `/run/secrets/timescaledb_url` 读取连接串。首次启动在空库初始化站点表。当前版本不导入旧 SQLite 文件，也不支持恢复旧配置后回退到 SQLite。

按示例默认的数据库名和用户执行以下只读检查。应查到 TimescaleDB 扩展版本，以及当前 schema 的 `alert_arrivals`、`metric_journal`、`site_events`、`telemetry_samples` 四张 hypertable。还需确认 `/readyz` 返回 200 且 `database_ready=true`。

```sh
docker compose -p iota-q8b -f examples/docker/compose.yaml --env-file "$IOTA_HOME/compose.env" \
  exec -T timescaledb psql -X -v ON_ERROR_STOP=1 -U iota -d iota \
  -c "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'" \
  -c "SELECT hypertable_name FROM timescaledb_information.hypertables WHERE hypertable_schema = current_schema() ORDER BY hypertable_name"
```

打开 [工作台](http://127.0.0.1:18080/)，填入站点 `lab` 和对应的个人令牌。`admin.token` 用于管理员，`duty.token` 用于具有审计和处置权限的值班人员。令牌仅在首次初始化时导入账号，轮换后使用最新签发值，重启不会重置账号。参见[管理员恢复](http-access.md#管理员恢复)。[站点配置](../examples/docker/site.toml)默认关闭 Linux Agent、MQTT、Broker 和已发布流程执行。可在「会话安全」核对[轮班与交接](http-access.md#自动排班与事件分派)，自动排班默认关闭。

## 复测只读链路

1. 核对目标、主机密钥和板型。在板端以非特权用户创建专用临时目录及其 `run`、`state` 子目录，权限均为 0700。只上传静态 ARM64 `iota-linux-agent`，核对两端 SHA-256。复用同一设备身份时需先恢复上次停机后保存的 `state/state.json`，权限 0600。该文件包含代次、告警水位和待发队列，不能把旧代次当作新的上线记录。
2. 在板端临时目录内执行以下前台命令。检查点和 socket 在临时文件系统中，采样不读取业务文件。

```sh
./iota-linux-agent --site-id lab --device-id q8b-disk --disk-path / \
  --state-dir "$PWD/state" --socket-path "$PWD/run/agent.sock" \
  --socket-mode 0600 --interval-ms 2000
```

3. 在装有 OpenSSH 和 socat 的本机设置 `Q8B_SSH` 为已核对的 SSH 目标，`Q8B_DIR` 为板端临时目录的绝对路径。macOS 上直接挂载主机 Unix socket 到虚拟机无法连通，本次使用 OpenSSH 转发和[单连接中继](../examples/docker/accept-ipc.rs)。在独立终端保持 SSH 连接，不开放 TCP 监听端口。

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L "$IOTA_HOME/ipc/q8b.sock:$Q8B_DIR/run/agent.sock" "$Q8B_SSH"
```

4. 在本机保留前文导出的环境变量，编译中继。只在私有运行配置内把 `[linux_agent]` 的 `enabled` 改为 `true`，重启站点后运行中继。每次连接结束后需重新启动中继。启动到接通期间可出现 `agent_startup_failed` 和 503，连接恢复后再核对队列与设备列表。

```sh
rustc --edition 2024 --target aarch64-unknown-linux-musl \
  -C linker=aarch64-linux-musl-gcc -C opt-level=s -C strip=symbols \
  examples/docker/accept-ipc.rs -o target/accept-ipc
install -m 0500 target/accept-ipc "$IOTA_HOME/config/accept-ipc"
docker compose -p iota-q8b -f examples/docker/compose.yaml --env-file "$IOTA_HOME/compose.env" restart site
socat -t 2 UNIX-CONNECT:"$IOTA_HOME/ipc/q8b.sock" \
  EXEC:"docker exec -i iota-q8b-site-1 /etc/iota/accept-ipc"
```

5. 用「Linux Agent」页查看告警和积压。也可使用个人令牌查询站点，避免将令牌放入命令行参数或 URL。

```sh
for resource in devices linux-agent/queue linux-agent/alerts; do
  printf 'Authorization: Bearer %s\n' "$(cat "$IOTA_HOME/duty.token")" |
    curl --noproxy '*' -fsS --header @- "http://127.0.0.1:18080/api/v1/sites/lab/$resource"
done
```

## 实测与收尾

以下为 2026-12-29 旧版 SQLite 站点的实板记录，未在 TimescaleDB 站点复测。当时 Docker Hub 拉取超时，构建时用 `IOTA_BASE` 指定已缓存的 ARM64 Alpine 系 Caddy 镜像。

| 检查项 | 操作和回读 |
|---|---|
| 上线与采样 | 每 2 秒采集一次。板端 `stat -f -c '%a %S' /` 得到 12,778,204 个可用块，每块 4,096 B。站点报告为 52,339,523,584 B，与乘积一致。清单只有只读点位 `disk_available_bytes` |
| 断线 | 停止临时 Agent，设备离线，站点记录 `agent_disconnected`，队列快照过期，启用 Agent 时 `/readyz` 返回 503 |
| 离线补发 | 断开期间用 60 GiB 和 64 GiB 作为临时触发及恢复阈值，再用原状态目录恢复默认 1 GiB 和 2 GiB。没有填盘。板端先后积压低空间和恢复两条告警。重连后各入库一次，保留原时间，双方待发数归零 |
| 重启与换代 | 首次重启复现旧会话误显在线。修复后在隧道未接通时旧代次显示离线，保留原序号。第 5、6 代接回后恢复上线及 200，历史消息无重复，命令列表为空 |
| 测试结束 | 停止本轮前台进程并确认退出，将最终检查点保存在本机私有目录 `$IOTA_HOME/agent-state/state.json`，核对一致后清理板端临时目录、中继和 SSH 转发。关闭站点的临时 Agent 接入并重启。两项探针均为 200，设备保留为离线，SQLite 中可查历史和 334 条设备事件 |

本次临时验收仅覆盖 Linux Agent 只读链路。后续[常驻实测](q8b-resident.md)已覆盖板端 systemd 服务账号、MQTT 实板证书、ACL 和 CRL。串口或 RS485、GPIO 输出及双板控制联动仍待验收。通用要求见[真实设备联调手册](device-hil.md)。
