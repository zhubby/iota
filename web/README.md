# IoTA 站点工作台

[入口](src/main.tsx)根据站点返回的权限显示六个视图。设备管理、自动化、Linux Agent、操作审计、账号管理和会话安全共用[会话客户端](src/api.ts)。新增历史趋势、告警中心、诊断助手、流程画布、设备接入、软件升级和采样配置视图。令牌仅保存在当前页面内存中。断开或账号修订变化会取消在途请求，并清除视图状态。服务端负责授权和操作审计。

## 开发

使用 Node.js 22.12 及以上的 22.x 版本和 npm。在仓库根目录执行以下命令。

```sh
npm --prefix web ci
npm --prefix web run dev
```

Vite 只监听本机，开发时将 `/api/` 代理到 `http://127.0.0.1:8080`。开发服务器使用实际站点接口，写操作会生效。使用独立的测试站点和临时数据库，勿把令牌写进代码或构建环境变量。离线浏览器回归会自动创建临时站点，无需启动开发服务器。

## 构建与验收

```sh
npm --prefix web test
npm --prefix web run build
cargo build --workspace --locked
python3 crates/iota-http/tests/agent_workbench.py
```

构建先执行严格类型检查，再用 Vite 和 Tailwind CSS 生成 [console-dist](../crates/iota-http/src/console-dist)。该目录由构建过程清空并重建。修改前端后同步保留源码、锁文件及构建产物，避免只运行 Cargo 时嵌入旧版页面。Rust 构建与站点运行均无需 Node.js。增加资源时同步更新 [Axum 静态路由](../crates/iota-http/src/lib.rs) 和[资源测试](../crates/iota-http/tests/linux_agent.rs)。

浏览器测试需要 Python Playwright 和本机 Chrome。测试覆盖临时站点的认证与授权、设备状态、审批、告警交接和安全审计等路径。趋势数据来源及限制见[设备管理与自动化](../docs/http-access.md#设备管理与自动化)。
