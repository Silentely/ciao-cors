# CIAO-CORS Rust 原生重构迁移基线与交付记录

> 状态：**已迁移完成并合入本地 `main`（`d71ab8a`），未推送远端、未打 Tag、未发布 Release/镜像；当前 `task/170` 进行发布前自查与修复**
> 目标版本：`3.0.0`（`Cargo.toml` 为唯一版本源；未创建 Tag / Release）
> 迁移开发分支：隔离 worktree 分支 `task/165`（历史）；发布前自查分支：`task/170`
> 基线提交：`93a0d0b`（与 `origin/main` 起点一致）
> 实施提交：`d71ab8a`（完整 Rust 原生迁移并移除 Deno 运行时；此前阶段提交已收敛为单一交付提交，当前分支历史不含旧中间哈希）
> 记录日期：2026-12-20（迁移交付）；2026-12-21（发布前自查更新）

本文档记录迁移基线、最终架构、兼容与安全契约、测试迁移、Deno 移除、部署/CI/文档状态，以及
**已实现 / 已验证 / 未验证 / 未完成** 的明确区分。所有验证结果均来自本机实际命令与输出；未执行项
不得视为通过。

---

## 一、迁移基线与环境事实

| 项目 | 基线值 |
|---|---|
| 基线提交 | `93a0d0b`（`task/165` 与 `main` 起点一致） |
| 旧项目版本 | `2.0.0`（`deno.json` / `src/version.ts` / `Dockerfile` 一致） |
| 旧运行时 | Deno 2.9.6 + Deno Deploy 入口 `src/deploy.ts`（**已全部移除**） |
| 旧测试文件 | `server_test.ts`（2695 行），实际 **95** 个 `Deno.test` 用例（任务补充写“76”，逐行核实为 95） |
| 旧测试执行情况 | **未验证**：本机无 Deno 运行时，无法执行旧套件；已逐文件阅读源码与 95 个用例建立契约矩阵并迁移为 Rust 测试 |
| 本地工具 | Rust `1.99.0`（rustc/cargo/rustfmt/clippy）、Docker 29.8.2（daemon 可用）、Linux x86_64、4 核 |
| 新版本 | `3.0.0`，单 Cargo Package，`edition = "2024"`，`rust-version = "1.88"`，`#![forbid(unsafe_code)]` |

---

## 二、最终架构与模块职责

### 2.1 架构决策

- 纯 Rust 单体服务：单可执行文件、单进程、异步非阻塞 I/O；无 Deno/Node.js/Python/Sidecar/WASM 运行时依赖。
- lib `ciao_cors` 与 bin `ciao-cors` 分离，集成测试复用公开模块；仅 `src/main.rs` 为运行入口。
- 不可变运行时快照 `ArcSwap<AppRuntime>`：`config + compiled + cache + logger` 原子替换；旧请求持旧快照，新请求用新快照；共享 `RateLimiter` / `ConcurrencyLimiter` / `BodyBudget` / `StatsCollector` / `DnsVerifier` / `reqwest::Client`。
- 依赖：axum 0.8.9、tokio 1.54.2、reqwest 0.13.5（`rustls` + `stream`，HTTP/1.1）、hickory-resolver 0.26.4、arc-swap、bytes、futures-util、http、lru、sha2、subtle、thiserror、serde/serde_json、url；dev: hyper、hyper-util、tower。未引入数据库/Redis/模板引擎/前端框架。
- reqwest 内置 `rustls`（aws-lc-rs provider）替代 `rustls-no-provider` 的手动 provider 安装；使用平台/内置根证书，SNI、Host 与证书/主机名校验保持开启，**不提供关闭 TLS 校验的开关**。

### 2.2 模块清单与状态

| 路径 | 职责 | 状态 |
|---|---|---|
| `src/main.rs` | 加载配置、启动摘要、`--version`、`healthcheck` 子命令、退出码 | 已实现/已验证 |
| `src/lib.rs` | 模块导出、`VERSION`、`#![forbid(unsafe_code)]` | 已实现/已验证 |
| `src/app.rs` | `AppState`、`AppRuntime` 快照热重载、完整请求管线、缓存查询/采集、请求体预算、统计/日志接线 | 已实现/已验证 |
| `src/config/mod.rs` | 全部 38 个环境变量（含 `TOTAL_BODY_BUDGET_BYTES`）、预设、数组/JSON 解析、`parseInt` 语义、告警、脱敏配置 | 已实现/已验证 |
| `src/error/mod.rs` | 类型化 `ProxyError`（状态码/错误码/公开消息/可重试）、`ConfigError` | 已实现/已验证 |
| `src/server/mod.rs` | 监听、真实 TCP 对端、同步信号注册、SIGINT/SIGTERM 优雅停机（30s 超时或二次信号强制取消在途流）、SIGHUP 重载、30s 维护任务、本地 `healthcheck` | 已实现/已验证 |
| `src/security/{ip,hostname,validator,auth,cors}.rs` | SSRF/IP 规则、mapped IPv4 客户端地址规范化、主机名/豁免域、URL 预检与关键字多轮解码、常量时间鉴权、CORS 重建 | 已实现/已验证 |
| `src/security/dns.rs` | hickory 系统解析器、A/AAAA 候选全量校验、有界 256 LRU 缓存（安全 60s/私网 10s/失败不缓存）、fail-closed、重载清空、`PinnedHostResolver` | 已实现/已验证 |
| `src/proxy/upstream.rs` | `PinnedResolver` 连接地址钉住、共享 HTTP 客户端构建选项、手动重定向（含空 Location 边界）、跨 Origin 凭据剥离、幂等重试与退避、响应头超时 | 已实现/已验证 |
| `src/proxy/body.rs` | 请求体读取（仅 POST/PUT/PATCH/DELETE）、Content-Length 预检、流式精确边界、`Bytes` 零拷贝、`RequestData` RAII | 已实现/已验证 |
| `src/proxy/stream.rs` | `ProxyBodyStream` 真实背压、空闲超时、`ConcurrencyPermit` 生命周期释放、`CacheTap` 旁路采集、取消/错误终止 | 已实现/已验证 |
| `src/proxy/headers.rs` | 路径/查询模式解析、`proxy_key` 条件剥离、请求/响应头过滤与默认头 | 已实现/已验证 |
| `src/limits/{rate_limiter,concurrency,body_budget,shutdown}.rs` | 滑动窗口限流、RAII 并发许可、全局在途请求体预算 RAII、强制停机取消通知（waker 注册/唤醒） | 已实现/已验证 |
| `src/cache/mod.rs` | 双限制 LRU（稀疏容量，超大上限不预分配）、条目大小含元数据、Vary/TTL、2x 在途预留、`CacheTap`、`clear()` generation 原子防旧流回填 | 已实现/已验证 |
| `src/observability/{stats,time,memory,logging}.rs` | 环形平均/有界 top 统计、时间、RSS/cgroup、控制台/Webhook 脱敏日志（含 URL userinfo、路径编码目标/多重编码、fragment 查询前缀、错误消息与 IPv4 脱敏） | 已实现/已验证 |
| `src/api/{health,management,mod}.rs` | 公开健康检查、完整管理 API（真实缓存/统计/版本/重载/清缓存）、405 `Allow`、脱敏 | 已实现/已验证 |
| `src/util/mod.rs` | 严格 `decodeURIComponent` 等价实现与类型化错误 | 已实现/已验证 |

---

## 三、核心兼容与安全契约（最终实现）

### 3.1 请求管线顺序

1. `OPTIONS` 预检 204（不鉴权/限流/并发）
2. 解析目标路径（畸形编码 400）
3. `/health`、`/_health` 公开健康检查
4. `/_api/*` 管理 API（在 `PROXY_API_KEY` 之前）
5. URL 长度/格式校验 400
6. `PROXY_API_KEY` 校验（`X-Proxy-Key` / `Proxy-Authorization` / `proxy_key`，常量时间）
7. 必需头 `Origin`/`X-Requested-With` 校验及精确豁免域名（403）
8. 限流（429 + `Retry-After`）
9. Stage 1 静态安全预检：`BLOCKED_IPS` → 关键字 → URL 语法/受限域/端口/userinfo/控制字符 → 域名黑/白名单 → CORS 来源
10. 并发许可（单 IP/全局；503 + `Retry-After: 5`）
11. Stage 2 DNS 校验（私网/保留/混合候选 → 403；解析失败 fail-closed → 502）
12. 缓存查询（资格/键/Vary/2x 预留；命中按当前 Origin 重建 CORS 并记录真实统计）
13. 请求体读取与预算（413 / 503 / 500；超限不触达上游）
14. 上游代理（重定向/重试/DNS 钉住/响应头净化/缓存旁路流）

### 3.2 上游传输、DNS 钉住与重定向/重试

- `DnsVerifier` 对 A/AAAA 全量候选执行私网/保留地址检查（含 IPv4-mapped/translated、NAT64、6to4）；任一候选不安全或解析失败即拒绝；直接 IP 字面量不触发 DNS；重定向逐跳重新校验。
- `PinnedHostResolver` 只向连接层返回已校验 IP（端口由 reqwest 补全），避免 DNS 重绑定；校验顺序：URL 长度→关键字→语法→DNS/SSRF→域名黑白名单→豁免策略。
- 手动重定向：仅 301/302/303/307/308，最多 5 跳（超限 502 `Too many redirects`）；跨 Origin（scheme+host+port）剥离 `Authorization`、`Cookie`、`Cookie2`、`Proxy-Authorization`、`Token`、`X-Access-Token`、`X-Api-Key`、`Api-Key`、`X-Auth-Token`；逐跳先释放上一跳响应再执行 DNS 校验；空/空白 `Location` 按普通 3xx 返回，不可解码 `Location` fail-closed（403 `Redirect blocked`）；303 或 301/302+POST 转 GET 并清 body/content-type/content-encoding；307/308 重放已校验请求体；被封禁重定向返回 403 `Redirect blocked: ...`。
- 重试：仅 GET/HEAD/PUT/DELETE/OPTIONS 或带 `Idempotency-Key`；最多 2 次重试（共 3 次尝试），退避 100ms/300ms；重试中间告警在 `ENABLE_LOGGING=true` 时输出；可重试状态 502/503/504/429 及 retryable 连接/超时错误；非幂等 POST 不重试；每次尝试重置 method/headers/body（修复 303 后重试状态）。
- 客户端使用 `http1_only`、`no_proxy()`、禁用自动解压（gzip/br 原始字节与头透传）、连接池 idle 60s / max_idle 4（仍需关注跨主机空闲连接无全局硬上限，建议前置网关或后续迭代）。
- `TIMEOUT` 覆盖等待上游响应头（每 attempt 共享 deadline，包含重定向），并覆盖读取客户端请求体每块等待（超时 408 `Request body timeout`）；`BODY_IDLE_TIMEOUT` 仅在等待上游下一块时计时，下游背压不计时；`text/event-stream`、`application/x-ndjson`、`multipart/x-mixed-replace` 例外。
- 响应头剥离逐跳头/`Connection` 动态 token/上游全部 `Access-Control-*`；默认剥离 `Set-Cookie`/`Set-Cookie2`（`FORWARD_SET_COOKIE=true` 保留）；**所有同名多值响应头（Link/WWW-Authenticate/Vary/Set-Cookie 等）完整保留，不覆盖**；Vary 判断与缓存采集读取全部同名头值；由代理按当前策略重建 CORS；`HEAD`/204/304 立即释放许可并返回空体；响应开始后错误仅终止流，不覆盖为 JSON 错误。
- DNS/重定向错误响应与日志仅输出固定通用原因（不包含解析出的私网 IP、解析器/系统错误、具体内部地址）；`SystemDnsResolver` 初始化与 lookup 错误也统一为不透明文案，启动日志不泄露 resolver 配置细节。HTTP 客户端构造失败通过 `AppInitError::HttpClient` 终止启动（stderr 明确错误、退出码 1），绝不回退默认客户端；`DnsResolverPlaceholder` 对域名 fail-closed，仅放行已校验公网 IP 字面量。

### 3.3 请求体、缓存、日志与管理 API

- 请求体：`Content-Length` 预检超限 413；chunked 逐块精确上限；`TOTAL_BODY_BUDGET_BYTES` 全局在途预算（standard 64MiB / low-memory 8MiB / 0 无限）按实际到达字节增量预留（不按未验证 Content-Length 预占），多块合并瞬时按 2x 计入，超预算 503 `Request body memory budget exceeded` + `retryAfter: 5`；读取请求体每块等待受 `TIMEOUT` 约束，超时 408 `Request body timeout`；`RequestData` 显式持有至 `perform_proxy` 完成。
- 缓存：条目数 + 总字节 + 单条字节 + TTL 四重限制；条目大小 = body + 512 + header 元数据 + vary 元数据；仅 GET、无 Authorization/Cookie/Token/X-Access-Token、无 no-cache/no-store、响应 200、非 no-store/no-cache/private、无 Set-Cookie、Vary 非 `*`、非流式；键为 SHA-256(method, targetUrl, origin, accept, accept-language, headerCheckBypassed)；缓存响应以当前 CORS 重建，保留标准 HTTP 状态码（不保存自定义 reason phrase）；保存/比对 Vary 值；旁路 `CacheTap` 2x 共享预算、超限/取消/错误/慢/清缓存 generation 隔离（写入时在锁内原子校验 generation）；热重载实例隔离；`clear-cache` 返回真实清理条目/字节。
- 日志：`ENABLE_LOGGING` 控制台输出经有界队列+独立写线程（不阻塞 Tokio worker，停机等待刷新）；`LOG_WEBHOOK` 5s 超时、有界 `VecDeque`（100）、批量 10 或 30s flush、`{"logs":[...]}` / 单条错误 JSON，Webhook 投递经 256 有界队列+单 worker（队列满丢弃新负载，停机 `flush_and_wait` 短超时等待）；请求日志还原完整 `http://Host/...` URL，错误日志带每请求 `requestId`；脱敏敏感查询参数（`key`、token、password、secret、auth、api_key、proxy_key、access_token、refresh_token、client_secret 等，大小写不敏感，展开键名中编码的 `&`/`=` 子参数，并对多重编码键逐轮解码匹配）、递归嵌套 `url`、路径模式编码目标 URL（单/双重编码）、URL userinfo、URL fragment（含 `?` 前查询片段）、错误消息与 IPv4 字面量、UA 连续 32+ token；畸形 URL fail-closed 输出 `***`；不记录鉴权头/Cookie/内部拓扑。
- 管理 API：保留全部旧路径、认证（Bearer/裸 Authorization/`?key=`，常量时间）、脱敏、405 `Allow: POST`、尾部 `/` 容错与错误结构；`/stats` 返回真实缓存快照与统计；`/clear-cache` 真实清理；`/config` 新增 `totalBodyBudgetBytes`；`/version` 返回 `{version, runtime:"Rust <short>", rustc, typescript:null, v8:null}`；`/_api/health` 返回真实 RSS/cgroup，`heapTotal`/`heapUsed` 为 `null`。
- 热重载：SIGHUP 与 `POST /_api/reload-config` 重读**当前进程环境变量**（外部修改 shell 文件不会注入运行进程，需重启）；重建运行时快照/缓存/日志器，更新限流、并发、预算，清空 DNS 缓存，旧运行时保留给在途请求并在完成后 cleanup；管理 API 重载同样输出配置告警；`HOST`/`PORT` 变更不重新绑定监听端口，需重启生效。

### 3.4 环境变量

完整 38 个变量及 standard/low-memory 默认值见 `README.md` 环境变量表；新增仅 `TOTAL_BODY_BUDGET_BYTES`（任务要求），未增加其它无关限制。JSON/逗号数组、空字符串、布尔严格语义、JS `parseInt` 前缀/0x/饱和语义保持与旧实现一致。配置加载失败返回非零退出并告警，不在日志中输出密钥明文。

---

## 四、测试迁移与验证结果

### 4.1 旧 `server_test.ts` 95 用例处理

- 按原迁移基线逐项对照 95 个 `Deno.test`：适用于 Rust 原生服务的契约全部迁移/等价覆盖到 `tests/phase1_contract.rs`、`phase1_security.rs`、`phase1_startup.rs`、`phase2_proxy.rs`、`phase2_stream.rs`、`phase3_cache.rs` 及模块单元测试。
- 仅删除与 Deno 运行时绑定、无 Rust 对应对象且不承载有效服务功能的用例（Deno Deploy 入口、Deno 运行时依赖/版本脚本、旧 TS 模块单元测试）；未删除未迁移的有效功能测试。
- 旧 `server_test.ts` 自身随 Deno 资产一并删除；未执行旧 Deno 测试（本机无 Deno），迁移以源码逐项对照为准。

### 4.2 当前 Rust 测试（本地最终实测）

命令：`cargo test --all-targets --locked` → **全部通过，共 226 个测试，0 失败**：

| 目标 | 数量 | 覆盖重点 |
|---|---:|---|
| lib 单元测试 | 128 | 配置/错误/IP（含 mapped IPv4 客户端地址规范化）/主机名/校验/鉴权/CORS/多值响应头/请求头/请求体/预算/限流/并发/强制停机取消/DNS 缓存与占位解析器/LRU 缓存（含超大上限稀疏容量与 generation 原子校验）/Vary/CacheTap/日志路径编码、userinfo、fragment 前缀与错误消息脱敏/上游 origin 与重定向错误白名单/流生命周期/共享客户端构造/启动客户端 fail-closed/统计/时间/API 等 |
| `tests/phase1_contract.rs` | 21 | 健康检查、CORS/OPTIONS、管理 API 全路径/405/鉴权/脱敏/版本/禁用与未知路由优先级、代理三模式、真实 mock 上游转发与 CORS 重建 |
| `tests/phase1_security.rs` | 18 | 私网/保留/mapped/translated/NAT64/6to4、受限域/端口/userinfo/编码控制字符、双编码关键字、Origin/X-Proxy-Key fail-closed、可信代理、限流 429/Retry-After、Stage1 顺序 |
| `tests/phase1_startup.rs` | 7 | 真实二进制 `/health`、SIGHUP、SIGTERM 退出 0、`--version`/`-V`/`version`、`healthcheck`；活跃慢请求 SIGTERM 排空（新连接拒绝/许可持有/500 收尾/退出 0）；二次 SIGTERM 强制停机与端口释放；非法启动配置与端口占用非零退出及清晰 stderr |
| `tests/phase2_proxy.rs` | 23 | 状态/空体/二进制/HEAD、响应头净化/CORS/多值 Link/WWW-Authenticate/Vary/Set-Cookie 保留、请求头过滤、三模式、gzip/br 透传、重定向规则/凭据剥离/逐跳校验/豁免/空 Location、重试/幂等/303 恢复/307 大 body、请求体限制/chunked/失败释放+并发许可与预算释放、全局预算与热重载更新、DNS 私有/混合/失败/重定向失败/缓存/重载且响应/日志无具体 IP 与解析器细节、原生客户端 Bearer POST |
| `tests/phase2_stream.rs` | 15 | SSE/NDJSON/multipart、响应头超时 vs 流生命周期、504 重试、连接失败通用 502、body idle 普通 vs 流例外、块间重置计时器、下游暂停不计时、上游断开、客户端断开取消+许可、慢客户端背压、热重载保留在途许可；真实监听优雅停机 SSE 排空（新连接拒绝/在途完成/并发许可归零）；停机超时强制取消在途流并释放并发许可与缓存预留、端口释放；强制停机 503 与在途请求取消 |
| `tests/phase3_cache.rs` | 14 | 缓存命中/绕过/真实统计/清理重置、Vary/不合格响应、多值 Vary 全部隔离与第二条 Vary:* 禁止缓存、多值 Cache-Control 私有禁止缓存、0 条目、在途预算取消/错误/超限释放、重载预留隔离、缓存 CORS+clear generation、无头分区+重定向复检、流式并发统计、Webhook 脱敏（含路径编码目标与错误消息中的 secret/IP）、配置 body budget、DNS 等待期间重载缓存隔离 |

所有测试使用本进程/本地回环模拟上游与注入式 DNS/传输，不依赖随机公网服务；生产 SSRF 规则未因测试放宽。代理集成测试客户端通过共享 builder 复用生产安全/传输选项（仅替换连接解析器），避免配置漂移。

### 4.3 本地工具验证汇总

| 检查 | 结果 | 说明 |
|---|---|---|
| `cargo fmt --all -- --check` | 通过 | 最终状态执行 |
| `cargo clippy --all-targets --locked -- -D warnings` | 通过 | 最终状态执行 |
| `cargo test --all-targets --locked` | 通过（226 passed） | 发布前自查最终状态执行 |
| `cargo build --release --locked` | 通过 | 二进制约 8.0 MiB（release 符号剥离） |
| `bash deploy_test.sh` | 此前通过；收尾脚本改动后未重跑 | Release 下载+SHA256 校验拒绝篡改、源码构建回退、旧 Deno 检测/备份/配置保留、清理旧资产、更新/首次安装失败回滚旧二进制与旧 systemd 单元、特殊字符配置写入、非交互卸载保留配置 |
| `bash test-suite.sh --live` | 通过 | 运行 cargo 全测试 + debug 二进制 `/health`、`healthcheck`、`--version`、SIGTERM 优雅退出冒烟 |
| `update-version.sh` | 通过（临时副本 3.1.4） | Cargo.toml/Cargo.lock/Dockerfile/deploy.sh 同步；修复版本号正则误替换 `TIMEOUT=30000` 问题 |
| YAML 解析（compose/workflow） | 通过 | Python PyYAML `safe_load`；`docker compose config` 通过 |
| `cargo-audit` 0.23.0 | 通过 | 本地扫描 216 个 crate 依赖，无已知漏洞 |
| `cargo-deny` 0.22.3 | 通过 | `check bans licenses sources` 全部 ok（仅多个版本 warning） |
| Docker 镜像构建 | 通过 | `rust:1.99.0-slim-bookworm` builder + `debian:bookworm-slim` runtime，多阶段依赖缓存 |
| 容器冒烟 | 通过 | 本次反馈修复后重新构建并验证：non-root `10001:10001`、`/health` 200、`--version`、内置 `healthcheck` 退出 0、SIGTERM 退出码 0；镜像 138,341,246 字节（约 131.9 MiB） |
| low-memory 128MB 容器冒烟 | 通过 | `--memory=128m` + `RESOURCE_PROFILE=low-memory` 健康检查通过，空闲内存约 2.15 MiB |
| 本地 release 空闲/健康吞吐 | 实测 | 启动约 7ms；空闲 RSS 约 7.55 MiB；8 并发 keep-alive 5s 请求 `/health` 71,994 次约 14,378 req/s，0 错误，压测后 RSS 约 8.01 MiB（仅健康检查路径，不代表代理/上游吞吐） |

---

## 五、Deno/Deno Deploy 移除清单

已通过 `git rm` 彻底移除以下旧资产（当前仓库仅保留迁移说明/迁移检测文字，无 Deno 可执行配置）：

- 运行时/入口/部署：`deno.json`、`deno.lock`、`main.ts`、`server.ts`、`server_test.ts`、`src/deploy.ts`、`src/server.ts`、`src/version.ts`
- 旧 TS 后端模块：`src/api/management.ts`、`src/cache/byte_lru_cache.ts`、`src/config.ts`、`src/errors.ts`、`src/limits/{concurrency_limiter,rate_limiter}.ts`、`src/observability/{logger,stats}.ts`、`src/proxy/{body,headers,upstream}.ts`、`src/security/{dns,hostname,ip,validator}.ts`
- 构建/部署/CI 资产：`Dockerfile` 已重写为 Rust 多阶段构建；`.github/workflows/docker-publish.yml` 已移除 Deno setup/task/eval，改为 Rust 工具链、版本一致性、fmt/clippy/test/release、deploy 测试、cargo-audit/cargo-deny、Docker 验证、GHCR 多架构构建与 tag 触发的原生二进制 Release；`.gitignore`/`.dockerignore` 移除 Deno/Node 资产并忽略 `target/`、测试/临时脚本等
- 运维脚本：`deploy.sh`、`deploy_test.sh`、`diagnose.sh`、`security-check.sh`、`test-suite.sh`、`test-stats.sh`、`update-version.sh` 均改为 Rust 原生二进制/ Cargo 流程

---

## 六、部署、镜像与 CI 状态

- **Dockerfile**：Rust 1.99.0 slim builder（`build-essential`、`cmake`，空壳源码预热依赖，`cargo build --release --locked --bin ciao-cors`）→ Debian bookworm slim；安装 `ca-certificates`；uid/gid 10001 非 root；`/licenses/LICENSE`；OCI labels；`ENV PORT/HOST`；`HEALTHCHECK CMD ["/usr/local/bin/ciao-cors","healthcheck"]`；`ENTRYPOINT` 二进制。
- **compose.yaml**：默认 `ciao-cors`（standard，256MB 限制，端口 3000，built-in healthcheck）与 `profiles: ["low-memory"]` 的 `ciao-cors-low-memory`（128MB，端口 3001，`RESOURCE_PROFILE=low-memory`，示例覆盖项注释）。
- **deploy.sh**：保持 `/opt/ciao-cors`、服务名 `ciao-cors`、`/etc/ciao-cors/config.env`；提供安装/更新/配置/启停/状态/日志/健康检查（校验运行版本）、诊断、性能监控、统计测试、备份、系统优化、卸载（非交互默认保留配置，`DEPLOY_PURGE_CONFIG=1` 才删除）；systemd 单元使用 `DynamicUser=yes` + `ProtectSystem=strict` 等加固项；Release 资产命名 `ciao-cors-linux-{amd64,arm64}` + `SHA256SUMS`，校验失败拒绝安装并回退源码构建（`cargo build --release --locked`）；旧 Deno 部署提示+确认+备份 systemd 单元/源码/配置，成功后清理已备份旧资产；更新与首次安装迁移启动失败均恢复旧 systemd 单元/旧二进制（首次安装移除新二进制并保留旧源码/配置）；配置写入安全保留 `&`、`|`、反斜杠等特殊字符；管理 API 脚本调用使用 Bearer 头；测试覆盖下载校验/源码回退/迁移/首次安装失败回滚/回滚；非交互模式 `DEPLOY_NON_INTERACTIVE=1` 与 CLI 子命令；不自动删除配置/凭据。
- **CI（未在 GitHub 实际运行）**：`.github/workflows/docker-publish.yml` 已重写并通过 YAML 解析：
  - `test-and-verify`（job 权限 `contents: read` + `checks: write`）：Rust 1.99 工具链、版本一致性（Cargo.toml/Cargo.lock/Dockerfile/tag）、fmt/clippy/test/release build+version/healthcheck、`deploy_test.sh`、`rustsec/audit-check`、`EmbarkStudios/cargo-deny-action`（`check bans licenses sources`，配置见 `deny.toml`）、Docker 构建与容器冒烟（health、healthcheck、非 root、SIGTERM 退出 0）
  - `build-and-publish`：保留 GHCR 镜像名/标签规则（semver、sha-、latest main/tag、专用 amd64 tag；`docker/build-push-action` 多架构 amd64+arm64）
  - `native-release` + `publish-release`：仅 `refs/tags/v*` 触发，在 amd64/arm64 runner 分别构建 `ciao-cors-linux-*`，生成 `SHA256SUMS` 并发布 Release 资产（本地未触发、未打 Tag）
- **deny.toml**：允许 MIT/Apache-2.0/BSD/ISC/Unicode/CDLA/Unlicense/Zlib 等依赖许可证，`ciao-cors` 通过 exception 保留原 `LicenseRef-Anti-Capitalist-Software-License`；禁止未知 registry/git 源；本地 `cargo-deny 0.22.3 check bans licenses sources` 已通过。

---

## 七、低内存资源控制

| 资源 | standard | low-memory |
|---|---:|---:|
| 单客户端并发 | 10 | 4 |
| 全局并发 | 1000 | 16 |
| 最大请求体 | 10 MiB | 1 MiB |
| 全局在途请求体预算 | 64 MiB | 8 MiB |
| 缓存条目 | 1000 | 32 |
| 缓存容量 | 32 MiB | 8 MiB |
| 单条缓存 | 2 MiB | 256 KiB |
| 缓存 TTL | 60 s | 15 s |
| 限流 | 2500 / 60s | 500 / 60s |

已落实：`ArcSwap` 快照、限流 10,000 键上限、统计 top 512 键上限/响应时间环形 1000 样本/小时统计 24 条、连接池有界、DNS 缓存 256、日志缓冲 100、请求体/缓存/在途采集 RAII 预算、流式零无界缓冲。未引入 jemalloc/mimalloc 或额外运行时线程配置；低内存容器空闲 RSS 已在 128MB 限制下实测约 2.15 MiB。

---

## 八、已实现 / 已验证 / 未验证 / 未完成

### 8.1 已实现

- Phase 1–10 功能与安全能力：配置/安全预检、DNS 钉住与重绑定防护、手动重定向/安全重试、流式转发/背压/取消/超时、请求体上限与全局预算、双限制 LRU/旁路缓存/热重载隔离、限流/并发 RAII、脱敏日志/Webhook、真实统计/内存、完整管理 API/热重载/优雅停机。
- 测试迁移、Deno/Deno Deploy 资产彻底移除、Docker/Compose/部署与运维脚本/README/PLAN/update-version 全面迁移。
- GitHub Actions（Docker/GHCR + 原生二进制 Release + SHA256SUMS + 安全/许可证检查）配置完成。

### 8.2 已验证（本地实测）

- `cargo fmt --all -- --check`、`cargo clippy --all-targets --locked -- -D warnings`、`cargo test --all-targets --locked`（226 passed，发布前自查最终状态）；`cargo build --release --locked` 在前序修复后通过，最后收尾改动后未重跑。
- `deploy_test.sh` 在前序脚本版本通过（含旧 Deno 迁移清理、更新回滚、首次安装回滚、特殊字符配置）；`test-suite.sh --live` 前序通过；`update-version.sh` 临时副本验证通过；YAML 解析通过；收尾新增的卸载/单元恢复/CI 权限改动按收尾要求未重跑对应全量脚本。
- Docker 构建成功与标准容器冒烟通过（非 root、health、healthcheck、--version、SIGTERM exit 0）；反馈修复后重新构建镜像并通过冒烟；release 启动/RSS/健康吞吐真实测量（此前 179 测试版本）。
- 测试全程使用本地回环 mock 上游与注入式 DNS，无外部随机服务依赖。

### 8.3 未验证 / 未执行（如实标注）

- 旧 Deno 测试套件：本机无 Deno，未运行 95 个旧用例；也无 Deno 原版 A/B 性能/内存对比数据。
- GitHub Actions 工作流未在 GitHub 上实际执行；多架构（linux/arm64）镜像未本地构建，arm64 runner 未实际运行。
- `cargo-audit 0.23.0` 与 `cargo-deny 0.22.3` 已本地执行通过（安装于临时目录，不修改项目依赖）；GitHub Actions 中的对应 action 版本仍以首次实际 CI 运行为准。
- 24 小时持续 soak、真实外部上游/公网 TLS/SNI 端到端、代理路径高并发 QPS（非 `/health`）未验证；128/256MB 下的持续代理负载压测未执行（仅容器空闲与健康检查冒烟）。
- 未部署生产、未推送、未合并 `main`、未打 Tag/Release、未发布 GHCR 镜像（按要求）。

### 8.4 已知剩余风险

- `deploy.sh` 的 Release 下载路径依赖仓库后续按 tag 触发工作流生成的资产命名；在首个 tag 发布前，`update_service` 将按设计回退到具备 cargo 的源码构建。
- 本地 `cargo-deny` 已通过 `deny.toml`；CI action 使用独立版本，首次 CI 运行时仍应确认其与本地 0.22.3 的行为一致。
- `/health` 吞吐数据仅反映轻量健康检查路径；代理转发的真实吞吐需在可控公网/上游或测试夹具环境中另行压测（不得放宽生产 SSRF 限制换取测试便利）。
