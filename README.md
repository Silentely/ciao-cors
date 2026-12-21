# CIAO-CORS

高性能、轻量、开箱即用的 CORS 跨域代理服务，使用 **Rust 原生实现**（axum + tokio + reqwest + rustls + hickory-resolver）。
支持标准 **Docker 容器**、**Docker Compose**、各类容器平台、**Linux VPS 原生二进制/systemd** 以及直接从 Rust 源码构建运行。

> 💖 **致谢与鸣谢**：
> 本项目基于 **[bestZwei/ciao-cors](https://github.com/bestZwei/ciao-cors)** 进行全方位升级，在保留原项目完备功能的基础上，完成了 **Rust 原生架构重构**、**安全加固**、**流式转发与低内存专项优化**。
> 感谢 **[DreamCloud](https://whmcs.as211392.com)** 为原项目提供的服务器与高防演示支持。
>
> 📌 迁移说明：自 3.0.0 起已彻底移除 Deno / Deno Deploy 运行时与兼容入口，Deno Deploy 不再受支持。

---

## ✨ 核心特性

- 🦀 **纯 Rust 原生单体服务**：单个可执行文件、单进程、异步非阻塞 I/O；无 Deno/Node.js/Python 等额外运行时依赖。
- 🛡️ **严格 SSRF 与 DNS 重绑定防护**：使用 hickory-resolver 解析 A/AAAA 全量候选地址，所有候选必须通过私网/保留地址校验；自定义 reqwest 解析器把**已校验地址钉到连接层**，避免二次解析；DNS 失败 fail-closed。
- 🔐 **TLS 安全**：基于 rustls 与系统平台根证书，上游使用 HTTP/1.1，保持目标 Host 头、SNI 与证书/主机名校验，不提供关闭校验的开关。
- 🌊 **真正的流式转发与背压**：上游响应逐块转发；慢客户端通过背压自然约束上游读取；响应流无无界缓冲/队列；客户端断开立即取消上游并释放并发许可。
- ⏱️ **精确超时语义**：`TIMEOUT` 限制等待上游响应头（每次尝试共享期限，含重定向尝试，不是 SSE 全生命周期），同时限制读取客户端请求体每块等待（超时返回 `408 Request body timeout`）；`BODY_IDLE_TIMEOUT` 只计算普通响应等待下一数据块的空闲时间，SSE / NDJSON / multipart 流式响应例外。
- 🔁 **手动重定向与安全重试**：逐跳重新执行 URL/关键字/SSRF/DNS/域名/豁免校验；跨 Origin 剥离凭据（Authorization/Cookie/Token/X-Access-Token/X-Api-Key 等）；303 或 301/302+POST 方法转换；307/308 重放已校验请求体；仅幂等请求（含 `Idempotency-Key`）最多重试 2 次（100ms/300ms）。
- 📦 **双重有界 LRU 缓存**：同时限制条目数、总字节数、单条字节数与 TTL；Header/元数据计入内存预算；在途流式采集共享 2x 字节预算；Authorization/Cookie/no-cache/Set-Cookie/Vary:* /流式响应不入缓存；热重载/清理隔离旧实例。
- 🧮 **全局请求体内存预算**：在单请求 `MAX_BODY_SIZE` 之外提供 `TOTAL_BODY_BUDGET_BYTES` 全局在途预算（按实际到达字节增量预留，合并多块时瞬时峰值计入；RAII 释放），防止并发大请求体 OOM；请求体读取空闲超时沿用 `TIMEOUT`，超时返回 `408`。
- 🧹 **脱敏日志**：日志与日志 Webhook 自动脱敏敏感查询参数（大小写不敏感、编码分隔符、嵌套 `?url=`、路径模式编码目标、fragment 与错误消息中的敏感值/IP）与长 User-Agent token；畸形 URL fail-closed；DNS/重定向错误只返回通用原因，不泄露具体解析 IP 或解析器内部细节。
- 🎛️ **热重载与优雅停机**：不可变运行时快照原子替换；管理 API 与 SIGHUP 支持重载；SIGINT/SIGTERM 排空活跃连接，30 秒超时或第二次信号会强制取消在途请求/响应流并回收并发许可、缓存预留等资源。
- 🐳 **多阶段精简镜像**：Rust builder → Debian slim 非 root 运行镜像；内置零外部网络依赖的本地健康检查命令（`ciao-cors healthcheck`）。

---

## 🎯 怎么使用？

### 1. 路径模式（推荐）

```text
https://your-proxy-domain.com/https://httpbin.org/get
https://your-proxy-domain.com/httpbin.org/get
```

### 2. 查询参数模式

```text
https://your-proxy-domain.com/?url=https://httpbin.org/get
```

### 3. 前端 JavaScript 示例

```javascript
fetch('https://your-proxy-domain.com/https://api.github.com/users/octocat')
  .then(res => res.json())
  .then(data => console.log(data));

fetch('https://your-proxy-domain.com/https://httpbin.org/post', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ message: 'Hello from CIAO-CORS' })
});
```

### 4. 携带代理访问密钥（若配置了 `PROXY_API_KEY`）

```bash
curl -H "X-Proxy-Key: your-proxy-key" \
     -H "Origin: https://my-app.com" \
     "https://your-proxy-domain.com/https://httpbin.org/get"
```

也支持 `Proxy-Authorization: Bearer <key>` 与 `?proxy_key=<key>`；当查询参数密钥匹配时，该参数会从转发给上游的目标 URL 中剥离。

---

## 🚀 部署方式

### 方案 A：Docker 快速启动

```bash
# 标准启动（默认 3000 端口）
docker run -d --name ciao-cors -p 3000:3000 \
  ghcr.io/silentely/ciao-cors:latest

# 低内存模式（建议 128MB 限制）
docker run -d --name ciao-cors --memory=128m \
  -e RESOURCE_PROFILE=low-memory -p 3000:3000 \
  ghcr.io/silentely/ciao-cors:latest
```

容器默认非 root 运行，健康检查由镜像内二进制本地执行 `/health`，不依赖外部网络。

### 方案 B：Docker Compose

```bash
docker compose up -d
```

`compose.yaml` 提供 standard（默认 `ciao-cors`，256MB 示例）与 low-memory（`--profile low-memory`，128MB 示例）配置；启动低内存实例：`docker compose --profile low-memory up -d ciao-cors-low-memory`。

### 方案 C：Linux VPS 原生部署 / systemd

```bash
sudo ./deploy.sh
```

脚本支持安装、更新、配置、启动、停止、重启、状态、日志、systemd 管理、备份、健康检查、诊断、卸载与更新失败回滚。更新时：
- 优先从 GitHub Release 下载对应架构二进制并校验 `SHA256SUMS`；
- 正式发布产物不可用时，可在具备 Rust 工具链的机器上从源码构建；
- 保留 `/opt/ciao-cors`、服务名 `ciao-cors`、配置 `/etc/ciao-cors/config.env` 与既有配置/凭据；
- 检测到旧版 Deno 部署时会提示迁移，未经确认不会删除用户 systemd 配置或凭据。

### 方案 D：从源码构建运行

```bash
# 需要 Rust 1.99.0（或符合 rust-toolchain.toml）
cargo build --release --locked
PORT=3000 HOST=0.0.0.0 ./target/release/ciao-cors

# 本地健康检查命令（用于容器/探针）
PORT=3000 ./target/release/ciao-cors healthcheck
# 可用 HEALTHCHECK_HOST 覆盖探测地址；默认按 HOST（0.0.0.0→127.0.0.1、::/[::]→::1、未设置→127.0.0.1）
HEALTHCHECK_HOST=127.0.0.1 PORT=3000 ./target/release/ciao-cors healthcheck
```

`PORT` 解析与主服务配置保持一致（`parseInt` 语义）；`HEALTHCHECK_HOST` 仅影响 `healthcheck` 子命令；主机名（如 `localhost`）会解析并依次尝试所有 IPv4/IPv6 候选地址。

---

## ⚙️ 环境变量说明

所有参数均有默认值，零配置即可启动。`RESOURCE_PROFILE=low-memory`（或 `low`）切换低内存预设，任何变量都可单独覆盖。
支持逗号分隔或 JSON 字符串数组形式；数值解析与 JavaScript `parseInt` 语义一致（支持 `0x` 十六进制、非法值回退默认并告警、超大正值饱和）。

| 环境变量 | 默认值（standard） | low-memory | 说明 |
|---|---|---|---|
| `PORT` | `3000` | 同左 | 监听端口（1–65535） |
| `HOST` | `0.0.0.0` | 同左 | 监听地址 |
| `RESOURCE_PROFILE` | `standard` | — | `standard` / `low-memory` |
| `RATE_LIMIT` | `2500` | `500` | 每 IP 每窗口请求上限 |
| `RATE_LIMIT_WINDOW` | `60000` | 同左 | 限流窗口（毫秒） |
| `CONCURRENT_LIMIT` | `10` | `4` | 单 IP 并发许可上限 |
| `TOTAL_CONCURRENT_LIMIT` | `1000` | `16` | 全局并发许可上限 |
| `MAX_BODY_SIZE` | `10485760`（10 MiB） | `1048576`（1 MiB） | 单请求体字节上限 |
| `TOTAL_BODY_BUDGET_BYTES` | `67108864`（64 MiB） | `8388608`（8 MiB） | 全局在途请求体预算（按实际到达字节增量计费，合并瞬时峰值计入）；`0` 表示不限制（兼容旧行为）。与 `MAX_BODY_SIZE` 配合防止并发大请求体 OOM；超预算返回 `503` + `Retry-After` |
| `MAX_URL_LENGTH` | `2048` | 同左 | 目标 URL 长度上限 |
| `TIMEOUT` | `30000` | 同左 | 等待上游响应头超时（毫秒，每次尝试共享期限，含重定向尝试；非 SSE 全生命周期）；同时作为读取客户端请求体块的等待超时（超时 `408 Request body timeout`） |
| `BODY_IDLE_TIMEOUT` | `0` | 同左 | 普通响应等待下一数据块的空闲超时（毫秒）；`0` 关闭；SSE/NDJSON/multipart 例外 |
| `API_KEY` | *(未设置)* | — | 管理 API 密钥（`Authorization: Bearer` 或 `?key=`） |
| `PROXY_API_KEY` | *(未设置)* | — | 代理访问密钥（`X-Proxy-Key` / `Proxy-Authorization` / `?proxy_key=`） |
| `TRUSTED_PROXIES` | *(未设置)* | — | 可信反向代理 IP/CIDR（仅对可信对端信任转发头；优先级 `CF-Connecting-IP` > `X-Real-IP` > `X-Forwarded-For` 自右向左，请确保可信代理覆盖/清洗这些头） |
| `ALLOWED_DOMAINS` | *(未设置)* | — | 允许代理的目标域名白名单（含子域） |
| `BLOCKED_DOMAINS` | *(未设置)* | — | 禁止代理的目标域名黑名单 |
| `BLOCKED_IPS` | *(未设置)* | — | 客户端 IP/CIDR 黑名单 |
| `ALLOWED_ORIGINS` | *(未设置)* | — | 允许访问的来源 Origin 白名单（支持 `*`） |
| `ALLOW_CREDENTIALS` | `false` | — | CORS 凭证模式；仅在 `ALLOWED_ORIGINS` 为显式域名列表时生效 |
| `REQUIRE_HEADERS` | `true` | — | 要求请求携带 `Origin` 或 `X-Requested-With` |
| `REQUIRE_HEADERS_EXEMPT_DOMAINS` | *(未设置)* | — | 跳过上述头部校验的目标域名（精确匹配，不隐式包含子域） |
| `REMOVE_ORIGIN_HEADER` | `false` | — | 转发上游前移除 `Origin` |
| `DROP_ORIGIN_HEADER` | `false` | — | `REMOVE_ORIGIN_HEADER` 旧别名 |
| `ENABLE_KEYWORD_BLOCK` | `true` | — | 启用关键字拦截 |
| `BLOCKED_KEYWORDS` | `.m3u8,.ts,.m4s,.mpd,.acc,googlevideo.com,photocall.tv,liveradio.ie` | 同左 | URL 关键字黑名单（大小写不敏感，多轮解码检查） |
| `BLOCK_KEYWORDS` | — | — | `BLOCKED_KEYWORDS` 别名 |
| `ENABLE_CACHE` | `true` | — | 启用 GET 响应缓存 |
| `MAX_CACHE_ENTRIES` | `1000` | `32` | 缓存条目上限 |
| `MAX_CACHE_BYTES` | `33554432`（32 MiB） | `8388608`（8 MiB） | 缓存总字节预算（含元数据；在途采集另占同额共享预算） |
| `MAX_CACHE_ENTRY_BYTES` | `2097152`（2 MiB） | `262144`（256 KiB） | 单条缓存上限 |
| `CACHE_TTL` | `60000` | `15000` | 缓存有效期（毫秒） |
| `DROP_HEADERS` | *(未设置)* | — | 发往上游前额外剥离的请求头 |
| `FORWARD_SET_COOKIE` | `false` | — | 是否透传上游 `Set-Cookie` |
| `ENABLE_MANAGEMENT_API` | `true` | — | 是否启用 `/_api/*` |
| `ENABLE_STATS` | `true` | — | 是否启用统计 |
| `ENABLE_LOGGING` | `true` | — | 是否输出控制台日志 |
| `LOG_WEBHOOK` | *(未设置)* | — | 日志 Webhook 地址（5 秒超时、有界缓冲、脱敏） |

---

## 🔐 请求头豁免与原生客户端兼容

默认要求携带 `Origin` 或 `X-Requested-With`。命令行/原生客户端可通过 `REQUIRE_HEADERS_EXEMPT_DOMAINS` 针对指定目标域名跳过该头部校验：

```env
REQUIRE_HEADERS=true
REQUIRE_HEADERS_EXEMPT_DOMAINS=api.example.com,translate.example.org
# 或 JSON 数组：
# REQUIRE_HEADERS_EXEMPT_DOMAINS=["api.example.com","translate.example.org"]
```

- 规范化目标主机名后精确匹配（忽略大小写与末尾根点），不隐式豁免子域名。
- 豁免仅作用于 `Origin`/`X-Requested-With` 校验；代理密钥、域名黑白名单、SSRF/DNS、关键字、限流、并发、请求体与缓存策略全部照常生效。
- 依靠豁免进入的请求若重定向到非豁免域名，会被重定向安全复检拦截。

---

## 🍪 CORS 凭证模式

```env
ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
ALLOW_CREDENTIALS=true
```

- 凭证模式仅在 `ALLOWED_ORIGINS` 为显式非通配列表时生效；未配置或包含 `*` 时自动关闭并告警。
- 仅白名单内 Origin 返回该 Origin 与 `Access-Control-Allow-Credentials: true`，并合并 `Vary: Origin`。
- 上游响应自带的 `Access-Control-*` 一律剥离，CORS 策略始终由本代理按当前配置重建；缓存命中同样按当前请求 Origin 重建。

---

## 🛠️ 管理与运维 API

使用 `API_KEY` 保护（`Authorization: Bearer <key>` 或 `?key=<key>`）：

- `GET /health`、`GET /_health`：公开健康检查（不要求鉴权/限流/并发）
- `GET /_api/health`：运行状态与内存（Linux 进程 RSS / cgroup 内存；不支持项显式返回 `null`）
- `GET /_api/stats`：请求统计、限流、并发、缓存占用（真实运行时状态）
- `GET /_api/performance`：每分钟请求数、平均耗时、错误率、热门目标
- `GET /_api/version`：版本与 Rust 运行时信息
- `GET /_api/config`：脱敏配置（已设置的 `apiKey`/`proxyApiKey`/`logWebhook` 显示为 `***`，未设置时省略字段）
- `POST /_api/reload-config`：重读**当前进程环境变量**并原子热重载配置（`GET` 返回 405）
- `POST /_api/reset-stats`：重置统计（`GET` 返回 405）
- `POST /_api/clear-cache`：清理响应缓存（`GET` 返回 405）

> ⚠️ 若未设置 `API_KEY`，`/_api/*` 默认对外开放并输出启动警告（且按旧契约位于限流之前）；生产环境请设置 `API_KEY` 或 `ENABLE_MANAGEMENT_API=false`，并注意不要在浏览器场景暴露无鉴权管理接口（存在 CSRF/信息暴露风险）。
> 📌 重载只读取当前进程自身的环境变量：外部修改 shell/systemd 环境文件不会自动注入运行中的进程，需重启服务。`SIGHUP` 与 `POST /_api/reload-config` 语义相同；`HOST`/`PORT` 变更不会重新绑定监听端口，需重启服务生效。

---

## 🧪 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

测试全部使用本地回环模拟上游与注入式 DNS/传输，不依赖公网服务；覆盖代理转发、状态码保真、Header 过滤/CORS 重建、gzip/br 透传、重定向/重试、流式 SSE/NDJSON/multipart、慢客户端背压、客户端断开、超时、请求体限制与全局预算、DNS 钉住/重绑定、缓存与热重载隔离、管理 API、日志脱敏等。

---

## 📄 镜像发布与开源协议

- **容器镜像仓库**：`ghcr.io/silentely/ciao-cors`（`linux/amd64` 与 `linux/arm64`）
- **开源许可证**：本项目采用 [Anti-Capitalist Software License](LICENSE)
- 保留原项目版权与上游归属声明。
