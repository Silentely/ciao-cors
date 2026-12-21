#!/bin/bash

# CIAO-CORS 原生 Rust 版本一键部署与管理脚本
# 支持安装、配置、启动、停止、重启、状态、日志、健康检查、更新与回滚、卸载等。
# 作者: Silentely
# 项目: https://github.com/Silentely/ciao-cors

SCRIPT_VERSION="3.0.0"
PROJECT_NAME="ciao-cors"
DEFAULT_PORT=3000
INSTALL_DIR="/opt/ciao-cors"
BINARY_PATH="${INSTALL_DIR}/ciao-cors"
CONFIG_DIR="/etc/ciao-cors"
CONFIG_FILE="${CONFIG_DIR}/config.env"
LOG_FILE="/var/log/ciao-cors.log"
SERVICE_NAME="ciao-cors"
SYSTEMD_SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BACKUP_DIR="${INSTALL_DIR}/backups"
GITHUB_REPO="https://github.com/Silentely/ciao-cors"
GITHUB_RELEASE_BASE="https://github.com/Silentely/ciao-cors/releases/latest/download"
GITHUB_ARCHIVE_URL="https://github.com/Silentely/ciao-cors/archive/refs/heads/main.tar.gz"
LOCK_FILE="/var/lock/ciao-cors-deploy.lock"
RELEASE_BASE_URL="${RELEASE_BASE_URL:-$GITHUB_RELEASE_BASE}"
DEPLOY_NON_INTERACTIVE="${DEPLOY_NON_INTERACTIVE:-0}"

DOWNLOAD_METHOD=""
CURRENT_UPDATE_BACKUP=""
LAST_SERVICE_BACKUP=""

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

EXIT_SUCCESS=0
EXIT_GENERAL_ERROR=1
EXIT_PERMISSION_ERROR=2
EXIT_NETWORK_ERROR=3
EXIT_CONFIG_ERROR=4
EXIT_SERVICE_ERROR=5

# ==================== 基础功能函数 ====================

print_status() {
    local type=$1
    local message=$2
    case $type in
        "info")    echo -e "${BLUE}[INFO]${NC} $message" ;;
        "success") echo -e "${GREEN}[SUCCESS]${NC} $message" ;;
        "warning") echo -e "${YELLOW}[WARNING]${NC} $message" ;;
        "error")   echo -e "${RED}[ERROR]${NC} $message" ;;
    esac
}

print_separator() {
    echo -e "${BLUE}====================================================${NC}"
}

confirm_action() {
    local prompt=$1
    if [[ "$DEPLOY_NON_INTERACTIVE" == "1" ]]; then
        return 0
    fi
    local reply
    read -r -p "$prompt (y/N): " reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

create_lock() {
    local lock_dir
    lock_dir=$(dirname "$LOCK_FILE")
    mkdir -p "$lock_dir" 2>/dev/null || true
    if [[ -f "$LOCK_FILE" ]]; then
        local pid
        pid=$(cat "$LOCK_FILE" 2>/dev/null || true)
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            print_status "error" "另一个部署脚本实例正在运行 (PID: $pid)"
            exit $EXIT_GENERAL_ERROR
        fi
        rm -f "$LOCK_FILE"
    fi
    echo $$ > "$LOCK_FILE" 2>/dev/null || true
}

check_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        print_status "error" "请使用 root 权限运行此脚本 (sudo ./deploy.sh)"
        exit $EXIT_PERMISSION_ERROR
    fi
}

check_network() {
    if curl -fsSL --connect-timeout 5 --max-time 10 -o /dev/null "https://github.com" 2>/dev/null; then
        return 0
    fi
    print_status "warning" "无法访问 GitHub（可能仅能使用本地源码构建或已缓存产物）"
    return 1
}

check_requirements() {
    print_separator
    print_status "info" "检查系统要求"
    print_separator

    local failed=0
    for cmd in systemctl curl tar sha256sum; do
        if command -v "$cmd" >/dev/null 2>&1; then
            print_status "success" "$cmd 已安装"
        else
            print_status "warning" "$cmd 未安装（更新与发布下载/校验可能需要）"
            [[ "$cmd" == "systemctl" || "$cmd" == "curl" ]] && failed=1
        fi
    done

    if [[ "$(uname -s)" != "Linux" ]]; then
        print_status "warning" "当前系统不是 Linux，systemd 部署可能不可用"
    fi
    print_status "info" "CPU 架构: $(uname -m)"
    print_status "info" "可用内存: $(free -m 2>/dev/null | awk '/^Mem:/ {print $7" MB available"}' || echo unknown)"
    print_status "info" "磁盘可用: $(df -h /opt 2>/dev/null | awk 'NR==2 {print $4}' || echo unknown)"
    if command -v cargo >/dev/null 2>&1; then
        print_status "info" "检测到 Rust 工具链: $(cargo --version)"
    else
        print_status "info" "未检测到 cargo（正式发布产物不可用时可安装 Rust 工具链进行源码构建）"
    fi
    return $failed
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) return 1 ;;
    esac
}

# ==================== 二进制获取（Release 校验 / 源码构建） ====================

download_release_binary() {
    local dest=$1
    local arch asset tmpdir checksum_file
    arch=$(detect_arch) || {
        print_status "error" "不支持的 CPU 架构: $(uname -m)"
        return 1
    }
    asset="ciao-cors-linux-${arch}"
    tmpdir=$(mktemp -d)
    checksum_file="$tmpdir/SHA256SUMS"

    if ! curl -fsSL --connect-timeout 10 --max-time 120 -o "$tmpdir/$asset" "${RELEASE_BASE_URL}/${asset}" 2>/dev/null; then
        rm -rf "$tmpdir"
        return 2
    fi
    if ! curl -fsSL --connect-timeout 10 --max-time 30 -o "$checksum_file" "${RELEASE_BASE_URL}/SHA256SUMS" 2>/dev/null; then
        print_status "error" "无法下载校验和文件 SHA256SUMS，拒绝使用未校验的二进制"
        rm -rf "$tmpdir"
        return 2
    fi

    local expected actual
    expected=$(awk -v asset="$asset" '$2 == asset || $2 == ("*" asset) { print $1; exit }' "$checksum_file")
    if [[ -z "$expected" ]]; then
        print_status "error" "SHA256SUMS 中未找到 ${asset}"
        rm -rf "$tmpdir"
        return 2
    fi
    actual=$(sha256sum "$tmpdir/$asset" | awk '{ print $1 }')
    if [[ "$actual" != "$expected" ]]; then
        print_status "error" "二进制校验失败（期望 $expected，实际 $actual）"
        rm -rf "$tmpdir"
        return 2
    fi

    mkdir -p "$(dirname "$dest")"
    install -m 0755 "$tmpdir/$asset" "$dest"
    rm -rf "$tmpdir"
    DOWNLOAD_METHOD="release"
    print_status "success" "已下载并校验 Release 二进制: $asset"
    return 0
}

build_from_source_binary() {
    local dest=$1
    if ! command -v cargo >/dev/null 2>&1; then
        print_status "error" "未安装 cargo，无法从源码构建"
        return 1
    fi
    local tmpdir="" workdir="${SOURCE_DIR:-}"
    if [[ -z "$workdir" ]]; then
        tmpdir=$(mktemp -d)
        if ! curl -fsSL --connect-timeout 10 --max-time 120 "$GITHUB_ARCHIVE_URL" | tar -xz -C "$tmpdir" 2>/dev/null; then
            print_status "error" "无法下载源码归档"
            rm -rf "$tmpdir"
            return 1
        fi
        workdir="$tmpdir/ciao-cors-main"
    fi
    if [[ ! -f "$workdir/Cargo.toml" ]]; then
        print_status "error" "源码目录无效: $workdir"
        [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
        return 1
    fi
    print_status "info" "正在从源码构建 release 二进制（cargo build --release --locked）..."
    if ! (cd "$workdir" && cargo build --release --locked >/dev/null 2>&1); then
        print_status "error" "源码构建失败"
        [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
        return 1
    fi
    mkdir -p "$(dirname "$dest")"
    install -m 0755 "$workdir/target/release/ciao-cors" "$dest"
    [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
    DOWNLOAD_METHOD="source"
    print_status "success" "已从源码构建并安装二进制"
    return 0
}

# 兼容旧函数名：获取可执行文件到指定路径（优先校验过的 Release，其次源码构建）。
download_project() {
    local dest=${1:-"$BINARY_PATH"}
    if download_release_binary "$dest"; then
        return 0
    fi
    print_status "warning" "Release 产物不可用，尝试从源码构建"
    build_from_source_binary "$dest"
}

# ==================== systemd / 服务管理 ====================

detect_legacy_deno_deployment() {
    [[ -f "${INSTALL_DIR}/server.ts" || -f "${INSTALL_DIR}/main.ts" || -f "${INSTALL_DIR}/deno.json" ]] \
        || grep -qs "deno" "$SYSTEMD_SERVICE_FILE" 2>/dev/null
}

backup_legacy_files() {
    if detect_legacy_deno_deployment; then
        local backup="${BACKUP_DIR}/legacy-deno-$(date +%Y%m%d%H%M%S)"
        mkdir -p "$backup"
        for path in "${INSTALL_DIR}/server.ts" "${INSTALL_DIR}/main.ts" "${INSTALL_DIR}/deno.json" "${INSTALL_DIR}/deno.lock" "${INSTALL_DIR}/src"; do
            [[ -e "$path" ]] && cp -a "$path" "$backup/" 2>/dev/null || true
        done
        print_status "info" "已备份旧版 Deno 文件到: $backup"
    fi
}

remove_legacy_files() {
    # 仅在备份完成且 Rust 服务成功启动后调用；只清理已知旧版 Deno 资产，不触碰配置/凭据。
    for path in "${INSTALL_DIR}/server.ts" "${INSTALL_DIR}/main.ts" "${INSTALL_DIR}/deno.json" "${INSTALL_DIR}/deno.lock" "${INSTALL_DIR}/src"; do
        rm -rf "$path" 2>/dev/null || true
    done
    print_status "info" "已清理旧版 Deno 文件（备份仍保留于 ${BACKUP_DIR}）"
}

create_systemd_service() {
    mkdir -p "$INSTALL_DIR" "$BACKUP_DIR" "$CONFIG_DIR"
    LAST_SERVICE_BACKUP=""
    if [[ -f "$SYSTEMD_SERVICE_FILE" ]]; then
        LAST_SERVICE_BACKUP="${BACKUP_DIR}/ciao-cors.service.$(date +%Y%m%d%H%M%S)"
        cp "$SYSTEMD_SERVICE_FILE" "$LAST_SERVICE_BACKUP" 2>/dev/null || true
    fi
    cat > "$SYSTEMD_SERVICE_FILE" <<EOF
[Unit]
Description=CIAO-CORS Rust Native CORS Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=-${CONFIG_FILE}
ExecStart=${BINARY_PATH}
Restart=always
RestartSec=3
LimitNOFILE=65535
LimitNPROC=4096
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
PrivateDevices=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
LockPersonality=true
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$SYSTEMD_SERVICE_FILE"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    print_status "success" "systemd 服务已配置: $SYSTEMD_SERVICE_FILE"
}

start_service() {
    if ! systemctl start "$SERVICE_NAME"; then
        print_status "error" "启动服务失败"
        return $EXIT_SERVICE_ERROR
    fi
    sleep 1
    if health_check >/dev/null 2>&1; then
        print_status "success" "服务已启动并通过健康检查"
        return 0
    fi
    print_status "warning" "服务已启动，但健康检查暂未通过，请查看日志"
    return $EXIT_SERVICE_ERROR
}

stop_service() {
    systemctl stop "$SERVICE_NAME" && print_status "success" "服务已停止"
}

restart_service() {
    systemctl restart "$SERVICE_NAME" && print_status "success" "服务已重启"
}

service_status() {
    systemctl status "$SERVICE_NAME" --no-pager
}

get_current_service_version() {
    if [[ -x "$BINARY_PATH" ]]; then
        "$BINARY_PATH" --version 2>/dev/null | awk '{print $2}'
        return
    fi
    if detect_legacy_deno_deployment; then
        echo "legacy-deno"
        return
    fi
    echo "not-installed"
}

get_remote_service_version() {
    curl -fsSL --connect-timeout 5 --max-time 15 \
        "https://raw.githubusercontent.com/Silentely/ciao-cors/main/Cargo.toml" 2>/dev/null \
        | grep -m1 '^version = "' | sed 's/^version = "//;s/"$//' || echo "unknown"
}

show_service_info() {
    local version port profile api_key proxy_key
    version=$(get_current_service_version)
    port=$(config_value PORT 3000)
    profile=$(config_value RESOURCE_PROFILE standard)
    api_key=$(config_value API_KEY "")
    proxy_key=$(config_value PROXY_API_KEY "")
    print_separator
    print_status "info" "CIAO-CORS 服务信息"
    print_separator
    echo "  版本: $version"
    echo "  安装目录: $INSTALL_DIR"
    echo "  二进制: $BINARY_PATH"
    echo "  配置文件: $CONFIG_FILE"
    echo "  监听: $(config_value HOST 0.0.0.0):${port}"
    echo "  资源模式: $profile"
    echo "  管理 API 密钥: $([[ -n "$api_key" ]] && echo 已配置 || echo 未配置)"
    echo "  代理 API 密钥: $([[ -n "$proxy_key" ]] && echo 已配置 || echo 未配置)"
    if [[ -f "$SYSTEMD_SERVICE_FILE" ]]; then
        echo "  systemd: 已安装"
    else
        echo "  systemd: 未安装"
    fi
}

view_logs() {
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 100 --no-pager 2>/dev/null || tail -n 100 "$LOG_FILE" 2>/dev/null
    else
        tail -n 100 "$LOG_FILE" 2>/dev/null || print_status "warning" "未找到日志"
    fi
}

# ==================== 配置管理 ====================

config_value() {
    local key=$1 default=${2:-}
    if [[ -f "$CONFIG_FILE" ]]; then
        local value
        value=$(grep -E "^${key}=" "$CONFIG_FILE" 2>/dev/null | tail -1 | cut -d'=' -f2-)
        if [[ -n "$value" ]]; then
            echo "$value"
            return
        fi
    fi
    echo "$default"
}

validate_port() {
    local port=$1
    [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 ))
}

check_port_usage() {
    local port=$1
    if command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | grep -q ":${port} " && return 0
    elif command -v netstat >/dev/null 2>&1; then
        netstat -ltn 2>/dev/null | grep -q ":${port} " && return 0
    fi
    return 1
}

create_config() {
    mkdir -p "$CONFIG_DIR"
    chmod 0700 "$CONFIG_DIR" 2>/dev/null || true
    if [[ -f "$CONFIG_FILE" ]]; then
        print_status "info" "配置文件已存在，保留现有配置: $CONFIG_FILE"
        chmod 0600 "$CONFIG_FILE" 2>/dev/null || true
        return 0
    fi

    local port host profile
    port="${PORT:-$DEFAULT_PORT}"
    host="0.0.0.0"
    profile="${RESOURCE_PROFILE:-standard}"
    if [[ "$DEPLOY_NON_INTERACTIVE" != "1" && -t 0 ]]; then
        local input
        read -r -p "监听端口 [${port}]: " input
        [[ -n "$input" ]] && port="$input"
        read -r -p "监听地址 [${host}]: " input
        [[ -n "$input" ]] && host="$input"
        read -r -p "资源模式 (standard/low-memory) [${profile}]: " input
        [[ -n "$input" ]] && profile="$input"
    fi
    if ! validate_port "$port"; then
        print_status "warning" "无效端口 $port，回退为 $DEFAULT_PORT"
        port=$DEFAULT_PORT
    fi

    cat > "$CONFIG_FILE" <<EOF
# CIAO-CORS 配置文件（systemd EnvironmentFile 格式）
# 修改后执行: systemctl restart ciao-cors
PORT=${port}
HOST=${host}
RESOURCE_PROFILE=${profile}

# 可选配置示例（取消注释生效）：
# API_KEY=change-me-admin-key
# PROXY_API_KEY=change-me-proxy-key
# RATE_LIMIT=2500
# RATE_LIMIT_WINDOW=60000
# CONCURRENT_LIMIT=10
# TOTAL_CONCURRENT_LIMIT=1000
# MAX_BODY_SIZE=10485760
# TOTAL_BODY_BUDGET_BYTES=67108864
# MAX_URL_LENGTH=2048
# TIMEOUT=30000
# BODY_IDLE_TIMEOUT=0
# ALLOWED_ORIGINS=https://app.example.com
# ALLOW_CREDENTIALS=false
# REQUIRE_HEADERS=true
# REQUIRE_HEADERS_EXEMPT_DOMAINS=api.example.com,translate.example.org
# ALLOWED_DOMAINS=
# BLOCKED_DOMAINS=
# BLOCKED_IPS=
# TRUSTED_PROXIES=
# ENABLE_KEYWORD_BLOCK=true
# BLOCKED_KEYWORDS=.m3u8,.ts,.m4s,.mpd,.acc,googlevideo.com,photocall.tv,liveradio.ie
# REMOVE_ORIGIN_HEADER=false
# ENABLE_CACHE=true
# MAX_CACHE_ENTRIES=1000
# MAX_CACHE_BYTES=33554432
# MAX_CACHE_ENTRY_BYTES=2097152
# CACHE_TTL=60000
# FORWARD_SET_COOKIE=false
# DROP_HEADERS=
# ENABLE_MANAGEMENT_API=true
# ENABLE_STATS=true
# ENABLE_LOGGING=true
# LOG_WEBHOOK=
EOF
    chmod 0600 "$CONFIG_FILE"
    print_status "success" "配置已生成: $CONFIG_FILE"
}

configure_firewall() {
    local port=${1:-$(config_value PORT 3000)}
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        if confirm_action "UFW 已启用，是否放行端口 ${port}/tcp？"; then
            ufw allow "${port}/tcp" >/dev/null 2>&1 && print_status "success" "已放行 UFW 端口 ${port}"
        fi
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        if confirm_action "firewalld 已启用，是否放行端口 ${port}/tcp？"; then
            firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null 2>&1
            firewall-cmd --reload >/dev/null 2>&1
            print_status "success" "已放行 firewalld 端口 ${port}"
        fi
    fi
}

edit_config_file() {
    if [[ -n "${EDITOR:-}" ]]; then
        "$EDITOR" "$CONFIG_FILE"
    elif command -v nano >/dev/null 2>&1; then
        nano "$CONFIG_FILE"
    else
        vi "$CONFIG_FILE"
    fi
}

modify_config() {
    if [[ ! -f "$CONFIG_FILE" ]]; then
        print_status "error" "配置文件不存在: $CONFIG_FILE"
        return $EXIT_CONFIG_ERROR
    fi
    echo "1) 修改端口"
    echo "2) 修改 API_KEY"
    echo "3) 修改限流配置"
    echo "4) 修改安全配置"
    echo "5) 切换统计开关"
    echo "6) 直接编辑配置文件"
    local choice
    read -r -p "请选择 [1-6]: " choice
    case $choice in
        1) modify_port ;;
        2) modify_api_key ;;
        3) modify_rate_limit ;;
        4) modify_security ;;
        5) modify_stats ;;
        6) edit_config_file ;;
        *) print_status "warning" "取消修改" ;;
    esac
    if confirm_action "是否立即重启服务使配置生效？"; then
        restart_service
    fi
}

set_config_key() {
    local key=$1 value=$2
    local escaped_value=$value
    escaped_value=${escaped_value//\\/\\\\}
    escaped_value=${escaped_value//&/\\&}
    escaped_value=${escaped_value//|/\\|}
    if grep -qE "^${key}=" "$CONFIG_FILE" 2>/dev/null; then
        sed -i "s|^${key}=.*|${key}=${escaped_value}|" "$CONFIG_FILE"
    else
        echo "${key}=${value}" >> "$CONFIG_FILE"
    fi
    chmod 0600 "$CONFIG_FILE" 2>/dev/null || true
}

modify_port() {
    local port
    read -r -p "新端口 [$(config_value PORT 3000)]: " port
    if ! validate_port "$port"; then
        print_status "error" "端口无效"
        return $EXIT_CONFIG_ERROR
    fi
    if check_port_usage "$port"; then
        print_status "warning" "端口 $port 当前已被占用"
    fi
    set_config_key PORT "$port"
    print_status "success" "端口已更新为 $port"
}

modify_api_key() {
    local key
    read -r -s -p "新 API_KEY（留空则清除）: " key
    echo
    set_config_key API_KEY "$key"
    print_status "success" "API_KEY 已更新"
}

modify_stats() {
    local current enabled label
    current=$(config_value ENABLE_STATS true)
    if [[ "$current" == "false" ]]; then
        enabled="true"; label="启用"
    else
        enabled="false"; label="禁用"
    fi
    set_config_key ENABLE_STATS "$enabled"
    print_status "success" "统计已${label}（ENABLE_STATS=${enabled}）"
}

modify_rate_limit() {
    local rate window
    read -r -p "每窗口请求上限 [$(config_value RATE_LIMIT 2500)]: " rate
    read -r -p "窗口毫秒 [$(config_value RATE_LIMIT_WINDOW 60000)]: " window
    [[ "$rate" =~ ^[0-9]+$ ]] && set_config_key RATE_LIMIT "$rate"
    [[ "$window" =~ ^[0-9]+$ ]] && set_config_key RATE_LIMIT_WINDOW "$window"
    print_status "success" "限流配置已更新"
}

modify_security() {
    local value
    read -r -p "ALLOWED_ORIGINS（逗号分隔，留空不改）: " value
    [[ -n "$value" ]] && set_config_key ALLOWED_ORIGINS "$value"
    read -r -p "ALLOWED_DOMAINS（留空不改）: " value
    [[ -n "$value" ]] && set_config_key ALLOWED_DOMAINS "$value"
    read -r -p "BLOCKED_DOMAINS（留空不改）: " value
    [[ -n "$value" ]] && set_config_key BLOCKED_DOMAINS "$value"
    read -r -p "REQUIRE_HEADERS_EXEMPT_DOMAINS（留空不改）: " value
    [[ -n "$value" ]] && set_config_key REQUIRE_HEADERS_EXEMPT_DOMAINS "$value"
    print_status "success" "安全配置已更新"
}

show_config() {
    if [[ -f "$CONFIG_FILE" ]]; then
        sed -E 's/^(API_KEY|PROXY_API_KEY|LOG_WEBHOOK)=.*/\1=***/' "$CONFIG_FILE"
    else
        print_status "warning" "配置文件不存在"
    fi
}

backup_config() {
    if [[ -f "$CONFIG_FILE" ]]; then
        mkdir -p "$BACKUP_DIR"
        local target="${BACKUP_DIR}/config.env.$(date +%Y%m%d%H%M%S)"
        install -m 0600 "$CONFIG_FILE" "$target"
        print_status "success" "配置已备份: $target"
    else
        print_status "error" "配置文件不存在"
        return $EXIT_CONFIG_ERROR
    fi
}

# ==================== 运维 / 诊断 ====================

health_check() {
    local port host probe_host probe_display expected response
    port=$(config_value PORT 3000)
    host=$(config_value HOST 0.0.0.0)
    probe_host="127.0.0.1"
    [[ "$host" != "0.0.0.0" && "$host" != "::" && -n "$host" ]] && probe_host="$host"
    probe_host="${probe_host#[}"
    probe_host="${probe_host%]}"
    if [[ "$probe_host" == *:* ]]; then
        probe_display="[${probe_host}]"
    else
        probe_display="$probe_host"
    fi
    if [[ -x "$BINARY_PATH" ]]; then
        PORT="$port" HOST="$host" "$BINARY_PATH" healthcheck || return 1
        # 额外核对 /health 返回的版本，避免旧进程占用端口导致假阳性。
        expected=$("$BINARY_PATH" --version 2>/dev/null | awk '{print $2}')
        response=$(curl -fsS --max-time 3 "http://${probe_display}:${port}/health" 2>/dev/null) || return 1
        [[ -z "$expected" || "$response" == *"\"version\":\"${expected}\""* ]]
        return $?
    fi
    curl -fsS --max-time 3 "http://${probe_display}:${port}/health" >/dev/null
}

api_request() {
    local port=$1 key=$2 path=$3
    shift 3
    local -a args=(-fsS)
    if [[ -n "$key" ]]; then
        args+=(-H "Authorization: Bearer ${key}")
    fi
    args+=("$@")
    curl "${args[@]}" "http://127.0.0.1:${port}${path}"
}

reset_stats() {
    local port key
    port=$(config_value PORT 3000)
    key=$(config_value API_KEY "")
    if api_request "$port" "$key" "/_api/reset-stats" -X POST --max-time 5; then
        echo
        print_status "success" "统计已重置"
    else
        print_status "error" "重置统计失败"
        return $EXIT_SERVICE_ERROR
    fi
}

test_stats_function() {
    local port key
    port=$(config_value PORT 3000)
    key=$(config_value API_KEY "")
    local response
    if response=$(api_request "$port" "$key" "/_api/stats" --max-time 5); then
        echo "$response" | head -c 800
        echo
        print_status "success" "统计接口响应正常"
    else
        print_status "error" "统计接口不可用"
        return $EXIT_SERVICE_ERROR
    fi
}

performance_monitor() {
    local port key interval=${1:-2}
    port=$(config_value PORT 3000)
    key=$(config_value API_KEY "")
    print_status "info" "按 Ctrl+C 退出监控"
    while true; do
        if response=$(api_request "$port" "$key" "/_api/stats" --max-time 3 2>/dev/null); then
            echo "[$(date '+%H:%M:%S')] $(echo "$response" | tr -d '\n' | grep -oE '"(totalRequests|concurrency|cache)":\{?[^}]*\}?' | head -4)"
        else
            echo "[$(date '+%H:%M:%S')] 服务不可用"
        fi
        sleep "$interval"
    done
}

service_diagnosis() {
    print_separator
    print_status "info" "服务诊断"
    print_separator
    echo "系统版本: $(uname -a)"
    echo "服务版本: $(get_current_service_version)"
    echo "systemd 状态:"
    systemctl is-active "$SERVICE_NAME" 2>/dev/null || echo "inactive"
    echo "监听端口: $(config_value PORT 3000)"
    echo "健康检查: $(health_check >/dev/null 2>&1 && echo healthy || echo unhealthy)"
    echo "配置权限: $(stat -c '%a %U:%G' "$CONFIG_FILE" 2>/dev/null || echo missing)"
    echo "二进制权限: $(stat -c '%a %U:%G' "$BINARY_PATH" 2>/dev/null || echo missing)"
    echo "服务单元:"
    systemctl cat "$SERVICE_NAME" --no-pager 2>/dev/null | head -30 || true
    echo "最近日志:"
    view_logs | tail -20
}

optimize_system() {
    print_status "info" "系统优化建议："
    echo "  - systemd 单元已配置 LimitNOFILE=65535 与基础沙箱限制"
    echo "  - 低内存主机建议在 /etc/ciao-cors/config.env 设置 RESOURCE_PROFILE=low-memory"
    echo "  - 建议仅开放代理端口，避免暴露不必要服务"
    if [[ "$(config_value RESOURCE_PROFILE standard)" != "low-memory" ]]; then
        if confirm_action "是否切换为 low-memory 预设？"; then
            set_config_key RESOURCE_PROFILE "low-memory"
            restart_service
        fi
    fi
}

# ==================== 更新与回滚 ====================

backup_current_binary() {
    mkdir -p "$BACKUP_DIR"
    if [[ -x "$BINARY_PATH" ]]; then
        CURRENT_UPDATE_BACKUP="${BACKUP_DIR}/ciao-cors-$(get_current_service_version)-$(date +%Y%m%d%H%M%S)"
        cp -a "$BINARY_PATH" "$CURRENT_UPDATE_BACKUP"
        return 0
    fi
    CURRENT_UPDATE_BACKUP=""
    return 1
}

restore_current_binary() {
    if [[ -n "$CURRENT_UPDATE_BACKUP" && -f "$CURRENT_UPDATE_BACKUP" ]]; then
        install -m 0755 "$CURRENT_UPDATE_BACKUP" "$BINARY_PATH"
        return 0
    fi
    return 1
}

update_service() {
    local new_version="${1:-}" staging tmpdir was_legacy=0
    mkdir -p "$BACKUP_DIR" "$INSTALL_DIR"
    tmpdir=$(mktemp -d)
    staging="${tmpdir}/ciao-cors.new"

    if detect_legacy_deno_deployment; then
        print_status "warning" "检测到旧版 Deno/TypeScript 部署；将升级为 Rust 原生二进制。"
        print_status "info" "现有 /etc/ciao-cors/config.env 与环境变量将被保留，旧 systemd 单元与源码会备份。"
        if ! confirm_action "是否继续迁移升级？"; then
            rm -rf "$tmpdir"
            return 0
        fi
        was_legacy=1
        backup_legacy_files
    fi

    if ! download_release_binary "$staging"; then
        print_status "warning" "Release 产物不可用，尝试从源码构建"
        if ! build_from_source_binary "$staging"; then
            rm -rf "$tmpdir"
            print_status "error" "无法获取新版本二进制"
            return $EXIT_NETWORK_ERROR
        fi
    fi

    if [[ -n "$new_version" ]] && ! "$staging" --version | grep -q "$new_version"; then
        print_status "warning" "下载的二进制版本与目标 $new_version 不一致: $("$staging" --version)"
    fi

    local had_previous=0
    if backup_current_binary; then
        had_previous=1
    fi

    stop_service >/dev/null 2>&1 || true
    if ! install -m 0755 "$staging" "$BINARY_PATH"; then
        print_status "error" "替换二进制失败"
        [[ $had_previous -eq 1 ]] && restore_current_binary
        start_service >/dev/null 2>&1 || true
        rm -rf "$tmpdir"
        return $EXIT_GENERAL_ERROR
    fi
    if ! create_systemd_service >/dev/null 2>&1; then
        print_status "error" "更新 systemd 服务配置失败"
        stop_service >/dev/null 2>&1 || true
        [[ $had_previous -eq 1 ]] && restore_current_binary
        if [[ -n "$LAST_SERVICE_BACKUP" && -f "$LAST_SERVICE_BACKUP" ]]; then
            cp "$LAST_SERVICE_BACKUP" "$SYSTEMD_SERVICE_FILE"
            chmod 0644 "$SYSTEMD_SERVICE_FILE" 2>/dev/null || true
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        if [[ $had_previous -eq 1 || -n "$LAST_SERVICE_BACKUP" ]]; then
            start_service >/dev/null 2>&1 || true
        fi
        rm -rf "$tmpdir"
        return $EXIT_SERVICE_ERROR
    fi
    if ! start_service; then
        print_status "error" "新版本启动失败，回滚到旧版本..."
        if [[ $had_previous -eq 1 ]]; then
            stop_service >/dev/null 2>&1 || true
            restore_current_binary
            if [[ -n "$LAST_SERVICE_BACKUP" && -f "$LAST_SERVICE_BACKUP" ]]; then
                cp "$LAST_SERVICE_BACKUP" "$SYSTEMD_SERVICE_FILE"
                chmod 0644 "$SYSTEMD_SERVICE_FILE" 2>/dev/null || true
                systemctl daemon-reload >/dev/null 2>&1 || true
            fi
            start_service || print_status "error" "旧版本启动也失败，请检查日志"
        elif [[ -n "$LAST_SERVICE_BACKUP" && -f "$LAST_SERVICE_BACKUP" ]]; then
            stop_service >/dev/null 2>&1 || true
            rm -f "$BINARY_PATH"
            cp "$LAST_SERVICE_BACKUP" "$SYSTEMD_SERVICE_FILE"
            chmod 0644 "$SYSTEMD_SERVICE_FILE" 2>/dev/null || true
            systemctl daemon-reload >/dev/null 2>&1 || true
            start_service || print_status "error" "旧版服务恢复启动失败，请检查日志"
        fi
        rm -rf "$tmpdir"
        return $EXIT_SERVICE_ERROR
    fi
    if [[ $was_legacy -eq 1 ]]; then
        remove_legacy_files
    fi
    rm -rf "$tmpdir"
    print_status "success" "更新完成，当前版本: $(get_current_service_version)（获取方式: ${DOWNLOAD_METHOD:-release}）"
    return 0
}

check_service_update() {
    local current remote
    current=$(get_current_service_version)
    remote=$(get_remote_service_version)
    echo "当前版本: $current"
    echo "远端版本: $remote"
    if [[ "$current" != "$remote" && "$remote" != "unknown" ]]; then
        print_status "info" "检测到新版本 $remote"
    else
        print_status "success" "当前已是最新或无法比较"
    fi
}

check_script_update() {
    print_status "info" "当前部署脚本版本: $SCRIPT_VERSION"
    echo "如需更新脚本，请从仓库重新获取: ${GITHUB_REPO}"
}

uninstall_service() {
    print_status "warning" "即将卸载 CIAO-CORS 服务"
    if ! confirm_action "确认卸载 systemd 服务与二进制？(配置文件与备份默认保留)"; then
        return 0
    fi
    stop_service >/dev/null 2>&1 || true
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$SYSTEMD_SERVICE_FILE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f "$BINARY_PATH"
    rmdir "$INSTALL_DIR" 2>/dev/null || true
    print_status "success" "服务与二进制已卸载"
    print_status "info" "配置文件保留于: $CONFIG_FILE"
    print_status "info" "备份保留于: $BACKUP_DIR"
    local purge_config=0
    if [[ "${DEPLOY_PURGE_CONFIG:-0}" == "1" ]]; then
        purge_config=1
    elif [[ "$DEPLOY_NON_INTERACTIVE" != "1" ]] && confirm_action "是否同时删除配置文件与备份目录？此操作不可恢复"; then
        purge_config=1
    fi
    if [[ $purge_config -eq 1 ]]; then
        rm -rf "$CONFIG_DIR" "$BACKUP_DIR"
        print_status "success" "配置与备份已删除"
    else
        print_status "info" "配置与备份已保留（非交互模式不自动删除；如需清除请设置 DEPLOY_PURGE_CONFIG=1）"
    fi
}

# ==================== 安装 ====================

install_service() {
    check_requirements || {
        print_status "error" "系统要求检查未通过"
        return $EXIT_GENERAL_ERROR
    }
    local was_legacy=0
    if detect_legacy_deno_deployment; then
        print_status "warning" "检测到旧版 Deno 部署；安装将备份旧 systemd 单元/源码并改用 Rust 原生二进制，现有配置/凭据保留。"
        if ! confirm_action "是否继续迁移安装？"; then
            return 0
        fi
        was_legacy=1
        backup_legacy_files
    fi
    if ! download_project "$BINARY_PATH"; then
        print_status "error" "无法获取 CIAO-CORS 二进制"
        return $EXIT_NETWORK_ERROR
    fi
    create_config
    local port
    port=$(config_value PORT 3000)
    if check_port_usage "$port"; then
        print_status "warning" "端口 $port 已被其他进程占用，请检查"
    fi
    configure_firewall "$port"
    if [[ $was_legacy -eq 1 ]]; then
        # 迁移前停止旧 Deno 服务，避免旧进程占用端口让健康检查误判。
        stop_service >/dev/null 2>&1 || true
    fi
    create_systemd_service
    if ! start_service; then
        if [[ $was_legacy -eq 1 ]]; then
            print_status "error" "新版本启动失败，恢复旧版服务配置..."
            stop_service >/dev/null 2>&1 || true
            rm -f "$BINARY_PATH"
            if [[ -n "$LAST_SERVICE_BACKUP" && -f "$LAST_SERVICE_BACKUP" ]]; then
                cp "$LAST_SERVICE_BACKUP" "$SYSTEMD_SERVICE_FILE"
                chmod 0644 "$SYSTEMD_SERVICE_FILE" 2>/dev/null || true
                systemctl daemon-reload >/dev/null 2>&1 || true
                start_service >/dev/null 2>&1 || print_status "error" "旧版服务恢复启动失败，请检查日志"
            fi
        fi
        return $EXIT_SERVICE_ERROR
    fi
    if [[ $was_legacy -eq 1 ]]; then
        remove_legacy_files
    fi
    show_service_info
}

# ==================== 菜单 ====================

show_main_menu() {
    clear 2>/dev/null || true
    print_separator
    echo -e "${CYAN}         CIAO-CORS Rust 原生服务管理${NC}"
    print_separator
    if [[ -f "$SYSTEMD_SERVICE_FILE" ]]; then
        echo "  1) 启动服务          2) 停止服务          3) 重启服务"
        echo "  4) 查看状态          5) 查看日志          6) 修改配置"
        echo "  7) 查看配置          8) 备份配置          9) 健康检查"
        echo " 10) 服务诊断         11) 性能监控         12) 测试统计接口"
        echo " 13) 更新服务         14) 系统优化         15) 检查更新"
        echo " 16) 卸载服务          0) 退出"
    else
        echo "  1) 安装 CIAO-CORS 服务"
        echo "  2) 检查系统要求"
        echo "  3) 检测旧版 Deno 部署"
        echo "  0) 退出"
    fi
    print_separator
}

show_install_menu() {
    install_service
}

handle_user_input() {
    local choice=$1
    if [[ -f "$SYSTEMD_SERVICE_FILE" ]]; then
        case $choice in
            1) start_service ;;
            2) stop_service ;;
            3) restart_service ;;
            4) service_status ;;
            5) view_logs ;;
            6) modify_config ;;
            7) show_config ;;
            8) backup_config ;;
            9) health_check && print_status "success" "健康检查通过" || print_status "error" "健康检查失败" ;;
            10) service_diagnosis ;;
            11) performance_monitor ;;
            12) test_stats_function ;;
            13) update_service ;;
            14) optimize_system ;;
            15) check_service_update ;;
            16) uninstall_service ;;
            0) print_status "info" "再见! 👋"; exit $EXIT_SUCCESS ;;
            *) print_status "error" "无效选择"; sleep 1 ;;
        esac
    else
        case $choice in
            1) show_install_menu ;;
            2) check_requirements ;;
            3) if detect_legacy_deno_deployment; then
                   print_status "warning" "检测到旧版 Deno 部署，安装时将自动备份旧文件并改用 Rust 原生二进制。"
               else
                   print_status "info" "未检测到旧版 Deno 部署。"
               fi ;;
            0) print_status "info" "再见! 👋"; exit 0 ;;
            *) print_status "error" "无效选择"; sleep 1 ;;
        esac
    fi
}

cleanup() {
    local exit_code=$?
    [[ -f "$LOCK_FILE" ]] && rm -f "$LOCK_FILE"
    if [[ $exit_code -ne 0 ]]; then
        print_status "error" "脚本异常退出 (退出码: $exit_code)"
    fi
    exit $exit_code
}

handle_signal() {
    local signal=$1
    print_status "warning" "收到信号: $signal"
    cleanup
}

main() {
    local command="${1:-}"
    if [[ -n "$command" ]]; then
        check_root
        case $command in
            install) install_service ;;
            update) update_service ;;
            start) start_service ;;
            stop) stop_service ;;
            restart) restart_service ;;
            status) service_status ;;
            logs) view_logs ;;
            health|healthcheck) health_check && print_status "success" "健康检查通过" || exit $EXIT_SERVICE_ERROR ;;
            config) show_config ;;
            diagnose) service_diagnosis ;;
            uninstall) uninstall_service ;;
            version) echo "deploy.sh $SCRIPT_VERSION"; get_current_service_version ;;
            *) echo "用法: $0 [install|update|start|stop|restart|status|logs|health|config|diagnose|uninstall|version]"; exit $EXIT_GENERAL_ERROR ;;
        esac
        return $?
    fi

    set -eE
    trap 'cleanup' EXIT
    trap 'handle_signal SIGINT' INT
    trap 'handle_signal SIGTERM' TERM
    check_root
    create_lock
    print_status "info" "CIAO-CORS 部署脚本 v$SCRIPT_VERSION 启动"

    while true; do
        set +e
        show_main_menu
        echo
        local choice=""
        read -t 300 -p "请选择操作: " choice 2>/dev/null || {
            echo
            print_status "warning" "输入超时，退出脚本"
            break
        }
        echo
        if [[ -z "$choice" || ! "$choice" =~ ^[0-9]+$ ]]; then
            print_status "error" "无效输入，请输入数字"
            sleep 1
            continue
        fi
        handle_user_input "$choice"
        local result=$?
        if [[ "$choice" != "0" ]]; then
            echo
            read -r -p "操作完成，按回车键返回主菜单..." _ || true
        fi
        [[ "$choice" == "0" ]] && break
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
