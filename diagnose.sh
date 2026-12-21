#!/bin/bash

# CIAO-CORS 服务诊断脚本（Rust 原生版本）
# 用于快速诊断和修复常见问题

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SERVICE_NAME="ciao-cors"
CONFIG_FILE="${CONFIG_FILE:-/etc/ciao-cors/config.env}"
LOG_FILE="${LOG_FILE:-/var/log/ciao-cors.log}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ciao-cors}"
BINARY_PATH="${BINARY_PATH:-${INSTALL_DIR}/ciao-cors}"

print_status() {
    local type=$1 message=$2
    case $type in
        "info")    echo -e "${BLUE}[INFO]${NC} $message" ;;
        "success") echo -e "${GREEN}[SUCCESS]${NC} $message" ;;
        "warning") echo -e "${YELLOW}[WARNING]${NC} $message" ;;
        "error")   echo -e "${RED}[ERROR]${NC} $message" ;;
    esac
}

print_separator() {
    echo -e "${BLUE}================================================${NC}"
}

config_value() {
    local key=$1 default=${2:-}
    local value=""
    [[ -f "$CONFIG_FILE" ]] && value=$(grep -E "^${key}=" "$CONFIG_FILE" 2>/dev/null | tail -1 | cut -d'=' -f2-)
    echo "${value:-$default}"
}

check_system() {
    print_separator
    print_status "info" "系统状态检查"
    print_separator
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        source /etc/os-release
        print_status "info" "操作系统: ${NAME:-unknown} ${VERSION_ID:-}"
    fi
    echo "  CPU: $(nproc 2>/dev/null || echo unknown) 核心"
    echo "  内存: $(free -h 2>/dev/null | awk '/^Mem:/{print $2}' || echo unknown)"
    echo "  磁盘: $(df -h / 2>/dev/null | awk 'NR==2{print $4}' || echo unknown) 可用"
    echo "  架构: $(uname -m)"
    print_status "info" "关键工具:"
    for tool in systemctl curl ss sha256sum; do
        if command -v "$tool" &>/dev/null; then
            echo "  ✓ $tool"
        else
            echo "  ✗ $tool (缺失)"
        fi
    done
}

check_service() {
    print_separator
    print_status "info" "服务状态检查"
    print_separator
    if ! command -v systemctl &>/dev/null; then
        print_status "error" "systemctl 不可用"
        return 1
    fi
    if ! systemctl list-unit-files 2>/dev/null | grep -q "^${SERVICE_NAME}.service"; then
        print_status "error" "服务未安装"
        return 1
    fi
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        print_status "success" "服务正在运行"
    else
        print_status "error" "服务未运行"
        systemctl status "$SERVICE_NAME" --no-pager -l 2>/dev/null || true
        return 1
    fi
    echo "  启动时间: $(systemctl show "$SERVICE_NAME" --property=ActiveEnterTimestamp --value 2>/dev/null || echo unknown)"
    if [[ -x "$BINARY_PATH" ]]; then
        echo "  二进制版本: $("$BINARY_PATH" --version 2>/dev/null || echo unknown)"
    elif [[ -f "${INSTALL_DIR}/server.ts" ]]; then
        print_status "warning" "检测到旧版 Deno 文件，建议运行 deploy.sh 迁移到 Rust 原生版本"
    fi
    return 0
}

check_config() {
    print_separator
    print_status "info" "配置检查"
    print_separator
    if [[ ! -f "$CONFIG_FILE" ]]; then
        print_status "error" "配置文件不存在: $CONFIG_FILE"
        return 1
    fi
    print_status "success" "配置文件存在"
    local port api_key stats profile
    port=$(config_value PORT 3000)
    api_key=$(config_value API_KEY "")
    stats=$(config_value ENABLE_STATS true)
    profile=$(config_value RESOURCE_PROFILE standard)
    echo "  端口: $port"
    echo "  API_KEY: $([[ -n "$api_key" ]] && echo 已设置 || echo 未设置)"
    echo "  统计功能: $stats"
    echo "  资源模式: $profile"
    if [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 )); then
        print_status "success" "端口配置有效"
    else
        print_status "error" "端口配置无效: $port"
        return 1
    fi
    return 0
}

check_network() {
    print_separator
    print_status "info" "网络检查"
    print_separator
    local port host
    port=$(config_value PORT 3000)
    host=$(config_value HOST 0.0.0.0)
    local listening=false
    if command -v ss &>/dev/null && ss -tuln 2>/dev/null | grep -q ":${port} "; then
        listening=true
        print_status "success" "端口 $port 正在监听"
        ss -tuln | grep ":${port}"
    elif command -v netstat &>/dev/null && netstat -tuln 2>/dev/null | grep -q ":${port} "; then
        listening=true
        print_status "success" "端口 $port 正在监听"
    fi
    if [[ "$listening" != "true" ]]; then
        print_status "error" "端口 $port 未监听"
        return 1
    fi
    if [[ -x "$BINARY_PATH" ]] && HOST="$host" PORT="$port" "$BINARY_PATH" healthcheck; then
        print_status "success" "健康检查通过"
        return 0
    fi
    local response
    response=$(curl -s -w "%{http_code}" -o /dev/null --connect-timeout 5 "http://127.0.0.1:${port}/health" 2>/dev/null || true)
    if [[ "$response" == "200" ]]; then
        print_status "success" "API 响应正常"
        return 0
    fi
    print_status "error" "API 响应异常 (HTTP: ${response:-无响应})"
    return 1
}

check_logs() {
    print_separator
    print_status "info" "日志检查"
    print_separator
    if command -v journalctl &>/dev/null; then
        journalctl -u "$SERVICE_NAME" -n 20 --no-pager 2>/dev/null | tail -20
    elif [[ -f "$LOG_FILE" ]]; then
        tail -20 "$LOG_FILE"
    else
        print_status "warning" "未找到服务日志"
    fi
}

auto_fix() {
    print_separator
    print_status "info" "尝试自动修复（重启服务）"
    print_separator
    if systemctl restart "$SERVICE_NAME"; then
        sleep 2
        if systemctl is-active --quiet "$SERVICE_NAME"; then
            print_status "success" "服务重启后运行正常"
            return 0
        fi
    fi
    print_status "error" "服务重启失败或仍未运行"
    return 1
}

main() {
    echo -e "${BLUE}CIAO-CORS 服务诊断工具${NC}"
    print_separator
    local issues=0
    check_system
    check_service || issues=$((issues + 1))
    check_config || issues=$((issues + 1))
    check_network || issues=$((issues + 1))
    check_logs
    print_separator
    if [[ $issues -eq 0 ]]; then
        print_status "success" "所有检查通过，服务运行正常"
    else
        print_status "warning" "发现 $issues 个问题"
        if [[ "${DEPLOY_NON_INTERACTIVE:-0}" != "1" && -t 0 ]]; then
            read -r -p "是否尝试自动修复? (y/N): " auto_fix_choice
            [[ "$auto_fix_choice" =~ ^[Yy]$ ]] && auto_fix
        fi
    fi
    print_status "info" "诊断完成"
    return $((issues > 0 ? 1 : 0))
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        print_status "error" "此脚本需要 root 权限运行，请使用 sudo"
        exit 1
    fi
    main "$@"
fi
