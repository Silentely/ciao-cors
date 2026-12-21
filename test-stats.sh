#!/bin/bash

# CIAO-CORS 统计功能测试脚本（面向已安装的运行中服务）
# 可选环境变量:
#   CONFIG_FILE  服务配置路径（默认 /etc/ciao-cors/config.env）
#   TEST_TARGET  可选的代理测试目标主机/路径（如 your-allowed.example/path），不提供时只检查统计接口

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

CONFIG_FILE="${CONFIG_FILE:-/etc/ciao-cors/config.env}"
TEST_TARGET="${TEST_TARGET:-}"
SERVICE_NAME="ciao-cors"

print_status() {
    local type=$1 message=$2
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    case $type in
        "info")    echo -e "${BLUE}[INFO]${NC} [$timestamp] $message" ;;
        "success") echo -e "${GREEN}[SUCCESS]${NC} [$timestamp] $message" ;;
        "warning") echo -e "${YELLOW}[WARNING]${NC} [$timestamp] $message" ;;
        "error")   echo -e "${RED}[ERROR]${NC} [$timestamp] $message" ;;
    esac
}

print_separator() {
    echo -e "${BLUE}=====================================================${NC}"
}

config_value() {
    local key=$1 default=${2:-}
    local value=""
    [[ -f "$CONFIG_FILE" ]] && value=$(grep -E "^${key}=" "$CONFIG_FILE" 2>/dev/null | tail -1 | cut -d'=' -f2-)
    echo "${value:-$default}"
}

json_number() {
    local json=$1 key=$2
    if command -v python3 &>/dev/null; then
        printf '%s' "$json" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('stats',{}).get('$key',0))" 2>/dev/null || echo 0
    elif command -v jq &>/dev/null; then
        printf '%s' "$json" | jq -r ".stats.$key // 0" 2>/dev/null || echo 0
    else
        echo 0
    fi
}

api_get() {
    local url=$1 key=$2
    if [[ -n "$key" ]]; then
        curl -fsS -H "Authorization: Bearer ${key}" --connect-timeout 5 --max-time 10 "$url" 2>/dev/null
    else
        curl -fsS --connect-timeout 5 --max-time 10 "$url" 2>/dev/null
    fi
}

main() {
    print_separator
    echo -e "${BLUE}CIAO-CORS 统计功能测试工具 (Rust 原生)${NC}"
    print_separator

    if [[ ! -f "$CONFIG_FILE" ]]; then
        print_status "error" "配置文件不存在: $CONFIG_FILE"
        print_status "info" "请先运行 deploy.sh 安装服务"
        exit 1
    fi

    local port api_key proxy_key enable_stats
    port=$(config_value PORT 3000)
    api_key=$(config_value API_KEY "")
    proxy_key=$(config_value PROXY_API_KEY "")
    enable_stats=$(config_value ENABLE_STATS true)

    print_status "info" "当前配置: 端口=$port, API_KEY=$([[ -n "$api_key" ]] && echo 已设置 || echo 未设置), ENABLE_STATS=$enable_stats"
    if [[ "$enable_stats" == "false" ]]; then
        print_status "error" "统计功能未启用 (ENABLE_STATS=false)"
        exit 1
    fi

    if command -v systemctl &>/dev/null && ! systemctl is-active --quiet "$SERVICE_NAME"; then
        print_status "error" "CIAO-CORS 服务未运行"
        exit 1
    fi

    local stats_url="http://127.0.0.1:${port}/_api/stats"

    local initial_stats initial_requests=0
    if initial_stats=$(api_get "$stats_url" "$api_key"); then
        initial_requests=$(json_number "$initial_stats" totalRequests)
        print_status "success" "初始请求数: $initial_requests"
    else
        print_status "error" "无法获取统计数据（检查 API_KEY/服务状态/端口）"
        exit 1
    fi

    if [[ -n "$TEST_TARGET" ]]; then
        print_status "info" "发送测试代理请求: $TEST_TARGET"
        local code
        local -a proxy_request_args=(
            -s -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 20
            -H "X-Requested-With: XMLHttpRequest"
        )
        [[ -n "$proxy_key" ]] && proxy_request_args+=(-H "X-Proxy-Key: ${proxy_key}")
        code=$(curl "${proxy_request_args[@]}" "http://127.0.0.1:${port}/${TEST_TARGET}" 2>/dev/null || echo "000")
        if [[ "$code" == "200" ]]; then
            print_status "success" "代理请求成功 (HTTP 200)"
        else
            print_status "warning" "代理请求返回 HTTP $code（仍会检查统计变化）"
        fi
    else
        print_status "info" "未设置 TEST_TARGET，跳过代理请求；仅展示当前真实统计快照。"
        print_status "info" "示例: TEST_TARGET=your-allowed.example/path $0"
    fi

    local final_stats
    if ! final_stats=$(api_get "$stats_url" "$api_key"); then
        print_status "error" "无法获取更新后的统计数据"
        exit 1
    fi

    print_separator
    print_status "success" "统计数据获取成功"
    if command -v jq &>/dev/null || command -v python3 &>/dev/null; then
        local final_requests successful_requests failed_requests avg_response_time
        final_requests=$(json_number "$final_stats" totalRequests)
        successful_requests=$(json_number "$final_stats" successfulRequests)
        failed_requests=$(json_number "$final_stats" failedRequests)
        avg_response_time=$(json_number "$final_stats" averageResponseTime)
        echo "  总请求数: $final_requests (增加: $((final_requests - initial_requests)))"
        echo "  成功请求数: $successful_requests"
        echo "  失败请求数: $failed_requests"
        echo "  平均响应时间: ${avg_response_time}ms"
    else
        echo "  （未安装 jq/python3，原始响应:）"
        echo "$final_stats"
    fi

    if [[ -n "$TEST_TARGET" ]]; then
        local after_requests
        after_requests=$(json_number "$final_stats" totalRequests)
        if (( after_requests > initial_requests )); then
            print_status "success" "统计随代理请求实时增长"
        else
            print_status "error" "统计未增长，请检查请求是否到达代理或统计配置"
            exit 1
        fi
    fi
    print_separator
    print_status "info" "提示: 重置统计使用 POST http://127.0.0.1:${port}/_api/reset-stats"
    print_status "info" "测试完成"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
