#!/bin/bash

# CIAO-CORS 安全配置检查脚本（Rust 原生版本）
# 用于验证服务的安全配置和检测潜在的安全问题

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SERVICE_NAME="ciao-cors"
CONFIG_FILE="${CONFIG_FILE:-/etc/ciao-cors/config.env}"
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

check_config_security() {
    print_separator
    print_status "info" "检查配置文件安全性"
    print_separator

    if [[ ! -f "$CONFIG_FILE" ]]; then
        print_status "error" "配置文件不存在: $CONFIG_FILE"
        return 1
    fi

    local issues=0
    local file_perms file_owner
    file_perms=$(stat -c "%a" "$CONFIG_FILE" 2>/dev/null)
    file_owner=$(stat -c "%U:%G" "$CONFIG_FILE" 2>/dev/null)
    if [[ "$file_perms" == "600" ]]; then
        print_status "success" "配置文件权限正确 (600)"
    elif [[ "$file_perms" == "640" || "$file_perms" == "644" ]]; then
        print_status "warning" "配置文件权限过于宽松 ($file_perms)，建议设置为 600"
        issues=$((issues + 1))
    else
        print_status "error" "配置文件权限不安全 ($file_perms)，必须设置为 600"
        issues=$((issues + 1))
    fi

    if [[ "$file_owner" == "root:root" ]]; then
        print_status "success" "配置文件所有者正确 (root:root)"
    else
        print_status "warning" "配置文件所有者不是 root:root ($file_owner)"
    fi

    local api_key weak_keys
    api_key=$(config_value API_KEY "")
    if [[ -n "$api_key" ]]; then
        if [[ ${#api_key} -ge 32 ]]; then
            print_status "success" "API_KEY 长度充足 (${#api_key} 字符)"
        elif [[ ${#api_key} -ge 16 ]]; then
            print_status "warning" "API_KEY 长度一般 (${#api_key} 字符)，建议使用 32 字符以上随机值"
        else
            print_status "error" "API_KEY 过短 (${#api_key} 字符)，存在安全风险"
            issues=$((issues + 1))
        fi
        local complexity_score=0
        [[ "$api_key" =~ [A-Z] ]] && complexity_score=$((complexity_score + 1))
        [[ "$api_key" =~ [a-z] ]] && complexity_score=$((complexity_score + 1))
        [[ "$api_key" =~ [0-9] ]] && complexity_score=$((complexity_score + 1))
        [[ "$api_key" =~ [^A-Za-z0-9] ]] && complexity_score=$((complexity_score + 1))
        if [[ $complexity_score -ge 3 ]]; then
            print_status "success" "API_KEY 复杂度良好"
        else
            print_status "warning" "API_KEY 复杂度一般，建议包含大小写字母、数字和特殊字符"
        fi
        weak_keys=("pass""word" "123456" "admin" "test" "demo" "secret" "key")
        for weak_key in "${weak_keys[@]}"; do
            if [[ "${api_key,,}" == *"$weak_key"* ]]; then
                print_status "error" "API_KEY 包含常见弱密码模式"
                issues=$((issues + 1))
                break
            fi
        done
    else
        print_status "error" "未设置 API_KEY，管理 API 公开可访问，存在严重安全风险"
        issues=$((issues + 1))
    fi

    local rate_limit concurrent_limit total_concurrent_limit body_budget
    rate_limit=$(config_value RATE_LIMIT 2500)
    concurrent_limit=$(config_value CONCURRENT_LIMIT 10)
    total_concurrent_limit=$(config_value TOTAL_CONCURRENT_LIMIT 1000)
    body_budget=$(config_value TOTAL_BODY_BUDGET_BYTES 67108864)

    if [[ "$rate_limit" =~ ^[0-9]+$ ]] && (( rate_limit > 0 )); then
        if (( rate_limit <= 5000 )); then
            print_status "success" "请求频率限制合理 ($rate_limit)"
        else
            print_status "warning" "请求频率限制较高 ($rate_limit)"
        fi
    else
        print_status "warning" "RATE_LIMIT 为 0（未启用频率限制）"
    fi
    if [[ "$concurrent_limit" =~ ^[0-9]+$ ]] && (( concurrent_limit > 0 )); then
        if (( concurrent_limit <= 100 )); then
            print_status "success" "单 IP 并发限制合理 ($concurrent_limit)"
        else
            print_status "warning" "单 IP 并发限制较高 ($concurrent_limit)"
        fi
    else
        print_status "warning" "CONCURRENT_LIMIT 为 0（未启用单 IP 并发限制）"
    fi
    if [[ "$total_concurrent_limit" =~ ^[0-9]+$ ]] && (( total_concurrent_limit > 0 )); then
        print_status "success" "总并发限制: $total_concurrent_limit"
    else
        print_status "warning" "TOTAL_CONCURRENT_LIMIT 为 0（未启用总并发限制）"
    fi
    if [[ "$body_budget" =~ ^[0-9]+$ ]]; then
        if (( body_budget == 0 )); then
            print_status "warning" "TOTAL_BODY_BUDGET_BYTES=0（不做全局请求体内存预算限制）"
        else
            print_status "success" "全局请求体预算: $body_budget 字节"
        fi
    fi

    local access_control_count=0
    for key in BLOCKED_IPS ALLOWED_DOMAINS BLOCKED_DOMAINS ALLOWED_ORIGINS; do
        [[ -n "$(config_value "$key" "")" ]] && access_control_count=$((access_control_count + 1))
    done
    if [[ $access_control_count -eq 0 ]]; then
        print_status "warning" "未配置任何访问控制，建议设置域名白名单或来源限制"
    elif [[ $access_control_count -ge 2 ]]; then
        print_status "success" "已配置多层访问控制"
    else
        print_status "info" "已配置基础访问控制"
    fi
    return $issues
}

check_service_security() {
    print_separator
    print_status "info" "检查服务安全性"
    print_separator
    if command -v systemctl &>/dev/null && systemctl is-active --quiet "$SERVICE_NAME"; then
        local service_user dynamic_user
        service_user=$(systemctl show "$SERVICE_NAME" --property=User --value 2>/dev/null || true)
        dynamic_user=$(systemctl show "$SERVICE_NAME" --property=DynamicUser --value 2>/dev/null || true)
        if [[ "$dynamic_user" == "yes" ]]; then
            print_status "success" "服务以 systemd DynamicUser 非 root 身份运行"
        elif [[ -z "$service_user" || "$service_user" == "root" ]]; then
            print_status "warning" "服务以 root 用户运行，建议创建专用低权限用户或启用 DynamicUser"
        else
            print_status "success" "服务以非 root 用户运行 ($service_user)"
        fi
    fi
    local service_file="/etc/systemd/system/${SERVICE_NAME}.service"
    if [[ -f "$service_file" ]]; then
        print_status "info" "检查 systemd 安全配置..."
        for feature in "NoNewPrivileges=true" "ProtectSystem=full" "ProtectSystem=strict" "ProtectHome=true" "PrivateTmp=true" "LimitNOFILE="; do
            if grep -q "$feature" "$service_file"; then
                print_status "success" "✓ $feature"
            else
                print_status "warning" "✗ $feature (未启用)"
            fi
        done
    else
        print_status "warning" "未找到 systemd 服务文件"
    fi
    return 0
}

check_network_security() {
    print_separator
    print_status "info" "检查网络安全"
    print_separator
    local port host
    port=$(config_value PORT 3000)
    host=$(config_value HOST "0.0.0.0")
    echo "  监听配置: ${host}:${port}"
    if command -v ss &>/dev/null; then
        local listen_info
        listen_info=$(ss -tuln 2>/dev/null | grep ":${port} " || true)
        if echo "$listen_info" | grep -q "127.0.0.1:${port}"; then
            print_status "info" "服务只监听本地地址"
        elif echo "$listen_info" | grep -q "0.0.0.0:${port}"; then
            print_status "warning" "服务监听所有地址，确保防火墙与访问控制已正确配置"
        fi
    fi
    if command -v firewall-cmd &>/dev/null && systemctl is-active --quiet firewalld 2>/dev/null; then
        if firewall-cmd --query-port="${port}/tcp" &>/dev/null; then
            print_status "success" "防火墙已开放端口 $port"
        else
            print_status "warning" "防火墙未开放端口 $port"
        fi
    elif command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        if ufw status | grep -q "$port"; then
            print_status "success" "UFW 已配置端口 $port"
        else
            print_status "warning" "UFW 未配置端口 $port"
        fi
    else
        print_status "warning" "未检测到启用的防火墙配置"
    fi
    return 0
}

check_filesystem_security() {
    print_separator
    print_status "info" "检查文件系统安全"
    print_separator
    if [[ -d "$INSTALL_DIR" ]]; then
        local dir_perms dir_owner
        dir_perms=$(stat -c "%a" "$INSTALL_DIR" 2>/dev/null)
        dir_owner=$(stat -c "%U" "$INSTALL_DIR" 2>/dev/null)
        echo "  安装目录权限: $dir_perms (所有者: $dir_owner)"
        if [[ "$dir_perms" =~ ^7[0-5][0-5]$ ]]; then
            print_status "success" "安装目录权限安全"
        else
            print_status "warning" "安装目录权限可能过于宽松 ($dir_perms)"
        fi
    fi
    if [[ -f "$BINARY_PATH" ]]; then
        local file_perms
        file_perms=$(stat -c "%a" "$BINARY_PATH" 2>/dev/null)
        if [[ "$file_perms" =~ ^[67][0-5][0-5]$ ]]; then
            print_status "success" "服务二进制权限安全 ($file_perms)"
        else
            print_status "warning" "服务二进制权限可能不安全 ($file_perms)"
        fi
    elif [[ -f "${INSTALL_DIR}/server.ts" ]]; then
        print_status "warning" "检测到旧版 Deno 文件，请迁移到 Rust 原生二进制"
    fi
    if [[ -f "$CONFIG_FILE" ]] && [[ -n "$(config_value PROXY_API_KEY "")" ]]; then
        print_status "success" "已启用 PROXY_API_KEY 代理访问控制"
    else
        print_status "info" "未设置 PROXY_API_KEY（代理开放访问，依赖来源/域名/网络控制）"
    fi
    return 0
}

generate_security_recommendations() {
    print_separator
    print_status "info" "安全建议"
    print_separator
    echo "1. 定期更新二进制（deploy.sh update）与系统安全补丁"
    echo "2. 使用 32 位以上随机值作为 API_KEY，并定期轮换"
    echo "3. 保持默认 SSRF/DNS 重绑定防护，不通过关闭校验解决连通性问题"
    echo "4. 配置适当的请求频率、并发与请求体预算限制"
    echo "5. 需要对外提供服务时在反向代理后启用 HTTPS，并限制来源"
    echo "6. 定期备份 /etc/ciao-cors/config.env（权限 600）"
    echo "7. 启用日志/Webhook 并注意脱敏配置，不要外泄密钥"
    echo "8. 使用专用低权限用户运行，配置最小化 systemd 权限"
    echo "9. 仅开放必要端口并配置防火墙"
    echo "10. 定期检查服务日志中的异常请求"
}

main() {
    echo -e "${BLUE}CIAO-CORS 安全配置检查工具${NC}"
    print_separator
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        print_status "warning" "建议以 root 权限运行以获得完整检查结果"
    fi
    local issues=0
    if ! check_config_security; then
        issues=$((issues + 1))
    fi
    check_service_security
    check_network_security
    check_filesystem_security
    print_separator
    if [[ $issues -eq 0 ]]; then
        print_status "success" "安全检查完成，未发现严重问题"
    else
        print_status "warning" "发现 $issues 类需要关注的安全问题"
    fi
    generate_security_recommendations
    print_separator
    print_status "info" "安全检查完成"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
