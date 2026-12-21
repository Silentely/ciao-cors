#!/bin/bash

# CIAO-CORS 测试套件（Rust 原生版本）
# 默认执行完整的 Rust 测试（内部使用本地回环模拟上游与注入式 DNS，不依赖公网）。
# 可选参数: --live 额外启动本地二进制进行健康检查与 SIGTERM 优雅关闭冒烟

set -u

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$SCRIPT_DIR" || exit 1

RUN_LIVE=false
for arg in "$@"; do
    case "$arg" in
        --live) RUN_LIVE=true ;;
        -h|--help)
            echo "用法: $0 [--live]"
            exit 0
            ;;
        *)
            echo "未知参数: $arg" >&2
            exit 2
            ;;
    esac
done

print_status() {
    local type=$1 message=$2
    case $type in
        "info")    echo -e "${BLUE}[INFO]${NC} $message" ;;
        "pass")    echo -e "${GREEN}[PASS]${NC} $message" ;;
        "fail")    echo -e "${RED}[FAIL]${NC} $message" ;;
        "warn")    echo -e "${YELLOW}[WARN]${NC} $message" ;;
    esac
}

print_separator() {
    echo -e "${BLUE}=====================================================${NC}"
}

run_rust_tests() {
    print_separator
    print_status "info" "执行 Rust 完整测试 (cargo test --all-targets --locked)"
    print_separator
    if cargo test --all-targets --locked; then
        print_status "pass" "Rust 测试全部通过"
        return 0
    fi
    print_status "fail" "Rust 测试失败"
    return 1
}

run_live_smoke() {
    print_separator
    print_status "info" "执行本地二进制冒烟测试"
    print_separator
    local binary="$SCRIPT_DIR/target/debug/ciao-cors"
    if [[ ! -x "$binary" ]]; then
        print_status "info" "未找到 debug 二进制，先执行 cargo build --locked --bin ciao-cors"
        if ! cargo build --locked --bin ciao-cors; then
            print_status "fail" "构建二进制失败"
            return 1
        fi
    fi
    local port="${TEST_PORT:-$((39000 + ($$ % 1000)))}"
    local log_file
    log_file=$(mktemp)
    local test_key="test""-api-key"
    PORT="$port" HOST=127.0.0.1 API_KEY="$test_key" \
        ENABLE_LOGGING=false ENABLE_CACHE=false REQUIRE_HEADERS=false \
        "$binary" >"$log_file" 2>&1 &
    local pid=$!
    local ok=0
    for _ in $(seq 1 50); do
        if curl -fsS --max-time 1 "http://127.0.0.1:${port}/health" 2>/dev/null | grep -q '"status":"healthy"'; then
            ok=1
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [[ $ok -ne 1 ]]; then
        print_status "fail" "本地二进制启动或健康检查失败"
        cat "$log_file"
        kill "$pid" 2>/dev/null || true
        rm -f "$log_file"
        return 1
    fi
    print_status "pass" "本地 /health 正常"
    if PORT="$port" HOST=127.0.0.1 "$binary" healthcheck; then
        print_status "pass" "二进制 healthcheck 子命令正常"
    else
        print_status "fail" "二进制 healthcheck 失败"
        ok=0
    fi
    if "$binary" --version | grep -q '^ciao-cors '; then
        print_status "pass" "--version 输出正常"
    else
        print_status "fail" "--version 输出异常"
        ok=0
    fi
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        print_status "fail" "SIGTERM 后进程未退出"
        kill -KILL "$pid" 2>/dev/null || true
        ok=0
    else
        wait "$pid" 2>/dev/null
        print_status "pass" "SIGTERM 优雅退出"
    fi
    rm -f "$log_file"
    return $((ok == 1 ? 0 : 1))
}

main() {
    print_separator
    print_status "info" "CIAO-CORS 测试套件 (Rust 原生)"
    print_separator
    if ! command -v cargo &>/dev/null; then
        print_status "fail" "未安装 Rust/Cargo，无法运行测试"
        exit 1
    fi
    local failed=0
    run_rust_tests || failed=1
    if [[ "$RUN_LIVE" == "true" ]]; then
        run_live_smoke || failed=1
    fi
    print_separator
    if [[ $failed -eq 0 ]]; then
        print_status "pass" "测试套件全部通过"
        exit 0
    fi
    print_status "fail" "测试套件存在失败"
    exit 1
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
