#!/bin/bash

# CIAO-CORS 版本更新脚本
# Cargo.toml 是项目版本号的单一事实来源；本脚本同步更新锁文件、Dockerfile、
# 部署/运维脚本与 README 中的版本引用。

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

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

get_current_version() {
    grep -m1 '^version = "' Cargo.toml | sed 's/^version = "//;s/"$//'
}

validate_version() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

update_cargo_toml() {
    local old_version=$1 new_version=$2
    sed -i "0,/^version = \"${old_version}\"/s//version = \"${new_version}\"/" Cargo.toml
}

update_cargo_lock() {
    local old_version=$1 new_version=$2
    if [[ ! -f Cargo.lock ]]; then
        return 0
    fi
    awk -v old="$old_version" -v new="$new_version" '
        /^name = "ciao-cors"$/ { in_pkg=1; print; next }
        in_pkg && /^version = "/ {
            sub(/version = ".*"/, "version = \"" new "\"")
            in_pkg=0
        }
        { print }
    ' Cargo.lock > Cargo.lock.tmp
    mv Cargo.lock.tmp Cargo.lock
}

update_generic_file() {
    local file=$1 old_version=$2 new_version=$3
    if [[ ! -f "$file" ]]; then
        return 0
    fi
    if grep -qF "$old_version" "$file"; then
        local escaped_old
        escaped_old=${old_version//./\\.}
        sed -i "s/${escaped_old}/${new_version}/g" "$file"
        print_status "success" "已更新: $file"
    else
        print_status "info" "文件无需更新: $file"
    fi
}

main() {
    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        echo "用法: $0 [新版本号 x.y.z]"
        echo "不传版本号时交互输入；Cargo.toml 为版本单一事实来源，不自动 tag/push。"
        exit 0
    fi
    if [[ ! -f Cargo.toml ]]; then
        print_status "error" "请在项目根目录运行此脚本"
        exit 1
    fi

    echo -e "${BLUE}CIAO-CORS 版本更新工具${NC}"
    echo "=================================="

    local current_version
    current_version=$(get_current_version)
    if [[ -z "$current_version" ]]; then
        print_status "error" "无法从 Cargo.toml 获取当前版本号"
        exit 1
    fi
    print_status "info" "当前版本: $current_version"

    local new_version="${1:-}"
    if [[ -z "$new_version" ]]; then
        read -r -p "请输入新版本号 (格式: x.y.z): " new_version
    fi
    if [[ -z "$new_version" ]]; then
        print_status "error" "版本号不能为空"
        exit 1
    fi
    if ! validate_version "$new_version"; then
        print_status "error" "版本号格式无效，请使用 x.y.z 格式"
        exit 1
    fi
    if [[ "$current_version" == "$new_version" ]]; then
        print_status "warning" "新版本号与当前版本相同"
        exit 0
    fi

    print_status "info" "将版本从 $current_version 更新到 $new_version"
    read -r -p "确认更新? (y/N): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        print_status "info" "取消更新"
        exit 0
    fi

    update_cargo_toml "$current_version" "$new_version"
    print_status "success" "已更新: Cargo.toml"
    update_cargo_lock "$current_version" "$new_version"
    print_status "success" "已更新: Cargo.lock"

    for file in Dockerfile deploy.sh diagnose.sh security-check.sh test-suite.sh test-stats.sh; do
        update_generic_file "$file" "$current_version" "$new_version"
    done

    print_status "success" "版本更新完成！"
    print_status "info" "请检查更新后的文件并提交更改（不自动创建 Tag、Release 或推送）"

    if command -v git >/dev/null 2>&1 && [[ -d .git ]]; then
        echo
        print_status "info" "Git状态:"
        git status --porcelain
    fi
}

main "$@"
