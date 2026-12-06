#!/bin/bash
set -eu

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$repo_dir/deploy.sh"

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
INSTALL_DIR=$fixture/install
BACKUP_DIR=$fixture/backups
release=$fixture/ciao-cors-main
mkdir -p "$INSTALL_DIR/src" "$release"
printf 'previous entry\n' > "$INSTALL_DIR/server.ts"
printf 'previous module\n' > "$INSTALL_DIR/src/previous.ts"
cp "$repo_dir"/{server.ts,main.ts,deno.json} "$release/"
cp -r "$repo_dir/src" "$release/"
tar -czf "$fixture/release.tar.gz" -C "$fixture" ciao-cors-main

curl() {
    local output=${!#}
    [[ "$download_available" == true ]] && cp "$fixture/release.tar.gz" "$output"
}

timeout() {
    shift
    "$@"
}

sleep() { :; }

mv() {
    if [[ "$fail_switch" == true && "${1-}" == -T && "${3-}" == */ciao-cors-main/src ]]; then
        return 1
    fi
    command mv "$@"
}

assert_previous_install() {
    [[ $(cat "$INSTALL_DIR/server.ts") == 'previous entry' ]]
    [[ $(cat "$INSTALL_DIR/src/previous.ts") == 'previous module' ]]
    [[ ! -e "$INSTALL_DIR/main.ts" && ! -e "$INSTALL_DIR/deno.json" ]]
}

download_available=false
fail_switch=false
if download_project; then
    echo 'Expected download failure' >&2
    exit 1
fi
assert_previous_install

download_available=true
fail_switch=true
if download_project; then
    echo 'Expected module switch failure' >&2
    exit 1
fi
assert_previous_install

fail_switch=false
download_project
cmp "$release/server.ts" "$INSTALL_DIR/server.ts"
cmp "$release/src/server.ts" "$INSTALL_DIR/src/server.ts"
restore_project_backup
assert_previous_install

# 模拟旧版单文件系统服务升级后启动失败，再启动恢复的旧文件。
rm -rf "$INSTALL_DIR/src"
CONFIG_FILE=$fixture/config.env
check_network() { return 0; }
get_current_service_version() { echo 1.3.2; }
get_remote_service_version() { echo "$SCRIPT_VERSION"; }
service_events=()
systemctl() {
    case "$1" in
        is-active) return 0 ;;
        stop) service_events+=("stop-failed-version") ;;
        *) return 1 ;;
    esac
}
stop_service() { service_events+=("stop-old-version"); }
start_service() {
    if [[ $(cat "$INSTALL_DIR/server.ts") == 'previous entry' ]]; then
        service_events+=("start-old-version")
        return 0
    fi
    service_events+=("start-new-version")
    return 1
}
if update_service; then
    echo 'Expected failed upgrade to return failure after rollback' >&2
    exit 1
fi
[[ $(cat "$INSTALL_DIR/server.ts") == 'previous entry' ]]
[[ ! -e "$INSTALL_DIR/main.ts" && ! -e "$INSTALL_DIR/deno.json" && ! -e "$INSTALL_DIR/src" ]]
[[ "${service_events[*]}" == 'stop-old-version start-new-version stop-failed-version start-old-version' ]]

echo 'Deployment download, switch and rollback checks passed'
