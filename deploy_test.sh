#!/bin/bash
set -eu

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$repo_dir/deploy.sh"

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. Release 下载 + SHA256 校验成功
mkdir -p "$fixture/release"
arch=$(detect_arch)
printf '#!/bin/sh\necho "ciao-cors 3.0.0"\n' > "$fixture/release/ciao-cors-linux-${arch}"
(cd "$fixture/release" && sha256sum "ciao-cors-linux-${arch}" > SHA256SUMS)

curl() {
    local output="" url="" prev=""
    for arg in "$@"; do
        if [[ "$prev" == "-o" ]]; then output=$arg; fi
        prev=$arg
        url=$arg
    done
    case "${CURL_MODE:-ok}:$url" in
        ok:*|checksum:*|*:) ;;
    esac
    if [[ "${CURL_MODE:-ok}" == "release-missing" && "$url" == *"/ciao-cors-linux-"* ]]; then
        return 22
    fi
    if [[ "${CURL_MODE:-ok}" == "all-missing" ]]; then
        return 22
    fi
    local base=$url
    if [[ "${CURL_MODE:-ok}" == "checksum" && "$url" == *"/SHA256SUMS" ]]; then
        printf '%s  %s\n' "$(printf '0%.0s' {1..64})" "ciao-cors-linux-${arch}" > "$fixture/bad.sha256"
        cp "$fixture/bad.sha256" "$output"
        return 0
    fi
    cp "$fixture/release/${base##*/}" "$output" 2>/dev/null
}

success_dest="$fixture/out/release-bin"
CURL_MODE=ok
download_release_binary "$success_dest" || fail "release download should succeed"
[[ "$DOWNLOAD_METHOD" == "release" ]] || fail "expected release method"
cmp "$fixture/release/ciao-cors-linux-${arch}" "$success_dest" || fail "binary content mismatch"

# 2. SHA256 不匹配必须拒绝安装
bad_dest="$fixture/out/bad-bin"
CURL_MODE=checksum
if download_release_binary "$bad_dest"; then
    fail "checksum mismatch should be rejected"
fi
[[ ! -e "$bad_dest" ]] || fail "unverified binary must not be installed"

# 3. Release 不可用时从源码构建
src_dir="$fixture/source"
mkdir -p "$src_dir"
printf '[package]\nname = "ciao-cors"\n' > "$src_dir/Cargo.toml"
cargo() {
    [[ "$1" == "build" ]] || return 1
    mkdir -p target/release
    printf '#!/bin/sh\necho "ciao-cors 3.0.0-source"\n' > target/release/ciao-cors
    chmod +x target/release/ciao-cors
    return 0
}
source_dest="$fixture/out/source-bin"
CURL_MODE=release-missing
SOURCE_DIR="$src_dir"
if download_project "$source_dest"; then
    [[ "$DOWNLOAD_METHOD" == "source" ]] || fail "expected source method"
    [[ -x "$source_dest" ]] || fail "source binary missing"
else
    fail "source fallback should succeed"
fi
unset -f cargo

# 4. 旧 Deno 部署检测、备份且保留配置/凭据
INSTALL_DIR="$fixture/legacy-install"
BACKUP_DIR="$fixture/legacy-backups"
SYSTEMD_SERVICE_FILE="$fixture/no-such.service"
CONFIG_DIR="$fixture/legacy-config"
CONFIG_FILE="$CONFIG_DIR/config.env"
mkdir -p "$INSTALL_DIR/src" "$CONFIG_DIR"
printf 'old entry\n' > "$INSTALL_DIR/server.ts"
printf 'old module\n' > "$INSTALL_DIR/src/api.ts"
printf 'PORT=3456\nAPI_KEY=keep-me\n' > "$CONFIG_FILE"
if ! detect_legacy_deno_deployment; then
    fail "legacy Deno deployment should be detected"
fi
backup_legacy_files
[[ "$(cat "$CONFIG_FILE")" == $'PORT=3456\nAPI_KEY=keep-me' ]] || fail "existing config must be preserved"
ls -d "$BACKUP_DIR"/legacy-deno-* >/dev/null 2>&1 || fail "legacy backup missing"
remove_legacy_files
[[ ! -e "$INSTALL_DIR/server.ts" && ! -e "$INSTALL_DIR/src" ]] || fail "legacy files should be cleaned after backup"
[[ "$(cat "$CONFIG_FILE")" == $'PORT=3456\nAPI_KEY=keep-me' ]] || fail "config must survive legacy cleanup"

# 5. 更新成功：替换二进制、创建 systemd 服务与备份
INSTALL_DIR="$fixture/update-install"
BINARY_PATH="$INSTALL_DIR/ciao-cors"
BACKUP_DIR="$fixture/update-backups"
SYSTEMD_SERVICE_FILE="$fixture/update.service"
CONFIG_FILE="$fixture/update-config.env"
mkdir -p "$INSTALL_DIR"
printf '#!/bin/sh\necho "ciao-cors 2.9.0"\n' > "$INSTALL_DIR/ciao-cors"
chmod +x "$INSTALL_DIR/ciao-cors"
service_events=()
download_release_binary() {
    local dest=$1
    mkdir -p "$(dirname "$dest")"
    printf '#!/bin/sh\necho "ciao-cors 3.0.0"\n' > "$dest"
    chmod +x "$dest"
    DOWNLOAD_METHOD="release"
    return 0
}
stop_service() { service_events+=("stop"); }
start_service() { service_events+=("start"); return 0; }
systemctl() { return 0; }
DEPLOY_NON_INTERACTIVE=1
update_service || fail "update should succeed"
[[ "$("$INSTALL_DIR/ciao-cors" --version)" == "ciao-cors 3.0.0" ]] || fail "binary was not replaced"
[[ -f "$SYSTEMD_SERVICE_FILE" ]] || fail "systemd service was not created"
grep -q "ExecStart=${INSTALL_DIR}/ciao-cors" "$SYSTEMD_SERVICE_FILE" || fail "service ExecStart mismatch"
ls "$BACKUP_DIR"/ciao-cors-2.9.0-* >/dev/null 2>&1 || fail "previous binary backup missing"
[[ "${service_events[*]}" == "stop start" ]] || fail "unexpected service events: ${service_events[*]}"

# 6. 新版本启动失败时回滚到旧二进制，并恢复旧 systemd 单元（保留自定义配置）
printf '#!/bin/sh\necho "ciao-cors 2.9.0"\n' > "$INSTALL_DIR/ciao-cors"
chmod +x "$INSTALL_DIR/ciao-cors"
printf '\nUser=custom-old\n' >> "$SYSTEMD_SERVICE_FILE"
service_events=()
stop_service() { service_events+=("stop"); }
start_service() {
    if grep -q "3.0.0" "$INSTALL_DIR/ciao-cors"; then
        service_events+=("start-new")
        return 1
    fi
    service_events+=("start-old")
    return 0
}
if update_service; then
    fail "failed health start must return failure even after rollback"
fi
grep -q "2.9.0" "$INSTALL_DIR/ciao-cors" || fail "binary was not rolled back"
grep -q "^User=custom-old$" "$SYSTEMD_SERVICE_FILE" || fail "previous systemd unit was not restored on rollback"
[[ "${service_events[*]}" == "stop start-new stop start-old" ]] || fail "unexpected rollback events: ${service_events[*]}"

# 7. 旧 Deno 服务迁移启动失败时恢复旧 systemd 单元、保留旧源码与配置并移除新二进制
INSTALL_DIR="$fixture/legacy-update-install"
BINARY_PATH="$INSTALL_DIR/ciao-cors"
BACKUP_DIR="$fixture/legacy-update-backups"
SYSTEMD_SERVICE_FILE="$fixture/legacy-update.service"
CONFIG_FILE="$fixture/legacy-update.env"
mkdir -p "$INSTALL_DIR"
printf 'old entry\n' > "$INSTALL_DIR/server.ts"
printf 'ExecStart=/usr/bin/deno run --allow-net server.ts\n' > "$SYSTEMD_SERVICE_FILE"
printf 'PORT=3456\nAPI_KEY=keep-me\n' > "$CONFIG_FILE"
service_events=()
download_release_binary() {
    local dest=$1
    mkdir -p "$(dirname "$dest")"
    printf '#!/bin/sh\necho "ciao-cors 3.0.0"\n' > "$dest"
    chmod +x "$dest"
    DOWNLOAD_METHOD="release"
    return 0
}
stop_service() { service_events+=("stop"); }
start_service() {
    if grep -q "ExecStart=/usr/bin/deno" "$SYSTEMD_SERVICE_FILE"; then
        service_events+=("start-old")
        return 0
    fi
    service_events+=("start-new")
    return 1
}
if update_service; then
    fail "failed legacy migration must return failure after restoring old unit"
fi
grep -q "ExecStart=/usr/bin/deno" "$SYSTEMD_SERVICE_FILE" || fail "old systemd unit was not restored"
[[ -f "$INSTALL_DIR/server.ts" ]] || fail "legacy source must remain until migration succeeds"
[[ ! -e "$BINARY_PATH" ]] || fail "failed legacy migration should remove new binary"
[[ "$(cat "$CONFIG_FILE")" == $'PORT=3456\nAPI_KEY=keep-me' ]] || fail "legacy config must be preserved"
[[ "${service_events[*]}" == "stop start-new stop start-old" ]] || fail "unexpected legacy rollback events: ${service_events[*]}"

# 7b. 旧 Deno 迁移成功后清理已备份旧资产并保留配置
service_events=()
start_service() { service_events+=("start-new"); return 0; }
update_service || fail "legacy migration should succeed when new binary starts"
[[ -x "$BINARY_PATH" ]] || fail "new binary missing after successful migration"
[[ ! -e "$INSTALL_DIR/server.ts" ]] || fail "legacy source should be cleaned after successful migration"
[[ "$(cat "$CONFIG_FILE")" == $'PORT=3456\nAPI_KEY=keep-me' ]] || fail "config must survive migration"
ls -d "$BACKUP_DIR"/legacy-deno-* >/dev/null 2>&1 || fail "legacy backup missing after migration"
ls "$BACKUP_DIR"/ciao-cors.service.* >/dev/null 2>&1 || fail "old service unit backup missing"

# 8. 无旧二进制/不存在的配置不误报旧部署
INSTALL_DIR="$fixture/empty-install"
BINARY_PATH="$INSTALL_DIR/ciao-cors"
mkdir -p "$INSTALL_DIR"
if detect_legacy_deno_deployment; then
    fail "clean Rust install must not be treated as legacy Deno"
fi

# 9. 配置写入保留 sed 特殊字符（API_KEY 可能包含 & | \）
special_config="$fixture/special-config.env"
printf 'API_KEY=old\nPORT=3456\n' > "$special_config"
CONFIG_FILE="$special_config"
special_value='a&b|c\d/e'
set_config_key API_KEY "$special_value"
[[ "$(grep '^API_KEY=' "$special_config" | cut -d'=' -f2-)" == "$special_value" ]] || fail "set_config_key corrupted special characters"
grep -q '^PORT=3456$' "$special_config" || fail "set_config_key modified unrelated keys"

# 10. 旧 Deno 首次安装启动失败时恢复旧 systemd 单元、保留旧源码与配置并移除新二进制
INSTALL_DIR="$fixture/legacy-install-fail"
BINARY_PATH="$INSTALL_DIR/ciao-cors"
BACKUP_DIR="$fixture/legacy-install-backups"
SYSTEMD_SERVICE_FILE="$fixture/legacy-install.service"
CONFIG_DIR="$fixture/legacy-install-config"
CONFIG_FILE="$CONFIG_DIR/config.env"
mkdir -p "$INSTALL_DIR/src" "$CONFIG_DIR"
printf 'old entry\n' > "$INSTALL_DIR/server.ts"
printf 'old module\n' > "$INSTALL_DIR/src/api.ts"
printf 'ExecStart=/usr/bin/deno run --allow-net server.ts\n' > "$SYSTEMD_SERVICE_FILE"
printf 'PORT=3456\nAPI_KEY=keep-me\n' > "$CONFIG_FILE"
service_events=()
check_requirements() { return 0; }
configure_firewall() { :; }
show_service_info() { :; }
systemctl() { return 0; }
stop_service() { service_events+=("stop"); }
download_project() {
    local dest=$1
    mkdir -p "$(dirname "$dest")"
    printf '#!/bin/sh\necho "ciao-cors 3.0.0"\n' > "$dest"
    chmod +x "$dest"
    DOWNLOAD_METHOD="release"
    return 0
}
start_service() {
    if grep -q "ExecStart=/usr/bin/deno" "$SYSTEMD_SERVICE_FILE"; then
        service_events+=("start-old")
        return 0
    fi
    service_events+=("start-new")
    return 1
}
if install_service; then
    fail "failed legacy install must return failure after restoring old unit"
fi
grep -q "ExecStart=/usr/bin/deno" "$SYSTEMD_SERVICE_FILE" || fail "old systemd unit was not restored after install failure"
[[ -f "$INSTALL_DIR/server.ts" && -f "$INSTALL_DIR/src/api.ts" ]] || fail "legacy source must remain after failed install"
[[ ! -e "$BINARY_PATH" ]] || fail "failed legacy install should remove new binary"
[[ "$(cat "$CONFIG_FILE")" == $'PORT=3456\nAPI_KEY=keep-me' ]] || fail "legacy config must be preserved on failed install"
ls "$BACKUP_DIR"/ciao-cors.service.* >/dev/null 2>&1 || fail "old service unit backup missing after failed install"
[[ "${service_events[*]}" == "stop start-new stop start-old" ]] || fail "unexpected legacy install rollback events: ${service_events[*]}"

# 11. 非交互卸载默认保留配置与备份；仅显式 DEPLOY_PURGE_CONFIG=1 才删除
INSTALL_DIR="$fixture/uninstall-install"
BINARY_PATH="$INSTALL_DIR/ciao-cors"
BACKUP_DIR="$INSTALL_DIR/backups"
CONFIG_DIR="$fixture/uninstall-config"
CONFIG_FILE="$CONFIG_DIR/config.env"
SYSTEMD_SERVICE_FILE="$fixture/uninstall.service"
mkdir -p "$INSTALL_DIR" "$BACKUP_DIR" "$CONFIG_DIR"
printf '#!/bin/sh\necho "ciao-cors 3.0.0"\n' > "$BINARY_PATH"
chmod +x "$BINARY_PATH"
printf 'old backup\n' > "$BACKUP_DIR/backup.txt"
printf 'old unit\n' > "$SYSTEMD_SERVICE_FILE"
printf 'PORT=3456\nAPI_KEY=keep-me\n' > "$CONFIG_FILE"
service_events=()
DEPLOY_NON_INTERACTIVE=1
unset DEPLOY_PURGE_CONFIG
uninstall_service || fail "non-interactive uninstall should succeed"
[[ ! -e "$BINARY_PATH" && ! -e "$SYSTEMD_SERVICE_FILE" ]] || fail "uninstall must remove binary and unit"
[[ -f "$CONFIG_FILE" && -f "$BACKUP_DIR/backup.txt" ]] || fail "non-interactive uninstall must preserve config and backups"
[[ "${service_events[*]}" == "stop" ]] || fail "unexpected uninstall service events: ${service_events[*]}"

DEPLOY_PURGE_CONFIG=1 uninstall_service || fail "explicit purge uninstall should succeed"
[[ ! -e "$CONFIG_DIR" && ! -e "$BACKUP_DIR" ]] || fail "explicit purge must remove config and backups"
unset DEPLOY_PURGE_CONFIG

echo 'Deployment download, checksum, source fallback, legacy migration and rollback checks passed'
