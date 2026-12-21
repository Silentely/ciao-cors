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

# 6. 新版本启动失败时回滚到旧二进制
printf '#!/bin/sh\necho "ciao-cors 2.9.0"\n' > "$INSTALL_DIR/ciao-cors"
chmod +x "$INSTALL_DIR/ciao-cors"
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

echo 'Deployment download, checksum, source fallback, legacy migration and rollback checks passed'
