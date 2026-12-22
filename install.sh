#!/usr/bin/env bash
# Connect Hub RE: one command, guided test install, no account or binary release.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
die() { printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }
((EUID == 0)) || die 'запусти команду от root'
[[ $# == 0 ]] || die 'установщик не требует параметров'
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && $(dpkg --print-architecture) == amd64 ]] || die 'нужна Debian 13 amd64'
[[ -d /run/systemd/system ]] || die 'systemd не запущен'
(: </dev/tty) 2>/dev/null || die 'запусти команду в интерактивном SSH'
[[ ! -e /var/lib/connect-hub-re && ! -L /var/lib/connect-hub-re &&
   ! -e /etc/connect-hub-re && ! -L /etc/connect-hub-re &&
   ! -e /var/lib/connect-hub-re-recovery && ! -L /var/lib/connect-hub-re-recovery ]] || die 'RE уже установлен или остались файлы прошлой установки; ничего не перезаписываю'
command -v curl >/dev/null || die 'не найден curl'

source_rev=5cf6591f2cffa4fc0fc44a342b83b334c491a672
guided_sha=d8755dfa2d2f36e856535b960fe6d3f29a966426b32d5b1f79f2f728f5850560
rustup_sha=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
trunk_sha=26fca8a9952e46cd7d8b8b9a2e2c1786c090fc14b8e10b6678ab4d0f9f1a385f
free_kib=$(df --output=avail /var/tmp | tail -1)
((free_kib >= 3 * 1024 * 1024)) || die 'для временной сборки требуется 3 ГиБ свободного места в /var/tmp'
exec 8>/run/lock/connect-hub-re-bootstrap.lock
flock -n 8 || die 'установщик RE уже запущен'

stage=$(mktemp -d /var/tmp/connect-hub-re-build.XXXXXXXX)
builder=
phase=build
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -n $builder ]]; then
        userdel "$builder" >/dev/null 2>&1 || true
    fi
    if ((rc != 0)) && [[ $phase == build && -f $stage/build.log ]]; then
        local log
        log=$(mktemp /var/tmp/connect-hub-re-build-log.XXXXXXXX)
        install -m 0600 "$stage/build.log" "$log"
        printf 'Подготовка не завершилась. Журнал: %s\n' "$log" >&2
    fi
    rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
chmod 0711 "$stage"
printf '\nCONNECT HUB RE\nПодготавливаю панель. После сборки откроется меню установки.\n'

deps=()
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
if ! command -v cc >/dev/null || [[ ! -r /usr/include/stdlib.h ]]; then deps+=(gcc libc6-dev); fi
command -v openssl >/dev/null || deps+=(openssl)
command -v ss >/dev/null || deps+=(iproute2)
command -v git >/dev/null || deps+=(git)
if ((${#deps[@]})); then
    (apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${deps[@]}") >>"$stage/build.log" 2>&1
fi
if [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    update-ca-certificates >>"$stage/build.log" 2>&1
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || die 'не удалось подготовить системные сертификаты Debian'
fi
fetch() {
    printf "Проверяю %s\n" "${1##*/}" >>"$stage/build.log"
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 180 --max-filesize 104857600 "$1" -o "$2" >>"$stage/build.log" 2>&1 || die "не загрузился компонент ${1##*/}"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check --status || die "не совпала контрольная сумма ${1##*/}"
}
fetch https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init "$stage/rustup-init" "$rustup_sha"
fetch https://github.com/trunk-rs/trunk/releases/download/v0.22.2/trunk-x86_64-unknown-linux-gnu.tar.gz "$stage/trunk.tar.gz" "$trunk_sha"
chmod 0644 "$stage/trunk.tar.gz"
chmod 0755 "$stage/rustup-init"

suffix=${stage##*.}
builder_name=re-build-${suffix,,}
useradd --system --user-group --no-create-home --home-dir "$stage/work" --shell /usr/sbin/nologin "$builder_name"
builder=$builder_name
install -d -m 0700 -o "$builder" -g "$builder" "$stage/work"
jobs=1
available_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
if ((available_kib >= 3 * 1024 * 1024)); then jobs=2; fi
if ((available_kib >= 6 * 1024 * 1024)); then jobs=4; fi

runuser -u "$builder" -- env -i \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME="$stage/work" CARGO_HOME="$stage/work/cargo" RUSTUP_HOME="$stage/work/rustup" \
    XDG_CACHE_HOME="$stage/work/cache" CARGO_TARGET_DIR="$stage/work/target" \
    CARGO_BUILD_JOBS="$jobs" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_LTO=off GIT_TERMINAL_PROMPT=0 \
    /bin/bash -s -- "$stage" "$source_rev" >>"$stage/build.log" 2>&1 <<'BUILD'
set -Eeuo pipefail
umask 077
stage=$1 source_rev=$2
cd "$HOME"
mkdir source tools
git -C source init -q
git -C source fetch -q --depth=1 https://github.com/sanderstripa/connect-hub-re.git "$source_rev"
test "$(git -C source rev-parse FETCH_HEAD)" = "$source_rev"
git -C source -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
tar --no-same-owner -xzf "$stage/trunk.tar.gz" -C tools trunk
"$stage/rustup-init" -y --profile minimal --no-modify-path --default-toolchain none
export PATH="$CARGO_HOME/bin:$HOME/tools:$PATH"
cd source
cargo build --locked --release -p connect-hub-server
(cd crates/web && trunk build --locked --release)
bash packaging/debian/build.sh "$CARGO_TARGET_DIR/release/connect-hub" crates/web/dist \
    "0.1.0~alpha1+local.git${source_rev:0:12}" "$HOME/out"
BUILD

# The privileged caller never opens an unprivileged builder path directly.
runuser -u "$builder" -- git -C "$stage/work/source" show "$source_rev:packaging/debian/install.sh" >"$stage/guided.sh"
printf '%s  %s\n' "$guided_sha" "$stage/guided.sh" | sha256sum --check --status ||
    die 'мастер установки не совпал с закреплённой версией'
runuser -u "$builder" -- cat "$stage/work/out/connect-hub-re_amd64.deb" >"$stage/connect-hub-re_amd64.deb"
sum=$(sha256sum "$stage/connect-hub-re_amd64.deb" | cut -d' ' -f1)
userdel "$builder"
builder=
rm -rf -- "$stage/work"
phase=install
bash "$stage/guided.sh" --guided --package "$stage/connect-hub-re_amd64.deb" --sha256 "$sum" </dev/tty
