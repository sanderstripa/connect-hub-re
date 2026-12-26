#!/usr/bin/env bash
# Connect Hub RE 1.0.8: verified prebuilt package, no compilation or token.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
lang=${CONNECT_HUB_LANG:-ru}
if [[ ${1:-} == --lang && $# == 2 ]]; then lang=$2; shift 2; fi
[[ $lang == ru || $lang == en ]] || { echo 'Language: ru or en' >&2; exit 64; }
export CONNECT_HUB_LANG=$lang
msg() { if [[ $lang == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { local fmt; fmt=$(msg "$1" "$2"); shift 2; printf "$fmt" "$@"; }
die() { printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }

say '\nCONNECT HUB RE 1.0.8\n[Подготовка 1/5] Проверяю систему...\n' '\nCONNECT HUB RE 1.0.8\n[Preparation 1/5] Checking system...\n'
((EUID == 0)) || die "$(msg 'запусти команду от root' 'run as root')"
[[ $# == 0 ]] || die "$(msg 'установщик не требует параметров' 'use --lang ru or --lang en only')"
# shellcheck disable=SC1091
. /etc/os-release
arch=$(dpkg --print-architecture)
case "$ID:$VERSION_ID" in debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) die "$(msg 'нужна Debian 13 или поддерживаемая Ubuntu LTS' 'Debian 13 or supported Ubuntu LTS required')";; esac
case "$arch" in amd64|arm64) ;; *) die "$(msg 'нужна архитектура amd64 или arm64' 'amd64 or arm64 required')";; esac
[[ -d /run/systemd/system ]] || die "$(msg 'systemd не запущен' 'systemd is not running')"
(: </dev/tty) 2>/dev/null || die "$(msg 'запусти команду в интерактивном SSH' 'run in an interactive SSH terminal')"
[[ ! -e /var/lib/connect-hub-re && ! -L /var/lib/connect-hub-re &&
   ! -e /etc/connect-hub-re && ! -L /etc/connect-hub-re &&
   ! -e /var/lib/connect-hub-re-recovery && ! -L /var/lib/connect-hub-re-recovery ]] || die "$(msg 'RE уже установлен или остались файлы прошлой установки; ничего не перезаписываю' 'RE or its previous files already exist; nothing will be overwritten')"
for command in sha256sum flock dpkg-deb runuser; do command -v "$command" >/dev/null || die "$(msg "не найдена команда $command" "missing command $command")"; done
exec 8>/run/lock/connect-hub-re-bootstrap.lock
flock -n 8 || die "$(msg 'установщик RE уже запущен' 'another RE installer is running')"

# Exact verified bytes of the stable public release. The source stamp is
# independent of the version and must match the package tested in Debian CI.
release_version=1.0.8
source_rev=ffe1d14f06bd2fe0732af6a85e6ac002e2385d92
package_sha_amd64=c8d33a8f22a7cc27f97fea268b268c748ad5ef0cc1808ee88a3508325e90c14c
package_sha_arm64=eed5d6e8f8784db4a37d12207fb7cba9b63fd89bfc9cf89b655237d7c593c951
case "$arch" in amd64) package_sha=$package_sha_amd64;; arm64) package_sha=$package_sha_arm64;; esac
guided_rev=ffe1d14f06bd2fe0732af6a85e6ac002e2385d92
guided_sha=7887d45a857d1aef03586e78d8af21120e212553e889581c188400456f4179a8

stage=$(mktemp -d /var/tmp/connect-hub-re-install.XXXXXXXX)
cleanup() {
    local rc=$?
    trap - EXIT
    rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

say '\n[Подготовка 2/5] Проверяю системные зависимости...\n' '\n[Preparation 2/5] Checking dependencies...\n'
deps=()
command -v curl >/dev/null || deps+=(curl)
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
command -v openssl >/dev/null || deps+=(openssl)
command -v ss >/dev/null || deps+=(iproute2)
if ((${#deps[@]})); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${deps[@]}"
else
    say 'Необходимые команды уже установлены.\n' 'Required commands are already installed.\n'
fi
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || die "$(msg 'не удалось подготовить системные сертификаты Debian' 'system CA certificates are unavailable')"

fetch() {
    curl --fail --show-error --progress-bar --location --proto '=https' --proto-redir '=https' \
        --retry 2 --connect-timeout 15 --max-time 180 --max-filesize 104857600 "$1" -o "$2" ||
        die "$(msg "не загрузился компонент ${1##*/}" "download failed: ${1##*/}")"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check --status ||
        die "$(msg "не совпала контрольная сумма ${1##*/}" "checksum mismatch: ${1##*/}")"
}
say '\n[Подготовка 3/5] Скачиваю готовую панель 1.0.8. Компиляция не нужна.\n' '\n[Preparation 3/5] Downloading prebuilt panel 1.0.8. No compilation required.\n'
pkg="$stage/connect-hub-re_${arch}.deb"
fetch https://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.8/connect-hub-re_${arch}.deb "$pkg" "$package_sha"
say 'Скачиваю мастер установки...\n' 'Downloading setup wizard...\n'
fetch "https://raw.githubusercontent.com/sanderstripa/connect-hub-re/$guided_rev/packaging/debian/install.sh" "$stage/guided.sh" "$guided_sha"

say '\n[Подготовка 4/5] Контрольные суммы совпали. Проверяю версию и архитектуру пакета...\n' '\n[Preparation 4/5] Checksums verified. Checking package version and architecture...\n'
[[ $(dpkg-deb -f "$pkg" Package) == connect-hub-re &&
   $(dpkg-deb -f "$pkg" Version) == 1.0.8 &&
   $(dpkg-deb -f "$pkg" Architecture) == "$arch" ]] || die "$(msg 'неверный пакет' 'wrong package')"
[[ $(dpkg-deb --fsys-tarfile "$pkg" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE) == "$source_rev" ]] ||
    die "$(msg 'пакет не совпал с проверенной сборкой' 'package does not match the verified build')"
say 'Готовый пакет 1.0.8 проверен.\n' 'Prebuilt package 1.0.8 verified.\n'

say '\n[Подготовка 5/5] Открываю мастер настройки.\n' '\n[Preparation 5/5] Starting setup wizard.\n'
bash "$stage/guided.sh" --guided --package "$pkg" --sha256 "$package_sha" </dev/tty
