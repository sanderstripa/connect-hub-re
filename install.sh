#!/usr/bin/env bash
# Connect Hub RE 1.0.5: verified prebuilt package, no compilation or token.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
die() { printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }

printf '\nCONNECT HUB RE 1.0.5\n[Подготовка 1/5] Проверяю систему...\n'
((EUID == 0)) || die 'запусти команду от root'
[[ $# == 0 ]] || die 'установщик не требует параметров'
# shellcheck disable=SC1091
. /etc/os-release
arch=$(dpkg --print-architecture)
case "$ID:$VERSION_ID" in debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) die 'нужна Debian 13 или поддерживаемая Ubuntu LTS';; esac
case "$arch" in amd64|arm64) ;; *) die 'нужна архитектура amd64 или arm64';; esac
[[ -d /run/systemd/system ]] || die 'systemd не запущен'
(: </dev/tty) 2>/dev/null || die 'запусти команду в интерактивном SSH'
[[ ! -e /var/lib/connect-hub-re && ! -L /var/lib/connect-hub-re &&
   ! -e /etc/connect-hub-re && ! -L /etc/connect-hub-re &&
   ! -e /var/lib/connect-hub-re-recovery && ! -L /var/lib/connect-hub-re-recovery ]] || die 'RE уже установлен или остались файлы прошлой установки; ничего не перезаписываю'
for command in curl sha256sum flock dpkg-deb runuser; do command -v "$command" >/dev/null || die "не найдена команда $command"; done
exec 8>/run/lock/connect-hub-re-bootstrap.lock
flock -n 8 || die 'установщик RE уже запущен'

# Exact verified bytes of the stable public release. The source stamp is
# independent of the version and must match the package tested in Debian CI.
release_version=1.0.5
source_rev=4cbf82c3387b1428d5d3fb39c04c5e552b63256f
package_sha_amd64=1ee902bfbc9a6a6ab7cfc312c0054fadf3cb4887d6532427eec50353023d193d
package_sha_arm64=2396299e141afef11c62f3526ebe3bdee5a61e69d4b91159810f4af48ef16dde
case "$arch" in amd64) package_sha=$package_sha_amd64;; arm64) package_sha=$package_sha_arm64;; esac
guided_rev=4cbf82c3387b1428d5d3fb39c04c5e552b63256f
guided_sha=3d0e60e0bf5ad9feebd79c3fc38f9f79a3796999f1fe9f0531266f995540e326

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

printf '\n[Подготовка 2/5] Проверяю системные зависимости...\n'
deps=()
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
command -v openssl >/dev/null || deps+=(openssl)
command -v ss >/dev/null || deps+=(iproute2)
if ((${#deps[@]})); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${deps[@]}"
else
    printf 'Необходимые команды уже установлены.\n'
fi
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || die 'не удалось подготовить системные сертификаты Debian'

fetch() {
    curl --fail --show-error --progress-bar --location --proto '=https' --proto-redir '=https' \
        --retry 2 --connect-timeout 15 --max-time 180 --max-filesize 104857600 "$1" -o "$2" ||
        die "не загрузился компонент ${1##*/}"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check --status ||
        die "не совпала контрольная сумма ${1##*/}"
}
printf '\n[Подготовка 3/5] Скачиваю готовую панель 1.0.5. Компиляция не нужна.\n'
pkg="$stage/connect-hub-re_${arch}.deb"
fetch https://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.5/connect-hub-re_${arch}.deb "$pkg" "$package_sha"
printf 'Скачиваю мастер установки...\n'
fetch "https://raw.githubusercontent.com/sanderstripa/connect-hub-re/$guided_rev/packaging/debian/install.sh" "$stage/guided.sh" "$guided_sha"

printf '\n[Подготовка 4/5] Контрольные суммы совпали. Проверяю версию и архитектуру пакета...\n'
[[ $(dpkg-deb -f "$pkg" Package) == connect-hub-re &&
   $(dpkg-deb -f "$pkg" Version) == 1.0.5 &&
   $(dpkg-deb -f "$pkg" Architecture) == "$arch" ]] || die 'неверный пакет'
[[ $(dpkg-deb --fsys-tarfile "$pkg" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE) == "$source_rev" ]] ||
    die 'пакет не совпал с проверенной сборкой'
printf 'Готовый пакет 1.0.5 проверен.\n'

printf '\n[Подготовка 5/5] Открываю мастер настройки.\n'
bash "$stage/guided.sh" --guided --package "$pkg" --sha256 "$package_sha" </dev/tty
