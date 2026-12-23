#!/usr/bin/env bash
# Connect Hub RE 1.0.1: verified prebuilt package, no compilation or token.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
die() { printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }

printf '\nCONNECT HUB RE 1.0.1\n[Подготовка 1/5] Проверяю систему...\n'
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
for command in curl sha256sum flock dpkg-deb runuser; do command -v "$command" >/dev/null || die "не найдена команда $command"; done
exec 8>/run/lock/connect-hub-re-bootstrap.lock
flock -n 8 || die 'установщик RE уже запущен'

# Exact verified bytes of the stable public release. The source stamp is
# independent of the version and must match the package tested in Debian CI.
release_version=1.0.1
source_rev=b58fe983a4d67ae32f5401f72ea4789dec265ff7
package_sha=0bbb5e531f84d98b9fda9b0267500255c1c18f830c1d4865ac191a73dd696f14
guided_rev=4c85045e4bb6d5cfa33e47c5d009166cb40216d4
guided_sha=0d322e473349b4fbbb5f47f2ae1f75722760e8353b5df7cde80cfc4f66104614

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
printf '\n[Подготовка 3/5] Скачиваю готовую панель 1.0.1 (около 5,5 МБ). Компиляция не нужна.\n'
pkg="$stage/connect-hub-re_amd64.deb"
fetch https://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.1/connect-hub-re_amd64.deb "$pkg" "$package_sha"
printf 'Скачиваю мастер установки...\n'
fetch "https://raw.githubusercontent.com/sanderstripa/connect-hub-re/$guided_rev/packaging/debian/install.sh" "$stage/guided.sh" "$guided_sha"

printf '\n[Подготовка 4/5] Контрольные суммы совпали. Проверяю версию и архитектуру пакета...\n'
[[ $(dpkg-deb -f "$pkg" Package) == connect-hub-re &&
   $(dpkg-deb -f "$pkg" Version) == 1.0.1 &&
   $(dpkg-deb -f "$pkg" Architecture) == amd64 ]] || die 'неверный пакет'
[[ $(dpkg-deb --fsys-tarfile "$pkg" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE) == "$source_rev" ]] ||
    die 'пакет не совпал с проверенной сборкой'
printf 'Готовый пакет 1.0.1 проверен.\n'

printf '\n[Подготовка 5/5] Открываю мастер настройки.\n'
bash "$stage/guided.sh" --guided --package "$pkg" --sha256 "$package_sha" </dev/tty
