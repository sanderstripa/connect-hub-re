#!/usr/bin/env bash
# Guided installer for the Rust Edition's published Debian test channel.
set -Eeuo pipefail
umask 077
die() { printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }
((EUID == 0)) || die 'запусти команду от root'
[[ $# == 0 ]] || die 'установщик не требует параметров'
[[ $(uname -m) == x86_64 ]] || die 'тестовый пакет доступен только для amd64'
command -v curl >/dev/null || die 'на сервере не найден curl'
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
base=https://github.com/sanderstripa/connect-hub-re/releases/download/debian-test
get() { curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 10 --max-time 180 --max-filesize 104857600 "$1" -o "$2"; }
printf '\nConnect Hub RE: загружаю установщик…\n'
get "$base/SHA256SUMS" "$temp/SHA256SUMS" || die 'проверенный тестовый пакет ещё не опубликован'
hash() {
    local value
    value=$(awk -v file="$1" '$2 == file { print $1 }' "$temp/SHA256SUMS")
    [[ $value =~ ^[0-9a-f]{64}$ ]] || die "некорректная контрольная сумма для $1"
    printf '%s\n' "$value"
}
script_hash=$(hash install-guided.sh)
package_hash=$(hash connect-hub-re_amd64.deb)
get "$base/install-guided.sh" "$temp/install-guided.sh"
get "$base/connect-hub-re_amd64.deb" "$temp/connect-hub-re_amd64.deb"
printf '%s  %s\n%s  %s\n' "$script_hash" "$temp/install-guided.sh" "$package_hash" "$temp/connect-hub-re_amd64.deb" |
    sha256sum --check --status || die 'файлы не прошли проверку; установка не начата'
bash "$temp/install-guided.sh" --guided --package "$temp/connect-hub-re_amd64.deb" --sha256 "$package_hash" </dev/tty
