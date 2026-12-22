#!/usr/bin/env bash
# Explicitly enable or disable a staged private-network policy on Debian 13.
# No automatic certificate creation, service restart, DNS or firewall change.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
name=connect-hub-re
service=$name.service
app=/usr/lib/$name
bin=$app/connect-hub
dropdir=/etc/systemd/system/$service.d
dropin=$dropdir/60-private-network.conf
root=/etc/$name/private-network
die(){ printf 'Private network: %s\n' "$*" >&2; exit 1; }
usage(){
    echo 'Usage: setup-private-network.sh --enable | --disable'
    echo 'Stage the exact files under /etc/connect-hub-re/private-network; see docs/local-network.md.'
    echo 'Run from a root terminal with connect-hub-re.service stopped. This does not start the service.'
}
case ${1:-} in --help|-h) usage; exit;; --enable|--disable) mode=$1;; *) usage; exit 64;; esac
(($#==1)) || die 'нужен один режим'
((EUID==0)) && [[ -t 0 && -t 1 && -t 2 ]] || die 'нужен интерактивный root-терминал'
. /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && $(dpkg --print-architecture) == amd64 && -d /run/systemd/system ]] || die 'нужна Debian 13 amd64 с systemd'
for required in flock runuser sha256sum systemctl; do command -v "$required" >/dev/null || die "нет команды $required"; done
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die 'установка или обновление уже запущены'
owned_file(){ [[ -f $1 && ! -L $1 && $(stat -c '%u:%a' "$1") == "$2" ]]; }
known_file(){ owned_file "$1" 0:644 && printf '%s  %s\n' "$2" "$1" | sha256sum -c --status; }
[[ -d $app && ! -L $app && $(stat -c '%u:%a' "$app") == 0:755 && -x $bin && -f $bin && ! -L $bin && $(stat -c '%u:%a' "$bin") == 0:755 ]] || die 'нужна стандартная отдельная установка RE'
[[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || die 'сначала явно останови только службу connect-hub-re'
fragment=$(systemctl show -p FragmentPath --value "$service")
[[ $fragment == /usr/lib/systemd/system/connect-hub-re.service ]] &&
    known_file "$fragment" 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf ||
    die 'неизвестный шаблон службы RE'
loaded=$(systemctl show -p DropInPaths --value "$service")
if [[ $mode == --disable ]]; then
    [[ $loaded == "$dropin" || $loaded == *" $dropin" ]] || die 'управляемая личная сеть не подключена'
    loaded=${loaded%"$dropin"}; loaded=${loaded% }
elif [[ -e $dropin || -L $dropin ]]; then
    die 'личная сеть уже настроена'
fi
xray=$dropdir/30-published-vless.conf
hy2=$dropdir/40-hy2-worker.conf
tuic=$dropdir/50-tuic-worker.conf
case $loaded in
    "") ;;
    "$xray"|"$xray $hy2"|"$xray $hy2 $tuic")
        known_file "$xray" 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 || die 'невозможна проверка политики Xray'
        if [[ $loaded == *"$hy2"* ]]; then known_file "$hy2" e8642cf47ae2436c9ca0598ec4c5a0fe9d095be6b32c68002b6c088bb50684d8 || die 'невозможна проверка Hysteria2'; fi
        if [[ $loaded == *"$tuic"* ]]; then known_file "$tuic" 04edb54e410599647732a634db12e4c7d30ed180bf0524e7c1a47f43e5f12133 || die 'невозможна проверка TUIC'; fi ;;
    *) die 'неизвестные переопределения службы; ничего не меняю';;
esac
[[ -d $root && ! -L $root ]] || die 'сначала подготовь каталог фиксированной политики'
expected=$(runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$bin" check-private-network-deployment) || die 'локальная политика, ключ или адрес не прошли проверку'
[[ -n $expected ]] || die 'пустая политика'
if [[ -e $dropdir || -L $dropdir ]]; then
    [[ -d $dropdir && ! -L $dropdir && $(stat -c '%u:%a' "$dropdir") == 0:755 ]] || die 'неизвестный каталог переопределений'
fi
if [[ $mode == --enable ]]; then
    printf '%s\n' "$expected"
    read -r -p 'Включить перечисленные локальные политики и только эти адреса? Введи ENABLE: ' answer
    [[ $answer == ENABLE ]] || die 'отменено'
    [[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || die 'служба запустилась; отменено'
    [[ ! -e $dropdir ]] && install -d -m 0755 "$dropdir"
    # Publish only a complete known drop-in, never overwrite another file.
    tmp=$(mktemp "$dropdir/.private-network.XXXXXXXX")
    if ! printf '%s\n' "$expected" >"$tmp" || ! chmod 0644 "$tmp" || ! ln -- "$tmp" "$dropin"; then
        rm -f -- "$tmp"; die 'не удалось создать переопределение'
    fi
    rm -- "$tmp"
    if ! systemctl daemon-reload ||
       [[ $(systemctl show -p DropInPaths --value "$service") != "${loaded:+$loaded }$dropin" ]]; then
        rm -- "$dropin"; systemctl daemon-reload || true; die 'не удалось загрузить настройку'
    fi
else
    owned_file "$dropin" 0:644 && cmp -s "$dropin" <(printf '%s\n' "$expected") || die 'неизвестная политика; ничего не удаляю'
    read -r -p 'Отключить только личную сеть, сохранив файлы идентификации? Введи DISABLE: ' answer
    [[ $answer == DISABLE ]] || die 'отменено'
    [[ $(systemctl show -p ActiveState --value "$service") == inactive ]] || die 'служба запустилась; отменено'
    rm -- "$dropin"
    if ! systemctl daemon-reload; then (set -o noclobber; printf '%s\n' "$expected" >"$dropin"); chmod 0644 "$dropin"; systemctl daemon-reload || true; die 'не удалось отключить настройку'; fi
fi
echo 'Настройка сохранена. Запусти службу RE явно, когда готов.'
