#!/usr/bin/env bash
# Upgrade only the isolated, packaged Rust Edition service. Retain the old DB.
set -Eeuo pipefail
umask 077
name=connect-hub-re
service=$name.service
state=/var/lib/$name
recovery=/var/lib/$name-recovery
config_dir=/etc/$name
config=$config_dir/environment
bin=/usr/lib/$name/connect-hub
pkg= hash= previous= prev_hash=
usage() {
    echo 'Usage: update.sh --package NEXT.deb --sha256 HASH --rollback-package INSTALLED.deb --rollback-sha256 HASH'
    echo 'Debian 13 amd64, fresh-install alpha only. Stops only connect-hub-re, never the older Connect Hub.'
}
die() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --help|-h) usage; exit ;;
        --package|--sha256|--rollback-package|--rollback-sha256)
            (($# >= 2)) || die "не указано значение для $1"
            case $1 in
                --package) pkg=$2 ;;
                --sha256) hash=$2 ;;
                --rollback-package) previous=$2 ;;
                --rollback-sha256) prev_hash=$2 ;;
            esac
            shift ;;
        *) die "неизвестный параметр: $1" ;;
    esac
    shift
done
[[ -f $pkg && -f $previous ]] || die "нужны готовые .deb новой и установленной версий"
[[ $hash =~ ^[0-9a-fA-F]{64}$ && $prev_hash =~ ^[0-9a-fA-F]{64}$ ]] || die "нужны две контрольные суммы SHA-256"
((EUID == 0)) || die "обновление нужно запустить от root"
# shellcheck disable=SC1091
. /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && $(dpkg --print-architecture) == amd64 ]] || die "нужна Debian 13 amd64"
[[ -d /run/systemd/system ]] || die "systemd не запущен"
for required in curl sha256sum flock runuser; do command -v "$required" >/dev/null || die "нет команды $required"; done
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die "другой экземпляр установки или обновления уже запущен"
[[ -d $state && ! -L $state && -d $config_dir && ! -L $config_dir && -f $config && ! -L $config ]] || die "нужна отдельная установленная панель RE"
[[ $(stat -c '%u:%a' "$config_dir") == 0:755 && $(stat -c '%u:%a' "$config") == 0:600 ]] || die "нестандартные права на конфигурацию RE; не меняю её"
fragment=$(systemctl show -p FragmentPath --value "$service")
[[ -n $fragment && $(readlink -f -- "$fragment") == /usr/lib/systemd/system/connect-hub-re.service ]] || die "установлена нестандартная служба RE"
[[ -z $(systemctl show -p DropInPaths --value "$service") ]] || die "есть переопределения службы; автоматическое обновление не подходит"
systemctl is-active --quiet "$service" || die "отдельная служба RE должна работать до обновления"
installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$name")
[[ $installed == "installed "* ]] || die "пакет RE не установлен"
installed=${installed#installed }

# Only the installer-managed environment declaration, not arbitrary shell code.
port= origin= active=$state/connect-hub.sqlite seen_db=0
while IFS= read -r line || [[ -n $line ]]; do
    case $line in
        CONNECT_HUB_BIND=127.0.0.1:*)
            [[ -z $port ]] || die "повторяющийся параметр порта"
            port=${line#CONNECT_HUB_BIND=127.0.0.1:} ;;
        CONNECT_HUB_ORIGIN=*)
            [[ -z $origin ]] || die "повторяющийся параметр origin"
            origin=${line#CONNECT_HUB_ORIGIN=} ;;
        CONNECT_HUB_DATABASE=*)
            ((seen_db == 0)) || die "повторяющийся параметр базы"
            active=${line#CONNECT_HUB_DATABASE=}
            seen_db=1 ;;
        ""|"#"*) ;;
        *) die "неизвестный параметр службы RE; конфигурацию не меняю" ;;
    esac
done <"$config"
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port >= 1024 && port <= 65535)) &&
    [[ $origin == "http://127.0.0.1:$port" ]] || die "панель должна быть настроена на localhost"
file=${active#"$state/"}
[[ $active == "$state/$file" && $file =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*\.sqlite$ && -f $active && ! -L $active ]] || die "не найден отдельный SQLite RE"
probe() {
    local health
    systemctl is-active --quiet "$service" || return 1
    health=$(curl --noproxy '*' -fsS --max-time 2 "$origin/api/v1/health") || return 1
    [[ $health == *'"product":"Connect Hub Rust Edition"'* && $health == *'"storage":"ready"'* ]]
}
wait_for_panel() {
    local i
    for ((i=0;i<20;i++)); do
        probe && return 0
        sleep 1
    done
    return 1
}
probe || die "текущая панель не отвечает на проверку; обновление не начато"

[[ ! -L $recovery ]] || die "недопустимый путь каталога восстановления"
if [[ ! -e $recovery ]]; then install -d -m 0700 "$recovery"; fi
[[ -d $recovery && $(stat -c '%u:%a' "$recovery") == 0:700 ]] || die "каталог восстановления должен быть закрыт для других пользователей"
tx=$(mktemp -d "$recovery/update.XXXXXXXX")
phase=prepare
changed=0
atomic_env() {
    local tmp
    tmp=$(mktemp "$config_dir/.environment.XXXXXXXX") || return
    if ! install -m 0600 "$1" "$tmp" || ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"
        return 1
    fi
}
recover() {
    local result=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [[ $phase == prepare ]]; then
        rm -rf -- "$tx"
    elif [[ $phase == updating ]]; then
        echo 'Обновление не прошло. Восстанавливаю предыдущий пакет и его базу.' >&2
        if systemctl stop "$service" &&
            { ((changed == 0)) || dpkg -i --force-downgrade "$tx/previous.deb"; } &&
            atomic_env "$tx/previous.env" &&
            systemctl daemon-reload &&
            systemctl start "$service" &&
            wait_for_panel; then
            echo 'Предыдущая версия снова отвечает. Исходная база не заменялась.' >&2
        else
            printf 'Автоматический откат не подтверждён. Пакеты и конфигурация сохранены: %s\n' "$tx" >&2
            result=2
        fi
    fi
    exit "$result"
}
trap recover EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
install -m 0600 -- "$pkg" "$tx/next.deb"
install -m 0600 -- "$previous" "$tx/previous.deb"
printf '%s  %s\n%s  %s\n' "${hash,,}" "$tx/next.deb" "${prev_hash,,}" "$tx/previous.deb" |
    sha256sum -c --status || die "контрольные суммы не совпали"
for candidate in "$tx/next.deb" "$tx/previous.deb"; do
    [[ $(dpkg-deb -f "$candidate" Package) == "$name" && $(dpkg-deb -f "$candidate" Architecture) == amd64 ]] ||
        die "это не пакет Connect Hub RE amd64"
done
[[ $(dpkg-deb -f "$tx/previous.deb" Version) == "$installed" ]] || die "пакет отката не совпадает с установленной версией"
next=$(dpkg-deb -f "$tx/next.deb" Version)
dpkg --compare-versions "$next" gt "$installed" || die "новый пакет должен быть новее установленного"
install -m 0600 "$config" "$tx/previous.env"
printf '%s\n' "$active" >"$tx/previous-database"
new_db=$state/upgrade-${tx##*.}.sqlite
printf 'CONNECT_HUB_BIND=127.0.0.1:%s\nCONNECT_HUB_ORIGIN=%s\nCONNECT_HUB_DATABASE=%s\n'     "$port" "$origin" "$new_db" >"$tx/next.env"

phase=updating
systemctl stop "$service"
changed=1
dpkg -i "$tx/next.deb"
runuser -u "$name" -- "$bin" --database "$active" backup-db --destination "$new_db"
atomic_env "$tx/next.env"
systemctl daemon-reload
systemctl start "$service"
wait_for_panel || die "новая версия не отвечает (journalctl -u $service)"
phase=complete
printf 'Обновлено: %s. Войди снова: предыдущие сеансы не переносились.\n' "$next"
printf 'Исходная база сохранена: %s\n' "$active"
printf 'Предыдущий пакет и настройки сохранены: %s\n' "$tx"
