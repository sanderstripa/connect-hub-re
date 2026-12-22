#!/usr/bin/env bash
# Explicit one-time setup for an existing local-only packaged RE service.
# No public firewall, DNS, CA trust, unrelated service or database changes.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
name=connect-hub-re
service=$name.service
app=/usr/lib/$name
config_dir=/etc/$name
config=$config_dir/environment
policy_dir=$config_dir/tuic
dropdir=/etc/systemd/system/$service.d
dropin=$dropdir/45-managed-tuic.conf
bin_sha=d056071a146c04ab8d4455a3798f31f39072f19e209e508595f1879e2d6b372c
die() { printf 'TUIC: %s\n' "$*" >&2; exit 1; }
usage() {
    echo 'Usage: setup-tuic-engine.sh --policy FILE --certificate FULLCHAIN --key KEY --engine-binary TUIC-SERVER'
    echo 'Explicit root-terminal setup; local-only packaged RE service. No automatic download, firewall or CA changes.'
}
policy= cert= key= engine=
while (($#)); do
    case $1 in
        --help|-h) usage; exit ;;
        --policy|--certificate|--key|--engine-binary)
            (($#>=2)) || die "нужно значение $1"
            case $1 in
                --policy) [[ -z $policy ]] || die 'повтор политики'; policy=$2 ;;
                --certificate) [[ -z $cert ]] || die 'повтор сертификата'; cert=$2 ;;
                --key) [[ -z $key ]] || die 'повтор ключа'; key=$2 ;;
                --engine-binary) [[ -z $engine ]] || die 'повтор исполняемого файла'; engine=$2 ;;
            esac
            shift ;;
        *) die "неизвестный параметр" ;;
    esac
    shift
done
((EUID==0)) || die 'запусти от root'
[[ -t 0 && -t 1 && -t 2 ]] || die 'нужен интерактивный терминал'
. /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && $(dpkg --print-architecture) == amd64 && -d /run/systemd/system ]] || die 'нужна Debian 13 amd64 с systemd'
for required in curl sha256sum flock runuser openssl; do command -v "$required" >/dev/null || die "нет команды $required"; done
source_ok() {
    local size
    [[ -f $1 && ! -L $1 ]] || return 1
    size=$(stat -c %s -- "$1")
    ((size > 0 && size <= $2))
}
source_ok "$policy" 16384 && source_ok "$cert" 524288 && source_ok "$key" 131072 && source_ok "$engine" 104857600 || die 'нужны четыре обычных файла допустимого размера'
[[ $(stat -c %a -- "$key") =~ ^[46]00$ ]] || die 'исходный ключ должен быть закрыт для группы и остальных'
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die 'установка или обновление уже запущены'
[[ -d $config_dir && ! -L $config_dir && $(stat -c '%u:%a' "$config_dir") == 0:755 &&
   -f $config && ! -L $config && $(stat -c '%u:%a' "$config") == 0:600 &&
   -d $app && ! -L $app && $(stat -c '%u:%a' "$app") == 0:755 ]] || die 'нужна стандартная отдельная установка RE'
fragment=$(systemctl show -p FragmentPath --value "$service")
[[ -n $fragment && $(readlink -f -- "$fragment") == /usr/lib/systemd/system/connect-hub-re.service &&
   -z $(systemctl show -p DropInPaths --value "$service") ]] || die 'служба имеет нестандартную конфигурацию; ничего не меняю'
[[ $(stat -c '%u:%a' /usr/lib/systemd/system/connect-hub-re.service) == 0:644 ]] &&
    printf '%s  %s\n' '50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf' /usr/lib/systemd/system/connect-hub-re.service | sha256sum -c --status || die 'неизвестный шаблон основной службы'
[[ $(dpkg-query -W -f='${db:Status-Status}' "$name") == installed ]] || die 'пакет RE должен быть установлен'
systemctl is-active --quiet "$service" || die 'панель должна работать'
[[ ! -e $policy_dir && ! -L $policy_dir && ! -e $app/tuic-server && ! -L $app/tuic-server &&
   ! -e $dropdir && ! -L $dropdir ]] || die 'уже существуют файлы TUIC или переопределения; ничего не заменяю'
port= origin= seen_db=0
while IFS= read -r line || [[ -n $line ]]; do
    case $line in
        CONNECT_HUB_BIND=127.0.0.1:*) [[ -z $port ]] || die 'повтор порта'; port=${line#CONNECT_HUB_BIND=127.0.0.1:} ;;
        CONNECT_HUB_ORIGIN=*) [[ -z $origin ]] || die 'повтор origin'; origin=${line#CONNECT_HUB_ORIGIN=} ;;
        CONNECT_HUB_DATABASE=*)
            ((seen_db==0)) || die 'повтор базы'
            db=${line#CONNECT_HUB_DATABASE=}
            filename=${db#/var/lib/connect-hub-re/}
            [[ $db == "/var/lib/connect-hub-re/$filename" && $filename =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*\.sqlite$ && -f $db && ! -L $db ]] || die 'нестандартная база'
            seen_db=1 ;;
        ""|"#"*) ;;
        *) die 'нужна локальная панель без дополнительных сетевых компонентов' ;;
    esac
done < "$config"
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port>=1024 && port<=65535)) && [[ $origin == "http://127.0.0.1:$port" ]] || die 'нужна стандартная локальная панель'
probe() {
    local health
    systemctl is-active --quiet "$service" &&
        health=$(curl --noproxy '*' -fsS --max-time 2 "$origin/api/v1/health") &&
        [[ $health == *'"product":"Connect Hub Rust Edition"'* && $health == *'"storage":"ready"'* ]]
}
wait_for_panel() { local i; for ((i=0;i<20;i++)); do probe && return 0; sleep 1; done; return 1; }
probe || die 'текущая панель не отвечает'
panel_idle() {
    local cg main
    cg=$(systemctl show -p ControlGroup --value "$service") &&
        main=$(systemctl show -p MainPID --value "$service") || return 1
    [[ $cg == "/system.slice/$service" && $main =~ ^[1-9][0-9]*$ &&
       $(cat "/sys/fs/cgroup$cg/cgroup.procs") == "$main" ]]
}
panel_idle || die 'перед настройкой останови сетевые ядра в панели'
stage=$(mktemp -d /var/tmp/re-tuic-setup.XXXXXXXX)
created_policy=0 created_bin=0 created_drop=0 changed=0 committed=0
atomic_env() {
    local tmp
    tmp=$(mktemp "$config_dir/.environment.XXXXXXXX") || return
    if ! install -m 0600 "$1" "$tmp" || ! mv -fT -- "$tmp" "$config"; then rm -f -- "$tmp"; return 1; fi
}
cleanup() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if ((committed==0)); then
        if ((changed)); then
            if systemctl stop "$service" && atomic_env "$stage/previous.env" &&
                { ((created_drop==0)) || { rm -- "$dropin" && rmdir "$dropdir"; }; } &&
                systemctl daemon-reload && systemctl start "$service" && wait_for_panel; then
                created_drop=0
            else
                echo 'Автоматическое восстановление не подтверждено; сохранены конфигурация и журнал.' >&2
                printf 'Каталог восстановления: %s\n' "$stage" >&2
                exit 2
            fi
        fi
        if ((created_drop)); then rm -- "$dropin" 2>/dev/null || true; rmdir "$dropdir" 2>/dev/null || true; fi
        if ((created_bin)); then rm -- "$app/tuic-server" 2>/dev/null || true; fi
        if ((created_policy)); then
            rm -f -- "$policy_dir/publication.json" "$policy_dir/server.pem" "$policy_dir/server.key"
            rmdir "$policy_dir" || true
        fi
    fi
    rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
install -m 0600 -- "$config" "$stage/previous.env"
install -m 0600 -- "$engine" "$stage/tuic-server"
printf '%s  %s\n' "$bin_sha" "$stage/tuic-server" | sha256sum --check --status || die 'контрольная сумма исполняемого файла не совпала'
printf '\nБудет установлен один явно настроенный TUIC. Список адресов двунаправленный (узлы и адресаты), не ограничение портов. Панель RE перезапустится; другие службы и правила firewall не меняются.\n'
printf 'Для продолжения введи ENABLE: '
IFS= read -r confirmation
[[ $confirmation == ENABLE ]] || die 'отменено, служба не изменена'
panel_idle || die 'сетевое ядро было запущено; настройка отменена'
mkdir -m 0750 -- "$policy_dir"
created_policy=1
chgrp "$name" "$policy_dir"
install -m 0644 -- "$policy" "$policy_dir/publication.json"
install -m 0644 -- "$cert" "$policy_dir/server.pem"
install -m 0640 -g "$name" -- "$key" "$policy_dir/server.key"
created_bin=1
install -m 0755 "$stage/tuic-server" "$app/tuic-server"
# All trust checks happen unprivileged, before modifying or stopping the panel.
runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$app/connect-hub" check-tuic-deployment > "$stage/dropin"
[[ -s $stage/dropin ]] || die 'пустая проверенная политика службы'
panel_idle || die 'сетевое ядро было запущено; настройка отменена'
mkdir -m 0755 -- "$dropdir"
created_drop=1
install -m 0644 "$stage/dropin" "$dropin"
cat "$stage/previous.env" > "$stage/next.env"
printf 'CONNECT_HUB_TUIC_MANAGED=true\n' >> "$stage/next.env"
changed=1
systemctl stop "$service"
atomic_env "$stage/next.env"
systemctl daemon-reload
[[ $(systemctl show -p DropInPaths --value "$service") == "$dropin" ]] || die 'неожиданное переопределение службы'
systemctl start "$service"
wait_for_panel || die 'не удалось запустить панель с новой политикой'
committed=1
echo 'TUIC настроен. Создай запись с точным адресом и именем из политики, проверь и запусти её в панели.'
