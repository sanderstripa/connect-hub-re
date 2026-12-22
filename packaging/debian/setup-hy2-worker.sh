#!/usr/bin/env bash
# Explicit one-time setup for an existing trusted HTTPS RE installation.
# No public firewall, DNS, CA trust, unrelated service or database changes.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
name=connect-hub-re
service=$name.service
proxy=$name-https.service
worker_name=$name-hy2
worker=$worker_name.service
worker_unit=/etc/systemd/system/$worker
worker_dropdir=$worker_unit.d
worker_dropin=$worker_dropdir/30-policy.conf
control=/run/$worker_name/control.sock
state=/var/lib/$name
app=/usr/lib/$name
config_dir=/etc/$name
config=$config_dir/environment
policy_dir=$config_dir/hy2
dropdir=/etc/systemd/system/$service.d
xray_dropin=$dropdir/30-published-vless.conf
dropin=$dropdir/40-hy2-worker.conf
tar_sha=83a31e39a622b0a28d74b8c73488bb8aa42b1758251b355685f65c80f484e5a6
bin_sha=e075705f17f9fb553d1304a727c8f0aeabc9f810d29be778105cba7e53573eda
die() { printf 'Hysteria2: %s\n' "$*" >&2; exit 1; }
usage() {
    echo 'Usage: setup-hy2-worker.sh --policy FILE --certificate FULLCHAIN --key KEY --engine-archive SHOES.tar.gz'
    echo 'Explicit root-terminal setup; fresh trusted fixed-certificate HTTPS RE service. No automatic download, firewall or CA changes.'
}
policy= cert= key= archive=
while (($#)); do
    case $1 in
        --help|-h) usage; exit ;;
        --policy|--certificate|--key|--engine-archive)
            (($#>=2)) || die "нужно значение $1"
            case $1 in
                --policy) [[ -z $policy ]] || die 'повтор политики'; policy=$2 ;;
                --certificate) [[ -z $cert ]] || die 'повтор сертификата'; cert=$2 ;;
                --key) [[ -z $key ]] || die 'повтор ключа'; key=$2 ;;
                --engine-archive) [[ -z $archive ]] || die 'повтор архива'; archive=$2 ;;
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
for required in curl sha256sum flock runuser openssl tar useradd userdel groupdel getent; do command -v "$required" >/dev/null || die "нет команды $required"; done
source_ok() {
    local size
    [[ -f $1 && ! -L $1 ]] || return 1
    size=$(stat -c %s -- "$1")
    ((size > 0 && size <= $2))
}
source_ok "$policy" 16384 && source_ok "$cert" 524288 && source_ok "$key" 131072 && source_ok "$archive" 104857600 || die 'нужны четыре обычных файла допустимого размера'
[[ $(stat -c %a -- "$key") =~ ^[46]00$ ]] || die 'исходный ключ должен быть закрыт для группы и остальных'
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die 'установка или обновление уже запущены'
[[ -d $config_dir && ! -L $config_dir && $(stat -c '%u:%a' "$config_dir") == 0:755 &&
   -f $config && ! -L $config && $(stat -c '%u:%a' "$config") == 0:600 &&
   -d $app && ! -L $app && $(stat -c '%u:%a' "$app") == 0:755 ]] || die 'нужна стандартная отдельная установка RE'
owned_file() { [[ -f $1 && ! -L $1 && $(stat -c '%u:%a' "$1") == "$2" ]]; }
known_file() {
    owned_file "$1" "$2" && printf '%s  %s\n' "$3" "$1" | sha256sum -c --status
}
fragment=$(systemctl show -p FragmentPath --value "$service")
[[ $(readlink -f -- "$fragment") == /usr/lib/systemd/system/connect-hub-re.service &&
   $(systemctl show -p DropInPaths --value "$service") == "$xray_dropin" &&
   $(readlink -f -- "$(systemctl show -p FragmentPath --value "$proxy")") == /usr/lib/systemd/system/connect-hub-re-https.service &&
   -z $(systemctl show -p DropInPaths --value "$proxy") ]] || die 'нужен стандартный доверенный HTTPS без ACME и сторонних переопределений'
known_file "$fragment" 0:644 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf &&
    known_file /usr/lib/systemd/system/connect-hub-re-https.service 0:644 dd719a12b51a91bf8443b1ba90b7d9a2bba685d420e9773bf4cf4ceebecb6223 &&
    known_file "$xray_dropin" 0:644 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 &&
    known_file "$app/xray" 0:755 e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d &&
    known_file "$app/render-https.sh" 0:755 bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29 &&
    known_file "$app/connect-hub-re-hy2.service" 0:644 63b6b4fb982e80f86bbfaa9fef7c385edc2a4bfdaa137f4cf33926f1cfc6aa06 || die 'неизвестный шаблон или исполняемый файл'
[[ -d $dropdir && ! -L $dropdir && $(stat -c '%u:%a' "$dropdir") == 0:755 ]] || die 'неизвестный каталог переопределений'
for path in "$policy_dir" "$app/shoes" "$dropin" "$worker_unit" "$worker_dropdir" "/run/$worker_name"; do
    [[ ! -e $path && ! -L $path ]] || die 'файлы Hysteria2 уже существуют; ничего не заменяю'
done
[[ $(systemctl show -p LoadState --value "$worker") == not-found ]] || die 'служба Hysteria2 уже существует'
if getent passwd "$worker_name" >/dev/null || getent group "$worker_name" >/dev/null; then
    die 'имя отдельной учётной записи уже занято'
fi
port= origin= seen_db=0 db=$state/connect-hub.sqlite
declare -A flags=()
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
        CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray|CONNECT_HUB_XRAY_PUBLISHED_WS=true|CONNECT_HUB_XRAY_PUBLISHED_TROJAN=true|CONNECT_HUB_XRAY_PUBLISHED_VMESS=true|CONNECT_HUB_XRAY_PUBLISHED_GRPC=true|CONNECT_HUB_SUBSCRIPTION_URLS=true)
            [[ ! ${flags[$line]+present} ]] || die 'повтор сетевого параметра'
            flags[$line]=1 ;;
        ""|"#"*) ;;
        *) die 'нестандартная конфигурация панели' ;;
    esac
done < "$config"
[[ -f $db && ! -L $db && ${#flags[@]} == 6 && $port =~ ^[1-9][0-9]{3,4}$ && $origin =~ ^https://([a-z0-9.-]+):([1-9][0-9]{3,4})$ ]] || die 'нужна свежая установка с доверенной HTTPS-публикацией'
host=${BASH_REMATCH[1]} public_port=${BASH_REMATCH[2]}
[[ ${#host} -le 253 && $host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] &&
    ((port>=1024 && port<=65535 && public_port>=1024 && public_port<=65535 && port!=public_port &&
      port!=19090 && port!=19091 && port!=19092 && port!=19093 &&
      public_port!=19090 && public_port!=19091 && public_port!=19092 && public_port!=19093)) || die 'неверный адрес HTTPS'
owned_file "$config_dir/https.caddy" 0:644 &&
    cmp -s "$config_dir/https.caddy" <(bash "$app/render-https.sh" "$host" "$public_port" "$port" "$state/tls" 0 1) || die 'неизвестная конфигурация HTTPS'
probe() {
    local health
    systemctl is-active --quiet "$service" && systemctl is-active --quiet "$proxy" &&
        health=$(curl --noproxy '*' -fsS --max-time 2 "http://127.0.0.1:$port/api/v1/health") &&
        [[ $health == *'"product":"Connect Hub Rust Edition"'* && $health == *'"storage":"ready"'* ]] &&
        health=$(curl --noproxy '*' -fsS --max-time 2 --connect-to "$host:$public_port:127.0.0.1:$public_port" "$origin/api/v1/health") &&
        [[ $health == *'"product":"Connect Hub Rust Edition"'* && $health == *'"storage":"ready"'* ]]
}
wait_for_panel() { local i; for ((i=0;i<20;i++)); do probe && return 0; sleep 1; done; return 1; }
probe || die 'текущая доверенная панель не отвечает'
# Only permit maintenance with the panel engine processes already stopped.
panel_idle() {
    local cg main
    cg=$(systemctl show -p ControlGroup --value "$service") && main=$(systemctl show -p MainPID --value "$service") || return 1
    [[ $cg == /system.slice/connect-hub-re.service && $main =~ ^[1-9][0-9]*$ &&
       $(cat "/sys/fs/cgroup$cg/cgroup.procs") == "$main" ]]
}
panel_idle || die 'перед настройкой останови сетевые ядра в панели'
stage=$(mktemp -d /var/tmp/re-hy2-setup.XXXXXXXX)
created_policy=0 created_bin=0 created_drop=0 created_unit=0 created_worker_drop=0 created_account=0 worker_started=0 changed=0 committed=0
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
            if systemctl stop "$proxy" "$service" && systemctl stop "$worker" && atomic_env "$stage/previous.env" &&
                { ((created_drop==0)) || rm -- "$dropin"; } &&
                systemctl daemon-reload && systemctl start "$service" "$proxy" && wait_for_panel; then
                created_drop=0
                worker_started=0
            else
                echo 'Автоматическое восстановление не подтверждено; сохранены конфигурация и журнал.' >&2
                printf 'Каталог восстановления: %s\n' "$stage" >&2
                exit 2
            fi
        fi
        if ((worker_started)); then
            systemctl stop "$worker" || { echo "Не удалось остановить новую службу; $stage сохранён" >&2; exit 2; }
        fi
        if ((created_drop)); then rm -- "$dropin" 2>/dev/null || true; fi
        if ((created_worker_drop)); then rm -f -- "$worker_dropin"; rmdir "$worker_dropdir"; fi
        if ((created_unit)); then rm -- "$worker_unit"; systemctl daemon-reload; fi
        if ((created_bin)); then rm -- "$app/shoes" 2>/dev/null || true; fi
        if ((created_policy)); then
            rm -f -- "$policy_dir/publication.json" "$policy_dir/server.pem" "$policy_dir/server.key"
            rmdir "$policy_dir" || true
        fi
        if ((created_account)); then
            userdel "$worker_name" || { echo "Новая учётная запись не удалена; $stage сохранён" >&2; exit 2; }
            if getent group "$worker_name" >/dev/null; then groupdel "$worker_name"; fi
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
install -m 0600 -- "$archive" "$stage/shoes.tar.gz"
printf '%s  %s\n' "$tar_sha" "$stage/shoes.tar.gz" | sha256sum --check --status || die 'контрольная сумма архива Shoes не совпала'
tar -xOf "$stage/shoes.tar.gz" shoes > "$stage/shoes"
printf '%s  %s\n' "$bin_sha" "$stage/shoes" | sha256sum --check --status || die 'контрольная сумма исполняемого файла не совпала'
printf '\nБудет установлен один явно настроенный Hysteria2 с ограничением адресов. HTTPS-панель RE перезапустится; политика Xray, сертификаты и правила firewall не меняются.\n'
printf 'Для продолжения введи ENABLE: '
IFS= read -r confirmation
[[ $confirmation == ENABLE ]] || die 'отменено, служба не изменена'
panel_idle || die 'сетевое ядро было запущено; настройка отменена'
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$worker_name"
created_account=1
[[ $(id -u "$worker_name") != "$(id -u "$name")" &&
   $(id -g "$worker_name") != "$(id -g "$name")" ]] || die 'учётные записи должны быть раздельными'
mkdir -m 0750 -- "$policy_dir"
created_policy=1
chgrp "$worker_name" "$policy_dir"
install -m 0644 -- "$policy" "$policy_dir/publication.json"
install -m 0644 -- "$cert" "$policy_dir/server.pem"
install -m 0640 -g "$worker_name" -- "$key" "$policy_dir/server.key"
created_bin=1
install -m 0755 "$stage/shoes" "$app/shoes"
# All trust checks happen unprivileged, before modifying or stopping the panel.
runuser -u "$worker_name" -- env -i PATH=/usr/bin:/bin "$app/connect-hub" check-hy2-deployment > "$stage/dropin"
[[ -s $stage/dropin ]] || die 'пустая проверенная политика службы'
# A fixed privilege-separated unit; only the validated exact /32 list is variable.
created_unit=1
install -m 0644 "$app/connect-hub-re-hy2.service" "$worker_unit"
mkdir -m 0755 -- "$worker_dropdir"
created_worker_drop=1
install -m 0644 "$stage/dropin" "$worker_dropin"
systemctl daemon-reload
[[ $(systemctl show -p DropInPaths --value "$worker") == "$worker_dropin" &&
   $(systemctl show -p FragmentPath --value "$worker") == "$worker_unit" ]] || die 'неожиданное переопределение отдельной службы'
worker_started=1
systemctl start "$worker"
[[ -S $control && $(stat -c '%u:%g:%a' "$control") == "$(id -u "$worker_name"):$(id -g "$name"):660" ]] || die 'сокет отдельной службы не готов'
! runuser -u "$name" -- test -r "$policy_dir/server.key" || die 'ключ доступен панели'
! runuser -u "$worker_name" -g "$worker_name" -G "$name" -- test -r "$db" || die 'база доступна отдельной службе'
panel_idle || die 'сетевое ядро было запущено; настройка отменена'
cat "$stage/previous.env" > "$stage/next.env"
printf 'CONNECT_HUB_HY2_WORKER=true\n' >> "$stage/next.env"
changed=1
systemctl stop "$proxy" "$service"
cat > "$stage/panel-dependency" <<'UNIT'
[Unit]
Wants=connect-hub-re-hy2.service
After=connect-hub-re-hy2.service
UNIT
created_drop=1
install -m 0644 "$stage/panel-dependency" "$dropin"
atomic_env "$stage/next.env"
systemctl daemon-reload
[[ $(systemctl show -p DropInPaths --value "$service") == "$xray_dropin $dropin" ]] || die 'неожиданное переопределение панели'
systemctl start "$service" "$proxy"
wait_for_panel || die 'не удалось запустить доверенную панель с отдельной службой'
systemctl is-active --quiet "$worker" || die 'отдельная служба недоступна'
[[ $(systemctl show -p ControlGroup --value "$worker") != "$(systemctl show -p ControlGroup --value "$service")" ]] || die 'службы не изолированы'
committed=1
echo 'Отдельный Hysteria2 настроен. Создай запись с точным адресом и именем из политики, проверь и запусти её в панели.'
