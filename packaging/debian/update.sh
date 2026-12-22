#!/usr/bin/env bash
# Upgrade only the isolated, packaged Rust Edition service. Retain the old DB.
set -Eeuo pipefail
umask 077
name=connect-hub-re
service=$name.service
proxy=$name-https.service
https=0
state=/var/lib/$name
recovery=/var/lib/$name-recovery
config_dir=/etc/$name
config=$config_dir/environment
bin=/usr/lib/$name/connect-hub
pkg= hash= previous= prev_hash=
usage() {
    echo 'Usage: update.sh --package NEXT.deb --sha256 HASH [--rollback-package INSTALLED.deb --rollback-sha256 HASH]'
    echo 'Optional explicit rollback is required for legacy installs without a current package cache.'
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
[[ -f $pkg && $hash =~ ^[0-9a-fA-F]{64}$ ]] || die "нужны новый .deb и его SHA-256"
if [[ -n $previous || -n $prev_hash ]]; then
    [[ -f $previous && $prev_hash =~ ^[0-9a-fA-F]{64}$ ]] || die "явный пакет отката требует файл и SHA-256"
fi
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
panel_dropins=$(systemctl show -p DropInPaths --value "$service")
systemctl is-active --quiet "$service" || die "отдельная служба RE должна работать до обновления"
installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$name")
[[ $installed == "installed "* ]] || die "пакет RE не установлен"
installed=${installed#installed }

# Read only the fixed root-owned package archive created by this installer
# or updater. A symlink, malformed manifest, wrong checksum or version
# cannot select arbitrary files or trigger a service stop.
current=$recovery/current-package
has_current=0
[[ ! -L $recovery ]] || die "недопустимый путь каталога восстановления"
if [[ -e $recovery ]]; then
    [[ -d $recovery && $(stat -c '%u:%a' "$recovery") == 0:700 ]] || die "каталог восстановления должен быть закрыт для других пользователей"
fi
if [[ -e $current || -L $current ]]; then
    [[ -f $current && ! -L $current && $(stat -c '%u:%a:%s' "$current") == 0:600:8[0-9] ]] || die "неизвестный указатель текущего пакета"
    mapfile -t current_rows <"$current"
    [[ ${#current_rows[@]} == 1 && ${current_rows[0]} =~ ^(install|update)\.([A-Za-z0-9]{8})\ ([0-9a-f]{64})$ ]] || die "неверный указатель текущего пакета"
    cache_dir=$recovery/${BASH_REMATCH[1]}.${BASH_REMATCH[2]}
    cache_hash=${BASH_REMATCH[3]}
    cached=$cache_dir/next.deb
    [[ -d $cache_dir && ! -L $cache_dir && $(stat -c '%u:%a' "$cache_dir") == 0:700 &&
       -f $cached && ! -L $cached && $(stat -c '%u:%a' "$cached") == 0:600 ]] || die "неверные права архива текущего пакета"
    printf '%s  %s\n' "$cache_hash" "$cached" | sha256sum -c --status || die "контрольная сумма сохранённого пакета не совпала"
    has_current=1
fi
if [[ -z $previous ]]; then
    ((has_current)) || die "нет сохранённого пакета отката; укажи его и SHA-256 явно"
    previous=$cached prev_hash=$cache_hash
elif ((has_current)); then
    [[ ${prev_hash,,} == "$cache_hash" ]] || die "явный пакет отката отличается от сохранённого точного пакета"
fi
for archive in "$pkg" "$previous"; do
    size=$(stat -Lc '%s' "$archive")
    ((size > 0 && size <= 100*1024*1024)) || die "размер пакета вне допустимого диапазона"
done

# Only the installer-managed environment declaration, not arbitrary shell code.
port= origin= active=$state/connect-hub.sqlite seen_db=0
engine=0 vless=0 trojan=0 vmess=0 urls=0 grpc=0 hy2=0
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
        CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray)
            ((engine == 0)) || die "повторяющийся параметр Xray"
            engine=1 ;;
        CONNECT_HUB_XRAY_PUBLISHED_WS=true)
            ((vless == 0)) || die "повторяющийся параметр VLESS"
            vless=1 ;;
        CONNECT_HUB_XRAY_PUBLISHED_TROJAN=true)
            ((trojan == 0)) || die "повторяющийся параметр Trojan"
            trojan=1 ;;
        CONNECT_HUB_XRAY_PUBLISHED_VMESS=true)
            ((vmess == 0)) || die "повторяющийся параметр VMess"
            vmess=1 ;;
        CONNECT_HUB_XRAY_PUBLISHED_GRPC=true)
            ((grpc == 0)) || die "повторяющийся параметр gRPC"
            grpc=1 ;;
        CONNECT_HUB_HY2_MANAGED=true)
            ((hy2 == 0)) || die "повторяющийся параметр Hysteria2"
            hy2=1 ;;
        CONNECT_HUB_SUBSCRIPTION_URLS=true)
            ((urls == 0)) || die "повторяющийся параметр URL подписок"
            urls=1 ;;
        ""|"#"*) ;;
        *) die "неизвестный параметр службы RE; конфигурацию не меняю" ;;
    esac
done <"$config"
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port >= 1024 && port <= 65535)) ||
    die "некорректный локальный порт панели"
file=${active#"$state/"}
[[ $active == "$state/$file" && $file =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*\.sqlite$ && -f $active && ! -L $active ]] || die "не найден отдельный SQLite RE"
ca=()
owned_file() {
    [[ -f $1 && ! -L $1 && $(stat -c '%u:%a' "$1") == "$2" ]]
}
known_dropin() {
    owned_file "$1" 0:644 &&
        printf '%s  %s\n' "$2" "$1" | sha256sum -c --status
}
hy2_dropin=/etc/systemd/system/connect-hub-re.service.d/40-managed-hy2.conf
hy2_fingerprint=
hy2_files() {
    sha256sum "$config_dir/hy2/publication.json" "$config_dir/hy2/server.pem" \
        "$config_dir/hy2/server.key" /usr/lib/connect-hub-re/shoes "$hy2_dropin"
}
check_hy2_deployment() {
    ((hy2)) || return 0
    local expected current_files
    owned_file /usr/lib/systemd/system/connect-hub-re.service 0:644 &&
        printf '%s  %s\n' '50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf' /usr/lib/systemd/system/connect-hub-re.service | sha256sum -c --status || return 1
    owned_file "$hy2_dropin" 0:644 || return 1
    expected=$(runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$bin" check-hy2-deployment) || return 1
    [[ -n $expected ]] && cmp -s "$hy2_dropin" <(printf '%s\n' "$expected") || return 1
    current_files=$(hy2_files) || return 1
    [[ -z $hy2_fingerprint || $current_files == "$hy2_fingerprint" ]]
}
check_hy2_loaded() {
    ((hy2)) || return 0
    [[ $(systemctl show -p DropInPaths --value "$service") == "$hy2_dropin" ]]
}
if [[ $origin == "http://127.0.0.1:$port" ]]; then
    [[ $engine$vless$trojan$vmess$urls$grpc == 000000 ]] || die "нестандартная настройка локальной службы"
    if ((hy2)); then
        [[ $panel_dropins == "$hy2_dropin" ]] && check_hy2_deployment ||
            die "управляемая политика Hysteria2 не прошла проверку; обновление не начато"
        hy2_fingerprint=$(hy2_files)
    else
        [[ -z $panel_dropins ]] || die "нестандартная настройка локальной службы"
    fi
elif [[ $origin =~ ^https://([a-z0-9.-]+):([1-9][0-9]{3,4})$ ]]; then
    ((hy2 == 0)) || die "совместное обновление управляемого Hysteria2 и HTTPS пока не поддерживается"
    https=1
    host=${BASH_REMATCH[1]} public_port=${BASH_REMATCH[2]}
    [[ ${#host} -le 253 && $host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] &&
        ((public_port >= 1024 && public_port <= 65535 && public_port != port)) ||
        die "некорректный управляемый адрес HTTPS"
    fragment=$(systemctl show -p FragmentPath --value "$proxy")
    [[ -n $fragment && $(readlink -f -- "$fragment") == /usr/lib/systemd/system/connect-hub-re-https.service ]] &&
        systemctl is-active --quiet "$proxy" || die "не найдена работающая отдельная служба HTTPS RE"
    proxy_dropins=$(systemctl show -p DropInPaths --value "$proxy")
    acme=0 trusted=0
    if [[ -n $proxy_dropins ]]; then
        [[ $proxy_dropins == /etc/systemd/system/connect-hub-re-https.service.d/30-acme.conf ]] &&
            known_dropin "$proxy_dropins" 2d49cae300b9984e53b0c2d5977140cb1acb0fce313f0da9c6f5bbc2f7ba74a5 ||
            die "нестандартное переопределение HTTPS; не меняю его"
        acme=1
    fi
    if [[ $engine$vless$trojan$vmess == 1111 ]]; then
        [[ $panel_dropins == /etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf ]] &&
            known_dropin "$panel_dropins" 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 ||
            die "нестандартное переопределение панели; не меняю его"
        # Managed ACME uses the same published routes; the fixed-certificate
        # renderer needs the trusted flag only when ACME is off.
        trusted=$((1-acme))
    else
        [[ $engine$vless$trojan$vmess == 0000 && -z $panel_dropins && $acme == 0 ]] ||
            die "нестандартная конфигурация сетевых компонентов"
    fi
    # Upgrades preserve the exact installed frontend. Recognize only the
    # historical and privacy-filtered managed templates, never a custom one.
    known_renderer() {
        owned_file "$1" 0:755 &&
            printf '%s  %s\n' "$2" "$1" | sha256sum -c --status
    }
    renderer=/usr/lib/connect-hub-re/render-https.sh
    legacy=/usr/lib/connect-hub-re/render-https-v1.sh
    previous_renderer=/usr/lib/connect-hub-re/render-https-v2.sh
    if ! known_renderer "$renderer" a03abaa8c7071d1c2340f87e8ce3a0c964e2d3ec0f39a7e6800d4d795e29015e &&
        ! known_renderer "$renderer" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637 &&
        ! known_renderer "$renderer" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29; then
        die "неизвестный шаблон HTTPS; не меняю его"
    fi
    owned_file "$config_dir/https.caddy" 0:644 ||
        die "неизвестный файл HTTPS; не меняю его"
    matched=0 hardened=0 grpc_edge=0
    for template in "$renderer" "$previous_renderer" "$legacy"; do
        if known_renderer "$template" a03abaa8c7071d1c2340f87e8ce3a0c964e2d3ec0f39a7e6800d4d795e29015e ||
            known_renderer "$template" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637 ||
            known_renderer "$template" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29; then
            if cmp -s "$config_dir/https.caddy" <(bash "$template" \
                "$host" "$public_port" "$port" "$state/tls" "$acme" "$trusted"); then
                matched=1
                if known_renderer "$template" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637; then hardened=1; fi
                if known_renderer "$template" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29; then hardened=1; grpc_edge=1; fi
                break
            fi
        fi
    done
    ((matched)) || die "HTTPS не совпадает с конфигурацией мастера; не меняю её"
    if ((grpc)); then
        ((grpc_edge && (trusted || acme) && port != 19093 && public_port != 19093)) || die "gRPC требует соответствующего доверенного HTTPS-шаблона"
    fi
    if ((urls)); then
        ((hardened && (trusted || acme))) || die "URL подписок требуют доверенного HTTPS с защитой журналов"
    fi
    if ((acme == 0 && trusted == 0)); then
        [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ && -f $state/tls/cert.pem && ! -L $state/tls/cert.pem ]] ||
            die "демонстрационный сертификат не найден"
        ca=(--cacert "$state/tls/cert.pem")
    fi
else
    die "неизвестный адрес панели"
fi

health_ok() {
    [[ $1 == *'"product":"Connect Hub Rust Edition"'* && $1 == *'"storage":"ready"'* ]]
}
probe() {
    local health
    systemctl is-active --quiet "$service" || return 1
    health=$(curl --noproxy '*' -fsS --max-time 2 "http://127.0.0.1:$port/api/v1/health") || return 1
    health_ok "$health" || return 1
    if ((https)); then
        systemctl is-active --quiet "$proxy" || return 1
        health=$(curl --noproxy '*' -fsS --max-time 2 "${ca[@]}" \
            --connect-to "$host:$public_port:127.0.0.1:$public_port" "$origin/api/v1/health") || return 1
        health_ok "$health" || return 1
    fi
}
stop_panel() {
    if ((https)); then systemctl stop "$proxy" || return 1; fi
    systemctl stop "$service"
}
start_panel() {
    systemctl start "$service" || return 1
    if ((https)); then systemctl start "$proxy" || return 1; fi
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
atomic_current() {
    local tmp
    tmp=$(mktemp "$recovery/.current.XXXXXXXX") || return
    if ! install -m 0600 "$1" "$tmp" || ! sync -f "$tmp" || ! mv -fT -- "$tmp" "$current"; then
        rm -f -- "$tmp"
        return 1
    fi
    sync -f "$recovery"
}
restore_current() {
    if ((has_current)); then
        atomic_current "$tx/previous.current"
    elif [[ -e $current || -L $current ]]; then
        # The only manifest this transaction may have created.
        [[ -f $current && ! -L $current ]] && cmp -s "$current" "$tx/next.current" && rm -- "$current" && sync -f "$recovery"
    fi
}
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
        if stop_panel &&
            { ((changed == 0)) || dpkg -i --force-downgrade "$tx/previous.deb"; } &&
            atomic_env "$tx/previous.env" &&
            check_hy2_deployment &&
            systemctl daemon-reload &&
            check_hy2_loaded &&
            start_panel &&
            wait_for_panel &&
            restore_current; then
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
if ((has_current)); then install -m 0600 "$current" "$tx/previous.current"; fi
printf '%s %s\n' "${tx##*/}" "${hash,,}" >"$tx/next.current"
install -m 0600 "$config" "$tx/previous.env"
printf '%s\n' "$active" >"$tx/previous-database"
new_db=$state/upgrade-${tx##*.}.sqlite
# Retain the exact recognized installer configuration; change only the
# active SQLite path. The original source is copied by the OLD binary
# before the package is replaced, so validation uses the old schema.
awk '!/^CONNECT_HUB_DATABASE=/' "$tx/previous.env" >"$tx/next.env"
printf 'CONNECT_HUB_DATABASE=%s\n' "$new_db" >>"$tx/next.env"

phase=updating
stop_panel
runuser -u "$name" -- "$bin" --database "$active" backup-db --destination "$new_db"
changed=1
dpkg -i "$tx/next.deb"
check_hy2_deployment || die "новая версия не приняла неизменную политику Hysteria2"
atomic_env "$tx/next.env"
systemctl daemon-reload
check_hy2_loaded || die "неожиданное переопределение службы Hysteria2"
start_panel
wait_for_panel || die "новая версия не отвечает (journalctl -u $service)"
atomic_current "$tx/next.current" || die "не удалось сохранить указатель проверенного пакета"
phase=complete
printf 'Обновлено: %s. Войди снова: предыдущие сеансы не переносились.\n' "$next"
printf 'Исходная база сохранена: %s\n' "$active"
printf 'Предыдущий пакет и настройки сохранены: %s\n' "$tx"
