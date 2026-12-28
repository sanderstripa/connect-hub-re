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
    echo 'Isolated Debian 13 and standard-support Ubuntu LTS, amd64/arm64 candidates. Advanced HTTPS/private topology: Debian 13 amd64 only.'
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
arch=$(dpkg --print-architecture)
case "$ID:$VERSION_ID:$arch" in
    debian:13:amd64|debian:13:arm64|ubuntu:22.04:amd64|ubuntu:22.04:arm64|ubuntu:24.04:amd64|ubuntu:24.04:arm64|ubuntu:26.04:amd64|ubuntu:26.04:arm64) ;;
    *) die "unsupported candidate OS or architecture" ;;
esac
advanced_platform=0
if [[ $ID == debian && $VERSION_ID == 13 && $arch == amd64 ]]; then advanced_platform=1; fi
[[ -d /run/systemd/system ]] || die "systemd не запущен"
for required in curl sha256sum flock runuser; do command -v "$required" >/dev/null || die "нет команды $required"; done
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die "другой экземпляр установки или обновления уже запущен"
[[ -d $state && ! -L $state && -d $config_dir && ! -L $config_dir && -f $config && ! -L $config ]] || die "нужна отдельная установленная панель RE"
[[ $(stat -c '%u:%a' "$config_dir") == 0:755 && $(stat -c '%u:%a' "$config") == 0:600 ]] || die "нестандартные права на конфигурацию RE; не меняю её"
fragment=$(systemctl show -p FragmentPath --value "$service")
[[ -n $fragment && $(readlink -f -- "$fragment") == /usr/lib/systemd/system/connect-hub-re.service ]] || die "установлена нестандартная служба RE"
private_dropin=/etc/systemd/system/$service.d/60-private-network.conf
private_dir=$config_dir/private-network
private_freeze=/run/lock/connect-hub-re-network-maintenance
private_active=/run/connect-hub-re-network/active
private_mode=0
private_frozen=0
raw_panel_dropins=$(systemctl show -p DropInPaths --value "$service")
if [[ $raw_panel_dropins == "$private_dropin" || $raw_panel_dropins == *" $private_dropin" ]]; then private_mode=1; fi
panel_engine_dropins(){
    local paths
    paths=$(systemctl show -p DropInPaths --value "$service") || return 1
    if ((private_mode)); then
        [[ $paths == "$private_dropin" || $paths == *" $private_dropin" ]] || return 1
        paths=${paths%"$private_dropin"}; paths=${paths% }
    fi
    printf '%s' "$paths"
}
panel_dropins=$(panel_engine_dropins) || die "неизвестная политика личной сети"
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
primary_xray=0 primary_sudoku=0 primary_sudoku_binary=0 primary_mtproto=0 primary_telemt_binary=0 primary_wildcard=0
primary_units=()
primary_frozen=0
primary_marker=$config_dir/primary-maintenance
[[ ! -e $primary_marker && ! -L $primary_marker ]] || die "primary maintenance already active; inspect recovery first"
engine=0 vless=0 trojan=0 vmess=0 urls=0 grpc=0 hy2=0 worker_mode=0 tuic=0 tuic_worker=0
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
        CONNECT_HUB_XRAY_WORKER=true)
            ((primary_xray == 0)) || die "duplicate Xray worker"
            primary_xray=1 ;;
        CONNECT_HUB_SUDOKU_BINARY=/usr/lib/connect-hub-re/sudoku)
            ((primary_sudoku_binary == 0)) || die "duplicate Sudoku binary"
            primary_sudoku_binary=1 ;;
        CONNECT_HUB_SUDOKU_WORKER=true)
            ((primary_sudoku == 0)) || die "duplicate Sudoku worker"
            primary_sudoku=1 ;;
        CONNECT_HUB_ALLOW_SUDOKU_WILDCARD=true)
            ((primary_wildcard == 0)) || die "duplicate Sudoku acknowledgement"
            primary_wildcard=1 ;;
        CONNECT_HUB_TELEMT_BINARY=/usr/lib/connect-hub-re/telemt)
            ((primary_telemt_binary == 0)) || die "duplicate Telemt binary"
            primary_telemt_binary=1 ;;
        CONNECT_HUB_MTPROTO_WORKER=true)
            ((primary_mtproto == 0)) || die "duplicate MTProto worker"
            primary_mtproto=1 ;;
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
        CONNECT_HUB_HY2_WORKER=true)
            ((worker_mode == 0)) || die "повторяющийся параметр отдельной службы Hysteria2"
            worker_mode=1 ;;
        CONNECT_HUB_TUIC_WORKER=true)
            ((tuic_worker == 0)) || die "повторяющийся параметр отдельной службы TUIC"
            tuic_worker=1 ;;
        CONNECT_HUB_TUIC_MANAGED=true)
            ((tuic == 0)) || die "повторяющийся параметр TUIC"
            tuic=1 ;;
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
((!tuic_worker || (worker_mode && !hy2 && !tuic))) || die "отдельная служба TUIC требует проверенной совместной конфигурации"
(((!primary_xray || engine) && primary_sudoku == primary_sudoku_binary && primary_sudoku == primary_wildcard && primary_mtproto == primary_telemt_binary)) ||
    die "inconsistent dedicated primary configuration"
if ((primary_xray)); then primary_units+=(xray); fi
if ((primary_sudoku)); then primary_units+=(sudoku); fi
if ((primary_mtproto)); then primary_units+=(mtproto); fi
if ((!advanced_platform)); then
    [[ -z $panel_dropins &&
        $private_mode$hy2$tuic$worker_mode$tuic_worker$vless$trojan$vmess$urls$grpc == 0000000000 &&
        $engine == "$primary_xray" ]] ||
        die "only standard isolated candidate upgrades are supported on this platform"
fi
ca=()
owned_file() {
    [[ -f $1 && ! -L $1 && $(stat -c '%u:%a' "$1") == "$2" ]]
}
known_dropin() {
    owned_file "$1" 0:644 &&
        printf '%s  %s\n' "$2" "$1" | sha256sum -c --status
}

private_network_files(){
    local expected paths
    paths=$(systemctl show -p DropInPaths --value "$service") || return 1
    if ((!private_mode)); then
        [[ ! -e $private_dropin && ! -L $private_dropin && $paths != *"$private_dropin"* ]] || return 1
        return 0
    fi
    [[ $paths == "$private_dropin" || $paths == *" $private_dropin" ]] &&
        owned_file "$private_dropin" 0:644 || return 1
    expected=$(runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$bin" check-private-network-deployment) || return 1
    [[ -n $expected ]] && cmp -s "$private_dropin" <(printf '%s\n' "$expected") || return 1
    sha256sum "$private_dropin" "$private_dir/"*
}
private_fingerprint=$(private_network_files) || die "неизвестная политика личной сети; обновление не начато"
check_private_network(){
    local actual
    actual=$(private_network_files) || return 1
    [[ $actual == "$private_fingerprint" ]]
}
# GeoData is root-managed alongside the engine, not replaced by a panel
# upgrade. Preserve exact known files or the legacy absent pair.
geodata_files() {
    local ip=/usr/lib/connect-hub-re/geoip.dat site=/usr/lib/connect-hub-re/geosite.dat
    for f in "$ip" "$site"; do
        if [[ ! -e $f && ! -L $f ]]; then printf '%s absent\n' "$f"; continue; fi
        owned_file "$f" 0:644 || return 1
        sha256sum "$f" || return 1
    done
}
geodata_fingerprint=
if ((engine)); then
    geodata_fingerprint=$(geodata_files) || die "неизвестные файлы GeoData; не меняю установку"
fi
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
    [[ $(panel_engine_dropins) == "$hy2_dropin" ]]
}
# Managed local-only TUIC: preserve its exact fixed endpoint, host allowlist,
# native engine, TLS identity and service-account identity across the transaction.
tuic_dropin=/etc/systemd/system/connect-hub-re.service.d/45-managed-tuic.conf
tuic_fingerprint=
tuic_identity=
tuic_files() {
    sha256sum "$config_dir/tuic/publication.json" "$config_dir/tuic/server.pem" \
        "$config_dir/tuic/server.key" /usr/lib/connect-hub-re/tuic-server "$tuic_dropin"
}
tuic_account() {
    local uid gid
    uid=$(id -u "$name") && gid=$(id -g "$name") || return 1
    [[ $uid != 0 && $gid != 0 ]] || return 1
    printf '%s:%s' "$uid" "$gid"
}
check_tuic_deployment() {
    ((tuic)) || return 0
    local expected current_files identity
    identity=$(tuic_account) || return 1
    [[ -z $tuic_identity || $identity == "$tuic_identity" ]] || return 1
    known_dropin /usr/lib/systemd/system/connect-hub-re.service 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf &&
        owned_file "$tuic_dropin" 0:644 || return 1
    local dir=${tuic_dropin%/*}
    [[ -d $dir && ! -L $dir && $(stat -c '%u:%a' "$dir") == 0:755 ]] || return 1
    # Reject even extra inactive files; the runtime uses this exact directory.
    [[ $(find "$dir" -mindepth 1 -maxdepth 1 -printf '%f\n') == "${tuic_dropin##*/}" ]] || return 1
    expected=$(runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$bin" check-tuic-deployment) || return 1
    [[ -n $expected ]] && cmp -s "$tuic_dropin" <(printf '%s\n' "$expected") || return 1
    current_files=$(tuic_files) || return 1
    [[ -z $tuic_fingerprint || $current_files == "$tuic_fingerprint" ]]
}
check_tuic_loaded() {
    ((tuic)) || return 0
    [[ $(readlink -f -- "$(systemctl show -p FragmentPath --value "$service")") == /usr/lib/systemd/system/connect-hub-re.service &&
       $(panel_engine_dropins) == "$tuic_dropin" ]]
}
tuic_idle() {
    ((tuic)) || return 0
    local cg main
    cg=$(systemctl show -p ControlGroup --value "$service") &&
        main=$(systemctl show -p MainPID --value "$service") || return 1
    [[ $cg == "/system.slice/$service" && $main =~ ^[1-9][0-9]*$ &&
       $(cat "/sys/fs/cgroup$cg/cgroup.procs") == "$main" ]]
}
# The worker variant is a separate, fixed-certificate trusted installation.
# The same exact unit and root policy must survive both update and rollback.
worker_name=$name-hy2
worker=$worker_name.service
worker_unit=/etc/systemd/system/$worker
worker_policy=$worker_unit.d/30-policy.conf
worker_dependency=/etc/systemd/system/$service.d/40-hy2-worker.conf
xray_dropin=/etc/systemd/system/$service.d/30-published-vless.conf
worker_socket=/run/$worker_name/control.sock
worker_fingerprint=
worker_id=
tw_name=$name-tuic
tw=$tw_name.service
tw_unit=/etc/systemd/system/$tw
tw_policy=$tw_unit.d/30-policy.conf
tw_dependency=/etc/systemd/system/$service.d/50-tuic-worker.conf
tw_socket=/run/$tw_name/control.sock
expected_worker_dropins="$xray_dropin $worker_dependency"
if ((tuic_worker)); then expected_worker_dropins+=" $tw_dependency"; fi
worker_files() {
    if ((tuic_worker)); then
        sha256sum "$config_dir/tuic/publication.json" "$config_dir/tuic/server.pem" \
            "$config_dir/tuic/server.key" /usr/lib/connect-hub-re/tuic-server "$tw_unit" "$tw_policy" "$tw_dependency" || return 1
    fi
    sha256sum "$config_dir/hy2/publication.json" "$config_dir/hy2/server.pem" \
        "$config_dir/hy2/server.key" /usr/lib/connect-hub-re/shoes "$worker_unit" \
        "$worker_policy" "$worker_dependency" "$xray_dropin" "$config_dir/https.caddy" \
        "$state/tls/cert.pem" "$state/tls/key.pem" /usr/lib/connect-hub-re/xray /usr/lib/connect-hub-re/caddy
}
worker_accounts() {
    local pu pg wu wg
    pu=$(id -u "$name") && pg=$(id -g "$name") &&
        wu=$(id -u "$worker_name") && wg=$(id -g "$worker_name") || return 1
    [[ $pu != 0 && $pg != 0 && $wu != 0 && $wg != 0 && $pu != "$wu" && $pg != "$wg" ]] || return 1
    printf '%s:%s:%s:%s' "$pu" "$pg" "$wu" "$wg"
    if ((tuic_worker)); then
        local tu tg
        tu=$(id -u "$tw_name") && tg=$(id -g "$tw_name") || return 1
        [[ $tu != 0 && $tg != 0 && $tu != "$pu" && $tu != "$wu" &&
           $tg != "$pg" && $tg != "$wg" ]] || return 1
        printf ':%s:%s' "$tu" "$tg"
    fi
}
verified_managed_xray(){
    local binary=/usr/lib/connect-hub-re/xray manifest=/usr/lib/connect-hub-re/core-xray.assets version digest ip site actual
    actual=$(sha256sum "$binary") || return 1
    actual=${actual%% *}
    [[ $actual == e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d ]] && return 0
    owned_file "$manifest" 0:644 || return 1
    read -r version digest ip site < "$manifest" || return 1
    [[ $version =~ ^v?[0-9][A-Za-z0-9.+-]{1,79}$ && $digest == "$actual" ]]
}
check_worker_deployment() {
    ((worker_mode)) || return 0
    local expected current_files accounts
    accounts=$(worker_accounts) || return 1
    [[ -z $worker_id || $worker_id == "$accounts" ]] || return 1
    known_dropin /usr/lib/systemd/system/connect-hub-re.service 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf &&
        known_dropin /usr/lib/systemd/system/connect-hub-re-https.service dd719a12b51a91bf8443b1ba90b7d9a2bba685d420e9773bf4cf4ceebecb6223 &&
        known_dropin /usr/lib/connect-hub-re/connect-hub-re-hy2.service 63b6b4fb982e80f86bbfaa9fef7c385edc2a4bfdaa137f4cf33926f1cfc6aa06 &&
        known_dropin "$worker_unit" 63b6b4fb982e80f86bbfaa9fef7c385edc2a4bfdaa137f4cf33926f1cfc6aa06 &&
        known_dropin "$xray_dropin" 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 &&
        known_dropin "$worker_dependency" e8642cf47ae2436c9ca0598ec4c5a0fe9d095be6b32c68002b6c088bb50684d8 &&
        owned_file "$worker_policy" 0:644 &&
        owned_file /usr/lib/connect-hub-re/xray 0:755 &&
        verified_managed_xray || return 1
    [[ -d $worker_unit.d && ! -L $worker_unit.d && $(stat -c '%u:%a' "$worker_unit.d") == 0:755 &&
       -d $state/tls && ! -L $state/tls ]] &&
       owned_file "$state/tls/cert.pem" "$(id -u "$name"):600" &&
       owned_file "$state/tls/key.pem" "$(id -u "$name"):600" &&
       owned_file /usr/lib/connect-hub-re/caddy 0:755 &&
       owned_file "$config_dir/https.caddy" 0:644 || return 1
    expected=$(runuser -u "$worker_name" -- env -i PATH=/usr/bin:/bin "$bin" check-hy2-deployment) || return 1
    [[ -n $expected ]] && cmp -s "$worker_policy" <(printf '%s\n' "$expected") || return 1
    # Test separation using the actual groups granted to each service.
    runuser -u "$name" -- test ! -r "$config_dir/hy2/server.key" &&
        runuser -u "$worker_name" -g "$worker_name" -G "$name" -- test ! -r "$active" &&
        runuser -u "$worker_name" -g "$worker_name" -G "$name" -- test ! -r "$state/tls/key.pem" || return 1
    if [[ -n ${new_db:-} && -f $new_db ]]; then
        runuser -u "$worker_name" -g "$worker_name" -G "$name" -- test ! -r "$new_db" || return 1
    fi
    if ((tuic_worker)); then
        local panel_dir=${xray_dropin%/*} expected_files=$'30-published-vless.conf\n40-hy2-worker.conf\n50-tuic-worker.conf'
        if ((private_mode)); then expected_files+=$'\n60-private-network.conf'; fi
        [[ -d $panel_dir && ! -L $panel_dir && $(stat -c '%u:%a' "$panel_dir") == 0:755 &&
           $(find "$panel_dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort) == "$expected_files" ]] || return 1
        known_dropin /usr/lib/connect-hub-re/connect-hub-re-tuic.service 1d3e5d13f943310577fc8193eedbfad348cb7bd0756c4f12fcedc49dd137be13 &&
            known_dropin "$tw_unit" 1d3e5d13f943310577fc8193eedbfad348cb7bd0756c4f12fcedc49dd137be13 &&
            known_dropin "$tw_dependency" 04edb54e410599647732a634db12e4c7d30ed180bf0524e7c1a47f43e5f12133 &&
            owned_file /usr/lib/connect-hub-re/tuic-server 0:755 &&
            printf '%s  %s\n' d056071a146c04ab8d4455a3798f31f39072f19e209e508595f1879e2d6b372c /usr/lib/connect-hub-re/tuic-server | sha256sum -c --status &&
            owned_file "$tw_policy" 0:644 &&
            [[ -d $tw_unit.d && ! -L $tw_unit.d && $(stat -c '%u:%a' "$tw_unit.d") == 0:755 &&
               $(find "$tw_unit.d" -mindepth 1 -maxdepth 1 -printf '%f\n') == 30-policy.conf ]] || return 1
        expected=$(runuser -u "$tw_name" -- env -i PATH=/usr/bin:/bin "$bin" check-tuic-deployment) || return 1
        [[ -n $expected ]] && cmp -s "$tw_policy" <(printf '%s\n' "$expected") || return 1
        runuser -u "$name" -- test ! -r "$config_dir/tuic/server.key" &&
            runuser -u "$worker_name" -g "$worker_name" -G "$name" -- test ! -r "$config_dir/tuic/server.key" &&
            runuser -u "$tw_name" -g "$tw_name" -G "$name" -- test ! -r "$config_dir/hy2/server.key" &&
            runuser -u "$tw_name" -g "$tw_name" -G "$name" -- test ! -r "$active" &&
            runuser -u "$tw_name" -g "$tw_name" -G "$name" -- test ! -r "$state/tls/key.pem" || return 1
        if [[ -n ${new_db:-} && -f $new_db ]]; then
            runuser -u "$tw_name" -g "$tw_name" -G "$name" -- test ! -r "$new_db" || return 1
        fi
    fi
    current_files=$(worker_files) || return 1
    [[ -z $worker_fingerprint || $current_files == "$worker_fingerprint" ]]
}
check_worker_loaded() {
    ((worker_mode)) || return 0
    [[ $(systemctl show -p FragmentPath --value "$worker") == "$worker_unit" &&
       $(systemctl show -p DropInPaths --value "$worker") == "$worker_policy" &&
       $(readlink -f -- "$(systemctl show -p FragmentPath --value "$service")") == /usr/lib/systemd/system/connect-hub-re.service &&
       $(readlink -f -- "$(systemctl show -p FragmentPath --value "$proxy")") == /usr/lib/systemd/system/connect-hub-re-https.service &&
       $(panel_engine_dropins) == "$expected_worker_dropins" &&
       -z $(systemctl show -p DropInPaths --value "$proxy") ]] || return 1
    if ((tuic_worker)); then
        [[ $(systemctl show -p FragmentPath --value "$tw") == "$tw_unit" &&
           $(systemctl show -p DropInPaths --value "$tw") == "$tw_policy" ]] || return 1
    fi
}
worker_ready() {
    ((worker_mode)) || return 0
    systemctl is-active --quiet "$worker" &&
        [[ -S $worker_socket && ! -L $worker_socket &&
           $(stat -c '%u:%g:%a' "$worker_socket") == "$(id -u "$worker_name"):$(id -g "$name"):660" &&
           $(systemctl show -p ControlGroup --value "$worker") == /system.slice/$worker &&
           $(systemctl show -p ControlGroup --value "$service") == /system.slice/$service ]] || return 1
    if ((tuic_worker)); then
        systemctl is-active --quiet "$tw" &&
            [[ -S $tw_socket && ! -L $tw_socket &&
               $(stat -c '%u:%g:%a' "$tw_socket") == "$(id -u "$tw_name"):$(id -g "$name"):660" &&
               $(systemctl show -p ControlGroup --value "$tw") == /system.slice/$tw ]] || return 1
    fi
}
worker_idle() {
    ((worker_mode)) || return 0
    local unit cg main
    local units=("$service" "$worker")
    if ((tuic_worker)); then units+=("$tw"); fi
    for unit in "${units[@]}"; do
        cg=$(systemctl show -p ControlGroup --value "$unit") &&
            main=$(systemctl show -p MainPID --value "$unit") || return 1
        [[ $cg == "/system.slice/$unit" && $main =~ ^[1-9][0-9]*$ &&
           $(cat "/sys/fs/cgroup$cg/cgroup.procs") == "$main" ]] || return 1
    done
}
# Root configuration and exact core bytes must survive both upgrade and
# rollback. Only the standard isolated topology is supported here.
primary_spec() {
    case "$1" in
      xray) primary_core=xray; primary_args=; primary_hash=b271cd520cbd970f4dad69792aa0acf186e8ced7681f52c37ac92d56d6853f77 ;;
      sudoku) primary_core=sudoku; primary_args=--allow-sudoku-wildcard; primary_hash=91e2d9a7031c02aa05b939112dbab529f0237a6ad844e39ccecb35781def6caa ;;
      mtproto) primary_core=telemt; primary_args=; primary_hash=58f605ebed603c3a623200d86c5e950547fbcde5e0bdfffdb7f8e93f411577ad ;;
      *) return 1 ;;
    esac
    primary_binary=/usr/lib/$name/$primary_core
    primary_unit=$name-$1.service
}
primary_files() {
    local kind file
    for kind in "${primary_units[@]}"; do
        primary_spec "$kind" || return 1
        file=/usr/lib/systemd/system/$primary_unit
        known_dropin "$file" "$primary_hash" &&
          owned_file "$primary_binary" 0:755 &&
          owned_file "$config_dir/primary-$kind" 0:600 &&
          cmp -s "$config_dir/primary-$kind" <(printf 'ENGINE_BINARY=%s\nENGINE_ARGS=%s\n' "$primary_binary" "$primary_args") || return 1
        sha256sum "$file" "$primary_binary" "$config_dir/primary-$kind" || return 1
        id "$name-$kind" || return 1
    done
}
primary_idle() {
    local kind
    for kind in "${primary_units[@]}"; do
        primary_spec "$kind" || return 1
        [[ $(systemctl show -p FragmentPath --value "$primary_unit" | xargs -r readlink -f) == /usr/lib/systemd/system/$primary_unit &&
           -z $(systemctl show -p DropInPaths --value "$primary_unit") &&
           $(systemctl is-enabled "$primary_unit") == enabled ]] || return 1
        systemctl is-active --quiet "$primary_unit" || return 1
        local args=()
        if [[ -n $primary_args ]]; then args+=("$primary_args"); fi
        runuser -u "$name" -- env -i PATH=/usr/bin:/bin "$bin" check-primary-worker "$kind" --binary "$primary_binary" "${args[@]}" >/dev/null || return 1
        [[ ! -e /var/lib/$name-$kind/intent.json && ! -L /var/lib/$name-$kind/intent.json ]] || return 1
    done
}
primary_fingerprint=$(primary_files) || die "unknown primary worker configuration"
primary_unchanged() {
    local actual
    actual=$(primary_files) || return 1
    [[ $actual == "$primary_fingerprint" ]]
}
if [[ $origin == "http://127.0.0.1:$port" ]]; then
    [[ $engine == "$primary_xray" && $vless$trojan$vmess$urls$grpc$worker_mode == 000000 ]] || die "нестандартная настройка локальной службы"
    if ((${#primary_units[@]})); then
        ((private_mode == 0 && hy2 == 0 && tuic == 0 && tuic_worker == 0)) &&
          known_dropin /usr/lib/systemd/system/connect-hub-re.service 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf &&
          primary_idle || die "stop all dedicated primary cores before isolated update"
    fi
    ((hy2 + tuic <= 1)) || die "одновременные локальные TUIC и Hysteria2 не поддерживаются"
    if ((tuic)); then
        [[ $panel_dropins == "$tuic_dropin" ]] && check_tuic_loaded && check_tuic_deployment && tuic_idle ||
            die "управляемая политика TUIC не прошла проверку или ядро запущено; обновление не начато"
        tuic_identity=$(tuic_account)
        tuic_fingerprint=$(tuic_files)
    elif ((hy2)); then
        [[ $panel_dropins == "$hy2_dropin" ]] && check_hy2_deployment ||
            die "управляемая политика Hysteria2 не прошла проверку; обновление не начато"
        hy2_fingerprint=$(hy2_files)
    else
        [[ -z $panel_dropins ]] || die "нестандартная настройка локальной службы"
    fi
elif [[ $origin =~ ^https://([a-z0-9.-]+):([1-9][0-9]{3,4})$ ]]; then
    host=${BASH_REMATCH[1]} public_port=${BASH_REMATCH[2]}
    ((hy2 == 0 && tuic == 0)) || die "совместное обновление локальных управляемых ядер и HTTPS пока не поддерживается"
    ((primary_xray == 0 || (vless == 0 && trojan == 0 && vmess == 0))) || die "dedicated Xray conflicts with published legacy edge"
    primary_idle || die "stop all dedicated primary cores before HTTPS update"
    https=1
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
        expected_panel_dropins=$xray_dropin
        if ((worker_mode)); then expected_panel_dropins=$expected_worker_dropins; fi
        [[ $panel_dropins == "$expected_panel_dropins" ]] &&
            known_dropin "$xray_dropin" 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 ||
            die "нестандартное переопределение панели; не меняю его"
        # Managed ACME uses the same published routes; the fixed-certificate
        # renderer needs the trusted flag only when ACME is off.
        trusted=$((1-acme))
    else
        [[ $engine == "$primary_xray" && $vless$trojan$vmess$worker_mode == 0000 && -z $panel_dropins ]] ||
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
    grpc_renderer=/usr/lib/connect-hub-re/render-https-v3.sh
    if ! known_renderer "$renderer" a03abaa8c7071d1c2340f87e8ce3a0c964e2d3ec0f39a7e6800d4d795e29015e &&
        ! known_renderer "$renderer" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637 &&
        ! known_renderer "$renderer" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29 &&
        ! known_renderer "$renderer" 07604b9603ceb503f15d02b56c3ac7100c9decc2fe8de479b92180aaa93311d4; then
        die "неизвестный шаблон HTTPS; не меняю его"
    fi
    owned_file "$config_dir/https.caddy" 0:644 ||
        die "неизвестный файл HTTPS; не меняю его"
    matched=0 hardened=0 grpc_edge=0
    panel_renderer=/usr/lib/connect-hub-re/render-panel-https.sh
    if [[ $vless$trojan$vmess == 000 ]] && known_renderer "$panel_renderer" fbbbf4d19d393d6f661f961026cf73124b22b92cdf0c5a0f76bf00c5ff576b12 &&
        cmp -s "$config_dir/https.caddy" <(bash "$panel_renderer" "$host" "$public_port" "$port" "$state/tls" "$acme" 0); then
        matched=1 hardened=1
        if ((acme == 0)); then
            if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then match_name=(-verify_ip "$host"); else match_name=(-verify_hostname "$host"); fi
            if openssl verify -x509_strict -purpose sslserver "${match_name[@]}" -untrusted "$state/tls/cert.pem" "$state/tls/cert.pem" >/dev/null 2>&1; then trusted=1;
            elif ((urls)); then die "URL подписок требуют доверенного HTTPS с защитой журналов"; fi
        fi
    fi
    for template in "$renderer" "$grpc_renderer" "$previous_renderer" "$legacy"; do
        ((matched == 0)) || break
        if known_renderer "$template" a03abaa8c7071d1c2340f87e8ce3a0c964e2d3ec0f39a7e6800d4d795e29015e ||
            known_renderer "$template" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637 ||
            known_renderer "$template" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29 ||
            known_renderer "$template" 07604b9603ceb503f15d02b56c3ac7100c9decc2fe8de479b92180aaa93311d4; then
            if cmp -s "$config_dir/https.caddy" <(bash "$template" \
                "$host" "$public_port" "$port" "$state/tls" "$acme" "$trusted") ||
                # Recognize the one exact IP-SNI repair on a 1.0.0 static
                # frontend, so it can upgrade to the corrected renderer.
                { ((acme == 0)) && [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]] &&
                    known_renderer "$template" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29 &&
                    cmp -s "$config_dir/https.caddy" <(bash "$template" \
                        "$host" "$public_port" "$port" "$state/tls" "$acme" "$trusted" |
                        sed "/^    admin off$/a\\    default_sni $host"); }; then
                matched=1
                if known_renderer "$template" 58f060efa0f3f31094f863f9e0f188586a0bdb21b5e473b5f9c26f628a5d6637; then hardened=1; fi
                if known_renderer "$template" bd2053997c0a7357803fe6f529599b77fd87bfb3502ca06887db61acd6435a29 ||
                    known_renderer "$template" 07604b9603ceb503f15d02b56c3ac7100c9decc2fe8de479b92180aaa93311d4; then hardened=1; grpc_edge=1; fi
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
    if ((worker_mode)); then
        ((trusted && !acme && grpc && urls && grpc_edge && hardened)) ||
            die "отдельная служба требует точного доверенного HTTPS без ACME"
        check_worker_loaded && check_worker_deployment && worker_ready && worker_idle ||
            die "отдельная служба не прошла проверку; останови все ядра перед обновлением"
        worker_id=$(worker_accounts)
        worker_fingerprint=$(worker_files)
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
    check_private_network || return 1
    if ((engine)); then
        local current_geodata
        current_geodata=$(geodata_files) || return 1
        [[ $current_geodata == "$geodata_fingerprint" ]] || return 1
    fi
    worker_ready && primary_unchanged && primary_idle || return 1
    if ((https)); then
        systemctl is-active --quiet "$proxy" || return 1
        health=$(curl --noproxy '*' -fsS --max-time 2 "${ca[@]}" \
            --connect-to "$host:$public_port:127.0.0.1:$public_port" "$origin/api/v1/health") || return 1
        health_ok "$health" || return 1
    fi
}
stop_panel() {
    if ((https)); then systemctl stop "$proxy" || return 1; fi
    systemctl stop "$service" || return 1
    if ((worker_mode)); then systemctl stop "$worker" || return 1; fi
    if ((tuic_worker)); then systemctl stop "$tw" || return 1; fi
    local kind
    for kind in "${primary_units[@]}"; do
        systemctl stop "$name-$kind.service" || return 1
    done
}
reset_start_budget() {
    local unit=$1 loaded diagnostic
    # list-units only reports loaded units. A garbage-collected inactive
    # unit has no retained start-rate counter and reset-failed rejects it.
    # Do not suppress errors from a loaded unit or an unavailable manager.
    if diagnostic=$(systemctl reset-failed "$unit" 2>&1); then return 0; fi
    loaded=$(systemctl list-units --all --plain --no-legend --no-pager "$unit") || return 1
    if [[ -z $loaded ]]; then return 0; fi
    printf '%s\n' "$diagnostic" >&2
    return 1
}
start_panel() {
    # A verified maintenance transaction may replace a process that exhausted
    # systemd's start-rate limit on the failed candidate. Clear the counters
    # only for the exact services this transaction stopped, once per attempt.
    # Do not change their configured limits, automatic restart policy or units.
    local units=("$service")
    if ((https)); then units+=("$proxy"); fi
    if ((worker_mode)); then units+=("$worker"); fi
    if ((tuic_worker)); then units+=("$tw"); fi
    local unit kind
    for kind in "${primary_units[@]}"; do units+=("$name-$kind.service"); done
    for unit in "${units[@]}"; do reset_start_budget "$unit" || return 1; done
    if ((worker_mode)); then systemctl start "$worker" || return 1; fi
    if ((tuic_worker)); then systemctl start "$tw" || return 1; fi
    for kind in "${primary_units[@]}"; do systemctl start "$name-$kind.service" || return 1; done
    primary_unchanged && primary_idle || return 1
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
    elif [[ $phase == quiescing ]]; then
        # The panel was stopped but no worker/package/DB change occurred.
        # A core that was activated just before maintenance must stay running.
        if reset_start_budget "$service" && systemctl start "$service"; then
            rm -rf -- "$tx"
        else
            result=2
        fi
    elif [[ $phase == updating ]]; then
        echo 'Обновление не прошло. Восстанавливаю предыдущий пакет и его базу.' >&2
        if stop_panel &&
            { ((changed == 0)) || dpkg -i --force-downgrade "$tx/previous.deb"; } &&
            atomic_env "$tx/previous.env" &&
            check_hy2_deployment && check_worker_deployment && check_tuic_deployment &&
            systemctl daemon-reload &&
            check_hy2_loaded && check_worker_loaded && check_tuic_loaded &&
            start_panel &&
            wait_for_panel && check_worker_deployment && check_worker_loaded && check_tuic_deployment && check_tuic_loaded &&
            restore_current; then
            echo 'Предыдущая версия снова отвечает. Исходная база не заменялась.' >&2
        else
            printf 'Автоматический откат не подтверждён. Пакеты и конфигурация сохранены: %s\n' "$tx" >&2
            result=2
        fi
    fi
    if ((primary_frozen)); then
        if ((result!=2)); then
            rm -- "$primary_marker" && sync -f "$config_dir" || result=2
        else
            printf '%s\n' 'Primary maintenance remains blocked pending operator recovery.' >&2
        fi
    fi
    if ((private_frozen)); then
        if ((result!=2)); then
            rm -- "$private_freeze" || result=2
        else
            printf '%s\n' 'Личная сеть остаётся заблокированной до проверки оператором.' >&2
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
    [[ $(dpkg-deb -f "$candidate" Package) == "$name" && $(dpkg-deb -f "$candidate" Architecture) == "$arch" ]] ||
        die "это не нативный пакет Connect Hub RE для $arch"
done
for candidate in "$tx/next.deb" "$tx/previous.deb"; do
    if ((${#primary_units[@]})); then
        hash_panel=$(dpkg-deb --fsys-tarfile "$candidate" | tar -xOf - "./usr/lib/systemd/system/$service" | sha256sum | cut -d' ' -f1) || die "candidate lacks expected panel unit"
        [[ $hash_panel == 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf ]] || die "candidate changes isolated panel unit"
    fi
    for kind in "${primary_units[@]}"; do
        primary_spec "$kind"
        hash_unit=$(dpkg-deb --fsys-tarfile "$candidate" | tar -xOf - "./usr/lib/systemd/system/$primary_unit" | sha256sum | cut -d' ' -f1) || die "candidate lacks expected dedicated unit"
        [[ $hash_unit == "$primary_hash" ]] || die "candidate changes dedicated unit"
        listing=$(dpkg-deb --fsys-tarfile "$candidate" | tar -tf -)
        if grep -Fxq ".${primary_binary}" <<< "$listing" ||
            grep -Fxq ".$config_dir/primary-$kind" <<< "$listing"; then
            die "candidate overrides dedicated core or configuration"
        fi
    done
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

# Block new locally approved tunnel starts and remote node operations before
# checking active sessions; preserve the exact policy and restore on exit.
if ((private_mode)); then
    (set -o noclobber; : >"$private_freeze") || die "личная сеть уже в обслуживании"
    private_frozen=1
    [[ -d /run/connect-hub-re-network && ! -L /run/connect-hub-re-network &&
        $(stat -c '%u:%a' /run/connect-hub-re-network) == "$(id -u "$name"):700" &&
        ! -e $private_active && ! -L $private_active ]] || die "останови нативный TLS-туннель перед обновлением"
fi
check_private_network || die "политика личной сети изменилась"
# Recheck immediately before the maintenance stop, after archive verification.
worker_idle && check_worker_deployment && check_worker_loaded && worker_ready &&
    tuic_idle && check_tuic_deployment && check_tuic_loaded ||
    die "состояние управляемой службы изменилось; обновление отменено"
if ((${#primary_units[@]})); then
    # Block new HTTP mutations, including login/session changes; controllers
    # independently refuse new activation. Drain existing panel requests
    # before the second idle check. The marker survives process interruption.
    (set -o noclobber; : >"$primary_marker") || die "primary maintenance already active"
    primary_frozen=1
    sync -f "$config_dir"
    phase=quiescing
    systemctl stop "$service"
    primary_unchanged && primary_idle || die "primary work became active during maintenance; no workers changed"
fi
phase=updating
stop_panel
runuser -u "$name" -- "$bin" --database "$active" backup-db --destination "$new_db"
changed=1
dpkg -i "$tx/next.deb"
check_hy2_deployment && check_worker_deployment && check_tuic_deployment || die "новая версия не приняла неизменную политику управляемого ядра"
atomic_env "$tx/next.env"
systemctl daemon-reload
check_hy2_loaded && check_worker_loaded && check_tuic_loaded || die "неожиданное переопределение управляемой службы"
start_panel
wait_for_panel && check_worker_deployment && check_worker_loaded && check_tuic_deployment && check_tuic_loaded || die "новая версия или неизменная политика не прошла проверку (journalctl -u $service)"
atomic_current "$tx/next.current" || die "не удалось сохранить указатель проверенного пакета"
phase=complete
printf 'Обновлено: %s. Войди снова: предыдущие сеансы не переносились.\n' "$next"
printf 'Исходная база сохранена: %s\n' "$active"
printf 'Предыдущий пакет и настройки сохранены: %s\n' "$tx"
