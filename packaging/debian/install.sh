#!/usr/bin/env bash
# First-time installation of a verified native Linux candidate package.
set -Eeuo pipefail
umask 077
name=connect-hub-re
state=/var/lib/$name
config=/etc/$name
port=18080
admin=admin
bbr=0 fail2ban=0 swap=0 guided=0
public_host= public_port=18443 password= ready=0 admin_created=0 fully_ready=0 acme=0
file= url= artifact= checksum=
usage() {
    cat <<'HELP'
Connect Hub RE / native Linux candidate (amd64 or arm64)
install.sh --sha256 HASH (--package FILE | --artifact-id ID | --url RELEASE_URL)
           [--port PORT] [--admin NAME] [--bbr] [--swap-gib 1..16] [--fail2ban]
           [--guided]

The panel stays on 127.0.0.1, with its own fresh database. Use an SSH tunnel
to access it. It does not import, replace or stop any existing panel.
--bbr and --swap-gib change host settings. --fail2ban sets up SSH protection
and private panel control only for a newly managed SSH jail.
Private CI artifact downloads use a GitHub token with Actions read access.
HELP
}
die() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --help|-h) usage; exit ;;
        --package|--url|--artifact-id|--sha256|--port|--admin|--swap-gib)
            (($# >= 2)) || die "не указано значение для $1"
            case $1 in
                --package) file=$2 ;;
                --url) url=$2 ;;
                --artifact-id) artifact=$2 ;;
                --sha256) checksum=$2 ;;
                --port) port=$2 ;;
                --admin) admin=$2 ;;
                --swap-gib) swap=$2 ;;
            esac
            shift ;;
        --guided) guided=1 ;;
        --bbr) bbr=1 ;;
        --fail2ban) fail2ban=1 ;;
        *) die "неизвестный параметр: $1" ;;
    esac
    shift
done
sources=0
for source in "$file" "$url" "$artifact"; do [[ -z $source ]] || ((sources+=1)); done
((sources == 1)) || die "укажи один источник пакета"
[[ $checksum =~ ^[0-9a-fA-F]{64}$ ]] || die "нужна контрольная сумма SHA-256 пакета"
[[ $port =~ ^[1-9][0-9]{3,4}$ ]] && ((port >= 1024 && port <= 65535)) || die "порт должен быть в диапазоне 1024–65535"
[[ $admin =~ ^[A-Za-z0-9._-]{3,64}$ ]] || die "укажи допустимое имя администратора"
[[ $swap =~ ^(0|[1-9]|1[0-6])$ ]] || die "swap: размер от 1 до 16 ГиБ"
[[ -z $artifact || $artifact =~ ^[1-9][0-9]{0,19}$ ]] || die "некорректный ID артефакта"
((EUID == 0)) || die "установку нужно запустить от root"
# shellcheck disable=SC1091
. /etc/os-release
arch=$(dpkg --print-architecture)
case "$arch:$(uname -m)" in
    amd64:x86_64|arm64:aarch64) ;;
    *) die "нужна нативная архитектура amd64 или arm64" ;;
esac
case "$ID:$VERSION_ID" in
    debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;;
    *) die "неподдерживаемая версия Linux для кандидата" ;;
esac
package_name=connect-hub-re_${arch}.deb
[[ -z $url || $url =~ ^https://github\.com/sanderstripa/connect-hub-re/releases/download/[A-Za-z0-9_.-]+/connect-hub-re_${arch}\.deb$ ]] || die "неверный адрес пакета GitHub Releases"
[[ -d /run/systemd/system ]] || die "systemd не запущен"
for required in curl sha256sum ss flock runuser; do command -v "$required" >/dev/null || die "нет команды $required"; done
(: </dev/tty) 2>/dev/null || die "нужен интерактивный терминал для создания администратора"
if ((guided)); then
    [[ -z $artifact ]] || die "для мастера нужен пакет без токена GitHub Actions"
    command -v openssl >/dev/null || { apt-get update; apt-get install -y --no-install-recommends openssl; }
    printf '\nCONNECT HUB · УСТАНОВКА\n\n'
    read -r -p 'Включить BBR? [д/Н]: ' answer </dev/tty
    case ${answer,,} in y|yes|д|да) bbr=1;; esac
    read -r -p 'Подкачка в ГиБ: 0 / 1 / 2 / 4 / 8 [0]: ' answer </dev/tty
    case ${answer:-0} in 0|1|2|4|8) swap=${answer:-0};; *) die "выбери 0, 1, 2, 4 или 8";; esac
    printf 'Для новой собственной защиты SSH будет доступно управление из панели.\n'
    read -r -p 'Установить Fail2ban для SSH? [д/Н]: ' answer </dev/tty
    case ${answer,,} in y|yes|д|да) fail2ban=1;; esac
    hint=
    if [[ ${SSH_CONNECTION:-} =~ ^[^[:space:]]+[[:space:]]+[0-9]+[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)[[:space:]]+[0-9]+$ ]]; then
        hint=${BASH_REMATCH[1]}
    fi
    read -r -p "Публичный IPv4 или домен панели${hint:+ [$hint]}: " public_host </dev/tty
    public_host=${public_host:-$hint}
    public_host=${public_host,,}
    [[ ${#public_host} -le 253 && $public_host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "укажи IPv4 или доменное имя без схемы и порта"
    read -r -p "Порт HTTPS панели [$public_port]: " answer </dev/tty
    public_port=${answer:-$public_port}
    [[ $public_port =~ ^[1-9][0-9]{3,4}$ ]] && ((public_port >= 1024 && public_port <= 65535 && public_port != port)) || die "укажи отдельный порт HTTPS от 1024 до 65535"
    if [[ ! $public_host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
        [[ $ID == debian && $VERSION_ID == 13 && $arch == amd64 ]] || die 'доверенная публикация сетевых ядер ещё не проверена на этой платформе'
        printf '%s\n' 'Для автоматического сертификата домен должен указывать на этот сервер, TCP/80 должен быть свободен и доступен извне.'
        printf '%s\n' "Let's Encrypt запишет имя домена в публичный журнал сертификатов."
        read -r -p "Получать и продлевать сертификат через Let's Encrypt? [д/Н]: " answer </dev/tty
        case ${answer,,} in y|yes|д|да) acme=1;; esac
        if ((acme == 0)) && [[ ! -s /etc/letsencrypt/live/$public_host/fullchain.pem ||
                               ! -s /etc/letsencrypt/live/$public_host/privkey.pem ]]; then
            die 'для домена нужен доверенный сертификат. Выбери автоматическую выдачу или укажи тестовый IPv4.'
        fi
    fi
    admin=hub-re-$(openssl rand -hex 4)
    password=$(openssl rand -hex 24)
fi
if ((guided)) && [[ -s /etc/letsencrypt/live/$public_host/fullchain.pem && -s /etc/letsencrypt/live/$public_host/privkey.pem ]]; then
    [[ $ID == debian && $VERSION_ID == 13 && $arch == amd64 ]] || die 'доверенная публикация сетевых ядер ещё не проверена на этой платформе'
fi
origin=http://127.0.0.1:$port
if ((guided)); then origin=https://$public_host:$public_port; fi
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die "другой экземпляр установки уже запущен"
[[ ! -e $state && ! -L $state && ! -e $config && ! -L $config ]] || die "конфигурация или база RE уже имеется; ничего не перезаписываю"
recovery=/var/lib/connect-hub-re-recovery
[[ ! -e $recovery && ! -L $recovery ]] || die "найден каталог восстановления RE; ничего не перезаписываю"
if [[ $(dpkg-query -W -f='${db:Status-Status}' "$name" 2>/dev/null || true) == installed ]] ||
    getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then
    die "RE или его системная учётная запись уже имеется; установка поверх не поддерживается"
fi
existing_unit=$(systemctl show -p LoadState --value "$name.service")
[[ $existing_unit == not-found ]] || die "служба $name уже существует"
port_users=$(ss -H -ltn "sport = :$port")
[[ -z $port_users ]] || die "порт $port уже занят; выбери другой через --port"
if ((guided)); then
    port_users=$(ss -H -ltn "sport = :$public_port")
    [[ -z $port_users ]] || die "порт HTTPS $public_port уже занят"
    if ((acme)); then
        [[ -z $(ss -H -ltn 'sport = :80') ]] || die 'TCP/80 уже занят. Не изменяю существующую службу.'
        getent ahosts "$public_host" >/dev/null || die 'домен ещё не разрешается в DNS'
        [[ ! -e /etc/systemd/system/connect-hub-re-https.service.d/30-acme.conf &&
           ! -L /etc/systemd/system/connect-hub-re-https.service.d/30-acme.conf ]] ||
            die 'найдена прежняя настройка HTTPS; ничего не перезаписываю'
    fi

fi

printf '\n[Установка 1/5] Проверяю пакет и свободные порты...\n'
work=$(mktemp -d)
failed() {
    local rc=$?
    if ((admin_created && guided)); then
        if ((fully_ready && rc == 0)); then
            printf '\n========== CONNECT HUB RE · УСТАНОВКА ЗАВЕРШЕНА ==========\n'
        elif ((ready)); then
            printf '\nПАНЕЛЬ ДОСТУПНА. Дополнительная настройка завершилась с ошибкой.\n' >&2
        else
            printf '\nПАНЕЛЬ ПОКА НЕ ГОТОВА. Учётные данные сохранённого администратора:\n' >&2
        fi
        printf '\nАдрес панели: %s\nЛогин: %s\nПароль: %s\n' "$origin" "$admin" "$password"
        if [[ -e $work/self-signed ]]; then
            printf '\nУ панели собственный TLS-сертификат. Перед вводом пароля проверь отпечаток в браузере:\n'
            openssl x509 -in "$state/tls/cert.pem" -noout -fingerprint -sha256 || true
        fi
    fi
    rm -rf -- "$work"
    if ((rc != 0)); then
        printf 'Установка завершилась ошибкой (код %s). Старые службы не изменялись. Проверь журнал RE.\n' "$rc" >&2
    fi
}
trap failed EXIT
pkg=$work/$package_name
curl_options=(--proto '=https' --proto-redir '=https' --fail --silent --show-error --connect-timeout 15 --max-time 180 --max-filesize 104857600)
if [[ -n $file ]]; then
    install -m 0600 -- "$file" "$pkg"
elif [[ -n $url ]]; then
    curl "${curl_options[@]}" --location "$url" -o "$pkg"
else
    if ! command -v unzip >/dev/null && ! command -v python3 >/dev/null; then
        apt-get update
        apt-get install -y --no-install-recommends unzip
    fi
    # Never store a token in the configuration, log, process arguments or archive.
    token=${GH_TOKEN:-}
    if [[ -z $token ]] && command -v gh >/dev/null; then token=$(gh auth token 2>/dev/null || true); fi
    if [[ -z $token ]]; then
        read -r -s -p 'GitHub token (Actions: read): ' token </dev/tty
        printf '\n' >&2
    fi
    [[ $token =~ ^[A-Za-z0-9_]+$ ]] || die "некорректный токен GitHub"
    archive=$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
        curl "${curl_options[@]}" --config - --output /dev/null --write-out '%{redirect_url}' \
            "https://api.github.com/repos/sanderstripa/connect-hub-re/actions/artifacts/$artifact/zip")
    unset token GH_TOKEN
    [[ $archive == https://* ]] || die "GitHub не предоставил ссылку на артефакт"
    curl "${curl_options[@]}" --location "$archive" -o "$work/artifact.zip"
    if command -v unzip >/dev/null; then
        unzip -p "$work/artifact.zip" "$package_name" >"$pkg"
    else
        python3 - "$work/artifact.zip" "$pkg" "$package_name" <<'PYZIP'
import shutil
import sys
import zipfile
name = sys.argv[3]
with zipfile.ZipFile(sys.argv[1]) as archive:
    entries = [item for item in archive.infolist() if item.filename == name]
    if len(entries) != 1 or entries[0].file_size > 100 * 1024 * 1024:
        raise SystemExit("Expected one bounded package in the GitHub artifact")
    with archive.open(entries[0]) as source, open(sys.argv[2], "xb") as target:
        shutil.copyfileobj(source, target)
PYZIP
    fi
fi
size=$(stat -c '%s' "$pkg")
((size > 0 && size <= 100*1024*1024)) || die "размер пакета вне допустимого диапазона"
printf '%s  %s\n' "${checksum,,}" "$pkg" | sha256sum -c --status || die "контрольная сумма пакета не совпала"
[[ $(dpkg-deb -f "$pkg" Package) == "$name" && $(dpkg-deb -f "$pkg" Architecture) == "$arch" ]] || die "скачан не тот пакет"
# Preserve the exact checked package outside the disposable bootstrap
# build directory. This root-only archive is never served by the panel.
mkdir -m 0700 -- "$recovery"
cache=$(mktemp -d "$recovery/install.XXXXXXXX")
install -m 0600 -- "$pkg" "$cache/next.deb"
printf '%s  %s\n' "${checksum,,}" "$cache/next.deb" | sha256sum -c --status || die "не удалось сохранить точный пакет"
printf '\n[Установка 2/5] Устанавливаю проверенный пакет...\n'
dpkg -i "$cache/next.deb"
useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$name"
# Older SHA-pinned release packages intentionally lack this helper. Invoke
# only a helper actually supplied by the newly verified package.
primary_helper=/usr/lib/connect-hub-re/provision-primary-accounts.sh
if dpkg-query -L "$name" | grep -Fx "$primary_helper" >/dev/null; then
    [[ -f $primary_helper && ! -L $primary_helper && $(stat -c '%u:%a' "$primary_helper") == 0:755 ]] || die "неверный помощник настройки системных пользователей"
    "$primary_helper"
fi
install -d -m 0700 -o "$name" -g "$name" "$state"
install -d -m 0755 "$config"
printf 'CONNECT_HUB_BIND=127.0.0.1:%s\nCONNECT_HUB_ORIGIN=%s\n' "$port" "$origin" >"$config/environment"
printf '\n[Установка 3/5] Создаю отдельную базу и администратора...\n'
if ((guided)); then
    printf '%s\n' "$password" | runuser -u "$name" -- /usr/lib/connect-hub-re/connect-hub --database "$state/connect-hub.sqlite" create-admin --username "$admin" --password-stdin
    admin_created=1
    printf '[Установка 3/5] Настраиваю HTTPS. Установка зависимостей может занять время.\n'
    printf 'Журнал HTTPS: %s/https-setup.log\n' "$config"
    if ! bash /usr/lib/connect-hub-re/setup-https.sh "$public_host" "$public_port" "$port" "$work" "$acme" >"$config/https-setup.log" 2>&1; then
        die "не настроился HTTPS. Подробности: $config/https-setup.log"
    fi
else
    printf '\nСоздай пароль новой панели. Пароль старой панели не нужен.\n'
    runuser -u "$name" -- /usr/lib/connect-hub-re/connect-hub --database "$state/connect-hub.sqlite" create-admin --username "$admin" </dev/tty
fi
printf '\n[Установка 4/5] Запускаю службы и проверяю реальный доступ к панели...\n'
systemctl daemon-reload
systemctl start "$name.service"
healthy=0
for ((attempt=0; attempt<30; attempt++)); do
    if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$port/api/v1/health" |
        grep -q '"product":"Connect Hub Rust Edition".*"storage":"ready"'; then healthy=1; break; fi
    sleep 1
done
if ((healthy == 0)); then
    systemctl stop "$name.service" || true
    die "новая панель не прошла проверку запуска (journalctl -u $name)"
fi
if ((guided)); then
    proxy=$name-https.service
    systemctl start "$proxy"
    ca=()
    [[ ! -e $work/self-signed ]] || ca=(--cacert "$state/tls/cert.pem")
    tls_ready=0
    tls_attempts=15
    if ((acme)); then
        tls_attempts=75
        printf '\nЗапрашиваю доверенный сертификат. Дождись проверки HTTPS.\n'
    fi
    for ((attempt=0; attempt<tls_attempts; attempt++)); do
        if curl --noproxy '*' -fsS --max-time 2 "${ca[@]}" \
            --connect-to "$public_host:$public_port:127.0.0.1:$public_port" "$origin/api/v1/health" 2>"$work/https-probe.log" |
            grep -q '"product":"Connect Hub Rust Edition".*"storage":"ready"'; then tls_ready=1; break; fi
        if ((attempt % 5 == 4)); then printf 'Проверяю HTTPS (%s/%s)...\n' "$((attempt+1))" "$tls_attempts"; fi
        sleep 1
    done
    if ((tls_ready == 0)); then
        cat "$work/https-probe.log" >&2
        systemctl stop "$proxy" "$name.service" || true
        die "HTTPS не прошёл проверку запуска (journalctl -u $proxy)"
    fi
    # Verify the generated credentials, not just the unauthenticated health
    # response. Keep password out of process arguments and logs. A disposable
    # private cookie jar is revoked before displaying credentials to the user.
    printf 'HTTPS проверен. Проверяю вход с новым логином и паролем...\n'
    auth_curl=(--noproxy '*' -fsS --max-time 10 "${ca[@]}"
        --connect-to "$public_host:$public_port:127.0.0.1:$public_port"
        -H "Origin: $origin")
    if ! printf '{"username":"%s","password":"%s"}' "$admin" "$password" |
        curl "${auth_curl[@]}" -H 'Content-Type: application/json' --data-binary @- \
            --cookie-jar "$work/login.cookies" "$origin/api/v1/auth/login" |
        grep -Fq "\"username\":\"$admin\""; then
        die 'HTTPS отвечает, но вход с созданными реквизитами не прошёл проверку'
    fi
    curl "${auth_curl[@]}" --cookie "$work/login.cookies" -X POST "$origin/api/v1/auth/logout" >/dev/null ||
        die 'не удалось закрыть тестовую сессию'
    printf 'Вход администратора проверен.\n'
    systemctl enable "$name.service" "$proxy"
else
    systemctl enable "$name.service"
    printf 'Панель запущена на 127.0.0.1:%s. Открой её через SSH-туннель.\n' "$port"
fi
ready=1
# Only advertise an archive after the installed service and configured
# frontend answered the verified health checks.
manifest=$(mktemp "$recovery/.current.XXXXXXXX")
printf '%s %s\n' "${cache##*/}" "${checksum,,}" >"$manifest"
sync -f "$manifest"
mv -T -- "$manifest" "$recovery/current-package"
sync -f "$recovery"

# These are opt-in host-wide settings and are applied only after panel startup.
printf '\n[Установка 5/5] Применяю выбранные дополнительные настройки...\n'
if ((bbr)); then
    printf 'Настраиваю BBR...\n'
    current=$(sysctl -n net.ipv4.tcp_congestion_control)
    if [[ $current != bbr ]]; then
        rule=/etc/sysctl.d/91-connect-hub-re-bbr.conf
        if [[ -e $rule || -L $rule ]]; then
            printf 'BBR: существующую настройку не изменяю.\n'
        else
            modprobe tcp_bbr || true
            if sysctl -n net.ipv4.tcp_available_congestion_control | grep -qw bbr; then
                printf 'net.ipv4.tcp_congestion_control = bbr\n' >"$work/bbr.conf"
                sysctl -p "$work/bbr.conf"
                install -m 0644 "$work/bbr.conf" "$rule"
            else
                printf 'BBR: не поддерживается ядром, пропускаю.\n'
            fi
        fi
    fi
    if [[ $(sysctl -n net.ipv4.tcp_congestion_control) == bbr ]]; then
        printf 'BBR активен.\n'
    fi
fi
if ((swap)); then
    printf 'Проверяю подкачку (%s ГиБ)...\n' "$swap"
    if [[ $(swapon --noheadings --show=NAME | wc -l) != 0 ]]; then
        printf 'На сервере уже есть активный swap, оставила его без изменений.\n'
    else
        swapfile=/var/lib/connect-hub-re.swap
        [[ ! -e $swapfile && ! -L $swapfile ]] || die "не перезаписываю существующий swap-файл"
        ! grep -Eq '^/var/lib/connect-hub-re\.swap[[:space:]]' /etc/fstab || die "запись swap уже существует в fstab"
        free_kib=$(df --output=avail /var/lib | tail -1)
        ((free_kib >= (swap*1024+256)*1024)) || die "недостаточно свободного места для swap"
        staged_swap=$(mktemp /var/lib/.connect-hub-re-swap.XXXXXXXX)
        if ! dd if=/dev/zero of="$staged_swap" bs=1M count="$((swap*1024))" status=progress; then
            rm -f -- "$staged_swap"
            die "не удалось создать swap-файл"
        fi
        if ! ln -T -- "$staged_swap" "$swapfile"; then
            rm -f -- "$staged_swap"
            die "не удалось закрепить swap-файл; существующий файл не изменён"
        fi
        rm -f -- "$staged_swap"
        if ! mkswap "$swapfile" >/dev/null || ! swapon "$swapfile"; then
            rm -f -- "$swapfile"
            die "ядро не активировало swap"
        fi
        if ! printf '%s none swap sw 0 0\n' "$swapfile" >>/etc/fstab; then
            swapoff "$swapfile" && rm -f -- "$swapfile"
            die "не удалось записать swap в fstab"
        fi
        printf 'Swap: %s ГиБ.\n' "$swap"
    fi
fi
if ((fail2ban)); then
    printf 'Настраиваю Fail2ban для SSH...\n'
    managed_ssh_jail=0
    [[ -x /usr/sbin/sshd ]] || die "SSH-сервер не найден; Fail2ban для SSH не настраиваю"
    if command -v fail2ban-client >/dev/null && fail2ban-client status sshd >/dev/null 2>&1; then
        printf 'Активный SSH jail уже существует, не меняю его.\n'
    else
        jail=/etc/fail2ban/jail.d/91-connect-hub-re-sshd.local
        [[ ! -e $jail && ! -L $jail ]] || die "не перезаписываю существующий jail"
        ssh_ports=$(/usr/sbin/sshd -T | awk '$1=="port" {print $2}' | sort -un | paste -sd, -)
        [[ $ssh_ports =~ ^[0-9]+(,[0-9]+)*$ ]] || die "порты SSH определить не удалось"
        printf '[sshd]\nenabled = true\nbackend = systemd\nport = %s\nmaxretry = 5\nfindtime = 600\nbantime = 600\nbantime.increment = false\n' "$ssh_ports" >"$work/sshd.local"
        # Install the journal backend config before package post-install starts the service.
        install -D -m 0644 "$work/sshd.local" "$jail"
        setup_fail2ban() {
            if ! command -v fail2ban-client >/dev/null || ! python3 -c 'from systemd import journal' 2>/dev/null; then
                apt-get update || return
                apt-get install -y --no-install-recommends fail2ban python3-systemd || return
            fi
            fail2ban-client -t || return
            local attempt ready=0
            if systemctl is-active --quiet fail2ban; then
                # Type=simple can be active before the server creates its socket.
                for ((attempt=0; attempt<20; attempt++)); do
                    if timeout 3s fail2ban-client ping >/dev/null 2>&1; then ready=1; break; fi
                    sleep 1
                done
                ((ready)) || return 1
                fail2ban-client reload --if-exists sshd || return
            else
                systemctl start fail2ban || return
            fi
            # The jail itself may be initialized after systemctl start returns.
            # Do not roll back a valid configuration while Fail2ban is starting.
            for ((attempt=0; attempt<20; attempt++)); do
                if timeout 3s fail2ban-client status sshd 2>/dev/null; then return 0; fi
                sleep 1
            done
            return 1
        }
        if ! setup_fail2ban; then
            rm -f -- "$jail"
            if command -v fail2ban-client >/dev/null; then fail2ban-client reload --if-exists sshd || true; fi
            die "Fail2ban не применил защиту SSH; новый файл удалён"
        fi
        managed_ssh_jail=1
    fi
    systemctl enable fail2ban
    printf 'Fail2ban защищает SSH, не веб-панель.\n'
    # The explicit --fail2ban choice authorizes the panel only for a newly managed SSH jail.
    if ((managed_ssh_jail)) && [[ -f /usr/lib/systemd/system/connect-hub-re-guard.service ]]; then
        systemctl enable --now connect-hub-re-guard.service
    fi
fi

# The private read-only security observer is part of the panel; it never alters SSH or Fail2ban.
if [[ -f /usr/lib/systemd/system/connect-hub-re-security.timer ]]; then
    systemctl enable --now connect-hub-re-security.timer
fi

# A separate typed update coordinator handles only explicitly confirmed
# operations. Starting it does not refresh, download or install packages.
if [[ -f /usr/lib/systemd/system/connect-hub-re-updates.service ]]; then
    systemctl enable --now connect-hub-re-updates.service
fi

fully_ready=1
