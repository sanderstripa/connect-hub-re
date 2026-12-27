#!/usr/bin/env bash
# Explicit isolated candidate setup. No downloads, public ports, or panel restart.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
die() { printf 'Primary worker setup: %s\n' "$*" >&2; exit 1; }
((EUID == 0)) || die 'root required'
[[ $# == 3 || $# == 4 ]] || die 'usage: setup-primary-worker.sh KIND FILE SHA256 [--allow-sudoku-wildcard]'
kind=$1 source=$2 checksum=${3,,} option=${4:-}
case "$kind:$option" in
    xray:) core=xray; flag=XRAY; binflag=XRAY; unit_hash=b271cd520cbd970f4dad69792aa0acf186e8ced7681f52c37ac92d56d6853f77 ;;
    sudoku:--allow-sudoku-wildcard) core=sudoku; flag=SUDOKU; binflag=SUDOKU; unit_hash=91e2d9a7031c02aa05b939112dbab529f0237a6ad844e39ccecb35781def6caa ;;
    mtproto:) core=telemt; flag=MTPROTO; binflag=TELEMT; unit_hash=58f605ebed603c3a623200d86c5e950547fbcde5e0bdfffdb7f8e93f411577ad ;;
    *) die 'unsupported kind/option; Sudoku requires explicit wildcard acknowledgement' ;;
esac
[[ $checksum =~ ^[0-9a-f]{64}$ && -f $source && ! -L $source ]] || die 'regular source and SHA256 required'
size=$(stat -c '%s' -- "$source")
((size > 0 && size <= 100*1024*1024)) || die 'source size out of range'
exec 9>/run/lock/connect-hub-re-install.lock
flock -n 9 || die 'installation or update already running'
name=connect-hub-re
worker=$name-$kind
app=/usr/lib/$name
config=/etc/$name
envfile=$config/environment
worker_env=$config/primary-$kind
binary=$app/$core
unitdir=/usr/lib/systemd/system
absent() { [[ ! -e $1 && ! -L $1 ]]; }
trusted() { [[ ! -L $1 && $(stat -c '%u:%g:%a' -- "$1") == "0:0:$2" ]]; }
for dir in "$app" "$config"; do
    [[ -d $dir ]] && trusted "$dir" 755 || die "unexpected directory $dir"
done
[[ -f $envfile ]] && trusted "$envfile" 600 || die 'unexpected panel environment'
absent "$config/primary-maintenance" || die 'primary maintenance is already active'
[[ -f $app/connect-hub ]] && trusted "$app/connect-hub" 755 || die 'unexpected panel executable'
[[ -f $app/provision-primary-accounts.sh ]] && trusted "$app/provision-primary-accounts.sh" 755 || die 'unexpected account helper'
for path in "$binary" "$worker_env" "/var/lib/$worker" "/run/$worker"; do absent "$path" || die "existing path $path"; done
unit_check() {
    local service=$1 hash=$2 file=$unitdir/$1.service
    [[ -f $file ]] && trusted "$file" 644 || die "unexpected unit $service"
    [[ $(sha256sum "$file" | cut -d' ' -f1) == "$hash" ]] || die "unit hash mismatch $service"
    local drops
    drops=$(systemctl show -p DropInPaths --value "$service")
    if [[ -n $drops ]]; then
        [[ $service == "$name" && $kind != xray && $drops == /etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf &&
           -f $drops && $(stat -c '%u:%a' "$drops") == 0:644 && ! -L $drops &&
           $(sha256sum "$drops" | cut -d' ' -f1) == 45fad884bbafff98cd9d9f8e686d5db98bef9a0667ec4a4a637230d1f503db77 ]] || die 'unknown service override'
    fi
    [[ $(readlink -f -- "$(systemctl show -p FragmentPath --value "$service")") == "$(readlink -f -- "$file")" &&
       $(systemctl show -p ActiveState --value "$service") == inactive &&
       $(systemctl show -p MainPID --value "$service") == 0 ]] || die "service must be packaged, inactive and unmodified: $service"
}
unit_check "$name" 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf
unit_check "$worker" "$unit_hash"
[[ $(systemctl is-enabled "$worker" 2>/dev/null || true) == disabled ]] || die 'worker must be disabled'
declare -A settings=()
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^([A-Z_]+)=([^[:space:]]+)$ ]] || die 'unsupported environment syntax'
    key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
    [[ ! -v "settings[$key]" ]] || die 'duplicate environment key'
    case "$key:$value" in
      CONNECT_HUB_BIND:127.0.0.1:*|CONNECT_HUB_ORIGIN:http://127.0.0.1:*|CONNECT_HUB_ORIGIN:https://*|CONNECT_HUB_XRAY_PUBLISHED_WS:true|CONNECT_HUB_XRAY_PUBLISHED_TROJAN:true|CONNECT_HUB_XRAY_PUBLISHED_VMESS:true|CONNECT_HUB_XRAY_PUBLISHED_GRPC:true|CONNECT_HUB_SUBSCRIPTION_URLS:true|CONNECT_HUB_XRAY_BINARY:/usr/lib/connect-hub-re/xray|CONNECT_HUB_SUDOKU_BINARY:/usr/lib/connect-hub-re/sudoku|CONNECT_HUB_TELEMT_BINARY:/usr/lib/connect-hub-re/telemt|CONNECT_HUB_XRAY_WORKER:true|CONNECT_HUB_SUDOKU_WORKER:true|CONNECT_HUB_MTPROTO_WORKER:true|CONNECT_HUB_ALLOW_SUDOKU_WILDCARD:true) ;;
      CONNECT_HUB_DATABASE:/var/lib/connect-hub-re/*.sqlite)
        [[ $value =~ ^/var/lib/connect-hub-re/[A-Za-z0-9][A-Za-z0-9_.-]*\.sqlite$ && -f $value && ! -L $value ]] || die 'invalid isolated database path' ;;
      *) die 'not a supported isolated panel environment' ;;
    esac
    settings[$key]=$value
done < "$envfile"
bind=${settings[CONNECT_HUB_BIND]:-}
[[ $bind =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ ]] || die 'isolated loopback bind required'
((BASH_REMATCH[1] >= 1024 && BASH_REMATCH[1] <= 65535)) || die 'invalid panel port'
origin=${settings[CONNECT_HUB_ORIGIN]:-}
published_edge=0
if [[ $origin != "http://$bind" ]]; then
    [[ $origin =~ ^https://[a-z0-9.-]+:[0-9]{4,5}$ &&
       $(systemctl show -p FragmentPath --value "$name-https.service" | xargs -r readlink -f) == /usr/lib/systemd/system/$name-https.service &&
       $(systemctl is-active "$name-https.service") == active &&
       -f $config/https.caddy && ! -L $config/https.caddy && $(stat -c '%u:%a' "$config/https.caddy") == 0:644 ]] || die 'unknown HTTPS deployment'
    if [[ -v 'settings[CONNECT_HUB_XRAY_PUBLISHED_WS]' ]]; then
        [[ $kind != xray && ${settings[CONNECT_HUB_XRAY_PUBLISHED_TROJAN]:-} == true && ${settings[CONNECT_HUB_XRAY_PUBLISHED_VMESS]:-} == true &&
           ${settings[CONNECT_HUB_XRAY_BINARY]:-} == "$app/xray" && ! -v 'settings[CONNECT_HUB_XRAY_WORKER]' ]] || die 'unsupported published topology'
        published_edge=1
    fi
fi
for pair in XRAY:XRAY SUDOKU:SUDOKU MTPROTO:TELEMT; do
    f=${pair%:*} b=${pair#*:}
    if [[ $f == XRAY && $published_edge == 1 ]]; then continue; fi
    if [[ -v "settings[CONNECT_HUB_${f}_WORKER]" || -v "settings[CONNECT_HUB_${b}_BINARY]" ]]; then
        [[ $f != "$flag" && -v "settings[CONNECT_HUB_${f}_WORKER]" && -v "settings[CONNECT_HUB_${b}_BINARY]" ]] || die 'inconsistent or existing worker configuration'
    fi
done
if [[ -v 'settings[CONNECT_HUB_ALLOW_SUDOKU_WILDCARD]' ]]; then
    [[ -v 'settings[CONNECT_HUB_SUDOKU_WORKER]' ]] || die 'unpaired Sudoku wildcard'
elif [[ -v 'settings[CONNECT_HUB_SUDOKU_WORKER]' ]]; then
    die 'missing Sudoku wildcard acknowledgement'
fi
# Stage separately on the destination filesystems. Keep original environment
# available until every step has succeeded. No execution of the supplied core
# is needed for this idle-worker setup.
stage=$(mktemp -d "$config/.primary-setup.XXXXXXXX")
binary_stage=''
published=0 configured=0 started=0 enabled=0 changed=0 success=0
cleanup() {
    local rc=$? rollback=0
    trap - EXIT
    set +e
    if (( !success )); then
        if ((changed)); then mv -fT -- "$stage/original" "$envfile" || rollback=1; fi
        if ((enabled)); then systemctl disable "$worker" || rollback=1; fi
        if ((started)); then systemctl stop "$worker" || rollback=1; fi
        if (( !rollback )); then
            if ((configured)); then rm -f -- "$worker_env" || rollback=1; fi
            if ((published)); then rm -f -- "$binary" || rollback=1; fi
            if ((started)); then
                # A fresh idle worker has no committed intent. Remove only an
                # empty state directory; do not erase unexpected state.
                if [[ -d /var/lib/$worker ]]; then rmdir -- "/var/lib/$worker" || rollback=1; fi
            fi
        fi
    fi
    [[ -z $binary_stage ]] || rm -f -- "$binary_stage"
    if ((rollback)); then printf 'Rollback incomplete; retained %s for inspection\n' "$stage" >&2; exit 1; fi
    rm -rf -- "$stage"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
binary_stage=$(mktemp "$app/.primary-binary.XXXXXXXX")
install -m 0755 -- "$source" "$binary_stage"
[[ $(stat -c '%s' "$binary_stage") == "$size" && $(sha256sum "$binary_stage" | cut -d' ' -f1) == "$checksum" ]] || die 'source checksum mismatch'
cp -- "$envfile" "$stage/original"
cp -- "$envfile" "$stage/next"
printf '\nCONNECT_HUB_%s_BINARY=%s\nCONNECT_HUB_%s_WORKER=true\n' "$binflag" "$binary" "$flag" >> "$stage/next"
# The parser intentionally accepts no blank lines: normalize our own separator.
sed -i '/^$/d' "$stage/next"
if [[ $kind == sudoku ]]; then printf 'CONNECT_HUB_ALLOW_SUDOKU_WILDCARD=true\n' >> "$stage/next"; fi
chmod 600 "$stage/original" "$stage/next"
printf 'ENGINE_BINARY=%s\nENGINE_ARGS=%s\n' "$binary" "$option" > "$stage/worker"
"$app/provision-primary-accounts.sh"
unit_check "$name" 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf
cmp -s "$envfile" "$stage/original" || die 'panel configuration changed'
ln -- "$binary_stage" "$binary"; published=1
ln -- "$stage/worker" "$worker_env"; configured=1
started=1
systemctl start "$worker"
args=()
if [[ -n $option ]]; then args+=("$option"); fi
runuser -u "$name" -- env -i PATH="$PATH" "$app/connect-hub" check-primary-worker "$kind" --binary "$binary" "${args[@]}"
enabled=1
systemctl enable "$worker"
unit_check "$name" 50458bb311ad8bd019308ccd86f4bff6270c09074329b722631437acf3a2f9cf
cmp -s "$envfile" "$stage/original" || die 'panel configuration changed'
mv -fT -- "$stage/next" "$envfile"; changed=1
success=1
printf 'Dedicated %s worker installed and authenticated idle; panel remains stopped. No connections activated.\n' "$kind"
