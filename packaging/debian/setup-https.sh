#!/usr/bin/env bash
# Called only by the guided installer after explicit address selection.
set -Eeuo pipefail
umask 077
host=$1 external_port=$2 local_port=$3
work=$4 acme=${5:-0} publish_cores=${6:-1}
[[ $publish_cores == 0 || $publish_cores == 1 ]] || exit 64
[[ $acme == 0 || $acme == 1 ]] || exit 64
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || exit 64
[[ $external_port =~ ^[0-9]{4,5}$ && $local_port =~ ^[0-9]{4,5}$ ]] || exit 64
config=/etc/connect-hub-re
app=/usr/lib/connect-hub-re
tls=/var/lib/connect-hub-re/tls
[[ ! -e $app/caddy && ! -e $config/https.caddy ]] || exit 65
vendor=/usr/share/connect-hub-re/vendor/caddy
if [[ -f $vendor && ! -L $vendor && $(stat -c '%u:%a' "$vendor") == 0:755 ]]; then
    install -m 0755 "$vendor" "$app/caddy"
elif [[ -x /usr/bin/caddy ]]; then
    install -m 0755 /usr/bin/caddy "$app/caddy"
else
    install -d "$work/caddypkg"
    apt-get update
    (cd "$work/caddypkg" && apt-get download caddy)
    shopt -s nullglob
    packages=("$work/caddypkg"/caddy_*.deb)
    ((${#packages[@]} == 1))
    dpkg-deb -x "${packages[0]}" "$work/caddy-files"
    install -m 0755 "$work/caddy-files/usr/bin/caddy" "$app/caddy"
fi
install -d -m 0700 -o connect-hub-re -g connect-hub-re "$tls"
trusted=0
if ((acme == 0)) && [[ -s /etc/letsencrypt/live/$host/fullchain.pem && -s /etc/letsencrypt/live/$host/privkey.pem ]]; then
    existing_fullchain=/etc/letsencrypt/live/$host/fullchain.pem
    existing_key=/etc/letsencrypt/live/$host/privkey.pem
    if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then match_name=(-verify_ip "$host"); else match_name=(-verify_hostname "$host"); fi
    if openssl x509 -in "$existing_fullchain" -noout -checkend 3600 &&
        openssl verify -x509_strict -purpose sslserver "${match_name[@]}" -untrusted "$existing_fullchain" "$existing_fullchain"; then
        trusted=1
        install -m 0600 -o connect-hub-re -g connect-hub-re "$existing_fullchain" "$tls/cert.pem"
        install -m 0600 -o connect-hub-re -g connect-hub-re "$existing_key" "$tls/key.pem"
    fi
fi
if ((acme == 0)) && [[ ! -s $tls/cert.pem ]]; then
    [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { printf '%s\n' 'Refusing self-signed HTTPS for a DNS name.' >&2; exit 65; }
    san="IP:$host"
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 90 \
        -subj "/CN=$host" -addext "subjectAltName=$san" \
        -keyout "$work/key.pem" -out "$work/cert.pem"
    install -m 0600 -o connect-hub-re -g connect-hub-re "$work/cert.pem" "$tls/cert.pem"
    install -m 0600 -o connect-hub-re -g connect-hub-re "$work/key.pem" "$tls/key.pem"
    : >"$work/self-signed"
fi
if ((publish_cores && (trusted || acme))); then
    # Reserve the managed loopback backend ports; never route the fresh
    # public edge to an unrelated service already listening on a port.
    for backend_port in 19090 19091 19092 19093; do
        [[ $local_port != "$backend_port" && $external_port != "$backend_port" &&
           -z $(ss -H -ltn "sport = :$backend_port") ]] || { printf 'Managed backend port %s already in use or reserved by panel\n' "$backend_port" >&2; exit 65; }
    done
    bash "$app/setup-vless-engine.sh" "$work"
fi
renderer="$app/render-https.sh"
if ((!publish_cores && (trusted || acme))); then renderer="$app/render-panel-https.sh"; fi
bash "$renderer" "$host" "$external_port" "$local_port" "$tls" "$acme" "$trusted" >"$work/https.caddy"
install -m 0644 "$work/https.caddy" "$config/https.caddy"
runuser -u connect-hub-re -- "$app/caddy" validate --config "$config/https.caddy" --adapter caddyfile
# Only a new trusted install using the exact privacy-filtered template.
# Historical managed environments are left untouched by the updater.
if ((publish_cores && (trusted || acme))); then
    [[ -f $app/render-https.sh && ! -L $app/render-https.sh &&
        $(stat -c '%u:%a' "$app/render-https.sh") == 0:755 ]]
    printf '%s  %s\n' 07604b9603ceb503f15d02b56c3ac7100c9decc2fe8de479b92180aaa93311d4 "$app/render-https.sh" | sha256sum -c --status
    printf '%s\n' CONNECT_HUB_SUBSCRIPTION_URLS=true CONNECT_HUB_XRAY_PUBLISHED_GRPC=true >>"$config/environment"
elif ((trusted || acme)); then
    [[ -f $renderer && ! -L $renderer && $(stat -c '%u:%a' "$renderer") == 0:755 ]]
    printf '%s  %s\n' fbbbf4d19d393d6f661f961026cf73124b22b92cdf0c5a0f76bf00c5ff576b12 "$renderer" | sha256sum -c --status
    printf '%s\n' CONNECT_HUB_SUBSCRIPTION_URLS=true >>"$config/environment"
fi

if ((acme)); then
    dropin=/etc/systemd/system/connect-hub-re-https.service.d/30-acme.conf
    [[ ! -e $dropin && ! -L $dropin ]]
    cat >"$work/30-acme.conf" <<'UNIT'
[Service]
# HTTP-01 needs port 80. The HTTPS process still runs as the service user.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
UNIT
    install -D -m 0644 "$work/30-acme.conf" "$dropin"
fi
