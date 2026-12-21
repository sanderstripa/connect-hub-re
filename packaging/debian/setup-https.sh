#!/usr/bin/env bash
# Called only by the guided installer after explicit address selection.
set -Eeuo pipefail
umask 077
host=$1 external_port=$2 local_port=$3
work=$4
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || exit 64
[[ $external_port =~ ^[0-9]{4,5}$ && $local_port =~ ^[0-9]{4,5}$ ]] || exit 64
config=/etc/connect-hub-re
app=/usr/lib/connect-hub-re
tls=/var/lib/connect-hub-re/tls
[[ ! -e $app/caddy && ! -e $config/https.caddy ]] || exit 65
if [[ -x /usr/bin/caddy ]]; then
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
if [[ -s /etc/letsencrypt/live/$host/fullchain.pem && -s /etc/letsencrypt/live/$host/privkey.pem ]]; then
    existing_fullchain=/etc/letsencrypt/live/$host/fullchain.pem
    existing_key=/etc/letsencrypt/live/$host/privkey.pem
    if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then match_name=(-verify_ip "$host"); else match_name=(-verify_hostname "$host"); fi
    if openssl x509 -in "$existing_fullchain" -noout -checkend 3600 &&
        openssl verify -purpose sslserver "${match_name[@]}" -untrusted "$existing_fullchain" "$existing_fullchain"; then
        trusted=1
        install -m 0600 -o connect-hub-re -g connect-hub-re "$existing_fullchain" "$tls/cert.pem"
        install -m 0600 -o connect-hub-re -g connect-hub-re "$existing_key" "$tls/key.pem"
    fi
fi
if [[ ! -s $tls/cert.pem ]]; then
    if [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then san="IP:$host"; else san="DNS:$host"; fi
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 90 \
        -subj "/CN=$host" -addext "subjectAltName=$san" \
        -keyout "$work/key.pem" -out "$work/cert.pem"
    install -m 0600 -o connect-hub-re -g connect-hub-re "$work/cert.pem" "$tls/cert.pem"
    install -m 0600 -o connect-hub-re -g connect-hub-re "$work/key.pem" "$tls/key.pem"
    : >"$work/self-signed"
fi
{
    cat <<CADDY
{
    admin off
    auto_https disable_redirects
}
https://$host:$external_port {
    tls $tls/cert.pem $tls/key.pem
CADDY
    if ((trusted)); then
        bash "$app/setup-vless-engine.sh" "$work" >&2
        cat <<'CADDY'
    handle /connect-re/vless {
        reverse_proxy 127.0.0.1:19090
    }
CADDY
    fi
    cat <<CADDY
    handle {
        reverse_proxy 127.0.0.1:$local_port
    }
}
CADDY
} >"$work/https.caddy"
install -m 0644 "$work/https.caddy" "$config/https.caddy"
runuser -u connect-hub-re -- "$app/caddy" validate --config "$config/https.caddy" --adapter caddyfile
