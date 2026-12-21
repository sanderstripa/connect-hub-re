#!/usr/bin/env bash
# Disposable local ACME HTTP-01 issuer and renewal. No public CA or trust-store mutation.
set -Eeuo pipefail
umask 077
export PATH
host=panel.chre-test.test
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
d=$(mktemp -d)
pids=()
cleanup() {
    local rc=$?
    trap - EXIT
    if ((rc)); then
        for log in "$d"/{dns,pebble,backend,caddy}.log; do
            [[ ! -s $log ]] || tail -50 "$log" >&2
        done
    fi
    if (("${#pids[@]}")); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
    rm -rf -- "$d"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$d"/{home,backend}
printf '%s\n' 'connect-hub-re fixture OK' >"$d/backend/index.html"

# HTTPS trust for Pebble's API is separate from Pebble's issued certificate root.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj '/CN=Disposable ACME API CA' -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$d/api-ca.key" -out "$d/api-ca.crt" >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj '/CN=localhost' \
    -keyout "$d/api.key" -out "$d/api.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:localhost' 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' \
    'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' >"$d/api.ext"
openssl x509 -req -days 1 -in "$d/api.csr" -CA "$d/api-ca.crt" -CAkey "$d/api-ca.key" \
    -CAcreateserial -extfile "$d/api.ext" -out "$d/api.crt" >/dev/null 2>&1
rm -- "$d/api-ca.key"
# Omit optional Retry-After to avoid Pebble's randomized date/numeric format
# tripping the legacy ACME client bundled with Debian Caddy.
cat >"$d/pebble.json" <<JSON
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000","certificate":"$d/api.crt","privateKey":"$d/api.key","httpPort":15002,"tlsPort":15001,"certificateValidityPeriod":42}}
JSON
pebble-challtestsrv -dns01 127.0.0.1:18053 -doh '' -http01 '' -https01 '' -tlsalpn01 '' \
    -defaultIPv6 '' -management 127.0.0.1:18055 >"$d/dns.log" 2>&1 &
pids+=("$!")
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 PEBBLE_AUTHZREUSE=0 \
    pebble -config "$d/pebble.json" -dnsserver 127.0.0.1:18053 >"$d/pebble.log" 2>&1 &
pids+=("$!")
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$d/backend" >"$d/backend.log" 2>&1 &
pids+=("$!")
for ((i=0;i<30;i++)); do
    if curl --noproxy '*' -fsS --max-time 1 --cacert "$d/api-ca.crt" \
        https://localhost:15000/roots/0 >"$d/issued-root.crt" 2>/dev/null; then break; fi
    sleep 1
done
openssl x509 -in "$d/issued-root.crt" -noout

# Keep the production route and challenge choice. Only substitute the fixture
# issuer, trust, alternate HTTP-01 port, local listener and short renewal scan.
bash "$here/../debian/render-https.sh" "$host" 18443 18080 "$d" 1 0 |
    sed -e 's/admin off/admin off\n    renew_interval 2s\n    http_port 15002/' \
        -e 's|https://acme-v02.api.letsencrypt.org/directory|https://localhost:14000/dir|' \
        -e "/disable_tlsalpn_challenge/a\            trusted_roots $d/api-ca.crt" \
        -e "/^https:\/\//a\    bind 127.0.0.1" >"$d/Caddyfile"
HOME="$d/home" XDG_DATA_HOME="$d/home/data" XDG_CONFIG_HOME="$d/home/config" \
    caddy run --config "$d/Caddyfile" --adapter caddyfile >"$d/caddy.log" 2>&1 &
pids+=("$!")
https() {
    curl --noproxy '*' -fsS --max-time 2 --resolve "$host:18443:127.0.0.1" \
        --cacert "$d/issued-root.crt" "https://$host:18443/"
}
serial() {
    timeout 4 openssl s_client -connect 127.0.0.1:18443 -servername "$host" -verify_hostname "$host" \
        -verify_return_error -CAfile "$d/issued-root.crt" </dev/null 2>/dev/null |
        openssl x509 -noout -serial
}
for ((i=0;i<45;i++)); do
    if [[ $(https 2>/dev/null || true) == 'connect-hub-re fixture OK' ]]; then break; fi
    sleep 1
done
[[ $(https) == 'connect-hub-re fixture OK' ]]
# The isolated CA must remain unknown to the default trust store, and the
# known test root must not authorize a different server name.
if curl --noproxy '*' -fsS --max-time 2 --resolve "$host:18443:127.0.0.1" \
    "https://$host:18443/" >"$d/untrusted-response" 2>/dev/null; then
    echo 'TLS unexpectedly worked without the isolated test root.' >&2
    exit 1
fi
if timeout 4 openssl s_client -connect 127.0.0.1:18443 -servername "$host" \
    -verify_hostname wrong.chre-test.test -verify_return_error -CAfile "$d/issued-root.crt" \
    </dev/null >"$d/wrong-host-response" 2>&1; then
    echo 'TLS unexpectedly accepted a different hostname.' >&2
    exit 1
fi
initial=$(serial)
for ((i=0;i<70;i++)); do
    current=$(serial || true)
    if [[ -n $current && $current != "$initial" ]]; then
        [[ $(https) == 'connect-hub-re fixture OK' ]]
        echo 'ACME HTTP-01: initial and renewed certificates verified with trusted root and hostname.'
        exit 0
    fi
    sleep 1
done
echo 'ACME renewal did not replace the first verified certificate.' >&2
exit 1
