#!/usr/bin/env bash
# Real loopback panel + TLS edge + independent client in two isolated network namespaces.
set -Eeuo pipefail
umask 077
[[ ${CONNECT_HUB_DISPOSABLE_NETWORK_TEST:-0} == 1 && $EUID == 0 && $# == 3 ]] || exit 64
panel=$(realpath -- "$1")
xray=$(realpath -- "$2")
caddy=$(realpath -- "$3")
work=$(mktemp -d)
srv=re-srv-$$
client=re-client-$$
svif=res$$
clif=rec$$
cleanup() {
    local rc=$?
    if ((rc)); then
        for log in panel edge target client; do
            if [[ -f $work/$log.log ]]; then tail -25 "$work/$log.log"; fi
        done
    fi
    for ns in "$client" "$srv"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -TERM || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
ip netns add "$srv"
ip netns add "$client"
ip link add "$svif" type veth peer name "$clif"
ip link set "$svif" netns "$srv"
ip link set "$clif" netns "$client"
# Globally formatted, isolated addresses exercise production egress defaults
# without reaching any real owner, Internet host, default route, or service.
ip -n "$srv" addr add 11.77.0.1/30 dev "$svif"
ip -n "$client" addr add 11.77.0.2/30 dev "$clif"
for ns in "$srv" "$client"; do ip -n "$ns" link set lo up; done
ip -n "$srv" link set "$svif" up
ip -n "$client" link set "$clif" up
[[ -z $(ip -n "$srv" route show default) && -z $(ip -n "$client" route show default) ]]

domain=panel.fixture.invalid
origin=https://$domain:18443
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$domain" \
    -addext "subjectAltName=DNS:$domain" -keyout "$work/key.pem" -out "$work/cert.pem" </dev/null >/dev/null 2>&1
printf 'fixture-operator-password\n' |
    "$panel" --database "$work/test.sqlite" create-admin --username fixture --password-stdin
cat >"$work/Caddyfile" <<CADDY
{
    admin off
    auto_https disable_redirects
}
$origin {
    tls $work/cert.pem $work/key.pem
    handle /connect-re/vless {
        reverse_proxy 127.0.0.1:19090
    }
    handle {
        reverse_proxy 127.0.0.1:18080
    }
}
CADDY
ip netns exec "$srv" "$panel" --database "$work/test.sqlite" serve --api-only \
    --bind 127.0.0.1:18080 --origin "$origin" --xray-binary "$xray" --xray-published-ws >"$work/panel.log" 2>&1 &
ip netns exec "$srv" env "HOME=$work" "$caddy" run --config "$work/Caddyfile" --adapter caddyfile >"$work/edge.log" 2>&1 &
mkdir "$work/htdocs"
printf 'independent-client-proof\n' >"$work/htdocs/proof.txt"
ip netns exec "$client" python3 -m http.server 19443 --bind 11.77.0.2 --directory "$work/htdocs" >"$work/target.log" 2>&1 &

call() {
    ip netns exec "$client" curl --noproxy '*' -fsS --max-time 4 \
        --cacert "$work/cert.pem" --resolve "$domain:18443:11.77.0.1" \
        -b "$work/cookie" -H "Origin: $origin" -H 'Content-Type: application/json' "$@"
}
for _ in {1..25}; do
    if call "$origin/api/v1/health" 2>/dev/null | jq -e '.storage == "ready"' >/dev/null; then break; fi
    sleep 1
done
call -c "$work/cookie" -d '{"username":"fixture","password":"fixture-operator-password"}' "$origin/api/v1/auth/login" |
    jq -e '.username == "fixture"' >/dev/null
connection=$(call -d '{"name":"Published fixture","protocol":"vless","listen":"127.0.0.1","port":19090,"enabled":true,"settings":{"transport":{"network":"websocket","path":"/connect-re/vless"}}}' "$origin/api/v1/connections" | jq -er .id)
device=$(call -d '{"name":"Independent client","enabled":true,"credentials":{"id":"d5e66ee5-f066-434b-848c-d80dbfc2d38e"}}' "$origin/api/v1/connections/$connection/clients" | jq -er .id)
call -d '"start"' "$origin/api/v1/runtime/xray" | jq -e '.phase == "running"' >/dev/null
call -X POST "$origin/api/v1/connections/$connection/clients/$device/published-vless" | jq -er .uri >"$work/profile"
python3 - "$work" <<'PY'
import json
from pathlib import Path
import sys
import urllib.parse
root = Path(sys.argv[1])
uri = urllib.parse.urlsplit((root / "profile").read_text().strip())
args = urllib.parse.parse_qs(uri.query)
assert uri.scheme == "vless" and args["security"] == ["tls"] and args["type"] == ["ws"]
assert uri.hostname == "panel.fixture.invalid" and uri.port == 18443
assert "allowInsecure" not in args
config = {
    "inbounds":[{"listen":"127.0.0.1","port":19801,"protocol":"socks","settings":{"auth":"noauth"}}],
    "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"11.77.0.1","port":uri.port,
      "users":[{"id":uri.username,"encryption":args["encryption"][0]}]}]},
      "streamSettings":{"network":"ws","security":"tls",
        "wsSettings":{"path":args["path"][0],"host":args["host"][0]},
        "tlsSettings":{"serverName":args["sni"][0],"allowInsecure":False,
         "certificates":[{"usage":"verify","certificate":(root/"cert.pem").read_text().splitlines()}]}}}]
}
(root / "client.json").write_text(json.dumps(config))
config["inbounds"][0]["port"] = 19802
config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = "cec084ce-f2da-4a2d-b58c-ba94194eb78a"
(root / "unauthorized.json").write_text(json.dumps(config))
PY
ip netns exec "$client" "$xray" run -c "$work/client.json" >"$work/client.log" 2>&1 &
ip netns exec "$client" "$xray" run -c "$work/unauthorized.json" >"$work/unauthorized.log" 2>&1 &
for _ in {1..15}; do
    if ip netns exec "$client" curl --noproxy '' --proxy socks5://127.0.0.1:19801 -fsS --max-time 3 \
        http://11.77.0.2:19443/proof.txt 2>/dev/null | grep -qx independent-client-proof; then
        touch "$work/positive"
        break
    fi
    sleep 1
done
[[ -f $work/positive ]]
ip netns exec "$client" ss -H -ltn 'sport = :19802' | grep -q 19802
if ip netns exec "$client" curl --noproxy '' --proxy socks5://127.0.0.1:19802 -fsS --max-time 3 \
    http://11.77.0.2:19443/proof.txt >/dev/null 2>&1; then
    echo "wrong credential accepted" >&2
    exit 1
fi
echo "Independent VLESS client: TLS validated, traffic delivered, wrong credential rejected"
