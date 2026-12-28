#!/usr/bin/env bash
# Native package and systemd test. Never run on an existing installation.
set -Eeuo pipefail
umask 077
[[ ${CONNECT_HUB_RE_DISPOSABLE_CI:-} == 1 && $EUID == 0 && $# == 1 ]]
name=connect-hub-re
config=/etc/$name
state=/var/lib/$name
app=/usr/lib/$name
origin=http://127.0.0.1:18080
for path in "$config" "$state" "$app"; do [[ ! -e $path && ! -L $path ]]; done
if getent passwd "$name" || getent group "$name"; then
    echo "Existing service identity: refusing fixture" >&2
    exit 1
fi
# Wait for initial tmpfiles cleanup before dpkg creates its private work dir.
systemctl start systemd-tmpfiles-setup.service
[[ $(dpkg-deb -f "$1" Architecture) == "$(dpkg --print-architecture)" ]]
dpkg -i "$1"
useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$name"
# Inject a conflicting unrelated identity: helper must reject it without
# creating the other two accounts or changing the existing account.
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name-mtproto"
collision=$(getent passwd "$name-mtproto")
if "$app/provision-primary-accounts.sh"; then
    echo "Unexpected adoption of conflicting account" >&2; exit 1
fi
[[ $(getent passwd "$name-mtproto") == "$collision" ]]
if getent passwd "$name-xray" || getent passwd "$name-sudoku"; then
    echo "Partial provisioning after conflict" >&2; exit 1
fi
userdel "$name-mtproto"
if getent group "$name-mtproto"; then groupdel "$name-mtproto"; fi
"$app/provision-primary-accounts.sh"
identities=$(getent passwd "$name-xray" "$name-sudoku" "$name-mtproto")
"$app/provision-primary-accounts.sh"
[[ $(getent passwd "$name-xray" "$name-sudoku" "$name-mtproto") == "$identities" ]]
for kind in xray sudoku mtproto; do
    [[ $(getent shadow "$name-$kind" | cut -d: -f2) == '!'* ]]
    [[ ! -e /var/lib/$name-$kind ]]
done
install -d -m 0700 -o "$name" -g "$name" "$state"
install -d -m 0755 "$config"
printf 'CONNECT_HUB_BIND=127.0.0.1:18080\nCONNECT_HUB_ORIGIN=%s\n' "$origin" > "$config/environment"
printf '%s\n' 'native-platform-fixture-only-password' |
    runuser -u "$name" -- "$app/connect-hub" --database "$state/connect-hub.sqlite" create-admin --username fixture --password-stdin
systemctl daemon-reload
systemd-analyze verify /usr/lib/systemd/system/connect-hub-re.service
for kind in xray sudoku mtproto; do
    test -s "/usr/lib/systemd/system/connect-hub-re-$kind.service"
    if systemctl is-active --quiet "$name-$kind.service"; then
        echo "Unconfigured engine started automatically" >&2
        exit 1
    fi
done
health() {
    local i
    for i in {1..30}; do
        if curl --noproxy '*' -fsS --max-time 2 "$origin/api/v1/health" |
            grep -q '"product":"Connect Hub Rust Edition".*"storage":"ready"'; then return 0; fi
        sleep 1
    done
    return 1
}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
systemctl start "$name"
health
curl --noproxy '*' -fsS "$origin/" | grep -iq connect-hub
printf '%s' '{"username":"fixture","password":"native-platform-fixture-only-password"}' |
    curl --noproxy '*' -fsS --max-time 10 -H "Origin: $origin" -H 'Content-Type: application/json' --data-binary @- --cookie-jar "$tmp/cookies" "$origin/api/v1/auth/login" |
    grep -q '"username":"fixture"'
curl --noproxy '*' -fsS --cookie "$tmp/cookies" "$origin/api/v1/auth/session" | grep -q '"username":"fixture"'
# Observe a real socket created by the provisioned account, not by the panel.
# This is a local isolated fixture and makes no external network connections.
python3 - "$origin" "$tmp/cookies" <<'PYPORT'
import json
import subprocess
import sys
import select
origin, cookies = sys.argv[1:]
worker = subprocess.Popen(
    ["runuser", "-u", "connect-hub-re-xray", "--", "python3", "-c",
     "import socket,sys;s=socket.socket();s.bind(('127.0.0.1',0));s.listen();print(s.getsockname()[1],flush=True);sys.stdin.read()"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    assert select.select([worker.stdout], [], [], 10)[0], "worker socket not ready"
    port = int(worker.stdout.readline())
    report = json.loads(subprocess.check_output(
        ["curl", "--noproxy", "*", "-fsS", "--max-time", "5", "--cookie", cookies, origin+"/api/v1/network/ports"]))
    uid = int(subprocess.check_output(["id", "-u", "connect-hub-re-xray"]))
    assert any(row["port"] == port and row["owner_uid"] == uid and row["owner_hint"] == "xray_account"
               for row in report["tcp4"]), "observed worker account attribution absent"
finally:
    worker.stdin.close()
    worker.wait(timeout=10)
PYPORT
systemctl restart "$name"
health
curl --noproxy '*' -fsS --cookie "$tmp/cookies" "$origin/api/v1/auth/session" | grep -q '"username":"fixture"'
systemctl stop "$name"
. /etc/os-release
printf 'Native package, service startup, admin login, persisted session and restart: %s %s %s\n' "$ID" "$VERSION_ID" "$(dpkg --print-architecture)"
