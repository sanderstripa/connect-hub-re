#!/usr/bin/env bash
# Called only after setup-https proves the selected certificate is trusted.
set -Eeuo pipefail
umask 077
work=$1
app=/usr/lib/connect-hub-re
config=/etc/connect-hub-re/environment
engine_sha=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d
zip_sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82

engine_ok() {
    [[ -x $1 && -f $1 ]] &&
        printf '%s  %s\n' "$engine_sha" "$1" | sha256sum --check --status
}
if engine_ok /usr/local/bin/xray; then
    install -m 0755 /usr/local/bin/xray "$app/xray"
else
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 120 \
        --max-filesize 104857600 \
        https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip -o "$work/xray.zip"
    printf '%s  %s\n' "$zip_sha" "$work/xray.zip" | sha256sum --check --status
    if ! command -v unzip >/dev/null && ! command -v python3 >/dev/null; then
        apt-get update
        apt-get install -y --no-install-recommends unzip
    fi
    if command -v unzip >/dev/null; then
        unzip -p "$work/xray.zip" xray >"$work/xray"
    else
        python3 - "$work/xray.zip" "$work/xray" <<'PY'
import shutil
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    entries = [item for item in archive.infolist() if item.filename == "xray"]
    if len(entries) != 1 or entries[0].file_size > 64 * 1024 * 1024:
        raise SystemExit("Expected one bounded Xray executable")
    with archive.open(entries[0]) as source, open(sys.argv[2], "xb") as target:
        shutil.copyfileobj(source, target)
PY
    fi
    chmod 0700 "$work/xray"
    engine_ok "$work/xray"
    install -m 0755 "$work/xray" "$app/xray"
fi

dropin=/etc/systemd/system/connect-hub-re.service.d/30-published-vless.conf
[[ ! -e $dropin && ! -L $dropin ]]
cat >"$work/30-published-vless.conf" <<'UNIT'
[Service]
# The panel and published listeners still bind only to localhost. Permit public
# destination traffic without removing the private/reserved-network boundary.
IPAddressDeny=
IPAddressDeny=0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4
IPAddressDeny=::/128 ::ffff:0:0/96 fc00::/7 fe80::/10 ff00::/8
UNIT
install -D -m 0644 "$work/30-published-vless.conf" "$dropin"
printf 'CONNECT_HUB_XRAY_BINARY=%s/xray\nCONNECT_HUB_XRAY_PUBLISHED_WS=true\nCONNECT_HUB_XRAY_PUBLISHED_TROJAN=true\nCONNECT_HUB_XRAY_PUBLISHED_VMESS=true\n' "$app" >>"$config"
