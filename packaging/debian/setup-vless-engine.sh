#!/usr/bin/env bash
# Called only after setup-https proves the selected certificate is trusted.
set -Eeuo pipefail
umask 077
work=$1
app=/usr/lib/connect-hub-re
config=/etc/connect-hub-re/environment
engine_sha=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d
zip_sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82

geoip_sha=283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4
geosite_sha=daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7
asset_ok() {
    [[ -f $1 && ! -L $1 ]] &&
        printf '%s  %s\n' "$2" "$1" | sha256sum --check --status
}
if [[ -x /usr/local/bin/xray ]] && asset_ok /usr/local/bin/xray "$engine_sha" &&
    asset_ok /usr/local/share/xray/geoip.dat "$geoip_sha" &&
    asset_ok /usr/local/share/xray/geosite.dat "$geosite_sha"; then
    engine=/usr/local/bin/xray
    assets=/usr/local/share/xray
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
        for file in xray geoip.dat geosite.dat; do
            unzip -p "$work/xray.zip" "$file" >"$work/$file"
        done
    else
        python3 - "$work/xray.zip" "$work" <<'PYEXTRACT'
import pathlib
import shutil
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    for name in ("xray", "geoip.dat", "geosite.dat"):
        entries = [item for item in archive.infolist() if item.filename == name]
        if len(entries) != 1 or entries[0].file_size > 64 * 1024 * 1024:
            raise SystemExit("Expected one bounded Xray release asset")
        with archive.open(entries[0]) as source, open(pathlib.Path(sys.argv[2]) / name, "xb") as target:
            shutil.copyfileobj(source, target)
PYEXTRACT
    fi
    engine=$work/xray
    assets=$work
fi
# Verify all three before installing the opt-in managed engine or either asset.
asset_ok "$engine" "$engine_sha"
asset_ok "$assets/geoip.dat" "$geoip_sha"
asset_ok "$assets/geosite.dat" "$geosite_sha"
install -m 0755 "$engine" "$app/xray"
install -m 0644 "$assets/geoip.dat" "$app/geoip.dat"
install -m 0644 "$assets/geosite.dat" "$app/geosite.dat"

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
