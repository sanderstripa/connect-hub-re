#!/usr/bin/env bash
# Disposable CI fixtures only: pinned release archives, never stable installation.
set -Eeuo pipefail
arch="${1:?architecture required}"
out="${2:?new output directory required}"
case "$arch" in
  amd64)
    xray_asset=Xray-linux-64.zip
    xray_hash=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
    sudoku_asset=sudoku-linux-amd64.tar.gz
    sudoku_hash=60d7332cce3e7487d05b053a59e34d757e0aec9641739a16b97a550d13dfb876
    telemt_asset=telemt-x86_64-linux-musl.tar.gz
    telemt_hash=f1591635849e0aad31f147692b21726da2f49499aae3ece79f8760c92925133a
    ;;
  arm64)
    xray_asset=Xray-linux-arm64-v8a.zip
    xray_hash=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
    sudoku_asset=sudoku-linux-arm64.tar.gz
    sudoku_hash=9359af0ecbb0a13d87243ece4b71671d405b0ff4772a44d764dd9663f2e9b9b4
    telemt_asset=telemt-aarch64-linux-musl.tar.gz
    telemt_hash=c80b0159b41cf410b2a87cf62676d67a16a537bd7207602b60dd9ce56e14d1f6
    ;;
  *) echo "Unsupported test architecture" >&2; exit 1;;
esac
test "$(dpkg --print-architecture)" = "$arch"
mkdir -- "$out"
out="$(realpath "$out")"
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
get() {
  local url="$1" digest="$2" dest="$3"
  curl --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --retry 2 "$url" -o "$dest"
  printf '%s  %s\n' "$digest" "$dest" | sha256sum --strict --check
}
get "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$xray_asset" "$xray_hash" "$stage/xray.zip"
get "https://github.com/SUDOKU-ASCII/sudoku/releases/download/v0.5.2-2/$sudoku_asset" "$sudoku_hash" "$stage/sudoku.tar.gz"
get "https://github.com/telemt/telemt/releases/download/3.5.17/$telemt_asset" "$telemt_hash" "$stage/telemt.tar.gz"
mkdir "$out/xray" "$stage/sudoku" "$stage/telemt"
unzip -q "$stage/xray.zip" xray geoip.dat geosite.dat -d "$out/xray"
tar --no-same-owner --no-same-permissions -xzf "$stage/sudoku.tar.gz" -C "$stage/sudoku"
tar --no-same-owner --no-same-permissions -xzf "$stage/telemt.tar.gz" -C "$stage/telemt"
for core in sudoku telemt; do
  mapfile -t binaries < <(find "$stage/$core" -type f -name "$core")
  test "${#binaries[@]}" -eq 1
  install -m 755 "${binaries[0]}" "$out/$core"
done
chmod 755 "$out/xray/xray"
chmod 644 "$out/xray/"*.dat
for core in "$out/xray/xray" "$out/sudoku" "$out/telemt"; do
  case "$arch" in
    amd64) readelf -h "$core" | grep -q 'Advanced Micro Devices X86-64';;
    arm64) readelf -h "$core" | grep -q 'AArch64';;
  esac
done
