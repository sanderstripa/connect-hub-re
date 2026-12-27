#!/usr/bin/env bash
# Explicit root onboarding; only official, checksum-pinned native releases.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
die(){ printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }
((EUID==0)) || die 'root required'
[[ $# == 1 || $# == 2 ]] || die 'usage: install-primary-core.sh xray|sudoku|mtproto [--allow-sudoku-wildcard]'
kind=$1
case "$kind:${2:-}" in xray:|mtproto:|sudoku:--allow-sudoku-wildcard);;*)die 'Sudoku requires explicit wildcard acknowledgement';;esac
systemctl is-active --quiet connect-hub-re.service && die 'stop Connect Hub RE panel and active connections first'
for dep in curl python3 sha256sum; do command -v "$dep" >/dev/null || die "required dependency: $dep"; done
arch=$(dpkg --print-architecture)
case "$arch:$kind" in
amd64:xray) repo=XTLS/Xray-core; tag=v26.11.9; asset=Xray-linux-64.zip; sum=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82; bin=xray;;
arm64:xray) repo=XTLS/Xray-core; tag=v26.11.9; asset=Xray-linux-arm64-v8a.zip; sum=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be; bin=xray;;
amd64:sudoku) repo=SUDOKU-ASCII/sudoku; tag=v0.5.2-2; asset=sudoku-linux-amd64.tar.gz; sum=60d7332cce3e7487d05b053a59e34d757e0aec9641739a16b97a550d13dfb876; bin=sudoku;;
arm64:sudoku) repo=SUDOKU-ASCII/sudoku; tag=v0.5.2-2; asset=sudoku-linux-arm64.tar.gz; sum=9359af0ecbb0a13d87243ece4b71671d405b0ff4772a44d764dd9663f2e9b9b4; bin=sudoku;;
amd64:mtproto) repo=telemt/telemt; tag=3.5.17; asset=telemt-x86_64-linux-musl.tar.gz; sum=f1591635849e0aad31f147692b21726da2f49499aae3ece79f8760c92925133a; bin=telemt;;
arm64:mtproto) repo=telemt/telemt; tag=3.5.17; asset=telemt-aarch64-linux-musl.tar.gz; sum=c80b0159b41cf410b2a87cf62676d67a16a537bd7207602b60dd9ce56e14d1f6; bin=telemt;;
*)die 'unsupported architecture';;
esac
app=/usr/lib/connect-hub-re
[[ ! -e $app/$bin && ! -L $app/$bin ]] || die 'existing core preserved; use Update Center'
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
curl --disable --noproxy '*' --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --retry 2 --max-time 180 --max-filesize 104857600 "https://github.com/$repo/releases/download/$tag/$asset" -o "$stage/archive"
printf '%s  %s\n' "$sum" "$stage/archive" | sha256sum --strict -c -
python3 - "$stage/archive" "$stage/$bin" "$bin" "$asset" <<'PY2'
import pathlib,sys,tarfile,zipfile,shutil
src,dst,name,asset=sys.argv[1:]
def copy(m,reader):
    if not 0 < m <= 100*1024*1024: raise ValueError("invalid binary size")
    with open(dst,"xb") as out: shutil.copyfileobj(reader,out)
if asset.endswith(".zip"):
    with zipfile.ZipFile(src) as f:
        rows=[m for m in f.infolist() if m.filename==name and not m.is_dir()]
        if len(rows)!=1: raise ValueError("missing exact binary")
        with f.open(rows[0]) as r:copy(rows[0].file_size,r)
else:
    with tarfile.open(src,"r:gz") as f:
        rows=[m for m in f.getmembers() if m.isfile() and pathlib.PurePosixPath(m.name).name==name]
        if len(rows)!=1: raise ValueError("missing exact binary")
        with f.extractfile(rows[0]) as r:copy(rows[0].size,r)
PY2
digest=$(sha256sum "$stage/$bin" | cut -d' ' -f1)
"$app/setup-primary-worker.sh" "$kind" "$stage/$bin" "$digest" "${@:2}"
printf 'Installed pinned %s %s. Start the panel when ready; configure its listener and explicitly start the core in the panel.\n' "$kind" "$tag"
