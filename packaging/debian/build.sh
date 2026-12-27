#!/usr/bin/env bash
# Package already built, native release and browser assets. No host changes.
set -Eeuo pipefail
[[ $# == 4 ]] || { echo "usage: build.sh BIN WEB_DIR VERSION OUTPUT_DIR" >&2; exit 64; }
bin=$1 web=$2 version=$3 output=$4
[[ -x $bin && -s $web/index.html && $version =~ ^[0-9][0-9A-Za-z.+~-]+$ ]] || exit 65
# Only native 64-bit packages are accepted. Verify the ELF, not the name of
# the file or an operator-provided architecture override.
export LC_ALL=C
arch=$(dpkg --print-architecture)
machine=$(readelf -h "$bin" | awk -F: '/Machine:/ {sub(/^[[:space:]]+/,"",$2); print $2}')
case "$arch:$(uname -m):$machine" in
    "amd64:x86_64:Advanced Micro Devices X86-64"|"arm64:aarch64:AArch64") ;;
    *) echo "Unsupported native architecture or mismatched ELF: $arch / $machine" >&2; exit 65 ;;
esac
elf_class=$(readelf -h "$bin" | awk -F: '/Class:/ {gsub(/[[:space:]]/,"",$2); print $2}')
[[ $elf_class == ELF64 ]] || exit 65
# Derive the minimum glibc ABI from the exact executable. Never label an
# Ubuntu 24.04/Debian 13 build as compatible with Ubuntu 22.04 just by changing
# package metadata. DT_RELR additionally requires glibc 2.36.
abi=$(readelf --version-info "$bin" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -V | tail -n1)
[[ $abi =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "Cannot determine glibc ABI" >&2; exit 65; }
dynamic=$(readelf -d "$bin")
if [[ $dynamic == *'(RELR)'* ]] && dpkg --compare-versions "$abi" lt 2.36; then abi=2.36; fi
# Do not omit an unexpected native-library dependency.
while IFS= read -r needed; do
    case "$needed" in
        libc.so.6|libgcc_s.so.1|libm.so.6|libdl.so.2|libpthread.so.0|librt.so.1|ld-linux-x86-64.so.2|ld-linux-aarch64.so.1) ;;
        *) echo "Unhandled shared library: $needed" >&2; exit 65 ;;
    esac
done < <(printf '%s\n' "$dynamic" | awk -F'[][]' '/\(NEEDED\)/ {print $2}')

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
install -d "$root/DEBIAN" "$root/usr/lib/connect-hub-re" "$root/usr/share/connect-hub-re/web" "$root/usr/lib/systemd/system"
install -m 0755 "$bin" "$root/usr/lib/connect-hub-re/connect-hub"
# Record the immutable checked-out source independently of the package version.
# The stable package must identify its exact source; historical fixtures may
# use separate versions when exercising upgrade and rollback.
source_rev=$(git -C "$script_dir" rev-parse HEAD)
[[ $source_rev =~ ^[0-9a-f]{40}$ ]] || exit 65
printf '%s\n' "$source_rev" >"$root/usr/share/connect-hub-re/BUILD_SOURCE"
chmod 0644 "$root/usr/share/connect-hub-re/BUILD_SOURCE"
install -m 0644 "$script_dir/connect-hub-re.service" "$root/usr/lib/systemd/system/connect-hub-re.service"
install -m 0644 "$script_dir/connect-hub-re-heartbeat.service" "$root/usr/lib/systemd/system/connect-hub-re-heartbeat.service"
install -D -m 0644 "$script_dir/connect-hub-re-heartbeat.conf" "$root/usr/lib/sysusers.d/connect-hub-re-heartbeat.conf"
install -m 0644 "$script_dir/connect-hub-re-https.service" "$root/usr/lib/systemd/system/connect-hub-re-https.service"
install -m 0644 "$script_dir/connect-hub-re-backup.service" "$root/usr/lib/systemd/system/connect-hub-re-backup.service"
install -m 0644 "$script_dir/connect-hub-re-backup.timer" "$root/usr/lib/systemd/system/connect-hub-re-backup.timer"
install -m 0644 "$script_dir/connect-hub-re-security.service" "$root/usr/lib/systemd/system/connect-hub-re-security.service"
install -m 0644 "$script_dir/connect-hub-re-security.timer" "$root/usr/lib/systemd/system/connect-hub-re-security.timer"
install -m 0644 "$script_dir/connect-hub-re-guard.service" "$root/usr/lib/systemd/system/connect-hub-re-guard.service"
install -m 0644 "$script_dir/connect-hub-re-updates.service" "$root/usr/lib/systemd/system/connect-hub-re-updates.service"
# Stable native CI builds include the official, verified Caddy archive.
# Store the executable outside the managed runtime path so upgrades never
# replace an existing HTTPS process's private Caddy binary.
if [[ -n ${CONNECT_HUB_RE_VENDOR_CADDY:-} ]]; then
    vendor=$CONNECT_HUB_RE_VENDOR_CADDY
    install -d -m 0755 "$root/usr/share/connect-hub-re/vendor"
    install -m 0755 "$vendor/caddy" "$root/usr/share/connect-hub-re/vendor/caddy"
    install -m 0644 "$vendor/LICENSE" "$root/usr/share/connect-hub-re/vendor/CADDY-LICENSE"
    install -m 0644 "$vendor/UPSTREAM_SHA256" "$root/usr/share/connect-hub-re/vendor/CADDY-UPSTREAM_SHA256"
fi
install -m 0755 "$script_dir/setup-https.sh" "$root/usr/lib/connect-hub-re/setup-https.sh"
install -m 0755 "$script_dir/render-https.sh" "$root/usr/lib/connect-hub-re/render-https.sh"
install -m 0755 "$script_dir/render-panel-https.sh" "$root/usr/lib/connect-hub-re/render-panel-https.sh"
install -m 0755 "$script_dir/render-https-v1.sh" "$root/usr/lib/connect-hub-re/render-https-v1.sh"
install -m 0755 "$script_dir/render-https-v2.sh" "$root/usr/lib/connect-hub-re/render-https-v2.sh"
install -m 0755 "$script_dir/render-https-v3.sh" "$root/usr/lib/connect-hub-re/render-https-v3.sh"
install -m 0755 "$script_dir/setup-vless-engine.sh" "$root/usr/lib/connect-hub-re/setup-vless-engine.sh"
install -m 0755 "$script_dir/setup-hy2-engine.sh" "$root/usr/lib/connect-hub-re/setup-hy2-engine.sh"
install -m 0755 "$script_dir/setup-hy2-worker.sh" "$root/usr/lib/connect-hub-re/setup-hy2-worker.sh"
install -m 0755 "$script_dir/setup-tuic-engine.sh" "$root/usr/lib/connect-hub-re/setup-tuic-engine.sh"
install -m 0755 "$script_dir/setup-tuic-worker.sh" "$root/usr/lib/connect-hub-re/setup-tuic-worker.sh"
install -m 0755 "$script_dir/setup-private-network.sh" "$root/usr/lib/connect-hub-re/setup-private-network.sh"
install -m 0644 "$script_dir/connect-hub-re-hy2.service" "$root/usr/lib/connect-hub-re/connect-hub-re-hy2.service"
install -m 0644 "$script_dir/connect-hub-re-tuic.service" "$root/usr/lib/connect-hub-re/connect-hub-re-tuic.service"
install -m 0755 "$script_dir/provision-primary-accounts.sh" "$root/usr/lib/connect-hub-re/provision-primary-accounts.sh"
install -m 0755 "$script_dir/setup-primary-worker.sh" "$root/usr/lib/connect-hub-re/setup-primary-worker.sh"
install -m 0755 "$script_dir/install-primary-core.sh" "$root/usr/lib/connect-hub-re/install-primary-core.sh"
for primary in xray sudoku mtproto; do
    install -m 0644 "$script_dir/connect-hub-re-$primary.service" "$root/usr/lib/systemd/system/connect-hub-re-$primary.service"
done
install -m 0755 "$script_dir/update.sh" "$root/usr/lib/connect-hub-re/update.sh"
install -m 0755 "$script_dir/update-core.sh" "$root/usr/lib/connect-hub-re/update-core.sh"
while IFS= read -r -d '' asset; do
    relative=${asset#"$web"/}
    install -D -m 0644 "$asset" "$root/usr/share/connect-hub-re/web/$relative"
done < <(find "$web" -type f -print0)
find "$root/usr/share/connect-hub-re/web" -name '*.wasm' -size +0c -print -quit | grep -q .
cat >"$root/DEBIAN/control" <<CONTROL
Package: connect-hub-re
Version: $version
Architecture: $arch
Maintainer: Connect Hub RE <noreply@github.com>
Depends: libc6 (>= $abi), libgcc-s1, passwd, systemd, python3
Section: net
Priority: optional
Description: Connect Hub Rust Edition server control panel
 Does not overwrite the original Connect Hub package, services or storage.
CONTROL
mkdir -p -- "$output"
dpkg-deb --root-owner-group --build "$root" "$output/connect-hub-re_${arch}.deb"
(cd -- "$output" && sha256sum connect-hub-re_${arch}.deb > SHA256SUMS)
