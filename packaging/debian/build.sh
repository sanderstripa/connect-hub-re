#!/usr/bin/env bash
# Package already built, native release and browser assets. No host changes.
set -Eeuo pipefail
[[ $# == 4 ]] || { echo "usage: build.sh BIN WEB_DIR VERSION OUTPUT_DIR" >&2; exit 64; }
bin=$1 web=$2 version=$3 output=$4
[[ -x $bin && -s $web/index.html && $version =~ ^[0-9][0-9A-Za-z.+~-]+$ ]] || exit 65
[[ $(uname -m) == x86_64 ]] || { echo "This bundle targets amd64." >&2; exit 65; }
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
install -m 0644 "$script_dir/connect-hub-re-https.service" "$root/usr/lib/systemd/system/connect-hub-re-https.service"
install -m 0644 "$script_dir/connect-hub-re-backup.service" "$root/usr/lib/systemd/system/connect-hub-re-backup.service"
install -m 0644 "$script_dir/connect-hub-re-backup.timer" "$root/usr/lib/systemd/system/connect-hub-re-backup.timer"
install -m 0644 "$script_dir/connect-hub-re-security.service" "$root/usr/lib/systemd/system/connect-hub-re-security.service"
install -m 0644 "$script_dir/connect-hub-re-security.timer" "$root/usr/lib/systemd/system/connect-hub-re-security.timer"
install -m 0644 "$script_dir/connect-hub-re-guard.service" "$root/usr/lib/systemd/system/connect-hub-re-guard.service"
install -m 0644 "$script_dir/connect-hub-re-updates.service" "$root/usr/lib/systemd/system/connect-hub-re-updates.service"
install -m 0755 "$script_dir/setup-https.sh" "$root/usr/lib/connect-hub-re/setup-https.sh"
install -m 0755 "$script_dir/render-https.sh" "$root/usr/lib/connect-hub-re/render-https.sh"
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
for primary in xray sudoku mtproto; do
    install -m 0644 "$script_dir/connect-hub-re-$primary.service" "$root/usr/lib/systemd/system/connect-hub-re-$primary.service"
done
install -m 0755 "$script_dir/update.sh" "$root/usr/lib/connect-hub-re/update.sh"
while IFS= read -r -d '' asset; do
    relative=${asset#"$web"/}
    install -D -m 0644 "$asset" "$root/usr/share/connect-hub-re/web/$relative"
done < <(find "$web" -type f -print0)
find "$root/usr/share/connect-hub-re/web" -name '*.wasm' -size +0c -print -quit | grep -q .
cat >"$root/DEBIAN/control" <<CONTROL
Package: connect-hub-re
Version: $version
Architecture: amd64
Maintainer: Connect Hub RE <noreply@github.com>
Depends: libc6 (>= 2.39), libgcc-s1, passwd, systemd
Section: net
Priority: optional
Description: Connect Hub Rust Edition server control panel
 Does not overwrite the original Connect Hub package, services or storage.
CONTROL
mkdir -p -- "$output"
dpkg-deb --root-owner-group --build "$root" "$output/connect-hub-re_amd64.deb"
(cd -- "$output" && sha256sum connect-hub-re_amd64.deb > SHA256SUMS)
