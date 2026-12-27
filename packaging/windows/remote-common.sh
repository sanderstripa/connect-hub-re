set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export CONNECT_HUB_LANG=__LANG__
version=__VERSION__
source_rev=__SOURCE__
guide_sha=__GUIDE__
msg(){ if [[ $CONNECT_HUB_LANG == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
die(){ printf 'Connect Hub RE: %s\n' "$*" >&2; exit 1; }
((EUID == 0)) || die "$(msg 'нужен root или sudo' 'root or sudo required')"
. /etc/os-release
arch=$(dpkg --print-architecture)
case "$ID:$VERSION_ID" in debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) die "$(msg 'неподдерживаемая ОС' 'unsupported OS')";; esac
case "$arch" in amd64) package_sha=__AMD64__;; arm64) package_sha=__ARM64__;; *) die "$(msg 'неподдерживаемая архитектура' 'unsupported architecture')";; esac
[[ -d /run/systemd/system ]] || die 'systemd required'
installed(){ dpkg-query -W -f='${db:Status-Status} ${Version}' connect-hub-re 2>/dev/null || true; }
download(){
    curl --disable --noproxy '*' --fail --show-error --progress-bar --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 180 --max-filesize 104857600 "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum --check --status || die "$(msg 'контрольная сумма не совпала' 'checksum mismatch')"
}
prepare(){
    deps=()
    command -v curl >/dev/null || deps+=(curl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || deps+=(ca-certificates)
    command -v openssl >/dev/null || deps+=(openssl)
    command -v ss >/dev/null || deps+=(iproute2)
    if ((${#deps[@]})); then apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${deps[@]}"; fi
    stage=$(mktemp -d /var/tmp/connect-hub-re-win.XXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    pkg="$stage/connect-hub-re_${arch}.deb"
    download "https://github.com/sanderstripa/connect-hub-re/releases/download/v$version/connect-hub-re_${arch}.deb" "$pkg" "$package_sha"
    [[ $(dpkg-deb -f "$pkg" Package) == connect-hub-re && $(dpkg-deb -f "$pkg" Version) == "$version" && $(dpkg-deb -f "$pkg" Architecture) == "$arch" ]] || die 'wrong package'
    [[ $(dpkg-deb --fsys-tarfile "$pkg" | tar -xOf - ./usr/share/connect-hub-re/BUILD_SOURCE) == "$source_rev" ]] || die 'wrong build source'
}
