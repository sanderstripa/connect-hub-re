#!/usr/bin/env bash
# Render the managed HTTPS frontend without applying any host changes.
set -Eeuo pipefail
host=$1 external_port=$2 local_port=$3 tls=$4 acme=$5 trusted=$6 publish_cores=0
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || exit 64
[[ $external_port =~ ^[0-9]{4,5}$ && $local_port =~ ^[0-9]{4,5}$ ]] || exit 64
[[ $acme == 0 || $acme == 1 ]] || exit 64
[[ $trusted == 0 || $trusted == 1 ]] || exit 64
[[ $tls =~ ^/[a-zA-Z0-9_./-]+$ ]] || exit 64
{
    cat <<CADDY
{
    admin off
CADDY
    # IP-literal clients omit SNI. On a loopback health probe or a
    # NATed host, the listener's local address is not the selected IP.
    # Select only the certificate for the exact configured IP, not an
    # arbitrary fallback for unknown names.
    if ((acme == 0)) && [[ $host =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
        printf '    default_sni %s\n' "$host"
    fi
    cat <<CADDY
    auto_https disable_redirects
    log default {
        format filter {
            wrap json
            fields {
                request delete
                uri delete
                headers delete
                resp_headers delete
            }
        }
    }
}
https://$host:$external_port {
CADDY
    if ((acme)); then
        cat <<'ACME'
    tls {
        issuer acme https://acme-v02.api.letsencrypt.org/directory {
            disable_tlsalpn_challenge
        }
    }
ACME
    else
        printf '    tls %s %s\n' "$tls/cert.pem" "$tls/key.pem"
    fi
    if ((publish_cores && (trusted || acme))); then
        cat <<'CADDY'
    handle /connect-re/vless {
        reverse_proxy 127.0.0.1:19090
    }
    handle /connect-re-vless/Tun {
        reverse_proxy h2c://127.0.0.1:19093
    }
    handle /connect-re/trojan {
        reverse_proxy 127.0.0.1:19091
    }
    handle /connect-re/vmess {
        reverse_proxy 127.0.0.1:19092
    }
CADDY
    fi
    cat <<CADDY
    handle {
        reverse_proxy 127.0.0.1:$local_port
    }
}
CADDY
}
