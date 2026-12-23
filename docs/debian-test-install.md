# Debian 13 installation (amd64)

Connect Hub RE 1.0.0 installs into a separate service and **new database**.
It does not replace the previous panel or import its database.

## Install

In an interactive root SSH session run:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sanderstripa/connect-hub-re/main/install.sh)
```

No GitHub account, token or manual archive is needed. The current Linux launcher downloads the exact verified stable Debian
package and checksum-pinned guided installer, validates both, and displays
actual download progress and installation steps. It does not compile software
on the server. The wizard
offers BBR, swap and SSH Fail2ban independently, configures the HTTPS endpoint,
and prints the address and generated administrator credentials once.

For supported roots of trust and port
requirements, read the guided HTTPS section below. The package and checksum
are also distributed via the repository's stable release.

The installer never overwrites an existing RE database or starts the previous
panel. Host-wide options are explicitly selected. If setup stops, use
`journalctl -u connect-hub-re` and the installer diagnostics; existing data is
not deleted. To stop RE, use `systemctl disable --now connect-hub-re`.
Updates use the separate controller or local procedure below.

## Upgrade an installed RE instance

Upgrades support only the managed Debian 13 amd64 RE service, including the guided HTTPS setup, and the currently verified compatible SQLite schema. They are intentionally separate from
the first-install command. Download the new package and the exact installed
package from their verified releases or retained private package archive. Keep their SHA-256
values. The previous package is required for rollback even if the new
package's startup checks fail. The original test build used
[workflow run 50900100446](https://github.com/sanderstripa/connect-hub-re/actions/runs/50900100446).

A fresh installation with the package archive enabled preserves the
exact checksum-verified installed package in a root-only directory outside
the service account's data directory. After each verified update the
current-package pointer changes atomically; an automatic rollback restores
the preceding pointer and package. Only the installed root-owned updater
or a separately verified pinned copy runs this operation. With a separately
verified newer package and digest, the operator can run:

```bash
bash /usr/lib/connect-hub-re/update.sh --package ./next.deb --sha256 NEW_SHA256
```

For earlier installations with no package archive, obtain the exact
previous package and its digest, and run a separately verified pinned
copy of the newer updater with both package paths instead:

```bash
bash update.sh --package ./next.deb --sha256 NEW_SHA256 \
  --rollback-package ./installed.deb --rollback-sha256 INSTALLED_SHA256
```

An explicit rollback package must match a valid existing current-package
archive if one is present. A missing, tampered, symlinked or mismatched
archive otherwise prevents an implicit update; it is not reconstructed
from the live filesystem or guessed from a version string.

The check rejects a missing, mismatched or older target before stopping anything.
It stops only the RE service (and its own HTTPS frontend if configured), creates a dedicated SQLite snapshot with the installed binary and no active sessions, installs the newer package, and starts it using the copy. It verifies the local health endpoint and the original HTTPS address when applicable, without skipping certificate verification. If the startup fails it installs the previous package,
restores the original service environment and checks that the original
instance comes back. It never replaces the earlier database or changes BBR,
swap, SSH, Fail2ban, the original HTTPS configuration and certificate, or the old Connect Hub service. Stop active connection engines before running the updater; the panel and HTTPS frontend restart. Sign in again after successful upgrades. Custom systemd drop-ins and custom HTTPS configurations are refused.

The transaction's two packages, previous environment and old database path
are retained in a root-only recovery directory, including earlier
package archives (no automatic deletion). Monitor disk usage and archive old
recovery transactions only after verifying a restorable backup; retain the
current package and the required rollback records. The old database remains in
the private service data directory. This is automatic rollback for failures
observed during the update, not crash-proof rollback after host power loss
or a manual downgrade of changes made later. The authenticated update center can check and apply an exact newer stable release
through this same root-owned updater after explicit approval. It validates
the release checksum and metadata, and does not perform automatic updates.

## Guided installation and direct HTTPS

Use the current one-command launcher on Debian 13 amd64 from an interactive root SSH session. It needs no GitHub account or token. It downloads the exact released package with its pinned checksum, verifies the source revision and starts the menu. It requires no Rust toolchain, compiler or temporary source build. Required Debian packages are installed only if missing. The progress labels distinguish preparation, real download, checksum verification, setup, HTTPS and optional host features.

The guided mode presents only
BBR, swap and Fail2ban for SSH as optional host features, then asks for the
panel's public IPv4/domain and a free HTTPS port (18443 by default). It makes
a fresh SQLite database and prints the address and randomly generated
administrator credentials once, over the operator's SSH session. There is no
token or manual compilation.

The Rust panel remains bound to loopback. On a domain the guided installer
offers Caddy-managed Let's Encrypt issuance and renewal using HTTP-01.
Before choosing it, point public DNS at the server, make sure inbound TCP/80
is reachable and free, and make the selected panel HTTPS port reachable.
The installer will not stop an existing listener or change firewall rules.
Expect the domain to appear in public certificate transparency logs.
The installer waits for successful HTTPS validation and does not fall back
to a self-signed certificate for a domain. A matching existing certificate
may be supplied instead, and must be renewed outside this installer.

For isolated IPv4 development without a matching trusted certificate, the
wizard temporarily uses a self-signed certificate and displays its SHA-256
fingerprint. This is not a production certificate or a public protocol mode.
The guided HTTPS upgrade is exercised with the existing isolated certificate and unchanged frontend. Real-domain public certificate lifecycle still requires an authorized deployment and independent acceptance.

The current Linux launcher installs the exact released prebuilt 1.0.0 package. The immutable v1.0.0 tag retains the original verified source-building installer. The current launcher is in main; the stable release assets remain unchanged.

### First WebSocket connection over trusted HTTPS

If Debian trusts the matching certificate, or automatic HTTPS succeeds, the
installer can enable either VLESS or Trojan over WebSocket behind the HTTPS
frontend. The engine is hash-verified and remains on loopback. On the Network
page, choose VLESS or Trojan and create the first client. Start the connection
before copying its private link. Create both profiles before starting if you
want to use VLESS and Trojan at the same time. Import each link only in a
client that verifies TLS.

The self-signed demo does **not** make this path available. Public production issuance and renewal still depend on the actual authorized host; documented managed protocol modes have separate acceptance checks. See the [release gates](release-acceptance.md).
