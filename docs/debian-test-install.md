# Debian 13 test installation (amd64)

This build is for trying the panel with a **new database**, not replacing a
working Connect Hub instance. There is no data import. The existing panel,
service, ports and database are not modified. The test service only accepts
loopback traffic and does not start network engines.

## Install from a successful build

1. Open the **Debian alpha package** workflow in GitHub Actions, and select a
   successful run on `main` for the intended commit. Copy the complete
   installation line from that run's summary. It pins the source commit,
   verifies both SHA-256 checksums, and downloads a prebuilt package. There is
   no Rust toolchain or build step on the server.
2. Run the line on Debian 13 amd64 as root from an interactive Bash SSH session
   on a disposable VM or a server with a separate testing port. The private
   GitHub Actions download needs a fine-grained token with **Actions: read**
   on this repository. The command can reuse `gh` authentication or reads the
   token without echoing it and does not save it. Do not copy tokens into chat
   or into the installation line. The runner artifact expires after 30 days.
3. Set a new administrator password when prompted. By default the service
   uses `127.0.0.1:18080`; pass `--port NUMBER` for a different unused port.
   From your own computer, open an SSH local port forward to that server,
   using the same port locally and remotely, and open
   `http://127.0.0.1:18080` in the browser. Do not publish this alpha port.

The optional switches are independent:
- `--bbr` selects BBR if the kernel supports it. It does not change qdisc
  settings or overwrite an existing Connect Hub RE sysctl drop-in.
- `--swap-gib 1` creates a persistent 1 GiB swap file only when no swap is
  already active and there is sufficient disk space.
- `--fail2ban` enables protection for **SSH**, not the web console. An active
  existing SSH jail is retained. The installer does not change SSH itself.

Remove any of these flags if you want to test without changing that host-wide
setting. `--package PATH` also accepts an operator-supplied .deb with the
matching `--sha256`. `--url` is reserved for an official checksum-pinned
GitHub release asset; no public test or production release is created by CI.

If the setup stops, read `journalctl -u connect-hub-re`. The installer never
overwrites an existing RE database or starts the old panel's services. It
keeps files created before a failure for inspection. To stop the new test
panel, use `systemctl disable --now connect-hub-re`; this does not remove its
data or undo separately approved host-wide options. Package removal is not part of this test installer. Upgrades use the separate procedure below.

## Upgrade a running test instance

Upgrades support only the managed Debian 13 amd64 RE service, including the guided HTTPS setup, and the currently verified compatible SQLite schema. They are intentionally separate from
the first-install command. Download the new package and the exact installed
package from their verified workflow runs. Keep their two published SHA-256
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
or a manual downgrade of changes made later. This does not yet
download or publish a release or provide a web-privileged update action.

## Guided installation and direct HTTPS

Use the one-command launcher on Debian 13 amd64 from an interactive root SSH session. It needs no GitHub account or token. It retrieves pinned source and tool versions from HTTPS with checksums, builds in a temporary unprivileged workspace, removes the temporary account and build files, then starts the menu. Allow 3 GiB of temporary disk space. The Rust toolchain is not installed system-wide. Required Debian packages are installed only if missing.

The guided mode presents only
BBR, swap and Fail2ban for SSH as optional host features, then asks for the
panel's public IPv4/domain and a free HTTPS port (18443 by default). It makes
a fresh SQLite database and prints the address and randomly generated
administrator credentials once, over the operator's SSH session. There is no
token, no published package required, and no manual compilation.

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

The top-level launcher builds locally without redistributing the binary or changing the project license.

### First WebSocket connection over trusted HTTPS

If Debian trusts the matching certificate, or automatic HTTPS succeeds, the
installer can enable either VLESS or Trojan over WebSocket behind the HTTPS
frontend. The engine is hash-verified and remains on loopback. On the Network
page, choose VLESS or Trojan and create the first client. Start the connection
before copying its private link. Create both profiles before starting if you
want to use VLESS and Trojan at the same time. Import each link only in a
client that verifies TLS.

The self-signed demo does **not** make this path available. Public issuance
and renewal, other public protocols, and the Windows installation path are
separate acceptance checks. See the [release gates](release-acceptance.md).
