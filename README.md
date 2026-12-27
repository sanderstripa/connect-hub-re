# Connect Hub — Rust Edition

**Version 1.1.2** · Independent Rust server control panel by Sander Stripa.

A native Rust control plane (Axum/Tokio), a Rust/WebAssembly web interface
(Leptos), and a private SQLite database by default. The project is independent
of the previous Connect Hub installation; it uses separate services,
configuration, data and recovery archives.

## Install on Debian 13 or Ubuntu LTS (amd64, arm64)

From an interactive root SSH session, run:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sanderstripa/connect-hub-re/main/install.sh)
```

The current Linux launcher downloads the verified 1.1.2 native Linux package
and checks its exact SHA-256, version, architecture and source revision before
opening the guided installation menu. It displays each preparation and installation
stage with real download progress. No server compilation, GitHub account,
access token or manually downloaded archive is required. BBR, swap and SSH Fail2ban are independent optional choices.
The wizard creates a **fresh database** and prints the HTTPS address,
administrator login and generated password once.

The fixed version tag and downloadable installables are available through
[Releases](https://github.com/sanderstripa/connect-hub-re/releases) after
publication. See [installation and maintenance](docs/debian-test-install.md)
for HTTPS requirements, local recovery and controlled upgrades. The panel
itself remains loopback-bound; the managed HTTPS frontend supplies access.
Use a trusted certificate for published connections.

## Install from Windows (x64)

Download the previous `Connect-Hub-RE-Installer.exe` from
[1.0.0 release](https://github.com/sanderstripa/connect-hub-re/releases/tag/v1.0.0), run it,
enter the Debian server's SSH address and account and confirm the wizard.
The 1.0.1 patch is for the Linux installer. The existing Windows executable
uses Windows OpenSSH and the original checksum-pinned 1.0.0 bootstrap; it has
not been rebuilt for this Linux patch. It does not store SSH credentials.
See [Windows installation](packaging/windows/README.md).

## Features

- Dashboard with live system metrics, connections and clients, native profile
  export and private subscription groups.
- Twelve settings categories, light/dark appearance and color palettes.
- Native node health, scoped synchronization and remote lifecycle control,
  authenticated node tunnels, ordered routing, DNS and pinned GeoData.
- SSH security monitoring, explicitly managed Fail2ban, verified local
  backups, account recovery and SQLite-to-PostgreSQL transfer.
- Four-group update center: stable release checks, exact package validation,
  APT security/system plans, independent GeoFiles and controlled reboot.
- Verified installed HTTPS VLESS, VMess and Trojan; standard VLESS gRPC
  alternative, separate root-controlled Hysteria2 and TUIC workers, and
  independent local adapters described below.

Saving configuration never starts an engine automatically.
The [migration matrix](docs/migration.md) and [release acceptance](docs/release-acceptance.md)
document the precise tested modes and limitations. Local or experimental
adapters are not claims of unrestricted public deployment, full transport
coverage or hard traffic quotas.

## Network component documentation

| Component | Guide |
| --- | --- |
| Xray / VLESS / VMess / Trojan / Shadowsocks | [Xray](docs/xray.md) |
| Hysteria2 | [Hysteria2](docs/hy2.md) |
| TUIC | [TUIC](docs/tuic.md) |
| Sudoku | [Sudoku](docs/sudoku.md) |
| MTProto | [MTProto](docs/mtproto.md) |
| WireGuard and AmneziaWG | [WireGuard](docs/wg.md) · [AmneziaWG](docs/awg.md) |
| Native fixed forwarding | [DokodemoDoor](docs/forward.md) |

Use only the explicitly supported engine and deployment modes in each guide.
The root installer does not overwrite existing external cores or deploy
unselected experimental adapters.

## Storage and maintenance

- [SQLite backup and restore](docs/sqlite-backup.md)
- [Managed Debian backups](docs/debian-backup.md)
- [Local administrator recovery](docs/debian-admin-recovery.md)
- [PostgreSQL storage](docs/postgres.md)
- [Private subscription exports](docs/subscriptions.md)
- [HTTPS certificate status](docs/debian-https-status.md)
- [Debian APT maintenance](docs/debian-apt-plan.md)

The first installation deliberately does not import the previous panel database.
A native RE snapshot can be validated or restored to a separate path. An
existing previous installation remains untouched.

## Development

The pinned Rust toolchain and dependency lock define the build.

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --version 0.22.2 --locked
cargo test --locked -p connect-hub-domain -p connect-hub-server
(cd crates/web && trunk build --locked --release)
cargo run -p connect-hub-server -- create-admin --username admin
cargo run -p connect-hub-server -- serve
```

Open `http://127.0.0.1:8080`. Choose a private administrator password of at
least 12 bytes. The local database defaults to `data/connect-hub.sqlite`.
For API-only development use `serve --api-only`. Browser writes must have
the exact configured origin; HTTPS uses secure session cookies.

The [architecture](docs/architecture.md) describes the workspace. CI exercises
the control plane, real browser, independent local protocol clients, installed
Debian package lifecycle and native Windows-to-Debian installation.

### Update center (1.1.0)
The root-owned update coordinator selects native amd64/arm64 panel packages and supports Debian 13 and Ubuntu 22.04/24.04/26.04. Network release checks use the official Xray, Sudoku and Telemt repositories; stable and preview releases are shown independently. A verified digest, a fresh approval, a healthy managed worker or locally published Xray, and the original binary are required for replacement. Existing GeoData and connection configuration are preserved. Managed cores are validated before replacement and the previous generation is recovered or restored on failure; active tunnels can briefly reconnect during a core restart. The published HTTPS panel stays running during its local Xray update. Unverified sources and missing installations are explicitly reported rather than silently treated as up to date.
