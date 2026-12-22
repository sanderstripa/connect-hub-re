# Migration to Connect Hub Rust Edition

Functional baseline: Connect Hub 1.3.1. This document distinguishes implemented code from unimplemented behavior. A configuration record does not count as a working network connection.

| Area | Stage | Required verification before production |
|---|---|---|
| Rust workspace, versioned control plane | Initial implementation | Build Linux amd64/arm64; graceful shutdown |
| Authentication | Same-origin password rotation in Settings confirms the current password and transactionally revokes sessions on SQLite or PostgreSQL | Local terminal recovery for packaged SQLite, no HTTP recovery; verify installed path, production TLS and brute-force controls |
| SQLite | Native private backup/restore into a fresh path; optional packaged [Debian backup timer](debian-backup.md) | Larger data and failure recovery; automatic off-host retention and operator-approved cutover |
| PostgreSQL | Initial typed PostgreSQL storage via local Unix socket, schema migration, consistent snapshots and offline SQLite-to-PostgreSQL copy | Remote verified TLS, production backup/restore, larger datasets, multi-process deployment, original database import mapping |
| Connections and clients | Metadata and CRUD implemented | Preserve real protocol parameters and secret values; quota, expiry, statistics, link generation and enforcement |
| Xray — SOCKS, VLESS, HTTP | Local adapter and authenticated process-control API; installed Debian package verified VLESS/WS traffic, expiry and reconnect with eligible keys; current-process per-client byte readout for published VLESS, VMess and Trojan | Other public transports, full TLS/REALITY interoperability, atomic apply/rollback, durable traffic accounting and quotas; seamless per-client revocation |
| VMess, Trojan, Shadowsocks | Local adapter (single-account AEAD for Shadowsocks); installed Debian trusted HTTPS routes for Trojan and VMess with independently verified traffic | Other public transports, full credentials, SS2022, stats, quotas and protocol-specific expiry acceptance |
| WireGuard | Initial standard WireGuard mode of the independent Rust tunnel adapter, X25519/PSK, native profiles and isolated Linux TUN | Public deployment, IPv6, optional PSK, Internet routing, durable accounting, quotas/expiry, multiple interfaces, rollback |
| DokodemoDoor | Initial native Rust fixed-destination TCP/UDP forwarder: loopback-only, explicit target allowlist, bounded flows and process counters | Transparent interception, public listener policy, full routing behavior, long-lived flows, durable accounting and rollback |
| Sudoku | Initial independent adapter: native master and additional device key generation, exact whitelist, transport settings, controller stats, client profile export and explicit process control | Per-address binding, multiple listeners, reverse proxy, usage persistence, quotas/expiry, full transport and external client interoperability |
| MTProto | Initial independent Rust Telemt adapter, native FakeTLS profiles and multi-user records, process control, expiry and stats | Public listener policy, actual Telegram traffic and client interoperability, masking and routing parity, ad tags, durable quota and multiple listeners |
| TUIC | Independent Rust TUIC v5 adapter: strict settings, native credentials and TLS-verified profiles, process control and stats | Public listener policy, durable quotas/expiry, multiple listeners, advanced routing, complete client interoperability and certificate management |
| AmneziaWG | Independent Rust awgtun CLI adapter: native X25519 keys, 2.0–3.1 parameters, split-tunnel profiles, private UAPI and isolated Linux TUN | Public deployment, IPv6, Xray routing, Internet forwarding, port forwarding, quotas, expiry, interoperability and multiple interfaces |
| Hysteria2 | Initial independent Rust Shoes adapter: native profiles, private TLS process control, explicit target allowlist and per-listener stats | Public listener policy, multiple accounts on one port, congestion and obfuscation parity, quotas/expiry, full certificate and client interoperability |
| Subscriptions, QR, API integration | Private export API for twelve client-profile protocol types; explicit ordered multi-client links, Base64 and single-client QR for published HTTPS VLESS, VMess and Trojan in Network, private saved selections | Persistent revocable subscription URLs, general multi-client exports across other protocols, client integrations and exact observable behavior |
| Nodes, tunnels, routing, DNS, geodata | Local diagnostics plus a persisted node registry (metadata only) | Remote node pairing and operations, tunnel and routing changes, policy routes, DNS/GeoData configuration, traffic health and multi-node behavior |
| Dashboard | Configuration counts plus authenticated Linux CPU, available memory, root filesystem and uptime readings, bounded one-hour in-memory resource charts | Persistent historical metrics, bandwidth, and per-client traffic; OS readings are for the panel's namespace |
| Security and system management | Pending | Fail2ban, SSH guard, certificates, system updates, compatibility with existing host services |
| Settings | Initial browser settings: persistent local appearance and current account display | Complete account, panel, network, appearance, data, integration and maintenance flows; verify the settings UI in-browser |
| Component updates | Authenticated read-only installed package versions and local APT candidates; managed Xray version identified by pinned hash and independent root-controlled HTTPS Caddy copy queried by its version command | Fresh checks, independent Rust release channel, version comparisons, checksum verification, failure and rollback behavior |
| Migration | Read-only SQLite inventory implemented | Independently specified field mapping, import into new schema, preserve IDs/keys/settings/certificates/statistics, transactional rollback, exact parity reports |
| Web UI | Initial login, dashboard and configuration workspace | Full route and feature parity, current visual design, localization, both themes, responsive layouts, browser validation |
| Linux installer and service | Debian 13 amd64 no-token bootstrap, guided menus with generated credentials, isolated fresh install, and managed loopback/HTTPS same-schema upgrade with retained configuration and startup rollback | Production host acceptance including opt-in BBR, swap and Fail2ban; schema-changing upgrades; arm64 |
| Windows installer | Native Rust GUI passed end-to-end installation from Windows into disposable Debian 13, with SSH host verification and trusted HTTPS login | Production host testing and installable release; Windows-driven update/uninstall acceptance |

## Data migration policy

Use disposable backups, never a user's active database, during development. The inventory command only reads schema and counts; it does not migrate data. Before implementing mapping, specify each source field's independent meaning, destination field, validation, conversion and recovery strategy. Preserve unknown valid data or explicitly report unsupported fields rather than silently dropping them.

Before a real cutover: make and verify a restorable backup, run a dry-run inventory, build a second isolated database, compare record counts and key fingerprints, verify actual client interoperability, then switch services only with operator approval. If any migration or health check fails, leave the original installation unchanged. No production installer may select an older product's update channel.

## Delivery approach

Commit independently working slices with tests. No production release or migration instruction for a live server until the entire matrix has observable acceptance evidence. The current stage provides configuration APIs, a browser workspace, and tested VLESS/Trojan traffic through the installed HTTPS edge. It is not yet a full replacement for the earlier panel.
