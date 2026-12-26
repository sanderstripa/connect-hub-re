# Architecture

Connect Hub Rust Edition is developed as an independent Rust workspace from typed functional contracts. Keep source and test fixtures original, and use owned design assets and verifiably licensed dependencies. Do not copy implementation code, protected assets, upstream documentation or build pipelines from other panels.

## Runtime boundaries

1. Browser: Leptos components compiled to WebAssembly, same-origin REST requests. No hand-maintained JavaScript or TypeScript application code.
2. HTTP control plane: Axum, Tokio, explicit request models, authorization before storage operations. Bound to loopback; the installed managed HTTPS frontend provides remote access. No default administrator credentials. Argon2id password hashes and random opaque sessions whose SHA-256 digests are retained in storage. Cookie sessions use strict same-site mode and exact-origin verification for mutations; secure cookies are enabled for HTTPS origin configuration. The server supports neither external TLS termination nor full deployment security in this milestone; use a separately managed TLS reverse proxy for remote experimentation only.
3. Domain: typed configuration versus independently observed runtime state. Saving an enabled configuration expresses intent, not an assertion that the engine is running.
4. Persistence: privately owned SQLite file, explicit schema migrations, parameterized data access, foreign key relationships, stored raw JSON configuration for further protocol-specific typing. PostgreSQL uses a separate typed SQLx pool and migrations in a dedicated schema over a local Unix socket. Runtime snapshots use repeatable-read transactions; an explicit offline copy imports only current Rust Edition SQLite backups into empty PostgreSQL storage. Remote TLS and original database mapping are future work.
5. Runtime adapters: the local Xray adapter renders authenticated SOCKS/HTTP, VLESS, VMess, Trojan and single-account Shadowsocks candidates, verifies the exact private configuration file and runs the child through an explicit CLI or authenticated web supervisor. The API serializes lifecycle actions per engine and coordinates them with an exclusive configuration-write lease. Independent engine operations can proceed concurrently. In the 1.0.5 development candidate, Xray, Sudoku and Telemt can be owned by distinct unprivileged systemd controllers, accessed through authenticated Unix sockets. Their private committed generations recover independently and reconcile against a consistent database snapshot. Scoped writes are allowed for a confirmed stopped dedicated engine in supported topologies; other cases remain conservatively blocked. The Sudoku adapter separately manages an explicitly acknowledged wildcard listener with an exact device whitelist and loopback authenticated stats controller. See [primary controllers](primary-workers.md) and the [architecture checkpoint](architecture-1.0.5-progress.md) for verified and pending acceptance boundaries. Legacy configurations may still embed adapters in the panel. Additional protocol options, general live apply, full topology acceptance and active generation upgrades remain future work. Never execute arbitrary commands supplied by the UI. Each network engine is a separately identified third-party executable with its licensing and distribution requirements. The Xray adapter preserves its default outbound safety policy; integration tests permit only a specifically allocated loopback echo target in a disposable synthetic configuration.
6. Administration: future Rust-based CLI/installer, component update discovery with separate release channel, verified artifacts, atomic upgrades, health check, and rollback. Host package changes and tuning require explicit consent.
7. Windows: native Rust GUI installer; no embedded browser or Electron by default. Windows implementation is not present yet.

## Current API

`GET /api/v1/health` is public and reports the control plane/storage state separately from network runtime. All other data APIs require a valid session. The exact configured Origin header is required for login, logout and writes.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/auth/login` | Authenticate and issue a session cookie |
| GET | `/api/v1/auth/session` | Check authentication |
| POST | `/api/v1/auth/logout` | Revoke the session |
| GET | `/api/v1/dashboard` | Configuration counts and observed runtime state |
| GET | `/api/v1/network/ports` | Read-only panel and authenticated primary-controller TCP/UDP socket observations and declared port overlap diagnostics |
| GET, POST | `/api/v1/runtime/xray` | Read observed state; explicitly validate, start, stop or restart the configured core |
| GET, POST | `/api/v1/connections` | List or create configurations |
| GET, PUT, DELETE | `/api/v1/connections/{id}` | Read, replace or explicitly delete one configuration |
| GET, POST | `/api/v1/connections/{id}/clients` | List or create scoped client records |
| GET, PUT, DELETE | `/api/v1/connections/{id}/clients/{client}` | Read, replace or explicitly delete a scoped client record |
| POST | `/api/v1/connections/{id}/clients/{client}/revoke` | Explicit safe key revocation with observable restart outcome for isolated dedicated controllers |

Deleting a connection deletes its associated records by database constraint; UI requires explicit confirmation. Unknown protocol identifiers, invalid ports and non-object JSON are rejected. Valid configuration fields are preserved when editing. The API is an initial versioned contract, not yet compatible with the complete existing client ecosystem.

## Release gates

Compilation, actual protocol client handshakes, end-to-end subscription validation, transactional data parity on backups, verified fresh installation and upgrade/rollback on Debian 13, full UI route and theme checks, and native Windows installer tests. An approved release must satisfy the complete migration matrix, not merely unit tests or presence of API routes.
