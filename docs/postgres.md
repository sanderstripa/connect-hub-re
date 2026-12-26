# PostgreSQL storage development

Connect Hub Rust Edition supports SQLite (default) and PostgreSQL through one typed Rust SQLx storage contract. Both drivers use static parameterized queries; administrators, sessions, connections, clients, network nodes, private saved subscription selections, configuration counts and runtime snapshots share the same interface. PostgreSQL uses BOOLEAN and BIGINT for appropriate columns, text-preserved JSON with validity checks, foreign keys with cascade deletion, and independent versioned schema migrations. A snapshot of runtime configuration uses a PostgreSQL repeatable-read read-only transaction.

## Explicit local configuration

Supply an existing dedicated database and a restricted login role which owns that database/schema. The service refuses the standard maintenance/template databases and privileged roles (superuser, role/database creation, replication or row-security bypass). It connects exclusively through an existing absolute Unix socket directory; it cannot connect to a remote TCP host. Ensure the role and socket are provisioned by the operator. Use local peer authentication where appropriate, or SQLx's standard `PGPASSWORD` environment variable if the server requests a password. Do not pass passwords on the command line. The application creates/migrates only its own `connect_hub_re` schema and removes PUBLIC access to that schema. It does not create PostgreSQL roles or databases, alter server authentication, install packages or touch the default SQLite file when PostgreSQL is selected.

Global configuration flags: `--postgres-socket`, `--postgres-database`, `--postgres-user`, optional `--postgres-port` (5432 by default), or corresponding `CONNECT_HUB_POSTGRES_SOCKET`, `CONNECT_HUB_POSTGRES_DATABASE`, `CONNECT_HUB_POSTGRES_USER`, `CONNECT_HUB_POSTGRES_PORT` environment variables. These replace `--database` for storage-backed commands, including create-admin, serve and local Xray validation. No fallback to SQLite after a PostgreSQL error.

## Offline copy

Use a **restorable, closed and verified Rust Edition SQLite backup**, and an explicitly selected empty PostgreSQL destination. To transfer data, run the application's `copy-to-postgres --source PATH` subcommand with the global PostgreSQL connection options configured. No file conversion in-place, automatic switch or replacement of existing records occurs. The SQLite backup is opened read-only, with query-only enforcement, and its migration versions/checksums must match the current Rust Edition schema or an exact known historical migration prefix. Copy limits: 1,024 administrator rows, 10,000 connections, 100,000 clients, and 64 MiB total settings, credentials and password hashes. Saved selections have an independent limit of 256 groups and 3 MiB.

Copy retains IDs, connection/client configuration fields, raw JSON text, flags, quotas, expiries, timestamps, private saved selection IDs and order, and Argon2id administrator hashes. Existing session hashes and delegated subscription access credentials are deliberately **not copied**; sign in again and issue new credentials on the target. The source database remains unchanged. Destination tables are locked and checked for emptiness; the entire insertion and count comparison occur in one transaction. Validation or insert failure rolls back the transaction. An uncertain commit outcome requires operator inspection before retrying. A nonempty target is refused rather than merged. Only counts are reported, never keys or credentials. Start the new service explicitly only after approval and verification.

This transfer is **not** a migration from any earlier panel database. The separately documented original schema mapping remains a future task.

## Verification and limitations

CI starts a disposable actual PostgreSQL instance with no TCP listeners in a private Unix socket directory. It creates a restricted fixture role/database, checks rollback on a fixture-induced destination insert failure, copies all 13 protocol record types with credentials and wide integers, tests copy refusal for a nonempty destination, inspects source immutability, validates authentication/logout, API mutations, cascade deletes, reopening and real native TCP forwarding from a PostgreSQL-backed runtime snapshot. Existing SQLite and other engine jobs provide the regression suite. The private fixture uses trust authentication only inside the isolated temporary directory for the CI job, not in application configuration or production instructions.

The 1.0.7 additions below provide verified remote TLS and native backup/restore. Large-scale performance and concurrent multi-process deployment remain outside this single-panel release.

## 1.0.7: verified TCP/TLS and native logical snapshots

Remote PostgreSQL is explicit: use `--postgres-host db.example.net
--postgres-ca /absolute/path/ca.pem --postgres-database connecthub
--postgres-user connecthub` instead of `--postgres-socket`. The equivalents are
`CONNECT_HUB_POSTGRES_HOST` and `CONNECT_HUB_POSTGRES_CA`; existing database,
user and port variables still apply. The selected restricted role must own its
schema. The PostgreSQL server must offer TLS, and the host must match its
certificate. Use a protected `PGPASSWORD` environment setting if required.
A wrong certificate, wrong hostname or plaintext service is refused.

For a packaged server deliberately configured for PostgreSQL, use a root-owned
systemd drop-in to unset `CONNECT_HUB_DATABASE` and set the explicit PostgreSQL
environment variables. For TCP only allow the selected database IP in
`IPAddressAllow` on both the panel and scheduled backup service; retain the
existing deny-by-default policy. Enable the required TCP address families and
disable `PrivateNetwork` only for the backup service if using a remote server.
Do not place passwords in shell history or on the command line. Existing
SQLite installations are never automatically switched.

The native `backup-db --destination /private/new.pg.json` command now takes a
consistent repeatable-read logical snapshot, with a schema/version manifest and
SHA-256 integrity check. Password hashes and VPN keys remain sensitive.
Sessions, delegated subscription grants and ephemeral node grants/jobs are
excluded. Restore with `restore-db --source /private/new.pg.json` only into an
explicitly selected **empty** PostgreSQL database/schema. The destination is
locked and the inserts and count checks commit together or roll back. The
source and original instance are unchanged; no automatic production cutover.
The current format supports the exact known schema and a bounded snapshot;
a future schema needs an explicit compatibility migration.

The daily backup timer remains opt-in. The native managed command and the
packaged Settings backup action rotate to the latest 14 private snapshots per
backend, only after a new successful durable copy. No unrelated files are
pruned. Remote timer access needs the explicit systemd configuration above.
