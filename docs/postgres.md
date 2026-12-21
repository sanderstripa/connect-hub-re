# PostgreSQL storage development

Connect Hub Rust Edition supports SQLite (default) and PostgreSQL through one typed Rust SQLx storage contract. Both drivers use static parameterized queries; administrators, sessions, connections, clients, network nodes, configuration counts and runtime snapshots share the same interface. PostgreSQL uses BOOLEAN and BIGINT for appropriate columns, text-preserved JSON with validity checks, foreign keys with cascade deletion, and independent versioned schema migrations. A snapshot of runtime configuration uses a PostgreSQL repeatable-read read-only transaction.

## Explicit local configuration

Supply an existing dedicated database and a restricted login role which owns that database/schema. The service refuses the standard maintenance/template databases and privileged roles (superuser, role/database creation, replication or row-security bypass). It connects exclusively through an existing absolute Unix socket directory; it cannot connect to a remote TCP host. Ensure the role and socket are provisioned by the operator. Use local peer authentication where appropriate, or SQLx's standard `PGPASSWORD` environment variable if the server requests a password. Do not pass passwords on the command line. The application creates/migrates only its own `connect_hub_re` schema and removes PUBLIC access to that schema. It does not create PostgreSQL roles or databases, alter server authentication, install packages or touch the default SQLite file when PostgreSQL is selected.

Global configuration flags: `--postgres-socket`, `--postgres-database`, `--postgres-user`, optional `--postgres-port` (5432 by default), or corresponding `CONNECT_HUB_POSTGRES_SOCKET`, `CONNECT_HUB_POSTGRES_DATABASE`, `CONNECT_HUB_POSTGRES_USER`, `CONNECT_HUB_POSTGRES_PORT` environment variables. These replace `--database` for storage-backed commands, including create-admin, serve and local Xray validation. No fallback to SQLite after a PostgreSQL error.

## Offline copy

Use a **restorable, closed and verified Rust Edition SQLite backup**, and an explicitly selected empty PostgreSQL destination. To transfer data, run the application's `copy-to-postgres --source PATH` subcommand with the global PostgreSQL connection options configured. No file conversion in-place, automatic switch or replacement of existing records occurs. The SQLite backup is opened read-only, with query-only enforcement, and its migration version/checksum must match the current Rust Edition schema. Copy limits: 1,024 administrator rows, 10,000 connections, 100,000 clients, and 64 MiB total settings, credentials and password hashes.

Copy retains IDs, connection/client configuration fields, raw JSON text, flags, quotas, expiries, timestamps and Argon2id administrator hashes. Existing session hashes are deliberately **not copied**; sign in again on the target. The source database remains unchanged. Destination tables are locked and checked for emptiness; the entire insertion and count comparison occur in one transaction. Validation or insert failure rolls back the transaction. An uncertain commit outcome requires operator inspection before retrying. A nonempty target is refused rather than merged. Only counts are reported, never keys or credentials. Start the new service explicitly only after approval and verification.

This transfer is **not** a migration from any earlier panel database. The separately documented original schema mapping remains a future task.

## Verification and limitations

CI starts a disposable actual PostgreSQL instance with no TCP listeners in a private Unix socket directory. It creates a restricted fixture role/database, checks rollback on a fixture-induced destination insert failure, copies all 13 protocol record types with credentials and wide integers, tests copy refusal for a nonempty destination, inspects source immutability, validates authentication/logout, API mutations, cascade deletes, reopening and real native TCP forwarding from a PostgreSQL-backed runtime snapshot. Existing SQLite and other engine jobs provide the regression suite. The private fixture uses trust authentication only inside the isolated temporary directory for the CI job, not in application configuration or production instructions.

Still needed: verified TLS for remote PostgreSQL, production database backup/restore and operational maintenance, large-scale performance and multi-process deployment. No live database migration or production release is performed by this development stage.
