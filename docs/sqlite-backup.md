# SQLite backup and restore

These commands are for **Rust Edition SQLite only**. They do not import a
database from the older panel, touch network settings, stop the service, or
make a different database go live. They use a consistent SQLite snapshot even
if the source uses WAL. The destination directory must exist and must not be
writable by other users. Allow room for the snapshot.

With the Debian package, use the same OS identity as the panel. This saves a
dated example snapshot without changing the configured database:

```bash
runuser -u connect-hub-re -- /usr/lib/connect-hub-re/connect-hub \
  --database /var/lib/connect-hub-re/connect-hub.sqlite backup-db \
  --destination /var/lib/connect-hub-re/snapshot-2026-12-22.sqlite
```

To test a restore to a **different, unused file**:

```bash
runuser -u connect-hub-re -- /usr/lib/connect-hub-re/connect-hub \
  --database /var/lib/connect-hub-re/restored-test.sqlite restore-db \
  --source /var/lib/connect-hub-re/snapshot-2026-12-22.sqlite
```

The command verifies the known schema, database integrity (full integrity_check) and foreign keys,
and refuses to overwrite an existing file or link. A known older Rust Edition
schema is upgraded only in the private destination copy; unknown migrations
are refused. Saved subscription selections are retained. The output shows counts,
not passwords or keys. Administrator credentials and connection secrets remain
in the protected database file, but current web sessions and delegated subscription access capabilities are excluded. Sign
in again when using a restored instance. Treat the backup as sensitive; do
not publish it, push it to Git or send it in chat.
