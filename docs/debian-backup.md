# Private SQLite backups on Debian

The Debian package provides a daily backup timer for the Rust Edition's
SQLite database. It is not enabled by installation. The existing original
Connect Hub database is not involved. PostgreSQL uses a native logical backup with explicit PostgreSQL configuration; see [PostgreSQL](postgres.md).

To run the bundled one-shot manually as the installed service account:

```sh
sudo systemctl start connect-hub-re-backup.service
sudo systemctl status connect-hub-re-backup.service
```

To opt into one daily backup, including a catch-up run after downtime:

```sh
sudo systemctl enable --now connect-hub-re-backup.timer
sudo systemctl list-timers connect-hub-re-backup.timer
```

Snapshots live in the private directory `/var/lib/connect-hub-re/backups`.
The native command checks the SQLite schema and integrity and copies
committed data, including WAL, without stopping the panel. It removes all
sessions from the snapshot. It does not copy TLS files, binaries, or
operating-system configuration. Snapshots still contain password verifiers,
configuration, and VPN credentials. Keep them private and archive them to
protected storage as needed.

The timer retains the latest 14 managed snapshots per backend, deleting only older private managed files after the new copy is durably published. It never uploads files or deletes unrelated files. Monitor service status and keep independent off-host backups if needed. Disable the timer without touching existing files using
`sudo systemctl disable --now connect-hub-re-backup.timer`.

## Restore drill, not a cutover

Choose a protected snapshot and a **new, unused** path owned by the service
account. Use the same version of Rust Edition that created the snapshot.

```sh
sudo -u connect-hub-re /usr/lib/connect-hub-re/connect-hub \
  --database /var/lib/connect-hub-re/backups/restore-drill.sqlite \
  restore-db --source /var/lib/connect-hub-re/backups/SELECTED.sqlite
```

This does not replace the live database. For a drill, open the copy in the
same binary on an unused loopback address, with network engines disabled;
verify a fresh sign-in and the expected records. Previous browser sessions
are not restored. Promote a recovered database only after a separate,
approved service cutover with a verified fallback copy.
