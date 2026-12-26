# Dedicated primary-core controllers (development checkpoint)

These Linux-only opt-in controllers are intended for a disposable test host, not
an in-place production migration. They use independent unprivileged services for
Xray, Sudoku, and Telemt. An existing installation does not activate them
automatically. Do not mix the legacy and worker modes for the same core.

Each controller accepts only typed lifecycle and statistics requests from the
packaged panel account over a private Unix socket. It does not open the panel
database. The controller stores the last committed start snapshot in its own
0600 state file; explicit Stop clears the intent before stopping the core.
A worker failure is visible to the panel without preventing panel startup.
A mismatched root-owned executable or publication configuration is rejected.

## Configuration boundaries

The service unit and `provision-primary-accounts.sh` helper are installed by the Debian package. The fresh guided candidate installer provisions locked, non-login identities for all three controllers without enabling them. On an isolated existing candidate host, root may explicitly run `/usr/lib/connect-hub-re/provision-primary-accounts.sh` after the panel account exists. It refuses incompatible existing users/groups and state paths and never rewrites them. Compatible existing identities are preserved; an interrupted provisioning may leave inert identities for a retry.
Install the verified external core into an executable root-owned path whose
parents are not writable by other users. Configure a root-only environment file
`/etc/connect-hub-re/primary-<kind>` with `ENGINE_BINARY=/absolute/path` and
the explicit `ENGINE_ARGS` required by that core. Configure the panel with
the same binary path and corresponding `CONNECT_HUB_XRAY_WORKER=true`,
`CONNECT_HUB_SUDOKU_WORKER=true` or `CONNECT_HUB_MTPROTO_WORKER=true`.
For MTProto the existing panel binary variable is `CONNECT_HUB_TELEMT_BINARY`.
Sudoku wildcard mode requires matching explicit `--allow-sudoku-wildcard` in
both panel and worker. Published Xray requires matching origin and flags.
Stop the legacy core before switching, and do not enable a new mode on a live
server before testing and review.

## Known limitations and acceptance

- Independent local configuration and statistics, with scoped writes to an
  unrelated stopped engine, are implemented. The panel reads the desired
  connections, clients and optional Xray policy in a single SQLite/PostgreSQL
  transaction. The worker's private journal preserves a deterministic identity
  of the original committed set, even after expiry pruning. Each dedicated
  core is reconciled independently at panel startup and approximately every
  15 seconds while reachable. A confirmed mismatch clears the old intent,
  stops the old generation, and requires explicit activation of the new set.
  Temporary database/IPC failures defer the check, not an automatic stop.
  This deliberately preserves independent recovery while the panel is down;
  offline database edits are not instant revocations until reconciliation,
  so stop the worker before administrative offline restoration or edits.
  Explicit stop and confirmed mismatch attempt to clear intent before
  stopping, but still stop the running child if invalidation fails and retry
  durable invalidation. A storage failure followed by a crash before
  invalidation succeeds cannot prove durable revocation across restart; do
  not consider that state safe to update. An explicit key revocation operation
  now validates the remaining candidate if possible, checks durable Stop,
  disables only the target key in the database, and attempts to start the
  newly authoritative remaining candidate. If the remaining configuration is
  invalid or startup fails, the key stays revoked and the UI reports that
  restart is unconfirmed. Revoking the final eligible client leaves the
  controller stopped. A repeated request reconciles an already-disabled key
  instead of needlessly restarting a matching generation. An explicitly confirmed key application can validate an enabled
  candidate, durably stop the controller and commit an exact scoped create or
  compare-and-swap replacement. If additive startup fails, the new key may
  remain disabled and the previous exact desired set may be restored.
  Replacement never automatically restores old credentials. A failure to
  confirm durable Stop prevents committing the candidate; a database failure
  after Stop otherwise leaves the core stopped. The operation is limited to
  the isolated dedicated topology. General connection/policy live editing
  and coordinated offline restore remain gates.
- Recovery is bounded to three attempts. Timed credentials can be restored
  after a worker-only restart when the persisted Linux boot identifier and
  elapsed boot clock prove continuity with the last observed wall time.
  Recovery removes expired credentials and omits timed credentials on boot
  change, unavailable clock evidence or detected rollback; perpetual clients
  may still resume. A detected rollback while running stops the old generation
  before restoring perpetual clients. An observed forward clock step and
  Xray's recorded expiry cutoff are carried into recovery. An unobserved clock
  step between samples cannot be proven, and cross-boot timed-client recovery
  still requires explicit confirmation from the panel.
- Combined Xray/HY2/TUIC and private-peer topologies are rejected in dedicated
  Xray mode. The existing legacy configuration remains available.
- Each primary core drains stdout and stderr with bounded per-line memory.
  Only fixed error categories and lifecycle events enter the administrator
  log; raw core lines, addresses, tokens, file paths and client labels are
  never forwarded. The panel collects independent worker logs in parallel.
- The worker journal stores credentials by necessity. It is not a substitute
  for a transactional, generation-aware database design or encrypted backups.
- Candidate update tooling now accepts the standard isolated primary flags
  on Debian 13 and standard-support Ubuntu LTS amd64/arm64 candidates, only
  when every configured worker is authenticated idle.
  It protects the transaction with a persistent root maintenance marker, denies
  panel API requests except health and refuses new worker activation, rechecks
  idle after stopping the panel, preserves exact core and unit identities, and
  retains the prior package/database on failure. If rollback cannot be proved,
  maintenance remains blocked pending operator recovery. The new isolated
  upgrade/rollback fixture passed on Debian 13 amd64 (run 51968218868).
  The expanded native upgrade matrix must still pass. Fresh candidate installs provision identities but do not enable the workers.
  A root operator of a stopped, standard isolated candidate can explicitly run
  `/usr/lib/connect-hub-re/setup-primary-worker.sh KIND FILE SHA256` for Xray
  or MTProto; Sudoku also requires `--allow-sudoku-wildcard`. The file and
  expected digest must come from an independently trusted release source.
  This helper checks the packaged units, stages the executable, verifies
  authenticated idle status, enables only the requested worker, and commits
  the panel environment; on failure it attempts to roll back only its own
  changes. The panel remains stopped. Locked accounts are inert and retained.
  Do not concurrently change the units or start the panel during maintenance.
  The native CI exercises this provisioning transaction with inert executables,
  not configured network traffic. HTTPS/publication, upgrades of active cores, additional OS upgrade acceptance
  and general production installation remain unsupported by this helper.
- Port inventory adds the kernel socket UID where available and a restricted
  local service-account hint when the UID uniquely matches a non-login
  Connect Hub account in the local passwd file. Each configured dedicated
  controller also returns bounded, authenticated account-scoped observations
  from its own namespace, including auxiliary TCP/UDP sockets. A namespace
  comparison distinguishes shared and separate spaces; unavailable tables
  remain unknown. Shared panel/proxy/embedded ownership remains ambiguous.
  Before committing a start/restart, the worker rejects positively observed
  overlapping known ports in its own namespace; only a currently running
  dedicated controller's UID may be ignored on restart. Recovery likewise
  checks for observed conflicts. A missing table or a successful precheck
  cannot establish availability, and the actual engine bind still decides.
  On Linux, Xray startup now waits for every expected TCP listener to be
  associated with the launched child's actual socket inodes; a merely live
  process or another process answering on the port is insufficient. The
  expiry supervisor remains active throughout readiness verification.
- The disposable CI fixture tests real service ownership, restart, failure and
  explicit stop. Debian 13 / Ubuntu LTS / arm64, real client interoperability
  and production install/update acceptance remain separate gates.
