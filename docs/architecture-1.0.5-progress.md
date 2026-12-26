# Connect Hub RE 1.0.5 — development checkpoint

This document records implementation boundaries for the architecture stage.
It is not a release announcement. The source version is now 1.0.5 for the requested publication; this does not assert completion of every future protocol and topology test.

## Implemented in this checkpoint

- Replace the single `Mutex<Engines>` with independent locks for all nine
  local runtime/control adapters, including Xray, Sudoku, and Telemt.
- Coordinate shared storage changes using a configuration read/write lease:
  lifecycle operations read; connection/client mutations take exclusive access.
  Existing safeguards against editing data while any engine is active are
  retained until live-apply and rollback are implemented.
- Keep remote node control deadline and maintenance checks after acquiring
  the target engine lock, not just before queueing.
- Add authenticated, read-only socket inventory and declared potential overlaps
  for TCP/UDP and IPv4/IPv6, with a matching diagnostic block on the existing
  local-network page. Do not select or reserve network ports automatically.
- Include tests for actual local socket observation, wildcard and mapped
  address overlaps, TCP/UDP separation, authentication, absence of secret
  configuration fields in diagnostics, and independent engine requests.

## Second development checkpoint

- Added opt-in, dedicated Linux systemd controllers for Xray, Sudoku and Telemt;
  fixed authenticated Unix control protocol and independent process ownership.
- Added atomic private intent snapshots, bounded recovery, explicit Stop
  semantics, root executable/configuration identity checks, and sanitized
  lifecycle events. Panel startup is independent of worker availability.
- Added scoped writes for unrelated stopped engines in supported dedicated
  topologies and UID visibility for observed kernel sockets.
- Added a disposable-host systemd lifecycle smoke fixture and CI wiring.
  GitHub Actions run 51935156207 passed the three Xray, Sudoku and Telemt test
  jobs, including actual worker restart, panel restart, crash recovery and
  explicit Stop, with socket readiness signaled by the main service process.
  See [primary controllers](primary-workers.md).

## Native package candidate workflow

- The package builder now derives native amd64/arm64 architecture and glibc
  ABI requirements from the actual executable and rejects unknown dynamic
  libraries. A separate native CI matrix prepares both architectures and
  installs the candidate on the four standard-support target Linux systems.
  See [native platforms](native-platforms.md).
- The packaged identity-provisioning helper validates existing service users and
  creates missing locked accounts without enabling any worker. Fresh candidate
  installs invoke it; the native matrix exercises collisions and idempotence.
- This matrix tests panel/service startup, login and the local interactive installer. The existing stable
  bootstrap and guided installer are intentionally not advertised on any
  additional system until the full install, network and rollback gates pass.

## Generation consistency checkpoint

- Dedicated controllers remember the original desired identity separately
  from the expiry-filtered recovery rows. The panel uses a consistent
  database read transaction for credentials and Xray policy and periodically
  reconciles each reachable worker. Confirmed mismatches invalidate the old
  committed intent and stop the old generation without automatically applying
  the new configuration.
- The systemd fixture exercises revocation while the panel is stopped, then
  checks that the formerly active worker cannot restore the old configuration
  after the panel reconnects. Offline edits while the panel is unavailable
  require the operator to stop the workers first.
- Native amd64 installation checks passed on the four standard-support target
  Linux systems (run 51937999067). ARM64 compilation succeeded, but the
  prebuilt WASM post-processor required a newer glibc than the build host.
  Browser assets are now built separately. Both native matrices passed on the four standard-support target Linux systems (run 51964588814).

## Isolated provisioning and log checkpoint

- Added bounded, fixed-category core logs and independent collection. A core
  cannot forward its original process output to the panel.
- Added explicit root-only isolated candidate provisioning, using verified
  local executable digests and authenticated idle status. The panel remains
  stopped, and no data-plane listener is activated. Native CI exercises the
  transaction for all three worker accounts with inert executables.
- The previous generation-reconciliation CI passed its control plane and
  PostgreSQL jobs, but all three extended systemd tests reached the unit's
  start-rate limit after deliberately exercising multiple restarts. The test
  now resets the counter between separate operator-maintenance scenarios;
  the production service rate limit is unchanged. The extended fixture must
  still pass in CI before release. Run 51967692195 subsequently passed all
  three local primary core jobs, including the extended lifecycle fixture.

## Isolated upgrade checkpoint

- Added an isolated Debian 13 amd64 candidate package upgrade for dedicated
  controllers with no active generation. A persistent root maintenance marker
  blocks panel API requests except health and refuses new activation at the
  controller. The transaction verifies workers are idle after panel shutdown,
  verifies exact packaged units and preserved core bytes, and confirms the
  previous package and database after a forced candidate failure.
- CI now includes a disposable three-controller candidate upgrade/rollback
  fixture with inert executables. The Debian 13 amd64 three-controller
  upgrade and forced rollback step passed in run 51968218868.
  The isolated updater now recognizes Debian 13 and standard-support Ubuntu
  LTS on both amd64 and arm64; the expanded native matrix must pass.
  Active generation maintenance and advanced HTTPS/private topology remain
  separate gates.

## Simultaneous controller acceptance checkpoint

- Added CI with the checksum-pinned Xray, Sudoku, and Telemt executables
  running simultaneously in separate loopback-only service namespaces.
  The fixture starts a VLESS/XHTTP listener and both other cores, kills only
  the Sudoku supervisor, verifies the other controllers' PIDs and running
  state, exercises scoped edits on stopped Xray and active-scope rejection
  on the other cores, then stops all three. This scenario is not a public
  data-plane or cross-client interoperability test. The initial combined
  real-controller scenario passed (run 51968482970, primary-independence);
  the expanded socket-conflict scenario still requires CI.
- Added account-scoped socket observations from each authenticated worker,
  with a namespace relationship to the panel, and bounded per-table results.
  A candidate activation rejects a positively observed socket conflict before
  invalidating the old intent. The combined fixture binds a conflicting
  listener in Xray's actual service namespace, verifies rejection and
  unchanged other cores, then removes the fixture and starts Xray normally.
  Xray startup on Linux also checks exact child-owned TCP listeners before
  reporting success; the expiry task is active during this readiness check.

## Explicit scoped key revocation checkpoint

- Added an authenticated explicit key revocation route and UI action. The
  operation serializes configuration, validates the remaining candidate,
  durably stops the old generation, disables only the selected database row,
  then re-reads and validates the authoritative candidate before restarting.
  Failed replacement never automatically re-enables a revoked key. If the
  last eligible key is removed, the core remains stopped. Other dedicated
  controllers remain independent. Existing arbitrary active edit/delete
  routes remain guarded.
- Added SQLite authorization/scope/credential-preservation coverage, PostgreSQL
  parity coverage, and a real combined-controller test for revoking one of
  two active keys and then the final key. CI must still confirm the active
  revocation path and storage parity.

## Explicit scoped key application checkpoint

- Added a separately confirmed, authenticated key create/replace operation.
  In the supported dedicated topology the panel validates the exact candidate
  before durable Stop, uses a scoped compare-and-swap for replacement and
  confirms the committed desired identity before Start. On additive startup
  failure it can disable only the newly added key and restore the old exact
  desired generation; replacement never restores old credentials. Lost
  responses and unverified restart are reported separately.
- Ordinary stopped-scope key creation and replacement continue to work.
  SQLite API and persistence tests passed locally, and a PostgreSQL and
  real simultaneous-core failure-injection test are wired into CI. The
  expanded test checks both successful application and additive rollback.
- Updated the installed HTTPS integration fixture to verify sanitized
  fixed-category Xray diagnostic messages instead of raw engine text.
  The older assertion failed at precisely this boundary in run 51968218868.

## Native real core test checkpoint

- Official release metadata run 51970941694 independently confirmed the
  previous amd64 archives and obtained the ARM64 archive SHA-256 digests for
  Xray v26.11.9, Sudoku v0.5.2-2 and Telemt 3.5.17. The new download helper
  pins those exact assets, verifies the digests before extraction, and checks
  the native executable architecture. The official latest stable Xray was
  v26.12.22 at this check; that is not the previously validated candidate.
- A separate native workflow compiles exact-source protocol test executables
  and runs them as an unprivileged user in loopback-only Debian 13,
  Ubuntu 22.04, 24.04 and 26.04 guests on each CPU architecture. It also
  exercises the actual combined systemd controllers in separate disposable
  guests. Results are pending; real Telegram production services and every
  third-party client application are not part of this test.

## Explicit same-protocol connection application checkpoint

- Added an authenticated explicit listener replacement in the same dedicated
  core. It requires the existing and candidate records to be enabled and
  the protocol unchanged. Candidate validation and observed port conflicts
  are checked while the old generation remains active. A valid replacement
  durably stops the old generation and saves an exact full-row CAS. A
  committed security/transport replacement is not silently reverted on
  activation failure. Unverified restart is visible to the operator.
- Both key application and revocation now use one committed database
  snapshot for the exact expected identity and IPC payload. Additive key
  rollback uses a full-record CAS rather than separate read and update.
- Added SQLite/PostgreSQL scope/CAS coverage and a combined real-controller
  fixture for an occupied replacement port (old generation stays active)
  followed by a valid listener port replacement.
- The previous exact-source real-core independence test and PostgreSQL test
  of key add/replace/revoke passed (run 51970807389). Native provisioning
  on both architectures passed (run 51969276847). The first native real
  traffic job verified both architectures' core digests but failed on jq's
  streaming executable selection before tests executed; the new selection
  uses a slurped list and requires exactly one executable per harness.

## Combined publication checkpoint

- Dedicated Xray may now attach to an explicitly configured trusted HTTPS
  publication with separate Hysteria2/TUIC workers. Full auxiliary route
  ownership is still validated on the panel; the Xray supervisor receives
  only Xray rows, independently validating the same root-configured
  publication options. Private-peer topology remains rejected.
- The disposable Debian integration fixture adds a fourth pass after the
  previous legacy three-core upgrade and rollback. It configures the
  packaged dedicated Xray account and proves panel restart independence,
  original profiles, actual client traffic and statistics for all three
  services. It does not change the standard installer or upgrade policy.
- Official metadata run 51971686629 confirmed the latest stable Xray
  v26.12.22 archives for both architectures. The inner asset digest
  verification is scheduled before attempting a compatibility upgrade.

## Required before 1.0.5 can be considered complete

| Acceptance area | Remaining work |
| --- | --- |
| Independent service ownership | Verify the opt-in implementations on real systemd hosts; provision and upgrade dedicated accounts safely; cover combined and private-peer topologies. |
| Desired/observed state | Complete generation-aware database consistency; validate same-boot recovery of time-limited credentials and safe filtering after clock discontinuity; cross-boot automatic timed-credential recovery requires trusted time evidence. |
| Apply/rollback | Validate exact candidate, coordinate storage and activation, keep the known-good generation, recover on failures without reintroducing revoked/expired clients, and support editing an unrelated stopped engine while other engines run. |
| Port diagnostics | Map observed socket UID to specific owners where possible, account for private controllers, proxy and auxiliary ports, report ambiguous/unknown ownership accurately, and integrate conflict handling into the activation transaction. |
| Privileges and logs | Validate unit isolation and permissions; complete sanitized per-engine process log collection and error reporting. |
| Acceptance | Real systemd restart and failure injection, independent core failures, SQLite and PostgreSQL state consistency, Debian 13 and supported Ubuntu LTS on amd64 and arm64 with actual live protocol checks. |

Do not merge or publish a stable release merely because compilation or
individual tests pass. The independent mutexes are not a substitute for
independent systemd process ownership. The new port report is an observation,
not an assertion that ports are free or that an external client can connect.
