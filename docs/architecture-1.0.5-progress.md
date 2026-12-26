# Connect Hub RE 1.0.5 — development checkpoint

This document records implementation boundaries for the architecture stage.
It is not a release announcement. The current published source version remains
1.0.4 until the approved 1.0.5 acceptance gates have been met.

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

## Required before 1.0.5 can be considered complete

| Acceptance area | Remaining work |
| --- | --- |
| Independent service ownership | Move Xray, Sudoku and Telemt supervision outside the HTTP process; dedicated unprivileged services, private authenticated control channels, isolated configuration and runtime directories; no panel restart dependency. |
| Desired/observed state | Persist explicit lifecycle intent and validated generation separately from observations; restart only previously active services, with bounded retry and no unintended activation. |
| Apply/rollback | Validate exact candidate, coordinate storage and activation, keep the known-good generation, recover on failures without reintroducing revoked/expired clients, and support editing an unrelated stopped engine while other engines run. |
| Port diagnostics | Determine actual ownership where available, account for private controllers, proxy and auxiliary ports, report ambiguous/unknown ownership accurately, and integrate conflict handling into the activation transaction. |
| Privileges and logs | Enforce service privilege separation, safe lifecycle permissions, bounded sanitized per-engine logs and observable errors. |
| Acceptance | Real systemd restart and failure injection, independent core failures, SQLite and PostgreSQL state consistency, Debian 13 and supported Ubuntu LTS on amd64 and arm64 with actual live protocol checks. |

Do not merge or publish a stable release merely because compilation or
individual tests pass. The independent mutexes are not a substitute for
independent systemd process ownership. The new port report is an observation,
not an assertion that ports are free or that an external client can connect.
