# TUIC v5 (Rust) development adapter

The independent network engine is [Itsusinn/tuic](https://github.com/Itsusinn/tuic), release v2.5.0. The official Linux x86_64 musl server and client binaries are downloaded and SHA-256 verified only by CI. No external code or executable is bundled, and no service or network path is installed implicitly. The engine is supplied by the operator.

The development control plane supports a single enabled **loopback UDP** listener with multiple UUID/password client records. The engine is supervised by the Rust process; changes to connection/client records are locked while any managed engine is running. Unsupported settings are rejected, not ignored.

## Explicit development activation

```sh
connect-hub serve --tuic-binary /path/to/tuic-server --tuic-cert /path/to/cert.pem --tuic-key /path/to/private.key
```

All three files must be trusted, operator-supplied regular files. The private key must not grant access to group/other on Unix. The certificate must match the configured SNI. Paths are not supplied by the browser or included in client profiles. There is no automatic certificate issuance or TLS-verification bypass. Trust a private CA explicitly in the client if needed. The panel checks executable/file paths and settings during Validate; actual engine configuration acceptance is tested at startup.

The engine defaults to blocking loopback/private destinations. Only an explicit operator flag `--allow-tuic-local-destinations` relaxes those protections; use it exclusively with disposable, isolated test networks. CI runs in a network namespace that contains only the loopback interface. The flag is not an API setting.

## Connection settings

Common `listen`, `port`, and `enabled` properties apply. Independent settings schema:

```json
{
  "sni": "example.com",
  "congestion_control": "bbr",
  "alpn": ["h3", "spdy/3.1"],
  "udp_relay_mode": "native",
  "max_idle_time": 30,
  "authentication_timeout": 3,
  "max_udp_relay_packet_size": 1500,
  "max_connections_per_user": 64
}
```

Required: matching DNS SNI. Defaults are shown. Supported congestion selectors are bbr, cubic, and new_reno (newreno is accepted as an alias); the native engine receives its own spelling. QUIC backend is Quinn. UDP mode selects the profile's datagram or stream mode. Authentication timeout, idle timeout, per-user connection ceiling and packet ceiling are translated into native config. Their limit/saturation behavior is not yet a completed acceptance suite. Replayable early authentication and 0-RTT are deliberately disabled. No arbitrary TOML, external controller, automatic routing, ACME or certificate path may be supplied in the database settings.

Client credentials: `{"uuid":"<valid non-nil UUID>","password":"<nonempty password>"}`. Generate UUID v4 and 256-bit password in the panel. Existing UUID/password values are preserved on profile generation; URI components are percent-encoded. Duplicate enabled UUIDs are rejected. Disabled/expired clients are omitted. An enabled account with positive traffic quota or future expiration cannot activate until durable enforcement is implemented.

## API and observable state

- GET/POST `/api/v1/runtime/tuic`: status and explicit validate/start/stop/restart.
- POST `/api/v1/runtime/tuic/credentials`: native client UUID/password generation.
- POST `/api/v1/connections/{id}/clients/{client}/tuic-profile`: JSON body with `server_host`, `local_port`, optional `udp_relay_mode` (native/quic). Returns a TUIC link and Rust-client JSON; TLS verification remains enabled.
- GET `/api/v1/runtime/tuic/users`: projected Connect Hub client IDs, display names, live connection counts, and upload/download bytes from the engine's controller. No secret, TLS key, client IP or controller token is returned. The private controller is a loopback HTTP endpoint secured with a freshly generated 256-bit bearer token; Connect Hub uses only read operations.

Mutations/private exports require administrator authentication and exact Origin. Profiles and credentials are sensitive, with no-store HTTP responses. The private generated engine file is mode 0600 under an owned temporary directory.

Traffic statistics are **process-scoped snapshots**, sampled periodically or on closure by the engine. They are not durable billing records. Readiness is an observed UDP port and authenticated controller, not proof of client connectivity.

## Acceptance boundary

CI covers native and stream-based UDP, TCP, TLS trust and hostname verification, bad credentials/disabled users, statistics, lifecycle, and browser config/profile flow with independent local fixtures. It does not assert public-Internet deployment, every third-party client, complete old-profile import, BBR/NewReno throughput, TLS issuance, advanced routing/Xray handoff, multi-listener behavior, durable usage or live quota/expiry enforcement. No live server is changed and no release is created.

## Explicit managed endpoint

The Linux-only managed option is separate from the loopback test adapter.
It is restricted to the standard packaged local-only panel service with
no other configured engine. Root-controlled fixed policy, TLS full chain,
key and pinned TUIC executable are read from their dedicated locations,
not from the web UI. The policy accepts one exact non-reserved IPv4
listener and TLS name and up to sixteen explicit non-reserved IPv4 host
addresses. The host list is a **bidirectional address allowlist** (peers
and destination hosts together), not a port-level ACL or unrestricted
public Internet routing. The standard systemd default-deny remains;
the root preflight renders the exact /32 allowlist and the runtime
requires the packaged service cgroup and exact base/drop-in files.
The native engine still rejects loopback/private destinations and
disables early authentication and 0-RTT. No CA trust or network changes
are performed by the runtime. Only the exact TLS hostname can be used
for the managed direct native client profile; generic local export
does not bypass the managed profile validator.

The packaged root-terminal setup `/usr/lib/connect-hub-re/setup-tuic-engine.sh`
accepts the operator policy, dedicated trusted full chain, private key
and exact pinned standalone TUIC server binary. It refuses existing
files, nonstandard service overrides, other configured engines and
non-interactive/rootless operation. It verifies trust and key matching
as the unprivileged service account before changing the panel
environment or stopping the panel. Explicit ENABLE is required. Failed
preflight leaves the old panel unchanged; if the new service cannot
start, setup restores the original environment and removes only its own
new files. The engine is not started automatically.

For this exact local-only installation the packaged updater verifies
the service identity, exact generated drop-in and original policy,
engine and TLS fingerprints. It refuses while a network engine is
running, retains a copy of the exact old package and database, and
validates the new service before selecting its archive. A failed
startup restores the old package, environment, database pointer and
archive manifest. No certificate rotation or public firewall changes
are performed.

The isolated installed-package fixture calls the actual setup and update
scripts in a disposable guest. It requires cancellation, untrusted certificate,
mismatched private key and wildcard listener refusal, and the actual
pinned native clients in a separate container to exchange TCP and both
UDP relay modes, refuse an independently reachable host outside the
service address list plus an active loopback destination, and reject incorrect credentials/name/CA.
It checks both real client byte counters and exact UDP listener
shutdown before and after the package update and forced startup-failure
rollback, with the original native profiles and a fresh login. Coexistence
with published Xray and public host acceptance remain separate gates.

## Dedicated local worker candidate

The separate Linux service `connect-hub-re-tuic.service` is a second,
opt-in deployment mode, not a change to the tested local-only setup.
It executes under `connect-hub-re-tuic` and owns the private runtime
directory and fixed Unix socket. The panel and worker have distinct
UIDs and primary groups; the socket uses the panel group and mode
0660. Both peers verify effective UID/GID; group membership alone
does not authorize requests. Typed, bounded messages contain one TUIC
connection and its enabled clients, or a single requested profile
client, not a database or arbitrary command. The worker can read the
root-owned TLS key; the panel cannot. The worker cannot read the panel
database. The exact fixed root service template and generated /32
drop-in are verified before startup and before managed engine use.
Loopback is allowed in the worker cgroup for the token-authenticated
private controller; native destination protections remain enabled.

The disposable package fixture manually provisions this service from
the shipped template, proves independent native traffic with both UDP
modes, verifies that a panel-only restart retains the exact worker and
engine processes, and checks that unavailable worker state blocks
configuration edits. Worker restart never automatically starts the
engine. The local-only worker fixture is manually provisioned; the
packaged local-only engine remains supported separately. The updater refuses a standalone worker environment; the explicit
combined topology below has a separate maintenance path.

## Explicit three-engine coexistence candidate

The same worker can coexist with the standard trusted HTTPS Xray
publication and the separately configured Hysteria2 worker. The panel
accepts the combined topology only with both worker opt-ins and the
explicit Xray HTTPS route and subscription flags. The two worker
endpoints are separately announced over their authenticated Unix IPC
connections. Only one enabled record exactly matched to each endpoint
is excluded from Xray's configuration, statistics, expiry scheduling
and subscription view. Mismatched, duplicate, conflicting and other
unsupported active records fail closed. The seed transaction compares
the exact stored fields of both separately owned records.

The packaged root-terminal `setup-tuic-worker.sh` accepts the explicit
policy, dedicated full chain/private key and exact pinned standalone
TUIC server. It requires the already configured, standard trusted
fixed-certificate HTTPS Xray and separate Hysteria2 deployment. The
existing service templates, generated policy, TLS identity and key
separation are verified before any service is stopped. Both existing
engines must be stopped manually; service cgroups are checked before
confirmation and immediately before maintenance. It adds a separate
worker account, policy, unit and dependency, never rewrites the Xray
or Hysteria2 drop-ins or keys, and starts only the control service.
Explicit ENABLE is required. Failure before commit restores the
original environment and removes only newly created files/accounts;
if restoration cannot be verified it preserves recovery material.

The installed fixture calls the actual package setup in an isolated
trusted-HTTPS guest after paired upgrade/rollback. Active engine,
changed existing policy, cancellation, untrusted certificate,
mismatched key and wildcard must refuse without changing existing
service PIDs or environment. After setup the panel dependency must
start the new worker; TLS keys, policies and service cgroups remain
separate. It requires simultaneous native TCP and UDP traffic across
all three engines, independent usage counters and further verified
Xray and Hysteria2 traffic after stopping TUIC.

The packaged updater accepts only this exact combined worker topology:
both worker identities and unit templates, generated policy files,
dependencies, private keys, exact engine binaries and trusted HTTPS
identity must pass validation. All three engine cgroups must be idle
before the four-service maintenance stop. The existing verified
package cache and separate SQLite copy transaction are retained.
Both control workers start before the panel and HTTPS frontend.
Any startup failure restores the exact prior package, environment
and database pointer and verifies the unchanged policy and health.
No data engine starts automatically. The isolated fixture requires
actual traffic and matching native profiles after both update and
rollback; this is not a zero-downtime or public-host guarantee.
