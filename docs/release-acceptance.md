# Release acceptance: fresh-install replacement

A passing format, configuration, local protocol or page render test does not
establish release readiness. A usable release must pass all of these gates
before declaring replacement of the earlier panel supported.

| Gate | Required evidence |
|---|---|
| Clean Linux installation | A single operator-facing command on Debian, no GitHub token or manual archive. Generates access credentials; no change to unrelated services. |
| Windows installation path | Tested executable installs to a clean Debian host, with explicit SSH host identity verification and no credentials in process arguments or logs. |
| Panel access | Direct browser HTTPS using trusted certificates, validated names and tested renewal. No certificate bypass, silent HTTP fallback or accidental use of the old panel ports. |
| First real connection | Create a connection and client from the installed panel, export the client profile, import it in an independent client on another host, verify real traffic and reject an unauthenticated session. A stored record is insufficient. |
| Existing protocol coverage | Traffic and authenticated lifecycle evidence for each claimed public protocol and transport from the original release scope; quotas, expiry and statistics are verified rather than assumed. |
| SSH security and server management | Real failed OpenSSH authentication observed privately; bounded journal counters, authenticated same-origin typed control of an explicitly installed SSH jail and actual firewall ban/unban, verified configuration and service restart; unrelated SSH protection unchanged. |
| Settings | All 12 approved categories and single internal navigation work in a real browser, search, light/dark and palette persistence, responsive layout, actual native backup creation with correct access and scope; previous account/network/subscription functions remain available. |
| Component updates | Real authenticated four-group interface, actual independent release and APT checks, exact HTTPS package digest and metadata, native package apply/refusal/rollback, verified selected APT versions, GeoFiles individual and all-missing install with original assets preserved, no arbitrary root command or source. |
| Safe lifecycle | Verified backup, update, startup failure rollback and fresh re-login; no overwrite of a previous service or implicit old-database import. |
| Repository | Document the supported configurations and boundaries, preserve independent Rust implementation, and publish only verified installables as authorized by the owner. |

Published WebSocket connections are opt-in behind a trusted HTTPS edge.
The app and Xray remain loopback-bound. The Debian guided installer sets up
the edge only when the certificate is trusted; a self-signed install cannot
publish these routes. The installed-package acceptance test must also prove
authentication and real traffic from a separate container.

Managed HTTPS has a separate local lifecycle test with Caddy and Pebble.
That test validates HTTP-01, observes delivery of a new leaf certificate
during renewal, and verifies the trust root and hostname on client requests.
It does not exercise public DNS, firewall reachability, a production CA, or
Windows-to-Debian installation.

The Debian wizard's trusted HTTPS edge routes VLESS, Trojan and VMess over
WebSocket. All three can run at once on distinct fixed loopback ports and
edge paths. Only one published connection per protocol is allowed, and
unexpected listeners, paths, credentials and runtime policies are rejected.
The package fixture starts them in one runtime, then tests trusted transport,
real traffic and wrong-secret rejection for each from separate clients.

The VMess link uses the [v2rayN v2 profile format](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link),
with AEAD (zero alter ID) and normal TLS verification.

Published Xray clients with a future expiry use a fail-closed process
deadline. The first due deadline disconnects existing streams and shuts all
published routes, even without panel activity. The panel then re-reads the
current records, revalidates the candidate and restarts only routes with
still-eligible clients. A manual stop supersedes recovery. This is not
seamless per-client revocation: eligible clients must reconnect, and quota
policies are still refused rather than silently ignored.

Published Xray configuration and profile exports use a nondecreasing expiry
clock while the panel process lives. After an observed expiry, an in-process
wall-clock rollback does not make that key eligible again. This is not a
persistent trusted clock across panel or host restarts; accurate system time
is still required during service startup.

Published Xray per-client accounting is a read-only view of the current
engine generation. Random labels bind the exact active candidate to panel
records; the private filesystem Unix socket is not exposed by the HTTPS
frontend. The reader limits concurrent queries, output, time, and the number
of mapped clients (4096). Absent counters stay unobserved, not fabricated
zeroes. The panel does not collect destination or online IP information.
Process restart clears these counters; the UI labels this boundary. This
does not satisfy durable quotas or lifetime-usage accounting. Installed
acceptance compares real byte totals across all three published protocols,
an untouched client, and repeated non-reset reads.

The separate saved-observation ledger records a **lower bound**, not billable
usage or a hard quota. A single background sampler attempts non-reset reads
approximately every five seconds when published Xray is active. Each sample
commits atomically, advances only the delta in an unchanged generation,
and adds only observed bytes in a new generation. It preserves unknown
directions, rejects counter regressions and integer overflow, and removes
records with client deletion. At most one persisted row per existing client
is kept; the administrator readout refuses more than 4096 results instead of
silently truncating. Previous engine teardown or crashes, data before this
schema, failed reads, and restoring an older backup can all omit traffic.
Only one panel process may own the database; concurrent deployment is not
supported. SQLite snapshots and offline SQLite-to-PostgreSQL copying retain
the observed lower bound. This neither establishes exact accounting nor
enables quota policies.

### Standard VLESS gRPC alternative

Fresh trusted managed HTTPS installations may opt in to one fixed
standard VLESS gRPC route as an alternative to the existing VLESS
WebSocket route. They cannot enable both VLESS listeners simultaneously.
The fixed single-stream method is `/connect-re-vless/Tun`; the
managed edge uses authenticated TLS and HTTP/2 to relay only that path
to a distinct loopback backend. The backend port must be free on
installation, and reserved for the managed service afterwards.
Legacy managed HTTPS templates and the demo certificate configuration
do not enable the new route; upgrades preserve their existing edge
and reject an inconsistent publication flag. Only the exact known
managed template enables the option. The existing private/reserved
destination safety policy remains in place. No TLS bypass, custom
paths, multi-mode or UDP is supported. Published profiles use the
[standard gRPC transport](https://xtls.github.io/en/config/transports/grpc.html)
and the [VLESS link proposal](https://github.com/XTLS/Xray-core/discussions/716).
This compatibility transport is deprecated upstream; existing WebSocket
remains the default. The separate installed-package acceptance fixture
must import the exact link with an independent trusted TLS client,
relay actual TCP traffic and reject incorrect credentials and access
to the private panel backend. A local handshake probe alone does not
establish installed traffic acceptance.

### Explicit Hysteria2 endpoint

The optional root-owned single endpoint policy in [Hysteria2](hy2.md)
keeps the normal package installer and local fixture mode unchanged.
The dedicated certificate must be system trusted for the exact configured
name; the browser cannot select a different interface, port, or target
ACL. The installed acceptance fixture must test the actual native URI
from a separate container on an internal-only network, real TCP and UDP,
rejected authentication/TLS failures and unlisted/private targets, actual
byte counters and listener shutdown. A packaged opt-in operator setup and exact package upgrade/rollback fixture
cover the standard local-only service with explicit root policy. This is
a bounded deployment stage, not automated public exposure, unrestricted
Internet routing, managed certificate renewal, or simultaneous published
Xray and Hysteria2 service acceptance.


A separate worker development fixture must additionally prove distinct
unprivileged service identity/cgroup, wrong-UID IPC rejection, private key
and database separation, and continued exact client traffic after a
panel restart. Unreachable worker state must block configuration changes.
An additional coexistence fixture requires the exact authenticated
worker endpoint to be partitioned from published Xray records, while
mismatched and unrelated enabled protocols still fail closed. It must
prove concurrent real traffic from distinct native clients, separate
counters and unaffected Xray traffic after stopping Hysteria2. This
does not establish public deployment. The packaged worker setup fixture
must additionally prove cancellation and certificate/key refusal preserve
the existing panel, installation creates the exact separate unit and
account, and a fresh panel start activates the worker through its
dependency without manually prestarting it. The original Caddy/Xray
policies and trust must remain unchanged. Dedicated-worker package
update and rollback acceptance must additionally prove active-engine
and changed-policy refusal without a service stop, exact prior package,
TLS and DB-pointer restoration on failed startup, fresh trusted login,
and independent real TCP/UDP with the original profiles after each
transaction. ACME coexistence and public deployment remain separate gates.


### Explicit TUIC endpoint

The managed local-only candidate uses a fixed root-owned singleton TLS
endpoint and explicit address allowlist, not a port ACL. The installed
fixture must prove rejection of wildcard and mismatched TLS identity,
untrusted certificate and mismatched key, followed by real native TCP
and both UDP modes from another container, refusal of actual reachable
unlisted and loopback targets, invalid client authentication/trust, both
client counters and manual listener shutdown. The operator setup must
preserve the prior service on refusal. Updater acceptance must prove
running-engine and changed-policy refusal without interruption, exact
policy/TLS/engine fingerprints, original database retention, restored
package and DB/archive pointer on failed startup, fresh login and
repeated native traffic on the original profiles after both update
and rollback. The dedicated worker candidate must prove distinct UID/cgroup,
private key/database separation, root IPC rejection, exact engine retention
across panel restart, actual TCP and both UDP modes, and unavailable worker
state refusing edits. The three-engine candidate must additionally
prove exact worker record ownership and seed transaction, independent
profile/export boundaries, real simultaneous native traffic in separate
client containers, distinct counters and continued traffic through the
remaining engines after stopping TUIC. The combined root-terminal
worker setup must verify existing service and policy fingerprints,
refuse active engines and altered policy before confirmation, preserve
the old service on cancellation, trust/key or wildcard failure, and
start the worker through its packaged dependency while keeping both
other engine policies unchanged. Four-service package maintenance must
refuse active engines and altered policies before service interruption,
preserve exact package/archive and TLS/policy fingerprints, and prove
a failed startup restores the prior package and database pointer.
Both successful upgrade and rollback must retain all four native
profiles, fresh trusted login and simultaneous real traffic with
independent counters and shutdown. Public-host acceptance remains
required.
