# Local network diagnostics

The panel's **Сеть** page reads **GET /api/v1/network/local** using the normal
authenticated administrator session. Refreshing does not edit routes or DNS,
contact remote nodes, start adapters, or generate network probes.

- `ipv4_defaults` and `ipv6_defaults` report usable wildcard routes observed
  in Linux's procfs tables, in increasing metric order. The interface and
  optional gateway belong to the network namespace of the panel process.
  Other policy routing rules and source-specific routes are not represented.
- `configured_resolvers` lists IP addresses in the local resolver configuration
  on Unix, in their configured order. It may show a local stub rather than the
  actual upstream servers. It does not report per-link DNS or test resolution.
- `engines` shows what each local runtime supervisor currently reports:
  configuration availability, lifecycle state, and loaded connections. Running
  is not evidence that a remote client can connect or transmit traffic.
- A null list is unavailable on the current system, or could not be read; an
  empty list means no matching entries were found. `captured_at` is the Unix
  timestamp of the observation, not an uptime value.

## Port diagnostics

`GET /api/v1/network/ports` requires the same administrator session and does
not open test sockets, change firewall rules or start services. It returns
four separately observed Linux socket tables (TCP IPv4/IPv6 listening sockets,
UDP IPv4/IPv6 locally bound sockets including connected UDP sockets), declared
enabled listener endpoints and potential overlaps between declarations.

- TCP and UDP are independent. Wildcards and IPv4-mapped IPv6 addresses
  are compared conservatively. An IPv6 wildcard might be IPv6-only; the
  report does not infer the effective socket option.
- Configuration claims are not the engine's full effective runtime topology.
  Controller, reverse-proxy and internal sockets may appear only in the
  observed tables. Invalid or unknown forwarding settings are marked
  ambiguous.
- A null table is unavailable or could not be parsed within its size bound;
  empty means no matching sockets were observed. An occupied socket is not
  automatically a conflict: it may belong to the intended service. The report
  does not infer the owning process or reserve ports.
- Potential overlaps are limited to 1,024 results and a bounded comparison
  budget. `conflicts_truncated` indicates an incomplete comparison.
- Existing adapters retain their more conservative startup validation.
  This diagnostic is not permission to override those checks and does not
  select service ports automatically.

## Node registry

The **Реестр узлов** on the same page can add, edit and delete named endpoints.
It accepts a DNS host or an IP literal plus a port; it does not store passwords
or tokens. URLs, paths and combined host/port values are not accepted. The
database rejects duplicate normalized addresses with the same port. The registry
does not dial arbitrary endpoints, perform DNS lookups or deploy remote software.

The normal API session is required to list records at `GET /api/v1/network/nodes`.
Mutations additionally require the configured exact origin: `POST` to the list
endpoint or `PUT`/`DELETE` to its `/{id}` path. Records are stored separately from
routing rules and carried over by the offline SQLite-to-PostgreSQL copy.

## Paired node health

On a receiving panel with configured HTTPS, an administrator can issue or
rotate a scoped pairing token, inspect the latest report or revoke the
pairing. The private UI exposes the token only at issuance. It expires
within 30 days, is stored as a SHA-256 fingerprint, and cannot authorize
administrator actions or any other node. Editing/deleting the node record,
rotating or revoking the pairing invalidates the previous credential.
Snapshot restore and offline PostgreSQL copy retain registry records but
never pairing grants or last reports.

On the explicitly paired remote Debian host, the native CLI
`connect-hub node-heartbeat --endpoint RECEIVER --token-stdin`
takes the 64-character token followed by newline over standard input.
It sends only the local version, CPU utilization, memory and uptime to the
exact HTTPS receiver endpoint. System trust and hostname verification are
required; the client follows no redirects and does not send arbitrary data
or read the panel database. The token is not placed into argv, URLs or logs.
The receiving server never initiates a connection to the recorded address.

Health is based on the receipt time (90-second freshness), not proof of
remote service availability, and metrics are self-reported. Reports cannot
write faster than one per five seconds; bounded request sizes/concurrency
apply. Add `--repeat` for a report every 30 seconds; temporary network and HTTP
429/5xx failures retry, while rejected grants stop the process. The node registry
shows all nodes' last observed health in a single authenticated read and supports
name/address filtering.

For continuous reporting on an installed Linux node, the local administrator
provisions the isolated account with
`sudo systemd-sysusers /usr/lib/sysusers.d/connect-hub-re-heartbeat.conf` and creates
`/etc/connect-hub-re-heartbeat` (root:connect-hub-re-heartbeat, mode 0750):

* `/etc/connect-hub-re-heartbeat/endpoint.conf` (root:root, 0600): one line
  `NODE_HEARTBEAT_ENDPOINT=https://COORDINATOR/api/v1/network/nodes/NODE_ID/heartbeat`.
* `/etc/connect-hub-re-heartbeat/token` (root:connect-hub-re-heartbeat, 0640): the issued secret only, followed
  by a newline. Enter the secret in a private editor; do not put it in argv.

Run `sudo systemctl enable --now connect-hub-re-heartbeat.service`.
The dedicated unprivileged service has no panel database access and reads the
token from its own restricted credential directory. It is not enabled by installation. After rotation,
update the private files and restart the service explicitly. Disable the service
with `sudo systemctl disable --now connect-hub-re-heartbeat.service`.
On key expiry, issue a fresh pairing and replace the saved credential.
Remote configuration changes require a separate explicit authorization; inventory synchronization does not mutate node configuration.


## Managed Xray routing and DNS

The **Маршрутизация и DNS Xray** section stores a typed, ordered policy in
the Rust Edition database. Use the private administrator UI or
`GET /api/v1/network/xray-policy` and same-origin `PUT` to the same endpoint.
A running Xray engine refuses policy edits; stop it explicitly, save the
policy, then validate/start the engine. Invalid policy input is rejected before
saving; if Xray subsequently rejects the candidate, no engine starts. The empty policy preserves the previous
Xray behavior. The policy survives SQLite backup/restore and offline copy
to PostgreSQL.

Rules match the client-requested destination, with the first matching rule
deciding the direct or reject outbound. A domain matches the named DNS
domain and its subdomains; CIDRs match explicitly requested IP addresses.
Without a match, the deployment's existing direct outbound remains in use.
Neither direct nor reject changes root-managed listener, systemd or
destination restrictions. These are routing rules, not a host firewall or
a guarantee that a blocked hostname cannot be reached by another name.
Independent protocol engines and the panel's private statistics socket
do not use these rules.

For an explicit DNS configuration, provide up to four IP:port TCP-based
resolvers. Xray's direct outbound resolves hostnames using those servers
and refuses unresolved destinations instead of falling back to the host
resolver. This is plain DNS over TCP, not encrypted or proxied DNS.
The system DNS configuration is unaffected, and the panel does not intercept
client DNS packets. The resolver must already be reachable under the
deployment's existing network policy. Empty resolver list retains the
original resolver behavior. No arbitrary JSON, scripts or file paths
are passed to the engine.


### GeoData

A trusted managed Xray installation installs both data files from the same
checksum-pinned official engine archive (or matching already present cached
files). The administrator-only `GET /api/v1/network/geodata` endpoint lists
each file's actual size, SHA-256, verification status and supported list
identifiers. The browser lists identifiers but does not execute content or
read arbitrary files.

The policy editor also accepts ordered `geo-ip` and `geo-site` rules using
an identifier from the verified lists. Geo-IP rules classify explicitly
requested IP addresses and Geo-Site rules classify requested DNS names.
The panel refuses unknown identifiers or missing/unverified assets both on
save and on engine startup. Files must be adjacent to the configured engine;
the engine asset location is set explicitly. Existing direct/private-network
restrictions remain unchanged. No update is performed on inspection.
The package updater preserves the exact GeoData pair (or both absent in a
legacy installation). Independent GeoData package updates are separate from
the frozen engine-archive installation flow.

## Private service tunnel

A native Rust fixed-service TCP tunnel can connect two operator-controlled
nodes using TLS 1.3, a trusted CA and a separately verified certificate
fingerprint for each peer. There is no remote destination selection or
dynamic proxy. The server role binds an explicit address and allows one
peer IP; its only target is a fixed loopback service. The client exposes
only an explicit high-port loopback listener and connects to one fixed peer
IP and TLS name. Authentication and the peer readiness exchange must pass
before the server contacts the target. Each role verifies the peer leaf
fingerprint in addition to the complete TLS validation; the client also
verifies the server name. Files are loaded locally, not through the web
interface. No wildcard listen, route changes, or additional privileges.

A local operator provisions the two identities and verifies their certificate
fingerprints out of band. Each policy JSON contains `name`, `endpoint`
(role, listen, peer IP/target or remote/server name), `certificate`,
`private_key`, `peer_ca`, `peer_leaf_sha256` (64 hexadecimal digits),
and `max_sessions` (1–32). Key files must be private (mode 0600 on Linux).
A policy belongs to one process and maps exactly one TCP service. A standalone
operator can run `connect-hub private-tunnel --policy POLICY.json` or
explicitly enable the same local operator policy in a panel process using
`serve --tunnel-policy POLICY.json`. Both start in a fixed local configuration;
the panel exposes status and authenticated start/stop/restart only, not
certificate keys, target editing, or a remote shell. A stop closes active
sessions. The transport caps each session at an hour and reports actual
forwarded bytes and accepted/refused sessions since startup. A running
listener is not a guarantee of peer availability until a session succeeds.

The normal Debian panel remains network-restricted and this optional runtime
does not start automatically. Use the root-authorized managed deployment
below for the installed panel, or supervise the standalone unprivileged process. Do not copy CA private
keys between nodes or enable insecure TLS validation.

## Scoped remote node operations

Node lifecycle control is deliberately independent of the heartbeat key.
An administrator can issue a separate, revocable key for **one** component
(Xray, Sudoku, MTProto or the approved private TLS tunnel). By default it grants only a
status request. Lifecycle changes (start, stop, restart) require explicit
authorization both in the coordinator grant and the operator's remote node
policy. The coordinator queues one operation at a time; the remote node
pulls it over strictly verified HTTPS. A job expires after at most 120
seconds, can be claimed only once, and its result is acknowledged by the
same scoped key. A lost result is shown as unknown, never automatically
replayed. Revocation prevents new claims, not necessarily an operation
already received by a node. Neither key can administer the panel, select
new destinations, read access credentials, or change host services.

In the node registry, open **Удалённое управление узлом**. Choose the component
and whether lifecycle operations are allowed. Copy the newly issued
coordinator endpoint and store the separate key alone, with a final newline,
in a private 0600 file on that specific node. The node administrator supplies
a local JSON policy (absolute paths) with keys `endpoint`, `token_file`,
`engine` (`xray`, `sudoku`, `mtproto` or `private-tunnel`), and `allow_changes` (boolean).
Explicitly enable it at panel process startup using
`serve --node-control-policy POLICY.json`. Both sides must select the same
engine. The node's own deployment must already allow the exact coordinator
HTTPS endpoint; this does not change firewall, routing or TLS trust.

The native node polls every 15 seconds; the token is not part of arguments,
URLs or logs, and requests cannot follow redirects or use a proxy.
Read-only status and requested actions are limited to the node's already
configured runtime. On rejected capability the agent stops; transient
network failures retry without re-executing a claimed operation. An edit
or deletion of the coordinator's node entry invalidates both capabilities.
Snapshot restore and offline database copy deliberately omit control keys
and jobs. A new node must be explicitly authorized again.


### Selected/all inbound inventory

The control grant also has an independent **inventory synchronization**
checkbox. The local operator may approve an inventory scope in the
node-control policy: `"inventory":{"mode":"all"}` or
`"inventory":{"mode":"selected","ids":["EXPLICIT-CONNECTION-UUID"]}`.
Without the option on both sides no inventory is stored. The node reports
a bounded snapshot at most once per minute. All mode returns up to 64
records and explicitly indicates truncation; selected mode permits up to
64 unique existing IDs and identifies the count missing on that node.

The read query accesses only the connection ID, name, protocol, listening
address, port, enabled flag and actual client count. It does not read
connection settings, client names, access tokens, private keys or client
credentials. The coordinator displays the report with its reception
timestamp. It is not a copy of the node's database and cannot enable or
modify an inbound. Rotation, revocation, node edits and backup restoration
invalidate the delegated inventory along with the control grant.


### Managed Debian deployment

The installed package includes `/usr/lib/connect-hub-re/setup-private-network.sh`.
A local administrator stages the exact optional policy files in
`/etc/connect-hub-re/private-network` (root:connect-hub-re, 0750).
For a tunnel, use `tunnel.json` with the existing policy schema, pointing to
`tunnel.pem`, `tunnel.key`, and `tunnel-ca.pem` in that directory.
For a control agent, use `agent.json` pointing to `agent.token` in that
directory and set `coordinator_ip` to the verified exact address of the
coordinator. The client preserves HTTPS hostname verification using this
address pin; DNS changes do not silently select a different address.
The policy JSON, certificate and trust files are root:connect-hub-re 0640.
The private tunnel key and agent token are connect-hub-re:connect-hub-re
0600. No other files are accepted in this directory.

After explicitly stopping the separate RE panel, run the helper as root
in a terminal with `--enable`, inspect the generated exact IP allowance,
and confirm. Start the RE service explicitly. Its existing systemd sandbox
is retained, with an allowance only for the specified peer/coordinator
host addresses. The tunnel remains stopped until a permitted operator
starts it, and the node-control agent has only its configured scope.
Use `--disable` with the panel stopped to remove only this verified
drop-in; the staged identities remain intact.

The package updater checks the generated drop-in and the exact staged
files before and after maintenance. It freezes new managed tunnel starts
and remote actions, refuses an active managed tunnel without interrupting
it, and preserves the exact configuration through an idle upgrade.
The operator can restart the stopped tunnel after the panel has returned.

### Named peer route

For a client-role tunnel explicitly connected to the operator's own
authenticated SOCKS service, the local administrator may additionally
approve the outbound. Set `xray_peer_credentials` in the tunnel policy to
a private JSON file with `username` and `password`. In a managed deployment
it must be `/etc/connect-hub-re/private-network/tunnel-socks.json`, owned
by the RE service account, mode 0600. These credentials never appear in
the routing API or UI. The peer route uses only the approved tunnel's
fixed loopback listener; the remote operator selects the fixed SOCKS
service and its access policy.

The ordered routing editor then accepts `peer` alongside `direct` and
`reject`, for example `peer cidr 192.0.2.0/24`. The default remains
unchanged. A missing approval rejects the rule; a stopped or failed
tunnel or incorrect SOCKS authentication fails the selected traffic
instead of silently falling back to direct. Destination DNS resolution
for a peer route is performed by that approved service; the local
explicit DNS policy applies to the direct outbound. No new public proxy
listener or arbitrary remote endpoint is exposed by this editor.
