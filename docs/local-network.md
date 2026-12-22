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
apply. Add `--repeat` for one report every 30 seconds until process termination
or an unsuccessful send, such as a revoked key or lost connectivity. The
sender does not create an account, service, network route, or credential
file on either host. For continuous service, an operator can start a
dedicated unprivileged process with the token supplied as standard input
from a private credential file, never as an environment variable or an
argument, and supervise that process with the local service manager.
On key expiry, issue a fresh pairing and replace the saved credential.
Remote configuration synchronization remains separate work.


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
