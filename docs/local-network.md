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
database rejects duplicate normalized addresses with the same port. HTTPS/SSH
connections, remote pairing, DNS lookups, health probes and deployment are not
performed by the registry.

The normal API session is required to list records at `GET /api/v1/network/nodes`.
Mutations additionally require the configured exact origin: `POST` to the list
endpoint or `PUT`/`DELETE` to its `/{id}` path. Records are stored separately from
routing rules and carried over by the offline SQLite-to-PostgreSQL copy.
Changing routing and DNS policy and updating GeoData remain separate work.
