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

Deployment, remote node pairing, changing routing and DNS policy, and GeoData
updates are outside this first diagnostics slice.
