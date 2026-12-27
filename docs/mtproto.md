# MTProto (Rust Telemt) development integration

The independently supplied engine is [Telemt](https://github.com/telemt/telemt), written in Rust. CI pins the official 3.5.17 Linux x86_64 musl archive and verifies its SHA-256. The panel does not copy or bundle its source or binary, install system services, open a public port, or start any engine implicitly. The operator must supply a trusted executable using `serve --telemt-binary /path/to/telemt`.

This milestone supports one enabled loopback MTProto listener, multiple named client records on the shared port, FakeTLS only, direct routing or an explicit local SOCKS5 upstream, secure secret generation in Rust and generation of native Telegram links. Data/control ports are distinct; the controller is loopback-only, read-only and uses a random bearer token. Private configuration and runtime scratch files are confined to an owned temporary directory. The engine is owned by the Rust process, with stop/start/restart and failure observation. The status reports local process and controller observations, not access to Telegram.

## Settings and credentials

An MTProto connection uses the common `listen`, `port`, and `enabled` properties, with these strict settings:

```json
{"fake_tls_domain":"example.com","prefer_ipv6":false}
```

Optional `mask_target` is an explicit local socket address, for example `127.0.0.1:9443`; `mask_proxy_protocol` is 0, 1 or 2 and requires the target. Without it, masking relay is off and an unknown SNI is dropped. TLS emulation from remote fronts is not enabled in the local milestone. Middle-End mode and public bindings are not activated in this stage. Set the optional `socks5_upstream` to an explicitly managed loopback SOCKS5 socket; no transparent bridge, authentication, fallback or automatic routing is configured. No additional hostname, port or raw TOML is implicitly inferred.

Client credentials:

```json
{"secret":"<32 hex characters>","max_unique_ips":2,"max_tcp_conns":4}
```

Generate a 128-bit secret via the panel. A full `ee` FakeTLS secret from a previous installation is accepted only if its domain byte-for-byte matches the chosen domain; a changed domain is rejected, not silently rewritten. The profile builder emits the same raw secret and exact domain in the Telegram link. Duplicate enabled secrets and invalid/unknown fields are rejected, disabled and already-expired accounts are omitted. A positive quota is passed in bytes to the native Telemt user quota map only when the dedicated worker has its private persistent checkpoint path. Normal restart uses graceful shutdown; the upstream checkpoint is not a write-ahead log, so a crash may lose accounting since the last checkpoint. The standalone temporary runtime refuses positive quotas. A future Unix expiry is encoded as UTC ISO-8601 and applied to the engine user expiration policy. Optional unique-IP and connection caps are written to the engine-supported maps; actual saturation enforcement is not yet a completed acceptance test. Traffic counters are process-scoped and should not be used for quota/billing.

## Authenticated API

- GET/POST `/api/v1/runtime/mtproto`: status and explicit validate/start/stop/restart. Validate checks the Rust settings and executable path only; the engine's strict TOML parsing is exercised at startup. No claim of engine validation is made without startup.
- GET `/api/v1/runtime/mtproto/users`: projected user stats only, no links, secrets or controller token.
- POST `/api/v1/runtime/mtproto/secret`: generate a random secret.
- POST `/api/v1/connections/{id}/clients/{client}/mtproto-profile`, with `{"server_host":"example.com"}`: authenticated private Telegram link, no external request. The operator supplies the address; a profile does not imply a deployed listener.

All mutations and private-profile exports require the exact panel Origin and a valid session. Responses are no-store. Stop all controlled engines before editing configurations. Port conflicts are rejected across enabled records.

## Acceptance boundary

CI runs a real Telemt process in a network namespace with only loopback, checking strict candidate startup, actual controller and listener, multiple client FakeTLS authentication, an encrypted MTProto proof round-trip through a local SOCKS5 fixture that models a DC, disabled/unknown/expired users, statistics projection and lifecycle. A live Telegram DC connection, client app acceptance, public TLS camouflage, masking relay traffic, persistent quotas, per-user ad tags, external upstream routing, multiple listeners, automatic updates, and migration from the old database remain outside this milestone. They are tracked in the migration matrix. No production release is created.
