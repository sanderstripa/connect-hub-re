# Sudoku integration (development milestone)

Connect Hub independently manages an operator-provided Sudoku executable. The integration contract is based on the [upstream JSON configuration guide](https://github.com/SUDOKU-ASCII/sudoku/blob/v0.5.2-2/configs/README.md) and [controller API](https://github.com/SUDOKU-ASCII/sudoku/blob/v0.5.2-2/doc/api.en.md). No upstream implementation is copied or linked. Test reference: official v0.5.2-2 Linux amd64 executable, checksum-pinned in CI; the third-party core is separately distributed under its own license. No affiliation or endorsement is implied.

## Activation boundary

The upstream binary binds its protocol listener to `:<port>` (all available interfaces) and does not implement a per-address listener setting. The panel refuses to reinterpret a loopback address as wildcard. For the development adapter, choose `::` explicitly in the connection, and run in a disposable isolated network. Configure the trusted binary with `serve --sudoku-binary /path/to/sudoku`. Validation and profile generation are available without enabling the listener; native Rust key generation does not need the binary at all. Start/restart additionally require `--allow-sudoku-wildcard`; no automatic activation is performed. This is not a production deployment instruction. The panel's own HTTP listener remains loopback-only.

CI starts the actual core and client inside a network namespace that contains only the loopback interface. The server controller is always bound to a dedicated loopback port and protected by a random 256-bit bearer token generated for the child process. The web API provides an authenticated, read-only snapshot of user statistics. The controller URL and token never become browser parameters. The runtime validates candidates using the exact private JSON file and checks process, controller and data port readiness.

## Connection settings

A Sudoku connection uses the following independent settings schema. Only the public master key is required; defaults are set explicitly when rendering.

```json
{
  "master_public_key": "<64 hex characters>",
  "aead": "chacha20-poly1305",
  "ascii": "prefer_entropy",
  "padding_min": 5,
  "padding_max": 15,
  "custom_table": "",
  "custom_tables": [],
  "enable_pure_downlink": true,
  "multiplex": "off",
  "httpmask": {
    "mode": "auto",
    "path_root": "",
    "client_tls": false,
    "client_host": ""
  }
}
```

- AEAD: ChaCha20-Poly1305 or AES-128-GCM. Unencrypted mode is refused.
- Encoding: entropy, ASCII or either directional combination. Layouts are eight characters with two x, two p and four v; fixed and rotating layouts are mutually exclusive.
- Multiplexing: off, auto or on; HTTPMask: off, auto, stream, poll, ws, or legacy (deprecated upstream). Exported HTTPS/Host values are client-side settings, not claims that the server terminates TLS.
- Optional `fallback_address` is an explicit loopback socket address distinct from the protocol port. Without it, suspicious connections receive no fallback service.
- Unknown fields are rejected, not silently discarded.

Client `credentials`: `{"key":"<128-hex split private key>","bandwidth_mbps":[20,5]}`. The key may instead be a compatible 64-hex private scalar or an exact 16-hex device hash; hash-only records cannot produce a client profile. Server candidates use only the full device hash, never private client keys. Duplicate device hashes and missing eligible devices are refused. Timed keys require a dedicated worker: it begins graceful shutdown up to one second before expiry, kills the old process at the deadline if necessary, then restores eligible devices only. Existing sessions reconnect; a forced stop can lose uncheckpointed quota bytes. Disabled or already-expired devices are omitted, so they cannot be authorized by an empty whitelist. Optional bandwidth limits are delegated to the engine in download/upload order. In the dedicated worker, positive quota bytes specify the upstream calendar-month quota, in whole decimal GB (multiples of 1,000,000,000 bytes), not a lifetime quota. Zero or unset is unlimited. The core accounts usage by device hash and checkpoints it beside the stable private configuration; sudden crashes may lose uncheckpointed bytes.

One enabled Sudoku listener is supported at a time in this stage. Xray selects its own records, with a collision check against an enabled Sudoku port. Configuration writes are blocked while either managed engine is running; stop the engines before modifying configurations or clients. No service is started automatically. The dedicated worker keeps a stable private configuration and usage path; standalone temporary runtimes refuse positive quotas. Multiple listeners, native per-address binding, reverse proxy, and complete client application interoperability are future work.

## API and UI

- `GET /api/v1/runtime/sudoku`: observed status; POST accepts validate/start/stop/restart.
- `GET /api/v1/runtime/sudoku/users`: user snapshots (bytes, B/s, connection counts, display names).
- `POST /api/v1/runtime/sudoku/keys`: generate a new master key pair and initial device key in Rust using curve25519-dalek 5.1.0 (pinned, includes the fix for [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)), return only to the authenticated administrator. The public key can be inserted into connection settings; the master private key and device key are not saved automatically. Additional existing keys may be imported. Full private keys are validated against the stored public point before activation or export.
- `POST /api/v1/connections/{id}/sudoku-device-key`: accepts the operator-held master private key, verifies it matches the connection, and creates a new compatible split device key in Rust. It never passes the private key to a child process or automatically saves it. Do not share master/private keys publicly.
- `POST /api/v1/connections/{id}/clients/{client}/sudoku-profile`: takes `server_address` (host:port) and `local_port`. For an enabled client with a private key, build a client JSON config and ask the verified core to export a Sudoku link. The returned profile contains a private credential; only the administrator can request it.

All mutation and secret-export endpoints require a session and matching Origin. API responses use no-store. No private keys, configuration contents, controller token or core command output are printed in production logs.

The initial UI uses the existing JSON settings editor with a dedicated key-generation button, profile dialog, engine controls and user statistics. Rich protocol-specific forms and the complete prior-panel visual design remain pending.
