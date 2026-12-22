# Private profile export
The authenticated administrator API `POST /api/v1/subscriptions/export` requires the existing session cookie and exact panel Origin. It reads a consistent configuration snapshot. Supply `format` (profiles, links, base64 or qr) and an ordered array `entries` of 1–16 distinct explicit selections: `connection_id`, `client_id`, `server_host`, and `local_port` for TUIC, Hysteria2, Sudoku and Xray. Optional `tls_server_name` applies only to Xray TLS/REALITY profiles. Host is an address only, not a URL; it is not resolved or contacted by the exporter. Server port comes from the connection record. Credentials are preserved; no new keys or accounts are generated.

* profiles returns a JSON array with selected account metadata and the native link and/or client configuration.
* links returns newline-separated native links inside the JSON data field.
* base64 returns standard Base64 of the same UTF-8 link list, including its final newline. This is encoding, not encryption.
* MTProto, TUIC, Hysteria2 and Sudoku provide links. WireGuard and AmneziaWG provide their native configuration text in profiles and QR formats only. Sudoku requires the configured native executable for its link. The existing per-protocol validation is applied; Hysteria2 checks the entire listener account inventory.
* qr requires one selection and returns an SVG QR code in the data field. It encodes the exact native link or WireGuard/AWG config; no external QR service sees the credential. Oversized payloads are refused.
* VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP provide native Xray client JSON in profiles format. No-security profiles require a literal loopback address. TLS exports only certificate trust material, never the private key; REALITY derives the public X25519 value and uses a configured server name and short ID. Xray link and QR formats remain unsupported. DokodemoDoor is a fixed destination forwarder, not an account-based client profile.
* If an entry is missing, inactive, invalid or not supported, the export fails as a whole; no silent omissions, default passwords, generated destination addresses, or partial successful responses.

Treat the response as private credentials. Responses use no-store; no links or parameters are included in request URLs, and no secret-bearing configuration is logged. Export is not proof of running service or of public connectivity. Keep the local-only runtime constraints.

The connection workspace includes an Export action for an individual client, with only the formats available for its protocol. It renders QR as a local image without inserting SVG markup. Multi-client selection remains available via the API only.

## Published HTTPS selections

For configured trusted HTTPS VLESS, VMess and Trojan routes, the Network workspace and private API support ordered links, Base64 and single-client QR. `GET /api/v1/subscriptions/published/clients` lists only eligible record IDs and display metadata; `POST /api/v1/subscriptions/published/export` requires the existing session and exact Origin. These endpoints use the configured origin, with no arbitrary server address or TLS override.

Saved selections are private administrator records (up to 256 groups, up to 16 distinct clients per group). `GET /api/v1/subscriptions/saved` lists metadata, `POST` creates an explicit ordered selection, `DELETE /api/v1/subscriptions/saved/{id}` removes only the selection, and `POST /api/v1/subscriptions/saved/{id}/export` accepts only the desired format. Every export revalidates the current eligible clients and exact publication origin; no partial response if a member is missing or expired. Groups contain only IDs and names, not profile credentials. They persist across restarts, private SQLite snapshots and offline SQLite-to-PostgreSQL copies. This is not a permanent public subscription link.

## Delegated subscription API

For a saved group on configured trusted HTTPS, authenticated administrators can inspect metadata, explicitly issue/replace a credential for 60 seconds to seven days, or revoke it at `/api/v1/subscriptions/saved/{id}/access` (GET, POST with `lifetime_seconds`, DELETE; writes require the exact panel Origin). The response contains a fixed HTTPS endpoint and a random 256-bit bearer token once. The server stores only its SHA-256 fingerprint, exact configured origin, group and expiry. A new credential replaces the previous one. Deleting the group revokes its capability.

The recipient uses `GET /api/v1/subscriptions/fetch` with `Authorization: Bearer TOKEN`; the response is a private Base64 link list for that exact group. Cookies, query-string tokens and arbitrary selected IDs cannot authorize this fetch. Current publication and all members are revalidated on each request. Responses are no-store. Fetch concurrency and attempts are bounded; accurate system time is required on startup. A revoked credential does not revoke the actual protocol keys previously delivered. Capabilities are excluded from restored SQLite snapshots and offline database copies; after a managed upgrade or restore, issue new credentials.

The managed frontend uses Caddy's default sensitive-header redaction; the Rust trace records the HTTP method, not request URL or headers. The installed acceptance tests explicitly inspect both service journals with disposable synthetic credentials.

This is a credential-protected API for integrations supporting Authorization headers, **not** a token-in-URL import link. URL import support still requires safe frontend log redaction and verification; no anonymous subscription endpoint or real public deployment is added.
