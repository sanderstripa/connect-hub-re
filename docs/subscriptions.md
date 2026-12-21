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

Still pending: Xray share links and corresponding QR, managed subscription records and revocable client-facing fetch credentials, native application integration/compatibility, multi-client export UI, and public deployment. No public anonymous endpoint is added by this stage.
