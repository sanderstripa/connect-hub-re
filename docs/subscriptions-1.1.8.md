# Connect Hub RE 1.1.8 — Subscriptions and integrations

Saved subscriptions accept native public VLESS/XHTTP TLS and REALITY, native Sudoku (configured core required), and public MTProto/FakeTLS and explicitly configured MTProto WEB profiles. The advertised direct listener host is the panel's configured origin; WEB uses its own configured hostname. The actual DNS, certificates, listener ports and client compatibility must be verified by the operator. Existing guarded Xray publication routes are preserved.

The panel exports ordered links, base64 and individual QR codes. Groups are editable; changing membership revokes the existing capability. Links and bearer access can last from 60 seconds to 365 days. Secrets are returned once and stored only as fingerprints. URL import remains explicit opt-in behind an audited HTTPS edge; new managed trusted installations enable it independently of legacy Xray routes. Import responses include the subscription title and refresh interval.

The Integrations settings offer independently revocable monitoring keys. Use `GET /api/v1/integrations/status` with `Authorization: Bearer TOKEN` over HTTPS. This returns aggregate dashboard counts, version and Xray runtime status; keys cannot authenticate to administrator methods or subscribe to profiles. Backups restored through the panel and offline backend migration do not preserve integration access.

Scope limits: this is not full upstream Connect Hub parity. Telegram bot automation, admin-scoped API tokens, external subscription federation, HWID, custom templates and Clash/Mihomo/Xray aggregate configuration interchange are not included. Native import compatibility depends on each client; no public client acceptance is asserted.
