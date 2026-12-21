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
| Safe lifecycle | Verified backup, update, startup failure rollback and fresh re-login; no overwrite of a previous service or implicit old-database import. |
| Repository | Document the supported configurations and boundaries, preserve independent Rust implementation, and publish only verified installables as authorized by the owner. |

The initial public WebSocket contract requires a trusted HTTPS edge routing
exactly `/connect-re/vless` to `127.0.0.1:19090`. The app and Xray
remain loopback-bound. With `--xray-published-ws` explicitly enabled, one
VLESS/WS listener with authenticated clients is allowed; its app API can return
a TLS client link. This is not a declaration that the Linux or Windows
installers already manage this edge, certificate lifecycle or production
network policy. Other working paths must still be demonstrated end to end.
