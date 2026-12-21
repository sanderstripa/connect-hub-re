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
a TLS client link. The Debian guided installer can set up this one edge when it verifies an already trusted certificate; a self-signed demo does not publish the protocol. The installed-package acceptance test must also prove authentication and traffic from a separate container. This is not a declaration that certificate issuance/renewal, other protocol deployment, or the Windows path is finished.

Managed HTTPS has a separate local lifecycle test with Caddy and Pebble.
That test validates HTTP-01, observes delivery of a new leaf certificate
during renewal, and verifies the trust root and hostname on client requests.
It does not exercise public DNS, firewall reachability, a production CA, or
Windows-to-Debian installation.

The Debian wizard's trusted HTTPS edge can route VLESS or Trojan over
WebSocket. Both can run at once on distinct fixed loopback ports and edge
paths. Only one published connection per protocol is allowed, and unexpected
listeners, paths, credentials and runtime policies are rejected. The package
fixture starts both in one runtime, then tests trusted transport, real traffic
and wrong-secret rejection for each from separate clients.

VMess over WebSocket is an independent opt-in for the development HTTPS edge.
The exported link uses the [v2rayN v2 profile format](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link),
with AEAD (zero alter ID) and normal TLS verification. The isolated fixture
checks actual authenticated traffic and wrong credentials; the Debian wizard
and browser do not yet enable this route.
