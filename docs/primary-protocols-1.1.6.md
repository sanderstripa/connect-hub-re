# Priority protocols and keys — 1.1.6

New connections and keys in the web interface prioritize VLESS/XHTTP (TLS or REALITY), MTProto and Sudoku. Legacy records and the existing API remain compatible; other protocol creation is marked Coming soon in the web UI.

The XHTTP adapter supports all four engine transport modes; UUID and REALITY private key/short ID generation use OS randomness in Rust. Select an available non-privileged TCP port (1024–65535), set the public listener checkbox and an explicit bind address if public exposure is intended. Configure a valid TLS certificate and private key, or REALITY target/server names and generated credentials. Never open an unauthenticated listener. The native JSON export retains verification information; TLS share links need a certificate trusted by the importing client. Public XHTTP currently preserves the TCP-only safety boundary.

MTProto FakeTLS permits explicit public TCP binding. WEB instead requires a private Telemt listener, a certificate trusted by the client on a separately configured HTTPS reverse proxy at port 443, exact host/base path and a loopback HTTP decoy. Forward the complete configured subtree to Telemt without rewriting paths and with canonical host and a single trusted forwarded client address; suppress access logs containing carrier secrets. The WEB link encodes the exact configured host/path. Compatible clients are required. The panel does not automatically install a public certificate or change unrelated reverse proxy configuration. One MTProto listener is supported at a time.

Sudoku uses the upstream wildcard listener with the explicitly enabled worker and a private controller. The master private key stays with the administrator; use it to create device keys, then export the selected client profile. Keep the master key separately.

## Install a missing core
From the server, after upgrading the panel, stop affected connections and the panel before explicit onboarding. Do not replace existing cores or custom service configurations. Install only the required missing cores:
```bash
systemctl stop connect-hub-re
/usr/lib/connect-hub-re/install-primary-core.sh xray
/usr/lib/connect-hub-re/install-primary-core.sh sudoku --allow-sudoku-wildcard
/usr/lib/connect-hub-re/install-primary-core.sh mtproto
systemctl start connect-hub-re
```
Skip a line when its core already exists. The onboarding helper downloads checksum-pinned official binaries Xray 26.11.9, Sudoku 0.5.2-2 and Telemt 3.5.17; the Update Center supports later stable/preview selection for managed cores. The helper does not open ports, start connections or alter firewall rules. Unrecognized environments are refused.

## Acceptance boundaries
Native traffic fixtures run in disposable Linux network namespaces. Real public DNS/firewall, Telegram DCs, Telegram mobile/Desktop application builds and other third-party clients require operator acceptance. The adapter does not enforce durable byte quotas or implement all upstream experimental options. Public TLS certificates, TLS proxy placement, and selected listen ports depend on the actual server. Do not claim universal client or public Internet validation from isolated fixtures.

## Unreleased follow-up candidate 1.1.7

The dedicated Xray worker records non-reset VLESS/XHTTP TLS and REALITY counters in a private durable checkpoint. It samples independently of the web panel, removes exhausted credentials from the next generation and stops the listener if none remain. An individual exhausted key can cause other keys on the same core to reconnect. This is a sampled cumulative quota, not exact byte policing: traffic between samples, abrupt termination and recovery from older state can affect accounting. The worker checkpoint is distinct from the panel's observed statistics. Raising the cap above observed use allows explicitly starting the key again. Legacy and unsupported modes retain their existing restrictions.

The 1.1.7 candidate also supports independent MTProto and Sudoku listeners, each with a private quota directory. Parallel startup is rolled back on failure; recovery of a partially stopped group may reconnect surviving clients. XHTTP TLS accepts HTTP/3 (exclusive h3 ALPN, UDP socket readiness). Bounded server-side HTTP/2 tuning and additional uplink methods are accepted. Split download profiles accept explicitly validated XHTTP TLS or REALITY endpoints and reject insecure settings, recursive configuration and secrets. Arbitrary nested engine configuration remains unsupported. Sudoku client profiles may select a compatible HTTPMask and multiplex mode independently of the server defaults. Public HTTPS provisioning and external client acceptance remain separate requirements.
