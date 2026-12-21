# Hysteria2 development adapter

The independent Rust Shoes CLI is an operator-supplied executable. The integration targets the [0.3.8 release](https://github.com/cfal/shoes/releases/tag/v0.3.8), which has an MIT license. The separate Hysteria v2.14.1 reference client is a checksum-pinned interoperability test peer only, not a product dependency. No executable is bundled or downloaded at runtime.

## Implemented boundary

- Strict Hysteria2 settings: TLS SNI, UDP enable flag, per-process connection limit (1–256). An operator provides the trusted executable and certificate/key files; TLS bypass is not offered.
- Visible ASCII authentication tokens preserved exactly; generate 256-bit random tokens. Disabled or already-expired clients do not enter the runtime. Future expiry and positive quotas are rejected, rather than silently ignored.
- At most eight explicit loopback UDP listeners; exactly one enabled account per listener with a distinct token. Each process has its own owner-only temporary config and Unix controller socket. One port with several enabled accounts is rejected because this engine's authenticator accepts one token per listener.
- Native Hysteria2 URI and JSON/YAML client configuration; local SOCKS5 binding, mandatory certificate verification, no private server paths in exported profiles.
- Authenticated UI/API for validate, start, stop, restart, credentials, profile and traffic stats. All candidate configs must pass engine dry-run before service changes; partial starts are treated as failed. Restart resets counters and is not seamless.
- Only exact IPv4 loopback IP/port test destinations explicitly provided through repeated `--hy2-local-target` arguments are allowed. All other destinations are denied. No Internet forwarding or public listeners.

Configure the development server with `--hy2-binary`, `--hy2-cert`, `--hy2-key` (owner-only permissions), and one to sixteen distinct `--hy2-local-target IP:PORT` arguments. Start is manual. Use disposable fixtures, not a running production installation.

## Unimplemented

Public exposure and deployment policy, multiple accounts per port, server obfuscation and Brutal congestion parity, full routing and certificate automation, durable traffic counters, quotas, scheduled expiry and full external client matrix. The pinned server implements CUBIC; settings not supported by this adapter are rejected. The controller counts proxied flows rather than devices; byte counts are per running process.

CI pins the server and independent native reference-client checksums, generates a disposable TLS CA, exercises TCP/UDP echo, denies unspecified targets, rejects wrong token/CA/SNI and cross-listener credentials, checks per-listener counters and process lifecycle within a loopback-only network namespace. A successful test is evidence for this limited contract, not production readiness.
