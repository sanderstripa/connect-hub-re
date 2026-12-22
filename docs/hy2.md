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

## Explicit managed endpoint (development acceptance)

A separate opt-in Linux mode uses `CONNECT_HUB_HY2_MANAGED=true` (or
`serve --hy2-managed`). It is not enabled by the installer. It cannot be
combined with the local fixture options. An operator must provision the
checksum-pinned Shoes executable at `/usr/lib/connect-hub-re/shoes` and
the root-controlled configuration under `/etc/connect-hub-re/hy2/`:
`publication.json`, `server.pem` (full chain), and `server.key` (0640,
root owned and group readable only by the service's effective group).
The JSON contains one exact non-reserved IPv4 listener (port >=1024),
its lowercase certificate hostname and one to sixteen distinct literal
IPv4 destination IP/port pairs. For packaged setup it must additionally
contain one to sixteen exact non-reserved IPv4 peer addresses. No arbitrary rule strings or wildcard
listeners are supported. The binary checksum, root-controlled canonical
paths and fixed permissions are verified. Launch and the direct profile
endpoint require system-trusted hostname verification; the operator must
maintain the certificate and key. The browser cannot change this policy.
The default-deny destination policy remains in effect.

### Packaged operator setup and upgrade

The package includes `/usr/lib/connect-hub-re/setup-hy2-engine.sh`.
Run it only from a root terminal on a **standard local-only** installed
RE service with no other network engine flags or systemd overrides. It
requires explicit files for the policy, dedicated certificate, key and
checksum-pinned official Shoes archive, then asks for the literal ENABLE
confirmation. For example, the isolated test network uses the explicit
policy shape `{"listen":"11.78.1.2:24443","sni":"hy2.fixture.invalid","destinations":["11.78.1.3:19443","11.78.1.3:19444"],"peers":["11.78.1.3"]}`.
Use only operator-authorized addresses and dedicated certificate files.
It does not download the archive, change CA trust, firewall,
DNS, existing listener bindings, or unrelated services. Source private
keys must be owner-only; the installed dedicated key is root-owned 0640
with the service effective group. The unprivileged validation command
checks the executable, certificate hostname/system trust and public-key
match before changing or stopping the panel. It generates an exact
systemd drop-in containing the sorted union of `peers` and destination
IPv4 addresses as /32 entries. systemd IPAddressAllow is bidirectional;
this is not a peer-only ingress firewall. The engine independently
enforces authentication and the exact destination port allowlist.
The original default-deny setting and no-capabilities service remain.
There is no listener auto-start. On failed startup it attempts to restore
the previous service configuration and reports if recovery is unconfirmed.

The packaged updater recognizes only this exact local service and checked
drop-in, verifies the unchanged policy, certificate, key and engine
fingerprints before and after the package replacement, preserves all files,
and restores the previous archive, database and service on failed startup.
Stop the engine before updating; clients reconnect manually. Existing
custom overrides, HTTPS/published Xray combinations, or mismatched
policies are refused. Dedicated certificate rotation/renewal, general
Internet routing and arbitrary public-host acceptance are not automated.
A disposable installed-package acceptance fixture verifies cancellation,
untrusted/mismatched certificate refusal, actual package upgrade and
failed-startup rollback with unchanged profile and repeat native-client
TCP/UDP traffic, incorrect token/name/CA rejection, denied unlisted and
private targets, counters and shutdown. It is not a public Internet test.
The direct Hysteria2 profile requires the configured hostname; general
subscription export remains local-mode only.

## Separate worker development boundary

A separate Linux-only opt-in `serve-hy2-worker` run under the dedicated
local `connect-hub-re-hy2` account can own the managed Shoes process,
private TLS key and runtime configuration without access to the panel
database. The panel account uses `serve --hy2-worker`
(`CONNECT_HUB_HY2_WORKER=true`) instead of its local engine options.
Both the worker and panel validate the other endpoint's local UID; worker
IPC accepts only the panel UID on the fixed, group-restricted Unix socket
in the worker's runtime directory. There is no network control endpoint,
root operation, arbitrary command or path, or database access in the
worker. Structured, size-limited requests contain only the selected
Hysteria2 record and its clients; the worker independently checks exact
root policy, TLS trust and the existing destination/authentication rules.
The finite response describes actual process state. A missing, invalid
or unresponsive worker is displayed as unknown and blocks connection
and client mutations instead of treating it as safely stopped. Manual
Stop remains available; restarting a worker does not auto-start traffic.

The isolated installed-package fixture runs the worker in a dedicated,
unprivileged systemd cgroup with its own address allowance, without
changing the panel's default IP policy. It requires separate key/database
permissions and denial of IPC from the wrong UID, real native client
traffic, retained running engine through a panel restart, and manual
shutdown plus unknown-state mutation refusal. The existing packaged
local-only setup/upgrade path is unchanged.

The worker announces its exact owned endpoint (address, port and TLS name)
through the authenticated socket at panel startup; a root policy change requires a fresh panel handshake. Only that one enabled
Hysteria2 record is partitioned out of the trusted Xray candidate, expiry,
per-client statistics and private Xray subscription selection. Mismatched
names/addresses, conflicting ports, duplicate managed records and any
other unsupported enabled protocol still fail closed. The independent
worker remains responsible for complete candidate validation and traffic.
The disposable coexistence fixture runs trusted VLESS/gRPC and Hysteria2
in distinct service cgroups and requires simultaneous native client
traffic, separate byte counters, and independent shutdown. Existing
published Xray network policy is not widened.

## Packaged worker setup (candidate)

For a fresh, fixed-certificate, system-trusted HTTPS installation with
the exact current managed Xray and Caddy templates, the package includes
`/usr/lib/connect-hub-re/setup-hy2-worker.sh`. This is a separate root
terminal workflow, not an administrative HTTP endpoint. The operator
must stop the network engines, supply the existing explicit policy,
dedicated full chain and private key, and the pinned Shoes archive,
then confirm ENABLE. Existing worker identities, files and overrides
are refused. No certificate, DNS, CA trust or firewall is changed.
The private worker key is separate from the HTTPS identity. The
installed worker has a dedicated UID/group, no capabilities, fixed
private IPC and default-deny network policy with the validated /32
allowlist. The panel retains its exact Xray network drop-in. A separate
Wants/After dependency starts the worker before the panel, including
after boot; the panel still verifies peer credentials and the endpoint.
No engine starts automatically. Failed initial checks retain the
original panel configuration; the setup rolls back the service change
if the newly configured panel fails to start.

The installed coexistence fixture now calls this exact packaged command,
tests cancellation, untrusted certificate and mismatched key, then
starts the panel without prestarting the worker and tests independent
real traffic.

The packaged updater now accepts only this exact fixed-certificate
worker setup. Stop both engines before maintenance. It checks the
separate worker identity, private-key/database separation, fixed
service templates and regenerated policy, and refuses while either
engine is active. The original service and TLS fingerprints must
match before and after the transaction. It stops panel/frontend
and worker, retains the original database and archive, performs the
verified package change, then starts the worker before the panel.
On a failed startup it restores the prior package, environment,
database pointer and cached archive manifest and verifies HTTPS health.
The isolated fixture requires real traffic with the same profiles
after both a successful update and a forced startup-failure rollback.
This is not a zero-downtime update or a certificate rotation tool.
ACME-worker combination and public host acceptance remain outside
this bounded candidate.

## Unimplemented

Automatic public exposure, ACME coexistence, and certificate lifecycle, multiple accounts per port, server obfuscation and Brutal congestion parity, full routing and certificate automation, durable traffic counters, quotas, scheduled expiry and full external client matrix. The pinned server implements CUBIC; settings not supported by this adapter are rejected. The controller counts proxied flows rather than devices; byte counts are per running process.

CI pins the server and independent native reference-client checksums, generates a disposable TLS CA, exercises TCP/UDP echo, denies unspecified targets, rejects wrong token/CA/SNI and cross-listener credentials, checks per-listener counters and process lifecycle within a loopback-only network namespace. A successful test is evidence for this limited contract, not production readiness.
