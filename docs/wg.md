# Standard WireGuard development adapter

Rust [awgtun CLI 0.12.0](https://github.com/AYastrebov/awgtun/tree/v0.12.0) is used in standard WireGuard mode. Its upstream contract specifies that with no AmneziaWG parameters, the tunnel speaks standard WireGuard. No upstream source or executable is redistributed by this repo. The server and peer profile omit every obfuscation field; unknown settings, explicit obfuscation and keepalive ranges fail. The Rust key generation, private UAPI, peer validation and process supervision are shared with the existing AmneziaWG adapter, not duplicate implementations.

The standard connection protocol is `wireguard`, with explicit wildcard IPv4 address `0.0.0.0`, UDP port, a base64 X25519 server private key, canonical private IPv4 subnet (default 10.78.0.0/24), MTU 1280–1420, and optional client DNS addresses. Each active peer requires a canonical public key and unique usable IPv4 address, with an optional scalar keepalive. The standard peer may be enrolled using only its public key, keeping the private key on its own device. A matching private key may optionally be stored for an importable profile; the PSK is optional for standard WireGuard only. AmneziaWG requirements are unchanged. Standard .conf exports route only the tunnel subnet; they do not contain the private server key. No obfuscation, host NAT, public server settings, Internet routes or automatic start. One enabled listener per protocol, a distinct transient interface `ch-wg0`; overlapping enabled AWG/WG subnets and conflicting listener ports are rejected.

Use only a disposable isolated Linux network namespace, with explicit operator options `--wg-binary`, `--wg-ip-binary`, `--allow-wg-isolated-network`, as for the safety requirements in [AmneziaWG](awg.md). The adapter verifies namespace, forwarding and default routes before activation. It never sets host capabilities, routing or firewall rules. Secret configuration passes via inherited private Unix socket, not command line.

Following the standard [WireGuard key generation guidance](https://www.wireguard.com/quickstart/) and [optional PSK contract](https://www.wireguard.com/xplatform/), for independent key enrollment the client record can contain
`{"public_key":"…","address":"10.78.0.2","keepalive":"25"}`.
Do not send the device's private key to the panel. An optional
`preshared_key` is a private shared credential. The authenticated,
same-origin `wg-parameters` endpoint returns the address, MTU,
server public key, endpoint, subnet and optional PSK/keepalive,
without a client private key. This is a configuration fragment,
not an importable profile: complete it only on the client device.
The full profile/subscription export refuses a record whose private key
is not stored. Each engine peer receives its own explicit UAPI PSK value:
absence uses the standard all-zero unset sentinel, not an omitted field.
This is necessary because [awgtun 0.12.0's peer parser](https://github.com/AYastrebov/awgtun/blob/v0.12.0/awgtun/src/device/api.rs)
retains the preceding peer's optional values within a multi-peer request.
The sentinel is not stored in client credentials or exported in the profile. The independent kernel fixture tests one such
enrollment without a PSK while retaining existing generated-key clients.

Authenticated routes: GET/POST `/api/v1/runtime/wg`, GET `/api/v1/runtime/wg/peers`, POST `/api/v1/runtime/wg/settings`, POST `/api/v1/runtime/wg/credentials`, POST `/api/v1/connections/{id}/clients/{client}/wg-profile`, POST `/api/v1/connections/{id}/clients/{client}/wg-parameters`. Counters reset on restart. The independent interoperability test configures a reference Linux kernel WireGuard peer through the operating system's wg tool solely within a disposable CI namespace, sends TCP/UDP echo, rejects wrong keys, verifies separate counters for three enrolled peers and shutdown. Tests use disposable private keys only.

Unimplemented: IPv6, multiple simultaneous standard listeners, Internet routing, public deployment, durable quotas/expiry, full client matrix, persistent accounting, atomic rollback and import mapping.
