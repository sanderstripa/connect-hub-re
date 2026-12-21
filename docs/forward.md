# Native fixed-destination forwarding (DokodemoDoor)

The independent Rust/Tokio adapter supports the fixed-destination portion of DokodemoDoor, without Xray or an external forwarding process. Explicitly supply one to sixteen distinct IPv4 loopback `--forward-local-target IP:PORT` arguments to allow test destinations. No implicit local access, DNS lookups, public ports, redirects, interception, user-supplied dynamic destinations or shell commands. The data listener has **no authentication** (fixed-destination forwarding is not an authenticated client protocol). All control API routes require a panel login; mutations require exact Origin. A connection with client records fails validation instead of implying client-based access control.

Connection protocol: `dokodemo-door`. A loopback IPv4 bind, nonzero port, and JSON settings:

```json
{"address":"127.0.0.1","port":8081,"network":"tcp,udp","max_flows":16}
```

Network must be `tcp`, `udp`, or `tcp,udp`. At most eight listeners and 1–32 flows per transport per listener. TCP uses bidirectional streaming with half-close, three-second target connect deadline and two-minute absolute session limit. UDP uses separate connected sockets per local source, 15-second idle expiration, bounded queues and exact target replies; excess packets/flows may be dropped. Unknown settings, non-allowlisted targets and target/listener port conflicts are rejected. No transparent TPROXY, followRedirect, DNS resolution, original-destination lookup, user accounting or Internet forwarding.

GET/POST `/api/v1/runtime/forward` controls validation, start, restart and stop. GET `/api/v1/runtime/forward/stats` reports per-listener active flows and bytes forwarded since start. On start every requested socket is bound before any task launches; stop cancels and joins flows. Restart is disruptive, with no automatic rollback. Tests perform real loopback TCP and UDP echo, per-source UDP reply delivery, auth/origin and target policy checks, rejection of client records, counters and lifecycle. The bounded local adapter is not full transparent forwarding parity.
