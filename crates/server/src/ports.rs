//! Read-only host socket observations and declared-config overlap diagnostics.
//! No binds, process execution, PID inference or changes to firewall rules.
use connect_hub_domain::{
    ConfiguredPort, Connection, LocalPort, PortConflict, PortDiagnostics, PortTransport, Protocol,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_CONFLICTS: usize = 1024;
const MAX_COMPARISONS: usize = 100_000;

fn address(hex: &str, ipv6: bool) -> Option<IpAddr> {
    if !ipv6 && hex.len() == 8 {
        return Some(Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes()).into());
    }
    if !ipv6 || hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0; 16];
    for i in 0..4 {
        let start = i * 8;
        bytes[i * 4..i * 4 + 4].copy_from_slice(
            &u32::from_str_radix(&hex[start..start + 8], 16)
                .ok()?
                .to_ne_bytes(),
        );
    }
    Some(Ipv6Addr::from(bytes).into())
}

// The proc tables report addresses as native-endian 32-bit words. TCP only
// reports LISTEN here; UDP reports all locally bound sockets, including connected
// sockets, because /proc does not reliably distinguish UDP listeners.
fn parse_table(text: &str, transport: PortTransport, ipv6: bool) -> Option<Vec<LocalPort>> {
    let mut lines = text.lines();
    if !lines.next()?.contains("local_address") {
        return None;
    }
    let mut sockets = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        fields.next()?;
        let (ip, port) = fields.next()?.split_once(':')?;
        fields.next()?;
        let state = fields.next()?;
        let port = u16::from_str_radix(port, 16).ok()?;
        if port == 0 || transport == PortTransport::Tcp && state != "0A" {
            continue;
        }
        sockets.push(LocalPort {
            transport,
            address: address(ip, ipv6)?,
            port,
            owner_uid: fields.nth(3).and_then(|uid| uid.parse().ok()),
        });
    }
    sockets.sort();
    sockets.dedup();
    Some(sockets)
}

fn table(path: &str, transport: PortTransport, ipv6: bool) -> Option<Vec<LocalPort>> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        const MAX: u64 = 4 * 1024 * 1024;
        let mut text = String::new();
        let size = std::fs::File::open(path)
            .ok()?
            .take(MAX + 1)
            .read_to_string(&mut text)
            .ok()?;
        if size as u64 > MAX {
            return None;
        }
        parse_table(&text, transport, ipv6)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, transport, ipv6);
        None
    }
}

fn claims(records: &[Connection]) -> Vec<ConfiguredPort> {
    use PortTransport::{Tcp, Udp};
    let mut result = Vec::new();
    for row in records.iter().filter(|row| row.config.enabled) {
        let (transports, known): (&[PortTransport], bool) = match row.config.protocol {
            Protocol::Wireguard | Protocol::Amneziawg | Protocol::Hysteria2 | Protocol::Tuic => {
                (&[Udp], true)
            }
            Protocol::DokodemoDoor => match row.config.settings["network"].as_str() {
                Some("tcp") => (&[Tcp], true),
                Some("udp") => (&[Udp], true),
                Some("tcp,udp") => (&[Tcp, Udp], true),
                _ => (&[Tcp, Udp], false),
            },
            _ => (&[Tcp], true),
        };
        for transport in transports {
            result.push(ConfiguredPort {
                connection_id: row.id.clone(),
                connection_name: row.config.name.clone(),
                protocol: row.config.protocol,
                socket: LocalPort {
                    transport: *transport,
                    address: row.config.listen,
                    port: row.config.port,
                    owner_uid: None,
                },
                transport_known: known,
            });
        }
    }
    result.sort_by_key(|row| (row.socket.port, row.socket.transport));
    result
}

fn normalized(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

fn overlap(a: IpAddr, b: IpAddr) -> bool {
    let (a, b) = (normalized(a), normalized(b));
    // IPv6 wildcard may accept IPv4-mapped connections. IPV6_V6ONLY
    // is not observable in /proc/net, so classify as *potential* overlap.
    a == b
        || a == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        || b == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        || (a.is_ipv4() && b.is_ipv4() && (a.is_unspecified() || b.is_unspecified()))
}

fn conflicts(claims: &[ConfiguredPort]) -> (Vec<PortConflict>, bool) {
    let mut found = Vec::new();
    let mut comparisons = 0;
    for (i, a) in claims.iter().enumerate() {
        for b in &claims[i + 1..] {
            if (a.socket.port, a.socket.transport) != (b.socket.port, b.socket.transport) {
                break;
            }
            comparisons += 1;
            if comparisons > MAX_COMPARISONS {
                return (found, true);
            }
            if a.connection_id != b.connection_id && overlap(a.socket.address, b.socket.address) {
                if found.len() == MAX_CONFLICTS {
                    return (found, true);
                }
                found.push(PortConflict {
                    first_connection: a.connection_id.clone(),
                    second_connection: b.connection_id.clone(),
                    transport: a.socket.transport,
                    port: a.socket.port,
                });
            }
        }
    }
    (found, false)
}

pub(crate) fn diagnose(records: &[Connection]) -> PortDiagnostics {
    let configured = claims(records);
    let (potential_conflicts, conflicts_truncated) = conflicts(&configured);
    PortDiagnostics {
        captured_at: crate::now(),
        tcp4: table("/proc/net/tcp", PortTransport::Tcp, false),
        tcp6: table("/proc/net/tcp6", PortTransport::Tcp, true),
        udp4: table("/proc/net/udp", PortTransport::Udp, false),
        udp6: table("/proc/net/udp6", PortTransport::Udp, true),
        configured,
        potential_conflicts,
        conflicts_truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connect_hub_domain::ConnectionDraft;

    fn row(id: &str, ip: &str, protocol: Protocol, enabled: bool) -> Connection {
        Connection {
            id: id.into(),
            created_at: 0,
            updated_at: 0,
            config: ConnectionDraft {
                name: id.into(),
                protocol,
                listen: ip.parse().unwrap(),
                port: 45678,
                enabled,
                settings: serde_json::json!({}),
            },
        }
    }

    #[test]
    fn detects_declared_conflicts_without_confusing_tcp_and_udp() {
        let records = [
            row("xray", "127.0.0.1", Protocol::Vless, true),
            row("sudoku", "0.0.0.0", Protocol::Sudoku, true),
            row("telemt", "127.0.0.2", Protocol::Mtproto, true),
            row("udp", "0.0.0.0", Protocol::Wireguard, true),
            row("disabled", "::", Protocol::Vless, false),
        ];
        let claims = claims(&records);
        let (conflicts, truncated) = conflicts(&claims);
        assert_eq!(claims.len(), 4);
        assert_eq!(conflicts.len(), 2);
        assert!(!truncated);
        assert!(conflicts.iter().all(|c| c.transport == PortTransport::Tcp));
        assert!(overlap("::".parse().unwrap(), "127.0.0.1".parse().unwrap()));
        assert!(overlap(
            "::ffff:127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap()
        ));
        assert!(!overlap(
            "::1".parse().unwrap(),
            "127.0.0.1".parse().unwrap()
        ));
    }

    #[test]
    fn parses_socket_tables_and_marks_invalid_tables_unknown() {
        let v4 = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let table = format!(
            "sl local_address rem_address st\n0: {v4}:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1234 0 42\n1: {v4}:1234 00000000:0000 01\n"
        );
        let tcp = parse_table(&table, PortTransport::Tcp, false).unwrap();
        assert_eq!(
            tcp,
            vec![LocalPort {
                transport: PortTransport::Tcp,
                address: "127.0.0.1".parse().unwrap(),
                port: 443,
                owner_uid: Some(1234),
            }]
        );
        assert_eq!(
            parse_table(&table, PortTransport::Udp, false)
                .unwrap()
                .len(),
            2
        );
        let v6 = format!(
            "000000000000000000000000{:08X}",
            u32::from_ne_bytes([0, 0, 0, 1])
        );
        let table = format!("sl local_address rem_address st\n0: {v6}:01BB 00000000:0000 0A");
        assert_eq!(
            parse_table(&table, PortTransport::Tcp, true).unwrap()[0].address,
            "::1".parse::<IpAddr>().unwrap()
        );
        assert!(parse_table("bad", PortTransport::Tcp, false).is_none());
        assert!(
            parse_table(
                "sl local_address rem_address st\n0: invalid:01BB 00000000:0000 0A",
                PortTransport::Tcp,
                false
            )
            .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sees_actual_tcp_and_udp_binds() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let report = diagnose(&[]);
        assert!(
            report
                .tcp4
                .unwrap()
                .iter()
                .any(|entry| entry.port == tcp.local_addr().unwrap().port()
                    && entry.address.is_loopback())
        );
        assert!(
            report
                .udp4
                .unwrap()
                .iter()
                .any(|entry| entry.port == udp.local_addr().unwrap().port()
                    && entry.address.is_loopback())
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn sees_actual_ipv6_tcp_and_udp_binds_when_available() {
        let Ok(tcp) = std::net::TcpListener::bind("[::1]:0") else {
            return;
        };
        let udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let report = diagnose(&[]);
        assert!(
            report
                .tcp6
                .unwrap()
                .iter()
                .any(|entry| entry.port == tcp.local_addr().unwrap().port()
                    && entry.address.is_loopback())
        );
        assert!(
            report
                .udp6
                .unwrap()
                .iter()
                .any(|entry| entry.port == udp.local_addr().unwrap().port()
                    && entry.address.is_loopback())
        );
    }
}
