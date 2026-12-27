//! Read-only host socket observations and declared-config overlap diagnostics.
//! No binds, process execution, PID inference or changes to firewall rules.
use connect_hub_domain::{
    ConfiguredPort, Connection, LocalPort, PortConflict, PortDiagnostics, PortOwnerHint, PortTransport, Protocol,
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
            owner_hint: None,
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
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan
                if row.config.settings["transport"]["network"]=="xhttp"
                    && row.config.settings["security"]["type"]=="tls"
                    && row.config.settings["security"]["alpn"]==serde_json::json!(["h3"]) => (&[Udp], true),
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
                    owner_hint: None,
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

type OwnerHints = std::collections::BTreeMap<u32, PortOwnerHint>;

fn owner_hints(passwd: &str) -> Option<OwnerHints> {
    use PortOwnerHint::*;
    use std::collections::BTreeMap;
    let mut owners: BTreeMap<u32, Option<PortOwnerHint>> = BTreeMap::new();
    let mut names = std::collections::BTreeSet::new();
    for row in passwd.lines().filter(|row| !row.is_empty() && !row.starts_with('#')) {
        let fields: Vec<_> = row.split(':').collect();
        if fields.len() != 7 || fields[0].is_empty() || !names.insert(fields[0]) {
            return None;
        }
        let uid = fields[2].parse::<u32>().ok()?;
        let gid = fields[3].parse::<u32>().ok()?;
        let shell = fields[6];
        let hint = if uid == 0 || gid == 0 || !matches!(shell, "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false") {
            None
        } else {
            match fields[0] {
                "connect-hub-re" => Some(SharedPanelAccount),
                "connect-hub-re-xray" => Some(XrayAccount),
                "connect-hub-re-sudoku" => Some(SudokuAccount),
                "connect-hub-re-mtproto" => Some(MtprotoAccount),
                "connect-hub-re-hy2" => Some(Hy2Account),
                "connect-hub-re-tuic" => Some(TuicAccount),
                _ => None,
            }
        };
        // Any second local account with the same UID makes attribution ambiguous,
        // even if the second name is not a Connect Hub account.
        owners.entry(uid).and_modify(|previous| *previous = None).or_insert(hint);
    }
    Some(owners.into_iter().filter_map(|(uid, hint)| hint.map(|h| (uid, h))).collect())
}

fn local_owner_hints() -> OwnerHints {
    #[cfg(target_os = "linux")]
    {
        use std::{io::Read, os::unix::fs::MetadataExt};
        const MAX: u64 = 1024 * 1024;
        let result = (|| {
            let path = "/etc/passwd";
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return None;
            }
            let mut text = String::new();
            if std::fs::File::open(path).ok()?.take(MAX+1).read_to_string(&mut text).ok()? as u64 > MAX {
                return None;
            }
            owner_hints(&text)
        })();
        result.unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    { OwnerHints::new() }
}

pub(crate) fn diagnose(records: &[Connection]) -> PortDiagnostics {
    let configured = claims(records);
    let (potential_conflicts, conflicts_truncated) = conflicts(&configured);
    let hints = local_owner_hints();
    let observed = |path, transport, ipv6| {
        let mut rows = table(path, transport, ipv6)?;
        for row in &mut rows {
            row.owner_hint = row.owner_uid.and_then(|uid| hints.get(&uid).copied());
        }
        Some(rows)
    };
    PortDiagnostics {
        captured_at: crate::now(),
        tcp4: observed("/proc/net/tcp", PortTransport::Tcp, false),
        tcp6: observed("/proc/net/tcp6", PortTransport::Tcp, true),
        udp4: observed("/proc/net/udp", PortTransport::Udp, false),
        udp6: observed("/proc/net/udp6", PortTransport::Udp, true),
        configured,
        potential_conflicts,
        conflicts_truncated,
        dedicated_workers: vec![],
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn namespace_identity() -> Option<(u64,u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata("/proc/self/ns/net").ok()?;
    Some((metadata.dev(),metadata.ino()))
}

#[cfg(target_os = "linux")]
pub(crate) fn worker_observation(owner: PortOwnerHint, uid: u32) -> connect_hub_domain::WorkerPortObservation {
    let report = diagnose(&[]);
    let mut truncated = false;
    let mut own = |rows: Option<Vec<LocalPort>>| rows.map(|rows| {
        let mut rows: Vec<_> = rows.into_iter().filter(|row| row.owner_uid == Some(uid)).collect();
        if rows.len() > 512 {
            rows.truncate(512);
            truncated = true;
        }
        for row in &mut rows { row.owner_hint = Some(owner); }
        rows
    });
    let (tcp4,tcp6,udp4,udp6) = (own(report.tcp4),own(report.tcp6),own(report.udp4),own(report.udp6));
    connect_hub_domain::WorkerPortObservation {
        owner, available: true, same_namespace_as_panel: None,
        captured_at: Some(report.captured_at), tcp4,tcp6,udp4,udp6,truncated,
    }
}

/// Verify exact TCP listeners and unconnected UDP sockets by inode membership
/// in the launched child, not merely a probe which could reach another process.
#[cfg(target_os = "linux")]
pub(crate) fn child_socket_ready(pid: u32, expected: &[(PortTransport,std::net::SocketAddr)]) -> bool {
    use std::{collections::BTreeSet, io::Read};
    if pid == 0 || expected.is_empty() || expected.len() > 128 {
        return false;
    }
    let Ok(fds)=std::fs::read_dir(format!("/proc/{pid}/fd")) else { return false; };
    let mut owned=BTreeSet::new();
    for (count,fd) in fds.enumerate() {
        if count >= 4096 { return false; }
        let Ok(fd)=fd else { continue; };
        let Ok(target)=std::fs::read_link(fd.path()) else { continue; };
        if let Some(inode)=target.to_str().and_then(|s|s.strip_prefix("socket:[")).and_then(|s|s.strip_suffix(']')).and_then(|s|s.parse::<u64>().ok()) {
            owned.insert(inode);
        }
    }
    let mut listening=BTreeSet::new();
    for (name,v6,transport,state) in [("tcp",false,PortTransport::Tcp,"0A"),("tcp6",true,PortTransport::Tcp,"0A"),("udp",false,PortTransport::Udp,"07"),("udp6",true,PortTransport::Udp,"07")] {
        let path=format!("/proc/{pid}/net/{name}");
        let Ok(file)=std::fs::File::open(path) else { continue; };
        let mut table=String::new();
        const MAX:u64=4*1024*1024;
        if file.take(MAX+1).read_to_string(&mut table).is_err() || table.len() as u64>MAX { continue; }
        for line in table.lines().skip(1) {
            let fields:Vec<_>=line.split_whitespace().take(10).collect();
            if fields.len()!=10 || fields[3]!=state || !fields[9].parse::<u64>().is_ok_and(|inode|owned.contains(&inode)) { continue; }
            let Some((ip,port))=fields[1].split_once(':') else { continue; };
            let (Some(ip),Ok(port))=(address(ip,v6),u16::from_str_radix(port,16)) else { continue; };
            listening.insert((transport,normalized(ip),port));
        }
    }
    expected.iter().all(|(transport,socket)| listening.contains(&(*transport,normalized(socket.ip()),socket.port())))
}

/// Reject a positively observed conflicting bind within the controller's own
/// network namespace. Unknown tables remain unknown; the core's actual bind
/// and readiness check are authoritative. Only a known currently running
/// dedicated controller may ignore its own UID when validating a restart.
#[cfg(target_os = "linux")]
pub(crate) fn check_activation(records: &[Connection], replacing_uid: Option<u32>) -> Result<(), String> {
    let report = diagnose(records);
    let observed = [&report.tcp4, &report.tcp6, &report.udp4, &report.udp6]
        .into_iter().filter_map(|table| table.as_ref()).flatten();
    for socket in observed {
        if replacing_uid.is_some() && socket.owner_uid == replacing_uid {
            continue;
        }
        if report.configured.iter().any(|claim| claim.transport_known &&
            claim.socket.transport == socket.transport && claim.socket.port == socket.port &&
            overlap(claim.socket.address, socket.address)) {
            return Err(format!("observed conflicting {:?} socket on port {} in controller network namespace", socket.transport, socket.port));
        }
    }
    Ok(())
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
    fn account_hints_are_allowlisted_and_never_resolve_aliases_or_root() {
        let text = concat!(
            "root:x:0:0:root:/root:/bin/bash\n",
            "connect-hub-re:x:900:900::/var/lib/connect-hub-re:/usr/sbin/nologin\n",
            "connect-hub-re-xray:x:901:901::/var/lib/connect-hub-re-xray:/usr/sbin/nologin\n",
            "connect-hub-re-sudoku:x:902:902::/var/lib/connect-hub-re-sudoku:/usr/sbin/nologin\n",
            "unrelated:x:902:902::/home/alias:/bin/bash\n",
            "connect-hub-re-mtproto:x:903:0::/var/lib/connect-hub-re-mtproto:/usr/sbin/nologin\n",
            "connect-hub-re-tuic:x:904:904::/var/lib/connect-hub-re-tuic:/bin/bash\n"
        );
        let hints = owner_hints(text).unwrap();
        assert_eq!(hints.len(), 2);
        assert_eq!(hints.get(&900), Some(&PortOwnerHint::SharedPanelAccount));
        assert_eq!(hints.get(&901), Some(&PortOwnerHint::XrayAccount));
        assert!(owner_hints("malformed record").is_none());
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
                owner_hint: None,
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
    fn exact_socket_inode_readiness_distinguishes_owner() {
        let tcp=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address=tcp.local_addr().unwrap();
        let udp=std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sockets=[(PortTransport::Tcp,address),(PortTransport::Udp,udp.local_addr().unwrap())];
        assert!(child_socket_ready(std::process::id(), &sockets));
        assert!(!child_socket_ready(std::process::id(), &[(PortTransport::Udp,address)]));
        let mut child=std::process::Command::new("sleep").arg("3").spawn().unwrap();
        assert!(!child_socket_ready(child.id(), &sockets));
        child.kill().unwrap();
        child.wait().unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn worker_report_is_bounded_and_account_scoped() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uid=crate::local_worker::euid();
        let report=worker_observation(PortOwnerHint::XrayAccount,uid);
        assert!(report.available);
        let rows=report.tcp4.unwrap();
        assert!(rows.len()<=512);
        assert!(rows.iter().all(|row| row.owner_uid==Some(uid) && row.owner_hint==Some(PortOwnerHint::XrayAccount)));
        assert!(rows.iter().any(|row| row.port==tcp.local_addr().unwrap().port()));
        assert!(namespace_identity().is_some());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn activation_checks_real_socket_and_transport() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let mut candidate = row("candidate", "127.0.0.1", Protocol::Vless, true);
        candidate.config.port = port;
        assert!(check_activation(&[candidate.clone()], None).is_err());
        assert!(check_activation(&[candidate.clone()], Some(crate::local_worker::euid())).is_ok());
        candidate.config.protocol = Protocol::Wireguard;
        assert!(check_activation(&[candidate], None).is_ok());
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
