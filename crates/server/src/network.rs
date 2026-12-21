use connect_hub_domain::NetworkRoute;
#[cfg(any(target_os = "linux", test))]
use std::net::Ipv4Addr;
#[cfg(any(unix, test))]
use std::net::{IpAddr, Ipv6Addr};

#[cfg(unix)]
fn read_system_file(path: &str) -> Option<String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 128 * 1024;
    let mut content = String::new();
    let bytes = std::fs::File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut content)
        .ok()?;
    (bytes as u64 <= MAX_BYTES).then_some(content)
}

pub(crate) fn default_routes() -> (Option<Vec<NetworkRoute>>, Option<Vec<NetworkRoute>>) {
    #[cfg(target_os = "linux")]
    {
        (
            read_system_file("/proc/net/route").map(|text| ipv4_routes(&text)),
            read_system_file("/proc/net/ipv6_route").map(|text| ipv6_routes(&text)),
        )
    }
    #[cfg(not(target_os = "linux"))]
    (None, None)
}

pub(crate) fn configured_resolvers() -> Option<Vec<String>> {
    #[cfg(unix)]
    {
        read_system_file("/etc/resolv.conf").map(|text| resolvers(&text))
    }
    #[cfg(not(unix))]
    None
}

#[cfg(any(target_os = "linux", test))]
fn usable(flags: u32) -> bool {
    flags & 0x1 != 0 && flags & 0x200 == 0 // RTF_UP and not RTF_REJECT
}

#[cfg(any(target_os = "linux", test))]
fn ipv4_routes(text: &str) -> Vec<NetworkRoute> {
    let mut rows: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let [
                interface,
                "00000000",
                gateway,
                flags,
                _,
                _,
                metric,
                "00000000",
                ..,
            ] = fields.as_slice()
            else {
                return None;
            };
            if !usable(u32::from_str_radix(flags, 16).ok()?) {
                return None;
            }
            // Linux prints the network-order bytes as a host integer.
            let gateway = Ipv4Addr::from(u32::from_str_radix(gateway, 16).ok()?.to_ne_bytes());
            Some(NetworkRoute {
                interface: (*interface).to_owned(),
                gateway: (!gateway.is_unspecified()).then_some(IpAddr::V4(gateway)),
                metric: metric.parse().ok()?,
            })
        })
        .collect();
    rows.sort_by_key(|row| row.metric);
    rows
}

#[cfg(any(target_os = "linux", test))]
fn ipv6_routes(text: &str) -> Vec<NetworkRoute> {
    const UNSPECIFIED: &str = "00000000000000000000000000000000";
    let mut rows: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let [
                dest,
                "00",
                source,
                "00",
                gateway,
                metric,
                _,
                _,
                flags,
                interface,
            ] = fields.as_slice()
            else {
                return None;
            };
            if *dest != UNSPECIFIED
                || *source != UNSPECIFIED
                || !usable(u32::from_str_radix(flags, 16).ok()?)
            {
                return None;
            }
            let gateway = Ipv6Addr::from(u128::from_str_radix(gateway, 16).ok()?);
            Some(NetworkRoute {
                interface: (*interface).to_owned(),
                gateway: (!gateway.is_unspecified()).then_some(IpAddr::V6(gateway)),
                metric: u32::from_str_radix(metric, 16).ok()?,
            })
        })
        .collect();
    rows.sort_by_key(|row| row.metric);
    rows
}

#[cfg(any(unix, test))]
fn resolvers(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    for line in text.lines() {
        let directive = line.split(['#', ';']).next().unwrap_or_default();
        let mut words = directive.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = words.next() else {
            continue;
        };
        let parsed = if let Some((ip, zone)) = address.split_once('%') {
            if zone.is_empty()
                || zone.len() > 32
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                continue;
            }
            ip.parse::<Ipv6Addr>().ok().map(|ip| format!("{ip}%{zone}"))
        } else {
            address.parse::<IpAddr>().ok().map(|ip| ip.to_string())
        };
        if let Some(value) = parsed
            && !result.contains(&value)
        {
            result.push(value);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_excludes_nondefaults_and_rejected_routes_and_sorts_by_metric() {
        let gateway = u32::from_ne_bytes([192, 0, 2, 1]);
        let routes = ipv4_routes(&format!(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             eth1 00000000 00000000 0001 0 0 400 00000000 0 0 0\n\
             eth0 00000000 {gateway:08X} 0003 0 0 10 00000000 0 0 0\n\
             bad0 00000000 00000000 0201 0 0 1 00000000 0 0 0\n\
             bad1 00000000 00000000 0001 0 0 1 000000FF 0 0 0"
        ));
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].interface, "eth0");
        assert_eq!(routes[0].gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(routes[1].gateway, None);
    }

    #[test]
    fn ipv6_excludes_reject_defaults_and_parses_hex_metric() {
        let zero = "00000000000000000000000000000000";
        let gateway = "fe800000000000000000000000000001";
        let routes = ipv6_routes(&format!(
            "{zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200 lo\n\
             {zero} 00 {zero} 00 {gateway} 00000064 00000000 00000000 00000003 eth0"
        ));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(routes[0].metric, 100);
    }

    #[test]
    fn dns_preserves_order_and_scope_without_search_domains_or_duplicates() {
        assert_eq!(
            resolvers(
                "search private.example\n# nameserver 192.0.2.2\nnameserver 192.0.2.1 # local\nnameserver fe80::1%eth0; comment\nnameserver 192.0.2.1\nnameserver 192.0.2.3%eth0\nnameserver nope"
            ),
            ["192.0.2.1", "fe80::1%eth0"],
        );
    }
}
