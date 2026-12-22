//! Typed, ordered routing and explicit DNS settings for managed Xray.
//! Rules only match configured client ingress, never the private statistics API
//! or the panel, and direct preserves the existing deployment restrictions.
use crate::data::{Store, StoreError, with_pool};
use connect_hub_domain::{XrayNetworkPolicy, XrayRouteAction, XrayRouteKind};
use serde_json::{Value,json};
use std::{collections::HashSet,net::IpAddr};

fn domain(value: &str) -> bool {
    !value.is_empty() && value.len() <= 253 && value.contains('.') &&
        value.split('.').all(|label| !label.is_empty() && label.len() <= 63 &&
            !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')) &&
        value.parse::<IpAddr>().is_err()
}
fn cidr(value: &str) -> bool {
    let Some((host, prefix)) = value.split_once('/') else { return false };
    let Ok(ip) = host.parse::<IpAddr>() else { return false };
    let Ok(bits) = prefix.parse::<u32>() else { return false };
    if host != ip.to_string() || prefix != bits.to_string() { return false; }
    match ip {
        IpAddr::V4(v) if bits <= 32 => (u32::from(v) & u32::MAX.checked_shr(bits).unwrap_or(0)) == 0,
        IpAddr::V6(v) if bits <= 128 => (u128::from(v) & u128::MAX.checked_shr(bits).unwrap_or(0)) == 0,
        _ => false,
    }
}
pub fn validate(policy: &XrayNetworkPolicy) -> bool {
    if policy.rules.len() > 128 || policy.resolvers.len() > 4 { return false; }
    let mut keys = HashSet::new();
    for rule in &policy.rules {
        let kind = match rule.kind {
            XrayRouteKind::Domain if domain(&rule.value) => "domain",
            XrayRouteKind::Cidr if cidr(&rule.value) => "cidr",
            XrayRouteKind::GeoIp if crate::geodata::tag(&rule.value) => "geo-ip",
            XrayRouteKind::GeoSite if crate::geodata::tag(&rule.value) => "geo-site",
            _ => return false,
        };
        if !keys.insert((kind,rule.value.to_ascii_lowercase())) { return false; }
    }
    let mut resolvers=HashSet::new();
    policy.resolvers.iter().all(|resolver| {
        let ip=resolver.ip();
        resolver.port()!=0 && !ip.is_unspecified() && !ip.is_multicast() &&
            !matches!(ip,IpAddr::V4(ip) if ip.is_broadcast()) &&
            !matches!(resolver,std::net::SocketAddr::V6(addr) if addr.scope_id()!=0 || addr.flowinfo()!=0) &&
            resolvers.insert(*resolver)
    })
}
pub(crate) fn decode(raw:&str)->Result<XrayNetworkPolicy,StoreError>{
    if raw.len()>32768{return Err(StoreError::InvalidPersisted);}
    let policy=serde_json::from_str::<XrayNetworkPolicy>(raw).map_err(|_|StoreError::InvalidPersisted)?;
    if !validate(&policy){return Err(StoreError::InvalidPersisted);}
    Ok(policy)
}
pub async fn load(db:&Store)->Result<XrayNetworkPolicy,StoreError>{
    let raw:Option<String>=with_pool!(db,|pool|sqlx::query_scalar("SELECT policy FROM xray_network_policy WHERE slot=1").fetch_optional(pool).await)?;
    raw.map(|raw|decode(&raw)).transpose().map(|p|p.unwrap_or_default())
}
pub(crate) async fn save(db:&Store,policy:&XrayNetworkPolicy)->Result<(),StoreError>{
    if !validate(policy){return Err(StoreError::InvalidPersisted);}
    let raw=serde_json::to_string(policy).map_err(|_|StoreError::InvalidPersisted)?;
    if raw.len()>32768{return Err(StoreError::InvalidPersisted);}
    with_pool!(db,|pool|sqlx::query("INSERT INTO xray_network_policy(slot,policy) VALUES(1,$1) ON CONFLICT(slot) DO UPDATE SET policy=excluded.policy").bind(raw).execute(pool).await.map(|_|()))?;
    Ok(())
}
/// A locally approved SOCKS service reached only through a fixed loopback
/// listener of the operator's private TLS tunnel. No address or credentials
/// can be supplied by a routing-rule request.
pub struct PeerOutbound {
    address:std::net::SocketAddr,
    username:zeroize::Zeroizing<String>,
    password:zeroize::Zeroizing<String>,
}
impl PeerOutbound {
    pub fn new(address:std::net::SocketAddr,username:String,password:String)->Result<Self,&'static str>{
        let username=zeroize::Zeroizing::new(username);
        let password=zeroize::Zeroizing::new(password);
        if !address.ip().is_loopback()||address.port()<1024||
            ![&*username,&*password].iter().all(|v|!v.is_empty()&&v.len()<=255&&!v.chars().any(char::is_control)){
            return Err("invalid approved peer SOCKS service");
        }
        Ok(Self{address,username,password})
    }
    pub fn address(&self)->std::net::SocketAddr{self.address}
    fn outbound(&self)->Value{
        json!({"tag":"re-peer","protocol":"socks","settings":{"address":self.address.ip().to_string(),
            "port":self.address.port(),"user":&*self.username,"pass":&*self.password}})
    }
}
pub fn apply(config:&mut Value,policy:&XrayNetworkPolicy)->Result<(), &'static str>{
    apply_with_peer(config,policy,None)
}
pub fn apply_with_peer(config:&mut Value,policy:&XrayNetworkPolicy,peer:Option<&PeerOutbound>)->Result<(), &'static str>{
    if !validate(policy){return Err("invalid Xray routing or DNS policy");}
    let uses_peer=policy.rules.iter().any(|r|r.action==XrayRouteAction::Peer);
    if uses_peer&&peer.is_none(){return Err("peer routing requires an explicitly approved local tunnel SOCKS service");}
    if policy.rules.is_empty() && policy.resolvers.is_empty(){return Ok(());}
    if config.get("routing").is_some() || config.get("dns").is_some(){return Err("unexpected existing Xray routing or DNS policy");}
    let tags:Vec<String>=config["inbounds"].as_array().ok_or("missing ingress records")?.iter()
        .map(|inbound|inbound["tag"].as_str().filter(|s|s.starts_with("connection-")).map(str::to_owned).ok_or("invalid ingress tag"))
        .collect::<Result<_,_>>()?;
    if tags.is_empty(){return Err("no managed ingress records");}
    let outbounds=config["outbounds"].as_array_mut().ok_or("missing outbounds")?;
    if outbounds.len()!=1 || outbounds[0]["tag"]!="direct" || outbounds[0]["protocol"]!="freedom"{return Err("unexpected outbound policy");}
    if !policy.resolvers.is_empty(){
        // Force resolution through only the explicitly configured TCP servers.
        // This does not rewrite the host resolver or DNS packets from clients.
        if outbounds[0].get("settings").is_none(){outbounds[0]["settings"]=json!({});}
        outbounds[0]["settings"]["targetStrategy"]=json!("ForceIP");
    }
    if !policy.rules.is_empty(){
        outbounds.push(json!({"tag":"re-reject","protocol":"blackhole","settings":{"response":{"type":"none"}}}));
        if uses_peer{
            // The destination is fixed by the local operator; there is no
            // direct fallback if this authenticated tunnel service is down.
            outbounds.push(peer.ok_or("approved peer missing")?.outbound());
        }
        let rules:Vec<_>=policy.rules.iter().map(|rule|{
            let mut row=json!({"type":"field","inboundTag":tags,"outboundTag":match rule.action{XrayRouteAction::Direct=>"direct",XrayRouteAction::Reject=>"re-reject",XrayRouteAction::Peer=>"re-peer"}});
            match rule.kind{
                XrayRouteKind::Domain=>row["domain"]=json!([format!("domain:{}",rule.value)]),
                XrayRouteKind::Cidr=>row["ip"]=json!([rule.value]),
                XrayRouteKind::GeoIp=>row["ip"]=json!([format!("geoip:{}",rule.value)]),
                XrayRouteKind::GeoSite=>row["domain"]=json!([format!("geosite:{}",rule.value)]),
            }
            row
        }).collect();
        // Domains match the requested host and subdomains; CIDRs match IP
        // destinations, not resolving arbitrary domains to decide routes.
        config["routing"]=json!({"domainStrategy":"AsIs","rules":rules});
    }
    if !policy.resolvers.is_empty(){
        let servers:Vec<_>=policy.resolvers.iter().map(|addr|json!({"address":format!("tcp+local://{addr}"),"timeoutMs":3000})).collect();
        config["dns"]=json!({"servers":servers,"queryStrategy":"UseIP"});
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::XrayRouteRule;
    #[test]
    fn only_exact_typed_canonical_policy(){
        let mut policy=XrayNetworkPolicy{rules:vec![XrayRouteRule{action:XrayRouteAction::Reject,kind:XrayRouteKind::Cidr,value:"192.0.2.0/24".into()}],resolvers:vec!["192.0.2.1:53".parse().unwrap()]};
        assert!(validate(&policy));
        policy.rules[0].value="192.0.2.1/24".into();assert!(!validate(&policy));
        policy.rules[0].value="0.0.0.0/0".into();assert!(validate(&policy));
        policy.rules[0].value="::/0".into();assert!(validate(&policy));
        policy.rules[0].value="2001:db8::/32".into();assert!(validate(&policy));
        policy.rules[0].value="2001:db8::1/32".into();assert!(!validate(&policy));
        policy.rules[0].kind=XrayRouteKind::Domain;policy.rules[0].value="fixture.invalid".into();assert!(validate(&policy));
        policy.rules[0].value="regexp:.*".into();assert!(!validate(&policy));
        policy.rules[0].value="fixture.invalid".into();policy.rules.push(policy.rules[0].clone());assert!(!validate(&policy));
        policy.rules.pop();policy.resolvers.push("0.0.0.0:53".parse().unwrap());assert!(!validate(&policy));
    }
}
