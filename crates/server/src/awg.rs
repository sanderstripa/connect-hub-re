//! Independent AmneziaWG and standard WireGuard control plane, using Rust awgtun CLI.
//! The initial datapath is restricted to a dedicated Linux test network.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use connect_hub_domain::{AwgCredentials,AwgPeerStats,AwgProfile,AwgProfileRequest,Client,Connection,Protocol,RuntimeAction,RuntimePhase,RuntimeStatus};
use curve25519_dalek::montgomery::MontgomeryPoint;
use rand_core::{OsRng,RngCore};
use serde::Deserialize;
use std::{collections::{BTreeMap,HashSet},fmt::Write as _,net::{IpAddr,Ipv4Addr},path::PathBuf};
use crate::data::Store;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T,String>;

#[derive(Clone)]
pub struct AwgOptions { pub binary:PathBuf, pub ip_binary:PathBuf }

fn random_key()->Result<Zeroizing<[u8;32]>>{
    let mut k=Zeroizing::new([0;32]);
    OsRng.try_fill_bytes(&mut *k).map_err(|_|"OS randomness unavailable")?;
    Ok(k)
}
fn key(s:&str)->Result<Zeroizing<[u8;32]>>{
    let value=Zeroizing::new(STANDARD.decode(s).map_err(|_|"invalid AWG key encoding")?);
    let bytes=Zeroizing::new(<[u8;32]>::try_from(value.as_slice()).map_err(|_|"AWG key must contain 32 bytes")?);
    if *bytes==[0;32] || STANDARD.encode(*bytes)!=s{return Err("invalid or noncanonical AWG key".into());}
    Ok(bytes)
}
fn public(k:&[u8;32])->[u8;32]{MontgomeryPoint::mul_base_clamped(*k).to_bytes()}
pub fn generate_credentials()->Result<AwgCredentials>{
    let mut private=random_key()?;
    // X25519 private-key encoding; the curve implementation performs clamping too.
    private[0]&=248;private[31]&=127;private[31]|=64;
    let shared=random_key()?;
    Ok(AwgCredentials{private_key:STANDARD.encode(*private),public_key:STANDARD.encode(public(&private)),preshared_key:STANDARD.encode(*shared)})
}
pub fn generate_settings()->Result<serde_json::Value>{
    let keys=generate_credentials()?;
    let random=random_key()?;
    let headers=(0..4).map(|i|{
        let offset=u32::from_le_bytes(random[i*4..i*4+4].try_into().unwrap())%100_000_000;
        let lo=100_000_000+(i as u32)*200_000_000+offset;
        format!("{lo}-{}",lo+255)
    }).collect::<Vec<_>>();
    Ok(serde_json::json!({"server_private_key":keys.private_key,"subnet":"10.77.0.0/24","mtu":1280,
        "obfuscation":{"jc":3+random[16]%5,"jmin":32+random[17]%64,"jmax":160+random[18]%64,
        "s1":20+random[19]%32,"s2":20+random[20]%32,"s3":12+random[21]%16,"s4":12+random[22]%16,
        "h1":headers[0],"h2":headers[1],"h3":headers[2],"h4":headers[3],
        "header_protection_key":keys.preshared_key,"random_trailers":true}}))
}
pub fn generate_wireguard_settings()->Result<serde_json::Value>{
    let keys=generate_credentials()?;
    Ok(serde_json::json!({"server_private_key":keys.private_key,"subnet":"10.78.0.0/24","mtu":1280}))
}
fn range(s:&str,max:u32)->Result<(u32,u32)>{
    let (a,b)=s.split_once('-').unwrap_or((s,s));
    let parse=|v:&str|->Result<u32>{
        if v.is_empty()||!v.bytes().all(|c|c.is_ascii_digit()){return Err("invalid AWG range".into());}
        v.parse::<u32>().map_err(|_|"invalid AWG range".into())
    };
    let (lo,hi)=(parse(a)?,parse(b)?);
    if lo>hi||hi>max{return Err("AWG range is outside supported bounds".into());}Ok((lo,hi))
}
fn signature(s:&str)->Result<()>{
    if s.len()>4096{return Err("AWG signature is too long".into());}
    let mut rest=s.trim();let mut size=0usize;
    while !rest.is_empty(){
        let body=rest.strip_prefix('<').and_then(|r|r.split_once('>')).ok_or("invalid AWG signature tag")?;
        let words=body.0.split_ascii_whitespace().collect::<Vec<_>>();
        let count=match words.as_slice(){
            ["t"]=>4,
            ["b",hex]=>{let h=hex.strip_prefix("0x").ok_or("invalid AWG signature bytes")?;if h.is_empty()||h.len()%2!=0||!h.bytes().all(|b|b.is_ascii_hexdigit()){return Err("invalid AWG signature bytes".into());}h.len()/2},
            ["r"|"rc"|"rd",n]=>{let (a,b)=range(n,1200)?;if a!=b||a==0||n.contains('-'){return Err("invalid AWG signature length".into());}a as usize},
            _=>return Err("unsupported AWG signature tag".into()),
        };
        size+=count;if size>1200{return Err("AWG signature exceeds local packet limit".into());}
        rest=body.1.trim();
    }
    if s.chars().any(|c|c.is_control()){return Err("invalid AWG signature control character".into());}
    Ok(())
}
#[derive(Clone,Deserialize,Default)]
#[serde(default,deny_unknown_fields)]
struct Obfuscation {
    jc:u16,jmin:u16,jmax:u16,s1:u16,s2:u16,s3:u16,s4:u16,
    h1:Option<String>,h2:Option<String>,h3:Option<String>,h4:Option<String>,
    i1:Option<String>,i2:Option<String>,i3:Option<String>,i4:Option<String>,i5:Option<String>,
    header_protection_key:Option<String>,content_padding_addition:Option<String>,
    rekey_after_time:Option<String>,rekey_timeout:Option<String>,reject_after_time:Option<String>,
    keepalive_timeout:Option<String>,max_handshake_attempts:Option<String>,random_trailers:bool,disable_cookies:bool,
}
impl Obfuscation{
    fn fields(&self)->Result<Vec<(&'static str,&'static str,String)>>{
        if self.jc>32||self.jmin>self.jmax||self.jmax>1200||(self.jc>0&&(self.jmin==0||self.jmin==self.jmax))
            ||self.s1>1000||self.s2>1000||self.s3>1000||self.s4>32||self.disable_cookies{
            return Err("unsupported AWG padding, junk or cookie policy".into());
        }
        let mut fields=Vec::new();
        for (u,c,n) in [("jc","Jc",self.jc),("jmin","Jmin",self.jmin),("jmax","Jmax",self.jmax),("s1","S1",self.s1),("s2","S2",self.s2),("s3","S3",self.s3),("s4","S4",self.s4)]{fields.push((u,c,n.to_string()));}
        let mut headers=Vec::new();
        for (i,(u,c,v)) in [("h1","H1",&self.h1),("h2","H2",&self.h2),("h3","H3",&self.h3),("h4","H4",&self.h4)].into_iter().enumerate(){
            let v=v.clone().unwrap_or_else(||(i+1).to_string());
            let (lo,hi)=range(&v,u32::MAX)?;
            if lo==0||headers.iter().any(|&(a,b)|lo<=b&&a<=hi){return Err("AWG header ranges must be nonzero and disjoint".into());}
            headers.push((lo,hi));fields.push((u,c,v));
        }
        for (u,c,v) in [("i1","I1",&self.i1),("i2","I2",&self.i2),("i3","I3",&self.i3),("i4","I4",&self.i4),("i5","I5",&self.i5)]{
            if let Some(v)=v{signature(v)?;if !v.is_empty(){fields.push((u,c,v.clone()));}}
        }
        if let Some(v)=&self.header_protection_key{
            key(v)?;
            if [self.s1,self.s2,self.s3,self.s4].iter().any(|n|*n<12){return Err("AWG header protection requires at least 12 bytes for S1-S4".into());}
            fields.push(("header_protection_key","HeaderProtectionKey",v.clone()));
        }
        let mut rekey=(120,120);let mut reject=(180,180);
        for (u,c,v,max) in [
            ("content_padding_addition","ContentPaddingAddition",&self.content_padding_addition,64),
            ("rekey_after_time","RekeyAfterTime",&self.rekey_after_time,600),
            ("rekey_timeout","RekeyTimeout",&self.rekey_timeout,60),
            ("reject_after_time","RejectAfterTime",&self.reject_after_time,900),
            ("keepalive_timeout","KeepaliveTimeout",&self.keepalive_timeout,120),
            ("max_handshake_attempts","MaxHandshakeAttempts",&self.max_handshake_attempts,60),
        ]{if let Some(v)=v{let pair=range(v,max)?;if u!="content_padding_addition"&&pair.0==0{return Err("AWG timing must be positive".into());}
            if u=="rekey_after_time"{rekey=pair;}if u=="reject_after_time"{reject=pair;}fields.push((u,c,v.clone()));}}
        if rekey.1>=reject.0{return Err("AWG rekey timing must precede rejection".into());}
        if self.random_trailers{fields.push(("random_trailers","RandomTrailers","true".into()));}
        Ok(fields)
    }
}
fn default_mtu()->u16{1280}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    server_private_key:String,
    subnet:String,
    #[serde(default="default_mtu")]mtu:u16,
    #[serde(default)]dns:Vec<Ipv4Addr>,
    #[serde(default)]obfuscation:Obfuscation,
}
fn subnet(s:&str)->Result<(Ipv4Addr,u8,u32,u32)>{
    let (network,prefix)=s.split_once('/').ok_or("AWG subnet requires CIDR")?;
    let network:Ipv4Addr=network.parse().map_err(|_|"invalid AWG IPv4 subnet")?;
    let prefix:u8=prefix.parse().map_err(|_|"invalid AWG subnet prefix")?;
    if !(16..=30).contains(&prefix)||!network.is_private(){return Err("AWG local subnet must be private IPv4 /16–/30".into());}
    let n=u32::from(network); let last=n|((1u32<<(32-prefix))-1);
    if n&((1u32<<(32-prefix))-1)!=0||!Ipv4Addr::from(last).is_private(){return Err("AWG subnet must be a canonical private network".into());}
    Ok((Ipv4Addr::from(n+1),prefix,n,last))
}
impl Settings {
    fn parse(record:&Connection)->Result<Self>{
        if !matches!(record.config.protocol,Protocol::Amneziawg|Protocol::Wireguard){return Err("not a WireGuard or AmneziaWG connection".into());}
        if record.config.protocol==Protocol::Wireguard&&record.config.settings.get("obfuscation").is_some(){return Err("standard WireGuard does not accept obfuscation parameters".into());}
        let s:Self=serde_json::from_value(record.config.settings.clone()).map_err(|_|"invalid or unsupported AmneziaWG settings")?;
        key(&s.server_private_key)?;subnet(&s.subnet)?;s.obfuscation.fields()?;
        if !(1280..=1420).contains(&s.mtu)||s.dns.len()>2||s.dns.iter().any(|a|a.is_unspecified()||a.is_multicast()){return Err("invalid local AWG MTU or DNS".into());}
        Ok(s)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    #[serde(default)]private_key:Option<String>,public_key:String,
    #[serde(default)]preshared_key:Option<String>,address:Ipv4Addr,
    #[serde(default)]keepalive:Option<String>,
}
impl Peer{
    fn parse(c:&Client,s:&Settings,plain:bool)->Result<Self>{
        let p:Self=serde_json::from_value(c.config.credentials.clone()).map_err(|_|"invalid or unsupported AWG peer credentials")?;
        let pubkey=key(&p.public_key)?;
        if let Some(private)=&p.private_key{
            if public(&*key(private)?)!=*pubkey{return Err("AWG public/private key mismatch".into());}
        }else if !plain{return Err("AmneziaWG requires a stored private key".into());}
        if let Some(psk)=&p.preshared_key{key(psk)?;}
        else if !plain{return Err("AmneziaWG requires a preshared key".into());}
        let (_,_,n,last)=subnet(&s.subnet)?;let ip=u32::from(p.address);
        if ip<=n+1||ip>=last{return Err("AWG peer address is outside the usable subnet".into());}
        if let Some(v)=&p.keepalive{range(v,65535)?;}
        Ok(p)
    }
}
fn eligible(c:&Client,now:i64)->bool{c.config.enabled&&c.config.expires_at.is_none_or(|v|v>now)}
fn policy(c:&Client)->Result<()>{
    if c.config.quota_bytes.is_some_and(|v|v>0)||c.config.expires_at.is_some(){return Err("AWG persistent quotas and scheduled expiry are not implemented".into());}Ok(())
}
fn endpoint(s:&str,port:u16)->Result<String>{
    if port==0{return Err("invalid AWG port".into());}
    if let Ok(ip)=s.parse::<IpAddr>(){
        if ip.is_unspecified()||ip.is_multicast(){return Err("invalid AWG server host".into());}
        return Ok(std::net::SocketAddr::new(ip,port).to_string());
    }
    if s.len()>253||!s.contains('.')||!s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')){return Err("invalid AWG server host".into());}
    Ok(format!("{s}:{port}"))
}
pub fn profile(record:&Connection,c:&Client,request:&AwgProfileRequest,now:i64)->Result<AwgProfile>{
    if record.config.protocol!=Protocol::Amneziawg{return Err("not an AmneziaWG connection".into());}
    tunnel_profile(record,c,request,now)
}
pub fn wireguard_profile(record:&Connection,c:&Client,request:&AwgProfileRequest,now:i64)->Result<AwgProfile>{
    if record.config.protocol!=Protocol::Wireguard{return Err("not a WireGuard connection".into());}
    tunnel_profile(record,c,request,now)
}
fn wireguard_peer_policy(p:&Peer)->Result<()>{
    if p.keepalive.as_ref().is_some_and(|s|s.contains('-')){return Err("standard WireGuard requires scalar keepalive".into());}Ok(())
}
/// Configuration fragment for an independently enrolled standard WireGuard
/// peer. It deliberately omits the private key and is not an importable .conf.
pub fn wireguard_parameters(record:&Connection,c:&Client,request:&AwgProfileRequest,now:i64)->Result<AwgProfile>{
    if record.config.protocol!=Protocol::Wireguard{return Err("not a WireGuard connection".into());}
    render_profile(record,c,request,now,false)
}
fn tunnel_profile(record:&Connection,c:&Client,request:&AwgProfileRequest,now:i64)->Result<AwgProfile>{
    render_profile(record,c,request,now,true)
}
fn render_profile(record:&Connection,c:&Client,request:&AwgProfileRequest,now:i64,include_private:bool)->Result<AwgProfile>{
    if !record.config.enabled||c.connection_id!=record.id||!eligible(c,now){return Err("inactive AWG connection or client".into());}
    policy(c)?;let s=Settings::parse(record)?;let plain=record.config.protocol==Protocol::Wireguard;
    let p=Peer::parse(c,&s,plain)?;
    if plain{wireguard_peer_policy(&p)?;}
    let address=endpoint(&request.server_host,record.config.port)?;
    let server_key=STANDARD.encode(public(&*key(&s.server_private_key)?));
    if server_key==p.public_key{return Err("AWG server and peer identities must differ".into());}
    // Split tunnel only: do not advertise Internet routing before it exists.
    let mut config=String::from("[Interface]\n");
    if include_private {
        let private=p.private_key.as_ref().ok_or("client private key is not stored; use WireGuard parameters on the device")?;
        let _=writeln!(config,"PrivateKey = {private}");
    }
    let _=write!(config,"Address = {}/32\nMTU = {}\n",p.address,s.mtu);
    if !s.dns.is_empty(){let _=writeln!(config,"DNS = {}",s.dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));}
    if record.config.protocol==Protocol::Amneziawg{for (_,name,value) in s.obfuscation.fields()?{let _=writeln!(config,"{name} = {value}");}}
    let _=write!(config,"\n[Peer]\nPublicKey = {server_key}\n");
    if let Some(psk)=&p.preshared_key{let _=writeln!(config,"PresharedKey = {psk}");}
    let _=write!(config,"Endpoint = {address}\nAllowedIPs = {}\n",s.subnet);
    if let Some(v)=p.keepalive{let _=writeln!(config,"PersistentKeepalive = {v}");}
    Ok(AwgProfile{config})
}
struct Candidate{
    plain:bool,
    settings:Settings,
    port:u16,
    peers:BTreeMap<String,(String,String,Peer)>,
}
impl Candidate{
    fn new(r:&Connection,clients:&[Client],now:i64)->Result<Self>{
        if r.config.listen!=IpAddr::V4(Ipv4Addr::UNSPECIFIED)||r.config.port==0{return Err("AWG engine requires an acknowledged wildcard IPv4 record in an isolated namespace".into());}
        if clients.len()>512{return Err("AWG local peer limit exceeded".into());}
        let settings=Settings::parse(r)?;
        let plain=r.config.protocol==Protocol::Wireguard;
        let server=STANDARD.encode(public(&*key(&settings.server_private_key)?));
        let mut peers=BTreeMap::new();let mut addresses=HashSet::new();
        for c in clients.iter().filter(|c|eligible(c,now)){
            if c.connection_id!=r.id{return Err("invalid AWG peer ownership".into());}
            policy(c)?;let p=Peer::parse(c,&settings,plain)?;
            if plain{wireguard_peer_policy(&p)?;}
            if server==p.public_key||!addresses.insert(p.address)||peers.insert(hex::encode(*key(&p.public_key)?),(c.id.clone(),c.config.name.clone(),p)).is_some(){return Err("duplicate AWG key or address".into());}
        }
        if peers.is_empty(){return Err("no enabled AWG peers".into());}
        Ok(Self{plain,settings,port:r.config.port,peers})
    }
    fn render(&self)->Result<Zeroizing<String>>{
        let mut out=Zeroizing::new(format!("set=1\nprivate_key={}\nlisten_port={}\nreplace_peers=true\n",hex::encode(*key(&self.settings.server_private_key)?),self.port));
        if !self.plain{for (name,_,value) in self.settings.obfuscation.fields()?{
            let value=if name=="header_protection_key"{hex::encode(*key(&value)?)}else{value};
            let _=writeln!(out,"{name}={value}");
        }}
        for (pubkey,(_,_,p)) in &self.peers{
            let _=writeln!(out,"public_key={pubkey}");
            // The pinned awgtun UAPI parser keeps the preceding peer's
            // optional fields when it encounters another public_key. Emit
            // the standard WireGuard “no PSK” sentinel explicitly on every
            // peer without a PSK; omission could inherit another peer's key.
            let psk=p.preshared_key.as_deref().map(key).transpose()?;
            let _=writeln!(out,"preshared_key={}",psk.as_ref().map(|k|hex::encode(**k)).unwrap_or_else(||"0".repeat(64)));
            let _=write!(out,"replace_allowed_ips=true\nallowed_ip={}/32\n",p.address);
            // The server does not send persistent keepalives; the profile preserves the client's choice.
        }
        out.push('\n');Ok(out)
    }
}

#[cfg(target_os="linux")]
mod linux{
    use super::*;
    use std::{os::fd::OwnedFd,os::unix::fs::PermissionsExt,process::Stdio,time::Duration};
    use tokio::{io::{AsyncBufReadExt,AsyncWriteExt,BufStream},net::UnixStream,process::{Child,Command},time::timeout};
    pub(super) struct Running{
        child:Child,
        control:BufStream<UnixStream>,
        peers:BTreeMap<String,(String,String,Ipv4Addr)>,
        server_key:String,
        port:u16,
    }
    fn executable(path:&PathBuf)->Result<PathBuf>{
        let p=path.canonicalize().map_err(|_|"AWG operator executable not found")?;
        let m=p.metadata().map_err(|_|"cannot inspect AWG operator executable")?;
        if !m.is_file()||m.permissions().mode()&0o111==0{return Err("AWG operator executable is not a regular executable".into());}Ok(p)
    }
    async fn ip(binary:&PathBuf,args:&[&str])->Result<Vec<u8>>{
        let mut cmd=Command::new(binary);cmd.args(args).env_clear().stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
        let o=timeout(Duration::from_secs(5),cmd.output()).await.map_err(|_|"AWG ip command timed out")?.map_err(|_|"AWG ip command failed")?;
        if !o.status.success()||o.stdout.len()>1024*1024{return Err("AWG ip command rejected or returned excessive output".into());}
        Ok(o.stdout)
    }
    async fn ip_json(binary:&PathBuf,args:&[&str])->Result<Vec<serde_json::Value>>{
        serde_json::from_slice(&ip(binary,args).await?).map_err(|_|"invalid AWG ip inspection response".into())
    }
    pub(super) async fn check(options:&AwgOptions)->Result<AwgOptions>{
        // Fail closed on host network, routing or unavailable namespace evidence.
        let current=std::fs::read_link("/proc/self/ns/net").map_err(|_|"cannot verify AWG network namespace")?;
        let init=std::fs::read_link("/proc/1/ns/net").map_err(|_|"cannot verify initial network namespace")?;
        if current==init{return Err("AWG requires a dedicated Linux network namespace, not the initial namespace".into());}
        for path in ["/proc/sys/net/ipv4/ip_forward","/proc/sys/net/ipv6/conf/all/forwarding"]{
            if std::fs::read_to_string(path).map_err(|_|"cannot verify AWG forwarding policy")?.trim()!="0"{return Err("AWG local milestone requires IP forwarding disabled".into());}
        }
        let binary=executable(&options.binary)?;let ip_binary=executable(&options.ip_binary)?;
        for family in ["-4","-6"]{
            let routes=ip_json(&ip_binary,&["-j",family,"route","show","table","all"]).await?;
            if routes.iter().any(|r|r["dst"].as_str().is_some_and(|s|matches!(s,"default"|"0.0.0.0/0"|"::/0"))){return Err("AWG local milestone forbids default routes".into());}
        }
        Ok(AwgOptions{binary,ip_binary})
    }
    async fn exists(ip_binary:&PathBuf,iface:&str)->Result<bool>{
        Ok(ip_json(ip_binary,&["-j","link","show"]).await?.iter().any(|v|v["ifname"]==iface))
    }
    async fn exchange(stream:&mut BufStream<UnixStream>,request:&str)->Result<Zeroizing<String>>{
        timeout(Duration::from_secs(8),async{
            stream.write_all(request.as_bytes()).await.map_err(|_|"AWG control write failed")?;
            stream.flush().await.map_err(|_|"AWG control flush failed")?;
            let mut answer=Zeroizing::new(String::new());
            loop{
                let mut line=Zeroizing::new(String::new());
                let n=stream.read_line(&mut line).await.map_err(|_|"AWG control read failed")?;
                if n==0||line.len()>8192||answer.len()+n>1024*1024{return Err("invalid or excessive AWG control response".into());}
                if &*line=="\n"{
                    if !answer.ends_with("errno=0\n"){return Err("AWG engine rejected UAPI request".into());}
                    return Ok(answer);
                }
                answer.push_str(&line);
            }
        }).await.map_err(|_|"AWG engine control timeout")?
    }
    impl Running{
        pub(super) async fn start(options:&AwgOptions,candidate:Candidate)->Result<Self>{
            let iface=if candidate.plain{"ch-wg0"}else{"ch-awg0"};
            if exists(&options.ip_binary,iface).await?{return Err("reserved AWG interface already exists; refusing to attach or replace it".into());}
            let server_key=hex::encode(public(&*key(&candidate.settings.server_private_key)?));
            let (server_address,prefix,_,_)=subnet(&candidate.settings.subnet)?;
            let address=format!("{server_address}/{prefix}");
            let mtu=candidate.settings.mtu.to_string();
            // The core binds all addresses. Port probes are conservative and
            // the actual UAPI response and readback remain authoritative.
            let probe=std::net::UdpSocket::bind(("0.0.0.0",candidate.port)).map_err(|_|"AWG port unavailable")?;
            let config=candidate.render()?;
            let (parent,child)=std::os::unix::net::UnixStream::pair().map_err(|_|"cannot create private AWG control channel")?;
            parent.set_nonblocking(true).map_err(|_|"cannot initialize AWG control channel")?;
            let control=BufStream::new(UnixStream::from_std(parent).map_err(|_|"cannot initialize AWG control channel")?);
            let fd:OwnedFd=child.into();
            drop(probe);
            let child=Command::new(&options.binary).args(["--foreground","--threads","1","--disable-drop-privileges","--disable-connected-udp","--uapi-fd","0",iface])
                .env_clear().stdin(Stdio::from(fd)).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().map_err(|_|"cannot launch AWG engine")?;
            let peers=candidate.peers.into_iter().map(|(key,(id,name,p))|(key,(id,name,p.address))).collect();
            let mut r=Self{child,control,peers,server_key,port:candidate.port};
            let startup=async{
                exchange(&mut r.control,&config).await?;
                // Configure only the newly created transient TUN. No host NAT,
                // external egress, firewall rules or forwarding changes.
                ip(&options.ip_binary,&["link","set","dev",iface,"mtu",&mtu]).await?;
                ip(&options.ip_binary,&["address","add",&address,"dev",iface]).await?;
                ip(&options.ip_binary,&["link","set","dev",iface,"up"]).await?;
                r.stats().await?;
                Ok(())
            }.await;
            if let Err(e)=startup{let _=r.stop().await;return Err(e);}
            Ok(r)
        }
        pub(super) fn exited(&mut self)->bool{self.child.try_wait().map_or(true,|v|v.is_some())}
        pub(super) async fn stop(&mut self)->Result<()>{
            if !self.exited(){self.child.kill().await.map_err(|_|"could not stop AWG engine")?;}Ok(())
        }
        pub(super) async fn stats(&mut self)->Result<Vec<AwgPeerStats>>{
            // The pinned implementation accepts a single get line on the
            // inherited stream; no second frame is pipelined or buffered.
            let response=exchange(&mut self.control,"get=1\n").await?;
            project(&response,&self.server_key,self.port,&self.peers)
        }
    }
    pub(super) fn project(response:&str,server:&str,port:u16,peers:&BTreeMap<String,(String,String,Ipv4Addr)>)->Result<Vec<AwgPeerStats>>{
        let mut own=false;let mut listen=false;
        let mut rows:BTreeMap<String,(Option<u64>,Option<u64>,Vec<String>)>=BTreeMap::new();
        let mut current:Option<String>=None;
        for line in response.lines(){
            let (name,value)=line.split_once('=').ok_or("invalid AWG control response")?;
            match name{
                "own_public_key"=>own=value==server,
                "listen_port"=>listen=value.parse::<u16>().ok()==Some(port),
                "public_key"=>{if !peers.contains_key(value)||rows.insert(value.to_owned(),(None,None,vec![])).is_some(){return Err("unexpected AWG peer readback".into());}current=Some(value.into());},
                "rx_bytes"|"tx_bytes"|"allowed_ip"=>{
                    let r=rows.get_mut(current.as_ref().ok_or("missing AWG peer context")?).ok_or("invalid AWG peer readback")?;
                    match name{"rx_bytes"=>r.0=Some(value.parse().map_err(|_|"invalid AWG upload counter")?),"tx_bytes"=>r.1=Some(value.parse().map_err(|_|"invalid AWG download counter")?),_=>r.2.push(value.into())}
                }
                _=>{} // Private keys, preshared keys and endpoints never leave the adapter.
            }
        }
        if !own||!listen||rows.len()!=peers.len(){return Err("AWG engine readback does not match the candidate".into());}
        peers.iter().map(|(k,(id,name,address))|{
            let (rx,tx,ips)=rows.get(k).ok_or("missing AWG peer readback")?;
            if ips.as_slice()!=[format!("{address}/32")]{return Err("AWG peer route readback mismatch".into());}
            Ok(AwgPeerStats{client_id:id.clone(),display_name:name.clone(),upload_bytes:rx.ok_or("missing AWG upload counter")?,download_bytes:tx.ok_or("missing AWG download counter")?})
        }).collect()
    }
}
pub struct AwgRuntime{
    protocol:Protocol,
    options:Option<AwgOptions>,
    #[cfg(target_os="linux")]active:Option<linux::Running>,
    status:RuntimeStatus,
}
impl AwgRuntime{
    pub fn new(options:Option<AwgOptions>)->Self{Self::for_protocol(options,Protocol::Amneziawg)}
    pub fn new_wireguard(options:Option<AwgOptions>)->Self{Self::for_protocol(options,Protocol::Wireguard)}
    fn for_protocol(options:Option<AwgOptions>,protocol:Protocol)->Self{
        let phase=if options.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self{protocol,options,#[cfg(target_os="linux")]active:None,status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    fn clear(&mut self,phase:RuntimePhase,message:Option<String>){self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};}
    pub fn status(&mut self)->RuntimeStatus{
        #[cfg(target_os="linux")]
        if self.active.as_mut().is_some_and(|r|r.exited()){
            self.active=None;self.clear(RuntimePhase::Failed,Some("AWG engine exited".into()));
        }
        self.status.clone()
    }
    pub fn running(&mut self)->bool{self.status().phase==RuntimePhase::Running}
    pub async fn stats(&mut self)->Result<Vec<AwgPeerStats>>{
        self.status();
        #[cfg(target_os="linux")]{
            let result=self.active.as_mut().ok_or("AWG engine is not running")?.stats().await;
            if let Err(e)=&result{
                if let Some(mut r)=self.active.take(){let _=r.stop().await;}
                self.clear(RuntimePhase::Failed,Some(e.clone()));
            }
            result
        }
        #[cfg(not(target_os="linux"))]{Err("AWG runtime requires Linux".into())}
    }
    pub async fn action(&mut self,db:&Store,action:RuntimeAction)->Result<RuntimeStatus>{
        self.status();
        #[cfg(not(target_os="linux"))]{let _=(db,action);Err("AWG runtime requires Linux".into())}
        #[cfg(target_os="linux")]{
            let options=self.options.clone().ok_or("AWG executable and isolated-network option not configured")?;
            if matches!(action,RuntimeAction::Stop){
                if let Some(r)=self.active.as_mut(){r.stop().await?;}
                self.active=None;self.clear(RuntimePhase::Stopped,None);return Ok(self.status());
            }
            if matches!(action,RuntimeAction::Start)&&self.running(){return Err("AWG already running".into());}
            let options=linux::check(&options).await?;
            let rows=crate::data::runtime_snapshot(db).await.map_err(|_|"could not read AWG configuration")?;
            let mut selected=rows.iter().filter(|(r,_)|r.config.enabled&&r.config.protocol==self.protocol);
            let (record,clients)=selected.next().ok_or("no enabled tunnel connection")?;
            if selected.next().is_some(){return Err("local tunnel milestone supports one enabled connection per protocol".into());}
            if rows.iter().any(|(r,_)|r.id!=record.id&&r.config.enabled&&r.config.port==record.config.port){return Err("AWG port conflicts with another enabled connection".into());}
            let candidate=Candidate::new(record,clients,crate::now())?;
            let (_,_,lo,hi)=subnet(&candidate.settings.subnet)?;
            for (other,_) in rows.iter().filter(|(r,_)|r.config.enabled&&r.config.protocol!=self.protocol&&matches!(r.config.protocol,Protocol::Wireguard|Protocol::Amneziawg)){
                let settings=Settings::parse(other)?;
                let (_,_,a,b)=subnet(&settings.subnet)?;
                if lo<=b&&a<=hi{return Err("WireGuard and AmneziaWG tunnel subnets overlap".into());}
            }
            if matches!(action,RuntimeAction::Validate){
                let mut s=self.status();s.message=Some("AWG configuration and isolation checks passed; engine acceptance requires startup".into());return Ok(s);
            }
            if let Some(r)=self.active.as_mut(){r.stop().await?;}
            self.active=None;self.clear(RuntimePhase::Stopped,None);
            match linux::Running::start(&options,candidate).await{
                Ok(r)=>{self.active=Some(r);self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:1,started_at:Some(crate::now()),message:Some(format!("{} local TUN and peer readback verified; Internet routing not configured",self.protocol.name()))};Ok(self.status())}
                Err(e)=>{self.clear(RuntimePhase::Failed,Some(e.clone()));Err(e)}
            }
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use connect_hub_domain::{ClientDraft,ConnectionDraft};
    use serde_json::json;
    fn fixture()->(Connection,Client){
        let s=generate_credentials().unwrap();let p=generate_credentials().unwrap();
        let r=Connection{id:"listener".into(),created_at:0,updated_at:0,config:ConnectionDraft{name:"AWG".into(),protocol:Protocol::Amneziawg,listen:"0.0.0.0".parse().unwrap(),port:12345,enabled:true,settings:json!({"server_private_key":s.private_key,"subnet":"10.77.0.0/24","obfuscation":{"s1":20,"s2":24,"s3":16,"s4":16,"h1":"100-199","h2":"200-299","h3":"300-399","h4":"400-499","header_protection_key":s.preshared_key,"random_trailers":true}})}};
        let c=Client{id:"peer".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{name:"peer".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:json!({"private_key":p.private_key,"public_key":p.public_key,"preshared_key":p.preshared_key,"address":"10.77.0.2","keepalive":"15-25"})}};
        (r,c)
    }
    #[test]fn native_profile_and_uapi_preserve_keys_and_split_routes(){
        let (r,c)=fixture();
        let p=profile(&r,&c,&AwgProfileRequest{server_host:"example.test".into()},0).unwrap();
        assert!(p.config.contains("AllowedIPs = 10.77.0.0/24"));assert!(p.config.contains("PersistentKeepalive = 15-25"));
        assert!(p.config.contains("RandomTrailers = true"));assert!(!p.config.contains("0.0.0.0/0"));
        let private=r.config.settings["server_private_key"].as_str().unwrap();
        assert!(!p.config.contains(private));
        let raw=Candidate::new(&r,&[c],0).unwrap().render().unwrap();
        assert!(raw.contains("allowed_ip=10.77.0.2/32"));assert!(raw.contains("header_protection_key="));
        assert!(raw.contains(&hex::encode(*key(private).unwrap())));
    }
    #[test]fn rejects_duplicate_addresses_bad_keys_policy_and_injection(){
        let (mut r,mut c)=fixture();let mut dup=c.clone();dup.id="copy".into();
        assert!(Candidate::new(&r,&[c.clone(),dup],0).is_err());
        c.config.credentials["address"]=json!("10.77.0.1");assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        c.config.credentials["address"]=json!("10.77.0.2");
        c.config.quota_bytes=Some(1);assert!(Candidate::new(&r,&[c.clone()],0).is_err());c.config.quota_bytes=None;
        r.config.settings["obfuscation"]["h2"]=json!("150-250");assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        r.config.settings["obfuscation"]["h2"]=json!("200-299");
        r.config.settings["obfuscation"]["i1"]=json!("<r 5>\nprivate_key=abc");
        assert!(Candidate::new(&r,&[c],0).is_err());
    }
    #[test]fn standard_wireguard_profile_and_uapi_do_not_include_obfuscation(){
        let (mut r,mut c)=fixture();
        r.config.protocol=Protocol::Wireguard;
        r.config.settings.as_object_mut().unwrap().remove("obfuscation");
        c.config.credentials["keepalive"]=json!("25");
        let p=wireguard_profile(&r,&c,&AwgProfileRequest{server_host:"example.test".into()},0).unwrap();
        assert!(p.config.contains("PersistentKeepalive = 25"));
        assert!(!p.config.contains("H1 =")&&!p.config.contains("RandomTrailers"));
        let raw=Candidate::new(&r,&[c.clone()],0).unwrap().render().unwrap();
        assert!(!raw.contains("h1=")&&!raw.contains("jc=")&&raw.contains("allowed_ip=10.77.0.2/32"));
        assert!(profile(&r,&c,&AwgProfileRequest{server_host:"example.test".into()},0).is_err());
        c.config.credentials["keepalive"]=json!("15-25");
        assert!(Candidate::new(&r,&[c.clone()],0).is_err());
        r.config.settings["obfuscation"]=json!({});
        assert!(Candidate::new(&r,&[c],0).is_err());
    }
    #[test]fn wireguard_public_only_enrollment_preserves_device_secret_boundary(){
        let (mut r,mut c)=fixture();
        let private=c.config.credentials["private_key"].as_str().unwrap().to_string();
        c.config.credentials.as_object_mut().unwrap().remove("private_key");
        c.config.credentials.as_object_mut().unwrap().remove("preshared_key");
        assert!(Candidate::new(&r,&[c.clone()],0).is_err(),"AWG requirements changed");
        r.config.protocol=Protocol::Wireguard;
        r.config.settings.as_object_mut().unwrap().remove("obfuscation");
        c.config.credentials["keepalive"]=json!("25");
        let req=AwgProfileRequest{server_host:"example.test".into()};
        assert!(wireguard_profile(&r,&c,&req,0).is_err());
        let params=wireguard_parameters(&r,&c,&req,0).unwrap();
        assert!(!params.config.contains("PrivateKey")&&!params.config.contains("PresharedKey")&&!params.config.contains(&private));
        assert!(params.config.contains("Address = 10.77.0.2/32")&&params.config.contains("AllowedIPs = 10.77.0.0/24"));
        assert!(!params.config.contains(r.config.settings["server_private_key"].as_str().unwrap()));
        let raw=Candidate::new(&r,&[c.clone()],0).unwrap().render().unwrap();
        assert!(raw.contains(&format!("preshared_key={}\n","0".repeat(64))));
        // Mixed PSK and no-PSK peers must each have an explicit value
        // regardless of the ordering of their public keys.
        let mut other=c.clone();
        let other_keys=generate_credentials().unwrap();
        other.id="psk-peer".into();
        other.config.credentials=json!({"public_key":other_keys.public_key,"preshared_key":other_keys.preshared_key,"address":"10.77.0.3"});
        let mixed=Candidate::new(&r,&[c.clone(),other],0).unwrap().render().unwrap();
        let sections=mixed.split("public_key=").skip(1).collect::<Vec<_>>();
        assert_eq!(sections.len(),2);
        assert!(sections.iter().all(|section|section.lines().filter(|l|l.starts_with("preshared_key=")).count()==1));
        assert_eq!(mixed.matches(&format!("preshared_key={}\n","0".repeat(64))).count(),1);
        let psk=generate_credentials().unwrap().preshared_key;
        c.config.credentials["preshared_key"]=json!(psk);
        let params=wireguard_parameters(&r,&c,&req,0).unwrap();
        assert!(params.config.contains("PresharedKey = ")&&!params.config.contains("PrivateKey"));
        assert!(Candidate::new(&r,&[c.clone()],0).unwrap().render().unwrap().contains("preshared_key="));
        c.config.credentials.as_object_mut().unwrap().remove("preshared_key");
        c.config.credentials["private_key"]=json!(private);
        let full=wireguard_profile(&r,&c,&req,0).unwrap();
        assert!(full.config.contains("PrivateKey = ")&&!full.config.contains("PresharedKey"));
        c.config.credentials["public_key"]=json!("invalid");
        assert!(Candidate::new(&r,&[c],0).is_err());
    }
    #[test]fn validates_obfuscation_bounds_and_key_material(){
        assert!(signature("<b 0xaaff><r 4><t>").is_ok());assert!(signature("<r 900><r 900>").is_err());
        assert!(range("20-10",65535).is_err());assert!(subnet("10.77.0.1/24").is_err());
        let a=generate_credentials().unwrap();let b=generate_credentials().unwrap();
        assert_ne!(a.private_key,b.private_key);assert_ne!(a.preshared_key,b.preshared_key);
        assert_eq!(STANDARD.encode(public(&*key(&a.private_key).unwrap())),a.public_key);
    }
}
