//! Optional, explicit root-owned deployment policy for one Hysteria2 endpoint.
//! The browser cannot select the listener, destination ACL, TLS files or binary.
use super::{Hy2Options, Result, domain};
use serde::Deserialize;
use std::{net::{Ipv4Addr, SocketAddr}, path::{Path, PathBuf}, time::Duration};
use sha2::{Digest, Sha256};

const POLICY: &str = "/etc/connect-hub-re/hy2/publication.json";
const CERT: &str = "/etc/connect-hub-re/hy2/server.pem";
const KEY: &str = "/etc/connect-hub-re/hy2/server.key";
const BINARY: &str = "/usr/lib/connect-hub-re/shoes";
const BINARY_SHA: &str = "e075705f17f9fb553d1304a727c8f0aeabc9f810d29be778105cba7e53573eda";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub(super) listen: SocketAddr,
    pub(super) sni: String,
    destinations: Vec<SocketAddr>,
    #[serde(default)]
    peers: Vec<Ipv4Addr>,
}

// An explicit IPv4 address, not wildcard/private/special-use/multicast.
// This is a conservative policy, not an assertion of Internet reachability.
fn eligible_ip(ip: Ipv4Addr) -> bool {
    let [a,b,c,_] = ip.octets();
    !(a == 0 || a == 10 || a == 127 || a >= 224
        || a == 100 && (64..=127).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..=31).contains(&b)
        || a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2) || b == 88 && c == 99)
        || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113)
}
fn eligible(a: SocketAddr) -> bool {
    matches!(a, SocketAddr::V4(v) if eligible_ip(*v.ip()) && v.port() != 0)
}

impl Endpoint {
    fn parse(raw: &[u8]) -> Result<Self> {
        let v: Self = serde_json::from_slice(raw).map_err(|_| "invalid managed Hysteria2 policy")?;
        if !eligible(v.listen) || v.listen.port() < 1024 || !domain(&v.sni)
            || v.sni != v.sni.to_ascii_lowercase()
            || v.destinations.is_empty() || v.destinations.len() > 16 {
            return Err("invalid managed Hysteria2 listener, name or destinations".into());
        }
        let mut distinct = std::collections::HashSet::new();
        if v.destinations.iter().any(|a| !eligible(*a) || a.ip() == v.listen.ip() || !distinct.insert(*a)) {
            return Err("managed Hysteria2 requires distinct explicit non-reserved destinations, excluding the listener host".into());
        }
        let mut peers = std::collections::HashSet::new();
        if v.peers.len() > 16 || v.peers.iter().any(|a| !eligible_ip(*a) || std::net::IpAddr::from(*a)==v.listen.ip() || !peers.insert(*a)) {
            return Err("managed Hysteria2 peers must be distinct explicit non-reserved IPv4 addresses".into());
        }
        Ok(v)
    }
    fn render_dropin(&self) -> Result<String> {
        if self.peers.is_empty() {return Err("managed deployment requires explicit peer addresses".into());}
        // systemd's IPAddressAllow applies in both directions. The union of
        // peers and destination hosts is intentional; the engine's exact
        // destination port ACL and authentication still apply.
        let mut addresses: std::collections::BTreeSet<Ipv4Addr> = self.peers.iter().copied().collect();
        for dest in &self.destinations {
            let SocketAddr::V4(v) = dest else {return Err("invalid managed IPv4 destination".into());};
            addresses.insert(*v.ip());
        }
        Ok(format!("[Service]\n# Managed Hysteria2: exact bidirectional address allowlist; default deny remains.\nIPAddressAllow={}\n",
            addresses.iter().map(|a|format!("{a}/32")).collect::<Vec<_>>().join(" ")))
    }
}

#[cfg(unix)]
fn root_file(path: &Path, max: u64, secret: bool, executable: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
        return Err("managed Hysteria2 path is not a canonical root-controlled file".into());
    }
    let m = std::fs::symlink_metadata(path).map_err(|_| "managed Hysteria2 file unavailable")?;
    if m.uid() != 0 || !m.is_file() || m.mode() & 0o6022 != 0 || m.len() == 0 || m.len() > max
        || secret && m.mode() & 0o137 != 0
        || executable && m.mode() & 0o111 != 0o111 {
        return Err("invalid managed Hysteria2 file owner, type, size or permissions".into());
    }
    #[cfg(target_os = "linux")]
    if secret && (m.mode() & 0o777 != 0o640 || m.gid() != rustix::process::getegid().as_raw()) {
        return Err("managed Hysteria2 key must be root-owned 0640 with the service effective group".into());
    }
    for parent in path.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(parent).map_err(|_| "managed Hysteria2 parent unavailable")?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("managed Hysteria2 parent is not root controlled".into());
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn root_file(_: &Path,_:u64,_:bool,_:bool)->Result<()> {
    Err("managed Hysteria2 requires Unix".into())
}

pub(super) fn check_files(o: &Hy2Options) -> Result<()> {
    use std::io::Read;
    if o.binary != Path::new(BINARY) || o.certificate != Path::new(CERT) || o.private_key != Path::new(KEY) {
        return Err("unexpected managed Hysteria2 paths".into());
    }
    if o.managed.as_ref().is_none_or(|e| o.local_targets != e.destinations) {
        return Err("managed Hysteria2 destination policy changed".into());
    }
    root_file(&o.binary, 100*1024*1024, false, true)?;
    root_file(&o.certificate, 512*1024, false, false)?;
    root_file(&o.private_key, 128*1024, true, false)?;
    let mut f = std::fs::File::open(&o.binary).map_err(|_| "cannot open managed Hysteria2 executable")?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64*1024];
    loop {
        let n = f.read(&mut buffer).map_err(|_| "cannot read managed Hysteria2 executable")?;
        if n == 0 { break; }
        digest.update(&buffer[..n]);
    }
    if hex::encode(digest.finalize()) != BINARY_SHA {return Err("managed Hysteria2 executable checksum mismatch".into());}
    Ok(())
}

pub fn load() -> Result<Hy2Options> {
    #[cfg(not(target_os = "linux"))]
    return Err("managed Hysteria2 requires Linux".into());
    #[cfg(target_os = "linux")]
    if rustix::process::geteuid().is_root() {return Err("managed Hysteria2 must run unprivileged".into());}

    let policy = Path::new(POLICY);
    root_file(policy, 16*1024, false, false)?;
    let managed = Endpoint::parse(&std::fs::read(policy).map_err(|_| "cannot read managed Hysteria2 policy")?)?;
    let options = Hy2Options {
        binary: PathBuf::from(BINARY), certificate: PathBuf::from(CERT), private_key: PathBuf::from(KEY),
        local_targets: managed.destinations.clone(), managed: Some(managed),
    };
    check_files(&options)?;
    Ok(options)
}

pub(super) async fn check_trust(o: &Hy2Options) -> Result<()> {
    let endpoint = o.managed.as_ref().ok_or("missing managed Hysteria2 policy")?;
    // Verify the exact leaf name and validity through the system trust store.
    // The full-chain file may contain intermediates. No custom CA or bypass.
    let status = tokio::time::timeout(Duration::from_secs(8),
        tokio::process::Command::new("/usr/bin/openssl")
            .args(["verify", "-purpose", "sslserver", "-verify_hostname", endpoint.sni.as_str(), "-untrusted"])
            .arg(&o.certificate).arg(&o.certificate).env_clear()
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()).kill_on_drop(true).status())
        .await.map_err(|_| "managed Hysteria2 trust verification timed out")?
        .map_err(|_| "cannot run fixed certificate verifier")?;
    if !status.success() {return Err("managed Hysteria2 certificate name, validity or system trust verification failed".into());}
    Ok(())
}

/// Local read-only preflight for the root operator setup/updater. Run under
/// the service account. No database or listener is opened.
pub async fn deployment_dropin() -> Result<String> {
    let o = load()?;
    check_trust(&o).await?;
    async fn public_key(args: &[&str], path: &Path) -> Result<Vec<u8>> {
        let out=tokio::time::timeout(Duration::from_secs(8),
            tokio::process::Command::new("/usr/bin/openssl").args(args).arg(path)
                .env_clear().stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .kill_on_drop(true).output())
            .await.map_err(|_|"managed Hysteria2 key-pair verification timed out")?
            .map_err(|_|"cannot verify managed Hysteria2 key pair")?;
        if !out.status.success() || out.stdout.is_empty() || out.stdout.len()>16*1024 {
            return Err("managed Hysteria2 public key verification failed".into());
        }
        Ok(out.stdout)
    }
    let from_cert=public_key(&["x509","-noout","-pubkey","-in"],&o.certificate).await?;
    let from_key=public_key(&["pkey","-pubout","-passin","pass:","-in"],&o.private_key).await?;
    if from_cert != from_key {return Err("managed Hysteria2 certificate and private key do not match".into());}
    o.managed.as_ref().ok_or("missing managed Hysteria2 policy")?.render_dropin()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_managed_record_and_account() {
        use connect_hub_domain::{Connection,ConnectionDraft,Client,ClientDraft,Protocol};
        use serde_json::json;
        let endpoint=Endpoint::parse(br#"{"listen":"11.78.0.2:24443","sni":"hy2.test","destinations":["11.78.0.3:8080"]}"#).unwrap();
        let mut r=Connection{id:"listener".into(),created_at:0,updated_at:0,config:ConnectionDraft{
            name:"hy2".into(),protocol:Protocol::Hysteria2,listen:endpoint.listen.ip(),port:endpoint.listen.port(),enabled:true,
            settings:json!({"sni":"hy2.test"})}};
        let c=Client{id:"client".into(),connection_id:r.id.clone(),created_at:0,updated_at:0,config:ClientDraft{
            name:"device".into(),enabled:true,quota_bytes:None,expires_at:None,credentials:json!({"auth":"fixture-secret"})}};
        assert!(super::super::Candidate::new(&r,&[c.clone()],1).is_err());
        assert!(super::super::Candidate::with_endpoint(&r,&[c.clone()],1,Some(&endpoint)).is_ok());
        r.config.settings=json!({"sni":"wrong.test"});
        assert!(super::super::Candidate::with_endpoint(&r,&[c.clone()],1,Some(&endpoint)).is_err());
        r.config.settings=json!({"sni":"hy2.test"});
        r.config.port=24444;
        assert!(super::super::Candidate::with_endpoint(&r,&[c.clone()],1,Some(&endpoint)).is_err());
        r.config.port=24443;r.config.listen="0.0.0.0".parse().unwrap();
        assert!(super::super::Candidate::with_endpoint(&r,&[c],1,Some(&endpoint)).is_err());
    }
    #[test]
    fn exact_bidirectional_service_allowlist() {
        let e=Endpoint::parse(br#"{"listen":"11.78.0.2:24443","sni":"hy2.test","destinations":["11.78.0.4:443","11.78.0.3:8080"],"peers":["11.78.0.5","11.78.0.3"]}"#).unwrap();
        assert_eq!(e.render_dropin().unwrap(),"[Service]\n# Managed Hysteria2: exact bidirectional address allowlist; default deny remains.\nIPAddressAllow=11.78.0.3/32 11.78.0.4/32 11.78.0.5/32\n");
        let v=Endpoint::parse(br#"{"listen":"11.78.0.2:24443","sni":"hy2.test","destinations":["11.78.0.3:8080"]}"#).unwrap();
        assert!(v.render_dropin().is_err());
        assert!(Endpoint::parse(br#"{"listen":"11.78.0.2:24443","sni":"hy2.test","destinations":["11.78.0.3:8080"],"peers":["0.0.0.0"]}"#).is_err());
    }
    #[test]
    fn exact_endpoint_policy() {
        let valid = br#"{"listen":"11.78.0.2:24443","sni":"hy2.test","destinations":["11.78.0.3:8080","11.78.0.3:8081"]}"#;
        assert!(Endpoint::parse(valid).is_ok());
        let v: serde_json::Value = serde_json::from_slice(valid).unwrap();
        for bad in ["0.0.0.0:24443","127.0.0.1:24443","192.168.1.1:24443","11.78.0.2:443","[::]:24443"] {
            let mut x=v.clone();x["listen"]=bad.into();assert!(Endpoint::parse(&serde_json::to_vec(&x).unwrap()).is_err());
        }
        for bad in ["127.0.0.1:8080","169.254.169.254:80","100.64.0.1:80","11.78.0.2:8080","203.0.113.1:443","[::1]:8080"] {
            let mut x=v.clone();x["destinations"][0]=bad.into();assert!(Endpoint::parse(&serde_json::to_vec(&x).unwrap()).is_err());
        }
        let mut x=v.clone();x["allow_all"]=true.into();assert!(Endpoint::parse(&serde_json::to_vec(&x).unwrap()).is_err());
        let mut x=v.clone();x["destinations"][1]=x["destinations"][0].clone();assert!(Endpoint::parse(&serde_json::to_vec(&x).unwrap()).is_err());
    }
}
