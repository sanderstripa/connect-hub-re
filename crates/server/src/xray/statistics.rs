//! Current-process byte totals, restricted to an owned filesystem Unix socket.
//! No mutation, content inspection, address collection, or durable quota claims.
use super::EngineError;
use connect_hub_domain::{Client, Connection, Protocol, XrayClientUsage, XrayUsage};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::{BTreeMap, HashSet}, path::{Path, PathBuf}, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, process::Command, sync::Semaphore, time::timeout};
use uuid::Uuid;

const LIMIT: usize = 2 * 1024 * 1024;
const MAX_CLIENTS: usize = 4096;

pub(crate) struct Reader {
    binary: PathBuf,
    directory: TempDir,
    identities: BTreeMap<String, XrayClientUsage>,
    generation: String,
    slot: Semaphore,
}

impl Reader {
    pub(crate) fn prepare(binary: &Path, config: &mut Value, records: &[(Connection, Vec<Client>)], now: i64) -> Result<Self, EngineError> {
        let bad = || EngineError::Statistics;
        let mut identities = BTreeMap::new();
        let mut seen = HashSet::new();
        for inbound in config["inbounds"].as_array_mut().ok_or_else(bad)? {
            let tag = inbound["tag"].as_str().ok_or_else(bad)?;
            let (record, clients) = records.iter().find(|(r, _)| tag == format!("connection-{}", r.id)).ok_or_else(bad)?;
            if !record.config.enabled || !matches!(record.config.protocol, Protocol::Vless | Protocol::Vmess | Protocol::Trojan) {
                return Err(bad());
            }
            let eligible: Vec<_> = clients.iter().filter(|c| c.config.enabled && c.config.expires_at.is_none_or(|t| t > now)).collect();
            let users = inbound["settings"]["users"].as_array_mut().ok_or_else(bad)?;
            if users.len() != eligible.len() || users.is_empty() || identities.len() + users.len() > MAX_CLIENTS { return Err(bad()); }
            for (user, client) in users.iter_mut().zip(eligible) {
                // Check the renderer's exact candidate-to-record association before assigning
                // independent, random per-run identifiers. Neither credential nor name is a label.
                let matches = match record.config.protocol {
                    Protocol::Vless | Protocol::Vmess => client.config.credentials["id"].as_str()
                        .and_then(|id| Uuid::parse_str(id).ok()).is_some_and(|id| user["id"].as_str() == Some(id.to_string().as_str())),
                    Protocol::Trojan => user["password"].as_str().is_some_and(|p| client.config.credentials["password"].as_str() == Some(p)),
                    _ => false,
                };
                if !matches || client.connection_id != record.id || !seen.insert((record.id.clone(), client.id.clone())) || user.get("email").is_some() {
                    return Err(bad());
                }
                let label = Uuid::new_v4().simple().to_string();
                user["email"] = json!(label);
                if identities.insert(label, XrayClientUsage {
                    connection_id: record.id.clone(), client_id: client.id.clone(),
                    connection_name: record.config.name.clone(), client_name: client.config.name.clone(),
                    uplink_bytes: None, downlink_bytes: None,
                }).is_some() { return Err(bad()); }
            }
        }
        if identities.is_empty() { return Err(bad()); }
        let directory = tempfile::Builder::new().prefix("re-stats-").tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        return Err(bad());
        let socket = directory.path().join("stats.sock");
        let socket = socket.to_str().filter(|p| p.starts_with('/') && p.len() < 100 && !p.contains(',')).ok_or_else(bad)?;
        if config.get("api").is_some() || config.get("stats").is_some() || config.get("policy").is_some() { return Err(bad()); }
        config["api"] = json!({"tag":"re-private-usage","listen":socket,"services":["StatsService"]});
        config["stats"] = json!({});
        config["policy"] = json!({"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}}});
        Ok(Self {binary: super::binary(binary)?, directory, identities, generation: Uuid::new_v4().to_string(), slot: Semaphore::new(1)})
    }

    async fn overview_query(&self,command:&'static str)->Result<Vec<u8>,&'static str>{
        const ERROR:&str="Xray overview statistics unavailable";
        let _slot=timeout(Duration::from_secs(2),self.slot.acquire()).await.map_err(|_|ERROR)?.map_err(|_|ERROR)?;
        let socket=self.directory.path().join("stats.sock");
        #[cfg(unix)] {use std::os::unix::fs::{FileTypeExt,PermissionsExt};if !std::fs::symlink_metadata(&socket).is_ok_and(|m|m.file_type().is_socket())||!std::fs::symlink_metadata(self.directory.path()).is_ok_and(|m|m.is_dir()&&m.permissions().mode()&0o777==0o700){return Err(ERROR);}}
        #[cfg(not(unix))] return Err(ERROR);
        timeout(Duration::from_secs(5),async{
            let mut child=Command::new(&self.binary).args(["api",command,"--timeout=3"]).arg(format!("--server=unix:{}",socket.display())).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn().ok()?;
            let mut output=Vec::new();child.stdout.take()?.take((LIMIT+1) as u64).read_to_end(&mut output).await.ok()?;if output.len()>LIMIT||!child.wait().await.ok()?.success(){return None;}Some(output)
        }).await.ok().flatten().ok_or(ERROR)
    }
    pub(crate) async fn online(&self)->Result<Vec<String>,&'static str>{
        let output=self.overview_query("statsgetallonlineusers").await?;
        parse_online(&self.identities,&output).ok_or("Xray online counters invalid")
    }
    pub(crate) async fn system_metrics(&self)->Result<connect_hub_domain::DashboardXrayMetrics,&'static str>{
        let output=self.overview_query("statssys").await?;
        parse_system(&output).ok_or("Xray system counters invalid")
    }
    pub(crate) async fn read(&self, started_at: i64) -> Result<XrayUsage, &'static str> {
        const ERROR: &str = "Xray byte counters are unavailable";
        let _slot = self.slot.try_acquire().map_err(|_| "Xray byte counters are being read")?;
        let socket = self.directory.path().join("stats.sock");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            if !std::fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket())
                || !std::fs::symlink_metadata(self.directory.path()).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o777 == 0o700) {
                return Err(ERROR);
            }
        }
        #[cfg(not(unix))]
        return Err(ERROR);
        let output = timeout(Duration::from_secs(5), async {
            let mut child = Command::new(&self.binary)
                .args(["api", "statsquery", "--timeout=3", "-pattern", "user>>>", "-reset=false"])
                .arg(format!("--server=unix:{}", socket.display()))
                .env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C")
                .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn().ok()?;
            let mut output = Vec::new();
            child.stdout.take()?.take((LIMIT + 1) as u64).read_to_end(&mut output).await.ok()?;
            if output.len() > LIMIT || !child.wait().await.ok()?.success() { return None; }
            Some(output)
        }).await.ok().flatten().ok_or(ERROR)?;
        let rows = parse(&self.identities, &output).ok_or(ERROR)?;
        Ok(XrayUsage {generation: self.generation.clone(), started_at, sampled_at: crate::now(), clients: rows})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnlineResponse {#[serde(default)] users:Vec<String>}
fn parse_online(identities:&BTreeMap<String,XrayClientUsage>,output:&[u8])->Option<Vec<String>>{
    let rows:OnlineResponse=serde_json::from_slice(output).ok()?;if rows.users.len()>identities.len(){return None;}
    let mut ids=HashSet::new();for name in rows.users{let key=name.strip_prefix("user>>>").and_then(|v|v.strip_suffix(">>>online")).unwrap_or(&name);let user=identities.get(key)?;if !ids.insert(user.client_id.clone()){return None;}}
    let mut result:Vec<_>=ids.into_iter().collect();result.sort();Some(result)
}
fn parse_system(output:&[u8])->Option<connect_hub_domain::DashboardXrayMetrics>{
    let data:Value=serde_json::from_slice(output).ok()?;
    let n=|name:&str|data.get(name).or_else(||{let mut lower=name.to_string();lower.get_mut(..1)?.make_ascii_lowercase();data.get(&lower)}).map(|v|v.as_u64().or_else(||v.as_str()?.parse().ok())).unwrap_or(Some(0));
    // Reject unrelated JSON rather than interpret it as a valid zero-filled observation.
    if !(data.get("Uptime").is_some()||data.get("uptime").is_some()||data.get("Alloc").is_some()||data.get("alloc").is_some()){return None;}
    Some(connect_hub_domain::DashboardXrayMetrics{sampled_at:crate::now(),alloc:n("Alloc")?,sys:n("Sys")?,live_objects:n("LiveObjects")?,num_gc:n("NumGC")?,pause_total_ns:n("PauseTotalNs")?,goroutines:n("NumGoroutine")?,uptime:n("Uptime")?})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    #[serde(default)]
    stat: Vec<Counter>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Counter {
    name: String,
    #[serde(default)]
    value: u64,
}

fn parse(identities: &BTreeMap<String, XrayClientUsage>, output: &[u8]) -> Option<Vec<XrayClientUsage>> {
    let response: Response = serde_json::from_slice(output).ok()?;
    let mut rows = identities.clone();
    if response.stat.len() > rows.len() * 2 { return None; }
    for counter in response.stat {
        let mut parts = counter.name.split(">>>");
        if parts.next()? != "user" { return None; }
        let row = rows.get_mut(parts.next()?)?;
        if parts.next()? != "traffic" { return None; }
        let value = match parts.next()? {
            "uplink" => &mut row.uplink_bytes,
            "downlink" => &mut row.downlink_bytes,
            _ => return None,
        };
        if parts.next().is_some() || value.replace(counter.value).is_some() { return None; }
    }
    let mut result: Vec<_> = rows.into_values().collect();
    result.sort_by(|a,b| (&a.connection_id, &a.client_id).cmp(&(&b.connection_id, &b.client_id)));
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn exact_record_mapping_uses_a_private_opaque_label() {
        use connect_hub_domain::{ClientDraft, ConnectionDraft};
        let credential = "93640058-3f65-43d9-820f-668c361d3055";
        let record = Connection {
            id:"private-record".into(), created_at:0, updated_at:0,
            config:ConnectionDraft {name:"name not sent".into(), protocol:Protocol::Vless,
                listen:"127.0.0.1".parse().unwrap(), port:12345, enabled:true, settings:json!({})},
        };
        let client = Client {
            id:"private-client".into(), connection_id:record.id.clone(), created_at:0, updated_at:0,
            config:ClientDraft{name:"client name not sent".into(), enabled:true, quota_bytes:None,
                expires_at:None, credentials:json!({"id":credential})},
        };
        let records = vec![(record,vec![client])];
        let mut candidate = super::super::render_local(&records, 0).unwrap();
        let mut bad = candidate.clone();
        bad["inbounds"][0]["settings"]["users"][0]["id"] = json!("wrong");
        assert!(Reader::prepare(Path::new("/bin/true"), &mut bad, &records, 0).is_err());
        let reader = Reader::prepare(Path::new("/bin/true"), &mut candidate, &records, 0).unwrap();
        let label = candidate["inbounds"][0]["settings"]["users"][0]["email"].as_str().unwrap();
        assert_eq!(label.len(),32);
        assert!(label.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(label,credential);
        assert_eq!(reader.identities[label].client_id,"private-client");
        assert_eq!(candidate["api"]["services"],json!(["StatsService"]));
        assert_eq!(candidate["api"]["listen"].as_str().unwrap(),reader.directory.path().join("stats.sock").to_str().unwrap());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(reader.directory.path()).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn overview_online_and_system_counters_are_mapped_without_addresses(){
        let rows=BTreeMap::from([("opaque".into(),XrayClientUsage{connection_id:"r".into(),client_id:"c".into(),connection_name:"R".into(),client_name:"C".into(),uplink_bytes:None,downlink_bytes:None})]);
        assert_eq!(parse_online(&rows,br#"{"users":["user>>>opaque>>>online"]}"#),Some(vec!["c".into()]));
        assert!(parse_online(&rows,br#"{"users":["unknown"]}"#).is_none());
        let metrics=parse_system(br#"{"Alloc":123,"Sys":456,"LiveObjects":10,"NumGC":3,"PauseTotalNs":4,"NumGoroutine":5,"Uptime":6}"#).unwrap();
        assert_eq!((metrics.alloc,metrics.sys,metrics.live_objects,metrics.num_gc,metrics.uptime),(123,456,10,3,6));
    }
    #[test]
    fn only_known_nonnegative_unique_byte_counters_are_accepted() {
        let rows = BTreeMap::from([("opaque".into(), XrayClientUsage{
            connection_id:"r".into(), client_id:"c".into(), connection_name:"R".into(), client_name:"C".into(),
            uplink_bytes:None, downlink_bytes:None,
        })]);
        let empty = parse(&rows, br#"{}"#).unwrap();
        assert_eq!(empty[0].uplink_bytes, None);
        let real = parse(&rows, br#"{"stat":[{"name":"user>>>opaque>>>traffic>>>uplink","value":17},{"name":"user>>>opaque>>>traffic>>>downlink"}]}"#).unwrap();
        assert_eq!((real[0].uplink_bytes,real[0].downlink_bytes), (Some(17),Some(0)));
        for bad in [
            br#"{"stat":[{"name":"user>>>extra>>>traffic>>>uplink","value":1}]}"#.as_slice(),
            br#"{"stat":[{"name":"user>>>opaque>>>traffic>>>uplink","value":-1}]}"#,
            br#"{"stat":[{"name":"user>>>opaque>>>traffic>>>uplink"},{"name":"user>>>opaque>>>traffic>>>uplink"}]}"#,
            br#"{"stat":[{"name":"user>>>opaque>>>online","value":1}]}"#,
        ] { assert!(parse(&rows, bad).is_none()); }
    }
}
