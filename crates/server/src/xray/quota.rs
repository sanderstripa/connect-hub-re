//! Durable sampled VLESS/XHTTP accounting. A sampled cap can overshoot between
//! observations; it is not a byte-exact policing or billing mechanism.
use connect_hub_domain::{Client,Connection,Protocol,XrayUsage};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,io::{Read,Write},path::{Path,PathBuf}};

type Rows=Vec<(Connection,Vec<Client>)>;
pub(crate) type Limits=BTreeMap<String,u64>;
const MAX_ROWS:usize=65_536;
const MAX_FILE:u64=24*1024*1024;
#[derive(Clone,Default,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Counter { generation:String,total:[u64;2],last:[u64;2] }
#[derive(Clone,Default,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct State { clients:BTreeMap<String,Counter> }
pub(crate) struct Ledger {path:PathBuf,state:State}
impl Ledger {
    pub(crate) fn open(path:PathBuf)->Result<Self,String>{
        let parent=path.parent().ok_or("invalid quota state path")?;
        let meta=std::fs::symlink_metadata(parent).map_err(|_|"quota state directory unavailable")?;
        if !meta.is_dir(){return Err("invalid quota state directory".into());}
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;if meta.mode()&0o777!=0o700{return Err("quota directory is not private".into());}}
        let state=match std::fs::symlink_metadata(&path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>State::default(),
            Err(_)=>return Err("cannot inspect Xray quota state".into()),
            Ok(m)=>{
                if !m.is_file()||m.len()>MAX_FILE{return Err("invalid Xray quota state".into());}
                #[cfg(unix)] {use std::os::unix::fs::MetadataExt;if m.mode()&0o777!=0o600||m.uid()!=meta.uid(){return Err("untrusted Xray quota state".into());}}
                let mut bytes=Vec::new();std::fs::File::open(&path).and_then(|f|f.take(MAX_FILE+1).read_to_end(&mut bytes)).map_err(|_|"cannot read Xray quota state")?;
                if bytes.len() as u64>MAX_FILE{return Err("oversized Xray quota state".into());}
                serde_json::from_slice(&bytes).map_err(|_|"invalid Xray quota state JSON")?
            }
        };
        if state.clients.len()>MAX_ROWS||state.clients.iter().any(|(id,c)|uuid::Uuid::parse_str(id).is_err()||uuid::Uuid::parse_str(&c.generation).is_err()||c.last.iter().zip(c.total).any(|(a,b)|*a>b)){return Err("invalid Xray quota counters".into());}
        Ok(Self{path,state})
    }
    fn save(path:&Path,state:&State)->Result<(),String>{
        let parent=path.parent().ok_or("invalid quota state path")?;
        let bytes=serde_json::to_vec(state).map_err(|_|"cannot encode Xray quota state")?;
        if bytes.len() as u64>MAX_FILE{return Err("Xray quota state capacity reached".into());}
        let mut f=tempfile::NamedTempFile::new_in(parent).map_err(|_|"cannot create Xray quota checkpoint")?;
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;f.as_file().set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|_|"cannot protect quota state")?;}
        f.write_all(&bytes).and_then(|_|f.as_file().sync_all()).map_err(|_|"cannot write quota checkpoint")?;
        f.persist(path).map_err(|_|"cannot commit quota state")?;
        std::fs::File::open(parent).and_then(|f|f.sync_all()).map_err(|_|"cannot sync quota state directory".to_owned())
    }
    pub(crate) fn observe(&mut self,sample:&XrayUsage)->Result<(),String>{
        if uuid::Uuid::parse_str(&sample.generation).is_err()||sample.clients.len()>4096{return Err("invalid Xray quota sample".into());}
        let mut next=self.state.clone();let mut changed=false;
        let mut seen=std::collections::BTreeSet::new();
        for c in &sample.clients{
            if uuid::Uuid::parse_str(&c.client_id).is_err()||!seen.insert(&c.client_id){return Err("invalid Xray quota client".into());}
            if c.uplink_bytes.is_none()&&c.downlink_bytes.is_none(){continue;}
            let item=next.clients.entry(c.client_id.clone()).or_default();
            if item.generation!=sample.generation{item.generation=sample.generation.clone();item.last=[0,0];changed=true;}
            for (i,n) in [c.uplink_bytes,c.downlink_bytes].into_iter().enumerate(){if let Some(n)=n{
                let delta=n.checked_sub(item.last[i]).ok_or("Xray quota counter decreased")?;
                item.total[i]=item.total[i].saturating_add(delta);item.last[i]=n;changed|=delta!=0;
            }}
        }
        if next.clients.len()>MAX_ROWS{return Err("Xray quota state capacity reached".into());}
        if changed{Self::save(&self.path,&next)?;self.state=next;}
        Ok(())
    }
    pub(crate) fn used(&self,id:&str)->u64{self.state.clients.get(id).map_or(0,|c|c.total[0].saturating_add(c.total[1]))}
    pub(crate) fn filter(&self,rows:&[(Connection,Vec<Client>)])->Result<(Rows,Limits),String>{
        let mut result=Vec::new();let mut limits=Limits::new();
        for (record,clients) in rows{
            let permitted=record.config.protocol==Protocol::Vless&&serde_json::from_value::<super::Settings>(record.config.settings.clone()).is_ok_and(|s|s.secure_xhttp());
            let mut retained=Vec::new();
            for client in clients{
                let mut client=client.clone();
                if let Some(cap)=client.config.quota_bytes.filter(|v|*v!=0){
                    if !permitted||cap<0||uuid::Uuid::parse_str(&client.id).is_err(){return Err("quota requires VLESS/XHTTP TLS or REALITY on the dedicated worker".into());}
                    if self.used(&client.id)>=cap as u64{continue;}
                    if record.config.enabled&&client.config.enabled&&client.config.expires_at.is_none_or(|t|t>crate::now()){limits.insert(client.id.clone(),cap as u64);}
                    client.config.quota_bytes=None;
                }
                retained.push(client);
            }
            if !clients.is_empty()&&retained.is_empty(){continue;}
            result.push((record.clone(),retained));
        }
        Ok((result,limits))
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn checkpoints_deltas_and_restart(){
        let dir=tempfile::tempdir().unwrap();#[cfg(unix)] {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(dir.path(),std::fs::Permissions::from_mode(0o700)).unwrap();}let path=dir.path().join("quota.json");
        let id=uuid::Uuid::new_v4().to_string();let mut sample=XrayUsage{generation:uuid::Uuid::new_v4().to_string(),started_at:1,sampled_at:2,clients:vec![connect_hub_domain::XrayClientUsage{connection_id:"fixture".into(),client_id:id.clone(),connection_name:"fixture".into(),client_name:"test".into(),uplink_bytes:Some(40),downlink_bytes:Some(60)}]};
        let mut ledger=Ledger::open(path.clone()).unwrap();ledger.observe(&sample).unwrap();ledger.observe(&sample).unwrap();assert_eq!(ledger.used(&id),100);
        sample.clients[0].uplink_bytes=Some(50);sample.clients[0].downlink_bytes=None;ledger.observe(&sample).unwrap();assert_eq!(ledger.used(&id),110);
        drop(ledger);let mut ledger=Ledger::open(path).unwrap();sample.generation=uuid::Uuid::new_v4().to_string();sample.clients[0].uplink_bytes=Some(12);ledger.observe(&sample).unwrap();assert_eq!(ledger.used(&id),122);
        sample.clients[0].uplink_bytes=Some(11);assert!(ledger.observe(&sample).is_err());assert_eq!(ledger.used(&id),122);
    }
}
