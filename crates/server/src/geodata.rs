//! Inspect only the two checksum-pinned assets adjacent to the managed engine.
//! Parse just the bounded country/category identifiers in the checksum-pinned release
//! content; arbitrary files, external paths and unverified data are not used.
use connect_hub_domain::{GeoDataAsset, XrayNetworkPolicy, XrayRouteKind};
use sha2::{Digest,Sha256};
use std::{io::Read,path::Path};

const ASSETS:[(&str,&str);2]=[
    ("geoip.dat","283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4"),
    ("geosite.dat","daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7"),
];
const LIMIT:u64=32*1024*1024;
pub(crate) fn tag(value:&str)->bool{
    !value.is_empty()&&value.len()<=80&&value.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'!'))
}
fn varint(bytes:&mut &[u8])->Option<u64>{
    let mut value=0u64;
    for shift in (0..=63).step_by(7){
        let first=*bytes.first()?;*bytes=&bytes[1..];
        if shift==63&&first>1{return None;}
        value|=u64::from(first&127)<<shift;
        if first<128{return Some(value);}
    }
    None
}
fn message<'a>(bytes:&mut &'a [u8])->Option<&'a [u8]>{
    if varint(bytes)?!=10{return None;}
    let len=usize::try_from(varint(bytes)?).ok()?;
    let (value,rest)=bytes.split_at_checked(len)?;
    *bytes=rest;Some(value)
}
fn tags(mut bytes:&[u8])->Option<Vec<String>>{
    let mut result=Vec::new();let mut count=0usize;
    while !bytes.is_empty(){
        count+=1;if count>4096{return None;}
        let mut entry=message(&mut bytes)?;
        let value=std::str::from_utf8(message(&mut entry)?).ok()?;
        // Do not expose attribute syntax as an ordinary list selector.
        if tag(value){result.push(value.to_ascii_uppercase());}
    }
    result.sort();result.dedup();(!result.is_empty()).then_some(result)
}
#[cfg(target_os="linux")]
fn manifest_fields(binary:&Path)->Option<Vec<String>>{
    use std::os::unix::fs::MetadataExt;
    let parent=binary.parent()?;
    if binary!=Path::new(crate::published_update::BINARY)&&crate::published_update::candidate(binary).is_err(){return None;}
    if binary.canonicalize().ok().as_deref()!=Some(binary){return None;}
    let manifest=parent.join("core-xray.assets");
    let m=std::fs::symlink_metadata(&manifest).ok()?;
    if !m.is_file()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o644||m.len()>512{return None;}
    let m=std::fs::symlink_metadata(parent).ok()?;
    if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return None;}
    let raw=std::fs::read_to_string(manifest).ok()?;
    let fields:Vec<_>=raw.split_whitespace().collect();
    if !matches!(fields.len(),4|8)||!tag(fields[0]){return None;}
    let mut f=std::fs::File::open(binary).ok()?;
    if f.metadata().ok()?.len()>100*1024*1024{return None;}
    let mut hash=Sha256::new();
    std::io::copy(&mut f,&mut hash).ok()?;
    if hex::encode(hash.finalize())!=fields[1]{return None;}
    Some(fields.into_iter().map(str::to_owned).collect())
}
#[cfg(not(target_os="linux"))]
fn manifest_fields(_: &Path)->Option<Vec<String>>{None}
pub(crate) fn managed_manifest(binary:&Path)->Option<(String,String,String)>{
    let f=manifest_fields(binary)?;Some((f[0].clone(),f[2].clone(),f[3].clone()))
}
pub(crate) fn asset_source(binary:&Path,name:&str)->Option<(String,String,String)>{
    let f=manifest_fields(binary)?;
    if f.len()!=8{return None;}
    let (digest,release,archive)=if name=="geoip.dat"{(&f[2],&f[4],&f[5])}else if name=="geosite.dat"{(&f[3],&f[6],&f[7])}else{return None;};
    let sha=|v:&str|v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'));
    (sha(digest)&&sha(archive)&&tag(release)&&release.as_bytes().iter().any(u8::is_ascii_digit)).then(||(digest.clone(),release.clone(),archive.clone()))
}
fn asset(binary:Option<&Path>,name:&str,digest:&str)->GeoDataAsset{
    let mut report=GeoDataAsset{name:name.into(),size_bytes:None,sha256:None,verified:false,tags:vec![]};
    let Some(path)=binary.and_then(|p|p.canonicalize().ok()).and_then(|p|p.parent().map(|d|d.join(name))) else{return report;};
    let Ok(meta)=std::fs::symlink_metadata(&path) else{return report;};
    if !meta.is_file()||meta.len()>LIMIT{return report;}
    let Ok(file)=std::fs::File::open(&path) else{return report;};
    let mut bytes=Vec::new();
    if file.take(LIMIT+1).read_to_end(&mut bytes).is_err()||bytes.len() as u64>LIMIT{return report;}
    report.size_bytes=Some(bytes.len() as u64);
    let actual=hex::encode(Sha256::digest(&bytes));
    report.sha256=Some(actual.clone());
    if actual==digest || binary.and_then(managed_manifest).is_some_and(|(_,ip,site)|actual==if name=="geoip.dat"{ip}else{site}) {
        if let Some(tags)=tags(&bytes){report.tags=tags;report.verified=true;}
    }
    report
}
pub fn inventory(binary:Option<&Path>)->Vec<GeoDataAsset>{
    ASSETS.iter().map(|(name,digest)|asset(binary,name,digest)).collect()
}
pub fn validate_rules(binary:&Path,policy:&XrayNetworkPolicy)->Result<(), &'static str>{
    for (kind,(name,digest)) in [(XrayRouteKind::GeoIp,ASSETS[0]),(XrayRouteKind::GeoSite,ASSETS[1])]{
        let rules:Vec<_>=policy.rules.iter().filter(|r|r.kind==kind).collect();
        if rules.is_empty(){continue;}
        let record=asset(Some(binary),name,digest);
        if !record.verified{return Err("required GeoData file is missing or not checksum verified");}
        if rules.iter().any(|r|record.tags.binary_search(&r.value.to_ascii_uppercase()).is_err()){
            return Err("unknown GeoData list identifier");
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn bounded_entries(){
        assert_eq!(tags(&[10,5,10,3,b'A',b'D',b'S']),Some(vec!["ADS".into()]));
        assert!(tags(&[10,17,10,3,b'A',b'D',b'S']).is_none());
        assert!(tags(&[10,255,255,255,255,255,255,255,255,255,3]).is_none());
    }
}
