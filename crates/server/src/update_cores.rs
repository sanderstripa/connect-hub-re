// Fixed upstream sources and asset names; never accept a download URL from a client.
use super::*;
use serde::Deserialize;

#[derive(Clone,Copy)]
struct Spec { repo:&'static str, binary:&'static str, kind:&'static str, asset:&'static str }
fn spec(core:UpdateCore)->Spec{
    let arm=architecture()=="arm64";
    match core{
        UpdateCore::Xray=>Spec{repo:"XTLS/Xray-core",binary:"xray",kind:"xray",asset:if arm{"Xray-linux-arm64-v8a.zip"}else{"Xray-linux-64.zip"}},
        UpdateCore::Sudoku=>Spec{repo:"SUDOKU-ASCII/sudoku",binary:"sudoku",kind:"sudoku",asset:if arm{"sudoku-linux-arm64.tar.gz"}else{"sudoku-linux-amd64.tar.gz"}},
        UpdateCore::Mtproto=>Spec{repo:"telemt/telemt",binary:"telemt",kind:"mtproto",asset:if arm{"telemt-aarch64-linux-musl.tar.gz"}else{"telemt-x86_64-linux-musl.tar.gz"}},
    }
}
#[derive(Deserialize)]
struct Release { tag_name:String, draft:bool, prerelease:bool, assets:Vec<Asset> }
#[derive(Deserialize)]
struct Asset { name:String, digest:Option<String>, size:u64 }
fn comparison_version(tag:&str)->String{
    let t=tag.trim_start_matches('v');
    for sep in ["-rc","-beta","-alpha","-pre"]{if let Some((a,b))=t.split_once(sep){return format!("{a}~{}{}", &sep[1..],b)}}
    t.to_owned()
}
fn valid_tag(tag:&str)->bool{
    let v=tag.strip_prefix('v').unwrap_or(tag);
    !v.is_empty()&&v.len()<=80&&v.as_bytes()[0].is_ascii_digit()&&v.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'+'))&&v.contains('.')
}
fn select(releases:&[Release],s:Spec,channel:UpdateChannel)->Option<(String,String)>{
    let r=releases.iter().find(|r|!r.draft&&r.prerelease==(channel==UpdateChannel::Preview))?;
    if !valid_tag(&r.tag_name){return None}
    let mut assets=r.assets.iter().filter(|a|a.name==s.asset);
    let a=assets.next()?;
    if assets.next().is_some()||a.size==0||a.size>PACKAGE_MAX{return None}
    let digest=a.digest.as_ref()?.strip_prefix("sha256:")?;
    if digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return None}
    Some((r.tag_name.clone(),digest.into()))
}
fn trusted_binary(s:Spec)->bool{
    let p=Path::new(APP).join(s.binary);
    ["/","/usr","/usr/lib",APP,"/etc","/etc/connect-hub-re"].iter().all(|p|fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==0&&m.mode()&0o022==0))
        &&fs::symlink_metadata(p).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.gid()==0&&m.mode()&0o7777==0o755)
}
fn local_xray(s:Spec)->bool{
    let p="/etc/connect-hub-re/environment";
    s.kind=="xray"&&trusted_binary(s)&&fs::symlink_metadata("/etc/connect-hub-re/primary-xray").is_err_and(|e| e.kind()==std::io::ErrorKind::NotFound)
        &&fs::symlink_metadata(p).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.gid()==0&&m.mode()&0o7777==0o600&&m.len()<16384)
        &&fs::read_to_string(p).is_ok_and(|v|v.lines().filter(|l|*l=="CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray").count()==1&&!v.lines().any(|l|l.starts_with("CONNECT_HUB_XRAY_WORKER=")))
        &&crate::published_update::socket().is_ok()
}
fn managed(s:Spec)->bool{
    if local_xray(s){return true;}
    let p=format!("/etc/connect-hub-re/primary-{}",s.kind);
    let args=if s.kind=="sudoku"{"--allow-sudoku-wildcard"}else{""};
    trusted_binary(s)&&fs::symlink_metadata(&p).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.gid()==0&&m.mode()&0o7777==0o600)
        &&fs::read_to_string(p).is_ok_and(|v|v==format!("ENGINE_BINARY={APP}/{}\nENGINE_ARGS={args}\n",s.binary))
}
fn recorded(s:Spec)->Option<String>{
    let bin=Path::new(APP).join(s.binary);
    if !trusted_binary(s){return None}
    let hash=file_hash(&bin,PACKAGE_MAX).ok()?;

    let p=format!("{STATE}/core-{}.version",s.kind);
    if s.kind=="xray"&&hash==XRAY_SHA&&!Path::new(&p).exists(){return Some(XRAY_RELEASE.into())}
    let m=fs::symlink_metadata(&p).ok()?;
    if !m.is_file()||m.uid()!=0||m.mode()&0o022!=0||m.len()>512{return None}
    let text=fs::read_to_string(p).ok()?;
    let mut fields=text.split_whitespace();let version=fields.next()?;let digest=fields.next()?;
    (valid_tag(version)&&digest==hash).then(||version.into())
}
async fn detected(s:Spec)->Option<String>{
    if let Some(v)=recorded(s){return Some(v)}
    if !managed(s){return None}
    let account=if local_xray(s){"connect-hub-re".to_owned()}else{format!("connect-hub-re-{}",s.kind)};
    let path=format!("{APP}/{}",s.binary);
    let flag=if s.kind=="xray"{"version"}else{"--version"};
    let (code,output)=command("/usr/sbin/runuser",&["-u",&account,"--","/usr/bin/env","-i","PATH=/usr/bin:/bin",&path,flag],4096,10).await.ok()?;
    if code!=0{return None}
    output.lines().next()?.split_whitespace().map(|s|s.trim_matches(|c:char|matches!(c,'('|')'|','|':'))).find(|v|valid_tag(v)).map(str::to_owned)
}
async fn discover(core:UpdateCore)->Vec<CoreReleaseStatus>{
    let s=spec(core);
    let installed=detected(s).await;
    let url=format!("https://api.github.com/repos/{}/releases?per_page=30",s.repo);
    let releases=command("/usr/bin/curl",&["--fail","--silent","--show-error","--proto","=https","--max-time","25","--max-filesize","4194304","-H","Accept: application/vnd.github+json","-H","User-Agent: Connect-Hub-RE",&url],LIMIT,30).await.ok()
        .filter(|(c,_)|*c==0).and_then(|(_,v)|serde_json::from_str::<Vec<Release>>(&v).ok());
    let mut rows=Vec::new();
    for channel in [UpdateChannel::Stable,UpdateChannel::Preview]{
        let mut row=CoreReleaseStatus{core,channel,installed:installed.clone(),available:None,sha256:None,state:"unknown".into()};
        if let Some(releases)=&releases{
            if let Some((tag,digest))=select(releases,s,channel){
                row.available=Some(tag.clone());row.sha256=Some(digest);
                row.state=if !managed(s){"unmanaged"}else if installed.as_ref().is_some_and(|v|v.trim_start_matches('v')==tag.trim_start_matches('v')){"current"}
                else if let Some(v)=&installed{
                    let (code,_)=command("/usr/bin/dpkg",&["--compare-versions",&comparison_version(v),"lt",&comparison_version(&tag)],128,5).await.unwrap_or((-1,String::new()));
                    if code==0{"available"}else if code==1{"installed_newer"}else{"unknown"}
                }else{"unverified_installed"}.into();
            }else if !releases.iter().any(|r|!r.draft&&r.prerelease==(channel==UpdateChannel::Preview)){row.state="no_candidate".into();}
        }
        rows.push(row);
    }
    rows
}
pub(super) async fn discover_all()->Vec<CoreReleaseStatus>{
    let (mut a,b,c)=tokio::join!(discover(UpdateCore::Xray),discover(UpdateCore::Sudoku),discover(UpdateCore::Mtproto));a.extend(b);a.extend(c);a
}
pub(super) async fn install(approved:&CoreReleaseStatus)->anyhow::Result<()>{
    let fresh=discover(approved.core).await.into_iter().find(|r|r.channel==approved.channel).unwrap();
    anyhow::ensure!(&fresh==approved&&fresh.state=="available","core release changed or is not managed; check again");
    let s=spec(approved.core);
    let tag=fresh.available.as_ref().unwrap();
    let digest=fresh.sha256.as_ref().unwrap();
    let dir=tempfile::tempdir_in(STATE)?;
    let archive=dir.path().join(s.asset);
    file_download(&format!("https://github.com/{}/releases/download/{tag}/{}",s.repo,s.asset),&archive,PACKAGE_MAX).await?;
    anyhow::ensure!(file_hash(&archive,PACKAGE_MAX)?==*digest,"core archive checksum mismatch");
    let script=format!("{APP}/update-core.sh");
    anyhow::ensure!(fs::symlink_metadata(&script).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.mode()&0o6022==0),"untrusted core update helper");
    let expected=file_hash(&Path::new(APP).join(s.binary),PACKAGE_MAX)?;
    let status=Command::new("/usr/bin/bash").args([&script,s.kind,archive.to_str().unwrap(),digest,tag,&expected])
        .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
        .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
    anyhow::ensure!(status.success()&&recorded(s).as_deref()==Some(tag),"core update failed or could not be verified; inspect local maintenance state");
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn release_selection_is_exact_and_digest_required(){
        let s=spec(UpdateCore::Xray);
        let mk=|tag:&str,pre:bool,digest:Option<String>|Release{tag_name:tag.into(),draft:false,prerelease:pre,assets:vec![Asset{name:s.asset.into(),size:123,digest}]};
        let h=format!("sha256:{}","a".repeat(64));
        let releases=[mk("v2.0.0-rc.1",true,Some(h.clone())),mk("v1.0.0",false,Some(h.clone()))];
        assert_eq!(select(&releases,s,UpdateChannel::Stable).unwrap().0,"v1.0.0");
        assert_eq!(select(&releases,s,UpdateChannel::Preview).unwrap().0,"v2.0.0-rc.1");
        assert!(select(&[mk("v1.0.0",false,None)],s,UpdateChannel::Stable).is_none());
        assert!(select(&[mk("v1.0.0/evil",false,Some(h))],s,UpdateChannel::Stable).is_none());
    }
}
