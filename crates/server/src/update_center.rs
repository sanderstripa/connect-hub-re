//! Fixed-source, locally authorized Debian update coordinator.
//! The HTTP process never runs APT, downloads an installable or executes as root.
use connect_hub_domain::{PanelReleaseStatus,UpdateCenterState,UpdateRequest};

fn empty()->UpdateCenterState{
    UpdateCenterState{control_available:false,checked_at:None,generation:None,
        release:PanelReleaseStatus{installed:None,available:None,state:"not_checked".into(),sha256:None},
        apt:None,apt_refreshed:false,geo_files:Vec::new(),cores:Vec::new(),os:None,kernel:None,architecture:None,reboot_required:false,operation:None}
}
pub fn state()->UpdateCenterState{
    #[cfg(target_os="linux")]
    {let mut s=linux::read_state().unwrap_or_else(|_|empty());
        s.control_available=linux::socket_info().is_ok();
        if !s.checked_at.is_some_and(|t|(0..=600).contains(&crate::now().saturating_sub(t))){s.generation=None;}
        s}
    #[cfg(not(target_os="linux"))]
    {empty()}
}

pub async fn request(change:UpdateRequest)->anyhow::Result<()>{
    #[cfg(target_os="linux")]
    {linux::request(change).await}
    #[cfg(not(target_os="linux"))]
    {let _=change;anyhow::bail!("managed Debian updater is unavailable")}
}
#[cfg(target_os="linux")]
pub async fn serve()->anyhow::Result<()>{linux::serve().await}

#[cfg(target_os="linux")]
mod linux{
    use super::*;
    use connect_hub_domain::{GeoFileUpdateStatus,UpdateOperation,CoreReleaseStatus,UpdateCore,UpdateChannel};
    mod cores { include!("update_cores.rs"); }
    use sha2::{Digest,Sha256};
    use std::{fs,io::{Read,Write},os::unix::fs::{FileTypeExt,MetadataExt,PermissionsExt},path::{Path,PathBuf},process::Stdio,time::Duration};
    use tokio::{io::AsyncReadExt,net::{UnixStream,UnixListener},process::Command,time::timeout};
    const RUNTIME:&str="/run/connect-hub-re-updates";
    const SOCKET:&str="/run/connect-hub-re-updates/control.sock";
    const STATE:&str="/var/lib/connect-hub-re-updates";
    const RECORD:&str="/var/lib/connect-hub-re-updates/state.json";
    const ROOT:&str="https://github.com/sanderstripa/connect-hub-re/releases/";
    fn architecture()->&'static str{if cfg!(target_arch="aarch64"){"arm64"}else{"amd64"}}
    fn asset()->&'static str{if cfg!(target_arch="aarch64"){"connect-hub-re_arm64.deb"}else{"connect-hub-re_amd64.deb"}}
    const SCRIPT:&str="/usr/lib/connect-hub-re/update.sh";
    const LIMIT:u64=4*1024*1024;
    const PACKAGE_MAX:u64=100*1024*1024;
    const APP:&str="/usr/lib/connect-hub-re";
    const XRAY_RELEASE:&str="26.11.9";
    const XRAY_SHA:&str="e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d";
    const ZIP_SHA:&str="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82";
    const GEO:[(&str,&str);2]=[
        ("geoip.dat","283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4"),
        ("geosite.dat","daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7")
    ];

    pub(crate) fn supported_os(release:&str)->bool{
        let field=|key:&str|release.lines().find_map(|l|l.strip_prefix(key)).map(|v|v.trim_matches('"'));
        matches!((field("ID="),field("VERSION_ID=")),(Some("debian"),Some("13"))|(Some("ubuntu"),Some("22.04"|"24.04"|"26.04")))
    }
    fn stable_tag(value:&str)->Option<&str>{
        let version=value.strip_prefix('v')?;
        let parts=version.split('.').collect::<Vec<_>>();
        (parts.len()==3 && parts.iter().all(|s|!s.is_empty() && s.len()<=9 && s.bytes().all(|b|b.is_ascii_digit()) &&
            (s.len()==1||!s.starts_with('0')))).then_some(version)
    }
    fn release_redirect(response:&str)->Option<String>{
        let (status,url)=response.trim().split_once('\t')?;
        if !matches!(status,"301"|"302"|"303"|"307"|"308"){return None;}
        let path=url.strip_prefix(ROOT)?.strip_prefix("download/")?.strip_suffix("/SHA256SUMS")?;
        stable_tag(path)?;
        Some(path.into())
    }
    fn manifest_digest(text:&str)->Option<String>{
        let mut matches=text.lines().filter_map(|line|{
            let (digest,name)=line.split_once("  ")?;
            (name==asset()).then_some(digest)
        });
        let digest=matches.next()?;
        (matches.next().is_none() && digest.len()==64 && digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
            .then(||digest.to_owned())
    }
    fn private_dir(path:&str,gid:u32)->anyhow::Result<()>{
        let m=fs::symlink_metadata(path)?;
        anyhow::ensure!(m.is_dir() && m.uid()==0 && m.gid()==gid && m.mode()&0o777==0o750 &&
            Path::new(path).canonicalize()?.as_path()==Path::new(path),"updater directory is not the fixed root-owned private directory");
        Ok(())
    }
    pub(super) fn socket_info()->anyhow::Result<crate::local_worker::Account>{
        let panel=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        private_dir(RUNTIME,panel.gid)?;
        let m=fs::symlink_metadata(SOCKET)?;
        anyhow::ensure!(m.file_type().is_socket() && m.uid()==0 && m.gid()==panel.gid && m.mode()&0o777==0o660,
            "updater socket is not root-owned and private");
        Ok(panel)
    }
    pub(super) fn read_state()->anyhow::Result<UpdateCenterState>{
        let panel=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        private_dir(STATE,panel.gid)?;
        let m=fs::symlink_metadata(RECORD)?;
        anyhow::ensure!(m.is_file()&&m.uid()==0&&m.gid()==panel.gid&&m.mode()&0o777==0o640&&m.len()<=LIMIT,"invalid updater snapshot");
        let fd=rustix::fs::open(RECORD,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW,rustix::fs::Mode::empty())?;
        let mut data=Vec::new();fs::File::from(fd).take(LIMIT+1).read_to_end(&mut data)?;
        anyhow::ensure!(data.len() as u64<=LIMIT,"updater snapshot exceeds bound");
        Ok(serde_json::from_slice(&data)?)
    }
    fn store(state:&UpdateCenterState)->anyhow::Result<()>{
        let panel=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        private_dir(STATE,panel.gid)?;
        let bytes=serde_json::to_vec(state)?;
        anyhow::ensure!(bytes.len() as u64<=LIMIT,"updater snapshot exceeds bound");
        let mut file=tempfile::NamedTempFile::new_in(STATE)?;
        file.write_all(&bytes)?;
        file.as_file().set_permissions(fs::Permissions::from_mode(0o640))?;
        file.as_file().sync_all()?;
        file.persist(RECORD)?;
        Ok(())
    }
    async fn command(exe:&str,args:&[&str],max:u64,seconds:u64)->anyhow::Result<(i32,String)>{
        timeout(Duration::from_secs(seconds),async{
            let mut child=Command::new(exe).args(args).env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL","C").env("HOME","/root").stdin(Stdio::null()).stderr(Stdio::null())
                .stdout(Stdio::piped()).kill_on_drop(true).spawn()?;
            let mut bytes=Vec::new();
            child.stdout.take().ok_or_else(||anyhow::anyhow!("missing command output"))?.take(max+1).read_to_end(&mut bytes).await?;
            anyhow::ensure!(bytes.len() as u64<=max,"command output exceeds bound");
            let status=child.wait().await?;
            Ok::<_,anyhow::Error>((status.code().unwrap_or(-1),String::from_utf8(bytes)?))
        }).await?
    }
    async fn installed()->anyhow::Result<String>{
        let (status,text)=command("/usr/bin/dpkg-query",&["-W","-f=${db:Status-Status} ${Version}","connect-hub-re"],1024,5).await?;
        anyhow::ensure!(status==0,"managed panel package is not installed");
        let version=text.strip_prefix("installed ").ok_or_else(||anyhow::anyhow!("panel package is not installed"))?;
        anyhow::ensure!(!version.is_empty()&&version.len()<=160&&version.as_bytes()[0].is_ascii_digit()&&
            version.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'+'|b'-'|b'~'|b':')),"invalid installed version");
        Ok(version.into())
    }
    async fn discover()->PanelReleaseStatus{
        let installed=installed().await.ok();
        let mut out=PanelReleaseStatus{installed:installed.clone(),available:None,state:"unknown".into(),sha256:None};
        let Some(current)=installed else{return out;};
        let result=async{
            // The public stable-release redirect avoids GitHub's authenticated
            // API quota. Accept ONLY this repository's stable tag and manifest.
            let latest=format!("{ROOT}latest/download/SHA256SUMS");
            let (code,redirect)=command("/usr/bin/curl",&["--silent","--show-error","--head",
                "--proto","=https","--max-time","20","--output","/dev/null","--write-out","%{http_code}\t%{redirect_url}",&latest],8192,25).await?;
            anyhow::ensure!(code==0,"release redirect unavailable");
            let tag=release_redirect(&redirect).ok_or_else(||anyhow::anyhow!("no supported stable release redirect"))?;
            let version=stable_tag(&tag).unwrap().to_owned();
            let url=format!("{ROOT}download/{tag}/SHA256SUMS");
            let (code,manifest)=command("/usr/bin/curl",&["--fail","--silent","--show-error","--location",
                "--proto","=https","--proto-redir","=https","--max-redirs","4","--max-time","30","--max-filesize","65536",&url],65536,35).await?;
            anyhow::ensure!(code==0,"release checksum manifest unavailable");
            let digest=manifest_digest(&manifest).ok_or_else(||anyhow::anyhow!("stable package digest is unavailable"))?;
            let (cmp,_)=command("/usr/bin/dpkg",&["--compare-versions",&current,"lt",&version],128,5).await?;
            anyhow::ensure!(matches!(cmp,0|1),"could not compare installed and published versions");
            let state=if cmp==0{"available"}else{
                let (eq,_)=command("/usr/bin/dpkg",&["--compare-versions",&current,"eq",&version],128,5).await?;
                anyhow::ensure!(matches!(eq,0|1),"could not compare installed and published versions");
                if eq==0{"current"}else{"installed_newer"}
            };
            Ok::<_,anyhow::Error>((version,digest,state))
        }.await;
        if let Ok((version,digest,state))=result{
            out.available=Some(version);out.sha256=Some(digest);out.state=state.into();
        }
        out
    }
    async fn file_download(url:&str,dest:&Path,max:u64)->anyhow::Result<()>{
        let size=max.to_string();let path=dest.to_str().ok_or_else(||anyhow::anyhow!("invalid private path"))?;
        let (code,_)=command("/usr/bin/curl",&["--fail","--silent","--show-error","--location","--proto","=https",
            "--proto-redir","=https","--max-redirs","4","--max-time","180","--max-filesize",&size,"--output",path,url],8192,185).await?;
        anyhow::ensure!(code==0,"verified package download did not complete");
        Ok(())
    }
    fn file_hash(path:&Path,max:u64)->anyhow::Result<String>{
        let metadata=fs::symlink_metadata(path)?;
        anyhow::ensure!(metadata.is_file()&&metadata.len()>0&&metadata.len()<=max,"invalid package or asset size");
        let mut f=fs::File::open(path)?.take(max+1);
        let mut hash=Sha256::new();let mut count=0u64;let mut block=[0;65536];
        loop{let n=f.read(&mut block)?;if n==0{break;}hash.update(&block[..n]);count+=n as u64;}
        anyhow::ensure!(count==metadata.len()&&count<=max,"package bytes changed");
        Ok(hex::encode(hash.finalize()))
    }
    async fn install_panel(approved:&PanelReleaseStatus)->anyhow::Result<()>{
        let fresh=discover().await;
        anyhow::ensure!(fresh==*approved&&fresh.state=="available","published release changed; check again");
        let version=fresh.available.as_ref().unwrap();
        let digest=fresh.sha256.as_ref().unwrap();
        let dir=tempfile::tempdir_in(STATE)?;
        let package=dir.path().join(asset());
        let url=format!("{ROOT}download/v{version}/{}",asset());
        file_download(&url,&package,PACKAGE_MAX).await?;
        anyhow::ensure!(file_hash(&package,PACKAGE_MAX)?==*digest,"release package checksum mismatch");
        let path=package.to_str().unwrap();
        for (field,expected) in [("Package","connect-hub-re"),("Architecture",architecture()),("Version",version.as_str())]{
            let (code,value)=command("/usr/bin/dpkg-deb",&["-f",path,field],1024,10).await?;
            anyhow::ensure!(code==0&&value.trim()==expected,"release package metadata mismatch");
        }
        // Fixed installed updater: verify old package archive, exact new hash,
        // idle engines, native policies, readiness and rollback on failure.
        let m=fs::symlink_metadata(SCRIPT)?;
        let parents=["/","/usr","/usr/lib",APP].iter().all(|p|fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==0&&m.mode()&0o022==0));
        anyhow::ensure!(parents&&m.is_file()&&m.uid()==0&&m.mode()&0o6022==0&&m.mode()&0o111!=0,"untrusted installed update script");
        let status=Command::new("/usr/bin/bash").args([SCRIPT,"--package",path,"--sha256",digest])
            .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
            .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
        anyhow::ensure!(status.success()&&installed().await?==*version,"panel update was not verified; inspect local maintenance state");
        Ok(())
    }
    fn managed_xray()->bool{
        let app_ok=["/","/usr","/usr/lib",APP].iter().all(|p|fs::symlink_metadata(p).is_ok_and(|m|m.is_dir()&&m.uid()==0&&m.mode()&0o022==0));
        let config=Path::new("/etc/connect-hub-re/environment");
        let binary=Path::new(APP).join("xray");
        let config_ok=fs::symlink_metadata(config).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.mode()&0o022==0&&m.len()<16384) &&
            fs::read_to_string(config).is_ok_and(|v|v.lines().any(|l|l=="CONNECT_HUB_XRAY_BINARY=/usr/lib/connect-hub-re/xray"));
        app_ok&&config_ok&&fs::symlink_metadata(&binary).is_ok_and(|m|m.is_file()&&m.uid()==0&&m.mode()&0o6022==0)&&
            (file_hash(&binary,64*1024*1024).ok().as_deref()==Some(XRAY_SHA)||crate::geodata::managed_manifest(&binary).is_some())
    }
    fn geo_status()->Vec<GeoFileUpdateStatus>{
        let available=managed_xray()&&(Path::new("/usr/bin/unzip").is_file()||Path::new("/usr/bin/python3").is_file());
        GEO.iter().map(|(name,digest)|{
            let path=Path::new(APP).join(name);
            let meta=fs::symlink_metadata(&path);
            let actual=if available&&meta.as_ref().is_ok_and(|m|m.is_file()&&m.uid()==0&&m.mode()&0o022==0){
                file_hash(&path,32*1024*1024).ok()
            }else{None};
            let manifest=crate::geodata::managed_manifest(&Path::new(APP).join("xray"));
            let known=manifest.as_ref().map(|(_,ip,site)|if *name=="geoip.dat"{ip}else{site});
            let source=crate::geodata::asset_source(&Path::new(APP).join("xray"),name);
            let supported=source.as_ref().map_or(*digest,|(sha,_,_)|sha.as_str());
            let release=source.as_ref().map_or(XRAY_RELEASE,|(_,tag,_)|tag.as_str());
            let state=if !available{"unavailable"}else if actual.as_deref().is_some_and(|a|a==*digest||known.is_some_and(|k|k==a)){"verified"}
                else if meta.is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)&&known.is_none_or(|k|k==supported){"missing"}else{"unknown"};
            GeoFileUpdateStatus{name:(*name).into(),installed_sha256:actual,supported_sha256:supported.into(),
                supported_release:release.into(),state:state.into()}
        }).collect()
    }
    fn selected_geo(r:&UpdateRequest)->Option<Vec<&'static str>>{
        match r{UpdateRequest::GeoIp{..}=>Some(vec!["geoip.dat"]),UpdateRequest::GeoSite{..}=>Some(vec!["geosite.dat"]),
            UpdateRequest::GeoAll{..}=>Some(vec!["geoip.dat","geosite.dat"]),_=>None}
    }
    async fn install_geo(r:&UpdateRequest,approved:&[GeoFileUpdateStatus])->anyhow::Result<()>{
        // Only restore/install missing, checksum-pinned assets for the exact
        // locally authorized engine. Never overwrite unknown/custom files,
        // alter routes, change version or stop a live engine.
        use rustix::fs::{open,OFlags,Mode,flock,FlockOperation};
        let lock=open("/run/lock/connect-hub-re-install.lock",OFlags::RDWR|OFlags::CREATE|OFlags::NOFOLLOW|OFlags::CLOEXEC,Mode::RUSR|Mode::WUSR)?;
        let meta=rustix::fs::fstat(&lock)?;
        anyhow::ensure!(rustix::fs::FileType::from_raw_mode(meta.st_mode)==rustix::fs::FileType::RegularFile &&
            meta.st_uid==0 && meta.st_mode&0o077==0,"invalid root installation lock");
        flock(&lock,FlockOperation::NonBlockingLockExclusive)?;
        let current=geo_status();
        anyhow::ensure!(current==approved&&current.iter().filter(|g|selected_geo(r).unwrap().contains(&g.name.as_str())).all(|g|matches!(g.state.as_str(),"missing"|"verified")),"GeoData changed or is not managed; check again");
        let selected=selected_geo(r).unwrap();
        let wanted=current.iter().filter(|g|g.state=="missing"&&selected.contains(&g.name.as_str())).collect::<Vec<_>>();
        anyhow::ensure!(!wanted.is_empty(),"no selected supported missing asset");
        let directory=tempfile::tempdir_in(STATE)?;
        let mut staged=Vec::new();
        for row in wanted{
            let source=crate::geodata::asset_source(&Path::new(APP).join("xray"),&row.name);
            let (tag,zip_digest,asset)=match source{
                Some((sha,tag,digest)) if sha==row.supported_sha256&&tag==row.supported_release=>{
                    (tag,digest,if architecture()=="arm64"{"Xray-linux-arm64-v8a.zip"}else{"Xray-linux-64.zip"})
                },
                _=>(format!("v{XRAY_RELEASE}"),ZIP_SHA.to_owned(),"Xray-linux-64.zip"),
            };
            let archive=directory.path().join(format!("{}.zip",row.name));
            let url=format!("https://github.com/XTLS/Xray-core/releases/download/{tag}/{asset}");
            file_download(&url,&archive,PACKAGE_MAX).await?;
            anyhow::ensure!(file_hash(&archive,PACKAGE_MAX)?==zip_digest,"Xray asset archive checksum mismatch");
            let mut file=tempfile::NamedTempFile::new_in(APP)?;
            let child_out=file.reopen()?;
            let mut command=if Path::new("/usr/bin/unzip").is_file(){
                let mut c=Command::new("/usr/bin/unzip");c.arg("-p").arg(&archive).arg(&row.name);c
            }else{
                let mut c=Command::new("/usr/bin/python3");c.args(["-c", "import sys,zipfile,shutil; a=zipfile.ZipFile(sys.argv[1]); e=[x for x in a.infolist() if x.filename==sys.argv[2]]; assert len(e)==1 and e[0].file_size<=32*1024*1024; shutil.copyfileobj(a.open(e[0]),sys.stdout.buffer)"]).arg(&archive).arg(&row.name);c
            };
            let status=timeout(Duration::from_secs(30),command.env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C").stdin(Stdio::null())
                .stdout(Stdio::from(child_out)).stderr(Stdio::null()).kill_on_drop(true).status()).await??;
            anyhow::ensure!(status.success()&&file_hash(file.path(),32*1024*1024)?==row.supported_sha256,"GeoData asset verification failed");
            file.as_file().set_permissions(fs::Permissions::from_mode(0o644))?;
            file.flush()?;file.as_file().sync_all()?;
            staged.push((row.name.clone(),file));
        }
        anyhow::ensure!(geo_status()==approved,"GeoData state changed during preparation");
        let mut created:Vec<(PathBuf,u64,u64)>=Vec::new();
        for (name,file) in staged{
            let dest=Path::new(APP).join(name);
            let m=file.as_file().metadata()?;
            let result=file.persist_noclobber(&dest);
            if result.is_err(){
                for (p,dev,ino) in created{
                    if fs::symlink_metadata(&p).is_ok_and(|m|m.is_file()&&m.dev()==dev&&m.ino()==ino){let _=fs::remove_file(p);}
                }
                anyhow::bail!("GeoData publication conflict; original files retained");
            }
            created.push((dest,m.dev(),m.ino()));
        }
        let after=geo_status();
        anyhow::ensure!(after.iter().filter(|g|selected.contains(&g.name.as_str())).all(|g|g.state=="verified"),"selected GeoData files not confirmed");
        Ok(())
    }
    async fn os_info(s:&mut UpdateCenterState){
        s.os=fs::read_to_string("/etc/os-release").ok().and_then(|v|v.lines().find_map(|line|
            line.strip_prefix("PRETTY_NAME=").map(|v|v.trim_matches('"').to_owned())));
        s.kernel=command("/usr/bin/uname",&["-r"],1024,3).await.ok().filter(|(c,_)|*c==0).map(|(_,x)|x.trim().to_owned());
        s.architecture=command("/usr/bin/dpkg",&["--print-architecture"],1024,3).await.ok().filter(|(c,_)|*c==0).map(|(_,x)|x.trim().to_owned());
        s.reboot_required=fs::symlink_metadata("/run/reboot-required").is_ok_and(|m|m.is_file()&&m.uid()==0);
    }
    fn action_name(request:&UpdateRequest)->&'static str{
        match request{UpdateRequest::Check{}=>"check",UpdateRequest::Panel{..}=>"panel",UpdateRequest::Core{..}=>"core",
            UpdateRequest::Security{..}=>"security",UpdateRequest::All{..}=>"all",UpdateRequest::GeoIp{..}=>"geo_ip",UpdateRequest::GeoSite{..}=>"geo_site",UpdateRequest::GeoAll{..}=>"geo_all",UpdateRequest::Reboot{..}=>"reboot"}
    }
    fn authorize(s:&UpdateCenterState,r:&UpdateRequest)->anyhow::Result<()>{
        if matches!(r,UpdateRequest::Check{}){return Ok(());}
        let generation=match r{UpdateRequest::Panel{generation}|UpdateRequest::Core{generation,..}|UpdateRequest::Security{generation}|UpdateRequest::All{generation}|UpdateRequest::GeoIp{generation}|UpdateRequest::GeoSite{generation}|UpdateRequest::GeoAll{generation}|UpdateRequest::Reboot{generation}=>generation,_=>unreachable!()};
        anyhow::ensure!(s.generation.as_ref()==Some(generation) && s.checked_at.is_some_and(|t|(0..=600).contains(&crate::now().saturating_sub(t))),
            "check updates again before approving the operation");
        match r {
            UpdateRequest::Panel{..}=>anyhow::ensure!(s.release.state=="available"&&s.release.sha256.is_some(),"no newer verified panel release"),
            UpdateRequest::Core{core,channel,..}=>anyhow::ensure!(s.cores.iter().any(|r|r.core==*core&&r.channel==*channel&&r.state=="available"&&r.sha256.is_some()),"no approved managed core update"),
            UpdateRequest::Security{..}=>anyhow::ensure!(s.apt_refreshed&&s.apt.as_ref().is_some_and(|p|p.upgrades.iter().any(|r|r.security&&r.plan=="direct")),"no eligible checked security updates"),
            UpdateRequest::All{..}=>anyhow::ensure!(s.apt_refreshed&&s.apt.as_ref().is_some_and(|p|p.upgrades.iter().any(|r|matches!(r.plan.as_str(),"direct"|"expanded"))),"no eligible checked system updates"),
            UpdateRequest::GeoIp{..}|UpdateRequest::GeoSite{..}|UpdateRequest::GeoAll{..}=>{
                let selected=selected_geo(r).unwrap();
                anyhow::ensure!(s.geo_files.iter().all(|g|matches!(g.state.as_str(),"verified"|"missing"))&&
                    s.geo_files.iter().any(|g|g.state=="missing"&&selected.contains(&g.name.as_str())),"no selected managed GeoData installation");
            }
            UpdateRequest::Reboot{..}=>anyhow::ensure!(s.reboot_required&&fs::symlink_metadata("/run/reboot-required").is_ok_and(|m|m.is_file()&&m.uid()==0),"no confirmed reboot requirement"),
            _=>(),
        }
        Ok(())
    }
    async fn operation(s:&mut UpdateCenterState,r:UpdateRequest)->anyhow::Result<&'static str>{
        match r{
            UpdateRequest::Check{}=>{
                s.release=discover().await;
                s.cores=cores::discover_all().await;
                match crate::apt_plan::refresh_checked().await{
                    Ok(plan)=>{s.apt=Some(plan);s.apt_refreshed=true;}
                    Err(_)=>{s.apt=Some(crate::apt_plan::plan().await);s.apt_refreshed=false;}
                }
                s.geo_files=geo_status();
                os_info(s).await;
                s.checked_at=Some(crate::now());
                s.generation=Some(uuid::Uuid::new_v4().simple().to_string());
                Ok(if s.apt_refreshed&&s.release.state!="unknown"&&s.cores.iter().all(|r|r.state!="unknown"){"succeeded"}else{"partial"})
            }
            UpdateRequest::Panel{..}=>{let approved=s.release.clone();install_panel(&approved).await?;s.release.installed=approved.available;s.release.state="current".into();Ok("succeeded")}
            UpdateRequest::Core{core,channel,..}=>{
                let approved=s.cores.iter().find(|r|r.core==core&&r.channel==channel).cloned().ok_or_else(||anyhow::anyhow!("no checked core"))?;
                cores::install(&approved).await?;s.cores=cores::discover_all().await;Ok("succeeded")
            }
            UpdateRequest::Security{..}|UpdateRequest::All{..}=>{
                let action=if matches!(r,UpdateRequest::Security{..}){crate::apt_plan::MaintenanceAction::SecurityDirect}else{crate::apt_plan::MaintenanceAction::UpgradeWithDependencies};
                let plan=s.apt.clone().ok_or_else(||anyhow::anyhow!("no approved APT plan"))?;
                use rustix::fs::{open,OFlags,Mode,flock,FlockOperation};
                let lock=open("/run/lock/connect-hub-re-install.lock",OFlags::RDWR|OFlags::CREATE|OFlags::NOFOLLOW|OFlags::CLOEXEC,Mode::RUSR|Mode::WUSR)?;
                let meta=rustix::fs::fstat(&lock)?;
                anyhow::ensure!(rustix::fs::FileType::from_raw_mode(meta.st_mode)==rustix::fs::FileType::RegularFile&&meta.st_uid==0&&meta.st_mode&0o077==0,"invalid root installation lock");
                flock(&lock,FlockOperation::NonBlockingLockExclusive)?;
                crate::apt_plan::apply_checked(action,&plan).await?;
                s.apt=Some(crate::apt_plan::plan().await);
                os_info(s).await;
                Ok("succeeded")
            }
            UpdateRequest::GeoIp{..}|UpdateRequest::GeoSite{..}|UpdateRequest::GeoAll{..}=>{
                install_geo(&r,&s.geo_files).await?;s.geo_files=geo_status();Ok("succeeded")
            }
            UpdateRequest::Reboot{..}=>{
                // Only an explicit session-confirmed request when Debian has a
                // real root-owned marker. A successful command is a request,
                // not proof that the next boot completed.
                let (code,_)=command("/usr/bin/systemctl",&["reboot"],4096,10).await?;
                anyhow::ensure!(code==0,"systemd reboot request failed");
                Ok("requested")
            }
        }
    }
    async fn read_request(stream:&mut UnixStream)->anyhow::Result<UpdateRequest>{
        let n=stream.read_u32().await? as usize;
        anyhow::ensure!((1..=512).contains(&n),"invalid updater request size");
        let mut bytes=vec![0;n];stream.read_exact(&mut bytes).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
    type Reply=Result<(),String>;
    pub async fn serve()->anyhow::Result<()>{
        anyhow::ensure!(rustix::process::geteuid().is_root(),"update service requires root");
        let panel=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        anyhow::ensure!(crate::local_worker::egid()==panel.gid,"update service requires the dedicated panel group");
        let release=fs::read_to_string("/etc/os-release")?;
        anyhow::ensure!(supported_os(&release),"unsupported update service platform");
        private_dir(RUNTIME,panel.gid)?;private_dir(STATE,panel.gid)?;
        anyhow::ensure!(fs::symlink_metadata(SOCKET).is_err(),"update control socket already exists");
        let listener=UnixListener::bind(SOCKET)?;
        fs::set_permissions(SOCKET,fs::Permissions::from_mode(0o660))?;
        let _sock=crate::local_worker::SocketGuard::new(SOCKET).map_err(anyhow::Error::msg)?;
        socket_info()?;
        let mut status=read_state().unwrap_or_else(|_|empty());
        if let Some(job)=status.operation.as_mut(){
            if job.state=="running"{
                job.state="failed".into();job.finished_at=Some(crate::now());job.message="Updater restarted during operation; inspect local state before retry".into();
                status.generation=None;status.apt_refreshed=false;
            }
        }
        status.control_available=true;
        let startup_version=installed().await.ok();
        if status.release.installed!=startup_version {
            status.generation=None;status.apt_refreshed=false;status.release.available=None;
            status.release.sha256=None;status.release.state="not_checked".into();
        }
        status.release.installed=startup_version.clone();
        status.geo_files=geo_status();
        os_info(&mut status).await;
        store(&status)?;
        let mut stop=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop{
            let (mut stream,_)=tokio::select!{biased;_=stop.recv()=>return Ok(()),incoming=listener.accept()=>incoming?};
            let Ok(peer)=stream.peer_cred() else{continue;};
            if peer.uid()!=panel.uid||peer.gid()!=panel.gid{continue;}
            let Ok(Ok(change))=timeout(Duration::from_secs(2),read_request(&mut stream)).await else{continue;};
            if installed().await.ok()!=startup_version {
                // A separate local terminal upgrade may have installed a new
                // binary. Restart this coordinator before accepting new work.
                let reply:Reply=Err("panel version changed; updater reloads, please check again".into());
                let _=timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&reply)).await;
                return Ok(());
            }
            let accepted=authorize(&status,&change);
            if let Err(e)=accepted{
                let reply:Reply=Err(e.to_string());
                let _=timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&reply)).await;
                continue;
            }
            let name=action_name(&change);
            let restart=matches!(change,UpdateRequest::Panel{..});
            status.operation=Some(UpdateOperation{action:name.into(),state:"running".into(),started_at:crate::now(),finished_at:None,message:"Operation accepted".into()});
            if matches!(change,UpdateRequest::Check{}){status.generation=None;status.apt_refreshed=false;}
            store(&status)?;
            let reply:Reply=Ok(());
            let _=timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&reply)).await;
            drop(stream);
            let result=operation(&mut status,change).await;
            // Each install consumes the approved generation. A fresh check is
            // required before additional work or after any interrupted action.
            if name!="check"{status.generation=None;status.apt_refreshed=false;}
            let job=status.operation.as_mut().unwrap();job.finished_at=Some(crate::now());
            match &result{
                Ok(phase)=>{job.state=(*phase).into();job.message=match *phase{
                    "partial"=>"Some sources could not be verified; inspect independent results.",
                    "requested"=>"Reboot requested; actual completion not yet verified.",
                    _=>"Operation completed and verified.",
                }.into();}
                Err(e)=>{job.state="failed".into();job.message=e.to_string();status.generation=None;status.apt_refreshed=false;}
            }
            store(&status)?;
            if restart&&result.is_ok(){return Ok(());} // systemd loads the newly installed coordinator
        }
    }
    pub async fn request(change:UpdateRequest)->anyhow::Result<()>{
        let panel=socket_info()?;
        anyhow::ensure!(crate::local_worker::euid()==panel.uid&&crate::local_worker::egid()==panel.gid,"update control requires the dedicated panel account");
        anyhow::ensure!(!read_state()?.operation.is_some_and(|job|job.state=="running"),"another update operation is running");
        let mut stream=timeout(Duration::from_secs(3),UnixStream::connect(SOCKET)).await??;
        let peer=stream.peer_cred()?;
        anyhow::ensure!(peer.uid()==0&&peer.gid()==panel.gid,"update control peer identity mismatch");
        timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&change)).await?.map_err(anyhow::Error::msg)?;
        timeout(Duration::from_secs(6),crate::local_worker::read_frame::<Reply>(&mut stream)).await?.map_err(anyhow::Error::msg)?.map_err(anyhow::Error::msg)
    }

    #[cfg(test)]
    mod tests{
        use super::*;
        #[test]fn typed_request_rejects_external_source(){
            assert!(serde_json::from_str::<UpdateRequest>(r#"{"action":"check"}"#).is_ok());
            assert!(serde_json::from_str::<UpdateRequest>(r#"{"action":"check","url":"https://other.invalid"}"#).is_err());
            assert!(serde_json::from_str::<UpdateRequest>(r#"{"action":"panel","generation":"x","path":"/tmp/evil.deb"}"#).is_err());
        }
        #[test]fn supported_platforms_and_native_manifests(){
            assert!(supported_os("ID=debian\nVERSION_ID=13"));
            for version in ["22.04","24.04","26.04"]{assert!(supported_os(&format!("ID=ubuntu\nVERSION_ID=\"{version}\"")));}
            assert!(!supported_os("ID=ubuntu\nVERSION_ID=25.10"));
            let other=if architecture()=="arm64"{"connect-hub-re_amd64.deb"}else{"connect-hub-re_arm64.deb"};
            assert!(manifest_digest(&format!("{}  {other}","a".repeat(64))).is_none());
        }
        #[test]fn stable_release_redirect_and_checksum_are_strict(){
            assert_eq!(release_redirect("302\thttps://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.0/SHA256SUMS"),Some("v1.0.0".into()));
            for url in ["https://example.invalid/v1.0.0/SHA256SUMS","https://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.0-rc.1/SHA256SUMS","https://github.com/sanderstripa/connect-hub-re/releases/download/v1.0.0/SHA256SUMS?other=1"]{
                assert!(release_redirect(&format!("302\t{url}")).is_none());
            }
            let hash="a".repeat(64);let row=format!("{hash}  {}\n",asset());
            assert_eq!(manifest_digest(&row),Some(hash));assert!(manifest_digest(&(row.clone()+&row)).is_none());
            assert!(manifest_digest("not-a-hash  connect-hub-re_amd64.deb").is_none());
        }
    }
}
