//! Settings are a view of actual server state. Managed backups use the same
//! private native snapshot path and lock as the local Debian backup service.
use crate::data::Store;
use connect_hub_domain::ManagedBackupStatus;

fn unavailable(state:&str)->ManagedBackupStatus {
    ManagedBackupStatus {state:state.into(),entries:Vec::new(),can_create:false,capacity:14}
}

pub fn backups(db:&Store)->ManagedBackupStatus {
    #[cfg(target_os="linux")]
    {linux::inventory(db).unwrap_or_else(|_|unavailable("unavailable"))}
    #[cfg(not(target_os="linux"))]
    {unavailable("unavailable")}
}

pub async fn create_backup(db:&Store)->anyhow::Result<ManagedBackupStatus> {
    #[cfg(target_os="linux")]
    {linux::create(db).await}
    #[cfg(not(target_os="linux"))]
    {let _=db;anyhow::bail!("managed Debian backups are unavailable")}
}

#[cfg(target_os="linux")]
mod linux{
    use super::*;
    use connect_hub_domain::ManagedBackupEntry;
    use std::{fs,path::{Path,PathBuf},os::unix::fs::{MetadataExt,DirBuilderExt}};
    const STATE:&str="/var/lib/connect-hub-re";
    const DIRECTORY:&str="/var/lib/connect-hub-re/backups";
    const LIMIT:usize=14;

    fn private_dir(path:&Path,uid:u32)->anyhow::Result<()>{
        let m=fs::symlink_metadata(path)?;
        anyhow::ensure!(m.is_dir() && m.uid()==uid && m.mode()&0o777==0o700 &&
            path.canonicalize()?.as_path()==path,"not the fixed private managed directory");
        Ok(())
    }

    fn source(db:&Store)->anyhow::Result<(Option<PathBuf>,u32)>{
        let user=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        anyhow::ensure!(crate::local_worker::euid()==user.uid && crate::local_worker::egid()==user.gid,
            "managed backup requires the dedicated packaged panel account");
        private_dir(Path::new(STATE),user.uid)?;
        let Some(pool)=db.sqlite() else { return Ok((None,user.uid)); };
        let source=pool.connect_options().get_filename().to_path_buf();
        let name=source.file_name().and_then(|n|n.to_str()).unwrap_or_default();
        let managed=name=="connect-hub.sqlite" || name.strip_prefix("upgrade-").and_then(|s|s.strip_suffix(".sqlite"))
            .is_some_and(|id|id.len()==8 && id.bytes().all(|b|b.is_ascii_alphanumeric()));
        let m=fs::symlink_metadata(&source)?;
        anyhow::ensure!(managed && source.parent()==Some(Path::new(STATE)) && source.canonicalize()?==source &&
            m.is_file() && m.uid()==user.uid && m.mode()&0o077==0,"not the fixed packaged SQLite database");
        Ok((Some(source),user.uid))
    }

    fn parse_filename(value:&str,suffix:&str)->Option<i64>{
        let (stamp,id)=value.strip_prefix("connect-hub-re-")?.strip_suffix(suffix)?.split_once('-')?;
        if stamp.is_empty() || stamp.len()>19 || !stamp.bytes().all(|b|b.is_ascii_digit()) ||
            id.len()!=32 || !id.bytes().all(|b|b.is_ascii_hexdigit()) {return None;}
        stamp.parse::<i64>().ok().filter(|n|*n>0)
    }

    pub(super) fn inventory(db:&Store)->anyhow::Result<ManagedBackupStatus>{
        let (_,uid)=source(db)?;
        let suffix=if db.is_postgres(){".pg.json"}else{".sqlite"};
        let mut entries=Vec::new();
        match fs::symlink_metadata(DIRECTORY){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            Err(e)=>return Err(e.into()),
            Ok(_)=>{
                private_dir(Path::new(DIRECTORY),uid)?;
                for (i,item) in fs::read_dir(DIRECTORY)?.enumerate(){
                    anyhow::ensure!(i<4096,"managed backup directory contains too many entries");
                    let item=item?;
                    let Some(name)=item.file_name().to_str().map(str::to_owned) else{continue;};
                    let Some(created_at)=parse_filename(&name,suffix) else{continue;};
                    let m=fs::symlink_metadata(item.path())?;
                    anyhow::ensure!(m.is_file() && m.uid()==uid && m.mode()&0o077==0,"invalid private backup file");
                    entries.push(ManagedBackupEntry{filename:name,created_at,bytes:m.len()});
                    anyhow::ensure!(entries.len()<=4096,"managed backup directory exceeds inspection bound");
                }
            }
        }
        entries.sort_by(|a,b|b.created_at.cmp(&a.created_at).then_with(||b.filename.cmp(&a.filename)));
        Ok(ManagedBackupStatus{state:"available".into(),can_create:true,entries,capacity:LIMIT})
    }

    pub(super) async fn create(db:&Store)->anyhow::Result<ManagedBackupStatus>{
        let (source,uid)=source(db)?;
        match fs::DirBuilder::new().mode(0o700).create(DIRECTORY){
            Ok(())=>(),
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>(),
            Err(e)=>return Err(e.into()),
        }
        private_dir(Path::new(DIRECTORY),uid)?;
        anyhow::ensure!(inventory(db)?.can_create,"managed backup capacity reached");
        if let Some(source)=source {crate::snapshot::managed(&source,Path::new(DIRECTORY)).await?;}
        else {crate::pg_snapshot::managed(db,Path::new(DIRECTORY)).await?;}
        inventory(db)
    }

    #[cfg(test)]
    mod tests{
        use super::*;
        #[test]
        fn backup_name_requires_exact_private_format(){
            assert_eq!(parse_filename("connect-hub-re-1234-0123456789abcdef0123456789abcdef.sqlite",".sqlite"),Some(1234));
            assert!(parse_filename("../connect-hub-re-1234-0123456789abcdef0123456789abcdef.sqlite",".sqlite").is_none());
            assert!(parse_filename("connect-hub-re-1234-anything.sqlite",".sqlite").is_none());
        }
    }
}
