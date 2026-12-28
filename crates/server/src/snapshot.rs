use anyhow::{Context, Result, ensure};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use sqlx::{Connection, SqliteConnection};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, serde::Serialize)]
pub struct SnapshotReport {
    pub administrators: i64,
    pub connections: i64,
    pub clients: i64,
    pub network_nodes: i64,
    pub saved_subscriptions: i64,
}

pub(crate) async fn validate(db: &mut SqliteConnection) -> Result<()> {
    validate_schema(db, false).await
}

async fn validate_schema(db: &mut SqliteConnection, accept_known_prefix: bool) -> Result<()> {
    let schema: Vec<(i64, bool, Vec<u8>)> =
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&mut *db)
            .await
            .context("not a supported Rust Edition database")?;
    let migrations = sqlx::migrate!();
    ensure!(
        (schema.len() == migrations.iter().count() || (accept_known_prefix && !schema.is_empty() && schema.len() < migrations.iter().count()))
            && schema
                .iter()
                .zip(migrations.iter())
                .all(|((version, ok, checksum), expected)| {
                    *ok && *version == expected.version
                        && checksum.as_slice() == expected.checksum.as_ref()
                }),
        "not a supported Rust Edition database schema"
    );
    ensure!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM sqlite_schema WHERE type IN ('trigger','view')",
        )
        .fetch_one(&mut *db)
        .await?
            == 0,
        "database has unsupported triggers or views"
    );
    let check: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&mut *db)
        .await?;
    ensure!(check == ["ok"], "SQLite integrity check failed");
    ensure!(
        sqlx::query("PRAGMA foreign_key_check")
            .fetch_optional(&mut *db)
            .await?
            .is_none(),
        "SQLite foreign-key check failed"
    );
    Ok(())
}

pub async fn copy_private(source: &Path, destination: &Path) -> Result<SnapshotReport> {
    let metadata = std::fs::symlink_metadata(source).context("open the source database")?;
    ensure!(
        metadata.is_file(),
        "source must be an existing regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "source database must not grant group or other access"
        );
    }
    let file_name = destination
        .file_name()
        .context("destination must name a file")?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .context("destination directory must already exist")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::metadata(&parent)?.permissions().mode() & 0o022 == 0,
            "destination directory must not allow group or other users to write"
        );
    }
    let destination = parent.join(file_name);
    ensure!(
        matches!(std::fs::symlink_metadata(&destination), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "destination already exists or could not be inspected"
    );
    let stage = tempfile::Builder::new()
        .prefix(".connect-hub-snapshot-")
        .tempfile_in(&parent)
        .context("create a private temporary snapshot")?;
    let stage_name = stage
        .path()
        .to_str()
        .context("snapshot path must be UTF-8")?;

    let read_options = SqliteConnectOptions::new()
        .filename(source)
        .read_only(true)
        .pragma("trusted_schema", "OFF")
        .busy_timeout(Duration::from_secs(10));
    let mut read = SqliteConnection::connect_with(&read_options).await?;
    validate_schema(&mut read, true).await?;
    // SQLite takes a consistent snapshot, including committed WAL content.
    // The source is not opened for writing and the path is bound, not interpolated.
    sqlx::query("VACUUM INTO ?1")
        .bind(stage_name)
        .execute(&mut read)
        .await?;
    read.close().await?;

    let write_options = SqliteConnectOptions::new()
        .filename(stage.path())
        .journal_mode(SqliteJournalMode::Delete)
        .pragma("trusted_schema", "OFF")
        .pragma("secure_delete", "ON");
    let mut staged = SqliteConnection::connect_with(&write_options).await?;
    validate_schema(&mut staged, true).await?;
    // Upgrade only the private snapshot of a known older schema. The original
    // remains untouched; any failed migration leaves no published destination.
    sqlx::migrate!().run(&mut staged).await?;
    validate(&mut staged).await?;
    sqlx::query("DELETE FROM sessions")
        .execute(&mut staged)
        .await?;
    // A snapshot must never revive a previously delegated access capability.
    // Saved selection metadata is retained; issue fresh credentials after restore.
    sqlx::query("DELETE FROM subscription_access").execute(&mut staged).await?;
    sqlx::query("DELETE FROM integration_tokens").execute(&mut staged).await?;
    // Pairing grants and reported health never transfer to a restored instance.
    sqlx::query("DELETE FROM node_heartbeat").execute(&mut staged).await?;
    sqlx::query("DELETE FROM node_control").execute(&mut staged).await?;
    let (administrators, connections, clients, network_nodes, saved_subscriptions) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM administrators), (SELECT count(*) FROM connections), (SELECT count(*) FROM clients), (SELECT count(*) FROM network_nodes), (SELECT count(*) FROM saved_subscriptions)",
    )
    .fetch_one(&mut staged)
    .await?;
    staged.close().await?;
    stage
        .as_file()
        .sync_all()
        .context("synchronize the snapshot file")?;
    stage
        .persist_noclobber(&destination)
        .context("destination already exists or could not be created without replacing it")?;
    #[cfg(unix)]
    std::fs::File::open(&parent)?
        .sync_all()
        .context("snapshot was created; directory sync failed")?;
    Ok(SnapshotReport {
        administrators,
        connections,
        clients,
        network_nodes,
        saved_subscriptions,
    })
}

#[cfg(target_os = "linux")]
const MANAGED_MAX: usize = 14;

#[cfg(target_os="linux")]
pub(crate) struct Rotation {
    _lock:std::os::fd::OwnedFd,
    directory:std::path::PathBuf,
    suffix:String,
    older:Vec<(std::path::PathBuf,u64,u64)>,
}
#[cfg(target_os="linux")]
impl Rotation {
    pub(crate) fn destination(&self)->std::path::PathBuf {
        self.directory.join(format!("connect-hub-re-{}-{}.{}",crate::now(),uuid::Uuid::new_v4().simple(),self.suffix))
    }
    pub(crate) fn finish(self)->Result<()> {
        use std::os::unix::fs::MetadataExt;
        // A new durable backup exists now; remove only old managed regular files
        // whose identities still match those observed under the directory lock.
        for (path,dev,ino) in self.older.iter().take(self.older.len().saturating_add(1).saturating_sub(MANAGED_MAX)) {
            let m=std::fs::symlink_metadata(path)?;
            ensure!(m.is_file()&&m.dev()==*dev&&m.ino()==*ino&&m.nlink()==1,"backup file changed during rotation");
            std::fs::remove_file(path)?;
        }
        std::fs::File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}
#[cfg(target_os="linux")]
pub(crate) fn rotation(directory:&Path,suffix:&str)->Result<Rotation>{
    use rustix::fs::{FileType,FlockOperation,Mode,OFlags,flock,fstat,open};
    use std::os::unix::fs::MetadataExt;
    let metadata=std::fs::symlink_metadata(directory).context("open private backup directory")?;
    ensure!(metadata.is_dir()&&metadata.mode()&0o077==0,"managed backup directory must be private, not a symlink");
    let directory=directory.canonicalize()?;
    let lock=open(directory.join(".backup-lock"),OFlags::RDWR|OFlags::CREATE|OFlags::NOFOLLOW|OFlags::CLOEXEC|OFlags::NONBLOCK,Mode::RUSR|Mode::WUSR)?;
    let info=fstat(&lock)?;
    ensure!(FileType::from_raw_mode(info.st_mode)==FileType::RegularFile&&info.st_mode&0o077==0,"managed backup lock must be private");
    flock(&lock,FlockOperation::NonBlockingLockExclusive).context("another managed backup is running")?;
    let mut candidates=Vec::new();
    for (index,item) in std::fs::read_dir(&directory)?.enumerate(){
        ensure!(index<4096,"managed backup directory has too many entries");
        let item=item?;
        let filename=item.file_name(); let Some(name)=filename.to_str() else {continue;};
        let Some(stamp)=managed_stamp(name,suffix) else {continue;};
        let m=std::fs::symlink_metadata(item.path())?;
        ensure!(m.is_file()&&m.uid()==metadata.uid()&&m.mode()&0o077==0&&m.nlink()==1,"invalid managed backup file; rotation refused");
        candidates.push((stamp,item.path(),m.dev(),m.ino()));
    }
    candidates.sort_by(|a,b|a.0.cmp(&b.0).then_with(||a.1.cmp(&b.1)));
    Ok(Rotation{_lock:lock,directory,suffix:suffix.into(),older:candidates.into_iter().map(|(_,p,d,i)|(p,d,i)).collect()})
}
#[cfg(target_os="linux")]
pub async fn managed(source:&Path,directory:&Path)->Result<SnapshotReport>{
    let guard=rotation(directory,"sqlite")?;
    let result=copy_private(source,&guard.destination()).await?;
    guard.finish()?;
    Ok(result)
}
#[cfg(target_os="linux")]
fn managed_stamp(filename:&str,suffix:&str)->Option<i64>{
    let (stamp,id)=filename.strip_prefix("connect-hub-re-")?.strip_suffix(suffix)?.strip_suffix('.')?.split_once('-')?;
    if id.len()!=32||!id.bytes().all(|b|b.is_ascii_hexdigit())||stamp.is_empty()||!stamp.bytes().all(|b|b.is_ascii_digit()){return None;}
    stamp.parse::<i64>().ok().filter(|n|*n>0)
}
