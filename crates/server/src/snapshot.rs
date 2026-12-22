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
    let check: Vec<String> = sqlx::query_scalar("PRAGMA quick_check")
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

#[cfg(target_os = "linux")]
pub async fn managed(source: &Path, directory: &Path) -> Result<SnapshotReport> {
    use rustix::fs::{FileType, FlockOperation, Mode, OFlags, flock, fstat, open};
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::symlink_metadata(directory).context("open private backup directory")?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "managed backup directory must be a private directory, not a symlink"
    );
    let directory = directory.canonicalize()?;
    let lock = open(
        directory.join(".backup-lock"),
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )?;
    let info = fstat(&lock)?;
    ensure!(
        FileType::from_raw_mode(info.st_mode) == FileType::RegularFile && info.st_mode & 0o077 == 0,
        "managed backup lock must be a private regular file"
    );
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .context("another managed backup is running")?;

    let mut previous = 0;
    for (index, item) in std::fs::read_dir(&directory)?.enumerate() {
        ensure!(
            index < 4096,
            "managed backup directory has too many entries"
        );
        let item = item?;
        if item.file_name().to_str().is_some_and(managed_name) {
            previous += 1;
            ensure!(
                previous < MANAGED_MAX,
                "managed backup limit reached; move older backups to a protected location"
            );
        }
    }
    let destination = directory.join(format!(
        "connect-hub-re-{}-{}.sqlite",
        crate::now(),
        uuid::Uuid::new_v4().simple()
    ));
    // Keep the lock across the durable copy. No managed snapshot is ever overwritten
    // or pruned automatically; an operator chooses how and where to archive it.
    let result = copy_private(source, &destination).await;
    drop(lock);
    result
}

#[cfg(target_os = "linux")]
fn managed_name(filename: &str) -> bool {
    filename
        .strip_prefix("connect-hub-re-")
        .and_then(|name| name.strip_suffix(".sqlite"))
        .and_then(|parts| parts.split_once('-'))
        .is_some_and(|(stamp, id)| {
            stamp.bytes().all(|b| b.is_ascii_digit())
                && !stamp.is_empty()
                && id.len() == 32
                && id.bytes().all(|b| b.is_ascii_hexdigit())
        })
}
