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
}

async fn validate(db: &mut SqliteConnection) -> Result<()> {
    let schema: Vec<(i64, bool, Vec<u8>)> =
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&mut *db)
            .await
            .context("not a supported Rust Edition database")?;
    let migrations = sqlx::migrate!();
    ensure!(
        schema.len() == migrations.iter().count()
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
    validate(&mut read).await?;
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
    validate(&mut staged).await?;
    sqlx::query("DELETE FROM sessions")
        .execute(&mut staged)
        .await?;
    let (administrators, connections, clients, network_nodes) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM administrators), (SELECT count(*) FROM connections), (SELECT count(*) FROM clients), (SELECT count(*) FROM network_nodes)",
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
    })
}
