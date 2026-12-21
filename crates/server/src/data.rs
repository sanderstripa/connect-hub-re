use connect_hub_domain::{
    Client, ClientDraft, Connection, ConnectionDraft, Dashboard, ValidationError,
};
use sqlx::{
    FromRow, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{path::Path, time::Duration};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error("record not found")]
    NotFound,
    #[error("record already exists")]
    Conflict,
    #[error("invalid persisted configuration")]
    InvalidPersisted,
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
}

/// The service owns this database. Never chmod a foreign directory or database.
fn prepare_private_file(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(metadata.is_file(), "database path is not a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "database permissions must not allow group or other access"
        );
    }
    Ok(())
}

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    prepare_private_file(path)?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;
    sqlx::migrate!().run(&pool).await?;
    Ok(pool)
}

#[derive(FromRow)]
struct ConnectionRow {
    id: String,
    name: String,
    protocol: String,
    listen: String,
    port: i64,
    enabled: bool,
    settings: String,
    created_at: i64,
    updated_at: i64,
}
impl TryFrom<ConnectionRow> for Connection {
    type Error = StoreError;
    fn try_from(r: ConnectionRow) -> Result<Self, Self::Error> {
        let config = ConnectionDraft {
            name: r.name,
            protocol: r
                .protocol
                .parse()
                .map_err(|_| StoreError::InvalidPersisted)?,
            listen: r.listen.parse().map_err(|_| StoreError::InvalidPersisted)?,
            port: r
                .port
                .try_into()
                .map_err(|_| StoreError::InvalidPersisted)?,
            enabled: r.enabled,
            settings: serde_json::from_str(&r.settings)
                .map_err(|_| StoreError::InvalidPersisted)?,
        };
        config
            .validate()
            .map_err(|_| StoreError::InvalidPersisted)?;
        Ok(Connection {
            id: r.id,
            config,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}
#[derive(FromRow)]
struct ClientRow {
    id: String,
    connection_id: String,
    name: String,
    enabled: bool,
    quota_bytes: Option<i64>,
    expires_at: Option<i64>,
    credentials: String,
    created_at: i64,
    updated_at: i64,
}
impl TryFrom<ClientRow> for Client {
    type Error = StoreError;
    fn try_from(r: ClientRow) -> Result<Self, Self::Error> {
        let config = ClientDraft {
            name: r.name,
            enabled: r.enabled,
            quota_bytes: r.quota_bytes,
            expires_at: r.expires_at,
            credentials: serde_json::from_str(&r.credentials)
                .map_err(|_| StoreError::InvalidPersisted)?,
        };
        config
            .validate()
            .map_err(|_| StoreError::InvalidPersisted)?;
        Ok(Client {
            id: r.id,
            connection_id: r.connection_id,
            config,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

pub async fn list_connections(db: &SqlitePool) -> Result<Vec<Connection>, StoreError> {
    sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections ORDER BY created_at, id")
        .fetch_all(db)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
}
pub async fn get_connection(db: &SqlitePool, id: &str) -> Result<Connection, StoreError> {
    sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections WHERE id = ?")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(StoreError::NotFound)?
        .try_into()
}
pub async fn create_connection(
    db: &SqlitePool,
    mut input: ConnectionDraft,
) -> Result<Connection, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let id = Uuid::new_v4().to_string();
    let now = crate::now();
    sqlx::query("INSERT INTO connections (id, name, protocol, listen, port, enabled, settings, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(&input.name).bind(input.protocol.name()).bind(input.listen.to_string())
        .bind(i64::from(input.port)).bind(input.enabled).bind(input.settings.to_string()).bind(now).bind(now).execute(db).await?;
    Ok(Connection {
        id,
        config: input,
        created_at: now,
        updated_at: now,
    })
}
pub async fn update_connection(
    db: &SqlitePool,
    id: &str,
    mut input: ConnectionDraft,
) -> Result<Connection, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let result = sqlx::query("UPDATE connections SET name=?, protocol=?, listen=?, port=?, enabled=?, settings=?, updated_at=? WHERE id=?")
        .bind(&input.name).bind(input.protocol.name()).bind(input.listen.to_string())
        .bind(i64::from(input.port)).bind(input.enabled).bind(input.settings.to_string()).bind(crate::now()).bind(id).execute(db).await?;
    if result.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    get_connection(db, id).await
}
pub async fn delete_connection(db: &SqlitePool, id: &str) -> Result<(), StoreError> {
    let result = sqlx::query("DELETE FROM connections WHERE id = ?")
        .bind(id)
        .execute(db)
        .await?;
    if result.rows_affected() == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

pub async fn list_clients(db: &SqlitePool, connection: &str) -> Result<Vec<Client>, StoreError> {
    get_connection(db, connection).await?;
    sqlx::query_as::<_, ClientRow>(
        "SELECT * FROM clients WHERE connection_id=? ORDER BY created_at, id",
    )
    .bind(connection)
    .fetch_all(db)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}
pub async fn get_client(db: &SqlitePool, connection: &str, id: &str) -> Result<Client, StoreError> {
    sqlx::query_as::<_, ClientRow>("SELECT * FROM clients WHERE connection_id=? AND id=?")
        .bind(connection)
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(StoreError::NotFound)?
        .try_into()
}
pub async fn create_client(
    db: &SqlitePool,
    connection: &str,
    mut input: ClientDraft,
) -> Result<Client, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let id = Uuid::new_v4().to_string();
    let now = crate::now();
    let result = sqlx::query("INSERT INTO clients (id, connection_id, name, enabled, quota_bytes, expires_at, credentials, created_at, updated_at) SELECT ?, id, ?, ?, ?, ?, ?, ?, ? FROM connections WHERE id=?")
        .bind(&id).bind(&input.name).bind(input.enabled).bind(input.quota_bytes).bind(input.expires_at)
        .bind(input.credentials.to_string()).bind(now).bind(now).bind(connection).execute(db).await?;
    if result.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(Client {
        id,
        connection_id: connection.into(),
        config: input,
        created_at: now,
        updated_at: now,
    })
}
pub async fn update_client(
    db: &SqlitePool,
    connection: &str,
    id: &str,
    mut input: ClientDraft,
) -> Result<Client, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let result = sqlx::query("UPDATE clients SET name=?, enabled=?, quota_bytes=?, expires_at=?, credentials=?, updated_at=? WHERE connection_id=? AND id=?")
        .bind(&input.name).bind(input.enabled).bind(input.quota_bytes).bind(input.expires_at)
        .bind(input.credentials.to_string()).bind(crate::now()).bind(connection).bind(id).execute(db).await?;
    if result.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    get_client(db, connection, id).await
}
pub async fn delete_client(db: &SqlitePool, connection: &str, id: &str) -> Result<(), StoreError> {
    let result = sqlx::query("DELETE FROM clients WHERE connection_id=? AND id=?")
        .bind(connection)
        .bind(id)
        .execute(db)
        .await?;
    if result.rows_affected() == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

pub async fn dashboard(db: &SqlitePool) -> Result<Dashboard, StoreError> {
    let (connections, enabled_connections, clients): (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM connections), (SELECT COUNT(*) FROM connections WHERE enabled=1), (SELECT COUNT(*) FROM clients)").fetch_one(db).await?;
    Ok(Dashboard {
        connections,
        clients,
        enabled_connections,
        runtime: "not_connected".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

/// Take one consistent SQLite read transaction for a runtime candidate.
pub async fn runtime_snapshot(
    db: &SqlitePool,
) -> Result<Vec<(Connection, Vec<Client>)>, StoreError> {
    let mut tx = db.begin().await?;
    let connections = sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let mut snapshot = Vec::new();
    for row in connections {
        let connection: Connection = row.try_into()?;
        let clients = sqlx::query_as::<_, ClientRow>(
            "SELECT * FROM clients WHERE connection_id=? ORDER BY id",
        )
        .bind(&connection.id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<Vec<Client>, StoreError>>()?;
        snapshot.push((connection, clients));
    }
    tx.commit().await?;
    Ok(snapshot)
}
