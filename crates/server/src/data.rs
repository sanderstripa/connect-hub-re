use connect_hub_domain::{
    Client, ClientDraft, Connection, ConnectionDraft, Dashboard, ValidationError,
};
use sqlx::{
    FromRow, SqlitePool, PgPool,
    postgres::{PgConnectOptions,PgPoolOptions,PgSslMode},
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

/// Both backends share one typed store contract; queries use bound parameters.
#[derive(Clone)]
pub enum Store { Sqlite(SqlitePool), Postgres(PgPool) }
impl Store {
    pub fn sqlite(&self)->Option<&SqlitePool>{if let Self::Sqlite(p)=self{Some(p)}else{None}}
    pub fn postgres(&self)->Option<&PgPool>{if let Self::Postgres(p)=self{Some(p)}else{None}}
    pub fn is_postgres(&self)->bool{matches!(self,Self::Postgres(_))}
    pub async fn close(&self){match self{Self::Sqlite(p)=>p.close().await,Self::Postgres(p)=>p.close().await}}
}
/// Expand each statically checked query against the concrete database driver.
macro_rules! with_pool {
    ($db:expr, |$pool:ident| $body:expr) => {
        match $db {
            $crate::data::Store::Sqlite($pool) => $body,
            $crate::data::Store::Postgres($pool) => $body,
        }
    };
}
pub(crate) use with_pool;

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

pub async fn open(path: &Path) -> anyhow::Result<Store> {
    prepare_private_file(path)?;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .pragma("trusted_schema","OFF")
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;
    let tables:i64=sqlx::query_scalar("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetch_one(&pool).await?;
    let has_migrations:i64=sqlx::query_scalar("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='_sqlx_migrations'").fetch_one(&pool).await?;
    anyhow::ensure!(tables==0 || has_migrations==1,"refusing an existing non-RE database");
    if has_migrations==1 {
        let version:i64=sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations").fetch_one(&pool).await?;
        if version < sqlx::migrate!().iter().count() as i64 {
            anyhow::ensure!(sqlx::query_scalar::<_,String>("PRAGMA quick_check").fetch_all(&pool).await?==["ok"],"database integrity check failed before migration");
            anyhow::ensure!(sqlx::query("PRAGMA foreign_key_check").fetch_optional(&pool).await?.is_none(),"database foreign-key check failed before migration");
        }
    }
    sqlx::migrate!().run(&pool).await?;
    Ok(Store::Sqlite(pool))
}

/// Operator-provisioned database and restricted owner role, via a Unix socket.
/// No connection string or password is accepted on the command line.
pub async fn open_postgres(socket:&Path,port:u16,database:&str,user:&str)->anyhow::Result<Store>{
    anyhow::ensure!(cfg!(unix),"local PostgreSQL requires Unix domain sockets");
    anyhow::ensure!(socket.is_absolute()&&socket.is_dir()&&port!=0,"PostgreSQL requires an absolute Unix socket directory and nonzero port");
    anyhow::ensure!(!database.is_empty()&&!matches!(database,"postgres"|"template0"|"template1")&&!user.is_empty(),"select a dedicated PostgreSQL database and restricted role");
    let options=PgConnectOptions::new_without_pgpass().socket(socket).port(port).database(database).username(user)
        .ssl_mode(PgSslMode::Disable).application_name("connect-hub-re")
        .options([("search_path","connect_hub_re,pg_catalog"),("statement_timeout","10000"),("lock_timeout","5000")]);
    open_postgres_options(options, database, user, true).await
}

/// Explicit TCP PostgreSQL: certificate chain and hostname/IP verified, never
/// downgrade to unencrypted TCP or a local Unix socket.
pub async fn open_postgres_tls(host:&str,port:u16,database:&str,user:&str,ca:&Path)->anyhow::Result<Store>{
    anyhow::ensure!(!host.is_empty() && host.len()<=253 && !host.starts_with('/') &&
        host.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'.'|b'-'|b':')) && port!=0,
        "select a valid PostgreSQL DNS name or IP address and nonzero port");
    anyhow::ensure!(!database.is_empty()&&!matches!(database,"postgres"|"template0"|"template1")&&!user.is_empty(),"select a dedicated PostgreSQL database and restricted role");
    anyhow::ensure!(ca.is_absolute() && ca.is_file(),"select an absolute PostgreSQL CA certificate file");
    let options=PgConnectOptions::new_without_pgpass().host(host).port(port).database(database).username(user)
        .ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(ca).application_name("connect-hub-re")
        .options([("search_path","connect_hub_re,pg_catalog"),("statement_timeout","10000"),("lock_timeout","5000")]);
    open_postgres_options(options,database,user,false).await
}

async fn open_postgres_options(options:PgConnectOptions,database:&str,user:&str,local_required:bool)->anyhow::Result<Store>{
    let pool=PgPoolOptions::new().max_connections(5).acquire_timeout(Duration::from_secs(8))
        .after_connect(|conn,_|Box::pin(async move{
            sqlx::query("SET search_path TO connect_hub_re, pg_catalog").execute(&mut *conn).await?;
            Ok(())
        })).connect_with(options).await.map_err(|_|anyhow::anyhow!("could not connect to the configured PostgreSQL database"))?;
    let (local,actual_db,role,restricted):(bool,String,String,bool)=sqlx::query_as(
        "SELECT pg_catalog.inet_server_addr() IS NULL, pg_catalog.current_database()::text, current_user::text, NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) FROM pg_catalog.pg_roles WHERE rolname=current_user")
        .fetch_one(&pool).await?;
    let secure:bool=sqlx::query_scalar("SELECT COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()),false)").fetch_one(&pool).await?;
    anyhow::ensure!(local==local_required && (local_required || secure) && actual_db==database && role==user && restricted,
        "PostgreSQL requires the selected secure transport, database and unprivileged owner role");
    sqlx::query("CREATE SCHEMA IF NOT EXISTS connect_hub_re").execute(&pool).await?;
    let owned:bool=sqlx::query_scalar("SELECT nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) FROM pg_catalog.pg_namespace WHERE nspname='connect_hub_re'")
        .fetch_one(&pool).await?;
    anyhow::ensure!(owned,"connect_hub_re schema must belong to the configured role");
    sqlx::query("REVOKE ALL ON SCHEMA connect_hub_re FROM PUBLIC").execute(&pool).await?;
    sqlx::migrate!("./migrations-postgres").run(&pool).await?;
    Ok(Store::Postgres(pool))
}
pub async fn ping(db:&Store)->Result<(),StoreError>{
    with_pool!(db,|pool|sqlx::query("SELECT 1").execute(pool).await.map(|_|()))?;
    Ok(())
}
pub async fn admin_count(db:&Store)->Result<i64,StoreError>{
    Ok(with_pool!(db,|pool|sqlx::query_scalar("SELECT COUNT(*) FROM administrators").fetch_one(pool).await)?)
}

#[derive(Clone,FromRow)]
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
#[derive(Clone,FromRow)]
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

pub async fn list_connections(db: &Store) -> Result<Vec<Connection>, StoreError> {
    with_pool!(db, |pool| sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections ORDER BY created_at, id").fetch_all(pool).await)?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
}
pub async fn get_connection(db: &Store, id: &str) -> Result<Connection, StoreError> {
    with_pool!(db, |pool| sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections WHERE id = $1").bind(id).fetch_optional(pool).await)?
        .ok_or(StoreError::NotFound)?
        .try_into()
}
pub async fn create_connection(
    db: &Store,
    mut input: ConnectionDraft,
) -> Result<Connection, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let id = Uuid::new_v4().to_string();
    let now = crate::now();
    with_pool!(db, |pool| sqlx::query("INSERT INTO connections (id, name, protocol, listen, port, enabled, settings, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)")
        .bind(&id).bind(&input.name).bind(input.protocol.name()).bind(input.listen.to_string())
        .bind(i64::from(input.port)).bind(input.enabled).bind(input.settings.to_string()).bind(now).bind(now).execute(pool).await.map(|_|()))?;
    Ok(Connection {
        id,
        config: input,
        created_at: now,
        updated_at: now,
    })
}
pub async fn update_connection(
    db: &Store,
    id: &str,
    mut input: ConnectionDraft,
) -> Result<Connection, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let result = with_pool!(db, |pool| sqlx::query("UPDATE connections SET name=$1, protocol=$2, listen=$3, port=$4, enabled=$5, settings=$6, updated_at=$7 WHERE id=$8")
        .bind(&input.name).bind(input.protocol.name()).bind(input.listen.to_string())
        .bind(i64::from(input.port)).bind(input.enabled).bind(input.settings.to_string()).bind(crate::now()).bind(id).execute(pool).await.map(|r|r.rows_affected()))?;
    if result == 0 {
        return Err(StoreError::NotFound);
    }
    get_connection(db, id).await
}
/// Commit the exact prevalidated replacement only if every prior stored
/// field still matches. This also preserves record identity and timestamps.
pub async fn save_connection_candidate(db:&Store,candidate:&Connection,old:&Connection)->Result<(),StoreError>{
    candidate.config.validate()?;
    if candidate.id!=old.id||candidate.created_at!=old.created_at{return Err(StoreError::Conflict);}
    let n=&candidate.config;
    let o=&old.config;
    let affected=with_pool!(db,|pool|sqlx::query("UPDATE connections SET name=$1, protocol=$2, listen=$3, port=$4, enabled=$5, settings=$6, updated_at=$7 WHERE id=$8 AND updated_at=$9 AND created_at=$10 AND name=$11 AND protocol=$12 AND listen=$13 AND port=$14 AND enabled=$15 AND settings=$16")
        .bind(&n.name).bind(n.protocol.name()).bind(n.listen.to_string()).bind(i64::from(n.port)).bind(n.enabled).bind(n.settings.to_string()).bind(candidate.updated_at).bind(&candidate.id)
        .bind(old.updated_at).bind(old.created_at).bind(&o.name).bind(o.protocol.name()).bind(o.listen.to_string()).bind(i64::from(o.port)).bind(o.enabled).bind(o.settings.to_string())
        .execute(pool).await.map(|r|r.rows_affected()))?;
    if affected==1 {Ok(())}else{Err(StoreError::Conflict)}
}

pub async fn delete_connection(db: &Store, id: &str) -> Result<(), StoreError> {
    let result = with_pool!(db, |pool| sqlx::query("DELETE FROM connections WHERE id = $1").bind(id).execute(pool).await.map(|r|r.rows_affected()))?;
    if result == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

pub async fn list_clients(db: &Store, connection: &str) -> Result<Vec<Client>, StoreError> {
    get_connection(db, connection).await?;
    with_pool!(db, |pool| sqlx::query_as::<_, ClientRow>("SELECT * FROM clients WHERE connection_id=$1 ORDER BY created_at, id").bind(connection).fetch_all(pool).await)?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}
pub async fn get_client(db: &Store, connection: &str, id: &str) -> Result<Client, StoreError> {
    with_pool!(db, |pool| sqlx::query_as::<_, ClientRow>("SELECT * FROM clients WHERE connection_id=$1 AND id=$2").bind(connection).bind(id).fetch_optional(pool).await)?
        .ok_or(StoreError::NotFound)?
        .try_into()
}
pub async fn create_client(
    db: &Store,
    connection: &str,
    mut input: ClientDraft,
) -> Result<Client, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let id = Uuid::new_v4().to_string();
    let now = crate::now();
    let result = with_pool!(db, |pool| sqlx::query("INSERT INTO clients (id, connection_id, name, enabled, quota_bytes, expires_at, credentials, created_at, updated_at) SELECT $1, id, $2, $3, $4, $5, $6, $7, $8 FROM connections WHERE id=$9")
        .bind(&id).bind(&input.name).bind(input.enabled).bind(input.quota_bytes).bind(input.expires_at)
        .bind(input.credentials.to_string()).bind(now).bind(now).bind(connection).execute(pool).await.map(|r|r.rows_affected()))?;
    if result == 0 {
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
    db: &Store,
    connection: &str,
    id: &str,
    mut input: ClientDraft,
) -> Result<Client, StoreError> {
    input.validate()?;
    input.name = input.name.trim().to_owned();
    let result = with_pool!(db, |pool| sqlx::query("UPDATE clients SET name=$1, enabled=$2, quota_bytes=$3, expires_at=$4, credentials=$5, updated_at=$6 WHERE connection_id=$7 AND id=$8")
        .bind(&input.name).bind(input.enabled).bind(input.quota_bytes).bind(input.expires_at)
        .bind(input.credentials.to_string()).bind(crate::now()).bind(connection).bind(id).execute(pool).await.map(|r|r.rows_affected()))?;
    if result == 0 {
        return Err(StoreError::NotFound);
    }
    get_client(db, connection, id).await
}
/// Save the exact prevalidated candidate, using internally allocated IDs
/// and a full row compare-and-swap for replacement. No caller-supplied SQL.
pub async fn save_client_candidate(db:&Store,candidate:&Client,previous:Option<&Client>)->Result<(),StoreError>{
    candidate.config.validate()?;
    let draft=&candidate.config;
    let affected=if let Some(old)=previous {
        if old.id!=candidate.id||old.connection_id!=candidate.connection_id||old.created_at!=candidate.created_at {
            return Err(StoreError::Conflict);
        }
        let prior=&old.config;
        with_pool!(db,|pool|sqlx::query("UPDATE clients SET name=$1, enabled=$2, quota_bytes=$3, expires_at=$4, credentials=$5, updated_at=$6 WHERE connection_id=$7 AND id=$8 AND updated_at=$9 AND created_at=$10 AND name=$11 AND enabled=$12 AND quota_bytes IS NOT DISTINCT FROM $13 AND expires_at IS NOT DISTINCT FROM $14 AND credentials=$15")
            .bind(&draft.name).bind(draft.enabled).bind(draft.quota_bytes).bind(draft.expires_at).bind(draft.credentials.to_string()).bind(candidate.updated_at).bind(&candidate.connection_id).bind(&candidate.id)
            .bind(old.updated_at).bind(old.created_at).bind(&prior.name).bind(prior.enabled).bind(prior.quota_bytes).bind(prior.expires_at).bind(prior.credentials.to_string())
            .execute(pool).await.map(|r|r.rows_affected()))?
    } else {
        with_pool!(db,|pool|sqlx::query("INSERT INTO clients (id, connection_id, name, enabled, quota_bytes, expires_at, credentials, created_at, updated_at) SELECT $1,id,$2,$3,$4,$5,$6,$7,$8 FROM connections WHERE id=$9")
            .bind(&candidate.id).bind(&draft.name).bind(draft.enabled).bind(draft.quota_bytes).bind(draft.expires_at).bind(draft.credentials.to_string()).bind(candidate.created_at).bind(candidate.updated_at).bind(&candidate.connection_id)
            .execute(pool).await.map(|r|r.rows_affected()))?
    };
    if affected==1 {Ok(())} else {Err(StoreError::Conflict)}
}

/// Revocation changes only the enabled bit; it never replaces credentials
/// from a stale draft. Both backends enforce the connection scope.
pub async fn revoke_client(db:&Store,connection:&str,id:&str)->Result<(),StoreError>{
    let affected=with_pool!(db,|pool|sqlx::query("UPDATE clients SET enabled=$1, updated_at=$2 WHERE connection_id=$3 AND id=$4")
        .bind(false).bind(crate::now()).bind(connection).bind(id).execute(pool).await.map(|r|r.rows_affected()))?;
    if affected==0 {Err(StoreError::NotFound)} else {Ok(())}
}

pub async fn delete_client(db: &Store, connection: &str, id: &str) -> Result<(), StoreError> {
    let result = with_pool!(db, |pool| sqlx::query("DELETE FROM clients WHERE connection_id=$1 AND id=$2").bind(connection).bind(id).execute(pool).await.map(|r|r.rows_affected()))?;
    if result == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

pub async fn dashboard(db: &Store) -> Result<Dashboard, StoreError> {
    let (connections, enabled_connections, clients): (i64, i64, i64) = with_pool!(db, |pool| sqlx::query_as("SELECT (SELECT COUNT(*) FROM connections), (SELECT COUNT(*) FROM connections WHERE enabled), (SELECT COUNT(*) FROM clients)").fetch_one(pool).await)?;
    Ok(Dashboard {
        connections,
        clients,
        enabled_connections,
        runtime: "not_connected".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

/// Take one consistent read transaction for a runtime candidate.
pub async fn runtime_snapshot(
    db: &Store,
) -> Result<Vec<(Connection, Vec<Client>)>, StoreError> {
    Ok(runtime_snapshot_with_policy(db, false).await?.0)
}

/// Read the candidate and optional routing policy from the same database
/// transaction. The panel configuration lease additionally serializes writers.
pub async fn runtime_snapshot_with_policy(
    db: &Store, include_policy: bool,
) -> Result<(Vec<(Connection, Vec<Client>)>, Option<connect_hub_domain::XrayNetworkPolicy>), StoreError> {
    with_pool!(db, |pool| {
    let mut tx = pool.begin().await?;
    if db.is_postgres(){sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;}
    let connections = sqlx::query_as::<_, ConnectionRow>("SELECT * FROM connections ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let mut snapshot = Vec::new();
    for row in connections {
        let connection: Connection = row.try_into()?;
        let clients = sqlx::query_as::<_, ClientRow>(
            "SELECT * FROM clients WHERE connection_id=$1 ORDER BY id",
        )
        .bind(&connection.id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<Vec<Client>, StoreError>>()?;
        snapshot.push((connection, clients));
    }
    let policy = if include_policy {
        let raw: Option<String> = sqlx::query_scalar("SELECT policy FROM xray_network_policy WHERE slot=1")
            .fetch_optional(&mut *tx).await?;
        Some(raw.map(|raw| crate::network_policy::decode(&raw)).transpose()?.unwrap_or_default())
    } else { None };
    tx.commit().await?;
    Ok((snapshot, policy))
    })
}

/// Counts only; never export credential values or session tokens.
#[derive(Debug,serde::Serialize)]
pub struct CopyReport{pub administrators:usize,pub connections:usize,pub clients:usize,pub network_nodes:usize,pub saved_subscriptions:usize,pub observed_usage_rows:usize,pub sessions_not_copied:i64,pub subscription_access_not_copied:i64}
#[derive(FromRow)]
struct AdminRow{id:String,username:String,password_hash:String,created_at:i64}

/// Offline copy of an existing Rust Edition SQLite backup into an empty PostgreSQL
/// schema. Exact IDs, timestamps, credentials and administrator hashes are retained;
/// old sessions deliberately do not acquire privileges in the new database.
pub async fn copy_sqlite_to_postgres(source:&Path,target:&Store)->anyhow::Result<CopyReport>{
    use sqlx::{Connection as _,SqliteConnection};
    let pool=target.postgres().ok_or_else(||anyhow::anyhow!("copy destination must be PostgreSQL"))?;
    let meta=std::fs::symlink_metadata(source)?;
    anyhow::ensure!(meta.is_file(),"source must be an existing regular SQLite backup");
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(meta.permissions().mode()&0o077==0,"SQLite backup must not allow group or other access");
    }
    let opts=SqliteConnectOptions::new().filename(source).read_only(true).create_if_missing(false).foreign_keys(true);
    let mut sqlite=SqliteConnection::connect_with(&opts).await?;
    sqlx::query("PRAGMA query_only=ON").execute(&mut sqlite).await?;
    let mut read=sqlite.begin().await?;
    let versions:Vec<(i64,bool,Vec<u8>)>=sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version").fetch_all(&mut *read).await?;
    let migrator=sqlx::migrate!();
    let current = migrator.iter().count();
    let has_nodes = versions.len() >= 2;
    let has_subscriptions = versions.len() >= 3;
    let has_access = versions.len() >= 4;
    let has_usage = versions.len() >= 5;
    let has_policy = versions.len() >= 7;
    let has_history = versions.len() >= 10;
    // Every supported historical migration prefix must still match exactly.
    let supported_length = (1..=current).contains(&versions.len());
    let known_migrations = versions.iter().zip(migrator.iter()).all(|((version, success, checksum), m)| {
        *success && *version == m.version && checksum.as_slice() == m.checksum.as_ref()
    });
    anyhow::ensure!(supported_length && known_migrations, "unsupported source schema; select a current Rust Edition SQLite backup");
    let (a,c,p,sessions):(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT COUNT(*) FROM administrators),(SELECT COUNT(*) FROM connections),(SELECT COUNT(*) FROM clients),(SELECT COUNT(*) FROM sessions)").fetch_one(&mut *read).await?;
    anyhow::ensure!(a<=1024&&c<=10000&&p<=100000,"source inventory exceeds the initial offline copy limits");
    let bytes:i64=sqlx::query_scalar("SELECT COALESCE((SELECT SUM(length(CAST(settings AS BLOB))) FROM connections),0)+COALESCE((SELECT SUM(length(CAST(credentials AS BLOB))) FROM clients),0)+COALESCE((SELECT SUM(length(CAST(password_hash AS BLOB))) FROM administrators),0)").fetch_one(&mut *read).await?;
    anyhow::ensure!(bytes<=64*1024*1024,"source credential and settings inventory exceeds 64 MiB limit");
    anyhow::ensure!(sqlx::query_scalar::<_,String>("PRAGMA quick_check").fetch_all(&mut *read).await? == ["ok"],"source SQLite integrity check failed");
    anyhow::ensure!(sqlx::query("PRAGMA foreign_key_check").fetch_optional(&mut *read).await?.is_none(),"source SQLite foreign-key check failed");
    let admins=sqlx::query_as::<_,AdminRow>("SELECT id,username,password_hash,created_at FROM administrators ORDER BY id").fetch_all(&mut *read).await?;
    let mfa:std::collections::BTreeMap<String,String>=if versions.len()>=12{
        let rows:Vec<(String,String)>=sqlx::query_as("SELECT id,mfa_state FROM administrators").fetch_all(&mut *read).await?;
        anyhow::ensure!(rows.iter().all(|(_,v)|crate::mfa::Factors::parse(v).is_ok()),"invalid administrator authentication factors");
        rows.into_iter().collect()
    }else{Default::default()};
    let connections=sqlx::query_as::<_,ConnectionRow>("SELECT * FROM connections ORDER BY id").fetch_all(&mut *read).await?;
    let clients=sqlx::query_as::<_,ClientRow>("SELECT * FROM clients ORDER BY id").fetch_all(&mut *read).await?;
    let nodes = if has_nodes {
        let (count, bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(id AS BLOB)) + length(CAST(name AS BLOB)) + length(CAST(host AS BLOB))), 0) FROM network_nodes"
        ).fetch_one(&mut *read).await?;
        anyhow::ensure!(count <= 10000 && bytes <= 8 * 1024 * 1024, "source node inventory exceeds the offline copy limit");
        sqlx::query_as::<_, crate::nodes::Row>("SELECT id,name,host,port FROM network_nodes ORDER BY id")
            .fetch_all(&mut *read).await?
            .into_iter().map(connect_hub_domain::NetworkNode::try_from)
            .collect::<Result<Vec<_>, _>>().map_err(|_| anyhow::anyhow!("invalid source network node"))?
    } else {
        Vec::new()
    };
    let groups = if has_subscriptions {
        let (count, bytes): (i64,i64) = sqlx::query_as(
            "SELECT count(*), COALESCE(sum(length(CAST(id AS BLOB)) + length(CAST(name AS BLOB)) + length(CAST(entries AS BLOB))),0) FROM saved_subscriptions"
        ).fetch_one(&mut *read).await?;
        anyhow::ensure!(count <= 256 && bytes <= 3 * 1024 * 1024, "source subscription inventory exceeds the offline copy limit");
        sqlx::query_as::<_, crate::saved_subscriptions::Row>(
            "SELECT slot,id,name,entries FROM saved_subscriptions ORDER BY slot"
        ).fetch_all(&mut *read).await?
        .into_iter().map(|row| {
            let slot = row.slot;
            // Validate the ordered typed selection but preserve the exact
            // original JSON text, as for connection/client records.
            let entries = row.entries.clone();
            Ok((slot, connect_hub_domain::SavedSubscription::try_from(row)
                .map_err(|_| anyhow::anyhow!("invalid source subscription"))?, entries))
        }).collect::<anyhow::Result<Vec<_>>>()?
    } else { Vec::new() };
    // Delegated capabilities must never be copied into an independent host.
    let access_count: i64 = if has_access {
        sqlx::query_scalar("SELECT COUNT(*) FROM subscription_access").fetch_one(&mut *read).await?
    } else {0};
    let usage = if has_usage {
        let count:i64 = sqlx::query_scalar("SELECT COUNT(*) FROM xray_observed_usage").fetch_one(&mut *read).await?;
        anyhow::ensure!(count <= p, "source usage inventory exceeds client count");
        let records = sqlx::query_as::<_, crate::observed_usage::Row>("SELECT client_id,generation,uplink_total,downlink_total,uplink_last,downlink_last,sampled_at FROM xray_observed_usage ORDER BY client_id").fetch_all(&mut *read).await?;
        anyhow::ensure!(records.iter().all(|row| row.valid()), "invalid source observed usage");
        records
    } else { Vec::new() };
    let policy: Option<String> = if has_policy {
        sqlx::query_scalar("SELECT policy FROM xray_network_policy WHERE slot=1").fetch_optional(&mut *read).await?
    } else {None};
    if let Some(raw)=&policy {crate::network_policy::decode(raw).map_err(|_|anyhow::anyhow!("invalid source Xray network policy"))?;}
    let mut history=Vec::new();
    if has_history {
        for table in ["overview_host_history","overview_xray_history"] {
            let count:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {table}")).fetch_one(&mut *read).await?;
            anyhow::ensure!(count<=100000,"overview history exceeds copy bound");
            let rows:Vec<(i64,String)>=sqlx::query_as(&format!("SELECT sampled_at,sample FROM {table} ORDER BY sampled_at")).fetch_all(&mut *read).await?;
            anyhow::ensure!(rows.iter().all(|(_,v)|v.len()<=4096),"invalid overview history");
            history.push((table,rows));
        }
    }
    read.rollback().await?;
    let ids:std::collections::HashSet<&str>=connections.iter().map(|r|r.id.as_str()).collect();
    for r in &connections{let _:Connection=r.clone().try_into().map_err(|_|anyhow::anyhow!("invalid source connection record"))?;}
    for r in &clients{
        anyhow::ensure!(ids.contains(r.connection_id.as_str()),"source has an orphaned client record");
        let _:Client=r.clone().try_into().map_err(|_|anyhow::anyhow!("invalid source client record"))?;
    }
    for r in &admins{
        anyhow::ensure!((3..=64).contains(&r.username.len())&&r.username.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'.'|b'-'|b'_')),"invalid source administrator name");
        let hash=argon2::PasswordHash::new(&r.password_hash).map_err(|_|anyhow::anyhow!("invalid source administrator hash"))?;
        anyhow::ensure!(hash.algorithm.as_str()=="argon2id","unsupported source administrator hash");
    }
    let mut write=pool.begin().await?;
    // Lock all destination tables before determining emptiness: another process
    // cannot insert into any of them between this check and commit.
    sqlx::query("LOCK TABLE administrators, sessions, connections, clients, network_nodes, saved_subscriptions, subscription_access, integration_tokens, xray_observed_usage, node_heartbeat, xray_network_policy, node_control, overview_host_history, overview_xray_history IN EXCLUSIVE MODE").execute(&mut *write).await?;
    let empty:bool=sqlx::query_scalar("SELECT NOT (EXISTS(SELECT 1 FROM administrators) OR EXISTS(SELECT 1 FROM sessions) OR EXISTS(SELECT 1 FROM connections) OR EXISTS(SELECT 1 FROM clients) OR EXISTS(SELECT 1 FROM network_nodes) OR EXISTS(SELECT 1 FROM saved_subscriptions) OR EXISTS(SELECT 1 FROM subscription_access) OR EXISTS(SELECT 1 FROM integration_tokens) OR EXISTS(SELECT 1 FROM xray_observed_usage) OR EXISTS(SELECT 1 FROM node_heartbeat) OR EXISTS(SELECT 1 FROM xray_network_policy) OR EXISTS(SELECT 1 FROM node_control) OR EXISTS(SELECT 1 FROM overview_host_history) OR EXISTS(SELECT 1 FROM overview_xray_history))").fetch_one(&mut *write).await?;
    anyhow::ensure!(empty,"PostgreSQL destination is not empty; copy refused");
    if let Some(raw)=policy {
        sqlx::query("INSERT INTO xray_network_policy(slot,policy) VALUES(1,$1)").bind(raw).execute(&mut *write).await
            .map_err(|_|anyhow::anyhow!("Xray network policy copy failed; transaction rolled back"))?;
    }
    // Map database errors to messages without query values or constraint details.
    for r in &admins{
        sqlx::query("INSERT INTO administrators(id,username,password_hash,created_at,mfa_state) VALUES($1,$2,$3,$4,$5)")
            .bind(&r.id).bind(&r.username).bind(&r.password_hash).bind(r.created_at).bind(mfa.get(&r.id).map(String::as_str).unwrap_or("{}")).execute(&mut *write).await
            .map_err(|_|anyhow::anyhow!("administrator copy failed; transaction rolled back"))?;
    }
    for r in &connections{
        sqlx::query("INSERT INTO connections(id,name,protocol,listen,port,enabled,settings,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(&r.id).bind(&r.name).bind(&r.protocol).bind(&r.listen).bind(r.port).bind(r.enabled).bind(&r.settings).bind(r.created_at).bind(r.updated_at).execute(&mut *write).await
            .map_err(|_|anyhow::anyhow!("connection copy failed; transaction rolled back"))?;
    }
    for r in &clients{
        sqlx::query("INSERT INTO clients(id,connection_id,name,enabled,quota_bytes,expires_at,credentials,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(&r.id).bind(&r.connection_id).bind(&r.name).bind(r.enabled).bind(r.quota_bytes).bind(r.expires_at).bind(&r.credentials).bind(r.created_at).bind(r.updated_at).execute(&mut *write).await
            .map_err(|_|anyhow::anyhow!("client copy failed; transaction rolled back"))?;
    }
    for node in &nodes {
        sqlx::query("INSERT INTO network_nodes(id,name,host,port) VALUES($1,$2,$3,$4)")
            .bind(&node.id).bind(&node.name).bind(&node.host).bind(i32::from(node.port))
            .execute(&mut *write).await
            .map_err(|_| anyhow::anyhow!("network node copy failed; transaction rolled back"))?;
    }
    for (slot, group, entries) in &groups {
        sqlx::query("INSERT INTO saved_subscriptions(slot,id,name,entries) VALUES($1,$2,$3,$4)")
            .bind(slot).bind(&group.id).bind(&group.name).bind(entries)
            .execute(&mut *write).await.map_err(|_| anyhow::anyhow!("subscription copy failed; transaction rolled back"))?;
    }
    for row in &usage {
        sqlx::query("INSERT INTO xray_observed_usage(client_id,generation,uplink_total,downlink_total,uplink_last,downlink_last,sampled_at) VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(&row.client_id).bind(&row.generation).bind(row.uplink_total).bind(row.downlink_total).bind(row.uplink_last).bind(row.downlink_last).bind(row.sampled_at)
            .execute(&mut *write).await.map_err(|_|anyhow::anyhow!("observed usage copy failed; transaction rolled back"))?;
    }
    for (table,rows) in &history {
        for (stamp,sample) in rows {
            sqlx::query(&format!("INSERT INTO {table}(sampled_at,sample) VALUES($1,$2)"))
                .bind(stamp).bind(sample).execute(&mut *write).await.map_err(|_|anyhow::anyhow!("overview history copy failed; transaction rolled back"))?;
        }
        let count:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {table}")).fetch_one(&mut *write).await?;
        anyhow::ensure!(count==rows.len() as i64,"overview history count mismatch");
    }
    let actual:(i64,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT COUNT(*) FROM administrators),(SELECT COUNT(*) FROM connections),(SELECT COUNT(*) FROM clients),(SELECT COUNT(*) FROM network_nodes),(SELECT COUNT(*) FROM saved_subscriptions),(SELECT COUNT(*) FROM xray_observed_usage)").fetch_one(&mut *write).await?;
    anyhow::ensure!(actual==(a,c,p,nodes.len() as i64,groups.len() as i64,usage.len() as i64),"destination counts differ; transaction rolled back");
    write.commit().await.map_err(|_|anyhow::anyhow!("copy commit failed; inspect destination before retrying"))?;
    Ok(CopyReport{administrators:admins.len(),connections:connections.len(),clients:clients.len(),network_nodes:nodes.len(),saved_subscriptions:groups.len(),observed_usage_rows:usage.len(),sessions_not_copied:sessions,subscription_access_not_copied:access_count})
}

/// Atomically create the first testable published HTTPS record and its first
/// independently generated client. Existing enabled records are never replaced.
pub(crate) async fn seed_published_connection(
    db: &Store,
    kind: crate::xray::publication::Kind,
    grpc: bool,
    worker_hy2: Option<&Connection>,
    worker_tuic: Option<&Connection>,
) -> Result<connect_hub_domain::PublishedVlessEntry, StoreError> {
    let connection_id = Uuid::new_v4().to_string();
    let client_id = Uuid::new_v4().to_string();
    use crate::xray::publication::{Kind,VLESS_GRPC_PORT,VLESS_GRPC_SERVICE};
    if grpc && kind!=Kind::Vless { return Err(StoreError::Conflict); }
    let (settings,port,label)=if grpc {
        (serde_json::json!({"transport":{"network":"grpc","service_name":VLESS_GRPC_SERVICE,"multi_mode":false}}),VLESS_GRPC_PORT,"VLESS · gRPC HTTPS")
    } else {
        (serde_json::json!({"transport":{"network":"websocket","path":kind.path()}}),kind.port(),kind.label())
    };
    let settings=settings.to_string();
    let credentials = match kind {
        Kind::Vless | Kind::Vmess => serde_json::json!({"id":Uuid::new_v4().to_string()}),
        Kind::Trojan => serde_json::json!({"password":Uuid::new_v4().simple().to_string()}),
    }.to_string();
    // The only exceptions for this transaction are the exact enabled records
    // previously matched to authenticated worker endpoints by Publication.
    // Compare their stored fields under the existing transaction/lock; no
    // browser flag or generic unsupported-protocol exception.
    let owned_id=worker_hy2.map(|r|r.id.as_str()).unwrap_or("");
    let owned_listen=worker_hy2.map(|r|r.config.listen.to_string()).unwrap_or_default();
    let owned_port=worker_hy2.map(|r|i64::from(r.config.port)).unwrap_or_default();
    let owned_settings=worker_hy2.map(|r|r.config.settings.to_string()).unwrap_or_default();
    let tuic_id=worker_tuic.map(|r|r.id.as_str()).unwrap_or("");
    let tuic_listen=worker_tuic.map(|r|r.config.listen.to_string()).unwrap_or_default();
    let tuic_port=worker_tuic.map(|r|i64::from(r.config.port)).unwrap_or_default();
    let tuic_settings=worker_tuic.map(|r|r.config.settings.to_string()).unwrap_or_default();
    let now = crate::now();
    let inserted = with_pool!(db, |pool| {
        let mut tx = pool.begin().await?;
        if db.is_postgres() {
            sqlx::query("LOCK TABLE connections IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx).await?;
        }
        let rows = sqlx::query(
            "INSERT INTO connections(id,name,protocol,listen,port,enabled,settings,created_at,updated_at)
             SELECT $1,$2,$3,'127.0.0.1',$4,$5,$6,$7,$7
             WHERE NOT EXISTS (SELECT 1 FROM connections WHERE enabled = $5
                AND (protocol = $3 OR port = $4 OR
                    (protocol NOT IN ('vless', 'trojan', 'vmess')
                    AND NOT ($12 AND protocol='hysteria2' AND id=$8 AND listen=$9 AND port=$10 AND settings=$11)
                    AND NOT ($17 AND protocol='tuic' AND id=$13 AND listen=$14 AND port=$15 AND settings=$16))))",
        )
        .bind(&connection_id).bind(label).bind(kind.protocol().name()).bind(i64::from(port)).bind(true)
        .bind(&settings).bind(now).bind(owned_id).bind(&owned_listen).bind(owned_port).bind(&owned_settings).bind(worker_hy2.is_some()).bind(tuic_id).bind(&tuic_listen).bind(tuic_port).bind(&tuic_settings).bind(worker_tuic.is_some()).execute(&mut *tx).await?.rows_affected();
        if rows != 1 {
            tx.rollback().await?;
            Ok::<_, sqlx::Error>(false)
        } else {
            sqlx::query(
                "INSERT INTO clients(id,connection_id,name,enabled,credentials,created_at,updated_at)
                 VALUES($1,$2,$3,$4,$5,$6,$6)",
            )
            .bind(&client_id).bind(&connection_id).bind("Первый клиент").bind(true)
            .bind(&credentials).bind(now).execute(&mut *tx).await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(true)
        }
    })
    .map_err(|e| match e {
        sqlx::Error::Database(ref cause) if cause.is_unique_violation() => StoreError::Conflict,
        e => StoreError::Sql(e),
    })?;
    if !inserted {
        return Err(StoreError::Conflict);
    }
    Ok(connect_hub_domain::PublishedVlessEntry { connection_id, client_id })
}
