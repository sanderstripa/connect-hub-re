use crate::data::{Store, StoreError, with_pool};
use connect_hub_domain::{NetworkNode, NodeDraft, ValidationError};
use sqlx::FromRow;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(FromRow)]
pub(crate) struct Row {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: i32,
}

fn normalize(draft: NodeDraft) -> Result<NodeDraft, StoreError> {
    let name = draft.name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(ValidationError::NodeName.into());
    }
    if draft.port == 0 {
        return Err(ValidationError::Port.into());
    }
    let raw = draft.host.trim();
    let host = if let Ok(ip) = raw.parse::<IpAddr>() {
        ip.to_string()
    } else {
        let dns = raw.strip_suffix('.').unwrap_or(raw);
        if dns.is_empty()
            || dns.len() > 253
            || dns.bytes().all(|c| c.is_ascii_digit() || c == b'.')
            || !dns.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(ValidationError::NodeHost.into());
        }
        dns.to_ascii_lowercase()
    };
    Ok(NodeDraft {
        name: name.into(),
        host,
        port: draft.port,
    })
}

impl TryFrom<Row> for NetworkNode {
    type Error = StoreError;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        let port = u16::try_from(row.port).map_err(|_| StoreError::InvalidPersisted)?;
        let draft = NodeDraft {
            name: row.name,
            host: row.host,
            port,
        };
        let valid = normalize(draft.clone()).map_err(|_| StoreError::InvalidPersisted)?;
        if draft != valid || Uuid::parse_str(&row.id).is_err() {
            return Err(StoreError::InvalidPersisted);
        }
        Ok(Self {
            id: row.id,
            name: draft.name,
            host: draft.host,
            port,
        })
    }
}

fn write_error(error: sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::Database(e) if e.is_unique_violation() => StoreError::Conflict,
        error => error.into(),
    }
}

pub(crate) async fn list(db: &Store) -> Result<Vec<NetworkNode>, StoreError> {
    let rows = with_pool!(db, |pool| sqlx::query_as::<_, Row>(
        "SELECT id, name, host, port FROM network_nodes ORDER BY name, id"
    )
    .fetch_all(pool)
    .await)?;
    rows.into_iter().map(TryInto::try_into).collect()
}

pub(crate) async fn create(db: &Store, draft: NodeDraft) -> Result<NetworkNode, StoreError> {
    let draft = normalize(draft)?;
    let id = Uuid::new_v4().to_string();
    let row = with_pool!(db, |pool| sqlx::query_as::<_, Row>(
        "INSERT INTO network_nodes(id,name,host,port) VALUES($1,$2,$3,$4) RETURNING id,name,host,port"
    ).bind(&id).bind(&draft.name).bind(&draft.host).bind(i32::from(draft.port))
        .fetch_one(pool).await).map_err(write_error)?;
    row.try_into()
}

pub(crate) async fn update(
    db: &Store,
    id: &str,
    draft: NodeDraft,
) -> Result<NetworkNode, StoreError> {
    let draft = normalize(draft)?;
    let row = with_pool!(db, |pool| {
        let mut tx = pool.begin().await?;
        let row=sqlx::query_as::<_, Row>(
            "UPDATE network_nodes SET name=$1,host=$2,port=$3 WHERE id=$4 RETURNING id,name,host,port"
        ).bind(&draft.name).bind(&draft.host).bind(i32::from(draft.port)).bind(id)
            .fetch_optional(&mut *tx).await.map_err(write_error)?.ok_or(StoreError::NotFound)?;
        // An edited record requires new pairing; a reverted endpoint must not
        // resurrect the former capability or report a stale measurement.
        sqlx::query("DELETE FROM node_heartbeat WHERE node_id=$1").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM node_control WHERE node_id=$1").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<Row,StoreError>(row)
    })?;
    row.try_into()
}

pub(crate) async fn delete(db: &Store, id: &str) -> Result<(), StoreError> {
    let count = with_pool!(db, |pool| sqlx::query(
        "DELETE FROM network_nodes WHERE id=$1"
    )
    .bind(id)
    .execute(pool)
    .await
    .map(|done| done.rows_affected()))?;
    if count == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}
