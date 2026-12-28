//! Private, bounded saved selections. No profile secrets, network address, or
//! bearer capability is persisted here. Deleted members fail at export time.
use crate::data::{Store, StoreError, with_pool};
use connect_hub_domain::{PublishedExportFormat, PublishedExportRequest, SavedSubscription, SavedSubscriptionDraft};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(FromRow)]
pub(crate) struct Row {
    pub slot: i32,
    pub id: String,
    pub name: String,
    pub entries: String,
}

fn canonical_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|value| value.to_string() == id)
}

pub(crate) fn normalize(mut draft: SavedSubscriptionDraft) -> Result<SavedSubscriptionDraft, &'static str> {
    draft.name = draft.name.trim().to_owned();
    if draft.name.is_empty() || draft.name.chars().count() > 80 || draft.name.chars().any(char::is_control) {
        return Err("invalid subscription name");
    }
    let request = PublishedExportRequest { format: PublishedExportFormat::Links, entries: draft.entries.clone() };
    crate::subscription::published::validate(&request).map_err(|_| "invalid subscription selection")?;
    if !draft.entries.iter().all(|e| canonical_id(&e.connection_id) && canonical_id(&e.client_id)) {
        return Err("invalid subscription selection");
    }
    Ok(draft)
}

impl TryFrom<Row> for SavedSubscription {
    type Error = StoreError;
    fn try_from(row: Row) -> Result<Self, Self::Error> {
        if !(1..=256).contains(&row.slot) || !canonical_id(&row.id) || row.entries.len() > 8192 {
            return Err(StoreError::InvalidPersisted);
        }
        let draft = SavedSubscriptionDraft {
            name: row.name,
            entries: serde_json::from_str(&row.entries).map_err(|_| StoreError::InvalidPersisted)?,
        };
        let valid = normalize(draft.clone()).map_err(|_| StoreError::InvalidPersisted)?;
        if draft != valid { return Err(StoreError::InvalidPersisted); }
        Ok(Self { id: row.id, name: draft.name, entries: draft.entries })
    }
}

pub(crate) async fn list(db: &Store) -> Result<Vec<SavedSubscription>, StoreError> {
    let rows = with_pool!(db, |pool| sqlx::query_as::<_, Row>(
        "SELECT slot,id,name,entries FROM saved_subscriptions ORDER BY name,id"
    ).fetch_all(pool).await)?;
    rows.into_iter().map(TryInto::try_into).collect()
}

pub(crate) async fn read(db: &Store, id: &str) -> Result<SavedSubscription, StoreError> {
    let row = with_pool!(db, |pool| sqlx::query_as::<_, Row>(
        "SELECT slot,id,name,entries FROM saved_subscriptions WHERE id=$1"
    ).bind(id).fetch_optional(pool).await)?.ok_or(StoreError::NotFound)?;
    row.try_into()
}

pub(crate) async fn create(db: &Store, draft: SavedSubscriptionDraft) -> Result<SavedSubscription, StoreError> {
    let draft = normalize(draft).map_err(|_| StoreError::InvalidPersisted)?;
    let id = Uuid::new_v4().to_string();
    let entries = serde_json::to_string(&draft.entries).map_err(|_| StoreError::InvalidPersisted)?;
    // The slot constraint enforces the limit across concurrent writers even
    // when an independent panel process uses the same database.
    let row = with_pool!(db, |pool| sqlx::query_as::<_, Row>(
        "WITH RECURSIVE slots(slot) AS (SELECT 1 UNION ALL SELECT slot+1 FROM slots WHERE slot<256)
         INSERT INTO saved_subscriptions(slot,id,name,entries)
         SELECT slot,$1,$2,$3 FROM slots WHERE slot NOT IN (SELECT slot FROM saved_subscriptions)
         ORDER BY slot LIMIT 1 RETURNING slot,id,name,entries"
    ).bind(id).bind(draft.name).bind(entries).fetch_optional(pool).await)
        .map_err(|err| match err {
            sqlx::Error::Database(e) if e.is_unique_violation() => StoreError::Conflict,
            other => other.into(),
        })?.ok_or(StoreError::Conflict)?;
    row.try_into()
}

pub(crate) async fn update(db: &Store, id:&str, draft:SavedSubscriptionDraft) -> Result<SavedSubscription,StoreError> {
    let draft=normalize(draft).map_err(|_|StoreError::InvalidPersisted)?;
    let entries=serde_json::to_string(&draft.entries).map_err(|_|StoreError::InvalidPersisted)?;
    let row=with_pool!(db, |pool| sqlx::query_as::<_,Row>(
        "UPDATE saved_subscriptions SET name=$2,entries=$3 WHERE id=$1 RETURNING slot,id,name,entries"
    ).bind(id).bind(draft.name).bind(entries).fetch_optional(pool).await)?.ok_or(StoreError::NotFound)?;
    row.try_into()
}

pub(crate) async fn delete(db: &Store, id: &str) -> Result<(), StoreError> {
    let count = with_pool!(db, |pool| sqlx::query("DELETE FROM saved_subscriptions WHERE id=$1")
        .bind(id).execute(pool).await.map(|done| done.rows_affected()))?;
    if count == 0 { Err(StoreError::NotFound) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connect_hub_domain::PublishedSelection;

    #[tokio::test]
    async fn bounded_private_rows_survive_database_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("groups.sqlite");
        let store = crate::data::open(&path).await.unwrap();
        let selected = PublishedSelection {
            connection_id: Uuid::new_v4().to_string(),
            client_id: Uuid::new_v4().to_string(),
        };
        let draft = SavedSubscriptionDraft { name: "private group".into(), entries: vec![selected.clone()] };
        assert!(normalize(SavedSubscriptionDraft { name: "invalid".into(), entries: vec![selected.clone(), selected] }).is_err());
        let first = create(&store, draft.clone()).await.unwrap();
        for _ in 1..256 {
            create(&store, draft.clone()).await.unwrap();
        }
        assert!(matches!(create(&store, draft.clone()).await, Err(StoreError::Conflict)));
        store.close().await;
        let reopened = crate::data::open(&path).await.unwrap();
        assert_eq!(list(&reopened).await.unwrap().len(), 256);
        assert_eq!(read(&reopened, &first.id).await.unwrap(), first);
        delete(&reopened, &first.id).await.unwrap();
        assert!(matches!(read(&reopened, &first.id).await, Err(StoreError::NotFound)));
        assert_ne!(create(&reopened, draft).await.unwrap().id, first.id);
    }
}
