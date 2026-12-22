//! Persist a conservative lower bound of observed, non-reset engine counters.
//! One bounded row per existing client; no traffic inspection or quota enforcement.
use crate::data::{Store, StoreError, with_pool};
use connect_hub_domain::{ObservedXrayUsage, XrayUsage};
use sqlx::FromRow;

#[derive(Clone, Debug, FromRow)]
pub(crate) struct Row {
    pub client_id: String,
    pub generation: String,
    pub uplink_total: Option<i64>,
    pub downlink_total: Option<i64>,
    pub uplink_last: Option<i64>,
    pub downlink_last: Option<i64>,
    pub sampled_at: i64,
}

impl Row {
    pub(crate) fn valid(&self) -> bool {
        uuid::Uuid::parse_str(&self.generation).is_ok()
            && self.sampled_at >= 0
            && (self.uplink_total.is_some() || self.downlink_total.is_some())
            && [(self.uplink_total, self.uplink_last), (self.downlink_total, self.downlink_last)]
                .into_iter().all(|(total,last)| total.is_none_or(|n| n >= 0)
                    && last.is_none_or(|n| n >= 0 && total.is_some_and(|t| t >= n)))
    }
}

fn advance(total: Option<i64>, previous: Option<i64>, observed: Option<u64>) -> Result<(Option<i64>,Option<i64>),StoreError> {
    let Some(value) = observed else { return Ok((total, previous)); };
    let value = i64::try_from(value).map_err(|_| StoreError::InvalidPersisted)?;
    let delta = value.checked_sub(previous.unwrap_or(0)).filter(|n| *n >= 0).ok_or(StoreError::InvalidPersisted)?;
    let total = total.unwrap_or(0).checked_add(delta).ok_or(StoreError::InvalidPersisted)?;
    Ok((Some(total),Some(value)))
}

// Only the one in-process sampler writes. Never run multiple panel instances
// against the same database. All rows in one observation commit together.
pub(crate) async fn record(db: &Store, usage: &XrayUsage) -> Result<(), StoreError> {
    if uuid::Uuid::parse_str(&usage.generation).is_err() || usage.sampled_at < 0 || usage.clients.len() > 4096 {
        return Err(StoreError::InvalidPersisted);
    }
    let mut ids = std::collections::HashSet::new();
    if !usage.clients.iter().all(|c| ids.insert(&c.client_id)) { return Err(StoreError::InvalidPersisted); }
    with_pool!(db, |pool| async {
        let mut tx = pool.begin().await?;
        for c in &usage.clients {
            if c.uplink_bytes.is_none() && c.downlink_bytes.is_none() { continue; }
            let old = sqlx::query_as::<_, Row>(
                "SELECT u.client_id,u.generation,u.uplink_total,u.downlink_total,u.uplink_last,u.downlink_last,u.sampled_at FROM xray_observed_usage u JOIN clients c ON c.id=u.client_id WHERE c.id=$1 AND c.connection_id=$2")
                .bind(&c.client_id).bind(&c.connection_id).fetch_optional(&mut *tx).await?;
            // A deleted or mismatched ID cannot acquire accounting records.
            let matches: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE id=$1 AND connection_id=$2")
                .bind(&c.client_id).bind(&c.connection_id).fetch_one(&mut *tx).await?;
            if matches != 1 { continue; }
            if old.as_ref().is_some_and(|r| !r.valid()) { return Err(StoreError::InvalidPersisted); }
            let same = old.as_ref().filter(|r| r.generation == usage.generation);
            let (up, up_last) = advance(old.as_ref().and_then(|r| r.uplink_total), same.and_then(|r| r.uplink_last), c.uplink_bytes)?;
            let (down, down_last) = advance(old.as_ref().and_then(|r| r.downlink_total), same.and_then(|r| r.downlink_last), c.downlink_bytes)?;
            sqlx::query("INSERT INTO xray_observed_usage(client_id,generation,uplink_total,downlink_total,uplink_last,downlink_last,sampled_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(client_id) DO UPDATE SET generation=excluded.generation,uplink_total=excluded.uplink_total,downlink_total=excluded.downlink_total,uplink_last=excluded.uplink_last,downlink_last=excluded.downlink_last,sampled_at=excluded.sampled_at")
                .bind(&c.client_id).bind(&usage.generation).bind(up).bind(down).bind(up_last).bind(down_last).bind(usage.sampled_at)
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok::<(), StoreError>(())
    }.await)
}

pub(crate) async fn list(db: &Store) -> Result<Vec<ObservedXrayUsage>, StoreError> {
    let rows = with_pool!(db, |pool| sqlx::query_as::<_, (String,String,String,String,Option<i64>,Option<i64>,i64)>(
        "SELECT c.connection_id,c.id,r.name,c.name,u.uplink_total,u.downlink_total,u.sampled_at FROM xray_observed_usage u JOIN clients c ON c.id=u.client_id JOIN connections r ON r.id=c.connection_id ORDER BY c.connection_id,c.id LIMIT 4097"
    ).fetch_all(pool).await)?;
    if rows.len() > 4096 { return Err(StoreError::Conflict); }
    rows.into_iter().map(|(connection_id,client_id,connection_name,client_name,up,down,sampled_at)| {
        let convert = |n: Option<i64>| n.map(u64::try_from).transpose().map_err(|_| StoreError::InvalidPersisted);
        Ok(ObservedXrayUsage{connection_id,client_id,connection_name,client_name,
            uplink_observed:convert(up)?,downlink_observed:convert(down)?,sampled_at})
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stored_observations_survive_restart_and_add_only_new_deltas() {
        use connect_hub_domain::{ClientDraft,ConnectionDraft,Protocol,XrayClientUsage};
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observed.sqlite");
        let db = crate::data::open(&path).await.unwrap();
        let r = crate::data::create_connection(&db,ConnectionDraft{
            name:"fixture".into(), protocol:Protocol::Vless, listen:"127.0.0.1".parse().unwrap(),
            port:10000, enabled:false, settings:json!({})
        }).await.unwrap();
        let c = crate::data::create_client(&db,&r.id,ClientDraft{
            name:"fixture client".into(), enabled:true, quota_bytes:None,expires_at:None,credentials:json!({})
        }).await.unwrap();
        let mut sample = XrayUsage{generation:uuid::Uuid::new_v4().to_string(), started_at:1,sampled_at:2,
            clients:vec![XrayClientUsage{connection_id:r.id.clone(),client_id:c.id.clone(),
                connection_name:"fixture".into(),client_name:"fixture client".into(),
                uplink_bytes:Some(12),downlink_bytes:None}]};
        record(&db,&sample).await.unwrap();
        record(&db,&sample).await.unwrap();
        sample.clients[0].uplink_bytes=Some(20);
        record(&db,&sample).await.unwrap();
        sample.clients[0].uplink_bytes=Some(19);
        assert!(record(&db,&sample).await.is_err());
        assert_eq!(list(&db).await.unwrap()[0].uplink_observed,Some(20));
        db.close().await;
        let db = crate::data::open(&path).await.unwrap();
        sample.generation=uuid::Uuid::new_v4().to_string();
        sample.clients[0].uplink_bytes=Some(7);
        sample.clients[0].downlink_bytes=Some(9);
        record(&db,&sample).await.unwrap();
        record(&db,&sample).await.unwrap();
        let rows=list(&db).await.unwrap();
        assert_eq!((rows[0].uplink_observed,rows[0].downlink_observed),(Some(27),Some(9)));
        let backup=dir.path().join("copy.sqlite");
        crate::snapshot::copy_private(&path,&backup).await.unwrap();
        let copy=crate::data::open(&backup).await.unwrap();
        assert_eq!(list(&copy).await.unwrap()[0].uplink_observed,Some(27));
        sqlx::query("DELETE FROM clients WHERE id=$1").bind(&c.id).execute(db.sqlite().unwrap()).await.unwrap();
        assert!(list(&db).await.unwrap().is_empty());
        record(&db,&sample).await.unwrap();
        assert!(list(&db).await.unwrap().is_empty());
    }
    #[test]
    fn delta_is_idempotent_and_never_uses_missing_as_zero() {
        assert_eq!(advance(None,None,None).unwrap(),(None,None));
        assert_eq!(advance(None,None,Some(12)).unwrap(),(Some(12),Some(12)));
        assert_eq!(advance(Some(12),Some(12),Some(12)).unwrap(),(Some(12),Some(12)));
        assert_eq!(advance(Some(12),Some(12),None).unwrap(),(Some(12),Some(12)));
        assert_eq!(advance(Some(12),None,Some(5)).unwrap(),(Some(17),Some(5)));
        assert!(advance(Some(12),Some(12),Some(11)).is_err());
        assert!(advance(Some(i64::MAX),None,Some(1)).is_err());
    }
}
