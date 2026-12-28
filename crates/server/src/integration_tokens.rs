//! Separate revocable monitoring credentials; never accepted as admin sessions.
use crate::data::{Store,StoreError,with_pool};
use connect_hub_domain::{IntegrationToken,IntegrationTokenDraft,IntegrationTokenGrant};
use rand_core::{OsRng,RngCore};
use sqlx::FromRow;
#[derive(FromRow)]
struct Row { id:String,name:String,enabled:bool }
impl From<Row> for IntegrationToken {
    fn from(r:Row)->Self{Self{id:r.id,name:r.name,enabled:r.enabled}}
}
fn name(d:&IntegrationTokenDraft)->Result<&str,StoreError>{
    let s=d.name.trim();
    if s.is_empty()||s.chars().count()>80||s.chars().any(char::is_control){return Err(StoreError::InvalidPersisted);}
    Ok(s)
}
fn conflict(e:sqlx::Error)->StoreError{
    match e{sqlx::Error::Database(ref d) if d.is_unique_violation()=>StoreError::Conflict,_=>e.into()}
}
pub async fn list(db:&Store)->Result<Vec<IntegrationToken>,StoreError>{
    Ok(with_pool!(db,|pool|sqlx::query_as::<_,Row>("SELECT id,name,enabled FROM integration_tokens ORDER BY name,id")
        .fetch_all(pool).await)?.into_iter().map(Into::into).collect())
}
pub async fn create(db:&Store,d:IntegrationTokenDraft)->Result<IntegrationTokenGrant,StoreError>{
    let n=name(&d)?;
    let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_|StoreError::InvalidPersisted)?;
    let token=hex::encode(bytes);
    let hash=crate::subscription_access::fingerprint(&token).ok_or(StoreError::InvalidPersisted)?;
    let id=uuid::Uuid::new_v4().to_string();
    let r=with_pool!(db,|pool|sqlx::query_as::<_,Row>(
        "WITH RECURSIVE slots(slot) AS (SELECT 1 UNION ALL SELECT slot+1 FROM slots WHERE slot<64)
        INSERT INTO integration_tokens(slot,id,name,token_hash,enabled)
        SELECT slot,$1,$2,$3,$4 FROM slots WHERE slot NOT IN (SELECT slot FROM integration_tokens)
        ORDER BY slot LIMIT 1 RETURNING id,name,enabled")
        .bind(id).bind(n).bind(hash).bind(d.enabled).fetch_optional(pool).await)
        .map_err(conflict)?.ok_or(StoreError::Conflict)?;
    Ok(IntegrationTokenGrant{record:r.into(),token})
}
pub async fn update(db:&Store,id:&str,d:IntegrationTokenDraft)->Result<IntegrationToken,StoreError>{
    let n=name(&d)?;
    Ok(with_pool!(db,|pool|sqlx::query_as::<_,Row>(
        "UPDATE integration_tokens SET name=$2, enabled=$3 WHERE id=$1 RETURNING id,name,enabled")
        .bind(id).bind(n).bind(d.enabled).fetch_optional(pool).await).map_err(conflict)?.ok_or(StoreError::NotFound)?.into())
}
pub async fn delete(db:&Store,id:&str)->Result<(),StoreError>{
    if with_pool!(db,|pool|sqlx::query("DELETE FROM integration_tokens WHERE id=$1").bind(id).execute(pool).await.map(|r|r.rows_affected()))?==0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}
pub async fn valid(db:&Store,token:&str)->Result<bool,StoreError>{
    let Some(hash)=crate::subscription_access::fingerprint(token) else{return Ok(false);};
    Ok(with_pool!(db,|pool|sqlx::query_scalar::<_,String>("SELECT id FROM integration_tokens WHERE token_hash=$1 AND enabled=TRUE")
        .bind(hash).fetch_optional(pool).await)?.is_some())
}
