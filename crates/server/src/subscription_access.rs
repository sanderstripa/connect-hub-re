//! Revocable read-only capabilities for explicitly saved profile selections.
//! Only the fingerprint is persisted; the secret is returned once at issue.
use crate::data::{Store, StoreError, with_pool};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub(crate) const MIN_LIFETIME: i64 = 60;
pub(crate) const MAX_LIFETIME: i64 = 365 * 24 * 60 * 60;

pub(crate) fn fingerprint(secret: &str) -> Option<String> {
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some(hex::encode(Sha256::digest(secret.as_bytes())))
}

pub(crate) async fn issue(db: &Store, group: &str, origin: &str, now: i64, lifetime: i64) -> Result<(String,i64), StoreError> {
    if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&lifetime) || now < 0 || !origin.starts_with("https://") || origin.len()>512 {
        return Err(StoreError::InvalidPersisted);
    }
    let expires = now.checked_add(lifetime).ok_or(StoreError::InvalidPersisted)?;
    let mut bytes=[0u8;32];
    OsRng.fill_bytes(&mut bytes);
    let secret=hex::encode(bytes);
    let hash=fingerprint(&secret).ok_or(StoreError::InvalidPersisted)?;
    with_pool!(db, |pool| sqlx::query(
        "INSERT INTO subscription_access(group_id,token_hash,origin,issued_at,expires_at) VALUES($1,$2,$3,$4,$5)
         ON CONFLICT(group_id) DO UPDATE SET token_hash=excluded.token_hash,origin=excluded.origin,issued_at=excluded.issued_at,expires_at=excluded.expires_at"
    ).bind(group).bind(hash).bind(origin).bind(now).bind(expires).execute(pool).await.map(|_|()))?;
    Ok((secret,expires))
}

pub(crate) async fn active_expiry(db: &Store, group: &str, origin: &str, now: i64) -> Result<Option<i64>, StoreError> {
    Ok(with_pool!(db, |pool| sqlx::query_scalar(
        "SELECT expires_at FROM subscription_access WHERE group_id=$1 AND origin=$2 AND issued_at<=$3 AND expires_at>$3"
    ).bind(group).bind(origin).bind(now).fetch_optional(pool).await)?)
}

pub(crate) async fn lookup(db: &Store, hash: &str, origin: &str, now: i64) -> Result<Option<(String,i64)>, StoreError> {
    Ok(with_pool!(db, |pool| sqlx::query_as(
        "SELECT group_id,expires_at FROM subscription_access WHERE token_hash=$1 AND origin=$2 AND issued_at<=$3 AND expires_at>$3"
    ).bind(hash).bind(origin).bind(now).fetch_optional(pool).await)?)
}

pub(crate) async fn revoke(db: &Store, group: &str) -> Result<(), StoreError> {
    with_pool!(db, |pool| sqlx::query("DELETE FROM subscription_access WHERE group_id=$1")
        .bind(group).execute(pool).await.map(|_|()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    #[tokio::test]
    async fn secret_fingerprint_origin_expiry_rotation_revoke_and_restart() {
        let dir=tempfile::tempdir().unwrap();
        let db_path=dir.path().join("access.sqlite");
        let store=crate::data::open(&db_path).await.unwrap();
        let group=Uuid::new_v4().to_string();
        let entries=serde_json::json!([{"connection_id":Uuid::new_v4().to_string(),"client_id":Uuid::new_v4().to_string()}]).to_string();
        sqlx::query("INSERT INTO saved_subscriptions(slot,id,name,entries) VALUES(1,$1,'fixture',$2)")
            .bind(&group).bind(entries).execute(store.sqlite().unwrap()).await.unwrap();
        let origin="https://panel.fixture.invalid:18443";
        let now=crate::now();
        let (one,expires)=issue(&store,&group,origin,now,60).await.unwrap();
        let hash=fingerprint(&one).unwrap();
        assert_ne!(one,hash);
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT token_hash FROM subscription_access").fetch_one(store.sqlite().unwrap()).await.unwrap(),hash);
        assert_eq!(lookup(&store,&hash,origin,now).await.unwrap(),Some((group.clone(),expires)));
        assert!(lookup(&store,&hash,"https://other.invalid:18443",now).await.unwrap().is_none());
        assert!(lookup(&store,&hash,origin,now-1).await.unwrap().is_none());
        assert!(lookup(&store,&hash,origin,expires).await.unwrap().is_none());
        store.close().await;
        let reopened=crate::data::open(&db_path).await.unwrap();
        assert_eq!(active_expiry(&reopened,&group,origin,now).await.unwrap(),Some(expires));
        let (two,_)=issue(&reopened,&group,origin,now+1,60).await.unwrap();
        assert_ne!(two,one);
        assert!(lookup(&reopened,&hash,origin,now+1).await.unwrap().is_none());
        assert!(lookup(&reopened,&fingerprint(&two).unwrap(),origin,now+1).await.unwrap().is_some());
        revoke(&reopened,&group).await.unwrap();
        assert!(lookup(&reopened,&fingerprint(&two).unwrap(),origin,now+1).await.unwrap().is_none());
        let (three,_)=issue(&reopened,&group,origin,now+2,60).await.unwrap();
        sqlx::query("DELETE FROM saved_subscriptions WHERE id=$1").bind(&group).execute(reopened.sqlite().unwrap()).await.unwrap();
        assert!(lookup(&reopened,&fingerprint(&three).unwrap(),origin,now+2).await.unwrap().is_none());
    }
}
