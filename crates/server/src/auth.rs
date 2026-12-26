use crate::data::{Store, with_pool};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const SESSION_SECONDS: i64 = 12 * 60 * 60;
pub const COOKIE: &str = "connect_hub_session";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    Invalid,
    #[error("username must be 3–64 ASCII letters, digits, dot, dash or underscore")]
    Username,
    #[error("password must contain 12–1024 bytes")]
    Password,
    #[error("choose a new password different from the current password")]
    SamePassword,
    #[error("administrator already exists")]
    Exists,
    #[error("password processing failed")]
    Hash,
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
}

fn validate_username(username: &str) -> bool {
    (3..=64).contains(&username.len())
        && username
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}
fn validate_password(password: &str) -> bool {
    (12..=1024).contains(&password.len())
}

pub async fn hash(password: String) -> Result<String, AuthError> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|p| p.to_string())
            .map_err(|_| AuthError::Hash)
    })
    .await
    .map_err(|_| AuthError::Hash)?
}
async fn verify(password: String, hash: String) -> Result<bool, AuthError> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash).map_err(|_| AuthError::Hash)?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    })
    .await
    .map_err(|_| AuthError::Hash)?
}
fn token() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn fingerprint(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}
fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|c| c.is_ascii_hexdigit())
}

pub async fn create_admin(db: &Store, username: &str, password: String) -> Result<(), AuthError> {
    if !validate_username(username) {
        return Err(AuthError::Username);
    }
    if !validate_password(&password) {
        return Err(AuthError::Password);
    }
    let hash = hash(password).await?;
    let result = with_pool!(db, |pool| {
        sqlx::query(
        "INSERT INTO administrators (id, username, password_hash, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(username)
    .bind(hash)
    .bind(crate::now())
    .execute(pool)
    .await.map(|_|())
    });
    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(AuthError::Exists),
        Err(e) => Err(e.into()),
    }
}

pub struct Verified { pub(crate) id:String, pub(crate) hash:String, pub(crate) username:String }
pub async fn authenticate(db:&Store,username:&str,password:String,dummy_hash:&str)->Result<String,AuthError>{
    authenticate_factor(db,username,password,dummy_hash,None).await
}
pub async fn authenticate_factor(db:&Store,username:&str,password:String,dummy_hash:&str,code:Option<&str>)->Result<String,AuthError>{
    let verified=verify_credentials(db,username,password,dummy_hash).await?;
    mint(db,&verified,crate::mfa::Factor::Code(code)).await
}
pub async fn verify_credentials(db:&Store,username:&str,password:String,dummy_hash:&str)->Result<Verified,AuthError>{
    if !validate_username(username) || !validate_password(&password) {
        return Err(AuthError::Invalid);
    }
    let admin: Option<(String, String)> = with_pool!(db, |pool| sqlx::query_as(
        "SELECT id, password_hash FROM administrators WHERE username=$1"
    )
    .bind(username)
    .fetch_optional(pool)
    .await)?;
    let candidate = admin
        .as_ref()
        .map(|(_, hash)| hash.as_str())
        .unwrap_or(dummy_hash)
        .to_owned();
    let valid = verify(password, candidate).await?;
    let (id, verified_hash) = admin.filter(|_| valid).ok_or(AuthError::Invalid)?;
    Ok(Verified{id,hash:verified_hash,username:username.into()})
}
#[cfg(test)]
async fn store_verified_session(db:&Store,id:&str,verified_hash:&str)->Result<String,AuthError>{
    mint(db,&Verified{id:id.into(),hash:verified_hash.into(),username:String::new()},crate::mfa::Factor::Code(None)).await
}
pub async fn mint(db:&Store,verified:&Verified,factor:crate::mfa::Factor<'_>)->Result<String,AuthError>{
    let id=&verified.id;let verified_hash=&verified.hash;
    let token = token();
    with_pool!(db, |pool| {
        let mut transaction = pool.begin().await?;
        // Serialize with password rotation on PostgreSQL's admin row and
        // SQLite's writer lock. Recheck the exact verifier before minting.
        let locked = sqlx::query("UPDATE administrators SET password_hash=password_hash WHERE id=$1 AND password_hash=$2")
            .bind(id).bind(verified_hash).execute(&mut *transaction).await?;
        if locked.rows_affected() != 1 {
            return Err(AuthError::Invalid);
        }
        let now = crate::now();
        let raw:String=sqlx::query_scalar("SELECT mfa_state FROM administrators WHERE id=$1").bind(id).fetch_one(&mut *transaction).await?;
        let mut factors=crate::mfa::Factors::parse(&raw)?;
        factors.verify(factor,now)?;
        if factors.enabled(){
            let encoded=serde_json::to_string(&factors).map_err(|_|AuthError::Hash)?;
            sqlx::query("UPDATE administrators SET mfa_state=$1 WHERE id=$2").bind(encoded).bind(id).execute(&mut *transaction).await?;
        }
        sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "INSERT INTO sessions (token_hash, administrator_id, expires_at) VALUES($1, $2, $3)",
        )
        .bind(fingerprint(&token))
        .bind(id)
        .bind(now + SESSION_SECONDS)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await
    })?;
    Ok(token)
}

/// Factor changes require a live authenticated session and fresh account password.
pub async fn session_factors(db:&Store,token:&str)->Result<crate::mfa::Factors,AuthError>{
    if !valid_token(token){return Err(AuthError::Invalid)}
    let raw:Option<String>=with_pool!(db,|pool|sqlx::query_scalar("SELECT a.mfa_state FROM administrators a JOIN sessions s ON s.administrator_id=a.id WHERE s.token_hash=$1 AND s.expires_at>$2").bind(fingerprint(token)).bind(crate::now()).fetch_optional(pool).await)?;
    crate::mfa::Factors::parse(&raw.ok_or(AuthError::Invalid)?)
}
pub async fn verified_factors(db:&Store,verified:&Verified)->Result<crate::mfa::Factors,AuthError>{
    let raw:Option<String>=with_pool!(db,|pool|sqlx::query_scalar("SELECT mfa_state FROM administrators WHERE id=$1 AND password_hash=$2").bind(&verified.id).bind(&verified.hash).fetch_optional(pool).await)?;
    crate::mfa::Factors::parse(&raw.ok_or(AuthError::Invalid)?)
}
pub async fn change_factors(db:&Store,verified:&Verified,token:&str,change:crate::mfa::Change)->Result<(crate::mfa::Factors,Vec<String>),AuthError>{
    if !valid_token(token){return Err(AuthError::Invalid)}
    let id=&verified.id;let token_hash=fingerprint(token);
    with_pool!(db,|pool|{
        let mut tx=pool.begin().await?;
        let locked=sqlx::query("UPDATE administrators SET password_hash=password_hash WHERE id=$1 AND password_hash=$2 AND EXISTS(SELECT 1 FROM sessions WHERE token_hash=$3 AND administrator_id=$1 AND expires_at>$4)")
            .bind(id).bind(&verified.hash).bind(&token_hash).bind(crate::now()).execute(&mut *tx).await?;
        if locked.rows_affected()!=1{return Err(AuthError::Invalid)}
        let raw:String=sqlx::query_scalar("SELECT mfa_state FROM administrators WHERE id=$1").bind(id).fetch_one(&mut *tx).await?;
        let mut factors=crate::mfa::Factors::parse(&raw)?;
        let codes=factors.change(change)?;
        let encoded=serde_json::to_string(&factors).map_err(|_|AuthError::Hash)?;
        sqlx::query("UPDATE administrators SET mfa_state=$1 WHERE id=$2").bind(encoded).bind(id).execute(&mut *tx).await?;
        // Never allow an older, password-only session to survive MFA enrolment.
        sqlx::query("DELETE FROM sessions WHERE administrator_id=$1 AND token_hash<>$2").bind(id).bind(&token_hash).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok::<_,AuthError>((factors,codes))
    })
}

pub async fn rotate_password(
    db: &Store,
    token: &str,
    current: String,
    replacement: String,
) -> Result<(), AuthError> {
    if !valid_token(token) || !validate_password(&current) {
        return Err(AuthError::Invalid);
    }
    if !validate_password(&replacement) {
        return Err(AuthError::Password);
    }
    let token_hash = fingerprint(token);
    let account: Option<(String, String)> = with_pool!(db, |pool| {
        sqlx::query_as(
        "SELECT a.id,a.password_hash FROM administrators a JOIN sessions s ON s.administrator_id=a.id WHERE s.token_hash=$1 AND s.expires_at>$2"
    ).bind(&token_hash).bind(crate::now()).fetch_optional(pool).await
    })?;
    let (id, verified_hash) = account.ok_or(AuthError::Invalid)?;
    let same_password = current == replacement;
    if !verify(current, verified_hash.clone()).await? {
        return Err(AuthError::Invalid);
    }
    if same_password {
        return Err(AuthError::SamePassword);
    }
    let replacement_hash = hash(replacement).await?;
    with_pool!(db, |pool| {
        let mut transaction = pool.begin().await?;
        let changed = sqlx::query(
            "UPDATE administrators SET password_hash=$1 WHERE id=$2 AND password_hash=$3 AND EXISTS (SELECT 1 FROM sessions WHERE token_hash=$4 AND administrator_id=$2 AND expires_at>$5)"
        ).bind(replacement_hash).bind(&id).bind(&verified_hash).bind(token_hash).bind(crate::now())
         .execute(&mut *transaction).await?;
        if changed.rows_affected() != 1 {
            return Err(AuthError::Invalid);
        }
        sqlx::query("DELETE FROM sessions WHERE administrator_id=$1")
            .bind(&id)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    })?;
    Ok(())
}

/// Operator-only SQLite recovery. Deliberately never migrates or initializes a database.
pub async fn recover_sqlite_admin(
    path: &std::path::Path,
    username: &str,
    replacement: String,
) -> anyhow::Result<()> {
    recover_sqlite_admin_with_mfa(path,username,replacement,false).await
}
pub async fn recover_sqlite_admin_with_mfa(path:&std::path::Path,username:&str,replacement:String,reset_mfa:bool)->anyhow::Result<()> {
    use sqlx::{
        Connection, SqliteConnection,
        sqlite::SqliteConnectOptions,
    };

    anyhow::ensure!(validate_username(username), AuthError::Username);
    anyhow::ensure!(validate_password(&replacement), AuthError::Password);
    let meta = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(meta.is_file(), "database must be an existing regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "database must not grant group or other access"
        );
    }

    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .foreign_keys(true)
        .pragma("trusted_schema", "OFF")
        .busy_timeout(std::time::Duration::from_secs(5));
    let mut conn = SqliteConnection::connect_with(&options).await?;
    crate::snapshot::validate(&mut conn).await?;
    let (id, prior_hash): (String, String) =
        sqlx::query_as("SELECT id, password_hash FROM administrators WHERE username=$1")
            .bind(username)
            .fetch_optional(&mut conn)
            .await?
            .ok_or_else(|| anyhow::anyhow!("administrator not found"))?;
    anyhow::ensure!(
        !verify(replacement.clone(), prior_hash.clone()).await?,
        AuthError::SamePassword
    );
    let replacement_hash = hash(replacement).await?;
    let mut transaction = conn.begin_with("BEGIN IMMEDIATE").await?;
    let affected = sqlx::query("UPDATE administrators SET password_hash=$1 WHERE id=$2 AND password_hash=$3")
        .bind(replacement_hash)
        .bind(&id)
        .bind(prior_hash)
        .execute(&mut *transaction)
        .await?;
    anyhow::ensure!(affected.rows_affected() == 1, "administrator changed; retry recovery");
    if reset_mfa {sqlx::query("UPDATE administrators SET mfa_state='{}' WHERE id=$1").bind(&id).execute(&mut *transaction).await?;}
    sqlx::query("DELETE FROM sessions WHERE administrator_id=$1")
        .bind(&id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn identity(db: &Store, token: &str) -> Result<String, AuthError> {
    if !valid_token(token) {
        return Err(AuthError::Invalid);
    }
    with_pool!(db, |pool| sqlx::query_scalar("SELECT administrators.username FROM administrators JOIN sessions ON administrators.id=sessions.administrator_id WHERE token_hash=$1 AND expires_at>$2").bind(fingerprint(token)).bind(crate::now()).fetch_optional(pool).await)?.ok_or(AuthError::Invalid)
}
pub async fn revoke(db: &Store, token: &str) -> Result<(), AuthError> {
    if !valid_token(token) {
        return Err(AuthError::Invalid);
    }
    with_pool!(db, |pool| sqlx::query(
        "DELETE FROM sessions WHERE token_hash=$1"
    )
    .bind(fingerprint(token))
    .execute(pool)
    .await
    .map(|_| ()))?;
    Ok(())
}
pub fn cookie(token: &str, secure: bool, expired: bool) -> String {
    format!(
        "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        if expired { "" } else { token },
        if expired { 0 } else { SESSION_SECONDS },
        if secure { "; Secure" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stale_verified_password_cannot_mint_session_after_rotation() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::data::open(&directory.path().join("rotation.sqlite"))
            .await
            .unwrap();
        let old = "fixture-original-password";
        let new = "fixture-replacement-password";
        create_admin(&db, "fixture", old.into()).await.unwrap();
        let (id, verified_hash): (String, String) =
            sqlx::query_as("SELECT id,password_hash FROM administrators WHERE username='fixture'")
                .fetch_one(db.sqlite().unwrap())
                .await
                .unwrap();
        assert!(verify(old.into(), verified_hash.clone()).await.unwrap());
        let prior = store_verified_session(&db, &id, &verified_hash)
            .await
            .unwrap();
        rotate_password(&db, &prior, old.into(), new.into())
            .await
            .unwrap();
        assert!(matches!(
            identity(&db, &prior).await,
            Err(AuthError::Invalid)
        ));
        // Simulates a login that has completed verification but was scheduled
        // out before acquiring the administrator lock to create its session.
        assert!(matches!(
            store_verified_session(&db, &id, &verified_hash).await,
            Err(AuthError::Invalid)
        ));
    }
}
