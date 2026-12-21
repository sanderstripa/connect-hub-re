use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use crate::data::{Store,with_pool};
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

pub async fn create_admin(
    db: &Store,
    username: &str,
    password: String,
) -> Result<(), AuthError> {
    if !validate_username(username) {
        return Err(AuthError::Username);
    }
    if !validate_password(&password) {
        return Err(AuthError::Password);
    }
    let hash = hash(password).await?;
    let result = with_pool!(db, |pool| sqlx::query(
        "INSERT INTO administrators (id, username, password_hash, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(username)
    .bind(hash)
    .bind(crate::now())
    .execute(pool)
    .await.map(|_|()));
    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(AuthError::Exists),
        Err(e) => Err(e.into()),
    }
}

pub async fn authenticate(
    db: &Store,
    username: &str,
    password: String,
    dummy_hash: &str,
) -> Result<String, AuthError> {
    if !validate_username(username) || !validate_password(&password) {
        return Err(AuthError::Invalid);
    }
    let admin: Option<(String, String)> =
        with_pool!(db, |pool| sqlx::query_as("SELECT id, password_hash FROM administrators WHERE username=$1").bind(username).fetch_optional(pool).await)?;
    let candidate = admin
        .as_ref()
        .map(|(_, hash)| hash.as_str())
        .unwrap_or(dummy_hash)
        .to_owned();
    let valid = verify(password, candidate).await?;
    let (id, _) = admin.filter(|_| valid).ok_or(AuthError::Invalid)?;
    let token = token();
    with_pool!(db, |pool| {
    let mut transaction = pool.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
        .bind(crate::now())
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO sessions (token_hash, administrator_id, expires_at) VALUES($1, $2, $3)")
        .bind(fingerprint(&token))
        .bind(id)
        .bind(crate::now() + SESSION_SECONDS)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
    })?;
    Ok(token)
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
    with_pool!(db, |pool| sqlx::query("DELETE FROM sessions WHERE token_hash=$1").bind(fingerprint(token)).execute(pool).await.map(|_|()))?;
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
