//! Private logical backups of our exact PostgreSQL schema, without capabilities.
use anyhow::{Context,Result,ensure};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use sha2::{Digest,Sha256};
use sqlx::PgConnection;
use std::{collections::BTreeMap,io::{Read,Write},path::Path};
use crate::data::Store;

const DURABLE:&[&str]=&["administrators","connections","clients","network_nodes","saved_subscriptions","xray_observed_usage","xray_network_policy","overview_host_history","overview_xray_history"];
const EPHEMERAL:&[&str]=&["sessions","subscription_access","integration_tokens","node_heartbeat","node_control"];
const MAX:usize=256*1024*1024;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload { format:u32, migrations:Vec<(i64,String)>, tables:BTreeMap<String,Value> }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive { sha256:String, payload:Payload }
type Report=BTreeMap<String,usize>;
fn schema()->Vec<(i64,String)> {
    sqlx::migrate!("./migrations-postgres").iter().map(|m|(m.version,hex::encode(m.checksum.as_ref()))).collect()
}
async fn verify(db:&mut PgConnection)->Result<()> {
    let rows:Vec<(i64,bool,Vec<u8>)>=sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version").fetch_all(&mut *db).await?;
    ensure!(rows.iter().all(|r|r.1)&&rows.into_iter().map(|(v,_,h)|(v,hex::encode(h))).collect::<Vec<_>>()==schema(),"unknown PostgreSQL migrations");
    let mut actual:Vec<String>=sqlx::query_scalar("SELECT tablename::text FROM pg_catalog.pg_tables WHERE schemaname='connect_hub_re' ORDER BY tablename").fetch_all(&mut *db).await?;
    let mut expected:Vec<_>=DURABLE.iter().chain(EPHEMERAL).map(|name|name.to_string()).collect();
    expected.push("_sqlx_migrations".into());expected.sort();actual.sort();
    ensure!(actual==expected,"unexpected PostgreSQL schema tables");
    Ok(())
}
fn private_source(path:&Path)->Result<std::fs::File>{
    let meta=std::fs::symlink_metadata(path)?;
    ensure!(meta.is_file()&&meta.len()<=MAX as u64,"backup must be a bounded regular file");
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; ensure!(meta.permissions().mode()&0o077==0,"backup must be private"); }
    Ok(std::fs::File::open(path)?)
}
fn report(p:&Payload)->Result<Report>{
    let current=schema();
    ensure!(p.format==1&&(p.migrations==current||((11..current.len()).contains(&p.migrations.len())&&p.migrations==current[..p.migrations.len()])),"unsupported PostgreSQL backup format or schema");
    ensure!(p.tables.len()==DURABLE.len(),"unexpected backup tables");
    DURABLE.iter().map(|t|{
        let rows=p.tables.get(*t).and_then(Value::as_array).context("missing or invalid backup table")?;
        ensure!(rows.len()<=1_000_000&&rows.iter().all(Value::is_object),"invalid backup records");
        Ok((t.to_string(),rows.len()))
    }).collect()
}
fn load(path:&Path)->Result<Archive>{
    let mut bytes=Vec::new(); private_source(path)?.take(MAX as u64+1).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=MAX,"backup too large");
    let a:Archive=serde_json::from_slice(&bytes).context("invalid backup format")?;
    ensure!(hex::encode(Sha256::digest(serde_json::to_vec(&a.payload)?))==a.sha256,"backup checksum mismatch");
    report(&a.payload)?; Ok(a)
}
pub async fn backup(db:&Store,destination:&Path)->Result<Report>{
    let pool=db.postgres().context("PostgreSQL required")?;
    let parent=destination.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new(".")).canonicalize()?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; ensure!(std::fs::metadata(&parent)?.permissions().mode()&0o022==0,"backup directory is writable by other users"); }
    let destination=parent.join(destination.file_name().context("backup filename required")?);
    ensure!(matches!(std::fs::symlink_metadata(&destination),Err(e) if e.kind()==std::io::ErrorKind::NotFound),"backup destination exists");
    let mut tx=pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
    verify(&mut tx).await?;
    let mut tables=BTreeMap::new(); let mut total=0usize;
    for table in DURABLE {
        // Only compile-time table identifiers. Limit aggregate size before materializing.
        let (count,bytes):(i64,i64)=sqlx::query_as(&format!("SELECT count(*),coalesce(sum(pg_column_size(t)),0)::bigint FROM {table} t")).fetch_one(&mut *tx).await?;
        ensure!(count<=1_000_000 && bytes>=0 && bytes<=MAX as i64,"backup table exceeds safe limits");
        let text:String=sqlx::query_scalar(&format!("SELECT coalesce(json_agg(t),'[]'::json)::text FROM {table} t")).fetch_one(&mut *tx).await?;
        total=total.checked_add(text.len()).context("backup size overflow")?; ensure!(total<=MAX/2,"backup exceeds safe size");
        tables.insert(table.to_string(),serde_json::from_str(&text)?);
    }
    tx.commit().await?;
    let payload=Payload{format:1,migrations:schema(),tables};
    let result=report(&payload)?;
    let archive=Archive{sha256:hex::encode(Sha256::digest(serde_json::to_vec(&payload)?)),payload};
    let bytes=serde_json::to_vec(&archive)?;ensure!(bytes.len()<=MAX,"backup too large");
    let mut temp=tempfile::Builder::new().prefix(".connect-hub-pg-").tempfile_in(&parent)?;
    temp.write_all(&bytes)?;temp.as_file().sync_all()?;
    temp.persist_noclobber(&destination).context("backup destination exists or cannot be published")?;
    #[cfg(unix)] std::fs::File::open(&parent)?.sync_all()?;
    Ok(result)
}
pub async fn restore(db:&Store,source:&Path)->Result<Report>{
    let archive=load(source)?;
    let expected=report(&archive.payload)?;
    let pool=db.postgres().context("PostgreSQL required")?;
    let mut tx=pool.begin().await?;
    let all:Vec<_>=DURABLE.iter().chain(EPHEMERAL).copied().collect();
    sqlx::query(&format!("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE",all.join(","))).execute(&mut *tx).await?;
    verify(&mut tx).await?;
    for table in &all {
        let count:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {table}")).fetch_one(&mut *tx).await?;
        ensure!(count==0,"restore destination must be empty");
    }
    for table in DURABLE{
        let mut rows=archive.payload.tables[*table].clone();
        if *table=="administrators" {
            for row in rows.as_array_mut().context("invalid administrator rows")? {
                let object=row.as_object_mut().context("invalid administrator row")?;
                if archive.payload.migrations.len()==11 {object.insert("mfa_state".into(),Value::String("{}".into()));}
                ensure!(object.get("mfa_state").and_then(Value::as_str).is_some_and(|v|crate::mfa::Factors::parse(v).is_ok()),"invalid administrator factors");
            }
        }
        let count=sqlx::query(&format!("INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table}, $1::json)"))
            .bind(serde_json::to_string(&rows)?).execute(&mut *tx).await.map_err(|_|anyhow::anyhow!("restore failed in {table}; transaction rolled back"))?.rows_affected();
        ensure!(count==expected[*table] as u64,"restore row count mismatch");
    }
    tx.commit().await?;
    Ok(expected)
}
#[cfg(target_os="linux")]
pub async fn managed(db:&Store,directory:&Path)->Result<Report>{
    let guard=crate::snapshot::rotation(directory,"pg.json")?;
    let destination=guard.destination();
    let result=backup(db,&destination).await?;
    guard.finish()?;
    Ok(result)
}
