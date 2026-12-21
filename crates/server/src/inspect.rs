//! Read-only inventory of a supplied SQLite database. No row contents are exported.
use serde::Serialize;
use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct Column {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub primary_key: bool,
}
#[derive(Debug, Serialize)]
pub struct Table {
    pub name: String,
    pub rows: i64,
    pub columns: Vec<Column>,
}
#[derive(Debug, Serialize)]
pub struct Inventory {
    pub format: &'static str,
    pub tables: Vec<Table>,
}
fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub async fn inventory(path: &Path) -> anyhow::Result<Inventory> {
    anyhow::ensure!(path.is_file(), "source must be an existing SQLite file");
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false);
    let mut db = SqliteConnection::connect_with(&opts).await?;
    sqlx::query("PRAGMA query_only=ON").execute(&mut db).await?;
    let mut tx = db.begin().await?;
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetch_all(&mut *tx).await?;
    let mut tables = Vec::new();
    for name in names {
        let rows: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {}", identifier(&name)))
            .fetch_one(&mut *tx)
            .await?;
        let description =
            sqlx::query("SELECT name, type, [notnull], pk FROM pragma_table_info(?) ORDER BY cid")
                .bind(&name)
                .fetch_all(&mut *tx)
                .await?;
        let mut columns = Vec::new();
        for row in description {
            let pk = row.try_get::<i64, _>("pk")? > 0;
            columns.push(Column {
                name: row.try_get("name")?,
                data_type: row.try_get("type")?,
                nullable: row.try_get::<i64, _>("notnull")? == 0 && !pk,
                primary_key: pk,
            });
        }
        tables.push(Table {
            name,
            rows,
            columns,
        });
    }
    tx.rollback().await?;
    Ok(Inventory {
        format: "connect-hub-sqlite-inventory-v1",
        tables,
    })
}
