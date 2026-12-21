//! First independent Xray integration: typed, loopback-only SOCKS and VLESS
//! configurations with checked subprocess lifecycles. No shell is invoked.
use connect_hub_domain::{Client, Connection, Protocol};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::Write,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("no supported enabled connection was selected")]
    Empty,
    #[error("connection {0}: this local runtime milestone accepts only loopback addresses")]
    PublicBind(String),
    #[error("connection {0}: duplicate listen address and port")]
    DuplicateBind(String),
    #[error("connection {0}: protocol is not implemented by this adapter")]
    Unsupported(String),
    #[error("connection {0}: advanced settings are not implemented; refusing to discard them")]
    UnsupportedSettings(String),
    #[error("connection {0}: no eligible clients; refusing to launch an unauthenticated listener")]
    NoClients(String),
    #[error("connection {0}: client quotas are not enforced yet; refusing to activate this record")]
    Quota(String),
    #[error("connection {0}: client credentials are invalid or duplicated")]
    Credentials(String),
    #[error("configured engine path is not a regular file")]
    Binary,
    #[error("engine rejected its candidate configuration")]
    Rejected,
    #[error("engine process exited during startup")]
    Startup,
    #[error("engine operation exceeded its timeout")]
    Timeout,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocksCredential {
    username: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessCredential {
    id: String,
}

/// The first adapter deliberately rejects every enabled configuration it cannot
/// faithfully execute. Disabled records and expired/disabled clients are omitted.
/// A local test configuration does not imply support for public TLS/REALITY,
/// XHTTP, traffic quotas, advanced routing, or the remaining protocols.
pub fn render_local(records: &[(Connection, Vec<Client>)], now: i64) -> Result<Value, EngineError> {
    let mut bindings = HashSet::new();
    let mut inbounds = Vec::new();
    for (connection, clients) in records.iter().filter(|(record, _)| record.config.enabled) {
        let key = connection.id.clone();
        let config = &connection.config;
        if !config.listen.is_loopback() {
            return Err(EngineError::PublicBind(key));
        }
        if config.port == 0 || !bindings.insert((config.listen, config.port)) {
            return Err(EngineError::DuplicateBind(key));
        }
        if !config.settings.as_object().is_some_and(|o| o.is_empty()) {
            return Err(EngineError::UnsupportedSettings(key));
        }
        if !matches!(config.protocol, Protocol::Socks | Protocol::Vless) {
            return Err(EngineError::Unsupported(key));
        }
        let eligible: Vec<_> = clients
            .iter()
            .filter(|client| {
                client.config.enabled
                    && client.config.expires_at.is_none_or(|expires| expires > now)
            })
            .collect();
        if eligible.is_empty() {
            return Err(EngineError::NoClients(key));
        }
        if eligible
            .iter()
            .any(|client| client.config.quota_bytes.is_some())
        {
            return Err(EngineError::Quota(key));
        }
        if eligible
            .iter()
            .any(|client| client.connection_id != connection.id)
        {
            return Err(EngineError::Credentials(key));
        }
        let mut unique = HashSet::new();
        let mut users = Vec::new();
        let settings = match config.protocol {
            Protocol::Socks => {
                for client in eligible {
                    let item: SocksCredential =
                        serde_json::from_value(client.config.credentials.clone())
                            .map_err(|_| EngineError::Credentials(key.clone()))?;
                    if item.username.is_empty()
                        || item.username.len() > 255
                        || item.password.is_empty()
                        || item.password.len() > 255
                        || !unique.insert(item.username.clone())
                    {
                        return Err(EngineError::Credentials(key));
                    }
                    users.push(json!({"user":item.username,"pass":item.password}));
                }
                json!({"auth":"password","users":users,"udp":false})
            }
            Protocol::Vless => {
                for client in eligible {
                    let item: VlessCredential =
                        serde_json::from_value(client.config.credentials.clone())
                            .map_err(|_| EngineError::Credentials(key.clone()))?;
                    let id = Uuid::parse_str(&item.id)
                        .map_err(|_| EngineError::Credentials(key.clone()))?;
                    if id.is_nil() || !unique.insert(id.to_string()) {
                        return Err(EngineError::Credentials(key));
                    }
                    users.push(json!({"id":id.to_string()}));
                }
                json!({"users":users,"decryption":"none"})
            }
            _ => return Err(EngineError::Unsupported(key)),
        };
        let mut inbound = json!({"tag":format!("connection-{}", connection.id),"listen":config.listen.to_string(),"port":config.port,"protocol":config.protocol.name(),"settings":settings});
        if config.protocol == Protocol::Vless {
            inbound["streamSettings"] = json!({"network":"raw","security":"none"});
        }
        inbounds.push(inbound);
    }
    if inbounds.is_empty() {
        return Err(EngineError::Empty);
    }
    Ok(
        json!({"log":{"loglevel":"warning"},"inbounds":inbounds,"outbounds":[{"tag":"direct","protocol":"freedom"}]}),
    )
}

pub async fn stored_records(
    db: &sqlx::SqlitePool,
) -> Result<Vec<(Connection, Vec<Client>)>, crate::data::StoreError> {
    crate::data::runtime_snapshot(db).await
}

fn binary(path: &Path) -> Result<PathBuf, EngineError> {
    let path = path.canonicalize()?;
    if !path.is_file() {
        return Err(EngineError::Binary);
    }
    Ok(path)
}
fn private_config(config: &Value) -> Result<NamedTempFile, EngineError> {
    let mut file = tempfile::Builder::new()
        .prefix("connect-hub-xray-")
        .suffix(".json")
        .tempfile()?;
    serde_json::to_writer(file.as_file_mut(), config)?;
    file.as_file_mut().flush()?;
    Ok(file)
}
fn command(binary: &Path, config: &Path, check: bool) -> Command {
    let mut command = Command::new(binary);
    command.arg("run");
    if check {
        command.arg("-test");
    }
    command
        .arg("-format=json")
        .arg("-config")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}
async fn check_file(binary: &Path, config: &Path) -> Result<(), EngineError> {
    let status = timeout(
        Duration::from_secs(10),
        command(binary, config, true).status(),
    )
    .await
    .map_err(|_| EngineError::Timeout)??;
    if status.success() {
        Ok(())
    } else {
        Err(EngineError::Rejected)
    }
}
pub async fn verify(binary_path: &Path, config: &Value) -> Result<(), EngineError> {
    let binary = binary(binary_path)?;
    let file = private_config(config)?;
    check_file(&binary, file.path()).await
}

pub struct RunningEngine {
    child: Child,
    _config: NamedTempFile,
}
impl RunningEngine {
    /// Check the exact file first, then launch it. Report process liveness only.
    pub async fn start(binary_path: &Path, config: &Value) -> Result<Self, EngineError> {
        let binary = binary(binary_path)?;
        let file = private_config(config)?;
        check_file(&binary, file.path()).await?;
        let mut child = command(&binary, file.path(), false).spawn()?;
        sleep(Duration::from_millis(300)).await;
        if child.try_wait()?.is_some() {
            return Err(EngineError::Startup);
        }
        Ok(Self {
            child,
            _config: file,
        })
    }
    pub async fn wait(&mut self) -> Result<ExitStatus, EngineError> {
        Ok(self.child.wait().await?)
    }
    pub async fn stop(&mut self) -> Result<(), EngineError> {
        if self.child.try_wait()?.is_none() {
            self.child.kill().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connect_hub_domain::{ClientDraft, ConnectionDraft};
    fn record() -> (Connection, Vec<Client>) {
        let connection = Connection {
            id: "c1".into(),
            config: ConnectionDraft {
                name: "Local".into(),
                protocol: Protocol::Socks,
                listen: "127.0.0.1".parse().unwrap(),
                port: 1080,
                enabled: true,
                settings: json!({}),
            },
            created_at: 0,
            updated_at: 0,
        };
        let client = Client {
            id: "k1".into(),
            connection_id: connection.id.clone(),
            config: ClientDraft {
                name: "client".into(),
                enabled: true,
                quota_bytes: None,
                expires_at: None,
                credentials: json!({"username":"alice","password":"test"}),
            },
            created_at: 0,
            updated_at: 0,
        };
        (connection, vec![client])
    }
    #[test]
    fn renders_authenticated_listener_and_excludes_expired_devices() {
        let (connection, mut clients) = record();
        let mut expired = clients[0].clone();
        expired.id = "k2".into();
        expired.config.expires_at = Some(5);
        clients.push(expired);
        let value = render_local(&[(connection, clients)], 5).unwrap();
        assert_eq!(value["inbounds"][0]["settings"]["auth"], "password");
        assert_eq!(
            value["inbounds"][0]["settings"]["users"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn fails_closed_for_unsupported_configuration() {
        let (mut connection, mut clients) = record();
        connection.config.listen = "0.0.0.0".parse().unwrap();
        assert!(matches!(
            render_local(&[(connection.clone(), clients.clone())], 0),
            Err(EngineError::PublicBind(_))
        ));
        connection.config.listen = "127.0.0.1".parse().unwrap();
        clients[0].config.quota_bytes = Some(100);
        assert!(matches!(
            render_local(&[(connection.clone(), clients.clone())], 0),
            Err(EngineError::Quota(_))
        ));
        clients[0].config.quota_bytes = None;
        connection.config.settings = json!({"advanced":true});
        assert!(matches!(
            render_local(&[(connection, clients)], 0),
            Err(EngineError::UnsupportedSettings(_))
        ));
    }
}
