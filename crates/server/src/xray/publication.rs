//! Exactly one authenticated VLESS/WebSocket listener behind an HTTPS edge.
//! It never turns a raw listener or a local test fixture into a public proxy.
use super::{EngineError, Security, Settings, Transport, VlessCredential, render_local};
use connect_hub_domain::{
    Client, Connection, Protocol, PublishedVlessEntry, PublishedVlessProfile,
};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use uuid::Uuid;

pub const PUBLISHED_WS_PATH: &str = "/connect-re/vless";
pub const PUBLISHED_WS_PORT: u16 = 19090;

#[derive(Clone, Debug)]
pub struct Publication {
    host: String,
    port: u16,
}

impl Publication {
    pub fn from_https_origin(origin: &str) -> anyhow::Result<Self> {
        let uri: axum::http::Uri = origin.parse()?;
        let authority = uri
            .authority()
            .ok_or_else(|| anyhow::anyhow!("HTTPS authority is required"))?;
        let host = authority.host();
        anyhow::ensure!(
            uri.scheme_str() == Some("https")
                && uri.path() == "/"
                && uri.query().is_none()
                && !origin.ends_with('/')
                && !authority.as_str().contains('@')
                && host.contains('.')
                && (!authority.as_str().contains(':') || authority.port_u16().is_some())
                && host.len() <= 253
                && host.split('.').all(|label| !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "published VLESS requires an exact HTTPS hostname or IPv4 origin"
        );
        let port = authority.port_u16().unwrap_or(443);
        anyhow::ensure!(port != 0, "external HTTPS port must not be zero");
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    pub fn render(
        &self,
        records: &[(Connection, Vec<Client>)],
        now: i64,
    ) -> Result<Value, EngineError> {
        let (record, _clients) = candidate(records)?;
        let mut config = render_local(records, now)?;
        // Keep Xray's server-side reserved/private-address fallback policy.
        // This deployment slice is TCP-only; there are no allow overrides.
        config["outbounds"][0]["settings"] = json!({
            "firewall": [{"action":"block","network":"udp","delay":0}]
        });
        if config["inbounds"]
            .as_array()
            .is_none_or(|rows| rows.len() != 1)
        {
            return Err(EngineError::UnsupportedSettings(record.id.clone()));
        }
        Ok(config)
    }

    pub fn first_client(
        &self,
        records: &[(Connection, Vec<Client>)],
        now: i64,
    ) -> Option<PublishedVlessEntry> {
        self.render(records, now).ok()?;
        let (record, clients) = candidate(records).ok()?;
        let client = clients.iter().find(|row| {
            row.config.enabled && row.config.expires_at.is_none_or(|expires| expires > now)
        })?;
        Some(PublishedVlessEntry {
            connection_id: record.id.clone(),
            client_id: client.id.clone(),
        })
    }

    pub fn profile(
        &self,
        records: &[(Connection, Vec<Client>)],
        connection_id: &str,
        client_id: &str,
        now: i64,
    ) -> Result<PublishedVlessProfile, EngineError> {
        self.render(records, now)?;
        let (record, clients) = candidate(records)?;
        if record.id != connection_id {
            return Err(EngineError::UnsupportedSettings(connection_id.to_owned()));
        }
        let client = clients
            .iter()
            .find(|client| {
                client.id == client_id
                    && client.config.enabled
                    && client.config.expires_at.is_none_or(|expires| expires > now)
            })
            .ok_or_else(|| EngineError::Credentials(record.id.clone()))?;
        let credential: VlessCredential = serde_json::from_value(client.config.credentials.clone())
            .map_err(|_| EngineError::Credentials(record.id.clone()))?;
        let id = Uuid::parse_str(&credential.id)
            .map_err(|_| EngineError::Credentials(record.id.clone()))?;
        // Only validated DNS/IPv4, a normalized UUID and fixed ASCII literals enter this URI.
        Ok(PublishedVlessProfile {
            uri: format!(
                "vless://{id}@{}:{}?encryption=none&security=tls&type=ws&host={}&sni={}&path=%2Fconnect-re%2Fvless#Connect-Hub-RE",
                self.host, self.port, self.host, self.host,
            ),
        })
    }
}

fn candidate(
    records: &[(Connection, Vec<Client>)],
) -> Result<&(Connection, Vec<Client>), EngineError> {
    let mut enabled = records.iter().filter(|(record, _)| record.config.enabled);
    let entry = enabled.next().ok_or(EngineError::Empty)?;
    let (record, _) = entry;
    let fail = || EngineError::UnsupportedSettings(record.id.clone());
    if enabled.next().is_some()
        || record.config.protocol != Protocol::Vless
        || record.config.listen != Ipv4Addr::LOCALHOST
        || record.config.port != PUBLISHED_WS_PORT
    {
        return Err(fail());
    }
    let settings: Settings =
        serde_json::from_value(record.config.settings.clone()).map_err(|_| fail())?;
    if !matches!(settings.transport, Transport::Websocket { ref path, ref host }
        if path == PUBLISHED_WS_PATH && host.is_empty())
        || !matches!(settings.security, Security::None)
        || settings.method.is_some()
    {
        return Err(fail());
    }
    Ok(entry)
}
