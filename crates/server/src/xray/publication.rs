//! At most one authenticated listener per protocol behind a trusted HTTPS edge.
//! It never turns a raw listener or a local test fixture into a public proxy.
use super::{
    EngineError, PasswordCredential, Security, Settings, Transport, VlessCredential, render_local_with_expiry,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use connect_hub_domain::{
    Client, Connection, Protocol, PublishedVlessEntry, PublishedVlessProfile,
};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use uuid::Uuid;

pub const PUBLISHED_WS_PATH: &str = "/connect-re/vless";
pub const PUBLISHED_WS_PORT: u16 = 19090;
pub const VLESS_GRPC_PORT: u16 = 19093;
pub const VLESS_GRPC_SERVICE: &str = "connect-re-vless";
pub const TROJAN_WS_PATH: &str = "/connect-re/trojan";
pub const TROJAN_WS_PORT: u16 = 19091;
pub const VMESS_WS_PATH: &str = "/connect-re/vmess";
pub const VMESS_WS_PORT: u16 = 19092;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Vless,
    Trojan,
    Vmess,
}

impl Kind {
    pub fn path(self) -> &'static str {
        match self {
            Self::Vless => PUBLISHED_WS_PATH,
            Self::Trojan => TROJAN_WS_PATH,
            Self::Vmess => VMESS_WS_PATH,
        }
    }

    pub fn port(self) -> u16 {
        match self {
            Self::Vless => PUBLISHED_WS_PORT,
            Self::Trojan => TROJAN_WS_PORT,
            Self::Vmess => VMESS_WS_PORT,
        }
    }

    pub fn protocol(self) -> Protocol {
        match self {
            Self::Vless => Protocol::Vless,
            Self::Trojan => Protocol::Trojan,
            Self::Vmess => Protocol::Vmess,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS · HTTPS",
            Self::Trojan => "Trojan · HTTPS",
            Self::Vmess => "VMess · HTTPS",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Publication {
    host: String,
    port: u16,
    trojan: bool,
    vmess: bool,
    grpc_vless: bool,
    worker_hy2: Option<crate::hy2::WorkerEndpoint>,
    worker_tuic: Option<crate::tuic::WorkerEndpoint>,
}

impl Publication {
    pub fn from_https_origin(origin: &str) -> anyhow::Result<Self> {
        Self::with_trojan(origin, false)
    }

    pub fn with_trojan(origin: &str, trojan: bool) -> anyhow::Result<Self> {
        Self::with_routes(origin, trojan, false)
    }

    pub fn with_routes(origin: &str, trojan: bool, vmess: bool) -> anyhow::Result<Self> {
        Self::with_transports(origin,trojan,vmess,false)
    }

    pub fn with_transports(origin: &str, trojan: bool, vmess: bool, grpc_vless: bool) -> anyhow::Result<Self> {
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
            "published WebSocket requires an exact HTTPS hostname or IPv4 origin"
        );
        let port = authority.port_u16().unwrap_or(443);
        anyhow::ensure!(port != 0, "external HTTPS port must not be zero");
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            trojan,
            vmess,
            grpc_vless,
            worker_hy2:None,
            worker_tuic:None,
        })
    }

    pub(crate) fn with_hy2_worker(mut self,endpoint:Option<crate::hy2::WorkerEndpoint>)->Self{
        self.worker_hy2=endpoint;
        self
    }

    pub(crate) fn with_tuic_worker(mut self,endpoint:Option<crate::tuic::WorkerEndpoint>)->Self{
        self.worker_tuic=endpoint;
        self
    }

    /// The separately-owned enabled routes are bound to their exact
    /// authenticated worker endpoints. No other protocol is ignored.
    pub(crate) fn worker_records<'a>(&self,records:&'a [(Connection,Vec<Client>)])
        ->Result<(Option<&'a Connection>,Option<&'a Connection>),EngineError>{
        let mut h=None;
        let mut t=None;
        for (r,_) in records.iter().filter(|(r,_)|r.config.enabled){
            let slot=match r.config.protocol{
                Protocol::Hysteria2 if self.worker_hy2.is_some()=>{
                    if !self.worker_hy2.as_ref().is_some_and(|e|e.owns(r)){return Err(EngineError::UnsupportedSettings(r.id.clone()));}
                    &mut h
                },
                Protocol::Tuic if self.worker_tuic.is_some()=>{
                    if !self.worker_tuic.as_ref().is_some_and(|e|e.owns(r)){return Err(EngineError::UnsupportedSettings(r.id.clone()));}
                    &mut t
                },
                _=>continue,
            };
            if slot.is_some(){return Err(EngineError::UnsupportedSettings(r.id.clone()));}
            if records.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==r.config.port){
                return Err(EngineError::DuplicateBind(r.id.clone()));
            }
            *slot=Some(r);
        }
        Ok((h,t))
    }

    pub(crate) fn xray_snapshot<'a>(&self,records:&'a [(Connection,Vec<Client>)])
        ->Result<std::borrow::Cow<'a,[(Connection,Vec<Client>)]>,EngineError>{
        self.worker_records(records)?;
        // Sudoku and MTProto have independent lifecycle owners and never enter an Xray candidate.
        for (r,_) in records.iter().filter(|(r,_)|r.config.enabled&&matches!(r.config.protocol,Protocol::Sudoku|Protocol::Mtproto)){
            if records.iter().any(|(other,_)|other.id!=r.id&&other.config.enabled&&other.config.port==r.config.port){return Err(EngineError::DuplicateBind(r.id.clone()));}
        }
        let owned=|r:&Connection| {
            matches!(r.config.protocol,Protocol::Sudoku|Protocol::Mtproto)
                || (self.worker_hy2.is_some()&&r.config.protocol==Protocol::Hysteria2)
                ||(self.worker_tuic.is_some()&&r.config.protocol==Protocol::Tuic)
        };
        if records.iter().any(|(r,_)|owned(r)){
            Ok(std::borrow::Cow::Owned(records.iter().filter(|(r,_)|!owned(r)).cloned().collect()))
        }else{Ok(std::borrow::Cow::Borrowed(records))}
    }

    pub fn render(
        &self,
        records: &[(Connection, Vec<Client>)],
        now: i64,
    ) -> Result<Value, EngineError> {
        self.candidate(&self.xray_snapshot(records)?, now, false)
    }

    pub(crate) fn plan(
        &self,
        records: &[(Connection, Vec<Client>)],
        now: i64,
    ) -> Result<(Value, Option<i64>), EngineError> {
        // An explicitly owned independent worker route is not an Xray
        // route. All other enabled records must still pass validation.
        let records=self.xray_snapshot(records)?;
        self.validate_routes(&records)?;
        let selected: Vec<_> = records.iter().filter(|(record, clients)| {
            if !record.config.enabled {
                return true;
            }
            let mut active = clients.iter().filter(|client| client.config.enabled).peekable();
            // An empty/misconfigured listener is still an error. Only a
            // previously configured listener whose keys actually expired is omitted.
            !(active.peek().is_some()
                && active.all(|client| client.config.expires_at.is_some_and(|until| until <= now)))
        }).cloned().collect();
        if !selected.iter().any(|(record, _)| record.config.enabled) {
            return Err(EngineError::NoClients("published WebSocket routes".into()));
        }
        let config = self.candidate(&selected, now, true)?;
        let cutoff = selected.iter()
            .filter(|(record, _)| record.config.enabled)
            .flat_map(|(_, clients)| clients)
            .filter(|client| client.config.enabled)
            .filter_map(|client| client.config.expires_at)
            .filter(|expires| *expires > now)
            .min();
        Ok((config, cutoff))
    }

    fn candidate(
        &self,
        records: &[(Connection, Vec<Client>)],
        now: i64,
        governed: bool,
    ) -> Result<Value, EngineError> {
        let expected = self.validate_routes(records)?;
        let mut config = render_local_with_expiry(records, now, governed)?;
        // Keep Xray's server-side reserved/private-address fallback policy.
        // This deployment slice is TCP-only; there are no allow overrides.
        config["outbounds"][0]["settings"] = json!({
            "firewall": [{"action":"block","network":"udp","delay":0}]
        });
        if config["inbounds"]
            .as_array()
            .is_none_or(|rows| rows.len() != expected)
        {
            return Err(EngineError::UnsupportedSettings(
                "published WebSocket routes".into(),
            ));
        }
        Ok(config)
    }

    pub fn supports_vless_grpc(&self) -> bool { self.grpc_vless }

    pub fn supports(&self, kind: Kind) -> bool {
        match kind {
            Kind::Vless => true,
            Kind::Trojan => self.trojan,
            Kind::Vmess => self.vmess,
        }
    }

    pub fn first_client(
        &self,
        kind: Kind,
        records: &[(Connection, Vec<Client>)],
        now: i64,
    ) -> Option<PublishedVlessEntry> {
        self.plan(records, now).ok()?;
        let (record, clients) = Self::record_for(records, kind)?;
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
        self.profile_for(Kind::Vless, records, connection_id, client_id, now)
    }

    pub fn profile_for(
        &self,
        kind: Kind,
        records: &[(Connection, Vec<Client>)],
        connection_id: &str,
        client_id: &str,
        now: i64,
    ) -> Result<PublishedVlessProfile, EngineError> {
        self.plan(records, now)?;
        if kind==Kind::Vless {
            if let Some((r,clients))=records.iter().find(|(r,_)|r.id==connection_id && r.config.protocol==Protocol::Vless && r.config.settings["public_listener"]==true) {
                let c=clients.iter().find(|c|c.id==client_id).ok_or_else(||EngineError::Credentials(r.id.clone()))?;
                return Ok(PublishedVlessProfile{uri:super::xhttp_share(r,clients,c,&self.host,None,now)?});
            }
        }
        let (record, clients) = Self::record_for(records, kind)
            .ok_or_else(|| EngineError::UnsupportedSettings(connection_id.to_owned()))?;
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
        let fail = || EngineError::Credentials(record.id.clone());
        let (scheme, key, extra) = match kind {
            Kind::Vmess => {
                let credential: VlessCredential =
                    serde_json::from_value(client.config.credentials.clone())
                        .map_err(|_| fail())?;
                let id = Uuid::parse_str(&credential.id).map_err(|_| fail())?;
                // v2rayN v2 share format; VMess AEAD only (zero alter ID),
                // authenticated TLS and the fixed route of this HTTPS edge.
                let profile = serde_json::to_vec(&json!({
                    "v":"2", "ps":"Connect Hub RE", "add":self.host, "port":self.port.to_string(),
                    "id":id.to_string(), "aid":"0", "scy":"auto", "net":"ws", "type":"none",
                    "host":self.host, "path":kind.path(), "tls":"tls", "sni":self.host
                }))?;
                return Ok(PublishedVlessProfile {
                    uri: format!("vmess://{}", STANDARD.encode(profile)),
                });
            }
            Kind::Vless => {
                let credential: VlessCredential =
                    serde_json::from_value(client.config.credentials.clone())
                        .map_err(|_| fail())?;
                let id = Uuid::parse_str(&credential.id).map_err(|_| fail())?;
                ("vless", id.to_string(), "encryption=none&")
            }
            Kind::Trojan => {
                let credential: PasswordCredential =
                    serde_json::from_value(client.config.credentials.clone())
                        .map_err(|_| fail())?;
                ("trojan", encode_component(&credential.password), "")
            }
        };
        if kind == Kind::Vless && record.config.port == VLESS_GRPC_PORT {
            return Ok(PublishedVlessProfile {
                uri: format!("vless://{key}@{}:{}?encryption=none&security=tls&type=grpc&sni={}&alpn=h2&serviceName={}&mode=gun#Connect-Hub-RE",
                    self.host,self.port,self.host,encode_component(VLESS_GRPC_SERVICE)),
            });
        }
        Ok(PublishedVlessProfile {
            uri: format!(
                "{scheme}://{key}@{}:{}?{extra}security=tls&type=ws&host={}&sni={}&path={}#Connect-Hub-RE",
                self.host,
                self.port,
                self.host,
                self.host,
                encode_component(kind.path()),
            ),
        })
    }

    fn record_for(
        records: &[(Connection, Vec<Client>)],
        kind: Kind,
    ) -> Option<&(Connection, Vec<Client>)> {
        records
            .iter()
            .find(|(record, _)| record.config.enabled && record.config.protocol == kind.protocol())
    }

    fn validate_routes(&self, records: &[(Connection, Vec<Client>)]) -> Result<usize, EngineError> {
        let mut direct = 0;
        let mut vless = false;
        let mut trojan = false;
        let mut vmess = false;
        for (record, _) in records.iter().filter(|(record, _)| record.config.enabled) {
            let fail = || EngineError::UnsupportedSettings(record.id.clone());
            let settings: Settings = serde_json::from_value(record.config.settings.clone()).map_err(|_|fail())?;
            if record.config.protocol==Protocol::Vless && settings.public_listener && settings.secure_xhttp() {
                if record.config.listen.is_loopback() || record.config.port<1024 || matches!(record.config.port,PUBLISHED_WS_PORT|TROJAN_WS_PORT|VMESS_WS_PORT|VLESS_GRPC_PORT) || record.config.port==self.port {return Err(fail());}
                direct+=1;
                continue;
            }
            let (kind, seen) = match record.config.protocol {
                Protocol::Vless => (Kind::Vless, &mut vless),
                Protocol::Trojan if self.trojan => (Kind::Trojan, &mut trojan),
                Protocol::Vmess if self.vmess => (Kind::Vmess, &mut vmess),
                _ => return Err(fail()),
            };
            if *seen || record.config.listen != Ipv4Addr::LOCALHOST { return Err(fail()); }
            let websocket = record.config.port == kind.port()
                && matches!(&settings.transport, Transport::Websocket { path, host }
                    if path == kind.path() && host.is_empty());
            let grpc = kind == Kind::Vless && self.grpc_vless && record.config.port == VLESS_GRPC_PORT
                && matches!(&settings.transport, Transport::Grpc { service_name, multi_mode }
                    if service_name == VLESS_GRPC_SERVICE && !multi_mode);
            if !(websocket || grpc)
                || !matches!(settings.security, Security::None)
                || settings.method.is_some()
            {
                return Err(fail());
            }
            *seen = true;
        }
        let count = direct + usize::from(vless) + usize::from(trojan) + usize::from(vmess);
        if count == 0 {
            Err(EngineError::Empty)
        } else {
            Ok(count)
        }
    }
}

pub(super) fn encode_component(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
