//! Independent Xray integration: typed, loopback-only network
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
mod transport;
pub(crate) mod statistics;
pub(crate) mod quota;
pub mod publication;
use transport::{Settings, Security, Transport};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("no supported enabled connection was selected")]
    Empty,
    #[error("connection {0}: public binding requires explicit VLESS/XHTTP with TLS or REALITY and a non-privileged port")]
    PublicBind(String),
    #[error("connection {0}: duplicate listen address and port")]
    DuplicateBind(String),
    #[error("connection {0}: protocol is not implemented by this adapter")]
    Unsupported(String),
    #[error("connection {0}: unsupported or invalid protocol/transport settings")]
    UnsupportedSettings(String),
    #[error("connection {0}: no eligible clients; refusing to launch an unauthenticated listener")]
    NoClients(String),
    #[error("connection {0}: client quotas are not enforced yet; refusing to activate this record")]
    Quota(String),
    #[error("connection {0}: future expiry cannot be enforced by this runtime yet")]
    Expiry(String),
    #[error("connection {0}: client credentials are invalid or duplicated")]
    Credentials(String),
    #[error("configured engine path is not a regular file")]
    Binary,
    #[error("engine rejected its candidate configuration")]
    Rejected,
    #[error("engine process exited during startup")]
    Startup,
    #[error("engine did not establish all expected owned TCP/UDP listeners")]
    ListenerReadiness,
    #[error("the client expiry deadline is out of range")]
    Deadline,
    #[error("a client expiry deadline passed before startup")]
    CutoffReached,
    #[error("could not prepare private Xray statistics for this candidate")]
    Statistics,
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
    #[serde(default)]
    flow: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordCredential { password: String }

/// The first adapter deliberately rejects every enabled configuration it cannot
/// faithfully execute. Disabled records and expired/disabled clients are omitted.
/// Public listeners, traffic quotas, future expiry and advanced routing remain blocked.
pub fn render_local(records: &[(Connection, Vec<Client>)], now: i64) -> Result<Value, EngineError> {
    render_local_with_expiry(records, now, false)
}

/// Direct secure XHTTP uses the same expiry supervisor and private statistics
/// as published routes. Do not silently enable unsupported legacy policies.
pub(crate) fn direct_xhttp_scope(records: &[(Connection, Vec<Client>)]) -> bool {
    let mut found = false;
    for (record, _) in records.iter().filter(|(r, _)| r.config.enabled) {
        match record.config.protocol {
            Protocol::Vless => {
                if !serde_json::from_value::<Settings>(record.config.settings.clone())
                    .is_ok_and(|s| s.secure_xhttp()) { return false; }
                found = true;
            }
            Protocol::Sudoku | Protocol::Mtproto | Protocol::Tuic | Protocol::Amneziawg
            | Protocol::Hysteria2 | Protocol::Wireguard | Protocol::DokodemoDoor => (),
            _ => return false,
        }
    }
    found
}

/// Configuration preview only: the worker applies the real persisted quota
/// state before activation. Never use this helper to launch an engine.
pub(crate) fn quota_preview(rows:&mut [(Connection,Vec<Client>)]){
    for (record,clients) in rows{
        if record.config.protocol==Protocol::Vless&&serde_json::from_value::<Settings>(record.config.settings.clone()).is_ok_and(|s|s.secure_xhttp()){
            for c in clients{if c.config.quota_bytes.is_some_and(|n|n>0){c.config.quota_bytes=None;}}
        }
    }
}

pub(crate) fn direct_xhttp_plan(records: &[(Connection, Vec<Client>)], now: i64)
    -> Result<(Value, Option<i64>), EngineError> {
    let selected: Vec<_> = records.iter().filter(|(r, clients)| {
        if !r.config.enabled || r.config.protocol != Protocol::Vless { return true; }
        let mut active = clients.iter().filter(|c| c.config.enabled).peekable();
        !(active.peek().is_some() && active.all(|c| c.config.expires_at.is_some_and(|t| t <= now)))
    }).cloned().collect();
    let cutoff = selected.iter().filter(|(r, _)| r.config.enabled && r.config.protocol == Protocol::Vless)
        .flat_map(|(_, clients)| clients).filter(|c| c.config.enabled)
        .filter_map(|c| c.config.expires_at).filter(|t| *t > now).min();
    Ok((render_local_with_expiry(&selected, now, true)?, cutoff))
}

fn render_local_with_expiry(records: &[(Connection, Vec<Client>)], now: i64, governed: bool) -> Result<Value, EngineError> {
    let mut bindings = HashSet::new();
    let mut inbounds = Vec::new();
    for (connection, clients) in records.iter().filter(|(record, _)| record.config.enabled && !matches!(record.config.protocol, Protocol::Sudoku | Protocol::Mtproto | Protocol::Tuic | Protocol::Amneziawg | Protocol::Hysteria2 | Protocol::Wireguard | Protocol::DokodemoDoor)) {
        if records.iter().any(|(record,_)|record.config.enabled && matches!(record.config.protocol,Protocol::Sudoku|Protocol::Mtproto|Protocol::Tuic|Protocol::Amneziawg|Protocol::Hysteria2|Protocol::Wireguard|Protocol::DokodemoDoor) && record.config.port==connection.config.port){
            return Err(EngineError::DuplicateBind(connection.id.clone()));
        }
        let key = connection.id.clone();
        let config = &connection.config;
        if config.port == 0 || !bindings.insert((config.listen, config.port)) {
            return Err(EngineError::DuplicateBind(key));
        }
        let options: Settings = serde_json::from_value(config.settings.clone())
            .map_err(|_|EngineError::UnsupportedSettings(key.clone()))?;
        if !config.listen.is_loopback() && !(config.protocol==Protocol::Vless && options.public_listener && options.secure_xhttp() && config.port>=1024 && !config.listen.is_multicast()) {
            return Err(EngineError::PublicBind(key));
        }
        if options.public_listener && (config.protocol!=Protocol::Vless || !options.secure_xhttp()) {
            return Err(EngineError::UnsupportedSettings(key));
        }
        if !matches!(config.protocol, Protocol::Socks | Protocol::Http | Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks) {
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
            .any(|client| client.config.quota_bytes.is_some_and(|n| n != 0))
        {
            return Err(EngineError::Quota(key));
        }
        if eligible
            .iter()
            .any(|client| client.connection_id != connection.id)
        {
            return Err(EngineError::Credentials(key));
        }
        if !governed && eligible.iter().any(|client|client.config.expires_at.is_some()) {
            return Err(EngineError::Expiry(key));
        }
        let has_stream = matches!(config.protocol, Protocol::Vless|Protocol::Vmess|Protocol::Trojan);
        if (!has_stream && (!matches!(&options.transport, Transport::Raw) || !matches!(&options.security, Security::None)))
            || (config.protocol != Protocol::Shadowsocks && options.method.is_some())
            || (matches!(&options.security, Security::Reality{..}) && config.protocol != Protocol::Vless) {
            return Err(EngineError::UnsupportedSettings(key));
        }
        let stream = options.render_stream().ok_or_else(||EngineError::UnsupportedSettings(key.clone()))?;
        let mut unique = HashSet::new();
        let mut users = Vec::new();
        let settings = match config.protocol {
            Protocol::Socks | Protocol::Http => {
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
                if config.protocol == Protocol::Socks {
                    json!({"auth":"password","users":users,"udp":false})
                } else { json!({"users":users,"allowTransparent":false}) }
            }
            Protocol::Vless | Protocol::Vmess => {
                for client in eligible {
                    let item: VlessCredential =
                        serde_json::from_value(client.config.credentials.clone())
                            .map_err(|_| EngineError::Credentials(key.clone()))?;
                    let id = Uuid::parse_str(&item.id)
                        .map_err(|_| EngineError::Credentials(key.clone()))?;
                    if id.is_nil() || !unique.insert(id.to_string()) {
                        return Err(EngineError::Credentials(key));
                    }
                    if !item.flow.is_empty() && !(config.protocol == Protocol::Vless && item.flow=="xtls-rprx-vision"
                        && matches!(&options.transport, Transport::Raw) && !matches!(&options.security, Security::None)) {
                        return Err(EngineError::Credentials(key));
                    }
                    let mut user = json!({"id":id.to_string()});
                    if !item.flow.is_empty() { user["flow"]=json!(item.flow); }
                    users.push(user);
                }
                if config.protocol == Protocol::Vless { json!({"users":users,"decryption":"none"}) }
                else { json!({"users":users}) }
            }
            Protocol::Trojan | Protocol::Shadowsocks => {
                // Initial Shadowsocks support deliberately uses a single modern AEAD account;
                // SS2022 keys and multi-user operation require their own migration schema.
                let method = options.method.as_deref().unwrap_or("aes-256-gcm");
                if config.protocol == Protocol::Shadowsocks &&
                    (!matches!(method,"aes-256-gcm"|"aes-128-gcm"|"chacha20-poly1305") || eligible.len()!=1) {
                    return Err(EngineError::UnsupportedSettings(key));
                }
                for client in eligible {
                    let item: PasswordCredential=serde_json::from_value(client.config.credentials.clone())
                        .map_err(|_|EngineError::Credentials(key.clone()))?;
                    if item.password.len()<16 || item.password.len()>256 || !unique.insert(item.password.clone()) {
                        return Err(EngineError::Credentials(key));
                    }
                    users.push(json!({"password":item.password}));
                }
                if config.protocol==Protocol::Trojan {json!({"users":users})}
                else {json!({"method":method,"password":users[0]["password"],"network":"tcp"})}
            }
            _ => return Err(EngineError::Unsupported(key)),
        };
        let mut inbound = json!({"tag":format!("connection-{}", connection.id),"listen":config.listen.to_string(),"port":config.port,"protocol":config.protocol.name(),"settings":settings});
        if has_stream { inbound["streamSettings"] = stream; }
        inbounds.push(inbound);
    }
    if inbounds.is_empty() {
        return Err(EngineError::Empty);
    }
    let public=records.iter().any(|(r,_)|r.config.enabled&&r.config.protocol==Protocol::Vless&&!r.config.listen.is_loopback());
    let mut rendered=json!({"log":{"loglevel":"warning","access":"none"},"inbounds":inbounds,"outbounds":[{"tag":"direct","protocol":"freedom"}]});
    if public{rendered["outbounds"][0]["settings"]=json!({"firewall":[{"action":"block","network":"udp","delay":0}]});}
    Ok(rendered)
}

/// Native client profile for the pinned local Xray runtime. Reuse the
/// complete candidate validation, then construct the outbound from the one
/// explicitly selected account. Never export server private keys or fall back
/// from TLS/REALITY to an insecure transport.
pub fn client_profile(record:&Connection,clients:&[Client],client:&Client,server_host:&str,local_port:u16,tls_server_name:Option<&str>,now:i64)->Result<Value,EngineError>{
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    use curve25519_dalek::montgomery::MontgomeryPoint;
    use zeroize::Zeroizing;
    let bad=||EngineError::UnsupportedSettings(record.id.clone());
    let credential_error=||EngineError::Credentials(record.id.clone());
    let domain=|s:&str|!s.is_empty()&&s.len()<=253&&s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'));
    let ip=server_host.parse::<std::net::IpAddr>().ok();
    if local_port==0||ip.is_some_and(|p|p.is_unspecified()||p.is_multicast())||(ip.is_none()&&!domain(server_host)){
        return Err(bad());
    }
    if !client.config.enabled||client.config.expires_at.is_some_and(|t|t<=now)||client.connection_id!=record.id||!clients.iter().any(|c|c==client){return Err(credential_error());}
    let options:Settings=serde_json::from_value(record.config.settings.clone()).map_err(|_|bad())?;
    let governed=record.config.protocol==Protocol::Vless&&options.secure_xhttp();
    let mut profile_clients=clients.to_vec();
    // Profile validation is not activation: only the dedicated quota-aware
    // runtime may remove positive caps before constructing the engine config.
    if governed {for c in &mut profile_clients{if c.config.quota_bytes.is_some_and(|n|n>0){c.config.quota_bytes=None;}}}
    render_local_with_expiry(&[(record.clone(),profile_clients)],now,governed)?;
    if matches!(&options.security,Security::None)&&!ip.is_some_and(|p|p.is_loopback()){return Err(bad());}
    let mut outbound_settings=json!({"address":server_host,"port":record.config.port});
    match record.config.protocol{
        Protocol::Vless|Protocol::Vmess=>{
            let p:VlessCredential=serde_json::from_value(client.config.credentials.clone()).map_err(|_|credential_error())?;
            outbound_settings["id"]=json!(Uuid::parse_str(&p.id).map_err(|_|credential_error())?.to_string());
            if record.config.protocol==Protocol::Vless{
                outbound_settings["encryption"]=json!("none");
                if !p.flow.is_empty(){outbound_settings["flow"]=json!(p.flow);}
            }else{outbound_settings["security"]=json!("auto");}
        }
        Protocol::Trojan|Protocol::Shadowsocks=>{
            let p:PasswordCredential=serde_json::from_value(client.config.credentials.clone()).map_err(|_|credential_error())?;
            outbound_settings["password"]=json!(p.password);
            if record.config.protocol==Protocol::Shadowsocks{outbound_settings["method"]=json!(options.method.as_deref().unwrap_or("aes-256-gcm"));}
        }
        Protocol::Socks|Protocol::Http=>{
            let p:SocksCredential=serde_json::from_value(client.config.credentials.clone()).map_err(|_|credential_error())?;
            outbound_settings["user"]=json!(p.username);outbound_settings["pass"]=json!(p.password);
        }
        _=>return Err(bad()),
    }
    let mut outbound=json!({"protocol":record.config.protocol.name(),"settings":outbound_settings});
    if matches!(record.config.protocol,Protocol::Vless|Protocol::Vmess|Protocol::Trojan){
        let mut stream=options.render_stream().ok_or_else(||bad())?;
        if let Transport::Xhttp{extra,..}=&options.transport{
            let client_extra=transport::xhttp_client_extra(extra);
            let settings=stream["xhttpSettings"].as_object_mut().ok_or_else(||bad())?;
            if client_extra.is_empty(){settings.remove("extra");}else{settings.insert("extra".into(),Value::Object(client_extra));}
        }
        match options.security{
            Security::None=>{if tls_server_name.is_some(){return Err(bad());}}
            Security::Tls{certificate,alpn,..}=>{
                let name=tls_server_name.unwrap_or(server_host);
                if !domain(name)&&name.parse::<std::net::IpAddr>().is_err(){return Err(bad());}
                // Only complete certificate PEM blocks are permitted in a
                // client trust record; never copy the server key or arbitrary
                // mixed PEM content from the persisted server configuration.
                let mut inside=false;let mut data=String::new();let mut count=0usize;
                for line in &certificate{
                    match line.as_str(){
                        "-----BEGIN CERTIFICATE-----" if !inside=>{inside=true;data.clear();},
                        "-----END CERTIFICATE-----" if inside=>{
                            if base64::engine::general_purpose::STANDARD.decode(&data).map_or(true,|v|v.is_empty()){return Err(bad());}
                            inside=false;count+=1;
                        },
                        text if inside&&!text.is_empty()&&text.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'+'|b'/'|b'='))=>data.push_str(text),
                        _=>return Err(bad()),
                    }
                }
                if inside||count==0{return Err(bad());}
                stream["tlsSettings"]=json!({"serverName":name,"certificates":[{"usage":"verify","certificate":certificate}]});
                if !alpn.is_empty(){stream["tlsSettings"]["alpn"]=json!(alpn);}
            }
            Security::Reality{server_names,private_key,short_ids,..}=>{
                let name=tls_server_name.unwrap_or(&server_names[0]);
                if !domain(name)||!server_names.iter().any(|s|s==name){return Err(bad());}
                let raw=Zeroizing::new(URL_SAFE_NO_PAD.decode(private_key.as_bytes()).map_err(|_|bad())?);
                let key=Zeroizing::new(<[u8;32]>::try_from(raw.as_slice()).map_err(|_|bad())?);
                if *key==[0;32]{return Err(bad());}
                let public=URL_SAFE_NO_PAD.encode(MontgomeryPoint::mul_base_clamped(*key).to_bytes());
                stream["realitySettings"]=json!({"serverName":name,"fingerprint":"chrome","password":public,"shortId":short_ids[0]});
            }
        }
        // The native export may reuse the verified public certificate for a
        // split TLS download with the same server identity. Never export keys.
        let name=stream["tlsSettings"]["serverName"].as_str().map(str::to_owned);
        let cert=stream["tlsSettings"].get("certificates").cloned();
        if let Some(d)=stream.get_mut("xhttpSettings").and_then(|x|x.get_mut("extra")).and_then(|x|x.get_mut("downloadSettings")){
            if d["security"]=="tls" && name.as_deref()==d["tlsSettings"]["serverName"].as_str(){
                if let Some(cert)=cert{d["tlsSettings"]["certificates"]=cert;}
            }
        }
        outbound["streamSettings"]=stream;
    }else if tls_server_name.is_some(){return Err(bad());}
    Ok(json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":local_port,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[outbound]}))
}

/// Standard XHTTP VLESS share link. TLS links rely on the client trust store;
/// a private CA requires the native JSON export instead.
pub fn xhttp_share(record:&Connection,clients:&[Client],client:&Client,host:&str,sni:Option<&str>,now:i64)->Result<String,EngineError>{
    let fail=||EngineError::UnsupportedSettings(record.id.clone());
    if record.config.protocol!=Protocol::Vless{return Err(fail());}
    let options:Settings=serde_json::from_value(record.config.settings.clone()).map_err(|_|fail())?;
    if !options.secure_xhttp(){return Err(fail());}
    let config=client_profile(record,clients,client,host,1080,sni,now)?;
    let o=&config["outbounds"][0];
    let stream=&o["streamSettings"];
    let t=&stream["xhttpSettings"];
    let enc=publication::encode_component;
    let host=if host.parse::<std::net::Ipv6Addr>().is_ok(){format!("[{host}]")}else{host.to_owned()};
    let id=o["settings"]["id"].as_str().ok_or_else(fail)?;
    let security=stream["security"].as_str().ok_or_else(fail)?;
    let mut uri=format!("vless://{id}@{host}:{}?encryption=none&type=xhttp&security={security}&path={}&mode={}",record.config.port,enc(t["path"].as_str().ok_or_else(fail)?),enc(t["mode"].as_str().ok_or_else(fail)?));
    if let Some(h)=t["host"].as_str().filter(|h|!h.is_empty()){uri.push_str(&format!("&host={}",enc(h)));}
    if security=="reality" {
        let r=&stream["realitySettings"];
        uri.push_str(&format!("&sni={}&fp=chrome&pbk={}&sid={}",enc(r["serverName"].as_str().ok_or_else(fail)?),enc(r["password"].as_str().ok_or_else(fail)?),enc(r["shortId"].as_str().ok_or_else(fail)?)));
    }else{
        let r=&stream["tlsSettings"];
        uri.push_str(&format!("&sni={}",enc(r["serverName"].as_str().ok_or_else(fail)?)));
        if let Some(a)=r["alpn"].as_array(){uri.push_str(&format!("&alpn={}",enc(&a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","))));}
    }
    if let Some(extra)=t.get("extra"){
        let mut extra=extra.clone();
        if let Some(tls)=extra.get_mut("downloadSettings").and_then(|d|d.get_mut("tlsSettings")).and_then(Value::as_object_mut){tls.remove("certificates");}
        uri.push_str(&format!("&extra={}",enc(&extra.to_string())));
    }
    uri.push('#');uri.push_str(&enc(&client.config.name));
    Ok(uri)
}

pub fn generate_reality()->Result<Value,EngineError>{
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    use rand_core::{OsRng,RngCore};
    use zeroize::Zeroizing;
    let mut key=Zeroizing::new([0u8;32]);let mut sid=[0u8;8];
    OsRng.try_fill_bytes(&mut *key).map_err(|_|EngineError::UnsupportedSettings("OS randomness unavailable".into()))?;
    OsRng.try_fill_bytes(&mut sid).map_err(|_|EngineError::UnsupportedSettings("OS randomness unavailable".into()))?;
    Ok(json!({"private_key":URL_SAFE_NO_PAD.encode(*key),"short_id":hex::encode(sid)}))
}

pub async fn stored_records(
    db: &crate::data::Store,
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
    // For managed GeoData routing, never inherit an alternate asset directory.
    command.env_remove("xray.location.asset");
    if let Some(directory)=binary.parent(){command.env("XRAY_LOCATION_ASSET",directory);}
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

// Child output is drained by the shared fixed-category diagnostic classifier.
#[cfg(test)]
fn record_diagnostic(line:&str){
    crate::security::core_diagnostic(crate::security::CoreLog::Xray,line);
}
pub struct RunningEngine {
    child: Child,
    _config: NamedTempFile,
}
impl RunningEngine {
    /// Check the exact file first, then launch it. Report process liveness only.
    pub async fn start(binary_path: &Path, config: &Value) -> Result<Self, EngineError> {
        let mut engine = Self::launch(binary_path, config, || true).await?;
        sleep(Duration::from_millis(300)).await;
        if engine.exited()? {
            return Err(EngineError::Startup);
        }
        Ok(engine)
    }
    pub(crate) async fn launch(
        binary_path: &Path,
        config: &Value,
        may_start: impl FnOnce() -> bool,
    ) -> Result<Self, EngineError> {
        let binary = binary(binary_path)?;
        let file = private_config(config)?;
        check_file(&binary, file.path()).await?;
        if !may_start() {
            return Err(EngineError::CutoffReached);
        }
        let mut child = command(&binary, file.path(), false).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        if let Some(output)=child.stdout.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Xray,output));}
        if let Some(output)=child.stderr.take(){tokio::spawn(crate::security::drain_core_diagnostics(crate::security::CoreLog::Xray,output));}
        Ok(Self { child, _config: file })
    }
    #[cfg(target_os="linux")]
    pub(crate) fn pid(&self)->Option<u32>{ self.child.id() }
    pub fn exited(&mut self) -> Result<bool, EngineError> { Ok(self.child.try_wait()?.is_some()) }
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
    #[test]
    fn startup_diagnostic_is_classified_without_raw_exception() {
        let marker = "fixture-do-not-disclose-9a7c";
        record_diagnostic(&format!("Failed to start: listen unix /tmp/{marker}: socket: operation not permitted"));
        let lines = crate::security::dashboard_logs().unwrap().lines;
        assert!(lines.iter().any(|line| line.message == "Xray startup failed: operating system denied access"));
        assert!(!lines.iter().any(|line| line.message.contains(marker)));
    }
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
    fn worker_fixture()->(Connection,Vec<Client>){
        let (mut h,mut users)=record();
        h.id="hy2".into();h.config.protocol=Protocol::Hysteria2;
        h.config.listen="11.78.0.2".parse().unwrap();h.config.port=24443;
        h.config.settings=json!({"sni":"hy2.test","udp_enabled":true});
        users[0].connection_id=h.id.clone();users[0].id="hy2-user".into();
        users[0].config.credentials=json!({"auth":"fixture-hy2-secret"});
        (h,users)
    }
    #[test]
    fn exact_authenticated_worker_ownership_keeps_xray_fail_closed(){
        use crate::hy2::WorkerEndpoint;
        let (mut x,mut xs)=record();
        x.config.protocol=Protocol::Vless;x.config.port=publication::PUBLISHED_WS_PORT;
        x.config.settings=json!({"transport":{"network":"websocket","path":publication::PUBLISHED_WS_PATH}});
        xs[0].config.credentials=json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        xs[0].config.expires_at=Some(40);
        let (h,mut hs)=worker_fixture();
        hs[0].config.expires_at=Some(25); // Never governs an Xray generation.
        let rows=vec![(x.clone(),xs.clone()),(h.clone(),hs.clone())];
        let normal=publication::Publication::from_https_origin("https://panel.example:18443").unwrap();
        assert!(normal.plan(&rows,20).is_err());
        let edge=normal.with_hy2_worker(Some(WorkerEndpoint{listen:"11.78.0.2:24443".parse().unwrap(),sni:"hy2.test".into()}));
        let (rendered,cutoff)=edge.plan(&rows,20).unwrap();
        assert_eq!(cutoff,Some(40));
        assert_eq!(rendered["inbounds"].as_array().unwrap().len(),1);
        assert!(!rendered.to_string().contains("fixture-hy2-secret"));
        assert_eq!(edge.xray_snapshot(&rows).unwrap().len(),1);
        assert!(edge.profile(&rows,"c1","k1",20).is_ok());
        let choices=crate::subscription::published::choices(&edge,&rows,20).unwrap();
        assert_eq!(choices.len(),1);assert_eq!(choices[0].selection.connection_id,"c1");
        assert!(crate::subscription::published::choices(&edge,&[(h.clone(),hs.clone())],20).unwrap().is_empty());
        // Other protocols and mismatched endpoint ownership are never ignored.
        let mut bad=h.clone();bad.config.protocol=Protocol::Tuic;
        assert!(edge.plan(&[(x.clone(),xs.clone()),(bad,hs.clone())],20).is_err());
        let mut bad=h.clone();bad.config.settings=json!({"sni":"different.test"});
        assert!(edge.plan(&[(x.clone(),xs.clone()),(bad,hs.clone())],20).is_err());
        let mut bad=h.clone();bad.config.port+=1;
        assert!(edge.plan(&[(x.clone(),xs.clone()),(bad,hs.clone())],20).is_err());
        let mut duplicate=h.clone();duplicate.id="second".into();
        assert!(edge.plan(&[(x.clone(),xs.clone()),(h.clone(),hs.clone()),(duplicate,vec![])],20).is_err());
        let mut collision=x;collision.config.port=h.config.port;
        assert!(matches!(edge.plan(&[(collision,xs),(h,hs)],20),Err(EngineError::DuplicateBind(_))));
    }
    #[tokio::test]
    async fn published_seed_transaction_allows_only_exact_worker_record(){
        let dir=tempfile::tempdir().unwrap();
        let db=crate::data::open(&dir.path().join("db.sqlite")).await.unwrap();
        let (h,_)=worker_fixture();
        let owned=crate::data::create_connection(&db,h.config).await.unwrap();
        let kind=publication::Kind::Vless;
        assert!(crate::data::seed_published_connection(&db,kind,false,None,None).await.is_err());
        let mut stale=owned.clone();stale.config.settings=json!({"sni":"wrong.test"});
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&stale),None).await.is_err());
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&owned),None).await.is_ok());
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&owned),None).await.is_err());
        db.close().await;
        let db=crate::data::open(&dir.path().join("collision.sqlite")).await.unwrap();
        let (mut h,_)=worker_fixture();
        h.config.port=publication::PUBLISHED_WS_PORT;
        let owned=crate::data::create_connection(&db,h.config).await.unwrap();
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&owned),None).await.is_err());
        db.close().await;
    }
    fn tuic_worker_fixture()->(Connection,Vec<Client>){
        let (mut t,mut users)=record();
        t.id="tuic".into();t.config.protocol=Protocol::Tuic;
        t.config.listen="11.78.0.2".parse().unwrap();t.config.port=24444;
        t.config.settings=json!({"sni":"tuic.test"});
        users[0].connection_id=t.id.clone();users[0].id="tuic-user".into();
        users[0].config.credentials=json!({"uuid":"93640058-3f65-43d9-820f-668c361d3056","password":"fixture-tuic-secret"});
        (t,users)
    }
    #[test]
    fn exact_three_engine_ownership_keeps_profiles_and_counters_partitioned(){
        let (mut x,mut xs)=record();
        x.config.protocol=Protocol::Vless;x.config.port=publication::PUBLISHED_WS_PORT;
        x.config.settings=json!({"transport":{"network":"websocket","path":publication::PUBLISHED_WS_PATH}});
        xs[0].config.credentials=json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        xs[0].config.expires_at=Some(40);
        let (h,hs)=worker_fixture();let (t,mut ts)=tuic_worker_fixture();
        ts[0].config.expires_at=Some(25);
        let rows=vec![(x.clone(),xs.clone()),(h.clone(),hs.clone()),(t.clone(),ts.clone())];
        let normal=publication::Publication::from_https_origin("https://panel.example:18443").unwrap();
        let hy=normal.clone().with_hy2_worker(Some(crate::hy2::WorkerEndpoint{listen:"11.78.0.2:24443".parse().unwrap(),sni:"hy2.test".into()}));
        assert!(hy.plan(&rows,20).is_err());
        let tu=normal.with_tuic_worker(Some(crate::tuic::WorkerEndpoint{listen:"11.78.0.2:24444".parse().unwrap(),sni:"tuic.test".into()}));
        assert!(tu.plan(&rows,20).is_err());
        let edge=hy.with_tuic_worker(Some(crate::tuic::WorkerEndpoint{listen:"11.78.0.2:24444".parse().unwrap(),sni:"tuic.test".into()}));
        let (rendered,cutoff)=edge.plan(&rows,20).unwrap();
        assert_eq!(cutoff,Some(40));assert_eq!(rendered["inbounds"].as_array().unwrap().len(),1);
        assert!(!rendered.to_string().contains("fixture-tuic-secret"));assert!(!rendered.to_string().contains("fixture-hy2-secret"));
        assert_eq!(edge.xray_snapshot(&rows).unwrap().len(),1);
        assert!(edge.profile(&rows,"c1","k1",20).is_ok());
        assert_eq!(crate::subscription::published::choices(&edge,&rows,20).unwrap().len(),1);
        assert!(crate::subscription::published::choices(&edge,&rows[1..],20).unwrap().is_empty());
        let mut bad=t.clone();bad.config.settings=json!({"sni":"wrong.test"});
        assert!(edge.plan(&[(x.clone(),xs.clone()),(h.clone(),hs.clone()),(bad,ts.clone())],20).is_err());
        let mut bad=t.clone();bad.config.port=h.config.port;
        assert!(edge.plan(&[(x.clone(),xs.clone()),(h.clone(),hs.clone()),(bad,ts.clone())],20).is_err());
        let mut duplicate=t.clone();duplicate.id="second-tuic".into();
        assert!(edge.plan(&[(x.clone(),xs.clone()),(h.clone(),hs.clone()),(t.clone(),ts.clone()),(duplicate,vec![])],20).is_err());
        let mut bad=t;bad.config.protocol=Protocol::Socks;
        assert!(edge.plan(&[(x,xs),(h,hs),(bad,ts)],20).is_err());
    }
    #[tokio::test]
    async fn published_seed_transaction_requires_both_exact_owned_records(){
        let dir=tempfile::tempdir().unwrap();
        let db=crate::data::open(&dir.path().join("db.sqlite")).await.unwrap();
        let (h,_)=worker_fixture();let (t,_)=tuic_worker_fixture();
        let h=crate::data::create_connection(&db,h.config).await.unwrap();
        let t=crate::data::create_connection(&db,t.config).await.unwrap();
        let kind=publication::Kind::Vless;
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&h),None).await.is_err());
        assert!(crate::data::seed_published_connection(&db,kind,false,None,Some(&t)).await.is_err());
        let mut stale=t.clone();stale.config.settings=json!({"sni":"wrong.test"});
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&h),Some(&stale)).await.is_err());
        assert!(crate::data::seed_published_connection(&db,kind,false,Some(&h),Some(&t)).await.is_ok());
        db.close().await;
    }
    #[test]
    fn published_expiry_plan_requires_supervision_and_omits_expired_keys() {
        let (mut connection, mut clients) = record();
        connection.config.protocol = Protocol::Vless;
        connection.config.port = publication::PUBLISHED_WS_PORT;
        connection.config.settings = json!({"transport":{"network":"websocket","path":publication::PUBLISHED_WS_PATH}});
        clients[0].config.credentials = json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        clients[0].config.expires_at = Some(25);
        let mut later = clients[0].clone();
        later.id = "k2".into();
        later.config.credentials = json!({"id":"93640058-3f65-43d9-820f-668c361d3056"});
        later.config.expires_at = Some(35);
        clients.push(later);
        let route = publication::Publication::from_https_origin("https://panel.example:18443").unwrap();
        let records = [(connection, clients)];
        assert!(matches!(route.render(&records, 20), Err(EngineError::Expiry(_))));
        let (before, earliest) = route.plan(&records, 20).unwrap();
        assert_eq!(earliest, Some(25));
        assert_eq!(before["inbounds"][0]["settings"]["users"].as_array().unwrap().len(), 2);
        let (after, earliest) = route.plan(&records, 25).unwrap();
        assert_eq!(earliest, Some(35));
        assert!(!after.to_string().contains("93640058-3f65-43d9-820f-668c361d3055"));
        assert!(route.profile(&records, "c1", "k1", 25).is_err());
        assert!(matches!(route.plan(&records, 35), Err(EngineError::NoClients(_))));
    }
    #[test]
    fn published_plan_omits_only_routes_exhausted_by_expiry() {
        let (mut vless, mut users) = record();
        vless.config.protocol = Protocol::Vless;
        vless.config.port = publication::PUBLISHED_WS_PORT;
        vless.config.settings = json!({"transport":{"network":"websocket","path":publication::PUBLISHED_WS_PATH}});
        users[0].config.credentials = json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        users[0].config.expires_at = Some(25);
        let (mut trojan, mut stable) = record();
        trojan.id = "t1".into();
        trojan.config.protocol = Protocol::Trojan;
        trojan.config.port = publication::TROJAN_WS_PORT;
        trojan.config.settings = json!({"transport":{"network":"websocket","path":publication::TROJAN_WS_PATH}});
        stable[0].connection_id = trojan.id.clone();
        stable[0].config.credentials = json!({"password":"disposable-fixture-password"});
        let profile_edge = publication::Publication::with_trojan("https://panel.example:18443", true).unwrap();
        let (after, cutoff) = profile_edge.plan(&[(vless.clone(), users), (trojan.clone(), stable)], 25).unwrap();
        assert_eq!(after["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(after["inbounds"][0]["protocol"], "trojan");
        assert_eq!(cutoff, None);
        assert!(matches!(profile_edge.plan(&[(vless, vec![]), (trojan, vec![])], 25), Err(EngineError::NoClients(_))));
    }
    #[test]
    fn direct_xhttp_expiry_and_profile() {
        let (mut r, mut users) = record();
        r.config.protocol = Protocol::Vless;
        r.config.settings = json!({"transport":{"network":"xhttp","path":"/test"},"security":{"type":"reality","target":"example.com:443","server_names":["example.com"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","short_ids":["0123456789abcdef"]}});
        users[0].config.credentials = json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        users[0].config.expires_at = Some(25);
        let mut later = users[0].clone();
        later.id = "k2".into();
        later.config.credentials = json!({"id":"93640058-3f65-43d9-820f-668c361d3056"});
        later.config.expires_at = Some(35);
        users.push(later);
        let rows = [(r.clone(), users.clone())];
        assert!(direct_xhttp_scope(&rows));
        let (_, cutoff) = direct_xhttp_plan(&rows, 20).unwrap();
        assert_eq!(cutoff, Some(25));
        let mut advanced=r.clone();
        advanced.config.settings["transport"]["extra"]=json!({"xPaddingBytes":"100-1000","xmux":{"maxConnections":3},"serverMaxHeaderBytes":32768,"h2Params":{"MaxConcurrentStreams":128}});
        let profile=client_profile(&advanced,&users,&users[0],"example.com",1080,None,20).unwrap();
        let extra=&profile["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"];
        assert_eq!(extra["xPaddingBytes"],"100-1000");
        assert!(extra.get("serverMaxHeaderBytes").is_none());
        assert!(extra.get("h2Params").is_none());
        assert_eq!(direct_xhttp_plan(&[(advanced.clone(),users.clone())],20).unwrap().0["inbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["h2Params"]["MaxConcurrentStreams"],128);
        advanced.config.settings["transport"]["extra"]["h2Params"]["PermitProhibitedCipherSuites"]=json!(true);
        assert!(xhttp_share(&advanced,&users,&users[0],"example.com",None,20).is_err());
        advanced.config.settings["transport"]["extra"]["h2Params"].as_object_mut().unwrap().remove("PermitProhibitedCipherSuites");
        assert!(xhttp_share(&advanced,&users,&users[0],"example.com",None,20).unwrap().contains("&extra="));
        advanced.config.settings["transport"]["extra"]["downloadSettings"]=json!({"security":"none"});
        assert!(xhttp_share(&advanced,&users,&users[0],"example.com",None,20).is_err());
        advanced.config.settings["transport"]["extra"]["downloadSettings"]=json!({"address":"example.com","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com","alpn":["h2"]},"xhttpSettings":{"path":"/test"}});
        assert!(xhttp_share(&advanced,&users,&users[0],"example.com",None,20).is_ok());
        let candidate=direct_xhttp_plan(&[(advanced.clone(),users.clone())],20).unwrap().0;
        assert!(candidate["inbounds"][0]["streamSettings"]["xhttpSettings"]["extra"].get("downloadSettings").is_none());
        advanced.config.settings["transport"]["extra"]["downloadSettings"]["tlsSettings"]["allowInsecure"]=json!(true);
        assert!(xhttp_share(&advanced,&users,&users[0],"example.com",None,20).is_err());
        assert!(xhttp_share(&r, &users, &users[0], "example.com", None, 20).is_ok());
        let (after, cutoff) = direct_xhttp_plan(&rows, 25).unwrap();
        assert_eq!(cutoff, Some(35));
        assert_eq!(after["inbounds"][0]["settings"]["users"].as_array().unwrap().len(), 1);
        assert!(xhttp_share(&r, &users, &users[0], "example.com", None, 25).is_err());
        assert!(direct_xhttp_plan(&rows, 35).is_err());
        assert!(!direct_xhttp_scope(&[record()]));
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
    #[test]
    fn rejects_expiry_and_unrecognized_stream_fields() {
        let (mut connection,mut clients)=record();
        clients[0].config.expires_at=Some(100);
        assert!(matches!(render_local(&[(connection.clone(),clients.clone())],0),Err(EngineError::Expiry(_))));
        clients[0].config.expires_at=None;
        connection.config.protocol=Protocol::Vless;
        clients[0].config.credentials=json!({"id":"93640058-3f65-43d9-820f-668c361d3055"});
        connection.config.settings=json!({"transport":{"network":"xhttp","path":"/test","mode":"packet-up"}});
        let config=render_local(&[(connection.clone(),clients.clone())],0).unwrap();
        assert_eq!(config["inbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],"packet-up");
        connection.config.settings["transport"]["unknown"]=json!(true);
        assert!(matches!(render_local(&[(connection,clients)],0),Err(EngineError::UnsupportedSettings(_))));
    }
    #[test]
    fn maps_new_protocol_credentials_without_unauthenticated_defaults() {
        let (connection,clients)=record();
        for (protocol,credential,expected) in [
            (Protocol::Http,json!({"username":"alice","password":"test"}),"users"),
            (Protocol::Vmess,json!({"id":"93640058-3f65-43d9-820f-668c361d3055"}),"users"),
            (Protocol::Trojan,json!({"password":"synthetic-long-password"}),"users"),
            (Protocol::Shadowsocks,json!({"password":"synthetic-long-password"}),"password"),
        ] {
            let mut c=connection.clone(); c.config.protocol=protocol;
            let mut k=clients.clone();k[0].config.credentials=credential;
            let config=render_local(&[(c,k)],0).unwrap();
            assert!(config["inbounds"][0]["settings"].get(expected).is_some());
        }
    }

}
