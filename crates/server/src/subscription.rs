//! Private, transactional-snapshot profile export. This does not publish an
//! anonymous subscription URL or grant access to accounts not selected explicitly.
use crate::{awg,hy2,mtproto,sudoku,tuic,xray};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use connect_hub_domain::{Client,Connection,Protocol,AwgProfileRequest,Hy2ProfileRequest,MtprotoProfileRequest,SudokuProfileRequest,TuicProfileRequest};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use std::{collections::HashSet,net::IpAddr,path::Path};

const MAX_ENTRIES:usize=16;
const MAX_OUTPUT:usize=1024*1024;

#[derive(Clone,Copy,Deserialize,Serialize,PartialEq,Eq)]
#[serde(rename_all="kebab-case")]
pub enum Format{Profiles,Links,Base64,Qr}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry{
    pub connection_id:String,
    pub client_id:String,
    pub server_host:String,
    /// Required for adapters that emit a local SOCKS endpoint.
    pub local_port:Option<u16>,
    pub tls_server_name:Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request{
    pub format:Format,
    pub entries:Vec<Entry>,
}
#[derive(Serialize)]
pub struct Profile{
    connection_id:String,
    client_id:String,
    protocol:Protocol,
    connection_name:String,
    client_name:String,
    #[serde(skip_serializing_if="Option::is_none")]
    link:Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    config:Option<Value>,
}
#[derive(Serialize)]
pub struct Export{
    pub format:Format,
    #[serde(skip_serializing_if="Option::is_none")]
    pub profiles:Option<Vec<Profile>>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub data:Option<String>,
}
#[derive(Debug,thiserror::Error)]
pub enum Error{
    #[error("select between 1 and 16 distinct client profiles")]
    Selection,
    #[error("selected client or connection not found")]
    NotFound,
    #[error("selected client or connection is inactive")]
    Inactive,
    #[error("the selected protocol or export format is not supported")]
    Unsupported,
    #[error("invalid or unsupported profile parameters, account or credentials")]
    Invalid,
    #[error("Sudoku export requires the configured Sudoku executable")]
    Engine,
    #[error("a QR code requires exactly one supported profile and a payload that fits")]
    Qr,
    #[error("export exceeds the response size limit")]
    Size,
}
fn host(s:&str)->Result<String,Error>{
    // No URL, userinfo, path, query or injected delimiter. Hosts are not resolved
    // and no network request is made using them.
    if let Ok(ip)=s.parse::<IpAddr>(){
        if ip.is_unspecified()||ip.is_multicast(){return Err(Error::Invalid);}
        return Ok(if ip.is_ipv6(){format!("[{ip}]")}else{ip.to_string()});
    }
    if s.len()>253||!s.contains('.')||!s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')){
        return Err(Error::Invalid);
    }
    Ok(s.into())
}
impl Request{
    pub fn validate(&self)->Result<(),Error>{
        if self.entries.is_empty()||self.entries.len()>MAX_ENTRIES{return Err(Error::Selection);}
        if self.format==Format::Qr&&self.entries.len()!=1{return Err(Error::Qr);}
        let mut selected=HashSet::new();
        for e in &self.entries{
            if e.connection_id.len()>128||e.client_id.len()>128||!selected.insert((&e.connection_id,&e.client_id)){return Err(Error::Selection);}
            host(&e.server_host)?;
            if e.local_port==Some(0){return Err(Error::Invalid);}
        }
        Ok(())
    }
}
async fn one(record:&Connection,clients:&[Client],c:&Client,e:&Entry,now:i64,sudoku_binary:Option<&Path>,format:Format)->Result<Profile,Error>{
    if !record.config.enabled||!c.config.enabled||c.config.expires_at.is_some_and(|t|t<=now){return Err(Error::Inactive);}
    let server_host=e.server_host.clone();
    let local_port=||e.local_port.ok_or(Error::Invalid);
    let invalid=|_:String|Error::Invalid;
    let is_xray=matches!(record.config.protocol,Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http);
    if !is_xray&&e.tls_server_name.is_some(){return Err(Error::Invalid);}
    let (link,config)=match record.config.protocol{
        Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http=>{
            let link=if record.config.protocol==Protocol::Vless && record.config.settings["transport"]["network"]=="xhttp" && matches!(record.config.settings["security"]["type"].as_str(),Some("tls"|"reality")){
                Some(xray::xhttp_share(record,clients,c,&server_host,e.tls_server_name.as_deref(),now).map_err(|_|Error::Invalid)?)
            }else{None};
            if format!=Format::Profiles && link.is_none(){return Err(Error::Unsupported);}
            let config=if format==Format::Profiles{Some(xray::client_profile(record,clients,c,&server_host,local_port()?,e.tls_server_name.as_deref(),now).map_err(|_|Error::Invalid)?)}else{None};
            (link,config)
        }
        Protocol::Mtproto=>{
            let p=mtproto::profile(record,c,&MtprotoProfileRequest{server_host},now).map_err(invalid)?;
            (Some(p.link),None)
        }
        Protocol::Tuic=>{
            let p=tuic::profile(record,c,&TuicProfileRequest{server_host,local_port:local_port()?,udp_relay_mode:None},now).map_err(invalid)?;
            (Some(p.link),Some(p.config))
        }
        Protocol::Hysteria2=>{
            hy2::validate_profile_account(record,clients,now).map_err(invalid)?;
            let p=hy2::profile(record,c,&Hy2ProfileRequest{server_host,local_port:local_port()?},now).map_err(invalid)?;
            (Some(p.link),Some(p.config))
        }
        Protocol::Wireguard|Protocol::Amneziawg=>{
            if !matches!(format,Format::Profiles|Format::Qr){return Err(Error::Unsupported);}
            let request=AwgProfileRequest{server_host};
            let p=if record.config.protocol==Protocol::Wireguard{awg::wireguard_profile(record,c,&request,now)}else{awg::profile(record,c,&request,now)}.map_err(invalid)?;
            (None,Some(Value::String(p.config)))
        }
        Protocol::Sudoku=>{
            let config=sudoku::render_client(record,c,&SudokuProfileRequest{server_address:format!("{}:{}",host(&server_host)?,record.config.port),local_port:local_port()?},now).map_err(invalid)?;
            let bin=sudoku_binary.ok_or(Error::Engine)?;
            let p=sudoku::export_profile(bin,config).await.map_err(|_|Error::Engine)?;
            (Some(p.link),Some(p.config))
        }
        _=>return Err(Error::Unsupported),
    };
    if link.as_ref().is_some_and(|s|s.chars().any(|c|c.is_control()||c.is_whitespace())){return Err(Error::Invalid);}
    Ok(Profile{connection_id:record.id.clone(),client_id:c.id.clone(),protocol:record.config.protocol,connection_name:record.config.name.clone(),client_name:c.config.name.clone(),link,config})
}
pub async fn export(request:Request,snapshot:&[(Connection,Vec<Client>)],now:i64,sudoku_binary:Option<&Path>)->Result<Export,Error>{
    request.validate()?;
    let mut profiles=Vec::with_capacity(request.entries.len());
    let mut bytes=0usize;
    // Explicit, ordered selections; no implicit selection of an entire inbound.
    for e in &request.entries{
        let (r,clients)=snapshot.iter().find(|(r,_)|r.id==e.connection_id).ok_or(Error::NotFound)?;
        let c=clients.iter().find(|c|c.id==e.client_id&&c.connection_id==r.id).ok_or(Error::NotFound)?;
        let p=one(r,clients,c,e,now,sudoku_binary,request.format).await?;
        bytes+=serde_json::to_vec(&p).map_err(|_|Error::Invalid)?.len();
        if bytes>MAX_OUTPUT/2{return Err(Error::Size);}
        profiles.push(p);
    }
    let (profiles,data)=if request.format==Format::Profiles{
        (Some(profiles),None)
    }else if request.format==Format::Qr{
        let p=&profiles[0];
        let payload=p.link.as_deref().or_else(||p.config.as_ref().and_then(Value::as_str)).ok_or(Error::Unsupported)?;
        (None,Some(qr_svg(payload)?))
    }else{
        let mut links=String::new();
        for p in &profiles{links.push_str(p.link.as_deref().ok_or(Error::Unsupported)?);links.push('\n');}
        let data=if request.format==Format::Base64{STANDARD.encode(links.as_bytes())}else{links};
        (None,Some(data))
    };
    Ok(Export{format:request.format,profiles,data})
}

/// Encode the exact selected native link or tunnel configuration, with four
/// modules of quiet zone. Only fixed SVG markup and numeric grid coordinates
/// are rendered; credential text is never interpolated into SVG markup.
pub(crate) fn qr_svg(payload:&str)->Result<String,Error>{
    use qrcodegen::{QrCode,QrCodeEcc};
    use std::fmt::Write as _;
    if payload.is_empty()||payload.len()>2953{return Err(Error::Qr);}
    let qr=QrCode::encode_binary(payload.as_bytes(),QrCodeEcc::Medium).map_err(|_|Error::Qr)?;
    let size=qr.size();
    let side=size+8;
    let mut svg=format!(r##"<svg xmlns="http://www.w3.org/2000/svg" width="{side}" height="{side}" viewBox="0 0 {side} {side}" shape-rendering="crispEdges"><rect width="{side}" height="{side}" fill="#fff"/><path fill="#000" d=""##);
    for y in 0..size{
        for x in 0..size{
            if qr.get_module(x,y){write!(svg,"M{},{}h1v1h-1z",x+4,y+4).map_err(|_|Error::Qr)?;}
        }
    }
    svg.push_str("\"/></svg>");
    Ok(svg)
}

/// Explicit private exports of the existing trusted HTTPS publication routes.
/// No arbitrary endpoint, public subscription URL, or credentials in the choice list.
pub(crate) mod published {
    use super::*;
    use connect_hub_domain::{PublishedExport, PublishedExportChoice, PublishedExportFormat, PublishedExportRequest, PublishedSelection};
    use crate::xray::publication::{Kind, Publication};

    fn kind(protocol: Protocol) -> Option<Kind> {
        match protocol {
            Protocol::Vless => Some(Kind::Vless),
            Protocol::Trojan => Some(Kind::Trojan),
            Protocol::Vmess => Some(Kind::Vmess),
            _ => None,
        }
    }

    pub(crate) fn choices(publication: &Publication, snapshot: &[(Connection, Vec<Client>)], now: i64) -> Result<Vec<PublishedExportChoice>, Error> {
        let snapshot=publication.xray_snapshot(snapshot).map_err(|_|Error::Invalid)?;
        let eligible = |c: &Client| c.config.enabled && c.config.expires_at.is_none_or(|t| t > now);
        if !snapshot.iter().any(|(record, clients)| record.config.enabled && clients.iter().any(eligible)) {
            return Ok(Vec::new());
        }
        publication.plan(&snapshot, now).map_err(|_| Error::Invalid)?;
        let mut result = Vec::new();
        for (record, clients) in snapshot.iter() {
            if !record.config.enabled || !kind(record.config.protocol).is_some_and(|k| publication.supports(k)) { continue; }
            for c in clients.iter().filter(|c| eligible(c)) {
                if c.connection_id != record.id || result.len() >= 4096 { return Err(Error::Size); }
                result.push(PublishedExportChoice {
                    selection: PublishedSelection {connection_id: record.id.clone(), client_id: c.id.clone()},
                    protocol: record.config.protocol, connection_name: record.config.name.clone(), client_name: c.config.name.clone(),
                });
            }
        }
        Ok(result)
    }

    // Direct native listeners do not require the legacy managed WebSocket edge.
    // The advertised host is derived from the configured panel origin, never an
    // untrusted request header. WEB uses its own explicitly configured hostname.
    fn native_entry(record: &Connection, clients: &[Client], c: &Client, panel_host: &str,
        now: i64, sudoku_binary: Option<&Path>) -> Option<Entry> {
        if !record.config.enabled || !c.config.enabled || c.connection_id != record.id ||
            c.config.expires_at.is_some_and(|t| t <= now) { return None; }
        let cfg = &record.config;
        let public = !cfg.listen.is_loopback() && !cfg.listen.is_multicast();
        let host = match cfg.protocol {
            Protocol::Vless if public && cfg.port>=1024 && cfg.settings["public_listener"] == true => panel_host,
            Protocol::Mtproto if cfg.settings["web"].is_object() && cfg.listen.is_loopback() =>
                cfg.settings["web"]["host"].as_str()?,
            Protocol::Mtproto if public && cfg.port>=1024 && cfg.settings["public_listener"] == true => panel_host,
            Protocol::Sudoku if matches!(cfg.listen,IpAddr::V6(v) if v.is_unspecified()) && cfg.port!=0 && sudoku_binary.is_some() => panel_host,
            _ => return None,
        };
        let address = super::host(host).ok()?;
        match cfg.protocol {
            Protocol::Vless => { xray::xhttp_share(record, clients, c, host, None, now).ok()?; }
            Protocol::Mtproto => { mtproto::profile(record, c, &MtprotoProfileRequest{server_host:host.into()}, now).ok()?; }
            Protocol::Sudoku => { sudoku::render_client(record, c, &SudokuProfileRequest{
                server_address:format!("{address}:{}",cfg.port),local_port:1080},now).ok()?; }
            _ => return None,
        }
        Some(Entry{connection_id:record.id.clone(),client_id:c.id.clone(),server_host:host.into(),
            local_port:Some(1080),tls_server_name:None})
    }

    pub(crate) fn combined_choices(publication: Option<&Publication>, panel_host: &str,
        snapshot: &[(Connection,Vec<Client>)], now: i64, sudoku_binary: Option<&Path>)
        -> Result<Vec<PublishedExportChoice>,Error> {
        let mut result = match publication { Some(p)=>choices(p,snapshot,now)?,None=>Vec::new() };
        for (r, clients) in snapshot {
            for c in clients {
                if native_entry(r,clients,c,panel_host,now,sudoku_binary).is_none() { continue; }
                let selection=PublishedSelection{connection_id:r.id.clone(),client_id:c.id.clone()};
                if result.iter().any(|e|e.selection==selection) { continue; }
                if result.len()>=4096 { return Err(Error::Size); }
                result.push(PublishedExportChoice{selection,protocol:r.config.protocol,
                    connection_name:r.config.name.clone(),client_name:c.config.name.clone()});
            }
        }
        Ok(result)
    }

    pub(crate) async fn combined_export(publication: Option<&Publication>, panel_host: &str,
        request: PublishedExportRequest, snapshot: &[(Connection,Vec<Client>)], now:i64,
        sudoku_binary: Option<&Path>) -> Result<PublishedExport,Error> {
        validate(&request)?;
        let mut links=Vec::new();
        let mut size=0usize;
        for e in &request.entries {
            let (r,clients)=snapshot.iter().find(|(r,_)|r.id==e.connection_id).ok_or(Error::NotFound)?;
            let c=clients.iter().find(|c|c.id==e.client_id && c.connection_id==r.id).ok_or(Error::NotFound)?;
            let link=if let Some(native)=native_entry(r,clients,c,panel_host,now,sudoku_binary) {
                one(r,clients,c,&native,now,sudoku_binary,Format::Links).await?.link.ok_or(Error::Unsupported)?
            } else {
                export(publication.ok_or(Error::NotFound)?,PublishedExportRequest{
                    format:PublishedExportFormat::Links,entries:vec![e.clone()]},snapshot,now)?.data
                    .trim_end_matches('\n').to_owned()
            };
            if link.is_empty() || link.chars().any(|c|c.is_control()||c.is_whitespace()) { return Err(Error::Invalid); }
            size=size.checked_add(link.len()+1).ok_or(Error::Size)?;
            if size>MAX_OUTPUT/2 { return Err(Error::Size); }
            links.push(link);
        }
        let data=match request.format {
            PublishedExportFormat::Qr=>qr_svg(&links[0])?,
            PublishedExportFormat::Links=>links.join("\n")+"\n",
            PublishedExportFormat::Base64=>STANDARD.encode(links.join("\n")+"\n"),
        };
        Ok(PublishedExport{format:request.format,data})
    }

    pub(crate) fn validate(request: &PublishedExportRequest) -> Result<(), Error> {
        if request.entries.is_empty() || request.entries.len() > MAX_ENTRIES { return Err(Error::Selection); }
        if request.format == PublishedExportFormat::Qr && request.entries.len() != 1 { return Err(Error::Qr); }
        let mut distinct = HashSet::new();
        for e in &request.entries {
            if e.connection_id.is_empty() || e.client_id.is_empty() || e.connection_id.len() > 128 ||
                e.client_id.len() > 128 || !distinct.insert((&e.connection_id, &e.client_id)) {
                return Err(Error::Selection);
            }
        }
        Ok(())
    }

    pub(crate) fn export(publication: &Publication, request: PublishedExportRequest, snapshot: &[(Connection, Vec<Client>)], now: i64) -> Result<PublishedExport, Error> {
        validate(&request)?;
        let available = choices(publication, snapshot, now)?;
        let mut links = Vec::with_capacity(request.entries.len());
        let mut size = 0usize;
        for entry in &request.entries {
            let item = available.iter().find(|item| item.selection == *entry).ok_or(Error::NotFound)?;
            let p = publication.profile_for(kind(item.protocol).ok_or(Error::Unsupported)?, snapshot,
                &entry.connection_id, &entry.client_id, now).map_err(|_| Error::Invalid)?;
            if p.uri.chars().any(|c| c.is_whitespace() || c.is_control()) { return Err(Error::Invalid); }
            size = size.checked_add(p.uri.len() + 1).ok_or(Error::Size)?;
            if size > MAX_OUTPUT / 2 { return Err(Error::Size); }
            links.push(p.uri);
        }
        let data = match request.format {
            PublishedExportFormat::Qr => qr_svg(&links[0])?,
            PublishedExportFormat::Links => links.join("\n") + "\n",
            PublishedExportFormat::Base64 => STANDARD.encode(links.join("\n") + "\n"),
        };
        Ok(PublishedExport {format:request.format, data})
    }
}
