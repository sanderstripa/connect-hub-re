//! Strict server-side transport settings. No arbitrary engine JSON or file paths.
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    pub transport: Transport,
    pub security: Security,
    pub method: Option<String>,
    pub public_listener: bool,
}
#[derive(Debug, Default, Deserialize)]
#[serde(tag = "network", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Transport {
    #[default]
    Raw,
    Websocket { path: String, #[serde(default)] host: String },
    Grpc { service_name: String, #[serde(default)] multi_mode: bool },
    Xhttp { path: String, #[serde(default)] host: String, #[serde(default)] mode: XhttpMode },
    Httpupgrade { path: String, #[serde(default)] host: String },
}
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}
#[derive(Debug, Default, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Security {
    #[default]
    None,
    Tls { certificate: Vec<String>, key: Vec<String>, #[serde(default)] alpn: Vec<String> },
    Reality { target: String, server_names: Vec<String>, private_key: String, short_ids: Vec<String>,
        #[serde(default)] max_time_diff: u64 },
}
fn text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
fn path(s: &str) -> bool { text(s, 2048) && s.starts_with('/') }
fn host(s: &str) -> bool { s.is_empty() || (text(s, 253) && !s.chars().any(char::is_whitespace)) }
impl Settings {
    pub fn secure_xhttp(&self) -> bool {
        matches!(self.transport, Transport::Xhttp{..}) && matches!(self.security, Security::Tls{..}|Security::Reality{..}) && self.method.is_none()
    }

    pub fn render_stream(&self) -> Option<Value> {
        let mut stream = match &self.transport {
            Transport::Raw => json!({"network":"raw"}),
            Transport::Websocket {path:p,host:h} if path(p) && host(h) =>
                json!({"network":"ws","wsSettings":{"path":p,"host":h}}),
            Transport::Grpc {service_name,multi_mode} if text(service_name, 256) =>
                json!({"network":"grpc","grpcSettings":{"serviceName":service_name,"multiMode":multi_mode}}),
            Transport::Xhttp {path:p,host:h,mode} if path(p) && host(h) =>
                json!({"network":"xhttp","xhttpSettings":{"path":p,"host":h,"mode":match mode {
                    XhttpMode::Auto=>"auto",XhttpMode::PacketUp=>"packet-up",XhttpMode::StreamUp=>"stream-up",XhttpMode::StreamOne=>"stream-one"
                }}}),
            Transport::Httpupgrade {path:p,host:h} if path(p) && host(h) =>
                json!({"network":"httpupgrade","httpupgradeSettings":{"path":p,"host":h}}),
            _=>return None,
        };
        match &self.security {
            Security::None => stream["security"]=json!("none"),
            Security::Tls {certificate,key,alpn} => {
                if certificate.is_empty() || key.is_empty() || !certificate.iter().any(|s|s.contains("BEGIN CERTIFICATE"))
                    || !key.iter().any(|s|s.contains("PRIVATE KEY")) || alpn.iter().any(|s|!matches!(s.as_str(),"h2"|"http/1.1")) {
                    return None;
                }
                stream["security"]=json!("tls");
                stream["tlsSettings"]=json!({"minVersion":"1.2","certificates":[{"certificate":certificate,"key":key}]});
                if !alpn.is_empty() { stream["tlsSettings"]["alpn"]=json!(alpn); }
            }
            Security::Reality {target,server_names,private_key,short_ids,max_time_diff} => {
                if !matches!(&self.transport, Transport::Raw|Transport::Xhttp {..}|Transport::Grpc {..})
                    || !target.rsplit_once(':').is_some_and(|(h,p)|!h.is_empty() && host(h) && p.parse::<u16>().is_ok_and(|n|n>0))
                    || server_names.is_empty() || server_names.iter().any(|s|s.is_empty() || !host(s) || s.contains('*'))
                    || private_key.len()!=43 || !private_key.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-' || b==b'_')
                    || short_ids.is_empty() || short_ids.iter().any(|s|s.is_empty() || s.len()>16 || s.len()%2!=0 || !s.bytes().all(|b|b.is_ascii_hexdigit())) {
                    return None;
                }
                stream["security"]=json!("reality");
                stream["realitySettings"]=json!({"show":false,"target":target,"serverNames":server_names,"privateKey":private_key,"shortIds":short_ids,"maxTimeDiff":max_time_diff});
            }
        }
        Some(stream)
    }
}
