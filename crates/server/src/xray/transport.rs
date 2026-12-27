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
    Xhttp { path: String, #[serde(default)] host: String, #[serde(default)] mode: XhttpMode, #[serde(default)] extra: serde_json::Map<String,Value> },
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
fn range(value:&Value,min:u64,max:u64)->bool{
    if let Some(n)=value.as_u64(){return (min..=max).contains(&n);}
    value.as_str().and_then(|v|{
        if let Some((a,b))=v.split_once('-'){Some((a.parse::<u64>().ok()?,b.parse::<u64>().ok()?))}
        else{let n=v.parse::<u64>().ok()?;Some((n,n))}
    }).is_some_and(|(a,b)|a>=min&&a<=b&&b<=max)
}
fn token(value:&Value)->bool{
    value.as_str().is_some_and(|v|!v.is_empty()&&v.len()<=128&&v.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'|b'.')))
}
fn endpoint_name(s:&str)->bool{
    if let Ok(ip)=s.parse::<std::net::IpAddr>(){return !ip.is_unspecified()&&!ip.is_multicast();}
    s.len()<=253&&s.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))
}
fn fingerprint(v:&Value)->bool{
    matches!(v.as_str(),Some("chrome"|"firefox"|"safari"|"ios"|"android"|"edge"|"360"|"qq"|"random"|"randomized"))
}
fn download_settings(v:&Value,mode:&XhttpMode)->bool{
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    if matches!(mode,XhttpMode::StreamOne){return false;}
    let Some(m)=v.as_object()else{return false;};
    if !m.keys().all(|k|matches!(k.as_str(),"address"|"port"|"network"|"security"|"tlsSettings"|"realitySettings"|"xhttpSettings"))
        || !v["address"].as_str().is_some_and(endpoint_name)
        || !v["port"].as_u64().is_some_and(|p|(1..=65535).contains(&p))
        || v["network"]!="xhttp"{return false;}
    let Some(x)=v["xhttpSettings"].as_object()else{return false;};
    if !x.keys().all(|k|matches!(k.as_str(),"path"|"host"|"mode"|"extra"))
        || !v["xhttpSettings"]["path"].as_str().is_some_and(path)
        || x.get("host").is_some_and(|h|!h.as_str().is_some_and(host))
        || x.get("mode").is_some_and(|m|!matches!(m.as_str(),Some("auto"|"packet-up"|"stream-up"|"stream-one")))
        || x.get("extra").is_some_and(|e|!e.as_object().is_some_and(|e|!e.contains_key("downloadSettings")&&!e.contains_key("h2Params")&&xhttp_extra(e,&XhttpMode::PacketUp))){return false;}
    match v["security"].as_str(){
        Some("tls") if !m.contains_key("realitySettings")=>v["tlsSettings"].as_object().is_some_and(|t|
            t.keys().all(|k|matches!(k.as_str(),"serverName"|"alpn"|"fingerprint"))
            && v["tlsSettings"]["serverName"].as_str().is_some_and(endpoint_name)
            && t.get("alpn").is_none_or(|a|a.as_array().is_some_and(|a|!a.is_empty()&&(a.iter().all(|v|matches!(v.as_str(),Some("h2"|"http/1.1")))||a.len()==1&&a[0]=="h3")))
            && t.get("fingerprint").is_none_or(fingerprint)),
        Some("reality") if !m.contains_key("tlsSettings")=>v["realitySettings"].as_object().is_some_and(|r|
            r.keys().all(|k|matches!(k.as_str(),"serverName"|"fingerprint"|"password"|"shortId"|"spiderX"))
            && v["realitySettings"]["serverName"].as_str().is_some_and(endpoint_name)
            && v["realitySettings"].get("fingerprint").is_some_and(fingerprint)
            && v["realitySettings"]["password"].as_str().is_some_and(|p|URL_SAFE_NO_PAD.decode(p).is_ok_and(|b|b.len()==32&&b.iter().any(|b|*b!=0)))
            && v["realitySettings"]["shortId"].as_str().is_some_and(|s|!s.is_empty()&&s.len()<=16&&s.len()%2==0&&s.bytes().all(|b|b.is_ascii_hexdigit()))
            && r.get("spiderX").is_none_or(|p|p.as_str().is_some_and(path))),
        _=>false,
    }
}
fn xhttp_extra(extra:&serde_json::Map<String,Value>,mode:&XhttpMode)->bool{
    extra.iter().all(|(key,value)|match key.as_str(){
        "xPaddingBytes"=>range(value,1,65536),
        "scMaxEachPostBytes"=>range(value,1,16_777_216),
        "scMinPostsIntervalMs"=>range(value,0,60_000),
        "scStreamUpServerSecs"=>range(value,1,86_400),
        "scMaxBufferedPosts"=>value.as_u64().is_some_and(|n|n<=1024),
        "serverMaxHeaderBytes"=>value.as_u64().is_some_and(|n|n<=1_048_576),
        "sessionIDLength"=>range(value,1,128),
        "uplinkChunkSize"=>range(value,1,65536),
        "xPaddingObfsMode"|"noGRPCHeader"|"noSSEHeader"=>value.is_boolean(),
        "xPaddingKey"|"xPaddingHeader"|"sessionIDKey"|"seqKey"|"uplinkDataKey"=>token(value),
        "sessionIDTable"=>value.as_str().is_some_and(|v|!v.is_empty()&&v.len()<=128&&v.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'))),
        "xPaddingPlacement"=>matches!(value.as_str(),Some("cookie"|"header"|"query"|"queryInHeader")),
        "xPaddingMethod"=>matches!(value.as_str(),Some("repeat-x"|"tokenish")),
        "sessionIDPlacement"|"seqPlacement"=>matches!(value.as_str(),Some("path"|"cookie"|"header"|"query")),
        "uplinkDataPlacement"=>matches!(value.as_str(),Some("auto"|"body"))||matches!(mode,XhttpMode::PacketUp)&&matches!(value.as_str(),Some("cookie"|"header")),
        "uplinkHTTPMethod"=>matches!(value.as_str(),Some("POST"|"PUT"|"PATCH"|"DELETE"|"OPTIONS"))||matches!(mode,XhttpMode::PacketUp)&&matches!(value.as_str(),Some("GET"|"HEAD")),
        "headers"=>value.as_object().is_some_and(|headers|headers.len()<=32&&headers.iter().all(|(k,v)|
            !matches!(k.to_ascii_lowercase().as_str(),"host"|"content-length"|"transfer-encoding"|"connection"|"upgrade"|"proxy-authorization")
            &&token(&json!(k))&&v.as_str().is_some_and(|s|s.len()<=4096&&!s.chars().any(char::is_control)))),
        "xmux"=>value.as_object().is_some_and(|m|!(m.contains_key("maxConcurrency")&&m.contains_key("maxConnections"))&&m.iter().all(|(k,v)|
            match k.as_str(){
                "maxConcurrency"|"maxConnections"=>range(v,0,1024),
                "cMaxReuseTimes"|"hMaxRequestTimes"=>range(v,0,1_000_000),
                "hMaxReusableSecs"=>range(v,0,86_400),
                "hKeepAlivePeriod"=>v.as_i64().is_some_and(|n|(-1..=86400).contains(&n)),
                _=>false,
            })),
        "h2Params"=>value.as_object().is_some_and(|m|m.iter().all(|(k,v)|
            match k.as_str(){
                "MaxConcurrentStreams"=>v.as_u64().is_some_and(|n|n<=65535),
                "MaxDecoderHeaderTableSize"|"MaxEncoderHeaderTableSize"=>v.as_u64().is_some_and(|n|n<=1_048_576),
                "MaxReadFrameSize"=>v.as_u64().is_some_and(|n|n==0||(16_384..=16_777_215).contains(&n)),
                "MaxReceiveBufferPerConnection"|"MaxReceiveBufferPerStream"=>v.as_u64().is_some_and(|n|n<=16_777_216),
                "SendPingTimeout"|"PingTimeout"|"WriteByteTimeout"=>v.as_u64().is_some_and(|n|n<=3_600_000_000_000),
                _=>false,
            })),
        "downloadSettings"=>download_settings(value,mode),
        _=>false,
    })
}
pub(super) fn xhttp_client_extra(extra:&serde_json::Map<String,Value>)->serde_json::Map<String,Value>{
    extra.iter().filter(|(k,_)|!matches!(k.as_str(),"noSSEHeader"|"scMaxBufferedPosts"|"scStreamUpServerSecs"|"serverMaxHeaderBytes"|"h2Params")).map(|(k,v)|(k.clone(),v.clone())).collect()
}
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
            Transport::Xhttp {path:p,host:h,mode,extra} if path(p) && host(h) && xhttp_extra(extra,mode) =>
                json!({"network":"xhttp","xhttpSettings":{"path":p,"host":h,"mode":match mode {
                    XhttpMode::Auto=>"auto",XhttpMode::PacketUp=>"packet-up",XhttpMode::StreamUp=>"stream-up",XhttpMode::StreamOne=>"stream-one"
                },"extra":extra}}),
            Transport::Httpupgrade {path:p,host:h} if path(p) && host(h) =>
                json!({"network":"httpupgrade","httpupgradeSettings":{"path":p,"host":h}}),
            _=>return None,
        };
        if let Some(extra)=stream.get_mut("xhttpSettings").and_then(|v|v.get_mut("extra")).and_then(Value::as_object_mut){extra.remove("downloadSettings");}
        if stream["xhttpSettings"]["extra"].as_object().is_some_and(|m|m.is_empty()){stream["xhttpSettings"].as_object_mut()?.remove("extra");}
        if matches!(&self.transport, Transport::Xhttp{extra,..} if extra.contains_key("downloadSettings")) && matches!(self.security,Security::None){return None;}
        match &self.security {
            Security::None => stream["security"]=json!("none"),
            Security::Tls {certificate,key,alpn} => {
                if certificate.is_empty() || key.is_empty() || !certificate.iter().any(|s|s.contains("BEGIN CERTIFICATE"))
                    || !key.iter().any(|s|s.contains("PRIVATE KEY"))
                    || !(alpn.iter().all(|s|matches!(s.as_str(),"h2"|"http/1.1"))
                        || matches!(self.transport, Transport::Xhttp{..}) && alpn.as_slice()==["h3"]) {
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
