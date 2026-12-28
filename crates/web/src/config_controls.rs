// Typed native controls for settings already accepted by the Rust adapters.
// The advanced JSON editor shares the same value and is retained for fields
// not exposed here. Never infer defaults that the server does not implement.
use connect_hub_domain::Protocol;
use leptos::prelude::*;
use serde_json::{Value,json};

fn value(raw:RwSignal<String>,path:&str)->Option<Value>{
    let doc:Value=serde_json::from_str(&raw.get()).ok()?;
    doc.pointer(path).cloned()
}
fn update(raw:RwSignal<String>,path:&str,v:Option<Value>){
    let Ok(mut root)=serde_json::from_str::<Value>(&raw.get_untracked())else{return};
    if !root.is_object(){return}
    let mut keys=path.trim_start_matches('/').split('/').peekable();
    let mut current=&mut root;
    while let Some(key)=keys.next(){
        if keys.peek().is_none(){
            if let Some(obj)=current.as_object_mut(){if let Some(v)=v{obj.insert(key.into(),v);}else{obj.remove(key);}}
            break;
        }
        let Some(obj)=current.as_object_mut()else{return};
        current=obj.entry(key).or_insert_with(||json!({}));
        if !current.is_object(){return}
    }
    if let Ok(rendered)=serde_json::to_string_pretty(&root){raw.set(rendered);}
}
fn display(raw:RwSignal<String>,path:&str,default:&str)->String{
    value(raw,path).map(|v|match v{Value::String(s)=>s,Value::Null=>String::new(),x=>x.to_string()}).unwrap_or_else(||default.into())
}
#[component]
fn Text(raw:RwSignal<String>,path:&'static str,label:&'static str,#[prop(default="")] default:&'static str,#[prop(default=false)] secret:bool)->impl IntoView{
    view!{<label>{label}<input type=if secret{"password"}else{"text"} autocomplete=if secret{"off"}else{"on"} placeholder=default prop:value=move||display(raw,path,default)
        on:input=move|e|{let v=event_target_value(&e);update(raw,path,(!v.is_empty()).then_some(json!(v)));}/></label>}
}
#[component]
fn Number(raw:RwSignal<String>,path:&'static str,label:&'static str,#[prop(default="")] default:&'static str)->impl IntoView{
    view!{<label>{label}<input type="number" min="0" step="1" placeholder=default prop:value=move||display(raw,path,default) on:change=move|e|{let v=event_target_value(&e);if v.is_empty(){update(raw,path,None)}else if let Ok(n)=v.parse::<u64>(){update(raw,path,Some(json!(n)));}}/></label>}
}
#[component]
fn Toggle(raw:RwSignal<String>,path:&'static str,label:&'static str,default:bool)->impl IntoView{
    view!{<label class="check"><input type="checkbox" prop:checked=move||value(raw,path).and_then(|v|v.as_bool()).unwrap_or(default)
       on:change=move|e|update(raw,path,Some(json!(event_target_checked(&e))))/>{label}</label>}
}
#[component]
fn Choice(raw:RwSignal<String>,path:&'static str,label:&'static str,default:&'static str,options:&'static [&'static str])->impl IntoView{
    view!{<label>{label}<select aria-label=label prop:value=move||display(raw,path,default) on:change=move|e|update(raw,path,Some(json!(event_target_value(&e))))>
       {options.iter().map(|option|view!{<option value=*option>{*option}</option>}).collect_view()}</select></label>}
}
#[component]
fn List(raw:RwSignal<String>,path:&'static str,label:&'static str,#[prop(default=false)]lines:bool)->impl IntoView{
    let read=move||value(raw,path).and_then(|v|v.as_array().cloned()).map(|v|v.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(if lines{"\n"}else{", "})).unwrap_or_default();
    let write=move|s:String|{
        let values=if lines{s.lines().map(str::trim).filter(|s|!s.is_empty()).collect::<Vec<_>>()}else{s.split(',').map(str::trim).filter(|s|!s.is_empty()).collect::<Vec<_>>()};
        update(raw,path,Some(json!(values)));
    };
    view!{<label>{label}{if lines{view!{<textarea rows="4" prop:value=read on:change=move|e|write(event_target_value(&e))></textarea>}.into_any()}else{
        view!{<input prop:value=read on:change=move|e|write(event_target_value(&e)) placeholder="Через запятую"/>}.into_any()
    }}</label>}
}
#[component]
fn XrayControls(raw:RwSignal<String>,method:bool,#[prop(default=false)]primary_only:bool)->impl IntoView{
    let transport=Memo::new(move|_|display(raw,"/transport/network","raw"));
    let security=Memo::new(move|_|display(raw,"/security/type","none"));
    view!{
        <div class="config-group"><h3>"Транспорт"</h3>
            <label>"Протокол транспорта"<select aria-label="Протокол транспорта" prop:value=move||display(raw,"/transport/network","raw") on:change=move|e|{
                let selected=event_target_value(&e);
                let transport=match selected.as_str(){
                    "websocket"=>json!({"network":"websocket","path":"/","host":""}),
                    "grpc"=>json!({"network":"grpc","service_name":"","multi_mode":false}),
                    "xhttp"=>json!({"network":"xhttp","path":"/","host":"","mode":"auto"}),
                    "httpupgrade"=>json!({"network":"httpupgrade","path":"/","host":""}),
                    _=>json!({"network":"raw"}),
                };update(raw,"/transport",Some(transport));
            }><option value="raw" disabled=primary_only>"TCP / RAW"</option><option value="websocket" disabled=primary_only>"WebSocket"</option><option value="grpc" disabled=primary_only>"gRPC"</option><option value="xhttp">"XHTTP"</option><option value="httpupgrade" disabled=primary_only>"HTTPUpgrade"</option></select></label>
            {move||match transport.get().as_str(){
                "websocket"|"httpupgrade"=>view!{<Text raw path="/transport/path" label="Путь"/><Text raw path="/transport/host" label="Host"/>}.into_any(),
                "grpc"=>view!{<Text raw path="/transport/service_name" label="Service name"/><Toggle raw path="/transport/multi_mode" label="Multi mode" default=false/>}.into_any(),
                "xhttp"=>view!{
                    <Text raw path="/transport/path" label="Путь"/><Text raw path="/transport/host" label="Host"/><Choice raw path="/transport/mode" label="Режим" default="auto" options=&["auto","packet-up","stream-up","stream-one"]/>
                    <details class="advanced-config"><summary>{crate::locale::tr("Расширенные параметры XHTTP","Advanced XHTTP parameters")}</summary>
                    <Text raw path="/transport/extra/xPaddingBytes" label="xPaddingBytes (bytes / range)"/>
                    <Toggle raw path="/transport/extra/xPaddingObfsMode" label="xPaddingObfsMode" default=false/>
                    <Choice raw path="/transport/extra/xPaddingPlacement" label="xPaddingPlacement" default="queryInHeader" options=&["queryInHeader","cookie","header","query"]/>
                    <Choice raw path="/transport/extra/xPaddingMethod" label="xPaddingMethod" default="repeat-x" options=&["repeat-x","tokenish"]/>
                    <Text raw path="/transport/extra/scMaxEachPostBytes" label="scMaxEachPostBytes"/>
                    <Text raw path="/transport/extra/scMinPostsIntervalMs" label="scMinPostsIntervalMs"/>
                    <Number raw path="/transport/extra/scMaxBufferedPosts" label="scMaxBufferedPosts"/>
                    <Text raw path="/transport/extra/scStreamUpServerSecs" label="scStreamUpServerSecs"/>
                    <Text raw path="/transport/extra/xmux/maxConnections" label="XMUX maxConnections"/>
                    <Text raw path="/transport/extra/xmux/maxConcurrency" label="XMUX maxConcurrency"/>
                    <Text raw path="/transport/extra/xmux/hMaxRequestTimes" label="XMUX hMaxRequestTimes"/>
                    <Text raw path="/transport/extra/xmux/hMaxReusableSecs" label="XMUX hMaxReusableSecs"/>
                    <Text raw path="/transport/extra/xmux/cMaxReuseTimes" label="XMUX cMaxReuseTimes"/>
                    <Text raw path="/transport/extra/xPaddingKey" label="xPaddingKey"/>
                    <Text raw path="/transport/extra/xPaddingHeader" label="xPaddingHeader"/>
                    <Choice raw path="/transport/extra/sessionIDPlacement" label="sessionIDPlacement" default="path" options=&["path","cookie","header","query"]/>
                    <Text raw path="/transport/extra/sessionIDKey" label="sessionIDKey"/>
                    <Text raw path="/transport/extra/sessionIDLength" label="sessionIDLength"/>
                    <Text raw path="/transport/extra/sessionIDTable" label="sessionIDTable"/>
                    <Choice raw path="/transport/extra/seqPlacement" label="seqPlacement" default="path" options=&["path","cookie","header","query"]/>
                    <Text raw path="/transport/extra/seqKey" label="seqKey"/>
                    {move||if display(raw,"/transport/mode","auto")=="packet-up"{
                        view!{<Choice raw path="/transport/extra/uplinkHTTPMethod" label="HTTP method" default="POST" options=&["POST","PUT","PATCH","DELETE","OPTIONS","GET","HEAD"]/>
                        <Choice raw path="/transport/extra/uplinkDataPlacement" label="uplinkDataPlacement" default="auto" options=&["auto","body","cookie","header"]/>}.into_any()
                    }else{view!{<Choice raw path="/transport/extra/uplinkHTTPMethod" label="HTTP method" default="POST" options=&["POST","PUT","PATCH","DELETE","OPTIONS"]/>
                        <Choice raw path="/transport/extra/uplinkDataPlacement" label="uplinkDataPlacement" default="auto" options=&["auto","body"]/>}.into_any()}}
                    <Text raw path="/transport/extra/uplinkDataKey" label="uplinkDataKey"/>
                    <Text raw path="/transport/extra/uplinkChunkSize" label="uplinkChunkSize"/>
                    <Toggle raw path="/transport/extra/noGRPCHeader" label="noGRPCHeader" default=false/>
                    <Toggle raw path="/transport/extra/noSSEHeader" label="noSSEHeader" default=false/>
                    <Number raw path="/transport/extra/serverMaxHeaderBytes" label="serverMaxHeaderBytes"/>
                    <details class="advanced-config"><summary>"HTTP/2"</summary>
                    <Number raw path="/transport/extra/h2Params/MaxConcurrentStreams" label="MaxConcurrentStreams"/>
                    <Number raw path="/transport/extra/h2Params/MaxDecoderHeaderTableSize" label="MaxDecoderHeaderTableSize"/>
                    <Number raw path="/transport/extra/h2Params/MaxEncoderHeaderTableSize" label="MaxEncoderHeaderTableSize"/>
                    <Number raw path="/transport/extra/h2Params/MaxReadFrameSize" label="MaxReadFrameSize"/>
                    <Number raw path="/transport/extra/h2Params/MaxReceiveBufferPerConnection" label="MaxReceiveBufferPerConnection"/>
                    <Number raw path="/transport/extra/h2Params/MaxReceiveBufferPerStream" label="MaxReceiveBufferPerStream"/>
                    <Number raw path="/transport/extra/h2Params/SendPingTimeout" label="SendPingTimeout (ns)"/>
                    <Number raw path="/transport/extra/h2Params/PingTimeout" label="PingTimeout (ns)"/>
                    <Number raw path="/transport/extra/h2Params/WriteByteTimeout" label="WriteByteTimeout (ns)"/>
                    </details>
                    <label class="check"><input type="checkbox" prop:checked=move||value(raw,"/transport/extra/downloadSettings").is_some() on:change=move|e|{
                        if event_target_checked(&e){
                            let path=display(raw,"/transport/path","/");
                            update(raw,"/transport/extra/downloadSettings",Some(json!({"address":"","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"","alpn":["h2"]},"xhttpSettings":{"path":path}})));
                        }else{update(raw,"/transport/extra/downloadSettings",None);}
                    }/>{crate::locale::tr("Раздельный нисходящий поток","Separate download endpoint")}</label>
                    {move||value(raw,"/transport/extra/downloadSettings").is_some().then(||view!{
                        <Text raw path="/transport/extra/downloadSettings/address" label="Download address"/>
                        <Number raw path="/transport/extra/downloadSettings/port" label="Download port"/>
                        <Text raw path="/transport/extra/downloadSettings/xhttpSettings/path" label="Download path"/>
                        <Text raw path="/transport/extra/downloadSettings/xhttpSettings/host" label="Download host"/>
                        <label>"Download security"<select prop:value=move||display(raw,"/transport/extra/downloadSettings/security","tls") on:change=move|e|{
                            let sec=event_target_value(&e);
                            let mut d=value(raw,"/transport/extra/downloadSettings").unwrap_or_else(||json!({}));
                            d["security"]=json!(sec);
                            if let Some(obj)=d.as_object_mut(){
                                obj.remove("tlsSettings");obj.remove("realitySettings");
                                if sec=="tls"{obj.insert("tlsSettings".into(),json!({"serverName":"","alpn":["h2"]}));}
                                else{obj.insert("realitySettings".into(),json!({"serverName":"","fingerprint":"chrome","password":"","shortId":""}));}
                            }
                            update(raw,"/transport/extra/downloadSettings",Some(d));
                        }><option value="tls">"TLS"</option><option value="reality">"REALITY"</option></select></label>
                        {move||if display(raw,"/transport/extra/downloadSettings/security","tls")=="tls"{
                            view!{<Text raw path="/transport/extra/downloadSettings/tlsSettings/serverName" label="Download SNI"/><List raw path="/transport/extra/downloadSettings/tlsSettings/alpn" label="Download ALPN"/>}.into_any()
                        }else{view!{<Text raw path="/transport/extra/downloadSettings/realitySettings/serverName" label="Download SNI"/><Choice raw path="/transport/extra/downloadSettings/realitySettings/fingerprint" label="Download fingerprint" default="chrome" options=&["chrome","firefox","safari","ios","android","edge","random","randomized"]/><Text raw path="/transport/extra/downloadSettings/realitySettings/password" label="Download public key"/><Text raw path="/transport/extra/downloadSettings/realitySettings/shortId" label="Download Short ID"/>}.into_any()}}
                    })}

                    </details>
                }.into_any(),
                _=>view!{}.into_any(),
            }}
        </div>
        <div class="config-group"><h3>"Безопасность"</h3>
            <label>"Защита транспорта"<select aria-label="Защита транспорта" prop:value=move||display(raw,"/security/type","none") on:change=move|e|{
                let selected=event_target_value(&e);
                let security=match selected.as_str(){
                    "tls"=>json!({"type":"tls","certificate":[],"key":[],"alpn":[]}),
                    "reality"=>json!({"type":"reality","target":"","server_names":[],"private_key":"","short_ids":[],"max_time_diff":0}),
                    _=>json!({"type":"none"}),
                };update(raw,"/security",Some(security));
            }><option value="none" disabled=primary_only>"Нет"</option><option value="tls">"TLS"</option><option value="reality">"REALITY"</option></select></label>
            {move||match security.get().as_str(){
                "tls"=>view!{<List raw path="/security/certificate" label="Сертификат (PEM)" lines=true/><List raw path="/security/key" label="Закрытый ключ (PEM)" lines=true/><List raw path="/security/alpn" label="ALPN (h3 = XHTTP / UDP, отдельно)"/>}.into_any(),
                "reality"=>view!{<Text raw path="/security/target" label="Target"/><List raw path="/security/server_names" label="SNI / Server names"/><Text raw path="/security/private_key" label="Закрытый ключ" secret=true/><List raw path="/security/short_ids" label="Short ID"/><Number raw path="/security/max_time_diff" label="Макс. разница времени" default="0"/>}.into_any(),
                _=>view!{}.into_any(),
            }}
        </div>
        {move|| (transport.get()=="xhttp").then(||view!{<Toggle raw path="/public_listener" label="Разрешить публичный XHTTP (выберите внешний адрес и свободный порт)" default=false/>})}
        {method.then(||view!{<Text raw path="/method" label="Метод шифрования"/>})}
    }
}

#[component]
pub(crate) fn ConnectionControls(raw:RwSignal<String>,protocol:RwSignal<String>,#[prop(default=false)]primary_only:bool)->impl IntoView{
    let invalid=move||!serde_json::from_str::<Value>(&raw.get()).is_ok_and(|v|v.is_object());
    view!{<Show when=invalid><p class="error" role="status">"Исправьте дополнительную конфигурацию JSON, чтобы продолжить редактирование полей."</p></Show><fieldset class="config-controls" disabled=invalid>
        {move||match protocol.get().as_str(){
            "vless"|"vmess"|"trojan"|"socks"|"http"=>view!{<XrayControls raw method=false primary_only/>}.into_any(),
            "shadowsocks"=>view!{<XrayControls raw method=true/>}.into_any(),
            "sudoku"=>view!{<div class="config-group"><h3>"Sudoku"</h3>
                <Text raw path="/master_public_key" label="Публичный мастер-ключ"/>
                <Choice raw path="/aead" label="Шифрование" default="chacha20-poly1305" options=&["chacha20-poly1305","aes-128-gcm"]/>
                <Choice raw path="/ascii" label="ASCII" default="prefer_entropy" options=&["prefer_entropy","prefer_ascii","up_ascii_down_entropy","up_entropy_down_ascii"]/>
                <div class="fields"><Number raw path="/padding_min" label="Padding min" default="5"/><Number raw path="/padding_max" label="Padding max" default="15"/></div>
                <Choice raw path="/multiplex" label="Multiplex" default="off" options=&["off","auto","on"]/>
                <Choice raw path="/client_multiplex" label="Client Multiplex (empty = inherit)" default="" options=&["","off","auto","on"]/>
                <Toggle raw path="/enable_pure_downlink" label="Чистый нисходящий поток" default=true/>
                <Text raw path="/custom_table" label="Custom table"/><List raw path="/custom_tables" label="Custom tables"/>
                <Choice raw path="/httpmask/mode" label="HTTPMask" default="auto" options=&["off","auto","stream","poll","ws","legacy"]/>
                <Choice raw path="/httpmask/client_mode" label="Client HTTPMask (empty = inherit)" default="" options=&["","off","auto","stream","poll","ws","legacy"]/>
                <Text raw path="/httpmask/path_root" label="Path root"/><Text raw path="/httpmask/client_host" label="Host"/>
                <Toggle raw path="/httpmask/client_tls" label="HTTPMask TLS" default=false/>
                <Text raw path="/fallback_address" label="Fallback адрес"/>
            </div>}.into_any(),
            "mtproto"=>view!{<div class="config-group"><h3>"MTProto"</h3>
                {move||if value(raw,"/web").is_some(){view!{
                    <Text raw path="/web/host" label="WEB HTTPS hostname"/>
                    <Text raw path="/web/public_addr" label="Публичный IP:443"/>
                    <Text raw path="/web/base_path" label="WEB base path"/>
                    <Text raw path="/web/decoy" label="Локальный HTTP decoy IP:порт"/>
                    <Choice raw path="/web/carrier" label="WEB carrier" default="https" options=&["https","https-lanes","websocket","websocket-lanes"]/>
                    <p class="muted">"WEB: требуется настроенный TLS-прокси на 443, который передаёт весь указанный путь локальному Telemt."</p>
                }.into_any()}else{view!{
                    <Text raw path="/fake_tls_domain" label="FakeTLS SNI"/>
                    <Toggle raw path="/public_listener" label="Разрешить публичный FakeTLS (выберите внешний адрес и свободный порт)" default=false/>
                    <Text raw path="/mask_target" label="Mask target"/>
                    <Number raw path="/mask_proxy_protocol" label="PROXY protocol" default="0"/>
                }.into_any()}}
                <Toggle raw path="/prefer_ipv6" label="Предпочитать IPv6" default=false/>
                <Text raw path="/socks5_upstream" label="SOCKS5 upstream"/>
            </div>}.into_any(),
            "hysteria2"=>view!{<div class="config-group"><h3>"Hysteria2"</h3><Text raw path="/sni" label="SNI"/><Toggle raw path="/udp_enabled" label="UDP" default=true/><Number raw path="/max_connections" label="Максимум соединений" default="64"/></div>}.into_any(),
            "tuic"=>view!{<div class="config-group"><h3>"TUIC"</h3><Text raw path="/sni" label="SNI"/>
                <Choice raw path="/congestion_control" label="Управление перегрузкой" default="bbr" options=&["bbr","cubic","newreno"]/>
                <List raw path="/alpn" label="ALPN"/>
                <Choice raw path="/udp_relay_mode" label="UDP relay" default="native" options=&["native","quic"]/>
                <Number raw path="/max_idle_time" label="Idle timeout" default="30"/>
                <Number raw path="/authentication_timeout" label="Authentication timeout" default="3"/>
                <Number raw path="/max_udp_relay_packet_size" label="Размер UDP пакета" default="1500"/>
                <Number raw path="/max_connections_per_user" label="Соединений на клиента" default="64"/>
            </div>}.into_any(),
            "wireguard"|"amneziawg"=>view!{<div class="config-group"><h3>"WireGuard / AmneziaWG"</h3><Text raw path="/server_private_key" label="Приватный ключ сервера" secret=true/><Text raw path="/subnet" label="Подсеть"/><Number raw path="/mtu" label="MTU" default="1280"/><List raw path="/dns" label="DNS"/></div>}.into_any(),
            "dokodemo-door"=>view!{<div class="config-group"><h3>"Переадресация"</h3><Text raw path="/address" label="Адрес назначения"/><Number raw path="/port" label="Порт назначения"/><Choice raw path="/network" label="Сеть" default="tcp" options=&["tcp","udp","tcp,udp"]/><Number raw path="/max_flows" label="Максимум потоков" default="16"/></div>}.into_any(),
            _=>view!{}.into_any()
        }}
    </fieldset>}
}
#[component]
pub(crate) fn CredentialControls(raw:RwSignal<String>,protocol:Option<Protocol>)->impl IntoView{
    let invalid=move||!serde_json::from_str::<Value>(&raw.get()).is_ok_and(|v|v.is_object());
    view!{<Show when=invalid><p class="error" role="status">"Исправьте дополнительные учётные данные JSON."</p></Show><fieldset class="config-group" disabled=invalid><h3>"Учётные данные"</h3>
        {match protocol{
            Some(Protocol::Vless)=>view!{<Text raw path="/id" label="UUID"/><Text raw path="/flow" label="Flow"/>}.into_any(),
            Some(Protocol::Vmess)=>view!{<Text raw path="/id" label="UUID"/>}.into_any(),
            Some(Protocol::Trojan|Protocol::Shadowsocks)=>view!{<Text raw path="/password" label="Пароль" secret=true/>}.into_any(),
            Some(Protocol::Socks|Protocol::Http)=>view!{<Text raw path="/username" label="Имя пользователя"/><Text raw path="/password" label="Пароль" secret=true/>}.into_any(),
            Some(Protocol::Sudoku)=>view!{<Text raw path="/key" label="Ключ устройства" secret=true/>}.into_any(),
            Some(Protocol::Mtproto)=>view!{<Text raw path="/secret" label="Секрет" secret=true/><Number raw path="/max_unique_ips" label="Макс. уникальных IP" default=""/><Number raw path="/max_tcp_conns" label="Макс. TCP-подключений" default=""/>}.into_any(),
            Some(Protocol::Tuic)=>view!{<Text raw path="/uuid" label="UUID"/><Text raw path="/password" label="Пароль" secret=true/>}.into_any(),
            Some(Protocol::Hysteria2)=>view!{<Text raw path="/auth" label="Токен аутентификации" secret=true/>}.into_any(),
            Some(Protocol::Wireguard|Protocol::Amneziawg)=>view!{<Text raw path="/address" label="IPv4 адрес"/><Text raw path="/public_key" label="Публичный ключ"/><Text raw path="/private_key" label="Приватный ключ (необязательно для WireGuard)" secret=true/><Text raw path="/preshared_key" label="Предварительный ключ" secret=true/><Text raw path="/keepalive" label="Persistent keepalive"/>}.into_any(),
            _=>view!{}.into_any(),
        }}
    </fieldset>}
}
