use crate::api;
use connect_hub_domain::{XrayNetworkPolicy,XrayRouteRule,XrayRouteAction,XrayRouteKind, GeoDataAsset};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn display(policy:XrayNetworkPolicy)->(String,String){
    let rules=policy.rules.into_iter().map(|r|format!("{} {} {}",match r.action{XrayRouteAction::Direct=>"direct",XrayRouteAction::Reject=>"reject",XrayRouteAction::Peer=>"peer"},match r.kind{XrayRouteKind::Domain=>"domain",XrayRouteKind::Cidr=>"cidr",XrayRouteKind::GeoIp=>"geo-ip",XrayRouteKind::GeoSite=>"geo-site"},r.value)).collect::<Vec<_>>().join("\n");
    let dns=policy.resolvers.into_iter().map(|a|a.to_string()).collect::<Vec<_>>().join("\n");
    (rules,dns)
}
fn parse(rules:&str,dns:&str)->Result<XrayNetworkPolicy,String>{
    let rules=rules.lines().filter(|l|!l.trim().is_empty()).map(|l|{
        let v=l.split_whitespace().collect::<Vec<_>>();
        let [action,kind,value]=v.as_slice() else{return Err("Правило должно содержать действие, тип и адрес.".to_owned())};
        let action=match *action{"direct"=>XrayRouteAction::Direct,"reject"=>XrayRouteAction::Reject,"peer"=>XrayRouteAction::Peer,_=>return Err("Действие: direct, reject или peer.".into())};
        let kind=match *kind{"domain"=>XrayRouteKind::Domain,"cidr"=>XrayRouteKind::Cidr,"geo-ip"=>XrayRouteKind::GeoIp,"geo-site"=>XrayRouteKind::GeoSite,_=>return Err("Тип: domain, cidr, geo-ip или geo-site.".into())};
        Ok(XrayRouteRule{action,kind,value:(*value).into()})
    }).collect::<Result<Vec<_>,String>>()?;
    let resolvers=dns.lines().filter(|l|!l.trim().is_empty()).map(|l|l.trim().parse().map_err(|_|"DNS: укажите IP:порт (для IPv6 — [IP]:порт).".to_owned())).collect::<Result<Vec<_>,String>>()?;
    Ok(XrayNetworkPolicy{rules,resolvers})
}
#[component]
pub(crate) fn NetworkPolicy()->impl IntoView{
    let rules=RwSignal::new(String::new());
    let geodata=RwSignal::new(Vec::<GeoDataAsset>::new());
    let dns=RwSignal::new(String::new());
    let peer=RwSignal::new(None::<std::net::SocketAddr>);
    let busy=RwSignal::new(false);
    let loaded=RwSignal::new(false);
    let message=RwSignal::new(String::new());
    let error=RwSignal::new(String::new());
    let load=move||{
        if busy.get_untracked(){return;}
        busy.set(true);loaded.set(false);message.set(String::new());error.set(String::new());
        spawn_local(async move{
            match api::get::<XrayNetworkPolicy>("/network/xray-policy").await{
                Ok(policy)=>{let(r,d)=display(policy);rules.set(r);dns.set(d);loaded.set(true);},
                Err(e)=>error.set(e),
            }
            match api::get::<Option<std::net::SocketAddr>>("/network/xray-peer").await{
                Ok(addr)=>peer.set(addr),Err(e)=>error.set(e),
            }
            match api::get::<Vec<GeoDataAsset>>("/network/geodata").await {
                Ok(data)=>geodata.set(data),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    load();
    let save=move|ev:leptos::ev::SubmitEvent|{
        ev.prevent_default();
        if busy.get_untracked()||!loaded.get_untracked(){return;}
        message.set(String::new());error.set(String::new());
        let policy=match parse(&rules.get_untracked(),&dns.get_untracked()){Ok(p)=>p,Err(e)=>{error.set(e);return;}};
        busy.set(true);
        spawn_local(async move{
            match api::put::<XrayNetworkPolicy,_>("/network/xray-policy",&policy).await{
                Ok(saved)=>{let(r,d)=display(saved);rules.set(r);dns.set(d);message.set("Сохранено. Правила вступят в силу при следующем запуске Xray.".into());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    };
    view!{
        <section class="card status" aria-labelledby="xray-policy-heading">
            <div class="section-heading">
                <h2 id="xray-policy-heading">"Маршрутизация и DNS Xray"</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|load()>"Загрузить сохранённые правила"</button>
            </div>
            <p class="muted">"Правила применяются по порядку, к клиентским подключениям Xray. Прямой выход сохраняет ограничения сервера. CIDR относится к указанным клиентом IP-адресам, домен — к имени и его поддоменам. Без совпадения используется прямой выход. Остановите Xray перед изменением."</p>
            <h3>"Выход через доверенный узел"</h3>
            <p class="muted">{move||peer.get().map(|a|format!("peer → {a} (локальный TLS-туннель к утверждённому SOCKS-сервису). Если туннель остановлен, трафик не перенаправляется напрямую.")).unwrap_or("Маршрут peer недоступен без локального разрешения администратора.".into())}</p>
            <h3>"GeoData"</h3>
            {move||geodata.get().into_iter().map(|asset|{
                let count=asset.tags.len();
                view!{
                    <details>
                        <summary>{asset.name} " · " {if asset.verified{format!("Проверено, {count} списков")}else{"Не установлено или не проверено".into()}}</summary>
                        {asset.size_bytes.map(|n|view!{<p>{format!("Размер: {n} байт")}</p>})}
                        {asset.sha256.map(|hash|view!{<p class="muted">{format!("SHA-256: {hash}")}</p>})}
                        {asset.verified.then(||view!{<p class="muted">{asset.tags.join(", ")}</p>})}
                    </details>
                }
            }).collect_view()}
            <p class="muted">"Geo-IP классифицирует указанные клиентом IP, Geo-Site — запрошенные домены. Для правил используйте только теги из проверенных файлов, например reject geo-ip PRIVATE."</p>
            <form on:submit=save>
                <fieldset disabled=move||busy.get()||!loaded.get()>
                    <label>"Правила: действие (direct/reject/peer), тип (domain/cidr/geo-ip/geo-site), адрес"
                        <textarea name="xray-route-rules" rows="6" placeholder="reject domain example.com&#10;reject cidr 192.0.2.0/24" maxlength="32768"
                            prop:value=move||rules.get() on:input=move|ev|rules.set(event_target_value(&ev))></textarea>
                    </label>
                    <label>"DNS по TCP (IP:порт, до 4 адресов)"
                        <textarea name="xray-dns-servers" rows="3" placeholder="192.0.2.53:53" maxlength="256" prop:value=move||dns.get() on:input=move|ev|dns.set(event_target_value(&ev))></textarea>
                    </label>
                    <p class="muted">"Пустой список сохраняет системное разрешение имён. Указанные DNS используются Xray для разрешения имён напрямую, без изменения DNS операционной системы. TCP не шифрует запросы."</p>
                    <button class="primary" type="submit">"Сохранить политику Xray"</button>
                </fieldset>
            </form>
            <p role="status">{move||message.get()}</p>
            <p class="error" role="alert">{move||error.get()}</p>
        </section>
    }
}
