use crate::api;
use connect_hub_domain::{XrayNetworkPolicy,XrayRouteRule,XrayRouteAction,XrayRouteKind};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn display(policy:XrayNetworkPolicy)->(String,String){
    let rules=policy.rules.into_iter().map(|r|format!("{} {} {}",match r.action{XrayRouteAction::Direct=>"direct",XrayRouteAction::Reject=>"reject"},match r.kind{XrayRouteKind::Domain=>"domain",XrayRouteKind::Cidr=>"cidr"},r.value)).collect::<Vec<_>>().join("\n");
    let dns=policy.resolvers.into_iter().map(|a|a.to_string()).collect::<Vec<_>>().join("\n");
    (rules,dns)
}
fn parse(rules:&str,dns:&str)->Result<XrayNetworkPolicy,String>{
    let rules=rules.lines().filter(|l|!l.trim().is_empty()).map(|l|{
        let v=l.split_whitespace().collect::<Vec<_>>();
        let [action,kind,value]=v.as_slice() else{return Err("Правило должно содержать действие, тип и адрес.".to_owned())};
        let action=match *action{"direct"=>XrayRouteAction::Direct,"reject"=>XrayRouteAction::Reject,_=>return Err("Действие: direct или reject.".into())};
        let kind=match *kind{"domain"=>XrayRouteKind::Domain,"cidr"=>XrayRouteKind::Cidr,_=>return Err("Тип: domain или cidr.".into())};
        Ok(XrayRouteRule{action,kind,value:(*value).into()})
    }).collect::<Result<Vec<_>,String>>()?;
    let resolvers=dns.lines().filter(|l|!l.trim().is_empty()).map(|l|l.trim().parse().map_err(|_|"DNS: укажите IP:порт (для IPv6 — [IP]:порт).".to_owned())).collect::<Result<Vec<_>,String>>()?;
    Ok(XrayNetworkPolicy{rules,resolvers})
}
#[component]
pub(crate) fn NetworkPolicy()->impl IntoView{
    let rules=RwSignal::new(String::new());
    let dns=RwSignal::new(String::new());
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
            <form on:submit=save>
                <fieldset disabled=move||busy.get()||!loaded.get()>
                    <label>"Правила: действие (direct/reject), тип (domain/cidr), адрес"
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
