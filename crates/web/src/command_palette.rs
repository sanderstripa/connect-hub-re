//! Original command palette interaction using only available native RE routes and records.
use crate::{api,icons::Icon,settings::{self,SettingsSection}};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;
use serde::Deserialize;
use web_sys::wasm_bindgen::JsCast;
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum Destination { Page(&'static str), Settings(SettingsSection), Overview(&'static str), Connection(String,Option<String>) }
#[derive(Clone,PartialEq,Eq)]
struct Item { group:&'static str,title:String,detail:String,keywords:String,icon:&'static str,target:Destination }
impl Item {
    fn new(group:&'static str,title:&str,detail:&str,keywords:&str,icon:&'static str,target:Destination)->Self{
        Self{group,title:title.into(),detail:detail.into(),keywords:keywords.into(),icon,target}
    }
    fn matches(&self,q:&str)->bool{let hay=format!("{} {} {}",self.title,self.detail,self.keywords).to_lowercase();q.to_lowercase().split_whitespace().all(|word|hay.contains(word))}
}
#[derive(Clone,Deserialize)]
struct SearchConnection {id:String,name:String,protocol:String,port:u16}
#[derive(Deserialize)]
struct SearchClient {id:String,name:String}
fn static_items(query:&str)->Vec<Item>{
    use Destination::*;
    let nav=crate::locale::tr("НАВИГАЦИЯ","NAVIGATION");let actions=crate::locale::tr("ДЕЙСТВИЯ","ACTIONS");let settings_group=crate::locale::tr("НАСТРОЙКИ","SETTINGS");
    let mut list=vec![
        Item::new(nav,"Dashboard","","overview обзор cpu ram память диск трафик","dashboard",Page("dashboard")),
        Item::new(nav,crate::locale::tr("Подключения","Connections"),"","connections inbounds vpn порты протокол","link",Page("connections")),
        Item::new(nav,crate::locale::tr("Все ключи","All keys"),"","clients users ключи клиенты","team",Page("keys")),
        Item::new(nav,crate::locale::tr("Группы и подписки","Groups and subscriptions"),"","groups subscription экспорт ссылки","team",Settings(SettingsSection::Subscriptions)),
        Item::new(nav,crate::locale::tr("Туннели","Tunnels"),"","tunnels forwarding mtls","swap",Settings(SettingsSection::Network)),
        Item::new(nav,crate::locale::tr("Узлы","Nodes"),"","nodes servers cluster","deployment-unit",Settings(SettingsSection::Network)),
        Item::new(nav,crate::locale::tr("Маршрутизация / DNS","Routing / DNS"),"","routing dns geoip geosite","global",Settings(SettingsSection::Network)),
        Item::new(nav,crate::locale::tr("Журналы","Logs"),"","logs syslog журнал лог ошибки","file-text",Overview("logs")),
        Item::new(nav,crate::locale::tr("Обновления","Updates"),"","updates upgrade пакеты версия","arrow-up",Overview("updates")),
        Item::new(actions,crate::locale::tr("Конфигурация Xray","Xray configuration"),"","config xray","control",Overview("config")),
        Item::new(actions,crate::locale::tr("Бэкап и восстановление","Backup and recovery"),"","backup restore архив","cloud-server",Overview("backup")),
        Item::new(actions,crate::locale::tr("История системы","System history"),"","history cpu ram","area-chart",Overview("history")),
        Item::new(actions,crate::locale::tr("Метрики Xray","Xray metrics"),"","metrics","arrow-up",Overview("metrics")),
    ];
    list.retain(|i|i.matches(query));
    list.extend(settings::search_sections(query).into_iter().map(|(section,title,desc)|Item::new(settings_group,title,desc,"","setting",Settings(section))));
    list
}
#[component]
pub(crate) fn CommandPalette(open:RwSignal<bool>,select:Callback<Destination>)->impl IntoView{
    let query=RwSignal::new(String::new());let active=RwSignal::new(0usize);
    let records=RwSignal::new(Vec::<Item>::new());let loading=RwSignal::new(false);
    let generation=RwSignal::new(0u64);
    let input=NodeRef::<leptos::html::Input>::new();
    let matches=Memo::new(move |_|{
        let q=query.get();let mut result=records.get().into_iter().filter(|v|v.matches(&q)).collect::<Vec<_>>();
        result.extend(static_items(&q));result
    });
    let close=move||{open.set(false);if let Ok(Some(el))=leptos::leptos_dom::helpers::document().query_selector("button[data-panel-search=true]"){if let Ok(el)=el.dyn_into::<web_sys::HtmlElement>(){let _=el.focus();}}};
    let choose=move|i:usize|{if let Some(row)=matches.get_untracked().get(i){select.run(row.target.clone());close();}};
    Effect::new(move |_|{if open.get(){query.set(String::new());active.set(0);}else{generation.update(|v|*v+=1);records.set(Vec::new());loading.set(false);}});
    Effect::new(move |_|{if input.get().is_some()&&open.get(){if let Some(el)=input.get_untracked(){let _=el.focus();}}});
    Effect::new(move |_|{
        let q=query.get();if !open.get(){return;}active.set(0);
        generation.update(|v|*v+=1);let id=generation.get_untracked();
        records.set(Vec::new());if q.trim().is_empty(){loading.set(false);return;}loading.set(true);
        spawn_local(async move{
            let mut rows=Vec::new();
            if let Ok(connections)=api::get::<Vec<SearchConnection>>("/connections").await{
                for c in connections.into_iter().take(100){
                    if generation.try_get_untracked()!=Some(id){return;}
                    let row=Item::new(crate::locale::tr("ПОДКЛЮЧЕНИЯ","CONNECTIONS"),&c.name,&format!("{} · {}",c.protocol,c.port),"","link",Destination::Connection(c.id.clone(),None));
                    if row.matches(&q){rows.push(row);}
                    if let Ok(clients)=api::get::<Vec<SearchClient>>(&format!("/connections/{}/clients",c.id)).await{
                        for client in clients.into_iter().filter(|v|v.name.to_lowercase().contains(&q.trim().to_lowercase())).take(8){
                            rows.push(Item::new(crate::locale::tr("КЛИЕНТЫ","CLIENTS"),&client.name,&c.name,&c.protocol,"team",Destination::Connection(c.id.clone(),Some(client.id))));
                        }
                    }
                    if rows.len()>=16{break;}
                }
            }
            if generation.try_get_untracked()==Some(id){rows.truncate(16);let _=records.try_set(rows);let _=loading.try_set(false);}
        });
    });
    let keys=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::keydown,move|e|{
        if (e.ctrl_key()||e.meta_key())&&e.code()=="KeyK"{e.prevent_default();if open.get_untracked(){close();}else{open.set(true);}return;}
        if !open.get_untracked(){return;}
        match e.key().as_str(){
            "Escape"=>{e.prevent_default();close();},
            "ArrowDown"|"ArrowUp"=>{e.prevent_default();let len=matches.get_untracked().len();if len!=0{active.update(|n|*n=if e.key()=="ArrowDown"{(*n+1)%len}else{(*n+len-1)%len});let id=format!("cp-item-{}",active.get_untracked());if let Some(el)=leptos::leptos_dom::helpers::document().get_element_by_id(&id){el.scroll_into_view_with_bool(false);}}},
            "Enter"=>{e.prevent_default();choose(active.get_untracked());},
            _=>{}
        }
    });on_cleanup(move||keys.remove());
    view!{<Show when=move||open.get()><div class="cp-backdrop" on:click=move|_|close()><section class="cp-modal" role="dialog" aria-modal="true" aria-label=crate::locale::tr("Поиск по панели","Panel search") on:click=move|e|e.stop_propagation()>
        <div class="cp-header"><Icon name="search"/><input node_ref=input type="search" role="combobox" aria-expanded="true" aria-controls="cp-results" aria-activedescendant=move||format!("cp-item-{}",active.get()) aria-label=crate::locale::tr("Найти раздел","Find a section") placeholder=crate::locale::tr("Введите команду или найдите клиентов, инбаунды, страницы…","Enter a command or find clients, inbounds and pages…") prop:value=move||query.get() on:input=move|e|query.set(event_target_value(&e))/></div>
        <div class="cp-body" id="cp-results" role="listbox">
            {move||{let items=matches.get();let mut group="";if items.is_empty(){return view!{<p class="cp-empty">{if loading.get(){crate::locale::tr("Поиск…","Searching…")}else{crate::locale::tr("Ничего не найдено","No results")}}</p>}.into_any();}
                items.into_iter().enumerate().map(|(i,row)|{let heading=if group!=row.group{group=row.group;Some(view!{<div class="cp-group">{group}</div>})}else{None};view!{ {heading}<button type="button" id=format!("cp-item-{i}") role="option" aria-selected=move||(active.get()==i).to_string() class:active=move||active.get()==i class="cp-item" on:mouseenter=move|_|active.set(i) on:click=move|_|choose(i)><Icon name=row.icon/><span><strong>{row.title}</strong>{(!row.detail.is_empty()).then(||view!{<small>{row.detail}</small>})}</span></button>}}).collect_view().into_any()}}
        </div><div class="cp-footer"><span><kbd>"↑"</kbd><kbd>"↓"</kbd>{crate::locale::tr(" Перейти　"," Navigate　")}<kbd>"↵"</kbd>{crate::locale::tr(" Выбрать　"," Select　")}<kbd>"Esc"</kbd>{crate::locale::tr(" Закрыть"," Close")}</span><span>{crate::locale::tr("Connect. Hub · Командная строка","Connect. Hub · Command palette")}</span></div>
    </section></div></Show>}
}
