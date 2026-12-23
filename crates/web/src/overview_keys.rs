use crate::{api,settings::SettingsSection};
use connect_hub_domain::{Dashboard,Connection,Protocol,RuntimeStatus,RuntimePhase,SudokuStats,MtprotoUserStats,TuicUserStats,Hy2UserStats,AwgPeerStats,XrayUsage,ServerSecurityStatus};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;
use std::{collections::BTreeMap,time::Duration};

#[derive(Clone)]
struct KeyRow {name:String, protocol:String, down:Option<f64>, up:Option<f64>}
#[derive(Clone,Default)]
struct Activity {rows:Vec<KeyRow>, incomplete:bool, warming:bool}
#[derive(Clone,Default)]
struct Counter{at:i64,up:Option<u64>,down:Option<u64>}
fn rate(current:Option<u64>,old:Option<u64>,elapsed:i64)->Option<f64>{
    if !(1..=30).contains(&elapsed){return None}Some(current?.checked_sub(old?)? as f64/elapsed as f64)
}
fn speed(value:Option<f64>)->String{
    let Some(value)=value else{return "—".into()};
    if value>=1024.0*1024.0{format!("{:.2} MB/s",value/(1024.0*1024.0))}
    else if value>=1024.0{format!("{:.2} KB/s",value/1024.0)}
    else{format!("{value:.0} B/s")}
}
struct Reading{key:String,name:String,protocol:String,up:Option<u64>,down:Option<u64>,active:Option<bool>}
fn add_counter(result:&mut Activity,previous:&BTreeMap<String,Counter>,next:&mut BTreeMap<String,Counter>,at:i64,reading:Reading){
    let old=previous.get(&reading.key);
    let elapsed=old.map(|v|at-v.at).unwrap_or_default();
    let up=old.and_then(|v|rate(reading.up,v.up,elapsed));
    let down=old.and_then(|v|rate(reading.down,v.down,elapsed));
    let traffic=up.is_some_and(|v|v>0.0)||down.is_some_and(|v|v>0.0);
    if reading.active==Some(true)||(reading.active.is_none()&&traffic){
        result.rows.push(KeyRow{name:reading.name,protocol:reading.protocol,down,up});
    }
    if reading.active.is_none()&&old.is_none(){result.warming=true;}
    next.insert(reading.key,Counter{at,up:reading.up,down:reading.down});
}
async fn running(path:&str)->Result<bool,String>{
    api::get::<RuntimeStatus>(path).await.map(|status|status.phase==RuntimePhase::Running)
}
#[component]
pub(crate) fn ActiveKeys(page:RwSignal<&'static str>)->impl IntoView{
    let data=RwSignal::new(None::<Activity>);
    let counters=RwSignal::new(BTreeMap::<String,Counter>::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.try_get_untracked().unwrap_or(true){return}
        busy.set(true);
        let previous=counters.get_untracked();
        spawn_local(async move{
            let mut result=Activity::default();
            let mut next=BTreeMap::new();
            let at=(web_sys::js_sys::Date::now()/1000.0) as i64;
            let dashboard=api::get::<Dashboard>("/dashboard").await;
            if matches!(dashboard,Ok(ref d) if d.clients==0){
                let _=counters.try_set(next);let _=data.try_set(Some(result));let _=busy.try_set(false);return
            }
            let connections=match api::get::<Vec<Connection>>("/connections").await{
                Ok(v)=>v,Err(_)=>{result.incomplete=true;let _=data.try_set(Some(result));let _=busy.try_set(false);return}
            };
            let configured=|protocol:Protocol|connections.iter().any(|r|r.config.protocol==protocol);
            if [Protocol::Shadowsocks,Protocol::Socks,Protocol::Http].into_iter().any(configured){result.incomplete=true;}
            if [Protocol::Vless,Protocol::Vmess,Protocol::Trojan].into_iter().any(configured){
                match api::get::<Option<XrayUsage>>("/runtime/xray/usage").await{
                    Ok(Some(v))=>{let online=api::get::<Option<Vec<String>>>("/dashboard/xray/online").await.ok().flatten();if online.is_none(){result.incomplete=true;}for row in v.clients{
                        add_counter(&mut result,&previous,&mut next,v.sampled_at,Reading{key:format!("xray:{}:{}",v.generation,row.client_id),name:row.client_name,protocol:format!("{} · {}",row.connection_name,connections.iter().find(|c|c.id==row.connection_id).map(|c|format!("{:?}",c.config.protocol).to_uppercase()).unwrap_or_else(||"Xray".into())),up:row.uplink_bytes,down:row.downlink_bytes,active:online.as_ref().map(|ids|ids.contains(&row.client_id))});
                    }},
                    Ok(None)=>{},Err(_)=>result.incomplete=true,
                }
            }
            if configured(Protocol::Sudoku){
                match running("/runtime/sudoku").await{
                    Ok(true)=>match api::get::<SudokuStats>("/runtime/sudoku/users").await{
                        Ok(v)=>for row in v.users.into_iter().filter(|r|r.conns>0){result.rows.push(KeyRow{name:row.display_name.unwrap_or(row.name),protocol:"Sudoku".into(),up:Some(row.up as f64),down:Some(row.down as f64)})},
                        Err(_)=>result.incomplete=true
                    },Ok(false)=>{},Err(_)=>result.incomplete=true
                }
            }
            if configured(Protocol::Mtproto){
                match running("/runtime/mtproto").await{
                    Ok(true)=>match api::get::<Vec<MtprotoUserStats>>("/runtime/mtproto/users").await{
                        Ok(v)=>for row in v.into_iter().filter(|r|r.current_connections>0){result.rows.push(KeyRow{name:row.display_name.unwrap_or(row.client_id),protocol:"MTProto".into(),up:None,down:None})},
                        Err(_)=>result.incomplete=true
                    },Ok(false)=>{},Err(_)=>result.incomplete=true
                }
            }
            if configured(Protocol::Tuic){
                match running("/runtime/tuic").await{
                    Ok(true)=>match api::get::<Vec<TuicUserStats>>("/runtime/tuic/users").await{
                        Ok(v)=>for row in v{add_counter(&mut result,&previous,&mut next,at,Reading{key:format!("tuic:{}",row.client_id),name:row.display_name,protocol:"TUIC".into(),up:Some(row.upload_bytes),down:Some(row.download_bytes),active:Some(row.active_connections>0)});},
                        Err(_)=>result.incomplete=true
                    },Ok(false)=>{},Err(_)=>result.incomplete=true
                }
            }
            if configured(Protocol::Hysteria2){
                match running("/runtime/hy2").await{
                    Ok(true)=>match api::get::<Vec<Hy2UserStats>>("/runtime/hy2/users").await{
                        Ok(v)=>for row in v{add_counter(&mut result,&previous,&mut next,at,Reading{key:format!("hy2:{}",row.client_id),name:row.display_name,protocol:"Hysteria2".into(),up:Some(row.upload_bytes),down:Some(row.download_bytes),active:Some(row.active_flows>0)});},
                        Err(_)=>result.incomplete=true
                    },Ok(false)=>{},Err(_)=>result.incomplete=true
                }
            }
            for (proto,path,label) in [(Protocol::Wireguard,"/runtime/wg","WireGuard"),(Protocol::Amneziawg,"/runtime/awg","AmneziaWG")]{
                if !configured(proto){continue}
                match running(path).await{
                    Ok(true)=>match api::get::<Vec<AwgPeerStats>>(&format!("{path}/peers")).await{
                        Ok(v)=>for row in v{add_counter(&mut result,&previous,&mut next,at,Reading{key:format!("{label}:{}",row.client_id),name:row.display_name,protocol:label.into(),up:Some(row.upload_bytes),down:Some(row.download_bytes),active:None});},
                        Err(_)=>result.incomplete=true
                    },Ok(false)=>{},Err(_)=>result.incomplete=true
                }
            }
            result.rows.sort_by(|a,b|a.name.cmp(&b.name));
            let _=counters.try_set(next);let _=data.try_set(Some(result));let _=busy.try_set(false);
        });
    };
    refresh();
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(5)){on_cleanup(move||handle.clear());}
    view!{<section class="card ov-active-keys">
        <div class="ov-keys-head"><h2 title="Активные соединения по наблюдению ядра или трафик за последний интервал">"Активные ключи" {move||data.get().map(|d|view!{<span class="ov-keys-count">{if d.incomplete||d.warming{format!("{}+",d.rows.len())}else{d.rows.len().to_string()}}</span>})}</h2><button class="dashed" on:click=move|_|page.set("keys")>"Все ключи"</button></div>
        <Show when=move||data.get().is_some_and(|d|!d.rows.is_empty())><div class="ov-keys-scroll" role="region" tabindex="0" aria-label="Активные ключи"><table class="ov-keys-table">
            <thead><tr><th>"Клиенты"</th><th>"Скачивание"</th><th>"Загрузка"</th></tr></thead>
            <tbody>{move||data.get().map(|d|d.rows.into_iter().map(|row|view!{
                <tr><th scope="row"><div class="ov-key-name">{row.name}</div><span class="ov-key-online">"В сети"</span><div class="ov-key-inbounds">{row.protocol}</div></th><td>{speed(row.down)}</td><td>{speed(row.up)}</td></tr>
            }).collect_view())}</tbody>
        </table></div></Show>
        {move||match data.get(){
            None=>view!{<p class="muted">"Получаем данные…"</p>}.into_any(),
            Some(d)=>view!{ {d.rows.is_empty().then(||view!{<p class="muted">{if d.incomplete||d.warming{"Данные ещё не подтверждены"}else{"Нет данных."}}</p>})}
                {d.incomplete.then(||view!{<p class="muted">"Не все источники статистики доступны."</p>})}
                {d.warming.then(||view!{<p class="muted">"Ожидаем следующий замер трафика."</p>})}
            }.into_any(),
        }}
    </section>}
}
fn date_label(at:i64)->String{let date=web_sys::js_sys::Date::new_0();date.set_time(at as f64*1000.0);format!("{} {} {} г., {:02}:{:02}",date.get_date(),["янв.","февр.","мар.","апр.","мая","июн.","июл.","авг.","сент.","окт.","нояб.","дек."][date.get_month().min(11) as usize],date.get_full_year(),date.get_hours(),date.get_minutes())}
fn time_label(at:i64)->String{let date=web_sys::js_sys::Date::new_0();date.set_time(at as f64*1000.0);format!("{:02}:{:02}",date.get_hours(),date.get_minutes())}
#[component]
pub(crate) fn SecuritySummary(page:RwSignal<&'static str>,settings_section:RwSignal<Option<SettingsSection>>)->impl IntoView{
    let data=RwSignal::new(None::<ServerSecurityStatus>);let failed=RwSignal::new(false);
    let refresh=move||spawn_local(async move{match api::get::<ServerSecurityStatus>("/security/status").await{Ok(v)=>{let _=data.try_set(Some(v));let _=failed.try_set(false);},Err(_)=>{let _=data.try_set(None);let _=failed.try_set(true);}}});
    refresh();if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(60)){on_cleanup(move||handle.clear());}
    view!{<section class="card ov-security"><button type="button" class="ov-security-link" on:click=move|_|{settings_section.set(Some(SettingsSection::Security));page.set("settings")}>
      <div class="ov-keys-head"><h2><crate::icons::Icon name="safety"/>"Безопасность"</h2>{move||{let state=data.get().and_then(|v|v.guard.map(|g|g.state)).unwrap_or_else(||"unknown".into());let text=match state.as_str(){"active"=>"Активен","jail_inactive"=>"SSH jail выключен","inactive"=>"Не запущен","not_installed"=>"Не установлен",_=>"Неизвестно"};view!{<span class="ov-security-badge" data-state=state><i></i>"Fail2ban · "{text}</span>}}}</div>
      {move||{let d=data.get();let at=d.as_ref().and_then(|v|v.checked_at);let stale=d.as_ref().is_some_and(|v|v.state!="measured");let ssh=d.and_then(|v|v.ssh);let day=ssh.as_ref().map(|s|s.day.failures);let prev=ssh.as_ref().and_then(|s|s.previous_day_failures);let count=ssh.as_ref().and_then(|s|s.banned_day).map(|v|v.to_string()).unwrap_or_else(||"—".into());let change=day.zip(prev).filter(|(_,p)|*p>0).map(|(d,p)|100.0*(d as f64-p as f64)/p as f64);let latest=ssh.as_ref().and_then(|s|s.last_failure).map(date_label).unwrap_or_else(||"—".into());let chart=ssh.as_ref().map(|s|s.day_chart.clone()).unwrap_or_default();let max=chart.iter().copied().max().unwrap_or(1).max(1);let at=at.unwrap_or_default();let partial=ssh.as_ref().is_some_and(|s|s.truncated);
        view!{<div class="ov-security-metrics"><div><div class="ssh-caption">"Неудачные входы по SSH · 24 ч"</div><strong>{day.map(|d|d.to_string()).unwrap_or_else(||"—".into())}</strong>{change.map(|c|view!{<span class="ov-security-change" data-trend={if c>0.0{"up"}else{"down"}}>{format!("{c:+.1} %").replace('.',",")}</span>})}</div><div><div class="ssh-caption">"Заблокировано IP · 24 ч"</div><strong>{count}</strong></div></div><div><div class="ssh-caption">"Последняя неудачная попытка"</div><span>{latest}</span></div>
          {if chart.len()==24{view!{<div class="ssh-chart"><div class="ssh-chart-bars">{chart.into_iter().enumerate().map(|(i,c)|view!{<span class="ssh-chart-slot" title=format!("{} · {}",date_label(at-(24-i as i64)*3600),c)><span class="ssh-chart-bar" style:height=format!("{}%",100.0*c as f64/max as f64)></span></span>}).collect_view()}</div><div class="ssh-chart-axis">{[24,18,12,6].into_iter().map(|n|view!{<span>{time_label(at-n*3600)}</span>}).collect_view()}</div></div>}.into_any()}else{view!{<p class="ssh-caption">{if partial{"История ограничена"}else{"Нет данных журнала"}}</p>}.into_any()}}
          {(stale||failed.get()).then(||view!{<span class="ssh-caption">"Данные мониторинга недоступны"</span>})}}
      }}
    </button></section>}
}
