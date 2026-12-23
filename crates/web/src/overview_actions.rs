//! Overview-only entry points for actual panel operations. No settings routes modified.
use crate::{api,icons::Icon};
use connect_hub_domain::{RuntimeStatus,RuntimeAction,RuntimePhase,UpdateCenterState,DashboardLogs,HostMetrics};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;
use std::time::Duration;
#[derive(Clone,Copy,PartialEq,Eq)]
enum Dialog{Updates,Stop,Logs,Config,Backup,History,Metrics}
#[component]
pub(crate) fn OverviewBar(command:RwSignal<Option<&'static str>>)->impl IntoView {
    let status=RwSignal::new(None::<RuntimeStatus>);let busy=RwSignal::new(false);let error=RwSignal::new(String::new());let more=RwSignal::new(false);let dialog=RwSignal::new(None::<Dialog>);let count=RwSignal::new(0usize);
    let refresh=move||spawn_local(async move{let _=status.try_set(api::get("/runtime/xray").await.ok());if let Ok(v)=api::get::<UpdateCenterState>("/maintenance/update-center").await{let n=usize::from(v.release.state=="available")+v.geo_files.iter().filter(|r|r.state=="missing").count()+usize::from(v.apt.as_ref().is_some_and(|p|!p.upgrades.is_empty()));let _=count.try_set(n);}});
    refresh();if let Ok(h)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(30)){on_cleanup(move||h.clear());}
    let act=move|action:RuntimeAction|{if busy.get_untracked(){return;}busy.set(true);error.set(String::new());spawn_local(async move{match api::post::<RuntimeStatus,_>("/runtime/xray",&action).await{Ok(v)=>{let _=status.try_set(Some(v));let _=dialog.try_set(None);},Err(e)=>{let _=error.try_set(e);}}let _=busy.try_set(false);});};
    let stopped=move||status.get().is_none_or(|v|v.phase!=RuntimePhase::Running);
    let explicitly_stopped=move||status.get().is_some_and(|v|v.phase==RuntimePhase::Stopped);
    let not_configured=move||status.get().is_none_or(|v|v.phase==RuntimePhase::NotConfigured);
    let open=move|d:Dialog|{more.set(false);dialog.set(Some(d));};
    Effect::new(move |_|{if let Some(action)=command.get(){command.set(None);if let Some(d)=match action{"updates"=>Some(Dialog::Updates),"logs"=>Some(Dialog::Logs),"config"=>Some(Dialog::Config),"backup"=>Some(Dialog::Backup),"history"=>Some(Dialog::History),"metrics"=>Some(Dialog::Metrics),_=>None}{open(d);}}});
    use web_sys::wasm_bindgen::JsCast;
    let outside=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::pointerdown,move|e|{
        if more.get_untracked(){
            let inside=e.target().and_then(|t|t.dyn_into::<web_sys::Element>().ok()).is_some_and(|el|el.closest(".ov-more-anchor,.ov-more-menu").ok().flatten().is_some());
            if !inside{more.set(false);}
        }
    });on_cleanup(move||outside.remove());
    let listener=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::keydown,move|e|{if e.key()=="Escape"{if !busy.get_untracked(){dialog.set(None);}more.set(false);}});on_cleanup(move||listener.remove());
    view!{<div class="ov-bar"><div class="ov-bar-actions">
        <button type="button" on:click=move|_|open(Dialog::Updates)><Icon name="arrow-up"/>{move||if count.get()>0{format!("Обновления ({})",count.get())}else{"Обновления".into()}}</button>
        <button type="button" disabled=move||busy.get()||not_configured() on:click=move|_|act(if explicitly_stopped(){RuntimeAction::Start}else{RuntimeAction::Restart})>{move||if explicitly_stopped(){view!{<Icon name="play-circle"/>"Запустить"}.into_any()}else{view!{<Icon name="reload"/>"Перезапуск"}.into_any()}}</button>
        <button type="button" disabled=move||busy.get()||stopped() on:click=move|_|open(Dialog::Stop)><Icon name="poweroff"/>"Остановить"</button>
        <button type="button" on:click=move|_|open(Dialog::Logs)><Icon name="bars"/>"Журнал"</button>
        <button type="button" class="ov-more-anchor" aria-label="Ещё" aria-expanded=move||more.get().to_string() on:click=move|_|more.update(|v|*v=!*v)><Icon name="more"/>"Ещё"</button>
      </div>
      <Show when=move||more.get()><div class="card ov-more-menu" role="menu">
        <small>"Обслуживание"</small><button role="menuitem" on:click=move|_|open(Dialog::Config)><Icon name="control"/>"Конфигурация"</button><button role="menuitem" on:click=move|_|open(Dialog::Backup)><Icon name="cloud-server"/>"Бэкап и восстановление"</button><div class="ov-menu-divider" role="separator"></div><small>"Диагностика"</small><button role="menuitem" on:click=move|_|open(Dialog::History)><Icon name="area-chart"/>"История системы"</button><button role="menuitem" on:click=move|_|open(Dialog::Metrics)><Icon name="arrow-up"/>"Метрики Xray"</button>
      </div></Show>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||dialog.get().map(|d|view!{<div class="overlay ov-modal-overlay" on:click=move|_|{if !busy.get_untracked(){dialog.set(None);}}><section class="card modal ov-modal" data-overview-dialog={match d{Dialog::Updates=>"updates",Dialog::Logs=>"logs",Dialog::Stop=>"stop",Dialog::Config=>"config",Dialog::Backup=>"backup",Dialog::History=>"history",Dialog::Metrics=>"metrics"}} role="dialog" aria-modal="true" aria-label={match d{Dialog::Updates=>"Обновления",Dialog::Stop=>"Остановить Xray",Dialog::Logs=>"Журнал",Dialog::Config=>"Конфигурация",Dialog::Backup=>"Резервные копии",Dialog::History=>"История системы",Dialog::Metrics=>"Метрики Xray"}} on:click=move|e|e.stop_propagation()>
        <div class="section-heading"><h2>{match d{Dialog::Updates=>"Обновления",Dialog::Stop=>"Остановить Xray?",Dialog::Logs=>"Журнал",Dialog::Config=>"Конфигурация",Dialog::Backup=>"Резервные копии",Dialog::History=>"История системы",Dialog::Metrics=>"Метрики Xray"}}</h2><button type="button" aria-label="Закрыть" disabled=move||busy.get() class="ov-modal-close" on:click=move|_|dialog.set(None)><Icon name="close"/></button></div>
        {match d{
            Dialog::Updates=>view!{<div class="ov-update-scroll"><crate::updates::UpdateCenter overview=true/></div>}.into_any(),
            Dialog::Stop=>view!{<p>"Остановка Xray разорвёт активные подключения. Продолжить?"</p><p class="error">{move||error.get()}</p><div class="actions"><button type="button" autofocus disabled=move||busy.get() on:click=move|_|dialog.set(None)>"Отмена"</button><button class="danger" disabled=move||busy.get() on:click=move|_|act(RuntimeAction::Stop)>"Остановить"</button></div>}.into_any(),
            Dialog::Logs=>view!{<Logs/>}.into_any(),
            Dialog::Config=>view!{<Config/>}.into_any(),
            Dialog::Backup=>view!{<crate::settings::BackupCard/>}.into_any(),
            Dialog::History=>view!{<History/>}.into_any(),
            Dialog::Metrics=>view!{<XrayMetrics/>}.into_any(),
        }}
      </section></div>})}
    </div>}
}
#[component]
fn Logs()->impl IntoView{
    let data=RwSignal::new(None::<DashboardLogs>);let rows=RwSignal::new(20usize);let level=RwSignal::new(6u8);let syslog=RwSignal::new(false);let auto=RwSignal::new(false);let busy=RwSignal::new(false);let error=RwSignal::new(String::new());
    let refresh=move||{if busy.try_get_untracked().unwrap_or(true){return;}busy.set(true);spawn_local(async move{match api::get::<Option<DashboardLogs>>("/dashboard/logs").await{Ok(v)=>{let _=data.try_set(v);let _=error.try_set(String::new());},Err(e)=>{let _=error.try_set(e);}}let _=busy.try_set(false);});};
    refresh();if let Ok(h)=leptos::leptos_dom::helpers::set_interval_with_handle(move||{if auto.get_untracked(){refresh()}},Duration::from_secs(5)){on_cleanup(move||h.clear());}
    let lines=Memo::new(move |_|data.get().map(|v|v.lines.into_iter().rev().filter(|l|l.priority<=level.get()&&(syslog.get()||l.source!="systemd")).take(rows.get()).collect::<Vec<_>>()).unwrap_or_default());
    let format=|priority:u8|match priority{0..=3=>"ERROR",4=>"WARNING",5=>"NOTICE",6=>"INFO",_=>"DEBUG"};
    view!{
        <div class="ov-log-toolbar">
            <button type="button" class="ov-log-refresh" aria-label="Обновить журнал" title="Обновить журнал" disabled=move||busy.get() on:click=move|_|refresh()><Icon name="reload"/></button>
            <div class="ov-log-selects"><select aria-label="Строки" prop:value=move||rows.get().to_string() on:change=move|e|{rows.set(event_target_value(&e).parse().unwrap_or(20));refresh();}>{[20,50,100,500,1000].into_iter().map(|v|view!{<option value=v.to_string()>{v}</option>}).collect_view()}</select><select aria-label="Уровень" prop:value=move||level.get().to_string() on:change=move|e|{level.set(event_target_value(&e).parse().unwrap_or(6));refresh();}><option value="7">"Отладка"</option><option value="6">"Информация"</option><option value="5">"Уведомление"</option><option value="4">"Предупреждение"</option><option value="3">"Ошибка"</option></select></div>
            <label class="check" title="Включить события systemd службы панели"><input type="checkbox" prop:checked=move||syslog.get() on:change=move|e|{syslog.set(event_target_checked(&e));refresh();}/>"SysLog"</label>
            <label class="check"><input type="checkbox" prop:checked=move||auto.get() on:change=move|e|{auto.set(event_target_checked(&e));if event_target_checked(&e){refresh();}}/>"Автообновление"</label>
            {move||{let text=lines.get().into_iter().map(|l|format!("{} {} - {}: {}",crate::host_metrics::display_time(l.at),format(l.priority),if l.source.is_empty(){"RE"}else{&l.source},l.message)).collect::<Vec<_>>().join("\n");let encoded=web_sys::js_sys::encode_uri_component(&text).as_string().unwrap_or_default();view!{<a class="ov-log-download" aria-label="Скачать журнал" title="Скачать журнал" download="connect-hub.log" href=format!("data:text/plain;charset=utf-8,{encoded}")><Icon name="download"/></a>}}}
        </div><p class="error">{move||error.get()}</p>
        <div class="ov-log-lines" role="log">
          {move||{let records=lines.get();if records.is_empty(){return view!{<p class="ov-log-empty">{if data.get().is_none(){"Журнал пока недоступен. Обновите после запуска службы."}else{"Нет записей выбранного уровня."}}</p>}.into_any();}
            records.into_iter().map(|l|view!{<div class="ov-log-line"><time>{crate::host_metrics::display_time(l.at)}</time>" "<strong data-priority=l.priority>{format(l.priority)}</strong>" - "<b>{if l.source.is_empty(){"Connect Hub RE".into()}else{l.source}}</b>": "<span>{l.message}</span></div>}).collect_view().into_any()}}
        </div>
    }
}
#[component]
fn Config()->impl IntoView{
    let data=RwSignal::new(None::<serde_json::Value>);let error=RwSignal::new(String::new());spawn_local(async move{match api::get("/dashboard/xray/config").await{Ok(v)=>{let _=data.try_set(Some(v));},Err(e)=>{let _=error.try_set(e);}}});
    view!{<p class="muted">"Конфигурация Xray из текущих настроек. Содержит приватные данные; не передавайте третьим лицам."</p><p class="error">{move||error.get()}</p><pre class="ov-config-preview">{move||data.get().and_then(|v|serde_json::to_string_pretty(&v).ok()).unwrap_or_default()}</pre>}
}
type Series=Vec<(i64,f64)>;
#[derive(Clone,Copy,PartialEq,Eq)]
enum HistoryKind{Cpu,Memory,Bandwidth,Packets,Connections,Io,Disk,Online,Load}
impl HistoryKind{
    const ALL:[Self;9]=[Self::Cpu,Self::Memory,Self::Bandwidth,Self::Packets,Self::Connections,Self::Io,Self::Disk,Self::Online,Self::Load];
    fn name(self)->&'static str{match self{Self::Cpu=>"ЦП",Self::Memory=>"Память",Self::Bandwidth=>"Трафик",Self::Packets=>"Пакеты",Self::Connections=>"Соединения",Self::Io=>"Дисковый ввод/вывод",Self::Disk=>"Диск",Self::Online=>"В сети",Self::Load=>"Нагрузка"}}
    fn icon(self)->&'static str{match self{Self::Cpu=>"dashboard",Self::Memory=>"database",Self::Bandwidth=>"global",Self::Packets=>"api",Self::Connections=>"deployment-unit",Self::Io=>"hdd",Self::Disk=>"pie-chart",Self::Online=>"team",Self::Load=>"line-chart"}}
    fn labels(self)->Vec<&'static str>{match self{Self::Memory=>vec!["Память","Подкачка"],Self::Bandwidth|Self::Packets=>vec!["Загрузка","Скачивание"],Self::Connections=>vec!["TCP","UDP"],Self::Io=>vec!["Чтение","Запись"],Self::Load=>vec!["1m","5m","15m"],_=>vec![self.name()]}}
    fn percentage(self)->bool{matches!(self,Self::Cpu|Self::Memory|Self::Disk)}
    fn format(self,v:f64)->String{if self.percentage(){format!("{v:.1}%")}else if matches!(self,Self::Bandwidth|Self::Io){crate::host_metrics::format_speed(v)}else if self==Self::Packets{format!("{v:.0}/s")}else{format!("{v:.2}")}}
    fn series(self,data:&[HostMetrics])->Vec<Series>{
        fn perc(v:Option<(u64,u64)>)->Option<f64>{v.filter(|(t,a)|*t>0&&a<=t).map(|(t,a)|(t-a) as f64/t as f64*100.0)}
        let values=|get:fn(&HostMetrics)->Option<f64>|data.iter().filter_map(|s|get(s).map(|v|(s.sampled_at,v))).collect::<Series>();
        let rate=|get:fn(&HostMetrics)->Option<u64>|data.windows(2).filter_map(|w|{let elapsed=w[1].sampled_at.checked_sub(w[0].sampled_at)?;if !(1..=90).contains(&elapsed){return None;}Some((w[1].sampled_at,get(&w[1])?.checked_sub(get(&w[0])?)? as f64/elapsed as f64))}).collect::<Series>();
        match self{
        Self::Cpu=>vec![values(|s|s.cpu_busy_tenths.map(|n|n as f64/10.0))],
        Self::Memory=>vec![values(|s|perc(s.memory.map(|m|(m.total_bytes,m.available_bytes)))),values(|s|perc(s.swap.map(|m|(m.total_bytes,m.available_bytes))))],
        Self::Bandwidth=>vec![rate(|s|s.network_tx_bytes),rate(|s|s.network_rx_bytes)],Self::Packets=>vec![rate(|s|s.network_tx_packets),rate(|s|s.network_rx_packets)],
        Self::Connections=>vec![values(|s|s.tcp_connections.map(|n|n as f64)),values(|s|s.udp_connections.map(|n|n as f64))],Self::Io=>vec![rate(|s|s.disk_read_bytes),rate(|s|s.disk_write_bytes)],Self::Disk=>vec![values(|s|{if let Some((m,used))=s.root_filesystem.zip(s.root_filesystem_used_bytes){let usable=used.checked_add(m.available_bytes)?;if usable>0{return Some(100.0*used as f64/usable as f64);}}perc(s.root_filesystem.map(|m|(m.total_bytes,m.available_bytes)))})],Self::Online=>vec![values(|s|s.online_keys.map(|n|n as f64))],
        Self::Load=>vec![values(|s|s.load_average.map(|v|v[0] as f64/100.0)),values(|s|s.load_average.map(|v|v[1] as f64/100.0)),values(|s|s.load_average.map(|v|v[2] as f64/100.0))],
        }
    }
}
#[component]
fn History()->impl IntoView{
    let data=RwSignal::new(Vec::<HostMetrics>::new());let range=RwSignal::new(2u32);let busy=RwSignal::new(false);let error=RwSignal::new(String::new());let tab=RwSignal::new(HistoryKind::Cpu);
    let refresh=move||{if busy.try_get_untracked().unwrap_or(true){return;}let minutes=range.get_untracked();busy.set(true);spawn_local(async move{match api::get::<Vec<HostMetrics>>(&format!("/dashboard/host/history?minutes={minutes}")).await{Ok(v)=>{let _=data.try_set(v);let _=error.try_set(String::new());},Err(e)=>{let _=error.try_set(e);}}let _=busy.try_set(false);});};
    Effect::new(move |_|{let _=range.get();refresh();});if let Ok(h)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(10)){on_cleanup(move||h.clear());}
    view!{<div class="ov-log-controls"><label>"Период"<select prop:value=move||range.get().to_string() on:change=move|e|range.set(event_target_value(&e).parse().unwrap_or(2))>{[(2,"2m"),(60,"1h"),(180,"3h"),(360,"6h"),(720,"12h"),(1440,"24h"),(2880,"2d"),(10080,"7d")].into_iter().map(|(v,label)|view!{<option value=v.to_string()>{label}</option>}).collect_view()}</select></label></div><div class="ov-history-tabs" role="tablist">{HistoryKind::ALL.into_iter().map(|k|view!{<button role="tab" class:active=move||tab.get()==k aria-selected=move||(tab.get()==k).to_string() aria-label=k.name() on:click=move|_|tab.set(k)><Icon name=k.icon()/><span>{k.name()}</span></button>}).collect_view()}</div><p class="error">{move||error.get()}</p><div class="ov-history-plot"><h3>{move||tab.get().name()}</h3>{move||{let k=tab.get();let series=k.series(&data.get());let labels=k.labels();view!{<HistoryGraph series labels max=if k.percentage(){Some(100.)}else{None} formatter=Callback::new(move|v:f64|k.format(v))/>}}}</div>}
}
#[component]
fn HistoryGraph(series:Vec<Series>,labels:Vec<&'static str>,max:Option<f64>,formatter:Callback<f64,String>)->impl IntoView{
    let active=RwSignal::new(None::<f64>);let series=StoredValue::new(series);let labels=StoredValue::new(labels);
    view!{<div class="ov-history-graph resource-chart">{move||{let points=series.get_value();let names=labels.get_value();let first=points.iter().filter_map(|p|p.first().map(|v|v.0)).min().unwrap_or_default();let last=points.iter().filter_map(|p|p.last().map(|v|v.0)).max().unwrap_or(first);let maximum=max.unwrap_or_else(||points.iter().flatten().map(|p|p.1).fold(1.,f64::max)*1.05);let x=|t:i64|if last>first{60.+(t-first) as f64/(last-first) as f64*760.}else{820.};let y=|v:f64|230.-v/maximum*210.;let picked=active.get().and_then(|offset|points.iter().flatten().min_by(|a,b|(x(a.0)-offset).abs().total_cmp(&(x(b.0)-offset).abs())).map(|v|v.0));let colors=["var(--fg)","#ffa940","#a0d911"];
        view!{<svg viewBox="0 0 840 260" width="100%" height="260" role="img" aria-label="История показателей" on:pointermove=move|e:leptos::ev::PointerEvent|{let el=event_target::<web_sys::Element>(&e);let width=el.client_width().max(1);active.set(Some(e.offset_x() as f64*840./width as f64));} on:pointerleave=move|_|active.set(None)>
            {(0..=4).map(|i|{let value=maximum*f64::from(i)/4.;view!{<text x="54" y=y(value).to_string() text-anchor="end" dominant-baseline="middle">{formatter.run(value)}</text><line x1="60" x2="820" y1=y(value).to_string() y2=y(value).to_string() class="history-grid"/>}}).collect_view()}
            {(first<last).then(||[first,first+(last-first)/4,first+(last-first)/2,first+(last-first)*3/4,last].into_iter().map(|t|view!{<text x=x(t).to_string() y="250" text-anchor="middle">{crate::host_metrics::display_time(t)}</text>}).collect_view())}
            {points.iter().enumerate().map(|(i,p)|{let mut path=String::new();let mut prev=None;for &(t,v) in p{use std::fmt::Write;let cmd=if prev.is_some_and(|p:i64|t-p<=90){'L'}else{'M'};let _=write!(path,"{cmd}{:.2} {:.2} ",x(t),y(v));prev=Some(t);}view!{<path d=path fill="none" stroke=colors[i%3] stroke-width="2.2"/>}}).collect_view()}
        </svg><div class="ov-history-legend">{names.into_iter().enumerate().map(|(i,n)|view!{<span style:color=colors[i%3]>{n}</span>}).collect_view()}</div>
        {picked.map(|t|view!{<output class="resource-chart-tooltip">{crate::host_metrics::display_time(t)}" · "{points.iter().filter_map(|s|s.iter().find(|p|p.0==t).map(|p|formatter.run(p.1))).collect::<Vec<_>>().join(" / ")}</output>})}
        {points.iter().all(Vec::is_empty).then(||view!{<p class="muted">"Нет измерений за период."</p>})}}
    }}</div>}
}

#[component]
fn XrayMetrics()->impl IntoView{
    use connect_hub_domain::DashboardXrayMetrics;
    let data=RwSignal::new(Vec::<DashboardXrayMetrics>::new());let tab=RwSignal::new(0usize);let status=RwSignal::new(String::new());let busy=RwSignal::new(false);let range=RwSignal::new(2u32);
    let refresh=move||{if busy.try_get_untracked().unwrap_or(true){return;}let minutes=range.get_untracked();busy.set(true);spawn_local(async move{
        let mut samples=match api::get::<Vec<DashboardXrayMetrics>>(&format!("/dashboard/xray/history?minutes={minutes}")).await{Ok(v)=>v,Err(e)=>{let _=status.try_set(e);let _=busy.try_set(false);return;}};
        match api::get::<Option<DashboardXrayMetrics>>("/dashboard/xray/metrics").await{Ok(Some(v))=>{if samples.last().is_none_or(|p|p.sampled_at<v.sampled_at){samples.push(v);}let _=status.try_set(String::new());},Ok(None)=>{let _=status.try_set("Xray не запущен или статистика не настроена.".into());},Err(e)=>{let _=status.try_set(e);}}let _=data.try_set(samples);let _=busy.try_set(false);});};
    Effect::new(move |_|{let _=range.get();refresh();});if let Ok(h)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(10)){on_cleanup(move||h.clear());}
    let names=["Heap","Sys","Объекты","GC","Пауза GC","Observatory"];let icons=["database","cloud-server","block","delete","pause-circle","eye"];
    view!{<div class="ov-log-controls"><label>"Период"<select prop:value=move||range.get().to_string() on:change=move|e|range.set(event_target_value(&e).parse().unwrap_or(2))>{[(2,"2m"),(60,"1h"),(180,"3h"),(360,"6h"),(720,"12h"),(1440,"24h"),(2880,"2d"),(10080,"7d")].into_iter().map(|(v,label)|view!{<option value=v.to_string()>{label}</option>}).collect_view()}</select></label></div><div class="ov-history-tabs" role="tablist">{names.into_iter().enumerate().map(|(i,n)|view!{<button role="tab" class:active=move||tab.get()==i aria-label=n on:click=move|_|tab.set(i)><Icon name=icons[i]/><span>{n}</span></button>}).collect_view()}</div><p class="muted">{move||status.get()}</p><div class="ov-history-plot">{move||{let i=tab.get();let values:Series=data.get().iter().filter_map(|m|{let v=match i{0=>m.alloc,1=>m.sys,2=>m.live_objects,3=>m.num_gc,4=>m.pause_total_ns,_=>return None};Some((m.sampled_at,v as f64))}).collect();view!{<HistoryGraph series=vec![values] labels=vec![names[i]] max=None formatter=Callback::new(move|v:f64|if i<2{crate::host_metrics::format_speed(v).trim_end_matches("/s").to_owned()}else if i==4{format!("{:.2} ms",v/1e6)}else{format!("{v:.0}")})/>}}}</div><crate::xray_usage::XrayUsageCard/>}
}
