use crate::api;
use connect_hub_domain::HostMetrics;
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;
use std::time::Duration;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Metric { Cpu, Memory, Swap, Disk }
impl Metric {
    fn key(self)->&'static str { match self { Self::Cpu=>"cpu",Self::Memory=>"memory",Self::Swap=>"swap",Self::Disk=>"disk" } }
    fn label(self)->&'static str { match self { Self::Cpu=>"ЦП",Self::Memory=>"Память",Self::Swap=>"Подкачка",Self::Disk=>"Диск" } }
    fn icon(self)->&'static str { match self {Self::Cpu=>"M4 19a9 9 0 1 1 16 0z M12 12l4-4 M5 12h1 M12 5v1 M18 12h1",Self::Memory=>"M4 3h16v6H4z M4 10h16v6H4z M4 17h16v4H4z M7 6h1 M7 13h1 M7 19h1",Self::Swap=>"M3 8h18 M3 8l5-5 M21 16H3 M21 16l-5 5",Self::Disk=>"M4 3h16v6H4z M4 10h16v6H4z M4 17h16v4H4z M7 6h1 M7 13h1 M7 19h1"} }
    fn capacity(self,s:&HostMetrics)->Option<(u64,u64)> {
        match self {
            Self::Memory=>s.memory.map(|m|(m.total_bytes,m.available_bytes)),
            Self::Swap=>s.swap.map(|m|(m.total_bytes,m.available_bytes)),
            Self::Disk=>s.root_filesystem.map(|m|(m.total_bytes,m.available_bytes)),
            _=>None,
        }.filter(|(total,available)|available<=total)
    }
    fn value(self,s:&HostMetrics)->Option<f64> {
        if self==Self::Cpu { return s.cpu_busy_tenths.map(|n|f64::from(n)/10.0).or_else(||s.cpu_busy_percent.map(f64::from)).filter(|v|*v<=100.0); }
        let (total,available)=self.capacity(s)?;
        if total==0 { return (self==Self::Swap).then_some(0.0); }
        Some((total-available) as f64 * 100.0 / total as f64)
    }
    fn detail(self,s:&HostMetrics)->String {
        if self==Self::Cpu {
            return match (s.logical_cpus,s.physical_cores,s.cpu_mhz) {
                (Some(n),Some(cores),Some(mhz))=>format!("{cores} Core / {n}T · {:.2} GHz",mhz as f64/1000.0),
                (Some(n),Some(cores),None)=>format!("{cores} Core / {n}T"),
                (Some(n),None,Some(mhz))=>format!("{n}T · {:.2} GHz",mhz as f64/1000.0),
                (Some(n),None,None)=>format!("{n}T"),
                _=>"—".into()
            }
        }
        let Some((total,available))=self.capacity(s) else {return "—".into()};
        if self==Self::Swap && total==0 {return "Не настроена".into()}
        format!("{} / {}",bytes(total-available),bytes(total))
    }
}
fn bytes(value:u64)->String {
    if value>=1<<30 {format!("{:.2} GB",value as f64/(1<<30) as f64)}
    else if value>=1<<20 {format!("{:.2} MB",value as f64/(1<<20) as f64)}
    else if value>=1<<10 {format!("{:.2} KB",value as f64/(1<<10) as f64)}
    else {format!("{value} B")}
}
fn time_label(at:i64)->String {
    let date=web_sys::js_sys::Date::new_0();
    date.set_time(at as f64*1000.0);
    format!("{:02}:{:02}",date.get_hours(),date.get_minutes())
}

#[derive(Default)]
struct Chart { path:String, area:String, last:Option<(f64,f64)>, average:Option<f64>, peak:Option<f64> }
fn plot(samples:&[HostMetrics],metric:Metric,minutes:u32,at:i64)->Chart {
    use std::fmt::Write;
    let cutoff=at.saturating_sub(i64::from(minutes)*60);
    let mut res=Chart::default();
    let mut sum=0.0;
    let mut count=0usize;
    let mut previous:Option<(i64,f64)>=None;
    let mut start=None;
    // Each observed point has a real timestamp. Break the line across missing data.
    for s in samples.iter().filter(|s|s.sampled_at>=cutoff&&s.sampled_at<=at) {
        let Some(v)=metric.value(s) else {
            if let (Some(first),Some((_,x)))=(start.take(),previous.take()) {
                let _=write!(res.area,"L{x:.2} 70 L{first:.2} 70 Z ");
            }
            continue;
        };
        let x=28.0+146.0*(s.sampled_at-cutoff) as f64/(f64::from(minutes)*60.0);
        let y=70.0-v*0.60;
        let contiguous=previous.is_some_and(|(t,_)|s.sampled_at>t&&s.sampled_at-t<=12);
        if !contiguous {
            if let (Some(first),Some((_,lastx)))=(start.take(),previous.take()) {
                let _=write!(res.area,"L{lastx:.2} 70 L{first:.2} 70 Z ");
            }
            start=Some(x);
        }
        let command=if contiguous {'L'}else{'M'};
        let _=write!(res.path,"{command}{x:.2} {y:.2} ");
        let _=write!(res.area,"{command}{x:.2} {y:.2} ");
        previous=Some((s.sampled_at,x));res.last=Some((x,y));
        sum+=v;count+=1;res.peak=Some(res.peak.map_or(v,|p|p.max(v)));
    }
    if let (Some(first),Some((_,x)))=(start,previous) {
        let _=write!(res.area,"L{x:.2} 70 L{first:.2} 70 Z ");
    }
    if count>0 {res.average=Some(sum/count as f64);}
    res
}

#[component]
fn RangeSelect(range:RwSignal<u32>)->impl IntoView {
    view!{<select class="ov-range" aria-label="Интервал графика" prop:value=move||range.get().to_string()
        on:change=move|e|{if let Ok(v)=event_target_value(&e).parse::<u32>(){if [2,5,30,60,360,720].contains(&v){range.set(v)}}}>
        <option value="2">"2m"</option><option value="5">"5m"</option><option value="30">"30m"</option>
        <option value="60">"1h"</option><option value="360">"6h"</option><option value="720">"12h"</option>
    </select>}
}

#[component]
fn VitalTile(metric:Metric,metrics:RwSignal<Option<HostMetrics>>,history:RwSignal<Vec<HostMetrics>>,range:RwSignal<u32>)->impl IntoView {
    let kind=metric.key();
    let label=metric.label();
    view!{
        <article class="card ov-tile" data-widget=kind aria-label=label>
            <div class="ov-tile-head"><svg class="ov-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=metric.icon()/></svg><span>{label}</span></div>
            <RangeSelect range/>
            <div class="ov-tile-value">
                <span data-host-metric=kind>{move||metrics.get().and_then(|s|metric.value(&s)).map(|v|format!("{v:.1}")).unwrap_or_else(||"—".into())}</span>
                {move||metrics.get().and_then(|s|metric.value(&s)).map(|_|view!{<small>"%"</small>})}
            </div>
            <div class="ov-tile-detail">{move||metrics.get().map(|s|metric.detail(&s)).unwrap_or_else(||"—".into())}</div>
            {if metric==Metric::Cpu{Some(view!{
                <div class="ov-load">
                    <div class="ov-load-head"><i></i><span>"Средняя нагрузка"</span><span title="Среднее число процессов в очереди за 1, 5 и 15 минут" aria-label="Сведения о нагрузке">"ⓘ"</span></div>
                    <div class="ov-load-values">
                        {["1 мин","5 мин","15 мин"].into_iter().enumerate().map(|(i,label)|view!{
                            <dl><dt>{label}</dt><dd>{move||metrics.get().and_then(|s|s.load_average).map(|v|format!("{:.2}",v[i] as f64/100.0)).unwrap_or_else(||"—".into())}</dd></dl>
                        }).collect_view()}
                    </div>
                </div>
            })}else{None}}
            {move||{
                let samples=history.get();
                let at=metrics.get().map(|s|s.sampled_at).or_else(||samples.last().map(|s|s.sampled_at)).unwrap_or_default();
                let minutes=range.get();
                let chart=plot(&samples,metric,minutes,at);
                let formatted=|v:Option<f64>|v.map(|v|format!("{v:.0}%")).unwrap_or_else(||"—".into());
                let gradient=format!("resource-fill-{kind}");
                view!{
                    <div class="ov-tile-foot"><span>"Среднее " {formatted(chart.average)}</span><span>"Пик " {formatted(chart.peak)}</span></div>
                    <div class="ov-tile-chart">
                        <svg viewBox="0 0 180 89" role="img" aria-label=label data-host-history=kind>
                            <defs><linearGradient id=gradient.clone() x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="currentColor" stop-opacity=".2"/><stop offset="100%" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>
                            {[100,75,50,25,0].into_iter().enumerate().map(|(i,v)|{
                                let y=10+i*15;view!{<text x="24" y=(y+3).to_string() text-anchor="end">{format!("{v}%")}</text><path class="history-grid" d=format!("M28 {y} H174")/>}
                            }).collect_view()}
                            <path fill=format!("url(#{gradient})") d=chart.area/>
                            <path class="history-values" d=chart.path/>
                            {chart.last.map(|(x,y)|view!{<circle cx=x.to_string() cy=y.to_string() r="2.8" fill="currentColor"/>})}
                            {if at>0 {Some(view!{<text x="28" y="85">{time_label(at-i64::from(minutes)*60)}</text><text x="174" y="85" text-anchor="end">{time_label(at)}</text>})}else{None}}
                        </svg>
                    </div>
                }
            }}
        </article>
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Widget { Resource(Metric), Keys, Security, Traffic }
impl Widget {
    const DEFAULT:[Self;7]=[Self::Resource(Metric::Cpu),Self::Resource(Metric::Memory),Self::Resource(Metric::Swap),Self::Resource(Metric::Disk),Self::Keys,Self::Security,Self::Traffic];
    fn key(self)->&'static str { match self{Self::Resource(m)=>m.key(),Self::Keys=>"keys",Self::Security=>"security",Self::Traffic=>"traffic"} }
}
fn saved_value(key:&str)->Option<String>{
    web_sys::window().and_then(|w|w.local_storage().ok().flatten()).and_then(|s|s.get_item(key).ok().flatten())
}
fn stored_order()->Vec<Widget>{
    let Some(raw)=saved_value("connect-hub-dashboard-layout-v1") else{return Widget::DEFAULT.to_vec()};
    let result:Vec<_>=serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default().into_iter()
        .filter_map(|v|Widget::DEFAULT.into_iter().find(|m|m.key()==v)).collect();
    if result.len()==7&&Widget::DEFAULT.iter().all(|m|result.contains(m))&&result.last()==Some(&Widget::Traffic){result}else{Widget::DEFAULT.to_vec()}
}

fn store_order(order:&[Widget],hidden:bool){
    if let Some(s)=web_sys::window().and_then(|w|w.local_storage().ok().flatten()){
        let text=serde_json::to_string(&order.iter().map(|m|m.key()).collect::<Vec<_>>()).unwrap_or_default();
        let _=s.set_item("connect-hub-dashboard-layout-v1",&text);
        let _=s.set_item("connect-hub-dashboard-security-hidden",if hidden{"true"}else{"false"});
    }
}
#[component]
pub(crate) fn HostMetricsCard(page:RwSignal<&'static str>,settings_section:RwSignal<Option<crate::settings::SettingsSection>>)->impl IntoView {
    let metrics=RwSignal::new(None::<HostMetrics>);
    let history=RwSignal::new(Vec::<HostMetrics>::new());
    let range=RwSignal::new(2u32);
    let fetched_range=RwSignal::new(None::<u32>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(false);
    let order=RwSignal::new(stored_order());
    let draft=RwSignal::new(stored_order());
    let editing=RwSignal::new(false);
    let hidden=RwSignal::new(saved_value("connect-hub-dashboard-security-hidden").as_deref()==Some("true"));
    let draft_hidden=RwSignal::new(hidden.get_untracked());
    let refresh=move||{
        if busy.try_get_untracked().unwrap_or(true){return}
        let minutes=range.get_untracked();
        let wanted=if fetched_range.get_untracked()==Some(minutes){2}else{minutes};
        let previous=history.get_untracked();
        busy.set(true);
        spawn_local(async move{
            let past=api::get::<Vec<HostMetrics>>(&format!("/dashboard/host/history?minutes={wanted}")).await;
            match past {
                Ok(samples)=>{
                    if let Some(last)=samples.last() {
                        let cutoff=last.sampled_at.saturating_sub(i64::from(minutes)*60);
                        let mut merged=if wanted==minutes {Vec::new()}else{previous};
                        // Dedup timestamps; replace overlapping samples rather than inventing observations.
                        let first=samples[0].sampled_at;
                        merged.retain(|s|s.sampled_at>=cutoff&&s.sampled_at<first);
                        let _=metrics.try_set(Some(last.clone()));
                        merged.extend(samples);
                        let _=history.try_set(merged);
                        let _=fetched_range.try_set(Some(minutes));
                        let _=error.try_set(false);
                    } else {
                        match api::get::<HostMetrics>("/dashboard/host").await {
                            Ok(s)=>{let _=metrics.try_set(Some(s));let _=error.try_set(false);},
                            Err(_)=>{let _=error.try_set(true);}
                        }
                    }
                }
                Err(_)=>{let _=error.try_set(true);}
            }
            let _=busy.try_set(false);
        });
    };
    Effect::new(move |_|{let _=range.get();refresh();});
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(5)){
        on_cleanup(move||handle.clear());
    }
    let dragging=RwSignal::new(None::<(Widget,i32)>);
    let swap_tile=Callback::new(move|(source,target):(Widget,Widget)|{
        if source==Widget::Traffic||target==Widget::Traffic{return;}
        draft.update(|items|{
            let a=items.iter().position(|m|*m==source);
            let b=items.iter().position(|m|*m==target);
            if let Some((a,b))=a.zip(b){items.swap(a,b);}
        });
    });
    let move_tile=Callback::new(move|(widget,direction):(Widget,i32)|{
        if widget==Widget::Traffic{return;}
        draft.update(|items|{
            let Some(index)=items.iter().position(|m|*m==widget)else{return};
            let next=index as i32+direction;
            if (0..6).contains(&next){items.swap(index,next as usize);}
        });
    });
    view!{
        <section class="overview-vitals" aria-label="Системные ресурсы">
            <div class="ov-layout-toolbar"><hr/>
                {move||if editing.get(){view!{
                    <button type="button" on:click=move|_|{draft.set(Widget::DEFAULT.to_vec());draft_hidden.set(false)}>"Сбросить"</button><button type="button" on:click=move|_|{order.set(draft.get_untracked());hidden.set(draft_hidden.get_untracked());store_order(&order.get_untracked(),hidden.get_untracked());editing.set(false)}>"Сохранить"</button>
                    <button type="button" on:click=move|_|editing.set(false)>"Отмена"</button>
                }.into_any()}else{view!{<button type="button" on:click=move|_|{draft.set(order.get_untracked());draft_hidden.set(hidden.get_untracked());editing.set(true)}><svg class="ov-icon" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.7" aria-hidden="true"><path d="M4 17l-1 4 4-1L20 7l-4-4z M14 5l5 5 M4 22h17"/></svg>"Изменить"</button>}.into_any()}}
            </div>
            <Show when=move||error.get()><p role="status" class="error">"Не удалось обновить показатели." <button type="button" on:click=move|_|refresh()>"Повторить"</button></p></Show>
            <div class="ov-dashboard-grid" data-editing=move||editing.get().to_string()>
                {move||{
                    let edit=editing.get();
                    let hide=if edit{draft_hidden.get()}else{hidden.get()};
                    (if edit{draft.get()}else{order.get()}).into_iter().filter(|w|edit||!hide||*w!=Widget::Security).map(|widget|{
                        view!{<div class="ov-widget" data-slot=widget.key() data-dragging=move||dragging.get().is_some_and(|(w,_)|w==widget).to_string()>
                            {match widget{
                                Widget::Resource(metric)=>view!{<VitalTile metric metrics history range/>}.into_any(),
                                Widget::Keys=>view!{<crate::overview_keys::ActiveKeys page/>}.into_any(),
                                Widget::Security if hide=>view!{<section class="card ov-hidden-widget">"Безопасность скрыта"</section>}.into_any(),
                                Widget::Security=>view!{<crate::overview_keys::SecuritySummary page settings_section/>}.into_any(),
                                Widget::Traffic=>view!{<NetworkSummary history range/>}.into_any(),
                            }}
                            {edit.then(||view!{<div class="ov-widget-controls">
                                {(widget!=Widget::Traffic).then(||view!{
                                    <button type="button" class="ov-drag" aria-label="Переместить карточку" aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown" title="Перетащите карточку или используйте стрелки"
                                        on:pointerdown=move|e:leptos::ev::PointerEvent|{
                                            if !e.is_primary()||e.button()!=0{return;}
                                            let target=event_target::<web_sys::HtmlElement>(&e);
                                            if target.set_pointer_capture(e.pointer_id()).is_ok(){dragging.set(Some((widget,e.pointer_id())));}
                                        }
                                        on:pointerup=move|e:leptos::ev::PointerEvent|{
                                            if dragging.get_untracked()!=Some((widget,e.pointer_id())){return;}
                                            dragging.set(None);
                                            let element=leptos::leptos_dom::helpers::document().element_from_point(e.client_x() as f32,e.client_y() as f32).and_then(|el|el.closest("[data-slot]").ok().flatten());
                                            if let Some(target)=element.and_then(|el|el.get_attribute("data-slot")).and_then(|key|Widget::DEFAULT.into_iter().find(|w|w.key()==key)){swap_tile.run((widget,target));}
                                        }
                                        on:pointercancel=move|_|dragging.set(None)
                                        on:keydown=move|e:leptos::ev::KeyboardEvent|{
                                            let columns=if web_sys::window().and_then(|w|w.inner_width().ok()).and_then(|v|v.as_f64()).unwrap_or_default()>1100.0{4}else{2};
                                            let delta=match e.key().as_str(){"ArrowLeft"=>-1,"ArrowRight"=>1,"ArrowUp"=>-columns,"ArrowDown"=>columns,_=>0};
                                            if delta!=0{e.prevent_default();move_tile.run((widget,delta));}
                                        }
                                    >"⠿"</button>
                                })}
                                {(widget==Widget::Security).then(||view!{<button type="button" on:click=move|_|draft_hidden.update(|v|*v=!*v)>{if hide{"Показать"}else{"Скрыть"}}</button>})}
                            </div>})}
                        </div>}
                    }).collect_view()
                }}
            </div>
            <SystemStrip metrics/>

        </section>
    }
}
fn speed_points(samples:&[HostMetrics],rx:bool)->Vec<(i64,f64)>{
    samples.windows(2).filter_map(|w|{
        let elapsed=w[1].sampled_at.checked_sub(w[0].sampled_at)?;
        if !(1..=12).contains(&elapsed){return None}
        let get=|s:&HostMetrics|if rx{s.network_rx_bytes}else{s.network_tx_bytes};
        Some((w[1].sampled_at,get(&w[1])?.checked_sub(get(&w[0])?)? as f64/elapsed as f64))
    }).collect()
}
#[component]
fn NetworkSummary(history:RwSignal<Vec<HostMetrics>>,range:RwSignal<u32>)->impl IntoView{
    view!{<section class="card ov-network" aria-label="Общая скорость">
        <div class="ov-keys-head"><h2>"Общая скорость"</h2><RangeSelect range/></div>
        {move||{
            let samples=history.get();
            let rx=speed_points(&samples,true);let tx=speed_points(&samples,false);
            let format=|points:&[(i64,f64)]|points.last().map(|(_,v)|format!("{}/s",bytes(*v as u64))).unwrap_or_else(||"—".into());
            let max=rx.iter().chain(tx.iter()).map(|(_,v)|*v).fold(1.0,f64::max);
            let last=samples.last().map(|s|s.sampled_at).unwrap_or_default();
            let span=i64::from(range.get())*60;
            let to_path=|points:&[(i64,f64)]|{
                use std::fmt::Write;
                let mut path=String::new();let mut prev=None;
                for (time,value) in points.iter().filter(|(time,_)|*time>=last-span&&*time<=last){
                    let x=5.0+390.0*(*time-last+span) as f64/span as f64;
                    let y=92.0-82.0*value/max;
                    let cmd=if prev.is_some_and(|p:i64|*time-p<=12){'L'}else{'M'};
                    let _=write!(path,"{cmd}{x:.2} {y:.2} ");prev=Some(*time);
                }path
            };
            view!{<div class="ov-network-values"><div><small>"Скачивание"</small><strong>{format(&rx)}</strong></div><div><small>"Загрузка"</small><strong>{format(&tx)}</strong></div></div>
                <svg class="ov-traffic-chart" viewBox="0 0 400 100" role="img" aria-label="График скорости сети"><path class="history-grid" d="M5 10 H395 M5 31 H395 M5 52 H395 M5 73 H395 M5 94 H395"/><path class="history-values" d=to_path(&rx)/><path class="history-values traffic-up" d=to_path(&tx)/></svg>
                <p class="muted">"Суммарные счётчики сетевых интерфейсов, кроме loopback."</p>}
        }}
    </section>}
}


fn uptime(seconds:Option<u64>)->String{
    let Some(s)=seconds else{return "—".into()};
    if s>=86400{format!("{} д. {} ч.",s/86400,(s/3600)%24)}
    else if s>=3600{format!("{} ч. {} мин.",s/3600,(s/60)%60)}
    else if s>=60{format!("{} мин.",s/60)}
    else{format!("{s} с.")}
}
#[component]
fn SystemStrip(metrics:RwSignal<Option<HostMetrics>>)->impl IntoView{
    use connect_hub_domain::RuntimeStatus;
    let xray=RwSignal::new(None::<RuntimeStatus>);
    let sudoku=RwSignal::new(None::<RuntimeStatus>);
    let ip_visible=RwSignal::new(false);
    let refresh=move||spawn_local(async move{
        let a=api::get::<RuntimeStatus>("/runtime/xray").await.ok();
        let b=api::get::<RuntimeStatus>("/runtime/sudoku").await.ok();
        let _=xray.try_set(a);let _=sudoku.try_set(b);
    });
    refresh();
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(30)){on_cleanup(move||handle.clear());}
    let runtime_uptime=move|engine:RwSignal<Option<RuntimeStatus>>|{
        let now=metrics.get().map(|s|s.sampled_at);
        let seconds=engine.get().and_then(|r|r.started_at).zip(now).and_then(|(start,end)|u64::try_from(end-start).ok());
        uptime(seconds)
    };
    let address=web_sys::window().and_then(|w|w.location().hostname().ok()).unwrap_or_default();
    view!{<section class="card ov-system-strip">
        <div><h3>"Время работы"</h3><div class="ov-strip-values">
            <div><small>"Xray"</small><strong>{move||runtime_uptime(xray)}</strong></div>
            <div><small>"Sudoku"</small><strong>{move||runtime_uptime(sudoku)}</strong></div>
            <div><small>"OS"</small><strong>{move||uptime(metrics.get().and_then(|s|s.uptime_seconds))}</strong></div>
        </div></div>
        <div><h3>"Панель"</h3><div class="ov-strip-values">
            <div><small>"Память"</small><strong>{move||metrics.get().and_then(|s|s.panel_rss_bytes).map(bytes).unwrap_or_else(||"—".into())}</strong></div>
            <div><small>"Потоки"</small><strong>{move||metrics.get().and_then(|s|s.panel_threads).map(|n|n.to_string()).unwrap_or_else(||"—".into())}</strong></div>
        </div></div>
        <div><h3>"Адрес панели"</h3><button type="button" class="dashed" on:click=move|_|ip_visible.update(|v|*v=!*v)>{move||if ip_visible.get(){address.clone()}else{"Показать адрес".into()}}</button></div>
    </section>}
}
