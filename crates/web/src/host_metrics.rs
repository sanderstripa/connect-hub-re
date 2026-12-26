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
    fn icon(self)->&'static str { match self { Self::Cpu=>"dashboard",Self::Memory=>"database",Self::Swap=>"swap",Self::Disk=>"hdd" } }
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
        if self==Self::Disk{if let Some(used)=s.root_filesystem_used_bytes{let usable=used.checked_add(available)?;if usable>0{return Some(100.0*used as f64/usable as f64);}}}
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
        format!("{} / {}",bytes(if self==Self::Disk{s.root_filesystem_used_bytes.unwrap_or(total-available)}else{total-available}),bytes(total))
    }
}
fn bytes(value:u64)->String {
    if value>=1<<30 {format!("{:.2} GB",value as f64/(1<<30) as f64)}
    else if value>=1<<20 {format!("{:.2} MB",value as f64/(1<<20) as f64)}
    else if value>=1<<10 {format!("{:.2} KB",value as f64/(1<<10) as f64)}
    else {format!("{value} B")}
}
pub(crate) fn format_speed(v:f64)->String{format!("{}/s",bytes(v.round() as u64))}
fn time_label(at:i64)->String {
    let date=web_sys::js_sys::Date::new_0();
    date.set_time(at as f64*1000.0);
    format!("{:02}:{:02}",date.get_hours(),date.get_minutes())
}

#[derive(Default,Clone,PartialEq)]
struct Chart { path:String, area:String, points:Vec<(i64,f64,f64,f64)>, average:Option<f64>, peak:Option<f64> }
fn bucket_samples(samples:&[HostMetrics],minutes:u32)->Vec<HostMetrics>{
    let seconds=i64::from(minutes.max(2));let mut result:Vec<HostMetrics>=Vec::new();
    for sample in samples{
        if result.last().is_some_and(|last|last.sampled_at.div_euclid(seconds)==sample.sampled_at.div_euclid(seconds)){result.pop();}
        result.push(sample.clone());
    }
    result
}
fn chart_gap(minutes:u32)->i64{if minutes<=5{12}else{90.max(i64::from(minutes)*2+5)}}
fn plot(samples:&[HostMetrics],metric:Metric,minutes:u32,at:i64,width:f64,height:f64)->Chart {
    use std::fmt::Write;
    let cutoff=at.saturating_sub(i64::from(minutes)*60);
    let sampled=bucket_samples(samples,minutes);
    let actual:Vec<_>=sampled.iter().filter(|s|s.sampled_at>=cutoff&&s.sampled_at<=at).filter_map(|s|metric.value(s).map(|v|(s.sampled_at,v))).collect();
    let mut res=Chart::default();
    let first=actual.first().map(|p|p.0).unwrap_or(at);
    let last=actual.last().map(|p|p.0).unwrap_or(at);
    let bottom=height-20.0; let right=width-8.0;
    let mut sum=0.0;
    let mut prev=None;let mut start=None;
    for (time,v) in actual {
        let x=if last>first {34.0+(time-first) as f64/(last-first) as f64*(right-34.0)}else{right};
        let y=bottom-v/100.0*(bottom-8.0);
        let gap=chart_gap(minutes);
        let contiguous=prev.is_some_and(|(t,_):(i64,f64)|time>t&&time-t<=gap);
        if !contiguous {if let (Some(begin),Some((_,end)))=(start.take(),prev.take()){let _=write!(res.area,"L{end:.2} {bottom} L{begin:.2} {bottom} Z ");}start=Some(x);}
        let cmd=if contiguous{'L'}else{'M'};
        let _=write!(res.path,"{cmd}{x:.2} {y:.2} ");let _=write!(res.area,"{cmd}{x:.2} {y:.2} ");
        prev=Some((time,x));res.points.push((time,v,x,y));sum+=v;res.peak=Some(res.peak.map_or(v,|p|p.max(v)));
    }
    if let (Some(begin),Some((_,end)))=(start,prev){let _=write!(res.area,"L{end:.2} {bottom} L{begin:.2} {bottom} Z ");}
    if !res.points.is_empty(){res.average=Some(sum/res.points.len() as f64);}
    res
}
// Paint the real area with cumulative clipped translucent layers. This avoids
// fragment paint-server failures when the WASM app uses hash routing and still
// makes the same 0.25 -> 0 vertical fade as the original SVG gradient.
fn gradient_layers(points:&[(i64,f64,f64,f64)],bottom:f64,gap:i64)->Vec<String>{
    use std::fmt::Write;
    let top=points.iter().map(|p|p.3).fold(bottom,f64::min);
    if bottom-top<0.01{return Vec::new()}
    let mut groups:Vec<Vec<(f64,f64)>>=Vec::new();
    let mut previous=None;
    for &(t,_,x,y) in points {
        if previous.is_none_or(|old|t-old>gap){groups.push(Vec::new());}
        if let Some(g)=groups.last_mut(){g.push((x,y));}
        previous=Some(t);
    }
    let polygons:Vec<_>=groups.into_iter().filter(|g|g.len()>1).map(|mut g|{
        let first=g[0].0;let last=g.last().unwrap().0;
        g.extend([(last,bottom),(first,bottom)]);g
    }).collect();
    (1..=32).rev().filter_map(|index|{
        let limit=top+(bottom-top)*f64::from(index)/32.0;
        let mut path=String::new();
        for poly in &polygons{
            let mut clipped=Vec::new();let mut from=*poly.last().unwrap();
            for &to in poly{
                let inside_from=from.1<=limit;let inside_to=to.1<=limit;
                if inside_from!=inside_to{
                    let t=(limit-from.1)/(to.1-from.1);
                    clipped.push((from.0+(to.0-from.0)*t,limit));
                }
                if inside_to{clipped.push(to);}
                from=to;
            }
            if clipped.len()>2{
                for (i,(x,y)) in clipped.into_iter().enumerate(){let _=write!(path,"{}{:0.3} {:0.3} ",if i==0{'M'}else{'L'},x,y);}
                path.push_str("Z ");
            }
        }
        (!path.is_empty()).then_some(path)
    }).collect()
}
fn local_width(node:NodeRef<leptos::html::Div>)->RwSignal<f64>{
    let width=RwSignal::new(260.0);
    let measure=move||{if let Some(e)=node.get_untracked(){let w=f64::from(e.client_width()).max(80.0);if width.get_untracked()!=w{let _=width.try_set(w);}}};
    Effect::new(move |_|{let _=node.get();measure();});
    let listener=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::resize,move|_|measure());
    on_cleanup(move||listener.remove());
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(measure,Duration::from_millis(330)){on_cleanup(move||handle.clear());}
    width
}
fn mobile()->bool{web_sys::window().and_then(|w|w.inner_width().ok()).and_then(|v|v.as_f64()).unwrap_or(1000.0)<=768.0}
pub(crate) fn display_time(at:i64)->String{let date=web_sys::js_sys::Date::new_0();date.set_time(at as f64*1000.0);format!("{:02}.{:02}.{} · {}",date.get_date(),date.get_month()+1,date.get_full_year(),time_label(at))}
fn severity(metric:Metric,metrics:Option<HostMetrics>,history:&[HostMetrics])->Option<&'static str>{
    let s=metrics?;let value=metric.value(&s)?;
    let (warning,critical)=match metric{Metric::Memory=>(85.,95.),Metric::Swap=>(50.,85.),_=>(80.,95.)};
    let sustained=|limit|value>=limit&&(metric!=Metric::Cpu||{
        let cutoff=s.sampled_at-60;
        history.first().is_some_and(|v|v.sampled_at<=cutoff)&&history.iter().filter(|v|v.sampled_at>=cutoff).all(|v|metric.value(v).is_some_and(|n|n>=limit))
    });
    if sustained(critical){Some("critical")}else if sustained(warning){Some("warning")}else{None}
}
fn load_severity(m:Option<HostMetrics>,index:usize)->&'static str{let Some((load,cores))=m.and_then(|m|m.load_average.zip(m.logical_cpus)).filter(|(_,c)|*c>0)else{return "unavailable"};let r=load[index] as f64/100.0/cores as f64;if r>1.0{"aboveCapacity"}else if r>=0.85{"nearCapacity"}else if r>=0.7{"elevated"}else if r>0.5{"increasing"}else{"healthy"}}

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
    let kind=metric.key();let label=metric.label();
    let node=NodeRef::<leptos::html::Div>::new();let width=local_width(node);let active=RwSignal::new(None::<f64>);
    let chart=Memo::new(move |_|{let samples=history.get();let at=metrics.get().map(|s|s.sampled_at).or_else(||samples.last().map(|s|s.sampled_at)).unwrap_or_default();let height=if mobile(){if metric==Metric::Cpu{66.0}else{78.0}}else{98.0};plot(&samples,metric,range.get(),at,width.get(),height)});
    let level=move||severity(metric,metrics.get(),&history.get()).unwrap_or("normal");
    view!{
        <article class="card ov-tile" data-widget=kind aria-label=label data-severity=level>
            <div class="ov-tile-head"><crate::icons::Icon name=metric.icon()/><span>{label}</span></div>
            <div class="ov-tile-value"><span data-host-metric=kind>{move||metrics.get().and_then(|s|metric.value(&s)).map(|v|format!("{v:.1}")).unwrap_or_else(||"—".into())}</span>{move||metrics.get().and_then(|s|metric.value(&s)).map(|_|view!{<small>"%"</small>})}</div>
            <div class="ov-tile-detail">{move||metrics.get().map(|s|metric.detail(&s)).unwrap_or_else(||"—".into())}</div>
            <Show when=move||level()!="normal"><div role="status" class="ov-warning"><crate::icons::Icon name="warning"/>{move||if level()=="critical"{"Критическая загрузка"}else{"Высокая загрузка"}}</div></Show>
            {if metric==Metric::Cpu{Some(view!{<div class="ov-load"><div class="ov-load-head"><i data-severity=move||load_severity(metrics.get(),0)></i><button type="button" title="Среднее число процессов в очереди за 1, 5 и 15 минут" aria-label="Средняя нагрузка">"Средняя нагрузка "<crate::icons::Icon name="info-circle"/></button></div><div class="ov-load-values">{["1 мин","5 мин","15 мин"].into_iter().enumerate().map(|(i,label)|view!{<dl data-severity=move||load_severity(metrics.get(),i)><dt>{label}</dt><dd>{move||metrics.get().and_then(|s|s.load_average).map(|v|format!("{:.2}",v[i] as f64/100.0)).unwrap_or_else(||"—".into())}</dd></dl>}).collect_view()}</div></div>})}else{None}}
            <div class="ov-tile-foot">
              <span>{move||{let c=chart.get();if metric==Metric::Disk&&!mobile(){format!("Свободно {}",metrics.get().and_then(|s|metric.capacity(&s)).map(|(_,a)|bytes(a)).unwrap_or_else(||"—".into()))}else{format!("Среднее {}",c.average.map(|v|if metric==Metric::Swap||metric==Metric::Disk{format!("{v:.1}%")}else{format!("{v:.0}%")}).unwrap_or_else(||"—".into()))}}}</span>
              <span>{move||{let c=chart.get();if metric==Metric::Disk&&!mobile(){format!("Среднее {}",c.average.map(|v|format!("{v:.1}%")).unwrap_or_else(||"—".into()))}else{format!("Пик {}",c.peak.map(|v|format!("{v:.0}%")).unwrap_or_else(||"—".into()))}}}</span>
            </div>
            <div class="ov-range-toolbar"><RangeSelect range/></div>
            <div class="ov-tile-chart"><div class="resource-chart" node_ref=node on:pointermove=move|e:leptos::ev::PointerEvent|active.set(Some(f64::from(e.offset_x()))) on:pointerdown=move|e:leptos::ev::PointerEvent|active.set(Some(f64::from(e.offset_x()))) on:pointerleave=move|_|active.set(None)>
            {move||{let c=chart.get();let w=width.get();let h=if mobile(){if metric==Metric::Cpu{66.0}else{78.0}}else{98.0};let bottom=h-20.0;let right=w-8.0;let layers=gradient_layers(&c.points,bottom,chart_gap(range.get()));let selected=active.get().and_then(|x|c.points.iter().min_by(|a,b|(a.2-x).abs().total_cmp(&(b.2-x).abs())).copied());let last=c.points.last().copied();let mut ticks=Vec::new();if let Some(first)=c.points.first(){ticks.push(*first);if c.points.len()>2&&w>210.0{ticks.push(c.points[c.points.len()/2]);}if let Some(last)=last.filter(|v|v.0!=first.0){ticks.push(last);}}
              view!{<svg width=w.to_string() height=h.to_string() viewBox=format!("0 0 {w} {h}") role="img" aria-label=last.map(|(_,v,_,_)|format!("{label}: {v:.1}%")).unwrap_or_else(||format!("{label}: —")) data-host-history=kind>
                  
                  {[100,75,50,25,0].into_iter().map(|v|{let y=bottom-f64::from(v)/100.0*(bottom-8.0);view!{<text x="30" y=y.to_string() text-anchor="end" dominant-baseline="middle">{format!("{v}%")}</text><line x1="34" x2=right.to_string() y1=y.to_string() y2=y.to_string() class="history-grid"/>}}).collect_view()}
                  {ticks.into_iter().enumerate().map(|(i,p)|view!{<text x=p.2.to_string() y=(h-4.0).to_string() text-anchor=if i==0&&last.is_some_and(|v|v.0!=p.0){"start"}else if last.is_some_and(|v|v.0==p.0){"end"}else{"middle"}>{time_label(p.0)}</text>}).collect_view()}
                  {layers.into_iter().map(|d|view!{<path class="resource-history-area" fill="currentColor" fill-opacity="0.00895" d=d/>}).collect_view()}<path class="history-values" d=c.path/>
                  {last.map(|(_,_,x,y)|view!{<circle cx=x.to_string() cy=y.to_string() r="3" class="resource-latest" fill="currentColor"/>})}
                  {selected.map(|(_,_,x,y)|view!{<circle cx=x.to_string() cy=y.to_string() r="4" fill="currentColor" stroke="var(--surface)"/>})}
              </svg>{selected.map(|(at,v,_,_)|view!{<output class="resource-chart-tooltip">{format!("{} · {v:.1}%",display_time(at))}</output>})}}
            }}
            </div></div>
        </article>
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Widget { Resource(Metric), Keys, Security, Traffic }
impl Widget {
    const DEFAULT:[Self;7]=[Self::Resource(Metric::Cpu),Self::Resource(Metric::Memory),Self::Keys,Self::Security,Self::Resource(Metric::Swap),Self::Resource(Metric::Disk),Self::Traffic];
    const MOBILE_DEFAULT:[Self;7]=[Self::Resource(Metric::Cpu),Self::Resource(Metric::Memory),Self::Resource(Metric::Swap),Self::Resource(Metric::Disk),Self::Keys,Self::Security,Self::Traffic];
    fn key(self)->&'static str { match self{Self::Resource(m)=>m.key(),Self::Keys=>"keys",Self::Security=>"security",Self::Traffic=>"traffic"} }
}
fn saved_value(key:&str)->Option<String>{
    web_sys::window().and_then(|w|w.local_storage().ok().flatten()).and_then(|s|s.get_item(key).ok().flatten())
}
fn stored_order()->Vec<Widget>{
    let Some(raw)=saved_value("connect-hub-dashboard-layout-v1") else{return Widget::DEFAULT.to_vec()};
    let raw_ids=serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default();
    // Existing 1.0.2 default was not the original layout. Migrate only that exact default, preserving user reorderings.
    if raw_ids==["cpu","memory","swap","disk","keys","security","traffic"]{return Widget::DEFAULT.to_vec()}
    let result:Vec<_>=raw_ids.into_iter()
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
    let live=RwSignal::new(Vec::<HostMetrics>::new());
    let range=RwSignal::new(2u32);
    let fetched_range=RwSignal::new(None::<u32>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(false);
    let order=RwSignal::new(stored_order());
    let small_screen=||web_sys::window().and_then(|w|w.inner_width().ok()).and_then(|v|v.as_f64()).unwrap_or_default()<=1100.0;
    let compact=RwSignal::new(small_screen());
    let layout_listener=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::resize,move|_|compact.set(small_screen()));
    on_cleanup(move||layout_listener.remove());
    let default_for_display=move||if compact.get_untracked(){Widget::MOBILE_DEFAULT.to_vec()}else{Widget::DEFAULT.to_vec()};
    let displayed=move||{let saved=order.get();if saved==Widget::DEFAULT&&compact.get(){Widget::MOBILE_DEFAULT.to_vec()}else{saved}};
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
            let recent=if wanted==2 {past.clone()}else{api::get::<Vec<HostMetrics>>("/dashboard/host/history?minutes=2").await};
            // A response for a previous selection cannot overwrite the selected range.
            if range.try_get_untracked()!=Some(minutes){let _=busy.try_set(false);return}
            match (past,recent) {
                (Ok(samples),Ok(mut recent))=>{
                    if recent.is_empty(){
                        match api::get::<HostMetrics>("/dashboard/host").await {
                            Ok(s)=>recent.push(s),
                            Err(_)=>{let _=error.try_set(true);let _=busy.try_set(false);return}
                        }
                    }
                    if range.try_get_untracked()!=Some(minutes){let _=busy.try_set(false);return}
                    if let Some(last)=recent.last() {
                        let cutoff=last.sampled_at.saturating_sub(i64::from(minutes)*60);
                        let mut merged=if wanted==minutes {samples}else{previous};
                        // Merge real samples, including the separate high-resolution current reading.
                        merged.retain(|s|s.sampled_at>=cutoff&&s.sampled_at<recent[0].sampled_at);
                        merged.extend(recent.iter().cloned());
                        let _=metrics.try_set(Some(last.clone()));
                        let _=history.try_set(bucket_samples(&merged,minutes));
                        let _=live.try_set(recent);
                        let _=fetched_range.try_set(Some(minutes));
                        let _=error.try_set(false);
                    }
                }
                _=>{let _=error.try_set(true);}
            }
            let _=busy.try_set(false);
        });
    };
    Effect::new(move |_|{let _=range.get();refresh();});
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(2)){
        on_cleanup(move||handle.clear());
    }
    let dragging=RwSignal::new(None::<(Widget,i32)>);
    let target=RwSignal::new(None::<Widget>);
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
                    <button type="button" on:click=move|_|{draft.set(default_for_display());draft_hidden.set(false)}>"Сбросить"</button><button type="button" on:click=move|_|{let value=draft.get_untracked();order.set(if value==Widget::MOBILE_DEFAULT{Widget::DEFAULT.to_vec()}else{value});hidden.set(draft_hidden.get_untracked());store_order(&order.get_untracked(),hidden.get_untracked());editing.set(false)}>"Сохранить"</button>
                    <button type="button" on:click=move|_|editing.set(false)>"Отмена"</button>
                }.into_any()}else{view!{<button type="button" on:click=move|_|{draft.set(displayed());draft_hidden.set(hidden.get_untracked());editing.set(true)}><crate::icons::Icon name="edit"/>"Изменить"</button>}.into_any()}}
            </div>
            <Show when=move||error.get()><p role="status" class="error">"Не удалось обновить показатели." <button type="button" on:click=move|_|refresh()>"Повторить"</button></p></Show>
            <div class="ov-dashboard-grid" data-editing=move||editing.get().to_string()>
                {move||{
                    let edit=editing.get();
                    let hide=if edit{draft_hidden.get()}else{hidden.get()};
                    (if edit{draft.get()}else{displayed()}).into_iter().filter(|w|edit||!hide||*w!=Widget::Security).map(|widget|{
                        view!{<div class="ov-widget" data-slot=widget.key() data-dragging=move||dragging.get().is_some_and(|(w,_)|w==widget).to_string() data-target=move||(target.get()==Some(widget)&&!dragging.get().is_some_and(|(w,_)|w==widget)).to_string()>
                            {match widget{
                                Widget::Resource(metric)=>view!{<VitalTile metric metrics history range/>}.into_any(),
                                Widget::Keys=>view!{<crate::overview_keys::ActiveKeys page/>}.into_any(),
                                Widget::Security if hide=>view!{<section class="card ov-hidden-widget">"Безопасность скрыта"</section>}.into_any(),
                                Widget::Security=>view!{<crate::overview_keys::SecuritySummary page settings_section/>}.into_any(),
                                Widget::Traffic=>view!{<NetworkSummary history live range/>}.into_any(),
                            }}
                            {edit.then(||view!{<div class="ov-widget-controls">
                                {(widget!=Widget::Traffic).then(||view!{
                                    <button type="button" class="ov-drag" aria-label="Переместить карточку" aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown" title="Перетащите карточку или используйте стрелки"
                                        on:pointerdown=move|e:leptos::ev::PointerEvent|{
                                            if !e.is_primary()||e.button()!=0{return;}
                                            let target=event_target::<web_sys::HtmlElement>(&e);
                                            if target.set_pointer_capture(e.pointer_id()).is_ok(){dragging.set(Some((widget,e.pointer_id())));}
                                        }
                                        on:pointermove=move|e:leptos::ev::PointerEvent|{
                                            if dragging.get_untracked()!=Some((widget,e.pointer_id())){return;}
                                            let hit=leptos::leptos_dom::helpers::document().element_from_point(e.client_x() as f32,e.client_y() as f32).and_then(|el|el.closest("[data-slot]").ok().flatten()).and_then(|el|el.get_attribute("data-slot")).and_then(|key|Widget::DEFAULT.into_iter().find(|w|w.key()==key));
                                            target.set(hit.filter(|w|*w!=Widget::Traffic));
                                        }
                                        on:pointerup=move|e:leptos::ev::PointerEvent|{
                                            if dragging.get_untracked()!=Some((widget,e.pointer_id())){return;}
                                            dragging.set(None);target.set(None);
                                            let element=leptos::leptos_dom::helpers::document().element_from_point(e.client_x() as f32,e.client_y() as f32).and_then(|el|el.closest("[data-slot]").ok().flatten());
                                            if let Some(target)=element.and_then(|el|el.get_attribute("data-slot")).and_then(|key|Widget::DEFAULT.into_iter().find(|w|w.key()==key)){swap_tile.run((widget,target));}
                                        }
                                        on:pointercancel=move|_|{dragging.set(None);target.set(None);}
                                        on:keydown=move|e:leptos::ev::KeyboardEvent|{
                                            let columns=if web_sys::window().and_then(|w|w.inner_width().ok()).and_then(|v|v.as_f64()).unwrap_or_default()>1100.0{4}else{2};
                                            let delta=match e.key().as_str(){"ArrowLeft"=>-1,"ArrowRight"=>1,"ArrowUp"=>-columns,"ArrowDown"=>columns,_=>0};
                                            if delta!=0{e.prevent_default();move_tile.run((widget,delta));}
                                        }
                                    ><crate::icons::Icon name="holder"/></button>
                                })}
                                {(widget==Widget::Security).then(||view!{<button type="button" class="ov-visibility" aria-label=if hide{"Показать безопасность"}else{"Скрыть безопасность"} on:click=move|_|draft_hidden.update(|v|*v=!*v)>{if hide {view!{<crate::icons::Icon name="eye"/>}.into_any()} else {view!{<crate::icons::Icon name="eye-invisible"/>}.into_any()}}</button>})}
                            </div>})}
                        </div>}
                    }).collect_view()
                }}
            </div>
            <SystemStrip metrics/>

        </section>
    }
}
fn speed_points(samples:&[HostMetrics],rx:bool,minutes:u32)->Vec<(i64,f64)>{
    samples.windows(2).filter_map(|w|{
        let elapsed=w[1].sampled_at.checked_sub(w[0].sampled_at)?;
        if !(1..=chart_gap(minutes)).contains(&elapsed){return None}
        let get=|s:&HostMetrics|if rx{s.network_rx_bytes}else{s.network_tx_bytes};
        Some((w[1].sampled_at,get(&w[1])?.checked_sub(get(&w[0])?)? as f64/elapsed as f64))
    }).collect()
}
#[component]
fn NetworkSummary(history:RwSignal<Vec<HostMetrics>>,live:RwSignal<Vec<HostMetrics>>,range:RwSignal<u32>)->impl IntoView{
    let node=NodeRef::<leptos::html::Div>::new();let width=local_width(node);let active=RwSignal::new(None::<f64>);
    view!{<section class="card ov-network" aria-label="Общая скорость передачи трафика">
      {move||{
        let samples=bucket_samples(&history.get(),range.get());let last=samples.last().map(|s|s.sampled_at).unwrap_or_default();let cutoff=last-i64::from(range.get())*60;
        let mut rx=speed_points(&samples,true,range.get());let mut tx=speed_points(&samples,false,range.get());rx.retain(|p|p.0>=cutoff);tx.retain(|p|p.0>=cutoff);
        let speed=|value:Option<f64>|value.map(|v|format!("{}/s",bytes(v.round() as u64))).unwrap_or_else(||"—".into());
        let mean=|p:&[(i64,f64)]|(!p.is_empty()).then(||p.iter().map(|(_,v)|v).sum::<f64>()/p.len() as f64);
        let peak=|p:&[(i64,f64)]|p.iter().map(|(_,v)|*v).reduce(f64::max);
        let recent=live.get();let current=|rx|speed_points(&recent,rx,2).last().filter(|p|Some(p.0)==recent.last().map(|s|s.sampled_at)).map(|p|p.1);
        let up=speed(current(false));let down=speed(current(true));
        let total_up=samples.last().and_then(|s|s.network_tx_bytes).map(bytes).unwrap_or_else(||"—".into());let total_down=samples.last().and_then(|s|s.network_rx_bytes).map(bytes).unwrap_or_else(||"—".into());
        let avg_up=speed(mean(&tx));let avg_down=speed(mean(&rx));let peak_down=speed(peak(&rx).into_iter().chain(peak(&tx)).reduce(f64::max));
        view!{<div class="ov-wide-head"><div><div class="ov-kicker">"Общая скорость передачи трафика"</div><div class="ov-sub">"Всего по интерфейсу · пик "{peak_down}</div></div><div class="ov-wide-legend"><div class="ov-legend-label"><crate::icons::Icon name="arrow-up"/>"Загрузка"<span class="ov-legend-num">{up}</span></div><div class="ov-legend-label"><crate::icons::Icon name="arrow-down"/>"Скачивание"<span class="ov-legend-num">{down}</span></div></div></div>
        <div class="ov-range-toolbar"><RangeSelect range/></div>
        <div class="ov-wide-chart"><div class="resource-chart ov-traffic-chart" node_ref=node>
        {move||{let w=width.get();let h=if mobile(){140.0}else{157.0};let left=60.0;let right=w-12.0;let bottom=h-23.0;let max=peak(&rx).unwrap_or(0.0).max(peak(&tx).unwrap_or(0.0)).max(1.0)*1.06;
            let first=rx.first().map(|p|p.0).into_iter().chain(tx.first().map(|p|p.0)).min().unwrap_or(last);
            let x=|t:i64|if last>first{left+(t-first) as f64/(last-first) as f64*(right-left)}else{right};let y=|v:f64|bottom-v/max*(bottom-8.0);
            let to_path=|p:&[(i64,f64)]|{use std::fmt::Write;let mut path=String::new();let mut prev=None;for &(t,v) in p{let cmd=if prev.is_some_and(|p:i64|t-p<=chart_gap(range.get_untracked())){'L'}else{'M'};let _=write!(path,"{cmd}{:.2} {:.2} ",x(t),y(v));prev=Some(t);}path};
            let picked=active.get().and_then(|offset|rx.iter().chain(tx.iter()).min_by(|a,b|(x(a.0)-offset).abs().total_cmp(&(x(b.0)-offset).abs())).map(|p|p.0));
            let label=|p:&[(i64,f64)]|speed(picked.and_then(|k|p.iter().find(|pt|pt.0==k)).map(|pt|pt.1));
            view!{<svg width=w.to_string() height=h.to_string() viewBox=format!("0 0 {w} {h}") role="img" aria-label="График скорости сети" on:pointermove=move|e:leptos::ev::PointerEvent|active.set(Some(f64::from(e.offset_x()))) on:pointerdown=move|e:leptos::ev::PointerEvent|active.set(Some(f64::from(e.offset_x()))) on:pointerleave=move|_|active.set(None)>
                {(0..=4).map(|i|{let v=max*f64::from(i)/4.0;let yy=y(v);view!{<text x=(left-5.).to_string() y=yy.to_string() dominant-baseline="middle" text-anchor="end">{speed(Some(v))}</text><line x1=left.to_string() x2=right.to_string() y1=yy.to_string() y2=yy.to_string() class="history-grid"/>}}).collect_view()}
                {(first<last).then(||[first,first+(last-first)/2,last].into_iter().enumerate().map(|(i,t)|view!{<text x=x(t).to_string() y=(h-5.0).to_string() text-anchor=if i==0{"start"}else if i==2{"end"}else{"middle"}>{time_label(t)}</text>}).collect_view())}
                <path class="history-values traffic-down" d=to_path(&rx)/><path class="history-values traffic-up" d=to_path(&tx)/>
                {rx.last().map(|p|view!{<circle cx=x(p.0).to_string() cy=y(p.1).to_string() r="3" fill="var(--lime)"/>})}
                {if last>0{Some(view!{<line class="traffic-now-marker" x1=right.to_string() x2=right.to_string() y1="8" y2=bottom.to_string()/><rect x=(right-50.).to_string() y="7" width="50" height="15" rx="7" class="traffic-now-bg"/><text x=(right-25.).to_string() y="18" text-anchor="middle" class="traffic-now">"СЕЙЧАС"</text>})}else{None}}
                {picked.map(|p|view!{<line x1=x(p).to_string() x2=x(p).to_string() y1="8" y2=bottom.to_string() class="history-grid"/>})}
            </svg>{picked.map(|p|view!{<output class="resource-chart-tooltip">{format!("{} · ↑ {} · ↓ {}",time_label(p),label(&tx),label(&rx))}</output>})}}
        }}
        </div></div><div class="ov-wide-foot"><div><div class="ov-kicker">"Отправлено"</div><div class="ov-foot-value">{total_up}</div></div><span class="ov-foot-sep"></span><div><div class="ov-kicker">"Получено"</div><div class="ov-foot-value">{total_down}</div></div><span class="ov-foot-sep"></span><div><div class="ov-kicker">"Среднее за период"</div><div class="ov-foot-value"><span class="ov-foot-part">"↑ "{avg_up}</span>" "<span class="ov-foot-part">"↓ "{avg_down}</span></div></div></div>}
      }}
    </section>}
}


fn uptime(seconds:Option<u64>)->String{
    let Some(s)=seconds else{return "—".into()};
    if s>=86400{format!("{}d {}h",s/86400,(s/3600)%24)}
    else if s>=3600{format!("{}h {}m",s/3600,(s/60)%60)}
    else if s>=60{format!("{}m",s/60)}
    else{format!("{s}s")}
}
#[component]
fn SystemStrip(metrics:RwSignal<Option<HostMetrics>>)->impl IntoView{
    use connect_hub_domain::{RuntimePhase,RuntimeStatus};
    let xray=RwSignal::new(None::<RuntimeStatus>);
    let sudoku=RwSignal::new(None::<RuntimeStatus>);
    let mtproto=RwSignal::new(None::<RuntimeStatus>);
    let runtime_busy=RwSignal::new(false);
    let ip_visible=RwSignal::new(false);
    let refresh=move||{
        if runtime_busy.try_get_untracked().unwrap_or(true){return}
        runtime_busy.set(true);
        spawn_local(async move{
            let a=api::get::<RuntimeStatus>("/runtime/xray").await.ok();
            let b=api::get::<RuntimeStatus>("/runtime/sudoku").await.ok();
            let c=api::get::<RuntimeStatus>("/runtime/mtproto").await.ok();
            let _=xray.try_set(a);let _=sudoku.try_set(b);let _=mtproto.try_set(c);
            let _=runtime_busy.try_set(false);
        });
    };
    refresh();
    if let Ok(handle)=leptos::leptos_dom::helpers::set_interval_with_handle(refresh,Duration::from_secs(30)){on_cleanup(move||handle.clear());}
    let runtime_uptime=move|engine:RwSignal<Option<RuntimeStatus>>|{
        let now=metrics.get().map(|s|s.sampled_at);
        let seconds=engine.get().filter(|r|r.phase==RuntimePhase::Running).and_then(|r|r.started_at).zip(now).and_then(|(start,end)|u64::try_from(end-start).ok());
        uptime(seconds)
    };
    let runtime_status=move|engine:RwSignal<Option<RuntimeStatus>>|match engine.get().map(|r|r.phase){
        Some(RuntimePhase::Running)=>"Работает",
        Some(RuntimePhase::Stopped)=>"Остановлен",
        Some(RuntimePhase::Failed)=>"Ошибка",
        Some(RuntimePhase::NotConfigured)=>"Не настроен",
        None=>"Нет данных",
    };
    let sudoku_details=RwSignal::new(false);
    view!{<section class="card ov-system-strip">
        <div><h3><crate::icons::Icon name="clock-circle"/>"Время работы"</h3><div class="ov-strip-values">
            <div data-overview-engine="xray" title=move||runtime_status(xray)><small>"Xray"</small><strong>{move||runtime_uptime(xray)}</strong></div>
            <div data-overview-engine="sudoku" title=move||runtime_status(sudoku)><small><button type="button" class="ov-sudoku-link" on:click=move|_|sudoku_details.set(true)>"Sudoku"</button></small><strong>{move||runtime_uptime(sudoku)}</strong></div>
            <div data-overview-engine="mtproto" title=move||runtime_status(mtproto)><small>"MTProto"</small><strong>{move||runtime_uptime(mtproto)}</strong></div>
            <div><small>"OS"</small><strong>{move||uptime(metrics.get().and_then(|s|s.uptime_seconds))}</strong></div>
        </div></div>
        <div><h3><crate::icons::Icon name="database"/>"Панель"</h3><div class="ov-strip-values">
            <div><small>"Память"</small><strong>{move||metrics.get().and_then(|s|s.panel_rss_bytes).map(bytes).unwrap_or_else(||"—".into())}</strong></div>
            <div><small>"Потоки"</small><strong>{move||metrics.get().and_then(|s|s.panel_threads).map(|n|n.to_string()).unwrap_or_else(||"—".into())}</strong></div>
        </div></div>
        <div><h3><crate::icons::Icon name="global"/>"IP-адреса сервера"<button type="button" class="ov-ip-toggle" aria-label="Показать или скрыть IP-адрес" on:click=move|_|ip_visible.update(|v|*v=!*v)>{move||if ip_visible.get(){view!{<crate::icons::Icon name="eye"/>}.into_any()}else{view!{<crate::icons::Icon name="eye-invisible"/>}.into_any()}}</button></h3><div class="ov-strip-ip" class:ip-hidden=move||!ip_visible.get()><div>{move||metrics.get().and_then(|m|m.host_ipv4).unwrap_or_else(||"—".into())}</div><div class="ov-ip-v6">{move||metrics.get().and_then(|m|m.host_ipv6).unwrap_or_else(||"—".into())}</div></div></div>
    <Show when=move||sudoku_details.get()><div class="overlay ov-modal-overlay"><section class="card modal ov-modal" role="dialog" aria-modal="true" aria-label="Мониторинг Sudoku"><div class="section-heading"><h2>"Мониторинг Sudoku"</h2><button on:click=move|_|sudoku_details.set(false)>"Закрыть"</button></div><crate::SudokuTraffic/></section></div></Show>
    </section>}
}
