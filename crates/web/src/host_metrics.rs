use crate::api;
use connect_hub_domain::HostMetrics;
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn gibibytes(bytes: u64) -> String {
    format!("{:.1} ГиБ", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

fn uptime(seconds: u64) -> String {
    let minutes = seconds / 60;
    let hours = minutes / 60;
    if hours >= 24 {
        format!("{} д. {} ч.", hours / 24, hours % 24)
    } else if hours > 0 {
        format!("{} ч. {} мин.", hours, minutes % 60)
    } else if minutes > 0 {
        format!("{minutes} мин.")
    } else {
        format!("{seconds} с.")
    }
}

fn used_percent(total: u64, available: u64) -> Option<u8> {
    if total == 0 || available > total { return None; }
    u8::try_from((100 * u128::from(total - available)) / u128::from(total)).ok()
}

fn chart(samples: &[HostMetrics], value: fn(&HostMetrics) -> Option<u8>) -> (String, usize) {
    let Some(last) = samples.last() else { return (String::new(), 0) };
    let mut path = String::new();
    let mut count = 0;
    for sample in samples {
        let age = last.sampled_at.saturating_sub(sample.sampled_at);
        if !(0..=3600).contains(&age) { continue; }
        let Some(percent) = value(sample).filter(|p| *p <= 100) else { continue; };
        let x = 363.0 - age as f64 / 10.0;
        let y = 103 - percent;
        use std::fmt::Write;
        // Individual bars preserve missing observations as blank gaps.
        let _ = write!(path, "M{x:.1} 104 V{y} ");
        count += 1;
    }
    (path, count)
}

#[component]
fn HistoryPlot(
    label: &'static str,
    metric: &'static str,
    path: String,
    count: usize,
) -> impl IntoView {
    view! {
        <div class="history-plot">
            <h3>{label}</h3>
            {if count == 0 {view!{<p class="muted">"Нет измерений"</p>}.into_any()}
            else {view!{
                <svg viewBox="0 0 366 107" role="img" aria-label=label data-host-history=metric>
                    <path class="history-grid" d="M3 3 H363 M3 53 H363 M3 103 H363"/>
                    <path class="history-values" d=path/>
                </svg>
                <div class="history-axis"><span>"−60 мин."</span><span>"−30 мин."</span><span>"Последнее"</span></div>
                <p class="muted">{format!("Измерений: {count}")}</p>
            }.into_any()}}
        </div>
    }
}

#[component]
pub(crate) fn HostMetricsCard() -> impl IntoView {
    let metrics = RwSignal::new(None::<HostMetrics>);
    let history = RwSignal::new(Vec::<HostMetrics>::new());
    let history_error = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(false);
    let refresh = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(false);
        spawn_local(async move {
            match api::get::<HostMetrics>("/dashboard/host").await {
                Ok(snapshot) => {
                    let _ = metrics.try_set(Some(snapshot));
                }
                Err(_) => {
                    let _ = metrics.try_set(None);
                    let _ = error.try_set(true);
                }
            }
            match api::get::<Vec<HostMetrics>>("/dashboard/host/history").await {
                Ok(samples) => {
                    let _ = history.try_set(samples);
                    let _ = history_error.try_set(false);
                }
                Err(_) => {
                    let _ = history.try_set(Vec::new());
                    let _ = history_error.try_set(true);
                }
            }
            let _ = busy.try_set(false);
        });
    };
    refresh();
    view! {
        <section class="card status" aria-labelledby="host-metrics-heading">
            <div class="section-heading">
                <h2 id="host-metrics-heading">"Система"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>
                    "Обновить показатели"
                </button>
            </div>
            <p class="muted">"Данные системы, в которой запущена панель. Это не статистика подключений."</p>
            <p class="error" role="status">{move || if error.get() { "Не удалось получить показатели." } else { "" }}</p>
            <Show when=move || busy.get() && metrics.get().is_none()>
                <p class="muted" role="status">"Собираю показатели…"</p>
            </Show>
            {move || metrics.get().map(|snapshot| {
                let unavailable = || "Нет данных".to_owned();
                let cpu = snapshot.cpu_busy_percent.map(|percent| format!("{percent}%")).unwrap_or_else(unavailable);
                let ram = snapshot.memory.map(|value| format!("{} доступно / {}", gibibytes(value.available_bytes), gibibytes(value.total_bytes))).unwrap_or_else(unavailable);
                let disk = snapshot.root_filesystem.map(|value| format!("{} доступно / {}", gibibytes(value.available_bytes), gibibytes(value.total_bytes))).unwrap_or_else(unavailable);
                let running = snapshot.uptime_seconds.map(uptime).unwrap_or_else(unavailable);
                view! {
                    <dl class="host-metrics" aria-labelledby="host-metrics-heading">
                        <dt>"Процессор"</dt><dd data-host-metric="cpu">{cpu}</dd>
                        <dt>"Оперативная память"</dt><dd data-host-metric="memory">{ram}</dd>
                        <dt>"Корневая файловая система"</dt><dd data-host-metric="disk">{disk}</dd>
                        <dt>"Время работы системы"</dt><dd data-host-metric="uptime">{running}</dd>
                    </dl>
                }
            })}
            <h3>"История нагрузки"</h3>
            <p class="muted">"Замеры за последний час с интервалом 15 секунд. Нагрузка ЦП измеряется за короткий интервал. История сбрасывается при перезапуске; пробелы означают отсутствие данных."</p>
            <p class="error" role="status">{move || if history_error.get() { "Не удалось получить историю." } else { "" }}</p>
            {move || {
                let samples = history.get();
                let (cpu, cpu_count) = chart(&samples, |s| s.cpu_busy_percent);
                let (ram, ram_count) = chart(&samples, |s| s.memory.and_then(|m| used_percent(m.total_bytes, m.available_bytes)));
                let (disk, disk_count) = chart(&samples, |s| s.root_filesystem.and_then(|m| used_percent(m.total_bytes, m.available_bytes)));
                view!{
                    <div class="history-plots">
                        <HistoryPlot label="Процессор (%)" metric="cpu" path=cpu count=cpu_count/>
                        <HistoryPlot label="Память (%)" metric="memory" path=ram count=ram_count/>
                        <HistoryPlot label="Диск (%)" metric="disk" path=disk count=disk_count/>
                    </div>
                }
            }}
        </section>
    }
}
