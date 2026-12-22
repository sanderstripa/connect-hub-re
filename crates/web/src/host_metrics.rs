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

#[component]
pub(crate) fn HostMetricsCard() -> impl IntoView {
    let metrics = RwSignal::new(None::<HostMetrics>);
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
        </section>
    }
}
