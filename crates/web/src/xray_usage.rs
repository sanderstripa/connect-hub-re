use crate::api;
use connect_hub_domain::XrayUsage;
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn bytes(value: Option<u64>) -> String {
    let Some(value) = value else { return "Нет измерений".into(); };
    if value >= 1 << 30 { format!("{:.2} ГиБ", value as f64 / (1 << 30) as f64) }
    else if value >= 1 << 20 { format!("{:.2} МиБ", value as f64 / (1 << 20) as f64) }
    else if value >= 1 << 10 { format!("{:.1} КиБ", value as f64 / (1 << 10) as f64) }
    else { format!("{value} Б") }
}

#[component]
pub(crate) fn XrayUsageCard() -> impl IntoView {
    let result = RwSignal::new(None::<XrayUsage>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        result.set(None);
        spawn_local(async move {
            match api::get::<Option<XrayUsage>>("/runtime/xray/usage").await {
                Ok(data) => { let _ = result.try_set(data); }
                Err(_) => { let _ = error.try_set("Не удалось получить статистику текущего запуска. Повторите проверку.".into()); }
            }
            let _ = busy.try_set(false);
        });
    };
    refresh();
    view! {
        <section class="card status" aria-labelledby="usage-heading">
            <div class="section-heading">
                <h2 id="usage-heading">"Трафик клиентов Xray"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>"Проверить трафик"</button>
            </div>
            <p class="muted">"Только опубликованные VLESS, VMess и Trojan. Суммы за текущий запуск ядра; после перезапуска счётчики начинают новый период. Это не учёт квот."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || if busy.get() { view!{ <p class="muted">"Получение счётчиков…"</p> }.into_any() }
            else if let Some(data) = result.get() {
                view!{
                    <p class="muted">"Время измерения: " {format_timestamp(data.sampled_at)}</p>
                    <div class="component-block">
                        {data.clients.into_iter().map(|row| view!{
                            <div class="component-version" data-xray-usage=row.client_id>
                                <strong>{row.client_name}</strong>
                                <span><small>"Подключение"</small>{row.connection_name}</span>
                                <span><small>"От клиента"</small>{bytes(row.uplink_bytes)}</span>
                                <span><small>"К клиенту"</small>{bytes(row.downlink_bytes)}</span>
                            </div>
                        }).collect_view()}
                    </div>
                }.into_any()
            } else { view!{ <p class="muted" data-xray-usage-empty="true">"Нет данных текущего запуска."</p> }.into_any() }}
        </section>
    }
}

fn format_timestamp(seconds: i64) -> String {
    let time = seconds.rem_euclid(86400);
    format!("{:02}:{:02}:{:02} UTC", time / 3600, time / 60 % 60, time % 60)
}
