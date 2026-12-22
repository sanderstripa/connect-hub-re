use crate::api;
use connect_hub_domain::{ObservedXrayUsage,XrayUsage};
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
    let saved = RwSignal::new(None::<Vec<ObservedXrayUsage>>);
    let saved_error = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        result.set(None);
        saved.set(None);
        saved_error.set(false);
        spawn_local(async move {
            match api::get::<Option<XrayUsage>>("/runtime/xray/usage").await {
                Ok(data) => { let _ = result.try_set(data); }
                Err(_) => { let _ = error.try_set("Не удалось получить статистику текущего запуска. Повторите проверку.".into()); }
            }
            match api::get::<Vec<ObservedXrayUsage>>("/runtime/xray/observed-usage").await {
                Ok(data) => { let _ = saved.try_set(Some(data)); }
                Err(_) => { let _ = saved_error.try_set(true); }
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
            <h3>"Сохранённые измерения"</h3>
            <p class="muted">"Нижняя граница накопленного трафика по сохранённым измерениям. Неучтённые интервалы, остановки, сбои или восстановление из резервной копии могут уменьшить полноту данных. Не используется для квот или расчётов."</p>
            {move || if saved_error.get() { view!{ <p class="error" role="alert">"Не удалось получить сохранённые измерения."</p> }.into_any() }
                else if let Some(rows) = saved.get() {
                    if rows.is_empty() { view!{ <p class="muted">"Нет сохранённых измерений."</p> }.into_any() }
                    else { view!{
                        <div class="component-block">
                            {rows.into_iter().map(|row| view!{
                                <div class="component-version" data-observed-usage=row.client_id>
                                    <strong>{row.client_name}</strong>
                                    <span><small>"Подключение"</small>{row.connection_name}</span>
                                    <span><small>"От клиента, не менее"</small>{bytes(row.uplink_observed)}</span>
                                    <span><small>"К клиенту, не менее"</small>{bytes(row.downlink_observed)}</span>
                                    <span><small>"Измерено"</small>{format_timestamp(row.sampled_at)}</span>
                                </div>
                            }).collect_view()}
                        </div>
                    }.into_any() }
                } else { view!{ <p class="muted">"Получение сохранённых измерений…"</p> }.into_any() }}
        </section>
    }
}

fn format_timestamp(seconds: i64) -> String {
    let millis = seconds as f64 * 1000.0;
    if millis.abs() > 8.64e15 { return "Неизвестно".into(); }
    let time = web_sys::js_sys::Date::new_0();
    time.set_time(millis);
    time.to_iso_string().as_string().unwrap_or_else(|| "Неизвестно".into())
}
