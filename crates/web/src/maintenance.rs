use crate::api;
use connect_hub_domain::{ComponentInventory, ComponentVersion};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn status(row: &ComponentVersion) -> &'static str {
    match row.state.as_str() {
        "cache_equal" => "Совпадает с кандидатом APT",
        "update_available" => "Доступно в кэше APT",
        "candidate_not_newer" => "Кандидат не новее",
        "not_installed" => "Не установлен",
        "no_candidate" => "Нет кандидата APT",
        "verified" => "Версия подтверждена",
        "reported" => "Версия отдельной копии",
        _ => "Нет данных",
    }
}

#[component]
pub(crate) fn ComponentVersions() -> impl IntoView {
    let inventory = RwSignal::new(None::<ComponentInventory>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let check = move |_| {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        inventory.set(None);
        spawn_local(async move {
            match api::get::<ComponentInventory>("/maintenance/components").await {
                Ok(data) => { let _ = inventory.try_set(Some(data)); }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="maintenance-heading">
            <div class="section-heading">
                <h2 id="maintenance-heading">"Версии компонентов"</h2>
                <button type="button" disabled=move || busy.get() on:click=check>
                    {move || if busy.get() {"Проверяю…"} else {"Проверить версии"}}
                </button>
            </div>
            <p class="muted">"Установленные версии, отдельные компоненты панели и кандидаты из локального кэша APT. Это не проверка свежих обновлений в интернете. Установка и обновление пакетов здесь не выполняются."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || inventory.get().map(|data| view! {
                <p data-panel-version="true">"Версия работающей панели: " {data.panel_version}</p>
                {["panel", "network", "security", "os"].into_iter().zip([
                    "Панель управления", "Сетевые компоненты", "Безопасность", "Операционная система"
                ]).map(|(group, label)| {
                    let rows = data.items.iter().filter(|row| row.group == group).cloned().collect::<Vec<_>>();
                    view! {
                        <div class="component-block">
                            <h3>{label}</h3>
                            {rows.into_iter().map(|row| {
                                let state = status(&row);
                                view! {
                                    <div class="component-version" data-component=row.id>
                                        <strong>{row.label}</strong>
                                        <span><small>"Установлено"</small>{row.installed.unwrap_or_else(|| "—".into())}</span>
                                        <span><small>"Кандидат APT"</small>{row.candidate.unwrap_or_else(|| "—".into())}</span>
                                        <span class="muted">{state}</span>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }
                }).collect_view()}
            })}
        </section>
    }
}
