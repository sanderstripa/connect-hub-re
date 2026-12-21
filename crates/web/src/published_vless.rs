use crate::api;
use connect_hub_domain::{
    PublishedVlessEntry, PublishedVlessProfile, PublishedVlessState, RuntimeAction, RuntimePhase,
    RuntimeStatus,
};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[component]
pub(crate) fn PublishedVless() -> impl IntoView {
    let state = RwSignal::new(None::<PublishedVlessState>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let link = RwSignal::new(None::<String>);
    let refresh = move || {
        busy.set(true);
        spawn_local(async move {
            match api::get("/network/vless").await {
                Ok(value) => {
                    state.set(Some(value));
                    error.set(String::new());
                }
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };
    refresh();

    let generate = move |_| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let result: Result<PublishedVlessEntry, String> =
                api::post("/network/vless", &()).await;
            match result {
                Ok(_) => refresh(),
                Err(message) => {
                    error.set(message);
                    busy.set(false);
                }
            }
        });
    };
    let change = move |action| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        link.set(None);
        spawn_local(async move {
            let result: Result<RuntimeStatus, String> = api::post("/runtime/xray", &action).await;
            match result {
                Ok(_) => refresh(),
                Err(message) => {
                    error.set(message);
                    busy.set(false);
                }
            }
        });
    };
    let reveal = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(entry) = state.get_untracked().and_then(|state| state.entry) else {
            return;
        };
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let url = format!(
                "/connections/{}/clients/{}/published-vless",
                entry.connection_id, entry.client_id
            );
            let result: Result<PublishedVlessProfile, String> = api::post(&url, &()).await;
            match result {
                Ok(profile) => link.set(Some(profile.uri)),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    view! {
        <Show when=move || state.get().is_some_and(|s| s.available)>
            <section class="card status" aria-labelledby="publication-heading">
                <h2 id="publication-heading">"Подключение VLESS через HTTPS"</h2>
                <p class="muted">"Создаёт первое подключение и ключ клиента для опубликованного HTTPS-адреса панели."</p>
                <p class="error" role="alert">{move || error.get()}</p>
                <Show when=move || state.get().and_then(|s| s.entry).is_none() fallback=move || view! {
                    <div class="actions">
                        <button type="button" class="primary" disabled=move || busy.get() || state.get().is_some_and(|s| s.phase == RuntimePhase::Running)
                            on:click=move |_| change(RuntimeAction::Start)>"Запустить VLESS"</button>
                        <button type="button" disabled=move || busy.get() || !state.get().is_some_and(|s| s.phase == RuntimePhase::Running)
                            on:click=move |_| change(RuntimeAction::Stop)>"Остановить VLESS"</button>
                        <button type="button" disabled=move || busy.get() || !state.get().is_some_and(|s| s.phase == RuntimePhase::Running)
                            on:click=reveal>"Показать ссылку клиента"</button>
                    </div>
                }>
                    <button class="primary" type="button" disabled=move || busy.get() on:click=generate>
                        "Создать VLESS и первого клиента"
                    </button>
                </Show>
                {move || link.get().map(|value| view! {
                    <label>"Приватная ссылка первого клиента"
                        <textarea readonly rows=3 prop:value=value/>
                    </label>
                    <p class="muted">"Ссылка содержит ключ. Импортируй её в клиент и не публикуй."</p>
                })}
            </section>
        </Show>
    }
}
