use crate::api;
use connect_hub_domain::{
    PublishedVlessEntry, PublishedVlessProfile, PublishedVlessState, RuntimeAction, RuntimePhase,
    RuntimeStatus,
};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[derive(Clone, Copy)]
enum Protocol {
    Vless,
    Trojan,
}

impl Protocol {
    fn slug(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Trojan => "Trojan",
        }
    }
}

#[component]
pub(crate) fn PublishedWebsocket() -> impl IntoView {
    let states = RwSignal::new(None::<(PublishedVlessState, PublishedVlessState)>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let link = RwSignal::new(None::<String>);
    let refresh = move || {
        busy.set(true);
        spawn_local(async move {
            let result: Result<_, String> = async {
                let vless = api::get::<PublishedVlessState>("/network/vless").await?;
                let trojan = api::get::<PublishedVlessState>("/network/trojan").await?;
                Ok((vless, trojan))
            }
            .await;
            match result {
                Ok(value) => {
                    states.set(Some(value));
                    error.set(String::new());
                }
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };
    refresh();

    let active = move || {
        states.get().and_then(|(vless, trojan)| {
            vless
                .entry
                .map(|entry| (Protocol::Vless, entry))
                .or_else(|| trojan.entry.map(|entry| (Protocol::Trojan, entry)))
        })
    };
    let running = move || {
        states
            .get()
            .is_some_and(|(s, _)| s.phase == RuntimePhase::Running)
    };
    let generate = move |protocol: Protocol| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let endpoint = format!("/network/{}", protocol.slug());
            let result: Result<PublishedVlessEntry, String> = api::post(&endpoint, &()).await;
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
        let Some((protocol, entry)) = active() else {
            return;
        };
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let url = format!(
                "/connections/{}/clients/{}/published-{}",
                entry.connection_id,
                entry.client_id,
                protocol.slug()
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
        <Show when=move || states.get().is_some_and(|(v, t)| v.available || t.available)>
            <section class="card status" aria-labelledby="publication-heading">
                <h2 id="publication-heading">"Подключение через HTTPS"</h2>
                <p class="muted">"Создаёт первое подключение и ключ клиента для доверенного HTTPS-адреса панели."</p>
                <p class="error" role="alert">{move || error.get()}</p>
                <Show when=move || active().is_some() fallback=move || view! {
                    <div class="actions">
                        <Show when=move || states.get().is_some_and(|(v, _)| v.available)>
                            <button class="primary" type="button" disabled=move || busy.get()
                                on:click=move |_| generate(Protocol::Vless)>"Создать VLESS и первого клиента"</button>
                        </Show>
                        <Show when=move || states.get().is_some_and(|(_, t)| t.available)>
                            <button type="button" disabled=move || busy.get()
                                on:click=move |_| generate(Protocol::Trojan)>"Создать Trojan и первого клиента"</button>
                        </Show>
                    </div>
                }>
                    <p class="muted">{move || active().map(|(p, _)| p.label())}</p>
                    <div class="actions">
                        <button type="button" class="primary" disabled=move || busy.get() || running()
                            on:click=move |_| change(RuntimeAction::Start)>"Запустить подключение"</button>
                        <button type="button" disabled=move || busy.get() || !running()
                            on:click=move |_| change(RuntimeAction::Stop)>"Остановить подключение"</button>
                        <button type="button" disabled=move || busy.get() || !running()
                            on:click=reveal>"Показать ссылку клиента"</button>
                    </div>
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
