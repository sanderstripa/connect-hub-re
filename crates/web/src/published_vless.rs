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
    Vmess,
}

impl Protocol {
    fn slug(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Trojan => "Trojan",
            Self::Vmess => "VMess",
        }
    }
}

#[component]
pub(crate) fn PublishedWebsocket() -> impl IntoView {
    let states = RwSignal::new(
        None::<(
            PublishedVlessState,
            PublishedVlessState,
            PublishedVlessState,
            PublishedVlessState,
        )>,
    );
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let link = RwSignal::new(None::<(Protocol, String)>);
    let refresh = move || {
        busy.set(true);
        spawn_local(async move {
            let result: Result<_, String> = async {
                let vless = api::get::<PublishedVlessState>("/network/vless").await?;
                let trojan = api::get::<PublishedVlessState>("/network/trojan").await?;
                let vmess = api::get::<PublishedVlessState>("/network/vmess").await?;
                let grpc = api::get::<PublishedVlessState>("/network/vless-grpc").await?;
                Ok((vless, trojan, vmess, grpc))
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

    let entry = move |protocol| {
        states
            .get()
            .and_then(|(vless, trojan, vmess, _)| match protocol {
                Protocol::Vless => vless.entry,
                Protocol::Trojan => trojan.entry,
                Protocol::Vmess => vmess.entry,
            })
    };
    let available = move |protocol| {
        states
            .get()
            .is_some_and(|(vless, trojan, vmess, _)| match protocol {
                Protocol::Vless => vless.available,
                Protocol::Trojan => trojan.available,
                Protocol::Vmess => vmess.available,
            })
    };
    let running = move || {
        states
            .get()
            .is_some_and(|(s, _, _, _)| s.phase == RuntimePhase::Running)
    };
    let grpc_available = move || states.get().is_some_and(|(_,_,_,grpc)| grpc.available);
    let generate = move |protocol: Protocol,grpc:bool| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let endpoint = if grpc {"/network/vless-grpc".into()} else {format!("/network/{}", protocol.slug())};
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
    let reveal = move |protocol: Protocol| {
        if busy.get_untracked() {
            return;
        }
        let Some(entry) = entry(protocol) else {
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
                Ok(profile) => link.set(Some((protocol, profile.uri))),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    let protocol_row = move |protocol: Protocol| {
        view! {
            <Show when=move || available(protocol)>
                <div class="actions">
                    <span>{protocol.label()}</span>
                    <Show when=move || entry(protocol).is_some() fallback=move || view! {
                        <button type="button" disabled=move || busy.get() || running()
                            aria-label=format!("Создать {} и первого клиента", protocol.label())
                            on:click=move |_| generate(protocol,false)>{crate::locale::tr("Создать подключение и клиента","Create connection and client")}</button>
                        <Show when=move || matches!(protocol,Protocol::Vless) && grpc_available()>
                            <button type="button" disabled=move || busy.get() || running()
                                on:click=move |_| generate(protocol,true)>{crate::locale::tr("Создать VLESS gRPC и клиента","Create VLESS gRPC and client")}</button>
                        </Show>
                    }>
                        <button type="button" disabled=move || busy.get() || !running()
                            on:click=move |_| reveal(protocol)>{crate::locale::tr("Показать ссылку клиента","Show client link")}</button>
                    </Show>
                </div>
            </Show>
        }
    };

    view! {
        <Show when=move || available(Protocol::Vless) || available(Protocol::Trojan) || available(Protocol::Vmess)>
            <section class="card status" aria-labelledby="publication-heading">
                <h2 id="publication-heading">{crate::locale::tr("Подключения через HTTPS","HTTPS connections")}</h2>
                <p class="muted">{crate::locale::tr("Создай подключение и ключ клиента для доверенного HTTPS-адреса панели.","Create a connection and client key for the panel's trusted HTTPS address.")}</p>
                <p class="error" role="alert">{move || error.get()}</p>
                {protocol_row(Protocol::Vless)}
                {protocol_row(Protocol::Trojan)}
                {protocol_row(Protocol::Vmess)}
                <Show when=move || entry(Protocol::Vless).is_some() || entry(Protocol::Trojan).is_some() || entry(Protocol::Vmess).is_some()>
                    <div class="actions">
                        <button type="button" class="primary" disabled=move || busy.get() || running()
                            on:click=move |_| change(RuntimeAction::Start)>{crate::locale::tr("Запустить подключения","Start connections")}</button>
                        <button type="button" disabled=move || busy.get() || !running()
                            on:click=move |_| change(RuntimeAction::Stop)>{crate::locale::tr("Остановить подключения","Stop connections")}</button>
                    </div>
                </Show>
                {move || link.get().map(|(protocol, value)| view! {
                    <label>{format!("Приватная ссылка клиента · {}", protocol.label())}
                        <textarea readonly rows=3 prop:value=value/>
                    </label>
                    <p class="muted">{crate::locale::tr("Ссылка содержит ключ. Импортируй её в клиент и не публикуй.","The link contains a credential. Import it into the client and do not publish it.")}</p>
                })}
            </section>
        </Show>
    }
}
