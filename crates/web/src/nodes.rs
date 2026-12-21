use crate::{api, confirm};
use connect_hub_domain::{NetworkNode, NodeDraft};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn display_endpoint(node: &NetworkNode) -> String {
    if node.host.contains(':') {
        format!("[{}]:{}", node.host, node.port)
    } else {
        format!("{}:{}", node.host, node.port)
    }
}

#[component]
pub(crate) fn Nodes() -> impl IntoView {
    let rows = RwSignal::new(None::<Vec<NetworkNode>>);
    let error = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let edit = RwSignal::new(None::<String>);
    let name = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let port = RwSignal::new(String::new());
    let reset = move || {
        edit.set(None);
        name.set(String::new());
        host.set(String::new());
        port.set(String::new());
    };
    let load = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            match api::get("/network/nodes").await {
                Ok(items) => rows.set(Some(items)),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };
    load();

    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let Ok(port) = port.get_untracked().parse::<u16>() else {
            error.set("Укажи порт от 1 до 65535.".into());
            return;
        };
        let draft = NodeDraft {
            name: name.get_untracked(),
            host: host.get_untracked(),
            port,
        };
        let current = edit.get_untracked();
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let result = if let Some(id) = current {
                api::put::<NetworkNode, _>(&format!("/network/nodes/{id}"), &draft).await
            } else {
                api::post::<NetworkNode, _>("/network/nodes", &draft).await
            };
            busy.set(false);
            match result {
                Ok(_) => {
                    reset();
                    load();
                }
                Err(message) => error.set(message),
            }
        });
    };

    let remove = move |id: String| {
        if busy.get_untracked()
            || !confirm("Удалить запись? Настройки самого сервера не изменятся.")
        {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            let result = api::delete(&format!("/network/nodes/{id}")).await;
            busy.set(false);
            match result {
                Ok(()) => {
                    if edit.get_untracked().as_ref() == Some(&id) {
                        reset();
                    }
                    load();
                }
                Err(message) => error.set(message),
            }
        });
    };

    view! {
        <section class="card status" aria-labelledby="node-registry-heading">
            <div class="section-heading">
                <h2 id="node-registry-heading">"Реестр узлов"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| load()>"Обновить список"</button>
            </div>
            <p class="muted">"Узлы только сохраняются в панели. Подключение к ним не выполняется."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || rows.get().map(|nodes| if nodes.is_empty() {
                view! {<p class="muted">"Сохранённых узлов нет."</p>}.into_any()
            } else {
                view! {<ul>{nodes.into_iter().map(|node| {
                    let endpoint = display_endpoint(&node);
                    let label = node.name.clone();
                    let id = node.id.clone();
                    view! {<li class="status">
                        <strong>{label}</strong> {format!(" · {endpoint}")}
                        <div class="actions">
                            <button type="button" disabled=move || busy.get() on:click=move |_| {
                                edit.set(Some(node.id.clone()));
                                name.set(node.name.clone());
                                host.set(node.host.clone());
                                port.set(node.port.to_string());
                                error.set(String::new());
                            }>"Изменить"</button>
                            <button type="button" disabled=move || busy.get()
                                on:click=move |_| remove(id.clone())>"Удалить"</button>
                        </div>
                    </li>}
                }).collect_view()}</ul>}.into_any()
            })}
            <form on:submit=save>
                <fieldset disabled=move || busy.get()>
                    <legend>{move || if edit.get().is_some() {"Изменить узел"} else {"Добавить узел"}}</legend>
                    <label>"Имя узла"<input name="node-name" required maxlength=80
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <label>"Имя хоста или IP"<input name="node-host" required maxlength=254
                        prop:value=move || host.get() on:input=move |e| host.set(event_target_value(&e))/></label>
                    <label>"Порт"<input name="node-port" type="number" required min=1 max=65535
                        prop:value=move || port.get() on:input=move |e| port.set(event_target_value(&e))/></label>
                    <div class="actions">
                        <button class="primary" type="submit">"Сохранить узел"</button>
                        <button type="button" on:click=move |_| {
                            reset();
                            error.set(String::new());
                        }>"Очистить форму"</button>
                    </div>
                </fieldset>
            </form>
        </section>
    }
}
