use crate::{api, confirm, node_control::NodeControl};
use connect_hub_domain::{NetworkNode, NodeDraft, NodeHealth, NodePairGrant, NodePairRequest};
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
    let status = RwSignal::new(None::<NodeHealth>);
    let grant = RwSignal::new(None::<NodePairGrant>);
    let selected = RwSignal::new(String::new());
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
        status.set(None); grant.set(None); selected.set(String::new());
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

    let health = move |id:String,name:String| {
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());grant.set(None);status.set(None);selected.set(name);
        spawn_local(async move {
            match api::get::<NodeHealth>(&format!("/network/nodes/{id}/health")).await{
                Ok(row)=>status.set(Some(row)),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    let pair = move |id:String,name:String| {
        if busy.get_untracked()||!confirm("Выпустить новый ключ узла? Предыдущий ключ будет отозван."){return;}
        busy.set(true);error.set(String::new());grant.set(None);status.set(None);selected.set(name);
        spawn_local(async move {
            match api::post::<NodePairGrant,_>(&format!("/network/nodes/{id}/pair"),&NodePairRequest{lifetime_seconds:2592000}).await{
                Ok(value)=>grant.set(Some(value)),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    let unpair = move |id:String| {
        if busy.get_untracked()||!confirm("Отозвать ключ узла и удалить последние сведения о состоянии?"){return;}
        busy.set(true);error.set(String::new());grant.set(None);status.set(None);selected.set(String::new());
        spawn_local(async move {
            if let Err(e)=api::delete(&format!("/network/nodes/{id}/pair")).await{error.set(e);}
            busy.set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="node-registry-heading">
            <div class="section-heading">
                <h2 id="node-registry-heading">"Реестр узлов"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| load()>"Обновить список"</button>
            </div>
            <p class="muted">"Узел может отправлять собственные сведения о состоянии по HTTPS после явного сопряжения. Панель не выполняет запросы к произвольным адресам."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || rows.get().map(|nodes| if nodes.is_empty() {
                view! {<p class="muted">"Сохранённых узлов нет."</p>}.into_any()
            } else {
                view! {<ul>{nodes.into_iter().map(|node| {
                    let endpoint = display_endpoint(&node);
                    let label = node.name.clone();
                    let id = node.id.clone();
                    let control_id=id.clone();
                    let health_id=id.clone();let health_name=label.clone();
                    let pair_id=id.clone();let pair_name=label.clone();
                    let unpair_id=id.clone();
                    view! {<li class="status">
                        <strong>{label}</strong> {format!(" · {endpoint}")}
                        <div class="actions">
                            <button type="button" disabled=move||busy.get() on:click=move|_|health(health_id.clone(),health_name.clone())>"Состояние"</button>
                            <button type="button" disabled=move||busy.get() on:click=move|_|pair(pair_id.clone(),pair_name.clone())>"Сопряжение"</button>
                            <button type="button" disabled=move||busy.get() on:click=move|_|unpair(unpair_id.clone())>"Отозвать ключ"</button>
                            <button type="button" disabled=move || busy.get() on:click=move |_| {
                                edit.set(Some(node.id.clone()));
                                name.set(node.name.clone());
                                host.set(node.host.clone());
                                port.set(node.port.to_string());
                                error.set(String::new());grant.set(None);status.set(None);selected.set(String::new());
                            }>"Изменить"</button>
                            <button type="button" disabled=move || busy.get()
                                on:click=move |_| remove(id.clone())>"Удалить"</button>
                        </div>
                        <NodeControl id=control_id/>
                    </li>}
                }).collect_view()}</ul>}.into_any()
            })}
            {move||status.get().map(|row|{
                let title=match row.state.as_str(){"online"=>"В сети","offline"=>"Нет свежего отчёта","waiting"=>"Ожидание первого отчёта","expired"=>"Срок ключа истёк",_=>"Не сопряжён"};
                view!{<section class="card status">
                    <h3>{selected.get()} " · " {title}</h3>
                    <p class="muted">"Состояние по отчёту узла; не проверка доступности его клиентских портов."</p>
                    {row.received_at.map(|t|view!{<p>{format!("Последнее получение (Unix UTC): {t}")}</p>})}
                    {row.sample.map(|p|view!{<p>{format!("{} · CPU {} · RAM {} · Uptime {}",p.version,
                        p.cpu_busy_percent.map(|v|format!("{v}%")).unwrap_or("—".into()),
                        p.memory.map(|m|format!("{} / {} МиБ свободно",m.available_bytes/1048576,m.total_bytes/1048576)).unwrap_or("—".into()),
                        p.uptime_seconds.map(|v|format!("{v} с")).unwrap_or("—".into()))}</p>})}
                </section>}
            })}
            {move||grant.get().map(|value|view!{<section class="card status">
                <h3>"Ключ сопряжения — " {selected.get()}</h3>
                <p class="muted">"Действует 30 дней; передайте только администратору выбранного узла. Показывается один раз."</p>
                <label>"Адрес получателя"<textarea readonly rows="2" prop:value=value.endpoint></textarea></label>
                <label>"Секретный ключ"<textarea readonly rows="2" prop:value=value.token></textarea></label>
                <p class="muted">"На узле используйте connect-hub node-heartbeat --endpoint АДРЕС --token-stdin --repeat. Отчёт каждые 30 секунд до остановки или ошибки. Передайте ключ через стандартный ввод; не вставляйте его в командную строку."</p>
                <button type="button" on:click=move|_|grant.set(None)>"Скрыть ключ"</button>
            </section>})}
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
