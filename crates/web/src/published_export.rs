use crate::{api, qr_image_url};
use connect_hub_domain::{PublishedExport, PublishedExportFormat as Format, PublishedExportRequest, PublishedExportState, PublishedSelection, SavedSubscription, SavedSubscriptionDraft, SubscriptionAccessGrant, SubscriptionAccessRequest, SubscriptionAccessState};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[component]
pub(crate) fn PublishedExportCard() -> impl IntoView {
    let state = RwSignal::new(None::<PublishedExportState>);
    let groups = RwSignal::new(Vec::<SavedSubscription>::new());
    let groups_loaded = RwSignal::new(false);
    let name = RwSignal::new(String::new());
    let selection = RwSignal::new(Vec::<PublishedSelection>::new());
    let format = RwSignal::new(Format::Links);
    let output = RwSignal::new(None::<PublishedExport>);
    let grant = RwSignal::new(None::<SubscriptionAccessGrant>);
    let access_status = RwSignal::new(None::<(String, SubscriptionAccessState)>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        selection.set(Vec::new());
        output.set(None);
        grant.set(None);
        access_status.set(None);
        state.set(None);
        groups_loaded.set(false);
        spawn_local(async move {
            match api::get::<PublishedExportState>("/subscriptions/published/clients").await {
                Ok(data) => { let _ = state.try_set(Some(data)); }
                Err(message) => { let _ = error.try_set(message); }
            }
            match api::get::<Vec<SavedSubscription>>("/subscriptions/saved").await {
                Ok(data) => { let _ = groups.try_set(data); let _ = groups_loaded.try_set(true); }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    refresh();

    let generate = move |_| {
        if busy.get_untracked() { return; }
        let entries = selection.get_untracked();
        if entries.is_empty() || entries.len() > 16 || (format.get_untracked() == Format::Qr && entries.len() != 1) { return; }
        let request = PublishedExportRequest {format:format.get_untracked(), entries};
        busy.set(true);
        error.set(String::new());
        output.set(None);
        spawn_local(async move {
            match api::post::<PublishedExport,_>("/subscriptions/published/export", &request).await {
                Ok(value) => { let _ = output.try_set(Some(value)); }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    let save = move |_| {
        if busy.get_untracked() || !groups_loaded.get_untracked() { return; }
        let draft = SavedSubscriptionDraft { name: name.get_untracked(), entries: selection.get_untracked() };
        if draft.name.trim().is_empty() || draft.entries.is_empty() || draft.entries.len() > 16 { return; }
        busy.set(true);
        output.set(None);
        error.set(String::new());
        spawn_local(async move {
            match api::post::<SavedSubscription,_>("/subscriptions/saved", &draft).await {
                Ok(group) => {
                    let _ = groups.try_update(|rows| rows.push(group));
                    let _ = name.try_set(String::new());
                }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="published-export-heading">
            <div class="section-heading">
                <h2 id="published-export-heading">"Экспорт клиентов HTTPS"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>"Обновить список"</button>
            </div>
            <p class="muted">"Выберите до 16 клиентов, ссылки формируются в порядке выбора. Это приватный экспорт, не постоянный URL подписки."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || state.get().map(|data| {
                if !data.available {
                    return view!{<p class="muted" data-published-export-unavailable="true">"Публикация через доверенный HTTPS не настроена."</p>}.into_any();
                }
                if data.clients.is_empty() {
                    return view!{<p class="muted">"Нет подходящих действующих клиентов."</p>}.into_any();
                }
                view!{
                    <div class="component-block">
                        {data.clients.into_iter().map(|item| {
                            let key = item.selection.clone();
                            let checked = key.clone();
                            let disabled = key.clone();
                            let id = key.client_id.clone();
                            view!{
                                <label class="check" data-published-export-client=id>
                                    <input type="checkbox" prop:checked=move || selection.get().contains(&checked)
                                        disabled=move || busy.get() || (selection.get().len() >= 16 && !selection.get().contains(&disabled))
                                        on:change=move |e| {
                                            let enabled = event_target_checked(&e);
                                            selection.update(|rows| {
                                                if enabled && rows.len() < 16 && !rows.contains(&key) { rows.push(key.clone()); }
                                                if !enabled { rows.retain(|entry| entry != &key); }
                                            });
                                            if selection.get_untracked().len() != 1 && format.get_untracked() == Format::Qr { format.set(Format::Links); }
                                            output.set(None);
                                        }/>
                                    {format!("{} · {} · {}", item.protocol.name(),item.connection_name,item.client_name)}
                                </label>
                            }
                        }).collect_view()}
                    </div>
                    <p class="muted">{move || format!("Выбрано: {} из 16", selection.get().len())}</p>
                    <label>"Формат"
                        <select disabled=move || busy.get() prop:value=move || match format.get(){ Format::Links => "links", Format::Base64 => "base64", Format::Qr => "qr"}
                            on:change=move |e| {
                                format.set(match event_target_value(&e).as_str(){ "base64"=>Format::Base64, "qr" if selection.get_untracked().len()==1=>Format::Qr, _=>Format::Links});
                                output.set(None);
                            }>
                            <option value="links">"Ссылки"</option>
                            <option value="base64">"Base64"</option>
                            <option value="qr" disabled=move || selection.get().len()!=1>"QR-код одного клиента"</option>
                        </select>
                    </label>
                    <div class="actions">
                        <button class="primary" type="button" disabled=move || busy.get() || selection.get().is_empty() on:click=generate>"Экспортировать выбранных"</button>
                    </div>
                    <label>"Название для сохранения"
                        <input type="text" maxlength="80" prop:value=move || name.get() disabled=move || busy.get()
                            on:input=move |e| name.set(event_target_value(&e))/>
                    </label>
                    <div class="actions">
                        <button type="button" disabled=move || busy.get() || !groups_loaded.get() || name.get().trim().is_empty() || selection.get().is_empty()
                            on:click=save>"Сохранить подборку"</button>
                    </div>
                }.into_any()
            })}
            <h3>"Сохранённые подборки"</h3>
            <p class="muted">"Подборка хранит только выбранные записи. Удаление подборки не удаляет клиентов. Доступ по токену выдаётся отдельно для интеграций с заголовком Authorization; новый токен заменяет прежний."</p>
            {move || if !groups_loaded.get() {
                view!{<p class="muted">{move || if busy.get() { "Загрузка подборок…" } else { "Список подборок не загружен." }}</p>}.into_any()
            } else if groups.get().is_empty() {
                view!{<p class="muted" data-saved-subscriptions-empty="true">"Нет сохранённых подборок."</p>}.into_any()
            } else {
                view!{<div class="component-block">
                    {groups.get().into_iter().map(|group| {
                        let group_id = group.id.clone();
                        let delete_id = group.id.clone();
                        let status_id = group.id.clone();
                        let check_id = group.id.clone();
                        let issue_id = group.id.clone();
                        let revoke_id = group.id.clone();
                        let count = group.entries.len();
                        let generate_saved = move |_| {
                            if busy.get_untracked() { return; }
                            let endpoint = format!("/subscriptions/saved/{group_id}/export");
                            let chosen = format.get_untracked();
                            if chosen == Format::Qr && count != 1 { return; }
                            busy.set(true);
                            output.set(None);
                            error.set(String::new());
                            spawn_local(async move {
                                match api::post::<PublishedExport,_>(&endpoint, &serde_json::json!({"format": chosen})).await {
                                    Ok(value) => { let _ = output.try_set(Some(value)); }
                                    Err(message) => { let _ = error.try_set(message); }
                                }
                                let _ = busy.try_set(false);
                            });
                        };
                        view!{
                            <div class="component-version" data-saved-subscription=group.id>
                                <strong>{group.name}</strong><span>{format!("Клиентов: {count}")}</span>
                                {move || access_status.get().filter(|(id,_)| id==&status_id).map(|(_,value)| {
                                    if !value.available { "HTTPS-публикация недоступна" }
                                    else if value.expires_at.is_some() && value.url_import_available { "Доступ по токену и ссылке активен" }
                                    else if value.expires_at.is_some() { "Доступ по токену активен" }
                                    else if value.url_import_available { "Нет активной ссылки или токена" }
                                    else { "Нет активного токена" }
                                })}
                                <div class="actions">
                                    <button type="button" disabled=move || busy.get() || (format.get() == Format::Qr && count != 1) on:click=generate_saved>"Экспортировать"</button>
                                    <button type="button" disabled=move || busy.get() on:click=move |_| {
                                        if busy.get_untracked(){return;}
                                        let id=check_id.clone();
                                        let endpoint=format!("/subscriptions/saved/{id}/access");
                                        grant.set(None);
                                        access_status.set(None);
                                        error.set(String::new());
                                        busy.set(true);
                                        spawn_local(async move {
                                            match api::get::<SubscriptionAccessState>(&endpoint).await {
                                                Ok(value)=>{let _=access_status.try_set(Some((id,value)));}
                                                Err(message)=>{let _=error.try_set(message);}
                                            }
                                            let _=busy.try_set(false);
                                        });
                                    }>"Проверить доступ"</button>
                                    <button type="button" disabled=move || busy.get() || !state.get().is_some_and(|x| x.available) on:click=move |_| {
                                        if busy.get_untracked(){return;}
                                        let id=issue_id.clone();
                                        let endpoint=format!("/subscriptions/saved/{id}/access");
                                        grant.set(None);
                                        access_status.set(None);
                                        output.set(None);
                                        grant.set(None);
                                        access_status.set(None);
                                        error.set(String::new());
                                        busy.set(true);
                                        spawn_local(async move {
                                            match api::post::<SubscriptionAccessGrant,_>(&endpoint,&SubscriptionAccessRequest{lifetime_seconds:86400}).await {
                                                Ok(value)=>{
                                                    let _=access_status.try_set(Some((id,SubscriptionAccessState{available:true,url_import_available:value.import_url.is_some(),expires_at:Some(value.expires_at)})));
                                                    let _=grant.try_set(Some(value));
                                                }
                                                Err(message)=>{let _=error.try_set(message);}
                                            }
                                            let _=busy.try_set(false);
                                        });
                                    }>"Выдать новый токен на 24 часа"</button>
                                    <button type="button" disabled=move || busy.get() on:click=move |_| {
                                        if busy.get_untracked(){return;}
                                        let id=revoke_id.clone();
                                        let available=state.get_untracked().is_some_and(|x| x.available);
                                        let endpoint=format!("/subscriptions/saved/{id}/access");
                                        grant.set(None);
                                        access_status.set(None);
                                        error.set(String::new());
                                        busy.set(true);
                                        spawn_local(async move {
                                            match api::delete(&endpoint).await {
                                                Ok(())=>{let _=access_status.try_set(Some((id,SubscriptionAccessState{available,url_import_available:false,expires_at:None})));}
                                                Err(message)=>{let _=error.try_set(message);}
                                            }
                                            let _=busy.try_set(false);
                                        });
                                    }>"Отозвать токен"</button>
                                    <button type="button" disabled=move || busy.get() on:click=move |_| {
                                        if busy.get_untracked() { return; }
                                        let id = delete_id.clone();
                                        let endpoint = format!("/subscriptions/saved/{id}");
                                        output.set(None);
                                        grant.set(None);
                                        access_status.set(None);
                                        error.set(String::new());
                                        busy.set(true);
                                        spawn_local(async move {
                                            match api::delete(&endpoint).await {
                                                Ok(()) => { let _ = groups.try_update(|rows| rows.retain(|row| row.id != id)); }
                                                Err(message) => { let _ = error.try_set(message); }
                                            }
                                            let _ = busy.try_set(false);
                                        });
                                    }>"Удалить подборку"</button>
                                </div>
                            </div>
                        }
                    }).collect_view()}
                </div>}.into_any()
            }}
            {move || grant.get().map(|value| view!{
                <div class="export-output">
                    <p class="muted">"Токен показывается один раз. Он действует 24 часа и позволяет получить только выбранную подборку."</p>
                    {value.import_url.map(|url| view!{
                        <p class="muted">"Ссылка является ключом доступа. Передавайте её только получателю; приложение может сохранить её в истории или журнале."</p>
                        <label>"Ссылка для импорта по HTTPS"<input readonly prop:value=url/></label>
                    })}
                    <label>"Адрес API (HTTPS)"<input readonly prop:value=value.endpoint/></label>
                    <label>"Заголовок Authorization"<textarea readonly rows="2" prop:value=format!("Bearer {}",value.token)/></label>
                    <button type="button" on:click=move |_| grant.set(None)>"Скрыть токен"</button>
                </div>
            })}
            {move || output.get().map(|value| view!{
                <div class="export-output">
                    <p class="muted">"Данные содержат ключи доступа. Передавайте их только владельцам выбранных устройств."</p>
                    {if value.format == Format::Qr {
                        view!{<img class="export-qr" alt="QR-код выбранного клиента HTTPS" src=qr_image_url(&value.data)/>}.into_any()
                    } else {
                        view!{<label>"Данные"<textarea readonly rows="6" prop:value=value.data/></label>}.into_any()
                    }}
                </div>
            })}
        </section>
    }
}
