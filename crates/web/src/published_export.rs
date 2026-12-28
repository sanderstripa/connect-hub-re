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
    let editing=RwSignal::new(None::<String>);
    let lifetime=RwSignal::new(86400i64);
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
        editing.set(None);
        name.set(String::new());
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
            let result=if let Some(id)=editing.get_untracked(){
                api::put::<SavedSubscription,_>(&format!("/subscriptions/saved/{id}"),&draft).await
            }else{api::post::<SavedSubscription,_>("/subscriptions/saved",&draft).await};
            match result {
                Ok(group) => {
                    let _ = groups.try_update(|rows| {rows.retain(|row| row.id!=group.id);rows.push(group);});
                    let _ = name.try_set(String::new());
                    let _ = editing.try_set(None);
                    let _ = grant.try_set(None);
                    let _ = access_status.try_set(None);
                }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="published-export-heading">
            <div class="section-heading">
                <h2 id="published-export-heading">{crate::locale::tr("Экспорт клиентов HTTPS","HTTPS client export")}</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>{crate::locale::tr("Обновить список","Refresh list")}</button>
            </div>
            <p class="muted">{crate::locale::tr("Выберите до 16 клиентов, ссылки формируются в порядке выбора. Сохраните подборку для выдачи отдельной ссылки подписки.","Select up to 16 clients. Links follow selection order. Save a selection to issue a separate subscription URL.")}</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || state.get().map(|data| {
                if !data.available {
                    return view!{<p class="muted" data-published-export-unavailable="true">{crate::locale::tr("Публикация через доверенный HTTPS не настроена.","Trusted HTTPS publication is not configured.")}</p>}.into_any();
                }
                if data.clients.is_empty() {
                    return view!{<p class="muted">{crate::locale::tr("Нет подходящих действующих клиентов.","No eligible active clients.")}</p>}.into_any();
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
                    <label>{crate::locale::tr("Формат","Format")}
                        <select disabled=move || busy.get() prop:value=move || match format.get(){ Format::Links => "links", Format::Base64 => "base64", Format::Qr => "qr"}
                            on:change=move |e| {
                                format.set(match event_target_value(&e).as_str(){ "base64"=>Format::Base64, "qr" if selection.get_untracked().len()==1=>Format::Qr, _=>Format::Links});
                                output.set(None);
                            }>
                            <option value="links">{crate::locale::tr("Ссылки","Links")}</option>
                            <option value="base64">"Base64"</option>
                            <option value="qr" disabled=move || selection.get().len()!=1>{crate::locale::tr("QR-код одного клиента","Single client QR code")}</option>
                        </select>
                    </label>
                    <div class="actions">
                        <button class="primary" type="button" disabled=move || busy.get() || selection.get().is_empty() on:click=generate>{crate::locale::tr("Экспортировать выбранных","Export selected")}</button>
                    </div>
                    <label>{crate::locale::tr("Название для сохранения","Name for saving")}
                        <input type="text" maxlength="80" prop:value=move || name.get() disabled=move || busy.get()
                            on:input=move |e| name.set(event_target_value(&e))/>
                    </label>
                    <div class="actions">
                        <button type="button" disabled=move || busy.get() || !groups_loaded.get() || name.get().trim().is_empty() || selection.get().is_empty()
                            on:click=save>{crate::locale::tr("Сохранить подборку","Save selection")}</button>
                        {move || editing.get().map(|_|view!{
                            <button type="button" disabled=move || busy.get() on:click=move |_|{editing.set(None);name.set(String::new());selection.set(Vec::new());}>{crate::locale::tr("Отмена","Cancel")}</button>
                            <p class="muted">{crate::locale::tr("Изменение состава отзывает прежний токен.","Changing membership revokes the previous token.")}</p>
                        })}
                    </div>
                }.into_any()
            })}
            <h3>{crate::locale::tr("Сохранённые подборки","Saved selections")}</h3>
            <label>{crate::locale::tr("Срок действия новой ссылки","New link lifetime")}
              <select disabled=move || busy.get() on:change=move |e| lifetime.set(event_target_value(&e).parse().unwrap_or(86400))>
                <option value="86400">{crate::locale::tr("1 день","1 day")}</option>
                <option value="604800">{crate::locale::tr("7 дней","7 days")}</option>
                <option value="2592000">{crate::locale::tr("30 дней","30 days")}</option>
                <option value="31536000">{crate::locale::tr("365 дней","365 days")}</option>
              </select>
            </label>
            <p class="muted">{crate::locale::tr("Подборка хранит только выбранные записи. Удаление подборки не удаляет клиентов. Доступ по токену выдаётся отдельно для интеграций с заголовком Authorization; новый токен заменяет прежний.","A selection stores only selected records. Deleting it does not delete clients. Token access is issued separately for integrations using the Authorization header; a new token replaces the previous one.")}</p>
            {move || if !groups_loaded.get() {
                view!{<p class="muted">{move || if busy.get() {crate::locale::tr("Загрузка подборок…","Loading selections…") } else {crate::locale::tr("Список подборок не загружен.","Selections not loaded.") }}</p>}.into_any()
            } else if groups.get().is_empty() {
                view!{<p class="muted" data-saved-subscriptions-empty="true">{crate::locale::tr("Нет сохранённых подборок.","No saved selections.")}</p>}.into_any()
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
                        let edit=group.clone();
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
                                    if !value.available {crate::locale::tr("HTTPS-публикация недоступна","HTTPS publication unavailable") }
                                    else if value.expires_at.is_some() && value.url_import_available {crate::locale::tr("Доступ по токену и ссылке активен","Token and link access active") }
                                    else if value.expires_at.is_some() {crate::locale::tr("Доступ по токену активен","Token access active") }
                                    else if value.url_import_available {crate::locale::tr("Нет активной ссылки или токена","No active link or token") }
                                    else {crate::locale::tr("Нет активного токена","No active token") }
                                })}
                                <div class="actions">
                                    <button type="button" disabled=move || busy.get() || !state.get().is_some_and(|s|s.available) on:click=move |_|{
                                        editing.set(Some(edit.id.clone()));name.set(edit.name.clone());selection.set(edit.entries.clone());
                                        output.set(None);grant.set(None);format.set(Format::Links);
                                    }>{crate::locale::tr("Изменить","Edit")}</button>
                                    <button type="button" disabled=move || busy.get() || (format.get() == Format::Qr && count != 1) on:click=generate_saved>{crate::locale::tr("Экспортировать","Export")}</button>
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
                                    }>{crate::locale::tr("Проверить доступ","Check access")}</button>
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
                                            match api::post::<SubscriptionAccessGrant,_>(&endpoint,&SubscriptionAccessRequest{lifetime_seconds:lifetime.get_untracked()}).await {
                                                Ok(value)=>{
                                                    let _=access_status.try_set(Some((id,SubscriptionAccessState{available:true,url_import_available:value.import_url.is_some(),expires_at:Some(value.expires_at)})));
                                                    let _=grant.try_set(Some(value));
                                                }
                                                Err(message)=>{let _=error.try_set(message);}
                                            }
                                            let _=busy.try_set(false);
                                        });
                                    }>{crate::locale::tr("Выдать новый токен","Issue new token")}</button>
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
                                    }>{crate::locale::tr("Отозвать токен","Revoke token")}</button>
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
                                    }>{crate::locale::tr("Удалить подборку","Delete selection")}</button>
                                </div>
                            </div>
                        }
                    }).collect_view()}
                </div>}.into_any()
            }}
            {move || grant.get().map(|value| view!{
                <div class="export-output">
                    <p class="muted">{crate::locale::tr("Токен показывается один раз. Он действует до указанного срока и позволяет получить только выбранную подборку.","The token is shown once. It is valid until the selected expiry and grants access only to the selected group.")}</p>
                    {value.import_url.map(|url| view!{
                        <p class="muted">{crate::locale::tr("Ссылка является ключом доступа. Передавайте её только получателю; приложение может сохранить её в истории или журнале.","The link is an access credential. Share only with the recipient; apps may save it in history or logs.")}</p>
                        <label>{crate::locale::tr("Ссылка для импорта по HTTPS","HTTPS import link")}<input readonly prop:value=url/></label>
                    })}
                    <label>{crate::locale::tr("Адрес API (HTTPS)","API address (HTTPS)")}<input readonly prop:value=value.endpoint/></label>
                    <label>{crate::locale::tr("Заголовок Authorization","Authorization header")}<textarea readonly rows="2" prop:value=format!("Bearer {}",value.token)/></label>
                    <button type="button" on:click=move |_| grant.set(None)>{crate::locale::tr("Скрыть токен","Hide token")}</button>
                </div>
            })}
            {move || output.get().map(|value| view!{
                <div class="export-output">
                    <p class="muted">{crate::locale::tr("Данные содержат ключи доступа. Передавайте их только владельцам выбранных устройств.","Data contains access credentials. Share only with the owners of the selected devices.")}</p>
                    {if value.format == Format::Qr {
                        view!{<img class="export-qr" alt="QR-код выбранного клиента HTTPS" src=qr_image_url(&value.data)/>}.into_any()
                    } else {
                        view!{<label>{crate::locale::tr("Данные","Data")}<textarea readonly rows="6" prop:value=value.data/></label>}.into_any()
                    }}
                </div>
            })}
        </section>
    }
}
