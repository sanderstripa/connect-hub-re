mod api;
mod icons;
use icons::Icon;
mod config_controls;
mod settings;
mod locale;
mod palette;
mod network;
mod network_policy;
mod private_tunnel;
mod nodes;
mod node_control;
mod published_vless;
mod published_export;
mod host_metrics;
mod overview_keys;
mod overview_actions;
mod command_palette;
mod maintenance;
mod updates;
mod security;
mod mfa;
mod xray_usage;
use settings::{Settings, SettingsSection, Theme};
use connect_hub_domain::{
    ForwardStats, Hy2Credentials, Hy2Profile, Hy2ProfileRequest, Hy2UserStats, AwgCredentials, AwgPeerStats, AwgProfile, AwgProfileRequest, Client, ClientDraft, ClientRevocation, ClientApplyRequest, ClientApplyResult, Connection, ConnectionDraft, ConnectionApplyResult, Identity, MtprotoProfile, MtprotoProfileRequest, MtprotoSecret, MtprotoUserStats, Protocol, RuntimeAction, RuntimeStatus, RuntimePhase, SudokuKeys, SudokuProfile, SudokuProfileRequest, SudokuStats, SudokuDeviceKey, SudokuDeviceKeyRequest, TuicCredentials, TuicProfile, TuicProfileRequest, TuicUserStats,
};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn main() {
    leptos::mount::mount_to_body(App);
}
fn confirm(message: &str) -> bool {
    web_sys::window()
        .and_then(|w| w.confirm_with_message(message).ok())
        .unwrap_or(false)
}
#[component]
fn App() -> impl IntoView {
    if let Some(root)=leptos::leptos_dom::helpers::document().document_element(){let _=root.set_attribute("lang",locale::Language::load().id());}
    let session = RwSignal::new(None::<Identity>);
    let pending = RwSignal::new(true);
    let rotation_notice = RwSignal::new(false);
    let theme = RwSignal::new(Theme::load());
    let palette = RwSignal::new(palette::Palette::load());
    Effect::new(move |_|{
        let dark=theme.get().is_dark();
        let document=leptos::leptos_dom::helpers::document();
        if let Ok(Some(meta))=document.query_selector("meta[name=theme-color]"){
            let _=meta.set_attribute("content",if dark{"#0b0c0e"}else{"#dcdee4"});
        }
    });
    spawn_local(async move {
        session.set(api::get("/auth/session").await.ok());
        pending.set(false);
    });
    view! {
        <main class="app" class:dark=move||theme.get().is_dark() data-palette=move||palette.get().id() style=move||palette.get().style(theme.get().is_dark())>
            {move||if pending.get(){view!{<div class="center"><p>{locale::tr("Подключение…","Connecting…")}</p></div>}.into_any()}
            else if let Some(identity)=session.get(){view!{<Panel identity session theme palette rotation_notice/>}.into_any()}
            else {view!{<Login session rotation_notice/>}.into_any()}}
        </main>
    }
}
#[component]
fn Login(session: RwSignal<Option<Identity>>, rotation_notice: RwSignal<bool>) -> impl IntoView {
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let password_visible=RwSignal::new(false);
    let code=RwSignal::new(String::new());
    let mfa_visible=RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    view! {<div class="center"><form class="login card" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}busy.set(true);error.set(String::new());
        let request=serde_json::json!({"username":username.get_untracked(),"password":password.get_untracked(),"code":code.get_untracked()});password.set(String::new());code.set(String::new());
        spawn_local(async move{match api::post("/auth/login",&request).await {Ok(user)=>{rotation_notice.set(false);if let Some(window)=web_sys::window(){let _=window.location().set_hash("#/");}session.set(Some(user));},Err(e)=>{error.set(e);mfa_visible.set(true)}}busy.set(false);});
    }><div class="login-brand"><span class="wordmark">"Connect.Hub"</span><i aria-hidden="true"></i></div>
        <Show when=move||rotation_notice.get()><p role="status">{locale::tr("Пароль изменён. Войдите с новым паролем.","Password changed. Sign in with your new password.")}</p></Show>
        <label>{locale::tr("Имя пользователя","Username")}<span class="login-field"><Icon name="user"/><input autocomplete="username" placeholder=locale::tr("Логин","Username") required prop:value=move||username.get() on:input=move|e|username.set(event_target_value(&e))/></span></label>
        <label>{locale::tr("Пароль","Password")}<span class="login-field"><Icon name="lock"/><input type=move||if password_visible.get(){"text"}else{"password"} placeholder=locale::tr("Пароль","Password") autocomplete="current-password" required prop:value=move||password.get() on:input=move|e|password.set(event_target_value(&e))/><button class="password-toggle" type="button" aria-label=move||if password_visible.get(){locale::tr("Скрыть пароль","Hide password")}else{locale::tr("Показать пароль","Show password")} on:click=move|_|password_visible.update(|v|*v=!*v)>{move||if password_visible.get(){view!{<Icon name="eye"/>}.into_any()}else{view!{<Icon name="eye-invisible"/>}.into_any()}}</button></span></label>
        <button type="button" class="link" on:click=move|_|mfa_visible.update(|v|*v=!*v)>{locale::tr("Двухфакторная авторизация","Two-factor authentication")}</button>
        <Show when=move||mfa_visible.get()>
            <label>{locale::tr("Код TOTP или резервный код","TOTP or recovery code")}<input autocomplete="one-time-code" prop:value=move||code.get() on:input=move|e|code.set(event_target_value(&e))/></label>
            <button type="button" disabled=move||busy.get() on:click=move|_|{
                if busy.get_untracked(){return} let u=username.get_untracked();let p=password.get_untracked();
                if u.is_empty()||p.is_empty(){error.set("Введите логин и пароль.".into());return}
                password.set(String::new());code.set(String::new());busy.set(true);error.set(String::new());
                spawn_local(async move{match crate::mfa::passkey_login(u,p).await{
                    Ok(user)=>{rotation_notice.set(false);if let Some(w)=web_sys::window(){let _=w.location().set_hash("#/");}session.set(Some(user));},
                    Err(e)=>error.set(e)}busy.set(false);});
            }>"Войти с Passkey"</button>
        </Show>
        <p class="error" role="alert">{move||error.get()}</p><button class="primary" disabled=move||busy.get()>{move||if busy.get(){"Вход…"}else{"Войти"}}</button>
    </form></div>}
}
fn route_from_hash()->(&'static str,Option<SettingsSection>){
    let hash=web_sys::window().and_then(|w|w.location().hash().ok()).unwrap_or_default();
    let mut parts=hash.trim_start_matches('#').trim_start_matches('/').split('/');
    match parts.next().unwrap_or_default(){
        "connections"=>("connections",None),
        "keys"=>("keys",None),
        "updates"=>("updates",None),
        "settings"=>("settings",parts.next().and_then(settings::parse_section)),
        _=>("dashboard",None),
    }
}
#[component]
fn Panel(
    identity: Identity,
    session: RwSignal<Option<Identity>>,
    theme: RwSignal<Theme>,
    palette: RwSignal<palette::Palette>,
    rotation_notice: RwSignal<bool>,
) -> impl IntoView {
    let (initial,initial_section)=route_from_hash();
    let page = RwSignal::new(initial);
    let settings_section=RwSignal::new(initial_section);
    Effect::new(move |_|{
        let selected=page.get();
        let section=settings_section.get();
        let target=match selected{
            "settings"=>section.map(|s|format!("#/settings/{}",settings::section_id(s))).unwrap_or_else(||"#/settings".into()),
            "connections"=>"#/connections".into(),
            "keys"=>"#/keys".into(),
            "updates"=>"#/updates".into(),
            _=>"#/".into(),
        };
        if let Some(window)=web_sys::window(){
            let location=window.location();
            if location.hash().ok().as_deref()!=Some(&target){let _=location.set_hash(&target);window.scroll_to_with_x_and_y(0.0,0.0);}
        }
    });
    let route_listener=leptos::leptos_dom::helpers::window_event_listener(leptos::ev::hashchange,move|_|{
        let (target,section)=route_from_hash();if page.get_untracked()!=target{page.set(target);if let Some(window)=web_sys::window(){window.scroll_to_with_x_and_y(0.0,0.0);}}if settings_section.get_untracked()!=section{settings_section.set(section);}
    });
    on_cleanup(move||route_listener.remove());
    let username = StoredValue::new(identity.username.clone());
    let error = RwSignal::new(String::new());
    let search=RwSignal::new(false);
    let overview_command=RwSignal::new(None::<&'static str>);
    let search_target=RwSignal::new(None::<(String,Option<String>)>);
    let navigate=move|p:&'static str| {
        page.set(p);
        if let Some(window)=web_sys::window(){window.scroll_to_with_x_and_y(0.0,0.0);}
    };
    view! {<div class="shell">
        <header class="hub-header">
            <button type="button" class="hub-brand" on:click=move|_|navigate("dashboard")>"Connect.Hub"</button>
            <nav class="hub-tabs" aria-label=locale::tr("Основная навигация","Main navigation")>
                <button type="button" class:active=move||page.get()=="dashboard" aria-current=move||if page.get()=="dashboard"{"page"}else{"false"} on:click=move|_|navigate("dashboard")><Icon name="dashboard"/> {locale::tr("Обзор","Overview")}</button>
                <button type="button" class:active=move||matches!(page.get(),"connections"|"keys") aria-current=move||if matches!(page.get(),"connections"|"keys"){"page"}else{"false"} on:click=move|_|navigate("connections")><Icon name="link"/> {locale::tr("Подключения","Connections")}</button>
            </nav>
            <div class="hub-utilities">
                <button type="button" data-panel-search="true" title=locale::tr("Поиск","Search") aria-label=locale::tr("Поиск","Search") on:click=move|_|search.update(|v|*v=!*v)><Icon name="search"/></button>
                <button type="button" title=locale::tr("Настройки","Settings") class:active=move||page.get()=="settings" on:click=move|_|{settings_section.set(None);navigate("settings")}><Icon name="setting"/><span class="sr-only">{locale::tr("Настройки","Settings")}</span></button>
                <button type="button" title=locale::tr("Переключить тему","Toggle theme") aria-label=locale::tr("Переключить тему","Toggle theme") on:click=move|_|{let next=if theme.get_untracked().is_dark(){Theme::Light}else{Theme::Dark};theme.set(next);next.store();}>
                    {move||if theme.get().is_dark(){view!{<Icon name="sun"/>}.into_any()}else{view!{<Icon name="moon"/>}.into_any()}}
                </button>
                <a class="hub-github" href="https://github.com/sanderstripa/connect-hub-re" target="_blank" rel="noopener noreferrer" aria-label="GitHub" title="GitHub"><Icon name="github"/></a>
                <button type="button" title=locale::tr("Выйти","Sign out") on:click=move|_|spawn_local(async move{match api::logout().await{Ok(())=>{if let Some(window)=web_sys::window(){let _=window.location().set_hash("");}session.set(None)},Err(e)=>error.set(e)}})><Icon name="logout"/><span class="sr-only">{locale::tr("Выйти","Sign out")}</span></button>
            </div>
        </header>
        <section class="workspace">
        <p class="error" role="alert">{move||error.get()}</p>
        {move||match page.get(){
            "updates"=>view!{<updates::UpdateCenter/>}.into_any(),
            "settings"=>view!{<Settings username=username.get_value() theme palette section=settings_section session rotation_notice open_updates=Callback::new(move|_|navigate("updates"))/>}.into_any(),
            "connections"=>view!{<Connections initial_all_keys=false search_target/>}.into_any(),
            "keys"=>view!{<Connections initial_all_keys=true search_target/>}.into_any(),
            _=>view!{<Overview page settings_section overview_command/>}.into_any(),
        }}
        </section>
        <command_palette::CommandPalette open=search select=Callback::new(move|target|match target{
            command_palette::Destination::Page(p)=>navigate(p),
            command_palette::Destination::Settings(section)=>{settings_section.set(Some(section));navigate("settings");},
            command_palette::Destination::Overview(action)=>{navigate("dashboard");overview_command.set(Some(action));},
            command_palette::Destination::Connection(id,client)=>{search_target.set(Some((id,client)));navigate("connections");},
        })/>
    </div>}
}
#[component]
fn Overview(page:RwSignal<&'static str>,settings_section:RwSignal<Option<SettingsSection>>,overview_command:RwSignal<Option<&'static str>>)->impl IntoView {
    view!{<div class="overview"><h1 class="sr-only">"Обзор"</h1><overview_actions::OverviewBar command=overview_command/><host_metrics::HostMetricsCard page settings_section/></div>}

}
#[component]
fn EngineControl(name: &'static str, endpoint: &'static str, sudoku:bool) -> impl IntoView {
    let status=RwSignal::new(None::<RuntimeStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let refresh=move || {
        busy.set(true);
        spawn_local(async move{
            match api::get(endpoint).await {
                Ok(value)=>{status.set(Some(value));error.set(String::new());},
                Err(e)=>{status.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    let action=move |action:RuntimeAction| {
        if busy.get_untracked(){return;}
        busy.set(true);
        error.set(String::new());
        spawn_local(async move{
            match api::post(endpoint,&action).await {
                Ok(value)=>status.set(Some(value)),
                Err(e)=>{
                    error.set(e);
                    status.set(api::get(endpoint).await.ok());
                }
            }
            busy.set(false);
        });
    };
    let configured=move||status.get().is_some_and(|s|s.phase!=RuntimePhase::NotConfigured);
    let running=move||status.get().is_some_and(|s|s.phase==RuntimePhase::Running);
    view!{<div class="card status"><div class="section-heading"><h2>{name}</h2><button disabled=move||busy.get() on:click=move|_|refresh()><Icon name="reload"/>{crate::locale::tr("Обновить статус","Refresh status")}</button></div>
        <strong>{move||match status.get().map(|s|s.phase){
            Some(RuntimePhase::NotConfigured)=>{crate::locale::tr("Исполняемый файл не задан","Executable not configured")},
            Some(RuntimePhase::Stopped)=>{crate::locale::tr("Остановлен","Stopped")},
            Some(RuntimePhase::Running)=>{crate::locale::tr("Процесс запущен","Process running")},
            Some(RuntimePhase::Failed)=>{crate::locale::tr("Ошибка процесса","Process error")},
            None=>{crate::locale::tr("Статус неизвестен","Status unknown")},
        }}</strong>
        <p class="muted">{move||status.get().map(|s|format!("Подключений в активной конфигурации: {}",s.active_connections)).unwrap_or_default()}</p>
        <p class="muted">{if sudoku{crate::locale::tr("Sudoku слушает все интерфейсы. Запуск разрешён только при явном разрешении оператора. Перед изменением записей остановите ядра.","Sudoku listens on all interfaces. Startup requires explicit operator authorization. Stop the cores before editing records.")}else{crate::locale::tr("Локальный режим. Перед изменением подключений или клиентов остановите ядра. Запущенный процесс не гарантирует доступность каждого протокола.","Local mode. Stop the cores before changing connections or clients. A running process does not guarantee protocol connectivity.")}}</p>
        <p role="status">{move||status.get().and_then(|s|s.message).unwrap_or_default()}</p>
        <p class="error" role="alert">{move||error.get()}</p>
        <div class="actions">
            <button disabled=move||busy.get()||!configured() on:click=move|_|action(RuntimeAction::Validate)>{crate::locale::tr("Проверить конфигурацию","Validate configuration")}</button>
            <button class="primary" disabled=move||busy.get()||!configured()||running() on:click=move|_|{if !sudoku||confirm(crate::locale::tr("Sudoku откроет порт на всех интерфейсах. Запустить в изолированной среде?","Sudoku will open a port on all interfaces. Start in an isolated environment?")){action(RuntimeAction::Start);}}><Icon name="play-circle"/>{crate::locale::tr("Запустить","Start")}</button>
            <button disabled=move||busy.get()||!running() on:click=move|_|{if confirm(crate::locale::tr("Остановить ядро? Все активные подключения будут разорваны.","Stop the core? All active connections will disconnect.")){action(RuntimeAction::Stop);}}><Icon name="poweroff"/>{crate::locale::tr("Остановить","Stop")}</button>
            <button disabled=move||busy.get()||!running() on:click=move|_|{if confirm(crate::locale::tr("Перезапустить ядро? Активные подключения будут разорваны.","Restart the core? Active connections will disconnect.")){action(RuntimeAction::Restart);}}><Icon name="reload"/>{crate::locale::tr("Перезапустить","Restart")}</button>
        </div>
        {move||if sudoku&&running(){Some(view!{<SudokuTraffic/>})}else{None}}
        {move||if endpoint=="/runtime/mtproto"&&running(){Some(view!{<MtprotoTraffic/>})}else{None}}
        {move||if endpoint=="/runtime/tuic"&&running(){Some(view!{<TuicTraffic/>})}else{None}}
        {move||if endpoint=="/runtime/hy2"&&running(){Some(view!{<Hy2Traffic/>})}else{None}}
        {move||if endpoint=="/runtime/wg"&&running(){Some(view!{<WgTraffic/>})}else{None}}
        {move||if endpoint=="/runtime/forward"&&running(){Some(view!{<ForwardTraffic/>})}else{None}}
        {move||if endpoint=="/runtime/awg"&&running(){Some(view!{<AwgTraffic/>})}else{None}}
    </div>}
}
#[component]
fn SudokuTraffic()->impl IntoView{
    let stats=RwSignal::new(None::<SudokuStats>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/sudoku/users").await{
                Ok(v)=>{stats.set(Some(v));error.set(String::new());},
                Err(e)=>{stats.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{<div class="status">
        <div class="section-heading"><h3>"Статистика Sudoku"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="error">{move||error.get()}</p>
        {move||stats.get().map(|s|view!{<p>{format!("Активно: {} из {} · ↑ {} Б/с · ↓ {} Б/с",s.active,s.count,s.up,s.down)}</p>
            {s.users.into_iter().map(|u|view!{<div class="client-row"><div><strong>{u.display_name.unwrap_or(u.name)}</strong><p class="muted">{format!("Соединения: {} · ↑ {} Б · ↓ {} Б",u.conns,u.up_total,u.down_total)}</p></div></div>}).collect_view()}
        })}
    </div>}
}
#[derive(Clone)]
enum ConnectionEdit {
    New,
    Existing(Connection),
}
#[derive(Clone)]
enum ClientEdit {
    New(String),
    Existing(Client),
}
fn refresh_clients(
    selected: RwSignal<Option<String>>,
    clients: RwSignal<Vec<Client>>,
    error: RwSignal<String>,
) {
    let Some(id) = selected.get_untracked() else {
        clients.set(vec![]);
        return;
    };
    spawn_local(async move {
        let result = api::get::<Vec<Client>>(&format!("/connections/{id}/clients")).await;
        if selected.get_untracked().as_deref() == Some(id.as_str()) {
            match result {
                Ok(v) => clients.set(v),
                Err(e) => error.set(e),
            }
        }
    });
}
#[component]
fn Connections(initial_all_keys:bool,search_target:RwSignal<Option<(String,Option<String>)>>) -> impl IntoView {
    let list = RwSignal::new(Vec::<Connection>::new());
    let selected = RwSignal::new(None::<String>);
    let clients = RwSignal::new(Vec::<Client>::new());
    let reload = RwSignal::new(0u64);
    let error = RwSignal::new(String::new());
    let filter=RwSignal::new(String::new());
    let show_all=RwSignal::new(initial_all_keys);
    let editor = RwSignal::new(None::<ConnectionEdit>);
    let client_editor = RwSignal::new(None::<ClientEdit>);
    let profile_editor=RwSignal::new(None::<Client>);
    let export_editor=RwSignal::new(None::<(Client,Protocol)>);
    let search_client=RwSignal::new(None::<String>);
    Effect::new(move |_|{
        let Some((id,client))=search_target.get() else{return};
        if !list.get().iter().any(|c|c.id==id){return;}
        search_target.set(None);search_client.set(client);show_all.set(false);selected.set(Some(id));
        clients.set(Vec::new());refresh_clients(selected,clients,error);
    });

    Effect::new(move |_| {
        let _ = reload.get();
        spawn_local(async move {
            match api::get::<Vec<Connection>>("/connections").await {
                Ok(rows) => {
                    let current = selected.get_untracked();
                    let next = current
                        .filter(|id| rows.iter().any(|c| &c.id == id))
                        .or_else(|| rows.first().map(|c| c.id.clone()));
                    selected.set(next);
                    list.set(rows);
                    refresh_clients(selected, clients, error);
                }
                Err(e) => error.set(e),
            }
        });
    });
    view! {<h1 class="sr-only">"Подключения"</h1>
      <div class="connections-tabs"><button type="button" class:active=move||!show_all.get() on:click=move|_|show_all.set(false)>"Подключения"</button><button type="button" class:active=move||show_all.get() on:click=move|_|show_all.set(true)>"Все ключи"</button></div>
      <Show when=move||show_all.get()><AllKeys selected show_all clients error/></Show>
      <Show when=move||!show_all.get()>
      <p class="error" role="alert">{move||error.get()}</p><div class="connections"><div class="connection-browser">
        <div class="connection-tools"><button class="primary" on:click=move|_|editor.set(Some(ConnectionEdit::New))><Icon name="plus"/>"Создать подключение"</button><input type="search" aria-label="Поиск подключений" placeholder="Поиск" prop:value=move||filter.get() on:input=move|e|filter.set(event_target_value(&e))/></div>
        <div class="connection-list">
        {move||if list.get().is_empty(){Some(view!{<p class="muted">"Нет конфигураций подключений."</p>})}else{None}}
        {move||list.get().into_iter().filter(|c|format!("{} {}",c.config.name,c.config.protocol.name()).to_lowercase().contains(&filter.get().to_lowercase())).map(|c|{let id=c.id.clone();let highlight=id.clone();let edit=c.clone();view!{<div class="connection-row" class:selected=move||selected.get().as_deref()==Some(highlight.as_str())><button class="connection-select" on:click=move|_|{clients.set(vec![]);selected.set(Some(id.clone()));refresh_clients(selected,clients,error);}><strong class="connection-title">{c.config.name}<i title=if c.config.enabled{"Включение запрошено"}else{"Выключено"} class:configured=c.config.enabled></i></strong><span>{format!("{} · {}:{}",c.config.protocol.name().to_uppercase(),c.config.listen,c.config.port)}</span></button><button aria-label="Изменить подключение" on:click=move|_|editor.set(Some(ConnectionEdit::Existing(edit.clone())))><Icon name="edit"/>"Изменить"</button></div>}}).collect_view()}
      </div></div><div class="card detail">
      {move||{let id=selected.get();let row=list.get().into_iter().find(|c|Some(&c.id)==id.as_ref());row.map(|c|{let supported=new_key_supported(&c);let engine=c.config.protocol;let add=c.id.clone();let remove=c.id.clone();view!{<div class="section-heading"><div><h2>{c.config.name}</h2><p class="muted">{format!("{} · {}:{}",c.config.protocol.name(),c.config.listen,c.config.port)}</p></div><button class="danger" on:click=move|_|{if confirm("Удалить подключение и все его записи клиентов?"){let path=format!("/connections/{remove}");spawn_local(async move{match api::delete(&path).await{Ok(())=>reload.update(|n|*n+=1),Err(e)=>error.set(e)}});}}><Icon name="delete"/>"Удалить"</button></div><p class="muted">"Запрошенное состояние: "{if c.config.enabled{"включено"}else{"выключено"}}" · Фактический статус ядра ниже"</p>{primary_protocol(engine).then(||view!{<ConnectionEngine protocol=engine/>})}<div class="section-heading"><h2>"Клиенты"</h2>{if supported{Some(view!{<button class="primary" on:click=move|_|client_editor.set(Some(ClientEdit::New(add.clone())))><Icon name="plus"/>"Создать клиента"</button>}.into_any())}else{Some(view!{<span class="muted">"Coming soon"</span>}.into_any())}}</div>}})}}
      {move||clients.get().into_iter().map(|c|{let edit=c.clone();let profile=c.clone();let export=c.clone();let proto=list.get_untracked().iter().find(|r|r.id==c.connection_id).map(|r|r.config.protocol);let parameters_only=proto==Some(Protocol::Wireguard)&&!c.config.credentials["private_key"].is_string();let export_proto=proto.filter(|p|*p!=Protocol::DokodemoDoor&&!parameters_only);let has_profile=list.get_untracked().iter().any(|r|r.id==c.connection_id&&matches!(r.config.protocol,Protocol::Sudoku|Protocol::Mtproto|Protocol::Tuic|Protocol::Amneziawg|Protocol::Hysteria2|Protocol::Wireguard));let path=format!("/connections/{}/clients/{}",c.connection_id,c.id);let search_id=c.id.clone();let revoke_path=format!("{path}/revoke");let revocable=c.config.enabled&&proto.is_some_and(|p|matches!(p,Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http|Protocol::Sudoku|Protocol::Mtproto));view!{<div class="client-row" data-search-client=move||(search_client.get().as_deref()==Some(search_id.as_str())).to_string()><div><strong>{c.config.name}</strong><p class="muted">{if c.config.enabled{"Включён"}else{"Выключен"}}</p></div><button on:click=move|_|client_editor.set(Some(ClientEdit::Existing(edit.clone())))><Icon name="edit"/>"Изменить"</button>{if has_profile{Some(view!{<button on:click=move|_|profile_editor.set(Some(profile.clone()))>{if parameters_only{"Параметры"}else{"Профиль"}}</button>})}else{None}}{export_proto.map(|proto|view!{<button on:click=move|_|export_editor.set(Some((export.clone(),proto)))><Icon name="qrcode"/>"Экспорт"</button>})}{revocable.then(||view!{<button on:click=move|_|{if confirm("Отозвать ключ? Активное ядро может перезапуститься. Другие ядра не будут изменены."){let p=revoke_path.clone();spawn_local(async move{match api::post::<ClientRevocation,_>(&p,&()).await{Ok(result)=>{reload.update(|n|*n+=1);if result.restart_needed{error.set("Ключ отозван. Возобновление работы ядра не подтверждено; проверьте его состояние.".into());}else{error.set(String::new());}},Err(e)=>error.set(e)}});}}>"Отозвать"</button>})}<button class="danger" on:click=move|_|{if confirm("Удалить запись клиента?"){let p=path.clone();spawn_local(async move{match api::delete(&p).await{Ok(())=>reload.update(|n|*n+=1),Err(e)=>error.set(e)}});}}><Icon name="delete"/>"Удалить"</button></div>}}).collect_view()}
      </div></div>
      </Show>
      {move||editor.get().map(|value|view!{<ConnectionEditor value editor reload parent_error=error/>})}
      {move||client_editor.get().map(|value|{
          let id=match &value{ClientEdit::New(id)=>id,ClientEdit::Existing(c)=>&c.connection_id};
          let is_sudoku=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Sudoku);
          let is_mtproto=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Mtproto);
          let is_tuic=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Tuic);
          let is_awg=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Amneziawg);
          let is_hy2=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Hysteria2);
          let is_wg=list.get_untracked().iter().any(|r|&r.id==id&&r.config.protocol==Protocol::Wireguard);
          let client_protocol=list.get_untracked().iter().find(|r|&r.id==id).map(|r|r.config.protocol);
          view!{<ClientEditor value editor=client_editor reload parent_error=error is_sudoku is_mtproto is_tuic is_awg is_hy2 is_wg client_protocol/>}
      })}
      {move||export_editor.get().map(|(client,proto)|view!{<ExportEditor client proto editor=export_editor/>})}
      {move||profile_editor.get().map(|client|{let proto=list.get_untracked().iter().find(|r|r.id==client.connection_id).map(|r|r.config.protocol);match proto{Some(Protocol::Wireguard)=>view!{<WgProfileEditor client editor=profile_editor/>}.into_any(),Some(Protocol::Hysteria2)=>view!{<Hy2ProfileEditor client editor=profile_editor/>}.into_any(),Some(Protocol::Amneziawg)=>view!{<AwgProfileEditor client editor=profile_editor/>}.into_any(),Some(Protocol::Tuic)=>view!{<TuicProfileEditor client editor=profile_editor/>}.into_any(),Some(Protocol::Mtproto)=>view!{<MtprotoProfileEditor client editor=profile_editor/>}.into_any(),_=>view!{<ProfileEditor client editor=profile_editor/>}.into_any()}})}
    }
}
#[component]
fn AllKeys(selected:RwSignal<Option<String>>,show_all:RwSignal<bool>,clients:RwSignal<Vec<Client>>,error:RwSignal<String>)->impl IntoView {
    let rows=RwSignal::new(Vec::<(String,String,Client)>::new());
    let filter=RwSignal::new(String::new());
    let loading=RwSignal::new(true);
    let incomplete=RwSignal::new(false);
    spawn_local(async move{
        let mut values=Vec::new();
        let connections=api::get::<Vec<Connection>>("/connections").await;
        match connections {
            Ok(items)=>for c in items {
                match api::get::<Vec<Client>>(&format!("/connections/{}/clients",c.id)).await{
                    Ok(users)=>values.extend(users.into_iter().map(|u|(c.id.clone(),c.config.name.clone(),u))),
                    Err(_)=>{let _=incomplete.try_set(true);}
                }
            },
            Err(_)=>{let _=incomplete.try_set(true);}
        }
        let _=rows.try_set(values);let _=loading.try_set(false);
    });
    view!{<section class="card all-keys">
        <div class="section-heading"><h2>"Все ключи"</h2><input aria-label="Поиск ключей" type="search" placeholder="Поиск" prop:value=move||filter.get() on:input=move|e|filter.set(event_target_value(&e))/></div>
        <Show when=move||loading.get()><p class="muted">"Загрузка…"</p></Show>
        <Show when=move||incomplete.get()><p class="error">"Не удалось получить все ключи."</p></Show>
        {move||{
            let query=filter.get().to_lowercase();
            let matches=rows.get().into_iter().filter(|(_,name,client)|format!("{name} {}",client.config.name).to_lowercase().contains(&query)).collect::<Vec<_>>();
            if matches.is_empty()&&!loading.get(){view!{<p class="muted">"Нет ключей"</p>}.into_any()}
            else{view!{<div class="all-keys-list">{matches.into_iter().map(|(id,name,c)|view!{
                <button class="client-row" on:click=move|_|{selected.set(Some(id.clone()));clients.set(Vec::new());refresh_clients(selected,clients,error);show_all.set(false);}><div><strong>{c.config.name}</strong><p class="muted">{name}</p></div><span class="muted">{if c.config.enabled{"Включён"}else{"Выключен"}}</span><Icon name="right"/></button>
            }).collect_view()}</div>}.into_any()}
        }}
    </section>}
}
#[component]
fn ConnectionEngine(protocol:Protocol)->impl IntoView{
    let path=match protocol{Protocol::Vless=>"/runtime/xray",Protocol::Sudoku=>"/runtime/sudoku",_=>"/runtime/mtproto"};
    let status=RwSignal::new(None::<RuntimeStatus>);
    let busy=RwSignal::new(false);let error=RwSignal::new(String::new());
    let refresh=move||{spawn_local(async move{match api::get(path).await{Ok(v)=>{let _=status.try_set(Some(v));},Err(e)=>{let _=error.try_set(e);}}});};
    refresh();
    view!{<div class="config-group">
        <p role="status">{move||status.get().map(|s|format!("{} · {}",match s.phase{RuntimePhase::NotConfigured=>"Ядро не установлено",RuntimePhase::Stopped=>"Остановлено",RuntimePhase::Running=>"Запущено",RuntimePhase::Failed=>"Ошибка"},s.message.unwrap_or_default())).unwrap_or_default()}</p>
        <div class="actions">
            {["validate","start","stop","restart"].into_iter().map(|action|view!{<button type="button" disabled=move||busy.get() on:click=move|_|{
                if busy.get_untracked(){return;}
                if matches!(action,"stop"|"restart")&&!confirm("Операция затронет все подключения этого ядра. Продолжить?"){return;}
                busy.set(true);error.set(String::new());spawn_local(async move{
                    match api::post::<RuntimeStatus,_>(path,&action).await{Ok(v)=>{let _=status.try_set(Some(v));},Err(e)=>{let _=error.try_set(e);}}
                    let _=busy.try_set(false);
                });
            }>{match action{"validate"=>"Проверить","start"=>"Запустить","stop"=>"Остановить",_=>"Перезапустить"}}</button>}).collect_view()}
            <button type="button" on:click=move|_|refresh()>"Обновить статус"</button>
        </div><p class="error" role="alert">{move||error.get()}</p>
    </div>}
}
fn primary_protocol(p:Protocol)->bool{matches!(p,Protocol::Vless|Protocol::Mtproto|Protocol::Sudoku)}
fn new_key_supported(c:&Connection)->bool{
    primary_protocol(c.config.protocol)&&(c.config.protocol!=Protocol::Vless||c.config.settings["transport"]["network"]=="xhttp")
}
fn primary_defaults(p:&str)->(String,String,serde_json::Value){
    match p {
        "sudoku"=>("::".into(),"8444".into(),serde_json::json!({})),
        "mtproto"=>("127.0.0.1".into(),"8445".into(),serde_json::json!({})),
        _=>("127.0.0.1".into(),"8443".into(),serde_json::json!({"transport":{"network":"xhttp","path":"/","mode":"auto"},"security":{"type":"reality","target":"","server_names":[],"private_key":"","short_ids":[]}})),
    }
}
#[component]
fn ConnectionEditor(
    value: ConnectionEdit,
    editor: RwSignal<Option<ConnectionEdit>>,
    reload: RwSignal<u64>,
    parent_error: RwSignal<String>,
) -> impl IntoView {
    let (id, initial) = match value {
        ConnectionEdit::New => (
            None,
            ConnectionDraft {
                name: String::new(),
                protocol: Protocol::Vless,
                listen: "127.0.0.1".parse().unwrap(),
                port: 8443,
                enabled: false,
                settings: primary_defaults("vless").2,
            },
        ),
        ConnectionEdit::Existing(c) => (Some(c.id), c.config),
    };
    let creating=id.is_none();
    let can_apply=id.is_some()&&initial.enabled&&matches!(initial.protocol,Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http|Protocol::Sudoku|Protocol::Mtproto);
    let initial_protocol=initial.protocol;
    let apply=RwSignal::new(false);
    let name = RwSignal::new(initial.name);
    let protocol = RwSignal::new(initial.protocol.name().to_owned());
    let listen = RwSignal::new(initial.listen.to_string());
    let port = RwSignal::new(initial.port.to_string());
    let enabled = RwSignal::new(initial.enabled);
    let settings =
        RwSignal::new(serde_json::to_string_pretty(&initial.settings).unwrap_or_default());
    let error = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let keys=RwSignal::new(None::<SudokuKeys>);
    view! {<div class="overlay"><form class="card modal" on:submit=move|event|{event.prevent_default();if busy.get_untracked(){return;}let draft=(||->Result<ConnectionDraft,String>{let draft=ConnectionDraft{name:name.get_untracked(),protocol:protocol.get_untracked().parse().map_err(|e:connect_hub_domain::ValidationError|e.to_string())?,listen:listen.get_untracked().parse().map_err(|_|"Некорректный IP-адрес".to_owned())?,port:port.get_untracked().parse().map_err(|_|"Некорректный порт".to_owned())?,enabled:enabled.get_untracked(),settings:serde_json::from_str(&settings.get_untracked()).map_err(|e|e.to_string())?};draft.validate().map_err(|e|e.to_string())?;if creating&&(!primary_protocol(draft.protocol)||(draft.protocol==Protocol::Vless&&(draft.settings["transport"]["network"]!="xhttp"||!matches!(draft.settings["security"]["type"].as_str(),Some("tls"|"reality"))))){return Err("Coming soon — VLESS/XHTTP + TLS или REALITY, Sudoku и MTProto".into());}Ok(draft)})();match draft{Err(e)=>error.set(e),Ok(draft)=>{let id=id.clone();let live=can_apply&&apply.get_untracked()&&draft.enabled&&draft.protocol==initial_protocol;if live&&!confirm("Применить изменения с возможным перезапуском выбранного ядра?"){return;}busy.set(true);spawn_local(async move{if live{if let Some(id)=id{match api::post::<ConnectionApplyResult,_>(&format!("/connections/{id}/apply"),&draft).await{Ok(result)=>{parent_error.set(if result.restart_needed{"Настройки сохранены, но работа ядра не подтверждена. Проверьте его состояние.".into()}else{String::new()});editor.set(None);reload.update(|n|*n+=1);},Err(e)=>error.set(e)}}busy.set(false);return;}let result:Result<Connection,String>=if let Some(id)=id{api::put(&format!("/connections/{id}"),&draft).await}else{api::post("/connections",&draft).await};match result{Ok(_)=>{editor.set(None);reload.update(|n|*n+=1);},Err(e)=>error.set(e)}busy.set(false);});}}}>
      <h2>"Конфигурация подключения"</h2><label>"Название"<input required prop:value=move||name.get() on:input=move|e|name.set(event_target_value(&e))/></label>
      <label>"Протокол"<select prop:value=move||protocol.get() disabled=!creating on:change=move|e|{let p=event_target_value(&e);if p.parse::<Protocol>().is_ok_and(primary_protocol){let (ip,n,v)=primary_defaults(&p);protocol.set(p);listen.set(ip);port.set(n);settings.set(serde_json::to_string_pretty(&v).unwrap_or_default());}}>{Protocol::ALL.into_iter().map(|p|view!{<option value=p.name() disabled=creating&&!primary_protocol(p)>{if primary_protocol(p)||!creating{p.name().to_owned()}else{format!("{} — Coming soon",p.name())}}</option>}).collect_view()}</select></label>
      <div class="fields"><label>"Адрес"<input required prop:value=move||listen.get() on:input=move|e|listen.set(event_target_value(&e))/></label><label>"Порт"<input type="number" min="1" max="65535" required prop:value=move||port.get() on:input=move|e|port.set(event_target_value(&e))/></label></div>
      <label class="check"><input type="checkbox" prop:checked=move||enabled.get() on:change=move|e|enabled.set(event_target_checked(&e))/>"Запросить включение"</label>
      <config_controls::ConnectionControls raw=settings protocol primary_only=creating/>
      {move||if protocol.get()=="vless"&&settings.get().contains("\"reality\""){Some(view!{
        <button type="button" disabled=move||busy.get() on:click=move|_|{
          let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&settings.get_untracked())else{return;};
          if config["security"]["private_key"].as_str().is_some_and(|s|!s.is_empty())&&!confirm("Заменить ключ REALITY?"){return;}
          busy.set(true);spawn_local(async move{match api::post::<serde_json::Value,_>("/runtime/xray/reality-keys",&()).await{
            Ok(k)=>{config["security"]["private_key"]=k["private_key"].clone();config["security"]["short_ids"]=serde_json::json!([k["short_id"].clone()]);settings.set(serde_json::to_string_pretty(&config).unwrap_or_default());},
            Err(e)=>error.set(e)}busy.set(false);});
        }>"Создать ключ REALITY и Short ID"</button>
      })}else{None}}
      <details class="advanced-config"><summary>"Дополнительная конфигурация (JSON)"</summary><textarea data-advanced-json="settings" rows="5" prop:value=move||settings.get() on:input=move|e|settings.set(event_target_value(&e))></textarea></details>
      {move||if protocol.get()=="amneziawg"{Some(view!{
        <p class="muted">"AmneziaWG: только изолированная сеть Linux. Генератор создаёт новый ключ сервера и параметры AWG 3.1. Установите адрес 0.0.0.0. Клиенты используют отдельные адреса из заданной подсети; внешний интернет-маршрут пока не поддерживается."</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            if settings.get_untracked().trim()!="{}"&&!confirm("Заменить настройки и ключи AWG? Существующие профили перестанут работать."){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<serde_json::Value,_>("/runtime/awg/settings",&()).await{
                    Ok(v)=>{settings.set(serde_json::to_string_pretty(&v).unwrap_or_default());listen.set("0.0.0.0".into());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать настройки AmneziaWG"</button>
      })}else{None}}
      {move||if protocol.get()=="wireguard"{Some(view!{
        <p class="muted">"WireGuard: только изолированная сеть Linux. Генератор создаёт стандартный ключ сервера без обфускации. Установите адрес 0.0.0.0. Клиенты используют отдельные адреса из заданной подсети; внешний интернет-маршрут пока не поддерживается."</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            if settings.get_untracked().trim()!="{}"&&!confirm("Заменить настройки и ключи WireGuard? Существующие профили перестанут работать."){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<serde_json::Value,_>("/runtime/wg/settings",&()).await{
                    Ok(v)=>{settings.set(serde_json::to_string_pretty(&v).unwrap_or_default());listen.set("0.0.0.0".into());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать настройки WireGuard"</button>
      })}else{None}}
      {move||if protocol.get()=="dokodemo-door"{Some(view!{
        <p class="muted">"Фиксированная переадресация TCP/UDP только на явно разрешённый локальный адрес и порт. Нет аутентификации клиентов; не добавляйте записи клиентов к этому подключению."</p>
        <button type="button" on:click=move|_|{if settings.get_untracked().trim()=="{}"||confirm("Заменить JSON настроек шаблоном DokodemoDoor?"){settings.set(serde_json::to_string_pretty(&serde_json::json!({"address":"127.0.0.1","port":8081,"network":"tcp,udp","max_flows":16})).unwrap_or_default());}}>"Шаблон DokodemoDoor"</button>
      })}else{None}}
      {move||if protocol.get()=="hysteria2"{Some(view!{
        <p class="muted">"Hysteria2: локальный UDP-порт или один разрешённый оператором адрес, один клиент на порт, обязательная проверка TLS. Укажите SNI сертификата."</p>
        <button type="button" on:click=move|_|{if settings.get_untracked().trim()=="{}"||confirm("Заменить JSON настроек шаблоном Hysteria2?"){settings.set(serde_json::to_string_pretty(&serde_json::json!({"sni":"example.com","udp_enabled":true,"max_connections":64})).unwrap_or_default());}}>"Шаблон Hysteria2"</button>
      })}else{None}}
      {move||if protocol.get()=="tuic"{Some(view!{
        <p class="muted">"TUIC v5: TLS с доверенным сертификатом; локальный UDP-порт. Укажите SNI, соответствующий сертификату. Накопительные квоты и будущие сроки истечения пока не поддерживаются."</p>
        <button type="button" on:click=move|_|{if settings.get_untracked().trim()=="{}"||confirm("Заменить JSON настроек шаблоном TUIC?"){settings.set(serde_json::to_string_pretty(&serde_json::json!({"sni":"example.com","congestion_control":"bbr","alpn":["h3","spdy/3.1"],"udp_relay_mode":"native"})).unwrap_or_default());}}>"Шаблон TUIC"</button>
      })}else{None}}
      {move||if protocol.get()=="mtproto"{Some(view!{
        <p class="muted">"MTProto: FakeTLS либо WEB через доверенный HTTPS-прокси. Один активный вход; накопительные квоты не поддерживаются."</p>
        <button type="button" on:click=move|_|{if settings.get_untracked().trim()=="{}"||confirm("Заменить JSON настроек шаблоном MTProto?"){settings.set(serde_json::to_string_pretty(&serde_json::json!({"fake_tls_domain":"example.com"})).unwrap_or_default());}}>"Шаблон MTProto"</button>
        <button type="button" on:click=move|_|{if settings.get_untracked().trim()=="{}"||confirm("Заменить настройки на WEB?"){settings.set(serde_json::to_string_pretty(&serde_json::json!({"web":{"host":"","public_addr":"","base_path":"telegram/web","decoy":"127.0.0.1:18081","carrier":"https"}})).unwrap_or_default());listen.set("127.0.0.1".into());port.set("18080".into());}}>"Шаблон MTProto WEB"</button>
      })}else{None}}
      {move||if protocol.get()=="sudoku"{Some(view!{
        <p class="muted">"Sudoku требует адрес :: (все интерфейсы); активация возможна только с явным разрешением оператора."</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&settings.get_untracked()) else{error.set("Исправьте JSON конфигурации".into());return;};
            if !config.is_object(){error.set("Настройки должны быть JSON-объектом".into());return;}
            if config.get("master_public_key").is_some()&&!confirm("Заменить публичный ключ? Существующие клиенты могут перестать работать."){return;}
            busy.set(true);keys.set(None);
            spawn_local(async move{
                match api::post::<SudokuKeys,_>("/runtime/sudoku/keys",&()).await{
                    Ok(value)=>{config["master_public_key"]=serde_json::json!(value.master_public_key.clone());settings.set(serde_json::to_string_pretty(&config).unwrap_or_default());keys.set(Some(value));error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать набор ключей Sudoku"</button>
        {move||keys.get().map(|bundle|view!{<p class="muted">"Сохраните приватные ключи отдельно в защищённом месте. Первый ключ клиента можно использовать при добавлении устройства: поле key в учетных данных. Мастер-ключ не сохраняется автоматически."</p>
            <label>"Приватный мастер-ключ"<textarea readonly rows="2" prop:value=bundle.master_private_key></textarea></label>
            <label>"Приватный ключ устройства"<textarea readonly rows="3" prop:value=bundle.client_private_key></textarea></label>
            <button type="button" on:click=move|_|keys.set(None)>"Скрыть ключи"</button>
        })}
      })}else{None}}
      {can_apply.then(||view!{<label class="check"><input type="checkbox" disabled=move||busy.get()||!enabled.get()||protocol.get()!=initial_protocol.name() prop:checked=move||apply.get()&&enabled.get()&&protocol.get()==initial_protocol.name() on:change=move|e|apply.set(event_target_checked(&e))/>"Применить к запущенному ядру"</label>})}
      <p class="muted">{move||if can_apply&&apply.get()&&enabled.get()&&protocol.get()==initial_protocol.name(){"Кандидат будет проверен перед перезапуском выбранного ядра."}else{"Сохранение не открывает порт. Проверка и запуск — на главной."}}</p><p class="error" role="alert">{move||error.get()}</p>
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Отмена"</button><button class="primary" disabled=move||busy.get()>"Сохранить"</button></div>
    </form></div>}
}
#[component]
fn ClientEditor(
    value: ClientEdit,
    editor: RwSignal<Option<ClientEdit>>,
    reload: RwSignal<u64>,
    parent_error: RwSignal<String>,
    is_sudoku:bool,
    is_mtproto:bool,
    is_tuic:bool,
    is_awg:bool,
    is_hy2:bool,
    is_wg:bool,
    client_protocol: Option<Protocol>,
) -> impl IntoView {
    let (connection, id, initial) = match value {
        ClientEdit::New(c) => (
            c,
            None,
            ClientDraft {
                name: String::new(),
                enabled: true,
                quota_bytes: None,
                expires_at: None,
                credentials: serde_json::json!({}),
            },
        ),
        ClientEdit::Existing(c) => (c.connection_id, Some(c.id), c.config),
    };
    let new_client=id.is_none();
    let key_path=format!("/connections/{connection}/sudoku-device-key");
    let master=RwSignal::new(String::new());
    let name = RwSignal::new(initial.name);
    let enabled = RwSignal::new(initial.enabled);
    let quota = RwSignal::new(
        initial
            .quota_bytes
            .map(|n| n.to_string())
            .unwrap_or_default(),
    );
    let expires = RwSignal::new(
        initial
            .expires_at
            .map(|n| n.to_string())
            .unwrap_or_default(),
    );
    let credentials =
        RwSignal::new(serde_json::to_string_pretty(&initial.credentials).unwrap_or_default());
    let error = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let apply = RwSignal::new(false);
    let can_apply=client_protocol.is_some_and(|p|matches!(p,Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http|Protocol::Sudoku|Protocol::Mtproto));
    view! {<div class="overlay"><form class="card modal" on:submit=move|event|{event.prevent_default();if busy.get_untracked(){return;}let draft=(||->Result<ClientDraft,String>{fn number(s:String)->Result<Option<i64>,String>{if s.trim().is_empty(){Ok(None)}else{s.parse::<i64>().map(Some).map_err(|_|"Некорректное число".into())}}let draft=ClientDraft{name:name.get_untracked(),enabled:enabled.get_untracked(),quota_bytes:number(quota.get_untracked())?,expires_at:number(expires.get_untracked())?,credentials:serde_json::from_str(&credentials.get_untracked()).map_err(|e|e.to_string())?};draft.validate().map_err(|e|e.to_string())?;Ok(draft)})();match draft{Err(e)=>error.set(e),Ok(mut draft)=>{let path=format!("/connections/{connection}/clients");let id=id.clone();let live=can_apply&&apply.get_untracked()&&draft.enabled;if live&&!confirm("Применить ключ с возможным перезапуском выбранного ядра?"){return;}busy.set(true);spawn_local(async move{if new_client&&client_protocol==Some(Protocol::Vless)&&draft.credentials["id"].as_str().is_none_or(str::is_empty){match api::post::<serde_json::Value,_>("/runtime/xray/uuid",&()).await{Ok(v)=>draft.credentials["id"]=v["id"].clone(),Err(e)=>{error.set(e);busy.set(false);return;}}}if live{match api::post::<ClientApplyResult,_>(&format!("{path}/apply"),&ClientApplyRequest{client_id:id,draft}).await{Ok(result)=>{editor.set(None);reload.update(|n|*n+=1);parent_error.set(if result.rolled_back{if result.restart_needed{"Новый ключ отключён после ошибки применения; восстановление ядра не подтверждено.".into()}else{"Новый ключ отключён после ошибки применения; прежняя конфигурация восстановлена.".into()}}else if result.restart_needed{"Ключ сохранён, но работа ядра не подтверждена. Проверьте состояние ядра.".into()}else{String::new()});},Err(e)=>error.set(e)}busy.set(false);return;}let result:Result<Client,String>=if let Some(id)=id{api::put(&format!("{path}/{id}"),&draft).await}else{api::post(&path,&draft).await};match result{Ok(_)=>{editor.set(None);reload.update(|n|*n+=1);},Err(e)=>error.set(e)}busy.set(false);});}}}>
      <h2>"Конфигурация клиента"</h2><label>"Название"<input required prop:value=move||name.get() on:input=move|e|name.set(event_target_value(&e))/></label><label class="check"><input type="checkbox" prop:checked=move||enabled.get() on:change=move|e|enabled.set(event_target_checked(&e))/>"Включён"</label>
      <label>{if is_sudoku{crate::locale::tr("Месячный лимит, байт (кратно 1 000 000 000)","Monthly quota, bytes (multiples of 1,000,000,000)")}else{crate::locale::tr("Лимит, байт (необязательно)","Quota, bytes (optional)")}}<input type="number" min="0" step=if is_sudoku{"1000000000"}else{"1"} prop:value=move||quota.get() on:input=move|e|quota.set(event_target_value(&e))/></label><label>"Истечение, Unix-время (необязательно)"<input type="number" min="0" prop:value=move||expires.get() on:input=move|e|expires.set(event_target_value(&e))/></label>
      {if client_protocol==Some(Protocol::Vless){Some(view!{
        <p class="muted">{crate::locale::tr("Для VLESS/XHTTP лимит накопительный; отключение по счётчикам допускает перерасход между измерениями.","VLESS/XHTTP uses a cumulative sampled quota; traffic between samples can exceed the limit.")}</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{return;};
            if config["id"].as_str().is_some_and(|s|!s.is_empty())&&!confirm("Заменить UUID клиента?"){return;}
            busy.set(true);spawn_local(async move{match api::post::<serde_json::Value,_>("/runtime/xray/uuid",&()).await{
                Ok(v)=>{config["id"]=v["id"].clone();credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());},Err(e)=>error.set(e)
            }busy.set(false);});
        }>"Создать UUID VLESS"</button>
      })}else{None}}
      {if is_sudoku{Some(view!{
        <label>"Приватный мастер-ключ для создания нового устройства"<input type="password" autocomplete="off" prop:value=move||master.get() on:input=move|e|master.set(event_target_value(&e))/></label>
        <button type="button" disabled=move||busy.get()||master.get().is_empty() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if config.get("key").is_some()&&!confirm("Заменить ключ этого устройства?"){return;}
            let request=SudokuDeviceKeyRequest{master_private_key:master.get_untracked()};master.set(String::new());
            let path=key_path.clone();busy.set(true);
            spawn_local(async move{
                match api::post::<SudokuDeviceKey,_>(&path,&request).await{
                    Ok(key)=>{config["key"]=serde_json::json!(key.client_private_key);credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать ключ устройства"</button>
      })}else{None}}
      {if is_mtproto{Some(view!{
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if config.get("secret").is_some()&&!confirm("Заменить секрет MTProto?"){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<MtprotoSecret,_>("/runtime/mtproto/secret",&()).await{
                    Ok(secret)=>{config["secret"]=serde_json::json!(secret.secret);credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать секрет MTProto"</button>
      })}else{None}}
      {if is_awg{Some(view!{
        <p class="muted">"Назначьте уникальный IPv4-адрес клиента в подсети подключения; адрес сервера и широковещательный адрес исключены."</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if config.get("private_key").is_some()&&!confirm("Заменить ключи AmneziaWG этого клиента?"){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<AwgCredentials,_>("/runtime/awg/credentials",&()).await{
                    Ok(key)=>{
                        config["private_key"]=serde_json::json!(key.private_key);config["public_key"]=serde_json::json!(key.public_key);config["preshared_key"]=serde_json::json!(key.preshared_key);
                        if config.get("address").is_none(){config["address"]=serde_json::json!("10.77.0.2");}
                        credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());
                    },
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать ключи AmneziaWG"</button>
      })}else{None}}
      {if is_wg{Some(view!{
        <p class="muted">"Назначьте уникальный IPv4-адрес клиента в подсети подключения; адрес сервера и широковещательный адрес исключены."</p>
        <p class="muted">"Для ключа, созданного на устройстве, укажите в JSON только public_key и address; private_key не передавайте панели. preshared_key необязателен. Полный профиль доступен только при сохранённом private_key."</p>
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if config.get("public_key").is_some()&&!confirm("Заменить ключи WireGuard этого клиента?"){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<AwgCredentials,_>("/runtime/wg/credentials",&()).await{
                    Ok(key)=>{
                        config["private_key"]=serde_json::json!(key.private_key);config["public_key"]=serde_json::json!(key.public_key);config["preshared_key"]=serde_json::json!(key.preshared_key);
                        if config.get("address").is_none(){config["address"]=serde_json::json!("10.78.0.2");}
                        credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());
                    },
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать ключи WireGuard"</button>
      })}else{None}}
      {if is_hy2{Some(view!{
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if config.get("auth").is_some()&&!confirm("Заменить токен Hysteria2?"){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<Hy2Credentials,_>("/runtime/hy2/credentials",&()).await{
                    Ok(key)=>{config["auth"]=serde_json::json!(key.auth);credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать токен Hysteria2"</button>
      })}else{None}}
      {if is_tuic{Some(view!{
        <button type="button" disabled=move||busy.get() on:click=move|_|{
            if busy.get_untracked(){return;}
            let Ok(mut config)=serde_json::from_str::<serde_json::Value>(&credentials.get_untracked())else{error.set("Исправьте JSON учетных данных".into());return;};
            if !config.is_object(){error.set("Учетные данные должны быть JSON-объектом".into());return;}
            if (config.get("uuid").is_some()||config.get("password").is_some())&&!confirm("Заменить UUID и пароль TUIC?"){return;}
            busy.set(true);
            spawn_local(async move{
                match api::post::<TuicCredentials,_>("/runtime/tuic/credentials",&()).await{
                    Ok(key)=>{config["uuid"]=serde_json::json!(key.uuid);config["password"]=serde_json::json!(key.password);credentials.set(serde_json::to_string_pretty(&config).unwrap_or_default());error.set(String::new());},
                    Err(e)=>error.set(e)
                }
                busy.set(false);
            });
        }>"Создать UUID и пароль TUIC"</button>
      })}else{None}}
      <config_controls::CredentialControls raw=credentials protocol=client_protocol/><details class="advanced-config"><summary>"Дополнительные учётные данные (JSON)"</summary><label>"Учетные данные (JSON)"<textarea data-advanced-json="credentials" rows="5" prop:value=move||credentials.get() on:input=move|e|credentials.set(event_target_value(&e))></textarea></label></details><p class="error" role="alert">{move||error.get()}</p>
      {can_apply.then(||view!{<label class="check"><input type="checkbox" disabled=move||busy.get()||!enabled.get() prop:checked=move||apply.get()&&enabled.get() on:change=move|e|apply.set(event_target_checked(&e))/>"Применить к запущенному ядру"</label>})}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Отмена"</button><button class="primary" disabled=move||busy.get()>"Сохранить"</button></div>
    </form></div>}
}

#[component]
fn ProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let path=format!("/connections/{}/clients/{}/sudoku-profile",client.connection_id,client.id);
    let server=RwSignal::new(String::new());
    let port=RwSignal::new("1080".to_owned());
    let output=RwSignal::new(None::<SudokuProfile>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let Ok(local_port)=port.get_untracked().parse::<u16>()else{error.set("Некорректный локальный порт".into());return;};
        let request=SudokuProfileRequest{server_address:server.get_untracked(),local_port};
        let path=path.clone();busy.set(true);output.set(None);
        spawn_local(async move{
            match api::post::<SudokuProfile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль Sudoku — "{client.config.name}</h2>
      <label>"Адрес сервера и порт"<input required placeholder="example.com:443" prop:value=move||server.get() on:input=move|e|server.set(event_target_value(&e))/></label>
      <label>"Локальный порт клиента"<input required type="number" min="1" max="65535" prop:value=move||port.get() on:input=move|e|port.set(event_target_value(&e))/></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|profile|view!{
          <p class="muted">"Профиль содержит приватный ключ. Передавайте только владельцу устройства."</p>
          <label>"Ссылка Sudoku"<textarea readonly rows="4" prop:value=profile.link></textarea></label>
          <label>"Конфигурация клиента"<textarea readonly rows="8" prop:value=serde_json::to_string_pretty(&profile.config).unwrap_or_default()></textarea></label>
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать профиль"</button></div>
    </form></div>}
}

#[component]
fn MtprotoTraffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<MtprotoUserStats>>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/mtproto/users").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика MTProto"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики текущего процесса, без накопления после перезапуска."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{
            <div class="client-row"><strong>{r.display_name.unwrap_or(r.client_id)}</strong><span>{format!("{} соединений · {} уникальных IP · {} байт",r.current_connections,r.active_unique_ips,r.total_octets)}</span></div>
        }).collect_view())}
    }
}
#[component]
fn MtprotoProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let path=format!("/connections/{}/clients/{}/mtproto-profile",client.connection_id,client.id);
    let host=RwSignal::new(String::new());
    let output=RwSignal::new(None::<MtprotoProfile>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let request=MtprotoProfileRequest{server_host:host.get_untracked()};
        let path=path.clone();output.set(None);busy.set(true);
        spawn_local(async move{
            match api::post::<MtprotoProfile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль MTProto — "{client.config.name}</h2>
      <label>"Адрес сервера (без порта)"<input required placeholder="example.com" prop:value=move||host.get() on:input=move|e|host.set(event_target_value(&e))/></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|p|view!{<label>"Приватная ссылка Telegram"<textarea readonly rows="4" prop:value=p.link></textarea></label><p class="muted">"Ссылка содержит секрет доступа. Передавайте только владельцу; внешний доступ ещё не проверен."</p>})}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать ссылку"</button></div>
    </form></div>}
}

#[component]
fn TuicTraffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<TuicUserStats>>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/tuic/users").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика TUIC"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики текущего процесса, обновляются ядром периодически или после закрытия соединения."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{
            <div class="client-row"><strong>{r.display_name}</strong><span>{format!("{} соединений · ↑ {} Б / ↓ {} Б",r.active_connections,r.upload_bytes,r.download_bytes)}</span></div>
        }).collect_view())}
    }
}
#[component]
fn TuicProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let path=format!("/connections/{}/clients/{}/tuic-profile",client.connection_id,client.id);
    let host=RwSignal::new(String::new());
    let port=RwSignal::new("1080".to_owned());
    let mode=RwSignal::new(String::new());
    let output=RwSignal::new(None::<TuicProfile>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let Ok(local_port)=port.get_untracked().parse::<u16>()else{error.set("Некорректный локальный порт".into());return;};
        let udp=mode.get_untracked();
        let request=TuicProfileRequest{server_host:host.get_untracked(),local_port,udp_relay_mode:(!udp.is_empty()).then_some(udp)};
        let path=path.clone();output.set(None);busy.set(true);
        spawn_local(async move{
            match api::post::<TuicProfile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль TUIC — "{client.config.name}</h2>
      <label>"Адрес сервера (без порта)"<input required placeholder="example.com" prop:value=move||host.get() on:input=move|e|host.set(event_target_value(&e))/></label>
      <label>"Локальный порт клиента"<input required type="number" min="1" max="65535" prop:value=move||port.get() on:input=move|e|port.set(event_target_value(&e))/></label>
      <label>"UDP"<select prop:value=move||mode.get() on:change=move|e|mode.set(event_target_value(&e))><option value="">"Как в подключении"</option><option value="native">"Native"</option><option value="quic">"QUIC"</option></select></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|p|view!{
        <p class="muted">"Конфигурация содержит пароль. Клиент должен доверять издателю TLS-сертификата; проверка TLS не отключена."</p>
        <label>"Ссылка TUIC"<textarea readonly rows="4" prop:value=p.link></textarea></label>
        <label>"Конфигурация Rust-клиента"<textarea readonly rows="8" prop:value=serde_json::to_string_pretty(&p.config).unwrap_or_default()></textarea></label>
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать профиль"</button></div>
    </form></div>}
}

#[component]
fn Hy2Traffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<Hy2UserStats>>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/hy2/users").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика Hysteria2"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики текущего процесса; сбрасываются при перезапуске."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{
            <div class="client-row"><strong>{r.display_name}</strong><span>{format!("{} потоков · ↑ {} Б / ↓ {} Б",r.active_flows,r.upload_bytes,r.download_bytes)}</span></div>
        }).collect_view())}
    }
}
#[component]
fn Hy2ProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let path=format!("/connections/{}/clients/{}/hy2-profile",client.connection_id,client.id);
    let host=RwSignal::new(String::new());
    let port=RwSignal::new("1080".to_owned());
    let output=RwSignal::new(None::<Hy2Profile>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let Ok(local_port)=port.get_untracked().parse::<u16>()else{error.set("Некорректный локальный порт".into());return;};
        let request=Hy2ProfileRequest{server_host:host.get_untracked(),local_port};
        let path=path.clone();output.set(None);busy.set(true);
        spawn_local(async move{
            match api::post::<Hy2Profile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль Hysteria2 — "{client.config.name}</h2>
      <label>"Адрес сервера (без порта)"<input required placeholder="example.com" prop:value=move||host.get() on:input=move|e|host.set(event_target_value(&e))/></label>
      <label>"Локальный порт клиента"<input required type="number" min="1" max="65535" prop:value=move||port.get() on:input=move|e|port.set(event_target_value(&e))/></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|p|view!{
        <p class="muted">"Конфигурация содержит токен. Клиент должен доверять издателю TLS-сертификата; проверка TLS не отключена."</p>
        <label>"Ссылка Hysteria2"<textarea readonly rows="4" prop:value=p.link></textarea></label>
        <label>"Нативная конфигурация клиента"<textarea readonly rows="8" prop:value=serde_json::to_string_pretty(&p.config).unwrap_or_default()></textarea></label>
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать профиль"</button></div>
    </form></div>}
}


#[component]
fn AwgTraffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<AwgPeerStats>>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/awg/peers").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика AmneziaWG"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики текущего процесса; не накопительный лимит."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{<div class="client-row"><strong>{r.display_name}</strong><span>{format!("↑ {} Б / ↓ {} Б",r.upload_bytes,r.download_bytes)}</span></div>}).collect_view())}
    }
}
#[component]
fn AwgProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let path=format!("/connections/{}/clients/{}/awg-profile",client.connection_id,client.id);
    let host=RwSignal::new(String::new());
    let output=RwSignal::new(None::<AwgProfile>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let request=AwgProfileRequest{server_host:host.get_untracked()};
        let path=path.clone();output.set(None);busy.set(true);
        spawn_local(async move{
            match api::post::<AwgProfile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль AmneziaWG — "{client.config.name}</h2>
      <label>"Адрес сервера (без порта)"<input required placeholder="example.com" prop:value=move||host.get() on:input=move|e|host.set(event_target_value(&e))/></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|p|view!{
        <p class="muted">"Приватная конфигурация .conf содержит ключи и параметры протокола. Разрешена только туннельная подсеть."</p>
        <label>"Конфигурация AmneziaWG"<textarea readonly rows="12" prop:value=p.config></textarea></label>
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать профиль"</button></div>
    </form></div>}
}

#[component]
fn WgTraffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<AwgPeerStats>>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/wg/peers").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика WireGuard"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики текущего процесса; не накопительный лимит."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{<div class="client-row"><strong>{r.display_name}</strong><span>{format!("↑ {} Б / ↓ {} Б",r.upload_bytes,r.download_bytes)}</span></div>}).collect_view())}
    }
}
#[component]
fn WgProfileEditor(client:Client,editor:RwSignal<Option<Client>>)->impl IntoView{
    let parameters_only=!client.config.credentials["private_key"].is_string();
    let endpoint=if parameters_only{"wg-parameters"}else{"wg-profile"};
    let path=format!("/connections/{}/clients/{}/{}",client.connection_id,client.id,endpoint);
    let host=RwSignal::new(String::new());
    let output=RwSignal::new(None::<AwgProfile>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let request=AwgProfileRequest{server_host:host.get_untracked()};
        let path=path.clone();output.set(None);busy.set(true);
        spawn_local(async move{
            match api::post::<AwgProfile,_>(&path,&request).await{
                Ok(profile)=>{output.set(Some(profile));error.set(String::new());},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    }><h2>"Профиль WireGuard — "{client.config.name}</h2>
      <label>"Адрес сервера (без порта)"<input required placeholder="example.com" prop:value=move||host.get() on:input=move|e|host.set(event_target_value(&e))/></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|p|view!{
        <p class="muted">{if parameters_only{"Это параметры, а не готовый профиль. Добавьте их на клиентском устройстве, где остаётся его приватный ключ. Разрешена только туннельная подсеть."}else{"Приватная конфигурация .conf содержит ключи и параметры протокола. Разрешена только туннельная подсеть."}}</p>
        <label>{if parameters_only{"Параметры WireGuard без приватного ключа"}else{"Конфигурация WireGuard"}}<textarea readonly rows="12" prop:value=p.config></textarea></label>
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>{if parameters_only{"Получить параметры"}else{"Сформировать профиль"}}</button></div>
    </form></div>}
}

#[component]
fn ForwardTraffic()->impl IntoView{
    let rows=RwSignal::new(None::<Vec<ForwardStats>>);
    let error=RwSignal::new(String::new());let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}busy.set(true);
        spawn_local(async move{
            match api::get("/runtime/forward/stats").await{
                Ok(data)=>{rows.set(Some(data));error.set(String::new());},
                Err(e)=>{rows.set(None);error.set(e);}
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <div class="section-heading"><h3>"Статистика DokodemoDoor"</h3><button disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статистику"</button></div>
        <p class="muted">"Счётчики локального слушателя, без учёта по клиентам."</p>
        <p class="error" role="alert">{move||error.get()}</p>
        {move||rows.get().map(|rows|rows.into_iter().map(|r|view!{<div class="client-row"><strong>{r.display_name}</strong><span>{format!("TCP: {} · UDP: {} · ↑ {} Б / ↓ {} Б",r.active_tcp,r.active_udp,r.upload_bytes,r.download_bytes)}</span></div>}).collect_view())}
    }
}

/// Encode the server-generated SVG as an image URL rather than inserting
/// markup into the DOM. The image is local, with no external QR services.
fn qr_image_url(svg:&str)->String{
    use std::fmt::Write as _;
    let mut url=String::from("data:image/svg+xml,");
    for byte in svg.bytes(){let _=write!(url,"%{byte:02X}");}
    url
}
#[component]
fn ExportEditor(client:Client,proto:Protocol,editor:RwSignal<Option<(Client,Protocol)>>)->impl IntoView{
    let is_xray=matches!(proto,Protocol::Vless|Protocol::Vmess|Protocol::Trojan|Protocol::Shadowsocks|Protocol::Socks|Protocol::Http);
    let links=matches!(proto,Protocol::Vless|Protocol::Mtproto|Protocol::Sudoku|Protocol::Tuic|Protocol::Hysteria2);
    let qr=links||matches!(proto,Protocol::Wireguard|Protocol::Amneziawg);
    let needs_port=is_xray||matches!(proto,Protocol::Sudoku|Protocol::Tuic|Protocol::Hysteria2);
    let host=RwSignal::new(String::new());
    let tls=RwSignal::new(String::new());
    let port=RwSignal::new("1080".to_owned());
    let format=RwSignal::new("profiles".to_owned());
    let output=RwSignal::new(None::<serde_json::Value>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let connection_id=client.connection_id.clone();let client_id=client.id.clone();
    view!{<div class="overlay"><form class="card modal" on:submit=move|event|{
        event.prevent_default();if busy.get_untracked(){return;}
        let local_port=if needs_port{match port.get_untracked().parse::<u16>(){Ok(p) if p>0=>Some(p),_=>{error.set("Некорректный локальный порт".into());return;}}}else{None};
        let name=tls.get_untracked();
        let request=serde_json::json!({"format":format.get_untracked(),"entries":[{"connection_id":connection_id,"client_id":client_id,"server_host":host.get_untracked(),"local_port":local_port,"tls_server_name":if is_xray&&!name.is_empty(){Some(name)}else{None}}]});
        busy.set(true);output.set(None);error.set(String::new());
        spawn_local(async move{
            match api::post::<serde_json::Value,_>("/subscriptions/export",&request).await{
                Ok(value)=>output.set(Some(value)),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    }><h2>"Экспорт — "{client.config.name}</h2>
      <label>"Адрес сервера"<input required placeholder="example.com" disabled=move||busy.get() prop:value=move||host.get() on:input=move|e|{host.set(event_target_value(&e));output.set(None);}/></label>
      {if needs_port{Some(view!{<label>"Локальный порт клиента"<input required type="number" min="1" max="65535" disabled=move||busy.get() prop:value=move||port.get() on:input=move|e|{port.set(event_target_value(&e));output.set(None);}/></label>})}else{None}}
      {if is_xray{Some(view!{<label>"Имя сервера TLS / REALITY (необязательно)"<input disabled=move||busy.get() prop:value=move||tls.get() on:input=move|e|{tls.set(event_target_value(&e));output.set(None);}/></label>})}else{None}}
      <label>"Формат"<select disabled=move||busy.get() prop:value=move||format.get() on:change=move|e|{format.set(event_target_value(&e));output.set(None);}>
        <option value="profiles">"Нативный профиль"</option>
        {if links{Some(view!{<option value="links">"Ссылка"</option><option value="base64">"Base64"</option>})}else{None}}
        {if qr{Some(view!{<option value="qr">"QR-код"</option>})}else{None}}
      </select></label>
      <p class="error" role="alert">{move||error.get()}</p>
      {move||output.get().map(|value|{
          let data=value["data"].as_str().map(str::to_owned);
          let profile=&value["profiles"][0];
          let link=profile["link"].as_str().map(str::to_owned);
          let config=profile.get("config").map(|v|v.as_str().map(str::to_owned).unwrap_or_else(||serde_json::to_string_pretty(v).unwrap_or_default()));
          let is_qr=value["format"]=="qr";
          view!{<div class="export-output">
            <p class="muted">"Содержит данные доступа. Передавайте только владельцу устройства."</p>
            {data.map(|data|if is_qr{view!{<img class="export-qr" alt="QR-код профиля клиента" src=qr_image_url(&data)/>}.into_any()}else{view!{<label>"Данные"<textarea readonly rows="5" prop:value=data></textarea></label>}.into_any()})}
            {link.map(|link|view!{<label>"Ссылка"<textarea readonly rows="4" prop:value=link></textarea></label>})}
            {config.map(|config|view!{<label>"Конфигурация клиента"<textarea readonly rows="8" prop:value=config></textarea></label>})}
          </div>}
      })}
      <div class="actions"><button type="button" disabled=move||busy.get() on:click=move|_|editor.set(None)>"Закрыть"</button><button class="primary" disabled=move||busy.get()>"Сформировать экспорт"</button></div>
    </form></div>}
}
