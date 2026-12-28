use crate::{api,locale::{self,tr,Language}};
use connect_hub_domain::{Identity, PasswordRotationRequest};
use leptos::{html, prelude::*};
use wasm_bindgen_futures::spawn_local;

const KEY: &str = "connect-hub-theme";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Theme {
    Light,
    Dark,
}

impl Theme {
    fn value(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn from_preference(value: Option<&str>) -> Self {
        match value {
            Some("light") => Self::Light,
            _ => Self::Dark,
        }
    }

    pub(crate) fn load() -> Self {
        let saved = web_sys::window()
            .and_then(|window| window.local_storage().ok().flatten())
            .and_then(|storage| storage.get_item(KEY).ok().flatten());
        Self::from_preference(saved.as_deref())
    }

    pub(crate) fn is_dark(self) -> bool {
        self == Self::Dark
    }

    pub(crate) fn store(self) -> bool {
        web_sys::window()
            .and_then(|window| window.local_storage().ok().flatten())
            .is_some_and(|storage| storage.set_item(KEY, self.value()).is_ok())
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum SettingsSection {
    Panel, Appearance, Account, Data, Security, Migration, Network, Cores,
    Subscriptions, Integrations, Maintenance, Labs, About,
}
type Section=SettingsSection;
#[derive(Clone,Copy)]
struct Entry { section:Section,id:&'static str,title:&'static str,description:&'static str,english:&'static str,english_description:&'static str,keywords:&'static str,icon:&'static str }
const ENTRIES:[Entry;13]=[
    Entry{section:Section::Panel,id:"panel",title:"Панель",description:"Основные параметры",english:"Panel",english_description:"General settings",keywords:"адрес порт url версия панель https сессия storage язык локализация language locale russian english",icon:"setting"},
    Entry{section:Section::Appearance,id:"appearance",title:"Оформление",description:"Темы и интерфейс",english:"Appearance",english_description:"Themes and interface",keywords:"светлая тёмная темная тема цвет pantone палитра dark light список плитки layout list tiles",icon:"bg-colors"},
    Entry{section:Section::Account,id:"account",title:"Учётная запись",description:"Данные и доступ",english:"Account",english_description:"Credentials and access",keywords:"логин пароль вход учетная запись user password session сессии",icon:"user"},
    Entry{section:Section::Data,id:"data",title:"Данные",description:"База данных и резервные копии",english:"Data",english_description:"Database and backups",keywords:"backup копия архив sqlite postgres postgresql база данные восстановление restore database storage",icon:"database"},
    Entry{section:Section::Security,id:"security",title:"Безопасность",description:"Защита сервера",english:"Security",english_description:"Server protection",keywords:"ssh fail2ban ban unban ip защита блокировка firewall tls сертификат https maxretry findtime bantime incremental попытки ошибки интервалы",icon:"safety"},
    Entry{section:Section::Migration,id:"migration",title:"Миграция",description:"Перенос данных RE",english:"Migration",english_description:"RE data transfer",keywords:"sqlite postgres postgresql перенос копия восстановить база restore backup",icon:"setting"},
    Entry{section:Section::Network,id:"network",title:"Сеть",description:"Узлы, туннели, DNS и маршруты",english:"Network",english_description:"Nodes, tunnels, DNS and routing",keywords:"geoip geosite geodata dns сеть узел маршрут туннель mTLS routing прямой reject peer resolver ipv4 ipv6 маршрутизация",icon:"thunderbolt"},
    Entry{section:Section::Cores,id:"cores",title:"Сетевые ядра",description:"Xray, Sudoku и подключения",english:"Network cores",english_description:"Xray, Sudoku and connections",keywords:"xray sudoku core vless vmess trojan hysteria tuic mtproto ws grpc",icon:"tool"},
    Entry{section:Section::Subscriptions,id:"subscriptions",title:"Подписка",description:"Группы, ссылки и экспорт",english:"Subscriptions",english_description:"Groups, links and export",keywords:"подписка подписки qr base64 ссылка экспорт группы clients subscription url token ключ доступ выбор клиенты",icon:"cloud-server"},
    Entry{section:Section::Integrations,id:"integrations",title:"Интеграции",description:"API и доступ сервисов",english:"Integrations",english_description:"API and service access",keywords:"api token heartbeat pairing api http json интеграции доступ",icon:"api"},
    Entry{section:Section::Maintenance,id:"maintenance",title:"Обслуживание",description:"Обновления и обслуживание ОС",english:"Maintenance",english_description:"Updates and operating system",keywords:"апдейт обновление apt диск os версия пакет безопасность обновления зависимости update maintenance packages",icon:"tool"},
    Entry{section:Section::Labs,id:"labs",title:"Connect Labs",description:"Изолированные экспериментальные режимы",english:"Connect Labs",english_description:"Isolated experimental modes",keywords:"labs эксперимент wireguard amneziawg dokodemo лаборатория",icon:"experiment"},
    Entry{section:Section::About,id:"about",title:"О Connect Hub",description:"Информация о панели",english:"About Connect Hub",english_description:"Panel information",keywords:"версия rust github репозиторий информация about",icon:"cloud-server"},
];
impl Entry {
    fn display_title(self)->&'static str{tr(self.title,self.english)}
    fn display_description(self)->&'static str{tr(self.description,self.english_description)}
}
const LAYOUT_KEY:&str="connect-hub-settings-layout";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Layout{Tiles,List}
impl Layout{
    fn parse(value:Option<&str>)->Self{if value==Some("list"){Self::List}else{Self::Tiles}}
    fn load()->Self{Self::parse(locale::read(LAYOUT_KEY).as_deref())}
    fn id(self)->&'static str{match self{Self::Tiles=>"tiles",Self::List=>"list"}}
    fn store(self)->bool{locale::write(LAYOUT_KEY,self.id())}
}
fn entry(section:Section)->Entry{ENTRIES.iter().find(|e|e.section==section).copied().expect("fixed section")}
fn matches(entry:Entry,query:&str)->bool{
    let mut haystack=format!("{} {} {} {} {}",entry.title,entry.description,entry.english,entry.english_description,entry.keywords);
    if entry.section==Section::Appearance {
        for (_,name,sub,_) in crate::palette::PALETTES{haystack.push_str(&format!(" {name} {sub}"));}
    }
    let haystack=haystack.to_lowercase();
    query.trim().to_lowercase().split_whitespace().all(|word|haystack.contains(word))
}
pub(crate) fn section_id(section:SettingsSection)->&'static str{entry(section).id}
pub(crate) fn parse_section(id:&str)->Option<SettingsSection>{ENTRIES.iter().find(|e|e.id==id).map(|e|e.section)}
pub(crate) fn search_sections(query:&str)->Vec<(SettingsSection,&'static str,&'static str)> {
    ENTRIES.into_iter().filter(|e|matches(*e,query)).map(|e|(e.section,e.display_title(),e.display_description())).collect()
}
#[component]
pub(crate) fn Settings(
    username:String,
    theme:RwSignal<Theme>,
    palette:RwSignal<crate::palette::Palette>,
    section:RwSignal<Option<SettingsSection>>,
    session:RwSignal<Option<Identity>>,
    rotation_notice:RwSignal<bool>,
    open_updates:Callback<()>,
)->impl IntoView{
    let query=RwSignal::new(String::new());
    let layout=RwSignal::new(Layout::load());
    let username=StoredValue::new(username);
    view!{
        {move||if let Some(active)=section.get(){
            let selected=entry(active);
            view!{
                <div class="settings-shell" data-settings-section=selected.id data-settings-layout=move||layout.get().id()>
                    <aside class="settings-navigation" aria-label=tr("Разделы настроек","Settings sections")>
                        <button class="settings-back" type="button" on:click=move|_|{query.set(String::new());section.set(None)}>
                            <crate::icons::Icon name="arrow-left" class="settings-icon"/>{tr("Все настройки","All settings")}
                        </button>
                        <nav class="settings-nav-list">
                            {ENTRIES.into_iter().map(|item|view!{
                                <button class="settings-nav-item" type="button" data-settings-nav=item.id
                                    aria-current=move||if section.get()==Some(item.section){"page"}else{"false"}
                                    class:active=move||section.get()==Some(item.section)
                                    on:click=move|_|section.set(Some(item.section))>
                                    <crate::icons::Icon name=item.icon class="settings-icon"/><span>{item.display_title()}</span>
                                </button>
                            }).collect_view()}
                        </nav>
                    </aside>
                    <div class="settings-content">
                        <h1>{selected.display_title()}</h1>
                        <p class="muted settings-description">{selected.display_description()}</p>
                        {match active{
                            Section::Panel=>view!{<PanelStateCard/><LanguageCard/>}.into_any(),
                            Section::Appearance=>view!{<Appearance theme palette layout/>}.into_any(),
                            Section::Account=>view!{
                                <section class="card status" aria-labelledby="account-heading">
                                    <h2 id="account-heading">{tr("Учётная запись","Account")}</h2>
                                    <p>{tr("Текущий логин: ","Current username: ")} <strong>{username.get_value()}</strong></p>
                                    <PasswordForm session rotation_notice/>
                                    <crate::mfa::MfaCard/>
                                </section>
                            }.into_any(),
                            Section::Data=>view!{<PanelStorageCard section/><BackupCard/>}.into_any(),
                            Section::Security=>view!{<crate::security::SecurityPage/>}.into_any(),
                            Section::Migration=>view!{<MigrationCard section/>}.into_any(),
                            Section::Network=>view!{<crate::network::LocalNetwork/>}.into_any(),
                            Section::Cores=>view!{<CoresCard/>}.into_any(),
                            Section::Subscriptions=>view!{<crate::published_export::PublishedExportCard/>}.into_any(),
                            Section::Integrations=>view!{<IntegrationsCard/>}.into_any(),
                            Section::Maintenance=>view!{<MaintenanceCard open_updates/>}.into_any(),
                            Section::Labs=>view!{<LabsCard/>}.into_any(),
                            Section::About=>view!{<AboutCard/>}.into_any(),
                        }}
                    </div>
                </div>
            }.into_any()
        }else{
            view!{
                <div class="settings-index">
                    <h1>{tr("Настройки","Settings")}</h1>
                    <label class="settings-search">{tr("Поиск по настройкам","Search settings")}
                        <input type="search" name="settings-search" placeholder=tr("Например, пароль, DNS или резервная копия","For example, password, DNS or backup")
                            prop:value=move||query.get() on:input=move|event|query.set(event_target_value(&event))/>
                    </label>
                    <div class="settings-grid" class:settings-list=move||layout.get()==Layout::List data-settings-layout=move||layout.get().id()>
                        {move||ENTRIES.into_iter().filter(|item|matches(*item,&query.get())).map(|item|view!{
                            <button type="button" class="settings-tile" data-settings-card=item.id
                                on:click=move|_|section.set(Some(item.section))>
                                <span class="settings-tile-icon"><crate::icons::Icon name=item.icon class="settings-icon"/></span>
                                <span class="settings-tile-copy"><strong>{item.display_title()}</strong><small>{item.display_description()}</small></span>
                                <crate::icons::Icon name="right" class="settings-chevron"/>
                            </button>
                        }).collect_view()}
                    </div>
                    {move||(!ENTRIES.iter().any(|item|matches(*item,&query.get()))).then(||view!{
                        <p class="muted" role="status">{tr("Подходящие параметры не найдены.","No matching settings.")}</p>
                    })}
                </div>
            }.into_any()
        }}
    }
}

#[component]
fn Appearance(theme:RwSignal<Theme>,palette:RwSignal<crate::palette::Palette>,layout:RwSignal<Layout>)->impl IntoView{
    let save_failed=RwSignal::new(false);
    let select_theme=move|value:Theme|{theme.set(value);save_failed.set(!value.store());};
    view!{
        <section class="card status" aria-labelledby="appearance-heading">
            <h2 id="appearance-heading">{tr("Режим оформления","Appearance mode")}</h2>
            <p class="muted">{tr("Тема сохраняется в этом браузере.","Your preferences are saved in this browser.")}</p>
            <div class="appearance-options" role="group" aria-labelledby="appearance-heading">
                <button type="button" class="appearance-option" aria-pressed=move||(theme.get()==Theme::Light).to_string()
                    class:selected=move||theme.get()==Theme::Light on:click=move|_|select_theme(Theme::Light)>
                    <span class="theme-preview theme-preview-light" aria-hidden="true"><i></i><i></i><i></i></span>
                    {tr("Светлая тема","Light theme")}
                </button>
                <button type="button" class="appearance-option" aria-pressed=move||(theme.get()==Theme::Dark).to_string()
                    class:selected=move||theme.get()==Theme::Dark on:click=move|_|select_theme(Theme::Dark)>
                    <span class="theme-preview theme-preview-dark" aria-hidden="true"><i></i><i></i><i></i></span>
                    {tr("Тёмная тема","Dark theme")}
                </button>
            </div>
            <p class="error" role="status">{move||if save_failed.get(){tr("Тема применена, но браузер не сохранил выбор.","The preference was applied but could not be saved.")}else{""}}</p>
        </section>
        <section class="card status" aria-labelledby="layout-heading">
            <h2 id="layout-heading">{tr("Вид меню настроек","Settings menu layout")}</h2>
            <div class="appearance-options" role="group" aria-labelledby="layout-heading">
                <button type="button" class="appearance-option" data-layout-choice="list" aria-pressed=move||(layout.get()==Layout::List).to_string()
                    class:selected=move||layout.get()==Layout::List on:click=move|_|{layout.set(Layout::List);save_failed.set(!Layout::List.store());}>
                    <crate::icons::Icon name="bars" class="settings-icon"/>{tr("Список","List")}
                </button>
                <button type="button" class="appearance-option" data-layout-choice="tiles" aria-pressed=move||(layout.get()==Layout::Tiles).to_string()
                    class:selected=move||layout.get()==Layout::Tiles on:click=move|_|{layout.set(Layout::Tiles);save_failed.set(!Layout::Tiles.store());}>
                    <crate::icons::Icon name="deployment-unit" class="settings-icon"/>{tr("Плитки","Tiles")}
                </button>
            </div>
        </section>
        <crate::palette::PaletteChoices palette/>
    }
}

#[component]
fn PanelStateCard()->impl IntoView{
    let data=RwSignal::new(None::<connect_hub_domain::PanelSettingsStatus>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get("/settings/panel").await{
                Ok(value)=>{let _=data.try_set(Some(value));let _=error.try_set(String::new());}
                Err(message)=>{let _=data.try_set(None);let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    refresh();
    view!{
        <section class="card status" aria-labelledby="panel-parameters">
            <div class="section-heading"><h2 id="panel-parameters">{tr("Текущая конфигурация панели","Current panel configuration")}</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>{tr("Проверить состояние","Check status")}</button></div>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|v|view!{
                <dl class="settings-values" data-panel-settings="true">
                    <dt>{tr("Продукт","Product")}</dt><dd>{v.product}</dd>
                    <dt>{tr("Версия","Version")}</dt><dd>{v.version}</dd>
                    <dt>{tr("Адрес панели","Panel address")}</dt><dd>{v.origin}</dd>
                    <dt>{tr("Хранилище","Storage")}</dt><dd>{v.storage_backend}</dd>
                    <dt>{tr("Защищённые cookie сеанса","Secure session cookies")}</dt><dd>{if v.secure_session{tr("Да","Yes")}else{tr("Нет (локальный HTTP)","No (local HTTP)")}}</dd>
                </dl>
            })}
            <p class="muted">{tr("Адрес входа и серверные параметры задаёт локальный администратор при установке и настройке HTTPS. Изменение адреса веб-сессией не разрешено, чтобы не потерять доступ.","The local administrator sets the login address and server parameters during installation and HTTPS setup. Web sessions cannot change the address, preventing loss of access.")}</p>
        </section>
    }
}

#[component]
fn LanguageCard()->impl IntoView{
    let language=Language::load();
    let error=RwSignal::new(false);
    let select=move|value:Language|{
        if value==language{return;}
        if !value.store(){error.set(true);return;}
        if let Some(window)=web_sys::window(){if window.location().reload().is_err(){error.set(true);}}
    };
    view!{
        <section class="card status" aria-labelledby="language-heading">
            <h2 id="language-heading">{tr("Язык интерфейса","Interface language")}</h2>
            <div class="appearance-options" role="group" aria-labelledby="language-heading">
                <button type="button" class="appearance-option" data-language-choice="ru" aria-pressed=(language==Language::Russian).to_string()
                    class:selected=language==Language::Russian on:click=move|_|select(Language::Russian)>"Русский"</button>
                <button type="button" class="appearance-option" data-language-choice="en" aria-pressed=(language==Language::English).to_string()
                    class:selected=language==Language::English on:click=move|_|select(Language::English)>"English"</button>
            </div>
            <p class="error" role="status">{move||if error.get(){tr("Не удалось сохранить язык. Обновите страницу.","Could not save the language. Reload the page.")}else{""}}</p>
        </section>
    }
}

#[component]
fn PanelStorageCard(section:RwSignal<Option<SettingsSection>>)->impl IntoView{
    let data=RwSignal::new(None::<connect_hub_domain::PanelSettingsStatus>);
    let error=RwSignal::new(String::new());
    spawn_local(async move{match api::get("/settings/panel").await{
        Ok(v)=>{let _=data.try_set(Some(v));}Err(e)=>{let _=error.try_set(e);}
    }});
    view!{
        <section class="card status" aria-labelledby="data-heading">
            <h2 id="data-heading">{tr("Хранилище данных","Data storage")}</h2>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|v|view!{<dl class="settings-values" data-storage-status="true">
                <dt>{tr("Активная база данных","Active database")}</dt><dd>{v.storage_backend}</dd>
                <dt>{tr("Состояние","Status")}</dt><dd>{tr("Подключена","Connected")}</dd>
            </dl>})}
            <button type="button" on:click=move|_|section.set(Some(Section::Migration))>{tr("Перенос данных","Data migration")}</button>
        </section>
    }
}

#[component]
fn MaintenanceCard(open_updates:Callback<()>)->impl IntoView{
    view!{
        <section class="card status">
            <h2>{tr("Центр обновлений","Update center")}</h2>
            <p>{tr("Проверка и установка обновлений панели, сетевых ядер, безопасности и операционной системы.","Check and install panel, network core, security and operating system updates.")}</p>
            <button class="primary" type="button" data-open-updates="true" on:click=move|_|open_updates.run(())>{tr("Открыть центр обновлений","Open update center")}</button>
        </section>
    }
}

#[component]
fn MigrationCard(section:RwSignal<Option<SettingsSection>>)->impl IntoView{
    let backend=RwSignal::new(None::<String>);
    let error=RwSignal::new(String::new());
    spawn_local(async move{match api::get::<connect_hub_domain::PanelSettingsStatus>("/settings/panel").await{
        Ok(v)=>{let _=backend.try_set(Some(v.storage_backend));}Err(e)=>{let _=error.try_set(e);}
    }});
    view!{
        <section class="card status">
            <h2>{tr("Перенос данных Rust Edition","Rust Edition data migration")}</h2>
            <p class="error" role="alert">{move||error.get()}</p>
            <p>{move||backend.get().map(|value|format!("{} {value}",tr("Активное хранилище:","Active storage:")))}</p>
            <p>{tr("Эта редакция использует отдельную базу данных. Старые базы Connect Hub не импортируются автоматически.","This edition uses a separate database. Legacy Connect Hub databases are not imported automatically.")}</p>
            <button type="button" on:click=move|_|section.set(Some(Section::Data))>{tr("Резервные копии","Backups")}</button>
            <details><summary>"SQLite → PostgreSQL"</summary>
                <p>{tr("Для переноса используйте проверенную закрытую резервную копию RE и пустую локальную схему PostgreSQL. Операция не меняет активную базу и не переключает службу.","Use a verified private RE backup and an empty local PostgreSQL schema. This operation does not change the active database or switch the service.")}</p>
                <code class="settings-command">"connect-hub --postgres-socket /var/run/postgresql --postgres-database connect_hub --postgres-user connect_hub copy-to-postgres --source /protected/backup.sqlite"</code>
                <a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/postgres.md" target="_blank" rel="noopener noreferrer">{tr("Инструкция PostgreSQL","PostgreSQL guide")}</a>
            </details>
        </section>
    }
}

#[component]
pub(crate) fn BackupCard()->impl IntoView{
    use connect_hub_domain::ManagedBackupStatus;
    let data=RwSignal::new(None::<ManagedBackupStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let notice=RwSignal::new(String::new());
    let refresh=move|create:bool|{
        if busy.get_untracked(){return;}
        if create && !crate::confirm(tr("Создать приватную резервную копию текущей SQLite базы? Существующие копии не будут заменены.","Create a private backup of the current database? Existing backups will not be overwritten.")){return;}
        busy.set(true);error.set(String::new());notice.set(String::new());
        spawn_local(async move{
            let result=if create{api::post::<ManagedBackupStatus,_>("/settings/backups",&()).await}else{api::get::<ManagedBackupStatus>("/settings/backups").await};
            match result{
                Ok(value)=>{let _=data.try_set(Some(value));if create{let _=notice.try_set(tr("Приватная резервная копия создана и проверена.","Private backup created and verified.").into());}}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    refresh(false);
    view!{
        <section class="card status" aria-labelledby="backups-heading">
            <div class="section-heading"><h2 id="backups-heading">{tr("Резервные копии","Backups")}</h2>
                <div class="actions">
                    <button type="button" disabled=move||busy.get() on:click=move|_|refresh(false)>{tr("Проверить копии","Check backups")}</button>
                    <button type="button" class="primary" disabled=move||busy.get()||!data.get().is_some_and(|v|v.can_create)
                        on:click=move|_|refresh(true)>{tr("Создать копию","Create backup")}</button>
                </div>
            </div>
            <p class="muted">{tr("Копии хранятся на сервере в приватном каталоге. Браузер не скачивает базу с ключами и паролями. Сессии в копию не включены, после успешной проверки сохраняются 14 последних управляемых копий каждого формата.","Backups are kept in a private server directory. The browser does not download the database containing keys and passwords. Sessions are excluded; the 14 latest verified managed backups of each format are retained.")}</p>
            <p class="error" role="alert">{move||error.get()}</p><p role="status">{move||notice.get()}</p>
            {move||data.get().map(|v|if v.state=="available"{
                view!{
                    <div data-backups-state="available">
                        <p>{format!("{} {} / {}",tr("Копий:","Backups:"),v.entries.len(),v.capacity)}</p>
                        {v.entries.into_iter().map(|row|{
                            let date=web_sys::js_sys::Date::new_0();date.set_time(row.created_at as f64*1000.0);
                            view!{<div class="component-version"><strong>{row.filename}</strong>
                                <span>{date.to_iso_string().as_string().unwrap_or_default()}</span>
                                <span>{format!("{:.2} МиБ",row.bytes as f64/1048576.0)}</span></div>}
                        }).collect_view()}
                    </div>
                }.into_any()
            }else{
                view!{<p data-backups-state=v.state class="muted">{tr("Управляемые копии базы данных недоступны для этой конфигурации сервера.","Managed database backups are unavailable for this server configuration.")}</p>}.into_any()
            })}
            <details><summary>{tr("Автоматические копии и восстановление","Automatic backups and recovery")}</summary>
                <p>{tr("Администратор Debian может включить ежедневный таймер. Восстановление выполняется только в отдельный новый файл SQLite или пустую схему PostgreSQL, после проверки и локального согласования.","The Debian administrator can enable a daily timer. Recovery targets a separate new SQLite file or empty PostgreSQL schema after verification and local approval.")}</p>
                <code class="settings-command">"systemctl enable --now connect-hub-re-backup.timer"</code>
                <code class="settings-command">"systemctl list-timers connect-hub-re-backup.timer"</code>
                <a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/debian-backup.md" target="_blank" rel="noopener noreferrer">{tr("Инструкция восстановления","Recovery guide")}</a>
            </details>
        </section>
    }
}

#[component]
fn CoresCard()->impl IntoView{
    view!{
        <crate::published_vless::PublishedWebsocket/>
        <crate::EngineControl name="Xray Core" endpoint="/runtime/xray" sudoku=false/>
        <crate::xray_usage::XrayUsageCard/>
        <crate::EngineControl name="Sudoku Core" endpoint="/runtime/sudoku" sudoku=true/>
        <crate::EngineControl name="MTProto · Telemt" endpoint="/runtime/mtproto" sudoku=false/>
        <crate::EngineControl name="Hysteria2 · Shoes" endpoint="/runtime/hy2" sudoku=false/>
        <crate::EngineControl name="TUIC Core" endpoint="/runtime/tuic" sudoku=false/>
    }
}

#[component]
fn IntegrationsCard()->impl IntoView{
    let data=RwSignal::new(None::<connect_hub_domain::PanelSettingsStatus>);
    let error=RwSignal::new(String::new());
    spawn_local(async move{match api::get("/settings/panel").await{
        Ok(v)=>{let _=data.try_set(Some(v));}Err(e)=>{let _=error.try_set(e);}
    }});
    view!{
        <section class="card status" aria-labelledby="api-heading">
            <h2 id="api-heading">"API Connect Hub RE"</h2>
            <p>{tr("Панель использует защищённую сессию для административных методов API. Изменения требуют того же источника запроса. Узлы и подписки используют отдельные ограниченные ключи.","Administrative API methods use a protected session. Changes require a same-origin request. Nodes and subscriptions use separate scoped credentials.")}</p>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|v|view!{
                <dl class="settings-values" data-integrations-status="true">
                    <dt>{tr("Адрес API","API address")}</dt><dd>{format!("{}/api/v1",v.origin)}</dd>
                    <dt>{tr("Импорт подписки по ссылке","Subscription URL import")}</dt><dd>{if v.subscription_urls{tr("Разрешён конфигурацией HTTPS","Enabled by HTTPS configuration")}else{tr("Не включён","Disabled")}}</dd>
                </dl>
            })}
            <h3>{tr("Реальные методы API","Available API methods")}</h3>
            <ul class="settings-methods">
                <li><code>"GET /api/v1/auth/session"</code>{tr(" — текущая авторизация"," — current authentication")}</li>
                <li><code>"GET /api/v1/network/nodes"</code>{tr(" — зарегистрированные узлы (администратор)"," — registered nodes (administrator)")}</li>
                <li><code>"POST /api/v1/network/nodes/{id}/heartbeat"</code>{tr(" — ограниченный ключ узла"," — scoped node key")}</li>
                <li><code>"GET /api/v1/subscriptions/saved"</code>{tr(" — группы подписок (администратор)"," — subscription groups (administrator)")}</li>
                <li><code>"GET /api/v1/subscriptions/import"</code>{tr(" — импорт с отдельным ключом доступа при разрешённом HTTPS"," — import using a separate access key when HTTPS is enabled")}</li>
            </ul>
            <IntegrationTokens/>
            <p class="muted">{tr("Ключи API мониторинга не имеют доступа к настройкам и секретам клиентов.","Monitoring API tokens cannot access settings or client secrets.")}</p>
        </section>
    }
}

#[component]
fn IntegrationTokens()->impl IntoView{
    use connect_hub_domain::{IntegrationToken,IntegrationTokenDraft,IntegrationTokenGrant};
    let rows=RwSignal::new(Vec::<IntegrationToken>::new());
    let name=RwSignal::new(String::new());
    let secret=RwSignal::new(None::<String>);
    let error=RwSignal::new(String::new());
    let busy=RwSignal::new(true);
    spawn_local(async move{
        match api::get("/settings/integration-tokens").await{Ok(v)=>{let _=rows.try_set(v);},Err(e)=>{let _=error.try_set(e);}}
        let _=busy.try_set(false);
    });
    view!{
        <h3>{tr("Ключи API мониторинга","Monitoring API tokens")}</h3>
        <p><code>"GET /api/v1/integrations/status"</code></p>
        <p class="error" role="alert">{move||error.get()}</p>
        <label>{tr("Название ключа","Token name")}
            <input maxlength="80" prop:value=move||name.get() on:input=move|e|name.set(event_target_value(&e))/>
        </label>
        <button type="button" disabled=move||busy.get()||name.get().trim().is_empty() on:click=move|_|{
            let d=IntegrationTokenDraft{name:name.get_untracked(),enabled:true};busy.set(true);secret.set(None);error.set(String::new());
            spawn_local(async move{
                match api::post::<IntegrationTokenGrant,_>("/settings/integration-tokens",&d).await{
                    Ok(g)=>{let _=rows.try_update(|r|r.push(g.record));let _=secret.try_set(Some(g.token));let _=name.try_set(String::new());}
                    Err(e)=>{let _=error.try_set(e);}
                }
                let _=busy.try_set(false);
            });
        }>{tr("Создать ключ","Create token")}</button>
        {move||secret.get().map(|value|view!{
            <label>{tr("Скопируйте токен — он показывается один раз","Copy token — shown once")}
                <textarea readonly prop:value=format!("Bearer {value}")/>
            </label>
            <button type="button" on:click=move |_|secret.set(None)>{tr("Скрыть","Hide")}</button>
        })}
        {move||rows.get().into_iter().map(|r|{
            let edit_id=r.id.clone();let delete_id=r.id.clone();let current=r.clone();
            view!{<div class="component-version">
                <strong>{r.name}</strong><span>{if r.enabled{tr("Включён","Enabled")}else{tr("Выключен","Disabled")}}</span>
                <div class="actions">
                    <button type="button" disabled=move||busy.get() on:click=move |_|{
                        let id=edit_id.clone();let d=IntegrationTokenDraft{name:current.name.clone(),enabled:!current.enabled};
                        busy.set(true);secret.set(None);error.set(String::new());
                        spawn_local(async move{
                            match api::put::<IntegrationToken,_>(&format!("/settings/integration-tokens/{id}"),&d).await{
                                Ok(v)=>{let _=rows.try_update(|r|if let Some(row)=r.iter_mut().find(|row|row.id==v.id){*row=v;});}
                                Err(e)=>{let _=error.try_set(e);}
                            }
                            let _=busy.try_set(false);
                        });
                    }>{if r.enabled{tr("Отключить","Disable")}else{tr("Включить","Enable")}}</button>
                    <button type="button" disabled=move||busy.get() on:click=move |_|{
                        let id=delete_id.clone();busy.set(true);secret.set(None);error.set(String::new());
                        spawn_local(async move{
                            match api::delete(&format!("/settings/integration-tokens/{id}")).await{Ok(())=>{let _=rows.try_update(|r|r.retain(|v|v.id!=id));},Err(e)=>{let _=error.try_set(e);}}
                            let _=busy.try_set(false);
                        });
                    }>{tr("Удалить","Delete")}</button>
                </div>
            </div>}
        }).collect_view()}
    }
}

#[component]
fn LabsCard()->impl IntoView{
    view!{
        <section class="card status"><h2>{tr("Изолированные сетевые адаптеры","Isolated network adapters")}</h2>
            <p class="muted">{tr("Режимы требуют отдельной локальной настройки. Панель не активирует их автоматически и не меняет системные маршруты. Публичное развёртывание не считается подтверждённым.","These modes require separate local configuration. The panel neither automatically activates them nor changes system routes. Public deployment has not been verified.")}</p>
        </section>
        <crate::EngineControl name="WireGuard Core" endpoint="/runtime/wg" sudoku=false/>
        <crate::EngineControl name="DokodemoDoor" endpoint="/runtime/forward" sudoku=false/>
        <crate::EngineControl name="AmneziaWG Core" endpoint="/runtime/awg" sudoku=false/>
    }
}

#[component]
fn AboutCard()->impl IntoView{
    let version=RwSignal::new(None::<String>);
    let error=RwSignal::new(String::new());
    spawn_local(async move{match api::get::<connect_hub_domain::PanelSettingsStatus>("/settings/panel").await{
        Ok(v)=>{let _=version.try_set(Some(v.version));}Err(e)=>{let _=error.try_set(e);}
    }});
    view!{
        <section class="card status"><h2>"Connect Hub Rust Edition"</h2>
            <p class="error" role="alert">{move||error.get()}</p>
            <p>{move||version.get().map(|value|format!("{} {value}",tr("Установленная версия:","Installed version:")))}</p>
            <p>{tr("Независимая панель на Rust с интерфейсом Rust/WASM.","Independent Rust panel with a Rust/WASM interface.")}</p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re" target="_blank" rel="noopener noreferrer">{tr("Репозиторий GitHub","GitHub repository")}</a></p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re/releases" target="_blank" rel="noopener noreferrer">{tr("Релизы","Releases")}</a></p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/release-acceptance.md" target="_blank" rel="noopener noreferrer">{tr("Функциональность и проверка релизов","Features and release acceptance")}</a></p>
        </section>
    }
}

#[component]
fn PasswordForm(
    session: RwSignal<Option<Identity>>,
    rotation_notice: RwSignal<bool>,
) -> impl IntoView {
    let current = NodeRef::<html::Input>::new();
    let replacement = NodeRef::<html::Input>::new();
    let confirmation = NodeRef::<html::Input>::new();
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    view! {
        <form class="password-form" aria-label=tr("Смена пароля","Change password") on:submit=move |event| {
            event.prevent_default();
            if busy.get_untracked() { return; }
            let (Some(current), Some(replacement), Some(confirmation)) =
                (current.get(), replacement.get(), confirmation.get()) else { return; };
            let current_password = current.value();
            let new_password = replacement.value();
            if new_password != confirmation.value() {
                error.set(tr("Новые пароли не совпадают.","New passwords do not match.").into());
                return;
            }
            if !(12..=1024).contains(&new_password.len()) {
                error.set(tr("Новый пароль должен занимать от 12 до 1024 байт.","The new password must be 12 to 1024 bytes.").into());
                return;
            }
            if new_password == current_password {
                error.set(tr("Новый пароль должен отличаться от текущего.","The new password must differ from the current password.").into());
                return;
            }
            current.set_value("");
            replacement.set_value("");
            confirmation.set_value("");
            busy.set(true);
            error.set(String::new());
            spawn_local(async move {
                let input = PasswordRotationRequest { current_password, new_password };
                match api::rotate_password(&input).await {
                    Ok(()) => {
                        rotation_notice.set(true);
                        session.set(None);
                    }
                    Err(message) => {
                        let _ = error.try_set(message);
                        let _ = busy.try_set(false);
                    }
                }
            });
        }>
            <p class="muted">{tr("После смены пароля все активные сеансы завершатся.","Changing your password ends all active sessions.")}</p>
            <label>{tr("Текущий пароль","Current password")}
                <input node_ref=current name="rotation-current" type="password" autocomplete="current-password" required disabled=move || busy.get()/>
            </label>
            <label>{tr("Новый пароль","New password")}
                <input node_ref=replacement name="rotation-new" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <label>{tr("Повторите новый пароль","Repeat new password")}
                <input node_ref=confirmation name="rotation-confirmation" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <p class="error" role="alert">{move || error.get()}</p>
            <button type="submit" class="primary" disabled=move || busy.get()>{tr("Сменить пароль","Change password")}</button>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_registry_has_unique_stable_routes_and_bilingual_search(){
        let ids=ENTRIES.iter().map(|e|e.id).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(),13);
        assert!(ENTRIES.iter().all(|e|parse_section(e.id)==Some(e.section)&&!e.english.is_empty()));
        assert!(matches(entry(Section::Data),"database"));
        assert!(matches(entry(Section::Data),"резервные копии"));
        assert!(matches(entry(Section::Appearance),"layout"));
        assert!(matches(entry(Section::Panel),"язык"));
        assert_eq!(Layout::parse(Some("list")),Layout::List);
        assert_eq!(Layout::parse(Some("unsupported")),Layout::Tiles);
    }
    #[test]
    fn keeps_legacy_theme_values_and_dark_default() {
        for theme in [Theme::Light, Theme::Dark] {
            assert!(Theme::from_preference(Some(theme.value())) == theme);
        }
        assert!(Theme::from_preference(None).is_dark());
        assert!(Theme::from_preference(Some("invalid")).is_dark());
    }
}
