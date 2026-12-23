use crate::api;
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
    Panel, Appearance, Account, Security, Migration, Network, Cores,
    Subscriptions, Integrations, Maintenance, Labs, About,
}
type Section=SettingsSection;
#[derive(Clone,Copy)]
struct Entry { section:Section,id:&'static str,title:&'static str,description:&'static str,keywords:&'static str,icon:&'static str }
const ENTRIES:[Entry;12]=[
    Entry{section:Section::Panel,id:"panel",title:"Панель",description:"Основные параметры",keywords:"адрес порт url версия панель https сессия storage",icon:"M3 5h18v14H3z M3 9h18 M7 7h.01 M10 7h.01"},
    Entry{section:Section::Appearance,id:"appearance",title:"Оформление",description:"Темы и интерфейс",keywords:"светлая тёмная темная тема цвет pantone палитра dark light",icon:"M12 3a9 9 0 1 0 9 9c0-2-2-3-4-3h-2c-2 0-3-1-3-3z M7 12h.01 M9 7h.01 M12 16h.01"},
    Entry{section:Section::Account,id:"account",title:"Учётная запись",description:"Данные и доступ",keywords:"логин пароль вход учетная запись user password session сессии",icon:"M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M4 21v-2a8 8 0 0 1 16 0v2"},
    Entry{section:Section::Security,id:"security",title:"Безопасность",description:"Защита сервера",keywords:"ssh fail2ban ban unban ip защита блокировка firewall tls сертификат https maxretry findtime bantime incremental попытки ошибки интервалы",icon:"M12 22c5-3 8-7 8-14l-8-4-8 4c0 7 3 11 8 14z M8 12l3 3 5-6"},
    Entry{section:Section::Migration,id:"migration",title:"Миграция",description:"Перенос данных RE",keywords:"sqlite postgres postgresql перенос копия восстановить база restore backup",icon:"M4 7h16 M16 3l4 4-4 4 M20 17H4 M8 13l-4 4 4 4"},
    Entry{section:Section::Network,id:"network",title:"Сеть",description:"Узлы, туннели, DNS и маршруты",keywords:"geoip geosite geodata dns сеть узел маршрут туннель mTLS routing прямой reject peer resolver ipv4 ipv6 маршрутизация",icon:"M12 4v5 M5 20v-6h14v6 M12 9v5 M5 20h.01 M19 20h.01 M12 4h.01"},
    Entry{section:Section::Cores,id:"cores",title:"Сетевые ядра",description:"Xray, Sudoku и подключения",keywords:"xray sudoku core vless vmess trojan hysteria tuic mtproto ws grpc",icon:"M6 6h12v12H6z M9 9h6v6H9z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4"},
    Entry{section:Section::Subscriptions,id:"subscriptions",title:"Подписка",description:"Группы, ссылки и экспорт",keywords:"подписка подписки qr base64 ссылка экспорт группы clients subscription url token ключ доступ выбор клиенты",icon:"M9 15l6-6 M8 16l-2 2a3 3 0 0 1-4-4l4-4a3 3 0 0 1 4 0 M16 8l2-2a3 3 0 0 1 4 4l-4 4a3 3 0 0 1-4 0"},
    Entry{section:Section::Integrations,id:"integrations",title:"Интеграции",description:"API и доступ сервисов",keywords:"api token heartbeat pairing api http json интеграции доступ",icon:"M8 3v6 M16 3v6 M5 9h14v3a7 7 0 0 1-14 0z M12 19v3"},
    Entry{section:Section::Maintenance,id:"maintenance",title:"Обслуживание",description:"Резервные копии и обслуживание ОС",keywords:"backup копия архив апдейт обновление apt диск os версия восстановление таймер sqlite пакет безопасность обновления зависимости",icon:"M14 7l3 3 5-5a6 6 0 0 1-8 8L6 21a2 2 0 0 1-3-3l8-8a6 6 0 0 1 8-8z"},
    Entry{section:Section::Labs,id:"labs",title:"Connect Labs",description:"Изолированные экспериментальные режимы",keywords:"labs эксперимент wireguard amneziawg dokodemo лаборатория",icon:"M9 3h6 M10 3v7L4 20a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1L14 10V3 M7 16h10"},
    Entry{section:Section::About,id:"about",title:"О Connect Hub",description:"Информация о панели",keywords:"версия rust github репозиторий информация about",icon:"M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20 M12 11v6 M12 7h.01"},
];
fn entry(section:Section)->Entry{ENTRIES.iter().find(|e|e.section==section).copied().expect("fixed section")}
fn matches(entry:Entry,query:&str)->bool{
    let mut haystack=format!("{} {} {}",entry.title,entry.description,entry.keywords);
    if entry.section==Section::Appearance {
        for (_,name,sub,_) in crate::palette::PALETTES{haystack.push_str(&format!(" {name} {sub}"));}
    }
    let haystack=haystack.to_lowercase();
    query.trim().to_lowercase().split_whitespace().all(|word|haystack.contains(word))
}
pub(crate) fn section_id(section:SettingsSection)->&'static str{entry(section).id}
pub(crate) fn parse_section(id:&str)->Option<SettingsSection>{ENTRIES.iter().find(|e|e.id==id).map(|e|e.section)}
pub(crate) fn search_sections(query:&str)->Vec<(SettingsSection,&'static str,&'static str)> {
    ENTRIES.into_iter().filter(|e|matches(*e,query)).map(|e|(e.section,e.title,e.description)).collect()
}
#[component]
fn SectionIcon(path:&'static str)->impl IntoView{
    view!{<svg class="settings-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d=path/></svg>}
}
#[component]
pub(crate) fn Settings(
    username:String,
    theme:RwSignal<Theme>,
    palette:RwSignal<crate::palette::Palette>,
    section:RwSignal<Option<SettingsSection>>,
    session:RwSignal<Option<Identity>>,
    rotation_notice:RwSignal<bool>,
)->impl IntoView{
    let query=RwSignal::new(String::new());
    let username=StoredValue::new(username);
    view!{
        {move||if let Some(active)=section.get(){
            let selected=entry(active);
            view!{
                <div class="settings-shell" data-settings-section=selected.id>
                    <aside class="settings-navigation" aria-label="Разделы настроек">
                        <button class="settings-back" type="button" on:click=move|_|{query.set(String::new());section.set(None)}>
                            <span aria-hidden="true">"‹"</span>"Все настройки"
                        </button>
                        <nav class="settings-nav-list">
                            {ENTRIES.into_iter().map(|item|view!{
                                <button class="settings-nav-item" type="button" data-settings-nav=item.id
                                    aria-current=move||if section.get()==Some(item.section){"page"}else{"false"}
                                    class:active=move||section.get()==Some(item.section)
                                    on:click=move|_|section.set(Some(item.section))>
                                    <SectionIcon path=item.icon/><span>{item.title}</span>
                                </button>
                            }).collect_view()}
                        </nav>
                    </aside>
                    <div class="settings-content">
                        <h1>{selected.title}</h1>
                        <p class="muted settings-description">{selected.description}</p>
                        {match active{
                            Section::Panel=>view!{<PanelStateCard/>}.into_any(),
                            Section::Appearance=>view!{<Appearance theme palette/>}.into_any(),
                            Section::Account=>view!{
                                <section class="card status" aria-labelledby="account-heading">
                                    <h2 id="account-heading">"Учётная запись"</h2>
                                    <p>"Текущий логин: " <strong>{username.get_value()}</strong></p>
                                    <PasswordForm session rotation_notice/>
                                </section>
                            }.into_any(),
                            Section::Security=>view!{<crate::security::SecurityPage/>}.into_any(),
                            Section::Migration=>view!{<MigrationCard section/>}.into_any(),
                            Section::Network=>view!{<crate::network::LocalNetwork/>}.into_any(),
                            Section::Cores=>view!{<CoresCard/>}.into_any(),
                            Section::Subscriptions=>view!{<crate::published_export::PublishedExportCard/>}.into_any(),
                            Section::Integrations=>view!{<IntegrationsCard/>}.into_any(),
                            Section::Maintenance=>view!{
                                <BackupCard/>
                                <p class="muted">"Проверка и установка обновлений доступны в верхней кнопке «Обновления»."</p>
                            }.into_any(),
                            Section::Labs=>view!{<LabsCard/>}.into_any(),
                            Section::About=>view!{<AboutCard/>}.into_any(),
                        }}
                    </div>
                </div>
            }.into_any()
        }else{
            view!{
                <div class="settings-index">
                    <h1>"Настройки"</h1>
                    <label class="settings-search">"Поиск по настройкам"
                        <input type="search" name="settings-search" placeholder="Например, пароль, DNS или резервная копия"
                            prop:value=move||query.get() on:input=move|event|query.set(event_target_value(&event))/>
                    </label>
                    <div class="settings-grid">
                        {move||ENTRIES.into_iter().filter(|item|matches(*item,&query.get())).map(|item|view!{
                            <button type="button" class="settings-tile" data-settings-card=item.id
                                on:click=move|_|section.set(Some(item.section))>
                                <span class="settings-tile-icon"><SectionIcon path=item.icon/></span>
                                <span class="settings-tile-copy"><strong>{item.title}</strong><small>{item.description}</small></span>
                                <span class="settings-chevron" aria-hidden="true">"›"</span>
                            </button>
                        }).collect_view()}
                    </div>
                    {move||(!ENTRIES.iter().any(|item|matches(*item,&query.get()))).then(||view!{
                        <p class="muted" role="status">"Подходящие параметры не найдены."</p>
                    })}
                </div>
            }.into_any()
        }}
    }
}

#[component]
fn Appearance(theme:RwSignal<Theme>,palette:RwSignal<crate::palette::Palette>)->impl IntoView{
    let save_failed=RwSignal::new(false);
    let select_theme=move|value:Theme|{theme.set(value);save_failed.set(!value.store());};
    view!{
        <section class="card status" aria-labelledby="appearance-heading">
            <h2 id="appearance-heading">"Режим оформления"</h2>
            <p class="muted">"Тема сохраняется в этом браузере."</p>
            <div class="appearance-options" role="group" aria-labelledby="appearance-heading">
                <button type="button" class="appearance-option" aria-pressed=move||(theme.get()==Theme::Light).to_string()
                    class:selected=move||theme.get()==Theme::Light on:click=move|_|select_theme(Theme::Light)>
                    <span class="theme-preview theme-preview-light" aria-hidden="true"><i></i><i></i><i></i></span>
                    "Светлая тема"
                </button>
                <button type="button" class="appearance-option" aria-pressed=move||(theme.get()==Theme::Dark).to_string()
                    class:selected=move||theme.get()==Theme::Dark on:click=move|_|select_theme(Theme::Dark)>
                    <span class="theme-preview theme-preview-dark" aria-hidden="true"><i></i><i></i><i></i></span>
                    "Тёмная тема"
                </button>
            </div>
            <p class="error" role="status">{move||if save_failed.get(){"Тема применена, но браузер не сохранил выбор."}else{""}}</p>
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
            <div class="section-heading"><h2 id="panel-parameters">"Текущая конфигурация панели"</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>"Проверить состояние"</button></div>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|v|view!{
                <dl class="settings-values" data-panel-settings="true">
                    <dt>"Продукт"</dt><dd>{v.product}</dd>
                    <dt>"Версия"</dt><dd>{v.version}</dd>
                    <dt>"Адрес панели"</dt><dd>{v.origin}</dd>
                    <dt>"Хранилище"</dt><dd>{v.storage_backend}</dd>
                    <dt>"Защищённые cookie сеанса"</dt><dd>{if v.secure_session{"Да"}else{"Нет (локальный HTTP)"}}</dd>
                </dl>
            })}
            <p class="muted">"Адрес входа и серверные параметры задаёт локальный администратор при установке и настройке HTTPS. Изменение адреса веб-сессией не разрешено, чтобы не потерять доступ."</p>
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
            <h2>"Перенос данных Rust Edition"</h2>
            <p class="error" role="alert">{move||error.get()}</p>
            <p>{move||backend.get().map(|value|format!("Активное хранилище: {value}"))}</p>
            <p>"Эта редакция использует отдельную базу данных. Старые базы Connect Hub не импортируются автоматически."</p>
            <button type="button" on:click=move|_|section.set(Some(Section::Maintenance))>"Резервные копии"</button>
            <details><summary>"SQLite → PostgreSQL"</summary>
                <p>"Для переноса используйте проверенную закрытую резервную копию RE и пустую локальную схему PostgreSQL. Операция не меняет активную базу и не переключает службу."</p>
                <code class="settings-command">"connect-hub --postgres-socket /var/run/postgresql --postgres-database connect_hub --postgres-user connect_hub copy-to-postgres --source /protected/backup.sqlite"</code>
                <a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/postgres.md" target="_blank" rel="noopener noreferrer">"Инструкция PostgreSQL"</a>
            </details>
        </section>
    }
}

#[component]
fn BackupCard()->impl IntoView{
    use connect_hub_domain::ManagedBackupStatus;
    let data=RwSignal::new(None::<ManagedBackupStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let notice=RwSignal::new(String::new());
    let refresh=move|create:bool|{
        if busy.get_untracked(){return;}
        if create && !crate::confirm("Создать приватную резервную копию текущей SQLite базы? Существующие копии не будут заменены."){return;}
        busy.set(true);error.set(String::new());notice.set(String::new());
        spawn_local(async move{
            let result=if create{api::post::<ManagedBackupStatus,_>("/settings/backups",&()).await}else{api::get::<ManagedBackupStatus>("/settings/backups").await};
            match result{
                Ok(value)=>{let _=data.try_set(Some(value));if create{let _=notice.try_set("Приватная резервная копия создана и проверена.".into());}}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    refresh(false);
    view!{
        <section class="card status" aria-labelledby="backups-heading">
            <div class="section-heading"><h2 id="backups-heading">"Резервные копии"</h2>
                <div class="actions">
                    <button type="button" disabled=move||busy.get() on:click=move|_|refresh(false)>"Проверить копии"</button>
                    <button type="button" class="primary" disabled=move||busy.get()||!data.get().is_some_and(|v|v.can_create)
                        on:click=move|_|refresh(true)>"Создать копию"</button>
                </div>
            </div>
            <p class="muted">"Копии хранятся на сервере в приватном каталоге. Браузер не скачивает базу с ключами и паролями. Сессии в копию не включены, старые файлы автоматически не удаляются."</p>
            <p class="error" role="alert">{move||error.get()}</p><p role="status">{move||notice.get()}</p>
            {move||data.get().map(|v|if v.state=="available"{
                view!{
                    <div data-backups-state="available">
                        <p>{format!("Копий: {} из {}",v.entries.len(),v.capacity)}</p>
                        {v.entries.into_iter().map(|row|{
                            let date=web_sys::js_sys::Date::new_0();date.set_time(row.created_at as f64*1000.0);
                            view!{<div class="component-version"><strong>{row.filename}</strong>
                                <span>{date.to_iso_string().as_string().unwrap_or_default()}</span>
                                <span>{format!("{:.2} МиБ",row.bytes as f64/1048576.0)}</span></div>}
                        }).collect_view()}
                    </div>
                }.into_any()
            }else{
                view!{<p data-backups-state=v.state class="muted">"Управляемые копии SQLite недоступны для этой конфигурации сервера."</p>}.into_any()
            })}
            <details><summary>"Автоматические копии и восстановление"</summary>
                <p>"Администратор Debian может включить ежедневный таймер. Восстановление выполняется только в отдельный новый файл, после проверки и локального согласования."</p>
                <code class="settings-command">"systemctl enable --now connect-hub-re-backup.timer"</code>
                <code class="settings-command">"systemctl list-timers connect-hub-re-backup.timer"</code>
                <a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/debian-backup.md" target="_blank" rel="noopener noreferrer">"Инструкция восстановления"</a>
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
            <p>"Панель использует защищённую сессию для административных методов API. Изменения требуют того же источника запроса. Узлы и подписки используют отдельные ограниченные ключи."</p>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|v|view!{
                <dl class="settings-values" data-integrations-status="true">
                    <dt>"Адрес API"</dt><dd>{format!("{}/api/v1",v.origin)}</dd>
                    <dt>"Импорт подписки по ссылке"</dt><dd>{if v.subscription_urls{"Разрешён конфигурацией HTTPS"}else{"Не включён"}}</dd>
                </dl>
            })}
            <h3>"Реальные методы API"</h3>
            <ul class="settings-methods">
                <li><code>"GET /api/v1/auth/session"</code>" — текущая авторизация"</li>
                <li><code>"GET /api/v1/network/nodes"</code>" — зарегистрированные узлы (администратор)"</li>
                <li><code>"POST /api/v1/network/nodes/{id}/heartbeat"</code>" — ограниченный ключ узла"</li>
                <li><code>"GET /api/v1/subscriptions/saved"</code>" — группы подписок (администратор)"</li>
                <li><code>"GET /api/v1/subscriptions/import"</code>" — импорт с отдельным ключом доступа при разрешённом HTTPS"</li>
            </ul>
            <p class="muted">"Внешние уведомления и каталоги не настроены в этой редакции. Ключи сопряжения создаются в разделе Сеть, ключи подписок — в разделе Подписка."</p>
        </section>
    }
}

#[component]
fn LabsCard()->impl IntoView{
    view!{
        <section class="card status"><h2>"Изолированные сетевые адаптеры"</h2>
            <p class="muted">"Режимы требуют отдельной локальной настройки. Панель не активирует их автоматически и не меняет системные маршруты. Публичное развёртывание не считается подтверждённым."</p>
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
            <p>{move||version.get().map(|value|format!("Установленная версия: {value}"))}</p>
            <p>"Независимая панель на Rust с интерфейсом Rust/WASM."</p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re" target="_blank" rel="noopener noreferrer">"Репозиторий GitHub"</a></p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re/releases" target="_blank" rel="noopener noreferrer">"Релизы"</a></p>
            <p><a href="https://github.com/sanderstripa/connect-hub-re/blob/main/docs/release-acceptance.md" target="_blank" rel="noopener noreferrer">"Функциональность и проверка релизов"</a></p>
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
        <form class="password-form" aria-label="Смена пароля" on:submit=move |event| {
            event.prevent_default();
            if busy.get_untracked() { return; }
            let (Some(current), Some(replacement), Some(confirmation)) =
                (current.get(), replacement.get(), confirmation.get()) else { return; };
            let current_password = current.value();
            let new_password = replacement.value();
            if new_password != confirmation.value() {
                error.set("Новые пароли не совпадают.".into());
                return;
            }
            if !(12..=1024).contains(&new_password.len()) {
                error.set("Новый пароль должен занимать от 12 до 1024 байт.".into());
                return;
            }
            if new_password == current_password {
                error.set("Новый пароль должен отличаться от текущего.".into());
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
            <p class="muted">"После смены пароля все активные сеансы завершатся."</p>
            <label>"Текущий пароль"
                <input node_ref=current name="rotation-current" type="password" autocomplete="current-password" required disabled=move || busy.get()/>
            </label>
            <label>"Новый пароль"
                <input node_ref=replacement name="rotation-new" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <label>"Повторите новый пароль"
                <input node_ref=confirmation name="rotation-confirmation" type="password" autocomplete="new-password" required disabled=move || busy.get()/>
            </label>
            <p class="error" role="alert">{move || error.get()}</p>
            <button type="submit" class="primary" disabled=move || busy.get()>"Сменить пароль"</button>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_legacy_theme_values_and_dark_default() {
        for theme in [Theme::Light, Theme::Dark] {
            assert!(Theme::from_preference(Some(theme.value())) == theme);
        }
        assert!(Theme::from_preference(None).is_dark());
        assert!(Theme::from_preference(Some("invalid")).is_dark());
    }
}
