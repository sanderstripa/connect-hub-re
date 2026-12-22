use crate::api;
use connect_hub_domain::{ComponentInventory, ComponentVersion};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn status(row: &ComponentVersion) -> &'static str {
    match row.state.as_str() {
        "cache_equal" => "Совпадает с кандидатом APT",
        "update_available" => "Доступно в кэше APT",
        "candidate_not_newer" => "Кандидат не новее",
        "not_installed" => "Не установлен",
        "no_candidate" => "Нет кандидата APT",
        "verified" => "Версия подтверждена",
        "reported" => "Версия отдельной копии",
        _ => "Нет данных",
    }
}

#[component]
pub(crate) fn ComponentVersions() -> impl IntoView {
    let inventory = RwSignal::new(None::<ComponentInventory>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let check = move |_| {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        inventory.set(None);
        spawn_local(async move {
            match api::get::<ComponentInventory>("/maintenance/components").await {
                Ok(data) => { let _ = inventory.try_set(Some(data)); }
                Err(message) => { let _ = error.try_set(message); }
            }
            let _ = busy.try_set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="maintenance-heading">
            <div class="section-heading">
                <h2 id="maintenance-heading">"Версии компонентов"</h2>
                <button type="button" disabled=move || busy.get() on:click=check>
                    {move || if busy.get() {"Проверяю…"} else {"Проверить версии"}}
                </button>
            </div>
            <p class="muted">"Установленные версии, отдельные компоненты панели и кандидаты из локального кэша APT. Это не проверка свежих обновлений в интернете. Установка и обновление пакетов здесь не выполняются."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || inventory.get().map(|data| view! {
                <p data-panel-version="true">"Версия работающей панели: " {data.panel_version}</p>
                {["panel", "network", "security", "os"].into_iter().zip([
                    "Панель управления", "Сетевые компоненты", "Безопасность", "Операционная система"
                ]).map(|(group, label)| {
                    let rows = data.items.iter().filter(|row| row.group == group).cloned().collect::<Vec<_>>();
                    view! {
                        <div class="component-block">
                            <h3>{label}</h3>
                            {rows.into_iter().map(|row| {
                                let state = status(&row);
                                view! {
                                    <div class="component-version" data-component=row.id>
                                        <strong>{row.label}</strong>
                                        <span><small>"Установлено"</small>{row.installed.unwrap_or_else(|| "—".into())}</span>
                                        <span><small>"Кандидат APT"</small>{row.candidate.unwrap_or_else(|| "—".into())}</span>
                                        <span class="muted">{state}</span>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }
                }).collect_view()}
            })}
        </section>
    }
}

#[component]
pub(crate) fn OsUpgradePlan() -> impl IntoView {
    use connect_hub_domain::AptUpgradePlan;
    let plan=RwSignal::new(None::<AptUpgradePlan>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let check=move |_| {
        if busy.get_untracked(){return;}
        busy.set(true); error.set(String::new()); plan.set(None);
        spawn_local(async move {
            match api::get::<AptUpgradePlan>("/maintenance/os-plan").await {
                Ok(data)=>{let _=plan.try_set(Some(data));}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    view! {
        <section class="card status" aria-labelledby="apt-plan-heading">
            <div class="section-heading">
                <h2 id="apt-plan-heading">"Обновления ОС"</h2>
                <button type="button" disabled=move || busy.get() on:click=check>
                    {move || if busy.get() {"Проверяю…"} else {"Проверить план APT"}}
                </button>
            </div>
            <p class="muted">"Только локальные индексы APT. Пакеты не скачиваются и не устанавливаются. План может измениться после обновления индексов."</p>
            <details>
                <summary>"Действия администратора Debian 13"</summary>
                <p class="muted">"Эти операции выполняются только в локальном доверенном терминале root с отдельным подтверждением. Веб-панель не получает права установки пакетов. После завершения обновите план."</p>
                <p><small>"Обновить индексы"</small><br/><code>"/usr/lib/connect-hub-re/connect-hub os-maintenance refresh"</code></p>
                <p><small>"Прямые обновления безопасности (без новых зависимостей)"</small><br/><code>"/usr/lib/connect-hub-re/connect-hub os-maintenance security-direct"</code></p>
                <p><small>"Обновить без новых пакетов"</small><br/><code>"/usr/lib/connect-hub-re/connect-hub os-maintenance upgrade-direct"</code></p>
                <p><small>"Обновить с новыми зависимостями, без удаления пакетов"</small><br/><code>"/usr/lib/connect-hub-re/connect-hub os-maintenance upgrade-with-dependencies"</code></p>
            </details>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || plan.get().map(|data| {
                if data.state!="local_cache" {
                    return view!{<p data-os-plan="unknown" role="status">"Нет надёжных данных локального APT. Нулевое количество обновлений не подтверждено."</p>}.into_any();
                }
                let total=data.upgrades.len();
                let seconds=data.checked_at.rem_euclid(86400);
                let check_time=format!("{:02}:{:02}:{:02} UTC",seconds/3600,seconds/60%60,seconds%60);
                let security=data.upgrades.iter().filter(|x|x.security).count();
                let held=data.upgrades.iter().filter(|x|x.plan=="held").count();
                view!{
                    <div data-os-plan="local_cache">
                        <p class="muted">"Время проверки: " {check_time}</p>
                        <p>"Всего кандидатов: " <strong>{total}</strong>" · Безопасность по APT: " <strong>{security}</strong>" · Отложены: " <strong>{held}</strong></p>
                        <details open={total > 0}>
                            <summary>"Список пакетов"</summary>
                            {data.upgrades.into_iter().map(|row|{
                                let label=match row.plan.as_str() {
                                    "direct"=>"Без новых пакетов",
                                    "expanded"=>"Доступен в плане с новыми пакетами",
                                    _=>"Отложен APT",
                                };
                                view!{
                                    <div class="component-version">
                                        <strong>{format!("{} ({})",row.package,row.architecture)}</strong>
                                        <span><small>"Установлено"</small>{row.installed}</span>
                                        <span><small>"Кандидат"</small>{row.candidate}</span>
                                        <span>{label}{row.security.then_some(" · Безопасность")}</span>
                                    </div>
                                }
                            }).collect_view()}
                        </details>
                        {(!data.new_dependencies.is_empty()).then(||view!{
                            <details><summary>"Дополнительные пакеты в расширенном плане"</summary>
                                {data.new_dependencies.into_iter().map(|row|view!{<p>{format!("{} ({}) {}",row.package,row.architecture,row.version)}</p>}).collect_view()}
                            </details>
                        })}
                    </div>
                }.into_any()
            })}
        </section>
    }
}

#[component]
pub(crate) fn HttpsCertificateCard() -> impl IntoView {
    use connect_hub_domain::HttpsCertificateStatus;
    let status=RwSignal::new(None::<HttpsCertificateStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let check=move |_| {
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());status.set(None);
        spawn_local(async move{
            match api::get::<HttpsCertificateStatus>("/maintenance/https-certificate").await{
                Ok(data)=>{let _=status.try_set(Some(data));}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    view!{
        <section class="card status" aria-labelledby="https-certificate-heading">
            <div class="section-heading">
                <h2 id="https-certificate-heading">"Сертификат HTTPS"</h2>
                <button type="button" disabled=move || busy.get() on:click=check>
                    {move || if busy.get(){"Проверяю…"}else{"Проверить сертификат"}}
                </button>
            </div>
            <p class="muted">"Сертификат, который отдаёт локальный HTTPS-вход панели. Проверяется доверие по системным центрам сертификации и имени панели. Доступ извне и продление этим не проверяются."</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || status.get().map(|data|{
                let label=match data.state.as_str(){
                    "trusted"=>"Цепочка и имя проверены",
                    "untrusted"=>"Системная проверка не прошла",
                    "not_configured"=>"HTTPS панели не настроен",
                    _=>"Не удалось подтвердить сертификат",
                };
                let address=data.host.zip(data.port).map(|(h,p)|format!("{h}:{p}"));
                view!{
                    <div data-https-status=data.state>
                        <p><strong>{label}</strong></p>
                        {address.map(|a|view!{<p>{a}</p>})}
                        {data.verify_code.filter(|n|*n!=0).map(|n|view!{<p class="muted">"Код проверки OpenSSL: " {n}</p>})}
                        {data.certificate.map(|c|view!{
                            <dl>
                                <dt>"Владелец"</dt><dd>{c.subject}</dd>
                                <dt>"Выдан"</dt><dd>{c.issuer}</dd>
                                <dt>"Действителен с (UTC)"</dt><dd>{c.not_before}</dd>
                                <dt>"Действителен до (UTC)"</dt><dd>{c.not_after}</dd>
                                <dt>"Отпечаток SHA-256"</dt><dd style="overflow-wrap:anywhere">{c.sha256_fingerprint}</dd>
                            </dl>
                        })}
                    </div>
                }
            })}
        </section>
    }
}
