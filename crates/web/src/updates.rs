use crate::{api,confirm};
use connect_hub_domain::{AptUpgradePlan,ComponentInventory,ComponentVersion,UpdateCenterState,UpdateRequest,UpdateCore,UpdateChannel};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;
use std::time::Duration;

fn time_text(at:i64)->String{
    let date=web_sys::js_sys::Date::new_0();date.set_time(at as f64*1000.0);
    date.to_iso_string().as_string().unwrap_or_else(||"Неизвестно".into())
}
fn label(state:&str,fresh:bool)->&'static str{
    match state{
        "available"|"update_available"=>"Доступно обновление",
        "current"=>"Актуально",
        "installed_newer"=>"Установленная версия новее опубликованной",
        "cache_equal" if fresh=>"Актуально (по APT)",
        "cache_equal"=>"Совпадает с локальным кэшем APT",
        "candidate_not_newer"=>"Нет более новой версии в кэше",
        "verified"=>"Поддерживаемая версия проверена",
        "reported"=>"Установленная версия определена",
        "configured"=>"Настроено (версия не подтверждена)",
        "not_configured"=>"Не настроено",
        "bundled"=>"В составе панели / HTTPS",
        "not_installed"=>"Не установлен",
        "no_candidate"=>"Нет опубликованной версии",
        "unmanaged"=>"Обновление через панель недоступно",
        "unverified_installed"=>"Установленная версия не подтверждена",
        _=>"Не проверено",
    }
}
fn state_icon(state:&str,fresh:bool)->&'static str {
    match state {
        "running"=>"loading",
        "available"|"update_available"|"failed"|"partial"|"error"=>"exclamation-circle",
        "current"|"verified"|"succeeded"|"installed_newer"=>"check-circle",
        "cache_equal" if fresh=>"check-circle",
        _=>"clock-circle",
    }
}
#[component]
fn UpdateRow(row:ComponentVersion,fresh:bool,#[prop(default=false)] overview:bool)->impl IntoView{
    let status=label(&row.state,fresh);
    let glyph=state_icon(&row.state,fresh);
    let managed=matches!(row.id.as_str(),"xray"|"caddy-managed"|"hysteria2"|"tuic"|"sudoku"|"mtproto"|"wg"|"awg"|"forward"|"acme");
    let source=if row.state=="bundled"{"Обновляется вместе с содержащей этот компонент сборкой."}else if managed{"Устанавливается только отдельно проверенная поддерживаемая сборка. Произвольные версии не устанавливаются автоматически."}
        else{"Обновляется средствами APT в составе проверенного плана ОС; отдельный механизм установки не дублируется."};
    let purpose=match row.id.as_str(){
        "caddy"=>"Системный пакет веб-сервера Debian. Не нужен для HTTPS панели, если используется отдельная сборка Caddy ниже.",
        "caddy-managed"=>"Веб-сервер и HTTPS-вход панели, терминатор TLS. Обслуживает интерфейс и поддерживаемые HTTPS-подключения; не дублирует системный Caddy.",
        "xray"=>"Ядро VLESS, VMess, Trojan и других поддерживаемых Xray-протоколов. Требуется, только если используются эти подключения.",
        "hysteria2"=>"Shoes — выделенное ядро Hysteria2, протокола поверх QUIC. Не нужно для VLESS или Sudoku.",
        "tuic"=>"Отдельный сервер TUIC (QUIC). Нужен только для подключений TUIC.",
        "sudoku"=>"Ядро протокола Sudoku. Нужен только при создании подключений Sudoku.",
        "mtproto"=>"Telemt — прокси Telegram по MTProto. Не нужен для остальных VPN-протоколов.",
        "wg"=>"WireGuard — отдельный VPN-туннель. Нужен только для WireGuard.",
        "awg"=>"AmneziaWG — разновидность WireGuard. Нужна только для AmneziaWG.",
        "forward"=>"Встроенная в Connect Hub RE служба фиксированной переадресации. Обновляется вместе с панелью.",
        "fail2ban"=>"Защита SSH от многократных неудачных попыток входа. Обновляется через Debian APT.",
        "openssl"=>"Криптографические библиотеки и инструменты ОС для TLS. Обновляются через Debian APT.",
        "acme"=>"Автоматическое получение и продление сертификатов через Caddy. Отдельный acme.sh не требуется.",
        _=>"Системный компонент из каталога Debian.",
    };
    let optional=matches!(row.id.as_str(),"xray"|"hysteria2"|"tuic"|"sudoku"|"mtproto"|"wg"|"awg")&&matches!(row.state.as_str(),"not_installed"|"not_configured");
    let status=if overview&&optional{"Не используется"}else{status};
    let row_state=row.state.clone();
    view!{
        <details class="update-row" data-component=row.id>
            <summary><span><strong>{row.label}</strong><small>{row.installed.clone().map(|v|if overview{v}else{format!("Установлено: {v}")}).unwrap_or(if overview{"—".into()}else{"Версия не определена".into()})}</small></span><span class="update-state" data-state=row_state><crate::icons::Icon name=glyph/>{status}</span></summary>
            <div class="update-details">
                {overview.then(||view!{<p>{purpose}</p>})}<p>{source}</p>{(overview&&optional).then(||view!{<p class="muted">"Этот компонент не используется сейчас и устанавливать его не требуется."</p>})}
                {row.candidate.map(|v|view!{<p>{if managed{"Поддерживаемая версия: "}else{"Кандидат APT: "}}<strong>{v}</strong></p>})}
                {(!fresh && !managed).then(||view!{<p class="muted">"Кандидаты из локального кэша, не результат успешного обновления индексов."</p>})}
            </div>
        </details>
    }
}

#[component]
pub(crate) fn UpdateCenter(#[prop(default=false)] overview:bool)->impl IntoView{
    let data=RwSignal::new(None::<UpdateCenterState>);
    let local=RwSignal::new(None::<ComponentInventory>);
    let local_plan=RwSignal::new(None::<AptUpgradePlan>);
    let busy=RwSignal::new(false);
    let inventory_busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let last_local=RwSignal::new(None::<i64>);
    let reload_local=move||{
        if inventory_busy.try_get_untracked()!=Some(false){return;}
        inventory_busy.set(true);
        spawn_local(async move{
            match api::get::<ComponentInventory>("/maintenance/components").await{
                Ok(v)=>{let _=last_local.try_set(Some(v.checked_at));let _=local.try_set(Some(v));}
                Err(e)=>{let _=error.try_set(e);}
            }
            let _=inventory_busy.try_set(false);
        });
    };
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get::<UpdateCenterState>("/maintenance/update-center").await{
                Ok(state)=>{
                    let previous=data.try_get_untracked().flatten().and_then(|v|v.operation.map(|o|o.finished_at));
                    let changed=previous!=state.operation.as_ref().map(|o|o.finished_at);
                    if data.try_set(Some(state)).is_some(){return;}
                    if changed{reload_local();}
                }
                Err(e)=>{let _=error.try_set(e);}
            }
            let _=busy.try_set(false);
        });
    };
    reload_local();refresh();
    if let Ok(interval)=leptos::leptos_dom::helpers::set_interval_with_handle(move||{
        if data.try_get_untracked().is_some(){refresh();}
    },Duration::from_secs(3)){on_cleanup(move||interval.clear());}
    let running=move||data.get().and_then(|s|s.operation).is_some_and(|job|job.state=="running");
    let ready=move||data.get().is_some_and(|s|s.control_available&&s.generation.is_some()&&!s.operation.is_some_and(|o|o.state=="running"));
    let send=move|request:UpdateRequest|{
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());
        spawn_local(async move{
            match api::post::<(),_>("/maintenance/update-center",&request).await{
                Ok(())=>{},
                Err(e)=>{let _=error.try_set(e);}
            }
            let _=busy.try_set(false);
            if busy.try_get_untracked().is_some(){refresh();}
        });
    };
    let check=move |_|{
        if data.get_untracked().is_some_and(|s|s.control_available){send(UpdateRequest::Check{});}
        else{
            if busy.get_untracked()||inventory_busy.get_untracked(){return;}
            busy.set(true);error.set(String::new());
            spawn_local(async move{
                match api::get::<ComponentInventory>("/maintenance/components").await{
                    Ok(v)=>{let _=last_local.try_set(Some(v.checked_at));let _=local.try_set(Some(v));}
                    Err(e)=>{let _=error.try_set(e);}
                }
                match api::get::<AptUpgradePlan>("/maintenance/os-plan").await{
                    Ok(v)=>{let _=last_local.try_set(Some(v.checked_at));let _=local_plan.try_set(Some(v));}
                    Err(e)=>{let _=error.try_set(e);}
                }
                let _=busy.try_set(false);
            });
        }
    };
    let channel=RwSignal::new(UpdateChannel::Stable);
    let apply_core=move|core:UpdateCore|{
        let Some(generation)=data.get_untracked().and_then(|s|s.generation)else{return;};
        let selected=channel.get_untracked();
        if confirm("Установить выбранную проверенную версию ядра? Подключения могут кратковременно прерваться; панель восстановит прежнее состояние автоматически."){send(UpdateRequest::Core{generation,core,channel:selected});}
    };
    let apply=move|action:&'static str|{
        let Some(s)=data.get_untracked()else{return;};
        let Some(generation)=s.generation else{return;};
        let (request,prompt)=match action{
            "panel"=>(UpdateRequest::Panel{generation},"Установить проверенную новую версию панели? Панель перезапустится, активная конфигурация сохраняется."),
            "security"=>(UpdateRequest::Security{generation},"Установить показанные прямые обновления безопасности? Службы могут перезапуститься."),
            "all"=>(UpdateRequest::All{generation},"Установить показанные системные обновления и новые зависимости без удаления пакетов? Службы могут перезапуститься."),
            "geoip"=>(UpdateRequest::GeoIp{generation},"Установить отсутствующий проверенный geoip.dat? Существующие файлы не изменяются."),
            "geosite"=>(UpdateRequest::GeoSite{generation},"Установить отсутствующий проверенный geosite.dat? Существующие файлы не изменяются."),
            "geoall"=>(UpdateRequest::GeoAll{generation},"Установить все отсутствующие поддерживаемые GeoFiles? Существующие файлы не изменяются."),
            "reboot"=>(UpdateRequest::Reboot{generation},"Перезагрузить сервер? Все подключения будут временно недоступны."),
            _=>return,
        };
        if confirm(prompt){send(request);}
    };
    view!{
        <h1>"Обновления"</h1>
        <section class="card status update-overview">
            <div class="section-heading">
                <button type="button" class="primary" data-update-check="true" disabled=move||busy.get()||inventory_busy.get()||running() on:click=check><crate::icons::Icon name="reload"/>"Проверить всё"</button>
                <span class="muted">"Последняя проверка: "{move||data.get().map(|s|if s.control_available{s.checked_at}else{s.checked_at.or_else(||last_local.get())}).flatten().map(|t|if overview{let d=web_sys::js_sys::Date::new_0();d.set_time(t as f64*1000.0);format!("{:02}.{:02}.{}, {:02}:{:02}:{:02}",d.get_date(),d.get_month()+1,d.get_full_year(),d.get_hours(),d.get_minutes(),d.get_seconds())}else{time_text(t)}).unwrap_or("Не выполнялась".into())}</span>
            </div>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||data.get().map(|s|view!{
                {(!s.control_available).then(||view!{<p class="muted">"Привилегированная служба обновлений недоступна. Показывается только локальная информация; установка запрещена."</p>})}
                {s.operation.map(|job|{
                    let status=match job.state.as_str(){
                        "running"=>"Выполняется…","succeeded"=>"Успешно","partial"=>"Не все источники проверены",
                        "failed"=>"Ошибка","requested"=>"Запрошена перезагрузка",_=>"Состояние неизвестно",
                    };
                    let message=match job.state.as_str(){
                        "running"=>"Запрос принят, операция выполняется.".into(),
                        "partial"=>"Подтверждена только часть источников. Доступны успешно проверенные операции.".into(),
                        "succeeded"=>"Операция завершена, результат проверен.".into(),
                        "requested"=>"Запрос перезагрузки принят; завершение не подтверждено.".into(),
                        _=>job.message,
                    };
                    let glyph=state_icon(&job.state,false);
                    view!{<div class="update-job" data-update-job=job.state role="status"><strong><crate::icons::Icon name=glyph/>{status}</strong><p class="muted">{message}</p></div>}
                })}
            })}
        </section>

        <section class="card status update-category">
            <h2>"Панель управления"</h2>
            <details class="update-row" data-component="connect-hub-re">
                <summary><span><strong>"Connect Hub RE"</strong><small>{move||data.get().and_then(|s|s.release.installed).or_else(||local.get().map(|v|v.panel_version)).map(|v|format!("Установлено: {v}")).unwrap_or("Версия не определена".into())}</small></span>
                    <span class="update-state" data-state=move||data.get().map(|s|s.release.state).unwrap_or_default()>{move||{let state=data.get().map(|s|s.release.state).unwrap_or_default();let glyph=state_icon(&state,false);view!{<crate::icons::Icon name=glyph/>{label(&state,false)}}}}</span></summary>
                <div class="update-details">
                    <p class="muted">"Проверяется только последняя стабильная версия независимого репозитория Connect Hub RE с контрольной суммой пакета. После обновления панели войдите снова."</p>
                    {move||data.get().and_then(|s|s.release.available).map(|v|view!{<p>"Опубликованная версия: " <strong>{v}</strong></p>})}
                    {move||data.get().is_some_and(|s|s.release.state=="available").then(||view!{
                        <button class="primary" type="button" disabled=move||!ready()||busy.get() on:click=move|_|apply("panel")>"Обновить"</button>
                    })}
                </div>
            </details>
        </section>

        <section class="card status update-category">
            <h2>"Сетевые компоненты"</h2>{overview.then(||view!{<p class="update-explainer">"Неиспользуемые ядра не требуют установки. Нажмите строку, чтобы узнать назначение компонента."</p>})}
            <div class="section-heading"><span>"Канал сетевых ядер"</span><select aria-label="Канал сетевых ядер" on:change=move|e|channel.set(if event_target_value(&e)=="preview"{UpdateChannel::Preview}else{UpdateChannel::Stable})><option value="stable">"Стабильный / Stable"</option><option value="preview">"Предварительный / Preview"</option></select></div>
            {move||data.get().map(|s|s.cores.into_iter().filter(|r|r.channel==channel.get()).map(|r|{
                let core=r.core;let name=match core{UpdateCore::Xray=>"Xray Core",UpdateCore::Sudoku=>"Sudoku Core",UpdateCore::Mtproto=>"MTProto · Telemt"};
                let status=label(&r.state,false);let can_apply=r.state=="available";
                view!{<details class="update-row"><summary><span><strong>{name}</strong><small>{format!("Установлено: {}",r.installed.unwrap_or("—".into()))}</small></span><span class="update-state">{status}</span></summary><div class="update-details">
                    <p>{format!("Доступно: {}",r.available.unwrap_or("—".into()))}</p>
                    {can_apply.then(||view!{<button class="primary" type="button" disabled=move||!ready()||busy.get() on:click=move|_|apply_core(core)>"Обновить"</button>})}
                    {(!can_apply&&r.state=="unmanaged").then(||view!{<p class="muted">"Установка доступна только для изолированных управляемых ядер, без изменения опубликованных подключений."</p>})}
                </div></details>}
            }).collect_view())}
            {move||local.get().map(|v|v.items.into_iter().filter(|row|row.group=="network"&&(!data.get().is_some_and(|s|!s.cores.is_empty())||!matches!(row.id.as_str(),"xray"|"sudoku"|"mtproto"))).map(|row|{
                let fresh=data.get().is_some_and(|s|s.apt_refreshed);view!{<UpdateRow row fresh overview/>}
            }).collect_view())}
            <details class="update-row" data-component="geofiles">
                <summary><span><strong>"GeoFiles"</strong><small>"GeoIP и GeoSite"</small></span>
                    <span class="update-state">{move||data.get().map(|s|if s.geo_files.iter().all(|g|g.state=="verified")&&!s.geo_files.is_empty(){"Поддерживаемые файлы проверены"}else{"Проверка файлов"}).unwrap_or("Не проверено")}</span></summary>
                <div class="update-details">
                    {overview.then(||view!{<p>"GeoIP и GeoSite — базы IP-адресов и доменов для правил маршрутизации. Нужны только для правил, которые используют эти категории."</p>})}<p class="muted">"Устанавливаются только отсутствующие файлы проверенной поддерживаемой сборки. Неизвестные и пользовательские файлы не заменяются."</p>
                    {move||data.get().map(|s|{
                        let eligible=s.geo_files.iter().all(|g|matches!(g.state.as_str(),"verified"|"missing"))&&s.geo_files.iter().any(|g|g.state=="missing");
                        view!{
                            {eligible.then(||view!{<button class="primary" type="button" disabled=move||!ready()||busy.get() on:click=move|_|apply("geoall")>"Установить все"</button>})}
                            {s.geo_files.into_iter().map(|row|{
                                let action=if row.name=="geoip.dat"{"geoip"}else{"geosite"};
                                let state=match row.state.as_str(){"verified"=>"Проверен","missing"=>"Отсутствует","unknown"=>"Неизвестный файл",_=>"Не настроено"};
                                view!{<div class="geo-update-row"><span><strong>{row.name}</strong><small>{format!("Поддерживаемый выпуск: {}",row.supported_release)}</small><small>{row.installed_sha256.clone().map(|h|format!("SHA-256: {}",h)).unwrap_or("Установленный файл не проверен".into())}</small></span><span>{state}</span>
                                    {(eligible&&row.state=="missing").then(||view!{<button type="button" disabled=move||!ready()||busy.get() on:click=move|_|apply(action)>"Установить"</button>})}
                                </div>}
                            }).collect_view()}
                        }
                    })}
                </div>
            </details>
        </section>

        <section class="card status update-category">
            <h2>"Безопасность"</h2>
            {move||local.get().map(|v|v.items.into_iter().filter(|row|row.group=="security").map(|row|{
                let fresh=data.get().is_some_and(|s|s.apt_refreshed);view!{<UpdateRow row fresh overview/>}
            }).collect_view())}
        </section>

        <section class="card status update-category">
            <h2>"Операционная система"</h2>
            {move||data.get().map(|s|view!{
                <p><strong>{s.os.unwrap_or("ОС не определена".into())}</strong></p>
                <p class="muted">{format!("Ядро: {} · Архитектура: {}",s.kernel.unwrap_or("—".into()),s.architecture.unwrap_or("—".into()))}</p>
            })}
            {move||data.get().and_then(|s|s.apt).or_else(||local_plan.get()).map(|plan|{
                if plan.state!="local_cache"{return view!{<p data-os-plan="unknown" role="status">"Количество обновлений не подтверждено."</p>}.into_any();}
                let total=plan.upgrades.len();let security=plan.upgrades.iter().filter(|r|r.security).count();
                let direct_security=plan.upgrades.iter().filter(|r|r.security&&r.plan=="direct").count();
                let eligible_all=plan.upgrades.iter().filter(|r|matches!(r.plan.as_str(),"direct"|"expanded")).count();
                let held=plan.upgrades.iter().filter(|r|r.plan=="held").count();
                view!{
                    <div class="update-counts" data-os-plan="local_cache">
                        <div><strong>{total}</strong><span>"Системные обновления"</span></div>
                        <div class="security-count"><strong>{security}</strong><span>"Обновления безопасности"</span></div>
                    </div>
                    <p class="muted">{move||if data.get().is_some_and(|s|s.apt_refreshed){"Индексы APT успешно обновлены."}else{"Показан локальный план; свежая проверка не подтверждена."}}</p>
                    <div class="os-update-actions">
                        <button type="button" class="primary" disabled=move||!ready()||busy.get()||direct_security==0||!data.get().is_some_and(|s|s.apt_refreshed) on:click=move|_|apply("security")>"Установить обновления безопасности"</button>
                        <button type="button" disabled=move||!ready()||busy.get()||eligible_all==0||!data.get().is_some_and(|s|s.apt_refreshed) on:click=move|_|apply("all")>"Установить все обновления"</button>
                    </div>
                    <p class="muted">{format!("Прямые обновления безопасности: {direct_security}; допустимые системные: {eligible_all}; отложено: {held}. Удаление пакетов запрещено.")}</p>
                    <details><summary>"Подробный список пакетов"</summary>
                        {plan.upgrades.into_iter().map(|row|view!{
                            <div class="component-version"><strong>{format!("{} ({})",row.package,row.architecture)}</strong><span><small>"Установлено"</small>{row.installed}</span>
                                <span><small>"Доступно"</small>{row.candidate}</span><span>{if row.security{"Безопасность"}else{"Системное"}}{(row.plan=="held").then_some(" · Отложено")}</span></div>
                        }).collect_view()}
                        {plan.new_dependencies.into_iter().map(|row|view!{<p>{format!("Новая зависимость: {} ({}) {}",row.package,row.architecture,row.version)}</p>}).collect_view()}
                    </details>
                }.into_any()
            })}
            <button type="button" class="danger" disabled=move||!ready()||busy.get()||!data.get().is_some_and(|s|s.reboot_required) on:click=move|_|apply("reboot")>"Перезагрузить сервер"</button>
            <p class="muted">{move||if data.get().is_some_and(|s|s.reboot_required){"ОС сообщает о требуемой перезагрузке."}else{"Требование перезагрузки не подтверждено."}}</p>
            <details><summary>"Действия администратора Debian / Ubuntu"</summary>
                <p class="muted">"Если служба недоступна или пакеты требуют интерактивного решения, используйте локальный доверенный root-терминал."</p>
                {["refresh","security-direct","upgrade-direct","upgrade-with-dependencies"].into_iter().map(|action|view!{
                    <code class="settings-command">{format!("/usr/lib/connect-hub-re/connect-hub os-maintenance {action}")}</code>
                }).collect_view()}
            </details>
        </section>
    }
}
