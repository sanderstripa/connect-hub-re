use crate::api;
use connect_hub_domain::{ServerSecurityStatus,SshGuardChange,SshGuardStatus};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn format_timestamp(seconds:i64)->String {
    let date=web_sys::js_sys::Date::new_0();
    let millis=seconds as f64*1000.0;
    if millis.abs()>8.64e15{return "Неизвестно".into();}
    date.set_time(millis);
    date.to_iso_string().as_string().unwrap_or_else(||"Неизвестно".into())
}

fn value<T: ToString>(v: Option<T>) -> String {
    v.map(|v|v.to_string()).unwrap_or_else(||"Нет данных".into())
}

#[component]
pub(crate) fn SecurityPage() -> impl IntoView {
    let status=RwSignal::new(None::<ServerSecurityStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let filter=RwSignal::new(String::new());
    let guard_result=RwSignal::new(None::<SshGuardStatus>);
    let refresh=move || {
        if busy.get_untracked(){return;}
        busy.set(true);
        spawn_local(async move{
            match api::get::<ServerSecurityStatus>("/security/status").await {
                Ok(data)=>{let _=status.try_set(Some(data));let _=guard_result.try_set(None);let _=error.try_set(String::new());}
                Err(message)=>{let _=status.try_set(None);let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    refresh();
    view!{
        <section class="card status" aria-labelledby="ssh-heading">
            <div class="section-heading">
                <h2 id="ssh-heading">{crate::locale::tr("SSH-мониторинг и Fail2ban","SSH monitoring and Fail2ban")}</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>
                    {move||if busy.get(){crate::locale::tr("Проверяю…","Checking…")}else{crate::locale::tr("Обновить данные","Refresh data")}}
                </button>
            </div>
            <p class="muted">{crate::locale::tr("Данные локального журнала OpenSSH и активного jail sshd. Никакие данные не отправляются сторонним сервисам. Показаны сохранённые события, а не все сетевые попытки.","Data from the local OpenSSH journal and the active sshd jail. Nothing is sent to third-party services. Only recorded events are shown, not every network attempt.")}</p>
            <p class="error" role="alert">{move||error.get()}</p>
            <label>{crate::locale::tr("Фильтр IP","IP filter")}<input placeholder=crate::locale::tr("IPv4 или IPv6","IPv4 or IPv6") prop:value=move||filter.get() on:input=move|e|filter.set(event_target_value(&e)) /></label>
            {move||status.get().map(|data|{
                let query=filter.get().trim().to_lowercase();
                let query2=query.clone();
                let label=match data.state.as_str(){
                    "measured"=>{crate::locale::tr("Данные получены","Data received")},
                    "stale"=>{crate::locale::tr("Данные устарели, ожидается новый сбор","Data is stale; awaiting the next collection")},
                    _=>{crate::locale::tr("Мониторинг недоступен","Monitoring unavailable")},
                };
                view!{
                    <p data-security-state=data.state.clone()><strong>{label}</strong></p>
                    {data.checked_at.map(|at|view!{<p class="muted">{crate::locale::tr("Время проверки: ","Last checked: ")}{format_timestamp(at)}</p>})}
                    {data.ssh.is_none().then(||view!{<p class="muted">{crate::locale::tr("Журнал SSH недоступен. Нулевое число попыток не подтверждено.","SSH journal unavailable. Zero attempts has not been confirmed.")}</p>})}
                    {data.ssh.map(|ssh|view!{
                        <h3>{crate::locale::tr("Неудачные аутентификации SSH","Failed SSH authentications")}</h3>
                        <div class="metrics">
                            {[(crate::locale::tr("Сутки","24 hours"),ssh.day),(crate::locale::tr("7 дней","7 days"),ssh.week),(crate::locale::tr("30 дней","30 days"),ssh.month)].into_iter().map(|(label,row)|view!{
                                <div class="card"><span>{label}</span><strong>{row.failures}</strong><small>{format!("Уникальных IP: {}",row.unique_addresses)}</small></div>
                            }).collect_view()}
                        </div>
                        {ssh.truncated.then(||view!{<p class="muted">{crate::locale::tr("Лимит журнала достигнут: показаны неполные данные (не менее указанных значений).","Journal limit reached: results are incomplete (at least the displayed values).")}</p>})}
                        <h3>{crate::locale::tr("Последние источники (не более 100)","Recent sources (up to 100)")}</h3>
                        {ssh.sources.into_iter().filter(|row|row.address.to_lowercase().contains(&query)).map(|row|view!{
                            <div class="component-version"><strong>{row.address}</strong><span>{crate::locale::tr("Неудачных входов: ","Failed sign-ins: ")} {row.failures}</span><span>{format_timestamp(row.last_seen)}</span></div>
                        }).collect_view()}
                    })}
                    {guard_result.get().or(data.guard).map(|guard|{
                        let state=match guard.state.as_str(){
                            "active"=>{crate::locale::tr("SSH jail активен","SSH jail active")},
                            "inactive"=>{crate::locale::tr("Fail2ban не запущен","Fail2ban is not running")},
                            "jail_inactive"=>{crate::locale::tr("SSH jail выключен","SSH jail disabled")},
                            "not_installed"=>{crate::locale::tr("Fail2ban не установлен","Fail2ban not installed")},
                            _=>{crate::locale::tr("Состояние не подтверждено","Status unverified")},
                        };
                        view!{
                            <h3>"Fail2ban"</h3>
                            <p data-ssh-guard-state=guard.state><strong>{state}</strong></p>
                            <div class="metrics">
                                <div class="card"><span>{crate::locale::tr("Текущие ошибки","Current failures")}</span><strong>{value(guard.currently_failed)}</strong></div>
                                <div class="card"><span>{crate::locale::tr("Всего ошибок jail","Total jail failures")}</span><strong>{value(guard.total_failed)}</strong></div>
                                <div class="card"><span>{crate::locale::tr("Заблокированы сейчас","Currently banned")}</span><strong>{value(guard.currently_banned)}</strong></div>
                                <div class="card"><span>{crate::locale::tr("Всего блокировок jail","Total jail bans")}</span><strong>{value(guard.total_banned)}</strong></div>
                            </div>
                            <dl>
                                <dt>{crate::locale::tr("Попыток (maxretry)","Attempts (maxretry)")}</dt><dd>{value(guard.max_retry)}</dd>
                                <dt>{crate::locale::tr("Интервал, сек (findtime)","Interval, sec (findtime)")}</dt><dd>{value(guard.find_time)}</dd>
                                <dt>{crate::locale::tr("Блокировка, сек (bantime)","Ban time, sec (bantime)")}</dt><dd>{value(guard.ban_time)}</dd>
                                <dt>{crate::locale::tr("Увеличение срока","Incremental ban time")}</dt><dd>{guard.incremental.map(|b|if b{crate::locale::tr("Включено","Enabled")}else{crate::locale::tr("Выключено","Disabled")}).unwrap_or(crate::locale::tr("Нет данных","No data"))}</dd>
                            </dl>
                            <h3>{crate::locale::tr("Заблокированные IP","Banned IPs")}</h3>
                            {guard.banned_addresses.into_iter().filter(|ip|ip.to_lowercase().contains(&query2)).map(|ip|view!{<p>{ip}</p>}).collect_view()}
                        }
                    })}
                }
            })}
        </section>
        {move||status.get().map(|data|if data.guard_control_available {
            view!{<GuardControls result=guard_result initial=data.guard/>}.into_any()
        }else{
            view!{<section class="card status"><h2>{crate::locale::tr("Управление защитой SSH","SSH protection management")}</h2>
                <p class="muted">{crate::locale::tr("Управление из браузера не разрешено локальным администратором. Для SSH jail, созданного установщиком Connect Hub, включите службу из root-терминала:","Browser management is not authorized by the local administrator. Enable the service for the Connect Hub-managed SSH jail from a root terminal:")}</p>
                <code style="overflow-wrap:anywhere">"systemctl enable --now connect-hub-re-guard.service"</code>
            </section>}.into_any()
        })}
        <section class="card status">
            <h2>{crate::locale::tr("Локальное обслуживание SSH","Local SSH maintenance")}</h2>
            <p class="muted">{crate::locale::tr("Команды выполняются в доверенном root-терминале с явным подтверждением APPLY. Управление из веб-панели ограничено явно разрешённым SSH jail. Сторонняя конфигурация не перезаписывается.","Run commands in a trusted root terminal with explicit APPLY confirmation. Web management is limited to the authorized SSH jail. Third-party configuration is not overwritten.")}</p>
            <p>{crate::locale::tr("Обновление приватного мониторинга:","Private monitoring refresh:")}</p>
            <code style="overflow-wrap:anywhere">"systemctl enable --now connect-hub-re-security.timer"</code>
            <p>{crate::locale::tr("Обновить сейчас:","Refresh now:")}</p><code style="overflow-wrap:anywhere">"systemctl start connect-hub-re-security.service"</code>
            <p>{crate::locale::tr("Изменить параметры (пример):","Change settings (example):")}</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard configure --max-retry 5 --find-time 600 --ban-time 600 --incremental false"</code>
            <p>{crate::locale::tr("Включить / выключить jail:","Enable / disable jail:")}</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard enable"</code><br/>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard disable"</code>
            <p>{crate::locale::tr("Заблокировать / снять блокировку (подставьте конкретный IP):","Ban / unban (replace with the specific IP):")}</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard ban 192.0.2.1"</code><br/>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard unban 192.0.2.1"</code>
        </section>
        <crate::maintenance::HttpsCertificateCard/>
    }
}


#[component]
fn GuardControls(result:RwSignal<Option<SshGuardStatus>>,initial:Option<SshGuardStatus>) -> impl IntoView {
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let notice=RwSignal::new(String::new());
    let address=RwSignal::new(String::new());
    let retry=RwSignal::new(initial.as_ref().and_then(|s|s.max_retry).map(|v|v.to_string()).unwrap_or_default());
    let find_time=RwSignal::new(initial.as_ref().and_then(|s|s.find_time).map(|v|v.to_string()).unwrap_or_default());
    let ban_time=RwSignal::new(initial.as_ref().and_then(|s|s.ban_time).map(|v|v.to_string()).unwrap_or_default());
    let incremental=RwSignal::new(initial.and_then(|s|s.incremental).unwrap_or(false));
    let send=move |action:SshGuardChange, confirmation:&'static str| {
        if busy.get_untracked() || !crate::confirm(confirmation){return;}
        busy.set(true);error.set(String::new());notice.set(String::new());
        spawn_local(async move{
            match api::post::<SshGuardStatus,_>("/security/guard",&action).await{
                Ok(data)=>{let _=result.try_set(Some(data));let _=notice.try_set(crate::locale::tr("Изменение применено; состояние SSH jail проверено.","Change applied; SSH jail status verified.").into());}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    let ip_action=move |ban:bool| {
        let Ok(ip)=address.get_untracked().trim().parse::<std::net::IpAddr>()else{error.set(crate::locale::tr("Введите конкретный IPv4 или IPv6.","Enter a specific IPv4 or IPv6 address.").into());return;};
        if ban {send(SshGuardChange::Ban{address:ip},crate::locale::tr("Заблокировать этот IP только в SSH jail? Убедитесь, что это не ваш адрес управления.","Ban this IP in the SSH jail only? Make sure it is not your management address."));}
        else {send(SshGuardChange::Unban{address:ip},crate::locale::tr("Снять блокировку этого IP в SSH jail?","Unban this IP in the SSH jail?"));}
    };
    view!{
        <section class="card status" data-ssh-guard-control="true">
            <h2>{crate::locale::tr("Управление защитой SSH","SSH protection management")}</h2>
            <p class="muted">{crate::locale::tr("Разрешено локальным администратором только для SSH jail Connect Hub. Проверяйте адрес и параметры перед подтверждением.","Authorized by the local administrator only for the Connect Hub SSH jail. Check the address and settings before confirming.")}</p>
            <label>{crate::locale::tr("IP-адрес","IP address")}<input prop:value=move||address.get() on:input=move|e|address.set(event_target_value(&e)) disabled=move||busy.get()/></label>
            <div class="actions">
                <button disabled=move||busy.get() on:click=move|_|ip_action(true)>{crate::locale::tr("Заблокировать IP","Ban IP")}</button>
                <button disabled=move||busy.get() on:click=move|_|ip_action(false)>{crate::locale::tr("Разблокировать IP","Unban IP")}</button>
                <button disabled=move||busy.get() on:click=move|_|send(SshGuardChange::Enable,crate::locale::tr("Включить защиту SSH?","Enable SSH protection?"))>{crate::locale::tr("Включить защиту","Enable protection")}</button>
                <button disabled=move||busy.get() on:click=move|_|send(SshGuardChange::Disable,crate::locale::tr("Выключить защиту SSH и снять действующие блокировки этого jail?","Disable SSH protection and remove this jail's current bans?"))>{crate::locale::tr("Выключить защиту","Disable protection")}</button>
            </div>
            <form on:submit=move|event|{
                event.prevent_default();
                let (Ok(max_retry),Ok(find_time),Ok(ban_time))=(retry.get_untracked().parse::<u32>(),find_time.get_untracked().parse::<u32>(),ban_time.get_untracked().parse::<u32>())else{
                    error.set(crate::locale::tr("Введите целые значения параметров.","Enter integer values.").into());return;
                };
                if !(1..=100).contains(&max_retry)||!(1..=86400).contains(&find_time)||!(1..=604800).contains(&ban_time){
                    error.set(crate::locale::tr("Значения вне допустимых диапазонов.","Values are outside the allowed ranges.").into());return;
                }
                send(SshGuardChange::Configure{max_retry,find_time,ban_time,incremental:incremental.get_untracked()},crate::locale::tr("Применить новые параметры SSH jail?","Apply the new SSH jail settings?"));
            }>
                <label>{crate::locale::tr("Максимальное число попыток (1–100)","Maximum attempts (1–100)")}<input type="number" min="1" max="100" required prop:value=move||retry.get() on:input=move|e|retry.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label>{crate::locale::tr("Интервал, секунды (1–86400)","Interval, seconds (1–86400)")}<input type="number" min="1" max="86400" required prop:value=move||find_time.get() on:input=move|e|find_time.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label>{crate::locale::tr("Блокировка, секунды (1–604800)","Ban time, seconds (1–604800)")}<input type="number" min="1" max="604800" required prop:value=move||ban_time.get() on:input=move|e|ban_time.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label><input type="checkbox" prop:checked=move||incremental.get() on:change=move|e|incremental.set(event_target_checked(&e)) disabled=move||busy.get()/>{crate::locale::tr("Увеличивать срок повторной блокировки","Increase repeated ban time")}</label>
                <button type="submit" class="primary" disabled=move||busy.get()>{crate::locale::tr("Сохранить параметры","Save settings")}</button>
            </form>
            <p class="error" role="alert">{move||error.get()}</p>
            <p role="status">{move||notice.get()}</p>
        </section>
    }
}
