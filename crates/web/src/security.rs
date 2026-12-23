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
        <h1>"Безопасность"</h1>
        <section class="card status" aria-labelledby="ssh-heading">
            <div class="section-heading">
                <h2 id="ssh-heading">"SSH-мониторинг и Fail2ban"</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>
                    {move||if busy.get(){"Проверяю…"}else{"Обновить данные"}}
                </button>
            </div>
            <p class="muted">"Данные локального журнала OpenSSH и активного jail sshd. Никакие данные не отправляются сторонним сервисам. Показаны сохранённые события, а не все сетевые попытки."</p>
            <p class="error" role="alert">{move||error.get()}</p>
            <label>"Фильтр IP"<input placeholder="IPv4 или IPv6" prop:value=move||filter.get() on:input=move|e|filter.set(event_target_value(&e)) /></label>
            {move||status.get().map(|data|{
                let query=filter.get().trim().to_lowercase();
                let query2=query.clone();
                let label=match data.state.as_str(){
                    "measured"=>"Данные получены",
                    "stale"=>"Данные устарели, ожидается новый сбор",
                    _=>"Мониторинг недоступен",
                };
                view!{
                    <p data-security-state=data.state.clone()><strong>{label}</strong></p>
                    {data.checked_at.map(|at|view!{<p class="muted">"Время проверки: "{format_timestamp(at)}</p>})}
                    {data.ssh.is_none().then(||view!{<p class="muted">"Журнал SSH недоступен. Нулевое число попыток не подтверждено."</p>})}
                    {data.ssh.map(|ssh|view!{
                        <h3>"Неудачные аутентификации SSH"</h3>
                        <div class="metrics">
                            {[("Сутки",ssh.day),("7 дней",ssh.week),("30 дней",ssh.month)].into_iter().map(|(label,row)|view!{
                                <div class="card"><span>{label}</span><strong>{row.failures}</strong><small>{format!("Уникальных IP: {}",row.unique_addresses)}</small></div>
                            }).collect_view()}
                        </div>
                        {ssh.truncated.then(||view!{<p class="muted">"Лимит журнала достигнут: показаны неполные данные (не менее указанных значений)."</p>})}
                        <h3>"Последние источники (не более 100)"</h3>
                        {ssh.sources.into_iter().filter(|row|row.address.to_lowercase().contains(&query)).map(|row|view!{
                            <div class="component-version"><strong>{row.address}</strong><span>"Неудачных входов: " {row.failures}</span><span>{format_timestamp(row.last_seen)}</span></div>
                        }).collect_view()}
                    })}
                    {guard_result.get().or(data.guard).map(|guard|{
                        let state=match guard.state.as_str(){
                            "active"=>"SSH jail активен",
                            "inactive"=>"Fail2ban не запущен",
                            "jail_inactive"=>"SSH jail выключен",
                            "not_installed"=>"Fail2ban не установлен",
                            _=>"Состояние не подтверждено",
                        };
                        view!{
                            <h3>"Fail2ban"</h3>
                            <p data-ssh-guard-state=guard.state><strong>{state}</strong></p>
                            <div class="metrics">
                                <div class="card"><span>"Текущие ошибки"</span><strong>{value(guard.currently_failed)}</strong></div>
                                <div class="card"><span>"Всего ошибок jail"</span><strong>{value(guard.total_failed)}</strong></div>
                                <div class="card"><span>"Заблокированы сейчас"</span><strong>{value(guard.currently_banned)}</strong></div>
                                <div class="card"><span>"Всего блокировок jail"</span><strong>{value(guard.total_banned)}</strong></div>
                            </div>
                            <dl>
                                <dt>"Попыток (maxretry)"</dt><dd>{value(guard.max_retry)}</dd>
                                <dt>"Интервал, сек (findtime)"</dt><dd>{value(guard.find_time)}</dd>
                                <dt>"Блокировка, сек (bantime)"</dt><dd>{value(guard.ban_time)}</dd>
                                <dt>"Увеличение срока"</dt><dd>{guard.incremental.map(|b|if b{"Включено"}else{"Выключено"}).unwrap_or("Нет данных")}</dd>
                            </dl>
                            <h3>"Заблокированные IP"</h3>
                            {guard.banned_addresses.into_iter().filter(|ip|ip.to_lowercase().contains(&query2)).map(|ip|view!{<p>{ip}</p>}).collect_view()}
                        }
                    })}
                }
            })}
        </section>
        {move||status.get().map(|data|if data.guard_control_available {
            view!{<GuardControls result=guard_result initial=data.guard/>}.into_any()
        }else{
            view!{<section class="card status"><h2>"Управление защитой SSH"</h2>
                <p class="muted">"Управление из браузера не разрешено локальным администратором. Для SSH jail, созданного установщиком Connect Hub, включите службу из root-терминала:"</p>
                <code style="overflow-wrap:anywhere">"systemctl enable --now connect-hub-re-guard.service"</code>
            </section>}.into_any()
        })}
        <section class="card status">
            <h2>"Локальное обслуживание SSH"</h2>
            <p class="muted">"Команды выполняются в доверенном root-терминале с явным подтверждением APPLY. Управление из веб-панели ограничено явно разрешённым SSH jail. Сторонняя конфигурация не перезаписывается."</p>
            <p>"Обновление приватного мониторинга:"</p>
            <code style="overflow-wrap:anywhere">"systemctl enable --now connect-hub-re-security.timer"</code>
            <p>"Обновить сейчас:"</p><code style="overflow-wrap:anywhere">"systemctl start connect-hub-re-security.service"</code>
            <p>"Изменить параметры (пример):"</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard configure --max-retry 5 --find-time 600 --ban-time 600 --incremental false"</code>
            <p>"Включить / выключить jail:"</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard enable"</code><br/>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard disable"</code>
            <p>"Заблокировать / снять блокировку (подставьте конкретный IP):"</p>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard ban 192.0.2.1"</code><br/>
            <code style="overflow-wrap:anywhere">"/usr/lib/connect-hub-re/connect-hub ssh-guard unban 192.0.2.1"</code>
        </section>
        <crate::maintenance::HttpsCertificateCard/>
        <crate::maintenance::OsUpgradePlan/>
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
                Ok(data)=>{let _=result.try_set(Some(data));let _=notice.try_set("Изменение применено; состояние SSH jail проверено.".into());}
                Err(message)=>{let _=error.try_set(message);}
            }
            let _=busy.try_set(false);
        });
    };
    let ip_action=move |ban:bool| {
        let Ok(ip)=address.get_untracked().trim().parse::<std::net::IpAddr>()else{error.set("Введите конкретный IPv4 или IPv6.".into());return;};
        if ban {send(SshGuardChange::Ban{address:ip},"Заблокировать этот IP только в SSH jail? Убедитесь, что это не ваш адрес управления.");}
        else {send(SshGuardChange::Unban{address:ip},"Снять блокировку этого IP в SSH jail?");}
    };
    view!{
        <section class="card status" data-ssh-guard-control="true">
            <h2>"Управление защитой SSH"</h2>
            <p class="muted">"Разрешено локальным администратором только для SSH jail Connect Hub. Проверяйте адрес и параметры перед подтверждением."</p>
            <label>"IP-адрес"<input prop:value=move||address.get() on:input=move|e|address.set(event_target_value(&e)) disabled=move||busy.get()/></label>
            <div class="actions">
                <button disabled=move||busy.get() on:click=move|_|ip_action(true)>"Заблокировать IP"</button>
                <button disabled=move||busy.get() on:click=move|_|ip_action(false)>"Разблокировать IP"</button>
                <button disabled=move||busy.get() on:click=move|_|send(SshGuardChange::Enable,"Включить защиту SSH?")>"Включить защиту"</button>
                <button disabled=move||busy.get() on:click=move|_|send(SshGuardChange::Disable,"Выключить защиту SSH и снять действующие блокировки этого jail?")>"Выключить защиту"</button>
            </div>
            <form on:submit=move|event|{
                event.prevent_default();
                let (Ok(max_retry),Ok(find_time),Ok(ban_time))=(retry.get_untracked().parse::<u32>(),find_time.get_untracked().parse::<u32>(),ban_time.get_untracked().parse::<u32>())else{
                    error.set("Введите целые значения параметров.".into());return;
                };
                if !(1..=100).contains(&max_retry)||!(1..=86400).contains(&find_time)||!(1..=604800).contains(&ban_time){
                    error.set("Значения вне допустимых диапазонов.".into());return;
                }
                send(SshGuardChange::Configure{max_retry,find_time,ban_time,incremental:incremental.get_untracked()},"Применить новые параметры SSH jail?");
            }>
                <label>"Максимальное число попыток (1–100)"<input type="number" min="1" max="100" required prop:value=move||retry.get() on:input=move|e|retry.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label>"Интервал, секунды (1–86400)"<input type="number" min="1" max="86400" required prop:value=move||find_time.get() on:input=move|e|find_time.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label>"Блокировка, секунды (1–604800)"<input type="number" min="1" max="604800" required prop:value=move||ban_time.get() on:input=move|e|ban_time.set(event_target_value(&e)) disabled=move||busy.get()/></label>
                <label><input type="checkbox" prop:checked=move||incremental.get() on:change=move|e|incremental.set(event_target_checked(&e)) disabled=move||busy.get()/>"Увеличивать срок повторной блокировки"</label>
                <button type="submit" class="primary" disabled=move||busy.get()>"Сохранить параметры"</button>
            </form>
            <p class="error" role="alert">{move||error.get()}</p>
            <p role="status">{move||notice.get()}</p>
        </section>
    }
}
