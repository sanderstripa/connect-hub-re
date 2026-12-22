use crate::{api,confirm};
use connect_hub_domain::{NodeControlAction,NodeControlEngine,NodeControlGrant,NodeControlRequest,NodeControlState,NodeControlOutcome,RuntimePhase,NodeInventoryKind};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn engine_name(engine:NodeControlEngine)->&'static str{match engine{NodeControlEngine::Xray=>"Xray",NodeControlEngine::PrivateTunnel=>"Частный TLS-туннель"}}
fn job_name(action:NodeControlAction)->&'static str{match action{NodeControlAction::Status=>"Состояние",NodeControlAction::Start=>"Запуск",NodeControlAction::Stop=>"Остановка",NodeControlAction::Restart=>"Перезапуск"}}
#[component]
pub(crate) fn NodeControl(id:String)->impl IntoView{
    let id=StoredValue::new(id);
    let status=RwSignal::new(None::<NodeControlState>);
    let grant=RwSignal::new(None::<NodeControlGrant>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let engine=RwSignal::new(NodeControlEngine::Xray);
    let changes=RwSignal::new(false);
    let inventory=RwSignal::new(false);
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());grant.set(None);
        let path=format!("/network/nodes/{}/control",id.get_value());
        spawn_local(async move{
            match api::get::<NodeControlState>(&path).await{Ok(v)=>status.set(Some(v)),Err(e)=>error.set(e)}
            busy.set(false);
        });
    };
    let issue=move||{
        if busy.get_untracked()||!confirm("Выпустить отдельный ключ управления? Прежний ключ и ожидающая операция будут отозваны."){return;}
        busy.set(true);error.set(String::new());grant.set(None);
        let req=NodeControlRequest{engine:engine.get_untracked(),allow_changes:changes.get_untracked(),allow_inventory:inventory.get_untracked(),lifetime_seconds:2592000};
        let path=format!("/network/nodes/{}/control",id.get_value());
        spawn_local(async move{
            match api::post::<NodeControlGrant,_>(&path,&req).await{
                Ok(v)=>{grant.set(Some(v));match api::get::<NodeControlState>(&path).await{Ok(s)=>status.set(Some(s)),Err(e)=>error.set(e)}},
                Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    let revoke=move||{
        if busy.get_untracked()||!confirm("Отозвать ключ удалённого управления? Уже полученная узлом операция может выполняться."){return;}
        busy.set(true);error.set(String::new());grant.set(None);
        let path=format!("/network/nodes/{}/control",id.get_value());
        spawn_local(async move{
            match api::delete(&path).await{
                Ok(())=>match api::get::<NodeControlState>(&path).await{Ok(s)=>status.set(Some(s)),Err(e)=>error.set(e)},
                Err(e)=>error.set(e)
            }
            busy.set(false);
        });
    };
    let queue=move|action:NodeControlAction|{
        if busy.get_untracked()||action!=NodeControlAction::Status&&!confirm("Передать указанную операцию удалённому узлу?"){return;}
        busy.set(true);error.set(String::new());grant.set(None);
        let path=format!("/network/nodes/{}/control/jobs",id.get_value());
        spawn_local(async move{
            match api::post::<NodeControlState,_>(&path,&action).await{Ok(v)=>status.set(Some(v)),Err(e)=>error.set(e)}
            busy.set(false);
        });
    };
    view!{
        <details class="status">
            <summary>"Удалённое управление узлом"</summary>
            <p class="muted">"Отдельный ключ и локальное разрешение на узле. Операции только для выбранного компонента, без доступа к оболочке и данным. Узел забирает команды по HTTPS; неопределённый результат не повторяется автоматически."</p>
            <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>"Обновить управление"</button>
            <p class="error" role="alert">{move||error.get()}</p>
            <label>"Компонент"
                <select on:change=move|e|engine.set(if event_target_value(&e)=="private-tunnel"{NodeControlEngine::PrivateTunnel}else{NodeControlEngine::Xray})>
                    <option value="xray">"Xray"</option><option value="private-tunnel">"Частный TLS-туннель"</option>
                </select>
            </label>
            <label><input type="checkbox" prop:checked=move||changes.get() on:change=move|e|changes.set(event_target_checked(&e))/>" Разрешить запуск, остановку и перезапуск (узел должен подтвердить локально)"</label>
            <label><input type="checkbox" prop:checked=move||inventory.get() on:change=move|e|inventory.set(event_target_checked(&e))/>" Разрешить синхронизацию списка конфигураций (без ключей и данных клиентов)"</label>
            <div class="actions">
                <button type="button" disabled=move||busy.get() on:click=move|_|issue()>"Выпустить ключ управления"</button>
                <button type="button" disabled=move||busy.get() on:click=move|_|revoke()>"Отозвать ключ управления"</button>
            </div>
            {move||grant.get().map(|g|view!{
                <section class="card status">
                    <p>"Секрет показывается один раз. Передайте только администратору узла; хранить в отдельном файле 0600, не в аргументах процесса."</p>
                    <label>"Адрес координатора"<textarea readonly rows="2" prop:value=g.endpoint></textarea></label>
                    <label>"Ключ управления"<textarea readonly rows="2" prop:value=g.token></textarea></label>
                    <button type="button" on:click=move|_|grant.set(None)>"Скрыть ключ управления"</button>
                </section>
            })}
            {move||status.get().map(|s|{
                let Some(component)=s.engine else{return view!{<p class="muted">"Ключ управления не выпущен."</p>}.into_any();};
                let can_change=s.allow_changes;
                let outstanding=matches!(s.job_state.as_deref(),Some("queued"|"claimed"));
                view!{
                    <p><strong>{engine_name(component)}</strong> " · " {if can_change{"Состояние и управление"}else{"Только состояние"}}</p>
                    <p>{s.last_poll.map(|t|format!("Последнее получение (Unix UTC): {t}")).unwrap_or("Узел ещё не обращался к координатору.".into())}</p>
                    {s.job.map(|j|{
                        let phase=match s.job_state.as_deref(){Some("queued")=>"В очереди",Some("claimed")=>"Получена узлом",Some("completed")=>"Получен результат",Some("unknown")=>"Неизвестен результат",_=>"Срок истёк"};
                        view!{<p>{job_name(j.action)} " · " {phase}</p>}
                    })}
                    {s.allow_inventory.then(||view!{
                        <h4>"Синхронизация конфигураций"</h4>
                        <p>{s.inventory_received_at.map(|t|format!("Последнее получение (Unix UTC): {t}")).unwrap_or("Список ещё не получен.".into())}</p>
                        {s.inventory.map(|report|{
                            let note=if report.kind==NodeInventoryKind::Selected{"Выбранные на узле конфигурации"}else{"Все конфигурации узла"};
                            let total=report.entries.len();
                            view!{
                                <p>{format!("{note}: {total}")}</p>
                                {report.truncated.then(||view!{<p class="muted">"Показаны первые 64 записи. Выберите нужные конфигурации локально для полного обзора выбранного набора."</p>})}
                                {(report.missing_selected>0).then(||view!{<p class="muted">{format!("Не найдено выбранных записей: {}",report.missing_selected)}</p>})}
                                <ul>{report.entries.into_iter().map(|r|view!{
                                    <li><strong>{r.name}</strong> {format!(" · {} · {}:{} · {} · клиентов {}",r.protocol.name(),r.listen,r.port,if r.enabled{"Включена"}else{"Отключена"},r.clients)}</li>
                                }).collect_view()}</ul>
                            }
                        })}
                    })}
                    {s.result.map(|r|{
                        let outcome=match r.outcome{NodeControlOutcome::Ok=>"Успешно",NodeControlOutcome::Denied=>"Запрещено локально",NodeControlOutcome::Failed=>"Ошибка"};
                        let phase=r.phase.map(|p|match p{RuntimePhase::NotConfigured=>"Не настроено",RuntimePhase::Stopped=>"Остановлено",RuntimePhase::Running=>"Запущено",RuntimePhase::Failed=>"Ошибка"}).unwrap_or("—");
                        view!{<p>{format!("Результат: {outcome} · состояние: {phase} · активно: {}",r.active.map(|n|n.to_string()).unwrap_or("—".into()))}</p>}
                    })}
                    <div class="actions">
                        <button type="button" disabled=move||busy.get()||outstanding on:click=move|_|queue(NodeControlAction::Status)>"Запросить состояние"</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Start)>"Запустить на узле"</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Stop)>"Остановить на узле"</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Restart)>"Перезапустить на узле"</button>
                    </div>
                }.into_any()
            })}
        </details>
    }
}
