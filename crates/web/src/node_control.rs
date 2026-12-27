use crate::{api,confirm,locale::tr};
use connect_hub_domain::{NodeControlAction,NodeControlEngine,NodeControlGrant,NodeControlRequest,NodeControlState,NodeControlOutcome,RuntimePhase,NodeInventoryKind};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn engine_name(engine:NodeControlEngine)->&'static str{match engine{NodeControlEngine::Xray=>"Xray",NodeControlEngine::PrivateTunnel=>tr("Частный TLS-туннель","Private TLS tunnel"),NodeControlEngine::Sudoku=>"Sudoku",NodeControlEngine::Mtproto=>"MTProto"}}
fn job_name(action:NodeControlAction)->&'static str{match action{NodeControlAction::Status=>tr("Состояние","Status"),NodeControlAction::Start=>tr("Запуск","Start"),NodeControlAction::Stop=>tr("Остановка","Stop"),NodeControlAction::Restart=>tr("Перезапуск","Restart")}}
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
            <summary>{tr("Удалённое управление узлом","Remote node management")}</summary>
            <p class="muted">{tr("Отдельный ключ и локальное разрешение на узле. Операции только для выбранного компонента, без доступа к оболочке и данным. Узел забирает команды по HTTPS; неопределённый результат не повторяется автоматически.","Separate key and local authorization. Control is limited to the selected component, without shell or data access. The node pulls HTTPS commands; uncertain operations are never replayed.")}</p>
            <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>{tr("Обновить управление","Refresh control")}</button>
            <p class="error" role="alert">{move||error.get()}</p>
            <label>"Компонент"
                <select on:change=move|e|engine.set(match event_target_value(&e).as_str(){"private-tunnel"=>NodeControlEngine::PrivateTunnel,"sudoku"=>NodeControlEngine::Sudoku,"mtproto"=>NodeControlEngine::Mtproto,_=>NodeControlEngine::Xray})>
                    <option value="xray">"Xray"</option><option value="sudoku">"Sudoku"</option><option value="mtproto">"MTProto"</option><option value="private-tunnel">{tr("Частный TLS-туннель","Private TLS tunnel")}</option>
                </select>
            </label>
            <label><input type="checkbox" prop:checked=move||changes.get() on:change=move|e|changes.set(event_target_checked(&e))/>{tr(" Разрешить запуск, остановку и перезапуск (узел должен подтвердить локально)"," Allow start, stop and restart (local approval required)")}</label>
            <label><input type="checkbox" prop:checked=move||inventory.get() on:change=move|e|inventory.set(event_target_checked(&e))/>{tr(" Разрешить синхронизацию списка конфигураций (без ключей и данных клиентов)"," Allow configuration inventory (no keys or client data)")}</label>
            <div class="actions">
                <button type="button" disabled=move||busy.get() on:click=move|_|issue()>{tr("Выпустить ключ управления","Issue control key")}</button>
                <button type="button" disabled=move||busy.get() on:click=move|_|revoke()>{tr("Отозвать ключ управления","Revoke control key")}</button>
            </div>
            {move||grant.get().map(|g|view!{
                <section class="card status">
                    <p>{tr("Секрет показывается один раз. Передайте только администратору узла; хранить в отдельном файле 0600, не в аргументах процесса.","Secret shown once. Share with the node administrator; store in a separate 0600 file, not process arguments.")}</p>
                    <label>{tr("Адрес координатора","Coordinator endpoint")}<textarea readonly rows="2" prop:value=g.endpoint></textarea></label>
                    <label>{tr("Ключ управления","Control key")}<textarea readonly rows="2" prop:value=g.token></textarea></label>
                    <button type="button" on:click=move|_|grant.set(None)>{tr("Скрыть ключ управления","Hide control key")}</button>
                </section>
            })}
            {move||status.get().map(|s|{
                let Some(component)=s.engine else{return view!{<p class="muted">{tr("Ключ управления не выпущен.","No control key issued.")}</p>}.into_any();};
                let expired=s.expires_at.is_none_or(|t|t as f64<=web_sys::js_sys::Date::now()/1000.0);
                let can_change=s.allow_changes&&!expired;
                let outstanding=matches!(s.job_state.as_deref(),Some("queued"|"claimed"));
                view!{
                    <p><strong>{engine_name(component)}</strong> " · " {if can_change{"Состояние и управление"}else{"Только состояние"}}</p>
                    <p>{s.last_poll.map(|t|format!("Последнее получение (Unix UTC): {t}")).unwrap_or("Узел ещё не обращался к координатору.".into())}</p>
                    {s.job.map(|j|{
                        let phase=match s.job_state.as_deref(){Some("queued")=>tr("В очереди","Queued"),Some("claimed")=>tr("Получена узлом","Claimed by node"),Some("completed")=>tr("Получен результат","Result received"),Some("unknown")=>tr("Неизвестен результат","Unknown result"),_=>tr("Срок истёк","Expired")};
                        view!{<p>{job_name(j.action)} " · " {phase}</p>}
                    })}
                    {s.allow_inventory.then(||view!{
                        <h4>{tr("Синхронизация конфигураций","Configuration inventory")}</h4>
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
                        let outcome=match r.outcome{NodeControlOutcome::Ok=>tr("Успешно","Success"),NodeControlOutcome::Denied=>tr("Запрещено локально","Denied locally"),NodeControlOutcome::Failed=>tr("Ошибка","Failed")};
                        let phase=r.phase.map(|p|match p{RuntimePhase::NotConfigured=>tr("Не настроено","Not configured"),RuntimePhase::Stopped=>tr("Остановлено","Stopped"),RuntimePhase::Running=>tr("Запущено","Running"),RuntimePhase::Failed=>tr("Ошибка","Failed")}).unwrap_or("—");
                        view!{<p>{format!("Результат: {outcome} · состояние: {phase} · активно: {}",r.active.map(|n|n.to_string()).unwrap_or("—".into()))}</p>}
                    })}
                    <div class="actions">
                        <button type="button" disabled=move||busy.get()||outstanding||expired on:click=move|_|queue(NodeControlAction::Status)>{tr("Запросить состояние","Request status")}</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Start)>{tr("Запустить на узле","Start on node")}</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Stop)>{tr("Остановить на узле","Stop on node")}</button>
                        <button type="button" disabled=move||busy.get()||outstanding||!can_change on:click=move|_|queue(NodeControlAction::Restart)>{tr("Перезапустить на узле","Restart on node")}</button>
                    </div>
                }.into_any()
            })}
        </details>
    }
}
