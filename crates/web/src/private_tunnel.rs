use crate::{api,confirm};
use connect_hub_domain::{PrivateTunnelStatus,RuntimeAction,RuntimePhase};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[component]
pub(crate) fn PrivateTunnel()->impl IntoView{
    let status=RwSignal::new(None::<PrivateTunnelStatus>);
    let busy=RwSignal::new(false);
    let error=RwSignal::new(String::new());
    let refresh=move||{
        if busy.get_untracked(){return;}
        busy.set(true);error.set(String::new());
        spawn_local(async move{
            match api::get::<PrivateTunnelStatus>("/network/private-tunnel").await{
                Ok(data)=>status.set(Some(data)),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    let act=move|action:RuntimeAction|{
        if busy.get_untracked(){return;}
        if matches!(action,RuntimeAction::Stop|RuntimeAction::Restart)&&!confirm("Активные сеансы туннеля будут закрыты. Продолжить?"){return;}
        busy.set(true);error.set(String::new());
        spawn_local(async move{
            match api::post::<PrivateTunnelStatus,_>("/network/private-tunnel",&action).await{
                Ok(data)=>status.set(Some(data)),Err(e)=>error.set(e),
            }
            busy.set(false);
        });
    };
    refresh();
    view!{
        <section class="card status" aria-labelledby="private-tunnel-heading">
            <div class="section-heading">
                <h2 id="private-tunnel-heading">"Частный TLS-туннель"</h2>
                <button type="button" disabled=move||busy.get() on:click=move|_|refresh()>"Обновить статус"</button>
            </div>
            <p class="muted">"Фиксированное TCP-соединение между двумя доверенными узлами с взаимной проверкой сертификатов. Адреса, назначения и ключи утверждаются администратором на сервере."</p>
            <p class="error" role="alert">{move||error.get()}</p>
            {move||status.get().map(|row|{
                if row.phase==RuntimePhase::NotConfigured{
                    return view!{<p data-private-tunnel-unconfigured="true" class="muted">"Локальная политика туннеля не настроена. Служба не принимает соединения."</p>}.into_any();
                }
                let running=row.phase==RuntimePhase::Running;
                let label=match row.phase{RuntimePhase::Running=>"Запущен",RuntimePhase::Stopped=>"Остановлен",RuntimePhase::Failed=>"Ошибка",_=>"Не настроен"};
                view!{
                    <p><strong>{row.name}</strong> " · " {label}</p>
                    <p>{if row.role.as_deref()==Some("server"){"Сервер"}else{"Клиент"}} " · " {row.listen.map(|s|s.to_string()).unwrap_or_default()}
                       " → " {row.fixed_endpoint.map(|s|s.to_string()).unwrap_or_default()}</p>
                    <p>{format!("Активных сеансов: {} · Принято: {} · Отказано: {}",row.active_sessions,row.accepted_sessions,row.denied_sessions)}</p>
                    <p>{format!("Передано: {} байт · Получено: {} байт",row.sent_bytes,row.received_bytes)}</p>
                    <div class="actions">
                        <button type="button" disabled=move||busy.get()||running on:click=move|_|act(RuntimeAction::Start)>"Запустить туннель"</button>
                        <button type="button" disabled=move||busy.get()||!running on:click=move|_|act(RuntimeAction::Stop)>"Остановить туннель"</button>
                        <button type="button" disabled=move||busy.get()||!running on:click=move|_|act(RuntimeAction::Restart)>"Перезапустить туннель"</button>
                    </div>
                }.into_any()
            })}
        </section>
    }
}
