use crate::{private_tunnel::PrivateTunnel,api, network_policy::NetworkPolicy, nodes::Nodes, published_vless::PublishedWebsocket, published_export::PublishedExportCard};
use connect_hub_domain::{LocalNetworkSnapshot, NetworkEngine, NetworkRoute, RuntimePhase};
use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

fn engine_name(engine: NetworkEngine) -> &'static str {
    match engine {
        NetworkEngine::Xray => "Xray Core",
        NetworkEngine::Sudoku => "Sudoku Core",
        NetworkEngine::Mtproto => "MTProto",
        NetworkEngine::Tuic => "TUIC",
        NetworkEngine::AmneziaWg => "AmneziaWG",
        NetworkEngine::Hysteria2 => "Hysteria2",
        NetworkEngine::WireGuard => "WireGuard",
        NetworkEngine::Forward => "DokodemoDoor",
    }
}

fn phase_name(phase: RuntimePhase) -> &'static str {
    match phase {
        RuntimePhase::NotConfigured => "Не настроено",
        RuntimePhase::Stopped => "Остановлено",
        RuntimePhase::Running => "Запущено",
        RuntimePhase::Failed => "Ошибка",
    }
}

#[component]
fn DefaultRoutes(label: &'static str, routes: Option<Vec<NetworkRoute>>) -> impl IntoView {
    view! {
        <h3>{label}</h3>
        {match routes {
            None => view! {<p class="muted">"Данные недоступны на этом сервере."</p>}.into_any(),
            Some(rows) if rows.is_empty() => view! {<p class="muted">
                "Маршрутов по умолчанию не обнаружено."
            </p>}.into_any(),
            Some(rows) => view! {<ul>{rows.into_iter().map(|route| {
                let gateway = route.gateway.map(|ip| format!("через {ip}"))
                    .unwrap_or_else(|| "без шлюза".into());
                view! {<li><strong>{route.interface}</strong>
                    {format!(" · {gateway} · метрика {}", route.metric)}</li>}
            }).collect_view()}</ul>}.into_any(),
        }}
    }
}

#[component]
pub(crate) fn LocalNetwork() -> impl IntoView {
    let snapshot = RwSignal::new(None::<LocalNetworkSnapshot>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        snapshot.set(None);
        spawn_local(async move {
            match api::get("/network/local").await {
                Ok(data) => snapshot.set(Some(data)),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };
    refresh();

    view! {
        <div class="section-heading">
            <h1>"Сеть"</h1>
            <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>
                "Обновить"
            </button>
        </div>
        <p class="muted">"Локальный сервер панели. Данные доступны только для просмотра."</p>
        <p role="status">{move || if busy.get() {"Считываю состояние…"} else {""}}</p>
        <p class="error" role="alert">{move || error.get()}</p>
        {move || snapshot.get().map(|snapshot| view! {
            <section class="card status">
                <h2>"Маршруты по умолчанию"</h2>
                <DefaultRoutes label="IPv4" routes=snapshot.ipv4_defaults/>
                <DefaultRoutes label="IPv6" routes=snapshot.ipv6_defaults/>
                <p class="muted">"Таблицы текущего окружения. Правила policy routing не показаны."</p>
            </section>
            <section class="card status">
                <h2>"Системные DNS-серверы"</h2>
                {match snapshot.configured_resolvers {
                    None => view! {<p class="muted">"Данные недоступны на этом сервере."</p>}.into_any(),
                    Some(rows) if rows.is_empty() => view! {<p class="muted">"Адреса не указаны."</p>}.into_any(),
                    Some(rows) => view! {<ul>{rows.into_iter().map(|row| view! {
                        <li>{row}</li>
                    }).collect_view()}</ul>}.into_any(),
                }}
                <p class="muted">"Адреса из системной конфигурации. Это может быть локальный DNS-резолвер."</p>
            </section>
            <section class="card status">
                <h2>"Локальные сетевые компоненты"</h2>
                <ul>{snapshot.engines.into_iter().map(|row| view! {
                    <li><strong>{engine_name(row.engine)}</strong>
                        {format!(" · {} · активных конфигураций: {}", phase_name(row.phase), row.active_connections)}
                    </li>
                }).collect_view()}</ul>
                <p class="muted">"Статус компонента не подтверждает прохождение трафика до клиента."</p>
            </section>
        })}
        <NetworkPolicy/>
        <PrivateTunnel/>
        <PublishedWebsocket/>
        <PublishedExportCard/>
        <Nodes/>
    }
}
