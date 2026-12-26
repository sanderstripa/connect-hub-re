use crate::{private_tunnel::PrivateTunnel,api, network_policy::NetworkPolicy, nodes::Nodes};
use connect_hub_domain::{LocalNetworkSnapshot, NetworkEngine, NetworkRoute, RuntimePhase, LocalPort, PortDiagnostics, PortOwnerHint, PortTransport};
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

fn transport_name(value: PortTransport) -> &'static str {
    match value {
        PortTransport::Tcp => "TCP",
        PortTransport::Udp => "UDP",
    }
}

fn owner_hint(value: Option<PortOwnerHint>) -> &'static str {
    match value {
        Some(PortOwnerHint::SharedPanelAccount) => "общая учётная запись панели / HTTPS / встроенных ядер",
        Some(PortOwnerHint::XrayAccount) => "учётная запись Xray",
        Some(PortOwnerHint::SudokuAccount) => "учётная запись Sudoku",
        Some(PortOwnerHint::MtprotoAccount) => "учётная запись MTProto",
        Some(PortOwnerHint::Hy2Account) => "учётная запись Hysteria2",
        Some(PortOwnerHint::TuicAccount) => "учётная запись TUIC",
        None => "владелец не определён",
    }
}

#[component]
fn SocketTable(label: &'static str, sockets: Option<Vec<LocalPort>>) -> impl IntoView {
    view! {
        <details>
            <summary>{format!("{label} · {}", sockets.as_ref().map(|rows| rows.len().to_string()).unwrap_or_else(|| "недоступно".into()))}</summary>
            {match sockets {
                None => view! {<p class="muted">"Таблица не прочитана."</p>}.into_any(),
                Some(rows) if rows.is_empty() => view! {<p class="muted">"Сокеты не обнаружены."</p>}.into_any(),
                Some(rows) => view! {<ul>{rows.into_iter().map(|row| view! {
                    <li>{format!("{} · UID {} · {}",std::net::SocketAddr::new(row.address,row.port),row.owner_uid.map(|uid|uid.to_string()).unwrap_or_else(||"неизвестен".into()),owner_hint(row.owner_hint))}</li>
                }).collect_view()}</ul>}.into_any(),
            }}
        </details>
    }
}

#[component]
fn PortInventory() -> impl IntoView {
    let report = RwSignal::new(None::<PortDiagnostics>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let refresh = move || {
        if busy.get_untracked() { return; }
        busy.set(true);
        error.set(String::new());
        report.set(None);
        spawn_local(async move {
            match api::get("/network/ports").await {
                Ok(data) => report.set(Some(data)),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };
    view! {
        <section class="card status">
            <div class="section-heading">
                <h2>"Диагностика портов"</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>
                    "Проверить порты"
                </button>
            </div>
            <p class="muted">"TCP / UDP, IPv4 / IPv6. Проверка не меняет конфигурацию и не резервирует порт. Учётная запись — не подтверждение конкретного процесса."</p>
            <p role="status">{move || if busy.get() {"Считываю порты…"} else {""}}</p>
            <p class="error" role="alert">{move || error.get()}</p>
            {move || report.get().map(|report| {
                let conflicts = report.potential_conflicts.len();
                let configured = report.configured;
                let conflict_rows = report.potential_conflicts.into_iter().map(|row| {
                    let first = configured.iter().find(|c| c.connection_id == row.first_connection).map(|c| c.connection_name.as_str()).unwrap_or("?");
                    let second = configured.iter().find(|c| c.connection_id == row.second_connection).map(|c| c.connection_name.as_str()).unwrap_or("?");
                    view! {<li>{format!("{} {} · {} / {}", transport_name(row.transport), row.port, first, second)}</li>}
                }).collect_view();
                view! {
                    <h3>"Возможные пересечения настроек"</h3>
                    <p>{format!("Обнаружено: {conflicts}{}", if report.conflicts_truncated {" (неполная проверка)"} else {""})}</p>
                    <ul>{conflict_rows}</ul>
                    <details>
                        <summary>{format!("Настроенные подключения · {}", configured.len())}</summary>
                        <ul>{configured.into_iter().map(|row| view! {
                            <li>{format!("{} · {} · {} {}{}", row.connection_name, row.protocol.name(), transport_name(row.socket.transport),
                                std::net::SocketAddr::new(row.socket.address, row.socket.port),
                                if row.transport_known {""} else {" · транспорт не подтверждён"})}</li>
                        }).collect_view()}</ul>
                    </details>
                    <h3>"Сокеты в сетевом пространстве панели"</h3>
                    <SocketTable label="TCP IPv4" sockets=report.tcp4/>
                    <SocketTable label="TCP IPv6" sockets=report.tcp6/>
                    <SocketTable label="UDP IPv4" sockets=report.udp4/>
                    <SocketTable label="UDP IPv6" sockets=report.udp6/>
                    {report.dedicated_workers.into_iter().map(|worker| {
                        let scope=match worker.same_namespace_as_panel {
                            Some(true)=>"общее сетевое пространство с панелью",
                            Some(false)=>"отдельное сетевое пространство",
                            None=>"сетевое пространство не подтверждено",
                        };
                        view! {
                            <details>
                                <summary>{format!("{} · {}",owner_hint(Some(worker.owner)),if worker.available {scope} else {"контроллер недоступен"})}</summary>
                                {if worker.truncated {view!{<p class="muted">"Список ограничен."</p>}.into_any()} else {().into_any()}}
                                <SocketTable label="TCP IPv4" sockets=worker.tcp4/>
                                <SocketTable label="TCP IPv6" sockets=worker.tcp6/>
                                <SocketTable label="UDP IPv4" sockets=worker.udp4/>
                                <SocketTable label="UDP IPv6" sockets=worker.udp6/>
                            </details>
                        }
                    }).collect_view()}
                    <p class="muted">"Занятый сокет может принадлежать самому подключению. Определяется только известная системная учётная запись, а не конкретный процесс. Совпадения не означают гарантированный конфликт."</p>
                }
            })}
        </section>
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
            <h2>"Состояние локальной сети"</h2>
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
        <PortInventory/>
        <NetworkPolicy/>
        <PrivateTunnel/>
        <Nodes/>
    }
}
