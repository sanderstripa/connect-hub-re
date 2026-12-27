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
        RuntimePhase::NotConfigured => {crate::locale::tr("Не настроено","Not configured")},
        RuntimePhase::Stopped => {crate::locale::tr("Остановлено","Stopped")},
        RuntimePhase::Running => {crate::locale::tr("Запущено","Running")},
        RuntimePhase::Failed => {crate::locale::tr("Ошибка","Error")},
    }
}

#[component]
fn DefaultRoutes(label: &'static str, routes: Option<Vec<NetworkRoute>>) -> impl IntoView {
    view! {
        <h3>{label}</h3>
        {match routes {
            None => view! {<p class="muted">{crate::locale::tr("Данные недоступны на этом сервере.","Data is unavailable on this server.")}</p>}.into_any(),
            Some(rows) if rows.is_empty() => view! {<p class="muted">
                {crate::locale::tr("Маршрутов по умолчанию не обнаружено.","No default routes detected.")}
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
        Some(PortOwnerHint::SharedPanelAccount) => {crate::locale::tr("общая учётная запись панели / HTTPS / встроенных ядер","Shared panel / HTTPS / embedded cores account")},
        Some(PortOwnerHint::XrayAccount) => {crate::locale::tr("учётная запись Xray","Xray account")},
        Some(PortOwnerHint::SudokuAccount) => {crate::locale::tr("учётная запись Sudoku","Sudoku account")},
        Some(PortOwnerHint::MtprotoAccount) => {crate::locale::tr("учётная запись MTProto","MTProto account")},
        Some(PortOwnerHint::Hy2Account) => {crate::locale::tr("учётная запись Hysteria2","Hysteria2 account")},
        Some(PortOwnerHint::TuicAccount) => {crate::locale::tr("учётная запись TUIC","TUIC account")},
        None => {crate::locale::tr("владелец не определён","Unknown owner")},
    }
}

#[component]
fn SocketTable(label: &'static str, sockets: Option<Vec<LocalPort>>) -> impl IntoView {
    view! {
        <details>
            <summary>{format!("{label} · {}", sockets.as_ref().map(|rows| rows.len().to_string()).unwrap_or_else(|| "недоступно".into()))}</summary>
            {match sockets {
                None => view! {<p class="muted">{crate::locale::tr("Таблица не прочитана.","Table could not be read.")}</p>}.into_any(),
                Some(rows) if rows.is_empty() => view! {<p class="muted">{crate::locale::tr("Сокеты не обнаружены.","No sockets detected.")}</p>}.into_any(),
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
                <h2>{crate::locale::tr("Диагностика портов","Port diagnostics")}</h2>
                <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>
                    {crate::locale::tr("Проверить порты","Check ports")}
                </button>
            </div>
            <p class="muted">{crate::locale::tr("TCP / UDP, IPv4 / IPv6. Проверка не меняет конфигурацию и не резервирует порт. Учётная запись — не подтверждение конкретного процесса.","TCP / UDP, IPv4 / IPv6. This check does not change configuration or reserve ports. An account does not identify a specific process.")}</p>
            <p role="status">{move || if busy.get() {crate::locale::tr("Считываю порты…","Reading ports…")} else {""}}</p>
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
                    <h3>{crate::locale::tr("Возможные пересечения настроек","Potential configuration conflicts")}</h3>
                    <p>{format!("Обнаружено: {conflicts}{}", if report.conflicts_truncated {crate::locale::tr(" (неполная проверка)"," (partial check)")} else {""})}</p>
                    <ul>{conflict_rows}</ul>
                    <details>
                        <summary>{format!("Настроенные подключения · {}", configured.len())}</summary>
                        <ul>{configured.into_iter().map(|row| view! {
                            <li>{format!("{} · {} · {} {}{}", row.connection_name, row.protocol.name(), transport_name(row.socket.transport),
                                std::net::SocketAddr::new(row.socket.address, row.socket.port),
                                if row.transport_known {""} else {crate::locale::tr(" · транспорт не подтверждён"," · transport unverified")})}</li>
                        }).collect_view()}</ul>
                    </details>
                    <h3>{crate::locale::tr("Сокеты в сетевом пространстве панели","Sockets in the panel network namespace")}</h3>
                    <SocketTable label="TCP IPv4" sockets=report.tcp4/>
                    <SocketTable label="TCP IPv6" sockets=report.tcp6/>
                    <SocketTable label="UDP IPv4" sockets=report.udp4/>
                    <SocketTable label="UDP IPv6" sockets=report.udp6/>
                    {report.dedicated_workers.into_iter().map(|worker| {
                        let scope=match worker.same_namespace_as_panel {
                            Some(true)=>{crate::locale::tr("общее сетевое пространство с панелью","Shares panel network namespace")},
                            Some(false)=>{crate::locale::tr("отдельное сетевое пространство","Separate network namespace")},
                            None=>{crate::locale::tr("сетевое пространство не подтверждено","Network namespace unverified")},
                        };
                        view! {
                            <details>
                                <summary>{format!("{} · {}",owner_hint(Some(worker.owner)),if worker.available {scope} else {crate::locale::tr("контроллер недоступен","Controller unavailable")})}</summary>
                                {if worker.truncated {view!{<p class="muted">{crate::locale::tr("Список ограничен.","List is limited.")}</p>}.into_any()} else {().into_any()}}
                                <SocketTable label="TCP IPv4" sockets=worker.tcp4/>
                                <SocketTable label="TCP IPv6" sockets=worker.tcp6/>
                                <SocketTable label="UDP IPv4" sockets=worker.udp4/>
                                <SocketTable label="UDP IPv6" sockets=worker.udp6/>
                            </details>
                        }
                    }).collect_view()}
                    <p class="muted">{crate::locale::tr("Занятый сокет может принадлежать самому подключению. Определяется только известная системная учётная запись, а не конкретный процесс. Совпадения не означают гарантированный конфликт.","An occupied socket may belong to the connection itself. Only a known system account is identified, not a specific process. Matches do not prove a conflict.")}</p>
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
            <h2>{crate::locale::tr("Состояние локальной сети","Local network status")}</h2>
            <button type="button" disabled=move || busy.get() on:click=move |_| refresh()>
                {crate::locale::tr("Обновить","Refresh")}
            </button>
        </div>
        <p class="muted">{crate::locale::tr("Локальный сервер панели. Данные доступны только для просмотра.","Local panel server. Data is read-only.")}</p>
        <p role="status">{move || if busy.get() {crate::locale::tr("Считываю состояние…","Reading status…")} else {""}}</p>
        <p class="error" role="alert">{move || error.get()}</p>
        {move || snapshot.get().map(|snapshot| view! {
            <section class="card status">
                <h2>{crate::locale::tr("Маршруты по умолчанию","Default routes")}</h2>
                <DefaultRoutes label="IPv4" routes=snapshot.ipv4_defaults/>
                <DefaultRoutes label="IPv6" routes=snapshot.ipv6_defaults/>
                <p class="muted">{crate::locale::tr("Таблицы текущего окружения. Правила policy routing не показаны.","Tables from the current environment. Policy routing rules are not displayed.")}</p>
            </section>
            <section class="card status">
                <h2>{crate::locale::tr("Системные DNS-серверы","System DNS servers")}</h2>
                {match snapshot.configured_resolvers {
                    None => view! {<p class="muted">{crate::locale::tr("Данные недоступны на этом сервере.","Data is unavailable on this server.")}</p>}.into_any(),
                    Some(rows) if rows.is_empty() => view! {<p class="muted">{crate::locale::tr("Адреса не указаны.","No addresses specified.")}</p>}.into_any(),
                    Some(rows) => view! {<ul>{rows.into_iter().map(|row| view! {
                        <li>{row}</li>
                    }).collect_view()}</ul>}.into_any(),
                }}
                <p class="muted">{crate::locale::tr("Адреса из системной конфигурации. Это может быть локальный DNS-резолвер.","Addresses from system configuration. This may be a local DNS resolver.")}</p>
            </section>
            <section class="card status">
                <h2>{crate::locale::tr("Локальные сетевые компоненты","Local network components")}</h2>
                <ul>{snapshot.engines.into_iter().map(|row| view! {
                    <li><strong>{engine_name(row.engine)}</strong>
                        {format!(" · {} · активных конфигураций: {}", phase_name(row.phase), row.active_connections)}
                    </li>
                }).collect_view()}</ul>
                <p class="muted">{crate::locale::tr("Статус компонента не подтверждает прохождение трафика до клиента.","Component status does not verify end-to-end client traffic.")}</p>
            </section>
        })}
        <PortInventory/>
        <NetworkPolicy/>
        <PrivateTunnel/>
        <Nodes/>
    }
}
