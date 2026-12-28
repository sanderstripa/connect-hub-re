use crate::{auth, awg, data, forward, hy2, mtproto, sudoku, subscription, tuic};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use connect_hub_domain::{
    ForwardStats, Hy2Credentials, Hy2Profile, Hy2ProfileRequest, Hy2UserStats, AwgCredentials, AwgPeerStats, AwgProfile, AwgProfileRequest, Client, ClientDraft, Connection, ConnectionDraft, Dashboard, ErrorBody, Health, Identity,
    LoginRequest, PasswordRotationRequest, MtprotoProfile, MtprotoProfileRequest, MtprotoSecret, MtprotoUserStats, RuntimeAction, RuntimeStatus, SudokuKeys, SudokuProfile, SudokuProfileRequest, SudokuStats, SudokuDeviceKeyRequest, SudokuDeviceKey, TuicCredentials, TuicProfile, TuicProfileRequest, TuicUserStats,
};
use crate::data::Store;
use crate::xray::publication::Kind as PublishedKind;
use connect_hub_domain::{LocalNetworkSnapshot, NetworkEngine, NetworkEngineState, NetworkNode, NodeDraft};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer, trace::TraceLayer};

pub struct AppState {
    pub db: Store,
    origin: String,
    secure_cookie: bool,
    subscription_urls: bool,
    dummy_hash: String,
    login_attempts: Mutex<VecDeque<Instant>>,
    login_slots: Semaphore,
    mfa_challenges: Mutex<crate::mfa::Challenges>,
    subscription_slot: Semaphore,
    subscription_fetch_slot: Semaphore,
    subscription_fetch_attempts: Mutex<VecDeque<Instant>>,
    host_metrics_slots: Semaphore,
    node_heartbeat_slot: Semaphore,
    node_heartbeat_attempts: Mutex<VecDeque<Instant>>,
    maintenance_slot: Arc<Semaphore>,
    observed_usage_started: std::sync::atomic::AtomicBool,
    host_history: Arc<crate::host_metrics::History>,
    configuration: RwLock<()>,
    runtime: Engines,
}
// A configuration writer is exclusive with lifecycle actions; independent engines
// own their own locks. Never acquire the configuration lease after an engine lock.
struct Engines {
    xray: Mutex<crate::runtime::Runtime>,
    sudoku: Mutex<sudoku::SudokuRuntime>,
    mtproto: Mutex<mtproto::MtprotoRuntime>,
    tuic: Mutex<tuic::TuicControl>,
    awg: Mutex<awg::AwgRuntime>,
    hy2: Mutex<hy2::Hy2Control>,
    wg: Mutex<awg::AwgRuntime>,
    forward: Mutex<forward::ForwardRuntime>,
    tunnel: Mutex<crate::private_tunnel::Runtime>,
}
impl Engines {
    async fn other_running(&self) -> bool {
        if self.sudoku.lock().await.running_or_unknown().await { return true; }
        if self.mtproto.lock().await.running_or_unknown().await { return true; }
        if self.tuic.lock().await.running_or_unknown().await { return true; }
        if self.awg.lock().await.running() { return true; }
        if self.wg.lock().await.running() { return true; }
        if self.forward.lock().await.running() { return true; }
        self.hy2.lock().await.running_or_unknown().await
    }
    // Scoped writes are initially safe only for isolated primary-worker
    // topologies. Preserve the legacy guard for mixed/published deployments.
    async fn stopped_dedicated(&self,protocol:connect_hub_domain::Protocol)->bool{
        self.isolated_dedicated(protocol,true).await
    }
    async fn isolated_dedicated(&self,protocol:connect_hub_domain::Protocol,stopped_only:bool)->bool{
        use connect_hub_domain::Protocol::*;
        let (xray_local,xray_running,xray_dedicated)={
            let mut r=self.xray.lock().await;
            (r.publication().is_none(),r.running_or_unknown().await,r.is_dedicated())
        };
        if !xray_local||xray_running&&!xray_dedicated{return false;}
        let (sudoku_running,sudoku_dedicated)={let mut r=self.sudoku.lock().await;(r.running_or_unknown().await,r.is_dedicated())};
        let (mt_running,mt_dedicated)={let mut r=self.mtproto.lock().await;(r.running_or_unknown().await,r.is_dedicated())};
        if sudoku_running&&!sudoku_dedicated||mt_running&&!mt_dedicated{return false;}
        if self.tuic.lock().await.running_or_unknown().await||self.awg.lock().await.running()
            ||self.wg.lock().await.running()||self.forward.lock().await.running()||self.hy2.lock().await.running_or_unknown().await{return false;}
        match protocol{
            Vless|Vmess|Trojan|Shadowsocks|Socks|Http=>xray_dedicated&&(!stopped_only||!xray_running),
            Sudoku=>sudoku_dedicated&&(!stopped_only||!sudoku_running),
            Mtproto=>mt_dedicated&&(!stopped_only||!mt_running),
            _=>false,
        }
    }
    #[cfg(target_os="linux")]
    async fn isolated_primary(&self,protocol:connect_hub_domain::Protocol)->Option<crate::primary_worker::WorkerClient>{
        use connect_hub_domain::Protocol::*;
        if !self.isolated_dedicated(protocol,false).await{return None;}
        match protocol{
            Vless|Vmess|Trojan|Shadowsocks|Socks|Http=>self.xray.lock().await.remote_worker(),
            Sudoku=>self.sudoku.lock().await.remote_worker(),
            Mtproto=>self.mtproto.lock().await.remote_worker(),
            _=>None,
        }
    }
    // Call while holding an exclusive configuration lease. No engine lock
    // may be held by the caller, because this checks each engine in turn.
    async fn running(&self) -> bool {
        if self.xray.lock().await.running_or_unknown().await { return true; }
        self.other_running().await
    }
}
impl AppState {
    #[cfg(target_os="linux")]
    pub fn origin_for_worker(&self)->String{self.origin.clone()}
    #[cfg(target_os="linux")]
    pub async fn configure_xray_worker(&self,publication:Option<crate::primary_worker::PublicationSpec>)->anyhow::Result<()>{
        let _lease=self.configuration.write().await;
        self.runtime.xray.lock().await.attach_worker(publication).await.map_err(anyhow::Error::msg)
    }
    #[cfg(target_os="linux")]
    pub async fn configure_primary_workers(&self,sudoku:bool,mtproto:bool)->anyhow::Result<()>{
        let _lease=self.configuration.write().await;
        if sudoku{self.runtime.sudoku.lock().await.attach_worker().await.map_err(anyhow::Error::msg)?;}
        if mtproto{self.runtime.mtproto.lock().await.attach_worker().await.map_err(anyhow::Error::msg)?;}
        Ok(())
    }
    #[cfg(target_os="linux")]
    pub async fn configure_tuic_worker(&self)->anyhow::Result<()>{
        let worker=tuic::TuicControl::remote().await.map_err(anyhow::Error::msg)?;
        let endpoint=worker.worker_endpoint().ok_or_else(||anyhow::anyhow!("worker endpoint unavailable"))?;
        let _lease=self.configuration.write().await;
        self.runtime.xray.lock().await.set_tuic_worker_endpoint(endpoint)?;
        *self.runtime.tuic.lock().await=worker;
        Ok(())
    }
    #[cfg(target_os="linux")]
    pub async fn configure_hy2_worker(&self)->anyhow::Result<()>{
        let worker=hy2::Hy2Control::remote().await.map_err(anyhow::Error::msg)?;
        let endpoint=worker.worker_endpoint().ok_or_else(||anyhow::anyhow!("worker endpoint unavailable"))?;
        let _lease=self.configuration.write().await;
        self.runtime.xray.lock().await.set_hy2_worker_endpoint(endpoint)?;
        *self.runtime.hy2.lock().await=worker;
        Ok(())
    }
    /// Startup-only local policy. No HTTP endpoint can change addresses, trust, keys or targets.
    pub async fn configure_private_tunnel(&self,policy:&std::path::Path)->anyhow::Result<()>{
        let approved=crate::private_tunnel::Runtime::from_policy(policy).map_err(anyhow::Error::msg)?;
        let _lease=self.configuration.write().await;
        anyhow::ensure!(self.runtime.tunnel.lock().await.status().phase==connect_hub_domain::RuntimePhase::NotConfigured,"private tunnel already configured");
        self.runtime.xray.lock().await.set_private_peer(approved.xray_peer());*self.runtime.tunnel.lock().await=approved;Ok(())
    }
    #[cfg(target_os="linux")]
    pub async fn enable_managed_tunnel_marker(&self){let _lease=self.configuration.write().await;self.runtime.tunnel.lock().await.enable_managed_marker();}
    pub async fn enable_xray_publication(&self) -> anyhow::Result<()> {
        self.configure_xray_publication(false).await
    }
    pub async fn configure_xray_publication(&self, trojan: bool) -> anyhow::Result<()> {
        self.configure_xray_routes(trojan, false).await
    }
    pub async fn configure_xray_routes(&self, trojan: bool, vmess: bool) -> anyhow::Result<()> {
        self.configure_xray_transports(trojan,vmess,false).await
    }
    pub async fn configure_xray_transports(&self,trojan:bool,vmess:bool,grpc_vless:bool)->anyhow::Result<()> {
        let _lease=self.configuration.write().await;
        self.runtime.xray.lock().await.enable_publication(&self.origin, trojan, vmess, grpc_vless)
    }
    /// Startup-only opt-in for a trusted HTTPS edge with verified request-log
    /// privacy. Never enable this for a generic or legacy proxy.
    pub async fn enable_subscription_urls(state: &mut Arc<Self>) -> anyhow::Result<()> {
        anyhow::ensure!(state.secure_cookie,
            "subscription URLs need an audited HTTPS edge");
        Arc::get_mut(state).ok_or_else(|| anyhow::anyhow!("subscription URL setup must precede router startup"))?.subscription_urls = true;
        Ok(())
    }
    pub async fn new(db: Store, origin: String) -> anyhow::Result<Arc<Self>> {
        Self::with_xray(db, origin, None).await
    }
    pub async fn with_xray(db: Store, origin: String, binary: Option<PathBuf>) -> anyhow::Result<Arc<Self>> {
        Self::with_engines(db, origin, binary, None, false).await
    }
    pub async fn with_engines(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool)->anyhow::Result<Arc<Self>>{
        Self::with_all_engines(db,origin,xray,sudoku,allow_sudoku_wildcard,None).await
    }
    pub async fn with_all_engines(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool, mtproto:Option<PathBuf>)->anyhow::Result<Arc<Self>>{
        Self::with_tuic(db,origin,xray,sudoku,allow_sudoku_wildcard,mtproto,None).await
    }
    pub async fn with_tuic(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool, mtproto:Option<PathBuf>, tuic:Option<tuic::TuicOptions>)->anyhow::Result<Arc<Self>>{
        Self::with_awg(db,origin,xray,sudoku,allow_sudoku_wildcard,mtproto,tuic,None).await
    }
    pub async fn with_awg(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool, mtproto:Option<PathBuf>, tuic:Option<tuic::TuicOptions>, awg:Option<awg::AwgOptions>)->anyhow::Result<Arc<Self>>{
        Self::with_hy2(db,origin,xray,sudoku,allow_sudoku_wildcard,mtproto,tuic,awg,None).await
    }
    pub async fn with_hy2(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool, mtproto:Option<PathBuf>, tuic:Option<tuic::TuicOptions>, awg:Option<awg::AwgOptions>, hy2:Option<hy2::Hy2Options>)->anyhow::Result<Arc<Self>>{
        Self::with_networks(db,origin,xray,sudoku,allow_sudoku_wildcard,mtproto,tuic,awg,hy2,None,None).await
    }
    pub async fn with_networks(db:Store, origin:String, xray:Option<PathBuf>, sudoku:Option<PathBuf>, allow_sudoku_wildcard:bool, mtproto:Option<PathBuf>, tuic:Option<tuic::TuicOptions>, awg:Option<awg::AwgOptions>, hy2:Option<hy2::Hy2Options>, wg:Option<awg::AwgOptions>, forward:Option<forward::ForwardOptions>)->anyhow::Result<Arc<Self>>{
        let uri: axum::http::Uri = origin.parse()?;
        let scheme = uri.scheme_str().unwrap_or("");
        anyhow::ensure!(
            uri.authority().is_some()
                && !origin.ends_with('/')
                && uri.query().is_none()
                && uri.path() == "/",
            "origin must be an exact HTTP(S) origin with no path or trailing slash"
        );
        let host = uri.host().unwrap_or("");
        anyhow::ensure!(
            scheme == "https"
                || scheme == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1"),
            "insecure HTTP is allowed only for a loopback origin"
        );
        let secure_cookie = scheme == "https";
        let dummy_hash = auth::hash(uuid::Uuid::new_v4().to_string()).await?;
        let host_history=crate::host_metrics::History::start(db.clone());
        Ok(Arc::new(Self {
            db,
            origin,
            secure_cookie,
            subscription_urls: false,
            dummy_hash,
            login_attempts: Mutex::new(VecDeque::new()),
            login_slots: Semaphore::new(2),
            mfa_challenges: Mutex::new(Default::default()),
            subscription_slot: Semaphore::new(1),
            subscription_fetch_slot: Semaphore::new(1),
            subscription_fetch_attempts: Mutex::new(VecDeque::new()),
            host_metrics_slots: Semaphore::new(2),
            node_heartbeat_slot: Semaphore::new(4),
            node_heartbeat_attempts: Mutex::new(VecDeque::new()),
            maintenance_slot: Arc::new(Semaphore::new(1)),
            observed_usage_started: std::sync::atomic::AtomicBool::new(false),
            host_history,
            configuration: RwLock::new(()),
            runtime: Engines {
                xray: Mutex::new(crate::runtime::Runtime::new(xray)),
                sudoku: Mutex::new(sudoku::SudokuRuntime::new(sudoku,allow_sudoku_wildcard)),
                mtproto: Mutex::new(mtproto::MtprotoRuntime::new(mtproto)),
                tuic: Mutex::new(tuic::TuicControl::new(tuic)),
                awg: Mutex::new(awg::AwgRuntime::new(awg)),
                hy2: Mutex::new(hy2::Hy2Control::new(hy2)),
                wg: Mutex::new(awg::AwgRuntime::new_wireguard(wg)),
                forward: Mutex::new(forward::ForwardRuntime::new(forward)),
                tunnel: Mutex::new(crate::private_tunnel::Runtime::default()),
            },
        }))
    }
}

#[derive(Debug)]
struct ApiError(StatusCode, String);
impl ApiError {
    fn unauthorized() -> Self {
        Self(
            StatusCode::UNAUTHORIZED,
            "authentication required or invalid credentials".into(),
        )
    }
    fn forbidden() -> Self {
        Self(
            StatusCode::FORBIDDEN,
            "request origin is not allowed".into(),
        )
    }
    fn busy() -> Self {
        Self(
            StatusCode::TOO_MANY_REQUESTS,
            "too many login attempts; try again later".into(),
        )
    }
    fn internal() -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}
impl From<data::StoreError> for ApiError {
    fn from(error: data::StoreError) -> Self {
        match error {
            data::StoreError::Validation(e) => Self(StatusCode::BAD_REQUEST, e.to_string()),
            data::StoreError::NotFound => Self(StatusCode::NOT_FOUND, "record not found".into()),
            data::StoreError::Conflict => {
                Self(StatusCode::CONFLICT, "record already exists".into())
            }
            _ => {
                tracing::error!("database or storage operation failed");
                Self::internal()
            }
        }
    }
}
impl From<auth::AuthError> for ApiError {
    fn from(error: auth::AuthError) -> Self {
        match error {
            auth::AuthError::Invalid => Self::unauthorized(),
            e @ (auth::AuthError::Password | auth::AuthError::SamePassword) => {
                Self(StatusCode::BAD_REQUEST, e.to_string())
            }
            _ => {
                tracing::error!("authentication storage or processing failed");
                Self::internal()
            }
        }
    }
}
fn require_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(state.origin.as_str()) {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}
fn session_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        for pair in value.to_str().unwrap_or("").split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                if name == auth::COOKIE {
                    if found.is_some() {
                        return Err(ApiError::unauthorized());
                    }
                    found = Some(value);
                }
            }
        }
    }
    found.ok_or_else(ApiError::unauthorized)
}
async fn identity(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    Ok(auth::identity(&state.db, session_token(headers)?).await?)
}
async fn authorize_write(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    require_origin(state, headers)?;
    identity(state, headers).await?;
    Ok(())
}
fn cookie_header(token: &str, secure: bool, expired: bool) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&auth::cookie(token, secure, expired)).map_err(|_| ApiError::internal())
}

/// Reconcile each independently owned primary core with the current
/// database at panel startup and after an unavailable worker returns.
/// A temporary database or socket error is not proof of revocation.
#[cfg(target_os="linux")]
pub fn start_primary_reconciliation(state: &Arc<AppState>, xray: bool, sudoku: bool, mtproto: bool) {
    use crate::primary_worker::Kind;
    for (enabled, kind) in [(xray, Kind::Xray),(sudoku, Kind::Sudoku),(mtproto, Kind::Mtproto)] {
        if !enabled { continue; }
        let weak = Arc::downgrade(state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut unavailable = false;
            loop {
                tick.tick().await;
                let Some(state) = weak.upgrade() else { break; };
                let _lease = state.configuration.read().await;
                // Keep the per-engine lock for the entire check so no older
                // candidate can race with a newer explicit lifecycle action.
                let result = match kind {
                    Kind::Xray => {
                        let runtime = state.runtime.xray.lock().await;
                        match runtime.remote_worker() { Some(client) => client.reconcile(&state.db).await, None => Ok(()) }
                    }
                    Kind::Sudoku => {
                        let runtime = state.runtime.sudoku.lock().await;
                        match runtime.remote_worker() { Some(client) => client.reconcile(&state.db).await, None => Ok(()) }
                    }
                    Kind::Mtproto => {
                        let runtime = state.runtime.mtproto.lock().await;
                        match runtime.remote_worker() { Some(client) => client.reconcile(&state.db).await, None => Ok(()) }
                    }
                };
                if result.is_err() && !unavailable {
                    tracing::warn!(engine=?kind,"Dedicated generation reconciliation unavailable; will retry");
                } else if result.is_ok() && unavailable {
                    tracing::info!(engine=?kind,"Dedicated generation reconciliation available again");
                }
                unavailable = result.is_err();
            }
        });
    }
}
#[cfg(target_os="linux")]
async fn primary_maintenance_gate(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if crate::primary_worker::maintenance() &&
        !(request.method() == axum::http::Method::GET &&
          matches!(request.uri().path(), "/health" | "/api/v1/health")) {
        return ApiError(StatusCode::SERVICE_UNAVAILABLE, "primary worker package maintenance is active".into()).into_response();
    }
    next.run(request).await
}

pub fn router(state: Arc<AppState>, ui_dir: Option<PathBuf>) -> Router {
    arm_observed_usage(&state);
    let api = Router::new()
        .route("/health", get(health))
        .route("/auth/login", post(login))
        .route("/auth/session", get(session))
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(rotate_password))
        .route("/auth/mfa", get(mfa_status).post(mfa_change))
        .route("/auth/mfa/totp/start", post(mfa_totp_start))
        .route("/auth/mfa/totp/finish", post(mfa_totp_finish))
        .route("/auth/mfa/passkey/start", post(mfa_register_start))
        .route("/auth/mfa/passkey/finish", post(mfa_register_finish))
        .route("/auth/passkey/start", post(mfa_login_start))
        .route("/auth/passkey/finish", post(mfa_login_finish))
        .route("/dashboard", get(dashboard))
        .route("/dashboard/host", get(host_metrics))
        .route("/dashboard/host/history", get(host_history))
        .route("/dashboard/logs", get(dashboard_logs))
        .route("/dashboard/xray/online",get(dashboard_xray_online))
        .route("/dashboard/xray/metrics",get(dashboard_xray_metrics))
        .route("/dashboard/xray/config",get(dashboard_xray_config))
        .route("/dashboard/xray/history",get(dashboard_xray_history))
        .route("/settings/panel",get(panel_settings_status))
        .route("/settings/integration-tokens",get(integration_token_list).post(integration_token_create).layer(DefaultBodyLimit::max(2048)))
        .route("/settings/integration-tokens/{id}",axum::routing::put(integration_token_update).delete(integration_token_delete).layer(DefaultBodyLimit::max(2048)))
        .route("/integrations/status",get(integration_status))
        .route("/settings/backups",get(managed_backups).post(managed_backup_create).layer(DefaultBodyLimit::max(64)))
        .route("/maintenance/components", get(component_inventory))
        .route("/maintenance/update-center",get(update_center_state).post(update_center_action).layer(DefaultBodyLimit::max(512)))
        .route("/maintenance/os-plan",get(os_upgrade_plan))
        .route("/maintenance/https-certificate",get(https_certificate_status))
        .route("/security/status",get(server_security_status))
        .route("/security/guard",post(server_security_guard).layer(DefaultBodyLimit::max(1024)))
        .route("/network/local", get(local_network))
        .route("/network/ports", get(network_ports))
        .route("/network/geodata",get(xray_geodata))
        .route("/network/xray-peer",get(xray_private_peer))
        .route("/network/xray-policy", get(xray_network_policy).put(save_xray_network_policy).layer(DefaultBodyLimit::max(32768)))
        .route("/network/nodes", get(network_nodes).post(network_node_create))
        .route("/network/nodes/overview",get(network_node_overview))
        .route("/network/nodes/{id}", axum::routing::put(network_node_update).delete(network_node_delete))
        .route("/network/nodes/{id}/health",get(network_node_health))
        .route("/network/nodes/{id}/pair",post(network_node_pair).delete(network_node_unpair))
        .route("/network/nodes/{id}/heartbeat",post(network_node_heartbeat).layer(DefaultBodyLimit::max(2048)))
        .route("/network/nodes/{id}/control",get(network_node_control_state).post(network_node_control_issue).delete(network_node_control_revoke).layer(DefaultBodyLimit::max(2048)))
        .route("/network/nodes/{id}/control/jobs",post(network_node_control_queue).layer(DefaultBodyLimit::max(1024)))
        .route("/network/nodes/{id}/control/poll",post(network_node_control_poll).layer(DefaultBodyLimit::max(65536)))
        .route("/subscriptions/export",post(subscription_export))
        .route("/subscriptions/published/clients",get(published_export_clients))
        .route("/subscriptions/published/export",post(published_export))
        .route("/subscriptions/saved", get(saved_subscriptions).post(saved_subscription_create))
        .route("/subscriptions/saved/{id}", axum::routing::put(saved_subscription_update).delete(saved_subscription_delete))
        .route("/subscriptions/saved/{id}/export", post(saved_subscription_export))
        .route("/subscriptions/saved/{id}/access", get(subscription_access_state)
            .post(subscription_access_issue).delete(subscription_access_revoke))
        .route("/subscriptions/fetch", get(subscription_fetch))
        .route("/subscriptions/import", get(subscription_import))
        .route("/runtime/xray", get(runtime_status).post(runtime_action))
        .route("/runtime/xray/usage", get(xray_usage))
        .route("/runtime/xray/observed-usage", get(observed_xray_usage))
        .route("/network/vless", get(|state, headers| published_state(state, headers, PublishedKind::Vless, false))
            .post(|state, headers| seed_published(state, headers, PublishedKind::Vless, false)))
        .route("/network/vless-grpc", get(|state, headers| published_state(state, headers, PublishedKind::Vless, true))
            .post(|state, headers| seed_published(state, headers, PublishedKind::Vless, true)))
        .route("/network/trojan", get(|state, headers| published_state(state, headers, PublishedKind::Trojan, false))
            .post(|state, headers| seed_published(state, headers, PublishedKind::Trojan, false)))
        .route("/network/vmess", get(|state, headers| published_state(state, headers, PublishedKind::Vmess, false))
            .post(|state, headers| seed_published(state, headers, PublishedKind::Vmess, false)))
        .route("/connections/{id}/clients/{client}/published-vless",
            post(|state, headers, ids| published_profile(state, headers, ids, PublishedKind::Vless)))
        .route("/connections/{id}/clients/{client}/published-trojan",
            post(|state, headers, ids| published_profile(state, headers, ids, PublishedKind::Trojan)))
        .route("/connections/{id}/clients/{client}/published-vmess",
            post(|state, headers, ids| published_profile(state, headers, ids, PublishedKind::Vmess)))
        .route("/runtime/wg",get(wg_status).post(wg_action))
        .route("/runtime/wg/peers",get(wg_peers))
        .route("/runtime/wg/credentials",post(wg_credentials))
        .route("/runtime/wg/settings",post(wg_settings))
        .route("/connections/{id}/clients/{client}/wg-profile",post(wg_profile))
        .route("/connections/{id}/clients/{client}/wg-parameters",post(wg_parameters))
        .route("/network/private-tunnel",get(private_tunnel_status).post(private_tunnel_action).layer(DefaultBodyLimit::max(1024)))
        .route("/runtime/forward",get(forward_status).post(forward_action))
        .route("/runtime/forward/stats",get(forward_stats))
        .route("/runtime/hy2",get(hy2_status).post(hy2_action))
        .route("/runtime/hy2/users",get(hy2_users))
        .route("/runtime/hy2/credentials",post(hy2_credentials))
        .route("/connections/{id}/clients/{client}/hy2-profile",post(hy2_profile))
        .route("/runtime/awg", get(awg_status).post(awg_action))
        .route("/runtime/awg/peers", get(awg_peers))
        .route("/runtime/awg/credentials", post(awg_credentials))
        .route("/runtime/awg/settings", post(awg_settings))
        .route("/connections/{id}/clients/{client}/awg-profile",post(awg_profile))
        .route("/runtime/tuic", get(tuic_status).post(tuic_action))
        .route("/runtime/tuic/users", get(tuic_users))
        .route("/runtime/tuic/credentials", post(tuic_credentials))
        .route("/connections/{id}/clients/{client}/tuic-profile",post(tuic_profile))
        .route("/runtime/mtproto", get(mtproto_status).post(mtproto_action))
        .route("/runtime/mtproto/users", get(mtproto_users))
        .route("/runtime/xray/reality-keys", post(xray_reality_keys))
        .route("/runtime/xray/uuid", post(xray_uuid))
        .route("/runtime/mtproto/secret", post(mtproto_secret))
        .route("/connections/{id}/clients/{client}/mtproto-profile",post(mtproto_profile))
        .route("/runtime/sudoku", get(sudoku_status).post(sudoku_action))
        .route("/runtime/sudoku/users", get(sudoku_stats))
        .route("/runtime/sudoku/keys", post(sudoku_keys))
        .route("/connections/{id}/sudoku-device-key", post(sudoku_device_key))
        .route("/connections/{id}/clients/{client}/sudoku-profile", post(sudoku_profile))
        .route("/connections", get(connections).post(connection_create))
        .route(
            "/connections/{id}",
            get(connection_get)
                .put(connection_update)
                .delete(connection_delete),
        )
        .route("/connections/{id}/apply",post(connection_apply).layer(DefaultBodyLimit::max(131072)))
        .route(
            "/connections/{id}/clients",
            get(clients).post(client_create),
        )
        .route("/connections/{id}/clients/apply",post(client_apply).layer(DefaultBodyLimit::max(131072)))
        .route("/connections/{id}/clients/{client}/revoke",post(client_revoke))
        .route(
            "/connections/{id}/clients/{client}",
            get(client_get).put(client_update).delete(client_delete),
        )
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, "endpoint not found".into()) });
    #[cfg(target_os="linux")]
    let api = api.layer(axum::middleware::from_fn(primary_maintenance_gate));
    let app = Router::new().nest("/api/v1", api).with_state(state);
    let app = if let Some(dir) = ui_dir {
        app.fallback_service(ServeDir::new(dir))
    } else {
        app
    };
    app.layer(DefaultBodyLimit::max(128 * 1024))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        // Never put raw URL/query or request headers into tracing spans.
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| tracing::debug_span!("http_request", method = %request.method())
        ))
}
async fn health(State(s): State<Arc<AppState>>) -> Result<Json<Health>, ApiError> {
    data::ping(&s.db).await?;
    Ok(Json(Health {
        product: "Connect Hub Rust Edition".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        storage: "ready".into(),
        runtime: "authentication_required".into(),
    }))
}
async fn credential_attempt(s: &AppState) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    let permit = s.login_slots.try_acquire().map_err(|_| ApiError::busy())?;
    let mut attempts = s.login_attempts.lock().await;
    let now = Instant::now();
    while attempts.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
        attempts.pop_front();
    }
    if attempts.len() >= 12 {
        return Err(ApiError::busy());
    }
    attempts.push_back(now);
    Ok(permit)
}

async fn login(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<MfaLogin>,
) -> Result<Response, ApiError> {
    require_origin(&s, &headers)?;
    // Keep the work and permit coupled even if the HTTP caller disconnects.
    tokio::spawn(async move {
        let _slot = credential_attempt(&s).await?;
        let token = auth::authenticate_factor(&s.db, &body.username, body.password, &s.dummy_hash, body.code.as_deref()).await?;
        crate::security::panel_event(6,"Администратор вошёл в панель");
        let mut response = Json(Identity { username: body.username }).into_response();
        response.headers_mut().insert(header::SET_COOKIE, cookie_header(&token, s.secure_cookie, false)?);
        Ok::<_, ApiError>(response)
    }).await.map_err(|_| ApiError::internal())?
}

#[derive(serde::Deserialize)]
struct MfaLogin{username:String,password:String,#[serde(default)]code:Option<String>}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaPassword{password:String}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaTotpFinish{ticket:String,code:String}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaRegisterStart{password:String,label:String}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaRegisterFinish{ticket:String,registration:crate::mfa::Registration,assertion:crate::mfa::Assertion}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaLoginFinish{ticket:String,assertion:crate::mfa::Assertion}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaChange{password:String,action:String,id:Option<String>}
fn rp_id(s:&AppState)->Result<String,ApiError>{
    s.origin.parse::<axum::http::Uri>().ok().and_then(|u|u.host().map(str::to_owned)).ok_or_else(ApiError::internal)
}
async fn mfa_verify_session(s:&AppState,headers:&HeaderMap,password:String)->Result<(auth::Verified,String),ApiError>{
    authorize_write(s,headers).await?;
    let token=session_token(headers)?.to_owned();let user=auth::identity(&s.db,&token).await?;
    let verified=auth::verify_credentials(&s.db,&user,password,&s.dummy_hash).await?;
    Ok((verified,token))
}
async fn mfa_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    let f=auth::session_factors(&s.db,session_token(&headers)?).await?;
    Ok(Json(f.status(&rp_id(&s)?)))
}
async fn mfa_totp_start(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaPassword>)->Result<Json<serde_json::Value>,ApiError>{
    require_origin(&s,&headers)?;let _slot=credential_attempt(&s).await?;
    let (v,token)=mfa_verify_session(&s,&headers,body.password).await?;
    if auth::verified_factors(&s.db,&v).await?.totp.is_some(){return Err(ApiError::unauthorized())}
    let bytes=crate::mfa::random::<20>();let secret=hex::encode(bytes);let base32=crate::mfa::base32(&bytes);
    let uri=format!("otpauth://totp/Connect%20Hub:{}?secret={}&issuer=Connect%20Hub&algorithm=SHA1&digits=6&period=30",v.username,base32);
    let qr=crate::subscription::qr_svg(&uri).map_err(|_|ApiError::internal())?;
    use base64::Engine as _;
    let qr=base64::engine::general_purpose::STANDARD.encode(qr.as_bytes());
    let ticket=s.mfa_challenges.lock().await.issue(v,Some(token),crate::mfa::Purpose::Totp{secret})?;
    Ok(Json(serde_json::json!({"ticket":ticket,"secret":base32,"qr":format!("data:image/svg+xml;base64,{qr}")})))
}
async fn mfa_totp_finish(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaTotpFinish>)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;let _slot=credential_attempt(&s).await?;
    let token=session_token(&headers)?;let pending=s.mfa_challenges.lock().await.take(&body.ticket,Some(token))?;
    let crate::mfa::Purpose::Totp{secret}=pending.purpose else{return Err(ApiError::unauthorized())};
    let (f,codes)=auth::change_factors(&s.db,&pending.verified,token,crate::mfa::Change::Totp{secret,code:body.code}).await?;
    mfa_changed(&s,f,codes)
}
fn mfa_changed(s:&AppState,f:crate::mfa::Factors,codes:Vec<String>)->Result<Json<serde_json::Value>,ApiError>{
    crate::security::panel_event(5,"Изменены параметры двухфакторной авторизации");
    Ok(Json(serde_json::json!({"status":f.status(&rp_id(s)?),"recovery_codes":codes})))
}
async fn mfa_change(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaChange>)->Result<Json<serde_json::Value>,ApiError>{
    require_origin(&s,&headers)?;let _slot=credential_attempt(&s).await?;
    let (v,token)=mfa_verify_session(&s,&headers,body.password).await?;
    let change=match body.action.as_str(){
        "remove_totp"=>crate::mfa::Change::RemoveTotp,
        "remove_passkey"=>crate::mfa::Change::RemoveKey(body.id.ok_or_else(ApiError::unauthorized)?),
        "recovery"=>crate::mfa::Change::Recovery,
        _=>return Err(ApiError::unauthorized()),
    };
    let (f,codes)=auth::change_factors(&s.db,&v,&token,change).await?;mfa_changed(&s,f,codes)
}
async fn mfa_register_start(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaRegisterStart>)->Result<Json<serde_json::Value>,ApiError>{
    require_origin(&s,&headers)?;let _slot=credential_attempt(&s).await?;
    let (v,token)=mfa_verify_session(&s,&headers,body.password).await?;
    let factors=auth::verified_factors(&s.db,&v).await?;if factors.keys.len()>=10{return Err(ApiError::unauthorized())}
    let rp=rp_id(&s)?;let creation=crate::mfa::challenge();let proof=crate::mfa::challenge();
    let options=crate::mfa::creation_options(&v.username,&v.id,&rp,&creation,&factors.keys);
    let ticket=s.mfa_challenges.lock().await.issue(v,Some(token),crate::mfa::Purpose::Register{creation,proof:proof.clone(),label:body.label})?;
    Ok(Json(serde_json::json!({"ticket":ticket,"options":options,"proof":proof,"rp_id":rp})))
}
async fn mfa_register_finish(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaRegisterFinish>)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;let _slot=credential_attempt(&s).await?;
    let token=session_token(&headers)?;let pending=s.mfa_challenges.lock().await.take(&body.ticket,Some(token))?;
    let crate::mfa::Purpose::Register{creation,proof,label}=pending.purpose else{return Err(ApiError::unauthorized())};
    let key=crate::mfa::register(&body.registration,&body.assertion,&creation,&proof,&s.origin,&rp_id(&s)?,label)?;
    let (f,codes)=auth::change_factors(&s.db,&pending.verified,token,crate::mfa::Change::AddKey(key)).await?;mfa_changed(&s,f,codes)
}
async fn mfa_login_start(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<LoginRequest>)->Result<Json<serde_json::Value>,ApiError>{
    require_origin(&s,&headers)?;let _slot=credential_attempt(&s).await?;
    let v=auth::verify_credentials(&s.db,&body.username,body.password,&s.dummy_hash).await?;
    let f=auth::verified_factors(&s.db,&v).await?;let rp=rp_id(&s)?;
    let ids=f.keys.iter().filter(|k|k.rp_id==rp).map(|k|k.id.clone()).collect::<Vec<_>>();
    if ids.is_empty(){return Err(ApiError::unauthorized())}
    let challenge=crate::mfa::challenge();let options=crate::mfa::request_options(&challenge,&rp,ids);
    let ticket=s.mfa_challenges.lock().await.issue(v,None,crate::mfa::Purpose::Login{challenge})?;
    Ok(Json(serde_json::json!({"ticket":ticket,"options":options})))
}
async fn mfa_login_finish(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(body):Json<MfaLoginFinish>)->Result<Response,ApiError>{
    require_origin(&s,&headers)?;let _slot=credential_attempt(&s).await?;
    let pending=s.mfa_challenges.lock().await.take(&body.ticket,None)?;
    let crate::mfa::Purpose::Login{challenge}=pending.purpose else{return Err(ApiError::unauthorized())};
    let token=auth::mint(&s.db,&pending.verified,crate::mfa::Factor::Assertion{challenge:&challenge,origin:&s.origin,rp:&rp_id(&s)?,assertion:&body.assertion}).await?;
    crate::security::panel_event(6,"Администратор вошёл в панель");
    let mut response=Json(Identity{username:pending.verified.username}).into_response();
    response.headers_mut().insert(header::SET_COOKIE,cookie_header(&token,s.secure_cookie,false)?);Ok(response)
}

async fn rotate_password(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<PasswordRotationRequest>,
) -> Result<Response, ApiError> {
    authorize_write(&s, &headers).await?;
    let token = session_token(&headers)?.to_owned();
    tokio::spawn(async move {
        let _slot = credential_attempt(&s).await?;
        auth::rotate_password(&s.db, &token, body.current_password, body.new_password).await?;
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().insert(header::SET_COOKIE, cookie_header("", s.secure_cookie, true)?);
        Ok::<_, ApiError>(response)
    }).await.map_err(|_| ApiError::internal())?
}

async fn session(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Identity>, ApiError> {
    Ok(Json(Identity {
        username: identity(&s, &headers).await?,
    }))
}
async fn logout(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Response, ApiError> {
    authorize_write(&s, &headers).await?;
    auth::revoke(&s.db, session_token(&headers)?).await?;
    crate::security::panel_event(6,"Администратор вышел из панели");
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_header("", s.secure_cookie, true)?,
    );
    Ok(response)
}
async fn dashboard(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Dashboard>, ApiError> {
    identity(&s, &headers).await?;
    let mut dashboard=data::dashboard(&s.db).await?;
    dashboard.runtime=serde_json::to_value(s.runtime.xray.lock().await.observed_status().await.phase)
        .ok().and_then(|v|v.as_str().map(str::to_owned)).unwrap_or_else(||"unknown".into());
    Ok(Json(dashboard))
}
async fn host_metrics(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<connect_hub_domain::HostMetrics>, ApiError> {
    identity(&s, &headers).await?;
    let task = tokio::spawn(async move {
        let _slot = s.host_metrics_slots.try_acquire().map_err(|_| {
            ApiError(StatusCode::TOO_MANY_REQUESTS, "host metrics are busy".into())
        })?;
        Ok::<_, ApiError>(Json(crate::host_metrics::collect().await))
    });
    task.await.map_err(|_| ApiError::internal())?
}

#[derive(serde::Deserialize)]
struct HostHistoryQuery { minutes: Option<u32> }
async fn host_history(
    State(s): State<Arc<AppState>>,
    axum::extract::Query(query): axum::extract::Query<HostHistoryQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<connect_hub_domain::HostMetrics>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(s.host_history.snapshot(query.minutes.unwrap_or(60)).await))
}

async fn dashboard_logs(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Option<connect_hub_domain::DashboardLogs>>,ApiError>{
    identity(&s,&headers).await?;
    let mut result=crate::security::dashboard_logs();
    #[cfg(target_os="linux")]
    {
        let workers=[
            {let v=s.runtime.xray.lock().await.remote_worker();v},
            {let v=s.runtime.sudoku.lock().await.remote_worker();v},
            {let v=s.runtime.mtproto.lock().await.remote_worker();v},
        ];
        let [xray,sudoku,mtproto]=workers;
        async fn logs(worker:Option<crate::primary_worker::WorkerClient>)->Vec<connect_hub_domain::DashboardLogLine>{
            match worker { Some(worker)=>worker.logs().await.unwrap_or_default(), None=>vec![] }
        }
        let (x,s,m)=tokio::join!(logs(xray),logs(sudoku),logs(mtproto));
        for lines in [x,s,m].into_iter().filter(|lines|!lines.is_empty()){
            let target=result.get_or_insert_with(||connect_hub_domain::DashboardLogs{checked_at:crate::now(),lines:Vec::new()});
            target.lines.extend(lines);
        }
        if let Some(target)=&mut result{target.lines.sort_by_key(|l|l.at);if target.lines.len()>1000{target.lines.drain(..target.lines.len()-1000);}}
    }
    Ok(Json(result))
}

async fn dashboard_xray_online(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Option<Vec<String>>>,ApiError>{
    identity(&s,&headers).await?;
    #[cfg(target_os="linux")]
    {
        let remote=s.runtime.xray.lock().await.remote_worker();
        if let Some(worker)=remote{return Ok(Json(worker.online().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?));}
    }
    let Some((generation,reader,_))=s.runtime.xray.lock().await.usage_reader()else{return Ok(Json(None))};
    let ids=reader.online().await.map_err(|e|ApiError(StatusCode::CONFLICT,e.into()))?;
    if !s.runtime.xray.lock().await.usage_is_current(&generation){return Err(ApiError(StatusCode::CONFLICT,"Xray generation changed".into()));}Ok(Json(Some(ids)))
}
async fn dashboard_xray_metrics(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Option<connect_hub_domain::DashboardXrayMetrics>>,ApiError>{
    identity(&s,&headers).await?;
    #[cfg(target_os="linux")]
    {
        let remote=s.runtime.xray.lock().await.remote_worker();
        if let Some(worker)=remote{return Ok(Json(worker.metrics().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?));}
    }
    let Some((generation,reader,_))=s.runtime.xray.lock().await.usage_reader()else{return Ok(Json(None))};
    let metrics=reader.system_metrics().await.map_err(|e|ApiError(StatusCode::CONFLICT,e.into()))?;
    if !s.runtime.xray.lock().await.usage_is_current(&generation){return Err(ApiError(StatusCode::CONFLICT,"Xray generation changed".into()));}Ok(Json(Some(metrics)))
}

async fn dashboard_xray_history(State(s):State<Arc<AppState>>,axum::extract::Query(query):axum::extract::Query<HostHistoryQuery>,headers:HeaderMap)->Result<Json<Vec<connect_hub_domain::DashboardXrayMetrics>>,ApiError>{
    identity(&s,&headers).await?;let samples=crate::host_metrics::xray_history(&s.db,query.minutes.unwrap_or(2)).await.map_err(|_|ApiError::internal())?;Ok(Json(samples))
}
async fn dashboard_xray_config(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    identity(&s,&headers).await?;let _lease=s.configuration.read().await;let config=s.runtime.xray.lock().await.overview_config(&s.db).await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;Ok(Json(config))
}

async fn component_inventory(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<connect_hub_domain::ComponentInventory>, ApiError> {
    identity(&s, &headers).await?;
    let task = tokio::spawn(async move {
        let _slot = s.maintenance_slot.try_acquire().map_err(|_| {
            ApiError(StatusCode::TOO_MANY_REQUESTS, "component inventory is busy".into())
        })?;
        let mut inventory=crate::maintenance::inventory().await;

        for (id,label,phase) in [
            ("sudoku","Sudoku Core",{ let phase = s.runtime.sudoku.lock().await.observed_status().await.phase; phase }),
            ("mtproto","MTProto · Telemt",{ let phase = s.runtime.mtproto.lock().await.observed_status().await.phase; phase }),
            ("wg","WireGuard",{ let phase = s.runtime.wg.lock().await.status().phase; phase }),
            ("awg","AmneziaWG",{ let phase = s.runtime.awg.lock().await.status().phase; phase }),
            ("forward","DokodemoDoor",{ let phase = s.runtime.forward.lock().await.status().phase; phase }),
        ] {
            inventory.items.push(connect_hub_domain::ComponentVersion{id:id.into(),group:"network".into(),label:label.into(),
                installed:(id=="forward").then(||env!("CARGO_PKG_VERSION").into()),candidate:None,
                state:if id=="forward"{"bundled"}else if phase==connect_hub_domain::RuntimePhase::NotConfigured{"not_configured"}else{"configured"}.into()});
        }
        let caddy=inventory.items.iter().find(|r|r.id=="caddy-managed").and_then(|r|r.installed.clone());
        inventory.items.push(connect_hub_domain::ComponentVersion{id:"acme".into(),group:"security".into(),label:"ACME · Caddy".into(),installed:caddy.clone(),candidate:None,state:if caddy.is_some(){"bundled"}else{"not_configured"}.into()});
        Ok::<_,ApiError>(Json(inventory))
    });
    task.await.map_err(|_| ApiError::internal())?
}

async fn os_upgrade_plan(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<connect_hub_domain::AptUpgradePlan>, ApiError> {
    identity(&s, &headers).await?;
    let task=tokio::spawn(async move {
        let _slot=s.maintenance_slot.try_acquire().map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS,"maintenance check is busy".into()))?;
        Ok::<_,ApiError>(Json(crate::apt_plan::plan().await))
    });
    task.await.map_err(|_|ApiError::internal())?
}

async fn update_center_state(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<connect_hub_domain::UpdateCenterState>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::update_center::state()))
}
async fn update_center_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(change):Json<connect_hub_domain::UpdateRequest>)->Result<impl IntoResponse,ApiError>{
    authorize_write(&s,&headers).await?;
    let _slot=s.maintenance_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"maintenance check is busy".into()))?;
    crate::update_center::request(change).await.map_err(|e|ApiError(StatusCode::CONFLICT,e.to_string()))?;
    crate::security::panel_event(6,"Запрос центра обновлений принят");
    Ok((StatusCode::ACCEPTED,Json(())))
}

async fn panel_settings_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<connect_hub_domain::PanelSettingsStatus>,ApiError>{
    identity(&s,&headers).await?;
    data::ping(&s.db).await?;
    Ok(Json(connect_hub_domain::PanelSettingsStatus {
        product:"Connect Hub Rust Edition".into(),version:env!("CARGO_PKG_VERSION").into(),
        origin:s.origin.clone(),storage_backend:if s.db.is_postgres(){"PostgreSQL"}else{"SQLite"}.into(),
        secure_session:s.secure_cookie,subscription_urls:s.subscription_urls,
    }))
}
async fn managed_backups(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<connect_hub_domain::ManagedBackupStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::panel_settings::backups(&s.db)))
}
async fn managed_backup_create(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(()):Json<()>)->Result<Json<connect_hub_domain::ManagedBackupStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let slot=s.maintenance_slot.clone().try_acquire_owned().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"maintenance check is busy".into()))?;
    if crate::update_center::state().operation.is_some_and(|job|job.state=="running"&&job.action!="check"){
        return Err(ApiError(StatusCode::CONFLICT,"package maintenance is active".into()));
    }
    // The verified snapshot workflow uses fresh SQLite connections and a
    // local non-Send validation future. Run it on a dedicated blocking
    // worker's own runtime; retain the permit even if the HTTP caller leaves.
    let task=tokio::task::spawn_blocking(move||{
        let _slot=slot;
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_|ApiError::internal())?;
        runtime.block_on(crate::panel_settings::create_backup(&s.db)).map(Json).map_err(|_|ApiError(StatusCode::CONFLICT,
            "managed private backup could not be created; check configuration and capacity".into()))
    });
    task.await.map_err(|_|ApiError::internal())?
}

async fn server_security_status(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<connect_hub_domain::ServerSecurityStatus>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(crate::security::status()))
}

async fn server_security_guard(State(s): State<Arc<AppState>>, headers: HeaderMap,
    Json(change):Json<connect_hub_domain::SshGuardChange>) -> Result<Json<connect_hub_domain::SshGuardStatus>, ApiError> {
    authorize_write(&s, &headers).await?;
    #[cfg(target_os="linux")]
    {
        let task=tokio::spawn(async move{
            let _slot=s.maintenance_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"maintenance check is busy".into()))?;
            crate::security::request_guard(change).await.map(Json).map_err(|e|ApiError(StatusCode::CONFLICT,e.to_string()))
        });
        task.await.map_err(|_|ApiError::internal())?
    }
    #[cfg(not(target_os="linux"))]
    {let _=change;Err(ApiError(StatusCode::CONFLICT,"SSH guard is not available on this host".into()))}
}

async fn https_certificate_status(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<connect_hub_domain::HttpsCertificateStatus>, ApiError> {
    identity(&s, &headers).await?;
    let task=tokio::spawn(async move {
        let _slot=s.maintenance_slot.try_acquire().map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS,"maintenance check is busy".into()))?;
        Ok::<_,ApiError>(Json(crate::https_status::status(&s.origin).await))
    });
    task.await.map_err(|_|ApiError::internal())?
}

async fn connections(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<Connection>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(data::list_connections(&s.db).await?))
}
async fn connection_get(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Connection>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(data::get_connection(&s.db, &id).await?))
}
// Called only under the exclusive configuration lease. No active or
// unavailable target worker can be edited. A different enabled listener port
// remains a conservative conflict because several adapters use wildcard binds.
async fn guard_connection_write(s:&AppState,old:Option<&Connection>,new:Option<&ConnectionDraft>)->Result<(),ApiError>{
    if !s.runtime.running().await{return Ok(());}
    let mut protocols=Vec::new();
    if let Some(old)=old{protocols.push(old.config.protocol);}
    if let Some(new)=new{if !protocols.contains(&new.protocol){protocols.push(new.protocol);}}
    for protocol in protocols{
        if !s.runtime.stopped_dedicated(protocol).await{
            return Err(ApiError(StatusCode::CONFLICT,"stop managed engines before modifying connections or clients".into()));
        }
    }
    if let Some(new)=new.filter(|n|n.enabled){
        if data::list_connections(&s.db).await?.iter().any(|r|r.config.enabled&&r.config.port==new.port&&old.is_none_or(|o|o.id!=r.id)){
            return Err(ApiError(StatusCode::CONFLICT,"listener port conflicts with another enabled connection".into()));
        }
    }
    Ok(())
}

async fn connection_create(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(input): Json<ConnectionDraft>,
) -> Result<(StatusCode, Json<Connection>), ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    guard_connection_write(&s,None,Some(&input)).await?;
    Ok((
        StatusCode::CREATED,
        Json(data::create_connection(&s.db, input).await?),
    ))
}
async fn connection_update(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ConnectionDraft>,
) -> Result<Json<Connection>, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let old=data::get_connection(&s.db,&id).await?;
    guard_connection_write(&s,Some(&old),Some(&input)).await?;
    Ok(Json(data::update_connection(&s.db, &id, input).await?))
}
/// Replace an existing enabled listener within its own dedicated controller.
/// Preflight validation and port checks occur without stopping the old
/// generation. A committed replacement is never silently reverted to old
/// security/transport settings. Stop or retry explicitly on failed restart.
async fn connection_apply(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,
    Json(mut draft):Json<ConnectionDraft>)->Result<Json<connect_hub_domain::ConnectionApplyResult>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{
        use connect_hub_domain::{ConnectionApplyResult,RuntimePhase};
        let _lease=s.configuration.write().await;
        let old=data::get_connection(&s.db,&id).await?;
        draft.validate().map_err(data::StoreError::Validation)?;
        draft.name=draft.name.trim().into();
        if draft.protocol!=old.config.protocol||!draft.enabled||!old.config.enabled{
            return Err(ApiError(StatusCode::BAD_REQUEST,"explicit apply requires an existing enabled connection and unchanged protocol".into()));
        }
        let candidate=Connection{id:id.clone(),config:draft,created_at:old.created_at,updated_at:crate::now()};
        #[cfg(target_os="linux")]
        if let Some(worker)=s.runtime.isolated_primary(old.config.protocol).await {
            let conflict=|e:String|ApiError(StatusCode::CONFLICT,e);
            worker.reconcile(&s.db).await.map_err(conflict)?;
            let before=worker.status().await.map_err(conflict)?;
            if before.phase==RuntimePhase::Running {
                let (mut prospective,policy)=data::runtime_snapshot_with_policy(&s.db,worker.is_xray()).await?;
                let row=&mut prospective.iter_mut().find(|(row,_)|row.id==id).ok_or(data::StoreError::NotFound)?.0;
                if *row!=old{return Err(data::StoreError::Conflict.into());}
                *row=candidate.clone();
                let expected=worker.snapshot_identity(&prospective,policy.as_ref()).map_err(conflict)?;
                worker.preflight_snapshot(&prospective,policy).await.map_err(conflict)?;
                let stopped=worker.action(&s.db,RuntimeAction::Stop).await.map_err(conflict)?;
                if stopped.phase!=RuntimePhase::Stopped||stopped.active_connections!=0 {
                    return Err(ApiError(StatusCode::CONFLICT,"old connection generation not confirmed stopped; replacement not committed".into()));
                }
                data::save_connection_candidate(&s.db,&candidate,&old).await?;
                let unknown=||RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("replacement committed; restart or reconciliation unconfirmed".into())};
                let mut observed=match worker.start_expected(&s.db,expected).await {
                    Ok(status)=>status,
                    Err(_)=>worker.status().await.unwrap_or_else(|_|unknown()),
                };
                if observed.phase==RuntimePhase::Running {
                    observed=if worker.reconcile(&s.db).await.is_ok(){worker.status().await.unwrap_or_else(|_|unknown())}else{unknown()};
                }
                return Ok(ConnectionApplyResult{connection_id:id,restart_needed:observed.phase!=RuntimePhase::Running,runtime:Some(observed)});
            }
            if before.phase!=RuntimePhase::Stopped{return Err(ApiError(StatusCode::CONFLICT,"stop or recover target controller before applying connection".into()));}
        }
        guard_connection_write(&s,Some(&old),Some(&candidate.config)).await?;
        data::save_connection_candidate(&s.db,&candidate,&old).await?;
        Ok::<_,ApiError>(ConnectionApplyResult{connection_id:id,restart_needed:false,runtime:None})
    });
    Ok(Json(task.await.map_err(|_|ApiError::internal())??))
}

async fn connection_delete(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let old=data::get_connection(&s.db,&id).await?;
    guard_connection_write(&s,Some(&old),None).await?;
    data::delete_connection(&s.db, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn clients(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<Client>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(data::list_clients(&s.db, &id).await?))
}
async fn client_get(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, client)): Path<(String, String)>,
) -> Result<Json<Client>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(data::get_client(&s.db, &id, &client).await?))
}
async fn client_create(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ClientDraft>,
) -> Result<(StatusCode, Json<Client>), ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let old=data::get_connection(&s.db,&id).await?;
    guard_connection_write(&s,Some(&old),None).await?;
    Ok((
        StatusCode::CREATED,
        Json(data::create_client(&s.db, &id, input).await?),
    ))
}
async fn client_update(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, client)): Path<(String, String)>,
    Json(input): Json<ClientDraft>,
) -> Result<Json<Client>, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let old=data::get_connection(&s.db,&id).await?;
    guard_connection_write(&s,Some(&old),None).await?;
    Ok(Json(data::update_client(&s.db, &id, &client, input).await?))
}
/// Apply an explicitly confirmed enabled key candidate without affecting
/// unrelated cores. Old credentials are never restored after a replacement
/// has committed. An additive failure may disable just the newly added key
/// and recover an exactly matching old desired generation.
async fn client_apply(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(connection):Path<String>,
    Json(input):Json<connect_hub_domain::ClientApplyRequest>)->Result<Json<connect_hub_domain::ClientApplyResult>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{
        use connect_hub_domain::{ClientApplyResult,RuntimePhase};
        let _lease=s.configuration.write().await;
        let record=data::get_connection(&s.db,&connection).await?;
        let previous=match input.client_id.as_deref(){
            Some(id)=>Some(data::get_client(&s.db,&connection,id).await?),
            None=>None,
        };
        let mut draft=input.draft;
        draft.validate().map_err(data::StoreError::Validation)?;
        draft.name=draft.name.trim().into();
        if !draft.enabled {
            return Err(ApiError(StatusCode::BAD_REQUEST,"use explicit key revocation to disable a key, or ordinary stopped-scope editing".into()));
        }
        let now=crate::now();
        let candidate=Client{id:previous.as_ref().map(|c|c.id.clone()).unwrap_or_else(||uuid::Uuid::new_v4().to_string()),
            connection_id:connection.clone(),config:draft,created_at:previous.as_ref().map(|c|c.created_at).unwrap_or(now),updated_at:now};
        #[cfg(target_os="linux")]
        if let Some(worker)=s.runtime.isolated_primary(record.config.protocol).await {
            let conflict=|e:String|ApiError(StatusCode::CONFLICT,e);
            worker.reconcile(&s.db).await.map_err(conflict)?;
            let before=worker.status().await.map_err(conflict)?;
            if before.phase==RuntimePhase::Running {
                let (mut prospective,policy)=data::runtime_snapshot_with_policy(&s.db,worker.is_xray()).await?;
                let before_identity=worker.snapshot_identity(&prospective,policy.as_ref()).map_err(conflict)?;
                let clients=&mut prospective.iter_mut().find(|(r,_)|r.id==connection).ok_or(data::StoreError::NotFound)?.1;
                if let Some(old)=&previous {
                    let current=clients.iter_mut().find(|c|c.id==old.id).ok_or(data::StoreError::NotFound)?;
                    if current!=old{return Err(data::StoreError::Conflict.into());}
                    *current=candidate.clone();
                } else {clients.push(candidate.clone());}
                let expected=worker.snapshot_identity(&prospective,policy.as_ref()).map_err(conflict)?;
                worker.preflight_snapshot(&prospective,policy).await.map_err(conflict)?;
                let stopped=worker.action(&s.db,RuntimeAction::Stop).await.map_err(conflict)?;
                if stopped.phase!=RuntimePhase::Stopped||stopped.active_connections!=0 {
                    return Err(ApiError(StatusCode::CONFLICT,"prior generation not confirmed stopped; candidate not committed".into()));
                }
                data::save_client_candidate(&s.db,&candidate,previous.as_ref()).await?;
                let mut rolled_back=false;
                let mut saved_enabled=true;
                let mut observed=RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("candidate committed; desired state or worker status could not be verified".into())};
                if worker.desired_identity(&s.db).await.ok()==Some(expected) {
                    if let Ok(status)=worker.start_expected(&s.db,expected).await {
                        observed=status;
                    } else if let Ok(status)=worker.status().await {
                        observed=status;
                        if observed.phase==RuntimePhase::Running {
                            // A lost response is not a failed apply if the
                            // worker proves the current committed generation.
                            if worker.reconcile(&s.db).await.is_err() {
                                observed=RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("candidate result unknown".into())};
                            } else {
                                observed=worker.status().await.unwrap_or(RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("candidate result unknown".into())});
                            }
                        } else if previous.is_none() {
                            // Only additive rollback is automatic. Disable
                            // the new record, keep its audit identity, and
                            // recover only the exact old desired set.
                            let mut disabled=candidate.clone();
                            disabled.config.enabled=false;
                            disabled.updated_at=crate::now();
                            if worker.action(&s.db,RuntimeAction::Stop).await.is_ok_and(|s|s.phase==RuntimePhase::Stopped&&s.active_connections==0)
                                && data::save_client_candidate(&s.db,&disabled,Some(&candidate)).await.is_ok() {
                                rolled_back=true;saved_enabled=false;
                                if worker.desired_identity(&s.db).await.ok()==Some(before_identity) {
                                    observed=worker.start_expected(&s.db,before_identity).await.unwrap_or_else(|_|RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("new key disabled; previous generation recovery unconfirmed".into())});
                                } else {observed=RuntimeStatus{phase:RuntimePhase::Stopped,active_connections:0,started_at:None,message:Some("new key disabled; desired configuration changed".into())};}
                            }
                        }
                    }
                }
                return Ok(ClientApplyResult{client_id:candidate.id,saved_enabled,rolled_back,
                    restart_needed:observed.phase!=RuntimePhase::Running,runtime:Some(observed)});
            }
            if before.phase!=RuntimePhase::Stopped {
                return Err(ApiError(StatusCode::CONFLICT,"stop or recover the dedicated worker before applying a key".into()));
            }
        }
        guard_connection_write(&s,Some(&record),None).await?;
        data::save_client_candidate(&s.db,&candidate,previous.as_ref()).await?;
        Ok::<_,ApiError>(ClientApplyResult{client_id:candidate.id,saved_enabled:true,rolled_back:false,restart_needed:false,runtime:None})
    });
    Ok(Json(task.await.map_err(|_|ApiError::internal())??))
}

/// Explicit revocation is irreversible with respect to the enabled bit:
/// invalidate the old committed generation before saving the disabled key.
/// If the replacement fails, keep the desired revocation and stop safely,
/// rather than restoring an old credential just to make the core look green.
async fn client_revoke(State(s):State<Arc<AppState>>,headers:HeaderMap,
    Path((connection,id)):Path<(String,String)>)->Result<Json<connect_hub_domain::ClientRevocation>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{
        use connect_hub_domain::{ClientRevocation,RuntimePhase};
        let _lease=s.configuration.write().await;
        let record=data::get_connection(&s.db,&connection).await?;
        let current=data::get_client(&s.db,&connection,&id).await?;
        #[cfg(target_os="linux")]
        if let Some(worker)=s.runtime.isolated_primary(record.config.protocol).await {
            let before=worker.status().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
            let was_running=before.phase==RuntimePhase::Running;
            if !current.config.enabled {
                // A repeated request must not claim success if an offline
                // edit disabled the row but the old generation still serves
                // it. Reconcile under the same lease without restarting an
                // already-correct active generation.
                worker.reconcile(&s.db).await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
                let observed=worker.status().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
                return Ok(ClientRevocation{client_id:id,restarted:false,
                    restart_needed:was_running&&observed.phase!=RuntimePhase::Running,runtime:Some(observed)});
            }
            // Do not block revocation just because no remaining candidate is
            // viable. Only try to restart a core if its replacement validates.
            let mut expected=None;
            if was_running {
                let (mut prospective,policy)=data::runtime_snapshot_with_policy(&s.db,worker.is_xray()).await?;
                let row=prospective.iter_mut().find(|(row,_)|row.id==connection).ok_or(data::StoreError::NotFound)?;
                let client=row.1.iter_mut().find(|client|client.id==id).ok_or(data::StoreError::NotFound)?;
                client.config.enabled=false;
                let identity=worker.snapshot_identity(&prospective,policy.as_ref()).ok();
                if worker.validate_snapshot(&prospective,policy).await.is_ok(){expected=identity;}
            }
            // Stop even a failed/recovering controller: only a successful
            // explicit stop proves the private journal was invalidated.
            let stopped=worker.action(&s.db,RuntimeAction::Stop).await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
            if stopped.phase!=RuntimePhase::Stopped||stopped.active_connections!=0 {
                return Err(ApiError(StatusCode::CONFLICT,"old generation is not confirmed stopped; revocation not committed".into()));
            }
            data::revoke_client(&s.db,&connection,&id).await?;
            // Read/validate the newly committed authoritative snapshot again;
            // never reuse the prevalidation copy or the pre-revocation intent.
            let result=if let Some(expected)=expected {worker.start_expected(&s.db,expected).await.ok()} else {None};
            let restarted=result.as_ref().is_some_and(|r|r.phase==RuntimePhase::Running);
            let observed=if let Some(result)=result {result} else {
                worker.status().await.unwrap_or(RuntimeStatus{phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some("worker status unavailable after committed revocation".into())})
            };
            return Ok(ClientRevocation{client_id:id,restarted,runtime:Some(observed),restart_needed:was_running&&!restarted});
        }
        guard_connection_write(&s,Some(&record),None).await?;
        if current.config.enabled {data::revoke_client(&s.db,&connection,&id).await?;}
        Ok::<_,ApiError>(ClientRevocation{client_id:id,restarted:false,runtime:None,restart_needed:false})
    });
    Ok(Json(task.await.map_err(|_|ApiError::internal())??))
}

async fn client_delete(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, client)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let old=data::get_connection(&s.db,&id).await?;
    guard_connection_write(&s,Some(&old),None).await?;
    data::delete_client(&s.db, &id, &client).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn network_nodes(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<NetworkNode>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(crate::nodes::list(&s.db).await?))
}

async fn network_node_create(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(draft): Json<NodeDraft>,
) -> Result<(StatusCode, Json<NetworkNode>), ApiError> {
    authorize_write(&s, &headers).await?;
    Ok((StatusCode::CREATED, Json(crate::nodes::create(&s.db, draft).await?)))
}

async fn network_node_update(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(draft): Json<NodeDraft>,
) -> Result<Json<NetworkNode>, ApiError> {
    authorize_write(&s, &headers).await?;
    Ok(Json(crate::nodes::update(&s.db, &id, draft).await?))
}

async fn network_node_delete(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&s, &headers).await?;
    crate::nodes::delete(&s.db, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn network_node_overview(State(s):State<Arc<AppState>>,headers:HeaderMap)
    ->Result<Json<Vec<connect_hub_domain::NodeOverview>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::node_heartbeat::overview(&s.db,&s.origin,crate::now()).await?))
}
async fn network_node_health(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>)
    ->Result<Json<connect_hub_domain::NodeHealth>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::node_heartbeat::status(&s.db,&id,&s.origin,crate::now()).await?))
}
async fn network_node_pair(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,
    Json(input):Json<connect_hub_domain::NodePairRequest>)->Result<Json<connect_hub_domain::NodePairGrant>,ApiError>{
    authorize_write(&s,&headers).await?;
    if !s.secure_cookie{return Err(ApiError(StatusCode::CONFLICT,"node pairing requires HTTPS".into()));}
    if !(crate::node_heartbeat::MIN_LIFETIME..=crate::node_heartbeat::MAX_LIFETIME).contains(&input.lifetime_seconds){
        return Err(ApiError(StatusCode::BAD_REQUEST,"pairing lifetime outside supported range".into()));
    }
    Ok(Json(crate::node_heartbeat::issue(&s.db,&id,&s.origin,crate::now(),input.lifetime_seconds).await?))
}
async fn network_node_unpair(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>)->Result<StatusCode,ApiError>{
    authorize_write(&s,&headers).await?;
    crate::node_heartbeat::revoke(&s.db,&id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn network_node_heartbeat(State(s):State<Arc<AppState>>,headers:HeaderMap,uri:axum::http::Uri,
    Path(id):Path<String>,Json(sample):Json<connect_hub_domain::NodeHeartbeat>)->Result<StatusCode,ApiError>{
    if !s.secure_cookie || uri.query().is_some() || headers.contains_key(header::COOKIE) || headers.contains_key(header::ORIGIN) ||
        !uuid::Uuid::parse_str(&id).is_ok_and(|v|v.to_string()==id){return Err(ApiError::unauthorized());}
    let authorization=headers.get_all(header::AUTHORIZATION);
    let mut values=authorization.iter();
    let value=values.next().and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).ok_or_else(ApiError::unauthorized)?;
    if values.next().is_some(){return Err(ApiError::unauthorized());}
    let hash=crate::node_heartbeat::fingerprint(value).ok_or_else(ApiError::unauthorized)?;
    if !crate::node_heartbeat::validate(&sample){return Err(ApiError(StatusCode::BAD_REQUEST,"invalid node metrics".into()));}
    let _slot=s.node_heartbeat_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"node service busy".into()))?;
    {
        let mut attempts=s.node_heartbeat_attempts.lock().await;
        let now=Instant::now();
        while attempts.front().is_some_and(|t|now.duration_since(*t)>=Duration::from_secs(60)){attempts.pop_front();}
        if attempts.len()>=600{return Err(ApiError(StatusCode::TOO_MANY_REQUESTS,"node service busy".into()));}
        attempts.push_back(now);
    }
    if !crate::node_heartbeat::accept(&s.db,&id,&hash,&s.origin,crate::now(),&sample).await?{
        return Err(ApiError::unauthorized());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn network_node_control_state(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>)->Result<Json<connect_hub_domain::NodeControlState>,ApiError>{
    identity(&s,&headers).await?;Ok(Json(crate::node_control::state(&s.db,&id,&s.origin,crate::now()).await?))
}
async fn network_node_control_issue(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,Json(req):Json<connect_hub_domain::NodeControlRequest>)->Result<Json<connect_hub_domain::NodeControlGrant>,ApiError>{
    authorize_write(&s,&headers).await?;
    if !s.secure_cookie{return Err(ApiError(StatusCode::CONFLICT,"node control requires HTTPS".into()));}
    if !(60..=2592000).contains(&req.lifetime_seconds){return Err(ApiError(StatusCode::BAD_REQUEST,"invalid control lifetime".into()));}
    Ok(Json(crate::node_control::issue(&s.db,&id,&s.origin,crate::now(),&req).await?))
}
async fn network_node_control_revoke(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>)->Result<StatusCode,ApiError>{
    authorize_write(&s,&headers).await?;crate::node_control::revoke(&s.db,&id).await?;Ok(StatusCode::NO_CONTENT)
}
async fn network_node_control_queue(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,Json(action):Json<connect_hub_domain::NodeControlAction>)->Result<Json<connect_hub_domain::NodeControlState>,ApiError>{
    authorize_write(&s,&headers).await?;
    if !s.secure_cookie{return Err(ApiError(StatusCode::CONFLICT,"node control requires HTTPS".into()));}
    let state=crate::node_control::queue(&s.db,&id,&s.origin,crate::now(),action).await.map_err(|e|match e{
        crate::data::StoreError::Conflict=>ApiError(StatusCode::CONFLICT,"node-control grant inactive, insufficient scope or a job is still pending".into()),
        other=>other.into()
    })?;
    Ok(Json(state))
}
async fn network_node_control_poll(State(s):State<Arc<AppState>>,headers:HeaderMap,uri:axum::http::Uri,Path(id):Path<String>,Json(input):Json<connect_hub_domain::NodeControlPoll>)->Result<Json<Option<connect_hub_domain::NodeControlJob>>,ApiError>{
    if !s.secure_cookie||uri.query().is_some()||headers.contains_key(header::COOKIE)||headers.contains_key(header::ORIGIN)||
        !uuid::Uuid::parse_str(&id).is_ok_and(|v|v.to_string()==id){return Err(ApiError::unauthorized());}
    let authorization=headers.get_all(header::AUTHORIZATION);let mut values=authorization.iter();
    let value=values.next().and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).ok_or_else(ApiError::unauthorized)?;
    if values.next().is_some(){return Err(ApiError::unauthorized());}
    let hash=crate::node_heartbeat::fingerprint(value).ok_or_else(ApiError::unauthorized)?;
    let _slot=s.node_heartbeat_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"node service busy".into()))?;
    {
        let mut attempts=s.node_heartbeat_attempts.lock().await;let now=Instant::now();
        while attempts.front().is_some_and(|t|now.duration_since(*t)>=Duration::from_secs(60)){attempts.pop_front();}
        if attempts.len()>=600{return Err(ApiError(StatusCode::TOO_MANY_REQUESTS,"node service busy".into()));}
        attempts.push_back(now);
    }
    let job=crate::node_control::poll(&s.db,&id,&hash,&s.origin,crate::now(),&input).await?.ok_or_else(ApiError::unauthorized)?;
    Ok(Json(job))
}
pub fn start_node_control_agent(state:&Arc<AppState>,agent:crate::node_control::Agent,managed:bool){
    let weak=Arc::downgrade(state);
    tokio::spawn(async move{
        use connect_hub_domain::{NodeControlAck,NodeControlOutcome,NodeControlResult};
        let mut ack=None;let mut warned=false;let mut inventory_at:Option<Instant>=None;
        loop{
            let Some(state)=weak.upgrade() else{break;};
            #[cfg(target_os="linux")]
            if managed&&crate::managed_network::maintenance(){drop(state);tokio::time::sleep(Duration::from_secs(5)).await;continue;}
            let due=inventory_at.is_none_or(|t|t.elapsed()>=Duration::from_secs(60));
            let (inventory,captured)=if due{
                match agent.inventory(&state.db).await{Ok(v)=>(v,true),Err(_)=>(None,false)}
            }else{(None,false)};
            match agent.poll(ack.clone(),inventory).await{
                Ok(crate::node_control::AgentPoll::Ready(job))=>{
                    warned=false;ack=None;if captured{inventory_at=Some(Instant::now());}
                    if let Some(job)=job{
                        let result=if agent.permitted(&job,crate::now()){
                            execute_node_job(&state,&job,managed).await
                        }else{NodeControlResult{outcome:NodeControlOutcome::Denied,phase:None,active:None}};
                        ack=Some(NodeControlAck{id:job.id,result});
                    }
                },
                Ok(crate::node_control::AgentPoll::Revoked)=>{tracing::warn!("node-control capability rejected; local agent stopped");break;},
                Err(_)=>{if !warned{tracing::warn!("node-control coordinator unavailable");warned=true;}}
            }
            drop(state);
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
}
async fn execute_node_job(state:&Arc<AppState>,job:&connect_hub_domain::NodeControlJob,managed:bool)->connect_hub_domain::NodeControlResult{
    use connect_hub_domain::{NodeControlAction as A,NodeControlEngine as E,NodeControlOutcome as O,NodeControlResult as R};
    let failed=||R{outcome:O::Failed,phase:None,active:None};
    let action=match job.action{A::Status=>None,A::Start=>Some(RuntimeAction::Start),A::Stop=>Some(RuntimeAction::Stop),A::Restart=>Some(RuntimeAction::Restart)};
    let _lease=state.configuration.read().await;
    let denied=||{
        #[cfg(target_os="linux")]
        if managed&&crate::managed_network::maintenance(){return true;}
        job.expires_at<=crate::now()
    };
    if denied(){return R{outcome:O::Denied,phase:None,active:None};}
    match job.engine{
        E::PrivateTunnel=>{
            let mut engine=state.runtime.tunnel.lock().await;
            if denied(){return R{outcome:O::Denied,phase:None,active:None};}
            let value=match action{None=>engine.status(),Some(action)=>match engine.action(action).await{Ok(v)=>v,Err(_)=>return failed()}};
            R{outcome:O::Ok,phase:Some(value.phase),active:Some(value.active_sessions)}
        },
        E::Sudoku=>{
            let mut engine=state.runtime.sudoku.lock().await;
            if denied(){return R{outcome:O::Denied,phase:None,active:None};}
            let value=match action{None=>engine.observed_status().await,Some(action)=>match engine.action(&state.db,action).await{Ok(v)=>v,Err(_)=>return failed()}};
            R{outcome:O::Ok,phase:Some(value.phase),active:Some(value.active_connections)}
        },
        E::Mtproto=>{
            let mut engine=state.runtime.mtproto.lock().await;
            if denied(){return R{outcome:O::Denied,phase:None,active:None};}
            let value=match action{None=>engine.observed_status().await,Some(action)=>match engine.action(&state.db,action).await{Ok(v)=>v,Err(_)=>return failed()}};
            R{outcome:O::Ok,phase:Some(value.phase),active:Some(value.active_connections)}
        },
        E::Xray=>{
            let mut engine=state.runtime.xray.lock().await;
            if denied(){return R{outcome:O::Denied,phase:None,active:None};}
            let value=match action{None=>engine.observed_status().await,Some(action)=>match engine.action(&state.db,action).await{Ok(v)=>v,Err(_)=>return failed()}};
            let watch=matches!(action,Some(RuntimeAction::Start|RuntimeAction::Restart)).then(||engine.expiry_watch()).flatten();
            drop(engine);if let Some(watch)=watch{arm_xray_expiry(state,watch);}
            R{outcome:O::Ok,phase:Some(value.phase),active:Some(value.active_connections)}
        }
    }
}

async fn network_ports(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<connect_hub_domain::PortDiagnostics>, ApiError> {
    identity(&s, &headers).await?;
    let task = tokio::spawn(async move {
        // Keep the permit until the blocking work finishes even if the HTTP
        // client disconnects. Avoid unbounded detached procfs readers.
        let _slot = s.host_metrics_slots.try_acquire().map_err(|_| {
            ApiError(StatusCode::TOO_MANY_REQUESTS, "host diagnostics busy".into())
        })?;
        let records = data::list_connections(&s.db).await?;
        let mut report=tokio::task::spawn_blocking(move || crate::ports::diagnose(&records))
            .await.map_err(|_| ApiError::internal())?;
        #[cfg(target_os="linux")]
        {
            let xray=s.runtime.xray.lock().await.remote_worker();
            let sudoku=s.runtime.sudoku.lock().await.remote_worker();
            let mtproto=s.runtime.mtproto.lock().await.remote_worker();
            async fn observation(worker:Option<crate::primary_worker::WorkerClient>)->Option<connect_hub_domain::WorkerPortObservation>{
                match worker { Some(worker)=>Some(worker.ports().await), None=>None }
            }
            let (x,s,m)=tokio::join!(observation(xray),observation(sudoku),observation(mtproto));
            report.dedicated_workers.extend([x,s,m].into_iter().flatten());
        }
        Ok::<_, ApiError>(report)
    });
    Ok(Json(task.await.map_err(|_| ApiError::internal())??))
}

async fn local_network(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LocalNetworkSnapshot>, ApiError> {
    identity(&s, &headers).await?;
    let (ipv4_defaults, ipv6_defaults, configured_resolvers) = tokio::task::spawn_blocking(|| {
        let (ipv4, ipv6) = crate::network::default_routes();
        (ipv4, ipv6, crate::network::configured_resolvers())
    })
    .await
    .map_err(|_| ApiError::internal())?;

    let engines = [
        (NetworkEngine::Xray, { let status = s.runtime.xray.lock().await.observed_status().await; status }),
        (NetworkEngine::Sudoku, { let status = s.runtime.sudoku.lock().await.observed_status().await; status }),
        (NetworkEngine::Mtproto, { let status = s.runtime.mtproto.lock().await.observed_status().await; status }),
        (NetworkEngine::Tuic, { let status = s.runtime.tuic.lock().await.status().await; status }),
        (NetworkEngine::AmneziaWg, { let status = s.runtime.awg.lock().await.status(); status }),
        (NetworkEngine::Hysteria2, { let status = s.runtime.hy2.lock().await.status().await; status }),
        (NetworkEngine::WireGuard, { let status = s.runtime.wg.lock().await.status(); status }),
        (NetworkEngine::Forward, { let status = s.runtime.forward.lock().await.status(); status }),
    ]
    .into_iter()
    .map(|(engine, status)| NetworkEngineState {
        engine,
        phase: status.phase,
        active_connections: status.active_connections,
    })
    .collect();
    Ok(Json(LocalNetworkSnapshot {
        captured_at: crate::now(),
        ipv4_defaults,
        ipv6_defaults,
        configured_resolvers,
        engines,
    }))
}

async fn published_state(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    kind: PublishedKind,
    grpc: bool,
) -> Result<Json<connect_hub_domain::PublishedVlessState>, ApiError> {
    use connect_hub_domain::PublishedVlessState;
    identity(&s, &headers).await?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    if !engine.publication().is_some_and(|p| p.supports(kind) && (!grpc || p.supports_vless_grpc())) {
        let phase = engine.observed_status().await.phase;
        return Ok(Json(PublishedVlessState { available: false, phase, entry: None }));
    }
    let records = crate::xray::stored_records(&s.db).await?;
    let now = engine.publication_now();
    let phase = engine.observed_status().await.phase;
    let entry = engine.publication().and_then(|p| p.first_client(kind, &records, now));
    Ok(Json(PublishedVlessState { available: true, phase, entry }))
}

async fn seed_published(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    kind: PublishedKind,
    grpc: bool,
) -> Result<(StatusCode, Json<connect_hub_domain::PublishedVlessEntry>), ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.write().await;
    let running=s.runtime.running().await;
    let mut engine=s.runtime.xray.lock().await;
    if !engine.publication().is_some_and(|p| p.supports(kind) && (!grpc || p.supports_vless_grpc())) || running {
        return Err(ApiError(StatusCode::CONFLICT, "published WebSocket is unavailable or an engine is already running".into()));
    }
    let records = crate::xray::stored_records(&s.db).await?;
    let now = engine.publication_now();
    let publication = engine.publication()
        .ok_or_else(|| ApiError(StatusCode::CONFLICT, "published WebSocket is not enabled".into()))?;
    let (worker_hy2,worker_tuic)=publication.worker_records(&records)
        .map_err(|err|ApiError(StatusCode::CONFLICT,err.to_string()))?;
    let xray_records=publication.xray_snapshot(&records)
        .map_err(|err|ApiError(StatusCode::CONFLICT,err.to_string()))?;
    if xray_records.iter().any(|(record, _)| record.config.enabled) {
        publication.plan(&xray_records, now)
            .map_err(|err| ApiError(StatusCode::CONFLICT, err.to_string()))?;
    }
    let entry = data::seed_published_connection(&s.db, kind, grpc, worker_hy2,worker_tuic).await?;
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn published_profile(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((connection, client)): Path<(String, String)>,
    kind: PublishedKind,
) -> Result<Json<connect_hub_domain::PublishedVlessProfile>, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let records = crate::xray::stored_records(&s.db).await?;
    let now = engine.publication_now();
    let publication = engine.publication().filter(|p| p.supports(kind))
        .ok_or_else(|| ApiError(StatusCode::CONFLICT, "published WebSocket is not enabled".into()))?;
    let profile = publication.profile_for(kind, &records, &connection, &client, now)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(profile))
}

async fn xray_geodata(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<connect_hub_domain::GeoDataAsset>>,ApiError>{
    identity(&s,&headers).await?;
    let binary=s.runtime.xray.lock().await.binary_path();
    let assets=tokio::task::spawn_blocking(move||crate::geodata::inventory(binary.as_deref())).await.map_err(|_|ApiError::internal())?;
    Ok(Json(assets))
}
async fn xray_private_peer(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Option<std::net::SocketAddr>>,ApiError>{
    identity(&s,&headers).await?;Ok(Json(s.runtime.xray.lock().await.private_peer_address()))
}
async fn xray_network_policy(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<connect_hub_domain::XrayNetworkPolicy>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::network_policy::load(&s.db).await?))
}
async fn save_xray_network_policy(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(policy):Json<connect_hub_domain::XrayNetworkPolicy>)->Result<Json<connect_hub_domain::XrayNetworkPolicy>,ApiError>{
    authorize_write(&s,&headers).await?;
    if !crate::network_policy::validate(&policy){return Err(ApiError(StatusCode::BAD_REQUEST,"invalid Xray routing or DNS policy".into()));}
    // Serialize writes with start/restart/expiry. No live engine can continue
    // using an unacknowledged, different policy after a successful save.
    let _lease=s.configuration.write().await;
    let mut engine=s.runtime.xray.lock().await;
    if engine.running_or_unknown().await{return Err(ApiError(StatusCode::CONFLICT,"stop Xray before saving routing or DNS policy".into()));}
    if policy.rules.iter().any(|r|r.action==connect_hub_domain::XrayRouteAction::Peer)&&engine.private_peer_address().is_none(){
        return Err(ApiError(StatusCode::CONFLICT,"peer routing requires an explicitly approved local tunnel SOCKS service".into()));
    }
    if policy.rules.iter().any(|r|matches!(r.kind,connect_hub_domain::XrayRouteKind::GeoIp|connect_hub_domain::XrayRouteKind::GeoSite)){
        let binary=engine.binary_path().ok_or_else(||ApiError(StatusCode::CONFLICT,"Xray is not configured".into()))?;
        let candidate=policy.clone();
        tokio::task::spawn_blocking(move||crate::geodata::validate_rules(&binary,&candidate)).await.map_err(|_|ApiError::internal())?
            .map_err(|e|ApiError(StatusCode::BAD_REQUEST,e.into()))?;
    }
    crate::network_policy::save(&s.db,&policy).await?;
    Ok(Json(policy))
}
async fn runtime_status(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<RuntimeStatus>, ApiError> {
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.xray.lock().await.observed_status().await))
}
async fn xray_usage(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<Option<connect_hub_domain::XrayUsage>>, ApiError> {
    identity(&s, &headers).await?;
    #[cfg(target_os="linux")]
    {
        let remote=s.runtime.xray.lock().await.remote_worker();
        if let Some(worker)=remote{return Ok(Json(worker.usage().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?));}
    }

    let Some((generation, reader, started_at)) = s.runtime.xray.lock().await.usage_reader() else {
        return Ok(Json(None));
    };
    // Do not hold the runtime/config lock while querying the child.
    let result = reader.read(started_at).await.map_err(|e| ApiError(StatusCode::CONFLICT, e.into()))?;
    if !s.runtime.xray.lock().await.usage_is_current(&generation) {
        return Err(ApiError(StatusCode::CONFLICT, "Xray generation changed".into()));
    }
    Ok(Json(Some(result)))
}
async fn observed_xray_usage(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<Vec<connect_hub_domain::ObservedXrayUsage>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(crate::observed_usage::list(&s.db).await?))
}

fn arm_observed_usage(state: &Arc<AppState>) {
    use std::sync::atomic::Ordering;
    if state.observed_usage_started.swap(true, Ordering::AcqRel) { return; }
    let owner = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut last_system=0;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let Some(s) = owner.upgrade() else { break; };
            let other_running=s.runtime.other_running().await;
            #[cfg(target_os="linux")]
            {
                let remote=s.runtime.xray.lock().await.remote_worker();
                if let Some(worker)=remote{
                    let online=if other_running{None}else{worker.online().await.ok().flatten().map(|ids|ids.len() as u64)};
                    s.host_history.record_online(online).await;
                    if let Ok(Some(sample))=worker.usage().await{let _=crate::observed_usage::record(&s.db,&sample).await;}
                    if crate::now().saturating_sub(last_system)>=15{
                        if let Ok(Some(metrics))=worker.metrics().await{let _=crate::host_metrics::archive_xray(&s.db,&metrics).await;last_system=metrics.sampled_at;}
                    }
                    continue;
                }
            }

            let (reader,xray_running)={let mut xray=s.runtime.xray.lock().await;(xray.usage_reader(),xray.running())};
            let Some((generation, reader, started_at)) = reader else {s.host_history.record_online((!other_running&&!xray_running).then_some(0)).await;continue;};
            if !other_running{let observed=reader.online().await.ok().map(|ids|ids.len() as u64);if s.runtime.xray.lock().await.usage_is_current(&generation){s.host_history.record_online(observed).await;}}else{s.host_history.record_online(None).await;}
            let Ok(sample) = reader.read(started_at).await else { continue; };
            if !s.runtime.xray.lock().await.usage_is_current(&generation) { continue; }
            if crate::now().saturating_sub(last_system)>=15 {
                if let Ok(metrics)=reader.system_metrics().await{if s.runtime.xray.lock().await.usage_is_current(&generation){let _=crate::host_metrics::archive_xray(&s.db,&metrics).await;last_system=metrics.sampled_at;}}
            }
            // Only this task writes the ledger, and each sample is fully committed
            // before the next read. Never compete with process expiry supervision.
            if crate::observed_usage::record(&s.db, &sample).await.is_err() {
                tracing::warn!("could not persist observed Xray counters");
            }
        }
    });
}
/// Keep the HTTPS panel and the in-process runtime alive during a root-managed core update.
#[cfg(target_os="linux")]
pub async fn start_published_update(state:&Arc<AppState>)->anyhow::Result<()>{
    {
        let engine=state.runtime.xray.lock().await;
        if engine.is_dedicated()||engine.binary_path().as_deref()!=Some(std::path::Path::new(crate::published_update::BINARY)){return Ok(())}
    }
    let Ok(panel)=crate::local_worker::account("connect-hub-re") else{return Ok(())};
    if crate::local_worker::euid()!=panel.uid||crate::local_worker::egid()!=panel.gid{return Ok(())}
    let (listener,guard)=crate::published_update::bind().map_err(anyhow::Error::msg)?;
    let owner=Arc::downgrade(state);
    tokio::spawn(async move{
        let _guard=guard;
        loop {
            let Some((stream,request))=crate::published_update::accept(&listener).await else{continue};
            let Some(state)=owner.upgrade() else{break};
            let _lease=state.configuration.write().await;
            let mut engine=state.runtime.xray.lock().await;
            use crate::published_update::Request::*;
            let restart=matches!(request,Restart {});
            let result=match request{
                Status {}=>Ok(engine.status()),
                Validate{candidate}=>if !crate::primary_worker::maintenance(){Err("core maintenance is not locked".into())}
                    else{engine.validate_core_update(&state.db,candidate).await},
                Restart {}=>if !crate::primary_worker::maintenance(){Err("core maintenance is not locked".into())}
                    else{engine.action(&state.db,RuntimeAction::Restart).await},
            };
            let watch=restart.then(||engine.expiry_watch()).flatten();
            drop(engine);
            if let Some(watch)=watch{if result.is_ok(){arm_xray_expiry(&state,watch);}}
            crate::published_update::reply(stream,result).await;
        }
    });
    Ok(())
}

async fn runtime_action(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(action): Json<RuntimeAction>) -> Result<Json<RuntimeStatus>, ApiError> {
    authorize_write(&s,&headers).await?;
    // Own the action in a task: a browser disconnect must not interrupt a stop/start.
    let task=tokio::spawn(async move {
        let _lease=s.configuration.read().await;
        let mut engine=s.runtime.xray.lock().await;
        let arm = matches!(action, RuntimeAction::Start | RuntimeAction::Restart);
        let result = engine.action(&s.db, action).await;
        if result.is_ok(){tracing::info!(?action,"Xray overview runtime operation completed");crate::security::panel_event(6,"Операция управления Xray выполнена");}else{tracing::warn!(?action,"Xray overview runtime operation failed");crate::security::panel_event(4,"Ошибка операции управления Xray");}
        let status=result?;
        let watch = arm.then(|| engine.expiry_watch()).flatten();
        drop(engine);
        if let Some(watch) = watch {
            arm_xray_expiry(&s, watch);
        }
        Ok::<_, String>(status)
    });
    let status=task.await.map_err(|_|ApiError::internal())?
        .map_err(|error|ApiError(StatusCode::CONFLICT,error))?;
    Ok(Json(status))
}

fn arm_xray_expiry(state: &Arc<AppState>, mut watch: crate::runtime::ExpiryWatch) {
    let owner = Arc::downgrade(state);
    tokio::spawn(async move {
        while watch.expired().await {
            let Some(state) = owner.upgrade() else { return };
            let _lease=state.configuration.read().await;
            let next = state.runtime.xray.lock().await.recover_expired(&state.db, &watch).await;
            let Some(next) = next else { return };
            watch = next;
        }
    });
}

async fn sudoku_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.sudoku.lock().await.observed_status().await))
}
async fn sudoku_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.sudoku.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn sudoku_stats(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<SudokuStats>,ApiError>{
    identity(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let mut stats=s.runtime.sudoku.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
    let records=data::runtime_snapshot(&s.db).await?;
    for user in &mut stats.users{
        user.display_name=records.iter().flat_map(|(_,clients)|clients).find(|client|client.id==user.name).map(|client|client.config.name.clone());
    }
    Ok(Json(stats))
}
async fn sudoku_keys(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<SudokuKeys>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(sudoku::generate_keys().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn sudoku_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<SudokuProfileRequest>)->Result<Json<SudokuProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let bin=s.runtime.sudoku.lock().await.binary().map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    let config=sudoku::render_client(&record,&client,&request,crate::now()).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?;
    Ok(Json(sudoku::export_profile(&bin,config).await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}

async fn sudoku_device_key(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,Json(request):Json<SudokuDeviceKeyRequest>)->Result<Json<SudokuDeviceKey>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client_private_key=sudoku::generate_device_key(&record,request.master_private_key).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?;
    Ok(Json(SudokuDeviceKey{client_private_key}))
}

async fn mtproto_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.mtproto.lock().await.observed_status().await))
}
async fn mtproto_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.mtproto.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn mtproto_users(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<MtprotoUserStats>>,ApiError>{
    identity(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let mut rows=s.runtime.mtproto.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?;
    let stored=data::runtime_snapshot(&s.db).await?;
    for row in &mut rows{
        row.display_name=stored.iter().filter(|(r,_)|r.config.protocol==connect_hub_domain::Protocol::Mtproto).flat_map(|(_,users)|users).find(|u|u.id==row.client_id).map(|u|u.config.name.clone());
    }
    Ok(Json(rows))
}
async fn xray_reality_keys(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(crate::xray::generate_reality().map_err(|e|ApiError(StatusCode::CONFLICT,e.to_string()))?))
}
async fn xray_uuid(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(serde_json::json!({"id":uuid::Uuid::new_v4().to_string()})))
}
async fn mtproto_secret(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<MtprotoSecret>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(MtprotoSecret{secret:mtproto::generate_secret().map_err(|e|ApiError(StatusCode::CONFLICT,e))?}))
}
async fn mtproto_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<MtprotoProfileRequest>)->Result<Json<MtprotoProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    Ok(Json(mtproto::profile(&record,&client,&request,crate::now()).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}

async fn tuic_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.tuic.lock().await.status().await))
}
async fn tuic_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.tuic.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn tuic_users(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<TuicUserStats>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.tuic.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn tuic_credentials(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<TuicCredentials>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(tuic::generate_credentials().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn tuic_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<TuicProfileRequest>)->Result<Json<TuicProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let engine=s.runtime.tuic.lock().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    Ok(Json(engine.profile_for(&record,&client,&request,crate::now()).await.map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}

async fn awg_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.awg.lock().await.status()))
}
async fn awg_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.awg.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn awg_peers(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<AwgPeerStats>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.awg.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn awg_credentials(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<AwgCredentials>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(awg::generate_credentials().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn awg_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<AwgProfileRequest>)->Result<Json<AwgProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    Ok(Json(awg::profile(&record,&client,&request,crate::now()).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}

async fn awg_settings(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(awg::generate_settings().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}

async fn hy2_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.hy2.lock().await.status().await))
}
async fn hy2_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.hy2.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn hy2_users(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<Hy2UserStats>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.hy2.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn hy2_credentials(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Hy2Credentials>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(hy2::generate_credentials().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn hy2_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<Hy2ProfileRequest>)->Result<Json<Hy2Profile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let engine=s.runtime.hy2.lock().await;
    let record=data::get_connection(&s.db,&id).await?;
    let peers=data::list_clients(&s.db,&id).await?;
    let client=peers.iter().find(|c|c.id==client).ok_or_else(||ApiError(StatusCode::NOT_FOUND,"record not found".into()))?;
    Ok(Json(engine.profile_for(&record,&peers,client,&request,crate::now()).await.map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}
async fn wg_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.wg.lock().await.status()))
}
async fn wg_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.wg.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn wg_peers(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<AwgPeerStats>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.wg.lock().await.stats().await.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn wg_credentials(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<AwgCredentials>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(awg::generate_credentials().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn wg_profile(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<AwgProfileRequest>)->Result<Json<AwgProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    Ok(Json(awg::wireguard_profile(&record,&client,&request,crate::now()).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}

async fn wg_parameters(State(s):State<Arc<AppState>>,headers:HeaderMap,Path((id,client)):Path<(String,String)>,Json(request):Json<AwgProfileRequest>)->Result<Json<AwgProfile>,ApiError>{
    authorize_write(&s,&headers).await?;
    let _lease=s.configuration.read().await;
    let record=data::get_connection(&s.db,&id).await?;
    let client=data::get_client(&s.db,&id,&client).await?;
    Ok(Json(awg::wireguard_parameters(&record,&client,&request,crate::now()).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e))?))
}

async fn wg_settings(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<serde_json::Value>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(awg::generate_wireguard_settings().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}


async fn private_tunnel_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<connect_hub_domain::PrivateTunnelStatus>,ApiError>{
    identity(&s,&headers).await?;Ok(Json(s.runtime.tunnel.lock().await.status()))
}
async fn private_tunnel_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<connect_hub_domain::PrivateTunnelStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.tunnel.lock().await.action(action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e.into()))?))
}
async fn forward_status(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<RuntimeStatus>,ApiError>{
    identity(&s,&headers).await?;Ok(Json(s.runtime.forward.lock().await.status()))
}
async fn forward_action(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(action):Json<RuntimeAction>)->Result<Json<RuntimeStatus>,ApiError>{
    authorize_write(&s,&headers).await?;
    let task=tokio::spawn(async move{let _lease=s.configuration.read().await;s.runtime.forward.lock().await.action(&s.db,action).await});
    Ok(Json(task.await.map_err(|_|ApiError::internal())?.map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}
async fn forward_stats(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<ForwardStats>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(s.runtime.forward.lock().await.stats().map_err(|e|ApiError(StatusCode::CONFLICT,e))?))
}

async fn subscription_export(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(request):Json<subscription::Request>)->Result<Json<subscription::Export>,ApiError>{
    authorize_write(&s,&headers).await?;
    request.validate().map_err(|e|ApiError(StatusCode::BAD_REQUEST,e.to_string()))?;
    // One consistent read, shared by both database backends. Only one export
    // at a time may invoke the configured local Sudoku binary.
    let _slot=s.subscription_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"another profile export is in progress".into()))?;
    let _lease=s.configuration.read().await;
    let snapshot=data::runtime_snapshot(&s.db).await?;
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let result=subscription::export(request,&snapshot,crate::now(),bin.as_deref()).await.map_err(|e|{
        let status=match &e{
            subscription::Error::NotFound=>StatusCode::NOT_FOUND,
            subscription::Error::Engine=>StatusCode::CONFLICT,
            _=>StatusCode::BAD_REQUEST,
        };
        ApiError(status,e.to_string())
    })?;
    Ok(Json(result))
}

async fn integration_token_list(State(s):State<Arc<AppState>>,headers:HeaderMap)->Result<Json<Vec<connect_hub_domain::IntegrationToken>>,ApiError>{
    identity(&s,&headers).await?;
    Ok(Json(crate::integration_tokens::list(&s.db).await?))
}
async fn integration_token_create(State(s):State<Arc<AppState>>,headers:HeaderMap,Json(d):Json<connect_hub_domain::IntegrationTokenDraft>)->Result<Json<connect_hub_domain::IntegrationTokenGrant>,ApiError>{
    authorize_write(&s,&headers).await?;
    if !s.secure_cookie{return Err(ApiError(StatusCode::CONFLICT,"HTTPS required".into()));}
    Ok(Json(crate::integration_tokens::create(&s.db,d).await?))
}
async fn integration_token_update(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>,Json(d):Json<connect_hub_domain::IntegrationTokenDraft>)->Result<Json<connect_hub_domain::IntegrationToken>,ApiError>{
    authorize_write(&s,&headers).await?;
    Ok(Json(crate::integration_tokens::update(&s.db,&id,d).await?))
}
async fn integration_token_delete(State(s):State<Arc<AppState>>,headers:HeaderMap,Path(id):Path<String>)->Result<StatusCode,ApiError>{
    authorize_write(&s,&headers).await?;
    crate::integration_tokens::delete(&s.db,&id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn integration_status(State(s):State<Arc<AppState>>,uri:axum::http::Uri,headers:HeaderMap)->Result<Json<Dashboard>,ApiError>{
    if !s.secure_cookie || uri.query().is_some(){return Err(ApiError::unauthorized());}
    let mut values=headers.get_all(header::AUTHORIZATION).iter();
    let token=values.next().and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).ok_or_else(ApiError::unauthorized)?;
    if values.next().is_some(){return Err(ApiError::unauthorized());}
    let _slot=s.host_metrics_slots.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"integration service busy".into()))?;
    if !crate::integration_tokens::valid(&s.db,token).await?{return Err(ApiError::unauthorized());}
    let mut status=data::dashboard(&s.db).await?;
    status.runtime=serde_json::to_value(s.runtime.xray.lock().await.observed_status().await.phase)
        .ok().and_then(|v|v.as_str().map(str::to_owned)).unwrap_or_else(||"unknown".into());
    Ok(Json(status))
}

fn subscription_host(s:&AppState)->Result<String,ApiError>{
    let uri=s.origin.parse::<axum::http::Uri>().map_err(|_|ApiError::internal())?;
    Ok(uri.host().ok_or_else(ApiError::internal)?.trim_matches(['[',']']).to_owned())
}

async fn published_export_clients(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<connect_hub_domain::PublishedExportState>, ApiError> {
    identity(&s, &headers).await?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    if !s.secure_cookie && engine.publication().is_none() {
        return Ok(Json(connect_hub_domain::PublishedExportState {available: false, clients: Vec::new()}));
    }
    let snapshot = data::runtime_snapshot(&s.db).await?;
    let now = engine.publication_now();
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let clients = subscription::published::combined_choices(engine.publication(), &subscription_host(&s)?, &snapshot, now, bin.as_deref())
        .map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(connect_hub_domain::PublishedExportState {available:true, clients}))
}

async fn published_export(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(request): Json<connect_hub_domain::PublishedExportRequest>) -> Result<Json<connect_hub_domain::PublishedExport>, ApiError> {
    authorize_write(&s, &headers).await?;
    subscription::published::validate(&request).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _slot = s.subscription_slot.try_acquire().map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "another profile export is in progress".into()))?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let snapshot = data::runtime_snapshot(&s.db).await?;
    let now = engine.publication_now();
    if !s.secure_cookie && engine.publication().is_none() { return Err(ApiError(StatusCode::CONFLICT,"HTTPS publication is not configured".into())); }
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let result = subscription::published::combined_export(engine.publication(), &subscription_host(&s)?, request, &snapshot, now, bin.as_deref()).await.map_err(|e| {
        let status = if matches!(e, subscription::Error::NotFound) {StatusCode::NOT_FOUND} else {StatusCode::BAD_REQUEST};
        ApiError(status, e.to_string())
    })?;
    Ok(Json(result))
}

async fn saved_subscriptions(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Result<Json<Vec<connect_hub_domain::SavedSubscription>>, ApiError> {
    identity(&s, &headers).await?;
    Ok(Json(crate::saved_subscriptions::list(&s.db).await?))
}

async fn saved_subscription_create(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(draft): Json<connect_hub_domain::SavedSubscriptionDraft>) -> Result<impl IntoResponse, ApiError> {
    authorize_write(&s, &headers).await?;
    let draft = crate::saved_subscriptions::normalize(draft)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.into()))?;
    let _slot = s.subscription_slot.try_acquire().map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "another profile export is in progress".into()))?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let snapshot = data::runtime_snapshot(&s.db).await?;
    let now = engine.publication_now();
    if !s.secure_cookie && engine.publication().is_none() { return Err(ApiError(StatusCode::CONFLICT,"HTTPS publication is not configured".into())); }
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let choices = subscription::published::combined_choices(engine.publication(), &subscription_host(&s)?, &snapshot, now, bin.as_deref())
        .map_err(|e| ApiError(StatusCode::CONFLICT, e.to_string()))?;
    if !draft.entries.iter().all(|entry| choices.iter().any(|choice| &choice.selection == entry)) {
        return Err(ApiError(StatusCode::NOT_FOUND, "selection is no longer available".into()));
    }
    Ok((StatusCode::CREATED, Json(crate::saved_subscriptions::create(&s.db, draft).await?)))
}

async fn saved_subscription_update(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id):Path<String>,
    Json(draft):Json<connect_hub_domain::SavedSubscriptionDraft>) -> Result<Json<connect_hub_domain::SavedSubscription>,ApiError>{
    authorize_write(&s,&headers).await?;
    let draft=crate::saved_subscriptions::normalize(draft).map_err(|e|ApiError(StatusCode::BAD_REQUEST,e.into()))?;
    let _slot=s.subscription_slot.try_acquire().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"another profile export is in progress".into()))?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    if !s.secure_cookie && engine.publication().is_none(){return Err(ApiError(StatusCode::CONFLICT,"HTTPS publication is not configured".into()));}
    let snapshot=data::runtime_snapshot(&s.db).await?;
    let now=engine.publication_now();
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let choices=subscription::published::combined_choices(engine.publication(),&subscription_host(&s)?,&snapshot,now,bin.as_deref())
        .map_err(|e|ApiError(StatusCode::CONFLICT,e.to_string()))?;
    if !draft.entries.iter().all(|e|choices.iter().any(|c|&c.selection==e)){return Err(ApiError(StatusCode::NOT_FOUND,"selection is no longer available".into()));}
    let old=crate::saved_subscriptions::read(&s.db,&id).await?;
    // Membership changes invalidate previous recipients' access.
    if old.entries!=draft.entries {crate::subscription_access::revoke(&s.db,&id).await?;}
    Ok(Json(crate::saved_subscriptions::update(&s.db,&id,draft).await?))
}

async fn saved_subscription_delete(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.read().await;
    let _engine=s.runtime.xray.lock().await;
    crate::saved_subscriptions::delete(&s.db, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedExportFormat {
    format: connect_hub_domain::PublishedExportFormat,
}

async fn saved_subscription_export(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<String>, Json(input): Json<SavedExportFormat>) -> Result<Json<connect_hub_domain::PublishedExport>, ApiError> {
    authorize_write(&s, &headers).await?;
    let selected = crate::saved_subscriptions::read(&s.db, &id).await?;
    published_export(State(s), headers, Json(connect_hub_domain::PublishedExportRequest {
        format: input.format, entries: selected.entries,
    })).await
}

async fn subscription_access_state(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<connect_hub_domain::SubscriptionAccessState>, ApiError> {
    identity(&s, &headers).await?;
    let _ = crate::saved_subscriptions::read(&s.db,&id).await?;
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let now = engine.publication_now();
    let available = s.secure_cookie;
    let expires_at = if available { crate::subscription_access::active_expiry(&s.db,&id,&s.origin,now).await? } else { None };
    Ok(Json(connect_hub_domain::SubscriptionAccessState {available, url_import_available: available && s.subscription_urls, expires_at}))
}

async fn subscription_access_issue(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<String>,
    Json(input): Json<connect_hub_domain::SubscriptionAccessRequest>) -> Result<Json<connect_hub_domain::SubscriptionAccessGrant>, ApiError> {
    authorize_write(&s, &headers).await?;
    if !(crate::subscription_access::MIN_LIFETIME..=crate::subscription_access::MAX_LIFETIME).contains(&input.lifetime_seconds) {
        return Err(ApiError(StatusCode::BAD_REQUEST,"subscription access lifetime must be 60 to 31536000 seconds".into()));
    }
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let group = crate::saved_subscriptions::read(&s.db,&id).await?;
    let snapshot = data::runtime_snapshot(&s.db).await?;
    let now = engine.publication_now();
    if !s.secure_cookie { return Err(ApiError(StatusCode::CONFLICT,"HTTPS publication is not configured".into())); }
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    // Check that the actual fixed format can be produced before issuing.
    subscription::published::combined_export(engine.publication(),&subscription_host(&s)?,connect_hub_domain::PublishedExportRequest {
        format:connect_hub_domain::PublishedExportFormat::Base64, entries:group.entries,
    },&snapshot,now,bin.as_deref()).await.map_err(|_| ApiError(StatusCode::CONFLICT,"subscription selection is unavailable".into()))?;
    let (token,expires_at) = crate::subscription_access::issue(&s.db,&id,&s.origin,now,input.lifetime_seconds).await?;
    Ok(Json(connect_hub_domain::SubscriptionAccessGrant {
        endpoint:format!("{}/api/v1/subscriptions/fetch",s.origin),
        import_url: s.subscription_urls.then(|| format!("{}/api/v1/subscriptions/import?access={token}",s.origin)),
        token, expires_at,
    }))
}

async fn subscription_access_revoke(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    authorize_write(&s, &headers).await?;
    let _lease=s.configuration.read().await;
    let _engine=s.runtime.xray.lock().await;
    let _ = crate::saved_subscriptions::read(&s.db,&id).await?;
    crate::subscription_access::revoke(&s.db,&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn subscription_fetch(State(s): State<Arc<AppState>>, uri: axum::http::Uri, headers: HeaderMap) -> Result<Response, ApiError> {
    // The header-only endpoint remains header-only on every frontend.
    if !s.secure_cookie || uri.query().is_some() { return Err(ApiError::unauthorized()); }
    let authorization=headers.get_all(header::AUTHORIZATION);
    let mut values=authorization.iter();
    let value=values.next().and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthorized)?;
    if values.next().is_some() { return Err(ApiError::unauthorized()); }
    let hash=crate::subscription_access::fingerprint(value).ok_or_else(ApiError::unauthorized)?;
    subscription_fetch_hash(s, hash).await
}

async fn subscription_import(State(s): State<Arc<AppState>>, uri: axum::http::Uri, headers: HeaderMap) -> Result<Response, ApiError> {
    // Separate route, disabled on legacy/unmanaged frontends. Accept exactly
    // one canonical raw credential, never percent-decoded or mixed with headers.
    if !s.secure_cookie || !s.subscription_urls || headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError::unauthorized());
    }
    let raw=uri.query().and_then(|query|query.strip_prefix("access=")).ok_or_else(ApiError::unauthorized)?;
    let hash=crate::subscription_access::fingerprint(raw).ok_or_else(ApiError::unauthorized)?;
    subscription_fetch_hash(s, hash).await
}

async fn subscription_fetch_hash(s: Arc<AppState>, hash:String) -> Result<Response, ApiError> {
    let _slot=s.subscription_fetch_slot.try_acquire().map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS,"subscription service is busy".into()))?;
    {
        let mut attempts=s.subscription_fetch_attempts.lock().await;
        let tick=Instant::now();
        while attempts.front().is_some_and(|t| tick.duration_since(*t)>=Duration::from_secs(60)) { attempts.pop_front(); }
        if attempts.len()>=120 { return Err(ApiError(StatusCode::TOO_MANY_REQUESTS,"subscription service is busy".into())); }
        attempts.push_back(tick);
    }
    // Serialize the short fixed-scope fetch with administrative revocation,
    // group deletion and the publication lifecycle on this panel process.
    let _lease=s.configuration.read().await;
    let mut engine=s.runtime.xray.lock().await;
    let now=engine.publication_now();
    if !s.secure_cookie { return Err(ApiError::unauthorized()); }
    let (group_id,expires)=crate::subscription_access::lookup(&s.db,&hash,&s.origin,now).await?.ok_or_else(ApiError::unauthorized)?;
    let group=crate::saved_subscriptions::read(&s.db,&group_id).await?;
    let snapshot=data::runtime_snapshot(&s.db).await?;
    let now=engine.publication_now();
    if crate::subscription_access::lookup(&s.db,&hash,&s.origin,now).await?!=Some((group_id,expires)) {
        return Err(ApiError::unauthorized());
    }
    let now=engine.publication_now();
    if now>=expires { return Err(ApiError::unauthorized()); }
    let request=connect_hub_domain::PublishedExportRequest {
        format:connect_hub_domain::PublishedExportFormat::Base64, entries:group.entries.clone(),
    };
    let bin=s.runtime.sudoku.lock().await.binary().ok();
    let host=subscription_host(&s)?;
    let mut result=subscription::published::combined_export(engine.publication(),&host,request.clone(),&snapshot,now,bin.as_deref()).await
        .map_err(|_| ApiError(StatusCode::CONFLICT,"subscription selection is unavailable".into()))?;
    let final_now=engine.publication_now();
    if final_now>=expires { return Err(ApiError::unauthorized()); }
    if final_now!=now {
        // Re-evaluate the exact selected clients if the expiry clock ticked.
        result=subscription::published::combined_export(engine.publication(),&host,request,&snapshot,final_now,bin.as_deref()).await
            .map_err(|_| ApiError(StatusCode::CONFLICT,"subscription selection is unavailable".into()))?;
    }
    let done=engine.publication_now();
    if done>=expires { return Err(ApiError::unauthorized()); }
    if group.entries.iter().any(|e| !snapshot.iter().any(|(r,cs)|r.id==e.connection_id && r.config.enabled &&
        cs.iter().any(|c|c.id==e.client_id && c.config.enabled && c.config.expires_at.is_none_or(|t|t>done)))) {
        return Err(ApiError(StatusCode::CONFLICT,"subscription selection is unavailable".into()));
    }
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    let title=HeaderValue::from_str(&format!("base64:{}",STANDARD.encode(group.name.as_bytes()))).map_err(|_|ApiError::internal())?;
    Ok(([(header::CONTENT_TYPE,HeaderValue::from_static("text/plain; charset=utf-8")),
        (header::HeaderName::from_static("profile-title"),title),
        (header::HeaderName::from_static("profile-update-interval"),HeaderValue::from_static("12"))],
        result.data).into_response())
}

#[cfg(test)]
mod engine_lock_tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn busy_xray_does_not_block_independent_engine_requests() {
        let directory = tempfile::tempdir().unwrap();
        let db = data::open(&directory.path().join("data.sqlite")).await.unwrap();
        let password = "local-test-only-password";
        auth::create_admin(&db, "admin", password.into()).await.unwrap();
        let state = AppState::new(db.clone(), "http://127.0.0.1:8080".into()).await.unwrap();
        let session = auth::authenticate(&db, "admin", password.into(), &state.dummy_hash).await.unwrap();
        let cookie = format!("{}={session}", auth::COOKIE);
        let app = router(state.clone(), None);
        let _configuration = state.configuration.read().await;
        let _xray = state.runtime.xray.lock().await;
        // A live Xray operation holds both of the above leases. Neither
        // Sudoku nor MTProto status or its own lifecycle should need that lock.
        for path in ["/api/v1/runtime/sudoku", "/api/v1/runtime/mtproto"] {
            let response = tokio::time::timeout(Duration::from_secs(3), app.clone().oneshot(
                Request::builder().uri(path).header(header::COOKIE, &cookie).body(Body::empty()).unwrap()
            )).await.expect("unrelated engine status blocked").unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let response = tokio::time::timeout(Duration::from_secs(3), app.clone().oneshot(
                Request::builder().method("POST").uri(path)
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("\"start\"")).unwrap()
            )).await.expect("unrelated engine action blocked").unwrap();
            // The test intentionally has no engine binaries; a clear
            // NotConfigured error is the expected result, not a fake launch.
            assert_eq!(response.status(), StatusCode::CONFLICT);
        }
        // While a lifecycle lease is held, a writer cannot obtain the
        // exclusive configuration lease. After the operation it can proceed.
        assert!(state.configuration.try_write().is_err());
        drop(_xray);
        drop(_configuration);
        assert!(state.configuration.try_write().is_ok());
    }
    #[tokio::test]
    async fn queued_remote_job_does_not_execute_after_expiry() {
        use connect_hub_domain::{NodeControlAction, NodeControlEngine, NodeControlJob, NodeControlOutcome};
        let directory = tempfile::tempdir().unwrap();
        let db = data::open(&directory.path().join("data.sqlite")).await.unwrap();
        let state = AppState::new(db, "http://127.0.0.1:8080".into()).await.unwrap();
        let guard = state.runtime.xray.lock().await;
        let job = NodeControlJob {
            id: "expiry-fixture".into(), engine: NodeControlEngine::Xray,
            action: NodeControlAction::Status, expires_at: crate::now() + 2,
        };
        let mut queued = Box::pin(execute_node_job(&state, &job, false));
        // Poll while still valid; it must wait for the busy engine.
        tokio::select! {
            biased;
            _ = &mut queued => panic!("engine lock was not held"),
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        while crate::now() < job.expires_at {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(guard);
        let result = tokio::time::timeout(Duration::from_secs(3), queued).await.unwrap();
        assert_eq!(result.outcome, NodeControlOutcome::Denied);
        assert!(result.phase.is_none());
    }

}
