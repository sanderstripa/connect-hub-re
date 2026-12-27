//! A single operator-configured engine owned by the web control plane.
use crate::{
    data::Store,
    xray::{self, EngineError, RunningEngine},
};
use connect_hub_domain::{RuntimeAction, RuntimePhase, RuntimeStatus};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Exited,
    Stopped,
    Expired,
    KillFailed,
}

fn wall_deadline(unix: i64) -> Result<SystemTime, EngineError> {
    u64::try_from(unix)
        .ok()
        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        .ok_or(EngineError::Deadline)
}

// Retain trusted elapsed time and observed cutoff within this panel process.
// A backwards clock step cannot revive a key that has already expired here.
pub(crate) struct ExpiryClock {
    wall: SystemTime,
    at: Instant,
}
impl ExpiryClock {
    pub(crate) fn new() -> Self {
        Self {
            wall: SystemTime::now(),
            at: Instant::now(),
        }
    }

    fn observe(&mut self, wall: SystemTime, at: Instant) -> SystemTime {
        let carried = self
            .wall
            .checked_add(at.saturating_duration_since(self.at))
            .unwrap_or(self.wall);
        self.wall = carried.max(wall);
        self.at = at;
        self.wall
    }

    pub(crate) fn sample(&mut self) -> SystemTime {
        self.observe(SystemTime::now(), Instant::now())
    }

    pub(crate) fn record_cutoff(&mut self, unix_cutoff: i64) {
        if let Ok(wall) = wall_deadline(unix_cutoff) {
            self.observe(wall, Instant::now());
        }
    }
}

pub(crate) struct Deadline {
    wall: SystemTime,
    monotonic: Instant,
}
impl Deadline {
    pub(crate) fn new(unix: i64, effective_now: SystemTime) -> Result<Self, EngineError> {
        let wall = wall_deadline(unix)?;
        let delay = wall
            .duration_since(effective_now.max(SystemTime::now()))
            .ok()
            .filter(|delay| !delay.is_zero())
            .ok_or(EngineError::CutoffReached)?;
        let monotonic = Instant::now()
            .checked_add(delay)
            .ok_or(EngineError::Deadline)?;
        Ok(Self { wall, monotonic })
    }
    pub(crate) fn elapsed(&self) -> bool {
        SystemTime::now() >= self.wall || Instant::now() >= self.monotonic
    }
    pub(crate) async fn wait_before(&self, margin: Duration) {
        while !self.elapsed()
            && self.monotonic.saturating_duration_since(Instant::now()) > margin
            && self.wall.duration_since(SystemTime::now()).unwrap_or_default() > margin {
            sleep_until(self.monotonic.checked_sub(margin).unwrap_or(self.monotonic)
                .min(Instant::now()+Duration::from_millis(100))).await;
        }
    }
    pub(crate) async fn wait(&self) {
        while !self.elapsed() {
            // The monotonic deadline cannot be moved later by a wall clock rollback;
            // poll the wall clock too so a forward adjustment can revoke early.
            sleep_until(
                self.monotonic
                    .min(Instant::now() + Duration::from_millis(200)),
            )
            .await;
        }
    }
}

pub(crate) struct ExpiryWatch {
    generation: Arc<()>,
    end: watch::Receiver<Option<End>>,
}
impl ExpiryWatch {
    pub(crate) async fn expired(&mut self) -> bool {
        self.end
            .wait_for(Option::is_some)
            .await
            .is_ok_and(|reason| *reason == Some(End::Expired))
    }
}

struct SupervisedEngine {
    stop: Option<oneshot::Sender<()>>,
    end: watch::Receiver<Option<End>>,
    task: JoinHandle<End>,
    unix_cutoff: Option<i64>,
    generation: Arc<()>,
    statistics: Option<Arc<xray::statistics::Reader>>,
}
impl SupervisedEngine {
    async fn start(
        binary: &Path,
        config: &serde_json::Value,
        unix_cutoff: Option<i64>,
        effective_now: SystemTime,
        statistics: Option<Arc<xray::statistics::Reader>>,
    ) -> Result<Self, EngineError> {
        let deadline = unix_cutoff
            .map(|cutoff| Deadline::new(cutoff, effective_now))
            .transpose()?;
        #[cfg(target_os="linux")]
        let expected = config["inbounds"].as_array().ok_or(EngineError::ListenerReadiness)?
            .iter().map(|inbound| {
                let ip=inbound["listen"].as_str().and_then(|s|s.parse().ok()).ok_or(EngineError::ListenerReadiness)?;
                let port=inbound["port"].as_u64().and_then(|p|u16::try_from(p).ok()).filter(|p|*p>0).ok_or(EngineError::ListenerReadiness)?;
                let stream=&inbound["streamSettings"];
                let transport=if stream["network"]=="xhttp"&&stream["security"]=="tls"&&stream["tlsSettings"]["alpn"]==serde_json::json!(["h3"]){
                    connect_hub_domain::PortTransport::Udp
                }else{connect_hub_domain::PortTransport::Tcp};
                Ok::<_,EngineError>((transport,std::net::SocketAddr::new(ip,port)))
            }).collect::<Result<Vec<_>,_>>()?;
        let mut child = RunningEngine::launch(binary, config, || {
            deadline.as_ref().is_none_or(|cutoff| !cutoff.elapsed())
        })
        .await?;
        #[cfg(target_os="linux")]
        let pid=child.pid().ok_or(EngineError::Startup)?;
        let (stop, mut stop_requested) = oneshot::channel();
        let (report, end) = watch::channel(None);
        // Own the child independently of the HTTP/configuration mutex. No API read,
        // disconnected client, or candidate validation can delay expiry.
        let statistics_lifetime = statistics.clone();
        let task = tokio::spawn(async move {
            let _statistics_lifetime = statistics_lifetime;
            let expires = async {
                match deadline {
                    Some(cutoff) => cutoff.wait().await,
                    None => std::future::pending::<()>().await,
                }
            };
            let reason = tokio::select! {
                // In a tie, treat expiry as the reason for stopping.
                biased;
                _ = expires => End::Expired,
                _ = &mut stop_requested => End::Stopped,
                _ = child.wait() => End::Exited,
            };
            let reason = if child.stop().await.is_ok() {
                reason
            } else {
                End::KillFailed
            };
            drop(child); // Also configured with kill_on_drop as a final safeguard.
            report.send_replace(Some(reason));
            reason
        });
        let mut result = Self {
            stop: Some(stop),
            end,
            task,
            unix_cutoff,
            generation: Arc::new(()),
            statistics,
        };
        #[cfg(target_os="linux")]
        {
            // The supervisor already enforces expiry while readiness is
            // inspected. A socket must belong to this exact child PID.
            let until=tokio::time::Instant::now()+Duration::from_secs(3);
            loop {
                if let Some(reason)=result.observed_end() {
                    return Err(if reason==End::Expired {EngineError::CutoffReached} else {EngineError::Startup});
                }
                let sockets=expected.clone();
                let ready=tokio::task::spawn_blocking(move||crate::ports::child_socket_ready(pid,&sockets)).await.unwrap_or(false);
                if ready { break; }
                if tokio::time::Instant::now()>=until {
                    let reason=result.stop().await;
                    return Err(if matches!(reason,Ok(End::Expired)) {EngineError::CutoffReached} else {EngineError::ListenerReadiness});
                }
                sleep(Duration::from_millis(50)).await;
            }
        }
        #[cfg(not(target_os="linux"))]
        sleep(Duration::from_millis(300)).await;
        if let Some(reason) = result.observed_end() {
            return Err(if reason == End::Expired {
                EngineError::CutoffReached
            } else {
                EngineError::Startup
            });
        }
        Ok(result)
    }

    fn observed_end(&self) -> Option<End> {
        (*self.end.borrow()).or_else(|| self.task.is_finished().then_some(End::KillFailed))
    }

    async fn stop(&mut self) -> Result<End, &'static str> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        match (&mut self.task).await {
            Ok(reason @ (End::Exited | End::Stopped | End::Expired)) => Ok(reason),
            _ => Err("could not stop engine"),
        }
    }
}

pub struct Runtime {
    binary: Option<PathBuf>,
    engine: Option<SupervisedEngine>,
    publication: Option<xray::publication::Publication>,
    worker_hy2:Option<crate::hy2::WorkerEndpoint>,
    worker_tuic:Option<crate::tuic::WorkerEndpoint>,
    approved_peer:Option<Arc<crate::network_policy::PeerOutbound>>,
    status: RuntimeStatus,
    expiry_clock: ExpiryClock,
    pending_expiry: Option<Arc<()>>,
    quota: Option<xray::quota::Ledger>,
    active_limits: xray::quota::Limits,
    #[cfg(target_os="linux")]
    worker:Option<crate::primary_worker::WorkerClient>,
}
impl Runtime {
    pub fn new(binary: Option<PathBuf>) -> Self {
        let phase = if binary.is_some() {
            RuntimePhase::Stopped
        } else {
            RuntimePhase::NotConfigured
        };
        Self {
            binary,
            engine: None,
            publication: None,
            worker_hy2:None,
            worker_tuic:None,
            approved_peer:None,
            expiry_clock: ExpiryClock::new(),
            pending_expiry: None,
            quota: None,
            active_limits: Default::default(),
            #[cfg(target_os="linux")]
            worker:None,
            status: RuntimeStatus {
                phase,
                active_connections: 0,
                started_at: None,
                message: None,
            },
        }
    }

    #[doc(hidden)]
    pub fn with_quota_state(mut self,path:PathBuf)->Result<Self,String>{
        self.quota=Some(xray::quota::Ledger::open(path)?);Ok(self)
    }

    async fn sample_quota(&mut self)->Result<(),String>{
        if self.quota.is_none(){return Ok(());}
        let Some((generation,reader,started_at))=self.usage_reader()else{
            return if self.running()&&!self.active_limits.is_empty(){Err("quota counters unavailable".into())}else{Ok(())};
        };
        let sample=reader.read(started_at).await.map_err(str::to_owned)?;
        if !self.usage_is_current(&generation){return Err("quota generation changed".into());}
        self.quota.as_mut().unwrap().observe(&sample)
    }

    /// Called by the dedicated worker independently of browser activity.
    /// A depleted credential is removed from the next generation; if no
    /// listeners remain the old process is stopped rather than left open.
    #[doc(hidden)]
    pub async fn quota_tick(&mut self,rows:&[(connect_hub_domain::Connection,Vec<connect_hub_domain::Client>)],policy:&connect_hub_domain::XrayNetworkPolicy)->Result<bool,String>{
        if self.quota.is_none()||!self.running(){return Ok(false);}
        if let Err(e)=self.sample_quota().await{
            if self.active_limits.is_empty(){return Ok(false);}
            let _=self.stop_owned_engine().await;return Err(e);
        }
        let ledger=self.quota.as_ref().unwrap();
        if !self.active_limits.iter().any(|(id,cap)|ledger.used(id)>=*cap){return Ok(false);}
        let (retained,_)=ledger.filter(rows)?;
        if retained.iter().all(|(r,_)|!r.config.enabled){
            self.stop_owned_engine().await?;self.active_limits.clear();self.clear(RuntimePhase::Stopped,Some("all Xray quotas exhausted".into()));return Ok(true);
        }
        if let Err(e)=self.action_with_snapshot(rows,policy,RuntimeAction::Restart).await{
            let _=self.stop_owned_engine().await;return Err(e);
        }
        Ok(false)
    }

    #[cfg(target_os="linux")]
    pub(crate) fn set_hy2_worker_endpoint(&mut self,endpoint:crate::hy2::WorkerEndpoint)->anyhow::Result<()>{
        anyhow::ensure!(self.engine.is_none()&&self.publication.is_none()&&self.worker_hy2.is_none(),
            "configure the independent worker before Xray publication starts");
        self.worker_hy2=Some(endpoint);
        Ok(())
    }

    #[cfg(target_os="linux")]
    pub(crate) fn set_tuic_worker_endpoint(&mut self,endpoint:crate::tuic::WorkerEndpoint)->anyhow::Result<()>{
        anyhow::ensure!(self.engine.is_none()&&self.publication.is_none()&&self.worker_tuic.is_none(),
            "configure the independent worker before Xray publication starts");
        self.worker_tuic=Some(endpoint);
        Ok(())
    }

    pub fn enable_publication(
        &mut self,
        origin: &str,
        trojan: bool,
        vmess: bool,
        grpc_vless: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.binary.is_some() && self.engine.is_none(),
            "configure Xray before enabling publication"
        );
        self.publication = Some(xray::publication::Publication::with_transports(
            origin, trojan, vmess, grpc_vless,
        )?.with_hy2_worker(self.worker_hy2.clone()).with_tuic_worker(self.worker_tuic.clone()));
        Ok(())
    }

    pub(crate) fn binary_path(&self) -> Option<PathBuf> {self.binary.clone()}
    pub(crate) fn set_private_peer(&mut self,peer:Option<Arc<crate::network_policy::PeerOutbound>>){self.approved_peer=peer;}
    pub(crate) fn private_peer_address(&self)->Option<std::net::SocketAddr>{self.approved_peer.as_ref().map(|p|p.address())}
    pub fn publication(&self) -> Option<&xray::publication::Publication> {
        self.publication.as_ref()
    }

    fn clear(&mut self, phase: RuntimePhase, message: Option<String>) {
        self.status = RuntimeStatus {
            phase,
            active_connections: 0,
            started_at: None,
            message,
        };
    }

    /// One clock for exports, eligibility and launches in this process.
    pub(crate) fn publication_now(&mut self) -> i64 {
        self.status();
        self.expiry_clock
            .sample()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .min(i64::MAX as u64) as i64
    }

    fn record_stop(&mut self, reason: End, cutoff: Option<i64>) {
        if reason == End::Expired {
            if let Some(cutoff) = cutoff {
                self.expiry_clock.record_cutoff(cutoff);
            }
        }
    }

    async fn stop_owned_engine(&mut self) -> Result<(), String> {
        if let Some(mut engine) = self.engine.take() {
            match engine.stop().await {
                Ok(reason) => self.record_stop(reason, engine.unix_cutoff),
                Err(message) => {
                    self.clear(RuntimePhase::Failed, Some(message.into()));
                    return Err(message.into());
                }
            }
        }
        Ok(())
    }

    pub fn status(&mut self) -> RuntimeStatus {
        if let Some(reason) = self
            .engine
            .as_ref()
            .and_then(SupervisedEngine::observed_end)
        {
            let stopped = self.engine.take();
            self.record_stop(
                reason,
                stopped.as_ref().and_then(|engine| engine.unix_cutoff),
            );
            if reason == End::Expired {
                self.pending_expiry = stopped.map(|engine| engine.generation.clone());
            }
            let (phase, message) = match reason {
                End::Expired => (RuntimePhase::Stopped, "engine stopped at client expiry"),
                End::Stopped => (RuntimePhase::Stopped, "engine stopped"),
                End::Exited | End::KillFailed => (
                    RuntimePhase::Failed,
                    "engine process exited or could not be observed",
                ),
            };
            self.clear(phase, Some(message.into()));
        }
        self.status.clone()
    }

    pub(crate) fn expiry_watch(&self) -> Option<ExpiryWatch> {
        let engine = self
            .engine
            .as_ref()
            .filter(|engine| engine.unix_cutoff.is_some())?;
        Some(ExpiryWatch {
            generation: engine.generation.clone(),
            end: engine.end.clone(),
        })
    }

    pub(crate) async fn recover_expired(
        &mut self,
        db: &Store,
        watch: &ExpiryWatch,
    ) -> Option<ExpiryWatch> {
        self.status();
        if !self
            .pending_expiry
            .as_ref()
            .is_some_and(|generation| Arc::ptr_eq(generation, &watch.generation))
        {
            return None;
        }
        // Consume once under the same runtime lock as manual actions.
        self.pending_expiry = None;
        match self.action(db, RuntimeAction::Start).await {
            Ok(_) => self.expiry_watch(),
            Err(message) => {
                if self.status.phase == RuntimePhase::Stopped {
                    self.status.message =
                        Some(format!("Xray stopped at expiry; not restarted: {message}"));
                }
                None
            }
        }
    }

    #[cfg(target_os="linux")]
    pub(crate) async fn attach_worker(&mut self,publication:Option<crate::primary_worker::PublicationSpec>)->Result<(),String>{
        if self.engine.is_some()||self.approved_peer.is_some(){
            return Err("dedicated Xray worker does not yet support private-peer topology or an owned legacy process".into());
        }
        // The panel retains the full publication policy (including independently
        // authenticated auxiliary endpoint ownership). The Xray worker receives
        // only its own rows and independently validates the exact root-configured
        // publication origin and flags. No auxiliary credentials cross its IPC.
        if (self.worker_hy2.is_some()||self.worker_tuic.is_some()) && (publication.is_none()||self.publication.is_none()) {
            return Err("combined dedicated Xray requires explicit trusted HTTPS publication".into());
        }
        let worker=crate::primary_worker::WorkerClient::connect(crate::primary_worker::Kind::Xray, self.binary.as_deref().ok_or("worker executable not configured")?, publication, false).await?;
        self.worker=Some(worker);
        Ok(())
    }
    #[cfg(target_os="linux")]
    pub(crate) fn remote_worker(&self)->Option<crate::primary_worker::WorkerClient>{self.worker.clone()}
    pub(crate) fn is_dedicated(&self)->bool{
        #[cfg(target_os="linux")]
        {return self.worker.is_some();}
        #[cfg(not(target_os="linux"))]
        false
    }
    pub(crate) async fn observed_status(&mut self)->RuntimeStatus{
        #[cfg(target_os="linux")]
        if let Some(worker)=&self.worker{return worker.status().await.unwrap_or_else(|error|RuntimeStatus{
            phase:RuntimePhase::Failed,active_connections:0,started_at:None,message:Some(format!("dedicated Xray worker unavailable; state unknown: {error}"))});}
        self.status()
    }
    pub(crate) async fn running_or_unknown(&mut self)->bool{
        #[cfg(target_os="linux")]
        if self.worker.is_some(){return !matches!(self.observed_status().await.phase,RuntimePhase::Stopped|RuntimePhase::NotConfigured);}
        self.running()
    }
    pub fn running(&mut self) -> bool {
        self.status().phase == RuntimePhase::Running
    }

    pub(crate) fn usage_reader(&mut self) -> Option<(Arc<()>, Arc<xray::statistics::Reader>, i64)> {
        self.status();
        let engine = self.engine.as_ref()?;
        Some((engine.generation.clone(), engine.statistics.clone()?, self.status.started_at?))
    }

    pub(crate) fn usage_is_current(&mut self, generation: &Arc<()>) -> bool {
        self.status();
        self.engine.as_ref().is_some_and(|engine| Arc::ptr_eq(&engine.generation, generation))
    }

    /// Authenticated read-only preview of the same candidate used by Start/Restart.
    /// Ephemeral statistics socket and opaque per-generation identifiers are not emitted.
    pub(crate) async fn overview_config(&mut self,db:&Store)->Result<serde_json::Value,String>{
        let mut records=xray::stored_records(db).await.map_err(|_|"could not read configuration")?;
        if self.is_dedicated(){xray::quota_preview(&mut records);}
        let direct=xray::direct_xhttp_scope(&records);
        let now=if self.publication.is_some()||direct{self.publication_now()}else{crate::now()};
        let records=match &self.publication{Some(deployment)=>deployment.xray_snapshot(&records).map_err(|e|e.to_string())?,None=>std::borrow::Cow::Borrowed(records.as_slice())};
        let (mut value,_)=match &self.publication{Some(deployment)=>deployment.plan(&records,now),None if direct=>xray::direct_xhttp_plan(&records,now),None=>xray::render_local(&records,now).map(|config|(config,None))}.map_err(|e|e.to_string())?;
        let policy=crate::network_policy::load(db).await.map_err(|_|"could not read Xray routing or DNS policy")?;
        crate::network_policy::apply_with_peer(&mut value,&policy,self.approved_peer.as_deref()).map_err(str::to_owned)?;
        Ok(value)
    }

    #[cfg(target_os="linux")]
    pub(crate) async fn validate_core_update(&mut self,db:&Store,candidate:PathBuf)->Result<RuntimeStatus,String>{
        if self.is_dedicated()||self.binary.as_deref()!=Some(std::path::Path::new(crate::published_update::BINARY)){return Err("not the local managed Xray".into());}
        crate::published_update::candidate(&candidate)?;
        let stopped=self.status().phase==RuntimePhase::Stopped;
        let previous=self.binary.replace(candidate);
        let result=self.action(db,RuntimeAction::Validate).await;
        self.binary=previous;
        if stopped && result.as_ref().is_err_and(|e|e=="no supported enabled connection was selected"){return Ok(self.status());}
        result
    }

    pub async fn action(
        &mut self,
        db: &Store,
        action: RuntimeAction,
    ) -> Result<RuntimeStatus, String> {
        #[cfg(target_os="linux")]
        if let Some(worker)=self.worker.clone(){
            if !matches!(action,RuntimeAction::Stop){self.overview_config(db).await?;}
            return worker.action(db,action).await;
        }
        let records=if matches!(action,RuntimeAction::Stop){vec![]}else{xray::stored_records(db).await.map_err(|_|"could not read configuration")?};
        let policy=if matches!(action,RuntimeAction::Stop){Default::default()}else{crate::network_policy::load(db).await.map_err(|_|"could not read Xray routing or DNS policy")?};
        self.action_with_snapshot(&records,&policy,action).await
    }

    pub(crate) async fn action_with_snapshot(
        &mut self,
        records:&[(connect_hub_domain::Connection,Vec<connect_hub_domain::Client>)],
        policy:&connect_hub_domain::XrayNetworkPolicy,
        action:RuntimeAction,
    )->Result<RuntimeStatus,String>{
        self.status();
        let binary = self
            .binary
            .clone()
            .ok_or("engine executable is not configured")?;
        if matches!(action, RuntimeAction::Stop) {
            // Final best-effort sample; even a storage failure cannot prevent
            // stopping the child. Never claim lossless crash accounting.
            let sampled=self.sample_quota().await;
            self.pending_expiry = None;
            self.stop_owned_engine().await?;
            let limited=!self.active_limits.is_empty();self.active_limits.clear();
            self.clear(RuntimePhase::Stopped, None);
            if limited{sampled?;}
            return Ok(self.status());
        }
        if matches!(action, RuntimeAction::Start) && self.running() {
            return Err("engine is already running".into());
        }
        if !matches!(action,RuntimeAction::Validate)&&self.running(){
            if let Err(e)=self.sample_quota().await{if !self.active_limits.is_empty(){self.stop_owned_engine().await?;return Err(e);}}
        }
        let filtered=self.quota.as_ref().map(|q|q.filter(records)).transpose()?;
        let (records,limits)=match &filtered{Some((rows,limits))=>(rows.as_slice(),limits.clone()),None=>(records,Default::default())};
        let direct_xhttp = xray::direct_xhttp_scope(records);
        let now = if self.publication.is_some() || direct_xhttp {
            self.publication_now()
        } else {
            crate::now()
        };
        let records=match &self.publication {
            Some(deployment)=>deployment.xray_snapshot(&records).map_err(|e|e.to_string())?,
            None=>std::borrow::Cow::Borrowed(records),
        };
        let (mut config, cutoff) = match &self.publication {
            Some(deployment) => deployment.plan(&records, now),
            None if direct_xhttp => xray::direct_xhttp_plan(&records, now),
            None => xray::render_local(&records, now).map(|config| (config, None)),
        }
        .map_err(|err| err.to_string())?;
        let asset_binary=binary.clone();
        let asset_policy=policy.clone();
        tokio::task::spawn_blocking(move||crate::geodata::validate_rules(&asset_binary,&asset_policy))
            .await.map_err(|_|"GeoData verification failed")?.map_err(str::to_owned)?;
        crate::network_policy::apply_with_peer(&mut config,&policy,self.approved_peer.as_deref()).map_err(str::to_owned)?;
        // A separate directory and opaque labels for each exact candidate.
        // Local adapters without published HTTPS routes retain their previous configuration.
        let statistics = if self.publication.is_some() || direct_xhttp {
            Some(Arc::new(xray::statistics::Reader::prepare(&binary, &mut config, &records, now)
                .map_err(|err| err.to_string())?))
        } else { None };
        if !limits.is_empty()&&statistics.is_none(){return Err("quota requires available private Xray statistics".into());}
        // Never interrupt the old process merely because a candidate is invalid.
        xray::verify(&binary, &config)
            .await
            .map_err(|err| err.to_string())?;
        if matches!(action, RuntimeAction::Validate) {
            let mut observed = self.status();
            observed.message = Some("engine accepted the candidate configuration".into());
            return Ok(observed);
        }
        self.pending_expiry = None;
        self.stop_owned_engine().await?;
        self.clear(RuntimePhase::Stopped, None);
        // Re-sample after validation and old-process shutdown. This also accounts
        // for an expiry observed while those operations were in flight.
        let effective_now = self.expiry_clock.sample();
        match SupervisedEngine::start(&binary, &config, cutoff, effective_now, statistics).await {
            Ok(engine) => {
                self.engine = Some(engine);
                self.active_limits=limits;
                self.status = RuntimeStatus {
                    phase: RuntimePhase::Running,
                    active_connections: config["inbounds"].as_array().map_or(0, Vec::len),
                    started_at: Some(crate::now()),
                    message: None,
                };
                Ok(self.status())
            }
            Err(err) => {
                if matches!(err, EngineError::CutoffReached) {
                    self.record_stop(End::Expired, cutoff);
                }
                let message = err.to_string();
                self.clear(RuntimePhase::Failed, Some(message.clone()));
                Err(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    #[test]
    fn rollback_cannot_revive_observed_or_elapsed_deadlines() {
        let baseline = Instant::now();
        let start = SystemTime::now();
        let mut clock = ExpiryClock {
            wall: start,
            at: baseline,
        };
        assert_eq!(
            clock.observe(
                start - Duration::from_secs(30),
                baseline + Duration::from_secs(2)
            ),
            start + Duration::from_secs(2)
        );
        let cutoff = start.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 50;
        clock.record_cutoff(cutoff);
        let effective = clock.sample();
        assert!(effective >= wall_deadline(cutoff).unwrap());
        assert!(matches!(
            Deadline::new(cutoff - 1, effective),
            Err(EngineError::CutoffReached)
        ));
    }

    #[tokio::test]
    async fn manual_stop_and_stale_generation_cannot_restart_expired_engine() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::data::open(&directory.path().join("expiry.sqlite"))
            .await
            .unwrap();
        let mut runtime = Runtime::new(Some(directory.path().join("must-not-run")));
        let generation = Arc::new(());
        runtime.pending_expiry = Some(generation.clone());
        let (_report, end) = watch::channel(Some(End::Expired));
        let stale = ExpiryWatch {
            generation: Arc::new(()),
            end: end.clone(),
        };
        assert!(runtime.recover_expired(&db, &stale).await.is_none());
        assert!(runtime.pending_expiry.is_some());
        assert_eq!(
            runtime
                .action(&db, RuntimeAction::Stop)
                .await
                .unwrap()
                .phase,
            RuntimePhase::Stopped
        );
        let matching = ExpiryWatch { generation, end };
        assert!(runtime.recover_expired(&db, &matching).await.is_none());
        assert!(runtime.pending_expiry.is_none());
        assert!(runtime.status().message.is_none());
    }

    #[tokio::test]
    #[ignore = "requires the checksum-verified independent Xray binary"]
    async fn expiry_closes_live_authenticated_stream_and_listener() {
        let binary = PathBuf::from(std::env::var_os("CONNECT_HUB_XRAY_TEST_BINARY").unwrap());
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut client, _) = target.accept().await.unwrap();
            let mut buffer = [0; 4];
            while client.read_exact(&mut buffer).await.is_ok() {
                if client.write_all(&buffer).await.is_err() {
                    break;
                }
            }
        });
        let slot = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = slot.local_addr().unwrap().port();
        drop(slot);
        // A disposable localhost-only SOCKS fixture, not a public route.
        let config = json!({
            "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks",
                "settings":{"auth":"password","users":[{"user":"u","pass":"p"}],"udp":false}}],
            "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
                {"action":"allow", "ip":["127.0.0.1/32"],"port":target_port,"network":"tcp"}]}}]
        });
        let cutoff = crate::now() + 6;
        let mut engine = SupervisedEngine::start(&binary, &config, Some(cutoff), SystemTime::now(), None)
            .await
            .unwrap();
        let mut stream = timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .unwrap()
        .unwrap();
        async fn exchange(stream: &mut TcpStream, input: &[u8], reply: &mut [u8]) {
            stream.write_all(input).await.unwrap();
            stream.read_exact(reply).await.unwrap();
        }
        timeout(Duration::from_secs(2), async {
            let mut answer = [0; 2];
            exchange(&mut stream, &[5, 1, 2], &mut answer).await;
            assert_eq!(answer, [5, 2]);
            exchange(&mut stream, &[1, 1, b'u', 1, b'p'], &mut answer).await;
            assert_eq!(answer, [1, 0]);
            let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
            connect.extend(target_port.to_be_bytes());
            let mut header = [0; 4];
            exchange(&mut stream, &connect, &mut header).await;
            assert_eq!(&header[..3], &[5, 0, 0]);
            let address_bytes = match header[3] {
                1 => 4,
                4 => 16,
                3 => usize::from(stream.read_u8().await.unwrap()),
                value => panic!("unexpected SOCKS address type: {value}"),
            };
            stream
                .read_exact(&mut vec![0; address_bytes + 2])
                .await
                .unwrap();
            let mut echoed = [0; 4];
            exchange(&mut stream, b"live", &mut echoed).await;
            assert_eq!(&echoed, b"live");
        })
        .await
        .unwrap();
        assert!(crate::now() < cutoff);
        let mut byte = [0; 1];
        match timeout(Duration::from_secs(8), stream.read(&mut byte))
            .await
            .unwrap()
        {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected live stream to be cut at expiry, got {other:?}"),
        }
        assert!(crate::now() >= cutoff);
        timeout(Duration::from_secs(2), engine.end.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(engine.observed_end() == Some(End::Expired));
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        assert!(matches!(
            SupervisedEngine::start(&binary, &config, Some(cutoff), SystemTime::now(), None).await,
            Err(EngineError::CutoffReached)
        ));
        timeout(Duration::from_secs(2), echo)
            .await
            .unwrap()
            .unwrap();
    }
}
