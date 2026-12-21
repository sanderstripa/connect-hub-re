//! A single operator-configured engine owned by the web control plane.
use crate::xray::{self, RunningEngine};
use connect_hub_domain::{RuntimeAction, RuntimePhase, RuntimeStatus};
use std::path::PathBuf;
use crate::data::Store;

pub struct Runtime {
    binary: Option<PathBuf>,
    engine: Option<RunningEngine>,
    publication: Option<xray::publication::Publication>,
    status: RuntimeStatus,
}
impl Runtime {
    pub fn new(binary: Option<PathBuf>) -> Self {
        let phase=if binary.is_some(){RuntimePhase::Stopped}else{RuntimePhase::NotConfigured};
        Self {binary,engine:None,publication:None,status:RuntimeStatus{phase,active_connections:0,started_at:None,message:None}}
    }
    pub fn enable_publication(&mut self, origin: &str, trojan: bool, vmess: bool) -> anyhow::Result<()> {
        anyhow::ensure!(self.binary.is_some() && self.engine.is_none(), "configure Xray before enabling publication");
        self.publication = Some(xray::publication::Publication::with_routes(origin, trojan, vmess)?);
        Ok(())
    }
    pub fn publication(&self) -> Option<&xray::publication::Publication> {
        self.publication.as_ref()
    }
    fn clear(&mut self, phase: RuntimePhase, message: Option<String>) {
        self.status=RuntimeStatus{phase,active_connections:0,started_at:None,message};
    }
    pub fn status(&mut self) -> RuntimeStatus {
        if let Some(engine)=self.engine.as_mut() {
            if engine.exited().unwrap_or(true) {
                self.engine=None;
                self.clear(RuntimePhase::Failed,Some("engine process exited or could not be observed".into()));
            }
        }
        self.status.clone()
    }
    pub fn running(&mut self) -> bool { self.status().phase==RuntimePhase::Running }
    pub async fn action(&mut self, db: &Store, action: RuntimeAction) -> Result<RuntimeStatus,String> {
        self.status();
        let binary=self.binary.clone().ok_or("engine executable is not configured")?;
        if matches!(action,RuntimeAction::Stop) {
            if let Some(engine)=self.engine.as_mut() { engine.stop().await.map_err(|_|"could not stop engine")?; }
            self.engine=None;
            self.clear(RuntimePhase::Stopped,None);
            return Ok(self.status());
        }
        if matches!(action,RuntimeAction::Start) && self.running() {return Err("engine is already running".into());}
        let records=xray::stored_records(db).await.map_err(|_|"could not read configuration")?;
        let config = match &self.publication {
            Some(deployment) => deployment.render(&records, crate::now()),
            None => xray::render_local(&records, crate::now()),
        }.map_err(|err|err.to_string())?;
        // Never interrupt the old process merely because a candidate is invalid.
        xray::verify(&binary,&config).await.map_err(|err|err.to_string())?;
        if matches!(action,RuntimeAction::Validate) {
            let mut observed=self.status();
            observed.message=Some("engine accepted the candidate configuration".into());
            return Ok(observed);
        }
        // While running, API writes are locked out, so a restart uses the same
        // stored configuration. A failed restart must be shown as failed.
        if let Some(engine)=self.engine.as_mut() {engine.stop().await.map_err(|_|"could not stop engine")?;}
        self.engine=None;
        self.clear(RuntimePhase::Stopped,None);
        match RunningEngine::start(&binary,&config).await {
            Ok(engine)=>{
                self.engine=Some(engine);
                self.status=RuntimeStatus{phase:RuntimePhase::Running,active_connections:config["inbounds"].as_array().map_or(0,Vec::len),started_at:Some(crate::now()),message:None};
                Ok(self.status())
            }
            Err(err)=>{
                let message=err.to_string();
                self.clear(RuntimePhase::Failed,Some(message.clone()));
                Err(message)
            }
        }
    }
}
