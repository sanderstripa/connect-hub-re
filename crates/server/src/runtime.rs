//! A single operator-configured engine owned by the web control plane.
use crate::{
    data::Store,
    xray::{self, EngineError, RunningEngine},
};
use connect_hub_domain::{RuntimeAction, RuntimePhase, RuntimeStatus};
use std::{
    path::{Path, PathBuf},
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
struct ExpiryClock {
    wall: SystemTime,
    at: Instant,
}
impl ExpiryClock {
    fn new() -> Self {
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

    fn sample(&mut self) -> SystemTime {
        self.observe(SystemTime::now(), Instant::now())
    }

    fn record_cutoff(&mut self, unix_cutoff: i64) {
        if let Ok(wall) = wall_deadline(unix_cutoff) {
            self.observe(wall, Instant::now());
        }
    }
}

struct Deadline {
    wall: SystemTime,
    monotonic: Instant,
}
impl Deadline {
    fn new(unix: i64, effective_now: SystemTime) -> Result<Self, EngineError> {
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
    fn elapsed(&self) -> bool {
        SystemTime::now() >= self.wall || Instant::now() >= self.monotonic
    }
    async fn wait(&self) {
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

struct SupervisedEngine {
    stop: Option<oneshot::Sender<()>>,
    end: watch::Receiver<Option<End>>,
    task: JoinHandle<End>,
    unix_cutoff: Option<i64>,
}
impl SupervisedEngine {
    async fn start(
        binary: &Path,
        config: &serde_json::Value,
        unix_cutoff: Option<i64>,
        effective_now: SystemTime,
    ) -> Result<Self, EngineError> {
        let deadline = unix_cutoff
            .map(|cutoff| Deadline::new(cutoff, effective_now))
            .transpose()?;
        let mut child = RunningEngine::launch(binary, config, || {
            deadline.as_ref().is_none_or(|cutoff| !cutoff.elapsed())
        })
        .await?;
        let (stop, mut stop_requested) = oneshot::channel();
        let (report, end) = watch::channel(None);
        // Own the child independently of the HTTP/configuration mutex. No API read,
        // disconnected client, or candidate validation can delay expiry.
        let task = tokio::spawn(async move {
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
        let result = Self {
            stop: Some(stop),
            end,
            task,
            unix_cutoff,
        };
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
    status: RuntimeStatus,
    expiry_clock: ExpiryClock,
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
            expiry_clock: ExpiryClock::new(),
            status: RuntimeStatus {
                phase,
                active_connections: 0,
                started_at: None,
                message: None,
            },
        }
    }

    pub fn enable_publication(
        &mut self,
        origin: &str,
        trojan: bool,
        vmess: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.binary.is_some() && self.engine.is_none(),
            "configure Xray before enabling publication"
        );
        self.publication = Some(xray::publication::Publication::with_routes(
            origin, trojan, vmess,
        )?);
        Ok(())
    }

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
            let cutoff = self.engine.take().and_then(|engine| engine.unix_cutoff);
            self.record_stop(reason, cutoff);
            let (phase, message) = match reason {
                End::Expired => (
                    RuntimePhase::Stopped,
                    "engine stopped at client expiry; reconcile expired clients before starting again",
                ),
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

    pub fn running(&mut self) -> bool {
        self.status().phase == RuntimePhase::Running
    }

    pub async fn action(
        &mut self,
        db: &Store,
        action: RuntimeAction,
    ) -> Result<RuntimeStatus, String> {
        self.status();
        let binary = self
            .binary
            .clone()
            .ok_or("engine executable is not configured")?;
        if matches!(action, RuntimeAction::Stop) {
            self.stop_owned_engine().await?;
            self.clear(RuntimePhase::Stopped, None);
            return Ok(self.status());
        }
        if matches!(action, RuntimeAction::Start) && self.running() {
            return Err("engine is already running".into());
        }
        let records = xray::stored_records(db)
            .await
            .map_err(|_| "could not read configuration")?;
        let now = if self.publication.is_some() {
            self.publication_now()
        } else {
            crate::now()
        };
        let (config, cutoff) = match &self.publication {
            Some(deployment) => deployment.plan(&records, now),
            None => xray::render_local(&records, now).map(|config| (config, None)),
        }
        .map_err(|err| err.to_string())?;
        // Never interrupt the old process merely because a candidate is invalid.
        xray::verify(&binary, &config)
            .await
            .map_err(|err| err.to_string())?;
        if matches!(action, RuntimeAction::Validate) {
            let mut observed = self.status();
            observed.message = Some("engine accepted the candidate configuration".into());
            return Ok(observed);
        }
        self.stop_owned_engine().await?;
        self.clear(RuntimePhase::Stopped, None);
        // Re-sample after validation and old-process shutdown. This also accounts
        // for an expiry observed while those operations were in flight.
        let effective_now = self.expiry_clock.sample();
        match SupervisedEngine::start(&binary, &config, cutoff, effective_now).await {
            Ok(engine) => {
                self.engine = Some(engine);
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
        let mut engine = SupervisedEngine::start(&binary, &config, Some(cutoff), SystemTime::now())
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
            SupervisedEngine::start(&binary, &config, Some(cutoff), SystemTime::now()).await,
            Err(EngineError::CutoffReached)
        ));
        timeout(Duration::from_secs(2), echo)
            .await
            .unwrap()
            .unwrap();
    }
}
