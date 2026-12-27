//! Dedicated primary-core process ownership using authenticated local IPC.
//! No shared database, arbitrary commands or caller supplied executable paths.
use crate::local_worker::{
    Account, MAX_FRAME, SocketGuard, accounts, check_dir, check_socket, egid, euid, read_frame,
    write_frame,
};
use connect_hub_domain::{
    Client, Connection, DashboardLogLine, DashboardXrayMetrics, MtprotoUserStats, Protocol,
    RuntimeAction, RuntimePhase, RuntimeStatus, SudokuStats, XrayNetworkPolicy, XrayUsage,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    time::{Instant, timeout},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, String>;
type Rows = Vec<(Connection, Vec<Client>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Sudoku,
    Mtproto,
    Xray,
}
impl Kind {
    pub(crate) fn port_owner(self) -> connect_hub_domain::PortOwnerHint {
        use connect_hub_domain::PortOwnerHint::*;
        match self { Self::Xray=>XrayAccount, Self::Sudoku=>SudokuAccount, Self::Mtproto=>MtprotoAccount }
    }
    fn account(self) -> &'static str {
        match self {
            Self::Sudoku => "connect-hub-re-sudoku",
            Self::Mtproto => "connect-hub-re-mtproto",
            Self::Xray => "connect-hub-re-xray",
        }
    }
    fn dir(self) -> &'static str {
        match self {
            Self::Sudoku => "/run/connect-hub-re-sudoku",
            Self::Mtproto => "/run/connect-hub-re-mtproto",
            Self::Xray => "/run/connect-hub-re-xray",
        }
    }
    fn socket(self) -> &'static str {
        match self {
            Self::Sudoku => "/run/connect-hub-re-sudoku/control.sock",
            Self::Mtproto => "/run/connect-hub-re-mtproto/control.sock",
            Self::Xray => "/run/connect-hub-re-xray/control.sock",
        }
    }
    fn state_dir(self) -> &'static str {
        match self {
            Self::Sudoku => "/var/lib/connect-hub-re-sudoku",
            Self::Mtproto => "/var/lib/connect-hub-re-mtproto",
            Self::Xray => "/var/lib/connect-hub-re-xray",
        }
    }
    fn owns(self, p: Protocol) -> bool {
        match self {
            Self::Sudoku => p == Protocol::Sudoku,
            Self::Mtproto => p == Protocol::Mtproto,
            Self::Xray => matches!(
                p,
                Protocol::Vless
                    | Protocol::Vmess
                    | Protocol::Trojan
                    | Protocol::Socks
                    | Protocol::Http
                    | Protocol::Shadowsocks
            ),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationSpec {
    pub origin: String,
    pub trojan: bool,
    pub vmess: bool,
    pub grpc: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status {},
    Stats {},
    Describe {},
    Logs {},
    Ports {},
    Usage {},
    Online {},
    Metrics {},
    // Private IPC only: never return a credential-derived digest over HTTP.
    Reconcile { candidate: Option<[u8; 32]> },
    Preflight { rows: Rows, policy: Option<XrayNetworkPolicy> },
    Action {
        action: RuntimeAction,
        rows: Rows,
        policy: Option<XrayNetworkPolicy>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum Reply {
    Status(RuntimeStatus),
    Sudoku(SudokuStats),
    Mtproto(Vec<MtprotoUserStats>),
    Description {
        binary: PathBuf,
        publication: Option<PublicationSpec>,
        allow_sudoku_wildcard: bool,
    },
    Logs(Vec<DashboardLogLine>),
    Ports { namespace: Option<(u64,u64)>, observation: connect_hub_domain::WorkerPortObservation },
    Usage(Option<XrayUsage>),
    Online(Option<Vec<String>>),
    Metrics(Option<DashboardXrayMetrics>),
    Error(String),
}

fn allowed(kind: Kind, rows: &Rows) -> bool {
    !rows.is_empty()
        && rows.len() <= if kind == Kind::Xray { 128 } else { 1 }
        && rows.iter().all(|(r, c)| {
            r.config.enabled
                && kind.owns(r.config.protocol)
                && c.len() <= 512
                && c.iter()
                    .all(|u| u.connection_id == r.id && u.config.enabled)
        })
}

// This identifies the original desired set, including credentials that may
// later be safely pruned by expiry recovery. It stays in the private worker
// journal and authenticated IPC, never public status or logs.
fn fingerprint(kind: Kind, rows: &Rows, policy: Option<&XrayNetworkPolicy>, publication: Option<&PublicationSpec>) -> Result<[u8;32]> {
    use sha2::{Digest, Sha256};
    let mut value = serde_json::to_value((kind, rows, policy, publication))
        .map_err(|_| "cannot encode candidate identity")?;
    value.sort_all_objects();
    let encoded = Zeroizing::new(serde_json::to_vec(&value)
        .map_err(|_| "cannot encode candidate identity")?);
    Ok(Sha256::digest(encoded.as_slice()).into())
}

fn selected_rows(kind: Kind, snapshot: &Rows) -> Result<Rows> {
    let mut selected = vec![];
    for (record, clients) in snapshot {
        if !record.config.enabled || !kind.owns(record.config.protocol) { continue; }
        if snapshot.iter().any(|(r, _)| r.id != record.id && r.config.enabled && r.config.port == record.config.port) {
            return Err("worker port conflicts with another enabled connection".into());
        }
        if clients.len() > 512 { return Err("worker client limit exceeded".into()); }
        let mut clients: Vec<_> = clients.iter().filter(|c| c.config.enabled).cloned().collect();
        clients.sort_by(|a,b| a.id.cmp(&b.id));
        selected.push((record.clone(), clients));
    }
    selected.sort_by(|a,b| a.0.id.cmp(&b.0.id));
    if !allowed(kind,&selected) { return Err("worker requires enabled endpoints".into()); }
    Ok(selected)
}

/// Linux's boot clock includes suspend and survives a worker restart. It is
/// not a proof of wall time across an OS reboot. If continuity cannot be
/// established, restore only perpetual credentials, never timed credentials.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockAnchor {
    boot: String,
    uptime: i64,
    wall: i64,
}
impl ClockAnchor {
    fn sample() -> Option<Self> {
        use rustix::time::{ClockId, clock_gettime};
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let boot = boot.trim().to_owned();
        uuid::Uuid::parse_str(&boot).ok()?;
        let uptime = clock_gettime(ClockId::Boottime).tv_sec;
        let wall = crate::now();
        (uptime >= 0 && wall > 0).then_some(Self { boot, uptime, wall })
    }

    fn elapsed_wall(&self, current: &Self) -> Option<i64> {
        if self.boot != current.boot || self.uptime > current.uptime || self.wall <= 0 {
            return None;
        }
        self.wall
            .checked_add(current.uptime.checked_sub(self.uptime)?)
    }

    fn trusted_now(&self, current: &Self) -> Option<i64> {
        let minimum = self.elapsed_wall(current)?;
        // Both clocks are sampled at integer-second resolution. A one-second
        // rounding skew is acceptable; never use the lower time for expiry.
        (current.wall >= minimum.saturating_sub(1)).then_some(current.wall.max(minimum))
    }
}

fn recovery_rows(rows: &Rows, trusted_now: Option<i64>) -> Rows {
    rows.iter()
        .filter_map(|(record, users)| {
            let retained: Vec<_> = users
                .iter()
                .filter(|u| {
                    u.config
                        .expires_at
                        .is_none_or(|expiry| trusted_now.is_some_and(|now| expiry > now))
                })
                .cloned()
                .collect();
            // Keep intentionally clientless candidates subject to normal runtime
            // validation; omit only a listener whose entire prior inventory aged out.
            if !users.is_empty() && retained.is_empty() {
                None
            } else {
                Some((record.clone(), retained))
            }
        })
        .collect()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u8,
    kind: Kind,
    recorded_at: i64,
    #[serde(default)]
    clock: Option<ClockAnchor>,
    attempts: u8,
    #[serde(default)]
    desired_fingerprint: Option<[u8; 32]>,
    rows: Rows,
    policy: Option<XrayNetworkPolicy>,
    publication: Option<PublicationSpec>,
}
const MAX_ATTEMPTS: u8 = 3;
impl Intent {
    fn fingerprint(&self) -> Result<[u8; 32]> {
        self.desired_fingerprint.map(Ok).unwrap_or_else(||
            fingerprint(self.kind, &self.rows, self.policy.as_ref(), self.publication.as_ref()))
    }
    fn valid(&self, kind: Kind) -> bool {
        self.version == 1
            && self.kind == kind
            && self.attempts <= MAX_ATTEMPTS
            && allowed(kind, &self.rows)
            && (self.policy.is_some() == (kind == Kind::Xray))
    }
}
struct Journal {
    dir: PathBuf,
}
impl Journal {
    fn trusted(dir: &Path, worker: Account) -> Result<Self> {
        let meta =
            std::fs::symlink_metadata(dir).map_err(|_| "worker state directory unavailable")?;
        if !meta.is_dir()
            || meta.uid() != worker.uid
            || meta.gid() != worker.gid
            || meta.mode() & 0o777 != 0o700
            || dir.canonicalize().ok().as_deref() != Some(dir)
        {
            return Err("invalid worker state directory".into());
        }
        Ok(Self { dir: dir.into() })
    }
    fn path(&self) -> PathBuf {
        self.dir.join("intent.json")
    }
    fn load(&self, kind: Kind) -> Result<Option<Intent>> {
        let path = self.path();
        let m = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot inspect worker intent".into()),
        };
        if !m.is_file()
            || m.uid() != euid()
            || m.mode() & 0o777 != 0o600
            || m.len() > MAX_FRAME as u64
        {
            return Err("invalid worker intent file".into());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .map_err(|_| "cannot open worker intent")?
            .take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read worker intent")?;
        if bytes.len() > MAX_FRAME {
            return Err("oversized worker intent".into());
        }
        let intent: Intent = serde_json::from_slice(&bytes).map_err(|_| "invalid worker intent")?;
        if !intent.valid(kind) {
            return Err("invalid worker intent version or scope".into());
        }
        Ok(Some(intent))
    }
    fn sync_dir(&self) -> Result<()> {
        std::fs::File::open(&self.dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| "cannot sync worker state directory".into())
    }
    fn save(&self, intent: Option<&Intent>) -> Result<()> {
        if let Some(intent) = intent {
            let bytes = Zeroizing::new(
                serde_json::to_vec(intent).map_err(|_| "cannot encode worker intent")?,
            );
            if bytes.len() > MAX_FRAME {
                return Err("oversized worker intent".into());
            }
            let mut file = tempfile::NamedTempFile::new_in(&self.dir)
                .map_err(|_| "cannot create worker intent")?;
            std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(|_| "cannot protect worker intent")?;
            file.write_all(&bytes)
                .and_then(|_| file.as_file().sync_all())
                .map_err(|_| "cannot write worker intent")?;
            file.persist(self.path())
                .map_err(|_| "cannot commit worker intent")?;
        } else {
            match std::fs::remove_file(self.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot clear worker intent".into()),
            }
        }
        self.sync_dir()
    }
}
enum Engine {
    Sudoku(crate::sudoku::SudokuRuntime),
    Mtproto(crate::mtproto::MtprotoRuntime),
    Xray(crate::runtime::Runtime),
}
impl Engine {
    fn status(&mut self) -> RuntimeStatus {
        match self {
            Self::Sudoku(r) => r.status(),
            Self::Mtproto(r) => r.status(),
            Self::Xray(r) => r.status(),
        }
    }
    async fn action(
        &mut self,
        rows: &Rows,
        policy: Option<&XrayNetworkPolicy>,
        action: RuntimeAction,
    ) -> Result<RuntimeStatus> {
        match self {
            Self::Sudoku(r) => r.action_with_rows(rows, action).await,
            Self::Mtproto(r) => r.action_with_rows(rows, action).await,
            Self::Xray(r) => {
                r.action_with_snapshot(rows, &policy.cloned().unwrap_or_default(), action)
                    .await
            }
        }
    }
    async fn stats(&mut self) -> Result<Reply> {
        match self {
            Self::Sudoku(r) => r.stats().await.map(Reply::Sudoku),
            Self::Mtproto(r) => r.stats().await.map(Reply::Mtproto),
            Self::Xray(_) => Err("use Xray statistics requests".into()),
        }
    }
    async fn xray_stats(&mut self, request: Request) -> Result<Reply> {
        let Self::Xray(r) = self else {
            return Err("not an Xray worker".into());
        };
        let Some((generation, reader, started_at)) = r.usage_reader() else {
            return Ok(match request {
                Request::Usage {} => Reply::Usage(None),
                Request::Online {} => Reply::Online(None),
                Request::Metrics {} => Reply::Metrics(None),
                _ => return Err("invalid Xray statistics operation".into()),
            });
        };
        let result = match request {
            Request::Usage {} => Reply::Usage(Some(reader.read(started_at).await?)),
            Request::Online {} => Reply::Online(Some(reader.online().await?)),
            Request::Metrics {} => Reply::Metrics(Some(reader.system_metrics().await?)),
            _ => return Err("invalid Xray statistics operation".into()),
        };
        if !r.usage_is_current(&generation) {
            return Err("Xray generation changed".into());
        }
        Ok(result)
    }
}
struct Supervisor {
    kind: Kind,
    engine: Engine,
    journal: Journal,
    intent: Option<Intent>,
    next_retry: Instant,
    journal_failed: bool,
    publication: Option<PublicationSpec>,
    events: std::collections::VecDeque<DashboardLogLine>,
    binary: PathBuf,
    allow_sudoku_wildcard: bool,
    recovery_requires_confirmation: bool,
    configuration_mismatch: bool,
    pending_stop: bool,
}
impl Supervisor {
    fn event(&mut self, priority: u8, message: &'static str) {
        self.events.push_back(DashboardLogLine {
            at: crate::now(),
            priority,
            source: self.kind.account().into(),
            message: message.into(),
        });
        while self.events.len() > 128 {
            self.events.pop_front();
        }
        if priority <= 4 {
            tracing::warn!(engine=?self.kind,message);
        } else {
            tracing::info!(engine=?self.kind,message);
        }
    }
    fn status(&mut self) -> RuntimeStatus {
        let mut status = self.engine.status();
        if self.journal_failed
            || self.recovery_requires_confirmation
            || self.configuration_mismatch
            || self.intent.is_some() && status.phase != RuntimePhase::Running
        {
            status.phase = RuntimePhase::Failed;
            status.message = Some(
                if self.journal_failed {
                    "worker intent storage unavailable; explicit stop required"
                } else if self.configuration_mismatch {
                    "stored configuration differs from committed generation; explicit stop or start required"
                } else if self.recovery_requires_confirmation {
                    "no eligible clients for automatic recovery; explicit stop or start required"
                } else {
                    "desired service is not running; bounded recovery pending or exhausted"
                }
                .into(),
            );
        }
        status
    }
    async fn durable_stop(&mut self) -> Result<RuntimeStatus> {
        // Prefer durable invalidation before stopping. Even if storage has
        // failed, still stop the running child and retry invalidation on tick.
        self.pending_stop = true;
        self.intent = None;
        let cleared = self.journal.save(None);
        let stopped = self.engine.action(&vec![], None, RuntimeAction::Stop).await;
        self.pending_stop = cleared.is_err() || stopped.is_err();
        self.journal_failed = self.pending_stop;
        cleared?;
        stopped
    }
    async fn recover(&mut self) {
        if self.pending_stop {
            if self.durable_stop().await.is_ok() {
                self.event(6, "Pending durable stop completed");
            }
            return;
        }
        if self.journal_failed || self.recovery_requires_confirmation || self.configuration_mismatch {
            return;
        }
        let observed = self.engine.status();
        let Some(mut intent) = self.intent.clone() else {
            return;
        };
        // Preserve the original desired identity before pruning any clients.
        if intent.desired_fingerprint.is_none() {
            match intent.fingerprint() {
                Ok(hash) => intent.desired_fingerprint = Some(hash),
                Err(_) => {
                    let _ = self.durable_stop().await;
                    return;
                }
            }
        }
        if observed.phase==RuntimePhase::Running {
            if let Engine::Xray(runtime)=&mut self.engine {
                match runtime.quota_tick(&intent.rows,&intent.policy.clone().unwrap_or_default()).await {
                    Ok(false)=>{},
                    Ok(true)=>{let _=self.durable_stop().await;self.recovery_requires_confirmation=true;self.event(6,"All eligible Xray quotas exhausted");return;},
                    Err(_)=>{let _=self.durable_stop().await;self.recovery_requires_confirmation=true;self.event(4,"Xray quota enforcement failed; stopped rather than allowing unmetered traffic");return;},
                }
            }
        }
        let current = ClockAnchor::sample();
        let mut trusted_now = intent
            .clock
            .as_ref()
            .and_then(|old| current.as_ref().and_then(|now| old.trusted_now(now)));
        // A published Xray generation explicitly records its monotonic expiry
        // cutoff even if a wall-clock jump has since reverted.
        if observed.message.as_deref() == Some("engine stopped at client expiry") {
            if let Some(now)=trusted_now {
                trusted_now=Some(match &mut self.engine {
                    Engine::Xray(runtime)=>now.max(runtime.publication_now()),
                    Engine::Sudoku(runtime)=>now.max(runtime.expiry_now()),
                    _=>now,
                });
            }
        }
        let retained = recovery_rows(&intent.rows, trusted_now);
        let pruned = retained != intent.rows;

        // A running core must not keep accepting timed credentials when the
        // worker detects lost clock continuity. Expiry itself is enforced by
        // the core/runtime; on an observed rollback stop the old generation
        // before any further recovery. Persist the filtered intent first.
        if observed.phase == RuntimePhase::Running {
            if trusted_now.is_some() || !pruned {
                // Capture a forward clock step with a durable anchor so that a
                // subsequent crash and clock reversal cannot restore old keys.
                if let (Some(old), Some(now)) = (intent.clock.as_ref(), current.as_ref()) {
                    if intent
                        .rows
                        .iter()
                        .any(|(_, users)| users.iter().any(|u| u.config.expires_at.is_some()))
                        && old
                            .elapsed_wall(now)
                            .is_some_and(|min| now.wall > min.saturating_add(1))
                    {
                        intent.clock = current;
                        if self.journal.save(Some(&intent)).is_err() {
                            let _ = self.durable_stop().await;
                        } else {
                            self.intent = Some(intent);
                        }
                    }
                }
                return;
            }
            if self.durable_stop().await.is_err() { return; }
            self.event(
                4,
                "Timed credentials withheld after clock continuity was lost",
            );
            if retained.is_empty() {
                self.recovery_requires_confirmation = true;
                return;
            }
            // Recommit only known-safe records below, never the old snapshot.
            intent.attempts = 0;
        } else if Instant::now() < self.next_retry {
            return;
        }
        if pruned {
            if retained.is_empty() {
                if self.journal.save(None).is_err() {
                    self.journal_failed = true;
                    return;
                }
                self.intent = None;
                self.recovery_requires_confirmation = true;
                self.event(4, "No automatic recovery: all previously active timed credentials are expired or time is unverified");
                return;
            }
            intent.rows = retained;
            self.event(
                6,
                "Recovery candidate excludes expired or time-unverified credentials",
            );
        }
        if observed.message.as_deref() == Some("engine stopped at client expiry") && pruned {
            intent.attempts = 0;
        }
        if intent.attempts >= MAX_ATTEMPTS && !pruned {
            return;
        }
        intent.recorded_at = crate::now();
        intent.clock = current.map(|mut anchor| {
            anchor.wall = anchor.wall.max(trusted_now.unwrap_or(anchor.wall));
            anchor
        });
        if intent.attempts >= MAX_ATTEMPTS {
            if self.journal.save(Some(&intent)).is_err() {
                self.journal_failed = true;
            } else {
                self.intent = Some(intent);
            }
            return;
        }
        intent.attempts += 1;
        if self.journal.save(Some(&intent)).is_err() {
            self.journal_failed = true;
            return;
        }
        self.intent = Some(intent.clone());
        self.next_retry = Instant::now() + Duration::from_secs(10 * u64::from(intent.attempts));
        let records: Vec<_> = intent.rows.iter().map(|(record,_)| record.clone()).collect();
        if crate::ports::check_activation(&records, None).is_err() {
            self.event(4, "Dedicated engine recovery blocked by observed port conflict");
            return;
        }
        if self
            .engine
            .action(&intent.rows, intent.policy.as_ref(), RuntimeAction::Start)
            .await
            .is_err()
        {
            self.event(4, "Dedicated engine recovery failed");
        } else {
            self.event(6, "Dedicated engine restored");
        }
    }
    async fn reconcile(&mut self, candidate: Option<[u8; 32]>) -> Result<Reply> {
        let Some(intent) = &self.intent else {
            return Ok(Reply::Status(self.status()));
        };
        if candidate.is_some_and(|candidate| intent.fingerprint().is_ok_and(|hash| hash == candidate)) {
            return Ok(Reply::Status(self.status()));
        }
        // Never start the replacement automatically. Clearing old intent
        // before stopping also prevents a later worker restart reviving it.
        self.configuration_mismatch = true;
        self.event(4, "Committed generation no longer matches desired database configuration");
        self.durable_stop().await?;
        Ok(Reply::Status(self.status()))
    }
    async fn handle(&mut self, request: Request) -> Result<Reply> {
        match request {
            Request::Status {} => Ok(Reply::Status(self.status())),
            Request::Reconcile { candidate } => self.reconcile(candidate).await,
            Request::Stats {} => self.engine.stats().await,
            Request::Describe {} => Ok(Reply::Description {
                binary: self.binary.clone(),
                publication: self.publication.clone(),
                allow_sudoku_wildcard: self.allow_sudoku_wildcard,
            }),
            Request::Ports {} => {
                let owner=self.kind.port_owner();
                let observation=crate::ports::worker_observation(owner,euid());
                Ok(Reply::Ports { namespace: crate::ports::namespace_identity(), observation })
            },
            Request::Logs {} => {
                let source = match self.kind {
                    Kind::Xray => crate::security::CoreLog::Xray,
                    Kind::Sudoku => crate::security::CoreLog::Sudoku,
                    Kind::Mtproto => crate::security::CoreLog::Telemt,
                };
                let mut lines: Vec<_> = self.events.iter().cloned().collect();
                lines.extend(crate::security::core_events(source));
                lines.sort_by_key(|event|event.at);
                Ok(Reply::Logs(lines))
            },
            Request::Usage {} | Request::Online {} | Request::Metrics {} => {
                self.engine.xray_stats(request).await
            }
            Request::Preflight { rows, policy } => {
                if maintenance() || self.journal_failed || self.pending_stop {
                    return Err("worker maintenance or durable stop pending".into());
                }
                if !allowed(self.kind,&rows)||(self.kind==Kind::Xray)!=policy.is_some() {
                    return Err("invalid worker candidate scope".into());
                }
                self.engine.action(&rows,policy.as_ref(),RuntimeAction::Validate).await?;
                let records:Vec<_>=rows.iter().map(|(record,_)|record.clone()).collect();
                let replacing_uid=(self.engine.status().phase==RuntimePhase::Running).then(euid);
                crate::ports::check_activation(&records,replacing_uid)?;
                Ok(Reply::Status(self.status()))
            }
            Request::Action {
                action,
                rows,
                policy,
            } => {
                if matches!(action, RuntimeAction::Stop) {
                    if !rows.is_empty() || policy.is_some() {
                        return Err("stop does not accept a candidate".into());
                    }
                    // Persist the explicit stop before dropping the child, avoiding
                    // automatic reactivation if the worker crashes during stop.
                    self.recovery_requires_confirmation = false;
                    self.configuration_mismatch = false;
                    return self.durable_stop().await.map(Reply::Status);
                }
                if maintenance() && !matches!(action, RuntimeAction::Validate) {
                    return Err("primary worker package maintenance is active".into());
                }
                if !allowed(self.kind, &rows) || (self.kind == Kind::Xray) != policy.is_some() {
                    return Err("invalid worker candidate scope".into());
                }
                if matches!(action, RuntimeAction::Validate) {
                    return self
                        .engine
                        .action(&rows, policy.as_ref(), action)
                        .await
                        .map(Reply::Status);
                }
                if self.journal_failed {
                    return Err("worker intent storage unavailable; explicit stop required".into());
                }
                if matches!(action, RuntimeAction::Start)
                    && self.engine.status().phase == RuntimePhase::Running
                {
                    return Err("engine is already running".into());
                }
                // Prevalidate the exact candidate before interrupting an active process.
                self.engine
                    .action(&rows, policy.as_ref(), RuntimeAction::Validate)
                    .await?;
                let records: Vec<_> = rows.iter().map(|(record,_)| record.clone()).collect();
                let replacing_uid = (matches!(action, RuntimeAction::Restart) &&
                    self.engine.status().phase == RuntimePhase::Running).then(euid);
                crate::ports::check_activation(&records, replacing_uid)?;
                let desired_fingerprint = fingerprint(self.kind, &rows, policy.as_ref(), self.publication.as_ref())?;
                let previous = self.intent.clone().filter(|old| {
                    old.fingerprint().is_ok_and(|hash| hash == desired_fingerprint)
                });
                if let Err(err) = self.journal.save(None) {
                    self.journal_failed = true;
                    return Err(err);
                }
                self.intent = None;
                self.recovery_requires_confirmation = false;
                self.configuration_mismatch = false;
                match self.engine.action(&rows, policy.as_ref(), action).await {
                    Ok(status) => {
                        let intent = Intent {
                            version: 1,
                            kind: self.kind,
                            recorded_at: crate::now(),
                            clock: ClockAnchor::sample(),
                            attempts: 0,
                            desired_fingerprint: Some(desired_fingerprint),
                            rows,
                            policy,
                            publication: self.publication.clone(),
                        };
                        if self.journal.save(Some(&intent)).is_err() {
                            if self.durable_stop().await.is_err() {
                                return Err("engine start not committed; durable stop pending".into());
                            }
                            return Err("engine start not committed; stopped for safety".into());
                        }
                        self.intent = Some(intent);
                        Ok(Reply::Status(status))
                    }
                    Err(error) => {
                        // Restore only an identical previously active candidate:
                        // a different snapshot might contain revoked credentials.
                        if let Some(old) = previous {
                            if self.journal.save(Some(&old)).is_ok() {
                                self.intent = Some(old);
                                self.recover().await;
                            } else {
                                self.journal_failed = true;
                            }
                        }
                        Err(error)
                    }
                }
            }
        }
    }
}

fn trusted_binary(binary: &Path) -> Result<PathBuf> {
    let p = binary
        .canonicalize()
        .map_err(|_| "worker executable unavailable")?;
    let m = p
        .metadata()
        .map_err(|_| "cannot inspect worker executable")?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.mode() & 0o111 == 0 {
        return Err("worker requires a root-owned executable".into());
    }
    for parent in p.ancestors().skip(1) {
        let m = parent
            .metadata()
            .map_err(|_| "cannot inspect executable parent")?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("worker executable parent is writable or not root-owned".into());
        }
    }
    Ok(p)
}

/// Notify systemd from the main process only, after validating final socket
/// permissions. A separate ExecStartPost causes systemd to re-apply its
/// RuntimeDirectory ownership and can undo the restricted shared group.
fn notify_ready() -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::{
        ffi::OsStrExt,
        net::{SocketAddr, UnixDatagram},
    };
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let bytes = path.as_os_str().as_bytes();
    let address = if bytes.first() == Some(&b'@') {
        SocketAddr::from_abstract_name(&bytes[1..])
    } else {
        SocketAddr::from_pathname(Path::new(&path))
    }
    .map_err(|_| "invalid service notification endpoint")?;
    let socket = UnixDatagram::unbound().map_err(|_| "cannot open service notification socket")?;
    socket
        .send_to_addr(b"READY=1", &address)
        .map_err(|_| "cannot notify service readiness")?;
    Ok(())
}

pub async fn serve(
    kind: Kind,
    binary: PathBuf,
    allow_sudoku_wildcard: bool,
    publication: Option<PublicationSpec>,
) -> Result<()> {
    let (panel, worker) = accounts(kind.account())?;
    if euid() != worker.uid || egid() != worker.gid {
        return Err("run under dedicated unprivileged worker account".into());
    }
    let binary = trusted_binary(&binary)?;
    if kind != Kind::Xray && publication.is_some() {
        return Err("publication only valid for Xray".into());
    }
    let engine = match kind {
        Kind::Sudoku => Engine::Sudoku(crate::sudoku::SudokuRuntime::new(
            Some(binary.clone()),
            allow_sudoku_wildcard,
        ).with_state_dir(Path::new(kind.state_dir()).to_path_buf())),
        Kind::Mtproto => Engine::Mtproto(crate::mtproto::MtprotoRuntime::new(Some(binary.clone())).with_quota_state(Path::new(kind.state_dir()).join("quota-state.json"))),
        Kind::Xray => {
            let mut r = crate::runtime::Runtime::new(Some(binary.clone())).with_quota_state(Path::new(kind.state_dir()).join("quota-state.json"))?;
            if let Some(p) = &publication {
                r.enable_publication(&p.origin, p.trojan, p.vmess, p.grpc)
                    .map_err(|_| "invalid worker Xray publication")?;
            }
            Engine::Xray(r)
        }
    };
    let journal = Journal::trusted(Path::new(kind.state_dir()), worker)?;
    let intent = journal.load(kind)?;
    if intent
        .as_ref()
        .is_some_and(|i| i.publication != publication)
    {
        return Err("worker publication changed; clear prior intent via explicit stop before reconfiguration".into());
    }
    let recovery_requires_confirmation = false;
    let mut supervisor = Supervisor {
        kind,
        engine,
        journal,
        intent,
        next_retry: Instant::now(),
        journal_failed: false,
        publication,
        events: Default::default(),
        binary,
        allow_sudoku_wildcard,
        recovery_requires_confirmation,
        configuration_mismatch: false,
        pending_stop: false,
    };
    check_dir(kind.dir(), panel, worker, true)?;
    std::os::unix::fs::chown(kind.dir(), None, Some(panel.gid))
        .map_err(|_| "cannot assign worker socket directory group")?;
    check_dir(kind.dir(), panel, worker, false)?;
    if std::fs::symlink_metadata(kind.socket()).is_ok() {
        return Err("worker socket already exists".into());
    }
    let listener =
        UnixListener::bind(kind.socket()).map_err(|_| "cannot bind private worker socket")?;
    let guard = SocketGuard::new(kind.socket())?;
    std::os::unix::fs::chown(kind.socket(), None, Some(panel.gid))
        .map_err(|_| "cannot assign worker socket group")?;
    std::fs::set_permissions(kind.socket(), std::fs::Permissions::from_mode(0o660))
        .map_err(|_| "cannot protect worker socket")?;
    check_socket(kind.dir(), kind.socket(), panel, worker)?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot set worker shutdown signal")?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| "cannot set worker interrupt signal")?;
    notify_ready()?;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        let (mut stream, _) = tokio::select! {
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            _=tick.tick()=>{supervisor.recover().await;continue;},
            r=listener.accept()=>r.map_err(|_|"worker accept failed")?,
        };
        if stream.peer_cred().ok().map(|c| c.uid()) != Some(panel.uid) {
            continue;
        }
        let Ok(Ok(request)) = timeout(Duration::from_secs(3), read_frame(&mut stream)).await else {
            continue;
        };
        let lifecycle = matches!(&request, Request::Action { .. });
        let reply = match supervisor.handle(request).await {
            Ok(reply) => {
                if lifecycle {
                    supervisor.event(6, "Core lifecycle request completed");
                }
                reply
            }
            Err(e) => {
                if lifecycle {
                    supervisor.event(4, "Core lifecycle request failed");
                }
                Reply::Error(e)
            }
        };
        let _ = timeout(Duration::from_secs(3), write_frame(&mut stream, &reply)).await;
    }
    // A service shutdown is not an explicit operator Stop from the panel.
    // Preserve committed intent for the next systemd start.
    supervisor
        .engine
        .action(&vec![], None, RuntimeAction::Stop)
        .await?;
    drop(listener);
    drop(guard);
    Ok(())
}

/// Root-only persistent maintenance marker; errors fail closed.
pub(crate) fn maintenance() -> bool {
    match std::fs::symlink_metadata("/etc/connect-hub-re/primary-maintenance") {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Root-managed maintenance runs this as the panel account. Identity,
/// configuration, socket ownership and a genuinely stopped worker are
/// required; a missing/failed controller never counts as idle.
pub async fn validate_update(kind:Kind,candidate:PathBuf,allow_sudoku_wildcard:bool,publication:Option<PublicationSpec>)->Result<()>{
    let (_,worker)=accounts(kind.account())?;
    if euid()!=worker.uid||egid()!=worker.gid{return Err("candidate validation requires dedicated worker account".into())}
    let candidate=trusted_binary(&candidate)?;
    let Some(intent)=Journal::trusted(Path::new(kind.state_dir()),worker)?.load(kind)? else{return Ok(())};
    if intent.publication!=publication{return Err("candidate publication mismatch".into())}
    let mut engine=match kind{
        Kind::Sudoku=>Engine::Sudoku(crate::sudoku::SudokuRuntime::new(Some(candidate),allow_sudoku_wildcard).with_state_dir(Path::new(kind.state_dir()).to_path_buf())),
        Kind::Mtproto=>Engine::Mtproto(crate::mtproto::MtprotoRuntime::new(Some(candidate)).with_quota_state(Path::new(kind.state_dir()).join("quota-state.json"))),
        Kind::Xray=>{let mut runtime=crate::runtime::Runtime::new(Some(candidate)).with_quota_state(Path::new(kind.state_dir()).join("quota-state.json"))?;if let Some(p)=publication{runtime.enable_publication(&p.origin,p.trojan,p.vmess,p.grpc).map_err(|_|"invalid publication")?;}Engine::Xray(runtime)}
    };
    engine.action(&intent.rows,intent.policy.as_ref(),RuntimeAction::Validate).await?;
    Ok(())
}
pub async fn check_status(kind:Kind,binary:PathBuf,allow_sudoku_wildcard:bool,publication:Option<PublicationSpec>)->Result<String>{
    let worker=WorkerClient::connect(kind,&binary,publication,allow_sudoku_wildcard).await?;
    let status=worker.status().await?;
    if !matches!(status.phase,RuntimePhase::Running|RuntimePhase::Stopped){return Err("worker health is not confirmed".into())}
    serde_json::to_string(&(status.phase,status.active_connections)).map_err(|_|"cannot encode worker status".into())
}

pub async fn check_idle(kind: Kind, binary: PathBuf, allow_sudoku_wildcard: bool, publication: Option<PublicationSpec>) -> Result<()> {
    let worker=WorkerClient::connect(kind,&binary,publication,allow_sudoku_wildcard).await?;
    let status=worker.status().await?;
    if status.phase != RuntimePhase::Stopped || status.active_connections != 0 {
        return Err("dedicated worker is not confirmed idle".into());
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct WorkerClient {
    kind: Kind,
    panel: Account,
    worker: Account,
    binary: PathBuf,
    publication: Option<PublicationSpec>,
    allow_sudoku_wildcard: bool,
}
impl WorkerClient {
    pub(crate) async fn connect(
        kind: Kind,
        binary: &Path,
        publication: Option<PublicationSpec>,
        allow_sudoku_wildcard: bool,
    ) -> Result<Self> {
        let (panel, worker) = accounts(kind.account())?;
        if euid() != panel.uid || egid() != panel.gid {
            return Err("worker client must be the packaged panel account".into());
        }
        Ok(Self {
            kind,
            panel,
            worker,
            binary: trusted_binary(binary)?,
            publication,
            allow_sudoku_wildcard,
        })
    }
    async fn call(&self, request: Request) -> Result<Reply> {
        match self.call_raw(Request::Describe {}).await? {
            Reply::Description {
                binary,
                publication,
                allow_sudoku_wildcard,
            } if binary == self.binary
                && publication == self.publication
                && allow_sudoku_wildcard == self.allow_sudoku_wildcard => {}
            _ => return Err("worker root configuration does not match panel configuration".into()),
        }
        self.call_raw(request).await
    }
    async fn call_raw(&self, request: Request) -> Result<Reply> {
        check_socket(self.kind.dir(), self.kind.socket(), self.panel, self.worker)?;
        let seconds = match request {
            Request::Action { .. } | Request::Preflight { .. } | Request::Reconcile { .. } => 120,
            _ => 10,
        };
        let reply = timeout(Duration::from_secs(seconds), async {
            let mut stream = UnixStream::connect(self.kind.socket())
                .await
                .map_err(|_| "worker connection failed")?;
            let cred = stream
                .peer_cred()
                .map_err(|_| "worker identity unavailable")?;
            if cred.uid() != self.worker.uid || cred.gid() != self.worker.gid {
                return Err("unexpected worker identity".into());
            }
            write_frame(&mut stream, &request).await?;
            read_frame::<Reply>(&mut stream).await
        })
        .await
        .map_err(|_| "worker request timed out; state is unknown")??;
        match reply {
            Reply::Error(e) => Err(e),
            v => Ok(v),
        }
    }
    pub(crate) async fn status(&self) -> Result<RuntimeStatus> {
        match self.call(Request::Status {}).await? {
            Reply::Status(r) => Ok(r),
            _ => Err("unexpected worker status response".into()),
        }
    }
    pub(crate) async fn sudoku_stats(&self) -> Result<SudokuStats> {
        match self.call(Request::Stats {}).await? {
            Reply::Sudoku(r) => Ok(r),
            _ => Err("unexpected worker statistics response".into()),
        }
    }
    pub(crate) async fn mtproto_stats(&self) -> Result<Vec<MtprotoUserStats>> {
        match self.call(Request::Stats {}).await? {
            Reply::Mtproto(r) => Ok(r),
            _ => Err("unexpected worker statistics response".into()),
        }
    }
    pub(crate) async fn ports(&self) -> connect_hub_domain::WorkerPortObservation {
        let owner=self.kind.port_owner();
        if let Ok(Reply::Ports { namespace, mut observation })=self.call(Request::Ports {}).await {
            if observation.owner==owner {
                observation.same_namespace_as_panel=namespace.zip(crate::ports::namespace_identity()).map(|(a,b)|a==b);
                return observation;
            }
        }
        connect_hub_domain::WorkerPortObservation{owner,available:false,same_namespace_as_panel:None,
            captured_at:None,tcp4:None,tcp6:None,udp4:None,udp6:None,truncated:false}
    }
    pub(crate) async fn logs(&self) -> Result<Vec<DashboardLogLine>> {
        match self.call(Request::Logs {}).await? {
            Reply::Logs(r) => Ok(r),
            _ => Err("unexpected worker log response".into()),
        }
    }
    pub(crate) async fn usage(&self) -> Result<Option<XrayUsage>> {
        match self.call(Request::Usage {}).await? {
            Reply::Usage(r) => Ok(r),
            _ => Err("unexpected Xray usage response".into()),
        }
    }
    pub(crate) async fn online(&self) -> Result<Option<Vec<String>>> {
        match self.call(Request::Online {}).await? {
            Reply::Online(r) => Ok(r),
            _ => Err("unexpected Xray online response".into()),
        }
    }
    pub(crate) async fn metrics(&self) -> Result<Option<DashboardXrayMetrics>> {
        match self.call(Request::Metrics {}).await? {
            Reply::Metrics(r) => Ok(r),
            _ => Err("unexpected Xray metrics response".into()),
        }
    }
    pub(crate) async fn reconcile(&self, db: &crate::data::Store) -> Result<()> {
        // A stopped/unconfigured controller has no committed active set.
        if matches!(self.status().await?.phase, RuntimePhase::Stopped | RuntimePhase::NotConfigured) {
            return Ok(());
        }
        let candidate = match crate::data::runtime_snapshot_with_policy(db, self.kind == Kind::Xray).await {
            Ok((snapshot, policy)) => selected_rows(self.kind, &snapshot).ok()
                .map(|rows| fingerprint(self.kind, &rows, policy.as_ref(), self.publication.as_ref()))
                .transpose()?,
            // Known invalid persisted configuration is not equivalent to a
            // temporarily unreachable database. Never keep a known stale set.
            Err(crate::data::StoreError::InvalidPersisted | crate::data::StoreError::Validation(_)) => None,
            Err(_) => return Err("cannot read desired configuration; reconciliation deferred".into()),
        };
        match self.call(Request::Reconcile { candidate }).await? {
            Reply::Status(_) => Ok(()),
            _ => Err("unexpected worker reconciliation response".into()),
        }
    }
    pub(crate) fn snapshot_identity(&self,snapshot:&Rows,policy:Option<&XrayNetworkPolicy>)->Result<[u8;32]> {
        fingerprint(self.kind,&selected_rows(self.kind,snapshot)?,policy,self.publication.as_ref())
    }
    pub(crate) async fn desired_identity(&self,db:&crate::data::Store)->Result<[u8;32]> {
        let (snapshot,policy)=crate::data::runtime_snapshot_with_policy(db,self.is_xray()).await.map_err(|_|"cannot read desired configuration")?;
        self.snapshot_identity(&snapshot,policy.as_ref())
    }
    /// Read one authoritative snapshot, compare its full identity with the
    /// exact prevalidated candidate and send those same rows to the worker.
    /// No second database read can silently replace the candidate before IPC.
    pub(crate) async fn start_expected(&self,db:&crate::data::Store,expected:[u8;32])->Result<RuntimeStatus> {
        let (snapshot,policy)=crate::data::runtime_snapshot_with_policy(db,self.is_xray()).await
            .map_err(|_|"cannot read committed worker candidate")?;
        let rows=selected_rows(self.kind,&snapshot)?;
        if fingerprint(self.kind,&rows,policy.as_ref(),self.publication.as_ref())?!=expected {
            return Err("committed desired configuration differs from validated candidate".into());
        }
        match self.call(Request::Action{action:RuntimeAction::Start,rows,policy}).await? {
            Reply::Status(status)=>Ok(status),
            _=>Err("unexpected worker action response".into()),
        }
    }
    pub(crate) async fn preflight_snapshot(&self,snapshot:&Rows,policy:Option<XrayNetworkPolicy>)->Result<()> {
        let rows=selected_rows(self.kind,snapshot)?;
        match self.call(Request::Preflight{rows,policy}).await? {
            Reply::Status(_)=>Ok(()),
            _=>Err("unexpected candidate preflight response".into()),
        }
    }
    pub(crate) async fn validate_snapshot(&self,snapshot:&Rows,policy:Option<XrayNetworkPolicy>)->Result<()> {
        let rows=selected_rows(self.kind,snapshot)?;
        match self.call(Request::Action{action:RuntimeAction::Validate,rows,policy}).await? {
            Reply::Status(_)=>Ok(()),
            _=>Err("unexpected candidate validation response".into()),
        }
    }
    pub(crate) fn is_xray(&self)->bool { self.kind==Kind::Xray }
    pub(crate) async fn action(
        &self,
        db: &crate::data::Store,
        action: RuntimeAction,
    ) -> Result<RuntimeStatus> {
        let (rows, policy) = if matches!(action, RuntimeAction::Stop) {
            (vec![], None)
        } else {
            let (snapshot, policy) = crate::data::runtime_snapshot_with_policy(db, self.kind == Kind::Xray)
                .await.map_err(|_| "cannot read worker candidate")?;
            (selected_rows(self.kind, &snapshot)?, policy)
        };
        match self
            .call(Request::Action {
                action,
                rows,
                policy,
            })
            .await?
        {
            Reply::Status(r) => Ok(r),
            _ => Err("unexpected worker action response".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connect_hub_domain::{ClientDraft, ConnectionDraft};
    fn fixture() -> Rows {
        let r = Connection {
            id: "r".into(),
            created_at: 0,
            updated_at: 0,
            config: ConnectionDraft {
                name: "fixture".into(),
                protocol: Protocol::Sudoku,
                listen: "::".parse().unwrap(),
                port: 23456,
                enabled: true,
                settings: serde_json::json!({}),
            },
        };
        let c = Client {
            id: "c".into(),
            connection_id: r.id.clone(),
            created_at: 0,
            updated_at: 0,
            config: ClientDraft {
                name: "fixture".into(),
                enabled: true,
                quota_bytes: None,
                expires_at: None,
                credentials: serde_json::json!({}),
            },
        };
        vec![(r, vec![c])]
    }
    #[test]
    fn same_boot_clock_continuity_and_expiry_filtering() {
        let start = ClockAnchor {
            boot: "boot-a".into(),
            uptime: 100,
            wall: 1_000,
        };
        let later = ClockAnchor {
            boot: start.boot.clone(),
            uptime: 135,
            wall: 1_035,
        };
        assert_eq!(start.trusted_now(&later), Some(1_035));
        let rollback = ClockAnchor {
            wall: 1_010,
            ..later.clone()
        };
        assert_eq!(start.trusted_now(&rollback), None);
        let reboot = ClockAnchor {
            boot: "boot-b".into(),
            ..later.clone()
        };
        assert_eq!(start.trusted_now(&reboot), None);
        let rounding = ClockAnchor {
            wall: 1_034,
            ..later.clone()
        };
        assert_eq!(start.trusted_now(&rounding), Some(1_035));
        let mut rows = fixture();
        let mut expired = rows[0].1[0].clone();
        expired.id = "expired".into();
        expired.config.expires_at = Some(1_030);
        let mut active = expired.clone();
        active.id = "active".into();
        active.config.expires_at = Some(1_100);
        rows[0].1.extend([expired, active]);
        let valid = recovery_rows(&rows, start.trusted_now(&later));
        assert_eq!(
            valid[0].1.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["c", "active"]
        );
        let safe = recovery_rows(&rows, start.trusted_now(&rollback));
        assert_eq!(
            safe[0].1.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["c"]
        );
        rows[0].1.remove(0);
        assert!(recovery_rows(&rows, None).is_empty());
        // At the expiry boundary the credential is not accepted.
        assert!(recovery_rows(&rows, Some(1_100)).is_empty());
    }
    #[test]
    fn forward_observed_time_cannot_be_rolled_back() {
        let first = ClockAnchor {
            boot: "boot-a".into(),
            uptime: 10,
            wall: 100,
        };
        let advanced = ClockAnchor {
            boot: first.boot.clone(),
            uptime: 11,
            wall: 400,
        };
        assert_eq!(first.trusted_now(&advanced), Some(400));
        let rollback = ClockAnchor {
            boot: first.boot.clone(),
            uptime: 12,
            wall: 102,
        };
        assert_eq!(advanced.trusted_now(&rollback), None);
    }
    #[test]
    fn desired_generation_survives_pruning_but_detects_revocation() {
        let mut rows = fixture();
        let mut timed = rows[0].1[0].clone();
        timed.id = "timed".into();
        timed.config.expires_at = Some(1_100);
        rows[0].1.push(timed);
        let selected = selected_rows(Kind::Sudoku,&rows).unwrap();
        let hash = fingerprint(Kind::Sudoku,&selected,None,None).unwrap();
        let mut intent = Intent {
            version: 1, kind: Kind::Sudoku, recorded_at: 1_000,
            clock: None, attempts: 0, desired_fingerprint: Some(hash),
            rows: selected.clone(), policy: None, publication: None,
        };
        intent.rows = recovery_rows(&intent.rows,Some(1_100));
        assert_eq!(intent.rows[0].1.len(),1);
        assert_eq!(intent.fingerprint().unwrap(),hash);
        // A disabled or modified credential must change the desired identity.
        rows[0].1[0].config.enabled = false;
        let revoked = selected_rows(Kind::Sudoku,&rows).unwrap();
        assert_ne!(fingerprint(Kind::Sudoku,&revoked,None,None).unwrap(),hash);
        rows[0].1[0].config.enabled = true;
        rows[0].1[0].config.credentials = serde_json::json!({"key":"other-fixture-key"});
        let changed = selected_rows(Kind::Sudoku,&rows).unwrap();
        assert_ne!(fingerprint(Kind::Sudoku,&changed,None,None).unwrap(),hash);
        // Database row ordering cannot produce a false mismatch.
        let mut reversed = selected.clone();
        reversed[0].1.reverse();
        assert_eq!(fingerprint(Kind::Sudoku,&selected_rows(Kind::Sudoku,&reversed).unwrap(),None,None).unwrap(),hash);
        // Old journals can be read conservatively but cannot assert the
        // original desired identity once credentials have been pruned.
        intent.desired_fingerprint = None;
        assert_ne!(intent.fingerprint().unwrap(),hash);
    }
    #[tokio::test]
    async fn stop_retries_durable_invalidation_after_storage_failure() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal { dir: dir.path().into() };
        // A directory at the intent file path makes removal fail, regardless
        // of the current user's filesystem privilege.
        std::fs::create_dir(journal.path()).unwrap();
        let mut worker = Supervisor {
            kind: Kind::Sudoku,
            engine: Engine::Sudoku(crate::sudoku::SudokuRuntime::new(Some("/missing-fixture-executable".into()), true)),
            journal,
            intent: None,
            next_retry: Instant::now(),
            journal_failed: false,
            publication: None,
            events: Default::default(),
            binary: "/missing-fixture-executable".into(),
            allow_sudoku_wildcard: true,
            recovery_requires_confirmation: false,
            configuration_mismatch: false,
            pending_stop: false,
        };
        assert!(worker.durable_stop().await.is_err());
        assert!(worker.pending_stop);
        assert!(worker.journal_failed);
        assert_eq!(worker.status().phase,RuntimePhase::Failed);
        std::fs::remove_dir(worker.journal.path()).unwrap();
        worker.recover().await;
        assert!(!worker.pending_stop);
        assert!(!worker.journal_failed);
        assert_eq!(worker.status().phase,RuntimePhase::Stopped);
    }
    #[test]
    fn typed_handshake_and_status_roundtrip() {
        let request = serde_json::to_vec(&Request::Describe {}).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Request>(&request).unwrap(),
            Request::Describe {}
        ));
        let reply = Reply::Description {
            binary: "/usr/lib/connect-hub-re/core".into(),
            publication: None,
            allow_sudoku_wildcard: true,
        };
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Reply>(&encoded).unwrap(),
            Reply::Description {
                allow_sudoku_wildcard: true,
                publication: None,
                ..
            }
        ));
        let reply = Reply::Status(RuntimeStatus {
            phase: RuntimePhase::Stopped,
            active_connections: 0,
            started_at: None,
            message: None,
        });
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Reply>(&encoded).unwrap(),
            Reply::Status(RuntimeStatus {
                phase: RuntimePhase::Stopped,
                ..
            })
        ));
    }
    #[test]
    fn scope_and_atomic_intent() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal {
            dir: dir.path().into(),
        };
        let rows = fixture();
        assert!(allowed(Kind::Sudoku, &rows));
        assert!(!allowed(Kind::Mtproto, &rows));
        let intent = Intent {
            version: 1,
            kind: Kind::Sudoku,
            recorded_at: crate::now(),
            clock: None,
            attempts: 1,
            desired_fingerprint: None,
            rows,
            policy: None,
            publication: None,
        };
        assert!(journal.load(Kind::Sudoku).unwrap().is_none());
        journal.save(Some(&intent)).unwrap();
        assert_eq!(
            journal.load(Kind::Sudoku).unwrap().unwrap().rows,
            intent.rows
        );
        assert!(journal.load(Kind::Mtproto).is_err());
        assert_eq!(journal.path().metadata().unwrap().mode() & 0o777, 0o600);
        journal.save(None).unwrap();
        assert!(journal.load(Kind::Sudoku).unwrap().is_none());
    }
    #[test]
    fn invalid_candidate_cannot_be_restored() {
        let mut rows = fixture();
        rows[0].1[0].connection_id = "other".into();
        assert!(!allowed(Kind::Sudoku, &rows));
        let intent = Intent {
            version: 1,
            kind: Kind::Sudoku,
            recorded_at: 0,
            clock: None,
            attempts: MAX_ATTEMPTS + 1,
            desired_fingerprint: None,
            rows: fixture(),
            policy: None,
            publication: None,
        };
        assert!(!intent.valid(Kind::Sudoku));
    }
}
