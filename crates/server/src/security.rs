//! Local operator security controls and read-only, administrator-only status.
//! The web process never reads the journal, accesses the fail2ban socket or runs as root.
use connect_hub_domain::ServerSecurityStatus;

fn unavailable(state: &str) -> ServerSecurityStatus {
    ServerSecurityStatus { state: state.into(), checked_at: None, ssh: None, guard: None, guard_control_available:false }
}

pub fn status() -> ServerSecurityStatus {
    #[cfg(target_os = "linux")]
    { let mut out=linux::read_snapshot().unwrap_or_else(|| unavailable("unavailable")); out.guard_control_available=linux::control_socket().is_ok();out }
    #[cfg(not(target_os = "linux"))]
    { unavailable("unavailable") }
}

// A bounded in-process journal for real panel lifecycle/actions, available even
// before the privileged collector's first refresh. No user names, tokens,
// request bodies, connection addresses or other secret fields enter this buffer.
static PANEL_EVENTS:std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<connect_hub_domain::DashboardLogLine>>>=std::sync::OnceLock::new();
pub fn panel_event(priority:u8,message:&'static str){record_event(priority,"Connect Hub RE",message.to_owned());}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreLog { Xray, Sudoku, Telemt }
impl CoreLog {
    fn source(self) -> &'static str { match self {
        Self::Xray => "Xray", Self::Sudoku => "Sudoku", Self::Telemt => "MTProto",
    }}
}
/// Classify core output into fixed categories. Never keep raw output,
/// including arbitrary addresses, paths, user labels, IDs or secrets.
pub(crate) fn core_diagnostic(core: CoreLog, line: &str) {
    if line.len() > 1000 { return; }
    let lower = line.to_ascii_lowercase();
    let startup = lower.starts_with("failed to start:") || lower.contains("startup failed");
    let (priority, reason) = if lower.contains("address already in use") {
        (3, "listener address already in use")
    } else if lower.contains("operation not permitted") || lower.contains("permission denied") {
        (3, "operating system denied access")
    } else if lower.contains("cannot assign requested address") {
        (3, "listener address unavailable")
    } else if startup {
        (3, "core rejected runtime initialization")
    } else if lower.contains("[error]") || lower.contains("level=error") || lower.contains("error:") || lower.contains(" error ") || lower.contains("fatal") {
        (3, "core reported an error")
    } else if lower.contains("[warning]") || lower.contains("level=warn") || lower.contains(" warn ") || lower.contains("warning:") {
        (4, "core reported a warning")
    } else { return; };
    let source = core.source();
    let message = if startup { format!("{source} startup failed: {reason}") } else { format!("{source}: {reason}") };
    let now = crate::now();
    let Ok(mut lines) = PANEL_EVENTS.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new())).lock() else { return; };
    // Collapse repeated diagnostic categories; a noisy peer cannot erase
    // all administrative lifecycle history by filling the ring buffer.
    if lines.iter().rev().take(128).any(|event| event.source == source && event.message == message &&
        now.saturating_sub(event.at) < 30) { return; }
    lines.push_back(connect_hub_domain::DashboardLogLine { at: now, priority, message, source: source.into() });
    while lines.len() > 1000 { lines.pop_front(); }
}
pub(crate) fn core_events(core: CoreLog) -> Vec<connect_hub_domain::DashboardLogLine> {
    PANEL_EVENTS.get().and_then(|v|v.lock().ok()).map(|v| v.iter().rev()
        .filter(|line|line.source == core.source()).take(128).cloned().collect::<Vec<_>>())
        .map(|mut lines| { lines.reverse(); lines }).unwrap_or_default()
}
/// Bound memory even for an unterminated or very large engine output line.
pub(crate) async fn drain_core_diagnostics(core: CoreLog, mut input: impl tokio::io::AsyncRead + Unpin) {
    use tokio::io::AsyncReadExt;
    let mut buffer = [0u8; 1024];
    let mut line = Vec::with_capacity(1000);
    let mut overflow = false;
    loop {
        let Ok(n) = input.read(&mut buffer).await else { break; };
        if n == 0 { break; }
        for &byte in &buffer[..n] {
            if byte == b'\n' {
                if !overflow { if let Ok(text) = std::str::from_utf8(&line) { core_diagnostic(core, text); } }
                line.clear(); overflow = false;
            } else if line.len() < 1000 { line.push(byte); } else { overflow = true; }
        }
    }
    if !overflow { if let Ok(text) = std::str::from_utf8(&line) { core_diagnostic(core, text); } }
}
#[cfg(test)]
mod core_log_tests {
    use super::*;
    #[tokio::test]
    async fn all_primary_core_logs_are_bounded_and_do_not_export_raw_lines() {
        let marker = "fixture-secret-address-203.0.113.8";
        for core in [CoreLog::Xray,CoreLog::Sudoku,CoreLog::Telemt] {
            let input = format!("ERROR: {} permission denied\nERROR: {} permission denied\n{}\n[Info] {}\n",
                marker,marker,"x".repeat(4096),marker);
            drain_core_diagnostics(core,input.as_bytes()).await;
            let events=core_events(core);
            let expected=format!("{}: operating system denied access",core.source());
            assert_eq!(events.iter().filter(|e|e.message==expected).count(),1);
            assert!(events.iter().all(|e| !e.message.contains(marker) && e.message.len()<128));
        }
    }
}
fn record_event(priority:u8,source:&'static str,message:String){
    let Ok(mut lines)=PANEL_EVENTS.get_or_init(||std::sync::Mutex::new(std::collections::VecDeque::new())).lock()else{return};
    lines.push_back(connect_hub_domain::DashboardLogLine{at:crate::now(),priority:priority.min(7),message,source:source.into()});
    while lines.len()>1000{lines.pop_front();}
}
pub fn dashboard_logs()->Option<connect_hub_domain::DashboardLogs>{
    #[cfg(target_os="linux")] let snapshot=linux::read_dashboard_logs();
    #[cfg(not(target_os="linux"))] let snapshot:Option<connect_hub_domain::DashboardLogs>=None;
    let live=PANEL_EVENTS.get().and_then(|v|v.lock().ok()).map(|v|v.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
    if snapshot.is_none()&&live.is_empty(){return None;}
    let mut result=snapshot.unwrap_or(connect_hub_domain::DashboardLogs{checked_at:crate::now(),lines:Vec::new()});
    for line in live {
        if !result.lines.iter().any(|other|other.source==line.source&&other.message==line.message&&(other.at-line.at).abs()<=1){result.lines.push(line);}
    }
    result.lines.sort_by_key(|l|l.at);
    if result.lines.len()>1000{result.lines.drain(..result.lines.len()-1000);}
    result.checked_at=crate::now();Some(result)
}

#[cfg(target_os = "linux")]
#[derive(Debug, clap::Subcommand)]
pub enum GuardAction {
    /// Block a specific remote IP in the existing SSH jail.
    Ban { address: std::net::IpAddr },
    /// Remove a specific IP from the existing SSH jail.
    Unban { address: std::net::IpAddr },
    /// Set numeric protection policy on the existing Connect Hub-managed SSH jail.
    Configure {
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..=100))]
        max_retry: u32,
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..=86400))]
        find_time: u32,
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..=604800))]
        ban_time: u32,
        #[arg(long, action=clap::ArgAction::Set)]
        incremental: bool,
    },
    /// Enable the existing Connect Hub-managed SSH jail.
    Enable,
    /// Disable only the existing Connect Hub-managed SSH jail.
    Disable,
}

#[cfg(target_os="linux")]
mod linux {
    use super::*;
    use connect_hub_domain::{SshFailureWindow, SshFailureSource, SshJournalSummary, SshGuardStatus, SshGuardChange};
    use std::{collections::{BTreeMap,BTreeSet}, fs, io::{Read,Write,IsTerminal}, net::IpAddr,
        os::unix::fs::{FileTypeExt,MetadataExt,PermissionsExt}, path::Path, process::Stdio, time::Duration};
    use tokio::{io::AsyncReadExt, net::{UnixListener, UnixStream}, process::Command, time::timeout};

    const DIR: &str = "/run/connect-hub-re-security";
    const SNAPSHOT: &str = "/run/connect-hub-re-security/status.json";
    const JAIL: &str = "/etc/fail2ban/jail.d/91-connect-hub-re-sshd.local";
    const GUARD_DIR: &str = "/run/connect-hub-re-guard";
    const GUARD_SOCKET: &str = "/run/connect-hub-re-guard/control.sock";
    const F2B: &str = "/usr/bin/fail2ban-client";
    const JOURNAL_LIMIT: usize = 50_000;
    const FILE_LIMIT: u64 = 512 * 1024;

    async fn command(exe:&str, args:&[&str], max:u64, seconds:u64) -> Option<String> {
        timeout(Duration::from_secs(seconds), async {
            let mut child=Command::new(exe).args(args).env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL","C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
                .kill_on_drop(true).spawn().ok()?;
            let mut out=Vec::new();
            child.stdout.take()?.take(max+1).read_to_end(&mut out).await.ok()?;
            if out.len() as u64>max || !child.wait().await.ok()?.success() {return None;}
            String::from_utf8(out).ok()
        }).await.ok().flatten()
    }

    fn failure_address(message:&str) -> Option<IpAddr> {
        // Count only canonical OpenSSH failed-authentication messages, not
        // "Invalid user" duplicates, arbitrary user input or disconnects.
        if !["Failed password for ","Failed publickey for ","Failed keyboard-interactive/pam for "]
            .iter().any(|prefix|message.starts_with(prefix)) {return None;}
        let (_,tail)=message.rsplit_once(" from ")?;
        let mut words=tail.split_ascii_whitespace();
        let address:IpAddr=words.next()?.parse().ok()?;
        if words.next()? != "port" || words.next()?.parse::<u16>().ok()? == 0 {return None;}
        // OpenSSH adds a colon before the public-key algorithm/fingerprint.
        match words.next()? {
            "ssh2" => (),
            "ssh2:" if message.starts_with("Failed publickey for ") && words.next().is_some() => (),
            _ => return None,
        }
        Some(address)
    }

    fn summarize(data:&str, now:i64)->Option<SshJournalSummary> {
        let mut totals=[0_u64;3];
        let mut unique:[BTreeSet<IpAddr>;3]=Default::default();
        let mut sources:BTreeMap<IpAddr,(u64,i64)>=BTreeMap::new();
        let mut lines=0;let mut day_chart=vec![0u64;24];let mut previous_day=0u64;let mut last_failure:Option<i64>=None;
        for line in data.lines() {
            lines+=1;
            if lines>JOURNAL_LIMIT {return None;}
            let row:serde_json::Value=serde_json::from_str(line).ok()?;
            if !matches!(row.get("_COMM").and_then(|v|v.as_str()),Some("sshd"|"sshd-session"|"sshd-auth")) {continue;}
            let Some(message)=row.get("MESSAGE").and_then(|v|v.as_str()) else {continue;};
            let Some(address)=failure_address(message) else {continue;};
            let at=row.get("__REALTIME_TIMESTAMP")?.as_str()?.parse::<i64>().ok()?/1_000_000;
            let age=now.checked_sub(at)?;
            if !(0..=30*86400).contains(&age) {continue;}
            for (i,duration) in [86400,7*86400,30*86400].into_iter().enumerate() {
                if age<=duration {totals[i]+=1;unique[i].insert(address);}
            }
            if age<=86400{let bucket=23-(age.saturating_sub(1)/3600).min(23) as usize;day_chart[bucket]+=1;}
            else if age<=2*86400{previous_day+=1;}
            last_failure=Some(last_failure.map_or(at,|old|old.max(at)));
            let value=sources.entry(address).or_insert((0,at));value.0+=1;value.1=value.1.max(at);
        }
        let window=|i:usize|SshFailureWindow {failures:totals[i],unique_addresses:unique[i].len()};
        let mut sources=sources.into_iter().map(|(address,(failures,last_seen))|SshFailureSource{
            address:address.to_string(),failures,last_seen
        }).collect::<Vec<_>>();
        sources.sort_by(|a,b|b.last_seen.cmp(&a.last_seen).then_with(|| a.address.cmp(&b.address)));
        sources.truncate(100);
        Some(SshJournalSummary{day:window(0),week:window(1),month:window(2),sources,truncated:lines==JOURNAL_LIMIT,
            day_chart:if lines<JOURNAL_LIMIT{day_chart}else{Vec::new()},previous_day_failures:(lines<JOURNAL_LIMIT).then_some(previous_day),last_failure,banned_day:None})
    }

    fn stat_field<'a>(text:&'a str, field:&str)->Option<&'a str> {
        let mut found=text.lines().filter_map(|s|s.split_once(':')).filter(|(k,_)|k.trim_start_matches([' ','\t','|','`','-'])==field);
        let value=found.next()?.1.trim();
        found.next().is_none().then_some(value)
    }

    fn guard_from_status(text:&str)->Option<SshGuardStatus> {
        let current:u64=stat_field(text,"Currently banned")?.parse().ok()?;
        let mut ips=BTreeSet::new();
        for word in stat_field(text,"Banned IP list")?.split_ascii_whitespace() {
            let ip:IpAddr=word.parse().ok()?;
            if !ips.insert(ip) || ips.len()>4096 {return None;}
        }
        if current!=ips.len() as u64 {return None;}
        Some(SshGuardStatus {state:"active".into(),currently_failed:Some(stat_field(text,"Currently failed")?.parse().ok()?),
            total_failed:Some(stat_field(text,"Total failed")?.parse().ok()?),currently_banned:Some(current),
            total_banned:Some(stat_field(text,"Total banned")?.parse().ok()?),
            banned_addresses:ips.into_iter().map(|ip|ip.to_string()).collect(),
            max_retry:None,find_time:None,ban_time:None,incremental:None})
    }

    fn empty_guard(state:&str)->SshGuardStatus {
        SshGuardStatus{state:state.into(),currently_failed:None,total_failed:None,currently_banned:None,total_banned:None,
            banned_addresses:Vec::new(),max_retry:None,find_time:None,ban_time:None,incremental:None}
    }

    async fn query_guard()->SshGuardStatus {
        if !Path::new(F2B).is_file() {return empty_guard("not_installed");}
        if command("/usr/bin/systemctl",&["is-active","--quiet","fail2ban.service"],4096,3).await.is_none() {
            return if command("/usr/bin/systemctl",&["show","-p","ActiveState","--value","fail2ban.service"],4096,3).await
                .is_some_and(|s|matches!(s.trim(),"inactive"|"failed")) {empty_guard("inactive")}else{empty_guard("unknown")};
        }
        let Some(text)=command(F2B,&["status","sshd"],FILE_LIMIT,4).await else {
            return if command(F2B,&["status"],FILE_LIMIT,4).await.and_then(|s|stat_field(&s,"Jail list").map(str::to_owned))
                .is_some_and(|s|!s.split(',').any(|n|n.trim()=="sshd")) {empty_guard("jail_inactive")}else{empty_guard("unknown")};
        };
        let Some(mut out)=guard_from_status(&text) else{return empty_guard("unknown");};
        let (retry,find,ban,increment)=tokio::join!(
            command(F2B,&["get","sshd","maxretry"],4096,4),
            command(F2B,&["get","sshd","findtime"],4096,4),
            command(F2B,&["get","sshd","bantime"],4096,4),
            command(F2B,&["get","sshd","bantime.increment"],4096,4));
        out.max_retry=retry.and_then(|s|s.trim().parse().ok());
        out.find_time=find.and_then(|s|s.trim().parse().ok());
        out.ban_time=ban.and_then(|s|s.trim().parse().ok());
        out.incremental=increment.and_then(|s|match s.trim() {"True"|"true"|"1"=>Some(true),"False"|"false"|"0"|"None"=>Some(false),_=>None});
        out
    }

    fn ban_address(message:&str)->Option<IpAddr>{
        let (_,tail)=message.rsplit_once("[sshd] Ban ")?;
        let mut words=tail.split_ascii_whitespace();let ip=words.next()?.parse().ok()?;
        words.next().is_none().then_some(ip)
    }
    async fn recent_bans()->Option<usize>{
        // Observe only the configured Fail2ban service. Do not equate current bans with 24h history.
        let target=command(F2B,&["get","logtarget"],4096,3).await?;
        if !target.contains("/var/log/fail2ban.log") {
            let text=command("/usr/bin/journalctl",&["-u","fail2ban.service","--since","24 hours ago","-n","50000","--output=json","--output-fields=MESSAGE","--no-pager","--quiet"],16*1024*1024,10).await?;
            if text.lines().count()>=JOURNAL_LIMIT{return None;}
            let ips:BTreeSet<_>=text.lines().filter_map(|line|serde_json::from_str::<serde_json::Value>(line).ok()).filter_map(|v|ban_address(v.get("MESSAGE")?.as_str()?)).collect();
            // Journal can be empty when Fail2ban is not configured to write to it.
            return (!text.trim().is_empty()).then_some(ips.len());
        }
        let cutoff=command("/usr/bin/date",&["--date=24 hours ago","+%Y-%m-%d %H:%M:%S"],64,3).await?;
        let cutoff=cutoff.trim();let mut ips=BTreeSet::new();let mut observed=false;
        for name in ["/var/log/fail2ban.log","/var/log/fail2ban.log.1"]{
            let Ok(fd)=rustix::fs::open(name,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty())else{continue};
            let file=fs::File::from(fd);let meta=file.metadata().ok()?;
            if !meta.is_file()||meta.uid()!=0||meta.len()>16*1024*1024{return None;}
            let mut text=String::new();file.take(16*1024*1024+1).read_to_string(&mut text).ok()?;
            if text.len()>16*1024*1024{return None;}
            for line in text.lines(){let Some(stamp)=line.get(..19)else{continue};if stamp.as_bytes().iter().filter(|b|b.is_ascii_digit()).count()!=14{continue;}observed=true;if stamp>=cutoff{if let Some(ip)=ban_address(line){ips.insert(ip);}}}
        }
        observed.then_some(ips.len())
    }

    fn private_dir()->anyhow::Result<()> {
        let m=fs::symlink_metadata(DIR)?;
        anyhow::ensure!(m.is_dir() && m.uid()==0 && m.mode()&0o777==0o750,"security directory is not the fixed root-owned 0750 runtime directory");
        Ok(())
    }

    pub(super) fn read_snapshot()->Option<ServerSecurityStatus> {
        private_dir().ok()?;
        let m=fs::symlink_metadata(SNAPSHOT).ok()?;
        if !m.is_file() || m.uid()!=0 || m.mode()&0o777!=0o640 || m.len()>FILE_LIMIT {return None;}
        let fd=rustix::fs::open(SNAPSHOT,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW,rustix::fs::Mode::empty()).ok()?;
        let mut bytes=Vec::new();
        fs::File::from(fd).take(FILE_LIMIT+1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64>FILE_LIMIT{return None;}
        let result:ServerSecurityStatus=serde_json::from_slice(&bytes).ok()?;
        let at=result.checked_at?;
        if !(0..=180).contains(&crate::now().checked_sub(at)?) {
            return Some(ServerSecurityStatus{state:"stale".into(),checked_at:Some(at),ssh:None,guard:None,guard_control_available:false});
        }
        (result.state=="measured").then_some(result)
    }

    const DASHBOARD_LOGS:&str="/run/connect-hub-re-security/dashboard-logs.json";
    fn parse_dashboard_logs(text:&str,at:i64)->Option<connect_hub_domain::DashboardLogs>{
        let mut lines=Vec::new();
        for line in text.lines(){
            let Ok(row)=serde_json::from_str::<serde_json::Value>(line)else{continue;};
            let service=row.get("_SYSTEMD_UNIT").and_then(|v|v.as_str())==Some("connect-hub-re.service");
            // Accept systemd-manager lifecycle events only from PID 1 and this exact unit.
            let manager=row.get("_PID").and_then(|v|v.as_str())==Some("1")&&row.get("UNIT").and_then(|v|v.as_str())==Some("connect-hub-re.service");
            if !service&&!manager{continue;}
            let Some(message)=row.get("MESSAGE").and_then(|v|v.as_str())else{continue};
            let Some(timestamp)=row.get("__REALTIME_TIMESTAMP").and_then(|v|v.as_str()).and_then(|s|s.parse::<i64>().ok())else{continue};
            let priority=row.get("PRIORITY").and_then(|v|v.as_str()).and_then(|s|s.parse::<u8>().ok()).unwrap_or(6).min(7);
            // tracing writes stdout at journal INFO priority; respect the explicit
            // level on its own standardized timestamp/level prefix.
            let priority=if service{message.split_ascii_whitespace().nth(1).map(|v|match v{"ERROR"=>3,"WARN"=>4,"INFO"=>6,"DEBUG"|"TRACE"=>7,_=>priority}).unwrap_or(priority)}else{priority};
            let message=message.chars().filter(|c|!c.is_control()||*c=='\n'||*c=='\t').take(1000).collect();
            lines.push(connect_hub_domain::DashboardLogLine{at:timestamp/1_000_000,priority,message,source:if manager{"systemd".into()}else{"Connect Hub RE".into()}});
        }
        if lines.len()>1000{return None;}
        Some(connect_hub_domain::DashboardLogs{checked_at:at,lines})
    }
    pub(super) fn read_dashboard_logs()->Option<connect_hub_domain::DashboardLogs>{
        private_dir().ok()?;
        let m=fs::symlink_metadata(DASHBOARD_LOGS).ok()?;
        if !m.is_file()||m.uid()!=0||m.mode()&0o777!=0o640||m.len()>2*1024*1024{return None;}
        let fd=rustix::fs::open(DASHBOARD_LOGS,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW,rustix::fs::Mode::empty()).ok()?;
        let mut data=Vec::new();fs::File::from(fd).take(2*1024*1024+1).read_to_end(&mut data).ok()?;
        if data.len()>2*1024*1024{return None;}
        let snapshot:connect_hub_domain::DashboardLogs=serde_json::from_slice(&data).ok()?;
        if !(0..=180).contains(&crate::now().checked_sub(snapshot.checked_at)?){return None;}
        Some(snapshot)
    }
    async fn collect_dashboard_logs(at:i64)->anyhow::Result<()>{
        let Some(text)=command("/usr/bin/journalctl",&["-u","connect-hub-re.service","-n","1000","--output=json","--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,_PID,UNIT,__REALTIME_TIMESTAMP","--no-pager","--quiet"],8*1024*1024,8).await else{return Ok(())};
        let Some(snapshot)=parse_dashboard_logs(&text,at)else{return Ok(())};
        let bytes=serde_json::to_vec(&snapshot)?;anyhow::ensure!(bytes.len()<=2*1024*1024,"dashboard logs too large");
        let mut tmp=tempfile::NamedTempFile::new_in(DIR)?;tmp.write_all(&bytes)?;tmp.as_file().set_permissions(fs::Permissions::from_mode(0o640))?;tmp.as_file().sync_all()?;tmp.persist(DASHBOARD_LOGS)?;Ok(())
    }

    pub async fn collect()->anyhow::Result<()> {
        anyhow::ensure!(rustix::process::geteuid().is_root(),"security collection requires root");
        private_dir()?;
        let (logs,guard)=tokio::join!(
            command("/usr/bin/journalctl",&["-u","ssh.service","--since","30 days ago","-n","50000","--output=json","--output-fields=MESSAGE,_COMM,__REALTIME_TIMESTAMP","--no-pager","--quiet"],32*1024*1024,15),
            query_guard());
        let at=crate::now();
        let mut ssh=logs.and_then(|s|summarize(&s,at));
        if let Some(summary)=ssh.as_mut(){summary.banned_day=recent_bans().await;}
        let result=ServerSecurityStatus {state:"measured".into(),checked_at:Some(at),ssh,guard:Some(guard),guard_control_available:false};
        let bytes=serde_json::to_vec(&result)?;
        anyhow::ensure!(bytes.len() as u64<=FILE_LIMIT,"security snapshot too large");
        let mut tmp=tempfile::NamedTempFile::new_in(DIR)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o640))?;
        tmp.as_file().sync_all()?;
        tmp.persist(SNAPSHOT)?;
        // Auxiliary overview journal must not prevent SSH guard status from being updated.
        let _=collect_dashboard_logs(at).await;
        Ok(())
    }

    fn confirm()->anyhow::Result<()> {
        print!("Type APPLY to confirm: ");std::io::stdout().flush()?;
        let mut line=String::new();std::io::stdin().read_line(&mut line)?;
        anyhow::ensure!(line.trim()=="APPLY","cancelled; no change made");Ok(())
    }

    #[derive(Debug,Clone,PartialEq,Eq)]
    struct Policy { enabled:bool, ports:String, max_retry:u32, find_time:u32, ban_time:u32, incremental:bool }
    impl Policy {
        fn render(&self)->String {
            format!("[sshd]\nenabled = {}\nbackend = systemd\nport = {}\nmaxretry = {}\nfindtime = {}\nbantime = {}\nbantime.increment = {}\n",
                self.enabled,self.ports,self.max_retry,self.find_time,self.ban_time,self.incremental)
        }
        fn parse(text:&str)->Option<Self> {
            let mut lines=text.lines();
            if lines.next()? != "[sshd]" {return None;}
            let enabled=match lines.next()? {"enabled = true"=>true,"enabled = false"=>false,_=>return None};
            if lines.next()? != "backend = systemd" {return None;}
            let ports=lines.next()?.strip_prefix("port = ")?.to_owned();
            let parsed=ports.split(',').map(str::parse::<u16>).collect::<Result<Vec<_>,_>>().ok()?;
            if parsed.is_empty() || parsed.len()>32 || parsed.iter().any(|p|*p==0) ||
                parsed.iter().map(u16::to_string).collect::<Vec<_>>().join(",")!=ports{return None;}
            let max_retry=lines.next()?.strip_prefix("maxretry = ")?.parse().ok()?;
            let find_time=lines.next()?.strip_prefix("findtime = ")?.parse().ok()?;
            let ban_time=lines.next()?.strip_prefix("bantime = ")?.parse().ok()?;
            let incremental=match lines.next()? {"bantime.increment = true"=>true,"bantime.increment = false"=>false,_=>return None};
            if lines.next().is_some() || !(1..=100).contains(&max_retry) || !(1..=86400).contains(&find_time) || !(1..=604800).contains(&ban_time){return None;}
            let value=Self{enabled,ports,max_retry,find_time,ban_time,incremental};
            (value.render()==text).then_some(value)
        }
    }

    fn owned_policy()->anyhow::Result<(String,Policy)> {
        let dir=Path::new(JAIL).parent().unwrap();
        for path in [Path::new("/etc/fail2ban"),dir] {
            let m=fs::symlink_metadata(path)?;
            anyhow::ensure!(m.is_dir() && m.uid()==0 && m.mode()&0o022==0,"untrusted fail2ban configuration directory");
        }
        let m=fs::symlink_metadata(JAIL)?;
        anyhow::ensure!(m.is_file() && m.uid()==0 && m.mode()&0o022==0 && m.len()<4096,"not a root-owned Connect Hub SSH jail");
        let original=fs::read_to_string(JAIL)?;
        let policy=Policy::parse(&original).ok_or_else(||anyhow::anyhow!("existing jail is not the exact Connect Hub-managed format; no change made"))?;
        Ok((original,policy))
    }

    fn replace_policy(bytes:&str)->anyhow::Result<()> {
        let mut tmp=tempfile::NamedTempFile::new_in(Path::new(JAIL).parent().unwrap())?;
        tmp.write_all(bytes.as_bytes())?;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp.as_file().sync_all()?;
        tmp.persist(JAIL)?; Ok(())
    }

    async fn apply_policy(original:String,policy:Policy,interactive:bool)->anyhow::Result<()> {
        anyhow::ensure!(command("/usr/bin/systemctl",&["is-active","--quiet","fail2ban.service"],4096,4).await.is_some(),
            "start the installed Fail2ban service locally first");
        let candidate=policy.render();
        if interactive {
            println!("Only the Connect Hub-managed sshd jail will change:\n{candidate}");
            if !policy.enabled {println!("Disabling SSH protection releases the SSH jail's bans. Other jails are not changed.");}
            confirm()?;
        }
        anyhow::ensure!(owned_policy()?.0==original,"SSH jail changed while waiting for confirmation");
        replace_policy(&candidate)?;
        let success=command(F2B,&["-t"],FILE_LIMIT,10).await.is_some() &&
            command(F2B,&["reload","--if-exists","sshd"],FILE_LIMIT,15).await.is_some();
        let actual=query_guard().await;
        let verified=if policy.enabled {actual.state=="active" && actual.max_retry==Some(policy.max_retry.into()) &&
            actual.find_time==Some(policy.find_time.into()) && actual.ban_time==Some(policy.ban_time.into()) &&
            actual.incremental==Some(policy.incremental)} else {actual.state=="jail_inactive"};
        if !success || !verified {
            replace_policy(&original)?;
            anyhow::ensure!(command(F2B,&["reload","--if-exists","sshd"],FILE_LIMIT,15).await.is_some(),
                "new SSH policy rejected; original configuration restored, but SSH jail reload must be checked locally");
            anyhow::bail!("new SSH policy was not verified; original configuration restored");
        }
        if interactive {println!("SSH jail policy applied and verified.");}
        Ok(())
    }
    pub async fn maintain(action:GuardAction)->anyhow::Result<()> {
        anyhow::ensure!(rustix::process::geteuid().is_root(),"SSH guard maintenance requires root");
        anyhow::ensure!(std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::io::stderr().is_terminal(),"SSH guard maintenance requires a trusted interactive terminal");
        let change=match action {
            GuardAction::Ban{address}=>SshGuardChange::Ban{address},
            GuardAction::Unban{address}=>SshGuardChange::Unban{address},
            GuardAction::Configure{max_retry,find_time,ban_time,incremental}=>SshGuardChange::Configure{max_retry,find_time,ban_time,incremental},
            GuardAction::Enable=>SshGuardChange::Enable,
            GuardAction::Disable=>SshGuardChange::Disable,
        };
        change_guard(change,true).await?;
        Ok(())
    }

    async fn change_guard(action:SshGuardChange,interactive:bool)->anyhow::Result<SshGuardStatus> {
        // Web control is explicitly enabled only for the exact root-owned
        // Connect Hub-managed jail. External jail configuration is never adopted.
        if !interactive {owned_policy()?;}
        for path in ["/etc/fail2ban","/etc/fail2ban/jail.d"] {
            let m=fs::symlink_metadata(path)?;
            anyhow::ensure!(m.is_dir() && m.uid()==0 && m.mode()&0o022==0,"untrusted fail2ban configuration directory");
        }
        // Fixed root-owned lock serializes the web service and local terminal.
        let fd=rustix::fs::open("/etc/fail2ban/jail.d/.connect-hub-re-guard.lock",
            rustix::fs::OFlags::CREATE|rustix::fs::OFlags::WRONLY|rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::RUSR|rustix::fs::Mode::WUSR)?;
        let lock=fs::File::from(fd);
        let m=lock.metadata()?;
        anyhow::ensure!(m.is_file() && m.uid()==0 && m.mode()&0o077==0,"invalid SSH guard maintenance lock");
        rustix::fs::flock(&lock,rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_|anyhow::anyhow!("another SSH guard operation is active"))?;
        match action {
            SshGuardChange::Ban{address}|SshGuardChange::Unban{address}=>{
                let ban=matches!(action,SshGuardChange::Ban{..});
                let address=address.to_canonical();
                anyhow::ensure!(!matches!(address,IpAddr::V4(v) if v.is_broadcast()) && !address.is_unspecified() && !address.is_multicast() && (!ban || !address.is_loopback()),
                    "enter a specific remote unicast IP");
                anyhow::ensure!(query_guard().await.state=="active","SSH jail is not active");
                let verb=if ban {"banip"}else{"unbanip"};let ip=address.to_string();
                if interactive {
                    println!("SSH jail: {verb} {ip}. Check that this is not your current management address.");
                    confirm()?;
                }
                anyhow::ensure!(command(F2B,&["set","sshd",verb,&ip],4096,10).await.is_some(),"Fail2ban rejected the operation");
                let status=query_guard().await;
                anyhow::ensure!(status.state=="active" && status.banned_addresses.contains(&ip)==ban,"could not verify the actual SSH ban state");
                if interactive {println!("SSH ban state verified.");}
                return Ok(status);
            }
            SshGuardChange::Configure{max_retry,find_time,ban_time,incremental}=>{
                anyhow::ensure!((1..=100).contains(&max_retry) && (1..=86400).contains(&find_time) &&
                    (1..=604800).contains(&ban_time),"SSH guard parameters out of range");
                let (original,mut policy)=owned_policy()?;
                anyhow::ensure!(policy.enabled,"enable the managed SSH jail before changing parameters");
                policy.max_retry=max_retry;policy.find_time=find_time;policy.ban_time=ban_time;policy.incremental=incremental;
                apply_policy(original,policy,interactive).await?;
            }
            SshGuardChange::Enable|SshGuardChange::Disable=>{
                let (original,mut policy)=owned_policy()?;
                policy.enabled=matches!(action,SshGuardChange::Enable);
                apply_policy(original,policy,interactive).await?;
            }
        }
        Ok(query_guard().await)
    }

    fn control_dir()->anyhow::Result<crate::local_worker::Account> {
        let panel=crate::local_worker::account("connect-hub-re").map_err(anyhow::Error::msg)?;
        let m=fs::symlink_metadata(GUARD_DIR)?;
        anyhow::ensure!(m.is_dir() && m.uid()==0 && m.gid()==panel.gid && m.mode()&0o777==0o750,
            "SSH guard control directory is not root-owned and private");
        Ok(panel)
    }
    pub(super) fn control_socket()->anyhow::Result<crate::local_worker::Account> {
        let panel=control_dir()?;
        let m=fs::symlink_metadata(GUARD_SOCKET)?;
        anyhow::ensure!(m.file_type().is_socket() && m.uid()==0 && m.gid()==panel.gid && m.mode()&0o777==0o660,
            "SSH guard control socket is not root-owned and private");
        Ok(panel)
    }
    type GuardReply=Result<SshGuardStatus,String>;
    async fn read_change(stream:&mut UnixStream)->anyhow::Result<SshGuardChange> {
        let len=stream.read_u32().await? as usize;
        anyhow::ensure!((1..=1024).contains(&len),"invalid SSH guard request size");
        let mut bytes=vec![0;len];stream.read_exact(&mut bytes).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn serve_guard()->anyhow::Result<()> {
        anyhow::ensure!(rustix::process::geteuid().is_root(),"SSH guard service requires root");
        let panel=control_dir()?;
        anyhow::ensure!(crate::local_worker::egid()==panel.gid,"SSH guard service requires the dedicated panel group");
        owned_policy()?;
        // Never unlink an existing socket or use a caller-provided path.
        anyhow::ensure!(fs::symlink_metadata(GUARD_SOCKET).is_err(),"SSH guard control socket already exists");
        let listener=UnixListener::bind(GUARD_SOCKET)?;
        fs::set_permissions(GUARD_SOCKET,fs::Permissions::from_mode(0o660))?;
        let _socket=crate::local_worker::SocketGuard::new(GUARD_SOCKET).map_err(anyhow::Error::msg)?;
        control_socket()?;
        let mut stop=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            let (mut stream,_)=tokio::select!{
                biased;
                _=stop.recv()=>return Ok(()),
                incoming=listener.accept()=>incoming?,
            };
            let Ok(peer)=stream.peer_cred() else{continue;};
            if peer.uid()!=panel.uid || peer.gid()!=panel.gid {continue;}
            let Ok(Ok(change))=timeout(Duration::from_secs(2),read_change(&mut stream)).await else{continue;};
            // Sequential actions, one typed change per connection, no shell,
            // arbitrary executable/arguments/path or other jail.
            let reply:GuardReply=change_guard(change,false).await.map_err(|e|e.to_string());
            let _=timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&reply)).await;
        }
    }

    pub async fn request_guard(change:SshGuardChange)->anyhow::Result<SshGuardStatus> {
        let panel=control_socket()?;
        anyhow::ensure!(crate::local_worker::euid()==panel.uid && crate::local_worker::egid()==panel.gid,
            "SSH guard control is available only to the installed panel account");
        let mut stream=timeout(Duration::from_secs(3),UnixStream::connect(GUARD_SOCKET)).await??;
        let peer=stream.peer_cred()?;
        anyhow::ensure!(peer.uid()==0 && peer.gid()==panel.gid,"SSH guard control peer identity mismatch");
        timeout(Duration::from_secs(2),crate::local_worker::write_frame(&mut stream,&change)).await?
            .map_err(anyhow::Error::msg)?;
        let result=timeout(Duration::from_secs(60),crate::local_worker::read_frame::<GuardReply>(&mut stream)).await?
            .map_err(anyhow::Error::msg)?;
        result.map_err(anyhow::Error::msg)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn journal_counts_only_verified_ssh_failure_records() {
            let now=2_000_000_000_i64;
            let record=|comm:&str,msg:&str,age:i64|serde_json::json!({"_COMM":comm,"MESSAGE":msg,"__REALTIME_TIMESTAMP":((now-age)*1_000_000).to_string()}).to_string();
            let rows=[
                record("sshd","Failed password for invalid user x from 192.0.2.1 port 123 ssh2",1),
                record("sshd-session","Failed publickey for y from 2001:db8::1 port 45 ssh2: ED25519 SHA256:abc",5*86400),
                record("sshd","Failed password for x from 192.0.2.1 port 789 ssh2",14*86400),
                record("sshd","Invalid user x from 192.0.2.1 port 12",1),
                record("logger","Failed password for x from 192.0.2.2 port 123 ssh2",1),
                record("sshd","Failed password for x from bad port 123 ssh2",1),
            ].join("\n");
            let s=summarize(&rows,now).unwrap();
            assert_eq!((s.day.failures,s.week.failures,s.month.failures),(1,2,3));
            assert_eq!((s.day.unique_addresses,s.week.unique_addresses,s.month.unique_addresses),(1,2,2));
            assert_eq!(s.sources[0].address,"192.0.2.1");
            assert_eq!(s.day_chart.len(),24);assert_eq!(s.day_chart[23],1);assert_eq!(s.day_chart.iter().sum::<u64>(),s.day.failures);assert_eq!(s.previous_day_failures,Some(0));assert_eq!(s.last_failure,Some(now-1));
            assert!(!serde_json::to_string(&s).unwrap().contains("invalid user"));
        }
        #[test]
        fn overview_logs_are_fixed_unit_only_and_bans_are_real_addresses(){
            let row=|unit:&str,msg:&str|serde_json::json!({"_SYSTEMD_UNIT":unit,"MESSAGE":msg,"PRIORITY":"4","__REALTIME_TIMESTAMP":"10000000"}).to_string();
            let logs=parse_dashboard_logs(&[row("connect-hub-re.service","Panel start"),row("ssh.service","not panel")].join("\n"),12).unwrap();
            assert_eq!(logs.lines.len(),1);assert_eq!(logs.lines[0].message,"Panel start");assert_eq!(logs.lines[0].priority,4);
            let manager=|pid:&str,unit:&str|serde_json::json!({"_PID":pid,"UNIT":unit,"MESSAGE":"Started panel","PRIORITY":"6","__REALTIME_TIMESTAMP":"10000000"}).to_string();
            let logs=parse_dashboard_logs(&[manager("1","connect-hub-re.service"),manager("9","connect-hub-re.service"),manager("1","ssh.service"),"bad line".into(),row("connect-hub-re.service","2026-01-01T00:00:00Z WARN actual error")].join("\n"),12).unwrap();
            assert_eq!(logs.lines.len(),2);assert_eq!(logs.lines[0].source,"systemd");assert_eq!(logs.lines[1].source,"Connect Hub RE");assert_eq!(logs.lines[1].priority,4);

            assert_eq!(ban_address("[sshd] Ban 192.0.2.1"),Some("192.0.2.1".parse().unwrap()));
            assert!(ban_address("[other] Ban 192.0.2.1").is_none());assert!(ban_address("[sshd] Unban 192.0.2.1").is_none());
        }
        #[test]
        fn strict_fail2ban_status_and_managed_policy() {
            let text="Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 2\n|  `- Total failed: 5\n`- Actions\n   |- Currently banned: 1\n   |- Total banned: 3\n   `- Banned IP list: 192.0.2.1\n";
            let out=guard_from_status(text).unwrap();
            assert_eq!(out.banned_addresses,vec!["192.0.2.1"]);assert_eq!(out.total_failed,Some(5));
            assert!(guard_from_status(&text.replace("Currently banned: 1","Currently banned: 2")).is_none());
            let p=Policy{enabled:true,ports:"22,2222".into(),max_retry:5,find_time:600,ban_time:600,incremental:false};
            assert_eq!(Policy::parse(&p.render()),Some(p.clone()));
            assert!(Policy::parse(&(p.render()+"[other]\n")).is_none());
        }
    }
}

#[cfg(target_os="linux")]
pub use linux::{collect,maintain,serve_guard,request_guard};
