//! Bounded, read-only Linux host counters. Never execute commands or expose raw files.
use connect_hub_domain::HostMetrics;
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::sync::Mutex;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
const WINDOW_SECONDS: i64 = 12 * 3600;
const MAX_SAMPLES: usize = 21601;
const ARCHIVE_SECONDS:i64=7*86400;
const ARCHIVE_LIMIT:i64=10081;

#[derive(Default)]
pub(crate) struct History {
    samples: Mutex<VecDeque<HostMetrics>>,
    archive:Option<crate::data::Store>,
    online:Mutex<Option<(i64,u64)>>,
}

impl History {
    pub(crate) fn start(store:crate::data::Store) -> Arc<Self> {
        let history = Arc::new(Self{samples:Mutex::new(VecDeque::new()),archive:Some(store),online:Mutex::new(None)});
        let weak = Arc::downgrade(&history);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SAMPLE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_bucket=None;
            loop {
                interval.tick().await;
                let Some(history) = weak.upgrade() else { break };
                let mut sample = collect().await;
                sample.online_keys=history.online.lock().await.filter(|(at,_)|sample.sampled_at.saturating_sub(*at)<=20).map(|(_,n)|n);
                let bucket=sample.sampled_at.div_euclid(60);
                if last_bucket!=Some(bucket){
                    if let Some(db)=history.archive.as_ref(){if let Err(_)=archive_sample(db,&sample).await{tracing::warn!("Overview history archive unavailable");}else{last_bucket=Some(bucket);}}
                }
                push_sample(&mut *history.samples.lock().await, sample);
            }
        });
        history
    }

    pub(crate) async fn record_online(&self,value:Option<u64>){*self.online.lock().await=value.map(|n|(crate::now(),n));}

    pub(crate) async fn snapshot(&self, minutes: u32) -> Vec<HostMetrics> {
        let live={let samples=self.samples.lock().await;let latest=samples.back().map(|s|s.sampled_at).unwrap_or_else(crate::now);let cutoff=latest.saturating_sub(i64::from(minutes.clamp(1,10080))*60);samples.iter().filter(|s|s.sampled_at>=cutoff).cloned().collect::<Vec<_>>()};
        let last=live.last().map(|s|s.sampled_at).unwrap_or_else(crate::now);
        let cutoff=last.saturating_sub(i64::from(minutes.clamp(1,10080))*60);
        let first=live.first().map(|s|s.sampled_at).unwrap_or(last);
        // Avoid repeated database reads while the high-resolution in-process window covers the request.
        if first<=cutoff+5{return bucketed(live,minutes);}
        let mut old=if let Some(db)=self.archive.as_ref(){archive_history(db,cutoff,first).await.unwrap_or_default()}else{Vec::new()};
        old.extend(live);bucketed(old,minutes)

    }
}

// The reference displays at most one observation per selected interval
// bucket (2 s / 5 s / 30 s / ...). Keep real observed values and the exact
// latest sample, never fabricate zero or interpolate across missing buckets.
fn bucketed(samples:Vec<HostMetrics>,minutes:u32)->Vec<HostMetrics>{
    let seconds=i64::from(minutes.clamp(1,10080)).max(2);
    let mut result:Vec<HostMetrics>=Vec::new();
    for sample in samples{
        if result.last().is_some_and(|last|last.sampled_at.div_euclid(seconds)==sample.sampled_at.div_euclid(seconds)){result.pop();}
        result.push(sample);
    }
    result
}
async fn archive_sample(db:&crate::data::Store,sample:&HostMetrics)->anyhow::Result<()>{
    // Store one observed sample per minute, not synthetic minute averages. Seven-day archive remains bounded.
    let mut copy=sample.clone();copy.host_ipv4=None;copy.host_ipv6=None;
    let payload=serde_json::to_string(&copy)?;let at=copy.sampled_at;let cutoff=at.saturating_sub(ARCHIVE_SECONDS);
    crate::data::with_pool!(db,|pool|sqlx::query("INSERT INTO overview_host_history(sampled_at,sample) VALUES($1,$2) ON CONFLICT(sampled_at) DO NOTHING").bind(at).bind(payload).execute(pool).await.map(|_|()))?;
    crate::data::with_pool!(db,|pool|sqlx::query("DELETE FROM overview_host_history WHERE sampled_at < $1 OR sampled_at > $2").bind(cutoff).bind(at).execute(pool).await.map(|_|()))?;
    // A restart in the same minute may append a second real sample. Explicit row cap normalizes this.
    crate::data::with_pool!(db,|pool|sqlx::query("DELETE FROM overview_host_history WHERE sampled_at NOT IN (SELECT sampled_at FROM overview_host_history ORDER BY sampled_at DESC LIMIT $1)").bind(ARCHIVE_LIMIT).execute(pool).await.map(|_|()))?;Ok(())
}
async fn archive_history(db:&crate::data::Store,cutoff:i64,before:i64)->anyhow::Result<Vec<HostMetrics>>{
    let rows:Vec<(i64,String)>=crate::data::with_pool!(db,|pool|sqlx::query_as("SELECT sampled_at,sample FROM overview_host_history WHERE sampled_at >= $1 AND sampled_at < $2 ORDER BY sampled_at LIMIT $3").bind(cutoff).bind(before).bind(ARCHIVE_LIMIT).fetch_all(pool).await)?;
    Ok(rows.into_iter().filter_map(|(at,s)|serde_json::from_str::<HostMetrics>(&s).ok().filter(|v|v.sampled_at==at)).collect())
}

pub(crate) async fn archive_xray(db:&crate::data::Store,sample:&connect_hub_domain::DashboardXrayMetrics)->anyhow::Result<()>{
    let payload=serde_json::to_string(sample)?;let at=sample.sampled_at;let cutoff=at.saturating_sub(ARCHIVE_SECONDS);
    crate::data::with_pool!(db,|pool|sqlx::query("INSERT INTO overview_xray_history(sampled_at,sample) VALUES($1,$2) ON CONFLICT(sampled_at) DO NOTHING").bind(at).bind(payload).execute(pool).await.map(|_|()))?;
    crate::data::with_pool!(db,|pool|sqlx::query("DELETE FROM overview_xray_history WHERE sampled_at < $1 OR sampled_at > $2").bind(cutoff).bind(at).execute(pool).await.map(|_|()))?;Ok(())
}
pub(crate) async fn xray_history(db:&crate::data::Store,minutes:u32)->anyhow::Result<Vec<connect_hub_domain::DashboardXrayMetrics>>{
    let cutoff=crate::now().saturating_sub(i64::from(minutes.clamp(1,10080))*60);
    let rows:Vec<(i64,String)>=crate::data::with_pool!(db,|pool|sqlx::query_as("SELECT sampled_at,sample FROM overview_xray_history WHERE sampled_at >= $1 ORDER BY sampled_at LIMIT 40321").bind(cutoff).fetch_all(pool).await)?;
    Ok(rows.into_iter().filter_map(|(at,s)|serde_json::from_str::<connect_hub_domain::DashboardXrayMetrics>(&s).ok().filter(|v|v.sampled_at==at)).collect())
}

fn push_sample(history: &mut VecDeque<HostMetrics>, sample: HostMetrics) {
    // A wall-clock correction must not make older readings appear newer.
    if history.back().is_some_and(|last| sample.sampled_at < last.sampled_at) {
        history.clear();
    }
    let cutoff = sample.sampled_at.saturating_sub(WINDOW_SECONDS);
    while history.front().is_some_and(|first| first.sampled_at < cutoff) {
        history.pop_front();
    }
    // A repeated timestamp is replaced, not fabricated as a later measurement.
    if history.back().is_some_and(|last| last.sampled_at == sample.sampled_at) {
        history.pop_back();
    }
    history.push_back(sample);
    while history.len() > MAX_SAMPLES {
        history.pop_front();
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    fn sample(at: i64) -> HostMetrics {
        HostMetrics {sampled_at: at, cpu_busy_percent: Some(0), cpu_busy_tenths:Some(0), memory: None,
            root_filesystem: None,root_filesystem_used_bytes:None, uptime_seconds: None, swap: None, load_average: None, logical_cpus: None, physical_cores: None, cpu_mhz: None, network_rx_bytes: None, network_tx_bytes: None, panel_rss_bytes:None, panel_threads:None,network_rx_packets:None,network_tx_packets:None,tcp_connections:None,udp_connections:None,disk_read_bytes:None,disk_write_bytes:None,online_keys:None,host_ipv4:None,host_ipv6:None}
    }
    #[test]
    fn bounded_history_has_no_fabricated_timestamps_and_handles_clock_changes() {
        let mut history = VecDeque::new();
        for at in 1..=25000 {
            push_sample(&mut history, sample(at));
        }
        assert_eq!(history.len(), MAX_SAMPLES);
        assert_eq!(history.back().unwrap().sampled_at, 25000);
        push_sample(&mut history, sample(25000));
        assert_eq!(history.len(), MAX_SAMPLES);
        push_sample(&mut history, sample(80001));
        assert_eq!(history.len(), 1);
        push_sample(&mut history, sample(79000));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].sampled_at, 79000);
    }
    #[test]
    fn overview_buckets_keep_real_latest_values_without_fake_zeros(){
        let samples=(0..=120).step_by(2).map(sample).collect::<Vec<_>>();
        let buckets=bucketed(samples,2);assert_eq!(buckets.len(),61);assert_eq!(buckets.last().unwrap().sampled_at,120);
        let samples=(0..=3600).step_by(2).map(sample).collect::<Vec<_>>();
        let buckets=bucketed(samples,60);assert_eq!(buckets.len(),61);assert_eq!(buckets.last().unwrap().sampled_at,3600);
        assert!(buckets.iter().all(|v|v.sampled_at%2==0));
    }
    #[tokio::test]
    async fn archive_keeps_real_samples_after_new_history_instance(){
        let dir=tempfile::tempdir().unwrap();let db=crate::data::open(&dir.path().join("overview.sqlite")).await.unwrap();
        let now=crate::now();let a=sample(now-3600);archive_sample(&db,&a).await.unwrap();
        let history=History{samples:Mutex::new(VecDeque::from([sample(now)])),archive:Some(db),online:Mutex::new(None)};
        let data=history.snapshot(120).await;assert_eq!(data.iter().map(|v|v.sampled_at).collect::<Vec<_>>(),vec![now-3600,now]);
    }
    #[tokio::test]
    async fn ranges_return_only_real_points_from_requested_window(){
        let history=History::default();
        for at in [1000,1100,1200]{push_sample(&mut *history.samples.lock().await,sample(at));}
        let recent=history.snapshot(2).await;
        assert_eq!(recent.iter().map(|s|s.sampled_at).collect::<Vec<_>>(),vec![1100,1200]);
        assert_eq!(history.snapshot(60).await.len(),3);
    }

}


#[cfg(target_os = "linux")]
mod linux {
    use connect_hub_domain::{HostMetrics, MemoryUsage, RootFilesystemUsage};
    use std::{fs::File, io::Read, path::Path, time::Duration};

    const SAMPLE: Duration = Duration::from_millis(250);
    const MAX_MEMORY_FILE: u64 = 64 * 1024;

    fn read(path: &Path, max: u64) -> Option<String> {
        let mut content = String::new();
        File::open(path)
            .ok()?
            .take(max)
            .read_to_string(&mut content)
            .ok()?;
        Some(content)
    }

    #[derive(Debug, Clone, Copy)]
    struct Cpu {
        total: u64,
        idle: u64,
    }

    fn cpu(text: &str) -> Option<Cpu> {
        let mut fields = text.lines().next()?.split_ascii_whitespace();
        if fields.next()? != "cpu" {
            return None;
        }
        let mut counters = [0u64; 8];
        for counter in &mut counters {
            *counter = fields.next()?.parse().ok()?;
        }
        // Guest counters are already included in user/nice and are not added.
        let total = counters
            .iter()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))?;
        let idle = counters[3].checked_add(counters[4])?;
        Some(Cpu { total, idle })
    }

    fn cpu_tenths(before: Cpu, after: Cpu) -> Option<u16> {
        let elapsed = after.total.checked_sub(before.total)?;
        let idle = after.idle.checked_sub(before.idle)?;
        if elapsed == 0 || idle > elapsed { return None; }
        let busy = u128::from(elapsed - idle);
        let elapsed = u128::from(elapsed);
        u16::try_from((1000 * busy + elapsed / 2) / elapsed).ok()
    }
    fn cpu_percent(before:Cpu,after:Cpu)->Option<u8>{
        u8::try_from((cpu_tenths(before,after)?+5)/10).ok()
    }

    fn usage(text: &str, total: &str, available: &str, allow_zero: bool) -> Option<MemoryUsage> {
        let kb = |name: &str| -> Option<u64> {
            let line = text.lines().find(|line| line.starts_with(name))?;
            let mut columns = line.split_ascii_whitespace();
            if columns.next()? != name { return None; }
            let count = columns.next()?.parse::<u64>().ok()?;
            if columns.next()? != "kB" || columns.next().is_some() { return None; }
            count.checked_mul(1024)
        };
        let total_bytes = kb(total)?;
        let available_bytes = kb(available)?;
        if (!allow_zero && total_bytes == 0) || available_bytes > total_bytes { return None; }
        Some(MemoryUsage { total_bytes, available_bytes })
    }

    fn memory(text: &str) -> Option<MemoryUsage> {
        usage(text, "MemTotal:", "MemAvailable:", false)
    }

    fn load(text: &str) -> Option<[u32; 3]> {
        let mut fields = text.split_ascii_whitespace();
        let mut values = [0; 3];
        for value in &mut values {
            let n = fields.next()?.parse::<f64>().ok()?;
            if !n.is_finite() || !(0.0..=u32::MAX as f64 / 100.0).contains(&n) { return None; }
            *value = (n * 100.0).round() as u32;
        }
        Some(values)
    }

    fn network(text: &str) -> Option<(u64, u64,u64,u64)> {
        let mut result = (0u64, 0u64,0u64,0u64);
        let mut seen = false;
        for line in text.lines().skip(2) {
            let (iface, values) = line.split_once(':')?;
            if iface.trim() == "lo" { continue; }
            let fields: Vec<_> = values.split_ascii_whitespace().collect();
            let rx: u64 = fields.first()?.parse().ok()?;
            let tx: u64 = fields.get(8)?.parse().ok()?;
            result.0 = result.0.checked_add(rx)?;
            result.1 = result.1.checked_add(tx)?;
            result.2=result.2.checked_add(fields.get(1)?.parse().ok()?)?;
            result.3=result.3.checked_add(fields.get(9)?.parse().ok()?)?;
            seen = true;
        }
        seen.then_some(result)
    }

    fn socket_counts(text:&str)->(Option<u64>,Option<u64>){
        let value=|kind:&str|text.lines().find(|line|line.starts_with(kind)).and_then(|line|{let mut fields=line.split_ascii_whitespace();fields.next()?;while let Some(key)=fields.next(){let n=fields.next()?;if key=="inuse"{return n.parse::<u64>().ok();}}None});
        (value("TCP:"),value("UDP:"))
    }
    fn disk_io(text:&str)->Option<(u64,u64)>{
        // Count root block device only. Avoid duplicate parent/partition totals and invented metrics.
        let meta=std::fs::metadata("/").ok()?;use std::os::unix::fs::MetadataExt;
        let dev=meta.dev();let major=((dev>>8)&0xfff)|((dev>>32)&0xfffff000);let minor=(dev&0xff)|((dev>>12)&0xffffff00);
        let line=text.lines().find(|line|{let mut fields=line.split_ascii_whitespace();fields.next().and_then(|n|n.parse::<u64>().ok())==Some(major)&&fields.next().and_then(|n|n.parse::<u64>().ok())==Some(minor)})?;
        let fields:Vec<_>=line.split_ascii_whitespace().collect();Some((fields.get(5)?.parse::<u64>().ok()?.checked_mul(512)?,fields.get(9)?.parse::<u64>().ok()?.checked_mul(512)?))
    }
    fn server_addresses()->(Option<String>,Option<String>){
        // A UDP connect only resolves the local route; no datagram is sent and no external IP service is contacted.
        let local=|bind:&str,peer:&str|std::net::UdpSocket::bind(bind).ok().and_then(|sock|{sock.connect(peer).ok()?;let ip=sock.local_addr().ok()?.ip();(!ip.is_loopback()&&!ip.is_unspecified()).then(||ip.to_string())});
        (local("0.0.0.0:0","192.0.2.1:9"),local("[::]:0","[2001:db8::1]:9"))
    }
    fn cpu_details(text: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
        let mut logical=0u32;
        let mut freq=None;
        let mut cores=std::collections::BTreeSet::new();
        for entry in text.split("\n\n"){
            let (mut package,mut core)=(None,None);
            for line in entry.lines(){
                if let Some((name,value))=line.split_once(':'){
                    match name.trim(){
                        "processor"=>logical=logical.saturating_add(1),
                        "physical id"=>package=value.trim().parse::<u32>().ok(),
                        "core id"=>core=value.trim().parse::<u32>().ok(),
                        "cpu MHz" if freq.is_none()=>{
                            freq=value.trim().parse::<f64>().ok().filter(|v|v.is_finite()&&*v>0.0&&*v<=u32::MAX as f64).map(|v|v.round() as u32);
                        }
                        _=>{}
                    }
                }
            }
            if let Some(pair)=package.zip(core){cores.insert(pair);}
        }
        let physical=(!cores.is_empty()).then_some(cores.len() as u32);
        ((logical>0).then_some(logical),physical,freq)
    }

    fn panel_process(text:&str)->(Option<u64>,Option<u32>){
        let rss=text.lines().find(|line|line.starts_with("VmRSS:")).and_then(|line|{
            let mut fields=line.split_ascii_whitespace();fields.next()?;
            let n=fields.next()?.parse::<u64>().ok()?;
            (fields.next()?=="kB").then(||n.checked_mul(1024)).flatten()
        });
        let threads=text.lines().find(|line|line.starts_with("Threads:")).and_then(|line|line.split_ascii_whitespace().nth(1)?.parse::<u32>().ok());
        (rss,threads)
    }
    fn uptime(text: &str) -> Option<u64> {
        let (seconds, fractional) = text.split_ascii_whitespace().next()?.split_once('.')?;
        if fractional.is_empty() || !fractional.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        seconds.parse().ok()
    }

    fn root_filesystem() -> Option<(RootFilesystemUsage,u64)> {
        let stats = rustix::fs::statvfs("/").ok()?;
        let block_bytes = if stats.f_frsize == 0 {
            stats.f_bsize
        } else {
            stats.f_frsize
        };
        let total_bytes = stats.f_blocks.checked_mul(block_bytes)?;
        // f_bavail is usable without administrator-reserved space.
        let available_bytes = stats.f_bavail.checked_mul(block_bytes)?;
        if total_bytes == 0 || available_bytes > total_bytes {
            return None;
        }
        let used_bytes=total_bytes.checked_sub(stats.f_bfree.checked_mul(block_bytes)?)?;
        Some((RootFilesystemUsage {total_bytes,available_bytes},used_bytes))
    }

    pub(super) async fn collect() -> HostMetrics {
        let read_cpu = || read(Path::new("/proc/stat"), 8192).and_then(|text| cpu(&text));
        let before = tokio::task::spawn_blocking(read_cpu).await.ok().flatten();
        if before.is_some() {
            tokio::time::sleep(SAMPLE).await;
        }
        let (after, meminfo, uptime_seconds, root_filesystem, load_average, cpu_info, network, panel, sockets, disk_io, addresses) =
            tokio::task::spawn_blocking(move || (
                before.and_then(|_| read_cpu()),
                read(Path::new("/proc/meminfo"), MAX_MEMORY_FILE),
                read(Path::new("/proc/uptime"), 512).and_then(|text| uptime(&text)),
                root_filesystem(),
                read(Path::new("/proc/loadavg"), 512).and_then(|text| load(&text)),
                read(Path::new("/proc/cpuinfo"), 512 * 1024).map(|text| cpu_details(&text)).unwrap_or_default(),
                read(Path::new("/proc/net/dev"), 128 * 1024).and_then(|text| network(&text)),
                read(Path::new("/proc/self/status"), 64 * 1024).map(|text|panel_process(&text)).unwrap_or_default(),
                read(Path::new("/proc/net/sockstat"),8192).map(|text|socket_counts(&text)).unwrap_or_default(),
                read(Path::new("/proc/diskstats"),128*1024).and_then(|text|disk_io(&text)),
                server_addresses(),
            )).await.unwrap_or_default();
        HostMetrics {
            sampled_at: crate::now(),
            cpu_busy_percent: before.zip(after).and_then(|(first, last)| cpu_percent(first, last)),
            cpu_busy_tenths: before.zip(after).and_then(|(first,last)|cpu_tenths(first,last)),
            memory: meminfo.as_deref().and_then(memory),
            swap: meminfo.as_deref().and_then(|text| usage(text, "SwapTotal:", "SwapFree:", true)),
            load_average,
            logical_cpus: cpu_info.0,
            physical_cores: cpu_info.1,
            cpu_mhz: cpu_info.2,
            network_rx_bytes: network.map(|n| n.0),
            network_tx_bytes: network.map(|n| n.1),
            network_rx_packets:network.map(|n|n.2),network_tx_packets:network.map(|n|n.3),
            tcp_connections:sockets.0,udp_connections:sockets.1,disk_read_bytes:disk_io.map(|v|v.0),disk_write_bytes:disk_io.map(|v|v.1),online_keys:None,host_ipv4:addresses.0,host_ipv6:addresses.1,
            root_filesystem:root_filesystem.map(|v|v.0),root_filesystem_used_bytes:root_filesystem.map(|v|v.1),
            uptime_seconds, panel_rss_bytes:panel.0, panel_threads:panel.1,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn cpu_ignores_guest_duplicates_and_rejects_bad_deltas() {
            let before = cpu("cpu 30 1 4 100 2 0 0 0 2000 0\ncpu0 3 2 1").unwrap();
            let after = cpu("cpu 40 1 4 106 6 0 0 0 6000 0").unwrap();
            assert_eq!(cpu_percent(before, after), Some(50));
            assert_eq!(cpu_percent(after, after), None);
            assert_eq!(cpu_percent(after, before), None);
            assert!(cpu("cpu0 40 1 4 106 6 0 0 0").is_none());
            assert!(cpu("cpu 18446744073709551615 1 0 0 0 0 0 0").is_none());
        }

        #[test]
        fn memory_and_uptime_refuse_missing_units_or_invalid_ranges() {
            let ram = memory("MemTotal: 8 kB\nMemFree: 1 kB\nMemAvailable: 4 kB").unwrap();
            assert_eq!((ram.total_bytes, ram.available_bytes), (8192, 4096));
            assert!(memory("MemTotal: 8 kB\nMemAvailable: 9 kB").is_none());
            assert!(memory("MemTotal: 8 MB\nMemAvailable: 4 kB").is_none());
            assert!(memory("MemTotal: 8 kB\nMemFree: 4 kB").is_none());
            assert_eq!(uptime("14.98 29.12"), Some(14));
            assert_eq!(usage("SwapTotal: 0 kB\nSwapFree: 0 kB", "SwapTotal:", "SwapFree:", true).unwrap().total_bytes, 0);
            assert_eq!(load("0.04 0.03 1.50 1/100 200"), Some([4,3,150]));
            assert!(load("NaN 0 0").is_none());
            assert_eq!(network("head\nhead\n lo: 99 0 0 0 0 0 0 0 90 0 0 0 0 0 0 0\n eth0: 10 2 0 0 0 0 0 0 20 3 0 0 0 0 0 0"),Some((10,20,2,3)));
            assert_eq!(cpu_details("processor : 0\ncpu MHz : 1999.8\nprocessor : 1"),(Some(2),None,Some(2000)));
            assert_eq!(panel_process("VmRSS: 512 kB\nThreads: 4"),(Some(524288),Some(4)));
            assert_eq!(uptime("12.x 24.0"), None);
        }
    }
}

pub(crate) async fn collect() -> HostMetrics {
    #[cfg(target_os = "linux")]
    {
        linux::collect().await
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostMetrics {
            sampled_at: crate::now(),
            cpu_busy_percent: None,
            cpu_busy_tenths: None,
            memory: None,
            swap: None, load_average: None, logical_cpus: None, physical_cores: None,
            cpu_mhz: None, network_rx_bytes: None, network_tx_bytes: None,
            network_rx_packets:None,network_tx_packets:None,tcp_connections:None,udp_connections:None,disk_read_bytes:None,disk_write_bytes:None,online_keys:None,host_ipv4:None,host_ipv6:None,
            root_filesystem: None,root_filesystem_used_bytes:None,
            uptime_seconds: None, panel_rss_bytes:None, panel_threads:None,
        }
    }
}
