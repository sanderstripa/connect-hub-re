//! Bounded, read-only Linux host counters. Never execute commands or expose raw files.
use connect_hub_domain::HostMetrics;
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::sync::Mutex;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(15);
const WINDOW_SECONDS: i64 = 3600;
const MAX_SAMPLES: usize = 241;

#[derive(Default)]
pub(crate) struct History {
    samples: Mutex<VecDeque<HostMetrics>>,
}

impl History {
    pub(crate) fn start() -> Arc<Self> {
        let history = Arc::new(Self::default());
        let weak = Arc::downgrade(&history);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SAMPLE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(history) = weak.upgrade() else { break };
                let sample = collect().await;
                push_sample(&mut *history.samples.lock().await, sample);
            }
        });
        history
    }

    pub(crate) async fn snapshot(&self) -> Vec<HostMetrics> {
        self.samples.lock().await.iter().cloned().collect()
    }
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
        HostMetrics {sampled_at: at, cpu_busy_percent: Some(0), memory: None,
            root_filesystem: None, uptime_seconds: None}
    }
    #[test]
    fn bounded_history_has_no_fabricated_timestamps_and_handles_clock_changes() {
        let mut history = VecDeque::new();
        for at in 1..=1000 {
            push_sample(&mut history, sample(at));
        }
        assert_eq!(history.len(), MAX_SAMPLES);
        assert_eq!(history.back().unwrap().sampled_at, 1000);
        push_sample(&mut history, sample(1000));
        assert_eq!(history.len(), MAX_SAMPLES);
        push_sample(&mut history, sample(4601));
        assert_eq!(history.len(), 1);
        push_sample(&mut history, sample(4200));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].sampled_at, 4200);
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

    fn cpu_percent(before: Cpu, after: Cpu) -> Option<u8> {
        let elapsed = after.total.checked_sub(before.total)?;
        let idle = after.idle.checked_sub(before.idle)?;
        if elapsed == 0 || idle > elapsed {
            return None;
        }
        let busy = u128::from(elapsed - idle);
        let elapsed = u128::from(elapsed);
        u8::try_from((100 * busy + elapsed / 2) / elapsed).ok()
    }

    fn memory(text: &str) -> Option<MemoryUsage> {
        let kb = |name| -> Option<u64> {
            let line = text.lines().find(|line| line.starts_with(name))?;
            let mut columns = line.split_ascii_whitespace();
            if columns.next()? != name {
                return None;
            }
            let count = columns.next()?.parse::<u64>().ok()?;
            if columns.next()? != "kB" || columns.next().is_some() {
                return None;
            }
            count.checked_mul(1024)
        };
        let total_bytes = kb("MemTotal:")?;
        let available_bytes = kb("MemAvailable:")?;
        if total_bytes == 0 || available_bytes > total_bytes {
            return None;
        }
        Some(MemoryUsage {
            total_bytes,
            available_bytes,
        })
    }

    fn uptime(text: &str) -> Option<u64> {
        let (seconds, fractional) = text.split_ascii_whitespace().next()?.split_once('.')?;
        if fractional.is_empty() || !fractional.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        seconds.parse().ok()
    }

    fn root_filesystem() -> Option<RootFilesystemUsage> {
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
        Some(RootFilesystemUsage {
            total_bytes,
            available_bytes,
        })
    }

    pub(super) async fn collect() -> HostMetrics {
        let read_cpu = || read(Path::new("/proc/stat"), 8192).and_then(|text| cpu(&text));
        let before = tokio::task::spawn_blocking(read_cpu).await.ok().flatten();
        if before.is_some() {
            tokio::time::sleep(SAMPLE).await;
        }
        let (after, memory, uptime_seconds, root_filesystem) =
            tokio::task::spawn_blocking(move || {
                (
                    before.and_then(|_| read_cpu()),
                    read(Path::new("/proc/meminfo"), MAX_MEMORY_FILE)
                        .and_then(|text| memory(&text)),
                    read(Path::new("/proc/uptime"), 512).and_then(|text| uptime(&text)),
                    root_filesystem(),
                )
            })
            .await
            .unwrap_or_default();
        HostMetrics {
            sampled_at: crate::now(),
            cpu_busy_percent: before
                .zip(after)
                .and_then(|(first, last)| cpu_percent(first, last)),
            memory,
            root_filesystem,
            uptime_seconds,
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
            memory: None,
            root_filesystem: None,
            uptime_seconds: None,
        }
    }
}
