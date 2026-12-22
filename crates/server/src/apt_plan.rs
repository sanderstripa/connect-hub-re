//! Read-only Debian APT simulations. No downloads, installs, locks, arbitrary
//! arguments, shell expansion or privilege elevation.
use connect_hub_domain::AptUpgradePlan;

#[cfg(target_os = "linux")]
mod linux {
    use connect_hub_domain::{AptNewDependency, AptUpgrade, AptUpgradePlan};
    use std::{collections::{BTreeMap, BTreeSet}, fs, process::Stdio, time::Duration};
    use tokio::{io::AsyncReadExt, process::Command, time::timeout};

    const MAX_ROWS: usize = 4096;
    const MAX_OUTPUT: u64 = 512 * 1024;
    type Key = (String, String);
    type Versions = (String, String);
    type Candidates = BTreeMap<Key, Versions>;

    fn pkg(s: &str) -> bool {
        (2..=128).contains(&s.len()) && s.as_bytes()[0].is_ascii_alphanumeric() &&
            s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b,b'+'|b'.'|b'-'))
    }
    fn arch(s: &str) -> bool {
        (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'-')
    }
    fn ver(s: &str) -> bool {
        s.len() <= 160 && s.as_bytes().first().is_some_and(u8::is_ascii_digit) &&
            s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'+'|b'.'|b'-'|b':'|b'~'))
    }
    fn key(name: &str, a: &str) -> Option<Key> {
        let n = if let Some((n, suffix)) = name.split_once(':') {
            if suffix != a { return None; } n
        } else { name };
        (pkg(n) && arch(a)).then(|| (n.into(),a.into()))
    }

    fn candidates(text: &str) -> Option<Candidates> {
        let mut rows = BTreeMap::new();
        let mut lines=text.lines();
        if lines.next()? != "Listing..." { return None; }
        for line in lines {
            if line.is_empty() { continue; }
            let mut fields=line.split_whitespace();
            let (name,_) = fields.next()?.split_once('/')?;
            let candidate=fields.next()?;
            let architecture=fields.next()?;
            if fields.next()? != "[upgradable" || fields.next()? != "from:" { return None; }
            let installed=fields.next()?.strip_suffix(']')?;
            if fields.next().is_some() || !ver(candidate) || !ver(installed) || installed==candidate { return None; }
            if rows.insert(key(name,architecture)?, (installed.into(),candidate.into())).is_some() || rows.len()>MAX_ROWS { return None; }
        }
        Some(rows)
    }

    #[derive(Default)]
    struct Simulation { upgrades: Candidates, additions: BTreeMap<Key,String> }
    fn simulation(text: &str, allow_additions: bool) -> Option<Simulation> {
        let mut result=Simulation::default();
        let mut seen_summary=false;
        for line in text.lines() {
            if line.starts_with("Remv ") { return None; }
            if let Some(rest)=line.strip_prefix("Inst ") {
                let (name, remainder)=rest.split_once(' ')?;
                let (old, rem)=if let Some(v)=remainder.strip_prefix('[') {
                    let (old,rem)=v.split_once("] ")?;
                    if !ver(old) { return None; }
                    (Some(old),rem)
                } else { (None,remainder) };
                let (new,more)=rem.strip_prefix('(')?.split_once(' ')?;
                let (_,tail)=more.rsplit_once(" [")?;
                let architecture=tail.strip_suffix("])")?;
                if !ver(new) { return None; }
                let id=key(name,architecture)?;
                if result.upgrades.contains_key(&id) || result.additions.contains_key(&id) { return None; }
                if let Some(old)=old {
                    if old==new { return None; }
                    result.upgrades.insert(id,(old.into(),new.into()));
                } else {
                    if !allow_additions { return None; }
                    result.additions.insert(id,new.into());
                }
                if result.upgrades.len()+result.additions.len()>MAX_ROWS { return None; }
            }
            if line.contains(" upgraded, ") && line.contains(" newly installed, ") {
                if seen_summary { return None; }
                seen_summary=true;
                let (up,rest)=line.split_once(" upgraded, ")?;
                let (add,rest)=rest.split_once(" newly installed, ")?;
                let (rem,_)=rest.split_once(" to remove and ")?;
                if rem != "0" || up.parse::<usize>().ok()? > MAX_ROWS || add.parse::<usize>().ok()? > MAX_ROWS { return None; }
                // APT prints the summary before the operation rows.
                if !allow_additions && add != "0" { return None; }
            }
        }
        if !seen_summary { return None; }
        // Check the final operation counts against the one canonical summary.
        let summary=text.lines().find(|line|line.contains(" upgraded, ") && line.contains(" newly installed, "))?;
        let (up,rest)=summary.split_once(" upgraded, ")?;
        let (add,_)=rest.split_once(" newly installed, ")?;
        if up.parse::<usize>().ok()? != result.upgrades.len() || add.parse::<usize>().ok()? != result.additions.len() { return None; }
        Some(result)
    }

    fn merge(all: Candidates, security: Candidates, direct: Simulation, expanded: Simulation) -> Option<AptUpgradePlan> {
        if security.iter().any(|(id,v)| all.get(id)!=Some(v)) ||
            direct.upgrades.iter().any(|(id,v)| all.get(id)!=Some(v)) ||
            expanded.upgrades.iter().any(|(id,v)| all.get(id)!=Some(v)) ||
            expanded.additions.keys().any(|id|all.contains_key(id)) { return None; }
        let direct_keys=direct.upgrades.keys().cloned().collect::<BTreeSet<_>>();
        let expanded_keys=expanded.upgrades.keys().cloned().collect::<BTreeSet<_>>();
        let upgrades=all.into_iter().map(|(id,(installed,candidate))| {
            let security=security.contains_key(&id);
            let plan=if direct_keys.contains(&id) {"direct"} else if expanded_keys.contains(&id) {"expanded"} else {"held"};
            AptUpgrade{package:id.0,architecture:id.1,installed,candidate,security,plan:plan.into()}
        }).collect();
        let new_dependencies=expanded.additions.into_iter().map(|((package,architecture),version)|
            AptNewDependency{package,architecture,version}).collect();
        Some(AptUpgradePlan{checked_at:crate::now(),state:"local_cache".into(),upgrades,new_dependencies})
    }

    // Only the two known fixed tools and fixed argument sets are called.
    // Unexpected stderr makes the observation unknown (missing preferences,
    // inconsistent package data, truncation, unreadable config, etc).
    async fn command(exe:&str,args:&[&str], list:bool) -> Option<String> {
        timeout(Duration::from_secs(10), async {
            let mut child=Command::new(exe)
                .args(["-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache="])
                .args(args).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().ok()?;
            let mut stdout=child.stdout.take()?.take(MAX_OUTPUT+1);
            let mut stderr=child.stderr.take()?.take(16*1024+1);
            let mut out=Vec::new(); let mut err=Vec::new();
            tokio::try_join!(stdout.read_to_end(&mut out),stderr.read_to_end(&mut err)).ok()?;
            if out.len() as u64>MAX_OUTPUT || err.len()>16*1024 || !child.wait().await.ok()?.success() { return None; }
            let err=String::from_utf8(err).ok()?;
            if err.lines().any(|l| !l.trim().is_empty() && !(list && l=="WARNING: apt does not have a stable CLI interface. Use with caution in scripts.")) { return None; }
            String::from_utf8(out).ok()
        }).await.ok().flatten()
    }

    fn has_lists() -> bool {
        fs::read_dir("/var/lib/apt/lists").ok().is_some_and(|entries|
            entries.filter_map(Result::ok).any(|e| e.file_type().is_ok_and(|t|t.is_file()) &&
                e.file_name().to_str().is_some_and(|n| n.ends_with("_Packages") || n.contains("_Packages."))))
    }
    pub(super) async fn check() -> Option<AptUpgradePlan> {
        if !has_lists() { return None; }
        let all=candidates(&command("/usr/bin/apt",&["list","--upgradable"],true).await?)?;
        let security=candidates(&command("/usr/bin/apt",&["list","--upgradable","?security"],true).await?)?;
        let direct=simulation(&command("/usr/bin/apt-get",&["-s","--no-download","upgrade"],false).await?,false)?;
        let expanded=simulation(&command("/usr/bin/apt-get",&["-s","--no-download","--with-new-pkgs","upgrade"],false).await?,true)?;
        // APT simulations are unlocked; reject if the candidate list changed.
        if !has_lists() || all!=candidates(&command("/usr/bin/apt",&["list","--upgradable"],true).await?)? { return None; }
        merge(all,security,direct,expanded)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn actual_debian_fixture_output() {
            let all=candidates("Listing...\nchre-fixture-security/stable-security 2.0 amd64 [upgradable from: 1.0]\nchre-fixture-simple/stable 2.0 amd64 [upgradable from: 1.0]\n").unwrap();
            let sec=candidates("Listing...\nchre-fixture-security/stable-security 2.0 amd64 [upgradable from: 1.0]\n").unwrap();
            let direct=simulation("1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\nInst chre-fixture-simple [1.0] (2.0 Fixture:stable [amd64])\nConf chre-fixture-simple (2.0 Fixture:stable [amd64])\n",false).unwrap();
            let expanded=simulation("2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\nInst chre-fixture-dep (1.0 Fixture:stable [amd64])\nInst chre-fixture-security [1.0] (2.0 Fixture:stable-security [amd64])\nInst chre-fixture-simple [1.0] (2.0 Fixture:stable [amd64])\n",true).unwrap();
            let plan=merge(all,sec,direct,expanded).unwrap();
            assert_eq!(plan.upgrades.len(),2);
            assert_eq!(plan.upgrades[0].plan,"expanded");
            assert!(plan.upgrades[0].security);
            assert_eq!(plan.upgrades[1].plan,"direct");
            assert!(!plan.upgrades[1].security);
            assert_eq!(plan.new_dependencies[0].package,"chre-fixture-dep");
            assert!(simulation("0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\nRemv foo\n",true).is_none());
            assert!(simulation("1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",false).is_none());
            assert!(candidates("Listing...\nfoo/stable 2.0 amd64 [weird]\n").is_none());
        }
    }
}

pub(crate) async fn plan() -> AptUpgradePlan {
    #[cfg(target_os = "linux")]
    if let Some(plan)=linux::check().await { return plan; }
    AptUpgradePlan{checked_at:crate::now(),state:"unknown".into(),upgrades:Vec::new(),new_dependencies:Vec::new()}
}
