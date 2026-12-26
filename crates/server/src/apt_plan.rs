//! Read-only Debian APT plan for the web API. Separate typed root-terminal
//! operations require explicit confirmation; there is no privileged HTTP path.
use connect_hub_domain::AptUpgradePlan;

/// Deliberately local, typed operator commands. No HTTP handler invokes these.
#[derive(Clone, Copy, Debug, clap::ValueEnum, PartialEq, Eq)]
pub enum MaintenanceAction {
    Refresh,
    SecurityDirect,
    UpgradeDirect,
    UpgradeWithDependencies,
}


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

    fn selected(plan: &AptUpgradePlan, action: super::MaintenanceAction) -> (Candidates, BTreeMap<Key,String>) {
        use super::MaintenanceAction::*;
        let mut upgrades=BTreeMap::new();
        for row in &plan.upgrades {
            let choose=match action {
                SecurityDirect=>row.security && row.plan=="direct",
                UpgradeDirect=>row.plan=="direct",
                UpgradeWithDependencies=>matches!(row.plan.as_str(),"direct"|"expanded"),
                Refresh=>false,
            };
            if choose { upgrades.insert((row.package.clone(),row.architecture.clone()),(row.installed.clone(),row.candidate.clone())); }
        }
        let additions=if action==UpgradeWithDependencies {
            plan.new_dependencies.iter().map(|r|((r.package.clone(),r.architecture.clone()),r.version.clone())).collect()
        } else { BTreeMap::new() };
        (upgrades,additions)
    }

    fn operation_args(action:super::MaintenanceAction, upgrades:&Candidates)->Vec<String>{
        use super::MaintenanceAction::*;
        // Fixed options. Never pass arbitrary package names, source files,
        // APT configuration, shell arguments or environment from the panel.
        if action==Refresh { return vec!["--error-on=any".into(),"update".into()]; }
        let mut args=["--no-remove","-o","APT::Get::Assume-Yes=false",
            "-o","APT::Get::Assume-No=false","-o","APT::Get::AutomaticRemove=false",
            "-o","APT::Get::allow-Downgrades=false","-o","APT::Get::allow-Remove-Essential=false",
            "-o","APT::Get::allow-Change-Held-Packages=false","-o","APT::Get::AllowUnauthenticated=false",
            "-o","APT::Get::force-yes=false","-o","APT::Get::Fix-Broken=false","-o","APT::Get::ReInstall=false"]
            .map(str::to_owned).to_vec();
        match action {
            SecurityDirect=>{
                // APT's explicit install path can otherwise turn an
                // already-installed automatic package into a manual one.
                // Mark-Auto preserves existing flags in Debian 13's
                // state-change logic; new packages are refused by this plan.
                args.extend(["--only-upgrade".into(),"--no-install-recommends".into(),
                    "-o".into(),"APT::Get::Mark-Auto=true".into(),"install".into()]);
                args.extend(upgrades.iter().map(|((name,arch),(_,version))|format!("{name}:{arch}={version}")));
            }
            UpgradeDirect=>args.extend(["-o".into(),"APT::Get::Upgrade-Allow-New=false".into(),"upgrade".into()]),
            UpgradeWithDependencies=>args.extend(["--with-new-pkgs".into(),"upgrade".into()]),
            Refresh=>unreachable!(),
        }
        args
    }

    async fn exact_simulation(args:&[String], expected:&Candidates, additions:&BTreeMap<Key,String>)->bool {
        let mut simulation_args=vec!["-s","--no-download"];
        simulation_args.extend(args.iter().map(String::as_str));
        let Some(output)=command("/usr/bin/apt-get",&simulation_args,false).await else {return false;};
        let Some(actual)=simulation(&output,!additions.is_empty()) else {return false;};
        actual.upgrades==*expected && actual.additions==*additions
    }

    fn confirm(word:&str)->anyhow::Result<()>{
        use std::io::{BufRead,Read,Write};
        print!("Type {word} to authorize this local OS operation, or anything else to cancel: ");
        std::io::stdout().flush()?;
        let mut input=String::new();
        std::io::BufReader::new(std::io::stdin().take(64)).read_line(&mut input)?;
        anyhow::ensure!(input.ends_with('\n') && input.trim_end_matches(['\r','\n'])==word,"operation cancelled; no APT change started");
        Ok(())
    }

    async fn execute(args:&[String])->anyhow::Result<()> {
        // Preserve the terminal's native APT/dpkg prompts. No assume-yes
        // or noninteractive setting, no shell and no inherited APT_CONFIG.
        let status=Command::new("/usr/bin/apt-get").args(args)
            .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
            .stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit())
            .status().await?;
        anyhow::ensure!(status.success(),"APT did not complete successfully; inspect its output and do not assume any rollback");
        Ok(())
    }

    pub(super) async fn maintain(action:super::MaintenanceAction)->anyhow::Result<()>{
        use std::io::IsTerminal;
        use super::MaintenanceAction::*;
        anyhow::ensure!(rustix::process::geteuid().is_root(),"OS maintenance requires a local root operator");
        anyhow::ensure!(std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::io::stderr().is_terminal(),
            "OS maintenance requires a trusted interactive terminal");
        let release=fs::read_to_string("/etc/os-release")?;
        anyhow::ensure!({let field=|key:&str|release.lines().find_map(|l|l.strip_prefix(key)).map(|v|v.trim_matches('"')); matches!((field("ID="),field("VERSION_ID=")),(Some("debian"),Some("13"))|(Some("ubuntu"),Some("22.04"|"24.04"|"26.04")))},
            "unsupported maintenance platform");
        if action==Refresh {
            println!("Refresh configured APT repositories. No packages will be installed by this command.");
            confirm("REFRESH")?;
            execute(&operation_args(action,&Candidates::new())).await?;
            println!("APT index refresh completed; check the new local plan.");
            return Ok(());
        }
        let before=check().await.ok_or_else(||anyhow::anyhow!("local APT plan is unknown; refresh/check its configuration first"))?;
        let (upgrades,additions)=selected(&before,action);
        anyhow::ensure!(!upgrades.keys().chain(additions.keys()).any(|(name,_)|matches!(name.as_str(),"connect-hub-re"|"connect-hub"|"3x-ui")),
            "the selected plan includes a managed or legacy panel package; use its own verified update workflow");
        let held=before.upgrades.iter().filter(|r|!upgrades.contains_key(&(r.package.clone(),r.architecture.clone()))).count();
        println!("Proposed installed-package upgrades: {}; new dependencies: {}; other candidates not selected: {}.",upgrades.len(),additions.len(),held);
        for ((name,arch),(old,new)) in &upgrades { println!("  {name}:{arch} {old} -> {new}"); }
        for ((name,arch),version) in &additions { println!("  new dependency: {name}:{arch} {version}"); }
        if action==SecurityDirect {
            let skipped=before.upgrades.iter().filter(|r|r.security && r.plan!="direct").count();
            println!("Only direct local APT security candidates are selected. Security candidates needing dependencies or kept back: {skipped}.");
        }
        if upgrades.is_empty() && additions.is_empty() {
            println!("No eligible selected updates. Other candidates may remain; no packages changed.");
            return Ok(());
        }
        let args=operation_args(action,&upgrades);
        anyhow::ensure!(exact_simulation(&args,&upgrades,&additions).await,"the exact selected operation differs from the local plan; no packages changed");
        println!("APT may restart services or ask about configuration files. Review its final native prompt; simulations are not a transaction lock.");
        confirm("APPLY")?;
        let again=check().await.ok_or_else(||anyhow::anyhow!("local APT plan became unknown; no packages changed"))?;
        anyhow::ensure!(before.state==again.state && before.upgrades==again.upgrades && before.new_dependencies==again.new_dependencies,
            "the local package plan changed while waiting; no packages changed");
        anyhow::ensure!(exact_simulation(&args,&upgrades,&additions).await,"the exact operation changed; no packages changed");
        execute(&args).await?;
        // APT's exit status is not enough: verify each selected version was
        // actually installed, using exact package names from the plan.
        for ((name,arch),version) in upgrades.iter().map(|(k,(_,v))|(k,v)).chain(additions.iter()) {
            let package=format!("{name}:{arch}");
            let output=timeout(Duration::from_secs(5),Command::new("/usr/bin/dpkg-query")
                .args(["-W","-f=${db:Status-Status} ${Version}",&package])
                .env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
                .stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).output()).await??;
            anyhow::ensure!(output.status.success() && output.stdout==format!("installed {version}").as_bytes(),
                "APT returned success but the selected version of {package} is not confirmed installed");
        }
        println!("Selected installed versions verified. Other candidates may remain; no reboot requested.");
        Ok(())
    }

    pub(super) async fn refresh_checked()->anyhow::Result<AptUpgradePlan>{
        anyhow::ensure!(rustix::process::geteuid().is_root(),"APT refresh requires root");
        let status=timeout(Duration::from_secs(180),Command::new("/usr/bin/apt-get")
            .args(["-o","Acquire::Retries=0","-o","Acquire::http::Timeout=15","-o","Acquire::https::Timeout=15"])
            .args(operation_args(super::MaintenanceAction::Refresh,&Candidates::new()))
            .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
            .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).kill_on_drop(true)
            .status()).await??;
        anyhow::ensure!(status.success(),"APT index refresh did not complete successfully");
        check().await.ok_or_else(||anyhow::anyhow!("refreshed APT plan could not be verified"))
    }

    /// The caller is the explicitly authorized installed update service, never
    /// the web account or a user-supplied command. Recheck the exact plan.
    pub(super) async fn apply_checked(action:super::MaintenanceAction, expected:&AptUpgradePlan)->anyhow::Result<()>{
        use super::MaintenanceAction::*;
        anyhow::ensure!(rustix::process::geteuid().is_root(),"APT installation requires root");
        anyhow::ensure!(matches!(action,SecurityDirect|UpgradeWithDependencies),"invalid web APT operation");
        let plan=check().await.ok_or_else(||anyhow::anyhow!("local APT plan is unknown"))?;
        anyhow::ensure!(plan.state==expected.state && plan.upgrades==expected.upgrades && plan.new_dependencies==expected.new_dependencies,
            "APT plan changed; check again before installation");
        let (upgrades,additions)=selected(&plan,action);
        anyhow::ensure!(!upgrades.keys().chain(additions.keys()).any(|(name,_)|matches!(name.as_str(),"connect-hub-re"|"connect-hub"|"3x-ui")),
            "managed or legacy panel package must use its own update workflow");
        anyhow::ensure!(!upgrades.is_empty(),"no eligible package updates");
        // Execute only the exact displayed installed-package versions. New
        // dependencies are resolved by APT and must match the verified plan.
        // Preserve manual/auto flags and refuse removals/downgrades/held changes.
        let mut args=operation_args(SecurityDirect,&upgrades);
        if action==UpgradeWithDependencies {
            args.retain(|a|a!="--only-upgrade");
        }
        let assume=args.iter().position(|a|a=="APT::Get::Assume-Yes=false").ok_or_else(||anyhow::anyhow!("APT guard options unavailable"))?;
        args[assume]="APT::Get::Assume-Yes=true".into();
        anyhow::ensure!(exact_simulation(&args,&upgrades,&additions).await,"exact web APT operation differs from approved plan");
        let status=Command::new("/usr/bin/apt-get").args(&args)
            .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL","C").env("HOME","/root")
            .env("DEBIAN_FRONTEND","noninteractive")
            .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await?;
        anyhow::ensure!(status.success(),"APT did not complete successfully; a local operator may need to resolve prompts or package state");
        for ((name,arch),version) in upgrades.iter().map(|(k,(_,v))|(k,v)).chain(additions.iter()){
            let package=format!("{name}:{arch}");
            let output=timeout(Duration::from_secs(5),Command::new("/usr/bin/dpkg-query")
                .args(["-W","-f=${db:Status-Status} ${Version}",&package])
                .env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C")
                .stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).output()).await??;
            anyhow::ensure!(output.status.success() && output.stdout==format!("installed {version}").as_bytes(),
                "selected installed package version was not confirmed");
        }
        Ok(())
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
            use super::super::MaintenanceAction::*;
            let (security_only,new)=selected(&plan,SecurityDirect);
            assert!(security_only.is_empty() && new.is_empty(),"security dependency must not be silently installed");
            let (no_new,new)=selected(&plan,UpgradeDirect);
            assert_eq!(no_new.len(),1);assert!(new.is_empty());
            let (expanded,new)=selected(&plan,UpgradeWithDependencies);
            assert_eq!(expanded.len(),2);assert_eq!(new.len(),1);
            let mut direct_security=plan.clone();
            direct_security.upgrades[0].plan="direct".into();
            let (exact,new)=selected(&direct_security,SecurityDirect);
            assert_eq!(exact.len(),1);assert!(new.is_empty());
            let args=operation_args(SecurityDirect,&exact);
            assert!(args.contains(&"--only-upgrade".into())&&args.contains(&"--no-remove".into()));
            assert!(args.contains(&"chre-fixture-security:amd64=2.0".into()));
            assert!(!args.iter().any(|a|a.starts_with("chre-fixture-simple")));
            assert_eq!(operation_args(Refresh,&Candidates::new()),vec!["--error-on=any","update"]);
            assert!(simulation("0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\nRemv foo\n",true).is_none());
            assert!(simulation("1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",false).is_none());
            assert!(candidates("Listing...\nfoo/stable 2.0 amd64 [weird]\n").is_none());
        }
    }
}

#[cfg(target_os = "linux")]
pub async fn maintain(action:MaintenanceAction)->anyhow::Result<()> {
    linux::maintain(action).await
}

pub(crate) async fn plan() -> AptUpgradePlan {
    #[cfg(target_os = "linux")]
    if let Some(plan)=linux::check().await { return plan; }
    AptUpgradePlan{checked_at:crate::now(),state:"unknown".into(),upgrades:Vec::new(),new_dependencies:Vec::new()}
}


#[cfg(target_os="linux")]
pub(crate) async fn refresh_checked()->anyhow::Result<AptUpgradePlan>{linux::refresh_checked().await}
#[cfg(target_os="linux")]
pub(crate) async fn apply_checked(action:MaintenanceAction,expected:&AptUpgradePlan)->anyhow::Result<()>{linux::apply_checked(action,expected).await}
