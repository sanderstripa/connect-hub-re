//! Strictly read-only component inventory. No network calls, APT refresh,
//! arbitrary package names, shell commands, or privilege escalation.
use connect_hub_domain::{ComponentInventory, ComponentVersion};

const MANAGED: [(&str, &str, &str); 5] = [
    ("connect-hub-re", "panel", "Connect Hub RE"),
    ("caddy", "network", "Caddy (системный пакет APT)"),
    ("fail2ban", "security", "Fail2ban"),
    ("openssl", "security", "OpenSSL"),
    ("base-files", "os", "Debian base-files"),
];

fn version_value(value: &str) -> Option<String> {
    let v = value.trim();
    (v.as_bytes().first().is_some_and(u8::is_ascii_digit) && v.len() <= 160 && v.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'~' | b':')
    })).then(|| v.to_string())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{process::Stdio, time::Duration};
    use tokio::{io::AsyncReadExt, process::Command, time::timeout};

    const MAX_OUTPUT: u64 = 128 * 1024;
    async fn command(exe: &str, args: &[&str]) -> Option<(i32, String)> {
        timeout(Duration::from_secs(8), async {
            let mut child = Command::new(exe)
                .args(args).env_clear().env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null())
                .stdout(Stdio::piped()).kill_on_drop(true).spawn().ok()?;
            let mut out = Vec::new();
            child.stdout.take()?.take(MAX_OUTPUT + 1).read_to_end(&mut out).await.ok()?;
            if out.len() as u64 > MAX_OUTPUT { return None; }
            let status = child.wait().await.ok()?.code()?;
            Some((status, String::from_utf8(out).ok()?))
        }).await.ok().flatten()
    }

    fn policy_for(output: &str, package: &str) -> (Option<String>, Option<String>, bool) {
        let header = format!("{package}:");
        let mut lines = output.lines().skip_while(|line| *line != header).skip(1);
        let mut installed = None;
        let mut candidate = None;
        let mut known = false;
        for line in lines.by_ref() {
            if !line.starts_with(' ') { break; }
            if let Some(value) = line.trim().strip_prefix("Installed:") {
                let v = value.trim();
                installed = version_value(v);
                known = v == "(none)" || installed.is_some();
            }
            if let Some(value) = line.trim().strip_prefix("Candidate:") {
                candidate = version_value(value);
            }
        }
        (installed, candidate, known)
    }

    pub(super) async fn managed() -> Vec<ComponentVersion> {
        let mut args = vec!["-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy"];
        args.extend(MANAGED.iter().map(|(name, _, _)| *name));
        let policy = command("/usr/bin/apt-cache", &args).await
            .filter(|(status, _)| *status == 0).map(|(_, text)| text);
        let mut query = vec!["-W", "-f=${binary:Package}\t${db:Status-Abbrev}\t${Version}\n"];
        query.extend(MANAGED.iter().map(|(name, _, _)| *name));
        // dpkg-query may return status 1 when optional packages are absent;
        // it still gives valid installed rows for the named package set.
        let installed_rows = command("/usr/bin/dpkg-query", &query).await
            .filter(|(status, _)| matches!(*status, 0 | 1)).map(|(_, text)| text);
        let mut rows = Vec::new();
        for (name, group, label) in MANAGED {
            let (cached_installed, candidate, known) = policy.as_deref()
                .map(|p| policy_for(p, name)).unwrap_or_default();
            let installed = installed_rows.as_deref().and_then(|output| {
                output.lines().find_map(|line| {
                    let mut fields = line.split('\t');
                    let id = fields.next()?;
                    let exact_name = id == name || id.split_once(':').is_some_and(|(base, arch)|
                        base == name && !arch.is_empty() && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
                    if !exact_name || fields.next()? != "ii " { return None; }
                    version_value(fields.next()?)
                })
            }).or(cached_installed);
            let state = match (installed.as_deref(), candidate.as_deref(), known) {
                (Some(a), Some(b), _) if a == b => "cache_equal",
                (Some(a), Some(b), _) => match command("/usr/bin/dpkg", &["--compare-versions", a, "lt", b]).await.map(|x| x.0) {
                    Some(0) => "update_available",
                    Some(1) => "candidate_not_newer",
                    _ => "unknown",
                },
                (Some(_), None, _) => "no_candidate",
                (None, _, true) => "not_installed",
                _ => "unknown",
            };
            rows.push(ComponentVersion {id: name.into(), group: group.into(), label: label.into(),
                installed, candidate, state: state.into()});
        }
        rows
    }

    fn caddy_version(output: &str) -> Option<String> {
        let version = output.split_whitespace().next()?;
        version_value(version.strip_prefix('v').unwrap_or(version))
    }

    // The managed HTTPS copy is independent of the system APT package.
    // Ask only the fixed, root-controlled executable for its own version;
    // never run a caller-supplied path, shell, or Caddy configuration.
    pub(super) async fn caddy() -> ComponentVersion {
        use std::{fs, os::unix::fs::MetadataExt};
        const PATH: &str = "/usr/lib/connect-hub-re/caddy";
        let metadata = fs::symlink_metadata(PATH);
        let safe = metadata.as_ref().is_ok_and(|m| m.is_file() && m.uid() == 0 &&
            m.mode() & 0o6022 == 0 && m.mode() & 0o111 != 0) &&
            ["/", "/usr", "/usr/lib", "/usr/lib/connect-hub-re"].iter().all(|path|
                fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0));
        let installed = if safe {
            command(PATH, &["version"]).await.filter(|(status, _)| *status == 0)
                .and_then(|(_, output)| caddy_version(&output))
        } else { None };
        let state = if installed.is_some() { "reported" }
            else if metadata.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) { "not_installed" }
            else { "unknown" };
        ComponentVersion {id: "caddy-managed".into(), group: "network".into(),
            label: "Caddy (HTTPS панели)".into(), installed, candidate: None, state: state.into()}
    }

    // Only the exact package-managed binary hash proves a known installed
    // version. Never execute a binary just to display a version in the panel.
    pub(super) fn fixed_engine(id:&str,label:&str,path:&str,pin:&str,version:&str)->ComponentVersion{
        use sha2::{Digest,Sha256};
        use std::{fs,io::Read,os::unix::fs::MetadataExt};
        let result=(||{
            let meta=fs::symlink_metadata(path).ok()?;
            if !meta.is_file()||meta.uid()!=0||meta.mode()&0o6022!=0||meta.len()>64*1024*1024||meta.mode()&0o111==0{return None;}
            let mut file=fs::File::open(path).ok()?.take(64*1024*1024+1);
            let mut digest=Sha256::new();let mut block=[0;32*1024];let mut count=0u64;
            loop{let n=file.read(&mut block).ok()?;if n==0{break;}count+=n as u64;digest.update(&block[..n]);}
            if count!=meta.len(){return None;}
            if hex::encode(digest.finalize())==pin {Some(version.to_owned())}
            else if id=="xray" {crate::geodata::managed_manifest(std::path::Path::new(path)).map(|(tag,_,_)|tag.trim_start_matches('v').to_owned())}
            else {None}
        })();
        let state=if result.is_some(){"verified"}else if fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){"not_installed"}else{"unknown"};
        ComponentVersion{id:id.into(),group:"network".into(),label:label.into(),installed:result,candidate:Some(version.into()),state:state.into()}
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn parses_only_a_real_caddy_version_token() {
            assert_eq!(caddy_version("v2.10.2 h1:abc\n"), Some("2.10.2".into()));
            assert_eq!(caddy_version("2.10.2"), Some("2.10.2".into()));
            assert_eq!(caddy_version("(devel)"), None);
            assert_eq!(caddy_version("error v2.10.2"), None);
        }

        #[test]
        fn policy_preserves_debian_epochs_and_missing_candidates() {
            let data = "caddy:\n  Installed: 2:2.1.0-1\n  Candidate: 2:2.1.0-2\n  Version table:\nfail2ban:\n  Installed: (none)\n  Candidate: 1.1.0~rc1-2\n";
            assert_eq!(policy_for(data, "caddy"), (Some("2:2.1.0-1".into()), Some("2:2.1.0-2".into()), true));
            assert_eq!(policy_for(data, "fail2ban"), (None, Some("1.1.0~rc1-2".into()), true));
            assert_eq!(policy_for(data, "openssl"), (None, None, false));
            assert_eq!(version_value("1.0 --bad"), None);
        }
    }
}

pub(crate) async fn inventory() -> ComponentInventory {
    #[cfg(target_os = "linux")]
    let items = {
        let mut rows = linux::managed().await;
        rows.push(linux::caddy().await);
        if let Ok(engines)=tokio::task::spawn_blocking(||[
            linux::fixed_engine("xray","Xray Core","/usr/lib/connect-hub-re/xray","e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d","26.11.9"),
            linux::fixed_engine("hysteria2","Hysteria2 · Shoes","/usr/lib/connect-hub-re/shoes","e075705f17f9fb553d1304a727c8f0aeabc9f810d29be778105cba7e53573eda","0.3.8"),
            linux::fixed_engine("tuic","TUIC","/usr/lib/connect-hub-re/tuic-server","d056071a146c04ab8d4455a3798f31f39072f19e209e508595f1879e2d6b372c","2.5.0"),
        ]).await {rows.extend(engines);}
        rows
    };
    #[cfg(not(target_os = "linux"))]
    let items = MANAGED.iter().map(|(id, group, label)| ComponentVersion {
        id: (*id).into(), group: (*group).into(), label: (*label).into(),
        installed: None, candidate: None, state: "unknown".into()
    }).collect();
    ComponentInventory { checked_at: crate::now(), panel_version: env!("CARGO_PKG_VERSION").into(), items }
}
