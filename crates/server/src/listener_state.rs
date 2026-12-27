//! Private persistence directories for separately managed protocol listeners.
use std::path::{Path, PathBuf};

pub(crate) const MAX_LISTENERS: usize = 128;

pub(crate) fn connection_directory(root: &Path, id: &str, create: bool) -> Result<PathBuf, String> {
    let identity = uuid::Uuid::parse_str(id).map_err(|_| "invalid listener identity")?;
    if identity.to_string() != id {
        return Err("noncanonical listener identity".into());
    }
    let dir = root.join(format!("listener-{identity}"));
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let check = |path: &Path| -> Result<(), String> {
            let metadata = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect listener state directory")?;
            if !metadata.is_dir() || metadata.uid() != crate::local_worker::euid()
                || metadata.gid() != crate::local_worker::egid() || metadata.mode() & 0o777 != 0o700
                || path.canonicalize().ok().as_deref() != Some(path) {
                return Err("unsafe listener state directory".into());
            }
            Ok(())
        };
        check(root)?;
        if !create {
            match std::fs::symlink_metadata(&dir) {
                Ok(_) => check(&dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect listener state directory".into()),
            }
            return Ok(dir);
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => { std::fs::File::open(root).and_then(|f| f.sync_all()).map_err(|_| "cannot sync listener state directory")?; }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("cannot create listener state directory".into()),
        }
        check(&dir)?;
        Ok(dir)
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = (dir,create); Err("persistent listener state requires Linux".into()) }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn stable_private_paths_and_distinct_listeners() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let a = uuid::Uuid::new_v4().to_string();
        let b = uuid::Uuid::new_v4().to_string();
        let p = connection_directory(&root, &a,true).unwrap();
        assert_eq!(p, connection_directory(&root, &a,true).unwrap());
        assert_ne!(p, connection_directory(&root, &b,true).unwrap());
        assert!(connection_directory(&root, "../other",true).is_err());
        let c = uuid::Uuid::new_v4().to_string();
        std::os::unix::fs::symlink(&p, root.join(format!("listener-{c}"))).unwrap();
        assert!(connection_directory(&root, &c,true).is_err());
    }
}
