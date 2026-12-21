//! A signed host archive selects one indivisible set of executables.
use super::*;
use crate::paths::{cleanup_retired_binaries, remove_if_present};
use sbm_model::ClientOs;
use std::io::{self, Cursor, Read};

const MEMBER_LIMIT: u64 = 128 * 1024 * 1024;

/// Exercise the staged task entry with an empty profile, never the user's capture state.
#[cfg(windows)]
pub fn probe_windows_host(host_exe: &Path, expected_version: &str) -> Result<(), String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let nonce = random_hex_secret(16)?;
    let root = std::env::temp_dir().join(format!("sbc-probe-{}", nonce.expose_secret()));
    fs::create_dir(&root).map_err(|e| format!("create host probe profile: {e}"))?;
    let profile = Workspace(root);
    let mut command = Command::new(host_exe);
    crate::paths::hide_background_window(&mut command);
    let mut child = command
        .env("LOCALAPPDATA", &profile.0)
        .current_dir(&profile.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("launch staged sbc-host: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let error = match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(status)) => return Err(format!("staged sbc-host failed: {status}")),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Ok(None) => "staged sbc-host timed out after 15s".to_string(),
            Err(e) => format!("wait for staged sbc-host: {e}"),
        };
        if child.kill().is_ok() {
            let _ = child.wait();
        }
        return Err(error);
    }
    let mut log = String::new();
    fs::File::open(profile.0.join("sbc/sing-box.log"))
        .and_then(|file| file.take(1024 * 1024).read_to_string(&mut log))
        .map_err(|e| format!("read staged sbc-host log: {e}"))?;
    if !log.contains(&format!("sbc-host {expected_version} starting"))
        || !log.contains("capture mode is off")
    {
        return Err("staged sbc-host did not confirm version and inactive capture".into());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn probe_windows_host(_host_exe: &Path, _expected_version: &str) -> Result<(), String> {
    Ok(())
}

/// Verified host client binaries installed under `<data>/cli/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSnapshot {
    /// Digest of the signed manifest's compressed archive.
    pub archive_sha256: String,
    /// Exact installed member filenames mapped to SHA-256 digests.
    pub files: BTreeMap<String, String>,
}

pub struct StagedHost {
    workspace: Workspace,
    os: ClientOs,
    cli: PathBuf,
    snapshot: HostSnapshot,
}

impl StagedHost {
    pub fn from_archive(
        layout: &Layout,
        os: ClientOs,
        artifact: &ManifestArtifact,
        bytes: &[u8],
    ) -> Result<Self, String> {
        if artifact.kind != ArtifactKind::Sbc
            || !artifact.path.ends_with(os.host_archive_ext())
            || bytes.len() > 200 * 1024 * 1024
        {
            return Err("invalid sbc archive".into());
        }
        verify_artifact_bytes(artifact, bytes)?;
        let workspace = Workspace::new(layout)?;
        let mut files = BTreeMap::new();
        let mut extract = |name: &str, size: u64, reader: &mut dyn Read| -> Result<(), String> {
            if !(1..=MEMBER_LIMIT).contains(&size) {
                return Err(format!("invalid {name} size"));
            }
            let path = workspace.0.join(name);
            let mut file = fs::File::create_new(&path).map_err(|e| e.to_string())?;
            if io::copy(&mut reader.take(size + 1), &mut file).map_err(|e| e.to_string())? != size {
                return Err(format!("incorrect {name} size"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
            }
            drop(file);
            files.insert(name.to_owned(), digest(&path)?);
            Ok(())
        };
        if os == ClientOs::Windows {
            let mut input = Cursor::new(bytes);
            sbm_model::check_windows_headers(&mut input)
                .map_err(|e| format!("ZIP headers: {e}"))?;
            let mut zip = zip::ZipArchive::new(input).map_err(|e| e.to_string())?;
            for &name in os.host_members() {
                let mut entry = zip.by_name(name).map_err(|e| e.to_string())?;
                if entry.name_raw() != name.as_bytes()
                    || !entry.is_file()
                    || !matches!(
                        entry.unix_mode().unwrap_or_default() & 0o170000,
                        0 | 0o100000
                    )
                {
                    return Err(format!("invalid regular file {name}"));
                }
                extract(name, entry.size(), &mut entry)?;
            }
        } else {
            let mut tar = tar::Archive::new(flate2::bufread::GzDecoder::new(bytes));
            let mut seen = false;
            for entry in tar.entries().map_err(|e| e.to_string())?.raw(true) {
                let mut entry = entry.map_err(|e| e.to_string())?;
                if seen
                    || entry.path_bytes().as_ref() != b"sbc"
                    || !entry.header().entry_type().is_file()
                {
                    return Err("expected one regular sbc entry".into());
                }
                extract("sbc", entry.size(), &mut entry)?;
                seen = true;
            }
            let mut tail = tar.into_inner().take(MEMBER_LIMIT + 1);
            let mut buf = [0; 8192];
            loop {
                let n = tail.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                if tail.limit() == 0 || buf[..n].iter().any(|&b| b != 0) {
                    return Err("invalid trailing tar data".into());
                }
            }
            if !seen || !tail.into_inner().into_inner().is_empty() {
                return Err("invalid sbc tar archive".into());
            }
        }
        let cli = workspace.0.join(os.host_cli());
        Ok(Self {
            workspace,
            os,
            cli,
            snapshot: HostSnapshot {
                archive_sha256: artifact.sha256.to_ascii_lowercase(),
                files,
            },
        })
    }
    pub fn cli_binary(&self) -> &Path {
        &self.cli
    }
    pub fn snapshot(&self) -> &HostSnapshot {
        &self.snapshot
    }
    pub fn member_path(&self, name: &str) -> PathBuf {
        self.workspace.0.join(name)
    }
    pub fn verify_staged(&self) -> Result<(), String> {
        verify_members(&self.workspace.0, self.os, &self.snapshot)
    }
}

fn digest(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || !(1..=MEMBER_LIMIT).contains(&meta.len()) {
        return Err("unsafe host member".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o100 == 0 {
            return Err("host member not executable".into());
        }
    }
    Ok(sha256_hex(&fs::read(path).map_err(|e| e.to_string())?))
}
fn verify_members(dir: &Path, os: ClientOs, host: &HostSnapshot) -> Result<(), String> {
    require_directory(dir)?;
    if host
        .files
        .keys()
        .map(String::as_str)
        .ne(os.host_members().iter().copied())
    {
        return Err("unexpected host member set".into());
    }
    for (name, expected) in &host.files {
        if !digest(&dir.join(name))?.eq_ignore_ascii_case(expected) {
            return Err(format!("damaged host member: {name}"));
        }
    }
    Ok(())
}
pub fn verify_host_installed(
    layout: &Layout,
    os: ClientOs,
    host: &HostSnapshot,
) -> Result<(), String> {
    verify_members(&layout.cli_dir(), os, host)
}

struct Member {
    live: PathBuf,
    temp: PathBuf,
    retired: Option<PathBuf>,
    linked: bool,
    promoted: bool,
}

/// Keep rollback material until the state rename selects this host.
#[must_use]
pub struct HostSwapGuard {
    dir: PathBuf,
    members: Vec<Member>,
    windows: bool,
    finished: bool,
}

fn exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(format!("unsafe host path {}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

impl HostSwapGuard {
    /// Share the state-commit boundary and explicit rollback errors between install and upgrade.
    pub fn commit_after_promotion(
        layout: &Layout,
        host: &StagedHost,
        save: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let guard = Self::promote(layout, host)?;
        if let Err(e) = save() {
            return Err(guard.abort(e));
        }
        guard.commit();
        Ok(())
    }

    pub fn promote(layout: &Layout, host: &StagedHost) -> Result<Self, String> {
        Self::promote_with(layout, host, |_, _| Ok(()))
    }

    fn promote_with(
        layout: &Layout,
        host: &StagedHost,
        mut before: impl FnMut(&str, usize) -> Result<(), String>,
    ) -> Result<Self, String> {
        host.verify_staged()?;
        let dir = layout.cli_dir();
        ensure_store(&dir)?;
        let mut guard = Self {
            dir,
            members: Vec::new(),
            windows: host.os == ClientOs::Windows,
            finished: false,
        };
        let nonce = random_hex_secret(16)?;
        let nonce = nonce.expose_secret();
        let swap = (|| -> Result<(), String> {
            for (i, &name) in host.os.host_members().iter().enumerate() {
                before("stage", i)?;
                let temp = guard.dir.join(format!(".new-{nonce}-{name}"));
                let live = guard.dir.join(name);
                fs::rename(host.member_path(name), &temp)
                    .map_err(|e| format!("stage {name}: {e}"))?;
                guard.members.push(Member {
                    live,
                    temp,
                    retired: None,
                    linked: false,
                    promoted: false,
                });
            }
            for (i, m) in guard.members.iter_mut().enumerate() {
                before("retire", i)?;
                if exists(&m.live)? {
                    let backup = guard
                        .dir
                        .join(format!("{}.old-{nonce}", host.os.host_members()[i]));
                    // Unix keeps the live name until the atomic replacement. A
                    // hard link retains the exact inode even on a full volume.
                    if !guard.windows {
                        match fs::hard_link(&m.live, &backup) {
                            Ok(()) => m.linked = true,
                            Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                            Err(e) => return Err(format!("back up host: {e}")),
                        }
                    }
                    if !m.linked {
                        fs::rename(&m.live, &backup).map_err(|e| format!("retire host: {e}"))?;
                    }
                    m.retired = Some(backup);
                }
                // Finish each promotion before retiring the next entry point.
                before("promote", i)?;
                fs::rename(&m.temp, &m.live).map_err(|e| format!("promote host: {e}"))?;
                m.promoted = true;
            }
            verify_host_installed(layout, host.os, host.snapshot())
        })();
        if let Err(e) = swap {
            return Err(guard.abort(e));
        }
        Ok(guard)
    }
    pub fn commit(mut self) {
        self.finished = true;
        if self.windows {
            cleanup_retired_binaries(&self.dir);
        } else if let Some(backup) = &self.members[0].retired {
            let _ = remove_if_present(backup);
        }
    }
    pub fn abort(mut self, error: String) -> String {
        match self.rollback() {
            Ok(()) => error,
            Err(e) => format!("{error}; host rollback failed: {e}"),
        }
    }
    fn rollback(&mut self) -> Result<(), String> {
        self.finished = true;
        let mut errors = Vec::new();
        for m in self.members.iter().rev() {
            if self.windows
                && m.promoted
                && let Err(e) = fs::rename(&m.live, &m.temp)
            {
                errors.push(format!("move aside {}: {e}", m.live.display()));
                continue;
            }
            if let Some(old) = &m.retired {
                if m.linked && !m.promoted {
                    // Both names still point to the old inode.
                    if let Err(e) = remove_if_present(old) {
                        errors.push(e)
                    }
                } else if let Err(e) = fs::rename(old, &m.live) {
                    errors.push(format!("restore {}: {e}", old.display()));
                }
            } else if !self.windows
                && m.promoted
                && let Err(e) = remove_if_present(&m.live)
            {
                errors.push(e)
            }
            if let Err(e) = remove_if_present(&m.temp) {
                errors.push(e)
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}
impl Drop for HostSwapGuard {
    fn drop(&mut self) {
        if !self.finished
            && let Err(e) = self.rollback()
        {
            eprintln!("host rollback failed: {e}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::write_file_atomic;
    use std::io::Write;

    fn paired(layout: &Layout) -> StagedHost {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ClientOs::Windows.host_members() {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"new").unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();
        let artifact = ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: Some("windows-amd64".into()),
            tag: None,
            path: "sbc/windows-amd64/sbc.zip".into(),
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
        };
        StagedHost::from_archive(layout, ClientOs::Windows, &artifact, &bytes).unwrap()
    }

    #[test]
    fn paired_swap_rolls_back_every_boundary_on_fresh_partial_and_paired_hosts() {
        for existing in [0, 1, 2] {
            for step in ["stage", "retire", "promote", "save_state", "commit"] {
                let root = Workspace(std::env::temp_dir().join(format!(
                    "host-{}",
                    random_hex_secret(12).unwrap().expose_secret()
                )));
                let layout = Layout::in_dir(&root.0);
                let dir = layout.cli_dir();
                fs::create_dir_all(&dir).unwrap();
                let names = ["sbc.exe", "sbc-host.exe"];
                for name in &names[..existing] {
                    write_file_atomic(&dir.join(name), name.as_bytes(), 0o755).unwrap();
                }
                let retired = dir.join("sbc.exe.old-earlier");
                fs::write(&retired, b"retired").unwrap();
                let host = paired(&layout);
                let result = HostSwapGuard::promote_with(&layout, &host, |phase, i| {
                    if phase == "retire" && i == 1 {
                        assert_eq!(
                            fs::read(dir.join(ClientOs::Windows.host_service_entry())).unwrap(),
                            b"new"
                        );
                    }
                    if phase == step && i == 1 {
                        Err("injected".into())
                    } else {
                        Ok(())
                    }
                });
                assert!(retired.exists());
                match step {
                    "commit" => {
                        result.unwrap().commit();
                        assert!(!retired.exists());
                        verify_host_installed(&layout, ClientOs::Windows, host.snapshot()).unwrap();
                        fs::write(dir.join("sbc-host.exe"), b"bad").unwrap();
                        assert!(
                            verify_host_installed(&layout, ClientOs::Windows, host.snapshot())
                                .is_err()
                        );
                        continue;
                    }
                    "save_state" => {
                        let guard = result.unwrap();
                        fs::create_dir_all(layout.state_file()).unwrap();
                        let storage = crate::storage::ClientStorage::new(layout.clone());
                        let err = storage.save_state(&Default::default()).unwrap_err();
                        assert_eq!(guard.abort(err.clone()), err);
                    }
                    _ => assert!(result.is_err()),
                }
                assert!(retired.exists());
                assert_eq!(fs::read_dir(&dir).unwrap().count(), existing + 1);
                for (i, name) in names.iter().enumerate() {
                    if i < existing {
                        assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes())
                    } else {
                        assert!(!dir.join(name).exists())
                    }
                }
            }
        }
    }

    #[test]
    fn modified_staging_and_untrusted_snapshot_paths_are_rejected() {
        let root = Workspace(std::env::temp_dir().join(format!(
            "host-{}",
            random_hex_secret(12).unwrap().expose_secret()
        )));
        let layout = Layout::in_dir(&root.0);
        let host = paired(&layout);
        fs::write(host.member_path("sbc-host.exe"), b"tampered").unwrap();
        assert!(HostSwapGuard::promote(&layout, &host).is_err());
        assert!(!layout.cli_dir().exists());
        let host = paired(&layout);
        HostSwapGuard::promote(&layout, &host).unwrap().commit();
        let mut snapshot = host.snapshot().clone();
        snapshot
            .files
            .insert("../outside".into(), sha256_hex(b"new"));
        assert!(verify_host_installed(&layout, ClientOs::Windows, &snapshot).is_err());
    }
}
