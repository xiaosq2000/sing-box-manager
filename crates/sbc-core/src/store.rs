//! Immutable runtime objects. Publication makes bytes available; only a state.json
//! commit selects them. Writers publish under sbc.lock and never collect old objects.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use sbm_crypto::sha256_hex;
use sbm_model::{ArtifactKind, ManifestArtifact};
use serde::{Deserialize, Serialize};

use crate::paths::{Layout, ensure_private_dir};
use crate::storage::random_hex_secret;
use crate::trust::verify_artifact_bytes;

mod archive;
mod host_archive;
mod rules;

pub use host_archive::{
    HostSnapshot, HostSwapGuard, StagedHost, probe_windows_host, verify_host_installed,
};
pub use rules::StagedRules;

/// Verified immutable `sing-box` core snapshot stored at `<data>/store/<content_id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSnapshot {
    /// Digest of the signed manifest's compressed archive, not the executable.
    pub archive_sha256: String,
    /// Digest of the sorted `name:sha256\n` records for the unpacked files.
    pub content_id: String,
    pub binary_sha256: String,
    pub files: BTreeMap<String, String>,
}

/// Unique private workspace on the executable filesystem (not a possibly noexec /tmp).
pub(crate) struct Workspace(pub(crate) PathBuf);

impl Workspace {
    pub(crate) fn new(layout: &Layout) -> Result<Self, String> {
        ensure_private_dir(&layout.data)?;
        let nonce = random_hex_secret(16)?;
        let dir = layout
            .data
            .join(format!(".stage-{}", nonce.expose_secret()));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("create snapshot workspace: {e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn require_directory(path: &Path) -> Result<(), String> {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "missing or unsafe snapshot directory: {}",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_store(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => ensure_private_dir(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => require_directory(path),
        Err(e) => Err(format!("create snapshot directory {}: {e}", path.display())),
    }
}

fn companion(name: &str) -> bool {
    matches!(name, "libcronet.so" | "libcronet.dylib" | "libcronet.dll")
}

fn core_files(dir: &Path, binary: &str) -> Result<BTreeMap<String, String>, String> {
    require_directory(dir)?;
    let mut files = BTreeMap::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("read core snapshot: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read core entry: {e}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid core filename")?;
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|e| format!("stat core file: {e}"))?;
        if !meta.is_file() || (name != binary && !companion(&name)) {
            return Err(format!("unexpected core snapshot entry: {name:?}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if name == binary && meta.permissions().mode() & 0o100 == 0 {
                return Err("sing-box snapshot is not executable".into());
            }
        }
        let bytes = fs::read(entry.path()).map_err(|e| format!("read core file {name}: {e}"))?;
        files.insert(name, sha256_hex(&bytes));
    }
    if !files.contains_key(binary) {
        return Err("missing sing-box executable".into());
    }
    Ok(files)
}

fn content_id(files: &BTreeMap<String, String>) -> String {
    let canonical: String = files
        .iter()
        .map(|(name, digest)| format!("{name}:{digest}\n"))
        .collect();
    sha256_hex(canonical.as_bytes())
}

/// Check the root-owned copy, not a second lookup of the user-controlled source.
pub fn verify_tun_core_copy(dir: &Path, expected_id: &str) -> Result<(), String> {
    if content_id(&core_files(dir, "sing-box")?) != expected_id {
        return Err("sing-box changed while staging Linux TUN".into());
    }
    Ok(())
}

fn verify_directory(dir: &Path, binary: &str, core: &CoreSnapshot) -> Result<PathBuf, String> {
    let files = core_files(dir, binary)?;
    if files != core.files
        || files[binary] != core.binary_sha256
        || content_id(&files) != core.content_id
    {
        return Err("damaged sing-box snapshot; run `sbc upgrade`".into());
    }
    Ok(dir.join(binary))
}

/// Return the selected executable only after verifying the entire directory, including libraries.
pub fn verify_core_snapshot(layout: &Layout, core: &CoreSnapshot) -> Result<PathBuf, String> {
    let dir = layout.core_snapshot_dir(&core.content_id)?;
    require_directory(&layout.store_dir())?;
    verify_directory(&dir, &format!("sing-box{}", layout.exe_suffix), core)
}

/// The exact directory used by `sing-box check` is renamed into the store, never re-extracted.
pub struct StagedCore {
    workspace: Workspace,
    binary: PathBuf,
    snapshot: CoreSnapshot,
}

impl StagedCore {
    /// `artifact` must come from the verified platform manifest.
    pub fn from_archive(
        layout: &Layout,
        artifact: &ManifestArtifact,
        bytes: &[u8],
    ) -> Result<Self, String> {
        if artifact.kind != ArtifactKind::SingBox {
            return Err("expected a sing-box archive".into());
        }
        verify_artifact_bytes(artifact, bytes)?;
        let workspace = Workspace::new(layout)?;
        let name = format!("sing-box{}", layout.exe_suffix);
        archive::extract(bytes, artifact.path.ends_with(".zip"), &workspace.0, &name)?;
        let files = core_files(&workspace.0, &name)?;
        let snapshot = CoreSnapshot {
            archive_sha256: artifact.sha256.to_ascii_lowercase(),
            content_id: content_id(&files),
            binary_sha256: files[&name].clone(),
            files,
        };
        let binary = workspace.0.join(name);
        Ok(Self {
            workspace,
            binary,
            snapshot,
        })
    }

    pub fn binary(&self) -> &Path {
        &self.binary
    }

    pub fn publish(self, layout: &Layout) -> Result<CoreSnapshot, String> {
        let core = self.snapshot;
        let destination = layout.core_snapshot_dir(&core.content_id)?;
        let binary = format!("sing-box{}", layout.exe_suffix);
        verify_directory(&self.workspace.0, &binary, &core)?;
        ensure_store(&layout.store_dir())?;
        if verify_directory(&destination, &binary, &core).is_ok() {
            return Ok(core);
        }
        // Never overwrite individual files or follow a corrupt target symlink. An
        // already-invalid object is kept aside, including any open Windows handles.
        let nonce = random_hex_secret(16)?;
        let aside = layout
            .store_dir()
            .join(format!(".damaged-{}", nonce.expose_secret()));
        let retired = match fs::rename(&destination, &aside) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("retire damaged core: {e}")),
        };
        if let Err(e) = fs::rename(&self.workspace.0, &destination) {
            if retired {
                let _ = fs::rename(aside, destination);
            }
            return Err(format!("publish core snapshot: {e}"));
        }
        Ok(core)
    }
}

#[cfg(test)]
pub(crate) mod tests;
