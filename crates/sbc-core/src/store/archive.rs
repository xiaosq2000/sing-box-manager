//! Extract only the platform executable and known libraries, never archive paths or modes.
use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;

use crate::paths::write_file_atomic;

const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

fn leaf(path: &str) -> Result<&str, String> {
    if path.contains(['\\', '\0', ':']) || path.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(format!("unsafe archive member path: {path:?}"));
    }
    Ok(path.rsplit('/').next().unwrap())
}

pub(super) fn extract(bytes: &[u8], zip: bool, dir: &Path, binary: &str) -> Result<(), String> {
    let mut remaining = MAX_EXTRACTED_BYTES;
    let mut extract_file = |path: &str, entry: &mut dyn Read| -> Result<(), String> {
        let name = leaf(path)?;
        // Official archives also contain a license, never part of the runtime.
        if name == "LICENSE" {
            return Ok(());
        }
        let mode = if name == binary {
            0o755
        } else if super::companion(name) {
            0o644
        } else {
            return Err(format!("unexpected sing-box archive entry: {name:?}"));
        };
        let target = dir.join(name);
        if target
            .try_exists()
            .map_err(|e| format!("inspect staged archive entry: {e}"))?
        {
            return Err(format!("duplicate sing-box archive entry: {name}"));
        }
        let mut data = Vec::new();
        entry
            .take(remaining + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("extract {name}: {e}"))?;
        remaining = remaining
            .checked_sub(data.len() as u64)
            .ok_or("extracted archive exceeded size limit")?;
        write_file_atomic(&target, &data, mode)
    };

    if zip {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| format!("open zip archive: {e}"))?;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| format!("read zip entry: {e}"))?;
            if entry.is_symlink() {
                return Err("disallowed link in sing-box archive".into());
            }
            if entry.is_dir() {
                leaf(entry.name().trim_end_matches('/'))?;
                continue;
            }
            if entry
                .unix_mode()
                .is_some_and(|m| !matches!(m & 0o170000, 0 | 0o100000))
            {
                return Err("disallowed special file in sing-box archive".into());
            }
            let path = entry.name().to_owned();
            extract_file(&path, &mut entry)?;
        }
    } else {
        let mut archive = tar::Archive::new(GzDecoder::new(bytes));
        for entry in archive
            .entries()
            .map_err(|e| format!("open tar archive: {e}"))?
        {
            let mut entry = entry.map_err(|e| format!("read tar entry: {e}"))?;
            let path = String::from_utf8(entry.path_bytes().into_owned())
                .map_err(|_| "invalid tar path")?;
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                leaf(path.trim_end_matches('/'))?;
                continue;
            }
            if !kind.is_file() {
                return Err("disallowed link or special file in sing-box archive".into());
            }
            extract_file(&path, &mut entry)?;
        }
    }
    Ok(())
}
