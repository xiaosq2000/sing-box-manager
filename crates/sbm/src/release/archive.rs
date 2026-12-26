use super::{
    EXECUTABLE_ARCHIVE_MODE, PlatformSpec, REGULAR_ARCHIVE_MODE, UPSTREAM_VERSION_MARKER,
    copy_bounded, open_prebuilt, set_unix_mode, write_file_with_mode,
};
use chrono::Utc;
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

pub(super) fn extract_into_cache_atomically(
    archive_path: &Path,
    is_zip: bool,
    dest_root: &Path,
    version: &str,
    platform: &PlatformSpec,
) -> Result<PathBuf, String> {
    let parent = dest_root
        .parent()
        .ok_or_else(|| format!("invalid extraction dest {}", dest_root.display()))?;
    fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    let leaf = dest_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("extract");
    let tmp_root = parent.join(format!(
        ".{leaf}.extract-{}-{}.tmp",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let extract_res = (|| -> Result<(), String> {
        safe_extract_archive(archive_path, is_zip, &tmp_root)?;
        let expected = tmp_root.join(platform.extracted_dir_name(version));
        if !expected.is_dir() {
            return Err(format!(
                "extracted archive {} did not contain expected directory {}",
                archive_path.display(),
                expected.display()
            ));
        }
        write_file_with_mode(
            &tmp_root.join(UPSTREAM_VERSION_MARKER),
            format!("{version}\n").as_bytes(),
            REGULAR_ARCHIVE_MODE,
        )?;
        if dest_root.exists() {
            let _ = fs::remove_dir_all(dest_root);
        }
        fs::rename(&tmp_root, dest_root).map_err(|err| {
            format!(
                "commit extracted upstream {} -> {}: {err}",
                tmp_root.display(),
                dest_root.display()
            )
        })?;
        Ok(())
    })();
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&tmp_root);
        return Err(err);
    }
    Ok(dest_root.join(platform.extracted_dir_name(version)))
}

/// Extract a `.tar.gz` or `.zip` safely into `dest_root`, rejecting path traversal,
/// symlinks, hardlinks, device nodes, and decompression bombs.
pub fn safe_extract_archive(
    archive_path: &Path,
    is_zip: bool,
    dest_root: &Path,
) -> Result<(), String> {
    if dest_root.exists() {
        fs::remove_dir_all(dest_root)
            .map_err(|err| format!("clean extraction dir {}: {err}", dest_root.display()))?;
    }
    fs::create_dir_all(dest_root)
        .map_err(|err| format!("create extraction dir {}: {err}", dest_root.display()))?;

    let mut total_bytes: u64 = 0;

    if is_zip {
        let file = File::open(archive_path)
            .map_err(|err| format!("open zip {}: {err}", archive_path.display()))?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|err| format!("parse zip {}: {err}", archive_path.display()))?;
        for idx in 0..archive.len() {
            let mut entry = archive
                .by_index(idx)
                .map_err(|err| format!("read zip entry #{idx}: {err}"))?;
            let rel = validate_archive_rel_path(entry.name())?;
            if entry.is_symlink() {
                return Err(format!("unsafe symlink in zip archive: {:?}", entry.name()));
            }
            if let Some(unix_mode) = entry.unix_mode() {
                let file_type = unix_mode & 0o170000;
                if file_type != 0 && file_type != 0o040000 && file_type != 0o100000 {
                    return Err(format!(
                        "unsafe file type in zip archive: {:?}",
                        entry.name()
                    ));
                }
            }
            let out_path = dest_root.join(&rel);
            if entry.is_dir() {
                fs::create_dir_all(&out_path)
                    .map_err(|err| format!("create dir {}: {err}", out_path.display()))?;
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create dir {}: {err}", parent.display()))?;
            }
            let mut out = File::create(&out_path)
                .map_err(|err| format!("create file {}: {err}", out_path.display()))?;
            total_bytes = copy_bounded(&mut entry, &mut out, total_bytes, MAX_EXTRACTED_BYTES)?;
            let mode = entry
                .unix_mode()
                .map(|m| {
                    if m & 0o111 != 0 {
                        EXECUTABLE_ARCHIVE_MODE
                    } else {
                        REGULAR_ARCHIVE_MODE
                    }
                })
                .unwrap_or(REGULAR_ARCHIVE_MODE);
            set_unix_mode(&out_path, mode)?;
        }
    } else {
        let file = File::open(archive_path)
            .map_err(|err| format!("open tar.gz {}: {err}", archive_path.display()))?;
        let gz = GzDecoder::new(file);
        let mut archive = tar::Archive::new(gz);
        let entries = archive
            .entries()
            .map_err(|err| format!("read tar entries {}: {err}", archive_path.display()))?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|err| format!("read tar entry: {err}"))?;
            let kind = entry.header().entry_type();
            let raw_path = entry
                .path()
                .map_err(|err| format!("invalid tar path: {err}"))?
                .to_string_lossy()
                .to_string();
            let rel = validate_archive_rel_path(&raw_path)?;
            if kind.is_symlink()
                || kind.is_hard_link()
                || kind.is_block_special()
                || kind.is_character_special()
                || kind.is_fifo()
            {
                return Err(format!(
                    "unsafe special/link entry in tar archive: {raw_path:?}"
                ));
            }
            let out_path = dest_root.join(&rel);
            if kind.is_dir() {
                fs::create_dir_all(&out_path)
                    .map_err(|err| format!("create dir {}: {err}", out_path.display()))?;
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create dir {}: {err}", parent.display()))?;
            }
            let mut out = File::create(&out_path)
                .map_err(|err| format!("create file {}: {err}", out_path.display()))?;
            total_bytes = copy_bounded(&mut entry, &mut out, total_bytes, MAX_EXTRACTED_BYTES)?;
            let raw_mode = entry.header().mode().unwrap_or(REGULAR_ARCHIVE_MODE);
            let mode = if raw_mode & 0o111 != 0 {
                EXECUTABLE_ARCHIVE_MODE
            } else {
                REGULAR_ARCHIVE_MODE
            };
            set_unix_mode(&out_path, mode)?;
        }
    }
    Ok(())
}

fn validate_archive_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(format!("unsafe archive member path: {raw:?}"));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(format!("absolute archive member path: {raw:?}"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal in archive member: {raw:?}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("empty normalized archive member path: {raw:?}"));
    }
    Ok(clean)
}

const MAX_CLI_BYTES: u64 = 128 * 1024 * 1024;

pub(super) fn validate_host_archive(path: &Path, is_zip: bool) -> Result<(), String> {
    let file = open_prebuilt(path, 200 * 1024 * 1024)?;
    let mut output = io::sink();
    if is_zip {
        validate_windows_archive(file)?;
    } else {
        let mut archive =
            tar::Archive::new(flate2::bufread::GzDecoder::new(io::BufReader::new(file)));
        let mut seen = false;
        for entry in archive.entries().map_err(|err| err.to_string())?.raw(true) {
            let mut entry = entry.map_err(|err| err.to_string())?;
            if seen
                || entry.path_bytes().as_ref() != b"sbc"
                || !entry.header().entry_type().is_file()
            {
                return Err("expected exactly one regular sbc entry".into());
            }
            seen = true;
            let size = entry.size();
            if size == 0
                || size > MAX_CLI_BYTES
                || copy_bounded(&mut entry, &mut output, 0, MAX_CLI_BYTES)? != size
            {
                return Err("invalid sbc size".into());
            }
        }
        if !seen {
            return Err("missing sbc".into());
        }
        // tar stops at the first zero block. Verify the gzip trailer and
        // reject hidden members after that block, allowing only zero padding.
        let mut tail = archive.into_inner().take(MAX_CLI_BYTES + 1);
        let mut buf = [0; 8192];
        loop {
            let n = tail.read(&mut buf).map_err(|err| err.to_string())?;
            if n == 0 {
                break;
            }
            if tail.limit() == 0 || buf[..n].iter().any(|&b| b != 0) {
                return Err("invalid trailing tar data".into());
            }
        }
        if tail
            .into_inner()
            .into_inner()
            .read(&mut buf)
            .map_err(|e| e.to_string())?
            != 0
        {
            return Err("trailing gzip data".into());
        }
    }
    Ok(())
}

fn validate_windows_archive(mut file: File) -> Result<(), String> {
    sbm_model::check_windows_headers(&mut file).map_err(|err| format!("ZIP headers: {err}"))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|err| err.to_string())?;

    if zip.len() != 2 {
        return Err("expected exactly sbc.exe and sbc-host.exe".into());
    }
    for &name in sbm_model::ClientOs::Windows.host_members() {
        let mut entry = zip
            .by_name(name)
            .map_err(|err| format!("invalid {name}: {err}"))?;
        let kind = entry.unix_mode().unwrap_or_default() & 0o170000;
        if entry.name_raw() != name.as_bytes()
            || !entry.is_file()
            || !matches!(kind, 0 | 0o100000)
            || !(1..=MAX_CLI_BYTES).contains(&entry.size())
        {
            return Err(format!("invalid regular file {name}"));
        }
        let size = entry.size();
        if copy_bounded(&mut entry, &mut io::sink(), 0, MAX_CLI_BYTES)? != size {
            return Err("invalid ZIP entry size".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_extract_rejects_tar_traversal_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("sbm-tar-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad_tar = dir.join("bad.tar.gz");
        {
            let f = File::create(&bad_tar).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_cksum();
            builder
                .append_link(&mut hdr, "sing-box/evil", "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        let err = safe_extract_archive(&bad_tar, false, &dir.join("out")).unwrap_err();
        assert!(err.contains("unsafe"));
        let _ = fs::remove_dir_all(&dir);
    }
}
