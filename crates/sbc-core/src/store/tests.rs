use std::io::{Cursor, Write};

use flate2::{Compression, write::GzEncoder};
use sbm_model::{ClientOs, Secret};
use zip::{ZipWriter, write::SimpleFileOptions};

use super::*;
use crate::storage::{
    ClientConfig, ClientState, ClientStorage, CredentialsStore, SelectionFallback,
};

fn fixture() -> Workspace {
    let dir = std::env::temp_dir().join(format!(
        "sbc-core-{}",
        random_hex_secret(12).unwrap().expose_secret()
    ));
    fs::create_dir(&dir).unwrap();
    Workspace(dir)
}

fn archive(files: &[(&str, &[u8])], zip: bool) -> Vec<u8> {
    if zip {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (path, bytes) in files {
            writer
                .start_file(*path, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    } else {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (path, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, path, *bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }
}

fn artifact(bytes: &[u8], zip: bool) -> ManifestArtifact {
    ManifestArtifact {
        kind: ArtifactKind::SingBox,
        platform: Some(crate::paths::current_platform_tag().into()),
        tag: None,
        path: if zip {
            "sing-box/test.zip"
        } else {
            "sing-box/test.tar.gz"
        }
        .into(),
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
    }
}

#[test]
fn unix_host_commit_failure_restores_presence_and_contents() {
    let root = fixture();
    let layout = Layout::in_dir(&root.0);
    let bytes = archive(&[("sbc", b"new")], false);
    let mut signed = artifact(&bytes, false);
    signed.kind = ArtifactKind::Sbc;
    signed.path = ClientOs::Linux.host_archive_portal_path("linux-amd64");
    let live = layout.cli_dir().join("sbc");
    for old in [None, Some(b"previous")] {
        let host = StagedHost::from_archive(&layout, ClientOs::Linux, &signed, &bytes).unwrap();
        if let Some(old) = old {
            crate::paths::write_file_atomic(&live, old, 0o755).unwrap();
        }
        #[cfg(unix)]
        let inode = || {
            fs::metadata(&live)
                .ok()
                .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        };
        #[cfg(unix)]
        let original = inode();
        let error = HostSwapGuard::commit_after_promotion(&layout, &host, || {
            assert_eq!(fs::read(&live).unwrap(), b"new");
            Err("state failed".into())
        })
        .unwrap_err();
        assert_eq!(error, "state failed");
        #[cfg(unix)]
        assert_eq!(inode(), original);
        assert_eq!(fs::read(&live).ok(), old.map(|b| b.to_vec()));
    }
}

pub(crate) fn publish_fixture(layout: &Layout, bytes: &[u8]) -> CoreSnapshot {
    let name = format!("sing-box{}", layout.exe_suffix);
    let archive = archive(&[(&name, bytes)], false);
    StagedCore::from_archive(layout, &artifact(&archive, false), &archive)
        .unwrap()
        .publish(layout)
        .unwrap()
}

#[test]
fn migration_selects_only_signed_bytes_at_the_state_commit_on_all_platforms() {
    for (os, suffix, lib) in [
        (ClientOs::Linux, "", "libcronet.so"),
        (ClientOs::Darwin, "", "libcronet.dylib"),
        (ClientOs::Windows, ".exe", "libcronet.dll"),
    ] {
        let root = fixture();
        let layout = Layout::for_platform(
            os,
            |k| (k == "LOCALAPPDATA").then(|| root.0.to_string_lossy().into_owned()),
            || Ok(root.0.clone()),
            || unreachable!(),
        )
        .unwrap();
        let storage = ClientStorage::new(layout.clone());
        let exe = format!("sing-box{suffix}");
        assert_eq!(
            layout.legacy_sing_box_binary(),
            layout.data.join("bin").join(&exe)
        );
        assert_eq!(
            layout.sbc_binary(),
            layout.data.join("cli").join(format!("sbc{suffix}"))
        );
        for bad in [
            "A".repeat(64),
            "x".repeat(64),
            "0".repeat(63),
            "0".repeat(65),
            format!("../{}", "a".repeat(61)),
        ] {
            assert!(layout.core_snapshot_binary(&bad).is_err());
        }
        ensure_private_dir(&layout.bin_dir()).unwrap();
        fs::write(layout.legacy_sing_box_binary(), b"untrusted").unwrap();
        let cfg = ClientConfig {
            listen_port: 19234,
            active_node: Some("retired".into()),
            selection_revision: 7,
            ..Default::default()
        };
        let creds = CredentialsStore {
            subscription_link: Secret::from("https://fixture.invalid/sub/secret"),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("proxy"),
            tun_api_secret: Secret::from("tun"),
        };
        storage.save_config(&cfg).unwrap();
        storage.save_credentials(&creds).unwrap();
        storage
            .save_state(&ClientState {
                installed_sing_box_version: Some("1.14.3".into()),
                invalidated_selection: Some((7, SelectionFallback::NodeRemoved)),
                ..Default::default()
            })
            .unwrap();
        let old = storage.load_state().unwrap();
        assert!(
            !fs::read_to_string(layout.state_file())
                .unwrap()
                .contains("active_core")
        );
        assert_eq!(
            storage.resolve_active_core_binary(&old).unwrap(),
            layout.legacy_sing_box_binary()
        );
        assert!(!layout.store_dir().exists());

        let zip = os == ClientOs::Windows;
        let bytes = archive(
            &[
                ("package/LICENSE", b"license"),
                (&format!("package/{exe}"), b"verified"),
                (lib, b"library"),
            ],
            zip,
        );
        let signed = artifact(&bytes, zip);
        let stage = StagedCore::from_archive(&layout, &signed, &bytes).unwrap();
        assert!(stage.binary().starts_with(&layout.data));
        let core = stage.publish(&layout).unwrap();
        assert_eq!(core.archive_sha256, signed.sha256);
        assert_eq!(core.binary_sha256, sha256_hex(b"verified"));
        let canonical = format!(
            "{lib}:{}\n{exe}:{}\n",
            sha256_hex(b"library"),
            core.binary_sha256
        );
        assert_eq!(core.content_id, sha256_hex(canonical.as_bytes()));
        let path = layout.data.join("store").join(&core.content_id).join(&exe);
        assert_eq!(layout.core_snapshot_binary(&core.content_id).unwrap(), path);
        // Interruption after publication still selects the unmodified legacy path.
        assert_eq!(storage.load_state().unwrap(), old);
        let mut next = old.clone();
        next.active_core = Some(core);
        assert_ne!(
            next.proxy_revision().unwrap(),
            old.proxy_revision().unwrap()
        );
        storage.save_state(&next).unwrap();
        let committed = storage.load_state().unwrap();
        assert_eq!(
            storage.resolve_active_core_binary(&committed).unwrap(),
            path
        );
        assert_eq!(storage.load_credentials().unwrap(), Some(creds));
        assert_eq!(storage.load_config().unwrap(), cfg);
        assert_eq!(committed.selection(&cfg), (None, None));
        assert!(
            !fs::read_to_string(layout.state_file())
                .unwrap()
                .contains("fixture.invalid")
        );
        assert_eq!(
            fs::read(layout.legacy_sing_box_binary()).unwrap(),
            b"untrusted"
        );
        fs::remove_file(path).unwrap();
        assert!(storage.resolve_active_core_dir(&committed).is_err());
    }
}

#[test]
fn rejects_corrupt_archives_and_unsafe_members_before_publication() {
    let root = fixture();
    let layout = Layout {
        exe_suffix: String::new(),
        ..Layout::in_dir(&root.0)
    };
    let good = archive(&[("sing-box", b"good")], false);
    let mut signed = artifact(&good, false);
    let mut corrupt = good.clone();
    corrupt[0] ^= 1;
    assert!(StagedCore::from_archive(&layout, &signed, &corrupt).is_err());
    signed.size += 1;
    assert!(StagedCore::from_archive(&layout, &signed, &good).is_err());
    assert!(!layout.data.exists());
    for extra in [
        "../escape",
        "/absolute",
        "nested/../sing-box",
        "other/sing-box",
        "unexpected",
        "plugin.dll",
        "sing-box.exe",
    ] {
        let bytes = archive(&[("sing-box", b"ok"), (extra, b"bad")], true);
        assert!(
            StagedCore::from_archive(&layout, &artifact(&bytes, true), &bytes).is_err(),
            "{extra}"
        );
    }
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.add_symlink("sing-box", "elsewhere", SimpleFileOptions::default())
        .unwrap();
    let bytes = zip.finish().unwrap().into_inner();
    assert!(StagedCore::from_archive(&layout, &artifact(&bytes, true), &bytes).is_err());
    assert_eq!(fs::read_dir(&layout.data).unwrap().count(), 0);
}

#[test]
fn rechecks_every_file_on_publication_reuse_and_repair() {
    let root = fixture();
    let layout = Layout::in_dir(&root.0);
    let exe = format!("sing-box{}", layout.exe_suffix);
    let bytes = archive(&[(&exe, b"core"), ("libcronet.so", b"lib")], false);
    let stage = || StagedCore::from_archive(&layout, &artifact(&bytes, false), &bytes).unwrap();
    let bad = stage();
    fs::write(bad.binary(), b"tamper after check").unwrap();
    assert!(bad.publish(&layout).is_err());
    let core = stage().publish(&layout).unwrap();
    let binary = verify_core_snapshot(&layout, &core).unwrap();
    let dir = binary.parent().unwrap();
    let lib = dir.join("libcronet.so");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let original = fs::metadata(&binary).unwrap();
        assert_eq!(stage().publish(&layout).unwrap(), core);
        assert_eq!(original.ino(), fs::metadata(&binary).unwrap().ino());
    }
    let other = publish_fixture(&layout, b"different core");
    for path in [&binary, &lib, &dir.join("unexpected")] {
        fs::write(path, b"bad").unwrap();
        assert!(verify_core_snapshot(&layout, &core).is_err());
        assert_eq!(stage().publish(&layout).unwrap(), core);
        verify_core_snapshot(&layout, &core).unwrap();
        verify_core_snapshot(&layout, &other).unwrap();
    }
    fs::create_dir(dir.join("nested")).unwrap();
    assert!(verify_core_snapshot(&layout, &core).is_err());
    stage().publish(&layout).unwrap();
    #[cfg(unix)]
    {
        let outside = root.0.join("outside");
        fs::write(&outside, b"lib").unwrap();
        fs::remove_file(&lib).unwrap();
        std::os::unix::fs::symlink(&outside, &lib).unwrap();
        assert!(verify_core_snapshot(&layout, &core).is_err());
        stage().publish(&layout).unwrap();
        assert_eq!(fs::read(outside).unwrap(), b"lib");
        verify_core_snapshot(&layout, &core).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn publishing_another_core_cannot_redirect_an_old_child() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let root = fixture();
    let layout = Layout::in_dir(&root.0);
    let storage = ClientStorage::new(layout.clone());
    let old = publish_fixture(&layout, b"#!/bin/sh\necho ready\nread -r x\necho old\n");
    let mut state = ClientState {
        active_core: Some(old.clone()),
        ..Default::default()
    };
    storage.save_state(&state).unwrap();
    let binary = storage.resolve_active_core_binary(&state).unwrap();
    let mut child = Command::new(&binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "ready");
    state.active_core = Some(publish_fixture(&layout, b"#!/bin/sh\necho new\n"));
    assert_eq!(
        storage
            .resolve_active_core_binary(&storage.load_state().unwrap())
            .unwrap(),
        binary
    );
    storage.save_state(&state).unwrap();
    let new = storage
        .resolve_active_core_binary(&storage.load_state().unwrap())
        .unwrap();
    assert_eq!(Command::new(new).output().unwrap().stdout, b"new\n");
    assert_eq!(verify_core_snapshot(&layout, &old).unwrap(), binary);
    child.stdin.take().unwrap().write_all(b"stop\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "old");
    assert!(child.wait().unwrap().success());
}
