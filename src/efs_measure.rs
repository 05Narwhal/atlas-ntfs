// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Y5 N2b: the Windows-made EFS volume (`Y5_N2B_EFS=<folder>` holding `efs.vhd`,
//! `efs.manifest.tsv` with the SHA-256 of every plaintext taken by Windows before it
//! encrypted, and the `.pfx` files `tools/y5` made). Every encrypted file is opened with each
//! key provider and compared with what Windows recorded.
// Without `pfx` there is no key to open the volume with, so the helpers have no caller.
#![cfg_attr(not(feature = "pfx"), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::efs::{self, KeyProvider};
use atlas_fs_core::fs::{EntryFlags, FileSystem, NodeId};
use atlas_fs_core::io::block::{BlockSource, Slice};
use atlas_fs_core::io::file::FileSource;

const PASSWORD: &str = "atlas-efs-test";

fn partition(path: &Path) -> Option<Arc<dyn BlockSource>> {
    let file: Arc<dyn BlockSource> = Arc::new(FileSource::open(path).ok()?);
    let mut head = vec![0u8; usize::try_from(file.len().min(16 << 20)).ok()?];
    file.read_at(0, &mut head).ok()?;
    let at = (0..head.len() / 512)
        .map(|i| i * 512)
        .find(|&o| head.get(o + 3..o + 11) == Some(b"NTFS    "))?;
    let sectors = u64::from_le_bytes(head.get(at + 0x28..at + 0x30)?.try_into().ok()?);
    Some(Arc::new(
        Slice::new(file, at as u64, (sectors + 1) * 512).ok()?,
    ))
}

fn folder() -> Option<PathBuf> {
    std::env::var("Y5_N2B_EFS").ok().map(PathBuf::from)
}

fn mounted(dir: &Path) -> crate::Ntfs {
    crate::mount(partition(&dir.join("efs.vhd")).unwrap()).unwrap()
}

struct Row {
    path: String,
    stream: String,
    size: u64,
    sha: String,
    kind: String,
}

fn manifest(dir: &Path) -> Vec<Row> {
    let text = std::fs::read_to_string(dir.join("efs.manifest.tsv")).unwrap();
    text.trim_start_matches('\u{feff}')
        .lines()
        .skip(1)
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Row {
                path: f[0].to_string(),
                stream: f[1].to_string(),
                size: f[2].parse().unwrap(),
                sha: f[3].to_lowercase(),
                kind: f[4].to_string(),
            }
        })
        .collect()
}

fn find(fs: &crate::Ntfs, path: &str) -> NodeId {
    let mut node = fs.root();
    for part in path.split('\\') {
        node = fs.lookup(node, part).unwrap().expect(path);
    }
    node
}

fn sha(bytes: &[u8]) -> String {
    efs::hex(&Sha256::digest(bytes))
}

fn read_all(src: &dyn BlockSource) -> Vec<u8> {
    let mut v = vec![0u8; usize::try_from(src.len()).unwrap()];
    src.read_at(0, &mut v).unwrap();
    v
}

#[cfg(feature = "pfx")]
fn pfx(dir: &Path, name: &str) -> Arc<dyn KeyProvider> {
    let data = std::fs::read(dir.join(name)).unwrap();
    Arc::new(crate::efs_pfx::PfxKeys::from_pkcs12(&data, PASSWORD).unwrap())
}

/// Every encrypted file Windows made reads back, with each `.pfx` flavour, to the hash
/// Windows recorded; the plain control files read as before.
#[cfg(feature = "pfx")]
#[test]
#[ignore = "needs the Windows-made EFS image: set Y5_N2B_EFS"]
fn windows_made_efs_files_decrypt_to_the_recorded_hashes() {
    let Some(dir) = folder() else {
        return;
    };
    let rows = manifest(&dir);
    for key_file in ["efs-a-aes.pfx", "efs-a-3des.pfx"] {
        let fs = mounted(&dir);
        fs.set_key_provider(Some(pfx(&dir, key_file)));
        let mut checked = 0;
        for r in &rows {
            if r.kind == "folder" || r.kind == "folder-E" {
                continue;
            }
            let node = find(&fs, &r.path);
            let data = if r.stream.is_empty() {
                read_all(&*fs.open(node, atlas_fs_core::fs::Stream::Data).unwrap())
            } else {
                fs.read_xattr(node, &r.stream, 1 << 20).unwrap().unwrap()
            };
            assert_eq!(data.len() as u64, r.size, "{} size ({key_file})", r.path);
            assert_eq!(sha(&data), r.sha, "{} {} ({key_file})", r.path, r.stream);
            checked += 1;
        }
        assert!(checked >= 14, "only {checked} files checked");
    }
}

#[cfg(feature = "pfx")]
#[test]
#[ignore = "needs the Windows-made EFS image: set Y5_N2B_EFS"]
fn ranged_reads_and_the_refusals() {
    let Some(dir) = folder() else {
        return;
    };
    let fs = mounted(&dir);
    let big = find(&fs, "big.bin");
    // No provider: says so, and the listing still marks the file.
    let e = fs.open(big, atlas_fs_core::fs::Stream::Data).err().unwrap();
    assert!(e.to_string().contains(efs::NO_PROVIDER), "{e}");
    assert!(
        fs.metadata(big)
            .unwrap()
            .flags
            .contains(EntryFlags::ENCRYPTED)
    );
    let access = fs.efs_access(big).unwrap().unwrap();
    assert!(!access.provider_set && !access.key_held);
    assert_eq!(access.info.users.len(), 1);
    assert_eq!(access.info.users[0].thumbprint.len(), 20);
    assert!(access.info.users[0].name.starts_with("Julian"));
    // The record is also reachable by name through the trait, for a caller holding a
    // `dyn FileSystem`; it is not listed as a stream, and a plain file has none.
    {
        use atlas_fs_core::fs::FileSystem as _;
        let raw = fs.read_xattr(big, "$EFS", 1 << 20).unwrap().unwrap();
        assert_eq!(efs::parse(&raw).unwrap(), access.info);
        assert!(fs.xattrs(big).unwrap().iter().all(|x| x.name != "$EFS"));
        assert!(fs.read_xattr(big, "$EFS", 8).is_err());
        let plain = find(&fs, "plain.txt");
        assert!(fs.read_xattr(plain, "$EFS", 1 << 20).unwrap().is_none());
    }
    // The control file is not encrypted: no $EFS.
    assert!(fs.efs_info(find(&fs, "plain.txt")).unwrap().is_none());
    // A key that is not one of the file's: none of the chosen certificates.
    fs.set_key_provider(Some(pfx(&dir, "efs-b.pfx")));
    let e = fs.open(big, atlas_fs_core::fs::Stream::Data).err().unwrap();
    assert!(e.to_string().contains(efs::NO_KEY), "{e}");
    assert!(!fs.efs_access(big).unwrap().unwrap().key_held);
    // The right key: ranged reads across sector, cluster and batch edges match the whole.
    fs.set_key_provider(Some(pfx(&dir, "efs-a-aes.pfx")));
    assert!(fs.efs_access(big).unwrap().unwrap().key_held);
    let src = fs.open(big, atlas_fs_core::fs::Stream::Data).unwrap();
    let whole = read_all(&*src);
    for (off, len) in [
        (0usize, 1usize),
        (511, 2),
        (512, 512),
        (4095, 4098),
        (65_000, 70_000),
        (8_388_607, 1),
        (1_000_003, 777_777),
    ] {
        let mut part = vec![0u8; len];
        src.read_at(off as u64, &mut part).unwrap();
        assert_eq!(&part[..], &whole[off..off + len], "range {off}+{len}");
    }
    assert!(src.read_at(8_388_608, &mut [0u8; 1]).is_err());
    // A wrong password.
    #[cfg(feature = "pfx")]
    {
        let data = std::fs::read(dir.join("efs-a-aes.pfx")).unwrap();
        let e = crate::efs_pfx::PfxKeys::from_pkcs12(&data, "not the password").unwrap_err();
        assert!(
            matches!(e, atlas_fs_core::error::Error::WrongPassword),
            "{e}"
        );
    }
}

/// The `$EFS` of every encrypted file in the image parses, and names the certificate in
/// `efs.keys.txt`.
#[test]
#[ignore = "needs the Windows-made EFS image: set Y5_N2B_EFS"]
fn windows_made_efs_streams_parse() {
    let Some(dir) = folder() else {
        return;
    };
    let fs = mounted(&dir);
    let keys = std::fs::read_to_string(dir.join("efs.keys.txt")).unwrap();
    let a = keys
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .to_lowercase();
    for r in manifest(&dir) {
        if r.kind != "E" && r.kind != "folder-E" {
            continue;
        }
        let info = fs.efs_info(find(&fs, &r.path)).unwrap().expect(&r.path);
        // `cipher /adduser` put a second key on shared.bin (on the N2b image it failed).
        let want = if info.users.len() == 2 { 2 } else { 1 };
        assert!(want == 1 || r.path == "shared.bin", "{}", r.path);
        assert_eq!(info.users.len(), want, "{}", r.path);
        assert!(info.recovery.is_empty());
        assert_eq!(efs::hex(&info.users[0].thumbprint), a, "{}", r.path);
        assert!(info.users.iter().all(|u| u.wrapped.len() == 256));
    }
}

/// A file with two users, as Windows' `cipher /adduser` wrote it: the second user's `.pfx`
/// alone opens it to the recorded content, and opens no other file.
#[cfg(feature = "pfx")]
#[test]
#[ignore = "needs a Windows-made EFS image with a two-user file: set Y5_N2B_EFS"]
fn windows_added_second_user_opens_the_file() {
    let Some(dir) = folder() else {
        return;
    };
    let keys = std::fs::read_to_string(dir.join("efs.keys.txt")).unwrap();
    let b = keys
        .lines()
        .nth(1)
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .to_lowercase();
    let fs = mounted(&dir);
    let shared = find(&fs, "shared.bin");
    let info = fs.efs_info(shared).unwrap().expect("shared.bin");
    assert_eq!(info.users.len(), 2, "{info:?}");
    assert_eq!(efs::hex(&info.users[1].thumbprint), b);
    fs.set_key_provider(Some(pfx(&dir, "efs-b.pfx")));
    assert!(fs.efs_access(shared).unwrap().unwrap().key_held);
    let data = read_all(&*fs.open(shared, atlas_fs_core::fs::Stream::Data).unwrap());
    let row = manifest(&dir)
        .into_iter()
        .find(|r| r.path == "shared.bin" && r.stream.is_empty())
        .unwrap();
    assert_eq!(sha(&data), row.sha);
    let other = find(&fs, "big.bin");
    assert!(fs.open(other, atlas_fs_core::fs::Stream::Data).is_err());
}

/// The folder listing marks EFS from the index entry's own attribute bits (the unverified
/// item of N2): on a Windows-made volume the marked names are exactly the manifest's.
#[test]
#[ignore = "needs the Windows-made EFS image: set Y5_N2B_EFS"]
fn windows_made_listing_marks_the_encrypted_items() {
    use atlas_fs_core::fs::{DirBatch, DirProgress};
    let Some(dir) = folder() else {
        return;
    };
    let fs = mounted(&dir);
    let rows = manifest(&dir);
    for (folder, prefix) in [("", ""), ("vault", "vault\\")] {
        let node = if folder.is_empty() {
            fs.root()
        } else {
            find(&fs, folder)
        };
        let mut stream = fs.read_dir(node).unwrap();
        let mut batch = DirBatch::new();
        while stream.next_batch(&mut batch, 256).unwrap() == DirProgress::More {}
        let mut seen = 0;
        for e in batch.iter() {
            let want = rows
                .iter()
                .find(|r| r.path == format!("{prefix}{}", e.name) && r.stream.is_empty());
            let Some(want) = want else {
                continue;
            };
            let marked = e.flags.contains(EntryFlags::ENCRYPTED);
            assert_eq!(marked, want.kind.ends_with('E'), "{}", e.name);
            seen += 1;
        }
        assert!(seen >= 2, "{folder}: {seen}");
    }
}

/// Our checker finds nothing wrong with the Windows-made volume.
#[test]
#[ignore = "needs the Windows-made EFS image: set Y5_N2B_EFS"]
fn windows_made_efs_volume_checks_clean() {
    let Some(dir) = folder() else {
        return;
    };
    let report = crate::check::check(partition(&dir.join("efs.vhd")).unwrap());
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

/// The `$EFS` value of `tiny.txt` in the image folder, for the fuzz seeds.
pub(crate) fn real_value(dir: &Path) -> Option<Vec<u8>> {
    let fs = mounted_checked(dir)?;
    let node = fs.lookup(fs.root(), "tiny.txt").ok()??;
    let attrs = fs.ctx().attributes(node.0).ok()?;
    let efs = attrs
        .iter()
        .find(|a| a.ty == crate::attr::LOGGED_UTILITY_STREAM)?;
    match &efs.body {
        crate::node::RawBody::Resident(v) => Some(v.clone()),
        crate::node::RawBody::NonResident(f) => {
            let mut b = vec![0u8; usize::try_from(f.len()).ok()?];
            f.read_at(0, &mut b).ok()?;
            Some(b)
        }
    }
}

fn mounted_checked(dir: &Path) -> Option<crate::Ntfs> {
    crate::mount(partition(&dir.join("efs.vhd"))?).ok()
}
