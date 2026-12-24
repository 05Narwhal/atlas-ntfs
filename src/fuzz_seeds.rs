// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writes seed inputs for the NTFS fuzz target in `fuzz/`.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use super::security::tests::volume_descriptors;
use super::test_volume::{cyclic, secured::secured, standard};
use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::block::MemSource;

/// The largest input the fuzz run accepts (`-max_len=1048576`).
const MAX_SEED: usize = 1 << 20;

/// The standard volume and the one with a looping index, cut after the last
/// cluster in use.
fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ntfs-standard", standard().trimmed()),
        ("ntfs-cyclic", cyclic().trimmed()),
        // `$Secure` is at clusters 120 to 127, past the trimmed standard volume.
        (
            "ntfs-secured",
            secured().image[..128 * super::test_volume::CLUSTER].to_vec(),
        ),
    ]
}

/// Writes the seeds into `$ATLAS_FUZZ_SEEDS/ntfs_mount`, with an `ntfs-`
/// prefix so other seeds in that folder stay. Run it with
/// `cargo test --lib write_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes files; run by the fuzz CI job"]
fn write_fuzz_seeds() {
    let Some(root) = std::env::var_os("ATLAS_FUZZ_SEEDS") else {
        return;
    };
    let mount_dir = Path::new(&root).join("ntfs_mount");
    fs::create_dir_all(&mount_dir).expect("create seed directory");
    for (name, image) in volumes() {
        fs::write(mount_dir.join(name), &image).expect("write mount seed");
    }
    let security_dir = Path::new(&root).join("ntfs_security");
    fs::create_dir_all(&security_dir).expect("create seed directory");
    for (id, descriptor) in volume_descriptors() {
        fs::write(
            security_dir.join(format!("ntfs-descriptor-{id:x}")),
            &descriptor,
        )
        .expect("write security seed");
    }
    let efs_dir = Path::new(&root).join("efs_parse");
    fs::create_dir_all(&efs_dir).expect("create seed directory");
    for (name, seed) in super::efs::tests::seeds() {
        fs::write(efs_dir.join(name), &seed).expect("write efs seed");
    }
    let log_dir = Path::new(&root).join("ntfs_log");
    fs::create_dir_all(&log_dir).expect("create seed directory");
    for (name, seed) in super::lfs_tests::seeds() {
        fs::write(log_dir.join(name), &seed).expect("write log seed");
    }
}

/// Every seed fits the run's input limit, mounts and lists its root, so the
/// target starts on the valid path.
#[test]
fn mount_seeds_are_valid_and_small() {
    for (name, image) in volumes() {
        assert!(image.len() <= MAX_SEED, "{name}: {} bytes", image.len());
        let volume =
            crate::mount(Arc::new(MemSource::new(image))).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(volume.read_dir(volume.root()).is_ok(), "{name}");
    }
}

/// The seeds of the writer target: a script (two length bytes, then three
/// bytes a step) and a volume with a journal, with quota tracking, and plain.
fn write_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use super::write::fixture::Fixture;
    // create, folder, create in it, rename, overwrite, attributes, remove;
    // then a hard link, streams, a link to a path and removals by name.
    let script: Vec<u8> = [
        [0u8, 0, 11],
        [1, 0, 3],
        [0, 1, 7],
        [3, 2, 1],
        [4, 1, 90],
        [5, 1, 1],
        [2, 1, 0],
        [0, 0, 200],
        [6, 3, 0],
        [8, 3, 90],
        [8, 3, 201],
        [10, 0, 5],
        [7, 1, 0],
        [9, 3, 2],
    ]
    .concat();
    let mut out = Vec::new();
    let fixtures = [
        (
            "ntfs-write-journal",
            Fixture {
                nonres_mft_bitmap: true,
                journal: Some((16_384, 16_384)),
                ..Fixture::default()
            },
        ),
        (
            "ntfs-write-quota",
            Fixture {
                nonres_mft_bitmap: true,
                quota: Some(0x71),
                ..Fixture::default()
            },
        ),
        (
            "ntfs-write-plain",
            Fixture {
                nonres_mft_bitmap: true,
                ..Fixture::default()
            },
        ),
    ];
    for (name, fx) in fixtures {
        let mut seed = u16::try_from(script.len()).unwrap().to_le_bytes().to_vec();
        seed.extend_from_slice(&script);
        seed.extend_from_slice(&fx.build());
        out.push((name, seed));
    }
    // The top bit of the script length gives the run a repair journal.
    for (name, image) in super::write::repair_tests::fuzz_volumes() {
        let length = u16::try_from(script.len()).unwrap() | 0x8000;
        let mut seed = length.to_le_bytes().to_vec();
        seed.extend_from_slice(&script);
        seed.extend_from_slice(&image);
        out.push((name, seed));
    }
    out
}

/// The writer seeds fit the input limit and run to a clean close.
#[test]
fn write_seeds_are_valid_and_small() {
    for (name, seed) in write_seeds() {
        assert!(seed.len() <= MAX_SEED, "{name}: {} bytes", seed.len());
        let n = usize::from(u16::from_le_bytes([seed[0], seed[1]]) & 0x3FFF);
        let image = seed[2 + n..].to_vec();
        let t = Arc::new(atlas_fs_core::io::block::MemTarget::new(image));
        let mut options = super::write::WriteOptions::default();
        if seed[1] & 0x80 != 0 {
            options = options.with_repair(Arc::new(super::write::repair_tests::Kept::default()));
        }
        let fs = super::write::mount_writable(t, options).unwrap_or_else(|e| panic!("{name}: {e}"));
        let _ = fs;
    }
}

/// Writes the writer seeds into `$ATLAS_FUZZ_SEEDS/ntfs_write`.
#[test]
#[ignore = "writes files; run by the fuzz CI job"]
fn write_writer_fuzz_seeds() {
    let Some(root) = std::env::var_os("ATLAS_FUZZ_SEEDS") else {
        return;
    };
    let dir = Path::new(&root).join("ntfs_write");
    fs::create_dir_all(&dir).expect("create seed directory");
    for (name, seed) in write_seeds() {
        fs::write(dir.join(name), &seed).expect("write seed");
    }
}
