// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Crash cuts on a volume Windows made (Y4 Z, the release bar): each operation kind is run on a copy
//! of a Windows-formatted base with its writes cut after a few counts, and the image each cut leaves is
//! kept for Windows' own `chkdsk` and for `ntfsfix -n` (the synthetic fixtures of `engine_tests` are
//! rejected by both, so their cuts cannot be judged from outside).
//!
//! Ignored: `Y4_Z_NTFS_BASE=<fixed VHD made by Windows>` and `Y4_Z_NTFS_CUTS=<folder for the images>`.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::engine::{NtfsWrite, mount_writable};
use super::engine_tests::{Cut, opts};
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::block::{MemSource, MemTarget};

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

/// The NTFS partition of the fixed VHD at `path`: from its boot sector for `(sectors + 1)` sectors.
fn partition(path: &str) -> Vec<u8> {
    let file = std::fs::read(path).expect("the VHD reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
    let bps = u64::from(u16::from_le_bytes(
        file[at + 0x0B..at + 0x0D].try_into().unwrap(),
    ));
    let len = usize::try_from((sectors + 1) * bps).unwrap();
    file[at..at + len].to_vec()
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// What each operation needs on the volume before it (made on an uncut target and closed).
fn setup(fs: &NtfsWrite) {
    let root = fs.root();
    let a = fs.create_dir(root, "cutdir", &NewTimes::default()).unwrap();
    fs.create_dir(root, "cutdest", &NewTimes::default())
        .unwrap();
    for (name, len, seed) in [
        ("old.bin", 30_000, 3u8),
        ("gone.txt", 5_000, 4),
        ("small.txt", 200, 5),
    ] {
        let bytes = pattern(len, seed);
        fs.create_file(
            a,
            name,
            &mut &bytes[..],
            len as u64,
            &NewTimes::default(),
            &mut go,
        )
        .unwrap();
    }
}

type Op = fn(&NtfsWrite) -> bool;

fn create_file(fs: &NtfsWrite) -> bool {
    let bytes = pattern(70_000, 7);
    let dir = fs.lookup(fs.root(), "cutdir").unwrap().unwrap();
    fs.create_file(
        dir,
        "created.bin",
        &mut &bytes[..],
        70_000,
        &NewTimes::default(),
        &mut go,
    )
    .is_ok()
}
fn create_folder(fs: &NtfsWrite) -> bool {
    let Ok(sub) = fs.create_dir(fs.root(), "a folder with a long name", &NewTimes::default())
    else {
        return false;
    };
    let bytes = pattern(900, 8);
    fs.create_file(
        sub,
        "inside.txt",
        &mut &bytes[..],
        900,
        &NewTimes::default(),
        &mut go,
    )
    .is_ok()
}
fn overwrite(fs: &NtfsWrite) -> bool {
    let dir = fs.lookup(fs.root(), "cutdir").unwrap().unwrap();
    let node = fs.lookup(dir, "old.bin").unwrap().unwrap();
    let bytes = pattern(52_000, 9);
    fs.overwrite(node, &mut &bytes[..], 52_000, &NewTimes::default(), &mut go)
        .is_ok()
}
fn rename_and_move(fs: &NtfsWrite) -> bool {
    let dir = fs.lookup(fs.root(), "cutdir").unwrap().unwrap();
    let dest = fs.lookup(fs.root(), "cutdest").unwrap().unwrap();
    let node = fs.lookup(dir, "small.txt").unwrap().unwrap();
    fs.rename(node, dest, "moved and renamed.txt").is_ok()
}
fn remove(fs: &NtfsWrite) -> bool {
    let dir = fs.lookup(fs.root(), "cutdir").unwrap().unwrap();
    let node = fs.lookup(dir, "gone.txt").unwrap().unwrap();
    fs.remove(node).is_ok()
}

#[test]
#[ignore = "needs a Windows-made base: set Y4_Z_NTFS_BASE and Y4_Z_NTFS_CUTS"]
fn every_operation_cut_on_a_windows_base_leaves_an_image_for_the_outside_checkers() {
    let (Ok(base), Ok(out)) = (
        std::env::var("Y4_Z_NTFS_BASE"),
        std::env::var("Y4_Z_NTFS_CUTS"),
    ) else {
        return;
    };
    std::fs::create_dir_all(&out).unwrap();
    // The base with the setup written and closed: every run starts from these bytes.
    let prepared = {
        let mem = Arc::new(MemTarget::new(partition(&base)));
        let fs = mount_writable(mem.clone(), opts()).expect("a Windows volume mounts for writing");
        setup(&fs);
        fs.close().unwrap();
        mem.snapshot()
    };
    let ops: [(&str, Op); 5] = [
        ("create-file", create_file),
        ("create-folder", create_folder),
        ("overwrite", overwrite),
        ("rename-move", rename_and_move),
        ("remove", remove),
    ];
    for (label, op) in ops {
        let run = |left: i64| {
            let mem = Arc::new(MemTarget::new(prepared.clone()));
            let cut = Arc::new(Cut {
                inner: mem.clone(),
                left: AtomicI64::new(i64::MAX / 2),
                writes: AtomicI64::new(0),
            });
            let fs = mount_writable(cut.clone(), opts()).expect("mounts");
            cut.writes.store(0, Ordering::SeqCst);
            cut.left.store(left, Ordering::SeqCst);
            let ok = op(&fs);
            (ok, cut.writes.load(Ordering::SeqCst), mem)
        };
        let (ok, total, _) = run(i64::MAX / 2);
        assert!(ok, "{label}: the uncut run succeeds");
        assert!(
            total > 3,
            "{label}: an operation writes several times: {total}"
        );
        let mut picks = vec![0, total / 4, total / 2, total * 3 / 4, total - 1];
        picks.dedup();
        for n in picks {
            let (ok, _, mem) = run(n);
            assert!(!ok, "{label}: cut {n} of {total} made the operation fail");
            let image = mem.snapshot();
            let report = crate::check::check(Arc::new(MemTarget::new(image.clone())));
            assert!(
                report.is_crash_safe(),
                "{label} cut {n} of {total}: {:?}",
                report.problems
            );
            crate::mount(Arc::new(MemSource::new(image.clone()))).expect("mounts after a cut");
            std::fs::write(format!("{out}/{label}-{n}.img"), image).unwrap();
        }
    }
}
