// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `NtfsWrite::batch`: staged operations see each other, a failed one leaves
//! the others alone, and a cut during the shared commit loses names at worst.

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::{BATCH_OPS, NtfsWrite, mount_writable};
use super::engine_tests::{assert_clean_since, crash_cuts, opts, put, read, writable};
use super::fixture::Fixture;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    FileAttributes, FileSystem, FileSystemWrite, NewTimes, NodeId, SetTimes, Timestamp,
};
use atlas_fs_core::io::block::MemTarget;

fn add(w: &dyn FileSystemWrite, dir: NodeId, name: &str, bytes: &[u8]) -> Result<NodeId> {
    w.create_file(
        dir,
        name,
        &mut &bytes[..],
        bytes.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
}

fn baseline_of(fixture: &Fixture) -> Vec<String> {
    crate::check::check(Arc::new(MemTarget::new(fixture.build())))
        .problems
        .into_iter()
        .map(|p| p.text)
        .collect()
}

fn plain() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
}

fn find(fs: &NtfsWrite, dir: NodeId, name: &str) -> Option<NodeId> {
    fs.lookup(dir, name).expect("reads")
}

#[test]
fn staged_operations_see_each_other_and_are_on_disk_after_the_batch() {
    let (fs, t) = writable();
    let root = fs.root();
    let old = put(&fs, root, "old.txt", b"old");
    fs.batch(&mut |w| {
        let d = w.create_dir(root, "d", &NewTimes::default())?;
        let inner = w.create_dir(d, "inner", &NewTimes::default())?;
        add(w, inner, "a.txt", b"alpha")?;
        let b = add(w, inner, "b.txt", &[7u8; 5000])?;
        // A name staged in this batch is taken, whatever its case.
        assert!(matches!(
            add(w, inner, "A.TXT", b"two"),
            Err(Error::AlreadyExists { .. })
        ));
        w.rename(old, inner, "moved.txt")?;
        assert!(matches!(
            w.rename(b, inner, "moved.txt"),
            Err(Error::AlreadyExists { .. })
        ));
        Ok(())
    })
    .expect("commits");
    let d = find(&fs, root, "d").expect("d");
    let inner = find(&fs, d, "inner").expect("inner");
    assert!(find(&fs, root, "old.txt").is_none());
    for (name, want) in [
        ("a.txt", b"alpha".to_vec()),
        ("b.txt", vec![7u8; 5000]),
        ("moved.txt", b"old".to_vec()),
    ] {
        let n = find(&fs, inner, name).expect(name);
        assert_eq!(read(&fs, n), want, "{name}");
    }
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&plain()));
}

#[test]
fn a_cancel_in_a_batch_keeps_what_was_staged_before_it() {
    let (fs, t) = writable();
    let root = fs.root();
    let result = fs.batch(&mut |w| {
        add(w, root, "kept.txt", b"kept")?;
        let big = vec![1u8; 100_000];
        w.create_file(
            root,
            "gone.bin",
            &mut &big[..],
            big.len() as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Break(()),
        )?;
        Ok(())
    });
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    let kept = find(&fs, root, "kept.txt").expect("committed");
    assert_eq!(read(&fs, kept), b"kept");
    assert!(find(&fs, root, "gone.bin").is_none());
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&plain()));
}

#[test]
fn another_call_commits_what_a_batch_staged() {
    let (fs, t) = writable();
    let root = fs.root();
    fs.batch(&mut |w| {
        let n = add(w, root, "first.txt", b"1")?;
        assert!(find(&fs, root, "first.txt").is_none(), "only staged");
        w.check_name(root, "second.txt")?;
        assert_eq!(find(&fs, root, "first.txt"), Some(n), "committed");
        add(w, root, "second.txt", b"2")?;
        w.remove(n)?;
        Ok(())
    })
    .expect("commits");
    assert!(find(&fs, root, "first.txt").is_none());
    assert!(find(&fs, root, "second.txt").is_some());
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&plain()));
}

#[test]
fn a_batch_longer_than_one_commit_grows_the_mft_and_stays_clean() {
    let fixture = Fixture {
        nonres_mft_bitmap: true,
        clusters: 8192,
        ..Fixture::default()
    };
    let t = Arc::new(MemTarget::new(fixture.build()));
    let fs = mount_writable(t.clone(), opts()).expect("mounts");
    let root = fs.root();
    let count = BATCH_OPS + 200;
    fs.batch(&mut |w| {
        let d = w.create_dir(root, "many", &NewTimes::default())?;
        for i in 0..count {
            add(w, d, &format!("file-number-{i:05}.txt"), b"x")?;
        }
        Ok(())
    })
    .expect("commits");
    let d = find(&fs, root, "many").expect("many");
    for i in [0, 1, BATCH_OPS - 1, BATCH_OPS, count - 1] {
        let n = find(&fs, d, &format!("file-number-{i:05}.txt")).expect("listed");
        assert_eq!(read(&fs, n), b"x");
    }
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&fixture));
}

#[test]
fn a_batch_cannot_move_folders_into_a_circle() {
    let (fs, t) = writable();
    let root = fs.root();
    let x = fs
        .create_dir(root, "x", &NewTimes::default())
        .expect("creates");
    let y = fs
        .create_dir(root, "y", &NewTimes::default())
        .expect("creates");
    fs.batch(&mut |w| {
        w.rename(y, x, "y")?;
        assert!(
            matches!(w.rename(x, y, "x"), Err(Error::Unsupported(_))),
            "x is now above y"
        );
        // A folder goes into a folder made in the same batch, and that folder
        // cannot then go below it.
        let z = w.create_dir(root, "z", &NewTimes::default())?;
        w.rename(x, z, "x")?;
        assert!(matches!(w.rename(z, y, "z"), Err(Error::Unsupported(_))));
        Ok(())
    })
    .expect("commits");
    let z = find(&fs, root, "z").expect("z");
    let x = find(&fs, z, "x").expect("x in z");
    assert!(find(&fs, x, "y").is_some());
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&plain()));
}

#[test]
fn a_cut_during_a_batch_never_leaves_damage() {
    crash_cuts(
        |fs| {
            put(fs, fs.root(), "to-move", b"moving");
        },
        |fs| {
            let root = fs.root();
            let Ok(Some(old)) = fs.lookup(root, "to-move") else {
                return false;
            };
            fs.batch(&mut |w| {
                let d = w.create_dir(root, "d", &NewTimes::default())?;
                for i in 0..6 {
                    add(w, d, &format!("a-file-with-a-long-name-{i}"), &[3u8; 3000])?;
                }
                w.rename(old, d, "$I-like")?;
                Ok(())
            })
            .is_ok()
        },
    );
}

/// 10,000 one-byte creates on a file-backed copy of a Windows-made base, one
/// commit each and then in a batch. `Y3_S5_BASES=<bases dir>`,
/// `Y3_S5_TMP=<folder for the copy>`; our checker runs after.
#[test]
#[ignore = "needs the Windows-made bases: set Y3_S5_BASES and Y3_S5_TMP"]
#[allow(clippy::print_stdout)]
fn timing_of_ten_thousand_creates() {
    use atlas_fs_core::io::block::{BlockSource, BlockTarget, WritableSlice};
    use atlas_fs_core::io::file::FileTarget;
    let (Some(bases), Some(tmp)) = (
        std::env::var_os("Y3_S5_BASES"),
        std::env::var_os("Y3_S5_TMP"),
    ) else {
        return;
    };
    let image = std::path::Path::new(&tmp).join("timing.vhd");
    for (batched, dated) in [(false, false), (true, false), (true, true)] {
        std::fs::copy(std::path::Path::new(&bases).join("base-4k.vhd"), &image).expect("copies");
        let whole = Arc::new(FileTarget::open(&image).expect("opens"));
        let mut head = vec![0u8; 4 << 20];
        whole.read_at(0, &mut head).expect("reads");
        let at = (0..head.len() / 512)
            .map(|i| i * 512)
            .find(|&o| head.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
            .expect("an NTFS boot sector");
        let le = |from: usize, n: usize| -> u64 {
            head[at + from..at + from + n]
                .iter()
                .rev()
                .fold(0u64, |v, &b| (v << 8) | u64::from(b))
        };
        let len = (le(0x28, 8) + 1) * le(0x0B, 2);
        let part: Arc<dyn BlockTarget> =
            Arc::new(WritableSlice::new(whole, at as u64, len).expect("slice"));
        let before: Vec<String> = crate::check::check(part.clone() as Arc<dyn BlockSource>)
            .problems
            .into_iter()
            .map(|p| p.text)
            .collect();
        let fs = mount_writable(part.clone(), Default::default()).expect("mounts");
        let d = fs
            .create_dir(fs.root(), "bulk", &NewTimes::default())
            .expect("creates");
        let start = std::time::Instant::now();
        let all = |w: &dyn FileSystemWrite| -> Result<()> {
            for i in 0..10_000 {
                let n = add(w, d, &format!("f{i}.txt"), b"x")?;
                if dated {
                    let times = SetTimes {
                        accessed: Some(Timestamp::from_unix(1_000_000_000, 0)),
                        ..SetTimes::default()
                    };
                    w.set_times(n, &times)?;
                }
            }
            Ok(())
        };
        if batched {
            fs.batch(&mut |w| all(w)).expect("batch");
        } else {
            all(&fs).expect("one by one");
        }
        fs.close().expect("closes");
        println!(
            "batched {batched}, dated {dated}: 10,000 creates in {:?}",
            start.elapsed()
        );
        let new: Vec<_> = crate::check::check(part as Arc<dyn BlockSource>)
            .problems
            .into_iter()
            .filter(|p| !before.contains(&p.text))
            .collect();
        assert!(new.is_empty(), "{new:?}");
    }
}

#[test]
fn a_bin_folder_takes_attributes_but_stays_where_it_is() {
    let (fs, t) = writable();
    let root = fs.root();
    let attributes = FileAttributes(0x6);
    let bin = fs
        .create_dir(root, "$RECYCLE.BIN", &NewTimes::default())
        .expect("creates");
    fs.set_attributes(bin, attributes)
        .expect("a new bin is hidden and system");
    assert!(matches!(
        fs.rename(bin, root, "elsewhere"),
        Err(Error::ReadOnly { .. })
    ));
    assert!(matches!(fs.remove(bin), Err(Error::ReadOnly { .. })));
    let info = fs
        .create_dir(root, "System Volume Information", &NewTimes::default())
        .expect("creates");
    assert!(matches!(
        fs.set_attributes(info, attributes),
        Err(Error::ReadOnly { .. })
    ));
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&plain()));
}
