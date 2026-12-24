// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `NtfsWrite::batch`: staged operations see each other, a failed one leaves
//! the others alone, and a cut during the shared commit loses names at worst.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::engine::{BATCH_OPS, NtfsWrite, mount_writable};
use super::engine_tests::{Cut, assert_clean_since, crash_cuts, opts, put, read, writable};
use super::fixture::Fixture;
use crate::check::Kind;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    FileAttributes, FileSystem, FileSystemWrite, NewTimes, NodeId, SetTimes, Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, MemTarget};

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

fn small() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        clusters: 8192,
        ..Fixture::default()
    }
}

/// Fills the volume, removes every other file so the free space is one-cluster
/// holes, then creates small files in `many`, `past` more than the records that
/// freed. Gives the number created.
fn fragment_mft(fs: &NtfsWrite, past: usize) -> usize {
    let root = fs.root();
    let fill = fs
        .create_dir(root, "fill", &NewTimes::default())
        .expect("creates");
    // One at a time: a batch reports a full volume only when it commits.
    let mut filled = Vec::new();
    for i in 0..8192 {
        match add(fs, fill, &format!("f{i:05}"), &[1u8; 4096]) {
            Ok(n) => filled.push(n),
            Err(Error::NoSpace { .. }) => break,
            Err(e) => panic!("{e}"),
        }
    }
    fs.batch(&mut |w| {
        for n in filled.iter().step_by(2) {
            w.remove(*n)?;
        }
        Ok(())
    })
    .expect("removes");
    let many = fs
        .create_dir(root, "many", &NewTimes::default())
        .expect("creates");
    let count = filled.len() / 2 + past;
    fs.batch(&mut |w| {
        for i in 0..count {
            add(w, many, &format!("m{i:05}"), b"x")?;
        }
        Ok(())
    })
    .expect("creates them all");
    count
}

/// Every write of 64 creates that include one growth of an `$MFT` whose list is
/// already outside record 0. Each cut mounts and leaves leaks and orphans at
/// worst, the index of the big folder the files go in included.
#[test]
#[ignore = "minutes in a debug build: cargo test --release --lib a_cut_while_a_fragmented -- --ignored"]
fn a_cut_while_a_fragmented_mft_grows_leaves_the_mft_whole() {
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(small().build()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), opts()).expect("mounts");
        fragment_mft(&fs, 1000);
        let many = find(&fs, fs.root(), "many").expect("many");
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        let records = || crate::mount_raw(mem.clone()).expect("reads").mft.len();
        let before = records();
        let ok = (0..64).all(|i| add(&fs, many, &format!("late{i:02}"), b"x").is_ok());
        let grew = ok && records() > before;
        (cut.writes.load(Ordering::SeqCst), grew, mem)
    };
    let (total, grew, _) = run(i64::MAX / 2);
    assert!(grew, "the 64 creates no longer include a growth");
    for n in 0..total {
        let (_, _, mem) = run(n);
        let image = mem.snapshot();
        for p in crate::check::check(Arc::new(MemTarget::new(image.clone()))).problems {
            assert!(
                matches!(p.kind, Kind::Leak | Kind::Orphan),
                "cut {n} of {total}: {}",
                p.text
            );
        }
        crate::mount(Arc::new(MemTarget::new(image))).expect("mounts after a cut");
    }
}

/// `$MFT` grown on free space that is all one-cluster holes: its runs stop
/// fitting record 0 and its attribute list moves out to clusters of its own,
/// which have to be written, and freed again when the list moves (Y5 N5f: the
/// list was placed and never written, and the volume did not mount again).
#[test]
fn a_fragmented_mft_keeps_its_non_resident_attribute_list() {
    let fixture = small();
    let t = Arc::new(MemTarget::new(fixture.build()));
    let fs = mount_writable(t.clone(), opts()).expect("mounts");
    let count = fragment_mft(&fs, 1500);
    fs.close().expect("closes");
    drop(fs);
    let fs = mount_writable(t.clone(), opts()).expect("mounts again");
    let many = find(&fs, fs.root(), "many").expect("many");
    assert!(find(&fs, many, &format!("m{:05}", count - 1)).is_some());
    drop(fs);
    let volume = crate::mount_raw(t.clone()).expect("reads");
    let at = usize::try_from(volume.geo.mft_lcn * u64::from(volume.geo.cluster_size)).unwrap();
    let mut record = t.snapshot()[at..at + 1024].to_vec();
    let record = super::record::Rec::parse(&mut record, 0).expect("record 0");
    assert!(
        record
            .attrs
            .iter()
            .any(|a| a.ty == crate::attr::ATTRIBUTE_LIST
                && matches!(a.value, super::record::Value::NonResident(_))),
        "the test no longer reaches a non-resident list"
    );
    assert_clean_since(&t, &baseline_of(&fixture));
}

/// Runs of `$MFT`'s data.
fn mft_runs(fs: &NtfsWrite) -> usize {
    fs.lock().mft_runs.len()
}

/// Files whose data is placed while `$MFT` grows far past its first zone: the
/// zone moves with its end, so it stays in a few runs (Y5 N6b: 16 clusters a
/// run filled all eight extension records, "MFT full", on a volume 77% free).
#[test]
fn a_big_mft_grows_in_few_runs() {
    let t = Arc::new(MemTarget::new(small().build()));
    let fs = mount_writable(t.clone(), opts()).expect("mounts");
    let many = fs
        .create_dir(fs.root(), "many", &NewTimes::default())
        .expect("creates");
    fs.batch(&mut |w| {
        // Too long for the record: each takes a cluster as it is created,
        // between one growth of `$MFT` and the next.
        for i in 0..3000 {
            add(w, many, &format!("m{i:05}"), &[1u8; 1000])?;
        }
        Ok(())
    })
    .expect("creates them all");
    // With the zone left where the mount put it: over 25 runs.
    assert!(mft_runs(&fs) <= 8, "{} runs", mft_runs(&fs));
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline_of(&small()));
}

/// Every write of creates that include one growth by more than 64 records.
/// Each cut mounts and leaves leaks and orphans at worst.
#[test]
fn a_cut_while_the_mft_grows_by_many_records_leaves_it_whole() {
    let base = {
        let t = Arc::new(MemTarget::new(small().build()));
        let fs = mount_writable(t.clone(), opts()).expect("mounts");
        let many = fs
            .create_dir(fs.root(), "many", &NewTimes::default())
            .expect("creates");
        fs.batch(&mut |w| {
            for i in 0..2200 {
                add(w, many, &format!("m{i:05}"), b"")?;
            }
            Ok(())
        })
        .expect("fills");
        fs.close().expect("closes");
        t.snapshot()
    };
    let records = |mem: &Arc<MemTarget>| crate::mount_raw(mem.clone()).expect("reads").mft.len();
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(base.clone()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), opts()).expect("mounts");
        let many = find(&fs, fs.root(), "many").expect("many");
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        let before = records(&mem);
        // Until the free records run out and `$MFT` grows.
        let mut grown = 0;
        for i in 0..200 {
            if add(&fs, many, &format!("late{i:03}"), b"").is_err() {
                break;
            }
            grown = records(&mem) - before;
            if grown > 0 {
                break;
            }
        }
        (cut.writes.load(Ordering::SeqCst), grown, mem)
    };
    let (total, grown, _) = run(i64::MAX / 2);
    assert!(grown > 64 * 1024, "grew by {grown} bytes of records");
    // The last writes are the growth and the create after it.
    for n in (total - 40).max(0)..total {
        let (_, _, mem) = run(n);
        let image = mem.snapshot();
        for p in crate::check::check(Arc::new(MemTarget::new(image.clone()))).problems {
            assert!(
                matches!(p.kind, Kind::Leak | Kind::Orphan),
                "cut {n} of {total}: {}",
                p.text
            );
        }
        crate::mount(Arc::new(MemTarget::new(image))).expect("mounts after a cut");
    }
}
