// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cuts while a folder's index splits and merges (Y5 N6b): no cut may lose a
//! name that was there before, or leave anything worse than leaks and orphans.

use std::collections::BTreeSet;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use super::engine::{NtfsWrite, WriteOptions, mount_writable};
use super::engine_tests::{Cut, opts};
use super::fixture::Fixture;
use super::ops::root_limit_of;
use super::record::{Attr, Rec, Value};
use crate::check::Kind;
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, NewTimes, NodeId, Stream,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget, WritableSlice};
use atlas_fs_core::io::file::FileTarget;

fn fixture() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        clusters: 8192,
        ..Fixture::default()
    }
}

/// Long, so that a block holds few entries and the tree gets deep quickly.
/// `i` is spread over the sort order.
fn name(i: usize) -> String {
    format!("{:05}-{}", (i * 7919) % 100_000, "n".repeat(190))
}

fn add(w: &dyn FileSystemWrite, dir: NodeId, i: usize) -> Result<NodeId> {
    w.create_file(
        dir,
        &name(i),
        &mut &[][..],
        0,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
}

/// The names in folder `big`.
fn names(image: &[u8]) -> BTreeSet<String> {
    let fs = crate::mount(Arc::new(MemTarget::new(image.to_vec()))).expect("mounts");
    let big = fs
        .lookup(fs.root(), "big")
        .expect("reads")
        .expect("the folder");
    let mut stream = fs.read_dir(big).expect("opens");
    let mut batch = DirBatch::default();
    let mut out = BTreeSet::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 64).expect("lists");
        out.extend(batch.iter().map(|e| e.name.to_string()));
        if progress == DirProgress::Done {
            return out;
        }
    }
}

/// The options with the index bitmap in the record, and outside it.
fn both() -> [WriteOptions; 2] {
    [
        opts(),
        WriteOptions {
            resident_bitmap_max: Some(0),
            ..opts()
        },
    ]
}

/// A volume with `count` long names in folder `big`.
fn filled(options: &WriteOptions, count: usize) -> Vec<u8> {
    let t = Arc::new(MemTarget::new(fixture().build()));
    let fs = mount_writable(t.clone(), options.clone()).expect("mounts");
    let big = fs
        .create_dir(fs.root(), "big", &NewTimes::default())
        .expect("creates");
    fs.batch(&mut |w| {
        for i in 0..count {
            add(w, big, i)?;
        }
        Ok(())
    })
    .expect("fills");
    fs.close().expect("closes");
    drop(fs);
    t.snapshot()
}

/// Runs `op` on a copy of `base` cut after every write count, and after each
/// cut wants every name in `keep` listed and no damage.
fn cuts(
    options: &WriteOptions,
    base: &[u8],
    keep: &BTreeSet<String>,
    op: impl Fn(&NtfsWrite, NodeId) -> bool,
) {
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(base.to_vec()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), options.clone()).expect("mounts");
        let big = fs
            .lookup(fs.root(), "big")
            .expect("reads")
            .expect("the folder");
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        let ok = op(&fs, big);
        (ok, cut.writes.load(Ordering::SeqCst), mem)
    };
    let (ok, total, mem) = run(i64::MAX / 2);
    assert!(ok, "the uncut run succeeds");
    let after = names(&mem.snapshot());
    assert!(keep.is_subset(&after), "the uncut run keeps the names");
    let report = crate::check::check(Arc::new(MemTarget::new(mem.snapshot())));
    assert!(report.is_crash_safe(), "uncut: {:?}", report.problems);

    let mut bad = Vec::new();
    for n in 0..total {
        let (_, _, mem) = run(n);
        let image = mem.snapshot();
        let report = crate::check::check(Arc::new(MemTarget::new(image.clone())));
        if let Some(p) = report
            .problems
            .iter()
            .find(|p| !matches!(p.kind, Kind::Leak | Kind::Orphan))
        {
            bad.push(format!("cut {n} of {total}: {}", p.text));
            continue;
        }
        let lost = keep.difference(&names(&image)).count();
        if lost > 0 {
            bad.push(format!("cut {n} of {total}: {lost} names lost"));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {total} cuts: {:#?}",
        bad.len(),
        &bad[..bad.len().min(6)]
    );
}

/// The names the fixture of `count` has.
fn all(count: usize) -> BTreeSet<String> {
    (0..count).map(name).collect()
}

#[test]
fn a_cut_while_a_batch_splits_a_deep_index_keeps_every_name() {
    for o in both() {
        let base = filled(&o, 160);
        cuts(&o, &base, &all(160), |fs, big| {
            fs.batch(&mut |w| {
                for i in 160..190 {
                    add(w, big, i)?;
                }
                Ok(())
            })
            .is_ok()
        });
    }
}

#[test]
fn a_cut_while_single_creates_split_a_deep_index_keeps_every_name() {
    for o in both() {
        let base = filled(&o, 160);
        cuts(&o, &base, &all(160), |fs, big| {
            (160..176).all(|i| add(fs, big, i).is_ok())
        });
    }
}

#[test]
fn a_cut_while_names_are_removed_from_a_deep_index_keeps_the_others() {
    let keep: BTreeSet<String> = (0..160).filter(|i| i % 3 != 0).map(name).collect();
    for o in both() {
        let base = filled(&o, 160);
        cuts(&o, &base, &keep, |fs, big| {
            fs.batch(&mut |w| {
                for i in (0..160).step_by(3) {
                    if let Some(n) = fs.lookup(big, &name(i))? {
                        w.remove(n)?;
                    }
                }
                Ok(())
            })
            .is_ok()
        });
    }
}

#[test]
fn a_cut_while_names_are_removed_one_at_a_time_keeps_the_others() {
    let keep: BTreeSet<String> = (40..160).map(name).collect();
    for o in both() {
        let base = filled(&o, 160);
        cuts(&o, &base, &keep, |fs, big| {
            (0..40).all(|i| {
                fs.lookup(big, &name(i))
                    .ok()
                    .flatten()
                    .is_some_and(|n| fs.remove(n).is_ok())
            })
        });
    }
}

/// What a commit did, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Did {
    Write(u64),
    Flush,
}

struct Traced {
    inner: Arc<MemTarget>,
    did: Mutex<Vec<Did>>,
}

impl BlockSource for Traced {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Traced {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.did.lock().expect("log").push(Did::Write(offset));
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> Result<()> {
        self.did.lock().expect("log").push(Did::Flush);
        Ok(())
    }
}

/// A split writes its blocks where the old tree does not reach, and they are
/// flushed before the record that names them.
#[test]
fn the_new_blocks_are_flushed_before_the_record_that_names_them() {
    for options in both() {
        let base = filled(&options, 160);
        let t = Arc::new(Traced {
            inner: Arc::new(MemTarget::new(base.clone())),
            did: Mutex::new(Vec::new()),
        });
        let fs = mount_writable(t.clone(), options.clone()).expect("mounts");
        let big = fs
            .lookup(fs.root(), "big")
            .expect("reads")
            .expect("the folder");
        fs.batch(&mut |w| {
            for i in 160..190 {
                add(w, big, i)?;
            }
            Ok(())
        })
        .expect("adds");
        let did = t.did.lock().expect("log").clone();
        let after = t.inner.snapshot();
        let new: Vec<usize> = (0..did.len())
            .filter(|&i| match did.get(i) {
                Some(Did::Write(at)) => after
                    .get(*at as usize..)
                    .is_some_and(|b| b.starts_with(b"INDX")),
                _ => false,
            })
            .collect();
        assert!(!new.is_empty(), "no index block was written");
        let last_block = new.last().copied().expect("a block");
        // The folder's record is the last record write of the commit that is
        // not the mirror's; it is after the barrier.
        let geo = crate::mount_raw(t.inner.clone())
            .expect("reads")
            .geo
            .clone();
        let record = geo.mft_lcn * u64::from(geo.cluster_size) + big.0 * u64::from(geo.record_size);
        let switch = did
            .iter()
            .rposition(|d| *d == Did::Write(record))
            .expect("the folder's record is written");
        assert!(switch > last_block, "the record was written before a block");
        // (Counted from the first block: a leaf of the root folder, written in
        // place later, needs no barrier.)
        let barrier = did.get(new[0]..switch).unwrap_or_default();
        assert!(barrier.contains(&Did::Flush), "no flush before the record");
        // So that a later commit cannot reuse a block the old record reaches
        // before the new record is on the disk.
        assert_eq!(did.last(), Some(&Did::Flush), "the commit ends unflushed");
        // Nothing the old record reaches was written over: with that record
        // back, the old folder is all there.
        let at = usize::try_from(record).expect("in the image");
        let len = geo.record_size as usize;
        let mut old = after.clone();
        old[at..at + len].copy_from_slice(&base[at..at + len]);
        let got = names(&old);
        assert!(all(160).is_subset(&got), "old names are gone");
    }
}

/// With no cluster free for a second copy of the blocks, a delete still works.
#[test]
fn a_full_volume_can_still_delete_from_a_deep_index() {
    let options = opts();
    let base = filled(&options, 160);
    let t = Arc::new(MemTarget::new(base));
    let fs = mount_writable(t.clone(), options).expect("mounts");
    let big = fs
        .lookup(fs.root(), "big")
        .expect("reads")
        .expect("the folder");
    // Take every free cluster.
    {
        let mut vol = fs.lock();
        let free = vol.clusters.free_clusters().expect("counts");
        vol.clusters.alloc(free).expect("takes them");
        vol.clusters.finish();
        assert_eq!(vol.clusters.free_clusters().expect("counts"), 0);
    }
    for i in 0..160 {
        let node = fs.lookup(big, &name(i)).expect("reads").expect("there");
        fs.remove(node)
            .unwrap_or_else(|e| panic!("remove {i}: {e}"));
    }
    fs.close().expect("closes");
    assert!(names(&t.snapshot()).is_empty());
    let report = crate::check::check(Arc::new(MemTarget::new(t.snapshot())));
    assert!(report.is_crash_safe(), "{:?}", report.problems);
}

/// The names of `from..to`, in the order the folder keeps them.
fn sorted(from: usize, to: usize) -> Vec<String> {
    let mut all: Vec<String> = (from..to).map(name).collect();
    all.sort();
    all
}

type Op = fn(&NtfsWrite, NodeId) -> bool;

/// A fixed VHD made by Windows, and where its NTFS partition begins and how
/// long it is.
fn windows_base(path: &str) -> (Vec<u8>, usize, usize) {
    let file = std::fs::read(path).expect("the VHD reads");
    let (at, len) = partition_in(&file);
    (file, at, len)
}

/// Where the NTFS partition begins and how long it is, from the first 16 MiB
/// of a VHD.
fn partition_in(file: &[u8]) -> (usize, usize) {
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let word = |from: usize, n: usize| {
        file[at + from..at + from + n]
            .iter()
            .rev()
            .fold(0u64, |v, &b| (v << 8) | u64::from(b))
    };
    let len = usize::try_from((word(0x28, 8) + 1) * word(0x0B, 2)).expect("fits");
    (at, len)
}

/// Lists folder `dir` and hands every entry's name and node to `each`.
fn entries(fs: &dyn FileSystem, dir: NodeId, each: &mut dyn FnMut(&str, NodeId)) {
    let mut stream = fs.read_dir(dir).expect("opens");
    let mut batch = DirBatch::default();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 1024).expect("lists");
        for e in batch.iter() {
            each(e.name, e.node);
        }
        if progress == DirProgress::Done {
            return;
        }
    }
}

fn remove_names(fs: &NtfsWrite, big: NodeId, names: &[String]) -> bool {
    fs.batch(&mut |w| {
        for n in names {
            if let Some(node) = fs.lookup(big, n)? {
                w.remove(node)?;
            }
        }
        Ok(())
    })
    .is_ok()
}

/// Crash cuts of splits and merges on a volume Windows made (the release bar):
/// the images are written as whole VHDs for `chkdsk`. `Y5_N_NTFS_BASE=<fixed
/// VHD made by Windows>`, `Y5_N_NTFS_CUTS=<folder for the images>`.
#[test]
#[ignore = "needs a Windows-made base: set Y5_N_NTFS_BASE and Y5_N_NTFS_CUTS"]
#[allow(clippy::print_stdout)]
fn index_cuts_on_a_windows_base_leave_images_for_chkdsk() {
    let (Ok(base), Ok(out)) = (
        std::env::var("Y5_N_NTFS_BASE"),
        std::env::var("Y5_N_NTFS_CUTS"),
    ) else {
        return;
    };
    std::fs::create_dir_all(&out).expect("the folder");
    let (file, at, len) = windows_base(&base);
    // Deep enough for blocks below blocks, on a real volume.
    let prepared = {
        let mem = Arc::new(MemTarget::new(file[at..at + len].to_vec()));
        let fs = mount_writable(mem.clone(), opts()).expect("mounts");
        let big = fs
            .create_dir(fs.root(), "big", &NewTimes::default())
            .expect("creates");
        fs.batch(&mut |w| {
            for i in 0..400 {
                add(w, big, i)?;
            }
            Ok(())
        })
        .expect("fills");
        fs.close().expect("closes");
        mem.snapshot()
    };
    let ops: [(&str, BTreeSet<String>, Op); 4] = [
        ("split-batch", all(400), |fs, big| {
            fs.batch(&mut |w| {
                for i in 400..460 {
                    add(w, big, i)?;
                }
                Ok(())
            })
            .is_ok()
        }),
        ("split-single", all(400), |fs, big| {
            (400..420).all(|i| add(fs, big, i).is_ok())
        }),
        (
            "remove-third",
            (0..400).filter(|i| i % 3 != 0).map(name).collect(),
            |fs, big| {
                let gone: Vec<String> = (0..400).step_by(3).map(name).collect();
                remove_names(fs, big, &gone)
            },
        ),
        // Neighbours in the sort order: whole leaves empty.
        (
            "empty-leaves",
            sorted(0, 400).split_off(60).into_iter().collect(),
            |fs, big| remove_names(fs, big, &sorted(0, 400)[..60]),
        ),
    ];
    for (label, keep, op) in ops {
        let run = |left: i64| {
            let mem = Arc::new(MemTarget::new(prepared.clone()));
            let cut = Arc::new(Cut {
                inner: mem.clone(),
                left: AtomicI64::new(i64::MAX / 2),
                writes: AtomicI64::new(0),
            });
            let fs = mount_writable(cut.clone(), opts()).expect("mounts");
            let big = fs
                .lookup(fs.root(), "big")
                .expect("reads")
                .expect("the folder");
            cut.writes.store(0, Ordering::SeqCst);
            cut.left.store(left, Ordering::SeqCst);
            let ok = op(&fs, big);
            (ok, cut.writes.load(Ordering::SeqCst), mem)
        };
        let (ok, total, _) = run(i64::MAX / 2);
        assert!(ok, "{label}: the uncut run succeeds");
        // Spread over the commit, the end of it (the switch) included.
        let mut picks: Vec<i64> = (1..8).map(|k| total * k / 8).collect();
        picks.extend([total - 3, total - 2, total - 1, total]);
        picks.sort_unstable();
        picks.dedup();
        for n in picks {
            let (_, _, mem) = run(n);
            let image = mem.snapshot();
            let report = crate::check::check(Arc::new(MemTarget::new(image.clone())));
            assert!(
                report.is_crash_safe(),
                "{label} cut {n} of {total}: {:?}",
                report.problems
            );
            let lost = keep.difference(&names(&image)).count();
            assert_eq!(lost, 0, "{label} cut {n} of {total}");
            let mut whole = file.clone();
            whole[at..at + len].copy_from_slice(&image);
            std::fs::write(format!("{out}/{label}-{n:05}.vhd"), whole).expect("writes");
        }
        println!("{label}: {total} writes");
    }
}

fn short(w: &dyn FileSystemWrite, dir: NodeId, name: &str, data: &[u8]) -> Result<NodeId> {
    w.create_file(
        dir,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
}

/// Every write of a create that grows `$MFT` by more than 64 records, on a
/// volume Windows made, as VHDs for `chkdsk`; the environment as above.
#[test]
#[ignore = "needs a Windows-made base: set Y5_N_NTFS_BASE and Y5_N_NTFS_CUTS"]
#[allow(clippy::print_stdout)]
fn mft_growth_cuts_on_a_windows_base_leave_images_for_chkdsk() {
    let (Ok(base), Ok(out)) = (
        std::env::var("Y5_N_NTFS_BASE"),
        std::env::var("Y5_N_NTFS_CUTS"),
    ) else {
        return;
    };
    std::fs::create_dir_all(&out).expect("the folder");
    let (file, at, len) = windows_base(&base);
    let records = |mem: &Arc<MemTarget>| crate::mount_raw(mem.clone()).expect("reads").mft.len();
    // 4,000 files, then `late` more, one commit each.
    let prepare = |late: usize| {
        let mem = Arc::new(MemTarget::new(file[at..at + len].to_vec()));
        let fs = mount_writable(mem.clone(), opts()).expect("mounts");
        let big = fs
            .create_dir(fs.root(), "big", &NewTimes::default())
            .expect("creates");
        fs.batch(&mut |w| {
            for i in 0..4000 {
                short(w, big, &format!("m{i:05}"), b"")?;
            }
            Ok(())
        })
        .expect("fills");
        let before = records(&mem);
        let mut done = 0;
        while done < late && records(&mem) == before {
            short(&fs, big, &format!("late{done:05}"), b"").expect("creates");
            done += 1;
        }
        let grown = records(&mem) - before;
        fs.close().expect("closes");
        (mem.snapshot(), done, grown)
    };
    let (_, until_growth, grown) = prepare(usize::MAX);
    assert!(grown > 64 * 1024, "grew by {grown} bytes of records");
    let (prepared, _, grown) = prepare(until_growth - 1);
    assert_eq!(grown, 0, "stopped before the growth");
    let keep: BTreeSet<String> = names(&prepared);
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(prepared.clone()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), opts()).expect("mounts");
        let big = fs
            .lookup(fs.root(), "big")
            .expect("reads")
            .expect("the folder");
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        let before = records(&mem);
        let ok = short(&fs, big, "grows", b"").is_ok();
        let grown = records(&mem) > before;
        (ok, cut.writes.load(Ordering::SeqCst), grown, mem)
    };
    let (ok, total, grown, _) = run(i64::MAX / 2);
    assert!(ok && grown, "the uncut create grows");
    for n in 0..=total {
        let image = run(n).3.snapshot();
        let report = crate::check::check(Arc::new(MemTarget::new(image.clone())));
        assert!(
            report.is_crash_safe(),
            "cut {n} of {total}: {:?}",
            report.problems
        );
        assert!(keep.is_subset(&names(&image)), "cut {n} of {total}");
        let mut whole = file.clone();
        whole[at..at + len].copy_from_slice(&image);
        std::fs::write(format!("{out}/growth-{n:05}.vhd"), whole).expect("writes");
    }
    println!("growth: {total} writes, {} names kept", keep.len());
}

/// The acceptance of Y5 N6b: 500,000 files on a 2 GiB volume Windows made,
/// which ran into "MFT full". The base is copied to `Y5_N_NTFS_BIG` (in a
/// folder of its own, for `chkdsk`), filled there, and every file is read
/// back after a remount.
#[test]
#[ignore = "needs a Windows-made 2 GiB base: set Y5_N_NTFS_BASE and Y5_N_NTFS_BIG"]
#[allow(clippy::print_stdout)]
fn half_a_million_files_fit_a_2_gib_windows_volume() {
    let (Ok(base), Ok(out)) = (
        std::env::var("Y5_N_NTFS_BASE"),
        std::env::var("Y5_N_NTFS_BIG"),
    ) else {
        return;
    };
    let mut head = Vec::new();
    std::fs::File::open(&base)
        .expect("the VHD opens")
        .take(16 << 20)
        .read_to_end(&mut head)
        .expect("the VHD reads");
    let (at, len) = partition_in(&head);
    let out = std::path::PathBuf::from(out);
    std::fs::create_dir_all(out.parent().expect("a folder")).expect("the folder");
    std::fs::copy(&base, &out).expect("copies");
    let target = Arc::new(FileTarget::open(&out).expect("opens"));
    let part = Arc::new(WritableSlice::new(target, at as u64, len as u64).expect("in the file"));
    // What the check says of the volume as Windows made it: ours may add nothing.
    let untouched = crate::check::check(part.clone());
    println!("untouched base: {:?}", untouched.problems);
    let fs = mount_writable(part.clone(), opts()).expect("mounts");
    let big = fs
        .create_dir(fs.root(), "big", &NewTimes::default())
        .expect("creates");
    let data = [7u8; 4096];
    let start = std::time::Instant::now();
    for d in 0..50 {
        let dir = fs
            .create_dir(big, &format!("d{d:02}"), &NewTimes::default())
            .expect("creates");
        for thousand in 0..10 {
            fs.batch(&mut |w| {
                for i in thousand * 1000..(thousand + 1) * 1000 {
                    // One in twenty has a cluster of its own.
                    let body: &[u8] = if i % 20 == 0 { &data } else { b"x" };
                    short(w, dir, &format!("f{i:05}"), body)?;
                }
                Ok(())
            })
            .unwrap_or_else(|e| panic!("folder {d}, after {thousand} thousand: {e}"));
        }
        if d % 10 == 9 {
            println!("{} files after {:?}", (d + 1) * 10_000, start.elapsed());
        }
    }
    let (runs, records, free) = {
        let mut vol = fs.lock();
        let free = vol.clusters.free_clusters().expect("counts");
        (vol.mft_runs.len(), vol.records.records(), free)
    };
    println!("$MFT: {records} records in {runs} runs; {free} clusters free");
    fs.close().expect("closes");
    drop(fs);
    assert!(runs < 100, "$MFT in {runs} runs");
    let report = crate::check::check(part.clone());
    assert_eq!(
        report.problems.len(),
        untouched.problems.len(),
        "{:?}",
        &report.problems[..report.problems.len().min(10)]
    );
    assert!(report.is_crash_safe(), "{:?}", report.problems);

    let fs = crate::mount(part).expect("mounts again");
    let big = fs
        .lookup(fs.root(), "big")
        .expect("reads")
        .expect("the folder");
    let mut dirs = Vec::new();
    entries(&fs, big, &mut |_, node| dirs.push(node));
    assert_eq!(dirs.len(), 50);
    let mut read = 0usize;
    let mut got = [0u8; 4096];
    for dir in dirs {
        let mut files = Vec::new();
        entries(&fs, dir, &mut |name, node| {
            files.push((name.to_string(), node));
        });
        assert_eq!(files.len(), 10_000);
        for (name, node) in files {
            let i: usize = name[1..].parse().expect("a number");
            let body: &[u8] = if i.is_multiple_of(20) { &data } else { b"x" };
            let content = fs.open(node, Stream::Data).expect("opens");
            assert_eq!(content.len(), body.len() as u64, "{name}");
            content.read_at(0, &mut got[..body.len()]).expect("reads");
            assert_eq!(&got[..body.len()], body, "{name}");
            read += 1;
        }
    }
    assert_eq!(read, 500_000);
    println!("500000 files read back after {:?}", start.elapsed());
}

/// A folder record whose other attributes leave less than an empty root needs
/// (here a named attribute of every size) gives the root an extension record's
/// room, never an impossible one.
#[test]
fn the_root_is_never_given_less_room_than_it_needs() {
    let t = Arc::new(MemTarget::new(fixture().build()));
    let fs = mount_writable(t, opts()).expect("mounts");
    let big = fs
        .create_dir(fs.root(), "big", &NewTimes::default())
        .expect("creates");
    let (rec, size) = {
        let vol = fs.lock();
        let mut raw = vol.read_raw(big.0).expect("reads");
        (Rec::parse(&mut raw, big.0).expect("parses"), vol.rs)
    };
    for len in (0..size).step_by(8) {
        let mut full = rec.clone();
        full.attrs.push(Attr {
            ty: crate::attr::BITMAP,
            name: Vec::new(),
            flags: 0,
            id: 99,
            value: Value::Resident {
                data: vec![0; len],
                indexed: 0,
            },
        });
        let room = root_limit_of(&full, size).expect("room");
        assert!(room >= 0x20 + 24, "{len} bytes leave the root {room}");
    }
}
