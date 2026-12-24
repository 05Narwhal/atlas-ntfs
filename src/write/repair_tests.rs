// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the repair inside a write (`repair.rs`): the faults `chkdsk /f` mends on the space
//! maps, put into volumes on purpose.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use super::engine::{NtfsWrite, WriteOptions, mount_writable};
use super::engine_tests::{Cut, opts, put};
use super::fixture::Fixture;
use super::record::{Attr, Rec, Value};
use super::stream;
use crate::node::RawBody;
use crate::record::{IN_USE, IS_DIR};
use crate::runs::Run;
use crate::test_volume::file_name;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, Stream};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget, WritableSlice};
use atlas_fs_core::io::file::FileTarget;
use atlas_fs_core::repair::{RepairJournal, Saved};

/// The NTFS partition of a VHD file, and its offset.
fn partition_of(path: &std::path::Path) -> (Arc<dyn BlockTarget>, u64) {
    let file = std::fs::read(path).expect("the VHD reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
    drop(file);
    let whole = Arc::new(FileTarget::open(path).expect("opens"));
    let part = WritableSlice::new(whole, at as u64, (sectors + 1) * 512).expect("slice");
    (Arc::new(part), at as u64)
}

/// What the faults are put on: a user file's clusters and record, free clusters, free records.
struct Pick {
    /// A record of a user file with data in clusters, and those clusters.
    file: u64,
    file_runs: Vec<(u64, u64)>,
    /// Three free stretches of 1, 8 and 300 clusters.
    free: Vec<(u64, u64)>,
    /// Records that are free in `$MFT:$BITMAP`, 24 and up.
    free_records: Vec<u64>,
}

fn pick(fs: &NtfsWrite) -> Pick {
    let reader = fs.read();
    let ctx = reader.ctx();
    let records = reader.mft.len() / u64::from(reader.geo.record_size);
    let mut file = None;
    for n in 24..records {
        let Ok((_, head)) = ctx.record(n) else {
            continue;
        };
        if head.flags & IN_USE == 0 || head.flags & IS_DIR != 0 || !head.is_base() {
            continue;
        }
        let Ok(attrs) = ctx.attributes(n) else {
            continue;
        };
        let runs: Vec<(u64, u64)> = attrs
            .iter()
            .filter(|a| a.ty == crate::attr::DATA)
            .filter_map(|a| match &a.body {
                RawBody::NonResident(fd) => Some(fd.runs().runs().to_vec()),
                RawBody::Resident(_) => None,
            })
            .flatten()
            .filter_map(|r| r.lcn.map(|l| (l, r.len)))
            .collect();
        if !runs.is_empty() {
            file = Some((n, runs));
            break;
        }
    }
    let (file, file_runs) = file.expect("a user file with data in clusters");
    drop(reader);
    let mut vol = fs.lock();
    let count = vol.geo.cluster_count;
    let mut map = vec![0u8; usize::try_from(count.div_ceil(8)).unwrap()];
    stream::read(&*vol.target, &vol.bitmap_runs, vol.cs, 0, &mut map).unwrap();
    let used = |c: u64| map[(c / 8) as usize] >> (c % 8) & 1 != 0;
    let mut free = Vec::new();
    let mut at = count / 2;
    for want in [1u64, 8, 300] {
        let start = (at..count - want)
            .find(|&s| (s..s + want).all(|c| !used(c)))
            .expect("free clusters");
        free.push((start, want));
        at = start + want + 16;
    }
    let mut free_records = Vec::new();
    let mut n = records.saturating_sub(1);
    while free_records.len() < 5 && n >= 24 {
        if !vol.records.is_used(n).unwrap() {
            free_records.push(n);
        }
        n -= 1;
    }
    Pick {
        file,
        file_runs,
        free,
        free_records,
    }
}

/// Sets or clears bits `[lo, lo + len)` of the bit array in `runs`.
fn set_bits(fs: &NtfsWrite, runs: &[Run], lo: u64, len: u64, value: bool) {
    let vol = fs.lock();
    for bit in lo..lo + len {
        let mut b = [0u8; 1];
        stream::read(&*vol.target, runs, vol.cs, bit / 8, &mut b).unwrap();
        if value {
            b[0] |= 1 << (bit % 8);
        } else {
            b[0] &= !(1 << (bit % 8));
        }
        stream::write(&*vol.target, runs, vol.cs, bit / 8, &b).unwrap();
    }
}

fn faults(fs: &NtfsWrite, p: &Pick, case: &str) {
    let (bitmap, mbitmap) = {
        let vol = fs.lock();
        (vol.bitmap_runs.clone(), vol.mbitmap_runs.clone())
    };
    let all = case == "all";
    if all || case == "lost" {
        for &(lo, len) in &p.free {
            set_bits(fs, &bitmap, lo, len, true);
        }
    }
    if all || case == "under" {
        for &(lo, len) in &p.file_runs {
            set_bits(fs, &bitmap, lo, len, false);
        }
    }
    if all || case == "mft-under" {
        set_bits(fs, &mbitmap, p.file, 1, false);
    }
    if all || case == "mft-lost" {
        for &n in &p.free_records {
            set_bits(fs, &mbitmap, n, 1, true);
        }
    }
    // Record 1 of the mirror, or of the MFT itself, differs from the other copy: a byte of a
    // time in `$STANDARD_INFORMATION`, far from the fixups.
    if case == "mirror-old" || case == "mft-old" {
        let vol = fs.lock();
        let runs = if case == "mirror-old" {
            &vol.mirror_runs
        } else {
            &vol.mft_runs
        };
        let at = vol.rs as u64 + 0x50;
        let mut b = [0u8; 1];
        stream::read(&*vol.target, runs, vol.cs, at, &mut b).unwrap();
        b[0] = b[0].wrapping_add(1);
        stream::write(&*vol.target, runs, vol.cs, at, &b).unwrap();
    }
}

/// Copies of a Windows-made VHD with one fault each, for `chkdsk /f` to judge:
/// `Y5_N5E_BASE=<base.vhd> Y5_N5E_OUT=<dir> cargo test --lib faulted_copies -- --ignored
/// --nocapture`.
#[test]
#[ignore = "needs a Windows-made VHD: set Y5_N5E_BASE and Y5_N5E_OUT"]
#[allow(clippy::print_stdout)]
fn faulted_copies_of_a_windows_base() {
    let (Ok(base), Ok(out)) = (std::env::var("Y5_N5E_BASE"), std::env::var("Y5_N5E_OUT")) else {
        return;
    };
    let base = std::path::PathBuf::from(base);
    let stem = base.file_stem().unwrap().to_string_lossy().into_owned();
    for case in [
        "control",
        "lost",
        "under",
        "mft-under",
        "mft-lost",
        "all",
        "mirror-old",
        "mft-old",
    ] {
        let dst = std::path::Path::new(&out).join(format!("{stem}-{case}.vhd"));
        std::fs::copy(&base, &dst).expect("copies the base");
        let (part, offset) = partition_of(&dst);
        let fs = mount_writable(part.clone(), WriteOptions::default()).expect("mounts");
        let p = pick(&fs);
        faults(&fs, &p, case);
        part.flush().unwrap();
        println!(
            "{stem}-{case}: partition at {offset}, file record {}, runs {:?}, free {:?}, \
             free records {:?}",
            p.file, p.file_runs, p.free, p.free_records
        );
        let report = crate::check::check(part);
        let found: Vec<&String> = report.problems.iter().map(|p| &p.text).take(12).collect();
        println!("  our check: {found:?}");
    }
}

/// A journal that keeps what it is given, or refuses it.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    saved: Mutex<Vec<Saved>>,
    notes: Mutex<Vec<String>>,
    full: bool,
}

impl RepairJournal for Kept {
    fn save(&self, _: &str, saved: &[Saved]) -> Result<()> {
        if self.full {
            return Err(Error::ReadOnly {
                reason: "the disk for backups is full".into(),
            });
        }
        self.saved.lock().unwrap().extend_from_slice(saved);
        Ok(())
    }

    fn note(&self, _: &str, line: &str) {
        self.notes.lock().unwrap().push(line.to_owned());
    }
}

fn with(journal: &Arc<Kept>) -> WriteOptions {
    opts().with_repair(Arc::clone(journal) as Arc<dyn RepairJournal>)
}

const OLD: &[u8] = &[0x5A; 5000];

/// A fixture volume with one file of five clusters, written and closed, and its pick.
fn volume() -> (Vec<u8>, Pick) {
    let image = Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
    .build();
    let mem = Arc::new(MemTarget::new(image));
    // The fixture is not clean as it is built: `$Extend\$Reparse` (record 24) has no name
    // of its own, and six clusters are marked used with nothing on them.
    rewrite(&mem, 24, |rec| {
        let name = file_name(11, "$Reparse", 3, 0, 0x1000_0006);
        rec.add(Attr::resident(crate::attr::FILE_NAME, "", name))
            .unwrap();
    });
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    let bitmap = fs.lock().bitmap_runs.clone();
    set_bits(&fs, &bitmap, 1, 3, false);
    set_bits(&fs, &bitmap, 37, 3, false);
    drop(fs);
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    put(&fs, fs.root(), "old.bin", OLD);
    fs.close().expect("closes");
    let fs = mount_writable(mem.clone(), opts()).expect("mounts again");
    let file = fs.lookup(fs.root(), "old.bin").unwrap().expect("old.bin");
    let (runs, free_records) = {
        let reader = fs.read();
        let attrs = reader.ctx().attributes(file.0).unwrap();
        let runs: Vec<(u64, u64)> = attrs
            .iter()
            .filter_map(|a| match &a.body {
                RawBody::NonResident(fd) if a.ty == crate::attr::DATA => {
                    Some(fd.runs().runs().to_vec())
                }
                _ => None,
            })
            .flatten()
            .filter_map(|r| r.lcn.map(|l| (l, r.len)))
            .collect();
        let records = reader.mft.len() / u64::from(reader.geo.record_size);
        (runs, records)
    };
    let free_records = {
        let mut vol = fs.lock();
        (24..free_records)
            .rev()
            .filter(|&n| !vol.records.is_used(n).unwrap())
            .take(1)
            .collect()
    };
    let pick = Pick {
        file: file.0,
        file_runs: runs,
        // Free stretches past everything the fixture and the file use.
        free: vec![(300, 1), (320, 8), (400, 40)],
        free_records,
    };
    (mem.snapshot(), pick)
}

/// The volume with the faults of `case` put in.
fn faulted(case: &str) -> (Arc<MemTarget>, Pick) {
    let (image, p) = volume();
    let mem = Arc::new(MemTarget::new(image));
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    faults(&fs, &p, case);
    drop(fs);
    (mem, p)
}

fn problems(image: Vec<u8>) -> Vec<String> {
    let report = crate::check::check(Arc::new(MemSource::new(image)));
    report.problems.into_iter().map(|p| p.text).collect()
}

fn create(fs: &NtfsWrite, name: &str) -> Result<()> {
    fs.create_file(
        fs.root(),
        name,
        &mut &OLD[..],
        OLD.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .map(|_| ())
}

fn old_is_whole(mem: &MemTarget) {
    let fs = crate::mount(Arc::new(MemSource::new(mem.snapshot()))).expect("mounts");
    let file = fs.lookup(fs.root(), "old.bin").unwrap().expect("old.bin");
    let data = fs.open(file, Stream::Data).unwrap();
    let mut got = vec![0u8; OLD.len()];
    data.read_at(0, &mut got).unwrap();
    assert_eq!(got, OLD);
}

#[test]
fn the_first_write_mends_the_space_maps_and_keeps_the_old_bytes() {
    let (clean, _) = volume();
    assert_eq!(problems(clean), Vec::<String>::new());
    for case in ["lost", "under", "mft-under", "mft-lost", "all"] {
        let (mem, _) = faulted(case);
        let before = mem.snapshot();
        let journal = Arc::new(Kept::default());
        let fs = mount_writable(mem.clone(), with(&journal)).expect(case);
        assert_eq!(mem.snapshot(), before, "{case}: the mount writes nothing");
        assert!(journal.saved.lock().unwrap().is_empty());
        create(&fs, "new.bin").expect(case);
        fs.close().expect(case);
        assert_eq!(problems(mem.snapshot()), Vec::<String>::new(), "{case}");
        old_is_whole(&mem);
        let saved = journal.saved.lock().unwrap();
        assert!(!saved.is_empty(), "{case}");
        for s in saved.iter() {
            let at = s.offset as usize;
            assert_eq!(s.bytes, &before[at..at + s.bytes.len()], "{case}: {at}");
        }
        assert_eq!(journal.notes.lock().unwrap().len(), 1, "{case}");
    }
}

#[test]
fn a_healthy_volume_is_not_touched_by_a_repair() {
    let (image, _) = volume();
    let mem = Arc::new(MemTarget::new(image));
    let journal = Arc::new(Kept::default());
    let fs = mount_writable(mem.clone(), with(&journal)).expect("mounts");
    create(&fs, "new.bin").expect("writes");
    assert!(journal.saved.lock().unwrap().is_empty());
    assert!(journal.notes.lock().unwrap().is_empty());
}

#[test]
fn a_journal_that_cannot_keep_the_bytes_stops_only_the_dangerous_write() {
    for (case, writes) in [("under", false), ("mft-under", false), ("lost", true)] {
        let (mem, _) = faulted(case);
        let before = mem.snapshot();
        let journal = Arc::new(Kept {
            full: true,
            ..Kept::default()
        });
        let fs = mount_writable(mem.clone(), with(&journal)).expect(case);
        let first = create(&fs, "new.bin");
        assert_eq!(first.is_ok(), writes, "{case}: {first:?}");
        // Refused again: the repair is still owed.
        assert_eq!(create(&fs, "again.bin").is_ok(), writes, "{case}");
        if writes {
            fs.close().unwrap();
            assert!(
                problems(mem.snapshot())
                    .iter()
                    .any(|p| p.contains("nothing uses it")),
                "the lost clusters stay"
            );
            old_is_whole(&mem);
        } else {
            assert_eq!(mem.snapshot(), before, "{case}: nothing was written");
        }
    }
}

/// Lays record `n` out again after `change`.
fn rewrite(mem: &Arc<MemTarget>, n: u64, change: impl FnOnce(&mut Rec)) {
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    let vol = fs.lock();
    let mut raw = vol.read_raw(n).unwrap();
    let mut rec = Rec::parse(&mut raw, n).unwrap();
    change(&mut rec);
    let bytes = rec.encode(vol.rs).unwrap();
    vol.write_record_at(n, &bytes).unwrap();
}

/// The fixture volume with a second file, and both files' records.
fn two_files() -> (Arc<MemTarget>, u64, u64, Pick) {
    let (image, p) = volume();
    let mem = Arc::new(MemTarget::new(image));
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    let second = put(&fs, fs.root(), "second.bin", OLD);
    fs.close().unwrap();
    (mem, p.file, second.0, p)
}

#[test]
fn a_damaged_volume_is_not_written() {
    // Two files on one cluster.
    let (mem, first, second, p) = two_files();
    let shared = p.file_runs[0].0;
    assert_ne!(first, second);
    rewrite(&mem, second, |rec| {
        for a in &mut rec.attrs {
            if let Value::NonResident(nr) = &mut a.value {
                nr.runs[0].lcn = Some(shared);
            }
        }
    });
    let journal = Arc::new(Kept::default());
    assert!(mount_writable(mem.clone(), with(&journal)).is_err());
    // A torn record in use.
    let (mem, _, second, _) = two_files();
    let fs = mount_writable(mem.clone(), opts()).expect("mounts");
    let (at, rs) = {
        let vol = fs.lock();
        let at = second * vol.rs as u64;
        let found = stream::extents(&vol.mft_runs, vol.cs, at, 1).unwrap()[0].0;
        (found, vol.rs)
    };
    drop(fs);
    mem.write_at(at + rs as u64 - 2, &[0xAB, 0xCD]).unwrap();
    assert!(mount_writable(mem.clone(), with(&journal)).is_err());
    assert!(journal.saved.lock().unwrap().is_empty());
}

#[test]
fn other_faults_stop_the_repair_and_refuse_space_in_use_marked_free() {
    for (case, mounts) in [("lost", true), ("under", false), ("mft-under", false)] {
        let (mem, _, second, p) = two_files();
        // A link count that disagrees with the names: not a fault of the space maps.
        rewrite(&mem, second, |rec| rec.links = 7);
        let fs = mount_writable(mem.clone(), opts()).expect("mounts");
        faults(&fs, &p, case);
        drop(fs);
        let journal = Arc::new(Kept::default());
        let fs = mount_writable(mem.clone(), with(&journal));
        assert_eq!(fs.is_ok(), mounts, "{case}");
        if let Ok(fs) = fs {
            create(&fs, "new.bin").expect("writes as without a journal");
            fs.close().unwrap();
            assert!(journal.saved.lock().unwrap().is_empty());
            assert!(journal.notes.lock().unwrap()[0].contains("other faults"));
            assert!(
                problems(mem.snapshot())
                    .iter()
                    .any(|p| p.contains("nothing uses it"))
            );
        }
    }
}

/// Cuts the first write of a volume with every fault at each of its writes: no cut may leave
/// damage the volume did not have before.
#[test]
fn a_cut_during_the_repair_adds_no_damage() {
    let (mem, _) = faulted("all");
    let image = mem.snapshot();
    let report = crate::check::check(Arc::new(MemSource::new(image.clone())));
    let was: Vec<&str> = report.problems.iter().map(|p| p.text.as_str()).collect();
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(image.clone()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(left),
            writes: AtomicI64::new(0),
        });
        let journal = Arc::new(Kept::default());
        let fs = mount_writable(cut.clone(), with(&journal)).expect("mounts");
        let ok = create(&fs, "new.bin").is_ok();
        (ok, cut.writes.load(Ordering::SeqCst), mem)
    };
    let (ok, total, _) = run(i64::MAX / 2);
    assert!(ok);
    for n in 0..total {
        let (ok, _, mem) = run(n);
        assert!(!ok, "cut {n} of {total}");
        let after = crate::check::check(Arc::new(MemSource::new(mem.snapshot())));
        let new: Vec<&str> = after
            .problems
            .iter()
            .filter(|p| p.kind == crate::check::Kind::Corrupt && !was.contains(&p.text.as_str()))
            .map(|p| p.text.as_str())
            .collect();
        assert!(new.is_empty(), "cut {n} of {total}: {new:?}");
    }
}

/// The same faults on a Windows-made volume, mended by our first write, and a cut at each
/// write of that, for `chkdsk` to judge: `<out>/repaired/*.vhd` must be clean as they are,
/// `<out>/cuts/*.vhd` after `chkdsk /f`. The untouched base must get no repair.
/// `Y5_N5E_BASE=<base.vhd> Y5_N5E_OUT=<dir> cargo test --release --lib repaired_copies --
/// --ignored --nocapture`.
#[test]
#[ignore = "needs a Windows-made VHD: set Y5_N5E_BASE and Y5_N5E_OUT"]
#[allow(clippy::print_stdout)]
fn repaired_copies_of_a_windows_base() {
    let (Ok(base), Ok(out)) = (std::env::var("Y5_N5E_BASE"), std::env::var("Y5_N5E_OUT")) else {
        return;
    };
    let base = std::path::PathBuf::from(base);
    let stem = base.file_stem().unwrap().to_string_lossy().into_owned();
    let whole = std::fs::read(&base).expect("the base reads");
    let (_, offset) = partition_of(&base);
    let at = offset as usize;
    let sectors = u64::from_le_bytes(whole[at + 0x28..at + 0x30].try_into().unwrap());
    let len = (sectors as usize + 1) * 512;
    let save = |dir: &str, name: &str, part: &[u8]| {
        let mut image = whole.clone();
        image[at..at + len].copy_from_slice(part);
        let dir = std::path::Path::new(&out).join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{stem}-{name}.vhd")), image).unwrap();
    };
    // A Windows volume with nothing wrong gets no repair.
    let healthy = Arc::new(MemTarget::new(whole[at..at + len].to_vec()));
    let journal = Arc::new(Kept::default());
    let fs = mount_writable(healthy.clone(), with(&journal)).expect("mounts");
    create(&fs, "new.bin").expect("writes");
    fs.close().unwrap();
    assert!(journal.saved.lock().unwrap().is_empty());
    assert!(journal.notes.lock().unwrap().is_empty());
    for case in ["lost", "under", "mft-under", "mft-lost", "all"] {
        let mem = Arc::new(MemTarget::new(whole[at..at + len].to_vec()));
        let fs = mount_writable(mem.clone(), opts()).expect("mounts");
        let p = pick(&fs);
        faults(&fs, &p, case);
        drop(fs);
        let faulty = mem.snapshot();
        let journal = Arc::new(Kept::default());
        let fs = mount_writable(mem.clone(), with(&journal)).expect(case);
        create(&fs, "new.bin").expect(case);
        fs.close().expect(case);
        assert_eq!(problems(mem.snapshot()), Vec::<String>::new(), "{case}");
        println!("{case}: {:?}", journal.notes.lock().unwrap());
        save("repaired", case, &mem.snapshot());
        if case != "all" {
            continue;
        }
        let run = |left: i64| {
            let mem = Arc::new(MemTarget::new(faulty.clone()));
            let cut = Arc::new(Cut {
                inner: mem.clone(),
                left: AtomicI64::new(left),
                writes: AtomicI64::new(0),
            });
            let journal = Arc::new(Kept::default());
            let fs = mount_writable(cut.clone(), with(&journal)).expect("mounts");
            let ok = create(&fs, "new.bin").is_ok();
            (ok, cut.writes.load(Ordering::SeqCst), mem)
        };
        let (ok, total, _) = run(i64::MAX / 2);
        assert!(ok);
        println!("{total} writes in the first write with its repair");
        for n in 0..total {
            let (_, _, mem) = run(n);
            save("cuts", &format!("cut{n:02}"), &mem.snapshot());
        }
    }
    // The same create on the healthy copy, with no repair, to compare what a cut leaves.
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(whole[at..at + len].to_vec()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(left),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), opts()).expect("mounts");
        let ok = create(&fs, "new.bin").is_ok();
        (ok, cut.writes.load(Ordering::SeqCst), mem)
    };
    let (ok, total, _) = run(i64::MAX / 2);
    assert!(ok);
    println!("{total} writes in the same create without a repair");
    for n in 0..total {
        let (_, _, mem) = run(n);
        save("plain-cuts", &format!("plain{n:02}"), &mem.snapshot());
    }
}

/// How long the mount takes with and without the repair's scan:
/// `Y5_N5E_BIG=<raw or VHD image> Y5_N5E_FILES=<n> cargo test --release --lib
/// time_the_repair_scan -- --ignored --nocapture`. With `Y5_N5E_FILES`, that many files are
/// first written into the image.
#[test]
#[ignore = "a measurement: set Y5_N5E_BIG"]
#[allow(clippy::print_stdout)]
fn time_the_repair_scan() {
    let Ok(path) = std::env::var("Y5_N5E_BIG") else {
        return;
    };
    let (part, _) = partition_of(std::path::Path::new(&path));
    if let Ok(files) = std::env::var("Y5_N5E_FILES") {
        let files: u32 = files.parse().expect("a number");
        let fs = mount_writable(part.clone(), WriteOptions::default()).expect("mounts");
        let root = fs.root();
        fs.batch(&mut |batch| {
            let mut dir = root;
            for i in 0..files {
                if i % 1000 == 0 {
                    dir = batch.create_dir(root, &format!("d{i:07}"), &NewTimes::default())?;
                }
                batch.create_file(
                    dir,
                    &format!("file number {i:07}.bin"),
                    &mut &OLD[..100],
                    100,
                    &NewTimes::default(),
                    &mut |_| ControlFlow::Continue(()),
                )?;
            }
            Ok(())
        })
        .expect("writes the files");
        fs.close().expect("closes");
    }
    let journal = Arc::new(Kept::default());
    for _ in 0..3 {
        let start = std::time::Instant::now();
        drop(mount_writable(part.clone(), WriteOptions::default()).expect("mounts"));
        let plain = start.elapsed();
        let start = std::time::Instant::now();
        drop(mount_writable(part.clone(), with(&journal)).expect("mounts"));
        println!(
            "mount {plain:?}, with the repair's scan {:?}",
            start.elapsed()
        );
    }
    println!("notes {:?}", journal.notes.lock().unwrap());
}

/// Volumes with wrong space maps for the writer's fuzz seeds.
pub(crate) fn fuzz_volumes() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("ntfs-write-repair-lost", "lost"),
        ("ntfs-write-repair-all", "all"),
    ]
    .into_iter()
    .map(|(name, case)| (name, faulted(case).0.snapshot()))
    .collect()
}

#[test]
fn clusters_bitlocker_owns_are_not_freed() {
    let (mem, p) = faulted("lost");
    let (lo, len) = p.free[2];
    let mut options = opts().with_repair(Arc::new(Kept::default()));
    let cs = u64::from(crate::mount_raw(mem.clone()).unwrap().geo.cluster_size);
    // Four clusters in the middle of the lost stretch.
    let bytes = |from: u64, to: u64| from * cs..to * cs;
    options.under_bitlocker = Some(vec![bytes(lo + 10, lo + 14)]);
    let fs = mount_writable(mem.clone(), options).expect("mounts");
    create(&fs, "new.bin").expect("creates");
    drop(fs);
    let after = crate::mount_raw(mem).unwrap();
    let marked = |from, to| after.check_reserved_in_use(&[bytes(from, to)]).is_ok();
    assert!(marked(lo + 10, lo + 14));
    assert!(!marked(lo, lo + 10));
    assert!(!marked(lo + 14, lo + len));
}
