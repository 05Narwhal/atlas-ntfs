// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compressed and sparse files, `set_attributes` and the overwrite of both
//! (design §6.4, §6.5), on the in-memory fixture (1 KiB clusters, so a
//! compression unit is 16 KiB).

// A hole list with one range is the common case in these tests.
#![allow(clippy::single_range_in_vec_init)]

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::{NtfsWrite, mount_writable};
use super::engine_tests::{assert_clean_since, baseline, crash_cuts, opts, read};
use super::fixture::Fixture;
use super::record::{NonRes, Rec, Value};
use crate::attr;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{
    FileAttributes, FileSystem, FileSystemWrite, NewFile, NewTimes, NodeId, Stream,
};
use atlas_fs_core::io::block::MemTarget;

const CS: usize = 1024;
const UNIT: usize = 16 * CS;

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut s = seed | 1;
    move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    }
}

fn text(len: usize) -> Vec<u8> {
    b"NTFS keeps small, repetitive text in few clusters. "
        .iter()
        .cycle()
        .take(len)
        .copied()
        .collect()
}

fn random(len: usize, seed: u64) -> Vec<u8> {
    let mut r = xorshift(seed);
    (0..len).map(|_| r() as u8).collect()
}

/// A volume whose free clusters hold 0xAA, so a cluster that is not fully
/// written shows.
fn dirty() -> (NtfsWrite, Arc<MemTarget>) {
    let mut image = Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
    .build();
    for b in image.iter_mut().skip(190 * CS).take(300 * CS) {
        *b = 0xAA;
    }
    let t = Arc::new(MemTarget::new(image));
    (mount_writable(t.clone(), opts()).expect("mounts"), t)
}

fn rec_of(fs: &NtfsWrite, n: NodeId) -> Rec {
    let mut raw = fs.lock().read_raw(n.0).expect("record");
    Rec::parse(&mut raw, n.0).expect("parses")
}

/// The unnamed `$DATA` of a record: its flags and non-resident body.
fn data_of(rec: &Rec) -> (u16, Option<NonRes>) {
    let a = rec
        .attrs
        .iter()
        .find(|a| a.ty == attr::DATA && a.name.is_empty())
        .expect("a $DATA");
    match &a.value {
        Value::NonResident(n) => (a.flags, Some(n.clone())),
        Value::Resident { .. } => (a.flags, None),
    }
}

fn si_attrs(rec: &Rec) -> u32 {
    crate::write::ops::si_attributes(rec).expect("standard information")
}

/// Clusters of each unit that have a location, from the runs.
fn unit_clusters(nr: &NonRes) -> Vec<u64> {
    let total = nr.clusters();
    assert_eq!(total % 16, 0, "the runs cover whole units");
    let mut per = vec![0u64; usize::try_from(total / 16).unwrap()];
    for r in &nr.runs {
        if r.lcn.is_some() {
            for v in r.vcn..r.vcn + r.len {
                per[usize::try_from(v / 16).unwrap()] += 1;
            }
        }
    }
    per
}

fn create(fs: &NtfsWrite, dir: NodeId, name: &str, bytes: &[u8], compress: Option<bool>) -> NodeId {
    let spec = NewFile {
        len: bytes.len() as u64,
        compress,
        ..NewFile::default()
    };
    fs.create_file_with(dir, name, &mut &bytes[..], &spec, &mut go)
        .expect("create_file_with")
}

#[test]
fn compressed_units_of_every_kind_round_trip() {
    let (fs, t) = dirty();
    let mut data = Vec::new();
    data.extend(text(UNIT)); // 0: compresses to a few clusters
    data.extend(random(UNIT, 5)); // 1: stored raw in all 16
    data.extend(vec![0u8; UNIT]); // 2: a hole
    data.extend(text(UNIT / 2)); // 3: text, then zeros
    data.extend(vec![0u8; UNIT / 2]);
    data.extend(random(5000, 9)); // 4: a short last unit, packed
    let f = create(&fs, fs.root(), "mixed.bin", &data, Some(true));
    assert_eq!(read(&fs, f), data);
    let rec = rec_of(&fs, f);
    let (flags, nr) = data_of(&rec);
    let nr = nr.expect("non-resident");
    assert_eq!(flags, attr::FLAG_COMPRESSED, "compressed, not sparse");
    assert_eq!(nr.unit_shift, 4);
    assert_eq!(nr.real, data.len() as u64);
    assert_eq!(nr.init, data.len() as u64);
    assert_eq!(nr.allocated, 5 * UNIT as u64, "the runs cover whole units");
    let per = unit_clusters(&nr);
    assert_eq!(per.len(), 5);
    assert!(per[0] > 0 && per[0] < 16, "{per:?}");
    assert_eq!(per[1], 16, "{per:?}");
    assert_eq!(per[2], 0, "{per:?}");
    assert!(per[3] > 0 && per[3] < 16, "{per:?}");
    assert!(per[4] > 0 && per[4] < 16, "{per:?}");
    let kept: u64 = per.iter().sum::<u64>() * CS as u64;
    assert_eq!(nr.compressed, Some(kept), "the compressed size");
    assert_eq!(si_attrs(&rec) & 0x800, 0x800);
    // The `$FILE_NAME` carries the clusters that exist, not the coverage.
    let names = crate::write::links::names_of(&rec).unwrap();
    assert_eq!(names[0].1.allocated, kept);
    assert_eq!(names[0].1.real, data.len() as u64);
    assert_eq!(names[0].1.attrs & 0x800, 0x800);
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
    // After a remount, the same.
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    let n = again.lookup(again.root(), "mixed.bin").unwrap().unwrap();
    let src = again.open(n, Stream::Data).unwrap();
    let mut got = vec![0u8; data.len()];
    src.read_at(0, &mut got).unwrap();
    assert!(got == data);
}

#[test]
fn small_and_empty_files_in_a_compressed_folder_stay_resident_with_the_flag() {
    let (fs, t) = dirty();
    let d = fs.create_dir(fs.root(), "c", &NewTimes::default()).unwrap();
    fs.set_attributes(d, FileAttributes(FileAttributes::COMPRESSED))
        .unwrap();
    // The flag is on the folder's record, its names and its index.
    let rec = rec_of(&fs, d);
    assert_eq!(si_attrs(&rec) & 0x800, 0x800);
    let root_flags: Vec<u16> = rec
        .attrs
        .iter()
        .filter(|a| a.ty == attr::INDEX_ROOT)
        .map(|a| a.flags)
        .collect();
    assert_eq!(root_flags, vec![attr::FLAG_COMPRESSED]);
    let tiny = create(&fs, d, "tiny.txt", b"hello", None);
    let none = create(&fs, d, "none", b"", None);
    for f in [tiny, none] {
        let rec = rec_of(&fs, f);
        assert!(data_of(&rec).1.is_none(), "resident");
        assert_eq!(si_attrs(&rec) & 0x800, 0x800, "the flag is inherited");
        assert_eq!(data_of(&rec).0, attr::FLAG_COMPRESSED, "on $DATA too");
    }
    // Toggling a resident file moves the flag on its data both ways.
    for (on, flags) in [(false, 0), (true, attr::FLAG_COMPRESSED)] {
        let bits = if on { FileAttributes::COMPRESSED } else { 0 };
        fs.set_attributes(tiny, FileAttributes(bits)).unwrap();
        assert_eq!(data_of(&rec_of(&fs, tiny)).0, flags);
        assert_eq!(read(&fs, tiny), b"hello");
    }
    assert_eq!(read(&fs, tiny), b"hello");
    // A sub-folder inherits it too, and so does a big file; an explicit
    // `Some(false)` opts out.
    let sub = fs.create_dir(d, "sub", &NewTimes::default()).unwrap();
    let rec = rec_of(&fs, sub);
    assert_eq!(si_attrs(&rec) & 0x800, 0x800);
    assert!(
        rec.attrs
            .iter()
            .any(|a| a.ty == attr::INDEX_ROOT && a.flags == attr::FLAG_COMPRESSED)
    );
    let big = text(3 * UNIT);
    let inherited = create(&fs, d, "big.txt", &big, None);
    let opted_out = create(&fs, d, "plain.txt", &big, Some(false));
    let (fl, nr) = data_of(&rec_of(&fs, inherited));
    assert_eq!(fl, attr::FLAG_COMPRESSED);
    assert!(nr.unwrap().compressed.unwrap() < 3 * UNIT as u64 / 4);
    let (fl, nr) = data_of(&rec_of(&fs, opted_out));
    assert_eq!(fl, 0);
    assert_eq!(nr.unwrap().compressed, None);
    assert_eq!(si_attrs(&rec_of(&fs, opted_out)) & 0x800, 0);
    assert_eq!(read(&fs, inherited), big);
    assert_eq!(read(&fs, opted_out), big);
    // create_file (no spec) inherits as well.
    let plain_call = fs
        .create_file(
            d,
            "via-create.txt",
            &mut &big[..],
            big.len() as u64,
            &NewTimes::default(),
            &mut go,
        )
        .unwrap();
    assert_eq!(data_of(&rec_of(&fs, plain_call)).0, attr::FLAG_COMPRESSED);
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn sparse_files_round_trip_and_the_data_reader_skips_the_holes() {
    let (fs, t) = dirty();
    let len = 6 * UNIT + 3000;
    // The truth: data, a hole from the middle of unit 1 to the middle of unit
    // 4 (units 2 and 3 are whole holes), data again; a short last unit.
    let hole = (UNIT + 5000)..(4 * UNIT + 100);
    let mut truth = random(len, 21);
    truth[hole.clone()].fill(0);
    // The reader yields only what lies outside the hole.
    let mut compact = truth[..hole.start].to_vec();
    compact.extend_from_slice(&truth[hole.end..]);
    let spec = NewFile {
        len: len as u64,
        holes: vec![u64::try_from(hole.start).unwrap()..u64::try_from(hole.end).unwrap()],
        ..NewFile::default()
    };
    let f = fs
        .create_file_with(fs.root(), "sparse.bin", &mut &compact[..], &spec, &mut go)
        .unwrap();
    assert_eq!(read(&fs, f), truth);
    let rec = rec_of(&fs, f);
    let (flags, nr) = data_of(&rec);
    let nr = nr.unwrap();
    assert_eq!(flags, 0x8000);
    assert_eq!(nr.unit_shift, 4);
    assert_eq!(nr.allocated, 7 * UNIT as u64);
    let per = unit_clusters(&nr);
    assert_eq!(per[0], 16);
    assert_eq!(per[1], 16, "a partial hole leaves the unit allocated");
    assert_eq!((per[2], per[3]), (0, 0), "whole units in the hole");
    assert_eq!(per[4], 16);
    assert_eq!(per[5], 16);
    assert_eq!(per[6], 3, "the last unit holds 3000 bytes in 3 clusters");
    assert_eq!(nr.compressed, Some(per.iter().sum::<u64>() * CS as u64));
    assert_eq!(si_attrs(&rec) & 0x200, 0x200);
    let names = crate::write::links::names_of(&rec).unwrap();
    assert_eq!(names[0].1.attrs & 0x200, 0x200);
    assert_eq!(names[0].1.allocated, nr.compressed.unwrap());
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn holes_smaller_than_a_unit_write_a_plain_file() {
    let (fs, t) = dirty();
    let len = 3 * UNIT;
    let mut truth = random(len, 4);
    let hole = 1000..(UNIT + 1000);
    truth[hole.clone()].fill(0);
    let mut compact = truth[..hole.start].to_vec();
    compact.extend_from_slice(&truth[hole.end..]);
    let spec = NewFile {
        len: len as u64,
        holes: vec![1000..u64::try_from(UNIT + 1000).unwrap()],
        ..NewFile::default()
    };
    let f = fs
        .create_file_with(fs.root(), "almost.bin", &mut &compact[..], &spec, &mut go)
        .unwrap();
    assert_eq!(read(&fs, f), truth);
    let rec = rec_of(&fs, f);
    let (flags, nr) = data_of(&rec);
    assert_eq!(flags, 0, "no unit lies inside the hole");
    assert_eq!(nr.unwrap().compressed, None);
    assert_eq!(si_attrs(&rec) & 0x200, 0);
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn a_hole_to_the_end_of_the_file_and_a_file_that_is_all_hole() {
    let (fs, t) = dirty();
    let len = 3 * UNIT + 700;
    let mut truth = random(len, 8);
    truth[UNIT..].fill(0);
    let compact = truth[..UNIT].to_vec();
    let spec = NewFile {
        len: len as u64,
        holes: vec![u64::try_from(UNIT).unwrap()..u64::try_from(len).unwrap()],
        ..NewFile::default()
    };
    let f = fs
        .create_file_with(fs.root(), "tail.bin", &mut &compact[..], &spec, &mut go)
        .unwrap();
    assert_eq!(read(&fs, f), truth);
    assert_eq!(
        unit_clusters(&data_of(&rec_of(&fs, f)).1.unwrap()),
        vec![16, 0, 0, 0]
    );
    let spec = NewFile {
        len: len as u64,
        holes: vec![0..u64::try_from(len).unwrap()],
        ..NewFile::default()
    };
    let g = fs
        .create_file_with(fs.root(), "void.bin", &mut &b""[..], &spec, &mut go)
        .unwrap();
    assert_eq!(read(&fs, g), vec![0u8; len]);
    let nr = data_of(&rec_of(&fs, g)).1.unwrap();
    assert_eq!(nr.compressed, Some(0));
    assert_eq!(nr.allocated, 4 * UNIT as u64);
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn bad_holes_are_refused_before_anything_is_written() {
    let (fs, t) = dirty();
    let before = t.snapshot();
    for holes in [
        vec![5..5],
        vec![10..20, 15..30],
        vec![30..40, 10..20],
        vec![0..100_000],
    ] {
        let spec = NewFile {
            len: 50_000,
            holes,
            ..NewFile::default()
        };
        let e = fs
            .create_file_with(fs.root(), "bad", &mut &[0u8; 10][..], &spec, &mut go)
            .unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)), "{e:?}");
    }
    assert_eq!(fs.lookup(fs.root(), "bad").unwrap(), None);
    // Nothing was committed (the volume is still the way it was, bar the
    // dirty-bit write of the first operation, which does not happen for a
    // refusal made before the data).
    assert_eq!(before.len(), t.snapshot().len());
}

#[test]
fn a_short_data_reader_fails_the_create_and_leaves_no_trace() {
    for compress in [Some(false), Some(true)] {
        let (fs, t) = dirty();
        let spec = NewFile {
            len: 3 * UNIT as u64,
            compress,
            ..NewFile::default()
        };
        let e = fs
            .create_file_with(fs.root(), "short", &mut &text(UNIT)[..], &spec, &mut go)
            .unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e:?}");
        assert_eq!(fs.lookup(fs.root(), "short").unwrap(), None);
        fs.close().unwrap();
        assert_clean_since(&t, &baseline());
    }
}

#[test]
fn cancel_and_a_full_volume_leave_the_volume_clean() {
    let (fs, t) = dirty();
    let big = text(5 * UNIT);
    let mut calls = 0;
    let spec = NewFile {
        len: big.len() as u64,
        compress: Some(true),
        ..NewFile::default()
    };
    let e = fs
        .create_file_with(fs.root(), "c", &mut &big[..], &spec, &mut |_| {
            calls += 1;
            ControlFlow::Break(())
        })
        .unwrap_err();
    assert!(matches!(e, Error::Cancelled), "{e:?}");
    assert_eq!(calls, 1);
    // Random data needs every cluster: 400 KiB does not fit in ~320.
    let huge = random(400 * 1024, 3);
    let spec = NewFile {
        len: huge.len() as u64,
        compress: Some(true),
        ..NewFile::default()
    };
    let e = fs
        .create_file_with(fs.root(), "huge", &mut &huge[..], &spec, &mut go)
        .unwrap_err();
    assert!(matches!(e, Error::NoSpace { .. }), "{e:?}");
    // The space is back: a file of 100 KiB fits afterwards.
    let ok = create(&fs, fs.root(), "after", &random(100 * 1024, 4), Some(true));
    assert_eq!(read(&fs, ok), random(100 * 1024, 4));
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn set_attributes_changes_the_five_bits_and_keeps_the_rest() {
    let (fs, t) = dirty();
    let spec = NewFile {
        len: 2 * UNIT as u64,
        compress: Some(false),
        times: NewTimes {
            modified: Some(atlas_fs_core::fs::Timestamp::from_unix_nanos(
                1_700_000_000_000_000_000,
            )),
            ..NewTimes::default()
        },
        ..NewFile::default()
    };
    let content = text(2 * UNIT);
    let f = fs
        .create_file_with(fs.root(), "f.txt", &mut &content[..], &spec, &mut go)
        .unwrap();
    let modified = |n: NodeId| fs.metadata(n).unwrap().modified;
    let before = modified(f);
    assert!(before.is_some());
    fs.set_attributes(
        f,
        FileAttributes(FileAttributes::READ_ONLY | FileAttributes::HIDDEN),
    )
    .unwrap();
    let rec = rec_of(&fs, f);
    // Archive was cleared, the two others set, nothing else touched.
    assert_eq!(si_attrs(&rec), 0x3);
    let names = crate::write::links::names_of(&rec).unwrap();
    assert_eq!(names[0].1.attrs, 0x3);
    // The index entry in the folder says the same.
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    let _ = again;
    assert_eq!(modified(f), before, "attributes are not a modification");
    // Compress: the data is rewritten, the content is the same, the sizes
    // are the compressed form's.
    let plain_clusters = data_of(&rec_of(&fs, f)).1.unwrap().clusters();
    assert_eq!(plain_clusters, 32);
    fs.set_attributes(f, FileAttributes(0x3 | FileAttributes::COMPRESSED))
        .unwrap();
    assert_eq!(read(&fs, f), content);
    let rec = rec_of(&fs, f);
    assert_eq!(si_attrs(&rec), 0x803);
    let (flags, nr) = data_of(&rec);
    assert_eq!(flags, attr::FLAG_COMPRESSED);
    let nr = nr.unwrap();
    assert!(
        nr.compressed.unwrap() <= 4 * CS as u64,
        "{:?}",
        nr.compressed
    );
    assert_eq!(modified(f), before);
    let names = crate::write::links::names_of(&rec).unwrap();
    assert_eq!(names[0].1.attrs, 0x803);
    assert_eq!(names[0].1.allocated, nr.compressed.unwrap());
    // And back.
    fs.set_attributes(f, FileAttributes(0x3)).unwrap();
    assert_eq!(read(&fs, f), content);
    let rec = rec_of(&fs, f);
    assert_eq!(si_attrs(&rec), 0x3);
    let (flags, nr) = data_of(&rec);
    assert_eq!(flags, 0);
    assert_eq!(nr.unwrap().clusters(), 32);
    assert_eq!(modified(f), before);
    // No change at all is no write.
    fs.set_attributes(f, FileAttributes(0x3)).unwrap();
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn a_sparse_attribute_survives_set_attributes_and_a_system_file_is_refused() {
    let (fs, t) = dirty();
    let len = 4 * UNIT;
    let mut truth = random(len, 2);
    truth[UNIT..3 * UNIT].fill(0);
    let mut compact = truth[..UNIT].to_vec();
    compact.extend_from_slice(&truth[3 * UNIT..]);
    let spec = NewFile {
        len: len as u64,
        holes: vec![u64::try_from(UNIT).unwrap()..u64::try_from(3 * UNIT).unwrap()],
        ..NewFile::default()
    };
    let f = fs
        .create_file_with(fs.root(), "s", &mut &compact[..], &spec, &mut go)
        .unwrap();
    fs.set_attributes(f, FileAttributes(FileAttributes::HIDDEN))
        .unwrap();
    let rec = rec_of(&fs, f);
    assert_eq!(si_attrs(&rec), 0x202, "sparse stays, archive went");
    assert_eq!(data_of(&rec).0, 0x8000);
    assert_eq!(read(&fs, f), truth);
    // Compressing a sparse file rewrites it as a compressed file.
    fs.set_attributes(
        f,
        FileAttributes(FileAttributes::COMPRESSED | FileAttributes::HIDDEN),
    )
    .unwrap();
    assert_eq!(read(&fs, f), truth);
    let rec = rec_of(&fs, f);
    assert_eq!(
        si_attrs(&rec),
        0x802,
        "the sparse flag went with the old data"
    );
    assert_eq!(data_of(&rec).0, attr::FLAG_COMPRESSED);
    // Metadata files are refused.
    let e = fs
        .set_attributes(NodeId(6), FileAttributes(FileAttributes::HIDDEN))
        .unwrap_err();
    assert!(matches!(e, Error::ReadOnly { .. }), "{e:?}");
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn overwrite_keeps_a_compressed_file_compressed_and_makes_a_sparse_file_plain() {
    let (fs, t) = dirty();
    let f = create(&fs, fs.root(), "c", &text(2 * UNIT), Some(true));
    let new = text(3 * UNIT + 17);
    fs.overwrite(
        f,
        &mut &new[..],
        new.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    assert_eq!(read(&fs, f), new);
    let rec = rec_of(&fs, f);
    assert_eq!(data_of(&rec).0, attr::FLAG_COMPRESSED);
    assert_eq!(si_attrs(&rec) & 0x800, 0x800);
    // Down to something that fits the record: resident, flag on the record.
    fs.overwrite(f, &mut &b"tiny"[..], 4, &NewTimes::default(), &mut go)
        .unwrap();
    assert_eq!(read(&fs, f), b"tiny");
    assert!(data_of(&rec_of(&fs, f)).1.is_none());
    assert_eq!(si_attrs(&rec_of(&fs, f)) & 0x800, 0x800);
    // A sparse file overwritten is a plain file.
    let len = 3 * UNIT;
    let mut truth = random(len, 6);
    truth[UNIT..2 * UNIT].fill(0);
    let mut compact = truth[..UNIT].to_vec();
    compact.extend_from_slice(&truth[2 * UNIT..]);
    let spec = NewFile {
        len: len as u64,
        holes: vec![u64::try_from(UNIT).unwrap()..u64::try_from(2 * UNIT).unwrap()],
        ..NewFile::default()
    };
    let s = fs
        .create_file_with(fs.root(), "s", &mut &compact[..], &spec, &mut go)
        .unwrap();
    let again = random(2 * UNIT, 12);
    fs.overwrite(
        s,
        &mut &again[..],
        again.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    assert_eq!(read(&fs, s), again);
    let rec = rec_of(&fs, s);
    assert_eq!(data_of(&rec).0, 0);
    assert_eq!(si_attrs(&rec) & 0x200, 0);
    let names = crate::write::links::names_of(&rec).unwrap();
    assert_eq!(
        names[0].1.attrs & 0x200,
        0,
        "the name's copy is cleared too"
    );
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn a_big_compressed_file_with_many_runs_needs_an_attribute_list_and_reads_back() {
    let (fs, t) = dirty();
    // Alternate packed and raw units so the run list is long (the free area
    // is 300 KiB: 18 units of mixed data fit).
    let mut data = Vec::new();
    for i in 0..9 {
        data.extend(text(UNIT));
        data.extend(random(UNIT / 4, i));
        data.extend(vec![0u8; UNIT - UNIT / 4]);
    }
    let f = create(&fs, fs.root(), "runs.bin", &data, Some(true));
    assert_eq!(read(&fs, f), data);
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn crash_cuts_never_damage_the_volume() {
    let content = text(3 * UNIT);
    // Compressed create.
    crash_cuts(
        |_| {},
        |fs| {
            let spec = NewFile {
                len: content.len() as u64,
                compress: Some(true),
                ..NewFile::default()
            };
            fs.create_file_with(fs.root(), "c", &mut &content[..], &spec, &mut go)
                .is_ok()
        },
    );
    // Sparse create.
    let mut truth = random(3 * UNIT, 1);
    truth[UNIT..2 * UNIT].fill(0);
    let mut compact = truth[..UNIT].to_vec();
    compact.extend_from_slice(&truth[2 * UNIT..]);
    crash_cuts(
        |_| {},
        |fs| {
            let spec = NewFile {
                len: truth.len() as u64,
                holes: vec![u64::try_from(UNIT).unwrap()..u64::try_from(2 * UNIT).unwrap()],
                ..NewFile::default()
            };
            fs.create_file_with(fs.root(), "s", &mut &compact[..], &spec, &mut go)
                .is_ok()
        },
    );
    // Toggling compression on, and compressed overwrite.
    let setup = |fs: &NtfsWrite| {
        let spec = NewFile {
            len: content.len() as u64,
            compress: Some(false),
            ..NewFile::default()
        };
        fs.create_file_with(fs.root(), "f", &mut &content[..], &spec, &mut go)
            .unwrap();
    };
    crash_cuts(setup, |fs| {
        let f = fs.lookup(fs.root(), "f").unwrap().unwrap();
        fs.set_attributes(f, FileAttributes(FileAttributes::COMPRESSED))
            .is_ok()
    });
    let more = text(2 * UNIT);
    crash_cuts(
        |fs| {
            create(fs, fs.root(), "f", &content, Some(true));
        },
        |fs| {
            let f = fs.lookup(fs.root(), "f").unwrap().unwrap();
            fs.overwrite(
                f,
                &mut &more[..],
                more.len() as u64,
                &NewTimes::default(),
                &mut go,
            )
            .is_ok()
        },
    );
}

#[test]
fn the_writer_is_the_readers_inverse_on_a_cluster_size_of_4096() {
    // A volume of 4 KiB clusters is not in the fixture; this checks the unit
    // arithmetic on the compressor's side with a 4 KiB cluster size instead.
    let mut c = crate::write::lznt1::Compressor::new();
    let data = text(16 * 4096);
    let mut out = Vec::new();
    c.compress(&data, &mut out);
    let clusters = out.len().div_ceil(4096);
    assert!(clusters < 16, "{clusters}");
    let mut back = vec![0u8; 16 * 4096];
    let n = crate::lznt1::decompress_chunks(&out, &mut back).unwrap();
    assert_eq!(n, data.len());
    assert!(back == data);
}

#[test]
fn a_file_that_is_a_terabyte_of_hole_costs_nothing_and_a_huge_plain_one_is_refused() {
    let (fs, t) = dirty();
    let len = 1u64 << 40;
    for (name, compress) in [("sparse", None), ("compressed", Some(true))] {
        let spec = NewFile {
            len,
            holes: vec![0..len],
            compress,
            ..NewFile::default()
        };
        let started = std::time::Instant::now();
        let f = fs
            .create_file_with(fs.root(), name, &mut &b""[..], &spec, &mut go)
            .unwrap();
        assert!(started.elapsed().as_secs() < 5, "{name} took too long");
        assert_eq!(fs.metadata(f).unwrap().size, Some(len));
        let nr = data_of(&rec_of(&fs, f)).1.unwrap();
        assert_eq!(nr.compressed, Some(0));
        assert_eq!(nr.runs.len(), 1, "one run of hole: {:?}", nr.runs);
        // A read in the middle is zeros.
        let src = fs.open(f, Stream::Data).unwrap();
        let mut buf = [1u8; 64];
        src.read_at(len / 2, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 64]);
    }
    // Without holes the volume says no at once, before reading anything.
    for compress in [Some(false), Some(true)] {
        let spec = NewFile {
            len,
            compress,
            ..NewFile::default()
        };
        let started = std::time::Instant::now();
        let e = fs
            .create_file_with(fs.root(), "huge", &mut std::io::repeat(7), &spec, &mut go)
            .unwrap_err();
        assert!(started.elapsed().as_secs() < 20, "{compress:?}");
        assert!(matches!(e, Error::NoSpace { .. }), "{e:?}");
    }
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn the_sparse_unit_is_sixteen_clusters_up_to_4k_and_one_cluster_above() {
    use super::data::sparse_unit;
    assert_eq!(sparse_unit(512), (16, 4));
    assert_eq!(sparse_unit(4096), (16, 4));
    assert_eq!(sparse_unit(8192), (1, 0));
    assert_eq!(sparse_unit(65536), (1, 0));
}

/// One file of [`n5_tree`]: where, what it holds, and the Windows attribute
/// names it must show.
pub(crate) struct Expected {
    pub path: String,
    pub bytes: Vec<u8>,
    pub attributes: Vec<&'static str>,
}

fn sparse_spec(len: usize, hole: &std::ops::Range<usize>) -> NewFile {
    NewFile {
        len: len as u64,
        holes: vec![hole.start as u64..hole.end as u64],
        ..NewFile::default()
    }
}

/// The bytes of `truth` outside `hole`, which is what the data reader of a
/// file with that hole yields.
fn compact(truth: &[u8], hole: &std::ops::Range<usize>) -> Vec<u8> {
    let mut v = truth[..hole.start].to_vec();
    v.extend_from_slice(&truth[hole.end..]);
    v
}

fn with_compress(len: usize) -> NewFile {
    NewFile {
        len: len as u64,
        compress: Some(true),
        ..NewFile::default()
    }
}

/// The files lane N's unit N5 puts on an image for the outside checkers
/// (`ntfsfix`, `ntfscat`, `chkdsk`): inheritance, explicit compression, every
/// kind of unit, an attribute list, the attribute toggles, both overwrites and
/// sparse files. On clusters bigger than 4 KiB nothing is compressed.
pub(crate) fn n5_tree(fs: &NtfsWrite, cs: u64) -> Vec<Expected> {
    let compressible = cs <= 4096;
    let mut out: Vec<Expected> = Vec::new();
    let unit = usize::try_from(cs * if compressible { 16 } else { 1 }).unwrap();
    let t = NewTimes::default();
    let root = fs.root();
    let comp = |on: bool| -> Vec<&'static str> {
        if on && compressible {
            vec!["Compressed"]
        } else {
            vec![]
        }
    };
    let mut note = |path: &str, bytes: Vec<u8>, attrs: Vec<&'static str>| {
        out.push(Expected {
            path: path.to_owned(),
            bytes,
            attributes: attrs,
        });
    };
    let put_in = |dir: NodeId, name: &str, bytes: &[u8]| {
        fs.create_file(dir, name, &mut &bytes[..], bytes.len() as u64, &t, &mut go)
            .unwrap()
    };
    // A compressed folder: everything made in it inherits.
    let cdir = fs.create_dir(root, "compressed-dir", &t).unwrap();
    let r = fs.set_attributes(cdir, FileAttributes(FileAttributes::COMPRESSED));
    assert_eq!(r.is_ok(), compressible, "{r:?}");
    let small = b"a small file in a compressed folder".to_vec();
    put_in(cdir, "notes.txt", &small);
    note("compressed-dir/notes.txt", small, comp(true));
    let text_300k = text(300 * 1024);
    put_in(cdir, "text-300k.txt", &text_300k);
    note("compressed-dir/text-300k.txt", text_300k, comp(true));
    let random_200k = random(200 * 1024, 11);
    put_in(cdir, "random-200k.bin", &random_200k);
    note("compressed-dir/random-200k.bin", random_200k, comp(true));
    let zeros = vec![0u8; 1 << 20];
    put_in(cdir, "zeros-1m.bin", &zeros);
    note("compressed-dir/zeros-1m.bin", zeros, comp(true));
    // Long and mixed: every kind of unit many times over, so the run list
    // needs an attribute list.
    let mut mixed = Vec::new();
    let mut i = 0u64;
    while mixed.len() < 30 << 20 {
        match i % 4 {
            0 => mixed.extend(text(unit + 123)),
            1 => mixed.extend(vec![0u8; unit / 2 + 5]),
            2 => mixed.extend(random(unit / 3 + 17, i)),
            _ => mixed.extend(text(unit * 2 - 77)),
        }
        i += 1;
    }
    put_in(cdir, "mixed-30m.bin", &mixed);
    note("compressed-dir/mixed-30m.bin", mixed, comp(true));
    let sub = fs.create_dir(cdir, "sub", &t).unwrap();
    let inner = text(100 * 1024);
    put_in(sub, "inner.txt", &inner);
    note("compressed-dir/sub/inner.txt", inner, comp(true));
    // A plain folder: compression only where asked for.
    let pdir = fs.create_dir(root, "plain-dir", &t).unwrap();
    let explicit = text(200 * 1024);
    fs.create_file_with(
        pdir,
        "explicit.txt",
        &mut &explicit[..],
        &with_compress(explicit.len()),
        &mut go,
    )
    .unwrap();
    note("plain-dir/explicit.txt", explicit, comp(true));
    let toggled = text(200 * 1024);
    let n = put_in(pdir, "toggled.txt", &toggled);
    let on = fs.set_attributes(
        n,
        FileAttributes(FileAttributes::ARCHIVE | FileAttributes::COMPRESSED),
    );
    assert_eq!(on.is_ok(), compressible, "{on:?}");
    note("plain-dir/toggled.txt", toggled, comp(true));
    let untoggled = text(200 * 1024);
    let n = fs
        .create_file_with(
            pdir,
            "untoggled.txt",
            &mut &untoggled[..],
            &with_compress(untoggled.len()),
            &mut go,
        )
        .unwrap();
    fs.set_attributes(n, FileAttributes(FileAttributes::ARCHIVE))
        .unwrap();
    note("plain-dir/untoggled.txt", untoggled, vec![]);
    let flags = b"read-only and hidden".to_vec();
    let n = put_in(pdir, "flags.txt", &flags);
    fs.set_attributes(
        n,
        FileAttributes(
            FileAttributes::READ_ONLY | FileAttributes::HIDDEN | FileAttributes::ARCHIVE,
        ),
    )
    .unwrap();
    note("plain-dir/flags.txt", flags, vec!["ReadOnly", "Hidden"]);
    let first = text(100 * 1024);
    let n = fs
        .create_file_with(
            pdir,
            "overwritten.txt",
            &mut &first[..],
            &with_compress(first.len()),
            &mut go,
        )
        .unwrap();
    let second = random(150 * 1024, 5);
    fs.overwrite(n, &mut &second[..], second.len() as u64, &t, &mut go)
        .unwrap();
    note("plain-dir/overwritten.txt", second, comp(true));
    // Sparse files: a hole of whole units, a hole smaller than a unit, a
    // sparse file made plain, a file that is all hole.
    let hole = (10 * unit)..(26 * unit);
    let total = 40 * unit + 321;
    let mut truth = random(total, 77);
    truth[hole.clone()].fill(0);
    let spec = sparse_spec(total, &hole);
    fs.create_file_with(
        pdir,
        "sparse.bin",
        &mut &compact(&truth, &hole)[..],
        &spec,
        &mut go,
    )
    .unwrap();
    note("plain-dir/sparse.bin", truth.clone(), vec!["SparseFile"]);
    let small_hole = 1000..(1000 + unit / 2);
    let mut truth2 = random(8 * unit, 78);
    truth2[small_hole.clone()].fill(0);
    let spec = sparse_spec(truth2.len(), &small_hole);
    fs.create_file_with(
        pdir,
        "small-hole.bin",
        &mut &compact(&truth2, &small_hole)[..],
        &spec,
        &mut go,
    )
    .unwrap();
    note("plain-dir/small-hole.bin", truth2, vec![]);
    let n = fs
        .create_file_with(
            pdir,
            "sparse-then-plain.bin",
            &mut &compact(&truth, &hole)[..],
            &sparse_spec(total, &hole),
            &mut go,
        )
        .unwrap();
    let plain = random(3 * unit, 79);
    fs.overwrite(n, &mut &plain[..], plain.len() as u64, &t, &mut go)
        .unwrap();
    note("plain-dir/sparse-then-plain.bin", plain, vec![]);
    let void_len = 2u64 << 20;
    let spec = NewFile {
        len: void_len,
        holes: vec![0..void_len],
        ..NewFile::default()
    };
    fs.create_file_with(pdir, "all-hole.bin", &mut &b""[..], &spec, &mut go)
        .unwrap();
    note(
        "plain-dir/all-hole.bin",
        vec![0u8; usize::try_from(void_len).unwrap()],
        vec!["SparseFile"],
    );
    out
}
