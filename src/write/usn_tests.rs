// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The change journal and the quota flag (design §6.7, §6.9) over the
//! in-memory fixture with a small journal: records, cumulative reasons, page
//! padding, growth, trimming, crash cuts, hostile `$Max` and `$J`.

use std::sync::Arc;

use super::engine::{NtfsWrite, mount_writable};
use super::engine_tests::{assert_clean_since, baseline, crash_cuts_on, opts, put};
use super::fixture::Fixture;
use super::n4_tests::cuts;
use super::usn::{Event, reason};
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId};
use atlas_fs_core::io::block::MemTarget;

const J_REC: u64 = 26;
const Q_REC: u64 = 27;

fn jfix(max: u64, delta: u64) -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        journal: Some((max, delta)),
        ..Fixture::default()
    }
}

fn jwritable(max: u64, delta: u64) -> (NtfsWrite, Arc<MemTarget>) {
    let t = Arc::new(MemTarget::new(jfix(max, delta).build()));
    (mount_writable(t.clone(), opts()).expect("mounts"), t)
}

/// One parsed record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rc {
    usn: u64,
    reason: u32,
    name: String,
    frn: u64,
    parent: u64,
    attrs: u32,
}

fn le(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(&b[at..at + n]);
    u64::from_le_bytes(v)
}

/// `(records, end, lowest, hole bytes, allocated)` of the journal on `t`.
fn journal(fs: &NtfsWrite, t: &MemTarget) -> (Vec<Rc>, u64, u64, u64, u64) {
    let l = fs.lock().load_file(J_REC).expect("record 26");
    let nr = l
        .rec
        .attrs
        .iter()
        .find_map(|a| match (&a.value, a.name.len()) {
            (super::record::Value::NonResident(n), 2) => Some(n.clone()),
            _ => None,
        })
        .expect("$J");
    let max = l
        .rec
        .attrs
        .iter()
        .find_map(|a| match (&a.value, a.name.len()) {
            (super::record::Value::Resident { data, .. }, 4) => Some(data.clone()),
            _ => None,
        })
        .expect("$Max");
    let lowest = le(&max, 24, 8);
    let cut: u64 = nr
        .runs
        .iter()
        .take_while(|r| r.lcn.is_none())
        .map(|r| r.len)
        .sum::<u64>()
        * 1024;
    let mut out = Vec::new();
    let mut page_at = cut / 4096 * 4096;
    while page_at < nr.real {
        let take = (nr.real - page_at).min(4096) as usize;
        let mut buf = vec![0u8; take];
        super::stream::read(t, &nr.runs, 1024, page_at, &mut buf).expect("reads");
        let mut at = 0;
        while at < take {
            let len = le(&buf, at, 4) as usize;
            if len == 0 {
                break;
            }
            let nl = le(&buf, at + 56, 2) as usize;
            let units: Vec<u16> = buf[at + 60..at + 60 + nl]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            out.push(Rc {
                usn: le(&buf, at + 24, 8),
                reason: le(&buf, at + 40, 4) as u32,
                name: String::from_utf16_lossy(&units),
                frn: le(&buf, at + 8, 8),
                parent: le(&buf, at + 16, 8),
                attrs: le(&buf, at + 52, 4) as u32,
            });
            assert_eq!(
                le(&buf, at + 24, 8),
                page_at + at as u64,
                "USN is the offset"
            );
            at += len;
        }
        page_at += 4096;
    }
    (out, nr.real, lowest, cut, nr.allocated)
}

fn si_usn(fs: &NtfsWrite, n: NodeId) -> u64 {
    let l = fs.lock().load_file(n.0).expect("file");
    match &l
        .rec
        .find(crate::attr::STANDARD_INFORMATION, &[])
        .expect("si")
        .value
    {
        super::record::Value::Resident { data, .. } => le(data, 0x40, 8),
        _ => panic!("si"),
    }
}

fn clean(t: &MemTarget) {
    clean_for(t, jfix(65_536, 16_384));
}

fn clean_for(t: &MemTarget, fx: Fixture) {
    let mut b: Vec<String> = crate::check::check(Arc::new(MemTarget::new(fx.build())))
        .problems
        .into_iter()
        .map(|p| p.text)
        .collect();
    b.extend(baseline());
    b.push("the volume is marked dirty".into());
    assert_clean_since(t, &b);
}

#[test]
fn links_streams_and_reparse_points_log_their_reasons() {
    let (fs, t) = jwritable(65536, 16384);
    let root = fs.root();
    let d = fs.create_dir(root, "d", &NewTimes::default()).unwrap();
    let f = put(&fs, root, "f", b"");
    let go = &mut |_| std::ops::ControlFlow::Continue(());
    let from = journal(&fs, &t).0.len();
    let since = |from: usize| -> Vec<(u32, String, u64)> {
        journal(&fs, &t).0[from..]
            .iter()
            .map(|r| (r.reason, r.name.clone(), r.parent & 0xFFFF_FFFF))
            .collect()
    };
    let row = |reason: u32, name: &str, parent: u64| (reason, name.to_owned(), parent);
    // A hard link: the new name in its folder (measured).
    fs.link(f, d, "g").unwrap();
    assert_eq!(
        since(from),
        [row(0x1_0000, "g", d.0), row(0x8001_0000, "g", d.0)]
    );
    // A new stream: added, closed, written, closed (measured).
    let from = journal(&fs, &t).0.len();
    fs.write_xattr(f, "s", &mut &b"abc"[..], 3, go).unwrap();
    assert_eq!(
        since(from),
        [
            row(0x20_0000, "f", 5),
            row(0x8020_0000, "f", 5),
            row(0x20, "f", 5),
            row(0x8000_0020, "f", 5),
        ]
    );
    // Replaced: truncated and written; removed: a stream change.
    let from = journal(&fs, &t).0.len();
    fs.write_xattr(f, "s", &mut &b"wxyz"[..], 4, go).unwrap();
    fs.remove_xattr(f, "s").unwrap();
    assert_eq!(
        since(from),
        [
            row(0x40, "f", 5),
            row(0x60, "f", 5),
            row(0x8000_0060, "f", 5),
            row(0x20_0000, "f", 5),
            row(0x8020_0000, "f", 5),
        ]
    );
    // One name of two goes.
    let from = journal(&fs, &t).0.len();
    fs.remove_name(d, "g").unwrap();
    assert_eq!(
        since(from),
        [row(0x1_0000, "g", d.0), row(0x8001_0000, "g", d.0)]
    );
    // A link to a path: created, then the reparse point.
    let from = journal(&fs, &t).0.len();
    let l = fs
        .create_link(
            root,
            "l",
            "d",
            atlas_fs_core::fs::LinkKind::Symlink { directory: true },
            &NewTimes::default(),
        )
        .unwrap();
    assert_eq!(
        since(from),
        [
            row(0x100, "l", 5),
            row(0x10_0100, "l", 5),
            row(0x8010_0100, "l", 5),
        ]
    );
    let rows = journal(&fs, &t).0;
    assert_eq!(rows.last().unwrap().attrs, 0x410, "a folder link");
    assert_eq!(si_usn(&fs, l), rows.last().unwrap().usn);
    fs.close().unwrap();
    clean_for(&t, jfix(65536, 16384));
}

#[test]
fn a_cut_during_a_stream_write_or_a_link_leaves_a_good_journal() {
    let setup = |fs: &NtfsWrite| {
        put(fs, fs.root(), "f", b"data");
    };
    let none = |_: &crate::Ntfs, _| {};
    let f = jfix(65536, 16384);
    cuts(
        &f,
        setup,
        |fs| {
            let f = fs.lookup(fs.root(), "f").unwrap().unwrap();
            fs.write_xattr(f, "s", &mut &b"abc"[..], 3, &mut |_| {
                std::ops::ControlFlow::Continue(())
            })
            .is_ok()
        },
        none,
    );
    cuts(
        &f,
        setup,
        |fs| {
            let f = fs.lookup(fs.root(), "f").unwrap().unwrap();
            fs.link(f, fs.root(), "g").is_ok()
        },
        none,
    );
}

#[test]
fn a_create_writes_the_cumulative_records_windows_writes() {
    let (fs, t) = jwritable(65_536, 16_384);
    let f = put(&fs, fs.root(), "u.txt", b"hello");
    let (recs, end, lowest, _, _) = journal(&fs, &t);
    assert_eq!(lowest, 0);
    let reasons: Vec<u32> = recs.iter().map(|r| r.reason).collect();
    assert_eq!(reasons, [0x100, 0x102, 0x8000_0102]);
    assert!(recs.iter().all(|r| r.name == "u.txt" && r.attrs == 0x20));
    assert_eq!(recs[0].frn & 0xFFFF_FFFF_FFFF, f.0);
    assert_eq!(recs[0].parent & 0xFFFF_FFFF_FFFF, 5);
    // 60 + 10 bytes, to 72.
    assert_eq!(end, 3 * 72);
    assert_eq!(si_usn(&fs, f), recs[2].usn);
    fs.close().unwrap();
    clean(&t);
}

#[test]
fn folders_carry_the_directory_bit_and_an_empty_file_has_no_data_extend() {
    let (fs, t) = jwritable(65_536, 16_384);
    fs.create_dir(fs.root(), "d", &NewTimes::default()).unwrap();
    put(&fs, fs.root(), "e", b"");
    let (recs, ..) = journal(&fs, &t);
    assert_eq!(recs[0].attrs, 0x10);
    let e: Vec<u32> = recs
        .iter()
        .filter(|r| r.name == "e")
        .map(|r| r.reason)
        .collect();
    assert_eq!(e, [0x100, 0x8000_0100]);
    clean(&t);
}

#[test]
fn remove_rename_overwrite_and_attributes_log_their_reasons() {
    let (fs, t) = jwritable(65_536, 16_384);
    let d = fs.create_dir(fs.root(), "d", &NewTimes::default()).unwrap();
    let a = put(&fs, fs.root(), "a", b"12345");
    let (before, ..) = journal(&fs, &t);
    let n0 = before.len();
    fs.rename(a, d, "b").unwrap();
    fs.overwrite(a, &mut &b"xy"[..], 2, &NewTimes::default(), &mut |_| {
        std::ops::ControlFlow::Continue(())
    })
    .unwrap();
    fs.set_attributes(a, atlas_fs_core::fs::FileAttributes(0x1))
        .unwrap();
    fs.remove(a).unwrap();
    let (recs, ..) = journal(&fs, &t);
    let got: Vec<(u32, &str)> = recs[n0..]
        .iter()
        .map(|r| (r.reason, r.name.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            // Rename: old name, new name, close with the new one.
            (0x1000, "a"),
            (0x2000, "b"),
            (0x8000_2000, "b"),
            // Overwrite 5 bytes with 2: truncation, then extend (Windows' words).
            (0x4, "b"),
            (0x6, "b"),
            (0x8000_0006, "b"),
            // Attributes.
            (0x8000, "b"),
            (0x8000_8000, "b"),
            // Delete: the close record alone, as Windows logs it (measured).
            (0x8000_0200, "b"),
        ]
    );
    // The folder is never logged for its changed contents.
    assert!(
        recs.iter()
            .all(|r| r.name != "d" || r.reason & 0x100 != 0 || r.reason == 0x8000_0100)
    );
    fs.close().unwrap();
    clean(&t);
}

#[test]
fn records_never_straddle_a_page_and_pad_with_zeros() {
    let (fs, t) = jwritable(65_536, 16_384);
    for i in 0..60 {
        put(
            &fs,
            fs.root(),
            &format!("file-{i:03}-with-a-longer-name.txt"),
            b"x",
        );
    }
    let (recs, end, ..) = journal(&fs, &t);
    assert!(end > 4096 * 2);
    for r in &recs {
        let len = (60 + r.name.encode_utf16().count() * 2).div_ceil(8) * 8;
        assert!(r.usn % 4096 + len as u64 <= 4096, "{r:?}");
    }
    // At least one page boundary was a padded one.
    assert!(recs.iter().any(|r| r.usn % 4096 == 0 && r.usn > 0));
    clean(&t);
}

#[test]
fn the_journal_grows_by_deltas_and_trims_its_front() {
    let (fs, t) = jwritable(16_384, 16_384);
    let (_, _, _, _, alloc0) = journal(&fs, &t);
    assert_eq!(alloc0, 16_384);
    let mut trimmed = false;
    for i in 0..500 {
        let f = put(&fs, fs.root(), &format!("f{i}"), b"x");
        fs.remove(f).unwrap();
        let (_, end, lowest, cut, alloc) = journal(&fs, &t);
        assert_eq!(alloc % 16_384, 0);
        assert!(alloc >= end);
        assert!(end - lowest <= 16_384 + 16_384, "{end} {lowest}");
        assert_eq!(cut, lowest, "the hole is exactly the trimmed part");
        if lowest > 0 {
            trimmed = true;
        }
        if i % 97 == 0 {
            clean(&t);
        }
    }
    assert!(trimmed, "500 creates pass the maximum size");
    let (recs, _, lowest, ..) = journal(&fs, &t);
    assert_eq!(recs[0].usn, lowest, "the first record is at the lowest USN");
    fs.close().unwrap();
    clean(&t);
    // The trimmed clusters are free again: the volume stays small.
    let mounted = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    assert!(mounted.read_dir(mounted.root()).is_ok());
}

#[test]
fn the_check_finds_a_broken_journal() {
    let (fs, t) = jwritable(65_536, 16_384);
    put(&fs, fs.root(), "a", b"x");
    fs.close().unwrap();
    // Corrupt the USN of the second record.
    let l = fs.lock().load_file(J_REC).unwrap();
    let runs = l
        .rec
        .attrs
        .iter()
        .find_map(|a| match &a.value {
            super::record::Value::NonResident(n) if a.name.len() == 2 => Some(n.runs.clone()),
            _ => None,
        })
        .unwrap();
    let mut snap = t.snapshot();
    let lcn = runs[0].lcn.unwrap() as usize;
    snap[lcn * 1024 + 64 + 24] ^= 1;
    let r = crate::check::check(Arc::new(MemTarget::new(snap)));
    assert!(!r.is_crash_safe(), "{:?}", r.problems);
}

#[test]
fn a_cut_during_an_append_across_a_page_leaves_a_good_journal() {
    crash_cuts_on(
        jfix(65_536, 16_384),
        opts(),
        |fs| {
            // Close to the end of the first page.
            let t = MemTarget::new(Vec::new());
            let _ = t;
            let mut i = 0;
            loop {
                let l = fs.lock().load_file(J_REC).unwrap();
                let end = l
                    .rec
                    .attrs
                    .iter()
                    .find_map(|a| match &a.value {
                        super::record::Value::NonResident(n) if a.name.len() == 2 => Some(n.real),
                        _ => None,
                    })
                    .unwrap();
                if end > 4096 - 90 {
                    break;
                }
                put(fs, fs.root(), &format!("p{i}"), b"x");
                i += 1;
            }
        },
        |fs| {
            fs.create_file(
                fs.root(),
                "crossing-the-page",
                &mut &b"yy"[..],
                2,
                &NewTimes::default(),
                &mut |_| std::ops::ControlFlow::Continue(()),
            )
            .is_ok()
        },
    );
}

fn end_of(fs: &NtfsWrite) -> u64 {
    let l = fs.lock().load_file(J_REC).unwrap();
    l.rec
        .attrs
        .iter()
        .find_map(|a| match &a.value {
            super::record::Value::NonResident(n) if a.name.len() == 2 => Some(n.real),
            _ => None,
        })
        .unwrap()
}

fn create_one(fs: &NtfsWrite, name: &str) -> bool {
    fs.create_file(
        fs.root(),
        name,
        &mut &b"yy"[..],
        2,
        &NewTimes::default(),
        &mut |_| std::ops::ControlFlow::Continue(()),
    )
    .is_ok()
}

#[test]
fn a_cut_during_a_growth_of_the_journal_leaves_a_good_journal() {
    crash_cuts_on(
        jfix(65_536, 16_384),
        opts(),
        |fs| {
            let mut i = 0;
            while end_of(fs) < 16_384 - 100 {
                put(fs, fs.root(), &format!("g{i}"), b"x");
                i += 1;
            }
        },
        |fs| create_one(fs, "over-the-allocation") && create_one(fs, "and-another"),
    );
}

#[test]
fn a_cut_during_a_trim_leaves_a_good_journal() {
    crash_cuts_on(
        jfix(16_384, 16_384),
        opts(),
        |fs| {
            let mut i = 0;
            while end_of(fs) < 16_384 + 16_384 - 100 {
                put(fs, fs.root(), &format!("t{i}"), b"x");
                i += 1;
            }
        },
        |fs| create_one(fs, "past-the-maximum") && create_one(fs, "and-after"),
    );
}

#[test]
fn a_hostile_max_or_j_refuses_the_writable_mount_with_a_reason() {
    for (max, delta) in [(65_536, 0), (65_536, 4096), (65_536, 1000), (8192, 16_384)] {
        let t = Arc::new(MemTarget::new(jfix(max, delta).build()));
        let e = mount_writable(t, opts()).err().map(|e| e.to_string());
        assert!(
            e.as_deref().is_some_and(|s| s.contains("change journal")),
            "{max} {delta}: {e:?}"
        );
    }
}

#[test]
fn flipping_any_byte_of_the_journal_record_never_panics() {
    let base = jfix(65_536, 16_384).build();
    let at = super::fixture::MFT_AT + 26 * super::fixture::CLUSTER;
    for i in (0x30..0x200).step_by(3) {
        let mut img = base.clone();
        img[at + i] ^= 0xA5;
        let t = Arc::new(MemTarget::new(img));
        if let Ok(fs) = mount_writable(t, opts()) {
            let _ = fs.create_file(
                fs.root(),
                "x",
                &mut &b"y"[..],
                1,
                &NewTimes::default(),
                &mut |_| std::ops::ControlFlow::Continue(()),
            );
        }
    }
}

#[test]
fn a_volume_without_a_journal_writes_no_records() {
    let (fs, t) = super::engine_tests::writable();
    let f = put(&fs, fs.root(), "a", b"x");
    let l = fs.lock().load_file(f.0).unwrap();
    assert!(fs.lock().usn.is_none());
    drop(l);
    clean(&t);
}

#[test]
fn the_event_type_is_usable_without_a_journal() {
    let (fs, _) = super::engine_tests::writable();
    fs.lock().usn_note(Event {
        n: 1,
        file_ref: 1,
        parent: 5,
        attrs: 0,
        name: Vec::new(),
        bit: reason::FILE_CREATE,
    });
    assert!(fs.lock().txn.usn.is_empty());
}

// ---- the quota flag ----

fn qfix(flags: u32) -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        quota: Some(flags),
        ..Fixture::default()
    }
}

fn q_flags(fs: &NtfsWrite) -> u32 {
    let l = fs.lock().load_file(Q_REC).unwrap();
    let a = l
        .rec
        .attrs
        .iter()
        .find(|a| a.ty == crate::attr::INDEX_ROOT)
        .unwrap();
    match &a.value {
        super::record::Value::Resident { data, .. } => le(data, 0x20 + 0x14 + 4, 4) as u32,
        _ => panic!("root"),
    }
}

#[test]
fn quota_tracking_gets_the_out_of_date_flag_in_the_first_commit_only() {
    let t = Arc::new(MemTarget::new(qfix(0x71).build()));
    let fs = mount_writable(t.clone(), opts()).unwrap();
    assert_eq!(q_flags(&fs), 0x71, "the mount writes nothing");
    put(&fs, fs.root(), "a", b"x");
    assert_eq!(q_flags(&fs), 0x271);
    let snap = t.snapshot();
    put(&fs, fs.root(), "b", b"x");
    assert_eq!(q_flags(&fs), 0x271);
    let _ = snap;
    fs.close().unwrap();
    clean_for(&t, qfix(0x71));
}

#[test]
fn quota_that_is_off_is_left_alone() {
    let t = Arc::new(MemTarget::new(qfix(0x01).build()));
    let fs = mount_writable(t.clone(), opts()).unwrap();
    put(&fs, fs.root(), "a", b"x");
    assert_eq!(q_flags(&fs), 0x01);
}

#[test]
fn a_cut_during_the_first_commit_on_a_quota_volume_leaves_a_good_volume() {
    crash_cuts_on(qfix(0x71), opts(), |_| {}, |fs| create_one(fs, "first"));
}

#[test]
fn a_journal_whose_data_has_several_extents_is_read_and_written_back_whole() {
    use super::record::{Attr, Value};
    let (fs, t) = jwritable(65_536, 16_384);
    // Split the one extent of `$J` in two, as the placer does when the run
    // list outgrows the record.
    let mut l = fs.lock().load_file(J_REC).unwrap();
    let at = l
        .rec
        .attrs
        .iter()
        .position(|a| a.ty == crate::attr::DATA && a.name.len() == 2)
        .unwrap();
    let Value::NonResident(first) = l.rec.attrs[at].value.clone() else {
        panic!("$J is resident");
    };
    let head = super::record::NonRes {
        runs: vec![crate::runs::Run {
            vcn: 0,
            len: 8,
            lcn: first.runs[0].lcn,
        }],
        ..first.clone()
    };
    let tail = super::record::NonRes {
        start_vcn: 8,
        allocated: 0,
        real: 0,
        init: 0,
        runs: vec![crate::runs::Run {
            vcn: 8,
            len: first.runs[0].len - 8,
            lcn: first.runs[0].lcn.map(|l| l + 8),
        }],
        ..first.clone()
    };
    let flags = l.rec.attrs[at].flags;
    l.rec.attrs[at].value = Value::NonResident(head);
    let mut extra = Attr::non_resident(crate::attr::DATA, "$J", tail);
    extra.flags = flags;
    l.rec.attrs.push(extra);
    let meta = super::usn::read_meta(&l.rec, 1024).expect("the joined extents validate");
    assert_eq!(meta.end, 0);
    // And a write after a normal session still finds a whole journal.
    put(&fs, fs.root(), "a", b"x");
    let l = fs.lock().load_file(J_REC).unwrap();
    assert!(super::usn::read_meta(&l.rec, 1024).is_ok());
    clean(&t);
}
