// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `set_times`: the four dates, in the record and in the folder's index.

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::NtfsWrite;
use super::engine_tests::{assert_clean_since, baseline, crash_cuts, put, writable};
use super::names::NameValue;
use super::record::{Rec, Value};
use crate::attr;
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{
    DirBatch, FileSystem, FileSystemWrite, NewTimes, NodeId, SetTimes, Timestamp,
};
use atlas_fs_core::io::block::MemTarget;

fn at(seconds: i64) -> Option<Timestamp> {
    Some(Timestamp::from_unix(seconds, 500))
}

fn all_four() -> SetTimes {
    SetTimes {
        created: at(1_000_000_000),
        modified: at(1_100_000_000),
        accessed: at(1_200_000_000),
        changed: at(1_300_000_000),
    }
}

/// (created, modified) of `name`, after checking that the folder's index and
/// the record say the same modification date.
fn shown(fs: &dyn FileSystem, dir: NodeId, name: &str) -> (Option<Timestamp>, Option<Timestamp>) {
    let node = fs.lookup(dir, name).expect("reads").expect(name);
    let md = fs.metadata(node).expect("metadata");
    let mut stream = fs.read_dir(dir).expect("lists");
    let mut batch = DirBatch::default();
    stream.next_batch(&mut batch, 1000).expect("a batch");
    let listed = batch.iter().find(|e| e.name == name).expect("listed");
    assert_eq!(listed.modified, md.modified, "{name}: index and record");
    (md.created, md.modified)
}

/// The four dates as the disk stores them (created, modified, record changed,
/// accessed), from `$STANDARD_INFORMATION` and then from every `$FILE_NAME`.
fn stored(fs: &NtfsWrite, node: NodeId) -> Vec<[u64; 4]> {
    let v = fs.lock();
    let mut raw = v.read_raw(node.0).expect("reads the record");
    let rec = Rec::parse(&mut raw, node.0).expect("parses");
    let mut out = Vec::new();
    for a in &rec.attrs {
        if let Value::Resident { data, .. } = &a.value {
            if a.ty == attr::STANDARD_INFORMATION {
                out.push(
                    [0x00, 0x08, 0x10, 0x18].map(|at| {
                        u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"))
                    }),
                );
            } else if a.ty == attr::FILE_NAME {
                out.push(NameValue::parse(data).expect("a name").times);
            }
        }
    }
    assert!(out.len() >= 2, "the information and a name");
    out
}

/// [`all_four`] as stored: FILETIME ticks in the disk's order.
fn all_four_ticks() -> [u64; 4] {
    [
        1_000_000_000u64,
        1_100_000_000,
        1_300_000_000,
        1_200_000_000,
    ]
    .map(|s| 116_444_736_000_000_000 + s * 10_000_000 + 5)
}

#[test]
fn set_times_sets_what_is_given_and_leaves_the_rest() {
    let (fs, t) = writable();
    let root = fs.root();
    let f = put(&fs, root, "f.txt", b"content");
    fs.set_times(f, &all_four()).expect("sets");
    let md = fs.metadata(f).expect("metadata");
    assert_eq!(md.created, at(1_000_000_000));
    assert_eq!(md.modified, at(1_100_000_000));
    assert_eq!(md.accessed, at(1_200_000_000));
    assert_eq!(shown(&fs, root, "f.txt").1, at(1_100_000_000));
    // Only the modification date: the others stay.
    let only = SetTimes {
        modified: at(1_400_000_000),
        ..SetTimes::default()
    };
    fs.set_times(f, &only).expect("sets");
    let md = fs.metadata(f).expect("metadata");
    assert_eq!(md.created, at(1_000_000_000));
    assert_eq!(md.modified, at(1_400_000_000));
    assert_eq!(md.accessed, at(1_200_000_000));
    fs.set_times(f, &SetTimes::default())
        .expect("nothing to do");
    // A system record is refused.
    assert!(fs.set_times(NodeId(0), &only).is_err());
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline());
}

#[test]
fn folders_keep_the_dates_set_after_they_were_filled_in_one_batch() {
    let (fs, t) = writable();
    let root = fs.root();
    fs.batch(&mut |w: &dyn FileSystemWrite| -> Result<()> {
        let outer = w.create_dir(root, "outer", &NewTimes::default())?;
        let inner = w.create_dir(outer, "inner", &NewTimes::default())?;
        for i in 0..40 {
            let n = w.create_file(
                inner,
                &format!("file-{i:02}"),
                &mut &b"x"[..],
                1,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )?;
            w.set_times(n, &all_four())?;
        }
        // The deeper folder first, as a copy sets them.
        w.set_times(inner, &all_four())?;
        w.set_times(outer, &all_four())
    })
    .expect("commits");
    let want = (at(1_000_000_000), at(1_100_000_000));
    let outer = fs.lookup(root, "outer").expect("reads").expect("outer");
    let inner = fs.lookup(outer, "inner").expect("reads").expect("inner");
    assert_eq!(shown(&fs, root, "outer"), want);
    assert_eq!(shown(&fs, outer, "inner"), want);
    assert_eq!(shown(&fs, inner, "file-07"), want);
    // The change date too, which no read answers: a folder's record is
    // rewritten for its index after its own dates are set.
    for node in [outer, inner] {
        for times in stored(&fs, node) {
            assert_eq!(times, all_four_ticks(), "node {}", node.0);
        }
    }
    fs.close().expect("closes");
    assert_clean_since(&t, &baseline());
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).expect("mounts");
    assert_eq!(shown(&again, again.root(), "outer"), want);
}

#[test]
fn a_cut_during_set_times_leaves_a_sound_volume() {
    // Files in two folders, one commit: records and two indexes are written.
    crash_cuts(
        |fs| {
            let d = fs
                .create_dir(fs.root(), "d", &NewTimes::default())
                .expect("d");
            put(fs, fs.root(), "f.txt", b"content");
            put(fs, d, "g.txt", b"content");
        },
        |fs| {
            let find = |dir, name| fs.lookup(dir, name).expect("reads").expect(name);
            let f = find(fs.root(), "f.txt");
            let d = find(fs.root(), "d");
            let g = find(d, "g.txt");
            fs.batch(&mut |w| {
                w.set_times(f, &all_four())?;
                w.set_times(g, &all_four())?;
                w.set_times(d, &all_four())
            })
            .is_ok()
        },
    );
}
