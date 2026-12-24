// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cuts while a folder's index splits and merges (Y5 N6b): no cut may lose a
//! name that was there before, or leave anything worse than leaks and orphans.

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::engine::{NtfsWrite, mount_writable};
use super::engine_tests::{Cut, opts};
use super::fixture::Fixture;
use crate::check::Kind;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, FileSystemWrite, NewTimes, NodeId};
use atlas_fs_core::io::block::MemTarget;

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

fn add(w: &dyn FileSystemWrite, dir: NodeId, i: usize) -> atlas_fs_core::error::Result<NodeId> {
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

/// A volume with `count` long names in folder `big`.
fn filled(count: usize) -> Vec<u8> {
    let t = Arc::new(MemTarget::new(fixture().build()));
    let fs = mount_writable(t.clone(), opts()).expect("mounts");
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
fn cuts(base: &[u8], keep: &BTreeSet<String>, op: impl Fn(&NtfsWrite, NodeId) -> bool) {
    let run = |left: i64| {
        let mem = Arc::new(MemTarget::new(base.to_vec()));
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
    let base = filled(160);
    cuts(&base, &all(160), |fs, big| {
        fs.batch(&mut |w| {
            for i in 160..190 {
                add(w, big, i)?;
            }
            Ok(())
        })
        .is_ok()
    });
}

#[test]
fn a_cut_while_single_creates_split_a_deep_index_keeps_every_name() {
    let base = filled(160);
    cuts(&base, &all(160), |fs, big| {
        (160..176).all(|i| add(fs, big, i).is_ok())
    });
}

#[test]
fn a_cut_while_names_are_removed_from_a_deep_index_keeps_the_others() {
    let base = filled(160);
    let keep: BTreeSet<String> = (0..160).filter(|i| i % 3 != 0).map(name).collect();
    cuts(&base, &keep, |fs, big| {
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

#[test]
fn a_cut_while_names_are_removed_one_at_a_time_keeps_the_others() {
    let base = filled(160);
    let keep: BTreeSet<String> = (40..160).map(name).collect();
    cuts(&base, &keep, |fs, big| {
        (0..40).all(|i| {
            fs.lookup(big, &name(i))
                .ok()
                .flatten()
                .is_some_and(|n| fs.remove(n).is_ok())
        })
    });
}
