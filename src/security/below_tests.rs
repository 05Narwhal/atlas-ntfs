// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `set_security` staged in a batch, and the walk below a folder, over the
//! in-memory volume.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::below::{Below, BelowReport, apply_below};
use super::tests::{ace, acl, descriptor, sid};
use super::write_tests::{assert_nothing_new, dir, fixture, id_of, mounted, owned_by, read, set};
use super::{Descriptor, ace_flags, ace_type, control};
use crate::write::engine::{NtfsWrite, mount_writable};
use crate::write::engine_tests::{Cut, crash_cuts_on, opts, put};
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{ApplySecurity, FileSystem, FileSystemWrite, NodeId};
use atlas_fs_core::io::block::MemTarget;

const BOTH: u8 = ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT;

fn go(_: &BelowReport) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

/// The walk with the folder's current permissions.
fn walk(fs: &NtfsWrite, folder: NodeId, mode: Below) -> BelowReport {
    apply_below(fs, fs, folder, &read(fs, folder), mode, &mut go).expect("walks")
}

fn names(fs: &NtfsWrite, node: NodeId) -> Vec<String> {
    Descriptor::parse(&read(fs, node))
        .unwrap()
        .dacl
        .acl()
        .unwrap()
        .aces
        .iter()
        .map(|a| a.sid.as_ref().map(ToString::to_string).unwrap_or_default())
        .collect()
}

fn user(rid: u32) -> String {
    format!("S-1-5-21-1-2-3-{rid}")
}

/// A child owned by 77 with one entry of its own for 88.
fn own_entry(protected: bool) -> Vec<u8> {
    let list = acl(&[ace(ace_type::ALLOWED, BOTH, 0x12_0089, &sid(&user(88)))]);
    let flags = if protected {
        control::DACL_PROTECTED
    } else {
        0
    };
    descriptor(
        Some(&sid(&user(77))),
        Some(&sid(&user(77))),
        Some(Some(&list)),
        flags,
    )
}

#[test]
fn a_batch_stores_each_descriptor_once_and_gives_different_ones_different_ids() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let items: Vec<NodeId> = (0..4)
        .map(|i| dir(&fs, fs.root(), &format!("d{i}")))
        .collect();
    let (a, b) = (owned_by(2), owned_by(3));
    fs.batch(&mut |w| {
        for (node, d) in items.iter().zip([&a, &b, &a, &b]) {
            w.set_security(*node, d, ApplySecurity::ThisItem)?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(id_of(&fs, items[0]), id_of(&fs, items[2]));
    assert_eq!(id_of(&fs, items[1]), id_of(&fs, items[3]));
    assert_ne!(id_of(&fs, items[0]), id_of(&fs, items[1]));
    assert_eq!(read(&fs, items[2]), a);
    assert_eq!(read(&fs, items[3]), b);
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn a_batch_of_many_new_descriptors_splits_the_indexes() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let d = dir(&fs, fs.root(), "d");
    fs.batch(&mut |w| {
        for rid in 0..140u32 {
            w.set_security(d, &owned_by(3000 + rid), ApplySecurity::ThisItem)?;
        }
        Ok(())
    })
    .unwrap();
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
    let again = mount_writable(t.clone(), opts()).expect("mounts again");
    assert_eq!(read(&again, d), owned_by(3139));
}

#[test]
fn a_refused_item_leaves_the_rest_of_the_batch() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let d = dir(&fs, fs.root(), "d");
    fs.batch(&mut |w| {
        w.set_security(d, &owned_by(2), ApplySecurity::ThisItem)?;
        // `$Secure` itself.
        let refused = w.set_security(NodeId(9), &owned_by(3), ApplySecurity::ThisItem);
        assert!(
            matches!(refused, Err(Error::ReadOnly { .. })),
            "{refused:?}"
        );
        assert!(
            w.set_security(d, &[1, 2, 3], ApplySecurity::ThisItem)
                .is_err()
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(read(&fs, d), owned_by(2));
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn propagate_keeps_own_entries_and_owners_and_leaves_protected_folders() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let top = dir(&fs, fs.root(), "top");
    let plain = dir(&fs, top, "plain");
    let deep = put(&fs, plain, "deep", b"x");
    let own = dir(&fs, top, "own");
    set(&fs, own, &own_entry(false));
    let closed = dir(&fs, top, "closed");
    let inside = dir(&fs, closed, "inside");
    set(&fs, closed, &own_entry(true));
    let before = read(&fs, inside);

    // The walk itself gives the folder its new permissions.
    let report =
        apply_below(&fs, &fs, top, &owned_by(500), Below::Propagate, &mut go).expect("walks");
    assert_eq!(read(&fs, top), owned_by(500));
    assert_eq!((report.changed, report.skipped), (3, 0), "{report:?}");
    assert!(names(&fs, deep).contains(&user(500)));
    assert!(!names(&fs, deep).contains(&user(1)));
    assert_eq!(names(&fs, own)[0], user(88));
    assert!(names(&fs, own).contains(&user(500)));
    let kept = Descriptor::parse(&read(&fs, own)).unwrap();
    assert_eq!(kept.owner, Some(sid(&user(77))));
    assert_eq!(names(&fs, closed), vec![user(88)]);
    assert_eq!(read(&fs, inside), before);
    // Again: nothing is left to change.
    assert_eq!(walk(&fs, top, Below::Propagate).changed, 0);
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn replace_removes_own_entries_and_protection_but_not_owners() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let top = dir(&fs, fs.root(), "top");
    let closed = dir(&fs, top, "closed");
    let inside = put(&fs, closed, "inside", b"x");
    set(&fs, closed, &own_entry(true));
    let report = walk(&fs, top, Below::Replace);
    assert_eq!(report.skipped, 0, "{report:?}");
    for node in [closed, inside] {
        assert!(!names(&fs, node).contains(&user(88)));
        assert!(names(&fs, node).contains(&user(1)));
    }
    let d = Descriptor::parse(&read(&fs, closed)).unwrap();
    assert_eq!(d.control & control::DACL_PROTECTED, 0);
    assert_eq!(d.owner, Some(sid(&user(77))));
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn nothing_is_left_without_permissions() {
    let f = fixture();
    let (fs, _t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let top = dir(&fs, fs.root(), "top");
    let d = dir(&fs, top, "d");
    let before = read(&fs, d);
    // An entry for the folder alone: nothing is passed on.
    let list = acl(&[ace(ace_type::ALLOWED, 0, 0x1F_01FF, &sid(&user(2)))]);
    let lone = descriptor(Some(&sid(&user(2))), None, Some(Some(&list)), 0);
    let kept = read(&fs, top);
    let replaced = apply_below(&fs, &fs, top, &lone, Below::Replace, &mut go);
    assert!(
        matches!(replaced, Err(Error::Unsupported(_))),
        "{replaced:?}"
    );
    assert_eq!(read(&fs, top), kept, "refused before any write");
    let report = apply_below(&fs, &fs, top, &lone, Below::Propagate, &mut go).expect("walks");
    assert_eq!((report.changed, report.skipped), (0, 1), "{report:?}");
    assert_eq!(read(&fs, d), before);
    let file = put(&fs, top, "f", b"x");
    let not_a_folder = apply_below(&fs, &fs, file, &lone, Below::Propagate, &mut go);
    assert!(matches!(not_a_folder, Err(Error::NotADirectory { .. })));
}

#[test]
fn a_cancelled_walk_keeps_what_it_did() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let top = dir(&fs, fs.root(), "top");
    for i in 0..3 {
        dir(&fs, top, &format!("d{i}"));
    }
    let report = apply_below(&fs, &fs, top, &owned_by(500), Below::Propagate, &mut |_| {
        ControlFlow::Break(())
    })
    .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.changed, 1);
    assert_eq!(walk(&fs, top, Below::Propagate).changed, 2);
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn a_cut_during_a_walk_never_leaves_an_id_without_its_descriptor() {
    crash_cuts_on(
        fixture(),
        opts(),
        |fs| {
            set(fs, fs.root(), &owned_by(1));
            let top = dir(fs, fs.root(), "top");
            for i in 0..3 {
                dir(fs, top, &format!("d{i}"));
            }
        },
        |fs| {
            let Ok(Some(top)) = fs.lookup(fs.root(), "top") else {
                return false;
            };
            apply_below(fs, fs, top, &owned_by(500), Below::Propagate, &mut go).is_ok()
        },
    );
}

#[test]
fn a_batch_that_crosses_an_sds_block_stays_whole() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let d = dir(&fs, fs.root(), "d");
    let last = 2_499u32;
    fs.batch(&mut |w| {
        for rid in 0..=last {
            w.set_security(d, &owned_by(10_000 + rid), ApplySecurity::ThisItem)?;
        }
        Ok(())
    })
    .unwrap();
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
    let again = mount_writable(t.clone(), opts()).expect("mounts again");
    assert_eq!(read(&again, d), owned_by(10_000 + last));
}

#[test]
fn a_walk_from_the_root_leaves_the_volumes_own_items() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let d = dir(&fs, fs.root(), "d");
    let own = dir(&fs, fs.root(), "System Volume Information");
    let before = read(&fs, own);
    let report =
        apply_below(&fs, &fs, fs.root(), &owned_by(500), Below::Replace, &mut go).expect("walks");
    assert!(report.changed >= 1, "{report:?}");
    assert!(names(&fs, d).contains(&user(500)));
    assert_eq!(read(&fs, own), before);
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn a_volume_that_stops_taking_writes_stops_the_walk() {
    let f = fixture();
    let mem = Arc::new(MemTarget::new(f.build()));
    let cut = Arc::new(Cut {
        inner: mem,
        left: AtomicI64::new(i64::MAX / 2),
        writes: AtomicI64::new(0),
    });
    let fs = mount_writable(cut.clone(), opts()).expect("mounts");
    set(&fs, fs.root(), &owned_by(1));
    let top = dir(&fs, fs.root(), "top");
    for i in 0..3 {
        dir(&fs, top, &format!("d{i}"));
    }
    cut.left.store(0, Ordering::SeqCst);
    let mut calls = 0;
    let mut count = |_: &BelowReport| {
        calls += 1;
        ControlFlow::Continue(())
    };
    // The first walk fails as it writes; the volume then refuses everything.
    assert!(apply_below(&fs, &fs, top, &owned_by(500), Below::Propagate, &mut count).is_err());
    let first = calls;
    let mut again = |_: &BelowReport| {
        calls += 1;
        ControlFlow::Continue(())
    };
    assert!(apply_below(&fs, &fs, top, &owned_by(500), Below::Propagate, &mut again).is_err());
    assert_eq!(calls, first);
}
