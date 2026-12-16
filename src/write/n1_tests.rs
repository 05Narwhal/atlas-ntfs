// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Y5 N1: the writable mount refuses a volume whose `$LogFile` is not clean or that
//! Windows hibernated, and what the writer leaves behind after a cut is always refused
//! (or untouched), never taken for a clean volume.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::engine::{WriteOptions, mount_writable};
use super::engine_tests::{Cut, opts, put};
use super::fixture::{CLUSTER, Fixture, clean_log};
use super::logfile::tests::page;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::block::MemTarget;

/// The reason `mount_writable` refuses `fixture` with, or `None` when it mounts.
fn write_mount_verdict(fixture: &Fixture) -> Option<String> {
    let target = Arc::new(MemTarget::new(fixture.build()));
    match mount_writable(target, WriteOptions::default()) {
        Ok(_) => None,
        Err(Error::ReadOnly { reason }) => Some(reason.into_owned()),
        Err(other) => panic!("not a refusal: {other}"),
    }
}

/// A log with the two restart pages the given way: `(lsn, in_use, flags)` each.
fn log_with(first: (u64, u16, u16), second: (u64, u16, u16)) -> Vec<u8> {
    let mut log = page(b"RSTR", first.0, first.1, first.2);
    log.extend_from_slice(&page(b"RSTR", second.0, second.1, second.2));
    log.resize(16 * CLUSTER, 0xFF);
    log
}

#[test]
fn the_write_mount_refuses_every_form_of_a_log_windows_did_not_close() {
    // A client still has the log open, on either page, whichever is newer.
    for log in [
        log_with((2, 0, 0), (1, 0, 0)),
        log_with((1, 0, 0), (2, 0, 0)),
        log_with((5, 0, 2), (9, 0, 0)),
        // Damaged: zeros, a signature that is not one, one stray byte in the reset form.
        vec![0; 16 * CLUSTER],
        {
            let mut v = vec![0xFF; 16 * CLUSTER];
            v[7 * CLUSTER] = 0;
            v
        },
    ] {
        let why = write_mount_verdict(&Fixture {
            log,
            nonres_mft_bitmap: true,
            ..Fixture::default()
        })
        .expect("a log Windows did not close is refused for writing");
        assert!(
            why.contains("did not shut this volume down cleanly"),
            "{why}"
        );
    }
}

#[test]
fn the_write_mount_takes_a_clean_log_in_both_forms() {
    for log in [
        clean_log(),
        vec![0xFF; 16 * CLUSTER],
        log_with((9, 0, 2), (5, 0, 0)),
    ] {
        assert_eq!(
            write_mount_verdict(&Fixture {
                log,
                nonres_mft_bitmap: true,
                ..Fixture::default()
            }),
            None
        );
    }
}

#[test]
fn the_write_mount_refuses_a_hibernated_volume_in_any_case() {
    for tag in [*b"hibr", *b"HIBR", *b"hIbR"] {
        let why = write_mount_verdict(&Fixture {
            hiberfil: Some(tag),
            nonres_mft_bitmap: true,
            ..Fixture::default()
        })
        .expect("hibernation is refused for writing");
        assert!(why.contains("hibernated or used Fast Startup"), "{why}");
    }
    // A hiberfil.sys that Windows wiped on resume is not hibernation.
    for tag in [[0u8; 4], *b"wake"] {
        assert_eq!(
            write_mount_verdict(&Fixture {
                hiberfil: Some(tag),
                nonres_mft_bitmap: true,
                ..Fixture::default()
            }),
            None
        );
    }
}

/// Every cut of a create-and-remove leaves the log as it was (the writer never writes it)
/// and a volume the next writable mount refuses (the dirty bit is up), except the cuts
/// before the first write, which leave the image as it was.
#[test]
fn every_cut_is_refused_for_writing_or_untouched() {
    let fixture = Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    };
    let original = fixture.build();
    let op = |fs: &super::engine::NtfsWrite| -> bool {
        let root = fs.root();
        let Ok(d) = fs.create_dir(root, "d", &NewTimes::default()) else {
            return false;
        };
        let f = put(fs, d, "a.bin", &vec![7u8; 5_000]);
        fs.remove(f).is_ok() && fs.close().is_ok()
    };
    let fresh = |left: i64| {
        let mem = Arc::new(MemTarget::new(original.clone()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(left),
            writes: AtomicI64::new(0),
        });
        (
            mount_writable(cut.clone(), opts()).expect("mounts"),
            cut,
            mem,
        )
    };
    let (fs, cut, _) = fresh(i64::MAX / 2);
    assert!(op(&fs), "the uncut run succeeds");
    let total = cut.writes.load(Ordering::SeqCst);
    assert!(total > 3, "an operation writes several times: {total}");

    let log_at = original
        .windows(clean_log().len())
        .position(|w| w == clean_log())
        .expect("the log is in the image");
    let mut refused = 0;
    for n in 0..total {
        let (fs, _, mem) = fresh(n);
        // `put` panics on a failed create: run the operation the way the cut tests do.
        let ok =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(&fs))).unwrap_or(false);
        assert!(!ok, "cut {n} of {total} made the operation fail");
        let after = mem.snapshot();
        assert_eq!(
            &after[log_at..log_at + clean_log().len()],
            &clean_log()[..],
            "cut {n}: the log was written"
        );
        match mount_writable(Arc::new(MemTarget::new(after.clone())), opts()) {
            Err(Error::ReadOnly { .. }) => refused += 1,
            Err(other) => panic!("cut {n}: not a refusal: {other}"),
            // Mounting is allowed only for an image no write reached.
            Ok(_) => assert_eq!(
                after, original,
                "cut {n} mounts for writing but changed bytes"
            ),
        }
    }
    assert!(
        refused > 0,
        "no cut was refused: the dirty bit is never seen"
    );
}
