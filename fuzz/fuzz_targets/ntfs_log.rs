// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes reading a `$LogFile` and replaying it over a volume.
//!
//! The input is a 4-byte little-endian length, that many bytes of log, then the volume. The log
//! is read and, when it can be followed, replayed in memory and the result mounted and listed.
//! Errors are fine; a panic is the bug.

#![no_main]

use std::sync::Arc;

use atlas_ntfs as ntfs;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
use atlas_fs_core::io::block::{BlockSource, MemSource};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let n = usize::try_from(u32::from_le_bytes(*head)).map_or(rest.len(), |n| n.min(rest.len()));
    let (log, volume) = rest.split_at(n);
    let Ok(Ok(log)) = ntfs::lfs::read(&MemSource::new(log)) else {
        return;
    };
    let _ = log.report();
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(volume));
    let Ok(fs) = ntfs::mount(Arc::clone(&source)) else {
        return;
    };
    let Ok(Ok(done)) = ntfs::replay::replay(source, fs.geometry(), &log) else {
        return;
    };
    let Ok(fs) = ntfs::mount(Arc::new(done.overlay)) else {
        return;
    };
    let Ok(mut stream) = fs.read_dir(fs.root()) else {
        return;
    };
    let mut batch = DirBatch::default();
    for _ in 0..64 {
        batch.clear();
        if !matches!(stream.next_batch(&mut batch, 64), Ok(DirProgress::More)) {
            break;
        }
    }
});
