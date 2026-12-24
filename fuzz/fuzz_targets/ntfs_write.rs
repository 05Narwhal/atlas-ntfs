// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the NTFS writer.
//!
//! The input is a script and a volume: two bytes of script length, the
//! script (three bytes per step: an operation and two operands), then the
//! volume image. The volume is mounted for writing in memory; when it mounts,
//! the script runs on it (create, folder, remove, rename, overwrite,
//! attributes, hard link, remove a name, write and remove a stream, symbolic
//! link or junction), then `close`, a read mount and the checker. Errors are fine;
//! a panic or a hang is the bug. The seeds are valid volumes with a journal,
//! with quota tracking and plain, so the run starts on the paths that write
//! `$UsnJrnl` and `$Quota`.

#![no_main]

use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::fs::{
    FileAttributes, FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId,
};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::MemTarget;
use atlas_fs_core::repair::{RepairJournal, Saved};
use atlas_ntfs as ntfs;
use libfuzzer_sys::fuzz_target;

/// Keeps nothing; a full one refuses the bytes.
#[derive(Debug)]
struct Journal {
    full: bool,
}

impl RepairJournal for Journal {
    fn save(&self, _: &str, _: &[Saved]) -> Result<()> {
        if self.full {
            return Err(Error::ReadOnly {
                reason: "full".into(),
            });
        }
        Ok(())
    }

    fn note(&self, _: &str, _: &str) {}
}

/// Steps of a script that run.
const MAX_STEPS: usize = 200;

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_at_checked(2) else {
        return;
    };
    let n = usize::from(u16::from_le_bytes([head[0], head[1]]));
    // The two top bits of the length ask for a repair journal, and for one that fails.
    let (repair, full) = (n & 0x8000 != 0, n & 0x4000 != 0);
    let n = n & 0x3FFF;
    let Some((script, image)) = rest.split_at_checked(n.min(rest.len())) else {
        return;
    };
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let mut options = ntfs::write::WriteOptions::default();
    if repair {
        options = options.with_repair(Arc::new(Journal { full }));
    }
    let Ok(fs) = ntfs::write::mount_writable(target.clone(), options) else {
        return;
    };
    let mut ids: Vec<NodeId> = vec![fs.root()];
    let times = NewTimes::default();
    for step in script.chunks_exact(3).take(MAX_STEPS) {
        let (op, a, b) = (step[0] % 12, usize::from(step[1]), step[2]);
        let pick = |i: usize| ids.get(i % ids.len()).copied().unwrap_or(NodeId(5));
        let bytes = vec![b; usize::from(b) * 37 % 3000];
        match op {
            0 => {
                if let Ok(id) = fs.create_file(
                    pick(a),
                    &format!("f{b}"),
                    &mut &bytes[..],
                    bytes.len() as u64,
                    &times,
                    &mut go,
                ) {
                    ids.push(id);
                }
            }
            1 => {
                if let Ok(id) = fs.create_dir(pick(a), &format!("d{b}"), &times) {
                    ids.push(id);
                }
            }
            2 => {
                let victim = pick(a);
                if fs.remove(victim).is_ok() {
                    ids.retain(|x| *x != victim);
                }
            }
            3 => {
                let _ = fs.rename(pick(a), pick(usize::from(b)), &format!("r{b}"));
            }
            4 => {
                let _ = fs.overwrite(pick(a), &mut &bytes[..], bytes.len() as u64, &times, &mut go);
            }
            5 => {
                let _ = fs.set_attributes(pick(a), FileAttributes(u32::from(b)));
            }
            6 => {
                let _ = fs.link(pick(a), pick(usize::from(b)), &format!("l{b}"));
            }
            7 => {
                let prefix = ["f", "l", "k", "r"][a % 4];
                let _ = fs.remove_name(pick(a / 4), &format!("{prefix}{b}"));
            }
            11 => {
                let prefix = ["f", "l", "d", "r"][a % 4];
                let _ = fs.rename_name(
                    pick(a / 4),
                    &format!("{prefix}{b}"),
                    pick(a / 16),
                    &format!("r{}", b.wrapping_add(step[1])),
                );
            }
            8 => {
                let _ = fs.write_xattr(
                    pick(a),
                    &format!("s{}", b % 4),
                    &mut &bytes[..],
                    bytes.len() as u64,
                    &mut go,
                );
            }
            9 => {
                let _ = fs.remove_xattr(pick(a), &format!("s{}", b % 4));
            }
            _ => {
                let kind = match b % 3 {
                    0 => LinkKind::Junction,
                    n => LinkKind::Symlink { directory: n == 1 },
                };
                let target = format!("C:\\{}", "t".repeat(usize::from(b)));
                if let Ok(id) = fs.create_link(pick(a), &format!("k{b}"), &target, kind, &times) {
                    ids.push(id);
                }
            }
        }
    }
    let _ = fs.close();
    let snapshot = target.snapshot();
    let _ = ntfs::check::check(Arc::new(MemTarget::new(snapshot.clone())));
    if let Ok(v) = ntfs::mount(Arc::new(MemTarget::new(snapshot))) {
        let _ = v.read_dir(v.root());
    }
});
