// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Images for Windows' check: each variant of a Windows-made base differs
//! from it in one thing, so a corruption event names its cause (ignored
//! tests; the bases are only copied).

use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use super::engine::{NtfsWrite, WriteOptions, mount_writable};
use super::stream;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, WritableSlice};
use atlas_fs_core::io::file::FileTarget;

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The NTFS partition inside a fixed VHD, from its boot sector.
pub(super) fn open_partition(path: &Path) -> Arc<dyn BlockTarget> {
    let whole = Arc::new(FileTarget::open(path).expect("opens"));
    let mut head = vec![0u8; 16 << 20];
    whole.read_at(0, &mut head).expect("reads");
    let at = (0..head.len() / 512)
        .map(|i| i * 512)
        .find(|&o| &head[o + 3..o + 11] == b"NTFS    ")
        .expect("an NTFS boot sector");
    let sectors = u64::from_le_bytes(head[at + 0x28..at + 0x30].try_into().unwrap());
    let bps = u64::from(u16::from_le_bytes(
        head[at + 0x0B..at + 0x0D].try_into().unwrap(),
    ));
    Arc::new(WritableSlice::new(whole, at as u64, (sectors + 1) * bps).expect("slice"))
}

/// One file of an `expect.json`.
pub(super) fn entry(path: &str, bytes: &[u8]) -> String {
    format!(
        "{{ \"path\": \"{path}\", \"size\": {}, \"sha256\": \"{}\" }}",
        bytes.len(),
        sha(bytes)
    )
}

pub(super) fn expect(dir: &Path, name: &str, note: &str, files: &[String], absent: &[&str]) {
    let absent: Vec<String> = absent.iter().map(|a| format!("\"{a}\"")).collect();
    let json = format!(
        "{{ \"name\": \"{name}\", \"unit\": \"N7\", \"note\": \"{note}\",\n  \"files\": [\n    {}\n  ],\n  \"absent\": [{}] }}\n",
        files.join(",\n    "),
        absent.join(", ")
    );
    std::fs::write(dir.join(format!("{name}.expect.json")), json).unwrap();
}

/// The files Windows wrote into `base-4k` / `base-64k`, as canaries.
pub(super) fn canaries() -> Vec<String> {
    vec![
        entry("hello.txt", b"hello\r\n"),
        entry("dir/inner.txt", b"inner\r\n"),
    ]
}

fn create(fs: &NtfsWrite, parent: atlas_fs_core::fs::NodeId, name: &str, bytes: &[u8]) {
    fs.create_file(
        parent,
        name,
        &mut &bytes[..],
        bytes.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
}

/// A folder, a small and a larger file, one removed again.
pub(super) fn plain_ops(fs: &NtfsWrite) -> Vec<(String, Vec<u8>)> {
    let d = fs
        .create_dir(fs.root(), "n7-dir", &NewTimes::default())
        .unwrap();
    let small = b"written by atlas-ntfs".to_vec();
    let large: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    create(fs, d, "small.txt", &small);
    create(fs, fs.root(), "n7-large.bin", &large);
    create(fs, d, "gone.txt", &small);
    let gone = fs.lookup(d, "gone.txt").unwrap().unwrap();
    fs.remove(gone).unwrap();
    vec![
        ("n7-dir/small.txt".into(), small),
        ("n7-large.bin".into(), large),
    ]
}

/// The runs and length of `$LogFile`.
fn log_runs(target: Arc<dyn BlockTarget>) -> (Vec<crate::runs::Run>, u64, u64) {
    let src: Arc<dyn BlockSource> = target;
    let reader = crate::mount(src).expect("mounts");
    let cs = u64::from(reader.geo.cluster_size);
    let attrs = reader.ctx().attributes(2).unwrap();
    attrs
        .iter()
        .find_map(|a| match &a.body {
            crate::node::RawBody::NonResident(fd) if a.ty == crate::attr::DATA => {
                Some((fd.runs().runs().to_vec(), cs, BlockSource::len(&**fd)))
            }
            _ => None,
        })
        .expect("a log")
}

/// `Y3_N3_BASES=<bases> Y3_N7_QUEUE=<queue> cargo test --lib
/// n7_one_change_images -- --ignored`
#[test]
#[ignore = "needs the Windows-made bases: set Y3_N3_BASES and Y3_N7_QUEUE"]
fn n7_one_change_images() {
    let (Ok(bases), Ok(queue)) = (std::env::var("Y3_N3_BASES"), std::env::var("Y3_N7_QUEUE"))
    else {
        return;
    };
    let queue = Path::new(&queue);
    std::fs::create_dir_all(queue).unwrap();
    let base = Path::new(&bases).join("base-4k.vhd");
    let fresh = |name: &str| {
        let dst = queue.join(format!("{name}.vhd"));
        std::fs::copy(&base, &dst).expect("copies the base");
        open_partition(&dst)
    };

    // The control: Windows' own volume, untouched.
    fresh("n7-ctl");
    expect(
        queue,
        "n7-ctl",
        "untouched copy of base-4k",
        &canaries(),
        &[],
    );

    // Only the log changed: all 0xFF (Windows rejects it on a read-only
    // mount), and the restart pages kept with the rest 0xFF (rejected on a
    // read-write mount).
    for (name, keep, note) in [
        (
            "n7-log-ff",
            0u64,
            "base-4k with $LogFile filled 0xFF, nothing else",
        ),
        (
            "n7-rstr-ff",
            8192,
            "base-4k with the log's restart pages kept and the rest 0xFF",
        ),
    ] {
        let t = fresh(name);
        let (runs, cs, len) = log_runs(t.clone());
        stream::fill(&*t, &runs, cs, keep, len - keep, 0xFF).unwrap();
        t.flush().unwrap();
        expect(queue, name, note, &canaries(), &[]);
    }

    // The writer's own result, closed, and cut off before `close` (the
    // volume stays dirty): the log is Windows' own in both.
    for (name, close, note) in [
        ("n7-engine", true, "create, create, remove, then close"),
        (
            "n7-noclose",
            false,
            "the same operations, no close: the dirty bit stays set",
        ),
    ] {
        let t = fresh(name);
        let fs = mount_writable(t.clone(), WriteOptions::default()).expect("mounts for writing");
        let made = plain_ops(&fs);
        if close {
            fs.close().unwrap();
            let report = crate::check::check(t.clone());
            assert!(report.is_clean(), "{name}: {:?}", report.problems);
        }
        t.flush().unwrap();
        let mut files = canaries();
        files.extend(made.iter().map(|(p, b)| entry(p, b)));
        expect(queue, name, note, &files, &["n7-dir/gone.txt"]);
    }
}

/// The log's restart pages and the LSNs of the records, as numbers.
/// `Y3_N7_VHD=<a fixed VHD> cargo test --lib n7_dump_log -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: set Y3_N7_VHD"]
#[allow(clippy::print_stdout)]
fn n7_dump_log() {
    let Ok(path) = std::env::var("Y3_N7_VHD") else {
        return;
    };
    for path in path.split(';') {
        let file = std::fs::read(path).expect("reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| &file[o + 3..o + 11] == b"NTFS    ")
            .expect("an NTFS boot sector");
        let t = Arc::new(atlas_fs_core::io::block::MemTarget::new(
            file[at..].to_vec(),
        ));
        let src: Arc<dyn BlockSource> = t.clone();
        let reader = crate::mount(src).expect("mounts");
        let attrs = reader.ctx().attributes(2).unwrap();
        let log = attrs
            .iter()
            .find_map(|a| match &a.body {
                crate::node::RawBody::NonResident(fd) if a.ty == crate::attr::DATA => {
                    Some(fd.clone())
                }
                _ => None,
            })
            .expect("a log");
        let mut all = vec![0u8; usize::try_from(BlockSource::len(&*log)).unwrap()];
        log.read_at(0, &mut all).unwrap();
        println!("== {path}: log {} bytes", all.len());
        let le = |b: &[u8], o: usize, n: usize| {
            (0..n).fold(0u64, |v, i| v | u64::from(b[o + i]) << (8 * i))
        };
        for p in 0..2usize {
            let b = &all[p * 4096..(p + 1) * 4096];
            if b[..4] == [0xFF; 4] {
                println!("  page {p}: 0xFF");
                continue;
            }
            let ra = le(b, 0x18, 2) as usize;
            println!(
                "  page {p}: {} sys={} page={} ra={ra:#x} ver={}.{} chk_lsn={:#x}",
                String::from_utf8_lossy(&b[..4]),
                le(b, 0x10, 4),
                le(b, 0x14, 4),
                le(b, 0x1C, 2),
                le(b, 0x1A, 2),
                le(b, 8, 8)
            );
            println!(
                "    lsn={:#x} clients={} free={:#x} in_use={:#x} flags={:#x} seq_bits={} ra_len={:#x} client_off={:#x} size={:#x} last_len={:#x} rec_hdr={:#x} data_off={:#x} open={:#x}",
                le(b, ra, 8),
                le(b, ra + 8, 2),
                le(b, ra + 0xA, 2),
                le(b, ra + 0xC, 2),
                le(b, ra + 0xE, 2),
                le(b, ra + 0x10, 4),
                le(b, ra + 0x14, 2),
                le(b, ra + 0x16, 2),
                le(b, ra + 0x18, 8),
                le(b, ra + 0x20, 4),
                le(b, ra + 0x24, 2),
                le(b, ra + 0x26, 2),
                le(b, ra + 0x28, 4)
            );
        }
        let mut kinds = std::collections::BTreeMap::new();
        for page in all.chunks(4096) {
            let k = if page.iter().all(|&x| x == 0xFF) {
                "ff".to_string()
            } else if page.iter().all(|&x| x == 0) {
                "zero".to_string()
            } else {
                String::from_utf8_lossy(&page[..4]).into_owned()
            };
            *kinds.entry(k).or_insert(0) += 1;
        }
        println!("  pages: {kinds:?}");
        let v = mount_writable(t.clone(), WriteOptions::default());
        if let Err(e) = &v {
            println!("  writable mount: {e}");
        }
        if let Ok(fs) = v {
            let v = fs.vol.lock().unwrap();
            let mut max = (0u64, 0u64);
            for n in 0..256u64 {
                let Ok(raw) = v.read_raw(n) else { continue };
                if &raw[..4] == b"FILE" {
                    let lsn = le(&raw, 8, 8);
                    if lsn > max.0 {
                        max = (lsn, n);
                    }
                }
            }
            println!("  highest record LSN {:#x} (record {})", max.0, max.1);
        }
    }
}
