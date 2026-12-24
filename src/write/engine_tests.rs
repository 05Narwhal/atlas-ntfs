// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writable mount over the in-memory fixture: operations, read back
//! through the reader, and the checker.

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::{NtfsWrite, WriteOptions, mount_writable};
use super::fixture::Fixture;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId, Stream};
use atlas_fs_core::io::block::{BlockSource, MemTarget};

/// What the checker says about the fixture before any write (its gaps are
/// leaks by construction); a written volume may have no problem beyond these.
pub(crate) fn assert_clean_since(t: &MemTarget, baseline: &[String]) {
    let r = crate::check::check(Arc::new(MemTarget::new(t.snapshot())));
    assert!(r.is_crash_safe(), "{:?}", r.problems);
    let new: Vec<_> = r
        .problems
        .iter()
        .filter(|p| !baseline.contains(&p.text))
        .collect();
    assert!(new.is_empty(), "{new:?}");
}

pub(crate) fn baseline() -> Vec<String> {
    let t = MemTarget::new(
        Fixture {
            nonres_mft_bitmap: true,
            ..Fixture::default()
        }
        .build(),
    );
    crate::check::check(Arc::new(t))
        .problems
        .into_iter()
        .map(|p| p.text)
        .collect()
}

pub(crate) fn opts() -> WriteOptions {
    WriteOptions {
        fixed_now: Some(133_000_000_000_000_000),
        ..WriteOptions::default()
    }
}

pub(crate) fn writable() -> (NtfsWrite, Arc<MemTarget>) {
    let t = Arc::new(MemTarget::new(
        Fixture {
            nonres_mft_bitmap: true,
            ..Fixture::default()
        }
        .build(),
    ));
    (mount_writable(t.clone(), opts()).expect("mounts"), t)
}

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

pub(crate) fn put(fs: &NtfsWrite, dir: NodeId, name: &str, bytes: &[u8]) -> NodeId {
    fs.create_file(
        dir,
        name,
        &mut &bytes[..],
        bytes.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .expect("create_file")
}

pub(crate) fn read(fs: &NtfsWrite, n: NodeId) -> Vec<u8> {
    let src = fs.open(n, Stream::Data).expect("open");
    let mut v = vec![0u8; usize::try_from(src.len()).unwrap()];
    src.read_at(0, &mut v).expect("read");
    v
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Y5 N5d: the listing drops entries of free records by a map read once, which a write
/// must drop.
#[test]
fn a_file_created_after_a_listing_is_listed() {
    let (fs, _t) = writable();
    let root = NodeId(5);
    let dir = fs
        .create_dir(root, "d", &NewTimes::default())
        .expect("create_dir");
    let count = || {
        use atlas_fs_core::fs::{DirBatch, DirProgress};
        let mut stream = fs.read_dir(dir).expect("read_dir");
        let mut batch = DirBatch::default();
        let mut n = 0;
        loop {
            batch.clear();
            let progress = stream.next_batch(&mut batch, 64).expect("batch");
            n += batch.iter().count();
            if progress == DirProgress::Done {
                return n;
            }
        }
    };
    assert_eq!(count(), 0);
    put(&fs, dir, "a", b"x");
    assert_eq!(count(), 1);
    put(&fs, dir, "b", b"y");
    assert_eq!(count(), 2);
}

#[test]
fn create_dir_and_files_read_back() {
    let (fs, t) = writable();
    let root = fs.root();
    let d = fs
        .create_dir(root, "docs", &NewTimes::default())
        .expect("dir");
    let small = put(&fs, d, "a.txt", b"hello");
    let big_bytes = pattern(100_000, 7);
    let big = put(&fs, d, "big.bin", &big_bytes);
    let empty = put(&fs, d, "empty", b"");
    assert_eq!(
        fs.lookup(root, "DOCS").unwrap(),
        Some(d),
        "found in any case"
    );
    assert_eq!(fs.lookup(d, "a.txt").unwrap(), Some(small));
    assert_eq!(read(&fs, small), b"hello");
    assert_eq!(read(&fs, big), big_bytes);
    assert_eq!(read(&fs, empty), b"");
    assert!(fs.is_dirty(), "dirty while open");
    fs.close().expect("close");
    assert!(!fs.is_dirty());
    // A fresh read mount of the bytes sees the same.
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).expect("remount");
    let d2 = again.lookup(again.root(), "docs").unwrap().expect("docs");
    let b2 = again.lookup(d2, "big.bin").unwrap().expect("big");
    let src = again.open(b2, Stream::Data).unwrap();
    let mut v = vec![0u8; 100_000];
    src.read_at(0, &mut v).unwrap();
    assert_eq!(v, big_bytes);
    assert_clean_since(&t, &baseline());
}

#[test]
fn names_are_refused_or_clash() {
    let (fs, _) = writable();
    let root = fs.root();
    put(&fs, root, "Same", b"x");
    let e = fs
        .create_file(
            root,
            "SAME",
            &mut &b"y"[..],
            1,
            &NewTimes::default(),
            &mut go,
        )
        .unwrap_err();
    assert!(matches!(e, Error::AlreadyExists { .. }), "{e:?}");
    for bad in ["a:b", "CON", "x.", "a<b", ""] {
        let e = fs.create_dir(root, bad, &NewTimes::default()).unwrap_err();
        assert!(matches!(e, Error::InvalidName { .. }), "{bad}: {e:?}");
    }
    assert!(fs.check_name(root, "fine").is_ok());
    assert!(fs.check_name(root, "same").is_err());
}

#[test]
fn many_files_grow_the_mft_and_the_folder_index() {
    let (fs, t) = writable();
    let root = fs.root();
    let d = fs.create_dir(root, "many", &NewTimes::default()).unwrap();
    let mut names = Vec::new();
    for i in 0..100 {
        let name = format!("file-number-{i:04}.txt");
        let bytes = pattern(i % 50, i as u8);
        let n = put(&fs, d, &name, &bytes);
        names.push((name, n, bytes));
    }
    for (name, n, bytes) in &names {
        assert_eq!(fs.lookup(d, name).unwrap(), Some(*n));
        assert_eq!(&read(&fs, *n), bytes);
    }
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn remove_rename_overwrite() {
    let (fs, t) = writable();
    let root = fs.root();
    let a = fs.create_dir(root, "a", &NewTimes::default()).unwrap();
    let b = fs.create_dir(root, "b", &NewTimes::default()).unwrap();
    let f = put(&fs, a, "f.txt", &pattern(5000, 1));
    // Overwrite with more data, then with less.
    fs.overwrite(
        f,
        &mut &pattern(9000, 2)[..],
        9000,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    assert_eq!(read(&fs, f), pattern(9000, 2));
    fs.overwrite(f, &mut &b"tiny"[..], 4, &NewTimes::default(), &mut go)
        .unwrap();
    assert_eq!(read(&fs, f), b"tiny");
    // Move and rename (case only too).
    fs.rename(f, b, "g.txt").unwrap();
    assert_eq!(fs.lookup(a, "f.txt").unwrap(), None);
    assert_eq!(fs.lookup(b, "g.txt").unwrap(), Some(f));
    fs.rename(f, b, "G.TXT").unwrap();
    assert_eq!(fs.lookup(b, "g.txt").unwrap(), Some(f));
    // A folder with content cannot go; an empty one can.
    assert!(matches!(fs.remove(b), Err(Error::NotEmpty)));
    fs.remove(f).unwrap();
    assert_eq!(fs.lookup(b, "g.txt").unwrap(), None);
    fs.remove(b).unwrap();
    assert_eq!(fs.lookup(root, "b").unwrap(), None);
    // A folder cannot move into itself.
    assert!(fs.rename(a, a, "a2").is_err());
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

#[test]
fn system_files_are_refused() {
    let (fs, _) = writable();
    for n in [0u64, 2, 6, 11] {
        assert!(fs.remove(NodeId(n)).is_err(), "{n}");
        assert!(fs.rename(NodeId(n), fs.root(), "x").is_err(), "{n}");
    }
    let s = fs.write_support(NodeId(6));
    assert!(!s.remove.is_yes());
}

// ---- crash cuts (design §10.3) ----

use std::sync::atomic::{AtomicI64, Ordering};

use atlas_fs_core::error::{IoContext, Result};
use atlas_fs_core::io::block::BlockTarget;

/// A target whose writes stop working after `left` of them.
pub(crate) struct Cut {
    pub inner: Arc<MemTarget>,
    pub left: AtomicI64,
    pub writes: AtomicI64,
}

impl BlockSource for Cut {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Cut {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.left.fetch_sub(1, Ordering::SeqCst) <= 0 {
            return Err(Error::io(
                IoContext::Write {
                    offset,
                    len: buf.len() as u64,
                },
                std::io::Error::other("cut"),
            ));
        }
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// With `ATLAS_NTFS_CUT_DUMP=<folder>` set, keeps the image left by a few of the cuts (the first, the
/// last and three between) as `<test name>-<cut>.img`, for Windows' own check (Y4 Z, the release bar).
fn dump_cut(n: i64, total: i64, image: &[u8]) {
    let Ok(dir) = std::env::var("ATLAS_NTFS_CUT_DUMP") else {
        return;
    };
    let picks = [0, total / 4, total / 2, total * 3 / 4, total - 1];
    if !picks.contains(&n) {
        return;
    }
    let name = std::thread::current()
        .name()
        .unwrap_or("cut")
        .replace("::", "-");
    std::fs::create_dir_all(&dir).expect("the dump folder");
    std::fs::write(format!("{dir}/{name}-{n}.img"), image).expect("a dumped image");
}

/// Runs `op` on a fresh fixture with writes cut after every count from 0 to
/// the number the whole operation makes; after each cut the bytes must be
/// crash-safe and mount.
pub(crate) fn crash_cuts(setup: impl Fn(&NtfsWrite), op: impl Fn(&NtfsWrite) -> bool) {
    crash_cuts_with(opts(), setup, op);
}

pub(crate) fn crash_cuts_with(
    options: WriteOptions,
    setup: impl Fn(&NtfsWrite),
    op: impl Fn(&NtfsWrite) -> bool,
) {
    crash_cuts_on(
        Fixture {
            nonres_mft_bitmap: true,
            ..Fixture::default()
        },
        options,
        setup,
        op,
    );
}

/// As [`crash_cuts_with`] on the volume `fixture` builds.
pub(crate) fn crash_cuts_on(
    fixture: Fixture,
    options: WriteOptions,
    setup: impl Fn(&NtfsWrite),
    op: impl Fn(&NtfsWrite) -> bool,
) {
    let base = baseline();
    let fresh = |left: i64| {
        let mem = Arc::new(MemTarget::new(fixture.build()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), options.clone()).expect("mounts");
        setup(&fs);
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        (fs, cut, mem)
    };
    let (fs, cut, _) = fresh(i64::MAX / 2);
    assert!(op(&fs), "the uncut run succeeds");
    let total = cut.writes.load(Ordering::SeqCst);
    assert!(total > 3, "an operation writes several times: {total}");

    for n in 0..total {
        let (fs, _, mem) = fresh(n);
        let ok = op(&fs);
        assert!(!ok, "cut {n} of {total} made the operation fail");
        let r = crate::check::check(Arc::new(MemTarget::new(mem.snapshot())));
        assert!(r.is_crash_safe(), "cut {n} of {total}: {:?}", r.problems);
        dump_cut(n, total, &mem.snapshot());
        let _ = base.len();
        let again =
            crate::mount(Arc::new(MemTarget::new(mem.snapshot()))).expect("mounts after a cut");
        let _ = again.read_dir(again.root()).and_then(|mut d| {
            let mut out = atlas_fs_core::fs::DirBatch::default();
            d.next_batch(&mut out, 1000)
        });
    }
}

#[test]
fn a_cut_during_create_file_never_leaves_damage() {
    crash_cuts(
        |_| {},
        |fs| {
            let d = match fs.create_dir(fs.root(), "d", &NewTimes::default()) {
                Ok(d) => d,
                Err(_) => return false,
            };
            let big = pattern(20_000, 3);
            fs.create_file(
                d,
                "big",
                &mut &big[..],
                big.len() as u64,
                &NewTimes::default(),
                &mut go,
            )
            .is_ok()
        },
    );
}

#[test]
fn a_cut_during_a_folder_push_down_never_leaves_damage() {
    crash_cuts(
        |fs| {
            let d = fs.create_dir(fs.root(), "d", &NewTimes::default()).unwrap();
            for i in 0..4 {
                put(fs, d, &format!("seed-file-with-a-long-name-{i}"), b"x");
            }
        },
        |fs| {
            let d = fs.lookup(fs.root(), "d").unwrap().unwrap();
            // Enough names to push the root down into a block.
            for i in 0..12 {
                let name = format!("added-file-with-a-long-name-{i:02}");
                if fs
                    .create_file(d, &name, &mut &b"y"[..], 1, &NewTimes::default(), &mut go)
                    .is_err()
                {
                    return false;
                }
            }
            true
        },
    );
}

#[test]
fn a_cut_during_remove_rename_and_overwrite_never_leaves_damage() {
    crash_cuts(
        |fs| {
            let a = fs.create_dir(fs.root(), "a", &NewTimes::default()).unwrap();
            fs.create_dir(fs.root(), "b", &NewTimes::default()).unwrap();
            put(fs, a, "f", &pattern(6000, 9));
            put(fs, a, "g", b"small");
        },
        |fs| {
            let root = fs.root();
            let a = fs.lookup(root, "a").unwrap().unwrap();
            let b = fs.lookup(root, "b").unwrap().unwrap();
            let f = fs.lookup(a, "f").unwrap().unwrap();
            let g = fs.lookup(a, "g").unwrap().unwrap();
            let nine = pattern(9000, 1);
            fs.overwrite(f, &mut &nine[..], 9000, &NewTimes::default(), &mut go)
                .is_ok()
                && fs.rename(f, b, "moved").is_ok()
                && fs.remove(g).is_ok()
        },
    );
}

/// Writes a tree into the image named by `Y3_N3_IMAGE` (made by `mkntfs`) and
/// a manifest of `path<TAB>length<TAB>sha256` to `Y3_N3_IMAGE.manifest`, for
/// `ntfsfix -n`, `ntfsls` and `ntfscat` to check from WSL.
#[test]
#[ignore = "needs an image made by mkntfs: set Y3_N3_IMAGE"]
fn write_into_a_mkntfs_image() {
    use sha2::{Digest, Sha256};
    let Ok(path) = std::env::var("Y3_N3_IMAGE") else {
        return;
    };
    let target = Arc::new(
        atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).expect("opens"),
    );
    let fs = mount_writable(target, WriteOptions::default()).expect("mounts writable");
    let mut manifest = String::new();
    let mut note = |p: &str, bytes: &[u8]| {
        let mut h = Sha256::new();
        h.update(bytes);
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        manifest.push_str(&format!("{p}\t{}\t{hex}\n", bytes.len()));
    };
    let root = fs.root();
    let docs = fs.create_dir(root, "docs", &NewTimes::default()).unwrap();
    let many = fs.create_dir(root, "many", &NewTimes::default()).unwrap();
    for (name, len, seed) in [
        ("small.txt", 20, 1u8),
        ("medium.bin", 5000, 2),
        ("big.bin", 3_000_000, 3),
    ] {
        let b = pattern(len, seed);
        put(&fs, docs, name, &b);
        note(&format!("docs/{name}"), &b);
    }
    // Enough names for a multi-level folder index, and enough files to grow `$MFT`.
    for i in 0..2500 {
        let name = format!("a-fairly-long-file-name-number-{i:05}.txt");
        let b = pattern(i % 700, i as u8);
        put(&fs, many, &name, &b);
        if i % 3 == 0 {
            fs.remove(fs.lookup(many, &name).unwrap().unwrap()).unwrap();
        } else {
            note(&format!("many/{name}"), &b);
        }
    }
    let f = fs.lookup(docs, "medium.bin").unwrap().unwrap();
    let nb = pattern(70_000, 9);
    fs.overwrite(
        f,
        &mut &nb[..],
        nb.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    fs.rename(f, root, "moved-medium.bin").unwrap();
    manifest = manifest.replace("docs/medium.bin\t5000", "moved-medium.bin\t70000");
    let mut h = Sha256::new();
    h.update(&nb);
    let new_hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let lines: Vec<String> = manifest
        .lines()
        .map(|l| {
            if l.starts_with("moved-medium.bin") {
                format!("moved-medium.bin\t70000\t{new_hex}")
            } else {
                l.to_owned()
            }
        })
        .collect();
    fs.close().unwrap();
    std::fs::write(format!("{path}.manifest"), lines.join("\n") + "\n").unwrap();
}

/// Our checker over the image `Y3_N3_IMAGE` (after the test above wrote it).
#[test]
#[ignore = "needs the image the write test made: set Y3_N3_IMAGE"]
fn check_the_written_image() {
    let Ok(path) = std::env::var("Y3_N3_IMAGE") else {
        return;
    };
    let src =
        atlas_fs_core::io::file::FileSource::open(std::path::Path::new(&path)).expect("opens");
    let r = crate::check::check(Arc::new(src));
    assert!(
        r.is_clean(),
        "{:?} (truncated: {})",
        r.problems,
        r.truncated
    );
}

#[test]
fn a_non_resident_folder_bitmap_survives_every_cut() {
    // The bitmap of a folder index moves out of the record at once.
    let o = WriteOptions {
        resident_bitmap_max: Some(0),
        ..opts()
    };
    crash_cuts_with(
        o,
        |fs| {
            let d = fs.create_dir(fs.root(), "d", &NewTimes::default()).unwrap();
            for i in 0..4 {
                put(fs, d, &format!("seed-file-with-a-long-name-{i}"), b"x");
            }
        },
        |fs| {
            let d = fs.lookup(fs.root(), "d").unwrap().unwrap();
            for i in 0..14 {
                let name = format!("added-file-with-a-long-name-{i:02}");
                if fs
                    .create_file(d, &name, &mut &b"y"[..], 1, &NewTimes::default(), &mut go)
                    .is_err()
                {
                    return false;
                }
            }
            true
        },
    );
}

#[test]
fn dos_names_come_as_pairs_and_combined_names() {
    let (fs, t) = writable();
    fs.lock().dos_names = true;
    let root = fs.root();
    let d = fs
        .create_dir(root, "A Folder With A Long Name", &NewTimes::default())
        .unwrap();
    let f = put(&fs, d, "A long file name.txt", b"data");
    let short = put(&fs, d, "SHORT.TXT", b"x");
    let lower = put(&fs, d, "lower.txt", b"y");
    // Listed once each, found by every name.
    assert_eq!(fs.lookup(d, "a long file name.txt").unwrap(), Some(f));
    assert_eq!(fs.lookup(d, "ALONGF~1.TXT").unwrap(), Some(f));
    assert_eq!(fs.lookup(d, "short.txt").unwrap(), Some(short));
    assert_eq!(fs.lookup(d, "LOWER.TXT").unwrap(), Some(lower));
    // Case-only rename, a move, and a remove that takes both entries.
    fs.rename(f, d, "A LONG FILE NAME.txt").unwrap();
    assert_eq!(fs.lookup(d, "alongf~1.txt").unwrap(), Some(f));
    fs.rename(f, root, "Moved Long Name.txt").unwrap();
    assert_eq!(fs.lookup(d, "ALONGF~1.TXT").unwrap(), None);
    assert!(fs.lookup(root, "MOVEDL~1.TXT").unwrap().is_some());
    fs.remove(f).unwrap();
    assert_eq!(fs.lookup(root, "MOVEDL~1.TXT").unwrap(), None);
    // A second long name that shortens the same way gets the next number.
    let a = put(&fs, d, "Same Prefix One.txt", b"1");
    let b = put(&fs, d, "Same Prefix Two.txt", b"2");
    assert_eq!(fs.lookup(d, "SAMEPR~1.TXT").unwrap(), Some(a));
    assert_eq!(fs.lookup(d, "SAMEPR~2.TXT").unwrap(), Some(b));
    fs.close().unwrap();
    assert_clean_since(&t, &baseline());
}

/// A file in a badly fragmented volume: its runs need an attribute list and
/// extension records. Image from `mkntfs` (about 8 MiB, 4 KiB clusters) named
/// by `Y3_N3_IMAGE2`; the manifest goes next to it as in the test above.
#[test]
#[ignore = "needs a small image made by mkntfs: set Y3_N3_IMAGE2"]
fn write_a_fragmented_file_with_an_attribute_list() {
    use sha2::{Digest, Sha256};
    let Ok(path) = std::env::var("Y3_N3_IMAGE2") else {
        return;
    };
    let target = Arc::new(
        atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).expect("opens"),
    );
    let fs = mount_writable(target, WriteOptions::default()).expect("mounts writable");
    let root = fs.root();
    let hex = |b: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(b);
        h.finalize().iter().map(|x| format!("{x:02x}")).collect()
    };
    let mut manifest = String::new();
    let d = fs.create_dir(root, "frag", &NewTimes::default()).unwrap();
    let mut files = Vec::new();
    for i in 0..400 {
        let name = format!("f{i:04}");
        let b = pattern(8192, i as u8);
        files.push((name.clone(), put(&fs, d, &name, &b), b));
    }
    // Take the rest of the free space, then free every other file: the only
    // free clusters are 320 holes of two clusters.
    let free = fs.info().free_bytes.expect("free space");
    let filler_len = usize::try_from(free).unwrap() - 8 * 4096;
    let filler = pattern(filler_len, 5);
    put(&fs, root, "filler", &filler);
    manifest.push_str(&format!("filler\t{}\t{}\n", filler.len(), hex(&filler)));
    for (i, (name, n, b)) in files.iter().enumerate() {
        if i % 2 == 1 {
            fs.remove(*n).unwrap();
        } else {
            manifest.push_str(&format!("frag/{name}\t{}\t{}\n", b.len(), hex(b)));
        }
    }
    let big = pattern(1_400_000, 1);
    let n = put(&fs, d, "big", &big);
    assert_eq!(read(&fs, n), big);
    fs.remove(n).unwrap();
    assert_eq!(fs.lookup(d, "big").unwrap(), None);
    let big2 = pattern(1_400_000, 2);
    let n = put(&fs, d, "big", &big2);
    assert_eq!(read(&fs, n), big2);
    let small = pattern(100_000, 3);
    fs.overwrite(
        n,
        &mut &small[..],
        small.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    assert_eq!(read(&fs, n), small);
    manifest.push_str(&format!("frag/big\t{}\t{}\n", small.len(), hex(&small)));
    fs.close().unwrap();
    std::fs::write(format!("{path}.manifest"), manifest).unwrap();
}

/// Copies Windows-made base VHDs into the chkdsk queue and writes into the
/// copies with the engine: a multi-level folder, a drained folder, deletes,
/// an overwrite and a move, 8.3 pairs where the base makes them. Each image
/// gets an `<name>.expect.json` for `check-ntfs.ps1`.
/// `Y3_N3_QUEUE=<queue dir> Y3_N3_BASES=<bases dir>`.
#[test]
#[ignore = "needs the Windows-made bases: set Y3_N3_BASES and Y3_N3_QUEUE"]
fn write_into_copies_of_windows_bases() {
    use atlas_fs_core::io::block::WritableSlice;
    use sha2::{Digest, Sha256};
    let (Ok(bases), Ok(queue)) = (std::env::var("Y3_N3_BASES"), std::env::var("Y3_N3_QUEUE"))
    else {
        return;
    };
    let hex = |b: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(b);
        h.finalize().iter().map(|x| format!("{x:02x}")).collect()
    };
    for base in ["base-4k", "base-64k", "8dot3-off"] {
        let src = std::path::Path::new(&bases).join(format!("{base}.vhd"));
        let dst = std::path::Path::new(&queue).join(format!("n3-{base}.vhd"));
        std::fs::copy(&src, &dst).expect("copies the base");
        let file = std::fs::read(&dst).expect("reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
        let bps = u64::from(u16::from_le_bytes(
            file[at + 0x0B..at + 0x0D].try_into().unwrap(),
        ));
        let len = (sectors + 1) * bps;
        drop(file);
        let whole = Arc::new(atlas_fs_core::io::file::FileTarget::open(&dst).expect("opens"));
        let part = Arc::new(WritableSlice::new(whole, at as u64, len).expect("slice"));
        let fs = mount_writable(part, WriteOptions::default())
            .expect("a Windows volume mounts for writing");
        let root = fs.root();
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let docs = fs
            .create_dir(root, "Documents and Reports", &NewTimes::default())
            .unwrap();
        for (name, len, seed) in [
            ("Read Me.txt", 40, 1u8),
            ("Quarterly Report 2026.bin", 6000, 2),
            ("big.bin", 2_500_000, 3),
        ] {
            let b = pattern(len, seed);
            put(&fs, docs, name, &b);
            files.push((format!("Documents and Reports/{name}"), b));
        }
        let many = fs.create_dir(root, "many", &NewTimes::default()).unwrap();
        for i in 0..900 {
            let name = format!("a-fairly-long-file-name-number-{i:05}.txt");
            let b = pattern(i % 900, i as u8);
            put(&fs, many, &name, &b);
            if i % 3 == 0 {
                fs.remove(fs.lookup(many, &name).unwrap().unwrap()).unwrap();
            } else {
                files.push((format!("many/{name}"), b));
            }
        }
        let drain = fs
            .create_dir(root, "drained", &NewTimes::default())
            .unwrap();
        for i in 0..300 {
            put(
                &fs,
                drain,
                &format!("temporary-file-with-a-long-name-{i:04}.tmp"),
                b"t",
            );
        }
        for i in 0..300 {
            let n = fs
                .lookup(
                    drain,
                    &format!("temporary-file-with-a-long-name-{i:04}.tmp"),
                )
                .unwrap()
                .unwrap();
            fs.remove(n).unwrap();
        }
        let f = fs
            .lookup(docs, "Quarterly Report 2026.bin")
            .unwrap()
            .unwrap();
        let nb = pattern(70_000, 9);
        fs.overwrite(
            f,
            &mut &nb[..],
            nb.len() as u64,
            &NewTimes::default(),
            &mut go,
        )
        .unwrap();
        fs.rename(f, root, "Moved Quarterly Report.bin").unwrap();
        files.retain(|(p, _)| p != "Documents and Reports/Quarterly Report 2026.bin");
        files.push(("Moved Quarterly Report.bin".into(), nb));
        fs.close().unwrap();
        let entries: Vec<String> = files
            .iter()
            .map(|(p, b)| {
                format!(
                    "{{ \"path\": \"{p}\", \"size\": {}, \"sha256\": \"{}\" }}",
                    b.len(),
                    hex(b)
                )
            })
            .collect();
        let json = format!(
            "{{\n  \"name\": \"n3-{base}\",\n  \"unit\": \"N3\",\n  \"note\": \"written by atlas-ntfs write::engine into a copy of {base}: multi-level folder, a drained folder, deletes, an overwrite and a move (pairs of 8.3 names where the base makes them)\",\n  \"files\": [\n    {}\n  ]\n}}\n",
            entries.join(",\n    ")
        );
        std::fs::write(dst.with_extension("expect.json"), json).unwrap();
    }
}

/// Prints record 0 of the NTFS volume in a VHD (`Y3_N3_VHD`), to look at
/// what `$MFT` growth left.
#[test]
#[ignore = "needs a VHD: set Y3_N3_VHD"]
#[allow(clippy::print_stdout)]
fn dump_mft_record() {
    use crate::write::record::{Rec, Value};
    let Ok(path) = std::env::var("Y3_N3_VHD") else {
        return;
    };
    let file = std::fs::read(path).expect("reads");
    let at = 65536;
    let fs = crate::mount(Arc::new(atlas_fs_core::io::block::MemSource::new(
        file[at..].to_vec(),
    )))
    .expect("mounts");
    let rs = fs.geo.record_size as usize;
    let mut raw = vec![0u8; rs];
    fs.mft.read_at(0, &mut raw).expect("record 0");
    let rec = Rec::parse(&mut raw, 0).expect("parses");
    println!(
        "record size {rs}, cluster {}, links {}",
        fs.geo.cluster_size, rec.links
    );
    println!("raw header {:02x?}", &raw[..0x30]);
    for a in &rec.attrs {
        println!("encoded {:#x}: {:02x?}", a.ty, a.encode().unwrap());
    }
    for a in &rec.attrs {
        match &a.value {
            Value::Resident { data, .. } => {
                println!("{:#x} resident {} bytes id {}", a.ty, data.len(), a.id)
            }
            Value::NonResident(n) => println!(
                "{:#x} nonres id {} start_vcn {} alloc {} real {} runs {}: {:?}",
                a.ty,
                a.id,
                n.start_vcn,
                n.allocated,
                n.real,
                n.runs.len(),
                n.runs
                    .iter()
                    .take(12)
                    .map(|r| (r.vcn, r.len, r.lcn))
                    .collect::<Vec<_>>()
            ),
        }
    }
}

/// Design §4.1 (N7): the writer never writes `$LogFile`, in either clean
/// form. Windows rejects a log that was emptied for it.
#[test]
fn no_operation_ever_writes_the_log() {
    use super::fixture::clean_log;
    for log in [clean_log(), vec![0xFF; clean_log().len()]] {
        let image = Fixture {
            nonres_mft_bitmap: true,
            log: log.clone(),
            ..Fixture::default()
        }
        .build();
        let at = image
            .windows(log.len())
            .position(|w| w == log)
            .expect("the log is in the image");
        let t = Arc::new(MemTarget::new(image));
        let fs = mount_writable(t.clone(), opts()).expect("mounts");
        let root = fs.root();
        let d = fs.create_dir(root, "d", &NewTimes::default()).expect("dir");
        let f = put(&fs, d, "a.bin", &pattern(50_000, 3));
        fs.remove(f).expect("remove");
        fs.close().expect("close");
        assert_eq!(&t.snapshot()[at..at + log.len()], &log[..]);
        mount_writable(Arc::new(MemTarget::new(t.snapshot())), opts()).expect("mounts again");
    }
}
