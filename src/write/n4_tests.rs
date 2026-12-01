// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Unit N4 on the writable mount: hard links, named streams, links to other
//! paths, object ids. Per operation a valid, a refused or damaged, and a
//! crash-cut test.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::engine::{NtfsWrite, mount_writable};
use super::engine_tests::{Cut, opts, put, read};
use super::fixture::Fixture;
use super::links;
use super::names::NameValue;
use crate::Ntfs;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId, Stream};
use atlas_fs_core::io::block::MemTarget;

pub(super) fn fixture() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
}

/// Room for a file with many names or large streams.
pub(super) fn big() -> Fixture {
    Fixture {
        clusters: 8192,
        ..fixture()
    }
}

pub(super) fn mounted(f: &Fixture) -> (NtfsWrite, Arc<MemTarget>) {
    let t = Arc::new(MemTarget::new(f.build()));
    (mount_writable(t.clone(), opts()).expect("mounts"), t)
}

/// No problem beyond those the fixture has before any write.
pub(super) fn assert_clean(f: &Fixture, t: &MemTarget) {
    let base: Vec<String> = crate::check::check(Arc::new(MemTarget::new(f.build())))
        .problems
        .into_iter()
        .map(|p| p.text)
        .collect();
    let r = crate::check::check(Arc::new(MemTarget::new(t.snapshot())));
    let new: Vec<_> = r
        .problems
        .iter()
        .filter(|p| !base.contains(&p.text))
        .collect();
    assert!(new.is_empty(), "{new:?}");
}

/// Every write of `op` cut in turn: after each cut the checker reports no
/// damage, the bytes mount and `verify` holds; after the whole operation the
/// checker reports nothing new.
pub(super) fn cuts(
    f: &Fixture,
    setup: impl Fn(&NtfsWrite),
    op: impl Fn(&NtfsWrite) -> bool,
    verify: impl Fn(&Ntfs, usize),
) {
    let fresh = |left: i64| {
        let mem = Arc::new(MemTarget::new(f.build()));
        let cut = Arc::new(Cut {
            inner: mem.clone(),
            left: AtomicI64::new(i64::MAX / 2),
            writes: AtomicI64::new(0),
        });
        let fs = mount_writable(cut.clone(), opts()).expect("mounts");
        setup(&fs);
        cut.writes.store(0, Ordering::SeqCst);
        cut.left.store(left, Ordering::SeqCst);
        (fs, cut, mem)
    };
    let (fs, cut, mem) = fresh(i64::MAX / 2);
    assert!(op(&fs), "the uncut run succeeds");
    let total = cut.writes.load(Ordering::SeqCst);
    // A record and a folder's root at least.
    assert!(total > 1, "an operation writes several times: {total}");
    verify(
        &crate::mount(Arc::new(MemTarget::new(mem.snapshot()))).expect("mounts"),
        usize::try_from(total).unwrap(),
    );
    fs.close().expect("close");
    assert_clean(f, &mem);
    for n in 0..total {
        let (fs, _, mem) = fresh(n);
        assert!(!op(&fs), "cut {n} of {total} made the operation fail");
        let r = crate::check::check(Arc::new(MemTarget::new(mem.snapshot())));
        assert!(r.is_crash_safe(), "cut {n} of {total}: {:?}", r.problems);
        let again =
            crate::mount(Arc::new(MemTarget::new(mem.snapshot()))).expect("mounts after a cut");
        verify(&again, usize::try_from(n).unwrap());
    }
}

pub(super) fn find(fs: &dyn FileSystem, path: &str) -> Option<NodeId> {
    let mut at = fs.root();
    for part in path.split('/') {
        at = fs.lookup(at, part).expect("lookup")?;
    }
    Some(at)
}

pub(super) fn content(fs: &dyn FileSystem, n: NodeId) -> Vec<u8> {
    let src = fs.open(n, Stream::Data).expect("open");
    let mut v = vec![0u8; usize::try_from(src.len()).unwrap()];
    atlas_fs_core::io::block::BlockSource::read_at(&*src, 0, &mut v).expect("read");
    v
}

/// The link count in the record header.
pub(super) fn header_links(fs: &NtfsWrite, n: NodeId) -> u16 {
    let raw = fs.lock().read_raw(n.0).unwrap();
    u16::from_le_bytes([raw[0x12], raw[0x13]])
}

fn names_of(fs: &NtfsWrite, n: NodeId) -> Vec<NameValue> {
    let l = fs.lock().load_file(n.0).unwrap();
    links::names_of(&l.rec)
        .unwrap()
        .into_iter()
        .map(|(_, v)| v)
        .collect()
}

fn extension_count(fs: &NtfsWrite, n: NodeId) -> usize {
    fs.lock().load_file(n.0).unwrap().exts.len()
}

pub(super) fn dir(fs: &dyn FileSystemWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_dir(parent, name, &NewTimes::default())
        .expect("create_dir")
}

fn payload() -> Vec<u8> {
    (0..5000u32).map(|i| (i * 7) as u8).collect()
}

// ---- hard links ----

#[test]
fn a_link_is_one_file_under_two_names() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let a = dir(&fs, root, "a");
    let file = put(&fs, a, "one.bin", &payload());
    fs.link(file, root, "two.bin").unwrap();
    assert_eq!(find(&fs, "two.bin"), Some(file));
    assert_eq!(find(&fs, "a/one.bin"), Some(file));
    assert_eq!(header_links(&fs, file), 2);
    let names = names_of(&fs, file);
    assert!(names.iter().all(|n| n.real == 5000 && n.allocated > 0));
    assert_eq!(names.iter().filter(|n| n.namespace == 0).count(), 2);
    // New data is seen under both names, with the sizes in both entries.
    fs.overwrite(
        file,
        &mut &b"short"[..],
        5,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
    assert_eq!(read(&fs, file), b"short");
    assert!(names_of(&fs, file).iter().all(|n| n.real == 5));
    // The same name in two folders keeps its own entry each.
    let b = dir(&fs, root, "b");
    fs.link(file, b, "one.bin").unwrap();
    fs.overwrite(
        file,
        &mut &b"again!"[..],
        6,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
    assert_eq!(header_links(&fs, file), 3);
    fs.close().unwrap();
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    for path in ["a/one.bin", "two.bin", "b/one.bin"] {
        assert_eq!(content(&again, find(&again, path).unwrap()), b"again!");
    }
    assert_clean(&f, &t);
}

#[test]
fn removing_names_keeps_the_file_until_the_last() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let a = dir(&fs, root, "a");
    let file = put(&fs, a, "one.bin", &payload());
    fs.link(file, root, "two.bin").unwrap();
    // `remove` and `rename` are given no name: refused, nothing changes.
    assert!(matches!(fs.remove(file), Err(Error::ReadOnly { .. })));
    assert!(fs.rename(file, root, "three").is_err());
    let s = fs.write_support(file);
    assert!(s.remove.is_yes() && !s.rename.is_yes());
    // The name that goes is the one asked for.
    fs.remove_name(a, "ONE.bin").unwrap();
    assert_eq!(find(&fs, "a/one.bin"), None);
    assert_eq!(find(&fs, "two.bin"), Some(file));
    assert_eq!(header_links(&fs, file), 1);
    assert_eq!(content(&fs, file), payload());
    // One name again: it can be renamed, and its removal takes the file.
    fs.rename(file, a, "back.bin").unwrap();
    assert!(matches!(
        fs.remove_name(root, "two.bin"),
        Err(Error::NotFound { .. })
    ));
    fs.remove_name(a, "back.bin").unwrap();
    assert!(fs.metadata(file).is_err());
    // A folder goes by its name too, empty ones only.
    let b = dir(&fs, root, "b");
    put(&fs, b, "inside", b"x");
    assert!(matches!(fs.remove_name(root, "b"), Err(Error::NotEmpty)));
    fs.remove_name(b, "inside").unwrap();
    fs.remove_name(root, "b").unwrap();
    assert_eq!(find(&fs, "b"), None);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn links_are_refused_where_ntfs_has_none() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let d = dir(&fs, root, "d");
    let file = put(&fs, root, "file", b"x");
    put(&fs, root, "taken", b"y");
    let before = t.snapshot();
    assert!(matches!(fs.link(d, root, "d2"), Err(Error::Unsupported(_))));
    assert!(matches!(
        fs.link(file, root, "TAKEN"),
        Err(Error::AlreadyExists { .. })
    ));
    assert!(matches!(
        fs.link(file, root, "a:b"),
        Err(Error::InvalidName { .. })
    ));
    assert!(fs.link(file, file, "under-a-file").is_err());
    assert!(fs.link(NodeId(6), root, "bitmap").is_err());
    assert!(fs.link(NodeId(11), root, "extend").is_err());
    assert!(fs.link(NodeId(9999), root, "nothing").is_err());
    assert!(fs.remove_name(root, "").is_err());
    assert!(fs.remove_name(root, &"x".repeat(300)).is_err());
    assert!(fs.remove_name(root, "$Extend").is_err());
    assert_eq!(t.snapshot(), before, "a refusal writes nothing");
}

#[test]
fn a_name_that_leads_to_another_file_is_damage_and_nothing_is_written() {
    use super::index::Entry;
    use super::record::file_ref;
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let a = put(&fs, root, "a", b"aaa");
    let b = put(&fs, root, "b", b"bbb");
    // The entry "a" now names b's record (a damaged folder).
    {
        let mut v = fs.lock();
        let seq = v.load_file(b.0).unwrap().rec.seq;
        v.transact(&fs.reader, |v| {
            let key = super::ops::name_key(&"a".encode_utf16().collect::<Vec<_>>());
            let d = v.dir(root.0)?;
            let mut e: Entry = d.w.get(&key)?.expect("entry");
            e.head = file_ref(b.0, seq);
            assert!(d.w.replace(e)?);
            d.adds = true;
            Ok(())
        })
        .unwrap();
    }
    let before = t.snapshot();
    // b has no name "a": the entry is not taken as one of its names.
    assert!(fs.remove_name(root, "a").is_err());
    // a's own name cannot be removed or moved: the entry is not its own.
    assert!(fs.remove(a).is_err());
    assert!(fs.rename(a, root, "c").is_err());
    assert_eq!(t.snapshot(), before);
}

#[test]
fn names_past_a_record_go_to_extension_records_up_to_the_limit() {
    let f = big();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let d = dir(&fs, root, "d");
    let file = put(&fs, root, "f", &payload());
    for i in 1..links::MAX_LINKS {
        fs.link(file, d, &format!("l{i}"))
            .unwrap_or_else(|e| panic!("link {i}: {e}"));
    }
    assert_eq!(header_links(&fs, file), 1024);
    assert!(extension_count(&fs, file) > 50);
    let e = fs.link(file, d, "one-more").unwrap_err();
    assert!(
        matches!(
            e,
            Error::NoSpace {
                what: "too many links",
                ..
            }
        ),
        "{e:?}"
    );
    // The file still reads, takes new data and gives names up.
    assert_eq!(content(&fs, file), payload());
    fs.overwrite(file, &mut &b"new"[..], 3, &NewTimes::default(), &mut |_| {
        ControlFlow::Continue(())
    })
    .unwrap();
    for i in 1..40 {
        fs.remove_name(d, &format!("l{i}")).unwrap();
    }
    fs.link(file, d, "again").unwrap();
    assert_eq!(header_links(&fs, file), 1024 - 39 + 1);
    fs.close().unwrap();
    let again = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    assert_eq!(content(&again, find(&again, "d/l1000").unwrap()), b"new");
    assert_clean(&f, &t);
}

/// A file `f` with the root's `f` and `n` more names in the folder `d`.
fn with_links(fs: &NtfsWrite, n: usize) {
    let d = dir(fs, fs.root(), "d");
    let file = put(fs, fs.root(), "f", &payload());
    for i in 0..n {
        fs.link(file, d, &format!("a-hard-link-with-a-long-name-{i:02}"))
            .unwrap();
    }
}

fn still_there(again: &Ntfs) {
    let n = find(again, "f").expect("the first name stays");
    assert_eq!(content(again, n), payload());
}

#[test]
fn a_cut_during_link_never_leaves_damage() {
    // In one record, then into extension records and a non-resident list,
    // then with extension records there already.
    for have in [0usize, 4, 5, 6, 30] {
        cuts(
            &big(),
            |fs| with_links(fs, have),
            |fs| {
                let file = find(fs, "f").unwrap();
                fs.link(file, fs.root(), "the-new-one").is_ok()
            },
            |again, _| still_there(again),
        );
    }
}

#[test]
fn a_cut_during_remove_name_never_leaves_damage() {
    for have in [1usize, 5, 30] {
        cuts(
            &big(),
            |fs| with_links(fs, have),
            |fs| {
                let d = find(fs, "d").unwrap();
                fs.remove_name(d, "a-hard-link-with-a-long-name-00").is_ok()
            },
            |again, _| still_there(again),
        );
    }
    // The last name: the file goes.
    cuts(
        &big(),
        |fs| with_links(fs, 0),
        |fs| fs.remove_name(fs.root(), "f").is_ok(),
        |_, _| {},
    );
}

#[test]
fn a_cut_during_a_rewrite_of_a_file_in_several_records_never_loses_it() {
    let new: Vec<u8> = vec![0x5A; 9000];
    let want = new.clone();
    cuts(
        &big(),
        |fs| with_links(fs, 12),
        |fs| {
            let file = find(fs, "f").unwrap();
            fs.overwrite(
                file,
                &mut &new[..],
                new.len() as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .is_ok()
        },
        move |again, _| {
            let n = find(again, "f").expect("the file stays");
            let got = content(again, n);
            assert!(got == payload() || got == want, "old or new content");
        },
    );
}

#[test]
fn links_work_in_a_batch() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    fs.batch(&mut |w| {
        let d = dir(w, root, "d");
        let file = w.create_file(
            d,
            "f",
            &mut &b"data"[..],
            4,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )?;
        w.link(file, root, "g")?;
        w.remove_name(d, "f")
    })
    .unwrap();
    assert_eq!(content(&fs, find(&fs, "g").unwrap()), b"data");
    assert_eq!(find(&fs, "d/f"), None);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

/// Our checker over Windows-made VHDs, read into memory:
/// `Y3_Z_CHECK_VHDS="a.vhd;b.vhd" cargo test --lib check_windows_images -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_Z_CHECK_VHDS"]
#[allow(clippy::print_stdout)]
fn check_windows_images() {
    let Ok(list) = std::env::var("Y3_Z_CHECK_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
        let end = at + usize::try_from((sectors + 1) * 512).unwrap();
        let r = crate::check::check(Arc::new(MemTarget::new(file[at..end].to_vec())));
        println!("{path}: {} problem(s)", r.problems.len());
        for p in &r.problems {
            println!("  {:?} {}", p.kind, p.text);
        }
    }
}
