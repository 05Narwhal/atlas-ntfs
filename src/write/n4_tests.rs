// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
use super::record::{Attr, Value, file_ref};
use crate::Ntfs;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId, NodeKind,
    Stream,
};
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
    // A change that stays in one record is one write.
    assert!(total >= 1, "the operation writes: {total}");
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
    // A DOS short name beside a long one is not another link.
    assert_eq!(fs.link_count(file).unwrap(), Some(2));
    assert_eq!(fs.link_count(a).unwrap(), Some(1));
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
fn one_name_of_a_linked_file_is_renamed_and_the_others_stay() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    // With 8.3 names: the first name has a DOS partner, a link has none.
    fs.lock().dos_names = true;
    let root = fs.root();
    let a = dir(&fs, root, "a");
    let file = put(&fs, a, "the first name.bin", &payload());
    fs.link(file, root, "second.bin").unwrap();
    assert!(matches!(
        fs.write_support(file).rename,
        atlas_fs_core::fs::Allowed::Yes
    ));
    // By node there is no telling which name is meant.
    assert!(matches!(
        fs.rename(file, root, "x.bin"),
        Err(Error::ReadOnly { .. })
    ));

    fs.rename_name(a, "the first name.bin", a, "another long name.bin")
        .unwrap();
    assert_eq!(find(&fs, "a/the first name.bin"), None);
    assert_eq!(find(&fs, "a/another long name.bin"), Some(file));
    assert_eq!(find(&fs, "second.bin"), Some(file));
    assert_eq!(header_links(&fs, file), 3, "two names and one short name");

    fs.rename_name(root, "second.bin", a, "moved.bin").unwrap();
    fs.rename_name(a, "moved.bin", a, "MOVED.bin").unwrap();
    assert_eq!(find(&fs, "second.bin"), None);
    assert_eq!(find(&fs, "a/another long name.bin"), Some(file));
    // One short name in all, on the name that had it: Windows allows no second.
    let mut shape: Vec<(String, u8)> = names_of(&fs, file)
        .iter()
        .map(|n| (String::from_utf16_lossy(&n.name), n.namespace))
        .collect();
    shape.sort();
    assert_eq!(
        shape,
        [
            ("ANOTHE~1.BIN".to_owned(), super::dos::DOS),
            ("MOVED.bin".to_owned(), super::dos::NO_DOS_NAMESPACE),
            ("another long name.bin".to_owned(), super::dos::WIN32),
        ]
    );
    assert!(matches!(
        fs.rename_name(a, "MOVED.bin", a, "another long name.bin"),
        Err(Error::AlreadyExists { .. })
    ));
    assert!(matches!(
        fs.rename_name(a, "not there", a, "x"),
        Err(Error::NotFound { .. })
    ));
    // In a batch, and a folder by its name.
    fs.batch(&mut |w| w.rename_name(a, "MOVED.bin", root, "back.bin"))
        .unwrap();
    fs.rename_name(root, "a", root, "folder").unwrap();
    assert_eq!(find(&fs, "back.bin"), Some(file));
    assert_eq!(content(&*fs.read(), file), payload());
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn the_check_reports_a_second_short_name() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    fs.lock().dos_names = true;
    let root = fs.root();
    let file = put(&fs, root, "the first name.bin", &payload());
    fs.link(file, root, "second.bin").unwrap();
    fs.close().unwrap();
    assert_clean(&f, &t);
    // The second name is made a short one too, in the record and nowhere else.
    {
        let mut v = fs.lock();
        v.transact(&fs.reader, |v| {
            for a in &mut v.file(file.0)?.rec.attrs {
                if a.ty == crate::attr::FILE_NAME
                    && let Value::Resident { data, .. } = &mut a.value
                {
                    let mut name = NameValue::parse(data)?;
                    if name.namespace == super::dos::NO_DOS_NAMESPACE {
                        name.namespace = super::dos::DOS;
                        *data = name.encode();
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    }
    fs.close().unwrap();
    let report = crate::check::check(Arc::new(MemTarget::new(t.snapshot())));
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.text.contains("has 2 short names")),
        "{:?}",
        report.problems
    );
}

#[test]
fn a_cut_while_one_name_is_renamed_leaves_a_volume_that_mounts() {
    cuts(
        &fixture(),
        |fs| {
            let root = fs.root();
            let file = put(fs, root, "one.bin", &payload());
            fs.link(file, root, "two.bin").unwrap();
        },
        |fs| {
            fs.rename_name(fs.root(), "one.bin", fs.root(), "new.bin")
                .is_ok()
        },
        |fs, _| {
            // The other name is never touched.
            let file = find(fs, "two.bin").expect("two.bin");
            assert_eq!(content(fs, file), payload());
        },
    );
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
    // Both are offered: by name.
    let s = fs.write_support(file);
    assert!(s.remove.is_yes() && s.rename.is_yes() && s.links.is_yes());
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
    assert!(!fs.write_support(d).links.is_yes());
    assert!(fs.write_support(file).links.is_yes());
    assert!(fs.write_support(root).links.is_yes());
    assert!(!fs.write_support(NodeId(6)).links.is_yes());
    assert!(!fs.write_support(NodeId(6)).streams.is_yes());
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

// ---- named streams ----

pub(super) fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

pub(super) fn write_stream(
    fs: &dyn FileSystemWrite,
    n: NodeId,
    name: &str,
    bytes: &[u8],
) -> atlas_fs_core::error::Result<()> {
    fs.write_xattr(n, name, &mut &bytes[..], bytes.len() as u64, &mut go)
}

fn stream(fs: &dyn FileSystem, n: NodeId, name: &str) -> Option<Vec<u8>> {
    fs.read_xattr(n, name, 1 << 24).expect("read_xattr")
}

fn stream_names(fs: &dyn FileSystem, n: NodeId) -> Vec<String> {
    let mut v: Vec<String> = fs.xattrs(n).unwrap().into_iter().map(|x| x.name).collect();
    v.sort();
    v
}

pub(super) fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ seed.wrapping_mul(37))
        .collect()
}

#[test]
fn streams_are_written_replaced_and_removed() {
    let f = big();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let file = put(&fs, root, "f", &payload());
    let d = dir(&fs, root, "d");
    write_stream(
        &fs,
        file,
        "Zone.Identifier",
        b"[ZoneTransfer]\r\nZoneId=3\r\n",
    )
    .unwrap();
    write_stream(&fs, file, "big", &bytes(100_000, 1)).unwrap();
    write_stream(&fs, file, "empty", b"").unwrap();
    write_stream(&fs, d, "on-a-folder", &bytes(3000, 2)).unwrap();
    assert_eq!(stream_names(&fs, file), ["Zone.Identifier", "big", "empty"]);
    assert_eq!(stream(&fs, file, "big").unwrap(), bytes(100_000, 1));
    assert_eq!(stream(&fs, d, "on-a-folder").unwrap(), bytes(3000, 2));
    // A replacement in any case keeps the stored name; resident and not.
    write_stream(&fs, file, "BIG", b"now small").unwrap();
    write_stream(&fs, file, "zone.identifier", &bytes(40_000, 3)).unwrap();
    assert_eq!(stream_names(&fs, file), ["Zone.Identifier", "big", "empty"]);
    assert_eq!(stream(&fs, file, "big").unwrap(), b"now small");
    assert_eq!(
        stream(&fs, file, "Zone.Identifier").unwrap(),
        bytes(40_000, 3)
    );
    // The file's own data is as it was.
    assert_eq!(content(&fs, file), payload());
    fs.remove_xattr(file, "ZONE.identifier").unwrap();
    assert!(matches!(
        fs.remove_xattr(file, "Zone.Identifier"),
        Err(Error::NoSuchStream { .. })
    ));
    assert_eq!(stream_names(&fs, file), ["big", "empty"]);
    // The folder with a stream still takes items, and the stream stays.
    for i in 0..40 {
        put(&fs, d, &format!("a-file-with-a-long-name-{i:03}"), b"x");
    }
    assert_eq!(stream(&fs, d, "on-a-folder").unwrap(), bytes(3000, 2));
    fs.close().unwrap();
    assert_clean(&f, &t);
    // Removing the file frees the streams too.
    fs.remove(file).unwrap();
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn many_streams_go_through_an_attribute_list_up_to_the_limit() {
    let f = big();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let file = put(&fs, root, "f", &payload());
    let d = dir(&fs, root, "d");
    for i in 0..128 {
        let value = bytes(if i % 5 == 0 { 2000 } else { i }, i as u8);
        write_stream(&fs, file, &format!("s{i:03}"), &value).unwrap();
    }
    assert!(extension_count(&fs, file) > 3);
    let e = write_stream(&fs, file, "one-more", b"x").unwrap_err();
    assert!(
        matches!(
            e,
            Error::NoSpace {
                what: "too many streams",
                ..
            }
        ),
        "{e:?}"
    );
    write_stream(&fs, file, "s000", b"replaced at the limit").unwrap();
    // A folder whose record overflows still takes and loses items.
    for i in 0..30 {
        write_stream(&fs, d, &format!("folder-stream-{i}"), &bytes(100, 9)).unwrap();
    }
    for i in 0..30 {
        put(&fs, d, &format!("a-file-with-a-long-name-{i:03}"), b"x");
    }
    fs.remove(find(&fs, "d/a-file-with-a-long-name-007").unwrap())
        .unwrap();
    assert_eq!(stream(&fs, file, "s125").unwrap(), bytes(2000, 125));
    assert_eq!(stream(&fs, file, "s000").unwrap(), b"replaced at the limit");
    assert_eq!(content(&fs, file), payload());
    for i in 1..128 {
        fs.remove_xattr(file, &format!("s{i:03}")).unwrap();
    }
    assert_eq!(extension_count(&fs, file), 0, "back in one record");
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn streams_are_refused_without_a_trace() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let file = put(&fs, root, "f", b"data");
    write_stream(&fs, file, "kept", &bytes(5000, 1)).unwrap();
    fs.close().unwrap();
    let before = t.snapshot();
    for bad in ["", "a:b", "a\\b", "x\0", &"n".repeat(256)] {
        assert!(
            matches!(
                write_stream(&fs, file, bad, b"v"),
                Err(Error::InvalidName { .. })
            ),
            "{bad:?}"
        );
    }
    assert!(fs.remove_xattr(file, "").is_err(), "the unnamed stream");
    assert!(fs.remove_xattr(file, "none").is_err());
    for system in [0u64, 5, 6, 11] {
        assert!(
            write_stream(&fs, NodeId(system), "s", b"v").is_err(),
            "{system}"
        );
    }
    assert!(write_stream(&fs, NodeId(9999), "s", b"v").is_err());
    assert_eq!(t.snapshot(), before);
    // A full volume, a short reader and a cancel leave the old stream.
    let huge = bytes(600_000, 2);
    assert!(matches!(
        write_stream(&fs, file, "kept", &huge),
        Err(Error::NoSpace { .. })
    ));
    assert!(
        fs.write_xattr(file, "kept", &mut &b"short"[..], 4000, &mut go)
            .is_err()
    );
    assert!(matches!(
        fs.write_xattr(file, "kept", &mut &huge[..], 4000, &mut |_| {
            ControlFlow::Break(())
        }),
        Err(Error::Cancelled)
    ));
    assert_eq!(stream(&fs, file, "kept").unwrap(), bytes(5000, 1));
    fs.close().unwrap();
    assert_clean(&f, &t);
}

/// Every byte of the record of `path` set to a few other values in turn: `op`
/// answers with an error or does its work, and never panics.
pub(super) fn hostile_record(
    setup: impl Fn(&NtfsWrite),
    path: &str,
    op: impl Fn(&NtfsWrite, NodeId),
) {
    let f = fixture();
    let (fs, t) = mounted(&f);
    setup(&fs);
    let n = find(&fs, path).expect("the item");
    fs.close().unwrap();
    let image = t.snapshot();
    let at = {
        let raw = fs.lock().read_raw(n.0).unwrap();
        image
            .windows(raw.len())
            .position(|w| w == raw)
            .expect("the record is in the image")
    };
    for offset in 0..1024 {
        for value in [0x00u8, 0x01, 0x7F, 0xFF] {
            let mut damaged = image.clone();
            if damaged[at + offset] == value {
                continue;
            }
            damaged[at + offset] = value;
            if let Ok(w) = mount_writable(Arc::new(MemTarget::new(damaged)), opts()) {
                op(&w, n);
            }
        }
    }
}

#[test]
fn a_damaged_record_never_panics_a_stream_write() {
    hostile_record(
        |fs| {
            let file = put(fs, fs.root(), "f", b"data");
            write_stream(fs, file, "small", b"abc").unwrap();
            write_stream(fs, file, "large", &bytes(5000, 1)).unwrap();
        },
        "f",
        |fs, n| {
            let _ = write_stream(fs, n, "large", &bytes(3000, 2));
            let _ = fs.remove_xattr(n, "small");
        },
    );
}

#[test]
fn a_cut_during_write_xattr_never_leaves_damage() {
    // New and replaced, resident and not, and into an attribute list.
    for (had, old, new) in [
        (0usize, 0usize, 100usize),
        (0, 0, 20_000),
        (0, 100, 20_000),
        (0, 20_000, 30_000),
        (0, 20_000, 100),
        (6, 500, 600),
        (30, 20_000, 700),
    ] {
        let value = bytes(new, 4);
        let before = (old > 0).then(|| bytes(old, 3));
        let after = value.clone();
        cuts(
            &big(),
            |fs| {
                let file = put(fs, fs.root(), "f", &payload());
                for i in 0..had {
                    write_stream(fs, file, &format!("other{i}"), &bytes(90, i as u8)).unwrap();
                }
                if old > 0 {
                    write_stream(fs, file, "s", &bytes(old, 3)).unwrap();
                }
            },
            |fs| write_stream(fs, find(fs, "f").unwrap(), "s", &value).is_ok(),
            |again, _| {
                let file = find(again, "f").expect("the file stays");
                assert_eq!(content(again, file), payload());
                let got = stream(again, file, "s");
                assert!(got == before || got.as_ref() == Some(&after), "old or new");
                for i in 0..had {
                    let other = stream(again, file, &format!("other{i}")).expect("kept");
                    assert_eq!(other, bytes(90, i as u8));
                }
            },
        );
    }
}

#[test]
fn a_cut_during_remove_xattr_never_leaves_damage() {
    for (had, len) in [(0usize, 100usize), (0, 20_000), (30, 20_000)] {
        let value = bytes(len, 3);
        cuts(
            &big(),
            |fs| {
                let file = put(fs, fs.root(), "f", &payload());
                for i in 0..had {
                    write_stream(fs, file, &format!("other{i}"), &bytes(90, i as u8)).unwrap();
                }
                write_stream(fs, file, "s", &bytes(len, 3)).unwrap();
            },
            |fs| fs.remove_xattr(find(fs, "f").unwrap(), "s").is_ok(),
            |again, _| {
                let file = find(again, "f").expect("the file stays");
                assert_eq!(content(again, file), payload());
                let got = stream(again, file, "s");
                assert!(got.is_none() || got.as_ref() == Some(&value));
            },
        );
    }
}

#[test]
fn streams_work_in_a_batch() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    fs.batch(&mut |w| {
        let d = dir(w, root, "d");
        write_stream(w, d, "a", b"one")?;
        write_stream(w, d, "b", b"two")?;
        w.remove_xattr(d, "a")
    })
    .unwrap();
    let d = find(&fs, "d").unwrap();
    assert_eq!(stream_names(&fs, d), ["b"]);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

// ---- links to other paths, object ids ----

fn linked() -> Fixture {
    Fixture {
        obj_id: true,
        ..big()
    }
}

pub(super) fn make_link(
    fs: &dyn FileSystemWrite,
    parent: NodeId,
    name: &str,
    target: &str,
    kind: LinkKind,
) -> atlas_fs_core::error::Result<NodeId> {
    fs.create_link(parent, name, target, kind, &NewTimes::default())
}

const FILE_LINK: LinkKind = LinkKind::Symlink { directory: false };
const DIR_LINK: LinkKind = LinkKind::Symlink { directory: true };

/// The entries of `$R` (tag, record) or `$O` (record).
fn view_entries(fs: &NtfsWrite, name: &str) -> Vec<(u32, u64)> {
    let mut v = fs.lock();
    let n = if name == "$R" {
        v.reparse_index.unwrap()
    } else {
        v.objid_index.unwrap()
    };
    let mut out = Vec::new();
    v.transact(&fs.reader, |v| {
        let d = v.view_index(n, name)?;
        for e in d.w.entries(usize::MAX)? {
            out.push(if name == "$R" {
                let tag = u32::from_le_bytes(e.key[..4].try_into().unwrap());
                let file = u64::from_le_bytes(e.key[4..12].try_into().unwrap());
                (tag, file & 0xFFFF_FFFF)
            } else {
                let file = u64::from_le_bytes(e.data[..8].try_into().unwrap());
                (0, file & 0xFFFF_FFFF)
            });
        }
        Ok(())
    })
    .unwrap();
    out
}

/// Gives `n` an object id, as `fsutil objectid create` does.
fn give_object_id(fs: &NtfsWrite, n: NodeId, id: [u8; 16]) {
    let mut v = fs.lock();
    let index = v.objid_index.unwrap();
    v.transact(&fs.reader, |v| {
        let l = v.file(n.0)?;
        l.rec
            .add(Attr::resident(links::OBJECT_ID, "", id.to_vec()))?;
        let reference = file_ref(n.0, l.rec.seq);
        let d = v.view_index(index, "$O")?;
        d.w.insert(links::object_id_entry(id, reference))?;
        d.adds = true;
        Ok(())
    })
    .unwrap();
}

/// Makes the item a reparse point of `tag` that is no link (deduplication,
/// WOF), with the value in clusters when `outside`.
fn give_reparse(fs: &NtfsWrite, n: NodeId, tag: u32, outside: bool) {
    let mut value = tag.to_le_bytes().to_vec();
    value.extend_from_slice(&[8, 0, 0, 0]);
    value.resize(if outside { 3000 } else { 16 }, 1);
    let mut v = fs.lock();
    let index = v.reparse_index.unwrap();
    v.transact(&fs.reader, |v| {
        let a = if outside {
            let stored = v.store_data(
                &mut &value[..],
                value.len() as u64,
                0,
                &mut go,
                &super::data::DataOpts {
                    holes: &[],
                    compress: false,
                },
            )?;
            let mut a = v.data_attr(stored);
            a.ty = crate::attr::REPARSE_POINT;
            a
        } else {
            links::reparse_attr(value.clone())
        };
        let l = v.file(n.0)?;
        l.rec.add(a)?;
        super::ops::set_si_attributes(&mut l.rec, |a| a | 0x400);
        let reference = file_ref(n.0, l.rec.seq);
        let d = v.view_index(index, "$R")?;
        d.w.insert(links::reparse_entry(tag, reference))?;
        d.adds = true;
        Ok(())
    })
    .unwrap();
}

const WOF: u32 = 0x8000_0017;

fn listed_kind(fs: &dyn FileSystem, dir: NodeId, name: &str) -> NodeKind {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::default();
    loop {
        let more = stream.next_batch(&mut batch, 1000).unwrap();
        if let Some(e) = batch.iter().find(|e| e.name == name) {
            return e.kind;
        }
        assert!(more == DirProgress::More, "{name} is not listed");
    }
}

#[test]
fn links_to_paths_are_read_back_and_indexed() {
    for dos_names in [false, true] {
        let f = linked();
        let (fs, t) = mounted(&f);
        fs.lock().dos_names = dos_names;
        let root = fs.root();
        let d = dir(&fs, root, "d");
        put(&fs, d, "target.txt", b"x");
        let made = [
            (
                "a symbolic link",
                "d\\target.txt",
                FILE_LINK,
                "d\\target.txt",
            ),
            (
                "absolute.lnk",
                "C:/other/file",
                FILE_LINK,
                "C:\\other\\file",
            ),
            ("to a folder", "d", DIR_LINK, "d"),
            ("junction", "D:\\data", LinkKind::Junction, "D:\\data"),
        ];
        let mut nodes = Vec::new();
        for (name, target, kind, _) in made {
            nodes.push(make_link(&fs, root, name, target, kind).unwrap());
        }
        for ((name, _, _, want), node) in made.iter().zip(&nodes) {
            let m = fs.metadata(*node).unwrap();
            assert_eq!(m.kind, NodeKind::Symlink, "{name}");
            assert_eq!(m.link_target.as_deref(), Some(*want), "{name}");
            assert_eq!(listed_kind(&fs, root, name), NodeKind::Symlink);
        }
        let mut have: Vec<(u32, u64)> = view_entries(&fs, "$R");
        have.sort_unstable();
        let mut want = vec![
            (0xA000_000C, nodes[0].0),
            (0xA000_000C, nodes[1].0),
            (0xA000_000C, nodes[2].0),
            (0xA000_0003, nodes[3].0),
        ];
        want.sort_unstable();
        assert_eq!(have, want);
        // A move keeps it a link; the key does not change.
        fs.rename(nodes[0], d, "moved link with a long name")
            .unwrap();
        assert_eq!(
            listed_kind(&fs, d, "moved link with a long name"),
            NodeKind::Symlink
        );
        fs.rename(nodes[3], d, "junction").unwrap();
        assert_eq!(listed_kind(&fs, d, "junction"), NodeKind::Symlink);
        assert_eq!(view_entries(&fs, "$R").len(), 4);
        fs.close().unwrap();
        assert_clean(&f, &t);
        for n in nodes {
            fs.remove(n).unwrap();
        }
        assert_eq!(view_entries(&fs, "$R"), []);
        fs.close().unwrap();
        assert_clean(&f, &t);
    }
}

#[test]
fn a_name_that_lost_its_tag_keeps_the_link_on_a_move() {
    // Windows leaves the record's `$FILE_NAME` with the attributes and tag
    // the item had before it became a link; the folder's entry is right.
    let f = linked();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let n = make_link(&fs, root, "old", "elsewhere", FILE_LINK).unwrap();
    {
        let mut v = fs.lock();
        v.transact(&fs.reader, |v| {
            for a in &mut v.file(n.0)?.rec.attrs {
                if a.ty == crate::attr::FILE_NAME
                    && let Value::Resident { data, .. } = &mut a.value
                {
                    let mut name = NameValue::parse(data)?;
                    (name.attrs, name.reparse_tag, name.real) = (0x20, 0, 77);
                    *data = name.encode();
                }
            }
            Ok(())
        })
        .unwrap();
    }
    fs.rename(n, root, "new").unwrap();
    assert_eq!(listed_kind(&fs, root, "new"), NodeKind::Symlink);
    assert_eq!(names_of(&fs, n)[0].reparse_tag, 0xA000_000C);
    assert_eq!(names_of(&fs, n)[0].real, 0);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn other_reparse_points_and_object_ids_move_and_go() {
    for outside in [false, true] {
        let f = linked();
        let (fs, t) = mounted(&f);
        let root = fs.root();
        let d = dir(&fs, root, "d");
        let file = put(&fs, root, "wof", &payload());
        give_reparse(&fs, file, WOF, outside);
        let tracked = put(&fs, root, "tracked", b"t");
        give_object_id(&fs, tracked, [7; 16]);
        // Content, streams and attributes stay refused; another name is only
        // a name.
        assert!(
            fs.overwrite(file, &mut &b"n"[..], 1, &NewTimes::default(), &mut go)
                .is_err()
        );
        assert!(write_stream(&fs, file, "s", b"v").is_err());
        assert!(
            fs.set_attributes(file, atlas_fs_core::fs::FileAttributes(2))
                .is_err()
        );
        let s = fs.write_support(file);
        assert!(s.rename.is_yes() && s.remove.is_yes() && s.links.is_yes());
        assert!(!s.overwrite.is_yes() && !s.streams.is_yes());
        fs.link(file, d, "second").unwrap();
        assert_eq!(listed_reparse(&fs, d, "second"), WOF);
        fs.remove_name(d, "second").unwrap();
        fs.rename(file, d, "wof-moved").unwrap();
        fs.rename(tracked, d, "tracked-moved").unwrap();
        assert_eq!(view_entries(&fs, "$R"), [(WOF, file.0)]);
        assert_eq!(view_entries(&fs, "$O"), [(0, tracked.0)]);
        fs.close().unwrap();
        assert_clean(&f, &t);
        fs.remove(file).unwrap();
        fs.remove(tracked).unwrap();
        assert_eq!(view_entries(&fs, "$R"), []);
        assert_eq!(view_entries(&fs, "$O"), []);
        fs.close().unwrap();
        assert_clean(&f, &t);
    }
}

#[test]
fn an_object_id_that_leads_elsewhere_is_left_alone() {
    // Two records with one id (damage): removing one keeps the other's entry.
    let f = linked();
    let (fs, _) = mounted(&f);
    let root = fs.root();
    let a = put(&fs, root, "a", b"a");
    let b = put(&fs, root, "b", b"b");
    give_object_id(&fs, a, [9; 16]);
    {
        let mut v = fs.lock();
        v.transact(&fs.reader, |v| {
            v.file(b.0)?
                .rec
                .add(Attr::resident(links::OBJECT_ID, "", vec![9; 16]))?;
            Ok(())
        })
        .unwrap();
    }
    fs.remove(b).unwrap();
    assert_eq!(view_entries(&fs, "$O"), [(0, a.0)]);
}

#[test]
fn links_to_paths_are_refused_without_a_trace() {
    let f = linked();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    put(&fs, root, "taken", b"x");
    let j = make_link(&fs, root, "j", "C:\\x", LinkKind::Junction).unwrap();
    fs.close().unwrap();
    let before = t.snapshot();
    let long = "x".repeat(400);
    for (name, target, kind) in [
        ("a", "", FILE_LINK),
        ("a", "nul\0l", FILE_LINK),
        ("a", long.as_str(), FILE_LINK),
        ("a", "relative", LinkKind::Junction),
        ("a", "\\\\server\\share", LinkKind::Junction),
        ("a:b", "t", FILE_LINK),
        ("CON", "t", DIR_LINK),
    ] {
        assert!(
            matches!(
                make_link(&fs, root, name, target, kind),
                Err(Error::InvalidName { .. })
            ),
            "{name} -> {target}"
        );
    }
    assert!(matches!(
        make_link(&fs, root, "TAKEN", "t", FILE_LINK),
        Err(Error::AlreadyExists { .. })
    ));
    // Nothing is made inside a link, and a link has no content.
    assert!(make_link(&fs, j, "inside", "t", FILE_LINK).is_err());
    assert!(fs.create_dir(j, "inside", &NewTimes::default()).is_err());
    assert!(make_link(&fs, NodeId(11), "x", "t", FILE_LINK).is_err());
    assert!(
        fs.overwrite(j, &mut &b"n"[..], 1, &NewTimes::default(), &mut go)
            .is_err()
    );
    assert_eq!(t.snapshot(), before);
    // The longest target a record takes works.
    let longest = "y".repeat(200);
    let n = make_link(&fs, root, "long", &longest, FILE_LINK).unwrap();
    assert_eq!(
        fs.metadata(n).unwrap().link_target.as_deref(),
        Some(longest.as_str())
    );
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn many_links_split_the_reparse_index_and_work_in_a_batch() {
    let f = linked();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let d = dir(&fs, root, "d");
    fs.batch(&mut |w| {
        for i in 0..120 {
            make_link(w, d, &format!("l{i:03}"), "somewhere", FILE_LINK)?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(view_entries(&fs, "$R").len(), 120);
    fs.close().unwrap();
    assert_clean(&f, &t);
    for i in (0..120).step_by(2) {
        fs.remove(find(&fs, &format!("d/l{i:03}")).unwrap())
            .unwrap();
    }
    assert_eq!(view_entries(&fs, "$R").len(), 60);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn a_damaged_link_or_index_never_panics() {
    let setup = |fs: &NtfsWrite| {
        make_link(fs, fs.root(), "l", "C:\\target", DIR_LINK).unwrap();
    };
    hostile_record(setup, "l", |fs, n| {
        let _ = fs.rename(n, fs.root(), "m");
        let _ = fs.remove(n);
    });
    // The `$Reparse` record itself (24 in the fixture).
    let f = fixture();
    let (fs, t) = mounted(&f);
    setup(&fs);
    let n = find(&fs, "l").unwrap();
    fs.close().unwrap();
    let image = t.snapshot();
    let at = super::fixture::MFT_AT + 24 * 1024;
    for offset in 0..600 {
        for value in [0x00u8, 0x01, 0x7F, 0xFF] {
            let mut damaged = image.clone();
            damaged[at + offset] = value;
            if let Ok(w) = mount_writable(Arc::new(MemTarget::new(damaged)), opts()) {
                let _ = make_link(&w, w.root(), "new", "t", FILE_LINK);
                let _ = w.remove(n);
            }
        }
    }
}

#[test]
fn a_cut_during_create_link_never_leaves_damage() {
    for (kind, target) in [
        (FILE_LINK, "d\\target"),
        (DIR_LINK, "d"),
        (LinkKind::Junction, "C:\\data"),
    ] {
        cuts(
            &linked(),
            |_| {},
            |fs| make_link(fs, fs.root(), "link", target, kind).is_ok(),
            |_, _| {},
        );
    }
    // Into a `$R` that has to push its root down into a block.
    for have in [20usize, 23, 24, 25] {
        cuts(
            &linked(),
            |fs| {
                let d = dir(fs, fs.root(), "d");
                for i in 0..have {
                    make_link(fs, d, &format!("l{i}"), "t", FILE_LINK).unwrap();
                }
            },
            |fs| make_link(fs, fs.root(), "link", "t", FILE_LINK).is_ok(),
            |_, _| {},
        );
    }
}

#[test]
fn a_cut_during_a_move_or_removal_of_a_link_never_leaves_damage() {
    let setup = |fs: &NtfsWrite| {
        dir(fs, fs.root(), "d");
        make_link(fs, fs.root(), "j", "C:\\data", LinkKind::Junction).unwrap();
        let tracked = put(fs, fs.root(), "tracked", &payload());
        give_object_id(fs, tracked, [3; 16]);
        let wof = put(fs, fs.root(), "wof", &payload());
        give_reparse(fs, wof, WOF, true);
    };
    for item in ["j", "tracked", "wof"] {
        cuts(
            &linked(),
            setup,
            |fs| {
                let d = find(fs, "d").unwrap();
                fs.rename(find(fs, item).unwrap(), d, "moved").is_ok()
            },
            |_, _| {},
        );
        cuts(
            &linked(),
            setup,
            |fs| fs.remove(find(fs, item).unwrap()).is_ok(),
            |_, _| {},
        );
    }
}

/// Sets the `u32` at 0x28 of the item's `$STANDARD_INFORMATION`.
fn set_case_field(fs: &NtfsWrite, n: NodeId, value: u32) {
    let mut v = fs.lock();
    v.transact(&fs.reader, |v| {
        for a in &mut v.file(n.0)?.rec.attrs {
            if a.ty == crate::attr::STANDARD_INFORMATION
                && let Value::Resident { data, .. } = &mut a.value
            {
                data[0x28..0x2C].copy_from_slice(&value.to_le_bytes());
            }
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_link_as_windows_leaves_it_is_not_taken_for_a_case_sensitive_folder() {
    let f = linked();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let j = make_link(&fs, root, "j", "C:\\data", LinkKind::Junction).unwrap();
    set_case_field(&fs, j, 0x20);
    fs.rename(j, root, "moved").unwrap();
    write_stream(&fs, j, "s", b"v").unwrap();
    fs.remove(j).unwrap();
    // The case bit still refuses, on a link too, and so does any value on a
    // plain folder.
    let k = make_link(&fs, root, "k", "C:\\data", LinkKind::Junction).unwrap();
    set_case_field(&fs, k, 0x21);
    let d = dir(&fs, root, "d");
    set_case_field(&fs, d, 0x20);
    for n in [k, d] {
        assert!(fs.rename(n, root, "no").is_err());
        assert!(fs.remove(n).is_err());
        assert!(write_stream(&fs, n, "s", b"v").is_err());
    }
    assert!(fs.create_dir(d, "inside", &NewTimes::default()).is_err());
    fs.close().unwrap();
    assert_clean(&f, &t);
}

/// The reparse tag the folder's entry of `name` carries.
fn listed_reparse(fs: &NtfsWrite, dir: NodeId, name: &str) -> u32 {
    let mut v = fs.lock();
    let mut tag = 0;
    v.transact(&fs.reader, |v| {
        let key = super::ops::name_key(&name.encode_utf16().collect::<Vec<_>>());
        let e = v.dir(dir.0)?.w.get(&key)?.expect("the entry");
        tag = NameValue::parse(&e.key)?.reparse_tag;
        Ok(())
    })
    .unwrap();
    tag
}

#[test]
fn links_to_paths_take_names_and_streams() {
    let f = linked();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let d = dir(&fs, root, "d");
    let s = make_link(&fs, root, "s", "d\\x", FILE_LINK).unwrap();
    let j = make_link(&fs, root, "j", "C:\\data", LinkKind::Junction).unwrap();
    let support = fs.write_support(s);
    assert!(support.links.is_yes() && support.streams.is_yes());
    assert!(support.rename.is_yes() && !support.overwrite.is_yes());
    let support = fs.write_support(j);
    assert!(support.streams.is_yes() && !support.links.is_yes() && !support.create.is_yes());
    let support = fs.write_support(root);
    assert!(support.links.is_yes() && !support.streams.is_yes());
    assert!(!fs.write_support(d).links.is_yes());
    assert!(fs.write_support(d).streams.is_yes());
    // A second name of a symbolic link is the same link.
    fs.link(s, d, "s-again").unwrap();
    assert_eq!(listed_kind(&fs, d, "s-again"), NodeKind::Symlink);
    write_stream(&fs, s, "on-a-link", b"v").unwrap();
    write_stream(&fs, j, "on-a-junction", &bytes(3000, 1)).unwrap();
    assert_eq!(fs.metadata(j).unwrap().link_target.unwrap(), "C:\\data");
    assert!(fs.link(j, d, "j-again").is_err());
    fs.close().unwrap();
    assert_clean(&f, &t);
    // One name goes: the `$R` entry stays until the last.
    fs.remove_name(root, "s").unwrap();
    assert_eq!(view_entries(&fs, "$R").len(), 2);
    fs.remove_name(d, "s-again").unwrap();
    assert_eq!(view_entries(&fs, "$R"), [(0xA000_0003, j.0)]);
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn a_cut_during_a_name_or_stream_of_a_link_never_leaves_damage() {
    let setup = |fs: &NtfsWrite| {
        dir(fs, fs.root(), "d");
        make_link(fs, fs.root(), "s", "d\\x", FILE_LINK).unwrap();
        make_link(fs, fs.root(), "j", "C:\\data", LinkKind::Junction).unwrap();
        let wof = put(fs, fs.root(), "wof", &payload());
        give_reparse(fs, wof, WOF, true);
        let tracked = put(fs, fs.root(), "tracked", &payload());
        give_object_id(fs, tracked, [5; 16]);
    };
    for item in ["s", "wof", "tracked"] {
        cuts(
            &linked(),
            setup,
            |fs| {
                let d = find(fs, "d").unwrap();
                fs.link(find(fs, item).unwrap(), d, "second").is_ok()
            },
            |_, _| {},
        );
    }
    for item in ["s", "j", "tracked"] {
        cuts(
            &linked(),
            setup,
            |fs| write_stream(fs, find(fs, item).unwrap(), "s", &bytes(3000, 2)).is_ok(),
            |_, _| {},
        );
    }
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
