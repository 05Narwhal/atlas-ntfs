// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing `$Secure` over the in-memory volume: stored once, inherited on
//! create, `set_security` (a 48-byte root included), crash cuts, our checker.

use std::sync::Arc;

use super::inherit::inherit;
use super::tests::{ace, acl, descriptor, sid};
use super::{Descriptor, ace_flags, ace_type};
use crate::attr;
use crate::write::engine::{NtfsWrite, mount_writable};
use crate::write::engine_tests::{crash_cuts_on, opts, put};
use crate::write::fixture::Fixture;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{ApplySecurity, FileSystem, FileSystemWrite, NewTimes, NodeId};
use atlas_fs_core::io::block::MemTarget;

const BOTH: u8 = ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT;

/// A descriptor owned by user `rid` that gives that user and the system full
/// control of a folder and everything below.
pub(super) fn owned_by(rid: u32) -> Vec<u8> {
    let user = sid(&format!("S-1-5-21-1-2-3-{rid}"));
    let system = sid("S-1-5-18");
    let list = acl(&[
        ace(ace_type::ALLOWED, BOTH, 0x1F_01FF, &system),
        ace(ace_type::ALLOWED, BOTH, 0x1F_01FF, &user),
    ]);
    descriptor(Some(&user), Some(&system), Some(Some(&list)), 0)
}

fn inherited_from(parent: &[u8], is_dir: bool) -> Vec<u8> {
    inherit(&Descriptor::parse(parent).unwrap(), is_dir)
        .unwrap()
        .to_bytes()
        .unwrap()
}

pub(super) fn fixture() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        secure_indexes: true,
        // $SDS and the two indexes need room.
        clusters: 2048,
        ..Fixture::default()
    }
}

pub(super) fn mounted(f: &Fixture) -> (NtfsWrite, Arc<MemTarget>) {
    let t = Arc::new(MemTarget::new(f.build()));
    (mount_writable(t.clone(), opts()).expect("mounts"), t)
}

/// What the checker finds beyond what it finds on the untouched fixture.
pub(super) fn assert_nothing_new(t: &MemTarget, f: &Fixture) {
    let before: Vec<String> = crate::check::check(Arc::new(MemTarget::new(f.build())))
        .problems
        .into_iter()
        .map(|p| p.text)
        .collect();
    let after = crate::check::check(Arc::new(MemTarget::new(t.snapshot())));
    let new: Vec<_> = after
        .problems
        .iter()
        .filter(|p| !before.contains(&p.text))
        .collect();
    assert!(new.is_empty(), "{new:?}");
}

pub(super) fn read(fs: &NtfsWrite, node: NodeId) -> Vec<u8> {
    fs.security(node).expect("reads").expect("has one").to_vec()
}

pub(super) fn id_of(fs: &NtfsWrite, node: NodeId) -> u32 {
    let l = fs.lock().load_file(node.0).expect("loads");
    let a = l.rec.find(attr::STANDARD_INFORMATION, &[]).expect("SI");
    match &a.value {
        crate::write::record::Value::Resident { data, .. } => {
            assert_eq!(data.len(), 0x48);
            crate::le::u32_at(data, 0x34).unwrap()
        }
        crate::write::record::Value::NonResident(_) => panic!("SI is resident"),
    }
}

pub(super) fn set(fs: &NtfsWrite, node: NodeId, d: &[u8]) {
    fs.set_security(node, d, ApplySecurity::ThisItem)
        .expect("sets");
}

pub(super) fn dir(fs: &NtfsWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_dir(parent, name, &NewTimes::default())
        .expect("creates")
}

#[test]
fn a_descriptor_is_stored_once_and_read_back_from_both_copies() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let a = owned_by(1001);
    set(&fs, root, &a);
    assert_eq!(read(&fs, root), a);
    assert_eq!(id_of(&fs, root), 0x100);
    let d = dir(&fs, root, "d");
    let b = owned_by(1002);
    set(&fs, d, &b);
    assert_eq!(read(&fs, d), b);
    // The same bytes again: the same id, nothing added.
    let e = dir(&fs, root, "e");
    set(&fs, e, &b);
    assert_eq!(id_of(&fs, e), id_of(&fs, d));
    // A second mount reads the same and continues after the largest id.
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
    let again = mount_writable(t.clone(), opts()).expect("mounts again");
    assert_eq!(read(&again, d), b);
    set(&again, e, &owned_by(1003));
    assert!(id_of(&again, e) > id_of(&again, d));
    assert_eq!(read(&again, d), b);
    let reader = crate::mount(Arc::new(MemTarget::new(t.snapshot()))).unwrap();
    for id in [0x100, id_of(&again, d), id_of(&again, e)] {
        let node = reader.ctx().load(super::SECURE_RECORD).unwrap();
        let c = super::Secure::new(node)
            .unwrap()
            .check(id)
            .unwrap()
            .unwrap();
        assert!(
            c.primary_valid && c.mirror_valid && c.identical,
            "{id}: {c:?}"
        );
    }
    again.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn a_new_item_inherits_from_its_folder() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let a = owned_by(1001);
    set(&fs, root, &a);
    let d = dir(&fs, root, "d");
    let file = put(&fs, d, "f", b"hello");
    let file2 = put(&fs, d, "g", b"more");
    let sub = dir(&fs, d, "sub");
    let want_dir = inherited_from(&a, true);
    assert_eq!(read(&fs, d), want_dir);
    assert_eq!(read(&fs, file), inherited_from(&want_dir, false));
    assert_eq!(read(&fs, sub), inherited_from(&want_dir, true));
    assert_eq!(id_of(&fs, file), id_of(&fs, file2));
    assert_ne!(id_of(&fs, file), id_of(&fs, d));
    // Changing a folder changes what is made in it afterwards, nothing else.
    set(&fs, d, &owned_by(1002));
    let late = put(&fs, d, "late", b"x");
    assert_eq!(read(&fs, late), inherited_from(&owned_by(1002), false));
    assert_eq!(read(&fs, file), inherited_from(&want_dir, false));
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn a_root_that_carries_its_descriptor_passes_it_on_and_moves_to_secure() {
    let own = owned_by(500);
    let f = Fixture {
        root_own: Some(own.clone()),
        ..fixture()
    };
    let (fs, t) = mounted(&f);
    let root = fs.root();
    assert_eq!(read(&fs, root), own);
    let d = dir(&fs, root, "d");
    assert_eq!(read(&fs, d), inherited_from(&own, true));
    let new = owned_by(501);
    set(&fs, root, &new);
    assert_eq!(read(&fs, root), new);
    let rec = fs.lock().load_file(root.0).unwrap().rec;
    assert!(rec.find(attr::SECURITY_DESCRIPTOR, &[]).is_none());
    assert_ne!(id_of(&fs, root), 0);
    let e = dir(&fs, root, "e");
    assert_eq!(read(&fs, e), inherited_from(&new, true));
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
}

#[test]
fn bad_descriptors_and_system_files_are_refused_without_a_write() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let good = owned_by(1001);
    // A first write: a transaction may grow $MFT before it runs.
    set(&fs, fs.root(), &good);
    dir(&fs, fs.root(), "first");
    let before = t.snapshot();
    let mut cut = good.clone();
    cut.truncate(good.len() - 3);
    for bad in [&[][..], &[1, 2, 3], &cut] {
        assert!(
            fs.set_security(fs.root(), bad, ApplySecurity::ThisItem)
                .is_err()
        );
    }
    for system in [0u64, 6, 9, 11] {
        assert!(matches!(
            fs.set_security(NodeId(system), &good, ApplySecurity::ThisItem),
            Err(Error::ReadOnly { .. })
        ));
        assert!(!fs.write_support(NodeId(system)).security.is_yes());
    }
    assert!(
        fs.set_security(fs.root(), &good, ApplySecurity::ThisItemAndInheritors)
            .is_err()
    );
    assert_eq!(t.snapshot(), before);
    assert!(fs.write_support(fs.root()).security.is_yes());
}

#[test]
fn a_volume_without_secure_indexes_keeps_the_parents_id() {
    let f = Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    };
    let (fs, _) = mounted(&f);
    let d = dir(&fs, fs.root(), "d");
    assert_eq!(id_of(&fs, d), 0x101);
    assert!(
        fs.set_security(d, &owned_by(1), ApplySecurity::ThisItem)
            .is_err()
    );
    // The writer is not spoilt by the refusal.
    put(&fs, d, "f", b"x");
}

#[test]
fn an_sii_entry_past_the_end_of_sds_stops_descriptor_writes_only() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    let a = owned_by(1001);
    set(&fs, fs.root(), &a);
    fs.close().unwrap();
    // Record 9's `$SII` entry for id 0x100: make its length run past `$SDS`.
    let mut img = t.snapshot();
    let mut needle = super::hash(&a).to_le_bytes().to_vec();
    needle.extend_from_slice(&0x100u32.to_le_bytes());
    needle.extend_from_slice(&0u64.to_le_bytes());
    let record = crate::write::fixture::MFT_AT + 9 * crate::write::fixture::CLUSTER;
    let hits: Vec<usize> = (record..record + crate::write::fixture::CLUSTER - 20)
        .filter(|&at| img[at..at + needle.len()] == needle[..])
        .collect();
    assert!(!hits.is_empty(), "the entry is in record 9");
    for at in hits {
        img[at + 16..at + 20].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    }
    let t = Arc::new(MemTarget::new(img));
    let fs = mount_writable(t.clone(), opts()).expect("mounts");
    // A folder that would pass permissions on: no descriptor can be read, so
    // the child shares the parent's id.
    let d = dir(&fs, fs.root(), "d");
    assert_eq!(id_of(&fs, d), 0x100);
    let before = t.snapshot();
    assert!(
        fs.set_security(d, &owned_by(2), ApplySecurity::ThisItem)
            .is_err()
    );
    assert_eq!(t.snapshot(), before);
    put(&fs, d, "f", b"x");
}

#[test]
fn many_descriptors_split_the_secure_indexes() {
    let f = fixture();
    let (fs, t) = mounted(&f);
    set(&fs, fs.root(), &owned_by(1));
    let d = dir(&fs, fs.root(), "d");
    // Enough that both roots push down into blocks and the blocks split.
    for rid in 0..140u32 {
        set(&fs, d, &owned_by(2000 + rid));
    }
    fs.close().unwrap();
    assert_nothing_new(&t, &f);
    let again = mount_writable(t.clone(), opts()).expect("mounts again");
    let e = dir(&again, again.root(), "e");
    set(&again, e, &owned_by(2000));
    assert_eq!(id_of(&again, e), 0x102);
    assert_eq!(read(&again, d), owned_by(2139));
}

#[test]
fn a_cut_while_a_descriptor_is_added_never_leaves_an_id_without_it() {
    crash_cuts_on(
        fixture(),
        opts(),
        |fs| set(fs, fs.root(), &owned_by(1001)),
        |fs| {
            let Ok(d) = fs.create_dir(fs.root(), "d", &NewTimes::default()) else {
                return false;
            };
            fs.set_security(d, &owned_by(1002), ApplySecurity::ThisItem)
                .is_ok()
        },
    );
}

#[test]
fn a_cut_while_the_root_moves_to_secure_never_loses_its_descriptor() {
    crash_cuts_on(
        Fixture {
            root_own: Some(owned_by(500)),
            ..fixture()
        },
        opts(),
        |_| {},
        |fs| {
            fs.set_security(fs.root(), &owned_by(501), ApplySecurity::ThisItem)
                .is_ok()
        },
    );
}

/// The outside checks: every `*.img` / `*.vhd` COPY in `Y3_S5_IMAGES` is
/// written (permissions set, items made that inherit them), then read back
/// and checked. A name with `many` also takes 2,500 distinct descriptors, so
/// `$SDS` crosses its first 256 KiB block, and 10,000 timed creates.
#[test]
#[ignore = "writes the image copies in Y3_S5_IMAGES"]
#[allow(clippy::print_stdout, clippy::unwrap_used)]
fn outside_images_take_descriptors() {
    use atlas_fs_core::io::block::{BlockSource, BlockTarget, WritableSlice};
    use atlas_fs_core::io::file::FileTarget;

    let Some(dir_path) = std::env::var_os("Y3_S5_IMAGES") else {
        return;
    };
    for entry in std::fs::read_dir(dir_path).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.ends_with(".img") || name.ends_with(".vhd")) {
            continue;
        }
        let whole = Arc::new(FileTarget::open(&path).unwrap());
        let mut head = vec![0u8; 4 << 20];
        whole.read_at(0, &mut head).unwrap();
        let at = (0..head.len() / 512)
            .map(|i| i * 512)
            .find(|&o| &head[o + 3..o + 11] == b"NTFS    ")
            .unwrap();
        let sectors = u64::from_le_bytes(head[at + 0x28..at + 0x30].try_into().unwrap());
        let bps = u64::from(u16::from_le_bytes(
            head[at + 0x0B..at + 0x0D].try_into().unwrap(),
        ));
        let part: Arc<dyn BlockTarget> =
            Arc::new(WritableSlice::new(whole, at as u64, (sectors + 1) * bps).unwrap());
        let problems = || -> Vec<String> {
            crate::check::check(part.clone() as Arc<dyn BlockSource>)
                .problems
                .into_iter()
                .map(|p| format!("{:?}: {}", p.kind, p.text))
                .collect()
        };
        let before = problems();
        let fs = mount_writable(part.clone(), Default::default()).unwrap();
        let root = fs.root();
        let had = fs
            .security(root)
            .unwrap()
            .expect("the root has a descriptor")
            .to_vec();
        let top = dir(&fs, root, "s5");
        assert_eq!(
            read(&fs, top),
            inherited_from(&had, true),
            "{name}: the root's descriptor is inherited"
        );
        let file = put(&fs, top, "plain.txt", b"inherited");
        let own = owned_by(1001);
        let private = dir(&fs, top, "private");
        set(&fs, private, &own);
        let inner = put(&fs, private, "inner.txt", b"inner");
        assert_eq!(
            read(&fs, inner),
            inherited_from(&own, false),
            "{name}: from the folder"
        );
        // The root itself, which carries its descriptor on a Windows format.
        set(&fs, root, &had);
        assert_eq!(read(&fs, root), had);
        let mut many = Vec::new();
        if name.contains("many") {
            let t = put(&fs, top, "target.txt", b"t");
            for rid in 0..2500u32 {
                set(&fs, t, &owned_by(10_000 + rid));
                many.push(rid);
            }
            assert_eq!(read(&fs, t), owned_by(12_499));
            // The last entry is in `$SDS`'s second block pair.
            let reader = crate::mount(part.clone() as Arc<dyn BlockSource>).unwrap();
            let node = reader.ctx().load(super::SECURE_RECORD).unwrap();
            let secure = super::Secure::new(node).unwrap();
            let last = secure.locate(id_of(&fs, t)).unwrap().expect("stored");
            assert!(last.offset >= 0x8_0000, "{last:?}");
            println!("{name}: the last entry is at {:#x}", last.offset);
            let bulk = dir(&fs, top, "bulk");
            let start = std::time::Instant::now();
            for i in 0..10_000 {
                put(&fs, bulk, &format!("f{i}.txt"), b"x");
            }
            println!("{name}: 10,000 creates in {:?}", start.elapsed());
        }
        fs.close().unwrap();
        let again = mount_writable(part.clone(), Default::default()).unwrap();
        assert_eq!(read(&again, inner), inherited_from(&own, false));
        assert_eq!(
            read(&again, file),
            inherited_from(&inherited_from(&had, true), false)
        );
        again.close().unwrap();
        let new: Vec<_> = problems()
            .into_iter()
            .filter(|p| !before.contains(p))
            .collect();
        println!(
            "{name}: root {} bytes, ids {} {}, {} added descriptors, new problems {new:?}",
            had.len(),
            id_of(&again, top),
            id_of(&again, private),
            many.len()
        );
        assert!(new.is_empty(), "{name}: {new:?}");
    }
}
