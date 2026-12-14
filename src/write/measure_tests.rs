// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Measurements on Windows-made volumes (ignored tests, read only).

use super::super::attr;
use super::super::node::RawBody;
use atlas_fs_core::fs::NodeId;
use atlas_fs_core::io::block::{BlockSource, MemSource};
use std::sync::Arc;

/// Dumps `$Extend`'s children and the roots of `$R` and `$O`.
/// `Y3_N4_VHDS=<a.vhd;b.vhd> cargo test --lib dump_extend -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N4_VHDS"]
#[allow(clippy::print_stdout)]
fn dump_extend_indexes() {
    let Ok(list) = std::env::var("Y3_N4_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        let kids = super::volume::extend_children_for_tests(&fs).unwrap();
        println!("{path}: $Extend {kids:?}");
        for (name, rec) in kids {
            if name != "$Reparse" && name != "$ObjId" {
                continue;
            }
            let attrs = fs.ctx().attributes(rec).unwrap();
            for a in &attrs {
                let shown = a
                    .name
                    .iter()
                    .map(|&u| char::from_u32(u32::from(u)).unwrap_or('?'))
                    .collect::<String>();
                if a.ty == attr::INDEX_ROOT {
                    if let RawBody::Resident(v) = &a.body {
                        println!("  {name} root ({} bytes) {shown}: {:02x?}", v.len(), v);
                    }
                } else {
                    println!("  {name} attr {:#x} {shown}", a.ty);
                }
            }
        }
    }
}

/// Prints every name of the root folder with its namespace.
/// `Y3_N4_VHDS=... cargo test --lib dump_root_names -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N4_VHDS"]
#[allow(clippy::print_stdout)]
fn dump_root_names() {
    use super::super::index::Walker;
    let Ok(list) = std::env::var("Y3_N4_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        let mut walker = Walker::new(fs.tree_of(NodeId(5)).unwrap());
        let mut line = String::new();
        while let Some(found) = walker.next_entry().unwrap() {
            line.push_str(&format!(
                " {}[{}:{}:{:x}:{:x}]",
                walker.name,
                found.namespace,
                found.file_ref & 0xFFFF_FFFF_FFFF,
                found.attrs,
                found.reparse_tag
            ));
        }
        println!("{path}:{line}");
    }
}

/// Prints the header and attributes of every user record of the root and of
/// the folders below it (one level), for the images made by `make-links-base.ps1`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N4_VHDS"]
#[allow(clippy::print_stdout)]
fn dump_records() {
    use super::super::index::Walker;
    use super::names::NameValue;
    let Ok(list) = std::env::var("Y3_N4_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        println!("=== {path}");
        let mut records = std::collections::BTreeSet::new();
        for dir in [5u64, 39, 40, 41, 48, 49] {
            let Ok(tree) = fs.tree_of(NodeId(dir)) else {
                continue;
            };
            let mut w = Walker::new(tree);
            while let Some(f) = w.next_entry().unwrap() {
                let n = f.file_ref & 0xFFFF_FFFF_FFFF;
                if n >= 36 {
                    records.insert(n);
                }
            }
        }
        for n in records {
            let Ok((buf, h)) = fs.ctx().record(n) else {
                continue;
            };
            let seq = u16::from_le_bytes([buf[0x10], buf[0x11]]);
            let links = u16::from_le_bytes([buf[0x12], buf[0x13]]);
            println!(
                "record {n}: seq {seq} links {links} flags {:#x} used {}",
                h.flags, h.used
            );
            for a in fs.ctx().attributes(n).unwrap() {
                let name: String = a
                    .name
                    .chunks(2)
                    .map(|c| {
                        char::from_u32(u32::from(u16::from_le_bytes([
                            c[0],
                            *c.get(1).unwrap_or(&0),
                        ])))
                        .unwrap_or('?')
                    })
                    .collect();
                match &a.body {
                    RawBody::Resident(v) if a.ty == attr::FILE_NAME => {
                        let nv = NameValue::parse(v).unwrap();
                        println!(
                            "   FILE_NAME ns {} parent {:#x} attrs {:#x} tag {:#x} alloc {} real {} {:?}",
                            nv.namespace,
                            nv.parent,
                            nv.attrs,
                            nv.reparse_tag,
                            nv.allocated,
                            nv.real,
                            String::from_utf16_lossy(&nv.name)
                        );
                    }
                    RawBody::Resident(v) => println!(
                        "   {:#x} {name:?} flags {:#x} resident {} bytes: {:02x?}",
                        a.ty,
                        a.flags,
                        v.len(),
                        &v[..v.len().min(120)]
                    ),
                    RawBody::NonResident(fd) => println!(
                        "   {:#x} {name:?} flags {:#x} non-resident {} bytes",
                        a.ty,
                        a.flags,
                        fd.len()
                    ),
                }
            }
        }
    }
}

/// The sampler and the generator against Windows' own names on the images made by
/// `make-links-base.ps1`: 8.3 on gives `true` and our short name is Windows' (the hash
/// form aside, which only has to belong to its long name); 8.3 off gives `false`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N4_VHDS_83ON and Y3_N4_VHDS_83OFF"]
#[allow(clippy::print_stdout)]
fn dos_names_match_windows() {
    use super::super::index::Walker;
    use super::dos;
    let mount = |path: &str| {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts")
    };
    let (Ok(on), Ok(off)) = (
        std::env::var("Y3_N4_VHDS_83ON"),
        std::env::var("Y3_N4_VHDS_83OFF"),
    ) else {
        return;
    };
    let fs = mount(&off);
    assert!(
        !dos::volume_makes_dos_names(&fs).unwrap(),
        "8.3 off must read as off"
    );
    let fs = mount(&on);
    assert!(
        dos::volume_makes_dos_names(&fs).unwrap(),
        "8.3 on must read as on"
    );
    // Pair the long and DOS names by record.
    let mut w = Walker::new(fs.tree_of(NodeId(5)).unwrap());
    let mut longs = Vec::new();
    let mut shorts = Vec::new();
    while let Some(f) = w.next_entry().unwrap() {
        let name: Vec<u16> = w.name.encode_utf16().collect();
        match f.namespace {
            2 => shorts.push((f.file_ref & 0xFFFF_FFFF_FFFF, w.name.clone())),
            1 => longs.push((f.file_ref & 0xFFFF_FFFF_FFFF, name)),
            _ => {}
        }
    }
    assert!(longs.len() >= 8, "{} long names", longs.len());
    let up = &fs.upcase;
    let mut exact = 0;
    for (rec, long) in &longs {
        let want = &shorts.iter().find(|(r, _)| r == rec).expect("a DOS twin").1;
        // Names taken: every other DOS name in the folder, as Windows saw them at the time
        // (the files were made in order, so the earlier ones only).
        let mut taken = |c: &[u16]| {
            let c = String::from_utf16_lossy(c);
            Ok(shorts
                .iter()
                .any(|(r, s)| r < rec && s.eq_ignore_ascii_case(&c)))
        };
        let got =
            String::from_utf16_lossy(&dos::short_name(long, up, &mut taken).unwrap().unwrap());
        println!(
            "{:?}: windows {want}, ours {got}",
            String::from_utf16_lossy(long)
        );
        if got == *want {
            exact += 1;
        } else {
            let w16: Vec<u16> = want.encode_utf16().collect();
            assert!(
                dos::belongs_to(&w16, long)
                    && want.contains("~1")
                    && want[2..6].chars().all(|c| c.is_ascii_hexdigit()),
                "{want} vs {got}"
            );
        }
    }
    println!("{exact} of {} short names identical", longs.len());
    assert!(
        exact + 2 >= longs.len(),
        "only the two hash forms may differ"
    );
}

/// The link encoders and the `$R` / `$O` entries against the Windows-made image
/// `links-83on.vhd` (drive letter D: when it was made): every reparse value is
/// reproduced byte for byte from its target, and the two index roots come out
/// byte for byte from our writer.
#[test]
#[ignore = "needs a Windows-made VHD: set Y3_N4_LINKS"]
fn links_match_windows_bytes() {
    use super::super::index::Walker;
    use super::index::{Collation, IndexStore, IndexWriter};
    use super::links;
    use atlas_fs_core::error::Result;

    struct NoBlocks;
    impl IndexStore for NoBlocks {
        fn read_block(&self, _: u64, _: &mut [u8]) -> Result<()> {
            Err(atlas_fs_core::error::Error::Unsupported("no blocks".into()))
        }
    }
    let Ok(path) = std::env::var("Y3_N4_LINKS") else {
        return;
    };
    let file = std::fs::read(path).expect("the VHD reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
    // Every reparse point of the root.
    let mut w = Walker::new(fs.tree_of(NodeId(5)).unwrap());
    let mut keys = Vec::new();
    let mut checked = 0;
    while let Some(f) = w.next_entry().unwrap() {
        if f.reparse_tag == 0 || f.namespace == 2 {
            continue;
        }
        let rec = f.file_ref & 0xFFFF_FFFF_FFFF;
        let attrs = fs.ctx().attributes(rec).unwrap();
        let RawBody::Resident(value) = &attrs
            .iter()
            .find(|a| a.ty == attr::REPARSE_POINT)
            .unwrap()
            .body
        else {
            panic!("non-resident reparse value");
        };
        let target = crate::reparse::target(value, rec).unwrap().unwrap();
        let ours = if f.reparse_tag == crate::reparse::TAG_SYMLINK {
            links::symlink_value(&target).unwrap()
        } else {
            links::junction_value(&target).unwrap()
        };
        assert_eq!(&ours, value, "reparse value of {} ({target})", w.name);
        keys.push((f.reparse_tag, f.file_ref));
        checked += 1;
    }
    assert!(checked >= 6, "{checked} reparse points");
    // The index roots.
    let up = Arc::clone(&fs.upcase);
    let root_of = |record: u64| -> Vec<u8> {
        let attrs = fs.ctx().attributes(record).unwrap();
        match &attrs
            .iter()
            .find(|a| a.ty == attr::INDEX_ROOT)
            .unwrap()
            .body
        {
            RawBody::Resident(v) => v.clone(),
            RawBody::NonResident(_) => panic!("non-resident root"),
        }
    };
    let mut r = IndexWriter::create(
        NoBlocks,
        Collation::ULongs,
        0,
        4096,
        4096,
        Arc::clone(&up),
        1024,
        26,
    )
    .unwrap();
    for (tag, file_ref) in &keys {
        r.insert(links::reparse_entry(*tag, *file_ref)).unwrap();
    }
    let mine = r.finish().unwrap().root.expect("a root");
    assert_eq!(mine, root_of(26), "$R root");
    let mut o =
        IndexWriter::create(NoBlocks, Collation::ULongs, 0, 4096, 4096, up, 1024, 25).unwrap();
    let id = [
        0x6c, 0x6c, 0xfb, 0xd8, 0x7e, 0xec, 0xf1, 0x11, 0xae, 0xd3, 0x40, 0xd1, 0x33, 0xcd, 0x85,
        0xd8,
    ];
    let oid_file_ref = 50 | (1u64 << 48);
    o.insert(links::object_id_entry(id, oid_file_ref)).unwrap();
    let mine = o.finish().unwrap().root.expect("a root");
    assert_eq!(mine, root_of(25), "$O root");
}

/// Prints record `Y3_N5_RECORD` of the first VHD in `Y3_N4_VHDS`, hex, from its first attribute.
#[test]
#[ignore = "needs a Windows-made VHD: set Y3_N4_VHDS and Y3_N5_RECORD"]
#[allow(clippy::print_stdout)]
fn dump_raw_record() {
    let (Ok(list), Ok(n)) = (std::env::var("Y3_N4_VHDS"), std::env::var("Y3_N5_RECORD")) else {
        return;
    };
    let path = list.split(';').next().unwrap();
    let file = std::fs::read(path).expect("the VHD reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
    let (buf, h) = fs.ctx().record(n.parse().unwrap()).unwrap();
    let first = usize::from(u16::from_le_bytes([buf[0x14], buf[0x15]]));
    println!("used {} first {first}", h.used);
    for (i, c) in buf[first..h.used].chunks(16).enumerate() {
        println!("{:04x}: {:02x?}", first + i * 16, c);
    }
}

/// N6: dumps `$Extend\$UsnJrnl` (`$Max`, `$J` runs and flags, the first records) and
/// `$Quota` (its attributes and index roots) of the VHDs in `Y3_N6_VHDS`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N6_VHDS"]
#[allow(clippy::print_stdout)]
fn dump_usn_and_quota() {
    let Ok(list) = std::env::var("Y3_N6_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        println!("=== {path}");
        for (name, rec) in super::volume::extend_children_for_tests(&fs).unwrap() {
            if name != "$UsnJrnl" && name != "$Quota" {
                continue;
            }
            let (buf, h) = fs.ctx().record(rec).unwrap();
            println!(
                "{name} record {rec}: seq {} links {} flags {:#x} used {}",
                u16::from_le_bytes([buf[0x10], buf[0x11]]),
                u16::from_le_bytes([buf[0x12], buf[0x13]]),
                h.flags,
                h.used
            );
            for a in fs.ctx().attributes(rec).unwrap() {
                let shown: String = a
                    .name
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| char::from_u32(u32::from(u16::from_le_bytes(*c))).unwrap_or('?'))
                    .collect();
                match &a.body {
                    RawBody::Resident(v) => {
                        println!(
                            "  attr {:#x} {shown} flags {:#x} resident {} bytes: {:02x?}",
                            a.ty,
                            a.flags,
                            v.len(),
                            &v[..v.len().min(160)]
                        );
                    }
                    RawBody::NonResident(fd) => {
                        println!(
                            "  attr {:#x} {shown} flags {:#x} non-resident len {} runs {:?}",
                            a.ty,
                            a.flags,
                            fd.len(),
                            fd.runs().runs()
                        );
                        if shown == "$J" {
                            let total = fd.len();
                            let mut pos = 0u64;
                            let mut shown_n = 0;
                            let mut page = vec![0u8; 4096];
                            let avail = |p: u64| (total - p).min(4096) as usize;
                            while pos < total && shown_n < 24 {
                                page.fill(0);
                                let n = avail(pos);
                                if fd.read_at(pos, &mut page[..n]).is_err()
                                    || page.iter().all(|&b| b == 0)
                                {
                                    pos += 4096;
                                    continue;
                                }
                                let mut o = 0usize;
                                while o + 60 <= 4096 {
                                    let len = u32::from_le_bytes(page[o..o + 4].try_into().unwrap())
                                        as usize;
                                    if len == 0 || o + len > 4096 {
                                        break;
                                    }
                                    let r = &page[o..o + len];
                                    println!(
                                        "    @{} len {len} v{}.{} frn {:#x} parent {:#x} usn {} time {} reason {:#x} src {:#x} sec {} attrs {:#x} nameLen {} nameOff {} name {:?}",
                                        pos + o as u64,
                                        u16::from_le_bytes(r[4..6].try_into().unwrap()),
                                        u16::from_le_bytes(r[6..8].try_into().unwrap()),
                                        u64::from_le_bytes(r[8..16].try_into().unwrap()),
                                        u64::from_le_bytes(r[16..24].try_into().unwrap()),
                                        u64::from_le_bytes(r[24..32].try_into().unwrap()),
                                        u64::from_le_bytes(r[32..40].try_into().unwrap()),
                                        u32::from_le_bytes(r[40..44].try_into().unwrap()),
                                        u32::from_le_bytes(r[44..48].try_into().unwrap()),
                                        u32::from_le_bytes(r[48..52].try_into().unwrap()),
                                        u32::from_le_bytes(r[52..56].try_into().unwrap()),
                                        u16::from_le_bytes(r[56..58].try_into().unwrap()),
                                        u16::from_le_bytes(r[58..60].try_into().unwrap()),
                                        String::from_utf16_lossy(
                                            &r[60..len]
                                                .as_chunks::<2>()
                                                .0
                                                .iter()
                                                .map(|c| u16::from_le_bytes(*c))
                                                .collect::<Vec<_>>()
                                        ),
                                    );
                                    shown_n += 1;
                                    o += len.next_multiple_of(8);
                                }
                                pos += 4096;
                            }
                        }
                    }
                }
            }
        }
    }
}
