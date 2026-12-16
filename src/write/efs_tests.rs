// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Y5 N2: EFS files are marked in listings and never changed or added to. The images
//! carry the attribute bit as Windows sets it (`0x4000` in `$STANDARD_INFORMATION`);
//! the key material of a real EFS file is the next unit's.

use std::ops::ControlFlow;

use super::engine::NtfsWrite;
use super::n4_tests::{assert_clean, big, dir, mounted};
use super::record::Value;
use atlas_fs_core::fs::{EntryFlags, FileSystem, FileSystemWrite, NewTimes, NodeId};

/// Sets the file attributes (offset 0x20) of the item's `$STANDARD_INFORMATION`.
fn set_attrs(fs: &NtfsWrite, n: NodeId, value: u32) {
    let mut v = fs.lock();
    v.transact(&fs.reader, |v| {
        for a in &mut v.file(n.0)?.rec.attrs {
            if a.ty == crate::attr::STANDARD_INFORMATION
                && let Value::Resident { data, .. } = &mut a.value
            {
                data[0x20..0x24].copy_from_slice(&value.to_le_bytes());
            }
        }
        Ok(())
    })
    .unwrap();
}

fn file(fs: &NtfsWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_file(
        parent,
        name,
        &mut &b"plain"[..],
        5,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap()
}

/// The flags of the item named `name` in `parent`: from its own record (`metadata`), which
/// is where the bit is set here; Windows keeps the copy in the folder's index in step.
fn flags_of(fs: &NtfsWrite, parent: NodeId, name: &str) -> EntryFlags {
    let node = fs.lookup(parent, name).unwrap().expect("there");
    fs.metadata(node).unwrap().flags
}

#[test]
fn an_encrypted_file_and_folder_are_marked_in_the_listing_and_in_metadata() {
    let f = big();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let folder = dir(&fs, root, "secret");
    let inside = file(&fs, root, "a.txt");
    let plain = file(&fs, root, "b.txt");
    set_attrs(&fs, inside, 0x4020);
    set_attrs(&fs, folder, 0x4010);
    for (name, encrypted) in [("a.txt", true), ("secret", true), ("b.txt", false)] {
        assert_eq!(
            flags_of(&fs, root, name).contains(EntryFlags::ENCRYPTED),
            encrypted,
            "{name}"
        );
    }
    let _ = plain;
    fs.close().unwrap();
    assert_clean(&f, &t);
}

#[test]
fn nothing_is_written_into_an_encrypted_folder_and_an_encrypted_file_is_not_overwritten() {
    let f = big();
    let (fs, t) = mounted(&f);
    let root = fs.root();
    let folder = dir(&fs, root, "secret");
    set_attrs(&fs, folder, 0x4010);
    let err = fs
        .create_dir(folder, "inside", &NewTimes::default())
        .unwrap_err();
    assert!(err.to_string().contains("encrypted"), "{err}");
    assert!(
        fs.create_file(
            folder,
            "x.txt",
            &mut &b"x"[..],
            1,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .is_err()
    );
    // An encrypted file keeps its content: overwrite is refused, a plain one is not.
    let secret = file(&fs, root, "s.txt");
    let plain = file(&fs, root, "p.txt");
    set_attrs(&fs, secret, 0x4020);
    let overwrite = |node| {
        fs.overwrite(
            node,
            &mut &b"changed"[..],
            7,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
    };
    assert!(
        overwrite(secret)
            .unwrap_err()
            .to_string()
            .contains("encrypted")
    );
    overwrite(plain).unwrap();
    // A plain folder next to it still takes new items.
    let open = dir(&fs, root, "open");
    file(&fs, open, "ok.txt");
    // The folder can still be renamed and removed: that changes no content.
    fs.rename(folder, root, "secret2").unwrap();
    fs.remove(folder).unwrap();
    fs.close().unwrap();
    assert_clean(&f, &t);
}
