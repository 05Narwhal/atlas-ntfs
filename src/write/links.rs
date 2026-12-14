// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Streams, hard links, reparse points and object ids (design §6.1 to §6.3,
//! §6.8, unit N4): the pieces that need no volume, only a record.
//!
//! Layouts here were measured on Windows 11 images (`make-links-base.ps1`;
//! design "Changes during build", N4 lines): a symbolic link's reparse value
//! holds the print name first and the substitute name after it; a junction's
//! holds the substitute name first, each name followed by a NUL; a rooted
//! path (`\dir\x`) is stored as a relative link; a `$R` entry has no data and
//! gives the data offset as the end of its 12-byte key; an `$O` entry's data
//! is the file reference and three GUIDs.

use std::cmp::Ordering;

use super::super::attr::{self, DATA, FILE_NAME, REPARSE_POINT};
use super::super::record::{IS_DIR, REF_MASK};
use super::super::reparse::{MAX_VALUE, TAG_MOUNT_POINT, TAG_SYMLINK};
use super::super::upcase::Upcase;
use super::dos;
use super::index::Entry;
use super::names::NameValue;
use super::record::{Attr, Rec, Value};
use atlas_fs_core::error::{Error, Result};
use std::borrow::Cow;

/// The most names (hard links) a file may have (design §6.2).
pub const MAX_LINKS: usize = 1024;

/// The attribute type of an object id.
pub const OBJECT_ID: u32 = 0x40;

fn invalid(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: Cow::Borrowed(reason),
    }
}

// ---------------------------------------------------------------- streams

/// Checks a stream name (`write_xattr`, design §6.1) and returns its units:
/// 1 to 255 units, none of NUL, `\ / : * ? " < > |` or control characters.
pub fn validate_stream_name(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err(invalid("a stream needs a name"));
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > attr::MAX_NAME_UNITS {
        return Err(invalid("the stream name is longer than 255 characters"));
    }
    for &u in &units {
        if u < 32
            || matches!(
                u,
                0x5C | 0x2F | 0x3A | 0x2A | 0x3F | 0x22 | 0x3C | 0x3E | 0x7C
            )
        {
            return Err(invalid(
                "a stream name cannot contain control characters or \\ / : * ? \" < > |",
            ));
        }
    }
    Ok(units)
}

/// The index in `rec.attrs` of the `$DATA` stream called `name` (empty for
/// the unnamed one), names compared by `$UpCase`.
pub fn find_stream(rec: &Rec, name: &[u16], up: &Upcase) -> Option<usize> {
    rec.attrs.iter().position(|a| {
        a.ty == DATA && up.compare(a.name.iter().copied(), name.iter().copied()) == Ordering::Equal
    })
}

/// The named streams of the record (not the unnamed one).
pub fn named_streams(rec: &Rec) -> impl Iterator<Item = &Attr> {
    rec.attrs
        .iter()
        .filter(|a| a.ty == DATA && !a.name.is_empty())
}

// ------------------------------------------------------------- hard links

pub(crate) fn file_name_attr(value: &NameValue) -> Attr {
    Attr {
        ty: FILE_NAME,
        name: Vec::new(),
        flags: 0,
        id: 0,
        value: Value::Resident {
            data: value.encode(),
            indexed: 1,
        },
    }
}

/// Every `$FILE_NAME` of the record with its index in `rec.attrs`.
pub fn names_of(rec: &Rec) -> Result<Vec<(usize, NameValue)>> {
    let mut out = Vec::new();
    for (i, a) in rec.attrs.iter().enumerate() {
        if a.ty != FILE_NAME {
            continue;
        }
        if let Value::Resident { data, .. } = &a.value {
            out.push((i, NameValue::parse(data)?));
        }
    }
    Ok(out)
}

/// The hard link count as Windows keeps it in the record header: every
/// `$FILE_NAME`, DOS names included (measured: a Win32 + DOS pair is 2, of a
/// file and of a folder; three hard links are 3).
pub fn link_count(rec: &Rec) -> Result<usize> {
    Ok(names_of(rec)?.len())
}

/// The ways the item can be reached: its names that are not DOS names (a
/// Win32 + DOS pair is one).
pub fn name_count(rec: &Rec) -> Result<usize> {
    Ok(names_of(rec)?
        .iter()
        .filter(|(_, n)| n.namespace != dos::DOS)
        .count())
}

/// Adds `name` as another name of the record and sets the link count.
/// Folders have no links; past [`MAX_LINKS`] names the answer is `NoSpace`.
pub fn add_link(rec: &mut Rec, name: &NameValue) -> Result<()> {
    if rec.flags & IS_DIR != 0 {
        return Err(Error::Unsupported(Cow::Borrowed(
            "NTFS has no hard links to folders",
        )));
    }
    if link_count(rec)? >= MAX_LINKS {
        return Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "too many links",
        });
    }
    rec.add(file_name_attr(name))?;
    rec.links = u16::try_from(link_count(rec)?).unwrap_or(u16::MAX);
    Ok(())
}

/// What [`remove_name`] took out.
#[derive(Debug, Clone)]
pub struct Removed {
    /// The `$FILE_NAME` values removed (the name and its DOS partner).
    pub names: Vec<NameValue>,
    /// Names left; 0 means the file itself goes (design §6.2).
    pub remaining: usize,
}

/// Removes the name `name` in folder `parent` (a record number) and its DOS
/// partner, and sets the link count. Only a Win32 name has a DOS partner, the
/// one made from it ([`dos::belongs_to`]); two Win32 names of one file in one
/// folder that fit the same DOS name cannot be told apart, and that is
/// `Unsupported` rather than a guess. A name that matches exactly goes before
/// one that matches only when case is folded.
pub fn remove_name(rec: &mut Rec, parent: u64, name: &[u16], up: &Upcase) -> Result<Removed> {
    let names = names_of(rec)?;
    let in_parent = |n: &NameValue| n.parent & REF_MASK == parent & REF_MASK;
    let long = |n: &NameValue| n.namespace != dos::DOS && in_parent(n);
    let found = names
        .iter()
        .find(|(_, n)| long(n) && n.name == name)
        .or_else(|| {
            names.iter().find(|(_, n)| {
                long(n)
                    && up.compare(n.name.iter().copied(), name.iter().copied()) == Ordering::Equal
            })
        });
    let Some((at, target)) = found else {
        return Err(Error::NotFound { node: rec.number });
    };
    let mut gone = vec![*at];
    if target.namespace == dos::WIN32 {
        let owners: Vec<&NameValue> = names
            .iter()
            .map(|(_, n)| n)
            .filter(|n| n.namespace == dos::WIN32 && in_parent(n))
            .collect();
        for (i, d) in names
            .iter()
            .filter(|(_, n)| n.namespace == dos::DOS && in_parent(n))
        {
            if !dos::belongs_to(&d.name, &target.name) {
                continue;
            }
            let rivals = owners
                .iter()
                .filter(|o| dos::belongs_to(&d.name, &o.name))
                .count();
            if rivals > 1 {
                return Err(Error::Unsupported(Cow::Borrowed(
                    "two names of this file in one folder share a short name",
                )));
            }
            gone.push(*i);
        }
    }
    let removed: Vec<NameValue> = names
        .iter()
        .filter(|(i, _)| gone.contains(i))
        .map(|(_, n)| n.clone())
        .collect();
    gone.sort_unstable_by(|a, b| b.cmp(a));
    for i in gone {
        rec.attrs.remove(i);
    }
    let remaining = name_count(rec)?;
    rec.links = u16::try_from(link_count(rec)?).unwrap_or(u16::MAX);
    Ok(Removed {
        names: removed,
        remaining,
    })
}

// ----------------------------------------------------------- reparse points

fn units(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn le16(n: usize) -> Result<[u8; 2]> {
    u16::try_from(n)
        .map(u16::to_le_bytes)
        .map_err(|_| invalid("the link target is too long"))
}

/// A Windows path with its separators as Windows stores them.
fn backslashes(path: &str) -> String {
    path.replace('/', "\\")
}

fn has_drive(path: &str) -> bool {
    let b = path.as_bytes();
    matches!(b, [d, b':', b'\\', ..] if d.is_ascii_alphabetic())
}

fn sum(parts: &[usize]) -> usize {
    parts.iter().fold(0, |a, &b| a.saturating_add(b))
}

fn check_target(target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        return Err(invalid("a link needs a target without NUL characters"));
    }
    Ok(())
}

/// The `$REPARSE_POINT` value of a symbolic link to `target` (file or
/// folder). A path with a drive letter or a UNC path is absolute: the
/// substitute name is the NT path (`\??\C:\x`), the flag is clear. Any other
/// path, a rooted `\x` included, is stored as given with the "relative" flag
/// (measured: Windows does the same for `\x`).
pub fn symlink_value(target: &str) -> Result<Vec<u8>> {
    check_target(target)?;
    let print = backslashes(target);
    let (subst, relative) = if has_drive(&print) {
        (format!("\\??\\{print}"), false)
    } else if let Some(unc) = print.strip_prefix("\\\\") {
        (format!("\\??\\UNC\\{unc}"), false)
    } else {
        (print.clone(), true)
    };
    let (p, s) = (units(&print), units(&subst));
    let mut v = Vec::with_capacity(sum(&[20, p.len(), s.len()]));
    v.extend_from_slice(&TAG_SYMLINK.to_le_bytes());
    v.extend_from_slice(&le16(sum(&[12, p.len(), s.len()]))?);
    v.extend_from_slice(&[0, 0]);
    // The print name first, then the substitute name, as Windows lays it out.
    v.extend_from_slice(&le16(p.len())?);
    v.extend_from_slice(&le16(s.len())?);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&le16(p.len())?);
    v.extend_from_slice(&u32::from(relative).to_le_bytes());
    v.extend_from_slice(&p);
    v.extend_from_slice(&s);
    if v.len() > MAX_VALUE {
        return Err(invalid("the link target is too long"));
    }
    Ok(v)
}

/// The `$REPARSE_POINT` value of a junction to `target`, an absolute path
/// with a drive letter (`C:\dir`) or already an NT path (`\??\C:\dir`).
/// The substitute name comes first, each name ends with a NUL (not counted).
pub fn junction_value(target: &str) -> Result<Vec<u8>> {
    check_target(target)?;
    let path = backslashes(target);
    let print = path.strip_prefix("\\??\\").unwrap_or(&path).to_owned();
    if !has_drive(&print) {
        return Err(invalid(
            "a junction target is an absolute path with a drive letter",
        ));
    }
    let subst = format!("\\??\\{print}");
    let (s, p) = (units(&subst), units(&print));
    let mut v = Vec::with_capacity(sum(&[20, s.len(), p.len()]));
    v.extend_from_slice(&TAG_MOUNT_POINT.to_le_bytes());
    v.extend_from_slice(&le16(sum(&[12, s.len(), p.len()]))?);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&le16(s.len())?);
    v.extend_from_slice(&le16(sum(&[s.len(), 2]))?);
    v.extend_from_slice(&le16(p.len())?);
    v.extend_from_slice(&s);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&p);
    v.extend_from_slice(&[0, 0]);
    if v.len() > MAX_VALUE {
        return Err(invalid("the link target is too long"));
    }
    Ok(v)
}

/// The resident `$REPARSE_POINT` attribute for `value`.
pub fn reparse_attr(value: Vec<u8>) -> Attr {
    Attr::resident(REPARSE_POINT, "", value)
}

/// The tag of the record's `$REPARSE_POINT`, when it has one.
pub fn reparse_tag(rec: &Rec) -> Option<u32> {
    match &rec.find(REPARSE_POINT, &[])?.value {
        Value::Resident { data, .. } => data.get(..4)?.try_into().ok().map(u32::from_le_bytes),
        Value::NonResident(_) => None,
    }
}

/// The key of a `$Extend\$Reparse:$R` entry: the tag, then the file
/// reference (12 bytes, measured).
pub fn reparse_key(tag: u32, file_ref: u64) -> Vec<u8> {
    let mut k = tag.to_le_bytes().to_vec();
    k.extend_from_slice(&file_ref.to_le_bytes());
    k
}

/// The `$R` entry of a reparse point: all in the key, no data.
pub fn reparse_entry(tag: u32, file_ref: u64) -> Entry {
    Entry::view(reparse_key(tag, file_ref), Vec::new())
}

// --------------------------------------------------------------- object ids

/// The object id of the record: the first 16 bytes of its `$OBJECT_ID`.
pub fn object_id(rec: &Rec) -> Option<[u8; 16]> {
    match &rec.find(OBJECT_ID, &[])?.value {
        Value::Resident { data, .. } => data.get(..16)?.try_into().ok(),
        Value::NonResident(_) => None,
    }
}

/// The `$O` entry for an object id: the id as key, and as data the file
/// reference, the birth volume id, the birth object id and the domain id
/// (measured: a fresh `fsutil objectid create` has the birth volume and
/// domain ids zero and the birth object id equal to the id).
pub fn object_id_entry(id: [u8; 16], file_ref: u64) -> Entry {
    let mut data = file_ref.to_le_bytes().to_vec();
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&id);
    data.extend_from_slice(&[0; 16]);
    Entry::view(id.to_vec(), data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::IN_USE;
    use crate::reparse::target;
    use crate::write::names::WIN32;

    fn up() -> Upcase {
        Upcase::fallback()
    }

    fn u(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn name(parent: u64, s: &str, ns: u8) -> NameValue {
        NameValue {
            parent: parent | (1 << 48),
            times: [1, 2, 3, 4],
            allocated: 0,
            real: 0,
            attrs: 0x20,
            reparse_tag: 0,
            namespace: ns,
            name: u(s),
        }
    }

    fn file(names: &[NameValue]) -> Rec {
        let mut r = Rec::new(60, 1, 0);
        for n in names {
            add_link(&mut r, n).unwrap();
        }
        r
    }

    #[test]
    fn stream_names() {
        assert_eq!(
            validate_stream_name("Zone.Identifier").unwrap(),
            u("Zone.Identifier")
        );
        assert!(validate_stream_name("caf\u{e9}").is_ok());
        for bad in [
            "", "a:b", "a/b", "a\\b", "a*", "a?", "a\"", "a<", "a>", "a|", "a\0", "a\u{1}",
        ] {
            assert!(validate_stream_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_stream_name(&"x".repeat(255)).is_ok());
        assert!(validate_stream_name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn streams_are_found_by_folded_name() {
        let mut r = Rec::new(60, 1, 0);
        r.add(Attr::resident(DATA, "", b"main".to_vec())).unwrap();
        r.add(Attr::resident(DATA, "Meta", b"x".to_vec())).unwrap();
        assert_eq!(find_stream(&r, &[], &up()), Some(0));
        assert_eq!(find_stream(&r, &u("META"), &up()), Some(1));
        assert_eq!(find_stream(&r, &u("other"), &up()), None);
        assert_eq!(named_streams(&r).count(), 1);
    }

    #[test]
    fn symlink_values_have_windows_layout() {
        // Measured: sym-rel.txt -> target.txt (len 0x34, flag 1, print first).
        let v = symlink_value("target.txt").unwrap();
        assert_eq!(&v[..4], &TAG_SYMLINK.to_le_bytes());
        assert_eq!(u16::from_le_bytes([v[4], v[5]]), 0x34);
        assert_eq!(&v[8..20], &[0x14, 0, 0x14, 0, 0, 0, 0x14, 0, 1, 0, 0, 0]);
        assert_eq!(v.len(), 8 + 0x34);
        // sym-abs.txt -> D:\target.txt (len 0x48, flag 0, print then substitute).
        let v = symlink_value("D:\\target.txt").unwrap();
        assert_eq!(u16::from_le_bytes([v[4], v[5]]), 0x48);
        assert_eq!(&v[8..20], &[0x1a, 0, 0x22, 0, 0, 0, 0x1a, 0, 0, 0, 0, 0]);
        // sym-rooted.txt -> 	arget.txt: stored as a relative link (len 0x38, flag 1).
        let v = symlink_value("\\target.txt").unwrap();
        assert_eq!(u16::from_le_bytes([v[4], v[5]]), 0x38);
        assert_eq!(&v[8..20], &[0x16, 0, 0x16, 0, 0, 0, 0x16, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn links_read_back_through_the_reader() {
        for (t, want) in [
            ("target.txt", "target.txt"),
            ("..\\up\\x", "..\\up\\x"),
            ("D:\\data\\x.txt", "D:\\data\\x.txt"),
            ("\\rooted", "\\rooted"),
            ("\\\\server\\share\\f", "\\\\server\\share\\f"),
            ("a/b/c", "a\\b\\c"),
            ("caf\u{e9}\\\u{4e00}", "caf\u{e9}\\\u{4e00}"),
        ] {
            let v = symlink_value(t).unwrap();
            assert_eq!(target(&v, 1).unwrap().as_deref(), Some(want), "{t}");
        }
        let j = junction_value("D:\\tdir").unwrap();
        assert_eq!(target(&j, 1).unwrap().as_deref(), Some("D:\\tdir"));
        let j = junction_value("\\??\\D:\\tdir\\sub").unwrap();
        assert_eq!(target(&j, 1).unwrap().as_deref(), Some("D:\\tdir\\sub"));
        // Measured junction: len 0x30, substitute first, NULs after both names.
        let j = junction_value("D:\\tdir").unwrap();
        assert_eq!(u16::from_le_bytes([j[4], j[5]]), 0x30);
        assert_eq!(&j[8..16], &[0, 0, 0x16, 0, 0x18, 0, 0x0e, 0]);
        assert_eq!(j.len(), 8 + 0x30);
        assert_eq!(&j[16 + 0x16..16 + 0x18], &[0, 0]);
    }

    #[test]
    fn bad_targets_are_refused() {
        assert!(symlink_value("").is_err());
        assert!(symlink_value("a\0b").is_err());
        assert!(symlink_value(&"x".repeat(9000)).is_err());
        assert!(junction_value("relative\\dir").is_err());
        assert!(junction_value("\\rooted").is_err());
        assert!(junction_value("").is_err());
        assert!(junction_value(&format!("D:\\{}", "x".repeat(9000))).is_err());
    }

    #[test]
    fn the_reparse_key_and_entries() {
        let k = reparse_key(TAG_SYMLINK, 42 | (1 << 48));
        assert_eq!(k.len(), 12);
        let e = reparse_entry(TAG_MOUNT_POINT, 47 | (1 << 48));
        // The data offset is the end of the key, the length 0 (measured: 0x1c, 0).
        assert_eq!(e.head, 0x1c);
        let mut r = Rec::new(42, 1, 0);
        assert_eq!(reparse_tag(&r), None);
        r.add(reparse_attr(symlink_value("x").unwrap())).unwrap();
        assert_eq!(reparse_tag(&r), Some(TAG_SYMLINK));
    }

    #[test]
    fn object_id_entries_match_the_measured_layout() {
        let id = [
            0x6c, 0x6c, 0xfb, 0xd8, 0x7e, 0xec, 0xf1, 0x11, 0xae, 0xd3, 0x40, 0xd1, 0x33, 0xcd,
            0x85, 0xd8,
        ];
        let e = object_id_entry(id, 50 | (1 << 48));
        assert_eq!(&e.key[..], &id[..]);
        assert_eq!(e.data.len(), 0x38);
        assert_eq!(&e.data[24..40], &id[..]);
        let mut r = Rec::new(50, 1, 0);
        assert_eq!(object_id(&r), None);
        r.add(Attr::resident(OBJECT_ID, "", id.to_vec())).unwrap();
        assert_eq!(object_id(&r), Some(id));
    }

    #[test]
    fn the_link_count_includes_dos_names_as_windows_counts() {
        let mut r = file(&[
            name(5, "Long File Name Here.txt", WIN32),
            name(5, "LONGFI~1.TXT", 2),
        ]);
        assert_eq!((r.links, name_count(&r).unwrap()), (2, 1));
        add_link(&mut r, &name(48, "hard-c.txt", 0)).unwrap();
        assert_eq!((r.links, name_count(&r).unwrap()), (3, 2));
        assert_eq!(link_count(&r).unwrap(), 3);
        // Folders have no links.
        let mut d = Rec::new(61, 1, IS_DIR);
        assert!(matches!(
            add_link(&mut d, &name(5, "dir2", 0)),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(d.flags & IN_USE, IN_USE);
    }

    #[test]
    fn the_1025th_name_is_refused() {
        let mut r = file(&[name(5, "n0", 0)]);
        for i in 1..MAX_LINKS {
            add_link(&mut r, &name(5, &format!("n{i}"), 0)).unwrap();
        }
        assert_eq!(r.links, 1024);
        let e = add_link(&mut r, &name(5, "one-more", 0)).unwrap_err();
        assert!(matches!(
            e,
            Error::NoSpace {
                what: "too many links",
                ..
            }
        ));
        assert_eq!(link_count(&r).unwrap(), MAX_LINKS);
    }

    #[test]
    fn removing_a_name_takes_its_dos_partner_and_keeps_the_others() {
        let mut r = file(&[
            name(5, "Long File Name Here.txt", WIN32),
            name(5, "LONGFI~1.TXT", 2),
            name(48, "hard.txt", 0),
        ]);
        let got = remove_name(&mut r, 5, &u("LONG FILE name here.TXT"), &up()).unwrap();
        assert_eq!(got.names.len(), 2);
        assert_eq!(got.remaining, 1);
        assert_eq!(r.links, 1);
        // A hard link is no owner of the DOS name.
        let mut r2 = file(&[
            name(5, "Long File Name Here.txt", WIN32),
            name(5, "LONGFI~1.TXT", 2),
            name(5, "Long File Copy.txt", 0),
        ]);
        let got = remove_name(&mut r2, 5, &u("Long File Copy.txt"), &up()).unwrap();
        assert_eq!((got.names.len(), got.remaining, r2.links), (1, 1, 2));
        assert_eq!(names_of(&r).unwrap().len(), 1);
        // The last name: nothing remains.
        let got = remove_name(&mut r, 48, &u("hard.txt"), &up()).unwrap();
        assert_eq!(got.remaining, 0);
        // A name that is not there.
        let e = remove_name(&mut r, 48, &u("hard.txt"), &up()).unwrap_err();
        assert!(matches!(e, Error::NotFound { .. }));
    }

    #[test]
    fn a_combined_name_is_one_attribute() {
        let mut r = file(&[name(5, "target.txt", 3), name(5, "hard-b.txt", 0)]);
        let got = remove_name(&mut r, 5, &u("target.txt"), &up()).unwrap();
        assert_eq!((got.names.len(), got.remaining), (1, 1));
    }

    #[test]
    fn two_long_names_in_one_folder_that_share_a_short_name_are_not_guessed() {
        // Two Win32 names in one folder, one DOS name `COLLID~1` (damage).
        let mut r = file(&[
            name(5, "collide-name-1.txt", WIN32),
            name(5, "COLLID~1.TXT", 2),
            name(5, "collide-name-2.txt", WIN32),
        ]);
        let e = remove_name(&mut r, 5, &u("collide-name-1.txt"), &up()).unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)));
        assert_eq!(names_of(&r).unwrap().len(), 3, "nothing changed");
        let e = remove_name(&mut r, 5, &u("collide-name-2.txt"), &up()).unwrap_err();
        assert!(matches!(e, Error::Unsupported(_)));
    }
}
