// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Windows Recycle Bin's records: the `$I` file that says where a deleted
//! item came from, the names of the `$I` / `$R` pair, and the folders and
//! descriptors Windows gives a bin. Everything here is bytes and text: it
//! reads and writes no volume.
//!
//! What was measured on a bin Windows 11 made (`recycle-item.vhd`, read
//! only): `$RECYCLE.BIN` and its `S-1-5-21-...` folder are hidden and system
//! (attributes 0x6); `$I` and `$R` are plain archive files (0x20);
//! `desktop.ini` in the user's folder is 0x26 (hidden, system, archive) and
//! holds 129 bytes of ASCII with the Recycle Bin's shell class. A `$I` file
//! is version 2: the version, the original size, the deletion time (a
//! `FILETIME`), the number of UTF-16 units of the path **including its
//! closing zero**, and the path with that zero.

use crate::le::{invalid, limit, other, u32_at, u64_at};
use crate::security::{Ace, Acl, AclSlot, Descriptor, Sid, ace_flags, ace_type, control};
use atlas_fs_core::error::{Location, Result};

const STRUCTURE: &str = "NTFS Recycle Bin record";

/// The version of `$I` files this module writes (Windows 10 and later).
pub const VERSION: u64 = 2;
/// Most UTF-16 units of the path in a version 2 `$I` file (the Win32 limit).
pub const MAX_PATH_UNITS: usize = 32_767;
/// Most UTF-16 units of a version 1 path (the old `MAX_PATH`).
const MAX_V1_UNITS: usize = 260;
/// The bin's name, in the volume's top folder.
pub const BIN_NAME: &str = "$RECYCLE.BIN";
/// The attributes of `$RECYCLE.BIN` and of the user's folder: hidden and system.
pub const FOLDER_ATTRIBUTES: u32 = 0x0000_0006;
/// The attributes of `$I` and `$R`: archive.
pub const ITEM_ATTRIBUTES: u32 = 0x0000_0020;
/// The attributes of `desktop.ini`: hidden, system and archive.
pub const DESKTOP_INI_ATTRIBUTES: u32 = 0x0000_0026;
/// The `desktop.ini` Windows writes in a user's bin folder.
pub const DESKTOP_INI: &[u8] = b"[.ShellClassInfo]\r\nCLSID={645FF040-5081-101B-9F08-00AA002F954E}\r\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-8964\r\n";
/// Most UTF-16 units of an NTFS file name.
const MAX_NAME_UNITS: usize = 255;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_TO_UNIX: u64 = 11_644_473_600;

/// What a `$I` file says about its `$R` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The item's size when it was deleted.
    pub size: u64,
    /// When it was deleted, as a `FILETIME` (100 ns steps since 1601 UTC).
    pub deleted: u64,
    /// The full path it had, with a drive letter: `D:\Docs\a.txt`.
    pub path: String,
}

impl Info {
    /// The deletion time as seconds since 1970 (earlier times are 0).
    pub fn deleted_unix(&self) -> u64 {
        (self.deleted / 10_000_000).saturating_sub(FILETIME_TO_UNIX)
    }

    /// `FILETIME` for `unix_seconds` since 1970.
    pub fn filetime_of(unix_seconds: u64) -> u64 {
        unix_seconds
            .saturating_add(FILETIME_TO_UNIX)
            .saturating_mul(10_000_000)
    }

    /// The bytes of a version 2 `$I` file.
    ///
    /// # Errors
    /// The path is empty, has a zero unit inside, or is over [`MAX_PATH_UNITS`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let units: Vec<u16> = self.path.encode_utf16().collect();
        if units.is_empty() || units.contains(&0) {
            return Err(other(
                STRUCTURE,
                Location::Unspecified,
                "the original path is empty or has a zero in it",
            ));
        }
        if units.len() >= MAX_PATH_UNITS {
            return Err(limit(
                STRUCTURE,
                Location::Unspecified,
                "path units",
                MAX_PATH_UNITS as u64,
            ));
        }
        // The count includes the closing zero.
        let count = u32::try_from(units.len().saturating_add(1)).map_err(|_| {
            limit(
                STRUCTURE,
                Location::Unspecified,
                "path units",
                u32::MAX.into(),
            )
        })?;
        let mut out = Vec::with_capacity(28usize.saturating_add(units.len().saturating_mul(2)));
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.deleted.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        Ok(out)
    }

    /// Parses a `$I` file of version 1 or 2. Every length is checked; the
    /// path ends at its closing zero, at the unit count, or at the end of the
    /// bytes, whichever is first.
    ///
    /// # Errors
    /// Too short, an unknown version, or an empty path.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let loc = Location::Unspecified;
        let version = u64_at(bytes, 0)?;
        let (start, limit_units) = match version {
            1 => (24usize, MAX_V1_UNITS),
            2 => {
                let count = usize::try_from(u32_at(bytes, 24)?).unwrap_or(usize::MAX);
                (28usize, count.min(MAX_PATH_UNITS))
            }
            other => return Err(invalid(STRUCTURE, loc, "version", other)),
        };
        let units: Vec<u16> = bytes
            .get(start..)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .take(limit_units)
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        if units.is_empty() {
            return Err(other(STRUCTURE, loc, "the original path is empty"));
        }
        Ok(Self {
            size: u64_at(bytes, 8)?,
            deleted: u64_at(bytes, 16)?,
            path: String::from_utf16_lossy(&units),
        })
    }
}

/// The drive letter (upper case) of a path like `D:\x`, if it starts with one.
pub fn drive_letter(path: &str) -> Option<char> {
    let mut chars = path.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    (chars.next() == Some(':')).then(|| letter.to_ascii_uppercase())
}

/// The original path of an item: the drive letter, the folders from the
/// volume's top folder down to the item's folder, and the item's name.
/// `D:\Docs\a.txt` for `('D', ["Docs"], "a.txt")`.
pub fn original_path(drive: char, folders: &[&str], name: &str) -> String {
    let mut path = format!("{}:", drive.to_ascii_uppercase());
    for part in folders {
        path.push('\\');
        path.push_str(part);
    }
    path.push('\\');
    path.push_str(name);
    path
}

/// Characters of a name token: what Windows uses (upper case letters and digits).
const TOKEN_CHARS: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Six characters from `A-Z0-9` out of `seed` (the caller brings the
/// randomness: a clock and a counter are enough, a clash is retried).
pub fn token(seed: u64) -> String {
    // splitmix64: one pass spreads a counter over all bits.
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let mut out = String::with_capacity(6);
    for _ in 0..6 {
        let pick = usize::try_from(z % 36).unwrap_or(0);
        out.push(char::from(TOKEN_CHARS.get(pick).copied().unwrap_or(b'A')));
        z /= 36;
    }
    out
}

/// The extension of `name` with its dot (`.txt`), or `""`: the part from the
/// last dot, when that dot is not the first character.
pub fn extension(name: &str) -> &str {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name.get(dot..).unwrap_or(""),
        _ => "",
    }
}

/// The names of a binned item and its record: `($IABC123.txt, $RABC123.txt)`.
/// An extension that would make the name too long for NTFS is left off.
pub fn pair_names(token: &str, original_name: &str) -> (String, String) {
    let mut ext = extension(original_name);
    let room = MAX_NAME_UNITS.saturating_sub(token.encode_utf16().count().saturating_add(2));
    if ext.encode_utf16().count() > room {
        ext = "";
    }
    (format!("$I{token}{ext}"), format!("$R{token}{ext}"))
}

/// The `$R` name for a `$I` name (`$IABC123.txt` gives `$RABC123.txt`).
pub fn data_name(info_name: &str) -> Option<String> {
    let rest = info_name.strip_prefix("$I")?;
    (!rest.is_empty()).then(|| format!("$R{rest}"))
}

/// The user's bin folder is `S-1-5-21-a-b-c-rid`: the machine or domain
/// SID with one more sub-authority. The folder's group is that SID with the
/// "Domain Users" rid 513.
fn group_of(user: &Sid) -> Option<Sid> {
    match user.sub.as_slice() {
        [21, a, b, c, _rid] if user.authority == 5 => Some(Sid {
            authority: 5,
            sub: vec![21, *a, *b, *c, 513],
        }),
        _ => None,
    }
}

fn sid(text: &str) -> Sid {
    // The texts are constants of this module.
    Sid::parse_str(text).unwrap_or(Sid {
        authority: 0,
        sub: Vec::new(),
    })
}

fn allow(flags: u8, mask: u32, who: &str) -> Ace {
    Ace::new(ace_type::ALLOWED, flags, mask, sid(who))
}

const FULL: u32 = 0x001F_01FF;
/// Users may add files and folders to `$RECYCLE.BIN` itself, nothing more.
const USERS_ADD: u32 = 0x0012_01AD;
const BOTH: u8 = ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT;
/// `SYSTEM_MANDATORY_LABEL_ACE_TYPE`.
const LABEL: u8 = 0x11;

fn label() -> AclSlot {
    // A low integrity label, as Windows puts on both folders.
    AclSlot::Acl(Acl::new(vec![Ace::new(
        LABEL,
        BOTH | ace_flags::INHERIT_ONLY,
        1,
        sid("S-1-16-4096"),
    )]))
}

fn folder_control() -> u16 {
    control::SELF_RELATIVE
        | control::DACL_PROTECTED
        | control::SACL_AUTO_INHERITED
        | control::DACL_PRESENT
        | control::SACL_PRESENT
}

/// The descriptor of a new `$RECYCLE.BIN` folder, as Windows makes it:
/// owned by Administrators, full control for Administrators and SYSTEM that
/// passes down, and Users may add (no propagation). `user` is an account SID
/// (`S-1-5-21-a-b-c-rid`) that gives the group; `None` when it is none.
///
/// # Errors
/// The descriptor does not encode (never for these inputs).
pub fn container_descriptor(user: &Sid) -> Result<Option<Vec<u8>>> {
    let Some(group) = group_of(user) else {
        return Ok(None);
    };
    Descriptor {
        control: folder_control(),
        owner: Some(sid("S-1-5-32-544")),
        group: Some(group),
        dacl: AclSlot::Acl(Acl::new(vec![
            allow(BOTH, FULL, "S-1-5-32-544"),
            allow(BOTH, FULL, "S-1-5-18"),
            allow(ace_flags::NO_PROPAGATE_INHERIT, USERS_ADD, "S-1-5-32-545"),
        ])),
        sacl: label(),
    }
    .to_bytes()
    .map(Some)
}

/// The descriptor of the bin folder of `user` (`$RECYCLE.BIN\<SID>`): full
/// control for Administrators, SYSTEM and the account, all passing down to
/// what is binned. `None` when `user` is no `S-1-5-21-` account SID.
///
/// # Errors
/// The descriptor does not encode (never for these inputs).
pub fn user_descriptor(user: &Sid) -> Result<Option<Vec<u8>>> {
    let Some(group) = group_of(user) else {
        return Ok(None);
    };
    Descriptor {
        control: folder_control(),
        owner: Some(sid("S-1-5-32-544")),
        group: Some(group),
        dacl: AclSlot::Acl(Acl::new(vec![
            allow(BOTH, FULL, "S-1-5-32-544"),
            allow(BOTH, FULL, "S-1-5-18"),
            Ace::new(ace_type::ALLOWED, BOTH, FULL, user.clone()),
        ])),
        sacl: label(),
    }
    .to_bytes()
    .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-2807232693-2278685875-237588584-1001";
    /// The `$I` file Windows wrote for `D:\binned.txt` (8 bytes, `recycle-item.vhd`).
    const WINDOWS_I: &str = "02000000000000000800000000000000c030df6f0680dd010e00000044003a005c00620069006e006e00650064002e007400780074000000";
    /// `$RECYCLE.BIN`'s descriptor on that volume (168 bytes).
    const WINDOWS_CONTAINER: &str = "010014987c0000008c000000140000003000000002001c0001000000110b14000100000001010000000000100010000002004c000300000000031800ff011f000102000000000005200000002002000000031400ff011f0001010000000000051200000000041800ad0112000102000000000005200000002102000001020000000000052000000020020000010500000000000515000000b5f852a7b3fcd1876850290e01020000";
    /// The user's folder's descriptor on that volume (180 bytes).
    const WINDOWS_USER: &str = "010014988800000098000000140000003000000002001c0001000000110b140001000000010100000000001000100000020058000300000000031800ff011f000102000000000005200000002002000000031400ff011f0001010000000000051200000000032400ff011f00010500000000000515000000b5f852a7b3fcd1876850290ee903000001020000000000052000000020020000010500000000000515000000b5f852a7b3fcd1876850290e01020000";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn windows_info() -> Info {
        Info {
            size: 8,
            deleted: 0x01dd_8006_6fdf_30c0,
            path: "D:\\binned.txt".to_owned(),
        }
    }

    #[test]
    fn our_info_bytes_are_the_bytes_windows_wrote() {
        let windows = unhex(WINDOWS_I);
        assert_eq!(windows_info().to_bytes().unwrap(), windows);
        assert_eq!(Info::parse(&windows).unwrap(), windows_info());
        // The count includes the closing zero: 13 characters, 14 units.
        assert_eq!(u32_at(&windows, 24).unwrap(), 14);
    }

    #[test]
    fn the_bin_descriptors_are_the_bytes_windows_wrote() {
        let user = Sid::parse_str(USER).unwrap();
        assert_eq!(
            container_descriptor(&user).unwrap().unwrap(),
            unhex(WINDOWS_CONTAINER)
        );
        assert_eq!(
            user_descriptor(&user).unwrap().unwrap(),
            unhex(WINDOWS_USER)
        );
        // Both are parsed back to the same by the reader's model.
        assert!(Descriptor::parse(&unhex(WINDOWS_USER)).is_ok());
        // A SID that is no account of a machine or domain has no bin descriptor.
        for text in ["S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3", "S-1-1-0"] {
            let sid = Sid::parse_str(text).unwrap();
            assert!(container_descriptor(&sid).unwrap().is_none(), "{text}");
            assert!(user_descriptor(&sid).unwrap().is_none(), "{text}");
        }
    }

    #[test]
    fn info_round_trips_and_refuses_bad_paths() {
        for path in [
            "C:\\a",
            "E:\\Docs\\\u{e9}t\u{e9}\\\u{1F600}.txt",
            "D:\\x y\\z",
        ] {
            let info = Info {
                size: u64::MAX,
                deleted: 1,
                path: path.to_owned(),
            };
            assert_eq!(Info::parse(&info.to_bytes().unwrap()).unwrap(), info);
        }
        let empty = Info {
            size: 0,
            deleted: 0,
            path: String::new(),
        };
        assert!(empty.to_bytes().is_err());
        let zero = Info {
            path: "D:\\a\0b".to_owned(),
            ..empty.clone()
        };
        assert!(zero.to_bytes().is_err());
        let long = Info {
            path: format!("D:\\{}", "a".repeat(MAX_PATH_UNITS)),
            ..empty
        };
        assert!(long.to_bytes().is_err());
    }

    #[test]
    fn hostile_info_bytes_are_errors_not_panics() {
        let good = windows_info().to_bytes().unwrap();
        // Every cut of a good record.
        for cut in 0..good.len() {
            let _ = Info::parse(good.get(..cut).unwrap());
        }
        assert!(Info::parse(&good[..24]).is_err());
        // Every single-byte change.
        for at in 0..good.len() {
            for value in [0u8, 0xFF, 0x41] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = Info::parse(&bad);
            }
        }
        // An unknown version, an empty path, a count larger than the bytes, odd length.
        let mut v = good.clone();
        v[0] = 3;
        assert!(Info::parse(&v).is_err());
        let mut empty = good[..28].to_vec();
        empty.extend_from_slice(&[0, 0]);
        assert!(Info::parse(&empty).is_err());
        let mut big = good.clone();
        big[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Info::parse(&big).unwrap().path, "D:\\binned.txt");
        let mut odd = good.clone();
        odd.push(0x41);
        assert!(Info::parse(&odd).is_ok());
        // Version 1 reads as the old form: the path starts at 24.
        let mut old = vec![];
        old.extend_from_slice(&1u64.to_le_bytes());
        old.extend_from_slice(&5u64.to_le_bytes());
        old.extend_from_slice(&9u64.to_le_bytes());
        for unit in "C:\\old.txt".encode_utf16() {
            old.extend_from_slice(&unit.to_le_bytes());
        }
        old.extend_from_slice(&[0, 0]);
        let parsed = Info::parse(&old).unwrap();
        assert_eq!((parsed.size, parsed.path.as_str()), (5, "C:\\old.txt"));
    }

    #[test]
    fn tokens_names_and_paths() {
        let mut seen = std::collections::HashSet::new();
        for seed in 0..5000u64 {
            let t = token(seed);
            assert_eq!(t.len(), 6);
            assert!(
                t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            );
            seen.insert(t);
        }
        assert!(seen.len() > 4990, "a counter must spread: {}", seen.len());
        assert_eq!(
            pair_names("BKS7K2", "binned.txt"),
            ("$IBKS7K2.txt".to_owned(), "$RBKS7K2.txt".to_owned())
        );
        assert_eq!(pair_names("ABC123", "Makefile").0, "$IABC123");
        assert_eq!(pair_names("ABC123", ".hidden").0, "$IABC123");
        assert_eq!(pair_names("ABC123", "a.tar.gz").1, "$RABC123.gz");
        // An extension too long for a name is left off.
        let long = format!("a.{}", "x".repeat(250));
        assert_eq!(pair_names("ABC123", &long).0, "$IABC123");
        assert_eq!(data_name("$IBKS7K2.txt").as_deref(), Some("$RBKS7K2.txt"));
        assert_eq!(data_name("$I"), None);
        assert_eq!(data_name("binned.txt"), None);
        assert_eq!(drive_letter("d:\\x"), Some('D'));
        assert_eq!(drive_letter("\\\\server\\share"), None);
        assert_eq!(drive_letter("1:\\x"), None);
        assert_eq!(
            original_path('d', &["Docs", "Old"], "a.txt"),
            "D:\\Docs\\Old\\a.txt"
        );
        assert_eq!(original_path('D', &[], "a.txt"), "D:\\a.txt");
        let info = windows_info();
        assert_eq!(
            Info::filetime_of(info.deleted_unix()) / 10_000_000,
            info.deleted / 10_000_000
        );
    }
}

#[cfg(test)]
mod measure {
    use crate::mount;
    use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, Stream};
    use atlas_fs_core::io::block::MemSource;
    use std::sync::Arc;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Read-only: what Windows made of `$RECYCLE.BIN` on a VHD of F0's
    /// `-Make` (`ATLAS_NTFS_RECYCLE_IMAGE`). Prints the findings that §7.5
    /// copies: attributes, descriptors, `desktop.ini`, the `$I` bytes.
    #[test]
    #[ignore = "needs a Windows-made NTFS image with a binned item (ATLAS_NTFS_RECYCLE_IMAGE)"]
    #[allow(clippy::print_stdout)]
    fn windows_recycle_bin() {
        let Some(path) = std::env::var_os("ATLAS_NTFS_RECYCLE_IMAGE") else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let at = (0..bytes.len() / 512)
            .map(|s| s * 512)
            .find(|&o| bytes.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
            .expect("no NTFS boot sector");
        let fs = mount(Arc::new(MemSource::new(bytes[at..].to_vec()))).unwrap();
        let mut stack: Vec<(NodeId, String)> = vec![(fs.root(), String::new())];
        while let Some((dir, path)) = stack.pop() {
            let mut stream = fs.read_dir(dir).unwrap();
            let mut batch = DirBatch::new();
            loop {
                batch.clear();
                let progress = stream.next_batch(&mut batch, 256).unwrap();
                for e in batch.iter() {
                    let full = format!("{path}/{}", e.name);
                    let in_bin = full.to_ascii_uppercase().starts_with("/$RECYCLE.BIN");
                    let top = path.is_empty();
                    if !in_bin && !(top && e.name.eq_ignore_ascii_case("System Volume Information"))
                    {
                        if top {
                            println!("ROOT {} dir={}", e.name, e.is_browsable());
                        }
                        continue;
                    }
                    let node = fs.ctx().load(e.node.0).unwrap();
                    let std = node.std.as_ref();
                    println!(
                        "{full}: record {} dir {} attrs {:#x} security_id {:?} own_sd {} size {:?}",
                        e.node.0,
                        node.is_dir,
                        std.map_or(0, |s| s.attrs),
                        std.and_then(|s| s.security_id),
                        node.own_security.as_ref().map_or(0, Vec::len),
                        e.size
                    );
                    if let Some(raw) = fs.security(e.node).unwrap() {
                        println!("   sd {} bytes: {}", raw.len(), hex(&raw));
                    }
                    for (name, _) in &node.streams {
                        println!("   stream :{name}");
                    }
                    if e.is_browsable() {
                        stack.push((e.node, full));
                    } else if !e.name.eq_ignore_ascii_case("System Volume Information") {
                        let src = fs.open(e.node, Stream::Data).unwrap();
                        let len = usize::try_from(src.len().min(1024)).unwrap();
                        let mut buf = vec![0u8; len];
                        src.read_at(0, &mut buf).unwrap();
                        println!("   {} bytes: {}", src.len(), hex(&buf));
                    }
                }
                if matches!(progress, DirProgress::Done) {
                    break;
                }
            }
        }
    }
}
