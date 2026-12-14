// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! 8.3 names (design §6.6, unit N4).
//!
//! Windows writes a DOS name (`$FILE_NAME` namespace 2) beside the Win32 name
//! of a file whose long name is not a valid 8.3 name, when the volume has
//! 8.3 generation on. The setting is not stored on the volume, so
//! [`volume_makes_dos_names`] reads the evidence: a DOS name in the root or
//! in the first folders. [`plan`] then says what a new name gets: one name
//! with no DOS partner, one combined name (namespace 3), or a Win32 and a DOS
//! pair.
//!
//! Measured on Windows 11 images (`make-links-base.ps1`, N4): with 8.3 on, a
//! name that is a valid 8.3 name in any case is one namespace-3 `$FILE_NAME`
//! (`lower83.txt`), any other name is Win32 (1) + DOS (2) (`LONGFI~1.TXT`);
//! characters Windows cannot put in a short name are dropped (`café-long-name`
//! gives `CAF-LO~1.TXT`); the fifth name that would share a six-character
//! prefix gets two characters + four hex digits + `~1` (`CO5E00~1.TXT`). With
//! 8.3 off, every name is namespace 0, and so is every hard link's name.
//! Windows' own hash is not documented, and `chkdsk` only checks that DOS
//! names are valid and unique.

use super::super::attr::{ATTR_DIRECTORY_INDEX, ATTR_REPARSE};
use super::super::index::Walker;
use super::super::record::REF_MASK;
use super::super::{FIRST_USER_RECORD, Ntfs, ROOT_RECORD, upcase::Upcase};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::NodeId;

/// Namespace byte: one name that is both the Win32 and the DOS name.
pub const WIN32_AND_DOS: u8 = 3;
/// Namespace byte: the DOS name beside a Win32 name.
pub const DOS: u8 = 2;
/// Namespace byte of a name that has no DOS partner: what Windows 11 writes
/// with 8.3 off, and for every hard link (design §6.6 said Win32; measured).
pub const NO_DOS_NAMESPACE: u8 = 0;
/// Namespace byte of the Win32 name of a pair.
pub const WIN32: u8 = 1;

/// Folders the sampler looks into besides the root.
pub const SAMPLE_FOLDERS: usize = 64;
/// Entries read per sampled folder.
pub const SAMPLE_ENTRIES: u64 = 4096;

/// What a new name is written as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// One `$FILE_NAME` in namespace [`NO_DOS_NAMESPACE`] (the volume makes no
    /// DOS names).
    NoDos,
    /// One `$FILE_NAME` in namespace 3: the name is a valid 8.3 name.
    Combined,
    /// A Win32 `$FILE_NAME` and a DOS `$FILE_NAME` with this short name.
    Pair(Vec<u16>),
}

/// True for the characters a short name may contain (the ASCII subset).
fn legal(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '('
                | ')'
                | '-'
                | '@'
                | '^'
                | '_'
                | '`'
                | '{'
                | '}'
                | '~'
        )
}

fn chars(units: &[u16]) -> Vec<char> {
    char::decode_utf16(units.iter().copied())
        .map(|r| r.unwrap_or('_'))
        .collect()
}

/// True when `name` is a valid 8.3 name as it stands: a base of 1 to 8
/// characters, at most one dot, an extension of 1 to 3 characters, every
/// character legal. Case is not looked at.
pub fn is_8dot3(name: &[u16]) -> bool {
    let cs = chars(name);
    if cs.is_empty() || cs.len() > 12 {
        return false;
    }
    let mut parts = cs.split(|&c| c == '.');
    let base = parts.next().unwrap_or(&[]);
    let ext = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let ok = |p: &[char], max: usize| p.len() <= max && p.iter().copied().all(legal);
    if base.is_empty() || !ok(base, 8) {
        return false;
    }
    match ext {
        None => true,
        Some(e) => !e.is_empty() && ok(e, 3),
    }
}

/// The cleaned parts of a long name: base and extension, upper case, spaces,
/// dots and non-ASCII characters dropped, other illegal characters as `_`.
fn clean(long: &[u16]) -> (String, String) {
    let cs = chars(long);
    let start = cs.iter().take_while(|&&c| c == '.').count();
    let cs = cs.get(start..).unwrap_or(&[]);
    let (base, ext) = match cs.iter().rposition(|&c| c == '.') {
        Some(at) => (
            cs.get(..at).unwrap_or(&[]),
            cs.get(at.saturating_add(1)..).unwrap_or(&[]),
        ),
        None => (cs, &[][..]),
    };
    let map = |part: &[char]| -> String {
        part.iter()
            .filter(|&&c| c != ' ' && c != '.' && c.is_ascii())
            .map(|&c| {
                if legal(c) {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect()
    };
    (map(base), map(ext))
}

/// FNV-1a over the folded name and the attempt number.
fn hash(long: &[u16], up: &Upcase, attempt: u32) -> u16 {
    let mut h: u32 = 0x811C_9DC5 ^ attempt.wrapping_mul(0x9E37_79B9);
    for &u in long {
        for b in up.fold(u).to_le_bytes() {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
    }
    u16::try_from((h ^ (h >> 16)) & 0xFFFF).unwrap_or(0)
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// The short name for `long`, unique by `taken` (which says whether a
/// candidate is in use in the folder, in any namespace, case-insensitively).
/// `None` when every candidate is taken.
pub fn short_name(
    long: &[u16],
    up: &Upcase,
    taken: &mut dyn FnMut(&[u16]) -> Result<bool>,
) -> Result<Option<Vec<u16>>> {
    let (base, ext) = clean(long);
    let ext: String = ext.chars().take(3).collect();
    let dot_ext = if ext.is_empty() {
        String::new()
    } else {
        format!(".{ext}")
    };
    let base = if base.is_empty() {
        "_".to_owned()
    } else {
        base
    };
    // A name that is a legal 8.3 name once upper-cased is its own short name.
    if is_8dot3(long) {
        let own = units(&format!("{base}{dot_ext}"));
        if !taken(&own)? {
            return Ok(Some(own));
        }
    }
    for n in 1..=4u32 {
        let head: String = base.chars().take(6).collect();
        let cand = units(&format!("{head}~{n}{dot_ext}"));
        if !taken(&cand)? {
            return Ok(Some(cand));
        }
    }
    for attempt in 0..64u32 {
        let head: String = base.chars().take(2).collect();
        let cand = units(&format!("{head}{:04X}~1{dot_ext}", hash(long, up, attempt)));
        if !taken(&cand)? {
            return Ok(Some(cand));
        }
    }
    Ok(None)
}

/// What a new name `long` is written as. `generate` is the answer of
/// [`volume_makes_dos_names`].
pub fn plan(
    long: &[u16],
    generate: bool,
    up: &Upcase,
    taken: &mut dyn FnMut(&[u16]) -> Result<bool>,
) -> Result<Plan> {
    if !generate {
        return Ok(Plan::NoDos);
    }
    if is_8dot3(long) {
        return Ok(Plan::Combined);
    }
    match short_name(long, up, taken)? {
        Some(dos) => Ok(Plan::Pair(dos)),
        None => Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "short names",
        }),
    }
}

/// True when `dos` can be the short name `long` was given: the same
/// extension and a base that starts with the same characters (six before
/// `~N`, or two before the hash form). Used to pair a DOS `$FILE_NAME`
/// with its long name when one is removed.
pub fn belongs_to(dos: &[u16], long: &[u16]) -> bool {
    let d: String = chars(dos).into_iter().collect();
    let (base, ext) = clean(long);
    let ext: String = ext.chars().take(3).collect();
    let (dbase, dext) = match d.rfind('.') {
        Some(at) => (
            d.get(..at).unwrap_or(""),
            d.get(at.saturating_add(1)..).unwrap_or(""),
        ),
        None => (d.as_str(), ""),
    };
    if dext != ext {
        return false;
    }
    if dbase == base {
        return true;
    }
    let Some(tilde) = dbase.rfind('~') else {
        return false;
    };
    let head = dbase.get(..tilde).unwrap_or("");
    // `<=6 chars>~N` or `<2 chars><4 hex>~1`.
    let prefix6: String = base.chars().take(6).collect();
    if head == prefix6 {
        return true;
    }
    let prefix2: String = base.chars().take(2).collect();
    let hex = head.get(prefix2.len()..).unwrap_or("");
    head.starts_with(&prefix2) && hex.len() == 4 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// What one folder's index showed.
#[derive(Debug, Default)]
pub struct Sample {
    /// A DOS-namespace name was seen.
    pub dos: bool,
    /// Record numbers of folders in it (not links, not metadata files).
    pub folders: Vec<u64>,
}

/// Walks up to [`SAMPLE_ENTRIES`] entries of folder `record`.
pub fn sample_folder(fs: &Ntfs, record: u64) -> Result<Sample> {
    let mut walker = Walker::new(fs.tree_of(NodeId(record))?);
    let mut out = Sample::default();
    let mut seen = 0u64;
    while let Some(found) = walker.next_entry()? {
        seen = seen.saturating_add(1);
        if found.namespace == DOS {
            out.dos = true;
            break;
        }
        let number = found.file_ref & REF_MASK;
        if found.attrs & ATTR_DIRECTORY_INDEX != 0
            && found.attrs & ATTR_REPARSE == 0
            && number >= FIRST_USER_RECORD
            && number != record
        {
            out.folders.push(number);
        }
        if seen >= SAMPLE_ENTRIES {
            break;
        }
    }
    Ok(out)
}

/// True when the volume generates 8.3 names: a DOS name exists in the root
/// or in the first [`SAMPLE_FOLDERS`] folders found. Windows' per-volume
/// setting is not on the volume, so its effect is the evidence (design
/// §6.6). A volume with no evidence reads as "off": the safe answer, since a
/// Win32-only name is valid whichever way Windows is set.
pub fn volume_makes_dos_names(fs: &Ntfs) -> Result<bool> {
    let root = sample_folder(fs, ROOT_RECORD)?;
    if root.dos {
        return Ok(true);
    }
    for &folder in root.folders.iter().take(SAMPLE_FOLDERS) {
        // A damaged folder costs the sample, not the mount.
        if sample_folder(fs, folder).is_ok_and(|s| s.dos) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The namespace a name written without a DOS partner gets.
pub const fn single_namespace(plan: &Plan) -> u8 {
    match plan {
        Plan::Combined => WIN32_AND_DOS,
        _ => NO_DOS_NAMESPACE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn s(v: &[u16]) -> String {
        String::from_utf16_lossy(v)
    }

    fn up() -> Upcase {
        Upcase::fallback()
    }

    fn free(_: &[u16]) -> Result<bool> {
        Ok(false)
    }

    #[test]
    fn which_names_are_8dot3() {
        for good in [
            "A.TXT",
            "readme",
            "README.MD",
            "12345678.123",
            "A~1",
            "A-B_C.X",
            "x.y",
        ] {
            assert!(is_8dot3(&u(good)), "{good}");
        }
        for bad in [
            "",
            "a b.txt",
            "123456789.txt",
            "a.1234",
            "a.b.c",
            ".git",
            "a.",
            "a+b",
            "a,b",
            "é.txt",
            "a[1]",
            "12345678901234",
        ] {
            assert!(!is_8dot3(&u(bad)), "{bad:?}");
        }
    }

    #[test]
    fn short_names_follow_the_published_rules() {
        let shorten = |long: &str| s(&short_name(&u(long), &up(), &mut free).unwrap().unwrap());
        // The Windows-made image's own pair (measured): ALONGF~1.TXT.
        assert_eq!(shorten("A Long File Name.txt"), "ALONGF~1.TXT");
        assert_eq!(shorten("My Document.docx"), "MYDOCU~1.DOC");
        assert_eq!(shorten("two.dots.tar.gz"), "TWODOT~1.GZ");
        assert_eq!(shorten(".gitignore"), "GITIGN~1");
        assert_eq!(shorten("a+b,c;d=e[f].txt"), "A_B_C_~1.TXT");
        assert_eq!(shorten("café-long-name.txt"), "CAF-LO~1.TXT");
        // A name that is 8.3 once upper-cased is its own short name.
        assert_eq!(shorten("hello.txt"), "HELLO.TXT");
        assert_eq!(shorten("noext name here"), "NOEXTN~1");
    }

    #[test]
    fn collisions_walk_the_tail_then_the_hash_form() {
        let mut used: Vec<String> = Vec::new();
        for i in 0..40 {
            let long = format!("collide-name-number-{i}.txt");
            let mut taken = |c: &[u16]| Ok(used.iter().any(|x| x.eq_ignore_ascii_case(&s(c))));
            let dos = s(&short_name(&u(&long), &up(), &mut taken).unwrap().unwrap());
            assert!(is_8dot3(&u(&dos)), "{dos}");
            assert!(!used.contains(&dos), "{dos} used twice");
            used.push(dos);
        }
        assert_eq!(
            &used[..4],
            [
                "COLLID~1.TXT",
                "COLLID~2.TXT",
                "COLLID~3.TXT",
                "COLLID~4.TXT"
            ]
        );
        // From the fifth on: two characters, four hex digits, ~1.
        for dos in &used[4..] {
            assert!(dos.starts_with("CO") && dos.ends_with("~1.TXT"), "{dos}");
            assert!(dos[2..6].chars().all(|c| c.is_ascii_hexdigit()), "{dos}");
        }
    }

    #[test]
    fn everything_taken_is_no_space() {
        let mut all = |_: &[u16]| Ok(true);
        assert!(
            short_name(&u("long name here.txt"), &up(), &mut all)
                .unwrap()
                .is_none()
        );
        let e = plan(&u("long name here.txt"), true, &up(), &mut all).unwrap_err();
        assert!(matches!(e, Error::NoSpace { .. }));
    }

    #[test]
    fn the_plan_follows_the_volume() {
        let mut t = free;
        assert_eq!(
            plan(&u("a long name.txt"), false, &up(), &mut t).unwrap(),
            Plan::NoDos
        );
        assert_eq!(
            plan(&u("README.TXT"), true, &up(), &mut t).unwrap(),
            Plan::Combined
        );
        // Measured: a valid 8.3 name in lower case is one namespace-3 name too.
        assert_eq!(
            plan(&u("lower83.txt"), true, &up(), &mut t).unwrap(),
            Plan::Combined
        );
        match plan(&u("a long name.txt"), true, &up(), &mut t).unwrap() {
            Plan::Pair(d) => assert_eq!(s(&d), "ALONGN~1.TXT"),
            other => panic!("{other:?}"),
        }
        assert_eq!(single_namespace(&Plan::Combined), 3);
        assert_eq!(single_namespace(&Plan::NoDos), 0);
    }

    #[test]
    fn a_short_name_finds_its_long_name() {
        assert!(belongs_to(&u("ALONGF~1.TXT"), &u("A Long File Name.txt")));
        assert!(belongs_to(&u("ALONGF~3.TXT"), &u("A Long File Name.txt")));
        assert!(!belongs_to(&u("ALONGF~1.TXT"), &u("Another long.txt")));
        assert!(!belongs_to(&u("ALONGF~1.DOC"), &u("A Long File Name.txt")));
        assert!(belongs_to(&u("HELLO.TXT"), &u("hello.txt")));
        // The hash form: two characters, four hex digits.
        let mut used = vec![];
        for i in 0..8 {
            let long = format!("collide-name-number-{i}.txt");
            let mut taken = |c: &[u16]| Ok(used.iter().any(|x: &String| *x == s(c)));
            let d = s(&short_name(&u(&long), &up(), &mut taken).unwrap().unwrap());
            assert!(belongs_to(&u(&d), &u(&long)), "{d}");
            used.push(d);
        }
    }

    #[test]
    fn hostile_names_never_panic() {
        let mut rng = 0x1234_5678u32;
        for _ in 0..2000 {
            let len = (rng % 40) as usize;
            let name: Vec<u16> = (0..len)
                .map(|_| {
                    rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    // Include lone surrogates, dots and spaces.
                    [0xD800, 0xDC00, 0x2E, 0x20, 0x41, 0x7E, 0xE9, 0x4E00][(rng >> 24) as usize % 8]
                })
                .collect();
            let mut t = free;
            if let Some(d) = short_name(&name, &up(), &mut t).unwrap() {
                assert!(is_8dot3(&d), "{d:?} from {name:?}");
            }
        }
    }

    #[test]
    fn a_volume_with_a_dos_name_reads_as_on() {
        let built = crate::test_volume::standard();
        let fs = crate::mount(std::sync::Arc::new(
            atlas_fs_core::io::block::MemSource::new(built.trimmed()),
        ))
        .unwrap();
        // The standard volume has BIG~1.BIN beside big.bin in its root.
        assert!(volume_makes_dos_names(&fs).unwrap());
    }
}
