// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Images for Windows' own check (`check-ntfs.ps1`): the engine changes a copy
//! of a Windows-made base, one kind of `$Secure` change per image.

use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use super::below::{Below, apply_below};
use super::tests::{ace, acl, descriptor, sid};
use super::{Descriptor, Sid, ace_flags, ace_type};
use crate::write::engine::{NtfsWrite, mount_writable};
use crate::write::engine_tests::put;
use atlas_fs_core::fs::{
    ApplySecurity, FileSystem, FileSystemWrite, NewTimes, NodeId, SetTimes, Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, WritableSlice};
use atlas_fs_core::io::file::FileTarget;

const BOTH: u8 = ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT;
const FULL: u32 = 0x1F_01FF;

/// A descriptor owned by user `rid`: full control for Administrators (the
/// check script reads the files), the system and that user, inherited below.
fn granting(rid: u32) -> Vec<u8> {
    with_flags(rid, BOTH)
}

/// The same for a file: no entry says anything about items below.
fn granting_file(rid: u32) -> Vec<u8> {
    with_flags(rid, 0)
}

fn with_flags(rid: u32, flags: u8) -> Vec<u8> {
    let user = sid(&format!("S-1-5-21-1-2-3-{rid}"));
    let admins = sid("S-1-5-32-544");
    let system = sid("S-1-5-18");
    let list = acl(&[
        ace(ace_type::ALLOWED, flags, FULL, &admins),
        ace(ace_type::ALLOWED, flags, FULL, &system),
        ace(ace_type::ALLOWED, flags, FULL, &user),
    ]);
    descriptor(Some(&user), Some(&system), Some(Some(&list)), 0)
}

fn dir(fs: &NtfsWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_dir(parent, name, &NewTimes::default())
        .expect("creates")
}

fn set(fs: &NtfsWrite, node: NodeId, d: &[u8]) {
    fs.set_security(node, d, ApplySecurity::ThisItem)
        .expect("sets");
}

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// One `files` entry of `expect.json`. `icacls` lines hold no quotes.
fn entry(path: &str, bytes: Option<&[u8]>, icacls: &[&str]) -> String {
    let lines: Vec<String> = icacls
        .iter()
        .map(|l| format!("\"{}\"", l.replace('\\', "\\\\")))
        .collect();
    let data = bytes.map_or(String::new(), |b| {
        format!(", \"size\": {}, \"sha256\": \"{}\"", b.len(), sha(b))
    });
    format!(
        "{{ \"path\": \"{path}\"{data}, \"icacls\": [{}] }}",
        lines.join(", ")
    )
}

/// The NTFS partition of a copy of `base`, at `queue/<name>.vhd`.
fn copy_of(bases: &Path, queue: &Path, base: &str, name: &str) -> Arc<dyn BlockTarget> {
    let dst = queue.join(format!("{name}.vhd"));
    std::fs::copy(bases.join(format!("{base}.vhd")), &dst).expect("copies the base");
    let whole = Arc::new(FileTarget::open(&dst).expect("opens"));
    let mut head = vec![0u8; 4 << 20];
    whole.read_at(0, &mut head).expect("reads");
    let at = (0..head.len() / 512)
        .map(|i| i * 512)
        .find(|&o| head.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
        .expect("an NTFS boot sector");
    let le = |from: usize, n: usize| -> u64 {
        head[at + from..at + from + n]
            .iter()
            .rev()
            .fold(0u64, |v, &b| (v << 8) | u64::from(b))
    };
    let len = (le(0x28, 8) + 1) * le(0x0B, 2);
    Arc::new(WritableSlice::new(whole, at as u64, len).expect("slice"))
}

/// Runs `change` on the image, closes it, checks that our checker finds
/// nothing new and writes `expect.json`.
fn image(
    (bases, queue): (&Path, &Path),
    (base, name): (&str, &str),
    note: &str,
    usn: &[&str],
    change: impl FnOnce(&NtfsWrite) -> Vec<String>,
) {
    // An image that is queued keeps its report: it is not written again.
    if queue.join(format!("{name}.vhd")).exists() {
        return;
    }
    let part = copy_of(bases, queue, base, name);
    let problems = || -> Vec<String> {
        crate::check::check(part.clone() as Arc<dyn BlockSource>)
            .problems
            .into_iter()
            .map(|p| p.text)
            .collect()
    };
    let before = problems();
    let fs = mount_writable(part.clone(), Default::default()).expect("mounts");
    let files = change(&fs);
    fs.close().expect("closes");
    drop(fs);
    let new: Vec<_> = problems()
        .into_iter()
        .filter(|p| !before.contains(p))
        .collect();
    assert!(new.is_empty(), "{name}: {new:?}");
    let usn: Vec<String> = usn.iter().map(|r| format!("\"{r}\"")).collect();
    let json = format!(
        "{{\n  \"name\": \"{name}\",\n  \"unit\": \"S5\",\n  \"note\": \"{note}\",\n  \"files\": [\n    {}\n  ],\n  \"usn\": [{}]\n}}\n",
        files.join(",\n    "),
        usn.join(", ")
    );
    std::fs::write(queue.join(format!("{name}.expect.json")), json).expect("writes");
}

/// `Y3_S5_BASES=<bases dir> Y3_S5_QUEUE=<queue dir>`.
#[test]
#[ignore = "needs the Windows-made bases: set Y3_S5_BASES and Y3_S5_QUEUE"]
fn write_security_images_for_windows() {
    let (Some(bases), Some(queue)) = (
        std::env::var_os("Y3_S5_BASES"),
        std::env::var_os("Y3_S5_QUEUE"),
    ) else {
        return;
    };
    let dirs = (Path::new(&bases), Path::new(&queue));

    image(
        dirs,
        ("acl-folders", "s5-inherit"),
        "files and a folder created below folders with inheritable entries, one of them protected",
        &[],
        |fs| {
            let find = |n: &str| fs.lookup(fs.root(), n).expect("reads").expect("exists");
            let shared = find("shared");
            put(fs, shared, "new.txt", b"inherits modify");
            let sub = dir(fs, shared, "sub");
            put(fs, sub, "deep.txt", b"two levels down");
            put(fs, find("readonly"), "ro.txt", b"inherits read");
            vec![
                entry(
                    "shared/new.txt",
                    Some(b"inherits modify"),
                    &["Everyone:(I)(M)"],
                ),
                entry("shared/sub", None, &["Everyone:(I)(OI)(CI)(M)"]),
                entry(
                    "shared/sub/deep.txt",
                    Some(b"two levels down"),
                    &["Everyone:(I)(M)"],
                ),
                entry(
                    "readonly/ro.txt",
                    Some(b"inherits read"),
                    &["BUILTIN\\Users:(I)(RX)", "BUILTIN\\Administrators:(I)(F)"],
                ),
            ]
        },
    );

    image(
        dirs,
        ("base-4k", "s5b-set"),
        "set_security on a folder and a file; a file created after in the folder inherits",
        &[],
        |fs| {
            let top = dir(fs, fs.root(), "s5");
            set(fs, top, &granting(1001));
            let own = put(fs, top, "own.txt", b"set after");
            set(fs, own, &granting_file(1002));
            put(fs, top, "child.txt", b"inherits");
            vec![
                entry("s5", None, &["S-1-5-21-1-2-3-1001:(OI)(CI)(F)"]),
                entry(
                    "s5/own.txt",
                    Some(b"set after"),
                    &["S-1-5-21-1-2-3-1002:(F)"],
                ),
                entry(
                    "s5/child.txt",
                    Some(b"inherits"),
                    &["S-1-5-21-1-2-3-1001:(I)(F)"],
                ),
            ]
        },
    );

    image(
        dirs,
        ("base-4k", "s5-root"),
        "the root's $SECURITY_DESCRIPTOR attribute moved to $Secure with new entries",
        &[],
        |fs| {
            set(fs, fs.root(), &granting(1003));
            put(fs, fs.root(), "after.txt", b"after the root");
            vec![entry(
                "after.txt",
                Some(b"after the root"),
                &["S-1-5-21-1-2-3-1003:(I)(F)"],
            )]
        },
    );

    image(
        dirs,
        ("usn-on", "s5b-push"),
        "the first stored descriptor pushes the resident $SII leaf into a block; the change journal",
        &["Security change"],
        |fs| {
            let f = put(fs, fs.root(), "secured.txt", b"journaled");
            set(fs, f, &granting_file(1004));
            vec![entry(
                "secured.txt",
                Some(b"journaled"),
                &["S-1-5-21-1-2-3-1004:(F)"],
            )]
        },
    );

    image(
        dirs,
        ("base-4k", "s5b-cross"),
        "2,500 descriptors: $SDS past its first 256 KiB pair, index splits, record 9 with an attribute list",
        &[],
        |fs| {
            let target = put(fs, fs.root(), "target.txt", b"many");
            for rid in 0..2500u32 {
                set(fs, target, &granting_file(10_000 + rid));
            }
            put(fs, fs.root(), "first.txt", b"still readable");
            vec![
                entry("target.txt", Some(b"many"), &["S-1-5-21-1-2-3-12499:(F)"]),
                entry("first.txt", Some(b"still readable"), &[]),
            ]
        },
    );

    for (base, name) in [("usn-on", "s5-times-usn"), ("8dot3-on", "s5-times-83")] {
        let usn: &[&str] = if base == "usn-on" {
            &["Basic info change"]
        } else {
            &[]
        };
        let note = "dates set after the items were made and the folders filled: a name with a short name, a non-resident file, two folders";
        image(dirs, (base, name), note, usn, |fs| {
            // 2001-09-09 and 2004-11-09, in FILETIME ticks as the script reads them.
            let times = SetTimes {
                created: Some(Timestamp::from_unix(1_000_000_000, 0)),
                modified: Some(Timestamp::from_unix(1_100_000_000, 0)),
                accessed: Some(Timestamp::from_unix(1_200_000_000, 0)),
                changed: Some(Timestamp::from_unix(1_300_000_000, 0)),
            };
            let big = vec![b'z'; 100_000];
            let top = dir(fs, fs.root(), "s5-times");
            let sub = dir(fs, top, "sub");
            let long = put(fs, sub, "a long name that needs a short one.txt", b"long");
            let data = put(fs, top, "big.bin", &big);
            let deep = put(fs, sub, "deep.txt", b"two levels");
            for node in [long, data, deep, sub, top] {
                fs.set_times(node, &times).expect("sets");
            }
            let dated = |entry: String| {
                entry.replacen(
                    "{ ",
                    "{ \"created\": 126444736000000000, \"modified\": 127444736000000000, ",
                    1,
                )
            };
            [
                entry("s5-times", None, &[]),
                entry("s5-times/sub", None, &[]),
                entry("s5-times/big.bin", Some(&big), &[]),
                entry(
                    "s5-times/sub/a long name that needs a short one.txt",
                    Some(b"long"),
                    &[],
                ),
                entry("s5-times/sub/deep.txt", Some(b"two levels"), &[]),
            ]
            .map(dated)
            .to_vec()
        });
    }

    for (name, mode, note) in [
        (
            "s5-reinherit",
            Below::Propagate,
            "a folder's new inheritable entries passed on to what is below it; own entries kept",
        ),
        (
            "s5-replace",
            Below::Replace,
            "replace all child permissions below a folder, a protected child included",
        ),
    ] {
        image(dirs, ("base-4k", name), note, &[], |fs| {
            let top = dir(fs, fs.root(), "s5");
            set(fs, top, &granting(1005));
            let sub = dir(fs, top, "sub");
            put(fs, sub, "deep.txt", b"two levels");
            let own = put(fs, top, "own.txt", b"own entry");
            let mut mine = Descriptor::parse(&fs.security(own).unwrap().unwrap()).unwrap();
            mine.set_rights(&Sid::parse_str("S-1-1-0").unwrap(), true, FULL, 0);
            set(fs, own, &mine.to_bytes().unwrap());
            for n in 0..1100u32 {
                put(fs, sub, &format!("f{n:04}.txt"), b"x");
            }
            let report = apply_below(fs, fs, top, &granting(1006), mode, &mut |_| {
                ControlFlow::Continue(())
            })
            .expect("walks");
            assert_eq!((report.changed, report.skipped), (1103, 0), "{report:?}");
            let own_lines: &[&str] = match mode {
                Below::Propagate => &["Everyone:(F)", "S-1-5-21-1-2-3-1006:(I)(F)"],
                Below::Replace => &["S-1-5-21-1-2-3-1006:(I)(F)"],
            };
            vec![
                entry("s5/own.txt", Some(b"own entry"), own_lines),
                entry("s5/sub", None, &["S-1-5-21-1-2-3-1006:(I)(OI)(CI)(F)"]),
                entry(
                    "s5/sub/deep.txt",
                    Some(b"two levels"),
                    &["S-1-5-21-1-2-3-1006:(I)(F)"],
                ),
                entry(
                    "s5/sub/f1099.txt",
                    Some(b"x"),
                    &["S-1-5-21-1-2-3-1006:(I)(F)"],
                ),
            ]
        });
    }
}

/// `Y3_S5_BASES=<bases dir> Y3_S5_QUEUE=<scratch dir>`: how long a walk of
/// 10,000 files takes on a Windows-made volume.
#[test]
#[ignore = "a measurement: set Y3_S5_BASES and Y3_S5_QUEUE, run in release"]
#[allow(clippy::print_stdout)]
fn time_a_walk_of_10_000_items() {
    let (Some(bases), Some(queue)) = (
        std::env::var_os("Y3_S5_BASES"),
        std::env::var_os("Y3_S5_QUEUE"),
    ) else {
        return;
    };
    let part = copy_of(
        Path::new(&bases),
        Path::new(&queue),
        "base-4k",
        "walk-timing",
    );
    let fs = mount_writable(part, Default::default()).expect("mounts");
    let top = dir(&fs, fs.root(), "walk");
    set(&fs, top, &granting(1005));
    fs.batch(&mut |w| {
        for n in 0..10_000u32 {
            w.create_file(
                top,
                &format!("f{n:05}.txt"),
                &mut &b""[..],
                0,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )?;
        }
        Ok(())
    })
    .expect("creates");
    let started = std::time::Instant::now();
    let report = apply_below(
        &fs,
        &fs,
        top,
        &granting(1006),
        Below::Propagate,
        &mut |_| ControlFlow::Continue(()),
    )
    .expect("walks");
    println!("{} changed in {:?}", report.changed, started.elapsed());
    fs.close().expect("closes");
}
