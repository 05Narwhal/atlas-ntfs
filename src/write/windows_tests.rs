// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Measurements against volumes Windows made (ignored tests, the images are
//! only read: a copy in memory is what the writer touches).

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::mount_writable;
use super::engine_tests::opts;
use super::record::{NonRes, Rec, Value};
use crate::attr;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, Stream};
use atlas_fs_core::io::block::{MemSource, MemTarget};

fn partition(path: &str) -> Vec<u8> {
    let file = std::fs::read(path).expect("the VHD reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    file[at..].to_vec()
}

fn data_header(rec: &Rec) -> (u16, NonRes) {
    for a in &rec.attrs {
        if a.ty == attr::DATA
            && a.name.is_empty()
            && let Value::NonResident(n) = &a.value
        {
            return (a.flags, n.clone());
        }
    }
    panic!("no non-resident $DATA");
}

/// Our checker on Windows' volumes, and the `$DATA` header of a file we write
/// into the compressed folder of `compressed-folder.vhd` against the one
/// Windows wrote there (`text.txt`, record 40, measured by `dump_raw_record`).
///
/// `Y3_N5_VHDS=<compressed-folder.vhd;usn-on.vhd;...> cargo test --lib
/// windows_compressed -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N5_VHDS"]
#[allow(clippy::print_stdout)]
fn windows_compressed_header_equals_ours() {
    let Ok(list) = std::env::var("Y3_N5_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let bytes = partition(path);
        let report = crate::check::check(Arc::new(MemSource::new(bytes.clone())));
        println!("=== {path}: checker says {:?}", report.problems);
        let fs = crate::mount(Arc::new(MemSource::new(bytes.clone()))).expect("mounts");
        let Some(comp) = fs.lookup(fs.root(), "comp").unwrap() else {
            continue;
        };
        let text = fs.lookup(comp, "text.txt").unwrap().expect("text.txt");
        let src = fs.open(text, Stream::Data).unwrap();
        let mut content = vec![0u8; usize::try_from(src.len()).unwrap()];
        src.read_at(0, &mut content).unwrap();
        // Windows' header.
        let t = Arc::new(MemTarget::new(bytes));
        let w = mount_writable(t.clone(), opts()).expect("mounts writable");
        let mut raw = w.lock().read_raw(text.0).unwrap();
        let theirs = Rec::parse(&mut raw, text.0).unwrap();
        let (tf, tn) = data_header(&theirs);
        // Ours: the same bytes into the same folder, inheriting its flag.
        let comp = w.lookup(w.root(), "comp").unwrap().unwrap();
        let mine = w
            .create_file(
                comp,
                "ours.txt",
                &mut &content[..],
                content.len() as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .unwrap();
        let mut raw = w.lock().read_raw(mine.0).unwrap();
        let ours = Rec::parse(&mut raw, mine.0).unwrap();
        let (of, on) = data_header(&ours);
        println!("windows: flags {tf:#x} {tn:?}");
        println!("ours:    flags {of:#x} {on:?}");
        assert_eq!(tf, of);
        assert_eq!(
            (tn.unit_shift, tn.allocated, tn.real, tn.init, tn.compressed),
            (on.unit_shift, on.allocated, on.real, on.init, on.compressed)
        );
        let shape = |n: &NonRes| -> Vec<(u64, bool)> {
            n.runs.iter().map(|r| (r.len, r.lcn.is_some())).collect()
        };
        assert_eq!(shape(&tn), shape(&on));
        let si = |r: &Rec| crate::write::ops::si_attributes(r).unwrap();
        assert_eq!(si(&theirs), si(&ours), "attributes");
        // A folder made inside it carries the flag on its index root too.
        let sub = w.create_dir(comp, "sub", &NewTimes::default()).unwrap();
        let mut raw = w.lock().read_raw(sub.0).unwrap();
        let rec = Rec::parse(&mut raw, sub.0).unwrap();
        let mut raw = w.lock().read_raw(comp.0).unwrap();
        let parent = Rec::parse(&mut raw, comp.0).unwrap();
        let flags_of = |r: &Rec| {
            r.attrs
                .iter()
                .find(|a| a.ty == attr::INDEX_ROOT)
                .map(|a| a.flags)
        };
        assert_eq!(flags_of(&rec), flags_of(&parent));
        w.close().unwrap();
        let after = crate::check::check(Arc::new(MemSource::new(t.snapshot())));
        println!("after our writes: {:?}", after.problems);
    }
}

/// Throughput of a compressed copy into a copy of a Windows-made 4 KiB-cluster
/// volume held in memory (the bar of design §6.4 is 200 MB/s on typical files);
/// `Y3_N5_SPEED=<base-4k.vhd> cargo test --release --lib compressed_copy_speed
/// -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: set Y3_N5_SPEED to a 4 KiB-cluster VHD"]
#[allow(clippy::print_stdout)]
fn compressed_copy_speed() {
    let Ok(path) = std::env::var("Y3_N5_SPEED") else {
        return;
    };
    let words: Vec<Vec<u8>> = {
        let mut s = 12345u64;
        let mut r = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        (0..2000)
            .map(|_| {
                (0..(2 + r() % 9))
                    .map(|_| b'a' + (r() % 26) as u8)
                    .collect()
            })
            .collect()
    };
    let mut s = 99u64;
    let mut r = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let mb = 40usize;
    let mut text = Vec::new();
    while text.len() < mb << 20 {
        text.extend_from_slice(&words[(r() % 2000) as usize]);
        text.push(b' ');
    }
    text.truncate(mb << 20);
    let noise: Vec<u8> = (0..(mb << 20)).map(|_| r() as u8).collect();
    for (name, data, compress) in [
        ("text, compressed", &text, true),
        ("random, compressed", &noise, true),
        ("text, plain", &text, false),
    ] {
        let t = Arc::new(MemTarget::new(partition(&path)));
        let w = mount_writable(t, opts()).expect("mounts writable");
        let spec = atlas_fs_core::fs::NewFile {
            len: data.len() as u64,
            compress: Some(compress),
            ..atlas_fs_core::fs::NewFile::default()
        };
        let start = std::time::Instant::now();
        let n = w
            .create_file_with(w.root(), "speed.bin", &mut &data[..], &spec, &mut |_| {
                ControlFlow::Continue(())
            })
            .unwrap();
        let secs = start.elapsed().as_secs_f64();
        let src = w.open(n, Stream::Data).unwrap();
        let mut back = vec![0u8; data.len()];
        src.read_at(0, &mut back).unwrap();
        assert!(&back == data);
        println!(
            "{name}: {:.0} MB/s ({} threads available)",
            data.len() as f64 / secs / 1e6,
            std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
        );
    }
}

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes unit N5's tree into the image named by `Y3_N5_IMAGE` (made by
/// `mkntfs`) and a manifest of `path<TAB>length<TAB>sha256` to
/// `Y3_N5_IMAGE.manifest`, for `ntfsfix -n`, `ntfsls` and `ntfscat` in WSL.
#[test]
#[ignore = "needs an image made by mkntfs: set Y3_N5_IMAGE"]
fn write_the_n5_tree_into_a_mkntfs_image() {
    let Ok(path) = std::env::var("Y3_N5_IMAGE") else {
        return;
    };
    let target = Arc::new(
        atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).expect("opens"),
    );
    let fs = mount_writable(target, super::engine::WriteOptions::default()).expect("mounts");
    let cs = u64::from(fs.reader.read().unwrap().geo.cluster_size);
    let files = super::data_tests::n5_tree(&fs, cs);
    fs.close().unwrap();
    let manifest: String = files
        .iter()
        .map(|f| {
            format!(
                "{}	{}	{}
",
                f.path,
                f.bytes.len(),
                sha(&f.bytes)
            )
        })
        .collect();
    std::fs::write(format!("{path}.manifest"), manifest).unwrap();
    let src = atlas_fs_core::io::file::FileSource::open(std::path::Path::new(&path)).unwrap();
    let r = crate::check::check(Arc::new(src));
    assert!(r.is_clean(), "{:?}", r.problems);
}

/// Copies Windows-made base VHDs into the chkdsk queue and writes unit N5's
/// tree into the copies (4 KiB clusters: compression and sparse files; 64 KiB:
/// sparse files only), with an `expect.json` that names the Windows
/// attributes. `Y3_N3_BASES=<bases dir> Y3_N3_QUEUE=<queue dir>`.
#[test]
#[ignore = "needs the Windows-made bases: set Y3_N3_BASES and Y3_N3_QUEUE"]
fn write_the_n5_tree_into_copies_of_windows_bases() {
    use atlas_fs_core::io::block::WritableSlice;
    let (Ok(bases), Ok(queue)) = (std::env::var("Y3_N3_BASES"), std::env::var("Y3_N3_QUEUE"))
    else {
        return;
    };
    for base in ["base-4k", "base-64k", "compressed-folder"] {
        let src = std::path::Path::new(&bases).join(format!("{base}.vhd"));
        let dst = std::path::Path::new(&queue).join(format!("n5-{base}.vhd"));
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
        let fs = mount_writable(part.clone(), super::engine::WriteOptions::default())
            .expect("a Windows volume mounts for writing");
        let cs = u64::from(fs.reader.read().unwrap().geo.cluster_size);
        let mut files = super::data_tests::n5_tree(&fs, cs);
        // Into the compressed folder Windows made: its index root is rewritten
        // by the first item added, which must keep its compressed flag.
        if let Some(comp) = fs.lookup(fs.root(), "comp").unwrap() {
            let text: Vec<u8> = b"added to a Windows-made compressed folder. "
                .iter()
                .cycle()
                .take(120 * 1024)
                .copied()
                .collect();
            fs.create_file(
                comp,
                "added.txt",
                &mut &text[..],
                text.len() as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .unwrap();
            files.push(super::data_tests::Expected {
                path: "comp/added.txt".into(),
                bytes: text.clone(),
                attributes: vec!["Compressed"],
            });
            let sub = fs
                .create_dir(comp, "added-sub", &NewTimes::default())
                .unwrap();
            fs.create_file(
                sub,
                "inner.txt",
                &mut &text[..],
                text.len() as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .unwrap();
            files.push(super::data_tests::Expected {
                path: "comp/added-sub/inner.txt".into(),
                bytes: text,
                attributes: vec!["Compressed"],
            });
        }
        fs.close().unwrap();
        // Our checker first: nothing goes to Julian's elevated run unchecked.
        let report = crate::check::check(part);
        assert!(report.is_clean(), "{base}: {:?}", report.problems);
        let entries: Vec<String> = files
            .iter()
            .map(|f| {
                let attrs: Vec<String> = f.attributes.iter().map(|a| format!("\"{a}\"")).collect();
                format!(
                    "{{ \"path\": \"{}\", \"size\": {}, \"sha256\": \"{}\", \"attributes\": [{}] }}",
                    f.path,
                    f.bytes.len(),
                    sha(&f.bytes),
                    attrs.join(", ")
                )
            })
            .collect();
        let json = format!(
            "{{
  \"name\": \"n5-{base}\",
  \"unit\": \"N5\",
  \"note\": \"written by atlas-ntfs write::data into a copy of {base}: compressed folder and files (inheritance, explicit, toggles, overwrite), sparse files, a 30 MB file whose run list needs an attribute list\",
  \"files\": [
    {}
  ]
}}
",
            entries.join(",
    ")
        );
        std::fs::write(dst.with_extension("expect.json"), json).unwrap();
    }
}

/// One name of a hard-linked file renamed, in a copy of a Windows-made VHD,
/// for Windows' `chkdsk` to judge:
/// `Y5_N4_BASE=<base.vhd> Y5_N4_QUEUE=<dir> cargo test --lib rename_names_in_a_copy
/// -- --ignored`.
#[test]
#[ignore = "needs a Windows-made VHD: set Y5_N4_BASE and Y5_N4_QUEUE"]
fn rename_names_in_a_copy_of_a_windows_base() {
    use atlas_fs_core::io::block::WritableSlice;
    let (Ok(base), Ok(queue)) = (std::env::var("Y5_N4_BASE"), std::env::var("Y5_N4_QUEUE")) else {
        return;
    };
    let dst = std::path::Path::new(&queue).join("n4-rename-name.vhd");
    std::fs::copy(&base, &dst).expect("copies the base");
    let file = std::fs::read(&dst).expect("reads");
    let at = (0..file.len().min(16 << 20) / 512)
        .map(|i| i * 512)
        .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
        .expect("an NTFS boot sector");
    let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
    let len = (sectors + 1) * 512;
    drop(file);
    let whole = Arc::new(atlas_fs_core::io::file::FileTarget::open(&dst).expect("opens"));
    let part = Arc::new(WritableSlice::new(whole, at as u64, len).expect("slice"));
    let fs = mount_writable(part.clone(), super::engine::WriteOptions::default())
        .expect("a Windows volume mounts for writing");
    // With 8.3 names, so the renamed name has a DOS partner to take along.
    fs.lock().dos_names = true;
    let root = fs.root();
    let dir = fs.create_dir(root, "links", &NewTimes::default()).unwrap();
    let bytes: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
    let file = fs
        .create_file(
            dir,
            "the first long name.bin",
            &mut &bytes[..],
            bytes.len() as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .unwrap();
    fs.link(file, root, "second name.bin").unwrap();
    fs.link(file, dir, "third.bin").unwrap();
    fs.rename_name(dir, "the first long name.bin", dir, "another long name.bin")
        .unwrap();
    fs.rename_name(root, "second name.bin", dir, "moved second name.bin")
        .unwrap();
    fs.rename_name(dir, "third.bin", dir, "Third.bin").unwrap();
    fs.close().unwrap();
    let report = crate::check::check(part);
    assert!(report.is_clean(), "{:?}", report.problems);
    let listed: Vec<String> = [
        "links/another long name.bin",
        "links/moved second name.bin",
        "links/Third.bin",
    ]
    .iter()
    .map(|path| {
        format!(
            "{{ \"path\": \"{path}\", \"size\": {}, \"sha256\": \"{}\" }}",
            bytes.len(),
            sha(&bytes)
        )
    })
    .collect();
    let json = format!(
        "{{ \"name\": \"n4-rename-name\", \"format\": \"ntfs\", \"unit\": \"N4\", \
         \"note\": \"rename_name on a file with three names\", \"files\": [{}], \
         \"absent\": [\"second name.bin\", \"links/the first long name.bin\"], \"dirty\": false }}",
        listed.join(", ")
    );
    std::fs::write(dst.with_extension("expect.json"), json).unwrap();
}

/// Unit N6: operations on in-memory copies of the Windows-made journal and
/// quota volumes. The journal passes its maximum size (a trim); the checker,
/// including the journal invariants, is clean after every stage.
///
/// `Y3_N6_VHDS=<usn-on.vhd;quota-on.vhd> cargo test --lib windows_journal --
/// --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N6_VHDS"]
#[allow(clippy::print_stdout)]
fn windows_journal_and_quota_take_our_writes() {
    let Ok(list) = std::env::var("Y3_N6_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let bytes = partition(path);
        let before = crate::check::check(Arc::new(MemSource::new(bytes.clone())));
        println!("=== {path}: before {:?}", before.problems);
        let t = Arc::new(MemTarget::new(bytes));
        let fs = mount_writable(t.clone(), opts()).expect("a Windows volume mounts for writing");
        let go = &mut |_: u64| ControlFlow::Continue(());
        if path.contains("quota") {
            // This root has no security id (S2 owns inheritance): no creates.
            let q = fs.lookup(fs.root(), "q.txt").unwrap().expect("q.txt");
            // Windows' own file carries its last USN in the standard
            // information (the close record of its create, measured: 144).
            let l = fs.lock().load_file(q.0).unwrap();
            let Some(super::record::Value::Resident { data, .. }) = l
                .rec
                .find(attr::STANDARD_INFORMATION, &[])
                .map(|a| &a.value)
            else {
                panic!("no standard information");
            };
            assert_eq!(
                u64::from_le_bytes(data[0x40..0x48].try_into().unwrap()),
                144
            );
            fs.rename(q, fs.root(), "q2.txt").unwrap();
            fs.overwrite(q, &mut &b"quota"[..], 5, &NewTimes::default(), go)
                .unwrap();
            fs.close().unwrap();
            let after = crate::check::check(Arc::new(MemSource::new(t.snapshot())));
            assert_eq!(
                after.problems.len(),
                before.problems.len(),
                "{:?}",
                after.problems
            );
            let flags = fs.lock().quota.map(|_| ());
            assert!(flags.is_some(), "tracking is on");
            continue;
        }
        let f = fs
            .create_file(
                fs.root(),
                "n6.txt",
                &mut &b"hello"[..],
                5,
                &NewTimes::default(),
                go,
            )
            .unwrap();
        fs.rename(f, fs.root(), "n6-renamed.txt").unwrap();
        fs.overwrite(f, &mut &b"hello world"[..], 11, &NewTimes::default(), go)
            .unwrap();
        // Past 1 MiB + one delta of records: the front is trimmed.
        for i in 0..4000 {
            let g = fs
                .create_file(
                    fs.root(),
                    &format!("churn-{i}.txt"),
                    &mut &b"x"[..],
                    1,
                    &NewTimes::default(),
                    go,
                )
                .unwrap();
            fs.remove(g).unwrap();
        }
        fs.close().unwrap();
        let after = crate::check::check(Arc::new(MemSource::new(t.snapshot())));
        println!("after: {:?}", after.problems);
        assert_eq!(
            after.problems.len(),
            before.problems.len(),
            "{:?}",
            after.problems
        );
        let jn = fs.lock().usn.expect("a journal");
        let l = fs.lock().load_file(jn).unwrap();
        let cs = fs.lock().cs;
        let meta = super::usn::read_meta(&l.rec, cs).unwrap();
        println!("journal: {meta:?}");
        assert!(meta.lowest > 0, "the journal was trimmed");
        assert!(meta.end - meta.lowest <= meta.max + meta.delta);
    }
}

/// Copies `usn-on` and `quota-on` into the chkdsk queue and writes unit N6's
/// operations into the copies: a trimmed journal with a few kept operations
/// at its end, and the quota out-of-date flag. `Y3_N3_BASES=<bases dir>
/// Y3_N3_QUEUE=<queue dir>`.
#[test]
#[ignore = "needs the Windows-made bases: set Y3_N3_BASES and Y3_N3_QUEUE"]
fn write_the_n6_images_into_copies_of_windows_bases() {
    let (Ok(bases), Ok(queue)) = (std::env::var("Y3_N3_BASES"), std::env::var("Y3_N3_QUEUE"))
    else {
        return;
    };
    for (base, churn) in [("usn-on", 4000), ("quota-on", 0)] {
        let src = std::path::Path::new(&bases).join(format!("{base}.vhd"));
        let dst = std::path::Path::new(&queue).join(format!("n6-{base}.vhd"));
        let mut file = std::fs::read(&src).expect("reads the base");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().unwrap());
        let bps = u64::from(u16::from_le_bytes(
            file[at + 0x0B..at + 0x0D].try_into().unwrap(),
        ));
        let len = usize::try_from((sectors + 1) * bps).unwrap();
        let t = Arc::new(MemTarget::new(file[at..at + len].to_vec()));
        let fs = mount_writable(t.clone(), super::engine::WriteOptions::default())
            .expect("a Windows volume mounts for writing");
        let go = &mut |_: u64| ControlFlow::Continue(());
        for i in 0..churn {
            let g = fs
                .create_file(
                    fs.root(),
                    &format!("churn-{i}.txt"),
                    &mut &b"x"[..],
                    1,
                    &NewTimes::default(),
                    go,
                )
                .unwrap();
            fs.remove(g).unwrap();
        }
        if base == "quota-on" {
            let q = fs.lookup(fs.root(), "q.txt").unwrap().expect("q.txt");
            fs.rename(q, fs.root(), "q2.txt").unwrap();
            fs.overwrite(q, &mut &b"quota"[..], 5, &NewTimes::default(), go)
                .unwrap();
            fs.close().unwrap();
            let report = crate::check::check(t.clone());
            assert!(report.is_clean(), "{base}: {:?}", report.problems);
            file[at..at + len].copy_from_slice(&t.snapshot());
            std::fs::write(&dst, &file).expect("writes the queue image");
            let json = format!(
                "{{
  \"name\": \"n6-{base}\",
  \"unit\": \"N6\",
  \"note\": \"written by atlas-ntfs into a copy of {base}: q.txt renamed to q2.txt and overwritten; the quota out-of-date flag is set, so Windows rebuilds the usage\",
  \"files\": [
    {{ \"path\": \"q2.txt\", \"size\": 5, \"sha256\": \"{}\", \"attributes\": [] }}
  ],
  \"usn\": [ \"Rename: new name\", \"Data truncation\", \"Data extend\", \"Close\" ]
}}
",
                sha(b"quota")
            );
            std::fs::write(dst.with_extension("expect.json"), json).unwrap();
            continue;
        }
        let kept = b"kept after the trim: the journal has this create, extend, close";
        let k = fs
            .create_file(
                fs.root(),
                "kept.txt",
                &mut &kept[..],
                kept.len() as u64,
                &NewTimes::default(),
                go,
            )
            .unwrap();
        let gone = fs
            .create_file(
                fs.root(),
                "gone.txt",
                &mut &b"g"[..],
                1,
                &NewTimes::default(),
                go,
            )
            .unwrap();
        fs.remove(gone).unwrap();
        let _ = k;
        fs.close().unwrap();
        let report = crate::check::check(t.clone());
        assert!(report.is_clean(), "{base}: {:?}", report.problems);
        file[at..at + len].copy_from_slice(&t.snapshot());
        std::fs::write(&dst, &file).expect("writes the queue image");
        let json = format!(
            "{{
  \"name\": \"n6-{base}\",
  \"unit\": \"N6\",
  \"note\": \"written by atlas-ntfs write::usn into a copy of {base}: {churn} creates and removes, then kept.txt created and gone.txt created and removed; the journal records are ours\",
  \"files\": [
    {{ \"path\": \"kept.txt\", \"size\": {}, \"sha256\": \"{}\", \"attributes\": [] }}
  ],
  \"usn\": [ \"File create\", \"File delete\", \"Data extend\", \"Close\" ]
}}
",
            kept.len(),
            sha(kept)
        );
        std::fs::write(dst.with_extension("expect.json"), json).unwrap();
    }
}

/// Every Windows-made base with a plain NTFS boot sector mounts for writing
/// (the journal and quota probes included), takes a create and a remove where
/// the root has a security id, closes, and the checker finds no new problem.
///
/// `Y3_N6_VHDS=<every .vhd but the BitLocker ones, ';' between>`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N6_VHDS"]
#[allow(clippy::print_stdout)]
fn every_windows_base_mounts_writable_with_the_journal_probes() {
    let Ok(list) = std::env::var("Y3_N6_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let bytes = partition(path);
        let before = crate::check::check(Arc::new(MemSource::new(bytes.clone())));
        let t = Arc::new(MemTarget::new(bytes));
        let fs = mount_writable(t.clone(), opts())
            .unwrap_or_else(|e| panic!("{path} must mount for writing: {e}"));
        let journal = fs.lock().usn.is_some();
        let quota = fs.lock().quota.is_some();
        let go = &mut |_: u64| ControlFlow::Continue(());
        let made = fs.create_file(
            fs.root(),
            "n6-probe.txt",
            &mut &b"p"[..],
            1,
            &NewTimes::default(),
            go,
        );
        let created = match made {
            Ok(g) => {
                fs.remove(g).unwrap();
                true
            }
            Err(e) => {
                println!("{path}: no create ({e})");
                false
            }
        };
        fs.close().unwrap();
        let after = crate::check::check(Arc::new(MemSource::new(t.snapshot())));
        println!(
            "{path}: journal {journal}, quota {quota}, created {created}: {:?}",
            after.problems
        );
        assert_eq!(
            after.problems.len(),
            before.problems.len(),
            "{path}: {:?}",
            after.problems
        );
    }
}
