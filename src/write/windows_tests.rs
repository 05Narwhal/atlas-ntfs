// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Measurements against volumes Windows made (ignored tests, the images are
//! only read: a copy in memory is what the writer touches).

use std::ops::ControlFlow;
use std::sync::Arc;

use super::engine::mount_writable;
use super::engine_tests::opts;
use super::record::{NonRes, Rec, Value};
use crate::attr;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, Stream};
use atlas_fs_core::io::block::{BlockSource, MemSource, MemTarget};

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
