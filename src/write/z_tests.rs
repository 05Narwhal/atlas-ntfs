// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Images for outside checks of unit N4 (ignored tests): copies of
//! Windows-made VHDs for the chkdsk queue, and a `mkntfs` image for the
//! ntfs-3g tools. Each records what it expects from the bytes it was given,
//! not from what the writer reads back.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use super::engine::{NtfsWrite, WriteOptions, mount_writable};
use super::links;
use super::n7_tests::open_partition;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId, NodeKind,
    Stream,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 253) as u8 ^ seed.wrapping_mul(29))
        .collect()
}

#[derive(Default)]
struct Item {
    data: Option<Vec<u8>>,
    streams: BTreeMap<String, Vec<u8>>,
    links: Option<usize>,
    /// The reparse value the item must hold, its tag and its target.
    reparse: Option<(Vec<u8>, String)>,
}

#[derive(Default)]
struct Want {
    items: BTreeMap<String, Item>,
    absent: Vec<String>,
    usn: Vec<&'static str>,
}

impl Want {
    fn item(&mut self, path: &str) -> &mut Item {
        self.items.entry(path.to_owned()).or_default()
    }

    fn file(&mut self, path: &str, data: &[u8]) -> &mut Item {
        let i = self.item(path);
        i.data = Some(data.to_vec());
        i
    }

    fn gone(&mut self, path: &str) {
        self.items.remove(path);
        self.absent.push(path.to_owned());
    }

    fn json(&self, name: &str, note: &str) -> String {
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let mut files = Vec::new();
        for (path, i) in &self.items {
            let mut f = vec![format!("\"path\": {}", q(path))];
            if let Some(d) = &i.data {
                f.push(format!("\"size\": {}, \"sha256\": \"{}\"", d.len(), sha(d)));
            }
            if !i.streams.is_empty() {
                let s: Vec<String> = i
                    .streams
                    .iter()
                    .map(|(n, d)| {
                        format!(
                            "{}: {{ \"size\": {}, \"sha256\": \"{}\" }}",
                            q(n),
                            d.len(),
                            sha(d)
                        )
                    })
                    .collect();
                f.push(format!("\"streams\": {{ {} }}", s.join(", ")));
            }
            if let Some(n) = i.links {
                f.push(format!("\"links\": {n}"));
            }
            if let Some((value, target)) = &i.reparse {
                let tag = u32::from_le_bytes(value[..4].try_into().unwrap());
                f.push(format!(
                    "\"attributes\": [\"ReparsePoint\"], \"reparse\": {{ \"tag\": \"0x{tag:08x}\", \"target\": {} }}",
                    q(target)
                ));
            }
            files.push(format!("{{ {} }}", f.join(", ")));
        }
        let absent: Vec<String> = self.absent.iter().map(|a| q(a)).collect();
        let usn: Vec<String> = self.usn.iter().map(|a| q(a)).collect();
        format!(
            "{{ \"name\": {}, \"unit\": \"Z\", \"note\": {},\n  \"files\": [\n    {}\n  ],\n  \"absent\": [{}],\n  \"usn\": [{}] }}\n",
            q(name),
            q(note),
            files.join(",\n    "),
            absent.join(", "),
            usn.join(", ")
        )
    }

    /// The manifest the WSL script reads: kind, path, size, hash.
    fn manifest(&self) -> String {
        let mut out = String::new();
        for (path, i) in &self.items {
            if let Some(d) = &i.data {
                out.push_str(&format!("F\t{path}\t-\t{}\t{}\n", d.len(), sha(d)));
            }
            for (name, d) in &i.streams {
                out.push_str(&format!("S\t{path}\t{name}\t{}\t{}\n", d.len(), sha(d)));
            }
            if let Some((v, _)) = &i.reparse {
                out.push_str(&format!("R\t{path}\t-\t{}\t{}\n", v.len(), sha(v)));
            }
            if let Some(n) = i.links {
                out.push_str(&format!("L\t{path}\t-\t{n}\t-\n"));
            }
        }
        for path in &self.absent {
            out.push_str(&format!("A\t{path}\t-\t0\t-\n"));
        }
        out
    }
}

fn go(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn mkdir(fs: &NtfsWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_dir(parent, name, &NewTimes::default())
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn create(fs: &NtfsWrite, parent: NodeId, name: &str, data: &[u8]) -> NodeId {
    fs.create_file(
        parent,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn stream(fs: &NtfsWrite, node: NodeId, name: &str, data: &[u8]) {
    fs.write_xattr(node, name, &mut &data[..], data.len() as u64, &mut go)
        .unwrap_or_else(|e| panic!("{name}: {e}"));
}

fn at(fs: &NtfsWrite, path: &str) -> NodeId {
    let mut n = fs.root();
    for part in path.split('/') {
        n = fs
            .lookup(n, part)
            .unwrap()
            .unwrap_or_else(|| panic!("{path} is not there"));
    }
    n
}

fn hard_links(fs: &NtfsWrite, w: &mut Want) {
    let top = mkdir(fs, fs.root(), "z-links");
    let a = mkdir(fs, top, "a");
    let b = mkdir(fs, top, "b");
    let first = pattern(100_000, 1);
    let one = create(fs, a, "one.bin", &first);
    fs.link(one, b, "one.bin").unwrap();
    fs.link(one, top, "two with a long name.bin").unwrap();
    fs.remove_name(a, "one.bin").unwrap();
    let second = pattern(50_000, 2);
    fs.overwrite(
        one,
        &mut &second[..],
        second.len() as u64,
        &NewTimes::default(),
        &mut go,
    )
    .unwrap();
    w.file("z-links/b/one.bin", &second).links = Some(2);
    w.file("z-links/two with a long name.bin", &second);
    w.gone("z-links/a/one.bin");
    // Enough names for extension records and a list in clusters.
    let many = mkdir(fs, top, "many");
    let data = pattern(300, 3);
    let file = create(fs, many, "name-00", &data);
    for i in 1..70 {
        fs.link(file, many, &format!("name-{i:02}")).unwrap();
    }
    for i in 0..5 {
        fs.remove_name(many, &format!("name-{i:02}")).unwrap();
        w.gone(&format!("z-links/many/name-{i:02}"));
    }
    w.file("z-links/many/name-05", &data).links = Some(65);
    w.file("z-links/many/name-69", &data);
    // A file whose last name goes.
    let t = create(fs, top, "temp", b"temp");
    fs.link(t, a, "temp-too").unwrap();
    fs.remove_name(top, "temp").unwrap();
    fs.remove_name(a, "temp-too").unwrap();
    w.gone("z-links/temp");
    w.gone("z-links/a/temp-too");
    w.usn.push("Hard link change");
}

fn named_streams(fs: &NtfsWrite, w: &mut Want) {
    let top = mkdir(fs, fs.root(), "z-streams");
    let data = pattern(20, 4);
    let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n".to_vec();
    let f = create(fs, top, "zone.txt", &data);
    stream(fs, f, "Zone.Identifier", &zone);
    w.file("z-streams/zone.txt", &data)
        .streams
        .insert("Zone.Identifier".into(), zone);
    let data = pattern(10_000, 5);
    let f = create(fs, top, "big.bin", &data);
    stream(fs, f, "large", &pattern(200_000, 6));
    stream(fs, f, "replaced", &pattern(100, 7));
    stream(fs, f, "replaced", &pattern(30_000, 8));
    stream(fs, f, "shrunk", &pattern(30_000, 9));
    stream(fs, f, "shrunk", &pattern(10, 10));
    stream(fs, f, "gone", &pattern(9000, 11));
    fs.remove_xattr(f, "gone").unwrap();
    let i = w.file("z-streams/big.bin", &data);
    i.streams.insert("large".into(), pattern(200_000, 6));
    i.streams.insert("replaced".into(), pattern(30_000, 8));
    i.streams.insert("shrunk".into(), pattern(10, 10));
    let d = mkdir(fs, top, "folder");
    stream(fs, d, "of-a-folder", &pattern(3000, 12));
    for i in 0..30 {
        create(fs, d, &format!("a-file-with-a-long-name-{i:02}"), b"x");
    }
    w.item("z-streams/folder")
        .streams
        .insert("of-a-folder".into(), pattern(3000, 12));
    w.file("z-streams/folder/a-file-with-a-long-name-29", b"x");
    // Forty streams: extension records.
    let data = pattern(600, 13);
    let f = create(fs, top, "forty", &data);
    for i in 0..40u8 {
        stream(
            fs,
            f,
            &format!("s{i:02}"),
            &pattern(100 + usize::from(i) * 40, i),
        );
    }
    fs.remove_xattr(f, "s07").unwrap();
    let i = w.file("z-streams/forty", &data);
    for n in 0..40u8 {
        if n != 7 {
            i.streams
                .insert(format!("s{n:02}"), pattern(100 + usize::from(n) * 40, n));
        }
    }
    // A stream of a file with two names.
    let data = pattern(70, 14);
    let f = create(fs, top, "named", &data);
    fs.link(f, top, "named-again").unwrap();
    stream(fs, f, "shared", b"both names see this");
    w.file("z-streams/named", &data).links = Some(2);
    w.file("z-streams/named-again", &data)
        .streams
        .insert("shared".into(), b"both names see this".to_vec());
    w.usn.extend(["Named data extend", "Stream change"]);
}

fn link_value(target: &str, kind: LinkKind) -> Vec<u8> {
    match kind {
        LinkKind::Junction => links::junction_value(target).unwrap(),
        LinkKind::Symlink { .. } => links::symlink_value(target).unwrap(),
    }
}

fn make(fs: &NtfsWrite, parent: NodeId, name: &str, target: &str, kind: LinkKind) -> NodeId {
    fs.create_link(parent, name, target, kind, &NewTimes::default())
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn expect_link(w: &mut Want, path: &str, target: &str, kind: LinkKind) {
    w.item(path).reparse = Some((link_value(target, kind), target.to_owned()));
}

fn path_links(fs: &NtfsWrite, w: &mut Want) {
    let file = LinkKind::Symlink { directory: false };
    let folder = LinkKind::Symlink { directory: true };
    let top = mkdir(fs, fs.root(), "z-reparse");
    let dir = mkdir(fs, top, "dir");
    create(fs, dir, "inner.txt", b"inner");
    create(fs, top, "target.txt", b"target");
    w.file("z-reparse/target.txt", b"target");
    w.file("z-reparse/dir/inner.txt", b"inner");
    for (name, target, kind) in [
        ("rel.txt", "target.txt", file),
        ("abs.txt", "C:\\Windows\\win.ini", file),
        ("to-dir", "dir", folder),
        ("junction", "C:\\Windows", LinkKind::Junction),
        ("A Symbolic Link With A Long Name.txt", "target.txt", file),
    ] {
        make(fs, top, name, target, kind);
        expect_link(w, &format!("z-reparse/{name}"), target, kind);
    }
    // Moved, removed, and one with two names.
    let m = make(fs, top, "to-move", "..\\target.txt", file);
    fs.rename(m, dir, "moved").unwrap();
    expect_link(w, "z-reparse/dir/moved", "..\\target.txt", file);
    w.gone("z-reparse/to-move");
    let g = make(fs, top, "to-remove", "C:\\gone", LinkKind::Junction);
    fs.remove(g).unwrap();
    w.gone("z-reparse/to-remove");
    let h = make(fs, top, "twice", "target.txt", file);
    fs.link(h, top, "twice-too").unwrap();
    expect_link(w, "z-reparse/twice", "target.txt", file);
    // No `links` here: whether `fsutil hardlink list` asks the link or its
    // target is not known.
    expect_link(w, "z-reparse/twice-too", "target.txt", file);
    let s = make(fs, top, "with-stream", "target.txt", file);
    stream(fs, s, "note", b"on the link itself");
    expect_link(w, "z-reparse/with-stream", "target.txt", file);
    w.usn.push("Reparse point change");
}

/// On a volume that makes 8.3 names: pairs, a hard link beside a pair, and
/// the moves between a pair and one combined name.
fn short_names(fs: &NtfsWrite, w: &mut Want) {
    let top = mkdir(fs, fs.root(), "z-83");
    let other = mkdir(fs, top, "A Folder With A Long Name");
    let data = pattern(40, 15);
    let f = create(fs, top, "Z Long File Name Number One.txt", &data);
    fs.link(f, other, "Z Long File Name Number One.txt")
        .unwrap();
    w.file("z-83/Z Long File Name Number One.txt", &data).links = Some(2);
    w.file(
        "z-83/A Folder With A Long Name/Z Long File Name Number One.txt",
        &data,
    );
    // The pair goes, the plain name stays.
    let data = pattern(41, 16);
    let g = create(fs, top, "Z Long File Name Number Two.txt", &data);
    fs.link(g, other, "kept.txt").unwrap();
    fs.remove_name(top, "Z Long File Name Number Two.txt")
        .unwrap();
    w.gone("z-83/Z Long File Name Number Two.txt");
    w.file("z-83/A Folder With A Long Name/kept.txt", &data)
        .links = Some(1);
    // The plain name goes, the pair stays.
    let data = pattern(42, 17);
    let h = create(fs, top, "Z Long File Name Number Three.txt", &data);
    fs.link(h, other, "dropped.txt").unwrap();
    fs.remove_name(other, "dropped.txt").unwrap();
    w.gone("z-83/A Folder With A Long Name/dropped.txt");
    w.file("z-83/Z Long File Name Number Three.txt", &data)
        .links = Some(1);
    // Pair to combined and back; the link count follows.
    let data = pattern(43, 18);
    let i = create(fs, top, "Becomes A Short Name.txt", &data);
    fs.rename(i, top, "short.txt").unwrap();
    w.file("z-83/short.txt", &data).links = Some(1);
    let data = pattern(44, 19);
    let j = create(fs, top, "long.txt", &data);
    fs.rename(j, top, "Becomes A Long Name.txt").unwrap();
    w.file("z-83/Becomes A Long Name.txt", &data).links = Some(1);
    // A folder with a pair, with a stream.
    let d = mkdir(fs, top, "Another Folder With A Long Name");
    stream(fs, d, "meta", b"folder");
    w.item("z-83/Another Folder With A Long Name")
        .streams
        .insert("meta".into(), b"folder".to_vec());
    make(
        fs,
        top,
        "A Junction With A Long Name",
        "C:\\Windows",
        LinkKind::Junction,
    );
    expect_link(
        w,
        "z-83/A Junction With A Long Name",
        "C:\\Windows",
        LinkKind::Junction,
    );
}

/// Changes to what Windows itself wrote (`links-83on.vhd`): its hard links,
/// links, streams, object id and short names.
fn windows_items(fs: &NtfsWrite, w: &mut Want) {
    let root = fs.root();
    let t2 = at(fs, "tdir2");
    // target.txt, hard-b.txt and tdir2/hard-c.txt are one file.
    fs.remove_name(root, "hard-b.txt").unwrap();
    w.gone("hard-b.txt");
    fs.link(at(fs, "target.txt"), t2, "hard-d.txt").unwrap();
    w.file("target.txt", b"target\r\n").links = Some(3);
    w.file("tdir2/hard-c.txt", b"target\r\n");
    w.file("tdir2/hard-d.txt", b"target\r\n");
    // Windows' symbolic links, moved and removed; its junction moved.
    fs.rename(at(fs, "sym-rel.txt"), t2, "sym-rel-moved.txt")
        .unwrap();
    w.gone("sym-rel.txt");
    w.item("tdir2/sym-rel-moved.txt").reparse = Some((
        link_value("target.txt", LinkKind::Symlink { directory: false }),
        "target.txt".into(),
    ));
    fs.remove(at(fs, "sym-abs.txt")).unwrap();
    w.gone("sym-abs.txt");
    fs.rename(
        at(fs, "sym-rooted.txt"),
        root,
        "A New Name For The Rooted Link.txt",
    )
    .unwrap();
    w.gone("sym-rooted.txt");
    w.item("A New Name For The Rooted Link.txt");
    fs.remove(at(fs, "sym-dir")).unwrap();
    w.gone("sym-dir");
    fs.rename(at(fs, "junction"), t2, "junction-moved").unwrap();
    w.gone("junction");
    w.item("tdir2/junction-moved");
    // The object id goes with its file.
    fs.remove(at(fs, "oid.txt")).unwrap();
    w.gone("oid.txt");
    // Windows' streams: one replaced, one removed, one added.
    let s = at(fs, "streams.txt");
    stream(fs, s, "one", &pattern(8000, 20));
    fs.remove_xattr(s, "two").unwrap();
    stream(fs, s, "three", b"added");
    let i = w.file("streams.txt", b"main\r\n");
    i.streams.insert("one".into(), pattern(8000, 20));
    i.streams.insert("three".into(), b"added".to_vec());
    // A pair removed by its long name; a pair given a second name.
    fs.remove_name(root, "two.dots.tar.gz").unwrap();
    w.gone("two.dots.tar.gz");
    fs.link(at(fs, "Long File Name Here.txt"), t2, "long-again.txt")
        .unwrap();
    w.file("Long File Name Here.txt", b"long\r\n").links = Some(2);
    w.file("tdir2/long-again.txt", b"long\r\n");
    fs.rename(at(fs, "sp ace.txt"), root, "spaced.txt").unwrap();
    w.gone("sp ace.txt");
    w.file("spaced.txt", b"s\r\n").links = Some(1);
}

/// The files at the top of the base: the ones nothing here touches must still
/// be as they were.
fn canaries(target: Arc<dyn BlockTarget>, w: &mut Want) {
    let source: Arc<dyn BlockSource> = target;
    let fs = crate::mount(source).expect("mounts");
    let mut dir = fs.read_dir(fs.root()).unwrap();
    let mut batch = DirBatch::default();
    loop {
        let more = dir.next_batch(&mut batch, 1000).unwrap();
        for e in batch.iter() {
            if e.kind == NodeKind::File && !e.name.starts_with('$') {
                let src = fs.open(e.node, Stream::Data).unwrap();
                let mut v = vec![0u8; usize::try_from(src.len()).unwrap().min(1 << 20)];
                if v.len() as u64 == src.len() {
                    src.read_at(0, &mut v).unwrap();
                    w.file(e.name, &v);
                }
            }
        }
        if more == DirProgress::Done {
            break;
        }
    }
}

/// One image: a copy of `base`, the features applied, closed, checked.
fn image(base: &Path, queue: &Path, name: &str, note: &str, features: &[Feature]) {
    let dst = queue.join(format!("{name}.vhd"));
    std::fs::copy(base, &dst).unwrap_or_else(|e| panic!("{}: {e}", base.display()));
    let target = open_partition(&dst);
    let mut w = Want::default();
    canaries(target.clone(), &mut w);
    let fs = mount_writable(target.clone(), WriteOptions::default()).expect("mounts for writing");
    for f in features {
        f(&fs, &mut w);
    }
    fs.close().expect("close");
    target.flush().unwrap();
    let r = crate::check::check(target.clone());
    assert!(r.is_clean(), "{name}: {:?}", r.problems);
    // Without a journal there are no reasons to look for.
    if fs.lock().usn.is_none() {
        w.usn.clear();
    }
    std::fs::write(
        queue.join(format!("{name}.expect.json")),
        w.json(name, note),
    )
    .unwrap();
}

type Feature = fn(&NtfsWrite, &mut Want);

/// `Y3_Z_BASES=<y3-bases> Y3_Z_LINKS_BASE=<links-83on.vhd> Y3_Z_QUEUE=<queue>
/// cargo test --release --lib z_queue_images -- --ignored`
#[test]
#[ignore = "needs the Windows-made bases: set Y3_Z_BASES, Y3_Z_LINKS_BASE, Y3_Z_QUEUE"]
fn z_queue_images() {
    let (Ok(bases), Ok(links_base), Ok(queue)) = (
        std::env::var("Y3_Z_BASES"),
        std::env::var("Y3_Z_LINKS_BASE"),
        std::env::var("Y3_Z_QUEUE"),
    ) else {
        return;
    };
    let (bases, queue) = (Path::new(&bases), Path::new(&queue));
    std::fs::create_dir_all(queue).unwrap();
    image(
        &bases.join("usn-on.vhd"),
        queue,
        "z-hardlinks",
        "link and remove_name, 70 names of one file, overwrite through a link (journal on)",
        &[hard_links],
    );
    image(
        &bases.join("usn-on.vhd"),
        queue,
        "z-streams",
        "named streams written, replaced, removed; folder streams; 40 streams (journal on)",
        &[named_streams],
    );
    image(
        &bases.join("usn-on.vhd"),
        queue,
        "z-reparse",
        "symbolic links and junctions made, moved, removed, hard linked (journal on)",
        &[path_links],
    );
    image(
        &bases.join("8dot3-on.vhd"),
        queue,
        "z-83",
        "8.3 on: pairs with hard links, pair to combined names and back",
        &[short_names],
    );
    image(
        &bases.join("base-64k.vhd"),
        queue,
        "z-64k",
        "hard links, streams and links on 64 KiB clusters",
        &[hard_links, named_streams, path_links],
    );
    image(
        Path::new(&links_base),
        queue,
        "z-windows-links",
        "Windows' own links, junction, streams, object id and short names changed",
        &[windows_items],
    );
}

/// `Y3_Z_IMAGE=<an mkntfs image> cargo test --lib z_into_a_mkntfs_image -- --ignored`
#[test]
#[ignore = "needs an image made by mkntfs: set Y3_Z_IMAGE"]
fn z_into_a_mkntfs_image() {
    let Ok(path) = std::env::var("Y3_Z_IMAGE") else {
        return;
    };
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(Path::new(&path)).expect("opens"));
    let fs = mount_writable(target.clone(), WriteOptions::default()).expect("mounts writable");
    let mut w = Want::default();
    hard_links(&fs, &mut w);
    named_streams(&fs, &mut w);
    path_links(&fs, &mut w);
    fs.lock().dos_names = true;
    short_names(&fs, &mut w);
    fs.close().unwrap();
    target.flush().unwrap();
    let r = crate::check::check(target);
    println_problems(&r);
    std::fs::write(format!("{path}.manifest"), w.manifest()).unwrap();
}

/// `mkntfs` volumes have gaps of their own: print what the checker says.
#[allow(clippy::print_stdout)]
fn println_problems(r: &crate::check::CheckReport) {
    println!("checker: {} problem(s)", r.problems.len());
    for p in &r.problems {
        println!("  {:?} {}", p.kind, p.text);
    }
}
