// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the index writer: the four collations, a random model test
//! against a `BTreeMap` (with the reader reading back what was written),
//! overflow on delete, VCN units, and hostile blocks.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::index::{Changes, Collation, Entry, IndexStore, IndexWriter, Insert};
use crate::index::{Tree, Walker, lookup, lookup_view};
use crate::runs::{FileData, RunList};
use crate::upcase::{TABLE_BYTES, Upcase};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::MemSource;

/// A `$UpCase` that folds ASCII and the Latin-1 letters.
fn upcase() -> Arc<Upcase> {
    let mut bytes = vec![0u8; TABLE_BYTES];
    for u in 0..=u16::MAX {
        let f = match u {
            0x61..=0x7A | 0xE0..=0xFE if u != 0xF7 => u - 0x20,
            _ => u,
        };
        bytes[usize::from(u) * 2..usize::from(u) * 2 + 2].copy_from_slice(&f.to_le_bytes());
    }
    Arc::new(Upcase::from_table(&bytes).unwrap())
}

#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Vec<u8>>>);

impl Mem {
    fn copy(&self) -> Mem {
        Mem(Arc::new(Mutex::new(self.0.lock().unwrap().clone())))
    }
}

impl IndexStore for Mem {
    fn read_block(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let m = self.0.lock().unwrap();
        let at = usize::try_from(offset).unwrap();
        match m.get(at..at + buf.len()) {
            Some(src) => buf.copy_from_slice(src),
            None => buf.fill(0),
        }
        Ok(())
    }
}

/// The on-disk state of one index: the root value, the bitmap, the blocks.
#[derive(Clone)]
struct Disk {
    mem: Mem,
    root: Vec<u8>,
    bitmap: Vec<u8>,
    blocks_total: u64,
    block_size: usize,
    unit: u64,
}

impl Disk {
    fn apply(&mut self, c: &Changes) {
        {
            let mut m = self.mem.0.lock().unwrap();
            let need = usize::try_from(c.blocks_total).unwrap() * self.block_size;
            if m.len() < need {
                m.resize(need, 0);
            }
            for b in &c.blocks {
                let at = usize::try_from(b.offset).unwrap();
                m[at..at + b.bytes.len()].copy_from_slice(&b.bytes);
            }
        }
        if let Some(r) = &c.root {
            self.root = r.clone();
        }
        if let Some(b) = &c.bitmap {
            self.bitmap = b.clone();
        }
        self.blocks_total = c.blocks_total;
    }

    fn try_open(&self, limit: usize) -> Result<IndexWriter<Mem>> {
        IndexWriter::open(
            self.mem.clone(),
            &self.root,
            self.bitmap.clone(),
            self.blocks_total,
            self.unit,
            upcase(),
            limit,
            5,
        )
    }

    fn open(&self, limit: usize) -> IndexWriter<Mem> {
        self.try_open(limit).unwrap()
    }

    /// The reader's view of the index.
    fn reader_tree(&self) -> Tree {
        let alloc = (self.blocks_total > 0).then(|| {
            let bytes = self.mem.0.lock().unwrap().clone();
            let cluster = self.unit.max(512);
            let clusters = bytes.len() as u64 / cluster;
            let mut runs = RunList::new();
            let pairs = [0x12, (clusters & 0xFF) as u8, (clusters >> 8) as u8, 0, 0];
            runs.extend(0, &pairs, clusters, cluster, 5).unwrap();
            let len = bytes.len() as u64;
            Arc::new(FileData::new(
                Arc::new(MemSource::new(bytes)),
                runs,
                cluster,
                len,
                len,
            ))
        });
        Tree::new(self.root.clone(), alloc, 5).unwrap()
    }

    fn reader_names(&self) -> Vec<String> {
        let mut w = Walker::new(self.reader_tree());
        let mut out = Vec::new();
        while w.next_entry().unwrap().is_some() {
            out.push(w.name.clone());
        }
        out
    }
}

fn new_disk(
    collation: Collation,
    block_size: usize,
    unit: u64,
    limit: usize,
) -> (IndexWriter<Mem>, Disk) {
    let mem = Mem::default();
    let mut w = IndexWriter::create(
        mem.clone(),
        collation,
        if collation == Collation::FileName {
            0x30
        } else {
            0
        },
        block_size,
        unit,
        upcase(),
        limit,
        5,
    )
    .unwrap();
    let c = w.finish().unwrap();
    let mut d = Disk {
        mem,
        root: Vec::new(),
        bitmap: Vec::new(),
        blocks_total: 0,
        block_size,
        unit,
    };
    d.apply(&c);
    (w, d)
}

fn units16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A `$FILE_NAME` value with `size` as the real size.
fn fname(name: &str, size: u64) -> Vec<u8> {
    let mut v = vec![0u8; 0x42];
    v[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    v[0x40] = u8::try_from(name.encode_utf16().count()).unwrap();
    v[0x41] = 1;
    v.extend(units16(name));
    v
}

fn file_entry(name: &str, record: u64) -> Entry {
    Entry::file_name(record | (1 << 48), fname(name, record))
}

/// A tiny deterministic generator.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn name_of(rng: &mut Rng, universe: u64, max_len: u64) -> String {
    let id = rng.below(universe);
    let pad = usize::try_from(id % max_len).unwrap();
    format!("n{id:05}{}", "x".repeat(pad))
}

fn view_key(n: u32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

#[test]
fn collations_order_words_not_bytes() {
    let up = upcase();
    // $R: tag, then the file reference as two words (low then high).
    let mut w = IndexWriter::create(
        Mem::default(),
        Collation::ULongs,
        0,
        4096,
        4096,
        up,
        1024,
        5,
    )
    .unwrap();
    let key = |tag: u32, rec: u64, seq: u64| {
        let mut k = tag.to_le_bytes().to_vec();
        k.extend((rec | (seq << 48)).to_le_bytes());
        k
    };
    // Record 1 / sequence 5 has the larger high word than record 2 / sequence 1
    // but the smaller low word: word order puts record 1 first (not u64 order).
    let a = key(0xA000_000C, 1, 5);
    let b = key(0xA000_000C, 2, 1);
    assert_eq!(
        w.insert(Entry::view(b.clone(), vec![])).unwrap(),
        Insert::Added
    );
    assert_eq!(
        w.insert(Entry::view(a.clone(), vec![])).unwrap(),
        Insert::Added
    );
    let keys: Vec<_> = w.entries(10).unwrap().into_iter().map(|e| e.key).collect();
    assert_eq!(keys, vec![a, b]);
    // 256 sorts after 2 as a word, not as bytes.
    let mut w = IndexWriter::create(
        Mem::default(),
        Collation::ULong,
        0,
        4096,
        4096,
        upcase(),
        1024,
        5,
    )
    .unwrap();
    for n in [256u32, 1, 70000, 2] {
        w.insert(Entry::view(view_key(n), vec![0; 20])).unwrap();
    }
    let keys: Vec<u32> = w
        .entries(10)
        .unwrap()
        .iter()
        .map(|e| u32::from_le_bytes(e.key[..4].try_into().unwrap()))
        .collect();
    assert_eq!(keys, vec![1, 2, 256, 70000]);
    // Security hash: hash first, then id.
    let mut w = IndexWriter::create(
        Mem::default(),
        Collation::SecurityHash,
        0,
        4096,
        4096,
        upcase(),
        1024,
        5,
    )
    .unwrap();
    let k = |h: u32, id: u32| [h.to_le_bytes(), id.to_le_bytes()].concat();
    for (h, id) in [(5u32, 9u32), (5, 2), (1, 100), (300, 1)] {
        w.insert(Entry::view(k(h, id), vec![0; 20])).unwrap();
    }
    let got: Vec<_> = w.entries(10).unwrap().into_iter().map(|e| e.key).collect();
    assert_eq!(got, vec![k(1, 100), k(5, 2), k(5, 9), k(300, 1)]);
    // A malformed key is refused, not stored.
    assert!(w.insert(Entry::view(vec![1, 2, 3], vec![])).is_err());
}

#[test]
fn file_names_fold_and_report_collisions() {
    let (mut w, _d) = new_disk(Collation::FileName, 4096, 4096, 700);
    assert_eq!(
        w.insert(file_entry("Readme.txt", 30)).unwrap(),
        Insert::Added
    );
    assert_eq!(
        w.insert(file_entry("Readme.txt", 31)).unwrap(),
        Insert::Exists
    );
    assert_eq!(
        w.insert(file_entry("README.TXT", 31)).unwrap(),
        Insert::FoldCollision
    );
    assert_eq!(w.insert(file_entry("b", 32)).unwrap(), Insert::Added);
    assert_eq!(w.insert(file_entry("A", 33)).unwrap(), Insert::Added);
    let order: Vec<_> = w
        .entries(10)
        .unwrap()
        .iter()
        .map(|e| e.head & 0xFFFF)
        .collect();
    assert_eq!(order, vec![33, 32, 30]);
    // The fallback folding is refused: ordering needs the volume's table.
    let r = IndexWriter::create(
        Mem::default(),
        Collation::FileName,
        0x30,
        4096,
        4096,
        Arc::new(Upcase::fallback()),
        700,
        5,
    );
    assert!(r.is_err());
}

/// The model test: random inserts and removes against a `BTreeMap`; every few
/// operations the batch is finished, written and checked, and now and then
/// the index is opened again from the bytes.
fn model_run(
    block_size: usize,
    unit: u64,
    limit: usize,
    ops: u64,
    universe: u64,
    max_len: u64,
    seed: u64,
) {
    let (mut w, mut d) = new_disk(Collation::FileName, block_size, unit, limit);
    let mut model: BTreeMap<String, u64> = BTreeMap::new();
    let mut rng = Rng(seed);
    let mut max_blocks = 0;
    for step in 0..ops {
        let name = name_of(&mut rng, universe, max_len);
        let key = fname(&name, 0);
        let folded = name.to_uppercase();
        if rng.below(100) < 55 {
            let rec = 24 + rng.below(1000);
            let r = w.insert(Entry::file_name(rec, fname(&name, rec))).unwrap();
            match model.entry(folded) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    assert_eq!(r, Insert::Exists, "{name}");
                }
                std::collections::btree_map::Entry::Vacant(v) => {
                    assert_eq!(r, Insert::Added, "insert {name}");
                    v.insert(rec);
                }
            }
        } else {
            let got = w.remove(&key).unwrap();
            let want = model.remove(&folded);
            assert_eq!(got.map(|e| e.head), want, "remove {name} at step {step}");
        }
        if step % 17 == 0 || step + 1 == ops {
            let c = w.finish().unwrap();
            d.apply(&c);
            max_blocks = max_blocks.max(c.blocks_total);
            let problems = w.check().unwrap();
            assert!(problems.is_empty(), "step {step}: {problems:?}");
            if step % 51 == 0 {
                w = d.open(limit);
                let problems = w.check().unwrap();
                assert!(problems.is_empty(), "reopened at {step}: {problems:?}");
            }
        }
    }
    let got: Vec<u64> = w.entries(1 << 20).unwrap().iter().map(|e| e.head).collect();
    let want: Vec<u64> = model.values().copied().collect();
    assert_eq!(got, want);
    // The reader sees exactly the model's names, in order.
    let seen: Vec<String> = d.reader_names().iter().map(|s| s.to_uppercase()).collect();
    let want_names: Vec<String> = model.keys().cloned().collect();
    assert_eq!(seen, want_names);
    assert!(max_blocks > 0, "the run never left the root");
}

#[test]
fn model_4k_blocks_long_names() {
    model_run(4096, 4096, 700, 4000, 600, 200, 0x9E37_79B9_7F4A_7C15);
}

#[test]
fn model_1k_blocks_unit_512() {
    // A block smaller than the cluster: VCNs count 512-byte units.
    model_run(1024, 512, 600, 4000, 400, 40, 0xDEAD_BEEF_1234_5678);
}

#[test]
fn model_vcn_units() {
    model_run(4096, 1024, 700, 2500, 800, 100, 0x1357_9BDF_2468_ACE0);
    model_run(4096, 512, 700, 2500, 800, 100, 0x0F0F_F0F0_AAAA_5555);
}

#[test]
fn model_small_universe_empties_blocks() {
    // Few keys over many operations: leaves empty out and refill.
    model_run(1024, 1024, 500, 6000, 90, 60, 0xABCD_EF01_2345_6789);
}

#[test]
fn grow_then_drain_collapses_to_the_root() {
    super::index::HITS.with(|h| *h.borrow_mut() = [0; 5]);
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 500);
    let names: Vec<String> = (0..600)
        .map(|i| format!("file-{i:04}-{}", "q".repeat(i % 30)))
        .collect();
    for (i, n) in names.iter().enumerate() {
        assert_eq!(
            w.insert(file_entry(n, 30 + i as u64)).unwrap(),
            Insert::Added
        );
    }
    let c = w.finish().unwrap();
    assert!(c.large && c.blocks_total > 10);
    d.apply(&c);
    assert!(w.check().unwrap().is_empty());
    assert_eq!(d.reader_names().len(), 600);
    // Names found through the reader's own B-tree descent.
    let tree = d.reader_tree();
    let up = upcase();
    for (i, n) in names.iter().enumerate().step_by(7) {
        let want: Vec<u16> = n.to_uppercase().encode_utf16().collect();
        assert_eq!(
            lookup(&tree, &up, &want).unwrap(),
            Some(30 + i as u64),
            "{n}"
        );
    }
    // Drain in a scattered order.
    let mut order: Vec<usize> = (0..names.len()).collect();
    let mut rng = Rng(77);
    for i in (1..order.len()).rev() {
        order.swap(i, usize::try_from(rng.below(i as u64 + 1)).unwrap());
    }
    for (k, i) in order.iter().enumerate() {
        let e = w.remove(&fname(&names[*i], 0)).unwrap();
        assert_eq!(e.map(|e| e.head), Some((30 + *i as u64) | (1 << 48)));
        if k % 40 == 0 {
            let c = w.finish().unwrap();
            d.apply(&c);
            let p = w.check().unwrap();
            assert!(p.is_empty(), "{p:?}");
        }
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    assert!(!c.large, "an empty index is small again");
    assert!(w.entries(10).unwrap().is_empty());
    assert!(w.check().unwrap().is_empty());
    assert!(d.bitmap.iter().all(|b| *b == 0), "every block was freed");
    assert!(d.reader_names().is_empty());
    assert!(
        super::index::HITS.with(|h| h.borrow()[3]) > 0,
        "the root collapsed"
    );
}

#[test]
fn delete_can_overflow_a_node_and_splits_it() {
    // Short names make interior separators small; the long names next to
    // them replace them on delete and grow the node, which must split.
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 500);
    let mut model = BTreeMap::new();
    let mut rng = Rng(4242);
    for i in 0..300u64 {
        let len = if i % 3 == 0 { 2 } else { 58 };
        let n = format!("{:03}{}", i * 3 + 100, "Z".repeat(len));
        w.insert(file_entry(&n, 40 + i)).unwrap();
        model.insert(n.clone(), 40 + i);
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    for round in 0..250 {
        let keys: Vec<String> = model.keys().cloned().collect();
        let k = &keys[usize::try_from(rng.below(keys.len() as u64)).unwrap()];
        let got = w.remove(&fname(k, 0)).unwrap();
        assert_eq!(
            got.map(|e| e.head & 0xFFFF_FFFF),
            model.remove(k),
            "round {round}"
        );
        if round % 10 == 0 {
            let c = w.finish().unwrap();
            d.apply(&c);
            assert!(w.check().unwrap().is_empty());
        }
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    assert!(w.check().unwrap().is_empty());
    assert_eq!(w.entries(1000).unwrap().len(), model.len());
}

#[test]
fn replace_in_place_and_growing() {
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 500);
    for i in 0..120u64 {
        w.insert(file_entry(&format!("name{i:03}"), 30 + i))
            .unwrap();
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    // Same key, new size in the value: order unchanged, no rebalance needed.
    let key = fname("name050", 0);
    assert!(
        w.replace(Entry::file_name(80 | (1 << 48), fname("name050", 9999)))
            .unwrap()
    );
    let got = w.get(&key).unwrap().unwrap();
    assert_eq!(
        u64::from_le_bytes(got.key[0x30..0x38].try_into().unwrap()),
        9999
    );
    // Not there: false, nothing changes.
    assert!(!w.replace(file_entry("missing", 1)).unwrap());
    let c = w.finish().unwrap();
    d.apply(&c);
    assert!(w.check().unwrap().is_empty());
    assert_eq!(d.reader_names().len(), 120);
    // A view entry whose data grows can split a node.
    let (mut v, _dv) = new_disk(Collation::ULong, 1024, 1024, 500);
    for n in 0..60u32 {
        v.insert(Entry::view(view_key(n), vec![1; 8])).unwrap();
    }
    for n in 0..60u32 {
        assert!(v.replace(Entry::view(view_key(n), vec![2; 150])).unwrap());
    }
    assert!(v.check().unwrap().is_empty());
    assert_eq!(v.entries(100).unwrap().len(), 60);
}

#[test]
fn view_indexes_read_back_by_the_reader() {
    for collation in [Collation::ULong, Collation::SecurityHash, Collation::ULongs] {
        let (mut w, mut d) = new_disk(collation, 4096, 4096, 500);
        let mk = |n: u32| match collation {
            Collation::ULong => view_key(n),
            Collation::SecurityHash => {
                [n.wrapping_mul(2_654_435_761).to_le_bytes(), n.to_le_bytes()].concat()
            }
            _ => [
                0xA000_0003u32.to_le_bytes(),
                n.to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat(),
        };
        let data = |n: u32| {
            if collation == Collation::ULongs {
                n.to_le_bytes().to_vec()
            } else {
                [n.to_le_bytes().as_slice(), &[7u8; 16]].concat()
            }
        };
        let words = |k: &[u8]| -> Vec<u32> {
            k.chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect()
        };
        let mut model = BTreeMap::new();
        for n in (0..700u32).rev() {
            let mut e = Entry::view(mk(n), data(n));
            if collation == Collation::SecurityHash {
                e = e.with_tail(vec![0x49, 0, 0x49]);
            }
            assert_eq!(w.insert(e).unwrap(), Insert::Added);
            model.insert(n, ());
        }
        let c = w.finish().unwrap();
        d.apply(&c);
        assert!(w.check().unwrap().is_empty());
        for n in (0..700u32).step_by(3) {
            w.remove(&mk(n)).unwrap().unwrap();
            model.remove(&n);
        }
        let c = w.finish().unwrap();
        d.apply(&c);
        assert!(w.check().unwrap().is_empty(), "{collation:?}");
        // Re-open from the bytes; the reader's lookup finds what the model has.
        let mut w = d.open(500);
        assert_eq!(w.entries(1000).unwrap().len(), model.len());
        let tree = d.reader_tree();
        for n in 0..700u32 {
            let want = words(&mk(n));
            let found = lookup_view(&tree, &mut |k: &[u8]| {
                let key = words(k);
                Ok(match collation {
                    Collation::ULong => want[0].cmp(&key[0]),
                    Collation::SecurityHash => (want[0], want[1]).cmp(&(key[0], key[1])),
                    _ => want.cmp(&key),
                })
            })
            .unwrap();
            assert_eq!(found.is_some(), model.contains_key(&n), "{collation:?} {n}");
            if let Some(f) = found {
                assert_eq!(f, data(n));
            }
        }
        // The tail of a view entry survives a reload (`$SDH`'s `II`).
        if collation == Collation::SecurityHash {
            let e = w.get(&mk(1)).unwrap().unwrap();
            assert_eq!(e.tail, vec![0x49, 0, 0x49]);
        }
    }
}

#[test]
fn blocks_have_fixups_flags_and_rising_sequence_numbers() {
    let (mut w, mut d) = new_disk(Collation::FileName, 4096, 4096, 400);
    for i in 0..200u64 {
        w.insert(file_entry(&format!("entry{i:04}"), 30 + i))
            .unwrap();
    }
    let c = w.finish().unwrap();
    assert!(c.blocks.len() >= 2);
    for b in &c.blocks {
        assert_eq!(&b.bytes[..4], b"INDX");
        let usn = u16::from_le_bytes(b.bytes[0x28..0x2A].try_into().unwrap());
        assert_eq!(usn, 1);
        for i in 1..=8usize {
            assert_eq!(&b.bytes[i * 512 - 2..i * 512], &usn.to_le_bytes());
        }
        // 4 KiB blocks: entries start at 0x58 (0x40 relative to 0x18), as Windows writes.
        assert_eq!(
            u32::from_le_bytes(b.bytes[0x18..0x1C].try_into().unwrap()),
            0x40
        );
        assert_eq!(
            u32::from_le_bytes(b.bytes[0x20..0x24].try_into().unwrap()),
            4096 - 0x18
        );
    }
    // Interior blocks carry the "has sub-nodes" flag, leaves do not.
    let flags: Vec<u32> = c
        .blocks
        .iter()
        .map(|b| u32::from_le_bytes(b.bytes[0x24..0x28].try_into().unwrap()))
        .collect();
    assert!(flags.iter().all(|f| *f <= 1));
    d.apply(&c);
    // A second write of a block bumps its number by one.
    w.insert(file_entry("entry0000b", 999)).unwrap();
    let c2 = w.finish().unwrap();
    assert!(!c2.blocks.is_empty());
    for b in &c2.blocks {
        assert_eq!(
            u16::from_le_bytes(b.bytes[0x28..0x2A].try_into().unwrap()),
            2
        );
    }
    d.apply(&c2);
    // The root's fixed header fields survive a reopen and another write.
    let mut w2 = d.open(400);
    assert_eq!(w2.collation(), Collation::FileName);
    // The same key again: no split, so the leaf is written where it is.
    assert!(w2.replace(file_entry("entry0000b", 1000)).unwrap());
    let c3 = w2.finish().unwrap();
    assert!(!c3.aside);
    assert!(c3.root.is_none(), "a leaf write leaves the root alone");
    let root = d.root.clone();
    assert_eq!(u32::from_le_bytes(root[8..12].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(root[0..4].try_into().unwrap()), 0x30);
    assert_eq!(root[0xC], 1);
    assert_eq!(root[0x1C], 1, "large flag");
}

#[test]
fn freed_blocks_are_reused_only_after_the_batch() {
    let (mut w, mut d) = new_disk(Collation::ULong, 1024, 1024, 500);
    for n in 0..200u32 {
        w.insert(Entry::view(view_key(n), vec![0; 20])).unwrap();
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    let total = c.blocks_total;
    for n in 0..150u32 {
        w.remove(&view_key(n)).unwrap();
    }
    for n in 1000..1150u32 {
        w.insert(Entry::view(view_key(n), vec![0; 20])).unwrap();
    }
    let c = w.finish().unwrap();
    assert!(!c.freed.is_empty());
    assert!(c.blocks_total >= total);
    d.apply(&c);
    assert!(w.check().unwrap().is_empty());
    for n in 2000..2100u32 {
        w.insert(Entry::view(view_key(n), vec![0; 20])).unwrap();
    }
    let c2 = w.finish().unwrap();
    d.apply(&c2);
    assert!(w.check().unwrap().is_empty());
}

#[test]
fn entries_too_big_for_the_block_are_refused() {
    let (mut w, _d) = new_disk(Collation::FileName, 512, 512, 400);
    assert!(w.insert(file_entry(&"w".repeat(255), 30)).is_err());
    // The error poisons the writer.
    assert!(w.insert(file_entry("a", 31)).is_err());
}

#[test]
fn a_tiny_root_pushes_down_again_and_again() {
    // A root that holds only its end entry keeps the tree one level deeper
    // each time its child splits; the tree stays valid at every depth.
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 0x20 + 24 + 8);
    for i in 0..400u64 {
        w.insert(file_entry(&format!("{i:03}{}", "k".repeat(40)), 30 + i))
            .unwrap();
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    assert!(w.check().unwrap().is_empty());
    assert_eq!(d.reader_names().len(), 400);
    // Smaller than the end entry itself is refused up front.
    assert!(
        IndexWriter::create(
            Mem::default(),
            Collation::FileName,
            0x30,
            1024,
            1024,
            upcase(),
            0x20 + 23,
            5
        )
        .is_err()
    );
}

// ---- hostile input ----

fn built_tree() -> Disk {
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 500);
    for i in 0..120u64 {
        w.insert(file_entry(&format!("host{i:03}"), 30 + i))
            .unwrap();
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    d
}

fn run_ops(d: &Disk) {
    if let Ok(mut w) = d.try_open(500) {
        let _ = w.check();
    }
    if let Ok(mut w) = d.try_open(500) {
        let _ = w.entries(10_000);
    }
    if let Ok(mut w) = d.try_open(500) {
        let _ = w.insert(file_entry("hostile-new", 5000));
        let _ = w.finish();
    }
    if let Ok(mut w) = d.try_open(500) {
        for i in (0..120u64).step_by(5) {
            let _ = w.remove(&fname(&format!("host{i:03}"), 0));
        }
        let _ = w.finish();
    }
}

#[test]
fn flipped_bytes_never_panic() {
    let d = built_tree();
    let total = d.mem.0.lock().unwrap().len();
    let mut rng = Rng(99);
    for round in 0..400 {
        let mut bad = d.clone();
        bad.mem = d.mem.copy();
        {
            let mut g = bad.mem.0.lock().unwrap();
            for _ in 0..1 + round % 4 {
                let at = usize::try_from(rng.below(total as u64)).unwrap();
                g[at] ^= 1 << rng.below(8);
            }
        }
        if round % 5 == 0 {
            let at = usize::try_from(rng.below(bad.root.len() as u64)).unwrap();
            bad.root[at] ^= 0x40;
        }
        run_ops(&bad);
    }
}

#[test]
fn cut_blocks_and_roots_never_panic() {
    let d = built_tree();
    for cut in [0usize, 1, 3, 8, 16, 31, 32, 40, 60] {
        let mut bad = d.clone();
        bad.root.truncate(cut.min(bad.root.len()));
        run_ops(&bad);
    }
    let mut bad = d.clone();
    bad.mem = Mem(Arc::new(Mutex::new(
        d.mem.0.lock().unwrap()[..1500].to_vec(),
    )));
    run_ops(&bad);
    let mut bad = d.clone();
    bad.bitmap.clear();
    run_ops(&bad);
}

#[test]
fn sub_node_outside_the_allocation_is_refused() {
    let d = built_tree();
    let mut bad = d.clone();
    // The root's end entry is the last 24 bytes; its sub-node pointer is the last 8.
    let n = bad.root.len();
    bad.root[n - 8..].copy_from_slice(&5000u64.to_le_bytes());
    let mut w = bad.open(500);
    assert!(w.entries(1000).is_err());
    // A misaligned VCN (half a block) too.
    let mut bad = d.clone();
    let n = bad.root.len();
    bad.root[n - 8..].copy_from_slice(&1u64.to_le_bytes());
    bad.unit = 512;
    assert!(bad.try_open(500).is_err());
}

#[test]
fn a_live_block_that_the_bitmap_calls_free_is_refused() {
    let d = built_tree();
    let mut bad = d.clone();
    bad.bitmap.iter_mut().for_each(|b| *b = 0);
    let mut w = bad.open(500);
    assert!(w.check().is_err());
    assert!(
        w.insert(file_entry("x", 1)).is_err(),
        "poisoned after the failure"
    );
}

#[test]
fn torn_stride_and_wrong_vcn_are_refused() {
    let d = built_tree();
    let mut torn = d.clone();
    torn.mem = d.mem.copy();
    torn.mem.0.lock().unwrap()[1024 + 510] ^= 0xFF;
    assert!(torn.open(500).entries(1000).is_err());
    let mut wrong = d.clone();
    wrong.mem = d.mem.copy();
    wrong.mem.0.lock().unwrap()[1024 + 0x10] = 9;
    assert!(wrong.open(500).entries(1000).is_err());
}

#[test]
fn a_node_that_mixes_leaf_and_interior_entries_is_refused() {
    let d = built_tree();
    // Clear the "has sub-node" flag of the first entry of block 1's interior
    // node (if the root's child is interior) or set it on a leaf entry.
    let mut bad = d.clone();
    bad.mem = d.mem.copy();
    {
        let mut m = bad.mem.0.lock().unwrap();
        // Find a block whose index header says "has sub-nodes".
        let blocks = m.len() / 1024;
        let mut hit = false;
        for b in 0..blocks {
            let at = b * 1024;
            if &m[at..at + 4] == b"INDX" && m[at + 0x24] == 1 {
                let first = at
                    + 0x18
                    + u32::from_le_bytes(m[at + 0x18..at + 0x1C].try_into().unwrap()) as usize;
                m[first + 12] &= !1;
                // Fixups: the entry is not on a stride end here, so the block stays valid.
                hit = true;
                break;
            }
        }
        if !hit {
            // No interior block: flag a leaf entry instead.
            let at = 1024;
            let first = at
                + 0x18
                + u32::from_le_bytes(m[at + 0x18..at + 0x1C].try_into().unwrap()) as usize;
            m[first + 12] |= 1;
        }
    }
    assert!(bad.open(500).entries(1000).is_err());
}

#[test]
fn exact_operations_match_the_exact_name_and_find_folded_matches_any_case() {
    let (mut w, mut d) = new_disk(Collation::FileName, 1024, 1024, 500);
    for i in 0..150u64 {
        w.insert(file_entry(&format!("Mixed{i:03}Case"), 30 + i))
            .unwrap();
    }
    let c = w.finish().unwrap();
    d.apply(&c);
    // Exact matching: another case is another key.
    assert!(w.get(&fname("Mixed077Case", 0)).unwrap().is_some());
    assert!(w.get(&fname("MIXED077CASE", 0)).unwrap().is_none());
    assert!(w.remove(&fname("MIXED077CASE", 0)).unwrap().is_none());
    // The folded search finds the stored name, which is then removed exactly.
    let stored = w.find_folded(&fname("mixed100CASE", 0)).unwrap().unwrap();
    assert_eq!(stored.head & 0xFFFF, 130);
    let gone = w.remove(&stored.key).unwrap().unwrap();
    assert_eq!(gone.head & 0xFFFF, 130);
    assert!(w.find_folded(&fname("Mixed100Case", 0)).unwrap().is_none());
    assert_eq!(
        w.insert(file_entry("MIXED001case", 5)).unwrap(),
        Insert::FoldCollision
    );
    assert!(w.check().unwrap().is_empty());
}

#[test]
fn posix_names_that_differ_only_in_case_stay_apart() {
    // ntfs-3g can store `a` and `A` in one folder. Write such a folder with a
    // table that folds nothing (still a volume table), then open the bytes
    // with the folding table: the order is still valid, `a` removes only `a`,
    // and a name that folds to either is a collision.
    let mut ident = vec![0u8; TABLE_BYTES];
    for u in 0..=u16::MAX {
        ident[usize::from(u) * 2..usize::from(u) * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    let mem = Mem::default();
    let mut w = IndexWriter::create(
        mem.clone(),
        Collation::FileName,
        0x30,
        1024,
        1024,
        Arc::new(Upcase::from_table(&ident).unwrap()),
        500,
        5,
    )
    .unwrap();
    for (n, rec) in [("a", 31u64), ("A", 32), ("b", 33)] {
        assert_eq!(w.insert(file_entry(n, rec)).unwrap(), Insert::Added, "{n}");
    }
    // Pad the folder so it has blocks, in an order both tables agree on.
    for i in 0..80u64 {
        w.insert(file_entry(&format!("z{i:03}"), 100 + i)).unwrap();
    }
    let c = w.finish().unwrap();
    let mut d = Disk {
        mem,
        root: Vec::new(),
        bitmap: Vec::new(),
        blocks_total: 0,
        block_size: 1024,
        unit: 1024,
    };
    d.apply(&c);
    let mut w = d.open(500);
    assert!(
        w.check().unwrap().is_empty(),
        "a valid folder is not reported"
    );
    assert_eq!(
        w.insert(file_entry("B", 40)).unwrap(),
        Insert::FoldCollision
    );
    assert_eq!(w.insert(file_entry("a", 40)).unwrap(), Insert::Exists);
    let gone = w.remove(&fname("a", 0)).unwrap().unwrap();
    assert_eq!(gone.head & 0xFFFF, 31);
    assert!(w.get(&fname("A", 0)).unwrap().is_some(), "A keeps its name");
    assert!(w.find_folded(&fname("a", 0)).unwrap().is_some());
    assert!(w.check().unwrap().is_empty());
}

/// Reads the real indexes of Windows-made volumes (the root folder's `$I30`,
/// `$Secure:$SDH` and `$SII`) with the writer, checks them, and encodes every
/// node again: the entries must come out byte for byte as Windows wrote them.
/// `Y3_N2_VHDS=<a.vhd;b.vhd> cargo test --lib windows_indexes -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N2_VHDS"]
#[allow(clippy::print_stdout)]
fn windows_indexes_round_trip_byte_for_byte() {
    use crate::node::RawBody;
    use atlas_fs_core::io::block::BlockSource;

    struct Fd(Arc<FileData>);
    impl IndexStore for Fd {
        fn read_block(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.0.read_at(offset, buf)
        }
    }

    let Ok(list) = std::env::var("Y3_N2_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        let cluster = u64::from(fs.geo.cluster_size);
        for (record, name) in [(5u64, "$I30"), (9, "$SDH"), (9, "$SII")] {
            let attrs = fs.ctx().attributes(record).unwrap();
            let named = |ty: u32| attrs.iter().find(|a| a.ty == ty && a.name == units16(name));
            let Some(root) = named(crate::attr::INDEX_ROOT) else {
                println!("{path} record {record} {name}: no such index");
                continue;
            };
            let RawBody::Resident(root) = &root.body else {
                panic!("a non-resident index root");
            };
            let block_size = u32::from_le_bytes(root[8..12].try_into().unwrap()) as usize;
            let unit = if block_size as u64 >= cluster {
                cluster
            } else {
                512
            };
            let alloc = named(crate::attr::INDEX_ALLOCATION).and_then(|a| match &a.body {
                RawBody::NonResident(fd) => Some(Arc::clone(fd)),
                RawBody::Resident(_) => None,
            });
            let bitmap = match named(crate::attr::BITMAP).map(|a| &a.body) {
                Some(RawBody::Resident(v)) => v.clone(),
                Some(RawBody::NonResident(fd)) => {
                    let mut v = vec![0u8; fd.len() as usize];
                    fd.read_at(0, &mut v).unwrap();
                    v
                }
                None => Vec::new(),
            };
            let blocks_total = alloc.as_ref().map_or(0, |a| a.len() / block_size as u64);
            let Some(fd) = alloc.clone().or_else(|| {
                let mut runs = RunList::new();
                runs.extend(0, &[0x11, 1, 0, 0], 1, 512, 0).ok()?;
                Some(Arc::new(FileData::new(
                    Arc::new(MemSource::new(vec![0u8; 512])),
                    runs,
                    512,
                    512,
                    512,
                )))
            }) else {
                continue;
            };
            let mut w = IndexWriter::open(
                Fd(Arc::clone(&fd)),
                root,
                bitmap,
                blocks_total,
                unit,
                Arc::clone(&fs.upcase),
                700,
                record,
            )
            .unwrap_or_else(|e| panic!("{path} {name}: open: {e}"));
            let problems = w.check().unwrap();
            let entries = w.entries(1 << 22).unwrap();
            println!(
                "{path} record {record} {name}: block {block_size} unit {unit} blocks {blocks_total}, {} entries, problems {problems:?}",
                entries.len()
            );
            assert!(problems.is_empty());
            // Encode everything again.
            for e in &entries {
                assert!(w.replace(e.clone()).unwrap());
            }
            let c = w.finish().unwrap();
            let mut diff_blocks = 0;
            for b in &c.blocks {
                let mut orig = vec![0u8; block_size];
                fd.read_at(b.offset, &mut orig).unwrap();
                let (s, e) = crate::index::check_block(&mut orig, b.vcn, b.offset).unwrap();
                let mut mine = b.bytes.clone();
                let (ms, me) = crate::index::check_block(&mut mine, b.vcn, b.offset).unwrap();
                // Windows leaves stale bytes in the padding after a name key;
                // everything else must match.
                let norm = |buf: &[u8], from: usize, to: usize| -> Vec<u8> {
                    let mut v = buf[from..to].to_vec();
                    if name == "$I30" {
                        let mut pos = 0;
                        while pos < v.len() {
                            let len = u16::from_le_bytes([v[pos + 8], v[pos + 9]]) as usize;
                            let key = u16::from_le_bytes([v[pos + 10], v[pos + 11]]) as usize;
                            let pad_from = 16 + key;
                            let pad_to = (pad_from + 7) & !7;
                            let sub = if v[pos + 12] & 1 != 0 { 8 } else { 0 };
                            if pad_to + sub <= len {
                                v[pos + pad_from..pos + pad_to].fill(0);
                            }
                            pos += len.max(16);
                        }
                    }
                    v
                };
                if norm(&orig, s, e) != norm(&mine, ms, me) {
                    diff_blocks += 1;
                    let n = orig[s..e]
                        .iter()
                        .zip(&mine[ms..me])
                        .position(|(a, b)| a != b);
                    println!(
                        "  block {} differs: orig {s}..{e} mine {ms}..{me}, first difference at {n:?}",
                        b.vcn
                    );
                    if let Some(n) = n {
                        let from = n.saturating_sub(24);
                        println!("    orig {:02x?}", &orig[s + from..(s + n + 40).min(e)]);
                        println!("    mine {:02x?}", &mine[ms + from..(ms + n + 40).min(me)]);
                    }
                }
            }
            let root_same = c.root.as_ref().is_none_or(|r| {
                let info_o = (
                    0x20usize,
                    0x10 + u32::from_le_bytes(root[0x14..0x18].try_into().unwrap()) as usize,
                );
                let info_m = (
                    0x20usize,
                    0x10 + u32::from_le_bytes(r[0x14..0x18].try_into().unwrap()) as usize,
                );
                let norm = |buf: &[u8], from: usize, to: usize| -> Vec<u8> {
                    let mut v = buf[from..to].to_vec();
                    if name == "$I30" {
                        let mut pos = 0;
                        while pos < v.len() {
                            let len = u16::from_le_bytes([v[pos + 8], v[pos + 9]]) as usize;
                            let key = u16::from_le_bytes([v[pos + 10], v[pos + 11]]) as usize;
                            let pad_from = 16 + key;
                            let pad_to = (pad_from + 7) & !7;
                            let sub = if v[pos + 12] & 1 != 0 { 8 } else { 0 };
                            if pad_to + sub <= len {
                                v[pos + pad_from..pos + pad_to].fill(0);
                            }
                            pos += len.max(16);
                        }
                    }
                    v
                };
                norm(root, info_o.0, info_o.1) == norm(r, info_m.0, info_m.1)
            });
            println!(
                "  re-encoded {} blocks, {diff_blocks} differ; root entries identical: {root_same}",
                c.blocks.len()
            );
            assert_eq!(diff_blocks, 0, "{path} {name}");
            assert!(root_same, "{path} {name} root");
        }
    }
}

/// Rule 5: how fast the writer fills and drains a big folder. Release build:
/// `cargo test --release --lib index_speed -- --ignored --nocapture`.
#[test]
#[ignore = "timing; run in release"]
#[allow(clippy::print_stdout)]
fn index_speed() {
    let n = 200_000u64;
    let (mut w, mut d) = new_disk(Collation::FileName, 4096, 4096, 700);
    let names: Vec<String> = (0..n).map(|i| format!("photo-{i:07}.jpg")).collect();
    let t = std::time::Instant::now();
    for (i, name) in names.iter().enumerate() {
        w.insert(file_entry(name, 30 + i as u64)).unwrap();
    }
    let ins = t.elapsed();
    let t = std::time::Instant::now();
    let c = w.finish().unwrap();
    d.apply(&c);
    let fin = t.elapsed();
    let t = std::time::Instant::now();
    let mut w = d.open(700);
    for name in names.iter().step_by(10) {
        assert!(w.get(&fname(name, 0)).unwrap().is_some());
    }
    let get = t.elapsed();
    let t = std::time::Instant::now();
    for name in names.iter().step_by(2) {
        w.remove(&fname(name, 0)).unwrap().unwrap();
    }
    let rem = t.elapsed();
    println!(
        "{n} sorted inserts {ins:?} ({:?} each), finish {fin:?} ({} blocks), {} gets on a cold tree {get:?}, {} removes {rem:?}",
        ins / n as u32,
        c.blocks_total,
        n / 10,
        n / 2
    );
}
