// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the record encoder, the placement of attributes into extension
//! records, the record map and the growth of `$MFT` (unit N1). Records are
//! encoded here, written into the fixture image and read back by the
//! crate's own reader, which is the judge.

use std::sync::Arc;

use super::alloc::{Bits, ClusterMap};
use super::fixture::{CLUSTER, Fixture, MFT_AT};
use super::mft::{self, GrowParams, RecordMap};
use super::record::{
    self, Attr, ListEntry, NonRes, Placement, Rec, Value, encode_list, file_ref, flatten,
    parse_list, place,
};
use crate::attr::{self, ATTRIBUTE_LIST, DATA, STANDARD_INFORMATION};
use crate::node::RawBody;
use crate::runs::Run;
use crate::upcase::Upcase;
use crate::{Ntfs, mount};
use atlas_fs_core::error::Error;
use atlas_fs_core::io::block::{BlockSource, MemSource};

const SIZE: usize = 1024;

fn up() -> Upcase {
    Upcase::fallback()
}

fn si() -> Attr {
    Attr::resident(STANDARD_INFORMATION, "", vec![0u8; 72])
}

fn stream(name: &str, len: usize, fill: u8) -> Attr {
    Attr::resident(DATA, name, vec![fill; len])
}

fn run(vcn: u64, len: u64, lcn: u64) -> Run {
    Run {
        vcn,
        len,
        lcn: Some(lcn),
    }
}

/// `n` one-cluster runs at every other cluster from `first`.
fn scattered(n: u64, first: u64) -> Vec<Run> {
    (0..n).map(|i| run(i, 1, first + i * 2)).collect()
}

struct Env {
    next: u64,
    clusters: u64,
}

impl Env {
    fn new() -> Self {
        Self {
            next: 27,
            clusters: 300,
        }
    }
}

/// Places `rec` with fresh records numbered from 26 and clusters from 300.
fn place_simple(
    rec: Rec,
    pin: Option<u32>,
    reuse: Vec<(u64, u16)>,
) -> Result<record::Placed, Error> {
    let mut env = Env::new();
    let upcase = up();
    let records = |env: &mut Env| {
        env.next += 1;
        Ok((env.next - 1, 1u16))
    };
    let mut alloc_record = || records(&mut env);
    let mut next_cluster = 300u64;
    let mut alloc_clusters = |n: u64| {
        let r = vec![run(0, n, next_cluster)];
        next_cluster += n;
        Ok(r)
    };
    let mut ctx = Placement {
        record_size: SIZE,
        cluster_size: CLUSTER as u64,
        upcase: &upcase,
        reuse,
        pin_first_extent: pin,
        alloc_record: &mut alloc_record,
        alloc_clusters: &mut alloc_clusters,
    };
    let _ = env.clusters;
    place(rec, &mut ctx)
}

fn base_rec(n: u64) -> Rec {
    let mut r = Rec::new(n, 1, 0);
    r.links = 1;
    r.add(si()).unwrap();
    r
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

/// What the reader finds for a record equals what was encoded.
fn assert_reads_back(fs: &Ntfs, number: u64, expect: &[Attr], image: &[u8]) {
    let mut got = fs.ctx().attributes(number).unwrap();
    // The list itself is not one of the file's attributes.
    got.retain(|g| g.ty != ATTRIBUTE_LIST);
    assert_eq!(got.len(), expect.len(), "attribute count");
    for a in expect {
        let name: Vec<u8> = a.name.iter().flat_map(|u| u.to_le_bytes()).collect();
        let found = got
            .iter()
            .find(|g| g.ty == a.ty && g.name == name)
            .unwrap_or_else(|| panic!("type {:#x} {:?} missing", a.ty, a.name));
        assert_eq!(found.flags, a.flags);
        match (&a.value, &found.body) {
            (Value::Resident { data, .. }, RawBody::Resident(v)) => assert_eq!(data, v),
            (Value::NonResident(n), RawBody::NonResident(file)) => {
                assert_eq!(file.len(), n.real);
                let mut buf = vec![0u8; n.real as usize];
                file.read_at(0, &mut buf).unwrap();
                // Every run reads the image bytes it points at.
                let mut at = 0usize;
                for r in &n.runs {
                    let lcn = r.lcn.unwrap() as usize * CLUSTER;
                    let len = (r.len as usize * CLUSTER).min(buf.len() - at);
                    assert_eq!(&buf[at..at + len], &image[lcn..lcn + len]);
                    at += len;
                }
            }
            _ => panic!("residency differs for {:#x}", a.ty),
        }
    }
}

#[test]
fn a_record_round_trips_through_the_reader() {
    let mut r = base_rec(26);
    r.add(stream("a", 100, 1)).unwrap();
    r.add(Attr::non_resident(
        DATA,
        "",
        NonRes::new(vec![run(0, 3, 200), run(3, 2, 210)], 5 * 1024, 4500, 4500),
    ))
    .unwrap();
    let mut img = Fixture::default().build();
    for c in 200..205 {
        img[c * CLUSTER..(c + 1) * CLUSTER].fill(c as u8);
    }
    for c in 210..212 {
        img[c * CLUSTER..(c + 1) * CLUSTER].fill(c as u8);
    }
    r.sort(&up());
    let bytes = r.encode(SIZE).unwrap();
    let at = MFT_AT + 26 * SIZE;
    img[at..at + SIZE].copy_from_slice(&bytes);
    let fs = mount(Arc::new(MemSource::new(img.clone()))).unwrap();
    assert_reads_back(&fs, 26, &r.attrs, &img);
    // Our own parser reads it back to the same attributes.
    let mut copy = bytes.clone();
    let back = Rec::parse(&mut copy, 26).unwrap();
    assert_eq!(
        back.attrs,
        r.attrs
            .iter()
            .map(|a| Attr { ..a.clone() })
            .collect::<Vec<_>>()
    );
}

#[test]
fn update_sequence_numbers_and_fixups_follow_the_rules() {
    let r = base_rec(26);
    let a = r.encode_with(SIZE, 5).unwrap();
    let b = r.encode(SIZE).unwrap();
    // The number in the array and at the end of both 512-byte strides.
    assert_eq!(u16::from_le_bytes([a[0x30], a[0x31]]), 5);
    assert_eq!(u16::from_le_bytes([a[510], a[511]]), 5);
    assert_eq!(u16::from_le_bytes([a[1022], a[1023]]), 5);
    // `encode` goes one up from the record's last write (0 -> 1).
    assert_eq!(u16::from_le_bytes([b[0x30], b[0x31]]), 1);
    // Sizes the header declares.
    assert_eq!(u32::from_le_bytes(a[0x1C..0x20].try_into().unwrap()), 1024);
    assert_eq!(u32::from_le_bytes(a[0x2C..0x30].try_into().unwrap()), 26);
    assert!(r.encode_with(1000, 1).is_err());
    assert!(r.encode_with(0, 1).is_err());
}

#[test]
fn a_record_that_is_exactly_full_stays_one_record_and_one_byte_more_gets_a_list() {
    let fits = |len: usize| {
        let mut r = base_rec(26);
        r.add(stream("", len, 9)).unwrap();
        r.fits(SIZE).unwrap()
    };
    let mut max = 0usize;
    while fits(max + 1) {
        max += 1;
    }
    assert!(max > 800 && max < 1024, "{max}");
    let make = |len: usize| {
        let mut r = base_rec(26);
        r.add(stream("", len, 9)).unwrap();
        r
    };
    let p = place_simple(make(max), None, Vec::new()).unwrap();
    assert_eq!(p.records.len(), 1);
    assert!(p.records[0].find(ATTRIBUTE_LIST, &[]).is_none());
    // The exactly-full record encodes in 1024 bytes with no spare room.
    assert!(p.records[0].used_len(SIZE).unwrap() <= SIZE);
    let p = place_simple(make(max + 1), None, Vec::new()).unwrap();
    assert_eq!(p.records.len(), 2, "one extension record");
    assert!(p.records[0].find(ATTRIBUTE_LIST, &[]).is_some());
    assert!(p.records[0].fits(SIZE).unwrap() && p.records[1].fits(SIZE).unwrap());
    // `$STANDARD_INFORMATION` stays in the base; the stream moved.
    assert!(p.records[0].find(STANDARD_INFORMATION, &[]).is_some());
    assert!(p.records[1].find(DATA, &[]).is_some());
    assert_eq!(p.records[1].base, file_ref(26, 1));
    assert!(p.freed.is_empty());
}

#[test]
fn a_placed_file_reads_back_with_all_its_attributes() {
    // Several streams and a non-resident one: more than one record holds.
    let mut r = base_rec(26);
    for i in 0..3u8 {
        r.add(stream(&format!("s{i}"), 300, i)).unwrap();
    }
    r.add(Attr::non_resident(
        DATA,
        "",
        NonRes::new(vec![run(0, 2, 200)], 2048, 2000, 2000),
    ))
    .unwrap();
    let expect = r.attrs.clone();
    let p = place_simple(r, None, Vec::new()).unwrap();
    assert!(p.records.len() >= 2);
    let mut img = Fixture::default().build();
    for c in 200..202 {
        img[c * CLUSTER..(c + 1) * CLUSTER].copy_from_slice(&pattern_bytes(CLUSTER, c as u8));
    }
    for rec in &p.records {
        let at = MFT_AT + rec.number as usize * SIZE;
        assert!(rec.number < 28, "the fixture's MFT holds records up to 27");
        img[at..at + SIZE].copy_from_slice(&rec.encode(SIZE).unwrap());
    }
    let fs = mount(Arc::new(MemSource::new(img.clone()))).unwrap();
    assert_reads_back(&fs, 26, &expect, &img);
    // Flattening the placement gives the attributes back.
    let mut recs = p.records.clone();
    let base = recs.remove(0);
    let flat = flatten(base, recs).unwrap();
    assert_eq!(flat.attrs.len(), expect.len());
}

#[test]
fn the_attribute_list_round_trips_and_lists_every_attribute() {
    let mut r = base_rec(26);
    for i in 0..4u8 {
        r.add(stream(&format!("s{i}"), 400, i)).unwrap();
    }
    let p = place_simple(r, None, Vec::new()).unwrap();
    let list = p.records[0].find(ATTRIBUTE_LIST, &[]).unwrap();
    let Value::Resident { data, .. } = &list.value else {
        panic!("a small list is resident");
    };
    let entries = parse_list(data).unwrap();
    let total: usize = p.records.iter().map(|r| r.attrs.len()).sum();
    assert_eq!(
        entries.len(),
        total - 1,
        "every attribute but the list itself"
    );
    assert_eq!(encode_list(&entries), *data);
    // Entries are in type, then name order, and name the record that holds them.
    for w in entries.windows(2) {
        assert!(w[0].ty <= w[1].ty);
    }
    for e in &entries {
        let holder = p
            .records
            .iter()
            .find(|r| file_ref(r.number, r.seq) == e.file_ref)
            .expect("an entry names one of the records");
        assert!(
            holder
                .attrs
                .iter()
                .any(|a| a.ty == e.ty && a.name == e.name && a.id == e.id)
        );
    }
}

#[test]
fn a_big_list_is_non_resident_and_its_runs_come_from_the_allocator() {
    let mut r = base_rec(26);
    for i in 0..60u8 {
        r.add(stream(&format!("stream{i:02}"), 100, i)).unwrap();
    }
    let p = place_simple(r, None, Vec::new()).unwrap();
    let list = p.list.as_ref().expect("a list over 1 KiB is non-resident");
    assert_eq!(list.bytes.len() % CLUSTER, 0);
    let la = p.records[0].find(ATTRIBUTE_LIST, &[]).unwrap();
    assert!(matches!(la.value, Value::NonResident(_)));
    let Value::NonResident(n) = &la.value else {
        panic!()
    };
    let parsed: Vec<ListEntry> =
        parse_list(&list.bytes[..usize::try_from(n.real).unwrap()]).unwrap();
    assert_eq!(parsed.len(), 61, "60 streams and the standard information");
    assert!(p.records.len() > 3);
}

#[test]
fn the_first_extent_of_the_pinned_attribute_stays_in_the_base() {
    // `$MFT`'s `$DATA`: more runs than one record holds.
    let mut r = base_rec(0);
    r.add(Attr::resident(0xB0, "", vec![0xFFu8; 8])).unwrap();
    let runs = scattered(300, 100);
    r.add(Attr::non_resident(
        DATA,
        "",
        NonRes::new(runs.clone(), 300 * 1024, 300 * 1024, 300 * 1024),
    ))
    .unwrap();
    let p = place_simple(r, Some(DATA), Vec::new()).unwrap();
    let base = &p.records[0];
    let first = base
        .attrs
        .iter()
        .find(|a| a.ty == DATA && matches!(&a.value, Value::NonResident(n) if n.start_vcn == 0))
        .expect("the VCN 0 extent is in the base record");
    let Value::NonResident(f) = &first.value else {
        panic!()
    };
    assert_eq!(f.real, 300 * 1024, "the first extent keeps the sizes");
    assert!(base.fits(SIZE).unwrap());
    // All the runs come back, in order, across the extents.
    let mut all: Vec<Run> = Vec::new();
    for rec in &p.records {
        let mut exts: Vec<&Attr> = rec.attrs.iter().filter(|a| a.ty == DATA).collect();
        exts.sort_by_key(|a| match &a.value {
            Value::NonResident(n) => n.start_vcn,
            _ => 0,
        });
        for a in exts {
            if let Value::NonResident(n) = &a.value {
                all.extend(n.runs.iter().copied());
            }
        }
    }
    all.sort_by_key(|r| r.vcn);
    assert_eq!(all, runs);
    // The later extents carry no sizes and sit in extension records.
    for rec in &p.records[1..] {
        for a in rec.attrs.iter().filter(|a| a.ty == DATA) {
            let Value::NonResident(n) = &a.value else {
                panic!()
            };
            assert!(n.start_vcn > 0 && n.real == 0 && n.allocated == 0);
        }
        // Several extents in one record have distinct ids.
        let mut ids: Vec<u16> = rec.attrs.iter().map(|a| a.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rec.attrs.len());
    }
}

#[test]
fn extension_records_the_file_has_are_reused_and_the_rest_freed() {
    let mut r = base_rec(26);
    for i in 0..4u8 {
        r.add(stream(&format!("s{i}"), 400, i)).unwrap();
    }
    let first = place_simple(r.clone(), None, Vec::new()).unwrap();
    let ext: Vec<(u64, u16)> = first.records[1..].iter().map(|r| (r.number, 7)).collect();
    assert!(!ext.is_empty());
    // Same file again: the same records, their sequence numbers kept.
    let again = place_simple(r.clone(), None, ext.clone()).unwrap();
    let numbers: Vec<(u64, u16)> = again.records[1..]
        .iter()
        .map(|r| (r.number, r.seq))
        .collect();
    assert_eq!(numbers, ext);
    assert!(again.freed.is_empty());
    // A file that shrinks to one record frees them all.
    let small = place_simple(base_rec(26), None, ext.clone()).unwrap();
    assert_eq!(small.records.len(), 1);
    assert_eq!(small.freed, ext.iter().map(|e| e.0).collect::<Vec<_>>());
}

#[test]
fn a_failed_placement_can_be_rolled_back_to_the_state_before_it() {
    let upcase = up();
    let mut cm = ClusterMap::new(
        Bits::new(Arc::new(MemSource::new(vec![0u8; 64])), 512).unwrap(),
        512,
    );
    let mut rm = map_of(vec![0xFFu8, 0xFF, 0xFF, 0], 32);
    let before_c = (0..512).map(|i| cm.is_used(i).unwrap()).collect::<Vec<_>>();
    let before_r = (0..32).map(|i| rm.is_used(i).unwrap()).collect::<Vec<_>>();
    let (mc, mr) = (cm.mark(), rm.mark());
    let mut r = base_rec(26);
    for i in 0..60u8 {
        r.add(stream(&format!("stream{i:02}"), 100, i)).unwrap();
    }
    let mut calls = 0;
    let mut alloc_record = || {
        calls += 1;
        rm.alloc(&mut |_| Ok(0))
    };
    // The list needs clusters; the allocator is out of them.
    let mut alloc_clusters = |_n: u64| -> Result<Vec<Run>, Error> {
        Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "volume full",
        })
    };
    let mut ctx = Placement {
        record_size: SIZE,
        cluster_size: CLUSTER as u64,
        upcase: &upcase,
        reuse: Vec::new(),
        pin_first_extent: None,
        alloc_record: &mut alloc_record,
        alloc_clusters: &mut alloc_clusters,
    };
    let err = place(r, &mut ctx);
    assert!(matches!(err, Err(Error::NoSpace { .. })));
    assert!(calls > 0, "records were handed out before the failure");
    cm.rollback(mc).unwrap();
    rm.rollback(mr).unwrap();
    assert_eq!(
        before_c,
        (0..512).map(|i| cm.is_used(i).unwrap()).collect::<Vec<_>>()
    );
    assert_eq!(
        before_r,
        (0..32).map(|i| rm.is_used(i).unwrap()).collect::<Vec<_>>()
    );
}

#[test]
fn hostile_records_and_attributes_are_errors_not_panics() {
    // A name of 256 units.
    let mut r = base_rec(26);
    r.add(Attr::resident(DATA, &"x".repeat(256), vec![1]))
        .unwrap();
    assert!(r.encode(SIZE).is_err());
    // An attribute that cannot fit any record.
    let mut r = base_rec(26);
    r.add(stream("", 5000, 1)).unwrap();
    assert!(place_simple(r, None, Vec::new()).is_err());
    // Attribute ids run out.
    let mut r = Rec::new(26, 1, 0);
    r.next_id = 0xFFFF;
    assert!(r.add(si()).is_err());
    // Bit flips and cuts of a good record never panic the parser.
    let mut good = base_rec(26);
    good.add(stream("a", 50, 3)).unwrap();
    good.add(Attr::non_resident(
        DATA,
        "",
        NonRes::new(vec![run(0, 2, 200)], 2048, 2000, 2000),
    ))
    .unwrap();
    let bytes = good.encode(SIZE).unwrap();
    for i in 0..bytes.len() {
        for bit in [0x01u8, 0x80] {
            let mut b = bytes.clone();
            b[i] ^= bit;
            let _ = Rec::parse(&mut b, 26);
        }
    }
    let mut b = bytes.clone();
    for cut in [0usize, 7, 0x30, 0x38, 0x50] {
        let mut c = b.split_off(0);
        c.truncate(cut);
        let _ = Rec::parse(&mut c, 26);
        b = bytes.clone();
    }
    let _ = parse_list(&[0u8; 5]);
    assert!(
        parse_list(&[
            0, 0, 0, 0, 0xFF, 0xFF, 0, 0x1A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0
        ])
        .is_err()
    );
}

// ---- the record map ----

fn map_of(bits: Vec<u8>, records: u64) -> RecordMap {
    RecordMap::new(Arc::new(MemSource::new(bits)), records).unwrap()
}

#[test]
fn records_come_from_24_up_with_the_sequence_one_higher() {
    let mut m = map_of(vec![0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], 64);
    let mut seqs = vec![0u16, 5, 0xFFFF].into_iter();
    let mut seq_of = |_n: u64| Ok(seqs.next().unwrap());
    assert_eq!(m.alloc(&mut seq_of).unwrap(), (24, 1));
    assert_eq!(m.alloc(&mut seq_of).unwrap(), (25, 6));
    assert_eq!(m.alloc(&mut seq_of).unwrap(), (26, 1), "0xFFFF wraps to 1");
    assert!(m.is_used(26).unwrap());
    // Records 16 to 23 are never handed out as file records.
    let mut m = map_of(vec![0xFF, 0xFF, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], 64);
    assert!(m.alloc(&mut |_| Ok(0)).is_err());
}

#[test]
fn a_full_map_says_so_and_a_withheld_free_is_not_reused() {
    let mut m = map_of(vec![0xFF; 4], 32);
    assert!(!m.has_free().unwrap());
    match m.alloc(&mut |_| Ok(0)) {
        Err(Error::NoSpace { what, .. }) => assert_eq!(what, "no free records"),
        other => panic!("{other:?}"),
    }
    m.free(30).unwrap();
    assert!(
        m.alloc(&mut |_| Ok(0)).is_err(),
        "not before the free is committed"
    );
    assert_eq!(m.commit_frees().unwrap(), 1);
    assert_eq!(m.alloc(&mut |_| Ok(3)).unwrap(), (30, 4));
    // System records, records past the end and free ones cannot be freed.
    let mut m = map_of(vec![0xFF, 0xFF, 0xFF, 0x03], 32);
    assert!(m.free(5).is_err());
    assert!(m.free(26).is_err(), "not allocated");
    assert!(m.free(40).is_err());
    assert!(m.free(25).is_ok());
}

#[test]
fn rollback_gives_records_back() {
    let mut m = map_of(vec![0xFF, 0xFF, 0xFF, 0x00], 32);
    let mark = m.mark();
    let a = m.alloc(&mut |_| Ok(0)).unwrap().0;
    assert!(m.is_used(a).unwrap());
    m.rollback(mark).unwrap();
    assert!(!m.is_used(a).unwrap());
    assert_eq!(m.alloc(&mut |_| Ok(0)).unwrap().0, a);
}

#[test]
fn extension_slots_are_judged_by_the_bitmap_and_the_header() {
    let mut m = map_of(vec![0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], 64);
    // 16 and 17 look in use by their headers.
    let mut header = |n: u64| Ok((n < 18, 40 + n as u16));
    assert_eq!(m.alloc_low(&mut header).unwrap(), (18, 59));
    assert!(m.is_used(18).unwrap());
    // Every slot busy: "MFT full".
    let mut busy = |_n: u64| Ok((true, 1u16));
    let mut m = map_of(vec![0xFF, 0xFF, 0x00, 0x00, 0, 0, 0, 0], 64);
    assert!(matches!(
        m.alloc_low(&mut busy),
        Err(Error::NoSpace {
            what: "MFT full",
            ..
        })
    ));
}

// ---- growing $MFT ----

fn growth_state(fs: &Ntfs) -> (Rec, ClusterMap, RecordMap) {
    let mut buf = super::volume::raw_mft_record(fs, 0).unwrap();
    let rec0 = Rec::parse(&mut buf, 0).unwrap();
    let bits = Bits::new(fs.bitmap().unwrap(), fs.geo.cluster_count).unwrap();
    let mut clusters = ClusterMap::new(bits, fs.geo.cluster_count);
    clusters.set_zone(32, 64);
    let attrs = fs.ctx().attributes(0).unwrap();
    let bm = attrs.iter().find(|a| a.ty == attr::BITMAP).unwrap();
    let src = super::volume::source_of(&bm.body);
    let records = fs.mft.len() / SIZE as u64;
    let rm = RecordMap::new(src, records).unwrap();
    (rec0, clusters, rm)
}

#[test]
fn growing_mft_adds_records_clusters_and_a_non_resident_bitmap() {
    let img = Fixture::default().build();
    let fs = mount(Arc::new(MemSource::new(img.clone()))).unwrap();
    let (rec0, mut clusters, mut records) = growth_state(&fs);
    assert_eq!(records.records(), 28);
    let upcase = up();
    let g = mft::grow(
        rec0,
        GrowParams {
            add: 64,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    )
    .unwrap();
    assert_eq!(g.new_records, 28..92);
    assert_eq!(records.records(), 92);
    let base = &g.placed.records[0];
    let Some(Value::NonResident(d)) = base
        .attrs
        .iter()
        .find(|a| a.ty == DATA && a.name.is_empty())
        .map(|a| a.value.clone())
    else {
        panic!("$DATA is non-resident")
    };
    assert_eq!(d.real, 92 * 1024);
    assert_eq!(d.runs.iter().map(|r| r.len).sum::<u64>(), 92);
    assert_eq!(d.runs[0].lcn, Some(4), "the old extent is untouched");
    // The resident bitmap became non-resident, with the new bits clear and
    // the old ones kept.
    let bm = base.attrs.iter().find(|a| a.ty == attr::BITMAP).unwrap();
    assert!(matches!(bm.value, Value::NonResident(_)));
    let runs = g.bitmap_runs.clone().expect("the bitmap moved");
    assert_eq!(g.bitmap_write.len(), 1);
    assert_eq!(&g.bitmap_write[0].1[..4], &[0xFF, 0x0F, 0x00, 0x01]);
    // Apply it to the image and mount again: the reader sees 92 records.
    let mut img2 = img.clone();
    let mut r0 = base.clone();
    r0.sort(&upcase);
    let at = MFT_AT;
    img2[at..at + SIZE].copy_from_slice(&r0.encode(SIZE).unwrap());
    let bm_at = runs[0].lcn.unwrap() as usize * CLUSTER;
    let bytes = &g.bitmap_write[0].1;
    img2[bm_at..bm_at + bytes.len()].copy_from_slice(bytes);
    let fs2 = mount(Arc::new(MemSource::new(img2.clone()))).unwrap();
    assert_eq!(fs2.mft.len(), 92 * 1024);
    // Old records read as before; the new area is zero (unused).
    assert!(fs2.ctx().attributes(24).is_ok());
    let mut z = vec![1u8; SIZE];
    fs2.mft.read_at(60 * 1024, &mut z).unwrap();
    assert!(z.iter().all(|&b| b == 0));
    // New file records come from the new area once the old one is full.
    let (_rec, _c, rm2) = growth_state(&fs2);
    assert_eq!(rm2.records(), 92);
}

#[test]
fn a_growth_is_a_sixteenth_of_the_mft_within_its_bounds() {
    let size = |records, free| mft::growth_size(records, 1024, free);
    assert_eq!(size(1000, 1 << 40), 64);
    assert_eq!(size(100_000, 1 << 40), 6208);
    assert_eq!(size(10_000_000, 1 << 40), 32 * 1024);
    // A sixteenth of 16 MiB free is 1024 records.
    assert_eq!(size(100_000, 16 << 20), 1024);
    assert_eq!(size(100_000, 0), 64);
}

#[test]
fn a_growth_takes_fewer_records_when_no_free_run_is_long_enough() {
    let img = Fixture::default().build();
    let fs = mount(Arc::new(MemSource::new(img))).unwrap();
    let (rec0, mut clusters, mut records) = growth_state(&fs);
    // Free space in runs of 200 clusters at most.
    let free = clusters.free_clusters().unwrap();
    clusters.alloc(free).unwrap();
    let total = clusters.total();
    for start in (total / 4..total - 200).step_by(400) {
        clusters
            .free(&[Run {
                vcn: 0,
                len: 200,
                lcn: Some(start),
            }])
            .unwrap();
    }
    clusters.commit_frees().unwrap();
    let upcase = up();
    let g = mft::grow(
        rec0,
        GrowParams {
            add: 1024,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    )
    .unwrap();
    // 128 records of 1 KiB clusters fit a run of 200; 256 do not.
    assert_eq!(g.new_records, 28..156);
}

#[test]
fn a_run_list_that_outgrows_record_0_splits_and_keeps_the_first_extent_in_it() {
    // 300 records in 300 one-cluster runs: `$DATA` itself must split.
    let mut rec0 = base_rec(0);
    rec0.add(Attr::resident(attr::BITMAP, "", vec![0xFFu8; 40]))
        .unwrap();
    rec0.add(Attr::non_resident(
        DATA,
        "",
        NonRes::new(scattered(300, 1000), 300 * 1024, 300 * 1024, 300 * 1024),
    ))
    .unwrap();
    let mut clusters = ClusterMap::new(Bits::empty(2048, 8192).unwrap(), 8192);
    let mut bytes = vec![0xFFu8; 40];
    bytes[2] = 0;
    let mut records = map_of(bytes, 300);
    let upcase = up();
    let g = mft::grow(
        rec0,
        GrowParams {
            add: 64,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    )
    .unwrap();
    let base = &g.placed.records[0];
    assert!(base.fits(SIZE).unwrap());
    assert!(
        g.placed.records.len() > 1,
        "the run list needed an extension record"
    );
    for r in &g.placed.records[1..] {
        assert!((16..24).contains(&r.number), "{}", r.number);
        assert!(r.fits(SIZE).unwrap());
    }
    let first = base
        .attrs
        .iter()
        .find_map(|a| match &a.value {
            Value::NonResident(n) if a.ty == DATA && n.start_vcn == 0 => Some(n.clone()),
            _ => None,
        })
        .expect("the VCN 0 extent is in record 0");
    assert_eq!(first.real, 364 * 1024);
    // Unique ids in every record, and all 364 clusters accounted for.
    for r in &g.placed.records {
        let mut ids: Vec<u16> = r.attrs.iter().map(|a| a.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), r.attrs.len(), "record {}", r.number);
    }
    let total: u64 = g
        .placed
        .records
        .iter()
        .flat_map(|r| r.attrs.iter())
        .filter(|a| a.ty == DATA)
        .map(|a| match &a.value {
            Value::NonResident(n) => n.runs.iter().map(|r| r.len).sum::<u64>(),
            _ => 0,
        })
        .sum();
    assert_eq!(total, 364);
}

#[test]
fn extension_records_in_the_slots_are_read_back_through_the_bootstrap_extent() {
    let img = Fixture::default().build();
    let fs = mount(Arc::new(MemSource::new(img.clone()))).unwrap();
    let (mut rec0, mut clusters, mut records) = growth_state(&fs);
    // Two big streams make record 0 overflow into slots 16 and up.
    rec0.add(stream("x", 400, 0x11)).unwrap();
    rec0.add(stream("y", 400, 0x22)).unwrap();
    let upcase = up();
    let g = mft::grow(
        rec0,
        GrowParams {
            add: 64,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    )
    .unwrap();
    assert!(g.placed.records.len() > 1);
    let mut img2 = img.clone();
    for r in &g.placed.records {
        assert!(r.number < 28 || r.number == 0);
        let at = MFT_AT + r.number as usize * SIZE;
        img2[at..at + SIZE].copy_from_slice(&r.encode(SIZE).unwrap());
    }
    let runs = g.bitmap_runs.clone().expect("the bitmap moved");
    let bm_at = runs[0].lcn.unwrap() as usize * CLUSTER;
    let bytes = &g.bitmap_write[0].1;
    img2[bm_at..bm_at + bytes.len()].copy_from_slice(bytes);
    let fs2 = mount(Arc::new(MemSource::new(img2))).unwrap();
    assert_eq!(fs2.mft.len(), 92 * 1024);
    let got = fs2.ctx().attributes(0).unwrap();
    for (name, fill) in [("x", 0x11u8), ("y", 0x22u8)] {
        let want: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let a = got
            .iter()
            .find(|a| a.ty == DATA && a.name == want)
            .unwrap_or_else(|| panic!("stream {name} is reachable through the list"));
        assert!(matches!(&a.body, RawBody::Resident(v) if *v == vec![fill; 400]));
    }
}

#[test]
fn a_bitmap_with_more_bytes_than_records_keeps_its_extra_bytes_and_frees_the_new_records() {
    // Windows' 4 KiB volume: 4104 bytes of bitmap for 256 records. Here 28
    // records, the rest of the bytes full of junk that must not leak in.
    let img = Fixture::default().build();
    let fs = mount(Arc::new(MemSource::new(img))).unwrap();
    let (rec0, mut clusters, _) = growth_state(&fs);
    let mut bytes = vec![0xFFu8; 4104];
    bytes[..4].copy_from_slice(&[0xFF, 0x0F, 0x00, 0x01]);
    let mut records = map_of(bytes, 28);
    let upcase = up();
    let g = mft::grow(
        rec0,
        GrowParams {
            add: 64,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    )
    .unwrap();
    assert_eq!(records.records(), 92);
    for n in 28..92 {
        assert!(!records.is_used(n).unwrap(), "record {n}");
    }
    let out = &g.bitmap_write[0].1;
    assert_eq!(out.len(), 4104);
    assert_eq!(&out[..4], &[0xFF, 0x0F, 0x00, 0x01]);
    assert_eq!(&out[4..11], &[0u8; 7]);
    assert_eq!(
        out[11], 0xF0,
        "the bits past the new count are as they were"
    );
    assert_eq!(out[12], 0xFF);
    // And a growth again from 92 to 156 on the same map.
    assert!(records.has_free().unwrap());
}
#[test]
fn a_growth_that_fails_leaves_nothing_allocated() {
    let img = Fixture::default().build();
    let fs = mount(Arc::new(MemSource::new(img))).unwrap();
    let (rec0, mut clusters, mut records) = growth_state(&fs);
    // Fill the volume so the new clusters cannot be found.
    let total = clusters.total();
    let free = clusters.free_clusters().unwrap();
    let _hog = clusters.alloc(free).unwrap_or_default();
    let used_before: Vec<bool> = (0..total).map(|i| clusters.is_used(i).unwrap()).collect();
    let upcase = up();
    let r = mft::grow(
        rec0,
        GrowParams {
            add: 64,
            record_size: SIZE,
            cluster_size: CLUSTER as u64,
            upcase: &upcase,
            reuse: Vec::new(),
        },
        &mut clusters,
        &mut records,
        &mut |_n| Ok((false, 0)),
    );
    assert!(matches!(r, Err(Error::NoSpace { .. })));
    assert_eq!(records.records(), 28, "the record count did not change");
    assert_eq!(
        used_before,
        (0..total)
            .map(|i| clusters.is_used(i).unwrap())
            .collect::<Vec<_>>()
    );
}
