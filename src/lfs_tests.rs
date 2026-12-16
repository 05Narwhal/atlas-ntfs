// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A version 2.0 `$LogFile` built by hand, and what reading and replaying it over the small
//! fixture volume does (Y5 N1). The logs Windows made are measured by `replay_measure`.

use std::sync::Arc;

use crate::LogStatus;
use crate::boot::Geometry;
use crate::le::{u16_at, u64_at};
use crate::lfs;
use crate::record::apply_fixups;
use crate::replay::{Overlay, op, replay};
use crate::runs::Resident;
use crate::write::fixture::{CLUSTER, Fixture, MFT_AT};
use atlas_fs_core::error::{Error, Location};
use atlas_fs_core::io::block::{BlockSource, MemSource};

const PAGE: usize = 4096;
const PAGES: usize = 64;
/// The first ring page of a version 2.0 log.
const RING: usize = 34;
const SEQ_BITS: u32 = 40;
/// The `$Bitmap` cluster of the fixture, and a cluster that is free in it.
const BITMAP_LCN: u64 = 36;
const FREE_CLUSTER: u32 = 300;
/// The MFT record of the root folder.
const ROOT: u64 = 5;

/// One logged operation.
#[derive(Clone, Default)]
pub(crate) struct Change {
    pub transaction: u32,
    pub redo_op: u16,
    pub undo_op: u16,
    pub redo: Vec<u8>,
    pub undo: Vec<u8>,
    pub lcns: Vec<u64>,
    pub record_offset: u16,
    pub attribute_offset: u16,
    /// Write the data lengths but no bytes, as Windows does for data that is all zero.
    pub omit_data: bool,
}

impl Change {
    fn client_data(&self) -> Vec<u8> {
        let at = 0x20 + 8 * self.lcns.len().max(1);
        let mut d = vec![0u8; at];
        let set = |d: &mut Vec<u8>, o: usize, v: u16| d[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let undo_at = at + self.redo.len().next_multiple_of(8);
        set(&mut d, 0, self.redo_op);
        set(&mut d, 2, self.undo_op);
        set(&mut d, 4, u16::try_from(at).unwrap());
        set(&mut d, 6, u16::try_from(self.redo.len()).unwrap());
        set(
            &mut d,
            8,
            u16::try_from(if self.omit_data { at } else { undo_at }).unwrap(),
        );
        set(&mut d, 0xA, u16::try_from(self.undo.len()).unwrap());
        set(&mut d, 0xE, u16::try_from(self.lcns.len()).unwrap());
        set(&mut d, 0x10, self.record_offset);
        set(&mut d, 0x12, self.attribute_offset);
        for (i, lcn) in self.lcns.iter().enumerate() {
            d[0x20 + 8 * i..0x28 + 8 * i].copy_from_slice(&lcn.to_le_bytes());
        }
        if !self.omit_data {
            d.extend_from_slice(&self.redo);
            d.resize(undo_at, 0);
            d.extend_from_slice(&self.undo);
        }
        d
    }
}

/// Puts the update sequence protection on a page whose array starts at `usa`.
fn protect(page: &mut [u8], usa: usize) {
    let count = page.len() / 512 + 1;
    page[4..6].copy_from_slice(&u16::try_from(usa).unwrap().to_le_bytes());
    page[6..8].copy_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    page[usa..usa + 2].copy_from_slice(&7u16.to_le_bytes());
    for i in 1..count {
        let at = i * 512 - 2;
        let saved = [page[at], page[at + 1]];
        page[usa + 2 * i..usa + 2 * i + 2].copy_from_slice(&saved);
        page[at..at + 2].copy_from_slice(&7u16.to_le_bytes());
    }
}

fn lsn_of(byte: usize) -> u64 {
    (1u64 << (64 - SEQ_BITS)) | (byte as u64 / 8)
}

/// The log holding `changes` in order, after one client restart record.
pub(crate) fn log_of(changes: &[Change]) -> Vec<u8> {
    let mut file = vec![0xFFu8; PAGES * PAGE];
    let mut pages = vec![vec![0u8; PAGE]; PAGES];
    let mut ends = vec![0u64; PAGES];
    let (mut page, mut at) = (RING, 0x40);
    let mut first = 0;
    let mut last = 0;
    let mut previous = std::collections::BTreeMap::new();
    let restart = std::iter::once((None, vec![0u8; 112]));
    let records = restart.chain(changes.iter().map(|c| (Some(c), c.client_data())));
    for (change, data) in records {
        let lsn = lsn_of(page * PAGE + at);
        let txn = change.map_or(0, |c| c.transaction);
        let prev = previous.insert(txn, lsn).filter(|_| txn != 0).unwrap_or(0);
        let mut header = vec![0u8; 0x30];
        header[..8].copy_from_slice(&lsn.to_le_bytes());
        header[8..16].copy_from_slice(&prev.to_le_bytes());
        header[0x10..0x18].copy_from_slice(&prev.to_le_bytes());
        header[0x18..0x1C].copy_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        let kind: u32 = if change.is_some() { 1 } else { 2 };
        header[0x20..0x24].copy_from_slice(&kind.to_le_bytes());
        header[0x24..0x28].copy_from_slice(&txn.to_le_bytes());
        pages[page][at..at + 0x30].copy_from_slice(&header);
        at += 0x30;
        let mut left = &data[..];
        loop {
            let take = left.len().min(PAGE - at);
            pages[page][at..at + take].copy_from_slice(&left[..take]);
            at += take;
            left = &left[take..];
            if left.is_empty() {
                break;
            }
            page += 1;
            at = 0x40;
        }
        ends[page] = lsn;
        first = if first == 0 { lsn } else { first };
        last = lsn;
        at = at.next_multiple_of(8);
        if PAGE - at < 0x30 {
            page += 1;
            at = 0x40;
        }
    }
    for (i, mut p) in pages.into_iter().enumerate().skip(RING) {
        if ends[i] == 0 && p.iter().all(|&b| b == 0) {
            continue;
        }
        p[..4].copy_from_slice(b"RCRD");
        p[8..16].copy_from_slice(&ends[i].to_le_bytes());
        p[0x20..0x28].copy_from_slice(&ends[i].to_le_bytes());
        protect(&mut p, 0x28);
        file[i * PAGE..(i + 1) * PAGE].copy_from_slice(&p);
    }
    for n in 0..2 {
        let mut p = vec![0u8; PAGE];
        p[..4].copy_from_slice(b"RSTR");
        p[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
        p[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
        p[0x18..0x1A].copy_from_slice(&0x30u16.to_le_bytes());
        p[0x1C..0x1E].copy_from_slice(&2u16.to_le_bytes()); // version 2.0
        let a = 0x30;
        p[a..a + 8].copy_from_slice(&last.to_le_bytes());
        p[a + 8..a + 10].copy_from_slice(&1u16.to_le_bytes()); // one client
        p[a + 0xC..a + 0xE].copy_from_slice(&0u16.to_le_bytes()); // client 0 in use
        p[a + 0x10..a + 0x14].copy_from_slice(&SEQ_BITS.to_le_bytes());
        p[a + 0x16..a + 0x18].copy_from_slice(&0x40u16.to_le_bytes());
        p[a + 0x18..a + 0x20].copy_from_slice(&((PAGES * PAGE) as u64).to_le_bytes());
        let client = a + 0x40;
        p[client..client + 8].copy_from_slice(&first.to_le_bytes());
        p[client + 8..client + 16].copy_from_slice(&first.to_le_bytes());
        protect(&mut p, 0x1E);
        file[n * PAGE..(n + 1) * PAGE].copy_from_slice(&p);
    }
    file
}

/// Sets the bit of [`FREE_CLUSTER`] in `$Bitmap`.
fn set_bit(transaction: u32) -> Change {
    let mut bits = FREE_CLUSTER.to_le_bytes().to_vec();
    bits.extend_from_slice(&1u32.to_le_bytes());
    Change {
        transaction,
        redo_op: op::SET_BITS,
        undo_op: op::CLEAR_BITS,
        redo: bits.clone(),
        undo: bits,
        lcns: vec![BITMAP_LCN],
        ..Change::default()
    }
}

fn forget(transaction: u32) -> Change {
    Change {
        transaction,
        redo_op: op::FORGET,
        undo_op: op::COMPENSATION,
        ..Change::default()
    }
}

/// Writes `value` over the creation time in the root folder's `$STANDARD_INFORMATION`.
fn set_time(volume: &[u8], transaction: u32, value: u64) -> Change {
    let record = MFT_AT + ROOT as usize * CLUSTER;
    let first = u16_at(volume, record + 0x14).unwrap();
    Change {
        transaction,
        redo_op: op::RESIDENT_VALUE,
        undo_op: op::RESIDENT_VALUE,
        redo: value.to_le_bytes().to_vec(),
        undo: vec![0; 8],
        lcns: vec![MFT_AT as u64 / CLUSTER as u64 + ROOT],
        record_offset: first,
        attribute_offset: 0x18,
        ..Change::default()
    }
}

fn geometry(volume: &[u8]) -> Geometry {
    let fs = crate::mount(Arc::new(MemSource::new(volume.to_vec()))).unwrap();
    fs.geometry().clone()
}

fn replayed(volume: &[u8], log: Vec<u8>) -> Result<(Overlay, usize, usize), &'static str> {
    let log = lfs::read(&Resident(log)).unwrap()?;
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(volume.to_vec()));
    let done = replay(source, &geometry(volume), &log).unwrap()?;
    Ok((done.overlay, done.redone, done.undone))
}

/// The bit of [`FREE_CLUSTER`] and the root folder's creation time, as `source` reads them.
fn state(source: &dyn BlockSource) -> (bool, u64) {
    let mut byte = [0u8; 1];
    source
        .read_at(
            BITMAP_LCN * CLUSTER as u64 + u64::from(FREE_CLUSTER) / 8,
            &mut byte,
        )
        .unwrap();
    let mut record = vec![0u8; CLUSTER];
    source
        .read_at((MFT_AT + ROOT as usize * CLUSTER) as u64, &mut record)
        .unwrap();
    apply_fixups(&mut record, 0x28, "record", Location::Unspecified).unwrap();
    let first = usize::from(u16_at(&record, 0x14).unwrap());
    (
        byte[0] & 1 << (FREE_CLUSTER % 8) != 0,
        u64_at(&record, first + 0x18).unwrap(),
    )
}

#[test]
fn finished_changes_are_redone_and_unfinished_ones_taken_back() {
    let volume = Fixture::default().build();
    let before = state(&Resident(volume.clone()));
    assert!(!before.0);
    let log = log_of(&[set_time(&volume, 0x18, 1234), set_bit(0x18), forget(0x18)]);
    let (overlay, redone, undone) = replayed(&volume, log).unwrap();
    assert_eq!((redone, undone), (2, 0));
    assert_eq!(state(&overlay), (true, 1234));

    // The same without the end of the transaction: redone, then undone.
    let log = log_of(&[set_time(&volume, 0x18, 1234), set_bit(0x18)]);
    let (overlay, redone, undone) = replayed(&volume, log).unwrap();
    assert_eq!((redone, undone), (2, 2));
    assert_eq!(state(&overlay), (false, 0));
}

#[test]
fn a_change_to_clusters_freed_later_is_not_redone() {
    let volume = Fixture::default().build();
    let mut freed = BITMAP_LCN.to_le_bytes().to_vec();
    freed.extend_from_slice(&1u64.to_le_bytes());
    let log = log_of(&[
        set_bit(0x18),
        Change {
            redo_op: op::DELETE_DIRTY_CLUSTERS,
            redo: freed,
            ..Change::default()
        },
        forget(0x18),
    ]);
    let (overlay, redone, _) = replayed(&volume, log).unwrap();
    assert_eq!(redone, 0);
    assert_eq!(overlay.changed_sectors(), 0);
}

#[test]
fn data_left_out_of_a_record_is_zero() {
    let volume = Fixture::default().build();
    let log = log_of(&[
        set_time(&volume, 0x18, 99),
        forget(0x18),
        Change {
            omit_data: true,
            undo: Vec::new(),
            ..set_time(&volume, 0x40, 0)
        },
        forget(0x40),
    ]);
    let (overlay, redone, _) = replayed(&volume, log).unwrap();
    assert_eq!(redone, 2);
    assert_eq!(state(&overlay).1, 0);
}

#[test]
fn an_unknown_operation_gives_the_whole_replay_up() {
    let volume = Fixture::default().build();
    let log = log_of(&[
        set_bit(0x18),
        Change {
            redo_op: 0x7F,
            lcns: vec![BITMAP_LCN],
            ..Change::default()
        },
    ]);
    assert!(replayed(&volume, log).is_err());
}

/// Regression (Y5 N1, found on a Windows image): a tail copy of a page that only holds the end
/// of a record from the page before names that record as its last, and was taken for that
/// earlier page.
#[test]
fn a_tail_copy_of_a_continuation_page_is_put_in_the_right_place() {
    let big = Change {
        redo_op: op::NOOP,
        redo: vec![5; 3000],
        ..Change::default()
    };
    let whole = log_of(&[big.clone(), big]);
    let want = lfs::read(&Resident(whole.clone()))
        .unwrap()
        .unwrap()
        .records
        .len();
    assert_eq!(want, 3);
    // The second big record runs from the first ring page into the next. Both pages are in the
    // tail area only; their ring places hold nothing.
    let mut moved = whole;
    for (ring, tail) in [(RING, 2), (RING + 1, 3)] {
        moved.copy_within(ring * PAGE..(ring + 1) * PAGE, tail * PAGE);
        moved[ring * PAGE..(ring + 1) * PAGE].fill(0xFF);
    }
    let log = lfs::read(&Resident(moved)).unwrap().unwrap();
    assert_eq!(log.records.len(), want);
}

#[test]
fn a_log_cut_short_is_not_replayed_in_part() {
    let big = Change {
        redo_op: op::NOOP,
        redo: vec![5; 3000],
        ..Change::default()
    };
    let mut log = log_of(&[big.clone(), big.clone(), big.clone(), big]);
    // A page in the middle is gone, later ones are there.
    log[(RING + 1) * PAGE..(RING + 2) * PAGE].fill(0);
    assert!(lfs::read(&Resident(log)).unwrap().is_err());
}

#[test]
fn a_damaged_log_never_panics() {
    let volume = Fixture::default().build();
    let good = log_of(&[set_time(&volume, 0x18, 1234), set_bit(0x18)]);
    // Every byte of the restart page's start and of the records, flipped; the page checks
    // are kept true so the damage reaches the parsers.
    let restart = 0..0x90;
    let records = RING * PAGE + 0x40..RING * PAGE + 0x140;
    for i in restart.chain(records) {
        let mut log = good.clone();
        log[i] ^= 0xFF;
        let _ = replayed(&volume, log);
    }
}

#[test]
fn the_writer_s_check_refuses_a_volume_read_through_a_replay() {
    let mut fs = Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
    .mount();
    fs.check_writable().unwrap();
    fs.log = LogStatus::Replayed {
        redone: 1,
        undone: 0,
    };
    assert!(matches!(fs.check_writable(), Err(Error::ReadOnly { .. })));
}

#[test]
fn a_reset_log_is_clean_and_a_partly_reset_one_is_not() {
    let status = |log: Vec<u8>| {
        Fixture {
            log,
            ..Fixture::default()
        }
        .mount()
        .log_status()
    };
    let mut log = vec![0xFF; 16 * CLUSTER];
    assert_eq!(status(log.clone()), LogStatus::Clean);
    log[7 * CLUSTER] = 0;
    assert!(matches!(status(log), LogStatus::NotReplayed(_)));
}

/// Inputs for the `ntfs_log` fuzz target: a log that redoes, one that also undoes and frees,
/// each before the fixture volume.
pub(crate) fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let volume = Fixture::default().build();
    let mut freed = BITMAP_LCN.to_le_bytes().to_vec();
    freed.extend_from_slice(&1u64.to_le_bytes());
    let freeing = Change {
        redo_op: op::DELETE_DIRTY_CLUSTERS,
        redo: freed,
        ..Change::default()
    };
    [
        (
            "ntfs-log-redo",
            vec![set_time(&volume, 0x18, 1234), set_bit(0x18), forget(0x18)],
        ),
        (
            "ntfs-log-undo",
            vec![set_time(&volume, 0x18, 1234), set_bit(0x40), freeing],
        ),
    ]
    .into_iter()
    .map(|(name, changes)| {
        let log = log_of(&changes);
        let mut seed = u32::try_from(log.len()).unwrap().to_le_bytes().to_vec();
        seed.extend_from_slice(&log);
        seed.extend_from_slice(&volume);
        (name, seed)
    })
    .collect()
}
