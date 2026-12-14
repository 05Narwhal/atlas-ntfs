// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Storing a descriptor in `$Secure`: the plan of what to write.
//!
//! Nothing here writes. [`plan_store`] says which bytes go where (an entry of
//! `$SDS` and its mirror, one entry of `$SII`, one of `$SDH`), or that the
//! descriptor is already stored. The writer of the volume (S2 resumed after N3, over the
//! index writer of lane N) carries the plan out in the commit order of the
//! design's §4.3 step 3.
//!
//! The layout rules, from Microsoft's documentation of `$Secure` and checked
//! on a Windows-made volume (see the tests):
//!
//! - `$SDS` is a sequence of 256 KiB blocks, each stored twice: the first
//!   copy of block `k` is at `k * 512 KiB`, its mirror 256 KiB later.
//! - An entry is `hash`, `id`, `offset`, `length` (20 bytes), then the
//!   descriptor; entries start on 16-byte boundaries and never cross the end
//!   of a block. The `offset` field is the entry's own offset in the first
//!   copy, `length` counts the header.
//! - The hash is [`hash`](super::hash); the id is the largest id plus one,
//!   starting at 0x100.

use std::cmp::Ordering;

use super::{
    Descriptor, HEADER, MAX_DESCRIPTOR, SDS_HEADER, SDS_MIRROR, SECURE, SECURE_RECORD, Secure,
    SiiEntry, hash,
};
use crate::index;
use crate::le::{invalid, limit, u32_at, u64_at};
use atlas_fs_core::error::{Location, Result};

/// The first id Windows hands out (lower ones are reserved).
pub const FIRST_ID: u32 = 0x100;
/// Distance between the first copy of one block and the next one.
const BLOCK_PAIR: u64 = SDS_MIRROR * 2;
/// Entries start on this boundary.
const ALIGN: u64 = 16;
/// Entries read when `$SDS` is scanned: the scan ends there.
const MAX_ENTRIES: usize = 1 << 22;
/// Bytes after the `$SDH` entry's four numbers: the unicode "II" marker.
const SDH_MARKER: [u8; 4] = [0x49, 0x00, 0x49, 0x00];

/// Where the next descriptor goes and which id it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreState {
    /// The id the next new descriptor gets.
    pub next_id: u32,
    /// The end of the last entry in the first copy of `$SDS` (not yet
    /// aligned).
    pub end: u64,
}

impl StoreState {
    /// The state of a `$Secure` that holds no descriptor.
    pub const EMPTY: Self = Self {
        next_id: FIRST_ID,
        end: 0,
    };
}

/// What a scan of `$SDS` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdsScan {
    /// Entries found.
    pub entries: usize,
    /// The largest id.
    pub max_id: u32,
    /// The end of the last entry.
    pub end: u64,
}

/// What to write for one new descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEntry {
    /// The id.
    pub id: u32,
    /// The descriptor's hash.
    pub hash: u32,
    /// Where the entry goes in the first copy of `$SDS`; the mirror is
    /// [`SDS_MIRROR`] later.
    pub offset: u64,
    /// The entry: the 20-byte header and the descriptor, without padding.
    pub entry: Vec<u8>,
    /// The `$SII` key (the id).
    pub sii_key: [u8; 4],
    /// The `$SII` data: hash, id, offset, length.
    pub sii_data: [u8; 20],
    /// The `$SDH` key: hash, id.
    pub sdh_key: [u8; 8],
    /// The `$SDH` data: hash, id, offset, length, and the "II" marker.
    pub sdh_data: [u8; 24],
    /// The length `$SDS` must have for the mirror copy to fit (the end of
    /// the mirror of this entry, rounded up to 16).
    pub min_sds_len: u64,
    /// The state to plan the next descriptor from.
    pub next: StoreState,
}

/// What to do to store a descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorePlan {
    /// The same descriptor is stored already, under this id.
    Existing(u32),
    /// A new entry.
    New(NewEntry),
}

fn align_up(v: u64) -> u64 {
    v.div_ceil(ALIGN).saturating_mul(ALIGN)
}

/// Where an entry of `len` bytes goes when the last one ended at `end`: at
/// `end` rounded up to 16 when it fits in the block, else at the start of
/// the next block.
pub fn place_entry(end: u64, len: u64) -> Option<u64> {
    let start = align_up(end);
    let block = start / BLOCK_PAIR;
    let block_end = block.checked_mul(BLOCK_PAIR)?.checked_add(SDS_MIRROR)?;
    if start < block_end && start.checked_add(len)? <= block_end {
        return Some(start);
    }
    let next = block.checked_add(1)?.checked_mul(BLOCK_PAIR)?;
    (len <= SDS_MIRROR).then_some(next)
}

/// The plan for storing `descriptor`. `existing` is the id of a stored
/// descriptor with the same bytes ([`Secure::find`]), if there is one. The
/// descriptor must parse (a hostile or damaged one is never stored).
pub fn plan_store(
    descriptor: &[u8],
    existing: Option<u32>,
    state: StoreState,
) -> Result<StorePlan> {
    let loc = Location::Object(SECURE_RECORD);
    Descriptor::parse(descriptor)?;
    if let Some(id) = existing {
        return Ok(StorePlan::Existing(id));
    }
    let id = state.next_id.max(FIRST_ID);
    if id == u32::MAX {
        return Err(limit(SECURE, loc, "security ids", u64::from(u32::MAX)));
    }
    let length = SDS_HEADER
        .checked_add(descriptor.len())
        .filter(|&l| l <= MAX_DESCRIPTOR)
        .ok_or_else(|| limit(SECURE, loc, "descriptor bytes", MAX_DESCRIPTOR as u64))?;
    let len32 = u32::try_from(length).map_err(|_| invalid(SECURE, loc, "length", length as u64))?;
    let offset = place_entry(state.end, u64::from(len32))
        .ok_or_else(|| limit(SECURE, loc, "$SDS bytes", u64::MAX))?;
    let h = hash(descriptor);
    let mut entry = Vec::with_capacity(length);
    entry.extend_from_slice(&h.to_le_bytes());
    entry.extend_from_slice(&id.to_le_bytes());
    entry.extend_from_slice(&offset.to_le_bytes());
    entry.extend_from_slice(&len32.to_le_bytes());
    entry.extend_from_slice(descriptor);
    // The first 20 bytes of the entry are the header: `$SII` and `$SDH` both store it as their data.
    let mut sii_data = [0u8; 20];
    let mut sdh_data = [0u8; 24];
    let mut sdh_key = [0u8; 8];
    for (dst, src) in sii_data.iter_mut().zip(&entry) {
        *dst = *src;
    }
    for (dst, src) in sdh_data.iter_mut().zip(sii_data.iter().chain(&SDH_MARKER)) {
        *dst = *src;
    }
    for (dst, src) in sdh_key
        .iter_mut()
        .zip(h.to_le_bytes().iter().chain(&id.to_le_bytes()))
    {
        *dst = *src;
    }
    let end = offset.saturating_add(u64::from(len32));
    Ok(StorePlan::New(NewEntry {
        id,
        hash: h,
        offset,
        entry,
        sii_key: id.to_le_bytes(),
        sii_data,
        sdh_key,
        sdh_data,
        min_sds_len: align_up(end.saturating_add(SDS_MIRROR)),
        next: StoreState {
            next_id: id.saturating_add(1),
            end,
        },
    }))
}

impl Secure {
    /// Walks the headers of the first copy of `$SDS` for the largest id and
    /// the end of the last entry. An entry whose `offset` field is not its
    /// own position, whose length is out of range or that crosses its block
    /// ends the data of its block; an invalid first entry of a block ends
    /// the scan. Bounded by [`MAX_ENTRIES`] and by the length of `$SDS`.
    pub fn scan_sds(&self) -> Result<SdsScan> {
        let loc = Location::Object(SECURE_RECORD);
        let total = self.sds.len();
        let mut scan = SdsScan {
            entries: 0,
            max_id: 0,
            end: 0,
        };
        let mut pos = 0u64;
        let mut header = [0u8; SDS_HEADER];
        while scan.entries < MAX_ENTRIES {
            let block_end = (pos / BLOCK_PAIR)
                .saturating_mul(BLOCK_PAIR)
                .saturating_add(SDS_MIRROR);
            let limit_end = block_end.min(total);
            let mut valid = false;
            if pos
                .checked_add(SDS_HEADER as u64)
                .is_some_and(|e| e <= limit_end)
            {
                self.sds.read_at(pos, &mut header)?;
                let id = u32_at(&header, 4)?;
                let len = u64::from(u32_at(&header, 16)?);
                if u64_at(&header, 8)? == pos
                    && id != 0
                    && len >= (SDS_HEADER + HEADER) as u64
                    && len <= (MAX_DESCRIPTOR + SDS_HEADER) as u64
                    && pos.saturating_add(len) <= limit_end
                {
                    scan.max_id = scan.max_id.max(id);
                    scan.end = pos.saturating_add(len);
                    scan.entries = scan.entries.saturating_add(1);
                    pos = align_up(scan.end);
                    valid = true;
                }
            }
            if valid {
                continue;
            }
            // The data of this block ended: the next block starts at the next pair.
            let next = (pos / BLOCK_PAIR)
                .saturating_add(1)
                .saturating_mul(BLOCK_PAIR);
            if pos.is_multiple_of(BLOCK_PAIR) || next >= total {
                break;
            }
            pos = next;
        }
        if scan.entries >= MAX_ENTRIES {
            return Err(limit(
                SECURE,
                loc,
                "descriptors scanned",
                MAX_ENTRIES as u64,
            ));
        }
        Ok(scan)
    }

    /// The state to plan the next descriptor from.
    pub fn store_state(&self) -> Result<StoreState> {
        let scan = self.scan_sds()?;
        Ok(StoreState {
            next_id: scan.max_id.saturating_add(1).max(FIRST_ID),
            end: scan.end,
        })
    }

    /// The `$SDH` entry of `(hash, id)`.
    pub fn locate_sdh(&self, hash: u32, id: u32) -> Result<Option<SiiEntry>> {
        let loc = Location::Object(SECURE_RECORD);
        let Some(sdh) = &self.sdh else {
            return Ok(None);
        };
        let mut cmp = |key: &[u8]| -> Result<Ordering> {
            if key.len() != 8 {
                return Err(invalid(SECURE, loc, "$SDH key length", key.len() as u64));
            }
            Ok((hash, id).cmp(&(u32_at(key, 0)?, u32_at(key, 4)?)))
        };
        sdh_entry(sdh, &mut cmp, loc)
    }

    /// The id of a stored descriptor with exactly these bytes: the `$SDH`
    /// entry for their hash, read back and compared. `Ok(None)` when none
    /// is stored (a second descriptor with the same hash is not looked for;
    /// storing a duplicate under a new id is harmless).
    pub fn find(&self, descriptor: &[u8]) -> Result<Option<u32>> {
        let loc = Location::Object(SECURE_RECORD);
        let Some(sdh) = &self.sdh else {
            return Ok(None);
        };
        let h = hash(descriptor);
        let mut cmp = |key: &[u8]| -> Result<Ordering> {
            if key.len() != 8 {
                return Err(invalid(SECURE, loc, "$SDH key length", key.len() as u64));
            }
            Ok(h.cmp(&u32_at(key, 0)?))
        };
        let Some(entry) = sdh_entry(sdh, &mut cmp, loc)? else {
            return Ok(None);
        };
        Ok(match self.descriptor(entry.id) {
            Ok(Some(stored)) if stored == descriptor => Some(entry.id),
            _ => None,
        })
    }
}

fn sdh_entry(
    tree: &index::Tree,
    cmp: &mut dyn FnMut(&[u8]) -> Result<Ordering>,
    loc: Location,
) -> Result<Option<SiiEntry>> {
    let Some(data) = index::lookup_view(tree, cmp)? else {
        return Ok(None);
    };
    if data.len() < 20 {
        return Err(invalid(SECURE, loc, "$SDH data length", data.len() as u64));
    }
    Ok(Some(SiiEntry {
        hash: u32_at(&data, 0)?,
        id: u32_at(&data, 4)?,
        offset: u64_at(&data, 8)?,
        length: u32_at(&data, 16)?,
    }))
}
