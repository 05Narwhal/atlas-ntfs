// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The MFT record encoder: a record as a list of attributes, written back
//! with fresh update sequence fixups, and the placement of a file's
//! attributes into a base record and extension records through an
//! `$ATTRIBUTE_LIST` when they do not fit in one.
//!
//! Layout written (the NTFS 3.1 form, as Windows writes it):
//!
//! | offset | field |
//! |---|---|
//! | 0x00 | `FILE`, update sequence array offset (0x30) and count (strides + 1) |
//! | 0x08 | `$LogFile` sequence number (0: no log record of ours) |
//! | 0x10 | sequence number, hard link count, offset of the first attribute |
//! | 0x16 | flags, bytes in use, bytes allocated |
//! | 0x20 | base record reference, next attribute id, the record's own number at 0x2C |
//! | 0x30 | the update sequence array |
//!
//! Attributes are sorted by type, then name (by `$UpCase`), every attribute
//! is 8-byte aligned, ids are unique in the record, and the list ends with
//! `0xFFFFFFFF` followed by four bytes of padding.

use std::cmp::Ordering;

use crate::attr::{self, FLAG_COMPRESSED};
use crate::le::{self, invalid, other, to_usize, u8_at, u16_at, u32_at, u64_at};
use crate::record::{self, IN_USE, REF_MASK, STRIDE};
use crate::runs::{Run, RunList};
use crate::upcase::Upcase;
use atlas_fs_core::error::{Error, Location, Result};

const STRUCTURE: &str = "NTFS record";
const LIST: &str = "NTFS attribute list";

/// Bytes of a resident attribute's header before its name.
const RES_HEADER: usize = 0x18;
/// Bytes of a non-resident attribute's header, without and with the
/// compressed size field.
const NONRES_HEADER: usize = 0x40;
const NONRES_HEADER_COMPRESSED: usize = 0x48;
/// Bytes of one attribute list entry before its name.
const LIST_ENTRY: usize = 0x1A;
/// A resident value keeps this many bytes of slack in its record (design §5.3).
pub const RESIDENT_SLACK: usize = 64;
/// An attribute list up to this many bytes stays resident (design §5.3).
pub const LIST_RESIDENT_MAX: usize = 1024;
/// Largest attribute id; the next id never wraps.
const MAX_ID: u16 = 0xFFFE;
/// [`place`] numbers the attributes anew once the next id passes this.
const RENUMBER_ABOVE: u16 = 0x4000;

/// Rounds up to a multiple of 8.
pub fn align8(n: usize) -> usize {
    n.saturating_add(7) & !7
}

/// The update sequence number after `n`: one more, skipping 0 and 0xFFFF.
pub fn next_usn(n: u16) -> u16 {
    match n.wrapping_add(1) {
        0 | 0xFFFF => 1,
        v => v,
    }
}

/// The sequence number of a reused record after `n`: one more, wrapping past
/// 0xFFFF to 1 (design §5.2).
pub fn next_sequence(n: u16) -> u16 {
    match n.wrapping_add(1) {
        0 => 1,
        v => v,
    }
}

/// A file reference: the record number and its sequence number.
pub fn file_ref(number: u64, seq: u16) -> u64 {
    (number & REF_MASK) | (u64::from(seq) << 48)
}

/// A non-resident attribute extent: sizes, compression and the runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonRes {
    /// First VCN the runs cover.
    pub start_vcn: u64,
    /// Allocated bytes (the first extent only; 0 in the others).
    pub allocated: u64,
    /// Real size in bytes (first extent only).
    pub real: u64,
    /// Initialized size in bytes (first extent only).
    pub init: u64,
    /// The compressed size field, present for compressed and sparse data.
    pub compressed: Option<u64>,
    /// Compression unit size exponent (4 for 16 clusters), 0 for none.
    pub unit_shift: u8,
    /// The runs, from `start_vcn`, with absolute VCNs.
    pub runs: Vec<Run>,
}

impl NonRes {
    /// A first extent covering `runs` from VCN 0, no compression.
    pub fn new(runs: Vec<Run>, allocated: u64, real: u64, init: u64) -> Self {
        Self {
            start_vcn: 0,
            allocated,
            real,
            init,
            compressed: None,
            unit_shift: 0,
            runs,
        }
    }

    /// Clusters the extent covers.
    pub fn clusters(&self) -> u64 {
        self.runs.iter().fold(0u64, |a, r| a.saturating_add(r.len))
    }

    /// The last VCN covered, or all ones (-1) for none, as stored.
    fn last_vcn(&self) -> u64 {
        self.start_vcn.wrapping_add(self.clusters()).wrapping_sub(1)
    }
}

/// An attribute's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// In the record. `indexed` is the resident header's "indexed" byte (1
    /// for `$FILE_NAME`).
    Resident {
        /// The bytes.
        data: Vec<u8>,
        /// The indexed flag byte.
        indexed: u8,
    },
    /// In clusters.
    NonResident(NonRes),
}

/// One attribute of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    /// The type code.
    pub ty: u32,
    /// The name in UTF-16 units; empty when unnamed.
    pub name: Vec<u16>,
    /// The attribute flags (compressed, sparse, encrypted).
    pub flags: u16,
    /// The instance id, unique in the record.
    pub id: u16,
    /// The content.
    pub value: Value,
}

impl Attr {
    /// A resident attribute without an id yet (the record gives one).
    pub fn resident(ty: u32, name: &str, data: Vec<u8>) -> Self {
        Self {
            ty,
            name: name.encode_utf16().collect(),
            flags: 0,
            id: 0,
            value: Value::Resident { data, indexed: 0 },
        }
    }

    /// A non-resident attribute without an id yet.
    pub fn non_resident(ty: u32, name: &str, body: NonRes) -> Self {
        Self {
            ty,
            name: name.encode_utf16().collect(),
            flags: 0,
            id: 0,
            value: Value::NonResident(body),
        }
    }

    fn name_bytes(&self) -> usize {
        self.name.len().saturating_mul(2)
    }

    /// Bytes this attribute takes in a record.
    pub fn encoded_len(&self) -> Result<usize> {
        Ok(match &self.value {
            Value::Resident { data, .. } => align8(
                align8(RES_HEADER.saturating_add(self.name_bytes())).saturating_add(data.len()),
            ),
            Value::NonResident(n) => {
                let header = if n.compressed.is_some() {
                    NONRES_HEADER_COMPRESSED
                } else {
                    NONRES_HEADER
                };
                let runs_off = align8(header.saturating_add(self.name_bytes()));
                align8(runs_off.saturating_add(crate::write::runs::encoded_len(&n.runs)?))
            }
        })
    }

    /// The attribute as written in a record.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.name.len() > 255 {
            return Err(invalid(
                STRUCTURE,
                Location::Unspecified,
                "attribute name length",
                self.name.len() as u64,
            ));
        }
        let total = self.encoded_len()?;
        let mut a = vec![0u8; total];
        put(&mut a, 0, &self.ty.to_le_bytes());
        put(&mut a, 4, &u32::try_from(total).unwrap_or(0).to_le_bytes());
        put(&mut a, 9, &[u8::try_from(self.name.len()).unwrap_or(0)]);
        put(&mut a, 0x0C, &self.flags.to_le_bytes());
        put(&mut a, 0x0E, &self.id.to_le_bytes());
        match &self.value {
            Value::Resident { data, indexed } => {
                let name_off = RES_HEADER;
                let value_off = align8(name_off.saturating_add(self.name_bytes()));
                put(&mut a, 0x0A, &le16(name_off));
                put(
                    &mut a,
                    0x10,
                    &u32::try_from(data.len()).unwrap_or(0).to_le_bytes(),
                );
                put(&mut a, 0x14, &le16(value_off));
                put(&mut a, 0x16, &[*indexed]);
                put_name(&mut a, name_off, &self.name);
                put(&mut a, value_off, data);
            }
            Value::NonResident(n) => {
                let header = if n.compressed.is_some() {
                    NONRES_HEADER_COMPRESSED
                } else {
                    NONRES_HEADER
                };
                let runs_off = align8(header.saturating_add(self.name_bytes()));
                let pairs = crate::write::runs::encode(&n.runs)?;
                put(&mut a, 8, &[1]);
                // Windows writes 0 as the name offset of an unnamed compressed
                // or sparse attribute (measured on `text.txt` of
                // `compressed-folder.vhd`).
                let name_at = if self.name.is_empty() && n.compressed.is_some() {
                    0
                } else {
                    header
                };
                put(&mut a, 0x0A, &le16(name_at));
                put(&mut a, 0x10, &n.start_vcn.to_le_bytes());
                put(&mut a, 0x18, &n.last_vcn().to_le_bytes());
                put(&mut a, 0x20, &le16(runs_off));
                put(&mut a, 0x22, &[n.unit_shift]);
                put(&mut a, 0x28, &n.allocated.to_le_bytes());
                put(&mut a, 0x30, &n.real.to_le_bytes());
                put(&mut a, 0x38, &n.init.to_le_bytes());
                if let Some(c) = n.compressed {
                    put(&mut a, 0x40, &c.to_le_bytes());
                }
                put_name(&mut a, header, &self.name);
                put(&mut a, runs_off, &pairs);
            }
        }
        Ok(a)
    }
}

fn le16(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(0).to_le_bytes()
}

/// Copies `bytes` to `at` (callers size the buffer, so a miss is a bug that
/// writes nothing).
fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

fn put_name(buf: &mut [u8], at: usize, name: &[u16]) {
    for (i, u) in name.iter().enumerate() {
        put(
            buf,
            at.saturating_add(i.saturating_mul(2)),
            &u.to_le_bytes(),
        );
    }
}

/// An MFT record: the header facts and the attributes in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    /// The record's own number (written at 0x2C).
    pub number: u64,
    /// Sequence number.
    pub seq: u16,
    /// Hard link count.
    pub links: u16,
    /// `IN_USE`, `IS_DIR` and the `$Extend` index bits.
    pub flags: u16,
    /// File reference of the base record; 0 for a base record.
    pub base: u64,
    /// `$LogFile` sequence number: kept when a record is rewritten, 0 for a
    /// new one.
    pub lsn: u64,
    /// The id the next added attribute gets.
    pub next_id: u16,
    /// The update sequence number of the last write.
    pub usn: u16,
    /// The attributes in order.
    pub attrs: Vec<Attr>,
}

/// Where the first attribute starts in a record of `size` bytes.
pub fn first_attr_offset(size: usize) -> usize {
    align8(0x30usize.saturating_add(2usize.saturating_mul((size / STRIDE).saturating_add(1))))
}

impl Rec {
    /// An empty base record in use.
    pub fn new(number: u64, seq: u16, flags: u16) -> Self {
        Self {
            number,
            seq,
            links: 0,
            flags: flags | IN_USE,
            base: 0,
            lsn: 0,
            next_id: 0,
            usn: 0,
            attrs: Vec::new(),
        }
    }

    /// Adds `attr` with the next id and returns the id.
    pub fn add(&mut self, mut attr: Attr) -> Result<u16> {
        if self.next_id > MAX_ID {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "attribute ids",
            });
        }
        attr.id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let id = attr.id;
        self.attrs.push(attr);
        Ok(id)
    }

    /// The first attribute of `ty` and `name`.
    pub fn find(&self, ty: u32, name: &[u16]) -> Option<&Attr> {
        self.attrs.iter().find(|a| a.ty == ty && a.name == name)
    }

    /// Sorts the attributes by type, then name by `$UpCase`, then start VCN;
    /// `$FILE_NAME` values with the same name by namespace then bytes.
    pub fn sort(&mut self, up: &Upcase) {
        self.attrs.sort_by(|a, b| compare(a, b, up));
    }

    /// Bytes the record needs: header, attributes and end marker.
    pub fn used_len(&self, size: usize) -> Result<usize> {
        let mut n = first_attr_offset(size);
        for a in &self.attrs {
            n = n.saturating_add(a.encoded_len()?);
        }
        Ok(n.saturating_add(8))
    }

    /// True when the record encodes in `size` bytes.
    pub fn fits(&self, size: usize) -> Result<bool> {
        Ok(self.used_len(size)? <= size)
    }

    /// Bytes a new resident value may have in this record, keeping
    /// [`RESIDENT_SLACK`] bytes free (design §5.3). `name_units` is the new
    /// attribute's name length.
    pub fn resident_room(&self, size: usize, name_units: usize) -> Result<usize> {
        let used = self.used_len(size)?;
        let overhead = align8(RES_HEADER.saturating_add(name_units.saturating_mul(2)));
        Ok(size
            .saturating_sub(used)
            .saturating_sub(RESIDENT_SLACK)
            .saturating_sub(overhead)
            & !7)
    }

    /// The record as `size` bytes with fixups, using update sequence number
    /// `usn` for this write (callers pass [`next_usn`] of the last one).
    pub fn encode_with(&self, size: usize, usn: u16) -> Result<Vec<u8>> {
        if size < STRIDE || !size.is_multiple_of(STRIDE) || size > crate::MAX_RECORD as usize {
            return Err(invalid(
                STRUCTURE,
                Location::Object(self.number),
                "record size",
                size as u64,
            ));
        }
        let first = first_attr_offset(size);
        let strides = size / STRIDE;
        let mut buf = vec![0u8; size];
        put(&mut buf, 0, b"FILE");
        put(&mut buf, 4, &0x30u16.to_le_bytes());
        put(&mut buf, 6, &le16(strides.saturating_add(1)));
        put(&mut buf, 8, &self.lsn.to_le_bytes());
        put(&mut buf, 0x10, &self.seq.to_le_bytes());
        put(&mut buf, 0x12, &self.links.to_le_bytes());
        put(&mut buf, 0x14, &le16(first));
        put(&mut buf, 0x16, &self.flags.to_le_bytes());
        put(
            &mut buf,
            0x1C,
            &u32::try_from(size).unwrap_or(0).to_le_bytes(),
        );
        put(&mut buf, 0x20, &self.base.to_le_bytes());
        put(&mut buf, 0x28, &self.next_id.to_le_bytes());
        put(
            &mut buf,
            0x2C,
            &u32::try_from(self.number).unwrap_or(0).to_le_bytes(),
        );
        let mut pos = first;
        for a in &self.attrs {
            let bytes = a.encode()?;
            let end = pos.saturating_add(bytes.len());
            if end.saturating_add(8) > size {
                return Err(Error::NoSpace {
                    needed: end.saturating_add(8) as u64,
                    free: size as u64,
                    what: "record full",
                });
            }
            put(&mut buf, pos, &bytes);
            pos = end;
        }
        put(&mut buf, pos, &attr::END.to_le_bytes());
        pos = pos.saturating_add(8);
        put(
            &mut buf,
            0x18,
            &u32::try_from(pos).unwrap_or(0).to_le_bytes(),
        );
        // Fixups: the number in the array and at the end of every stride.
        put(&mut buf, 0x30, &usn.to_le_bytes());
        for i in 1..=strides {
            let at = i.saturating_mul(STRIDE).saturating_sub(2);
            let saved = [
                buf.get(at).copied().unwrap_or(0),
                buf.get(at.saturating_add(1)).copied().unwrap_or(0),
            ];
            put(
                &mut buf,
                0x30usize.saturating_add(i.saturating_mul(2)),
                &saved,
            );
            put(&mut buf, at, &usn.to_le_bytes());
        }
        Ok(buf)
    }

    /// [`Self::encode_with`] with the next update sequence number.
    pub fn encode(&self, size: usize) -> Result<Vec<u8>> {
        self.encode_with(size, next_usn(self.usn))
    }

    /// Parses a record (fixups applied in place). The runs of every
    /// non-resident attribute are decoded without a volume bound; the
    /// caller's reader bounds them.
    pub fn parse(buf: &mut [u8], number: u64) -> Result<Self> {
        let loc = Location::Object(number);
        let usa = usize::from(u16_at(buf, 4)?);
        let usn = u16_at(buf, usa)?;
        let hdr = record::parse(buf, number)?;
        let mut rec = Self {
            number,
            seq: u16_at(buf, 0x10)?,
            links: u16_at(buf, 0x12)?,
            flags: hdr.flags,
            base: hdr.base,
            lsn: u64_at(buf, 8)?,
            next_id: u16_at(buf, 0x28)?,
            usn,
            attrs: Vec::new(),
        };
        let mut pos = hdr.first_attr;
        let mut count = 0usize;
        while pos.saturating_add(8) <= hdr.used {
            let ty = u32_at(buf, pos)?;
            if ty == attr::END {
                break;
            }
            count = count.saturating_add(1);
            if count > crate::node::MAX_RAW_ATTRS {
                return Err(le::limit(
                    STRUCTURE,
                    loc,
                    "attributes in a record",
                    crate::node::MAX_RAW_ATTRS as u64,
                ));
            }
            let len = to_usize(
                u64::from(u32_at(buf, pos.saturating_add(4))?),
                STRUCTURE,
                "attribute length",
            )?;
            if len < 0x10 || len % 8 != 0 || pos.saturating_add(len) > hdr.used {
                return Err(other(
                    STRUCTURE,
                    loc,
                    "attribute length is outside the record",
                ));
            }
            let a = le::bytes(buf, pos, len)?;
            rec.attrs.push(parse_attr(a, loc)?);
            pos = pos.saturating_add(len);
        }
        Ok(rec)
    }
}

/// Parses one attribute (`a` is exactly its bytes).
fn parse_attr(a: &[u8], loc: Location) -> Result<Attr> {
    let ty = u32_at(a, 0)?;
    let non_resident = u8_at(a, 8)? != 0;
    let name_len = usize::from(u8_at(a, 9)?);
    let name_off = usize::from(u16_at(a, 0x0A)?);
    let flags = u16_at(a, 0x0C)?;
    let id = u16_at(a, 0x0E)?;
    let name: Vec<u16> = if name_len == 0 {
        Vec::new()
    } else {
        le::units(le::bytes(a, name_off, name_len.saturating_mul(2))?).collect()
    };
    let value = if non_resident {
        if a.len() < NONRES_HEADER {
            return Err(other(STRUCTURE, loc, "non-resident header is truncated"));
        }
        let runs_off = usize::from(u16_at(a, 0x20)?);
        if runs_off < NONRES_HEADER || runs_off > a.len() {
            return Err(other(
                STRUCTURE,
                loc,
                "run list offset is outside the attribute",
            ));
        }
        let start_vcn = u64_at(a, 0x10)?;
        let mut list = RunList::new();
        list.extend(
            0,
            a.get(runs_off..).unwrap_or(&[]),
            u64::MAX,
            1,
            match loc {
                Location::Object(n) => n,
                _ => 0,
            },
        )?;
        let runs = list
            .runs()
            .iter()
            .map(|r| Run {
                vcn: r.vcn.saturating_add(start_vcn),
                len: r.len,
                lcn: r.lcn,
            })
            .collect();
        Value::NonResident(NonRes {
            start_vcn,
            allocated: u64_at(a, 0x28)?,
            real: u64_at(a, 0x30)?,
            init: u64_at(a, 0x38)?,
            // The size is there for a compressed or sparse attribute (a named
            // plain one can have the same runs offset).
            compressed: if runs_off >= NONRES_HEADER_COMPRESSED
                && flags & (crate::attr::FLAG_COMPRESSED | 0x8000) != 0
            {
                Some(u64_at(a, 0x40)?)
            } else {
                None
            },
            unit_shift: u8_at(a, 0x22)?,
            runs,
        })
    } else {
        if a.len() < RES_HEADER {
            return Err(other(STRUCTURE, loc, "resident header is truncated"));
        }
        let len = to_usize(u64::from(u32_at(a, 0x10)?), STRUCTURE, "value length")?;
        let off = usize::from(u16_at(a, 0x14)?);
        Value::Resident {
            data: le::bytes(a, off, len)?.to_vec(),
            indexed: u8_at(a, 0x16)?,
        }
    };
    Ok(Attr {
        ty,
        name,
        flags,
        id,
        value,
    })
}

fn start_vcn(a: &Attr) -> u64 {
    match &a.value {
        Value::NonResident(n) => n.start_vcn,
        Value::Resident { .. } => 0,
    }
}

/// The order Windows keeps a record's attributes in.
fn compare(a: &Attr, b: &Attr, up: &Upcase) -> Ordering {
    a.ty.cmp(&b.ty)
        .then_with(|| up.compare(a.name.iter().copied(), b.name.iter().copied()))
        .then_with(|| match (&a.value, &b.value) {
            (Value::Resident { data: x, .. }, Value::Resident { data: y, .. })
                if a.ty == attr::FILE_NAME =>
            {
                x.cmp(y)
            }
            _ => Ordering::Equal,
        })
        .then_with(|| start_vcn(a).cmp(&start_vcn(b)))
}

/// One entry of an `$ATTRIBUTE_LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    /// Attribute type.
    pub ty: u32,
    /// Attribute name.
    pub name: Vec<u16>,
    /// First VCN of the extent (0 for resident attributes).
    pub start_vcn: u64,
    /// File reference of the record holding the attribute.
    pub file_ref: u64,
    /// The attribute's instance id in that record.
    pub id: u16,
}

impl ListEntry {
    /// An entry is never empty (kept for the len convention).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Bytes the entry takes.
    pub fn len(&self) -> usize {
        align8(LIST_ENTRY.saturating_add(self.name.len().saturating_mul(2)))
    }
}

/// Encodes `entries` (already in list order).
pub fn encode_list(entries: &[ListEntry]) -> Vec<u8> {
    let total = entries
        .iter()
        .fold(0usize, |n, e| n.saturating_add(e.len()));
    let mut out = vec![0u8; total];
    let mut pos = 0usize;
    for e in entries {
        let len = e.len();
        put(&mut out, pos, &e.ty.to_le_bytes());
        put(&mut out, pos.saturating_add(4), &le16(len));
        put(
            &mut out,
            pos.saturating_add(6),
            &[
                u8::try_from(e.name.len()).unwrap_or(0),
                u8::try_from(LIST_ENTRY).unwrap_or(0),
            ],
        );
        put(&mut out, pos.saturating_add(8), &e.start_vcn.to_le_bytes());
        put(
            &mut out,
            pos.saturating_add(0x10),
            &e.file_ref.to_le_bytes(),
        );
        put(&mut out, pos.saturating_add(0x18), &e.id.to_le_bytes());
        put_name(&mut out, pos.saturating_add(LIST_ENTRY), &e.name);
        pos = pos.saturating_add(len);
    }
    out
}

/// Parses an attribute list, bounded by the reader's entry limit.
pub fn parse_list(list: &[u8]) -> Result<Vec<ListEntry>> {
    let loc = Location::Unspecified;
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < list.len() {
        if out.len() >= crate::MAX_LIST_ENTRIES {
            return Err(le::limit(
                LIST,
                loc,
                "attribute list entries",
                crate::MAX_LIST_ENTRIES as u64,
            ));
        }
        let len = usize::from(u16_at(list, pos.saturating_add(4))?);
        if len < LIST_ENTRY || pos.saturating_add(len) > list.len() {
            return Err(other(LIST, loc, "entry length is outside the list"));
        }
        let name_len = usize::from(u8_at(list, pos.saturating_add(6))?);
        let name_off = usize::from(u8_at(list, pos.saturating_add(7))?);
        let name = le::units(le::bytes(
            list,
            pos.saturating_add(name_off),
            name_len.saturating_mul(2),
        )?)
        .collect();
        out.push(ListEntry {
            ty: u32_at(list, pos)?,
            name,
            start_vcn: u64_at(list, pos.saturating_add(8))?,
            file_ref: u64_at(list, pos.saturating_add(0x10))?,
            id: u16_at(list, pos.saturating_add(0x18))?,
        });
        pos = pos.saturating_add(len);
    }
    Ok(out)
}

/// Where the attribute list of a placed file lives when it is non-resident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListData {
    /// The runs the callback gave.
    pub runs: Vec<Run>,
    /// The list bytes, padded with zeros to whole clusters; the caller
    /// writes them to `runs`.
    pub bytes: Vec<u8>,
}

/// What [`place`] needs from the volume.
pub struct Placement<'a> {
    /// Record size.
    pub record_size: usize,
    /// Cluster size (for a non-resident list).
    pub cluster_size: u64,
    /// `$UpCase`, for the attribute order.
    pub upcase: &'a Upcase,
    /// The extension records the file already has, `(number, sequence)`: used
    /// first, with their sequence numbers kept; the ones not needed come back
    /// in [`Placed::freed`].
    pub reuse: Vec<(u64, u16)>,
    /// A type whose extent at VCN 0 never leaves the base record (`$DATA` of
    /// `$MFT`: the reader finds the extension records through it).
    pub pin_first_extent: Option<u32>,
    /// Hands out a free MFT record: `(number, sequence)`.
    pub alloc_record: &'a mut dyn FnMut() -> Result<(u64, u16)>,
    /// Hands out clusters for a non-resident attribute list of that many
    /// clusters (few runs; more than three is an error).
    pub alloc_clusters: &'a mut dyn FnMut(u64) -> Result<Vec<Run>>,
}

/// The records a file occupies after placement.
#[derive(Debug, Clone)]
pub struct Placed {
    /// The base record first, then the extension records. Commit the
    /// extension records before the base (design §4.3 step 3).
    pub records: Vec<Rec>,
    /// The non-resident attribute list's clusters and bytes, if any.
    pub list: Option<ListData>,
    /// Numbers of reused extension records that are no longer needed.
    pub freed: Vec<u64>,
}

/// The smallest room the pinned first extent is tried with.
const MIN_PINNED_ROOM: usize = 0x60;

fn record_full(size: usize) -> Error {
    Error::NoSpace {
        needed: size as u64,
        free: 0,
        what: "record full",
    }
}

/// Merges `base` and its extension records into one attribute list of a base
/// record: the file as a whole, ready for [`place`]. The attribute list is
/// dropped (placement builds a new one) and the attributes are numbered anew.
pub fn flatten(mut base: Rec, exts: Vec<Rec>) -> Result<Rec> {
    base.attrs.retain(|a| a.ty != attr::ATTRIBUTE_LIST);
    let mut next = base
        .attrs
        .iter()
        .map(|a| a.id)
        .max()
        .map_or(0, |m| m.saturating_add(1));
    for e in exts {
        for mut a in e.attrs {
            a.id = next;
            next = next.saturating_add(1);
            base.attrs.push(a);
        }
    }
    base.next_id = base.next_id.max(next);
    Ok(base)
}

/// Fits the attributes of `base` into one record, or into a base record plus
/// extension records with an `$ATTRIBUTE_LIST` (design §5.3).
///
/// `$STANDARD_INFORMATION` and the list stay in the base. The largest
/// non-resident attributes move first, then the largest resident ones. A
/// non-resident attribute whose runs do not fit one record continues in more
/// extents (start VCN above 0), whose size fields are 0. Records handed out by
/// the callbacks before an error are the caller's to take back (roll back the
/// allocator's savepoint).
pub fn place(mut base: Rec, ctx: &mut Placement<'_>) -> Result<Placed> {
    let size = ctx.record_size;
    // Any list a previous layout left is rebuilt from scratch.
    base.attrs.retain(|a| a.ty != attr::ATTRIBUTE_LIST);
    // A file in several records gets higher ids each time it is merged and
    // placed again: number the attributes anew long before they run out.
    if base.next_id > RENUMBER_ABOVE {
        let mut next = 0u16;
        for a in &mut base.attrs {
            a.id = next;
            next = next.saturating_add(1);
        }
        base.next_id = next;
    }
    base.sort(ctx.upcase);
    if base.fits(size)? {
        return Ok(Placed {
            records: vec![base],
            list: None,
            freed: ctx.reuse.iter().map(|r| r.0).collect(),
        });
    }
    let pinned = ctx.pin_first_extent.and_then(|ty| {
        base.attrs.iter().position(|a| {
            a.ty == ty && matches!(a.value, Value::NonResident(_)) && start_vcn(a) == 0
        })
    });
    let Some(at) = pinned else {
        return place_moving(&base, None, ctx)?.ok_or_else(|| record_full(size));
    };
    // The first extent keeps as many runs as the base record has room for;
    // the rest become more extents. Tried from the largest first extent down.
    let mut room0 = ext_room(size);
    while room0 >= MIN_PINNED_ROOM {
        let mut cand = base.clone();
        let a = cand.attrs.remove(at);
        let mut pieces = split_nonres(&a, room0, ext_room(size))?;
        // Every piece but the first gets its own id (the first keeps the original).
        let mut next = cand
            .attrs
            .iter()
            .map(|x| x.id)
            .max()
            .map_or(0, |m| m.saturating_add(1))
            .max(cand.next_id);
        for p in pieces.iter_mut().skip(1) {
            p.id = next;
            next = next.saturating_add(1);
        }
        cand.next_id = next;
        cand.attrs.extend(pieces);
        cand.sort(ctx.upcase);
        if let Some(p) = place_moving(&cand, ctx.pin_first_extent, ctx)? {
            return Ok(p);
        }
        room0 = room0.saturating_sub(64);
    }
    Err(record_full(size))
}

/// Moves 1, 2, ... attributes (never `$STANDARD_INFORMATION` or the pinned
/// first extent) to extension records until the base fits.
fn place_moving(base: &Rec, pin: Option<u32>, ctx: &mut Placement<'_>) -> Result<Option<Placed>> {
    let is_pinned = |a: &Attr| {
        Some(a.ty) == pin && matches!(a.value, Value::NonResident(_)) && start_vcn(a) == 0
    };
    let mut order: Vec<usize> = (0..base.attrs.len())
        .filter(|&i| {
            base.attrs
                .get(i)
                .is_some_and(|a| a.ty != attr::STANDARD_INFORMATION && !is_pinned(a))
        })
        .collect();
    let weight = |i: &usize| -> (u8, usize) {
        base.attrs.get(*i).map_or((0, 0), |a| {
            (
                u8::from(matches!(a.value, Value::NonResident(_))),
                a.encoded_len().unwrap_or(0),
            )
        })
    };
    order.sort_by_key(|i| std::cmp::Reverse(weight(i)));
    let len_of = |i: usize| base.attrs.get(i).map_or(Ok(0), Attr::encoded_len);
    // What the base holds at least: its header, end marker and a list.
    let fixed = first_attr_offset(ctx.record_size)
        .saturating_add(8)
        .saturating_add(RES_HEADER);
    let mut stays = 0usize;
    for i in 0..base.attrs.len() {
        stays = stays.saturating_add(len_of(i)?);
    }
    // A list under 1 KiB stays resident; one that is too big for the base
    // record all the same moves out in the second round.
    let all = stays;
    for list_outside in [false, true] {
        let mut stays = all;
        for moved in 1..=order.len() {
            if let Some(&i) = order.get(moved.saturating_sub(1)) {
                stays = stays.saturating_sub(len_of(i)?);
            }
            // A trial that cannot fit is not planned (a file with 1,000
            // names would plan 1,000 times).
            if fixed.saturating_add(stays) > ctx.record_size {
                continue;
            }
            let chosen: Vec<usize> = order.iter().take(moved).copied().collect();
            if let Some(p) = plan(base, &chosen, ctx, list_outside)? {
                return build(base, p, ctx).map(Some);
            }
        }
    }
    Ok(None)
}

/// Ext-record space for attributes: record size minus header and end marker.
fn ext_room(size: usize) -> usize {
    size.saturating_sub(first_attr_offset(size))
        .saturating_sub(8)
}

/// Splits one non-resident attribute so every piece encodes in `room`
/// bytes. The first piece keeps the sizes; the rest have them 0.
fn split_nonres(a: &Attr, first_room: usize, room: usize) -> Result<Vec<Attr>> {
    let Value::NonResident(n) = &a.value else {
        return Ok(vec![a.clone()]);
    };
    let mut out = Vec::new();
    let mut rest: &[Run] = &n.runs;
    let mut vcn = n.start_vcn;
    loop {
        let room = if out.is_empty() { first_room } else { room };
        let header = if n.compressed.is_some() {
            NONRES_HEADER_COMPRESSED
        } else {
            NONRES_HEADER
        };
        let runs_off = align8(header.saturating_add(a.name_bytes()));
        let max_pairs = room.saturating_sub(runs_off);
        let mut take = crate::write::runs::fit(rest, max_pairs)?;
        if take < rest.len() && n.compressed.is_some() && n.unit_shift > 0 {
            take = unit_aligned(rest, take, vcn, n.unit_shift);
        }
        if take == 0 && !rest.is_empty() {
            return Err(Error::NoSpace {
                needed: runs_off as u64,
                free: room as u64,
                what: "too fragmented",
            });
        }
        let (now, later) = rest.split_at(take);
        let first = out.is_empty();
        let mut piece = a.clone();
        piece.value = Value::NonResident(NonRes {
            start_vcn: vcn,
            allocated: if first { n.allocated } else { 0 },
            real: if first { n.real } else { 0 },
            init: if first { n.init } else { 0 },
            compressed: if first {
                n.compressed
            } else {
                n.compressed.map(|_| 0)
            },
            unit_shift: n.unit_shift,
            runs: now.to_vec(),
        });
        out.push(piece);
        if later.is_empty() {
            return Ok(out);
        }
        vcn = vcn.saturating_add(now.iter().fold(0u64, |s, r| s.saturating_add(r.len)));
        rest = later;
    }
}

/// Of the first `take` runs (which start at `vcn`), the most that end on a
/// compression unit boundary, so that no extent starts inside a unit (Windows
/// is not known to accept that). `take` itself when no such cut exists.
fn unit_aligned(runs: &[Run], take: usize, vcn: u64, unit_shift: u8) -> usize {
    let mask = 1u64
        .checked_shl(u32::from(unit_shift))
        .map_or(0, |u| u.saturating_sub(1));
    let mut at = vcn;
    let mut best = 0usize;
    for (i, r) in runs.iter().take(take).enumerate() {
        at = at.saturating_add(r.len);
        if at & mask == 0 {
            best = i.saturating_add(1);
        }
    }
    if best == 0 { take } else { best }
}

/// The result of one trial: which attributes stay, the extension groups and
/// the size of the list.
struct Plan {
    keep: Vec<usize>,
    groups: Vec<Vec<Attr>>,
    list_len: usize,
    /// The list's bytes go into clusters.
    list_outside: bool,
}

/// One trial: `chosen` attribute indexes move to extension records. Nothing
/// is allocated; `None` means the base record would still overflow.
fn plan(
    base: &Rec,
    chosen: &[usize],
    ctx: &Placement<'_>,
    list_outside: bool,
) -> Result<Option<Plan>> {
    let size = ctx.record_size;
    let room = ext_room(size);
    let mut groups: Vec<Vec<Attr>> = Vec::new();
    let mut used: Vec<usize> = Vec::new();
    let mut moved: Vec<&Attr> = chosen.iter().filter_map(|&i| base.attrs.get(i)).collect();
    moved.sort_by(|a, b| compare(a, b, ctx.upcase));
    for a in moved {
        let pieces = if a.encoded_len()? > room {
            split_nonres(a, room, room)?
        } else {
            vec![a.clone()]
        };
        for p in pieces {
            let need = p.encoded_len()?;
            if need > room {
                return Err(Error::NoSpace {
                    needed: need as u64,
                    free: room as u64,
                    what: "attribute too large for a record",
                });
            }
            match used.last().copied() {
                Some(u) if u.saturating_add(need) <= room => {
                    if let (Some(g), Some(slot)) = (groups.last_mut(), used.last_mut()) {
                        g.push(p);
                        *slot = u.saturating_add(need);
                    }
                }
                _ => {
                    groups.push(vec![p]);
                    used.push(need);
                }
            }
        }
    }
    if groups.len() > crate::MAX_EXT_RECORDS {
        return Err(le::limit(
            STRUCTURE,
            Location::Object(base.number),
            "extension records",
            crate::MAX_EXT_RECORDS as u64,
        ));
    }
    let keep: Vec<usize> = (0..base.attrs.len())
        .filter(|i| !chosen.contains(i))
        .collect();
    // One entry per attribute in the base and in the extensions; the list
    // does not list itself. Entry sizes do not depend on the record numbers.
    let mut list_len = 0usize;
    for i in &keep {
        if let Some(a) = base.attrs.get(*i) {
            list_len = list_len.saturating_add(entry_of(a, 0).len());
        }
    }
    for g in &groups {
        for a in g {
            list_len = list_len.saturating_add(entry_of(a, 0).len());
        }
    }
    let list_outside = list_outside || list_len > LIST_RESIDENT_MAX;
    let list_attr_len = if !list_outside {
        align8(align8(RES_HEADER).saturating_add(list_len))
    } else {
        // A non-resident header and up to three runs of mapping pairs.
        align8(NONRES_HEADER.saturating_add(31))
    };
    let mut base_len = first_attr_offset(size)
        .saturating_add(8)
        .saturating_add(list_attr_len);
    for i in &keep {
        if let Some(a) = base.attrs.get(*i) {
            base_len = base_len.saturating_add(a.encoded_len()?);
        }
    }
    Ok((base_len <= size).then_some(Plan {
        keep,
        groups,
        list_len,
        list_outside,
    }))
}

/// Builds the layout `plan` chose: takes the extension records (the file's
/// own first, then new ones), the list, and the records themselves.
fn build(base: &Rec, plan: Plan, ctx: &mut Placement<'_>) -> Result<Placed> {
    let size = ctx.record_size;
    let base_ref = file_ref(base.number, base.seq);
    let mut reuse = std::mem::take(&mut ctx.reuse).into_iter();
    let mut numbers = Vec::with_capacity(plan.groups.len());
    for _ in &plan.groups {
        numbers.push(match reuse.next() {
            Some(r) => r,
            None => (ctx.alloc_record)()?,
        });
    }
    let freed: Vec<u64> = reuse.map(|r| r.0).collect();
    let mut out = Rec {
        attrs: plan
            .keep
            .iter()
            .filter_map(|i| base.attrs.get(*i).cloned())
            .collect(),
        ..base.clone()
    };
    let mut entries: Vec<ListEntry> = out.attrs.iter().map(|a| entry_of(a, base_ref)).collect();
    let mut ext_records = Vec::new();
    for (g, (n, s)) in plan.groups.into_iter().zip(numbers) {
        let mut r = Rec::new(n, s, 0);
        r.base = base_ref;
        // Ids are unique per record: pieces that share a record get new ones.
        for a in g {
            r.add(a)?;
        }
        entries.extend(r.attrs.iter().map(|a| entry_of(a, file_ref(n, s))));
        ext_records.push(r);
    }
    entries.sort_by(|a, b| {
        a.ty.cmp(&b.ty)
            .then_with(|| {
                ctx.upcase
                    .compare(a.name.iter().copied(), b.name.iter().copied())
            })
            .then(a.start_vcn.cmp(&b.start_vcn))
    });
    let list_bytes = encode_list(&entries);
    debug_assert_eq!(list_bytes.len(), plan.list_len);
    let (list_attr, list_data) = if !plan.list_outside {
        (
            Attr {
                ty: attr::ATTRIBUTE_LIST,
                name: Vec::new(),
                flags: 0,
                id: 0,
                value: Value::Resident {
                    data: list_bytes,
                    indexed: 0,
                },
            },
            None,
        )
    } else {
        let cs = ctx.cluster_size.max(1);
        let len = list_bytes.len() as u64;
        let clusters = len.div_ceil(cs);
        let runs = (ctx.alloc_clusters)(clusters)?;
        if runs.is_empty() || runs.len() > 3 {
            return Err(Error::NoSpace {
                needed: clusters,
                free: 0,
                what: "too fragmented",
            });
        }
        let mut vcn = 0u64;
        let runs: Vec<Run> = runs
            .into_iter()
            .map(|r| {
                let run = Run { vcn, ..r };
                vcn = vcn.saturating_add(r.len);
                run
            })
            .collect();
        let mut bytes = list_bytes;
        bytes.resize(usize::try_from(clusters.saturating_mul(cs)).unwrap_or(0), 0);
        (
            Attr {
                ty: attr::ATTRIBUTE_LIST,
                name: Vec::new(),
                flags: 0,
                id: 0,
                value: Value::NonResident(NonRes::new(
                    runs.clone(),
                    clusters.saturating_mul(cs),
                    len,
                    len,
                )),
            },
            Some(ListData { runs, bytes }),
        )
    };
    out.add(list_attr)?;
    out.sort(ctx.upcase);
    if !out.fits(size)? {
        return Err(Error::NoSpace {
            needed: size as u64,
            free: 0,
            what: "record full",
        });
    }
    // The ids of the base's attributes are unchanged, so the entries stay
    // valid; the list attribute got a fresh id and is not listed.
    let mut records = vec![out];
    records.extend(ext_records);
    Ok(Placed {
        records,
        list: list_data,
        freed,
    })
}

fn entry_of(a: &Attr, file_ref: u64) -> ListEntry {
    ListEntry {
        ty: a.ty,
        name: a.name.clone(),
        start_vcn: start_vcn(a),
        file_ref,
        id: a.id,
    }
}

/// The compressed flag of an attribute.
pub fn is_compressed(a: &Attr) -> bool {
    a.flags & FLAG_COMPRESSED != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_skip_the_reserved_values() {
        assert_eq!(next_usn(0), 1);
        assert_eq!(next_usn(1), 2);
        assert_eq!(next_usn(0xFFFE), 1);
        assert_eq!(next_usn(0xFFFF), 1);
        assert_eq!(next_sequence(0), 1);
        assert_eq!(next_sequence(0xFFFF), 1);
        assert_eq!(next_sequence(7), 8);
        assert_eq!(file_ref(5, 3) >> 48, 3);
        assert_eq!(file_ref(5, 3) & REF_MASK, 5);
    }

    #[test]
    fn a_compressed_attribute_is_cut_only_at_unit_boundaries() {
        // 300 units: packed (1 to 15 clusters) then a hole, with LCNs that
        // do not touch, plus a few multi-unit holes.
        let mut runs = Vec::new();
        let mut vcn = 0u64;
        let mut lcn = 1000u64;
        for u in 0..300u64 {
            let k = 1 + u % 15;
            runs.push(Run {
                vcn,
                len: k,
                lcn: Some(lcn),
            });
            lcn += k + 7;
            let tail = if u % 40 == 39 { 16 - k + 32 } else { 16 - k };
            if u % 40 == 39 {
                vcn += 32;
            }
            runs.push(Run {
                vcn: vcn + k,
                len: tail,
                lcn: None,
            });
            vcn += 16;
        }
        // The multi-unit holes above added 32 clusters each time; shift the
        // later VCNs accordingly.
        let mut at = 0u64;
        for r in &mut runs {
            r.vcn = at;
            at += r.len;
        }
        assert_eq!(at % 16, 0);
        let mut body = NonRes::new(runs.clone(), at * 1024, 100, 100);
        body.compressed = Some(1);
        body.unit_shift = 4;
        let mut a = Attr::non_resident(attr::DATA, "", body);
        a.flags = FLAG_COMPRESSED;
        let pieces = split_nonres(&a, 200, 300).unwrap();
        assert!(pieces.len() > 3);
        let mut joined = Vec::new();
        for p in &pieces {
            let Value::NonResident(n) = &p.value else {
                panic!()
            };
            assert_eq!(n.start_vcn % 16, 0, "an extent starts inside a unit");
            joined.extend(n.runs.iter().cloned());
        }
        assert_eq!(joined, runs);
    }
}
