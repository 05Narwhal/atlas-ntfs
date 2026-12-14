// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing `$Secure` on a mounted volume (design §7.2, §7.3): storing a
//! descriptor once, the descriptor a new item inherits, and `set_security`.
//!
//! The order that keeps a crash harmless: the `$SDS` bytes (both copies) go
//! to disk during the operation, where nothing points at them yet; the commit
//! then writes `$SII` and `$SDH` and record 9, flushes, and only then the
//! records that carry the new id. A crash leaves at worst a descriptor no
//! index names, never an id without a descriptor.
//!
//! What a mount knows about `$Secure` ([`SecureState`]) is read once from
//! `$SII` and kept up to date; a transaction that is rolled back drops it.

use std::collections::HashMap;
use std::sync::Arc;

use super::inherit::inherit;
use super::store::{FIRST_ID, NewEntry, StorePlan, StoreState, plan_store};
use super::{Descriptor, HEADER, MAX_DESCRIPTOR, SDS_HEADER, SDS_MIRROR, SECURE_RECORD, hash};
use crate::attr;
use crate::le::{invalid, limit, other, u32_at, u64_at};
use crate::runs::Run;
use crate::write::engine::{DirIndex, Vol};
use crate::write::index::{Entry, IndexWriter, Insert};
use crate::write::links;
use crate::write::mft::append_runs;
use crate::write::ops::{merged, open_index_within, secure_root_limit, set_attr};
use crate::write::record::{NonRes, Rec, Value};
use crate::write::stream::{self, RunsStore, refuse};
use crate::write::usn::reason;
use atlas_fs_core::error::{Error, Location, Result};

const SECURE: &str = "NTFS $Secure";
/// Commit priority of the blocks of `$SII` and `$SDH`: before any record.
pub(crate) const P_SECURE_BLOCKS: u8 = 2;
/// Commit priority of record 9: after its blocks, before the records that
/// carry a new id.
pub(crate) const P_SECURE_RECORD: u8 = 3;
/// Security ids read from `$SII` at most.
const MAX_IDS: usize = 1 << 20;
/// Descriptors kept in memory before the cache starts again.
const MAX_CACHED: usize = 1024;
/// What follows the data of an `$SDH` entry (the `II` Windows writes, without
/// its closing zero).
const SDH_TAIL: [u8; 3] = [0x49, 0x00, 0x49];
/// MFT records below this are the volume's own files (the root, 5, apart).
pub(super) const FIRST_USER: u64 = 24;
pub(super) const ROOT: u64 = 5;
const EXTEND: u64 = 11;

/// Where one descriptor is in `$SDS`.
#[derive(Debug, Clone, Copy)]
struct Place {
    hash: u32,
    offset: u64,
    length: u32,
}

/// What a new item's descriptor was computed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ParentKey {
    /// The parent's security id (an id's descriptor never changes).
    Id(u32),
    /// A parent that carries its descriptor itself, by record number.
    Own(u64),
}

/// `$Secure` as this mount knows it.
pub(crate) struct SecureState {
    /// The runs of `$SDS` and its length.
    sds: Vec<Run>,
    sds_len: u64,
    next: StoreState,
    ids: HashMap<u32, Place>,
    by_hash: HashMap<u32, Vec<u32>>,
    bytes: HashMap<u32, Arc<[u8]>>,
    /// The id a child of this parent gets, by (parent, is a folder).
    inherited: HashMap<(ParentKey, bool), u32>,
}

impl SecureState {
    fn remember(&mut self, id: u32, bytes: Arc<[u8]>) {
        if self.bytes.len() >= MAX_CACHED {
            self.bytes.clear();
        }
        self.bytes.insert(id, bytes);
    }
}

fn loc() -> Location {
    Location::Object(SECURE_RECORD)
}

fn units(name: &str) -> Vec<u16> {
    name.encode_utf16().collect()
}

/// The security id of the record's `$STANDARD_INFORMATION` (the 72-byte form
/// only; 0 is none).
fn std_security_id(rec: &Rec) -> Option<u32> {
    match rec.find(attr::STANDARD_INFORMATION, &[]).map(|a| &a.value) {
        Some(Value::Resident { data, .. }) => u32_at(data, 0x34).ok(),
        _ => None,
    }
}

/// Why the permissions of `rec` are not to be changed.
pub(crate) fn security_refusal(rec: &Rec, n: u64) -> Option<&'static str> {
    const SYSTEM: &str = "This is a system file of the volume";
    if n < FIRST_USER && n != ROOT {
        return Some(SYSTEM);
    }
    let Ok(names) = links::names_of(rec) else {
        return Some("This item's names cannot be read");
    };
    for (_, v) in names {
        let parent = v.parent & crate::record::REF_MASK;
        if parent == EXTEND {
            return Some(SYSTEM);
        }
        if parent == ROOT
            && n != ROOT
            && String::from_utf16_lossy(&v.name).eq_ignore_ascii_case("System Volume Information")
        {
            return Some(SYSTEM);
        }
    }
    None
}

impl Vol {
    fn open_secure_index(
        &self,
        rec: &Rec,
        name: &str,
    ) -> Result<(IndexWriter<RunsStore>, Vec<u8>)> {
        open_index_within(
            rec,
            SECURE_RECORD,
            self.index_source(),
            (self.cs, self.rs, u64::from(self.geo.index_block_size)),
            self.up.clone(),
            name,
            secure_root_limit(self.rs),
        )
    }

    /// Reads what `$SII` holds.
    fn load_secure(&self) -> Result<SecureState> {
        let l = self.load_file(SECURE_RECORD)?;
        let sds = merged(&l.rec, attr::DATA, &units("$SDS"))
            .ok_or_else(|| other(SECURE, loc(), "$Secure has no $SDS stream"))?;
        let (mut sii, _) = self.open_secure_index(&l.rec, "$SII")?;
        // `$SDH` must open too: a volume without it takes no new descriptor.
        self.open_secure_index(&l.rec, "$SDH")?;
        let entries = sii.entries(MAX_IDS.saturating_add(1))?;
        if entries.len() > MAX_IDS {
            return Err(limit(SECURE, loc(), "security ids", MAX_IDS as u64));
        }
        let mut state = SecureState {
            sds_len: sds.real,
            sds: sds.runs,
            next: StoreState::EMPTY,
            ids: HashMap::with_capacity(entries.len()),
            by_hash: HashMap::new(),
            bytes: HashMap::new(),
            inherited: HashMap::new(),
        };
        let mut max_id = 0u32;
        for e in entries {
            let id = u32_at(&e.key, 0)?;
            let place = Place {
                hash: u32_at(&e.data, 0)?,
                offset: u64_at(&e.data, 8)?,
                length: u32_at(&e.data, 16)?,
            };
            let end = place
                .offset
                .checked_add(u64::from(place.length))
                .filter(|&end| end <= state.sds_len)
                .ok_or_else(|| invalid(SECURE, loc(), "$SII offset", place.offset))?;
            max_id = max_id.max(id);
            state.next.end = state.next.end.max(end);
            state.ids.insert(id, place);
            state.by_hash.entry(place.hash).or_default().push(id);
        }
        state.next.next_id = max_id.saturating_add(1).max(FIRST_ID);
        Ok(state)
    }

    fn secure_state(&mut self) -> Result<&mut SecureState> {
        if self.secure.is_none() {
            self.secure = Some(self.load_secure()?);
        }
        self.secure
            .as_mut()
            .ok_or_else(|| other(SECURE, loc(), "no state"))
    }

    /// One copy of an `$SDS` entry, checked against its `$SII` entry.
    fn read_sds_copy(&self, runs: &[Run], id: u32, place: Place, add: u64) -> Result<Vec<u8>> {
        let length = usize::try_from(place.length)
            .ok()
            .filter(|&l| {
                l >= SDS_HEADER.saturating_add(HEADER)
                    && l <= MAX_DESCRIPTOR.saturating_add(SDS_HEADER)
            })
            .ok_or_else(|| invalid(SECURE, loc(), "$SDS entry length", u64::from(place.length)))?;
        let at = place
            .offset
            .checked_add(add)
            .ok_or_else(|| invalid(SECURE, loc(), "$SDS entry offset", place.offset))?;
        let mut buf = vec![0u8; length];
        stream::read(&*self.target, runs, self.cs, at, &mut buf)?;
        if u32_at(&buf, 0)? != place.hash
            || u32_at(&buf, 4)? != id
            || u64_at(&buf, 8)? != place.offset
            || u32_at(&buf, 16)? != place.length
        {
            return Err(other(SECURE, loc(), "$SDS entry does not match $SII"));
        }
        let body = buf.split_off(SDS_HEADER);
        if hash(&body) != place.hash {
            return Err(other(SECURE, loc(), "$SDS descriptor hash is wrong"));
        }
        Descriptor::parse(&body)?;
        Ok(body)
    }

    /// The descriptor of `id`, from the first copy that is whole.
    pub(crate) fn secure_read(&mut self, id: u32) -> Result<Option<Arc<[u8]>>> {
        let state = self.secure_state()?;
        if let Some(b) = state.bytes.get(&id) {
            return Ok(Some(b.clone()));
        }
        let Some(place) = state.ids.get(&id).copied() else {
            return Ok(None);
        };
        let runs = state.sds.clone();
        let body = match self.read_sds_copy(&runs, id, place, 0) {
            Ok(b) => b,
            Err(first) => self
                .read_sds_copy(&runs, id, place, SDS_MIRROR)
                .map_err(|_| first)?,
        };
        let body: Arc<[u8]> = Arc::from(body);
        self.secure_state()?.remember(id, body.clone());
        Ok(Some(body))
    }

    /// The id of `descriptor`: the one it is stored under, else a new entry
    /// in `$SDS`, `$SII` and `$SDH` that this transaction commits.
    pub(crate) fn secure_store(&mut self, descriptor: &[u8]) -> Result<u32> {
        Descriptor::parse(descriptor)?;
        let h = hash(descriptor);
        let candidates = self
            .secure_state()?
            .by_hash
            .get(&h)
            .cloned()
            .unwrap_or_default();
        for id in candidates {
            // A damaged candidate is not reused: a second copy under a new id
            // is harmless.
            if let Ok(Some(stored)) = self.secure_read(id)
                && *stored == *descriptor
            {
                return Ok(id);
            }
        }
        let next = self.secure_state()?.next;
        let StorePlan::New(new) = plan_store(descriptor, None, next)? else {
            return Err(other(SECURE, loc(), "no entry planned"));
        };
        self.txn.secure_touched = true;
        self.write_sds(&new)?;
        self.stage_secure_entry(&new)?;
        let state = self.secure_state()?;
        let length = u32::try_from(new.entry.len())
            .map_err(|_| invalid(SECURE, loc(), "entry length", new.entry.len() as u64))?;
        state.ids.insert(
            new.id,
            Place {
                hash: new.hash,
                offset: new.offset,
                length,
            },
        );
        state.by_hash.entry(new.hash).or_default().push(new.id);
        state.next = new.next;
        state.remember(new.id, Arc::from(descriptor));
        Ok(new.id)
    }

    /// Writes both copies of a new entry, growing `$SDS` to the end of the
    /// second one (as Windows keeps it), and stages record 9's new sizes.
    /// Bytes past the old length are zeroed. Nothing points at the entry
    /// until the commit writes the indexes.
    fn write_sds(&mut self, new: &NewEntry) -> Result<()> {
        let cs = self.cs;
        let (mut runs, old_len) = {
            let s = self.secure_state()?;
            (s.sds.clone(), s.sds_len)
        };
        let over = || other(SECURE, loc(), "$SDS length overflows");
        let len = new.entry.len() as u64;
        let first = new.offset;
        let first_end = first.checked_add(len).ok_or_else(over)?;
        let second = first.checked_add(SDS_MIRROR).ok_or_else(over)?;
        let new_len = old_len.max(second.checked_add(len).ok_or_else(over)?);
        let have: u64 = runs.iter().map(|r| r.len).sum();
        let need = new_len.div_ceil(cs);
        if need > have {
            let got = self.clusters.alloc(need.saturating_sub(have))?;
            append_runs(&mut runs, have, &got);
        }
        self.ensure_dirty()?;
        let floor = |v: u64| v.saturating_sub(v.checked_rem(cs).unwrap_or(0));
        let ceil = |v: u64| v.div_ceil(cs).saturating_mul(cs);
        // The two stretches to rewrite, in whole clusters; one when they meet.
        let a = (floor(first), ceil(first_end));
        let b = (floor(old_len.min(second)), ceil(new_len));
        let spans = if a.1 >= b.0 {
            vec![(a.0.min(b.0), a.1.max(b.1))]
        } else {
            vec![a, b]
        };
        for (start, end) in spans {
            let size = usize::try_from(end.saturating_sub(start))
                .ok()
                .filter(|&s| s <= 8 << 20)
                .ok_or_else(over)?;
            let mut buf = vec![0u8; size];
            let keep =
                usize::try_from(old_len.min(end).saturating_sub(start)).map_err(|_| over())?;
            if let Some(head) = buf.get_mut(..keep)
                && !head.is_empty()
            {
                stream::read(&*self.target, &runs, cs, start, head)?;
            }
            for at in [first, second] {
                if at >= start && at.saturating_add(len) <= end {
                    let from = usize::try_from(at.saturating_sub(start)).map_err(|_| over())?;
                    let to = from.saturating_add(new.entry.len());
                    buf.get_mut(from..to)
                        .ok_or_else(over)?
                        .copy_from_slice(&new.entry);
                }
            }
            stream::write(&*self.target, &runs, cs, start, &buf)?;
        }
        let allocated = runs.iter().map(|r| r.len).sum::<u64>().saturating_mul(cs);
        let l = self.file(SECURE_RECORD)?;
        let flags = l
            .rec
            .find(attr::DATA, &units("$SDS"))
            .map_or(0, |a| a.flags);
        set_attr(
            &mut l.rec,
            attr::DATA,
            "$SDS",
            flags,
            Value::NonResident(NonRes::new(runs.clone(), allocated, new_len, new_len)),
        )?;
        l.prio = P_SECURE_RECORD;
        let s = self.secure_state()?;
        s.sds = runs;
        s.sds_len = new_len;
        Ok(())
    }

    /// Adds the `$SII` and `$SDH` entries of a new descriptor.
    fn stage_secure_entry(&mut self, new: &NewEntry) -> Result<()> {
        if self.txn.secure_indexes.is_empty() {
            let rec = self.file(SECURE_RECORD)?.rec.clone();
            for name in ["$SII", "$SDH"] {
                let (w, old_bitmap) = self.open_secure_index(&rec, name)?;
                self.txn.secure_indexes.push(DirIndex {
                    w,
                    adds: false,
                    removes: false,
                    old_bitmap,
                    name: name.to_string(),
                    block: u64::from(self.geo.index_block_size),
                });
            }
        }
        let entries = [
            Entry::view(new.sii_key.to_vec(), new.sii_data.to_vec()),
            Entry::view(new.sdh_key.to_vec(), new.sii_data.to_vec()).with_tail(SDH_TAIL.to_vec()),
        ];
        for (d, entry) in self.txn.secure_indexes.iter_mut().zip(entries) {
            if !matches!(d.w.insert(entry)?, Insert::Added) {
                return Err(other(SECURE, loc(), "the security id is taken"));
            }
            d.adds = true;
        }
        Ok(())
    }

    /// The descriptor the record carries itself (a `$SECURITY_DESCRIPTOR`
    /// attribute), as the root of a volume Windows formatted does.
    fn own_descriptor(&self, rec: &Rec) -> Result<Option<Vec<u8>>> {
        let Some(a) = rec.find(attr::SECURITY_DESCRIPTOR, &[]) else {
            return Ok(None);
        };
        Ok(match &a.value {
            Value::Resident { data, .. } => Some(data.clone()),
            Value::NonResident(nr) => {
                let size = usize::try_from(nr.real)
                    .ok()
                    .filter(|&s| s <= MAX_DESCRIPTOR)
                    .ok_or_else(|| invalid(SECURE, loc(), "descriptor bytes", nr.real))?;
                let mut buf = vec![0u8; size];
                stream::read(&*self.target, &nr.runs, self.cs, 0, &mut buf)?;
                Some(buf)
            }
        })
    }

    /// The security id of a new child of `parent` (design §7.3): what Windows
    /// would compute from the parent's descriptor, stored once. `None` for a
    /// child made in the 48-byte form (a parent with neither id nor
    /// descriptor, as on `mkntfs` volumes).
    pub(crate) fn security_for(&mut self, parent: u64, is_dir: bool) -> Result<Option<u32>> {
        let rec = self.file(parent)?.rec.clone();
        let stated = std_security_id(&rec);
        let id = stated.filter(|&i| i != 0);
        let key = id.map_or(ParentKey::Own(parent), ParentKey::Id);
        if let Some(state) = &self.secure
            && let Some(&found) = state.inherited.get(&(key, is_dir))
        {
            return Ok(Some(found));
        }
        let source = match id {
            Some(id) => match self.secure_read(id) {
                Ok(Some(raw)) => raw.to_vec(),
                // No descriptor to compute from: the child shares the
                // parent's id, as the parent's other children do.
                _ => return Ok(Some(id)),
            },
            None => match self.own_descriptor(&rec)? {
                Some(raw) if self.secure_state().is_ok() => raw,
                Some(_) => return Ok(None),
                None if stated == Some(0) => {
                    return Err(Error::unsupported(
                        "this folder has no security descriptor to inherit",
                    ));
                }
                None => return Ok(None),
            },
        };
        let child = match inherit(&Descriptor::parse(&source)?, is_dir) {
            Some(d) => self.secure_store(&d.to_bytes()?)?,
            // Nothing is passed on: the child gets the parent's descriptor.
            None => match id {
                Some(id) => id,
                None => self.secure_store(&source)?,
            },
        };
        self.secure_state()?.inherited.insert((key, is_dir), child);
        Ok(Some(child))
    }

    /// `set_security` for one item: the descriptor stored in `$Secure` and
    /// its id written into a 72-byte `$STANDARD_INFORMATION`. A record that
    /// carried its descriptor itself loses that attribute.
    pub(crate) fn do_set_security(&mut self, n: u64, descriptor: &[u8]) -> Result<()> {
        Descriptor::parse(descriptor)?;
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = security_refusal(&rec, n) {
            return Err(refuse(why));
        }
        let own = rec.find(attr::SECURITY_DESCRIPTOR, &[]);
        // From here a failure leaves staged changes (a new `$SDS` entry,
        // the record) that a batch cannot take back on their own.
        self.txn.mutating = true;
        let id = self.secure_store(descriptor)?;
        if own.is_none() && std_security_id(&rec) == Some(id) {
            return Ok(());
        }
        if let Some(Value::NonResident(nr)) = own.map(|a| &a.value) {
            self.txn
                .free_runs
                .extend(nr.runs.iter().filter(|r| r.lcn.is_some()).cloned());
        }
        let now = self.now();
        let l = self.file(n)?;
        l.rec.attrs.retain(|a| a.ty != attr::SECURITY_DESCRIPTOR);
        let mut written = false;
        for a in &mut l.rec.attrs {
            if a.ty == attr::STANDARD_INFORMATION
                && let Value::Resident { data, .. } = &mut a.value
            {
                if data.len() < 0x48 {
                    data.resize(0x48, 0);
                }
                if let Some(dst) = data.get_mut(0x34..0x38) {
                    dst.copy_from_slice(&id.to_le_bytes());
                    written = true;
                }
                // The MFT-changed time, as for any change of the record.
                if let Some(dst) = data.get_mut(0x10..0x18) {
                    dst.copy_from_slice(&now.to_le_bytes());
                }
            }
        }
        if !written {
            return Err(other(
                SECURE,
                Location::Object(n),
                "no standard information",
            ));
        }
        if let Some(state) = &mut self.secure {
            state.inherited.retain(|(k, _), _| *k != ParentKey::Own(n));
        }
        self.usn_note_file(n, reason::SECURITY_CHANGE)
    }
}
