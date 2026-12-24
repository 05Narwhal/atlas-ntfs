// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The operations of the writable mount (design §4, §5, §6.2): loading a file
//! or a folder into the transaction, `create_dir`, `create_file`, `remove`,
//! `rename`, `overwrite`, and the two steps that turn what an operation
//! staged into writes: `finish_indexes` and `place_files`.
//!
//! Everything here works on memory (`Txn`); [`Vol::transact`] commits it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::Arc;

use super::data;
use super::dos::{self, Plan};
use super::engine::{DirIndex, Loaded, Step, Vol};
use super::index::{Collation, Entry, IndexWriter, Insert};
use super::links;
use super::mft::append_runs;
use super::names::{self, NameValue};
use super::record::{self, Attr, NonRes, Placement, Rec, Value, file_ref};
use super::stream::{self, RunsStore, refuse};
use super::usn::{self, Event, reason};
use crate::attr;
use crate::le::other;
use crate::record::{IN_USE, IS_DIR, REF_MASK};
use crate::runs::Run;
use crate::security::SECURE_RECORD;
use crate::security::write::P_SECURE_BLOCKS;
use crate::upcase::Upcase;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::fs::{NewTimes, SetTimes, Timestamp};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "NTFS write";
/// The root folder's record.
pub(crate) const ROOT: u64 = 5;
/// The first record a user file may live in.
pub(crate) const FIRST_USER: u64 = 24;
/// `$Extend`'s record.
const EXTEND: u64 = 11;
/// `FILE_ATTRIBUTE_ARCHIVE`.
const ARCHIVE: u32 = 0x20;
/// The attribute bits `set_attributes` and a copy may choose: read-only,
/// hidden, system and archive.
pub(crate) const SETTABLE: u32 = 0x27;
/// `FILE_ATTRIBUTE_COMPRESSED`.
pub(crate) const COMPRESSED: u32 = 0x800;
/// `FILE_ATTRIBUTE_SPARSE_FILE`.
const SPARSE_FILE: u32 = 0x200;
/// Ticks between 1601-01-01 and 1970-01-01.
const EPOCH_TICKS: i128 = 116_444_736_000_000_000;
/// The most bytes a resident index `$BITMAP` takes before it moves out.
const RESIDENT_BITMAP: usize = 128;
/// Priorities of the commit's steps (engine.rs).
const P_NEW: u8 = 5;
/// The index blocks and bitmap of a folder that is new in this transaction.
const P_NEW_BLOCKS: u8 = 4;
pub(crate) const P_MODIFIED: u8 = 20;
const P_VIEWS: u8 = 25;
const P_REMOVES: u8 = 30;
const P_FREED: u8 = 40;
/// Bytes each of `$Secure`'s two index roots may take. Record 9 holds two
/// roots beside attributes that grow and may move to extension records, so
/// the room left in the merged record says nothing: each root gets a fixed
/// share of the base record (two separators and the end entry in 1 KiB).
pub(crate) fn secure_root_limit(rs: usize) -> usize {
    if rs >= 4096 { 1024 } else { 0xB0 }
}

/// What an operation does to an item, for the restrictions of design §3.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    Create,
    Rename,
    Remove,
    Overwrite,
    Attributes,
    /// One more name for it (`link`).
    Link,
    /// Writing or removing a named stream.
    Streams,
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(<[u8; 4]>::try_from(s).ok()?))
}

/// Writes `bytes` at `at` of `buf` (a miss writes nothing: callers size the buffer).
fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

/// Why this item may not be changed that way, or `None` (design §3, per
/// item).
pub(crate) fn restriction(rec: &Rec, what: What, up: &Upcase) -> Option<&'static str> {
    let dir = rec.flags & IS_DIR != 0;
    if rec.number < FIRST_USER
        && !(rec.number == ROOT && matches!(what, What::Create | What::Attributes))
    {
        return Some("This is a system file of the volume");
    }
    let has = |ty: u32| rec.attrs.iter().any(|a| a.ty == ty);
    // A case-sensitive folder has 1 at 0x28 (measured). Windows' own symbolic
    // links and junctions have 0x20 there (measured), and nothing is ever
    // looked up inside one: only the case bit counts on a reparse point.
    let std = rec.find(attr::STANDARD_INFORMATION, &[]);
    if let Some(Attr {
        value: Value::Resident { data, .. },
        ..
    }) = std
        && le32(data, 0x28).is_some_and(|v| v != 0 && (v & 1 != 0 || !has(attr::REPARSE_POINT)))
    {
        return Some("This folder is case sensitive: not supported yet");
    }
    // EFS marks an item three ways, set together by Windows: the attribute bit in
    // `$STANDARD_INFORMATION`, the flag on `$DATA`, and the `$EFS` stream.
    let std_bit = std.is_some_and(|a| match &a.value {
        Value::Resident { data, .. } => le32(data, 0x20).is_some_and(|v| v & 0x4000 != 0),
        _ => false,
    });
    let encrypted = std_bit
        || rec
            .attrs
            .iter()
            .any(|a| a.ty == attr::DATA && a.flags & attr::FLAG_ENCRYPTED != 0)
        || rec.attrs.iter().any(|a| {
            a.ty == attr::LOGGED_UTILITY_STREAM && a.name.iter().copied().eq("$EFS".encode_utf16())
        });
    if encrypted && matches!(what, What::Overwrite | What::Streams) {
        return Some("This file is encrypted (EFS): its content cannot be changed");
    }
    // Windows encrypts what is made in an encrypted folder; this writer has no key and
    // never encrypts, so a new item would sit there as plain text (Y5 N2).
    if dir && encrypted && matches!(what, What::Create) {
        return Some("This folder is encrypted (EFS): nothing can be made in it from here");
    }
    // A reparse point may be renamed, removed and given more names. What it
    // holds lives elsewhere (deduplication, compression, cloud files), so
    // only symbolic links and junctions take named streams.
    if has(attr::REPARSE_POINT) {
        let link = links::reparse_tag(rec).is_some_and(crate::reparse::is_link);
        match what {
            What::Rename | What::Remove | What::Link => {}
            What::Streams if link => {}
            What::Streams => {
                return Some("This item's content is kept elsewhere: streams cannot be changed");
            }
            What::Create => {
                return Some("This is a link or reparse point: nothing can be made in it");
            }
            What::Overwrite => return Some("A link or reparse point has no content to replace"),
            What::Attributes => {
                return Some("This is a reparse point: its attributes are not changed yet");
            }
        }
    }
    if dir && matches!(what, What::Link) {
        return Some("NTFS has no hard links to folders");
    }
    if dir && matches!(what, What::Overwrite) {
        return Some("Folders have no data to overwrite");
    }
    // The root's special folders. Items go into `$RECYCLE.BIN` through the
    // bin path, which also gives a bin it makes its attributes, so only
    // renaming and removing it is refused.
    let guarded: &[&str] = if matches!(what, What::Create) || (what == What::Attributes && dir) {
        &["System Volume Information"]
    } else {
        &["System Volume Information", "$RECYCLE.BIN"]
    };
    if let Ok(names) = links::names_of(rec) {
        for (_, n) in &names {
            // `$Extend`'s files (the journal, the reparse and object id
            // indexes) have records above 23.
            if n.parent & REF_MASK == EXTEND {
                return Some("This is a system file of the volume");
            }
            if n.parent & REF_MASK == ROOT
                && guarded.iter().any(|s| {
                    up.compare(n.name.iter().copied(), s.encode_utf16())
                        == std::cmp::Ordering::Equal
                })
            {
                return Some("This is a system folder of the volume");
            }
        }
    }
    None
}

/// A key that carries only a name, for looking an entry up by it.
pub(crate) fn name_key(name: &[u16]) -> Vec<u8> {
    NameValue {
        parent: 0,
        times: [0; 4],
        allocated: 0,
        real: 0,
        attrs: 0,
        reparse_tag: 0,
        namespace: 1,
        name: name.to_vec(),
    }
    .encode()
}

fn ticks_of(t: Option<Timestamp>) -> Option<u64> {
    let t = t?;
    let ticks = EPOCH_TICKS.saturating_add(i128::from(t.unix_nanos()) / 100);
    u64::try_from(ticks.max(1)).ok()
}

fn clusters_of(runs: &[Run]) -> u64 {
    runs.iter().fold(0u64, |a, r| a.saturating_add(r.len))
}

/// All extents of the attribute `ty`/`name` joined: the runs from VCN 0 and
/// the first extent's sizes.
pub(crate) fn merged(rec: &Rec, ty: u32, name: &[u16]) -> Option<NonRes> {
    let mut ex: Vec<&NonRes> = rec
        .attrs
        .iter()
        .filter(|a| a.ty == ty && a.name == name)
        .filter_map(|a| match &a.value {
            Value::NonResident(n) => Some(n),
            Value::Resident { .. } => None,
        })
        .collect();
    ex.sort_by_key(|n| n.start_vcn);
    let first = ex.first()?;
    let mut all = (*first).clone();
    all.runs = ex.iter().flat_map(|n| n.runs.iter().cloned()).collect();
    Some(all)
}

/// Replaces every extent of `ty`/`name` by this one.
pub(crate) fn set_attr(rec: &mut Rec, ty: u32, name: &str, flags: u16, value: Value) -> Result<()> {
    let units: Vec<u16> = name.encode_utf16().collect();
    rec.attrs.retain(|a| !(a.ty == ty && a.name == units));
    rec.add(Attr {
        ty,
        name: units,
        flags,
        id: 0,
        value,
    })?;
    Ok(())
}

fn set_resident(rec: &mut Rec, ty: u32, name: &str, data: Vec<u8>) -> Result<()> {
    set_attr(rec, ty, name, 0, Value::Resident { data, indexed: 0 })
}

/// The `$STANDARD_INFORMATION` value of a new item (the 72-byte form).
fn std_info_value(times: [u64; 4], attrs: u32, security_id: Option<u32>) -> Vec<u8> {
    // The 72-byte form carries a security id; a volume whose folders are
    // still in the 48-byte form keeps it for what is made in them.
    let mut v = vec![0u8; if security_id.is_some() { 0x48 } else { 0x30 }];
    for (i, t) in times.iter().enumerate() {
        put(&mut v, i.saturating_mul(8), &t.to_le_bytes());
    }
    put(&mut v, 0x20, &attrs.to_le_bytes());
    if let Some(id) = security_id {
        put(&mut v, 0x34, &id.to_le_bytes());
    }
    v
}

/// Sets the modified, MFT-changed and accessed times of the record's
/// `$STANDARD_INFORMATION`.
fn touch(rec: &mut Rec, now: u64, modified: Option<u64>) {
    touch_with(rec, now, Some(modified.unwrap_or(now)));
}

/// As [`touch`], but `None` leaves the modification time alone.
pub(crate) fn touch_with(rec: &mut Rec, now: u64, modified: Option<u64>) {
    for a in &mut rec.attrs {
        if a.ty == attr::STANDARD_INFORMATION
            && let Value::Resident { data, .. } = &mut a.value
            && data.len() >= 0x20
        {
            if let Some(m) = modified {
                put(data, 0x08, &m.to_le_bytes());
            }
            put(data, 0x10, &now.to_le_bytes());
            put(data, 0x18, &now.to_le_bytes());
        }
    }
}

/// Changes the attribute bits of the record's `$STANDARD_INFORMATION`.
pub(crate) fn set_si_attributes(rec: &mut Rec, f: impl Fn(u32) -> u32) {
    for a in &mut rec.attrs {
        if a.ty == attr::STANDARD_INFORMATION
            && let Value::Resident { data, .. } = &mut a.value
            && let Some(old) = le32(data, 0x20)
        {
            put(data, 0x20, &f(old).to_le_bytes());
        }
    }
}

/// The size of the unnamed data of `rec`.
fn data_len(rec: &Rec) -> u64 {
    match rec.find(attr::DATA, &[]).map(|a| &a.value) {
        Some(Value::Resident { data, .. }) => data.len() as u64,
        Some(Value::NonResident(n)) => n.real,
        None => 0,
    }
}

fn not_found(n: u64) -> Error {
    Error::NotFound { node: n }
}

/// What a new file carries besides its name (`NewFile`, design §6.4, §6.5).
pub(crate) struct Carry<'a> {
    /// The file's length in bytes.
    pub len: u64,
    /// Its dates.
    pub times: &'a NewTimes,
    /// Ranges whose bytes the data reader does not yield.
    pub holes: &'a [std::ops::Range<u64>],
    /// `None`: as the folder says.
    pub compress: Option<bool>,
    /// Windows attribute bits to keep (only [`SETTABLE`] are used).
    pub attributes: Option<u32>,
}

/// `template` with what `rec` is now: the dates and attributes of
/// `$STANDARD_INFORMATION`, the sizes of the unnamed data and the reparse
/// tag. A name Windows wrote may carry what the file was when the name was
/// made (measured: sizes and the reparse tag stay old in the record), and the
/// folder's entry is what a listing shows.
pub(crate) fn current_name(rec: &Rec, template: &NameValue) -> NameValue {
    let mut v = template.clone();
    let dir = rec.flags & IS_DIR != 0;
    if let Some(Value::Resident { data, .. }) =
        rec.find(attr::STANDARD_INFORMATION, &[]).map(|a| &a.value)
    {
        for (i, t) in v.times.iter_mut().enumerate() {
            let at = i.saturating_mul(8);
            if let Some(b) = data.get(at..at.saturating_add(8))
                && let Ok(b) = <[u8; 8]>::try_from(b)
            {
                *t = u64::from_le_bytes(b);
            }
        }
        if let Some(a) = le32(data, 0x20) {
            v.attrs = a | if dir { attr::ATTR_DIRECTORY_INDEX } else { 0 };
        }
    }
    (v.allocated, v.real) = match merged(rec, attr::DATA, &[]) {
        Some(n) => (n.compressed.unwrap_or(n.allocated), n.real),
        None => (0, data_len(rec)),
    };
    if let Some(tag) = links::reparse_tag(rec) {
        v.attrs |= attr::ATTR_REPARSE;
        v.reparse_tag = tag;
    }
    v
}

/// The attribute bits in the record's `$STANDARD_INFORMATION`.
pub(crate) fn si_attributes(rec: &Rec) -> Option<u32> {
    match rec.find(attr::STANDARD_INFORMATION, &[]).map(|a| &a.value) {
        Some(Value::Resident { data, .. }) => le32(data, 0x20),
        _ => None,
    }
}

/// A new item as `new_item` makes it.
pub(crate) struct New<'a> {
    pub is_dir: bool,
    pub times: &'a NewTimes,
    /// The unnamed data of a file.
    pub stored: Option<Stored>,
    /// The attributes of `$STANDARD_INFORMATION`.
    pub si_attrs: u32,
    /// The `$REPARSE_POINT` value of a link.
    pub reparse: Option<Vec<u8>>,
}

/// What the file's data is, once streamed (before the record is built).
pub(crate) struct Stored {
    /// Clusters of a non-resident `$DATA`; empty for resident data.
    pub runs: Vec<Run>,
    /// The bytes of resident data.
    pub resident: Option<Vec<u8>>,
    pub len: u64,
    /// Bytes the runs cover, holes included (the attribute's allocated size).
    pub coverage: u64,
    /// Bytes of clusters that have a location (the compressed size, and the
    /// allocated size in the `$FILE_NAME`).
    pub kept: u64,
    /// The attribute flags: compressed or sparse (0 for plain data).
    pub flags: u16,
    /// The compression unit exponent (4 for compressed and sparse).
    pub unit_shift: u8,
}

impl Vol {
    // ---- loading ----

    /// Reads file `n` with its extension records merged.
    pub(crate) fn load_file(&self, n: u64) -> Result<Loaded> {
        let mut raw = self.read_raw(n)?;
        let base = Rec::parse(&mut raw, n)?;
        if base.flags & IN_USE == 0 || base.base != 0 {
            return Err(not_found(n));
        }
        let mut exts = Vec::new();
        let mut ext_recs = Vec::new();
        let mut list_runs = Vec::new();
        if let Some(la) = base.attrs.iter().find(|a| a.ty == attr::ATTRIBUTE_LIST) {
            let list = match &la.value {
                Value::Resident { data, .. } => data.clone(),
                Value::NonResident(nr) => {
                    let len = usize::try_from(nr.real)
                        .ok()
                        .filter(|l| *l <= 16 << 20)
                        .ok_or_else(|| {
                            other(STRUCTURE, Location::Object(n), "attribute list size")
                        })?;
                    let mut buf = vec![0u8; len];
                    stream::read(&*self.target, &nr.runs, self.cs, 0, &mut buf)?;
                    list_runs = nr.runs.clone();
                    buf
                }
            };
            let mut seen = BTreeSet::new();
            for e in record::parse_list(&list)? {
                let m = e.file_ref & REF_MASK;
                if m == n || !seen.insert(m) {
                    continue;
                }
                let mut raw = self.read_raw(m)?;
                let ext = Rec::parse(&mut raw, m)?;
                if ext.base & REF_MASK != n || ext.flags & IN_USE == 0 {
                    return Err(other(STRUCTURE, Location::Object(m), "extension record"));
                }
                exts.push((m, ext.seq));
                ext_recs.push(ext);
            }
        }
        let rec = record::flatten(base, ext_recs)?;
        Ok(Loaded {
            rec,
            exts,
            list_runs,
            deleted: false,
            prio: P_MODIFIED,
        })
    }

    /// The loaded file `n`, read on first use.
    pub(crate) fn file(&mut self, n: u64) -> Result<&mut Loaded> {
        if !self.txn.files.contains_key(&n) {
            let l = self.load_file(n)?;
            self.txn.files.insert(n, l);
        }
        self.txn.files.get_mut(&n).ok_or_else(|| not_found(n))
    }

    /// Bytes one VCN of an index counts.
    fn vcn_unit(&self) -> u64 {
        if u64::from(self.geo.index_block_size) < self.cs {
            512
        } else {
            self.cs
        }
    }

    /// How many bytes a folder's `$INDEX_ROOT` value may take in its record.
    fn root_limit(&self, rec: &Rec) -> Result<usize> {
        let mut r = rec.clone();
        r.attrs.retain(|a| !(a.ty == attr::INDEX_ROOT));
        let used = r.used_len(self.rs)?;
        Ok(self.rs.saturating_sub(used).saturating_sub(0x20) & !7)
    }

    pub(crate) fn index_source(&self) -> Arc<dyn BlockSource> {
        self.target.clone()
    }

    /// The index of folder `n`, opened on first use.
    pub(crate) fn dir(&mut self, n: u64) -> Result<&mut DirIndex> {
        if !self.txn.dirs.contains_key(&n) {
            self.file(n)?;
            let rec = &self.txn.files.get(&n).ok_or_else(|| not_found(n))?.rec;
            if rec.flags & IS_DIR == 0 {
                return Err(Error::unsupported("this item is not a folder"));
            }
            let (w, old_bitmap) = open_index(
                rec,
                n,
                self.index_source(),
                (self.cs, self.rs, u64::from(self.geo.index_block_size)),
                self.up.clone(),
            )?;
            self.txn.dirs.insert(
                n,
                DirIndex {
                    w,
                    adds: false,
                    removes: false,
                    old_bitmap,
                    name: "$I30".to_string(),
                    block: u64::from(self.geo.index_block_size),
                },
            );
        }
        self.txn.dirs.get_mut(&n).ok_or_else(|| not_found(n))
    }

    /// The `$INDEX_ROOT` value of an empty folder.
    fn empty_root(&self, n: u64, rec: &Rec) -> Result<Vec<u8>> {
        let store = RunsStore {
            source: self.index_source(),
            runs: Vec::new(),
            cluster_size: self.cs,
        };
        let mut w = IndexWriter::create(
            store,
            Collation::FileName,
            attr::FILE_NAME,
            usize::try_from(self.geo.index_block_size).unwrap_or(4096),
            self.vcn_unit(),
            self.up.clone(),
            self.root_limit(rec)?,
            n,
        )?;
        w.finish()?.root.ok_or_else(|| {
            other(
                STRUCTURE,
                Location::Object(n),
                "no root for an empty folder",
            )
        })
    }

    // ---- names ----

    pub(crate) fn plan_names(&mut self, parent: u64, long: &[u16]) -> Result<Plan> {
        let up = self.up.clone();
        let generate = self.dos_names;
        let d = self.dir(parent)?;
        let w = &mut d.w;
        dos::plan(long, generate, &up, &mut |cand| {
            Ok(w.find_folded(&name_key(cand))?.is_some())
        })
    }

    /// Adds the entries of `values` to folder `parent`.
    pub(crate) fn insert_names(
        &mut self,
        parent: u64,
        file_ref: u64,
        values: &[NameValue],
        shown: &str,
    ) -> Result<()> {
        let d = self.dir(parent)?;
        for v in values {
            match d.w.insert(Entry::file_name(file_ref, v.encode()))? {
                Insert::Added => {}
                Insert::Exists | Insert::FoldCollision => {
                    return Err(Error::AlreadyExists {
                        name: shown.to_owned(),
                    });
                }
            }
        }
        d.adds = true;
        Ok(())
    }

    /// Takes the entries of `values`, which are names of file `n`, out of
    /// folder `parent`. An entry of such a name that names another file is
    /// damage: nothing is written then.
    pub(crate) fn remove_entries(
        &mut self,
        parent: u64,
        n: u64,
        values: &[NameValue],
    ) -> Result<()> {
        let d = self.dir(parent)?;
        for v in values {
            let key = v.encode();
            if d.w.get(&key)?.is_some_and(|e| e.head & REF_MASK != n) {
                return Err(other(
                    STRUCTURE,
                    Location::Object(parent),
                    "a folder's entry names another file than the file's name says",
                ));
            }
            d.w.remove(&key)?;
        }
        d.removes = true;
        Ok(())
    }

    fn name_values(plan: &Plan, long: &[u16], base: &NameValue) -> Vec<NameValue> {
        let with = |namespace: u8, name: &[u16]| NameValue {
            namespace,
            name: name.to_vec(),
            ..base.clone()
        };
        match plan {
            Plan::NoDos => vec![with(dos::NO_DOS_NAMESPACE, long)],
            Plan::Combined => vec![with(dos::WIN32_AND_DOS, long)],
            Plan::Pair(short) => vec![with(dos::WIN32, long), with(dos::DOS, short)],
        }
    }

    /// Checks that `parent` is a folder that may take new items and returns
    /// its reference.
    pub(crate) fn parent_ref(&mut self, parent: u64) -> Result<u64> {
        let up = self.up.clone();
        let l = self.file(parent)?;
        if l.rec.flags & IS_DIR == 0 {
            return Err(Error::unsupported("the destination is not a folder"));
        }
        if let Some(why) = restriction(&l.rec, What::Create, &up) {
            return Err(refuse(why));
        }
        Ok(file_ref(parent, l.rec.seq))
    }

    fn alloc_record(&mut self) -> Result<(u64, u16)> {
        let (rs, cs) = (self.rs as u64, self.cs);
        let target = self.target.clone();
        let runs = self.mft_runs.clone();
        let mut seq_of = |m: u64| -> Result<u16> {
            let mut b = [0u8; 2];
            stream::read(
                &*target,
                &runs,
                cs,
                m.saturating_mul(rs).saturating_add(0x10),
                &mut b,
            )?;
            Ok(u16::from_le_bytes(b))
        };
        self.records.alloc(&mut seq_of)
    }

    // ---- data ----

    pub(crate) fn data_attr(&self, s: Stored) -> Attr {
        match s.resident {
            Some(bytes) => {
                let mut a = Attr::resident(attr::DATA, "", bytes);
                a.flags = s.flags;
                a
            }
            None => {
                let mut body = NonRes::new(s.runs, s.coverage, s.len, s.len);
                if s.flags != 0 {
                    body.compressed = Some(s.kept);
                    body.unit_shift = s.unit_shift;
                }
                let mut a = Attr::non_resident(attr::DATA, "", body);
                a.flags = s.flags;
                a
            }
        }
    }

    // ---- create ----

    pub(crate) fn new_item(&mut self, parent: u64, name: &str, item: New<'_>) -> Result<u64> {
        let New {
            is_dir,
            times,
            stored,
            si_attrs,
            reparse,
        } = item;
        let reparse_tag = match &reparse {
            Some(value) => crate::le::u32_at(value, 0)?,
            None => 0,
        };
        let long = names::validate(name)?;
        let pref = self.parent_ref(parent)?;
        self.txn.mutating = true;
        let sec = self.security_for(parent, is_dir)?;
        let plan = self.plan_names(parent, &long)?;
        let (n, seq) = self.alloc_record()?;
        let now = self.now();
        let created = ticks_of(times.created).unwrap_or(now);
        let modified = ticks_of(times.modified).unwrap_or(now);
        let t = [created, modified, now, now];
        let (alloc, real) = match &stored {
            Some(s) => (s.kept, s.len),
            None => (0, 0),
        };
        let base = NameValue {
            parent: pref,
            times: t,
            allocated: alloc,
            real,
            attrs: si_attrs
                | if is_dir {
                    attr::ATTR_DIRECTORY_INDEX
                } else {
                    0
                },
            reparse_tag,
            namespace: 1,
            name: long.clone(),
        };
        let values = Self::name_values(&plan, &long, &base);
        let mut rec = Rec::new(n, seq, if is_dir { IS_DIR } else { 0 });
        rec.add(Attr::resident(
            attr::STANDARD_INFORMATION,
            "",
            std_info_value(t, si_attrs, sec),
        ))?;
        for v in &values {
            rec.add(links::file_name_attr(v))?;
        }
        rec.links = u16::try_from(values.len()).unwrap_or(u16::MAX);
        if let Some(value) = reparse {
            rec.add(links::reparse_attr(value))?;
        }
        if is_dir {
            let root = self.empty_root(n, &rec)?;
            // A folder that is compressed says so on its index too (measured).
            let flags = if si_attrs & COMPRESSED != 0 {
                attr::FLAG_COMPRESSED
            } else {
                0
            };
            set_attr(
                &mut rec,
                attr::INDEX_ROOT,
                "$I30",
                flags,
                Value::Resident {
                    data: root,
                    indexed: 0,
                },
            )?;
        } else if let Some(s) = stored {
            let a = self.data_attr(s);
            rec.add(a)?;
        }
        self.insert_names(parent, file_ref(n, seq), &values, name)?;
        if self.usn.is_some() {
            let attrs = usn::win32_attrs(si_attrs, is_dir);
            let mk = |bit| Event {
                n,
                file_ref: file_ref(n, seq),
                parent: pref,
                attrs,
                name: long.clone(),
                bit,
            };
            self.usn_note(mk(reason::FILE_CREATE));
            if real > 0 {
                self.usn_note(mk(reason::DATA_EXTEND));
            }
        }
        let now_mod = now;
        {
            let p = self.file(parent)?;
            touch(&mut p.rec, now_mod, None);
        }
        self.txn.files.insert(
            n,
            Loaded {
                rec,
                exts: Vec::new(),
                list_runs: Vec::new(),
                deleted: false,
                prio: P_NEW,
            },
        );
        Ok(n)
    }

    pub(crate) fn do_create_dir(
        &mut self,
        parent: u64,
        name: &str,
        times: &NewTimes,
    ) -> Result<u64> {
        let compressed = self.parent_compressed(parent)? && self.cs <= data::MAX_COMPRESS_CLUSTER;
        self.new_item(
            parent,
            name,
            New {
                is_dir: true,
                times,
                stored: None,
                si_attrs: if compressed { COMPRESSED } else { 0 },
                reparse: None,
            },
        )
    }

    /// True when folder `parent` has the compressed attribute (new items in
    /// it inherit it).
    fn parent_compressed(&mut self, parent: u64) -> Result<bool> {
        let rec = &self.file(parent)?.rec;
        Ok(si_attributes(rec).is_some_and(|a| a & COMPRESSED != 0))
    }

    pub(crate) fn do_create_file(
        &mut self,
        parent: u64,
        name: &str,
        data: &mut dyn Read,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
        carry: &Carry<'_>,
    ) -> Result<u64> {
        let (len, times) = (carry.len, carry.times);
        // Fail on a bad name or a taken one before any data is read.
        let long = names::validate(name)?;
        self.parent_ref(parent)?;
        self.name_free(parent, &long, name)?;
        let compress = match carry.compress {
            Some(c) => c,
            None => self.parent_compressed(parent)?,
        } && self.cs <= data::MAX_COMPRESS_CLUSTER;
        // The room a resident value would have in a record with the usual
        // attributes (they are small: the record is rebuilt in `new_item`).
        let room = self.new_file_room(&long);
        let opts = data::DataOpts {
            holes: carry.holes,
            compress,
        };
        let stored = self.store_data(data, len, room, progress, &opts)?;
        let mut bits = carry.attributes.map_or(ARCHIVE, |a| a & SETTABLE);
        if compress {
            bits |= COMPRESSED;
        }
        if stored.is_sparse() {
            bits |= SPARSE_FILE;
        }
        self.new_item(
            parent,
            name,
            New {
                is_dir: false,
                times,
                stored: Some(stored),
                si_attrs: bits,
                reparse: None,
            },
        )
    }

    pub(crate) fn name_free(&mut self, parent: u64, long: &[u16], shown: &str) -> Result<()> {
        let d = self.dir(parent)?;
        if d.w.find_folded(&name_key(long))?.is_some() {
            return Err(Error::AlreadyExists {
                name: shown.to_owned(),
            });
        }
        Ok(())
    }

    /// Resident room of a new file's `$DATA`: the record without it.
    fn new_file_room(&self, long: &[u16]) -> usize {
        let mut r = Rec::new(FIRST_USER, 1, 0);
        let _ = r.add(Attr::resident(
            attr::STANDARD_INFORMATION,
            "",
            vec![0; 0x48],
        ));
        // A Win32 + DOS pair is the largest form.
        for ns in [dos::WIN32, dos::DOS] {
            let v = NameValue {
                parent: 0,
                times: [0; 4],
                allocated: 0,
                real: 0,
                attrs: 0,
                reparse_tag: 0,
                namespace: ns,
                name: if ns == dos::DOS {
                    vec![0; 12]
                } else {
                    long.to_vec()
                },
            };
            let _ = r.add(links::file_name_attr(&v));
        }
        r.resident_room(self.rs, 0).unwrap_or(0)
    }

    // ---- remove ----

    pub(crate) fn do_remove(&mut self, n: u64) -> Result<()> {
        let up = self.up.clone();
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Remove, &up) {
            return Err(refuse(why));
        }
        let names = links::names_of(&rec)?;
        // Which of several names the caller means is not known: `remove_name`.
        if links::name_count(&rec)? > 1 {
            return Err(refuse(
                "This file has several names (hard links): remove it by one of its names",
            ));
        }
        let main = names
            .iter()
            .find(|(_, v)| v.namespace != dos::DOS)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| other(STRUCTURE, Location::Object(n), "file has no name"))?;
        if rec.flags & IS_DIR != 0 && !self.dir(n)?.w.entries(1)?.is_empty() {
            return Err(Error::NotEmpty);
        }
        // The object id goes first, so that the delete is the close record.
        let id_goes = links::object_id(&rec).map(|_| reason::OBJECT_ID_CHANGE);
        for bit in id_goes.into_iter().chain([reason::FILE_DELETE]) {
            self.usn_note(Event {
                n,
                file_ref: file_ref(n, rec.seq),
                parent: main.parent,
                attrs: usn::win32_attrs(si_attributes(&rec).unwrap_or(0), rec.flags & IS_DIR != 0),
                name: main.name.clone(),
                bit,
            });
        }
        self.drop_view_entries(n, &rec)?;
        let mut by_parent: BTreeMap<u64, Vec<NameValue>> = BTreeMap::new();
        for (_, v) in names {
            by_parent.entry(v.parent & REF_MASK).or_default().push(v);
        }
        let now = self.now();
        for (parent, values) in by_parent {
            self.remove_entries(parent, n, &values)?;
            touch(&mut self.file(parent)?.rec, now, None);
        }
        self.txn.dirs.remove(&n);
        let l = self.file(n)?;
        l.deleted = true;
        l.prio = P_FREED;
        Ok(())
    }

    // ---- rename ----

    pub(crate) fn do_rename(&mut self, n: u64, new_parent: u64, new_name: &str) -> Result<()> {
        self.do_rename_one(n, None, new_parent, new_name)
    }

    /// Renames or moves `n`. `picked` is the folder and the stored name the
    /// caller reached it by: of a file with several names only that one (and
    /// its DOS partner) changes, and without it such a file is refused.
    pub(crate) fn do_rename_one(
        &mut self,
        n: u64,
        picked: Option<(u64, &[u16])>,
        new_parent: u64,
        new_name: &str,
    ) -> Result<()> {
        let up = self.up.clone();
        let long = names::validate(new_name)?;
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Rename, &up) {
            return Err(refuse(why));
        }
        let pref = self.parent_ref(new_parent)?;
        let several = links::name_count(&rec)? > 1;
        // The names that go, the new one taking their place.
        let gone: Vec<NameValue> = match picked {
            _ if !several => links::names_of(&rec)?.into_iter().map(|(_, v)| v).collect(),
            Some(_) if rec.flags & IS_DIR != 0 => {
                return Err(other(
                    STRUCTURE,
                    Location::Object(n),
                    "a folder has several names",
                ));
            }
            Some((parent, stored)) => {
                links::remove_name(&mut rec.clone(), parent, stored, &up)?.names
            }
            // Only `remove_name` and `rename_name` say which name is meant.
            None => {
                return Err(refuse(
                    "This file has several names (hard links): which one to rename is not known",
                ));
            }
        };
        let old = gone
            .iter()
            .find(|v| v.namespace != dos::DOS)
            .cloned()
            .ok_or_else(|| other(STRUCTURE, Location::Object(n), "file has no name"))?;
        let old_parent = old.parent & REF_MASK;
        if old_parent == new_parent && old.name == long {
            return Ok(());
        }
        // A folder cannot go into itself or below itself.
        if rec.flags & IS_DIR != 0 {
            let mut at = new_parent;
            for _ in 0..4096 {
                if at == n {
                    return Err(Error::unsupported("a folder cannot be moved into itself"));
                }
                if at == ROOT {
                    break;
                }
                // What a batch has staged comes first: a folder moved or made
                // in it is not on disk yet.
                let rec = match self.txn.files.get(&at) {
                    Some(l) => l.rec.clone(),
                    None => self.load_file(at)?.rec,
                };
                let up_ref = links::names_of(&rec)?
                    .into_iter()
                    .find(|(_, v)| v.namespace != dos::DOS)
                    .map(|(_, v)| v.parent & REF_MASK)
                    .ok_or_else(|| other(STRUCTURE, Location::Object(at), "folder has no name"))?;
                at = up_ref;
            }
        }
        if self.usn.is_some() {
            let attrs = usn::win32_attrs(si_attributes(&rec).unwrap_or(0), rec.flags & IS_DIR != 0);
            self.usn_note(Event {
                n,
                file_ref: file_ref(n, rec.seq),
                parent: old.parent,
                attrs,
                name: old.name.clone(),
                bit: reason::RENAME_OLD_NAME,
            });
            self.usn_note(Event {
                n,
                file_ref: file_ref(n, rec.seq),
                parent: pref,
                attrs,
                name: long.clone(),
                bit: reason::RENAME_NEW_NAME,
            });
        }
        let old_values = gone;
        let same = old_parent == new_parent;
        // Same folder: the old entries go first, so the new name may differ
        // from the old one only in case.
        if same {
            // A clash is found before anything is staged (a batch keeps the
            // staged work of a rename refused here). The item's own names do
            // not count.
            let own = old_values.iter().any(|v| {
                up.compare(v.name.iter().copied(), long.iter().copied())
                    == std::cmp::Ordering::Equal
            });
            if !own {
                self.name_free(new_parent, &long, new_name)?;
            }
            self.txn.mutating = true;
            self.remove_entries(old_parent, n, &old_values)?;
        } else {
            self.name_free(new_parent, &long, new_name)?;
            self.txn.mutating = true;
        }
        // A file has one short name among all its names (chkdsk reports a
        // second): a linked file's new name takes one only from the name it
        // replaces.
        let short = |v: &NameValue| matches!(v.namespace, dos::DOS | dos::WIN32_AND_DOS);
        let plan = if several && !old_values.iter().any(short) {
            dos::Plan::NoDos
        } else {
            self.plan_names(new_parent, &long)?
        };
        let mut base = current_name(
            &rec,
            &NameValue {
                parent: pref,
                namespace: 1,
                name: long.clone(),
                ..old.clone()
            },
        );
        if let Some(tag) = self.reparse_tag_of(&rec)? {
            base.attrs |= attr::ATTR_REPARSE;
            base.reparse_tag = tag;
        }
        let values = Self::name_values(&plan, &long, &base);
        self.insert_names(new_parent, file_ref(n, rec.seq), &values, new_name)?;
        if !same {
            self.remove_entries(old_parent, n, &old_values)?;
        }
        let now = self.now();
        {
            let l = self.file(n)?;
            // The other names of a linked file stay.
            if several {
                links::remove_name(&mut l.rec, old_parent, &old.name, &up)?;
            } else {
                l.rec.attrs.retain(|a| a.ty != attr::FILE_NAME);
            }
            for v in &values {
                l.rec.add(links::file_name_attr(v))?;
            }
            l.rec.links = u16::try_from(links::link_count(&l.rec)?).unwrap_or(u16::MAX);
            touch(&mut l.rec, now, None);
        }
        for p in [old_parent, new_parent] {
            touch(&mut self.file(p)?.rec, now, None);
        }
        Ok(())
    }

    // ---- overwrite ----

    pub(crate) fn do_overwrite(
        &mut self,
        n: u64,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let up = self.up.clone();
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Overwrite, &up) {
            return Err(refuse(why));
        }
        // A compressed file stays compressed (design §6.4).
        let compress = si_attributes(&rec).is_some_and(|a| a & COMPRESSED != 0);
        let now = self.now();
        let modified = ticks_of(times.modified).unwrap_or(now);
        let old_len = data_len(&rec);
        if old_len > 0 {
            self.usn_note_file(n, reason::DATA_TRUNCATION)?;
        }
        // Windows logs truncating writes as truncation and extend only (measured).
        if len > 0 {
            self.usn_note_file(n, reason::DATA_EXTEND)?;
        }
        self.rewrite(n, data, len, Some(modified), progress, compress)
    }

    /// Replaces the data of file `n` (new clusters, then the swap, the old
    /// ones freed with the commit). `modified` is the new modification time;
    /// `None` keeps the file's own (a change of attributes rewrites the data
    /// but is not a modification). `compress` is the flag the data is
    /// written with.
    pub(crate) fn rewrite(
        &mut self,
        n: u64,
        data: &mut dyn Read,
        len: u64,
        modified: Option<u64>,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
        compress: bool,
    ) -> Result<()> {
        let mut rec = self.file(n)?.rec.clone();
        let names = links::names_of(&rec)?;
        let mut old_runs = Vec::new();
        for a in &rec.attrs {
            if a.ty == attr::DATA
                && a.name.is_empty()
                && let Value::NonResident(nr) = &a.value
            {
                old_runs.extend(nr.runs.iter().filter(|r| r.lcn.is_some()).cloned());
            }
        }
        rec.attrs
            .retain(|a| !(a.ty == attr::DATA && a.name.is_empty()));
        let room = rec.resident_room(self.rs, 0)?;
        let opts = data::DataOpts {
            holes: &[],
            compress: compress && self.cs <= data::MAX_COMPRESS_CLUSTER,
        };
        let stored = self.store_data(data, len, room, progress, &opts)?;
        let (alloc, real) = (stored.kept, stored.len);
        // Plain, compressed or resident: never sparse (the new data has no holes).
        let sparse = if stored.is_sparse() { SPARSE_FILE } else { 0 };
        let a = self.data_attr(stored);
        let now = self.now();
        // The file's own record: new data, the size and times in every name.
        let mut values = Vec::new();
        for a_ in &mut rec.attrs {
            if a_.ty == attr::FILE_NAME
                && let Value::Resident { data, .. } = &mut a_.value
            {
                let mut v = NameValue::parse(data)?;
                v.allocated = alloc;
                v.real = real;
                v.attrs = (v.attrs & !SPARSE_FILE) | sparse;
                if let Some(m) = modified {
                    v.times[1] = m;
                }
                v.times[2] = now;
                v.times[3] = now;
                *data = v.encode();
                values.push(v);
            }
        }
        rec.add(a)?;
        set_si_attributes(&mut rec, |a| (a & !SPARSE_FILE) | sparse);
        touch_with(&mut rec, now, modified);
        // The entries duplicate the names: change them with the record.
        for (_, old) in &names {
            let parent = old.parent & REF_MASK;
            // Hard links may have the same name in two folders.
            let new = values
                .iter()
                .find(|v| {
                    v.namespace == old.namespace && v.name == old.name && v.parent == old.parent
                })
                .cloned()
                .ok_or_else(|| other(STRUCTURE, Location::Object(n), "name vanished"))?;
            let d = self.dir(parent)?;
            if !d
                .w
                .replace(Entry::file_name(file_ref(n, rec.seq), new.encode()))?
            {
                return Err(other(
                    STRUCTURE,
                    Location::Object(n),
                    "name has no index entry",
                ));
            }
            d.adds = true;
        }
        self.txn.free_runs.extend(old_runs);
        self.file(n)?.rec = rec;
        Ok(())
    }

    // ---- attributes ----

    /// Writes every name of file `n` (its `$FILE_NAME` values) into the
    /// indexes of the folders that hold them.
    fn sync_names(&mut self, n: u64) -> Result<()> {
        let rec = self.file(n)?.rec.clone();
        for (_, v) in links::names_of(&rec)? {
            let parent = v.parent & REF_MASK;
            let d = self.dir(parent)?;
            if !d
                .w
                .replace(Entry::file_name(file_ref(n, rec.seq), v.encode()))?
            {
                return Err(other(
                    STRUCTURE,
                    Location::Object(n),
                    "name has no index entry",
                ));
            }
            d.adds = true;
        }
        Ok(())
    }

    /// `set_attributes` (design §6.4): read-only, hidden, system, archive and
    /// compressed. Everything else the item has is kept. Compressing or
    /// uncompressing a file rewrites its data from `old` in this transaction;
    /// a folder only changes the flag that new items inherit.
    pub(crate) fn do_set_attributes(
        &mut self,
        n: u64,
        attrs: u32,
        old: Option<Arc<dyn BlockSource>>,
    ) -> Result<()> {
        let up = self.up.clone();
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Attributes, &up) {
            return Err(refuse(why));
        }
        let mask = SETTABLE | COMPRESSED;
        let old_si = si_attributes(&rec)
            .ok_or_else(|| other(STRUCTURE, Location::Object(n), "no standard information"))?;
        let new_si = (old_si & !mask) | (attrs & mask);
        if new_si == old_si {
            return Ok(());
        }
        let compressed = new_si & COMPRESSED != 0;
        let toggles = (old_si ^ new_si) & COMPRESSED != 0;
        let dir = rec.flags & IS_DIR != 0;
        if toggles && compressed && self.cs > data::MAX_COMPRESS_CLUSTER {
            return Err(Error::unsupported(
                "compression needs clusters of 4 KiB or less",
            ));
        }
        let encrypted = rec
            .attrs
            .iter()
            .any(|a| a.ty == attr::DATA && a.flags & attr::FLAG_ENCRYPTED != 0);
        if toggles && encrypted {
            return Err(refuse(
                "This file is encrypted (EFS): it cannot be compressed or uncompressed",
            ));
        }
        let now = self.now();
        {
            let l = self.file(n)?;
            set_si_attributes(&mut l.rec, |_| new_si);
            for a in &mut l.rec.attrs {
                // A resident file has nothing to rewrite: only its flag.
                if toggles
                    && !dir
                    && a.ty == attr::DATA
                    && a.name.is_empty()
                    && matches!(a.value, Value::Resident { .. })
                {
                    a.flags = (a.flags & !attr::FLAG_COMPRESSED)
                        | if compressed { attr::FLAG_COMPRESSED } else { 0 };
                }
                match (&mut a.value, a.ty) {
                    (Value::Resident { data, .. }, attr::FILE_NAME) => {
                        let mut v = NameValue::parse(data)?;
                        v.attrs = (v.attrs & !mask) | (new_si & mask);
                        *data = v.encode();
                    }
                    (_, attr::INDEX_ROOT) if toggles => {
                        a.flags = (a.flags & !attr::FLAG_COMPRESSED)
                            | if compressed { attr::FLAG_COMPRESSED } else { 0 };
                    }
                    _ => {}
                }
            }
            touch_with(&mut l.rec, now, None);
        }
        // Windows logs a compression change alone (measured).
        if toggles {
            self.usn_note_file(n, reason::COMPRESSION_CHANGE)?;
        }
        if (old_si ^ new_si) & !COMPRESSED != 0 {
            self.usn_note_file(n, reason::BASIC_INFO_CHANGE)?;
        }
        let has_clusters = rec.attrs.iter().any(|a| {
            a.ty == attr::DATA && a.name.is_empty() && matches!(a.value, Value::NonResident(_))
        });
        if toggles && !dir && has_clusters {
            let src = old.ok_or_else(|| refuse("the file's data could not be opened"))?;
            let mut reader = data::SourceRead::new(src);
            let len = reader.len();
            self.rewrite(
                n,
                &mut reader,
                len,
                None,
                &mut |_| ControlFlow::Continue(()),
                compressed,
            )
        } else {
            self.sync_names(n)
        }
    }

    /// `set_times`: the four dates of `$STANDARD_INFORMATION` and of the
    /// names, which the folders' indexes repeat. `None` leaves a date as it
    /// is, the record's change date included.
    pub(crate) fn do_set_times(&mut self, n: u64, times: &SetTimes) -> Result<()> {
        // In the order both attributes store them.
        let new = [times.created, times.modified, times.changed, times.accessed].map(ticks_of);
        if new.iter().all(Option::is_none) {
            return Ok(());
        }
        let up = self.up.clone();
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Attributes, &up) {
            return Err(refuse(why));
        }
        // From here a failure leaves a staged record that a batch cannot
        // take back on its own.
        self.txn.mutating = true;
        for a in &mut self.file(n)?.rec.attrs {
            match (&mut a.value, a.ty) {
                (Value::Resident { data, .. }, attr::STANDARD_INFORMATION)
                    if data.len() >= 0x20 =>
                {
                    for (at, t) in [0x00, 0x08, 0x10, 0x18].into_iter().zip(new) {
                        if let Some(t) = t {
                            put(data, at, &t.to_le_bytes());
                        }
                    }
                }
                (Value::Resident { data, .. }, attr::FILE_NAME) => {
                    let mut v = NameValue::parse(data)?;
                    for (old, t) in v.times.iter_mut().zip(new) {
                        *old = t.unwrap_or(*old);
                    }
                    *data = v.encode();
                }
                _ => {}
            }
        }
        self.usn_note_file(n, reason::BASIC_INFO_CHANGE)?;
        self.sync_names(n)
    }

    // ---- turning the staged changes into writes ----

    /// Encodes every changed folder index into its record and the writes of
    /// its blocks and bitmap (design §5.4).
    pub(crate) fn finish_indexes(&mut self) -> Result<()> {
        let before = self.txn.steps.len();
        let dirs: Vec<u64> = self.txn.dirs.keys().copied().collect();
        for n in dirs {
            let Some(d) = self.txn.dirs.remove(&n) else {
                continue;
            };
            self.finish_index(n, d)?;
        }
        for d in std::mem::take(&mut self.txn.secure_indexes) {
            self.finish_index(SECURE_RECORD, d)?;
        }
        // The blocks no record on disk reaches yet must be there before the
        // record that does: a drive may otherwise keep them in another order.
        let early: BTreeSet<u8> = self
            .txn
            .steps
            .iter()
            .skip(before)
            .map(|(p, _)| *p)
            .filter(|&p| p == P_NEW_BLOCKS || p == P_SECURE_BLOCKS)
            .collect();
        for p in early {
            self.txn.steps.push((p, Step::Flush));
        }
        Ok(())
    }

    /// Stages one changed index: its root into record `n`, its blocks and
    /// bitmap.
    fn finish_index(&mut self, n: u64, mut d: DirIndex) -> Result<()> {
        let cs = self.cs;
        let bs = d.block;
        let iname = d.name.clone();
        let i30: Vec<u16> = iname.encode_utf16().collect();
        if !d.adds && !d.removes {
            return Ok(());
        }
        let secure = n == SECURE_RECORD;
        let limit = if secure {
            secure_root_limit(self.rs)
        } else {
            let l = self.txn.files.get(&n).ok_or_else(|| not_found(n))?;
            root_limit_of(&l.rec, self.rs)?
        };
        d.w.fit_root(limit)?;
        // A block in two runs takes two writes, and a cut between them tears
        // it (clusters smaller than a block, on a fragmented volume).
        if cs < bs {
            let l = self.txn.files.get(&n).ok_or_else(|| not_found(n))?;
            let runs = merged(&l.rec, attr::INDEX_ALLOCATION, &i30).map(|m| m.runs);
            let split = |at: u64| {
                let in_cluster = |byte: u64| byte.checked_div(cs).unwrap_or(0);
                let (first, last) = (
                    in_cluster(at),
                    in_cluster(at.saturating_add(bs.saturating_sub(1))),
                );
                runs.iter().flatten().any(|r| {
                    first < r.vcn.saturating_add(r.len)
                        && r.vcn <= first
                        && last >= r.vcn.saturating_add(r.len)
                })
            };
            if d.w.changed_blocks().any(split) {
                d.w.write_aside();
            }
        }
        // A volume too full for a second copy of the changed blocks must still
        // be able to delete: that commit writes them in place. Anything that
        // adds fails with "no space" instead.
        if !d.adds {
            let blocks = d.w.aside_blocks()?;
            // One cluster more than the blocks need, for a bitmap outside the
            // record.
            if blocks > 0
                && blocks.saturating_mul(bs).div_ceil(cs).saturating_add(1)
                    > self.clusters.free_clusters()?
            {
                d.w.keep_in_place();
            }
        }
        let ch = d.w.finish()?;
        // `$Extend`'s view indexes: after the records, whatever changed.
        let view = iname == "$R" || iname == "$O";
        let prio = if view {
            P_VIEWS
        } else if d.adds {
            P_MODIFIED
        } else {
            P_REMOVES
        };
        // A folder made in this transaction (a batch fills it) has its blocks
        // on disk before its record: nothing points at either yet.
        let new_folder = self.txn.files.get(&n).is_some_and(|l| l.prio == P_NEW);
        let block_prio = match (secure, d.adds) {
            (true, _) => P_SECURE_BLOCKS,
            _ if new_folder || ch.aside => P_NEW_BLOCKS,
            _ if view => P_VIEWS,
            (false, true) => 10,
            (false, false) => P_REMOVES,
        };
        let loaded = self.txn.files.get_mut(&n).ok_or_else(|| not_found(n))?;
        let rec = &mut loaded.rec;
        if loaded.prio == P_MODIFIED {
            loaded.prio = prio;
        }
        // A compressed folder says so on its index root: keep the flags
        // the attributes already have.
        let keep = |rec: &Rec, ty: u32| rec.find(ty, &i30).map_or(0, |a| a.flags);
        if let Some(root) = ch.root {
            let flags = keep(rec, attr::INDEX_ROOT);
            set_attr(
                rec,
                attr::INDEX_ROOT,
                &iname,
                flags,
                Value::Resident {
                    data: root,
                    indexed: 0,
                },
            )?;
        }
        // `$INDEX_ALLOCATION`: grown to cover every block.
        let need_bytes = ch.blocks_total.saturating_mul(bs);
        let cur = merged(rec, attr::INDEX_ALLOCATION, &i30);
        let cur_real = cur.as_ref().map_or(0, |m| m.real);
        let mut runs = cur.map(|m| m.runs).unwrap_or_default();
        let have = clusters_of(&runs);
        let need = need_bytes.div_ceil(cs);
        let had_attr = rec.find(attr::INDEX_ALLOCATION, &i30).is_some();
        if need > have {
            // With an eighth to spare: a run for every commit that grows the
            // index would soon fill the record with its run list.
            // Whole blocks only, so that no block straddles two runs for it.
            let short = need.saturating_sub(have);
            let block = bs.div_ceil(cs).max(1);
            let spare = (have / 8)
                .checked_div(block)
                .unwrap_or(0)
                .saturating_mul(block);
            let new = match self.clusters.alloc(short.saturating_add(spare)) {
                Err(Error::NoSpace { .. }) => self.clusters.alloc(short)?,
                other => other?,
            };
            append_runs(&mut runs, have, &new);
        }
        if need > have || need_bytes > cur_real || (ch.blocks_total > 0 && !had_attr) {
            let attr_runs = runs.clone();
            let flags = keep(rec, attr::INDEX_ALLOCATION);
            set_attr(
                rec,
                attr::INDEX_ALLOCATION,
                &iname,
                flags,
                Value::NonResident(NonRes::new(
                    attr_runs,
                    clusters_of(&runs).saturating_mul(cs),
                    need_bytes,
                    need_bytes,
                )),
            )?;
        }
        let runs = Arc::new(runs);
        if let Some(bm) = ch.bitmap {
            let existing = merged(rec, attr::BITMAP, &i30);
            if existing.is_none()
                && bm.len() <= self.opts.resident_bitmap_max.unwrap_or(RESIDENT_BITMAP)
            {
                set_resident(rec, attr::BITMAP, &iname, bm)?;
            } else {
                let mut bruns = existing.map(|m| m.runs).unwrap_or_default();
                // The bitmap the record on disk points at is not written over:
                // the new one gets clusters of its own.
                if ch.aside {
                    self.txn.free_runs.append(&mut bruns);
                }
                let have = clusters_of(&bruns);
                let need = (bm.len() as u64).div_ceil(cs);
                if need > have {
                    let new = self.clusters.alloc(need.saturating_sub(have))?;
                    append_runs(&mut bruns, have, &new);
                }
                let len = bm.len() as u64;
                set_attr(
                    rec,
                    attr::BITMAP,
                    &iname,
                    0,
                    Value::NonResident(NonRes::new(
                        bruns.clone(),
                        clusters_of(&bruns).saturating_mul(cs),
                        len,
                        len,
                    )),
                )?;
                if ch.aside {
                    self.txn
                        .steps
                        .push((block_prio, Step::Runs(Arc::new(bruns), 0, bm)));
                    for b in ch.blocks {
                        self.txn
                            .steps
                            .push((block_prio, Step::Runs(runs.clone(), b.offset, b.bytes)));
                    }
                    return Ok(());
                }
                // Written over where it is: new bits set and freed bits still
                // set go first, the final bitmap goes after the record.
                let mut union = bm.clone();
                if d.old_bitmap.len() > union.len() {
                    union.resize(d.old_bitmap.len(), 0);
                }
                for (u, o) in union.iter_mut().zip(&d.old_bitmap) {
                    *u |= *o;
                }
                let bruns = Arc::new(bruns);
                let union_prio = match (secure, new_folder) {
                    (true, _) => 1,
                    (false, true) => P_NEW_BLOCKS,
                    (false, false) => 8,
                };
                self.txn
                    .steps
                    .push((union_prio, Step::Runs(bruns.clone(), 0, union)));
                self.txn.steps.push((35, Step::Runs(bruns, 0, bm)));
            }
        }
        for b in ch.blocks {
            self.txn
                .steps
                .push((block_prio, Step::Runs(runs.clone(), b.offset, b.bytes)));
        }
        Ok(())
    }

    /// Fits every changed file into records and stages their writes.
    pub(crate) fn place_files(&mut self) -> Result<()> {
        let files = std::mem::take(&mut self.txn.files);
        let up = self.up.clone();
        let (rs, cs) = (self.rs, self.cs);
        for (n, l) in files {
            if l.deleted {
                self.stage_delete(n, l)?;
                continue;
            }
            let Loaded {
                rec,
                exts,
                list_runs,
                prio,
                ..
            } = l;
            self.txn.free_runs.extend(list_runs.iter().cloned());
            let target = self.target.clone();
            let mruns = self.mft_runs.clone();
            let mut seq_of = |m: u64| -> Result<u16> {
                let mut b = [0u8; 2];
                stream::read(
                    &*target,
                    &mruns,
                    cs,
                    (m).saturating_mul(rs as u64).saturating_add(0x10),
                    &mut b,
                )?;
                Ok(u16::from_le_bytes(b))
            };
            let records = &mut self.records;
            let clusters = &mut self.clusters;
            let mut alloc_record = || records.alloc(&mut seq_of);
            let mut alloc_clusters = |c: u64| clusters.alloc(c);
            let mut p = Placement {
                record_size: rs,
                cluster_size: cs,
                upcase: &up,
                // Never an old extension record: the old layout stays whole
                // on disk until the base record, written in one piece, names
                // the new one. A crash leaves one layout or the other.
                reuse: Vec::new(),
                pin_first_extent: None,
                alloc_record: &mut alloc_record,
                alloc_clusters: &mut alloc_clusters,
            };
            let placed = record::place(rec, &mut p)?;
            if let Some(list) = placed.list {
                self.txn.steps.push((
                    prio.saturating_sub(1),
                    Step::Runs(Arc::new(list.runs), 0, list.bytes),
                ));
            }
            let mut recs = placed.records;
            if recs.is_empty() {
                return Err(other(
                    STRUCTURE,
                    Location::Object(n),
                    "placement gave no record",
                ));
            }
            let base = recs.remove(0);
            for r in recs {
                let bytes = r.encode(rs)?;
                self.txn.steps.push((prio, Step::Record(r.number, bytes)));
            }
            let bytes = base.encode(rs)?;
            self.txn.steps.push((prio, Step::Record(n, bytes)));
            for (old, _) in exts {
                self.stage_free_record(old)?;
            }
        }
        Ok(())
    }

    fn stage_free_record(&mut self, n: u64) -> Result<()> {
        let mut raw = self.read_raw(n)?;
        let mut r = Rec::parse(&mut raw, n)?;
        r.flags &= !IN_USE;
        r.links = 0;
        let bytes = r.encode(self.rs)?;
        self.txn.steps.push((P_FREED, Step::Record(n, bytes)));
        self.txn.free_records.push(n);
        Ok(())
    }

    fn stage_delete(&mut self, n: u64, l: Loaded) -> Result<()> {
        for a in &l.rec.attrs {
            if let Value::NonResident(nr) = &a.value {
                self.txn
                    .free_runs
                    .extend(nr.runs.iter().filter(|r| r.lcn.is_some()).cloned());
            }
        }
        self.txn.free_runs.extend(l.list_runs.iter().cloned());
        // The base record as it is on disk, not the merged one (which may not
        // fit a record).
        self.stage_free_record(n)?;
        for (m, _) in l.exts {
            self.stage_free_record(m)?;
        }
        Ok(())
    }
}

impl Vol {
    /// Checks a name without writing (the rename field and the drop use it).
    pub(crate) fn check_name(&mut self, parent: u64, name: &str) -> Result<()> {
        self.txn = super::engine::Txn::default();
        let r = (|| {
            let long = names::validate(name)?;
            self.parent_ref(parent)?;
            self.name_free(parent, &long, name)
        })();
        self.txn = super::engine::Txn::default();
        r
    }
}

/// Bytes of an `$INDEX_ROOT` value with only an end entry and its sub-node.
const EMPTY_ROOT: usize = 0x20 + 24;

/// How many bytes a folder's `$INDEX_ROOT` value may take in its record.
/// Named streams do not count against it: they move to extension records.
/// A record that overflows without them gives the root the room it has in an
/// extension record of its own.
pub(crate) fn root_limit_of(rec: &Rec, rs: usize) -> Result<usize> {
    let mut r = rec.clone();
    r.attrs
        .retain(|a| a.ty != attr::INDEX_ROOT && !(a.ty == attr::DATA && !a.name.is_empty()));
    let used = r.used_len(rs)?;
    let room = rs.saturating_sub(used).saturating_sub(0x20) & !7;
    // Too little for even a root that only points at a block (a long run list,
    // many names): the placement moves attributes to extension records.
    if room < EMPTY_ROOT {
        return Ok(rs.saturating_sub(0x80) & !7);
    }
    Ok(room)
}

/// Opens the `$I30` index of the folder record `rec` (number `n`) for
/// reading and writing, with the index bitmap as it is on disk.
/// `sizes` is `(cluster size, record size, index block size)`.
pub(crate) fn open_index(
    rec: &Rec,
    n: u64,
    source: Arc<dyn BlockSource>,
    sizes: (u64, usize, u64),
    up: Arc<Upcase>,
) -> Result<(IndexWriter<RunsStore>, Vec<u8>)> {
    open_named_index(rec, n, source, sizes, up, "$I30")
}

/// As [`open_index`] for the index `name` of the record (`$Q` of `$Quota`).
pub(crate) fn open_named_index(
    rec: &Rec,
    n: u64,
    source: Arc<dyn BlockSource>,
    sizes: (u64, usize, u64),
    up: Arc<Upcase>,
    name: &str,
) -> Result<(IndexWriter<RunsStore>, Vec<u8>)> {
    let limit = root_limit_of(rec, sizes.1)?;
    open_index_within(rec, n, source, sizes, up, name, limit)
}

/// As [`open_named_index`] with the bytes the root may take given.
pub(crate) fn open_index_within(
    rec: &Rec,
    n: u64,
    source: Arc<dyn BlockSource>,
    sizes: (u64, usize, u64),
    up: Arc<Upcase>,
    name: &str,
    limit: usize,
) -> Result<(IndexWriter<RunsStore>, Vec<u8>)> {
    let (cs, _, block) = sizes;
    let i30: Vec<u16> = name.encode_utf16().collect();
    let root = match rec.find(attr::INDEX_ROOT, &i30).map(|a| &a.value) {
        Some(Value::Resident { data, .. }) => data.clone(),
        _ => {
            return Err(other(
                STRUCTURE,
                Location::Object(n),
                "folder has no $INDEX_ROOT",
            ));
        }
    };
    let alloc = merged(rec, attr::INDEX_ALLOCATION, &i30);
    let (runs, blocks_total) = match &alloc {
        Some(a) => (a.runs.clone(), a.real.checked_div(block).unwrap_or(0)),
        None => (Vec::new(), 0),
    };
    let old_bitmap = match rec.find(attr::BITMAP, &i30).map(|a| &a.value) {
        Some(Value::Resident { data, .. }) => data.clone(),
        Some(Value::NonResident(_)) => {
            let m = merged(rec, attr::BITMAP, &i30)
                .ok_or_else(|| other(STRUCTURE, Location::Object(n), "index bitmap"))?;
            let len = usize::try_from(m.real)
                .ok()
                .filter(|l| *l <= 16 << 20)
                .ok_or_else(|| other(STRUCTURE, Location::Object(n), "index bitmap size"))?;
            let mut buf = vec![0u8; len];
            stream::read(&*source, &m.runs, cs, 0, &mut buf)?;
            buf
        }
        None => Vec::new(),
    };
    let unit = if block < cs { 512 } else { cs };
    let store = RunsStore {
        source,
        runs,
        cluster_size: cs,
    };
    let w = IndexWriter::open(
        store,
        &root,
        old_bitmap.clone(),
        blocks_total,
        unit,
        up,
        limit,
        n,
    )?;
    Ok((w, old_bitmap))
}
