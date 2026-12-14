// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Symbolic links and junctions (design §6.3), and the upkeep of
//! `$Extend`'s two view indexes: `$Reparse:$R` (every reparse point) and
//! `$ObjId:$O` (every object id, design §6.8).
//!
//! Neither key changes on a rename (both hold the file reference), so only
//! `create_link` adds and only `remove` takes out. The view indexes are
//! written after the records and before the folders that only lose entries.

use std::sync::Arc;

use super::engine::{DirIndex, Vol};
use super::links;
use super::ops::{self, New};
use super::record::{Rec, Value, align8, file_ref};
use super::stream;
use super::usn::reason;
use crate::attr;
use crate::le::other;
use crate::record::REF_MASK;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::fs::{LinkKind, NewTimes};

const STRUCTURE: &str = "NTFS write";
/// `FILE_ATTRIBUTE_ARCHIVE`: a file link carries it, a folder link does not
/// (measured).
const ARCHIVE: u32 = 0x20;

impl Vol {
    /// The view index `name` of record `n`, opened on first use.
    pub(super) fn view_index(&mut self, n: u64, name: &str) -> Result<&mut DirIndex> {
        if !self.txn.dirs.contains_key(&n) {
            self.file(n)?;
            let rec = &self
                .txn
                .files
                .get(&n)
                .ok_or(Error::NotFound { node: n })?
                .rec;
            let units: Vec<u16> = name.encode_utf16().collect();
            let block = match rec.find(attr::INDEX_ROOT, &units).map(|a| &a.value) {
                Some(Value::Resident { data, .. }) => crate::le::u32_at(data, 8)?,
                _ => {
                    return Err(other(
                        STRUCTURE,
                        Location::Object(n),
                        "a system index is missing",
                    ));
                }
            };
            let block = u64::from(block);
            if block == 0 || block > 1 << 16 || !block.is_power_of_two() {
                return Err(other(
                    STRUCTURE,
                    Location::Object(n),
                    "a system index has an unusual block size",
                ));
            }
            let (w, old_bitmap) = ops::open_named_index(
                rec,
                n,
                self.index_source(),
                (self.cs, self.rs, block),
                self.up.clone(),
                name,
            )?;
            self.txn.dirs.insert(
                n,
                DirIndex {
                    w,
                    adds: false,
                    removes: false,
                    old_bitmap,
                    name: name.to_owned(),
                    block,
                },
            );
        }
        self.txn.dirs.get_mut(&n).ok_or(Error::NotFound { node: n })
    }

    /// The tag of the record's `$REPARSE_POINT`, read from its clusters when
    /// it is not in the record.
    pub(crate) fn reparse_tag_of(&self, rec: &Rec) -> Result<Option<u32>> {
        if let Some(tag) = links::reparse_tag(rec) {
            return Ok(Some(tag));
        }
        let Some(nr) = ops::merged(rec, attr::REPARSE_POINT, &[]) else {
            return Ok(None);
        };
        if nr.real < 4 {
            return Ok(None);
        }
        let mut b = [0u8; 4];
        stream::read(&*Arc::clone(&self.target), &nr.runs, self.cs, 0, &mut b)?;
        Ok(Some(u32::from_le_bytes(b)))
    }

    /// Takes file `n` out of `$R` and `$O`, as it is about to go.
    pub(crate) fn drop_view_entries(&mut self, n: u64, rec: &Rec) -> Result<()> {
        let reference = file_ref(n, rec.seq);
        if let Some(index) = self.reparse_index
            && let Some(tag) = self.reparse_tag_of(rec)?
        {
            let d = self.view_index(index, "$R")?;
            if d.w.remove(&links::reparse_key(tag, reference))?.is_some() {
                d.removes = true;
            }
        }
        if let Some(index) = self.objid_index
            && let Some(id) = links::object_id(rec)
        {
            let d = self.view_index(index, "$O")?;
            // Only the entry that leads to this record.
            let ours = d
                .w
                .get(&id)?
                .is_some_and(|e| crate::le::u64_at(&e.data, 0).is_ok_and(|r| r & REF_MASK == n));
            if ours {
                d.w.remove(&id)?;
                d.removes = true;
            }
        }
        Ok(())
    }

    /// A symbolic link or junction `name` in `parent` holding `target` as
    /// given (design §6.3). A file link has an empty `$DATA`, a folder link
    /// and a junction an empty `$I30`.
    pub(crate) fn do_create_link(
        &mut self,
        parent: u64,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<u64> {
        let (value, is_dir) = match kind {
            LinkKind::Symlink { directory } => (links::symlink_value(target)?, directory),
            LinkKind::Junction => (links::junction_value(target)?, true),
        };
        // The value stays in a record (the reader takes it nowhere else):
        // at most what an extension record holds.
        if align8(value.len().saturating_add(0x18)) > self.rs.saturating_sub(0x40) {
            return Err(Error::InvalidName {
                reason: "the link target is too long".into(),
            });
        }
        let tag = crate::le::u32_at(&value, 0)?;
        let index = self
            .reparse_index
            .ok_or_else(|| Error::unsupported("this volume has no reparse index"))?;
        let attrs = attr::ATTR_REPARSE | if is_dir { 0 } else { ARCHIVE };
        let item = New {
            is_dir,
            times,
            stored: (!is_dir).then(|| ops::Stored::resident(Vec::new())),
            si_attrs: attrs,
            reparse: Some(value),
        };
        let n = self.new_item(parent, name, item)?;
        self.usn_note_file(n, reason::REPARSE_POINT_CHANGE)?;
        let seq = self.file(n)?.rec.seq;
        let d = self.view_index(index, "$R")?;
        match d.w.insert(links::reparse_entry(tag, file_ref(n, seq)))? {
            super::index::Insert::Added => {}
            _ => {
                return Err(other(
                    STRUCTURE,
                    Location::Object(index),
                    "the reparse index already names this record",
                ));
            }
        }
        d.adds = true;
        Ok(n)
    }
}
