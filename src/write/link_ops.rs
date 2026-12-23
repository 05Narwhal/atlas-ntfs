// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hard links (design §6.2): `link` and `remove_name`.
//!
//! A name is a `$FILE_NAME` in the file's record and an entry in a folder;
//! the record's link count is the number of `$FILE_NAME` attributes. What a
//! crash between the two leaves is a name one side lacks, which chkdsk
//! repairs: `link` writes the record first (the name before the entry that
//! leads to it), `remove_name` removes the entry first.

use super::dos;
use super::engine::Vol;
use super::links;
use super::names::{self, NameValue};
use super::ops::{self, What, restriction};
use super::record::{Rec, file_ref};
use super::stream::refuse;
use super::usn::{self, Event, reason};
use crate::le::other;
use crate::record::{IS_DIR, REF_MASK};
use atlas_fs_core::error::{Error, Location, Result};

const STRUCTURE: &str = "NTFS write";

/// The journal's record of a name that `n` gained or lost.
fn link_event(n: u64, rec: &Rec, name: &NameValue) -> Event {
    Event {
        n,
        file_ref: file_ref(n, rec.seq),
        parent: name.parent,
        attrs: usn::win32_attrs(ops::si_attributes(rec).unwrap_or(0), false),
        name: name.name.clone(),
        bit: reason::HARD_LINK_CHANGE,
    }
}
/// A record that gains a name is written before the folders' index blocks and
/// roots (design §4.3: a file's record before its parent's entry).
const P_GAINS_NAME: u8 = 9;
/// A record that loses a name is written after the entry is gone.
const P_LOSES_NAME: u8 = 35;

impl Vol {
    /// One more name, `name` in `new_parent`, for file `n`. The name has no
    /// DOS partner, also on a volume that makes them (measured: Windows).
    pub(crate) fn do_link(&mut self, n: u64, new_parent: u64, name: &str) -> Result<()> {
        let up = self.up.clone();
        let long = names::validate(name)?;
        let pref = self.parent_ref(new_parent)?;
        let mut rec = self.file(n)?.rec.clone();
        if rec.flags & IS_DIR != 0 {
            return Err(Error::unsupported("NTFS has no hard links to folders"));
        }
        if let Some(why) = restriction(&rec, What::Link, &up) {
            return Err(refuse(why));
        }
        let main = links::names_of(&rec)?
            .into_iter()
            .map(|(_, v)| v)
            .find(|v| v.namespace != dos::DOS)
            .ok_or_else(|| other(STRUCTURE, Location::Object(n), "file has no name"))?;
        self.name_free(new_parent, &long, name)?;
        let now = self.now();
        // The record changed: its change date, which the new name carries.
        ops::touch_with(&mut rec, now, None);
        let mut value = ops::current_name(
            &rec,
            &NameValue {
                parent: pref,
                namespace: dos::NO_DOS_NAMESPACE,
                name: long,
                ..main
            },
        );
        if let Some(tag) = self.reparse_tag_of(&rec)? {
            value.attrs |= crate::attr::ATTR_REPARSE;
            value.reparse_tag = tag;
        }
        // Past 1,024 names this is `NoSpace`.
        links::add_link(&mut rec, &value)?;
        self.txn.mutating = true;
        let reference = file_ref(n, rec.seq);
        // The record carries the new name, in the new folder.
        self.usn_note(link_event(n, &rec, &value));
        self.insert_names(new_parent, reference, std::slice::from_ref(&value), name)?;
        ops::touch_with(&mut self.file(new_parent)?.rec, now, Some(now));
        let l = self.file(n)?;
        l.rec = rec;
        l.prio = P_GAINS_NAME;
        Ok(())
    }

    /// The item the name `name` in folder `parent` is of, and the name as the
    /// folder's index stores it.
    fn named(&mut self, parent: u64, name: &str) -> Result<(u64, Vec<u16>)> {
        let long: Vec<u16> = name.encode_utf16().collect();
        let missing = || Error::NotFound { node: parent };
        if long.is_empty() || long.len() > crate::attr::MAX_NAME_UNITS {
            return Err(missing());
        }
        self.parent_ref(parent)?;
        let key = ops::name_key(&long);
        let d = self.dir(parent)?;
        // The exact name first: names may differ only in case.
        let entry = match d.w.get(&key)? {
            Some(e) => e,
            None => d.w.find_folded(&key)?.ok_or_else(missing)?,
        };
        let stored = NameValue::parse(&entry.key)?.name;
        let n = entry.head & REF_MASK;
        let rec = &self.file(n)?.rec;
        let seq = entry.head >> 48;
        if seq != 0 && seq != u64::from(rec.seq) {
            return Err(other(
                STRUCTURE,
                Location::Object(parent),
                "a folder's entry names an earlier use of a record",
            ));
        }
        Ok((n, stored))
    }

    /// Renames or moves the one name `name` in `parent`: a file's other names
    /// stay.
    pub(crate) fn do_rename_name(
        &mut self,
        parent: u64,
        name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<()> {
        let (n, stored) = self.named(parent, name)?;
        self.do_rename_one(n, Some((parent, &stored)), new_parent, new_name)
    }

    /// Removes the one name `name` in `parent` (and its DOS partner). The
    /// item and its data go with the last name.
    pub(crate) fn do_remove_name(&mut self, parent: u64, name: &str) -> Result<()> {
        let up = self.up.clone();
        let (n, stored) = self.named(parent, name)?;
        let rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Remove, &up) {
            return Err(refuse(why));
        }
        let mut new = rec.clone();
        let removed = links::remove_name(&mut new, parent, &stored, &up)?;
        if removed.remaining == 0 {
            return self.do_remove(n);
        }
        if rec.flags & IS_DIR != 0 {
            return Err(other(
                STRUCTURE,
                Location::Object(n),
                "a folder has several names",
            ));
        }
        let now = self.now();
        ops::touch_with(&mut new, now, None);
        self.txn.mutating = true;
        if let Some(gone) = removed.names.iter().find(|v| v.namespace != dos::DOS) {
            self.usn_note(link_event(n, &new, gone));
        }
        self.remove_entries(parent, n, &removed.names)?;
        ops::touch_with(&mut self.file(parent)?.rec, now, Some(now));
        let l = self.file(n)?;
        l.rec = new;
        l.prio = P_LOSES_NAME;
        Ok(())
    }
}
