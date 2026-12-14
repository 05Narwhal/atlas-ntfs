// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Named `$DATA` streams (design §6.1): `write_xattr` and `remove_xattr`.
//!
//! A replaced stream's new bytes go into the record or into new clusters;
//! the record (with its extension records in fresh slots) is the swap, and
//! the old clusters are freed after it is on disk. A stream is written plain,
//! also on a compressed file (the flag is per attribute).

use std::io::Read;
use std::ops::ControlFlow;

use super::data::DataOpts;
use super::engine::Vol;
use super::links;
use super::ops::{self, What, restriction};
use super::record::{Rec, Value};
use super::stream::refuse;
use super::usn::reason;
use crate::attr;
use crate::node::MAX_STREAMS;
use crate::runs::Run;
use atlas_fs_core::error::{Error, Result};

/// The stored name of the stream of `rec` called `name` in any case: the
/// exact name when there is one.
fn stored_name(rec: &Rec, name: &[u16], up: &crate::upcase::Upcase) -> Option<Vec<u16>> {
    if name.is_empty() {
        return None;
    }
    links::named_streams(rec)
        .find(|a| a.name == name)
        .or_else(|| {
            links::named_streams(rec).find(|a| {
                up.compare(a.name.iter().copied(), name.iter().copied())
                    .is_eq()
            })
        })
        .map(|a| a.name.clone())
}

/// The named streams of the record, each counted once.
fn stream_count(rec: &Rec) -> usize {
    links::named_streams(rec)
        .filter(|a| match &a.value {
            Value::Resident { .. } => true,
            Value::NonResident(n) => n.start_vcn == 0,
        })
        .count()
}

/// Takes every extent of the stream `name` out of the record: its clusters
/// and its length.
fn take_stream(rec: &mut Rec, name: &[u16]) -> (Vec<Run>, u64) {
    let (mut runs, mut len) = (Vec::new(), 0u64);
    for a in &rec.attrs {
        if a.ty != attr::DATA || a.name != name {
            continue;
        }
        match &a.value {
            Value::Resident { data, .. } => len = data.len() as u64,
            Value::NonResident(n) => {
                if n.start_vcn == 0 {
                    len = n.real;
                }
                runs.extend(n.runs.iter().filter(|r| r.lcn.is_some()).cloned());
            }
        }
    }
    rec.attrs
        .retain(|a| !(a.ty == attr::DATA && a.name == name));
    (runs, len)
}

impl Vol {
    /// Writes the stream `name` of file or folder `n`, replacing it if it is
    /// there (its stored name stays).
    pub(crate) fn do_write_xattr(
        &mut self,
        n: u64,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let up = self.up.clone();
        let wanted = links::validate_stream_name(name)?;
        let mut rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Streams, &up) {
            return Err(refuse(why));
        }
        let stored = stored_name(&rec, &wanted, &up);
        if stored.is_none() && stream_count(&rec) >= MAX_STREAMS {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "too many streams",
            });
        }
        let new_stream = stored.is_none();
        let units = stored.unwrap_or(wanted);
        let (old_runs, old_len) = take_stream(&mut rec, &units);
        let room = rec.resident_room(self.rs, units.len())?;
        let opts = DataOpts {
            holes: &[],
            compress: false,
        };
        // All clusters are taken before the first byte, so a full volume or a
        // cancel leaves the file as it was.
        let stored = self.store_data(data, len, room, progress, &opts)?;
        let mut a = self.data_attr(stored);
        a.name = units;
        rec.add(a)?;
        let now = self.now();
        // The file's modification date stays: a copy writes streams after it
        // set the dates.
        ops::touch_with(&mut rec, now, None);
        self.txn.mutating = true;
        self.txn.free_runs.extend(old_runs);
        self.file(n)?.rec = rec;
        // As Windows logs it: a new stream is added (measured: stream change,
        // close) and then written (named data extend, close).
        if new_stream {
            self.usn_note_file(n, reason::STREAM_CHANGE)?;
            if len > 0 {
                self.usn_note_file(n, reason::CLOSE)?;
            }
        } else if old_len > 0 {
            self.usn_note_file(n, reason::NAMED_DATA_TRUNCATION)?;
        }
        if len > 0 {
            self.usn_note_file(n, reason::NAMED_DATA_EXTEND)?;
        }
        Ok(())
    }

    /// Removes the stream `name` of file or folder `n`.
    pub(crate) fn do_remove_xattr(&mut self, n: u64, name: &str) -> Result<()> {
        let up = self.up.clone();
        let wanted: Vec<u16> = name.encode_utf16().collect();
        let mut rec = self.file(n)?.rec.clone();
        if let Some(why) = restriction(&rec, What::Streams, &up) {
            return Err(refuse(why));
        }
        let units = stored_name(&rec, &wanted, &up).ok_or(Error::NoSuchStream { node: n })?;
        let (old_runs, _) = take_stream(&mut rec, &units);
        let now = self.now();
        ops::touch_with(&mut rec, now, None);
        self.txn.mutating = true;
        self.txn.free_runs.extend(old_runs);
        self.file(n)?.rec = rec;
        self.usn_note_file(n, reason::STREAM_CHANGE)
    }
}
