// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing NTFS (Disk Atlas Y3 lane N).
//!
//! [`mount_writable`] mounts a volume for writing after every refusal of
//! [`volume`] (nothing is written by the mount). Operations run as
//! transactions ([`engine`]): they stage records, index changes and
//! allocations in memory, and one commit writes them in the order of design
//! §4.3. `$LogFile` is never written: the mount requires it clean and we add
//! no records. The volume's dirty bit is set until `close`.

pub mod alloc;
pub(crate) mod data;
pub mod dos;
pub mod engine;
mod fs_impl;
mod grow;
pub mod index;
mod link_ops;
pub mod links;
pub mod logfile;
pub mod lznt1;
pub mod mft;
pub mod names;
pub mod ops;
pub mod record;
mod repair;
mod reparse_ops;
pub mod runs;
pub mod stream;
mod stream_ops;
pub(crate) mod usn;
pub mod volume;
pub(crate) use volume::extend_children;

pub use engine::{NtfsWrite, WriteOptions, mount_writable};

#[cfg(test)]
mod batch_tests;
#[cfg(test)]
mod data_tests;
#[cfg(test)]
mod efs_tests;
#[cfg(test)]
pub(crate) mod engine_tests;
#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod index_tests;
#[cfg(test)]
mod measure_tests;
#[cfg(test)]
mod n1_tests;
#[cfg(test)]
mod n4_tests;
#[cfg(test)]
mod n7_tests;
#[cfg(test)]
mod placement_tests;
#[cfg(test)]
pub(crate) mod repair_tests;
#[cfg(test)]
mod split_tests;
#[cfg(test)]
mod times_tests;
#[cfg(test)]
mod usn_tests;
#[cfg(test)]
mod volume_tests;
#[cfg(test)]
mod windows_cuts_tests;
#[cfg(test)]
mod windows_tests;
#[cfg(test)]
mod z_tests;
