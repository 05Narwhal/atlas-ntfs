// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing NTFS (work in progress, Disk Atlas Y3 lane N).
//!
//! Built so far: the checks that come before any write ([`volume`]: the
//! refusals of a volume Disk Atlas will not write) and the `$LogFile` reader
//! they use ([`logfile`]). Nothing here writes a byte.

pub mod alloc;
pub mod dos;
pub mod index;
pub mod links;
pub mod logfile;
pub mod mft;
pub mod names;
pub mod record;
pub mod runs;
pub mod stream;
pub mod volume;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod index_tests;
#[cfg(test)]
mod measure_tests;
#[cfg(test)]
mod placement_tests;
#[cfg(test)]
mod volume_tests;
