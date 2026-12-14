// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `$Volume`'s `$VOLUME_INFORMATION`: the NTFS version and the volume flags.

use super::attr;
use super::le::{self, u8_at, u16_at};
use super::node::RawBody;
use super::{Ntfs, VOLUME_RECORD};
use atlas_fs_core::error::{Location, Result};

const STRUCTURE: &str = "NTFS $VOLUME_INFORMATION";

/// The volume is dirty (Windows did not shut it down, or a writer is working).
pub const FLAG_DIRTY: u16 = 0x0001;
/// Windows wants to resize the log file on the next mount.
pub const FLAG_RESIZE_LOG_FILE: u16 = 0x0002;
/// Windows wants to upgrade the volume on the next mount.
pub const FLAG_UPGRADE_ON_MOUNT: u16 = 0x0004;
/// The volume was mounted on Windows NT 4.
pub const FLAG_MOUNTED_ON_NT4: u16 = 0x0008;
/// A deletion of the USN journal is underway.
pub const FLAG_DELETE_USN_UNDERWAY: u16 = 0x0010;
/// Repair of the object ids is underway.
pub const FLAG_REPAIR_OBJECT_ID: u16 = 0x0020;
/// `chkdsk` is running on the volume (or was interrupted).
pub const FLAG_CHKDSK_UNDERWAY: u16 = 0x4000;
/// A `chkdsk` modified the volume.
pub const FLAG_MODIFIED_BY_CHKDSK: u16 = 0x8000;

/// What `$VOLUME_INFORMATION` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeState {
    /// NTFS major version (3 for every Windows since 2000).
    pub major: u8,
    /// NTFS minor version (1 for every Windows since XP).
    pub minor: u8,
    /// The `FLAG_*` bits.
    pub flags: u16,
}

impl VolumeState {
    /// Parses the value of a `$VOLUME_INFORMATION` attribute: 8 reserved
    /// bytes, the version and the flags.
    pub fn parse(value: &[u8]) -> Result<Self> {
        Ok(Self {
            major: u8_at(value, 8)?,
            minor: u8_at(value, 9)?,
            flags: u16_at(value, 10)?,
        })
    }

    /// True when `flag` is set.
    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }
}

impl Ntfs {
    /// The version and flags in `$Volume`'s `$VOLUME_INFORMATION`.
    pub fn volume_state(&self) -> Result<VolumeState> {
        let attrs = self.ctx().attributes(VOLUME_RECORD)?;
        let info = attrs
            .iter()
            .find(|a| a.ty == attr::VOLUME_INFORMATION && a.name.is_empty());
        match info.map(|a| &a.body) {
            Some(RawBody::Resident(v)) => VolumeState::parse(v),
            _ => Err(le::other(
                STRUCTURE,
                Location::Object(VOLUME_RECORD),
                "$Volume has no resident $VOLUME_INFORMATION",
            )),
        }
    }
}
