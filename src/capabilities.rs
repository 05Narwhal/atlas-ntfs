// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{
    Capabilities, Cell, Feature as F, Kind, Level as L, NameRule, NameUnit,
};

const NTFS_READ: &[Cell] = &[
    Cell::new(F::Browse, L::RealImages)
        .proof("release:NTFS")
        .note("Windows-made base volumes"),
    Cell::new(F::ReadData, L::RealImages).proof("release:NTFS"),
    Cell::new(F::Compression, L::Implemented).note("LZNT1"),
    Cell::new(F::AltStreams, L::Implemented).note("read as extended attributes"),
    Cell::new(F::SymLinks, L::Implemented).note("reported as stored, never followed"),
    Cell::new(F::HardLinks, L::Implemented),
    Cell::new(F::Acls, L::Partial).note(
        "raw security descriptors through FileSystem::security; not interpreted (lane N audits)",
    ),
    Cell::new(F::Encryption, L::NotSupported).note("EFS files report Unsupported"),
    Cell::new(F::Journal, L::Partial)
        .proof("test:finished_changes_are_redone_and_unfinished_ones_taken_back")
        .note("an unclean $LogFile is replayed in memory: six crash images Windows 11 made (writers paused during the copy, 2 MiB logs only) match its own recovery file for file; a version 1.1 log or an operation not measured is not replayed and Ntfs::log_status says so"),
];

const NTFS_WRITE: &[Cell] = &[
        Cell::new(F::Create, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Rename, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Remove, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Overwrite, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Check, L::RealImages).proof("release:NTFS").note("Windows chkdsk after its own replay; ntfsfix -n"),
        Cell::new(F::CrashSafety, L::Partial).proof("release:NTFS").note("25 cuts on a Windows-made base: chkdsk clean on 9, the other 16 clean after chkdsk /f /x (the $MFTMirr lags the $MFT)"),
        Cell::new(F::Acls, L::Partial).note("set_security exists; the audit decides which operations keep descriptors right (lane N)"),
        Cell::new(F::AltStreams, L::Partial).note("lane N audits create and remove of streams"),
        Cell::new(F::Journal, L::NotSupported).note("the writer adds no $LogFile records: it refuses an unclean log or hibernation and marks the volume dirty while it writes"),
        Cell::new(F::VerifyAfterWrite, L::Implemented).proof("test:a_copy_that_reads_back_wrong_stops_and_names_the_file").note("every file copied in is read back after the commit and compared with the source (Y5 A2, in the app's writer); a difference stops the job and names the file; on by default except NTFS on Windows"),
        Cell::new(F::RepairInWrite, L::NotSupported).note("contract in Y5 A1, engine work later"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] =
    &[
        Capabilities::new("ntfs", "NTFS", Kind::Filesystem, NTFS_READ, NTFS_WRITE)
            .crate_name("atlas-ntfs")
            .name_rule(
                NameRule::new(
                    255,
                    NameUnit::Utf16,
                    "UTF-16, case-insensitive through $UpCase",
                )
                .forbidden("NUL, slash, backslash, colon, and the Windows device names"),
            ),
    ];
