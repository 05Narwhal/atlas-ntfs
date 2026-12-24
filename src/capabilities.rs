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
    Cell::new(F::Compression, L::GeneratedImages)
        .proof("test:a_compressed_file_reads_through_a_mounted_volume")
        .note("LZNT1"),
    Cell::new(F::AltStreams, L::GeneratedImages)
        .proof("test:streams_are_written_replaced_and_removed")
        .note("read as extended attributes"),
    Cell::new(F::SymLinks, L::GeneratedImages)
        .proof("test:links_to_paths_are_read_back_and_indexed")
        .note("reported as stored, never followed"),
    Cell::new(F::HardLinks, L::GeneratedImages)
        .proof("test:a_link_is_one_file_under_two_names"),
    Cell::new(F::Acls, L::RealImages)
        .proof("test:every_node_of_a_windows_made_volume_reads_back_a_valid_descriptor")
        .note("owner, group and every entry of the DACL and SACL are parsed (`security::Descriptor`); every item of a Windows-made volume with ACL folders reads back a valid descriptor, and `$Secure` is checked link by link; Properties shows them"),
    Cell::new(F::Encryption, L::RealImages)
        .proof("test:windows_made_efs_files_decrypt_to_the_recorded_hashes")
        .note("EFS (AES-256) files are listed and marked (`EntryFlags::ENCRYPTED`) and read, with their alternate streams, through a `KeyProvider` (a `.pfx` file with feature `pfx`; a provider can also be written over a certificate store, and Disk Atlas has a Windows one that has not been run yet): every file of a Windows-made volume decrypts to the SHA-256 Windows recorded before encrypting; ECC keys and files made with DESX or 3DES are not read; the entry of a recovery agent is tried and has not been tested on a real one; a copy leaves encrypted files out"),
    Cell::new(F::Journal, L::Partial)
        .proof("test:finished_changes_are_redone_and_unfinished_ones_taken_back")
        .note("an unclean $LogFile is replayed in memory: six crash images Windows 11 made (writers paused during the copy, 2 MiB logs only) match its own recovery file for file; a version 1.1 log (Windows 11 cannot make one, so none was measured) or an operation not measured is not replayed and Ntfs::log_status says so"),
];

const NTFS_WRITE: &[Cell] = &[
        Cell::new(F::Create, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Rename, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Remove, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Overwrite, L::RealDevices).proof("release:NTFS").note("on Windows, proven on a real device (Julian)"),
        Cell::new(F::Check, L::RealImages).proof("release:NTFS").note("Windows chkdsk after its own replay; ntfsfix -n"),
        Cell::new(F::CrashSafety, L::Partial).proof("release:NTFS").note("cuts on Windows-made bases, judged by chkdsk: 25 through file operations (clean on 9, the other 16 clean after chkdsk /f /x: the $MFTMirr lags the $MFT), 44 through splits and merges of a folder index and 16 through a growth of the $MFT (all clean, after chkdsk /f at most, which reconnects new files the cut left out of their folder and frees what the cut leaked; no name that was there before is lost); on a volume too full for a second copy of the index blocks a removal updates them in place and is not crash safe"),
        Cell::new(F::Acls, L::RealImages).proof("release:NTFS").note("a new item takes the parent\x27s inheritable entries; `set_security` for one item and below a folder; Windows chkdsk clean with no event 55 on the images where the engine wrote `$Secure` (s5-inherit, s5-root, s5b-set, s5b-push, s5b-cross); a copy inside the volume keeps owner and explicit entries and re-inherits (the app, Y5 N2); reading the descriptors back with `icacls` was a hand check (y3 hand-check row 6)"),
        Cell::new(F::Encryption, L::NotSupported).proof("test:nothing_is_written_into_an_encrypted_folder_and_an_encrypted_file_is_not_overwritten").note("EFS is never written: an encrypted file\x27s content and streams are not changed, nothing is made in an encrypted folder; renaming and removing them is allowed"),
        Cell::new(F::AltStreams, L::GeneratedImages).proof("test:streams_are_written_replaced_and_removed").note("named streams of files and folders are created, replaced and removed (up to 128 an item), with crash cuts for both; Windows chkdsk was clean after a copy that wrote one (Y5 N2c), and has not judged a removal"),
        Cell::new(F::Journal, L::NotSupported).note("the writer adds no $LogFile records: it refuses an unclean log or hibernation and marks the volume dirty while it writes"),
        Cell::new(F::VerifyAfterWrite, L::Implemented).proof("test:a_copy_that_reads_back_wrong_stops_and_names_the_file").note("every file copied in is read back after the commit and compared with the source (Y5 A2, in the app's writer); a difference stops the job and names the file; on by default except NTFS on Windows"),
        Cell::new(F::RepairInWrite, L::GeneratedImages)
            .proof("test:the_first_write_mends_the_space_maps_and_keeps_the_old_bytes")
            .note("clusters and MFT records marked used that nothing holds are freed, and ones in use that are marked free are marked used (`$Bitmap`, `$MFT:$BITMAP`), as chkdsk /f does, with a repair journal that keeps the old bytes first; nothing is repaired when anything else is wrong, and a volume whose space in use is marked free and cannot be repaired is then refused; `$MFTMirr` is not repaired (the mount refuses a mirror that disagrees), nor are system files' clusters marked free; judged by chkdsk on copies of two Windows-made volumes with the faults put in: repaired ones are clean; a cut during the repair leaves the faults it had, which chkdsk /f mends, and a later cut leaves what the same new file leaves without a repair (leaked clusters, unused security descriptors, an orphaned file), which chkdsk /f also mends; clusters BitLocker owns are never freed, and no repair under BitLocker has been judged by chkdsk"),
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
