// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A small NTFS 3.1 volume the writer's preflight accepts, with a knob for
//! each thing the preflight refuses. Built in memory for the unit tests.
//!
//! 1024-byte clusters (two 512-byte sectors), 1024-byte records, 4096-byte
//! index blocks, 512 clusters. Layout (logical clusters):
//!
//! | clusters | what |
//! |---|---|
//! | 0 | boot sector (`$Boot`) |
//! | 4 to 31 | `$MFT`, 28 records |
//! | 32 to 35 | `$MFTMirr`, records 0 to 3 |
//! | 36 | `$Bitmap` |
//! | 40 to 55 | `$LogFile`, 16 KiB |
//! | 56 to 183 | `$UpCase` |
//! | 184 | `$Secure:$SDS` |
//! | 185 | a stream of `$Extend\$Reparse` |
//!
//! After the last cluster comes the backup boot sector.

use std::sync::Arc;

use super::logfile::tests::page;
use crate::test_volume::{
    NonRes, entry, file_name, index_root, mapping_pairs, nonresident, put, record, resident,
    std_info, utf16,
};
use crate::{Ntfs, mount};
use atlas_fs_core::io::block::MemSource;

pub(crate) const CLUSTER: usize = 1024;
pub(crate) const CLUSTERS: usize = 512;
pub(crate) const MFT_RECORDS: usize = 28;
pub(crate) const MFT_AT: usize = 4 * CLUSTER;
const LOG_AT: usize = 40 * CLUSTER;
const UPCASE_AT: usize = 56 * CLUSTER;
/// Record numbers.
const R_OBJID: usize = 23;
const R_REPARSE: usize = 24;
const R_HIBER: usize = 25;
const R_USN: usize = 26;
const R_QUOTA: usize = 27;
/// `$J` of the journal fixture: 16 clusters from here.
const J_AT: i64 = 192;

/// What goes into the image.
#[derive(Clone)]
pub(crate) struct Fixture {
    pub major: u8,
    pub minor: u8,
    pub flags: u16,
    /// The first four bytes of `hiberfil.sys`; `None` for no such file.
    pub hiberfil: Option<[u8; 4]>,
    /// The whole `$LogFile` (16 KiB).
    pub log: Vec<u8>,
    pub upcase_table: bool,
    /// The real size `$UpCase`'s `$DATA` declares (131,072 for a good one).
    pub upcase_size: u64,
    pub secure: bool,
    /// `$Secure` with empty `$SII` and `$SDH` and an empty `$SDS`, so the
    /// writer can add descriptors.
    pub secure_indexes: bool,
    /// The root in the 48-byte form with this `$SECURITY_DESCRIPTOR`, as
    /// Windows' `format` leaves it.
    pub root_own: Option<Vec<u8>>,
    /// Logical clusters of the volume, a multiple of 8 and at least
    /// [`CLUSTERS`] (`$Secure:$SDS` alone takes 257 of them).
    pub clusters: usize,
    pub extend_reparse: bool,
    /// `$Extend\$ObjId` with an empty `$O` (record 23).
    pub obj_id: bool,
    /// Clusters whose `$Bitmap` bit is cleared.
    pub clear_clusters: Vec<usize>,
    /// Records whose `$MFT:$BITMAP` bit is cleared.
    pub clear_records: Vec<usize>,
    /// Flip a byte of `$MFTMirr` record 1.
    pub mirror_differs: bool,
    /// Give `$MFTMirr` record 1 another update sequence number (same content).
    pub mirror_usn_differs: bool,
    /// Zero the backup boot sector instead of copying the boot sector.
    pub backup_blank: bool,
    /// Leave the backup boot sector out of the image.
    pub no_backup: bool,
    /// Fill the backup boot sector with this byte (BitLocker fills it with
    /// `0x57`).
    pub backup_fill: Option<u8>,
    /// `$MFT:$BITMAP` in its own cluster (the layout Windows writes).
    pub nonres_mft_bitmap: bool,
    /// A change journal: `(maximum size, allocation delta)` in bytes, `$J`
    /// with one delta allocated and no records.
    pub journal: Option<(u64, u64)>,
    /// Quota tracking: the flags of the defaults entry of `$Quota:$Q`.
    pub quota: Option<u32>,
}

pub(crate) fn clean_log() -> Vec<u8> {
    let mut v = page(b"RSTR", 2, 0, 2);
    v.extend_from_slice(&page(b"RSTR", 1, 0, 2));
    v.resize(16 * CLUSTER, 0xFF);
    v
}

impl Default for Fixture {
    fn default() -> Self {
        Self {
            major: 3,
            minor: 1,
            flags: 0,
            hiberfil: None,
            log: clean_log(),
            upcase_table: true,
            upcase_size: 131_072,
            secure: true,
            secure_indexes: false,
            root_own: None,
            clusters: CLUSTERS,
            extend_reparse: true,
            obj_id: false,
            clear_clusters: Vec::new(),
            clear_records: Vec::new(),
            mirror_differs: false,
            mirror_usn_differs: false,
            backup_blank: false,
            no_backup: false,
            backup_fill: None,
            nonres_mft_bitmap: false,
            journal: None,
            quota: None,
        }
    }
}

fn run_header(clusters: u64, size: u64) -> NonRes {
    NonRes {
        start_vcn: 0,
        last_vcn: clusters.saturating_sub(1),
        allocated: clusters * 1024,
        real: size,
        init: size,
        flags: 0,
    }
}

fn data(clusters: u64, lcn: i64, size: u64, id: u16) -> Vec<u8> {
    nonresident(
        0x80,
        "",
        run_header(clusters, size),
        &mapping_pairs(&[(clusters, Some(lcn))]),
        id,
    )
}

fn root_value(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut v = index_root(entries, false);
    put(&mut v, 8, &4096u32.to_le_bytes());
    v
}

impl Fixture {
    fn boot_sector(&self) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        put(&mut s, 3, b"NTFS    ");
        put(&mut s, 0x0B, &512u16.to_le_bytes());
        s[0x0D] = 2;
        put(
            &mut s,
            0x28,
            &u64::try_from(self.clusters * 2).unwrap().to_le_bytes(),
        );
        put(&mut s, 0x30, &4u64.to_le_bytes());
        put(&mut s, 0x38, &32u64.to_le_bytes());
        s[0x40] = 1; // one cluster per record
        s[0x44] = 4; // four clusters per index block
        put(&mut s, 0x48, &0x1122_3344_5566_7788u64.to_le_bytes());
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    /// The image.
    pub(crate) fn build(&self) -> Vec<u8> {
        let mut img = vec![0u8; self.clusters * CLUSTER + 512];
        let boot = self.boot_sector();
        put(&mut img, 0, &boot);
        if !self.no_backup && !self.backup_blank {
            put(&mut img, self.clusters * CLUSTER, &boot);
        }
        if self.no_backup {
            img.truncate(self.clusters * CLUSTER);
        }
        if let Some(fill) = self.backup_fill {
            img[self.clusters * CLUSTER..].fill(fill);
        }

        put(&mut img, LOG_AT, &self.log);
        if self.upcase_table {
            for u in 0..=0xFFFFusize {
                let folded = if (0x61..=0x7A).contains(&u) {
                    u - 0x20
                } else {
                    u
                };
                put(
                    &mut img,
                    UPCASE_AT + u * 2,
                    &u16::try_from(folded).unwrap().to_le_bytes(),
                );
            }
        }
        // $Bitmap: clusters 0 to 185 in use.
        let last_used = if self.nonres_mft_bitmap { 186 } else { 185 };
        for c in 0..=last_used {
            img[36 * CLUSTER + c / 8] |= 1 << (c % 8);
        }
        for &c in &self.clear_clusters {
            img[36 * CLUSTER + c / 8] &= !(1 << (c % 8));
        }

        let dir_attrs = 0x1000_0000;
        let mut used_records: Vec<usize> = (0..=11).collect();
        used_records.push(R_REPARSE);
        if self.obj_id {
            used_records.push(R_OBJID);
        }
        if self.hiberfil.is_some() {
            used_records.push(R_HIBER);
        }
        if self.journal.is_some() {
            used_records.push(R_USN);
        }
        if self.quota.is_some() {
            used_records.push(R_QUOTA);
        }
        let mut mft_bits = vec![0u8; 4];
        for &r in &used_records {
            if !self.clear_records.contains(&r) {
                mft_bits[r / 8] |= 1 << (r % 8);
            }
        }

        put(&mut img, 186 * CLUSTER, &mft_bits);
        let mut records: Vec<Option<Vec<u8>>> = vec![None; MFT_RECORDS];
        let plain = |n: u32, attrs: &[Vec<u8>]| Some(record(n, 1, 0, attrs));
        records[0] = plain(
            0,
            &[
                std_info(0x6),
                data(
                    u64::try_from(MFT_RECORDS).unwrap(),
                    4,
                    u64::try_from(MFT_RECORDS * CLUSTER).unwrap(),
                    2,
                ),
                if self.nonres_mft_bitmap {
                    nonresident(
                        0xB0,
                        "",
                        run_header(1, 4),
                        &mapping_pairs(&[(1, Some(186))]),
                        3,
                    )
                } else {
                    resident(0xB0, "", &mft_bits, 3)
                },
            ],
        );
        records[1] = plain(1, &[std_info(0x6), data(4, 32, 4096, 2)]);
        records[2] = plain(2, &[std_info(0x6), data(16, 40, 16 * 1024, 2)]);
        let mut info = vec![0u8; 12];
        info[8] = self.major;
        info[9] = self.minor;
        put(&mut info, 10, &self.flags.to_le_bytes());
        records[3] = plain(
            3,
            &[
                std_info(0x6),
                resident(0x60, "", &utf16("ATLAS"), 1),
                resident(0x70, "", &info, 2),
            ],
        );
        records[4] = plain(4, &[std_info(0x6)]);
        // The root: `$Extend`, `$Secure` and perhaps `hiberfil.sys`.
        let key = |name: &str, size: u64, attrs: u32| file_name(5, name, 3, size, attrs);
        let mut root = vec![
            entry(11, Some(&key("$Extend", 0, dir_attrs | 0x6)), None),
            entry(9, Some(&key("$Secure", 0, 0x6)), None),
        ];
        if self.hiberfil.is_some() {
            root.push(entry(
                u64::try_from(R_HIBER).unwrap(),
                Some(&key("hiberfil.sys", 4, 0x26)),
                None,
            ));
        }
        root.push(entry(0, None, None));
        let mut root_attrs = match &self.root_own {
            Some(own) => vec![std_info(0x6), resident(0x50, "", own, 4)],
            // With indexes the root starts with no id: `$Secure` holds none.
            None => vec![root_std_info(if self.secure_indexes { 0 } else { 0x101 })],
        };
        root_attrs.push(resident(0x90, "$I30", &root_value(&root), 3));
        records[5] = Some(record(5, 3, 0, &root_attrs));
        records[6] = plain(
            6,
            &[
                std_info(0x6),
                data(1, 36, u64::try_from(self.clusters / 8).unwrap(), 2),
            ],
        );
        records[7] = plain(7, &[std_info(0x6), data(1, 0, 1024, 2)]);
        records[8] = plain(8, &[std_info(0x6)]);
        if self.secure {
            records[9] = plain(
                9,
                &[
                    std_info(0x6),
                    nonresident(
                        0x80,
                        "$SDS",
                        run_header(1, 256),
                        &mapping_pairs(&[(1, Some(184))]),
                        2,
                    ),
                ],
            );
        }
        if self.secure_indexes {
            records[9] = plain(
                9,
                &[
                    std_info(0x6),
                    nonresident(
                        0x80,
                        "$SDS",
                        run_header(1, 0),
                        &mapping_pairs(&[(1, Some(184))]),
                        2,
                    ),
                    resident(0x90, "$SDH", &empty_view_root(0x12), 3),
                    resident(0x90, "$SII", &empty_view_root(0x10), 4),
                ],
            );
        }
        records[10] = plain(10, &[std_info(0x6), data(128, 56, self.upcase_size, 2)]);
        let mut extend_entries = Vec::new();
        if self.obj_id {
            extend_entries.push(entry(
                u64::try_from(R_OBJID).unwrap(),
                Some(&file_name(11, "$ObjId", 3, 0, 0x6)),
                None,
            ));
            records[R_OBJID] = Some(record(
                u32::try_from(R_OBJID).unwrap(),
                1,
                0,
                &[
                    std_info(0x6),
                    resident(0x90, "$O", &empty_view_root(0x13), 2),
                ],
            ));
        }
        if self.quota.is_some() {
            extend_entries.push(entry(
                u64::try_from(R_QUOTA).unwrap(),
                Some(&file_name(11, "$Quota", 3, 0, 0x6)),
                None,
            ));
        }
        if self.extend_reparse {
            extend_entries.push(entry(
                u64::try_from(R_REPARSE).unwrap(),
                Some(&file_name(11, "$Reparse", 3, 0, dir_attrs | 0x6)),
                None,
            ));
        }
        if self.journal.is_some() {
            extend_entries.push(entry(
                u64::try_from(R_USN).unwrap(),
                Some(&file_name(11, "$UsnJrnl", 3, 0, 0x6)),
                None,
            ));
        }
        extend_entries.push(entry(0, None, None));
        records[11] = Some(record(
            11,
            3,
            0,
            &[
                std_info(0x6),
                resident(0x90, "$I30", &root_value(&extend_entries), 3),
            ],
        ));
        if self.extend_reparse {
            records[R_REPARSE] = Some(record(
                24,
                1,
                0,
                &[
                    std_info(0x6),
                    // Not a thing a volume has: a stream, so that a metadata
                    // file of `$Extend` owns a cluster (the preflight's test).
                    nonresident(
                        0x80,
                        "held",
                        run_header(1, 1024),
                        &mapping_pairs(&[(1, Some(185))]),
                        2,
                    ),
                    resident(0x90, "$R", &empty_view_root(0x13), 3),
                ],
            ));
        }
        if let Some((max, delta)) = self.journal {
            let clusters = (delta / 1024).max(1);
            let mut m = Vec::new();
            m.extend_from_slice(&max.to_le_bytes());
            m.extend_from_slice(&delta.to_le_bytes());
            m.extend_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
            m.extend_from_slice(&0u64.to_le_bytes());
            let mut h = run_header(clusters, 0);
            h.flags = 0x8000;
            records[R_USN] = Some(record(
                26,
                1,
                0,
                &[
                    std_info(0x6),
                    resident(0x80, "$Max", &m, 2),
                    nonresident(0x80, "$J", h, &mapping_pairs(&[(clusters, Some(J_AT))]), 3),
                ],
            ));
            for c in 0..usize::try_from(clusters).unwrap() {
                let bit = usize::try_from(J_AT).unwrap() + c;
                img[36 * CLUSTER + bit / 8] |= 1 << (bit % 8);
            }
        }
        if let Some(flags) = self.quota {
            let mut d = vec![0u8; 0x30];
            d[0..4].copy_from_slice(&2u32.to_le_bytes());
            d[4..8].copy_from_slice(&flags.to_le_bytes());
            let mut e = vec![0u8; 0x48];
            e[0..2].copy_from_slice(&0x14u16.to_le_bytes());
            e[2..4].copy_from_slice(&0x30u16.to_le_bytes());
            e[8..10].copy_from_slice(&0x48u16.to_le_bytes());
            e[10..12].copy_from_slice(&4u16.to_le_bytes());
            e[16..20].copy_from_slice(&1u32.to_le_bytes());
            e[20..68].copy_from_slice(&d);
            let mut end = vec![0u8; 16];
            end[8..10].copy_from_slice(&16u16.to_le_bytes());
            end[12..14].copy_from_slice(&2u16.to_le_bytes());
            let body = [e, end].concat();
            let mut root = vec![0u8; 0x20];
            root[4..8].copy_from_slice(&0x10u32.to_le_bytes());
            root[8..12].copy_from_slice(&4096u32.to_le_bytes());
            root[12] = 1;
            root[0x10..0x14].copy_from_slice(&0x10u32.to_le_bytes());
            let total = u32::try_from(0x10 + body.len()).unwrap();
            root[0x14..0x18].copy_from_slice(&total.to_le_bytes());
            root[0x18..0x1C].copy_from_slice(&total.to_le_bytes());
            root.extend_from_slice(&body);
            records[R_QUOTA] = Some(record(
                27,
                1,
                0,
                &[std_info(0x6), resident(0x90, "$Q", &root, 2)],
            ));
        }
        if let Some(tag) = self.hiberfil {
            records[R_HIBER] = plain(25, &[std_info(0x26), resident(0x80, "", &tag, 1)]);
        }
        for (n, r) in records.iter().enumerate() {
            if let Some(r) = r {
                put(&mut img, MFT_AT + n * CLUSTER, r);
            }
        }
        // `$MFTMirr`: records 0 to 3.
        let mirror = img[MFT_AT..MFT_AT + 4 * CLUSTER].to_vec();
        put(&mut img, 32 * CLUSTER, &mirror);
        if self.mirror_usn_differs {
            let rec = 32 * CLUSTER + CLUSTER;
            for at in [0x30, 510, 1022] {
                put(&mut img, rec + at, &0x9999u16.to_le_bytes());
            }
        }
        if self.mirror_differs {
            // Inside record 1's `$STANDARD_INFORMATION` time, clear of the
            // fixup bytes.
            img[32 * CLUSTER + CLUSTER + 0x60] ^= 0xFF;
        }
        img
    }

    /// The volume, mounted read-only.
    pub(crate) fn mount(&self) -> Ntfs {
        mount(Arc::new(MemSource::new(self.build()))).expect("the fixture mounts")
    }
}

/// An `$INDEX_ROOT` value of a view index with no entries.
fn empty_view_root(collation: u32) -> Vec<u8> {
    let mut root = vec![0u8; 0x20];
    put(&mut root, 4, &collation.to_le_bytes());
    put(&mut root, 8, &4096u32.to_le_bytes());
    root[12] = 4;
    put(&mut root, 0x10, &0x10u32.to_le_bytes());
    put(&mut root, 0x14, &0x20u32.to_le_bytes());
    put(&mut root, 0x18, &0x20u32.to_le_bytes());
    let mut end = [0u8; 16];
    end[8..10].copy_from_slice(&16u16.to_le_bytes());
    end[12..14].copy_from_slice(&2u16.to_le_bytes());
    root.extend_from_slice(&end);
    root
}

/// The root's `$STANDARD_INFORMATION` in the 72-byte form with a security id
/// (every folder of a real volume has one).
fn root_std_info(id: u32) -> Vec<u8> {
    let mut v = vec![0u8; 0x48];
    put(&mut v, 0x20, &6u32.to_le_bytes());
    put(&mut v, 0x34, &id.to_le_bytes());
    resident(0x10, "", &v, 0)
}
