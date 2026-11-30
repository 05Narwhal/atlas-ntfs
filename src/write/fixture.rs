// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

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
//! | 185 | `$Extend\$Reparse:$R` |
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
const R_REPARSE: usize = 24;
const R_HIBER: usize = 25;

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
    pub extend_reparse: bool,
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
            extend_reparse: true,
            clear_clusters: Vec::new(),
            clear_records: Vec::new(),
            mirror_differs: false,
            mirror_usn_differs: false,
            backup_blank: false,
            no_backup: false,
            backup_fill: None,
            nonres_mft_bitmap: false,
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
            &u64::try_from(CLUSTERS * 2).unwrap().to_le_bytes(),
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
        let mut img = vec![0u8; CLUSTERS * CLUSTER + 512];
        let boot = self.boot_sector();
        put(&mut img, 0, &boot);
        if !self.no_backup && !self.backup_blank {
            put(&mut img, CLUSTERS * CLUSTER, &boot);
        }
        if self.no_backup {
            img.truncate(CLUSTERS * CLUSTER);
        }
        if let Some(fill) = self.backup_fill {
            img[CLUSTERS * CLUSTER..].fill(fill);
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
        if self.hiberfil.is_some() {
            used_records.push(R_HIBER);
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
        records[5] = Some(record(
            5,
            3,
            0,
            &[
                root_std_info(),
                resident(0x90, "$I30", &root_value(&root), 3),
            ],
        ));
        records[6] = plain(6, &[std_info(0x6), data(1, 36, 64, 2)]);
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
        records[10] = plain(10, &[std_info(0x6), data(128, 56, self.upcase_size, 2)]);
        let extend_entries = if self.extend_reparse {
            vec![
                entry(
                    u64::try_from(R_REPARSE).unwrap(),
                    Some(&file_name(11, "$Reparse", 3, 0, dir_attrs | 0x6)),
                    None,
                ),
                entry(0, None, None),
            ]
        } else {
            vec![entry(0, None, None)]
        };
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
                    nonresident(
                        0xA0,
                        "$R",
                        run_header(1, 1024),
                        &mapping_pairs(&[(1, Some(185))]),
                        2,
                    ),
                ],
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

/// The root's `$STANDARD_INFORMATION` in the 72-byte form with a security id
/// (every folder of a real volume has one).
fn root_std_info() -> Vec<u8> {
    let mut v = vec![0u8; 0x48];
    put(&mut v, 0x20, &6u32.to_le_bytes());
    put(&mut v, 0x34, &0x101u32.to_le_bytes());
    resident(0x10, "", &v, 0)
}
