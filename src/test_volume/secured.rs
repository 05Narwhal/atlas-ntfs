// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The standard test volume with a `$Secure` file and security ids on some of
//! its files.

use super::{
    Built, CLUSTER, HELLO, MFT_LCN, NonRes, R_DOCS, RECORD, UNIX_SECONDS, build, entry, file_name,
    filetime, index_root, indx_block, mapping_pairs, nonresident, put, record, resident,
};
use crate::security::{SDS_MIRROR, hash, tests::volume_descriptors};

/// Where `secured()` puts the first copy of `$SDS` (2 clusters), its mirror,
/// and the two `INDX` blocks of `$SII`.
pub const SDS_LCN: usize = 120;
pub const SDS_MIRROR_LCN: usize = 122;
pub const SII_LCN: usize = 124;
/// The security ids `secured()` defines.
pub const SEC_ADMINS: u32 = 0x100;
pub const SEC_PROTECTED: u32 = 0x101;
pub const SEC_NULL_DACL: u32 = 0x102;
/// An id whose `$SII` entry points past the end of `$SDS`.
pub const SEC_PAST_END: u32 = 0x103;
/// An id whose `$SII` entry holds another id.
pub const SEC_WRONG_ID: u32 = 0x104;
/// An id `$SII` does not have.
pub const SEC_UNKNOWN: u32 = 0x999;

/// A `$STANDARD_INFORMATION` of the NTFS 3.0 form, with a security id.
fn std_info_v3(attrs: u32, security_id: u32) -> Vec<u8> {
    let mut v = vec![0u8; 0x48];
    let t = filetime(UNIX_SECONDS);
    put(&mut v, 0, &(t - 20_000_000).to_le_bytes());
    put(&mut v, 8, &t.to_le_bytes());
    put(&mut v, 0x10, &t.to_le_bytes());
    put(&mut v, 0x18, &(t + 10_000_000).to_le_bytes());
    put(&mut v, 0x20, &attrs.to_le_bytes());
    put(&mut v, 0x34, &security_id.to_le_bytes());
    resident(0x10, "", &v, 0)
}

/// An entry of a view index with a `u32` key and `data`.
fn view_entry(key: u32, data: &[u8], sub: Option<u64>) -> Vec<u8> {
    let len = 0x14 + data.len() + if sub.is_some() { 8 } else { 0 };
    let mut e = vec![0u8; len];
    put(&mut e, 0, &0x14u16.to_le_bytes());
    put(&mut e, 2, &u16::try_from(data.len()).unwrap().to_le_bytes());
    put(&mut e, 8, &u16::try_from(len).unwrap().to_le_bytes());
    put(&mut e, 10, &4u16.to_le_bytes());
    put(&mut e, 12, &u16::from(sub.is_some()).to_le_bytes());
    put(&mut e, 16, &key.to_le_bytes());
    put(&mut e, 0x14, data);
    if let Some(s) = sub {
        put(&mut e, len - 8, &s.to_le_bytes());
    }
    e
}

/// `$SII` data: hash, id, offset in `$SDS`, length.
fn sii_data(hash: u32, id: u32, offset: u64, length: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&hash.to_le_bytes());
    d.extend_from_slice(&id.to_le_bytes());
    d.extend_from_slice(&offset.to_le_bytes());
    d.extend_from_slice(&length.to_le_bytes());
    d
}

fn lcn(n: usize) -> Option<i64> {
    Some(i64::try_from(n).unwrap())
}

/// The standard volume with `$Secure` (record 9) and security ids on some
/// files: `hello.txt` has [`SEC_ADMINS`], `docs` [`SEC_PROTECTED`], `zed.txt`
/// [`SEC_NULL_DACL`], `init.bin` [`SEC_PAST_END`], `secret.sys`
/// [`SEC_WRONG_ID`] and `alpha.txt` [`SEC_UNKNOWN`]; `big.bin` keeps the old
/// form of `$STANDARD_INFORMATION`. The descriptors are
/// `security::tests::volume_descriptors`. `$SII` is a root and two blocks;
/// `$SDS` is 258 clusters with the mirror copy 256 KiB after the first and a
/// hole between.
pub fn secured() -> Built {
    let mut img = build(false).image;
    let mut sds = Vec::new();
    let mut sii = Vec::new();
    for (id, d) in &volume_descriptors() {
        let offset = u64::try_from(sds.len()).unwrap();
        let length = u32::try_from(20 + d.len()).unwrap();
        let h = hash(d);
        sds.extend_from_slice(&h.to_le_bytes());
        sds.extend_from_slice(&id.to_le_bytes());
        sds.extend_from_slice(&offset.to_le_bytes());
        sds.extend_from_slice(&length.to_le_bytes());
        sds.extend_from_slice(d);
        while sds.len() % 16 != 0 {
            sds.push(0);
        }
        sii.push((*id, sii_data(h, *id, offset, length)));
    }
    assert!(sds.len() <= 2 * CLUSTER);
    assert_eq!(SDS_MIRROR, 256 * CLUSTER as u64);
    put(&mut img, SDS_LCN * CLUSTER, &sds);
    put(&mut img, SDS_MIRROR_LCN * CLUSTER, &sds);
    // Two ids that cannot be read, and the $SII entries that say so.
    sii.push((SEC_PAST_END, sii_data(0, SEC_PAST_END, 0x10_0000, 0x100)));
    sii.push((SEC_WRONG_ID, sii_data(0, 0x105, 0, 0x100)));
    let find = |id: u32| sii.iter().find(|e| e.0 == id).unwrap().1.clone();

    let blk0 = [
        view_entry(SEC_ADMINS, &find(SEC_ADMINS), None),
        view_entry(SEC_PROTECTED, &find(SEC_PROTECTED), None),
        entry(0, None, None),
    ];
    let blk1 = [
        view_entry(SEC_PAST_END, &find(SEC_PAST_END), None),
        view_entry(SEC_WRONG_ID, &find(SEC_WRONG_ID), None),
        entry(0, None, None),
    ];
    put(&mut img, SII_LCN * CLUSTER, &indx_block(0, &blk0, false));
    put(
        &mut img,
        (SII_LCN + 2) * CLUSTER,
        &indx_block(2, &blk1, false),
    );
    let mut root = index_root(
        &[
            view_entry(SEC_NULL_DACL, &find(SEC_NULL_DACL), Some(0)),
            entry(0, None, Some(2)),
        ],
        true,
    );
    put(&mut root, 4, &0x10u32.to_le_bytes());

    let sds_len = u64::try_from(258 * CLUSTER).unwrap();
    let sds_h = NonRes {
        start_vcn: 0,
        last_vcn: 257,
        allocated: sds_len,
        real: sds_len,
        init: sds_len,
        flags: 0,
    };
    let sii_h = NonRes {
        start_vcn: 0,
        last_vcn: 3,
        allocated: 4096,
        real: 4096,
        init: 4096,
        flags: 0,
    };
    let secure = record(
        9,
        1,
        0,
        &[
            std_info_v3(0x6, 0),
            nonresident(
                0x80,
                "$SDS",
                sds_h,
                &mapping_pairs(&[(2, lcn(SDS_LCN)), (254, None), (2, lcn(SDS_MIRROR_LCN))]),
                1,
            ),
            resident(0x90, "$SII", &root, 2),
            nonresident(0xA0, "$SII", sii_h, &mapping_pairs(&[(4, lcn(SII_LCN))]), 3),
        ],
    );
    let mut set = |n: usize, rec: Vec<u8>| put(&mut img, MFT_LCN * CLUSTER + n * RECORD, &rec);
    set(9, secure);
    set(
        16,
        record(
            16,
            1,
            0,
            &[std_info_v3(0x20, SEC_ADMINS), resident(0x80, "", HELLO, 1)],
        ),
    );
    let docs_root = index_root(
        &[
            entry(23, Some(&file_name(R_DOCS, "inner.txt", 3, 5, 0x20)), None),
            entry(0, None, None),
        ],
        false,
    );
    set(
        17,
        record(
            17,
            3,
            0,
            &[
                std_info_v3(0x10, SEC_PROTECTED),
                resident(0x90, "$I30", &docs_root, 1),
            ],
        ),
    );
    set(
        19,
        record(
            19,
            1,
            0,
            &[
                std_info_v3(0x20, SEC_NULL_DACL),
                resident(0x80, "", b"z", 1),
            ],
        ),
    );
    set(
        20,
        record(
            20,
            1,
            0,
            &[std_info_v3(0x20, SEC_UNKNOWN), resident(0x80, "", b"", 1)],
        ),
    );
    set(
        25,
        record(
            25,
            1,
            0,
            &[std_info_v3(0x26, SEC_WRONG_ID), resident(0x80, "", b"s", 1)],
        ),
    );
    let init_h = NonRes {
        start_vcn: 0,
        last_vcn: 1,
        allocated: 2048,
        real: 2000,
        init: 1200,
        flags: 0,
    };
    set(
        24,
        record(
            24,
            1,
            0,
            &[
                std_info_v3(0x20, SEC_PAST_END),
                nonresident(0x80, "", init_h, &mapping_pairs(&[(2, Some(60))]), 1),
            ],
        ),
    );
    Built { image: img }
}
