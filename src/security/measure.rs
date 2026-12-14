// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How Windows lays out `$Secure` on a volume it made (read only, ignored):
//! the sizes and runs of `$SDS`, and the bytes of the first `$SDH` and
//! `$SII` entries. `ATLAS_NTFS_BASES` is a folder of fixed VHDs.

use std::sync::Arc;

use super::SECURE_RECORD;
use crate::node::RawBody;
use crate::write::ops::open_named_index;
use crate::write::record::Rec;
use atlas_fs_core::io::block::{BlockSource, MemSource};

#[test]
#[ignore = "needs Windows-made NTFS images (ATLAS_NTFS_BASES)"]
#[allow(clippy::print_stdout, clippy::unwrap_used)]
fn dump_secure_layout() {
    let Some(dir) = std::env::var_os("ATLAS_NTFS_BASES") else {
        return;
    };
    for name in ["base-4k", "base-64k", "acl-folders", "quota-on", "usn-on"] {
        let path = std::path::Path::new(&dir).join(format!("{name}.vhd"));
        let bytes = std::fs::read(&path).unwrap();
        let at = (0..bytes.len() / 512)
            .map(|s| s * 512)
            .find(|&o| bytes.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
            .unwrap();
        let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(bytes[at..].to_vec()));
        let fs = crate::mount(source.clone()).unwrap();
        let rs = fs.geo.record_size as usize;
        let mut raw = vec![0u8; rs];
        fs.mft.read_at(SECURE_RECORD * rs as u64, &mut raw).unwrap();
        let rec = Rec::parse(&mut raw, SECURE_RECORD).unwrap();
        for index in ["$SDH", "$SII"] {
            let (mut w, _) = open_named_index(
                &rec,
                SECURE_RECORD,
                source.clone(),
                (u64::from(fs.geo.cluster_size), rs, 4096),
                fs.upcase.clone(),
                index,
            )
            .unwrap();
            let all = w.entries(usize::MAX).unwrap();
            for e in all.iter().take(2) {
                println!(
                    "  {index} of {}: key {} data {} tail {}",
                    all.len(),
                    hex(&e.key),
                    hex(&e.data),
                    hex(&e.tail)
                );
            }
        }
        println!("== {name} (cluster {})", fs.geo.cluster_size);
        for a in fs.ctx().attributes(SECURE_RECORD).unwrap() {
            let what = match &a.body {
                RawBody::Resident(v) => format!("resident {}", v.len()),
                RawBody::NonResident(fd) => format!(
                    "non-resident len {} runs {:?}",
                    fd.len(),
                    fd.runs()
                        .runs()
                        .iter()
                        .map(|r| (r.lcn, r.len))
                        .collect::<Vec<_>>()
                ),
            };
            println!(
                "  attr {:#x} {} {what}",
                a.ty,
                String::from_utf8_lossy(&a.name)
            );
            if let RawBody::Resident(v) = &a.body
                && a.ty == 0x90
            {
                println!("    root {}", hex(&v[..v.len().min(128)]));
            }
        }
        let node = fs.ctx().load(5).unwrap();
        println!(
            "  root id {:?} own {:?}",
            node.std.as_ref().and_then(|s| s.security_id),
            node.own_security.as_ref().map(Vec::len)
        );
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
