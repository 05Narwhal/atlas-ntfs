// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the security descriptor parser.
//!
//! The input is a self-relative security descriptor. A parsed descriptor is
//! walked and its SIDs are written out and read back; errors are fine, a
//! panic is the bug.

#![no_main]

use atlas_ntfs::security::{Descriptor, Sid, hash, rights};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hash(data);
    let _ = Sid::parse(data);
    let Ok(descriptor) = Descriptor::parse(data) else {
        return;
    };
    for sid in [&descriptor.owner, &descriptor.group].into_iter().flatten() {
        let text = sid.to_string();
        assert_eq!(Sid::parse_str(&text).as_ref(), Some(sid));
        assert_eq!(Sid::parse(&sid.to_bytes()).map(|(s, _)| s).ok().as_ref(), Some(sid));
        let _ = sid.well_known_name();
    }
    for slot in [&descriptor.dacl, &descriptor.sacl] {
        if let Some(acl) = slot.acl() {
            for ace in &acl.aces {
                let _ = ace.kind();
                let _ = rights::Simple::of(ace.mask).label();
            }
        }
    }
});
