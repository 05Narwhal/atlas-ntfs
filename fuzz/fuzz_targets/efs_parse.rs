// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the `$EFS` stream parser and the file key blob parser. Errors are fine; a panic
//! is the bug. Every parsed key entry is also run through the unwrapping path with a
//! provider that returns the input back, so a hostile "decrypted" blob is parsed too.

#![no_main]

use atlas_fs_core::error::Result;
use atlas_ntfs::efs::{self, KeyProvider};
use libfuzzer_sys::fuzz_target;

struct Echo(Vec<u8>);

impl KeyProvider for Echo {
    fn unwrap_key(&self, _thumbprint: &[u8], _wrapped: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.0.clone()))
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = efs::FileKey::from_blob(data);
    if let Ok(info) = efs::parse(data) {
        let _ = efs::open_key(&info, &Echo(data.to_vec()));
        for e in info.entries() {
            let _ = e.wrapped.len() + e.name.len() + e.thumbprint.len();
        }
    }
});
