// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Win32 name rules for new names and the `$FILE_NAME` value
//! the writer builds. 8.3 names are in [`dos`](super::dos).

use std::borrow::Cow;

use atlas_fs_core::error::{Error, Result};

use crate::attr::MAX_NAME_UNITS;

/// Namespace byte of a `$FILE_NAME`: Win32.
pub const WIN32: u8 = 1;

fn invalid(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: Cow::Borrowed(reason),
    }
}

/// The device names Windows reserves, with or without an extension.
const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    if RESERVED.contains(&upper.as_str()) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix)
            && rest.len() == 1
            && rest.chars().all(|c| ('1'..='9').contains(&c))
        {
            return true;
        }
    }
    false
}

/// Checks `name` against the rules of a name Windows will read, and returns
/// its UTF-16 units. The error says which rule.
pub fn validate(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err(invalid("the name is empty"));
    }
    if name == "." || name == ".." {
        return Err(invalid("\".\" and \"..\" are not names"));
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > MAX_NAME_UNITS {
        return Err(invalid("the name is longer than 255 characters"));
    }
    for &u in &units {
        if u == 0 {
            return Err(invalid("a name cannot contain a NUL character"));
        }
        if u < 32 {
            return Err(invalid("a name cannot contain control characters"));
        }
        if matches!(
            u,
            0x5C | 0x2F | 0x3A | 0x2A | 0x3F | 0x22 | 0x3C | 0x3E | 0x7C
        ) {
            return Err(invalid("a name cannot contain \\ / : * ? \" < > |"));
        }
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(invalid("a name cannot end with a space or a dot"));
    }
    if is_reserved(name) {
        return Err(invalid("the name is reserved by Windows"));
    }
    Ok(units)
}

/// The value of a `$FILE_NAME` attribute (also the key of its `$I30` entry).
#[derive(Debug, Clone)]
pub struct NameValue {
    /// The parent folder's file reference.
    pub parent: u64,
    /// Created, modified, MFT changed, accessed (FILETIME).
    pub times: [u64; 4],
    /// Allocated size.
    pub allocated: u64,
    /// Real size.
    pub real: u64,
    /// File attribute flags (0x10000000 for a folder).
    pub attrs: u32,
    /// The reparse tag, or 0.
    pub reparse_tag: u32,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32 and DOS.
    pub namespace: u8,
    /// The name.
    pub name: Vec<u16>,
}

impl NameValue {
    /// The bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(0x42usize.saturating_add(self.name.len().saturating_mul(2)));
        v.extend_from_slice(&self.parent.to_le_bytes());
        for t in &self.times {
            v.extend_from_slice(&t.to_le_bytes());
        }
        v.extend_from_slice(&self.allocated.to_le_bytes());
        v.extend_from_slice(&self.real.to_le_bytes());
        v.extend_from_slice(&self.attrs.to_le_bytes());
        v.extend_from_slice(&self.reparse_tag.to_le_bytes());
        v.push(u8::try_from(self.name.len()).unwrap_or(255));
        v.push(self.namespace);
        for u in &self.name {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    /// Reads a value back.
    pub fn parse(value: &[u8]) -> Result<Self> {
        use crate::le::{bytes, u8_at, u32_at, u64_at};
        let units = usize::from(u8_at(value, 0x40)?);
        let raw = bytes(value, 0x42, units.saturating_mul(2))?;
        let mut times = [0u64; 4];
        for (i, t) in times.iter_mut().enumerate() {
            *t = u64_at(value, 8usize.saturating_add(i.saturating_mul(8)))?;
        }
        Ok(Self {
            parent: u64_at(value, 0)?,
            times,
            allocated: u64_at(value, 0x28)?,
            real: u64_at(value, 0x30)?,
            attrs: u32_at(value, 0x38)?,
            reparse_tag: u32_at(value, 0x3C)?,
            namespace: u8_at(value, 0x41)?,
            name: crate::le::units(raw).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_and_bad_names() {
        assert_eq!(
            validate("a.txt").unwrap(),
            "a.txt".encode_utf16().collect::<Vec<_>>()
        );
        assert!(validate("ünï çødé 😀.bin").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "a:b",
            "a/b",
            "a\\b",
            "a*",
            "a?",
            "a\"",
            "a<",
            "a>",
            "a|",
            "a\u{1}",
            "a ",
            "a.",
            "CON",
            "con.txt",
            "Nul",
            "COM1",
            "lpt9.x",
            "aux.tar.gz",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} accepted");
        }
        // Not reserved: the digit is outside 1..=9, or more follows the stem.
        assert!(validate("COM0").is_ok());
        assert!(validate("COM10").is_ok());
        assert!(validate("CONSOLE").is_ok());
        let long: String = "x".repeat(255);
        assert!(validate(&long).is_ok());
        assert!(validate(&format!("{long}x")).is_err());
        // 255 units, not 255 characters: an emoji is two units.
        let wide: String = "😀".repeat(128);
        assert!(validate(&wide).is_err());
    }

    #[test]
    fn name_value_round_trips() {
        let v = NameValue {
            parent: 5 | (5 << 48),
            times: [1, 2, 3, 4],
            allocated: 4096,
            real: 12,
            attrs: 0x20,
            reparse_tag: 0,
            namespace: WIN32,
            name: "héllo".encode_utf16().collect(),
        };
        let bytes = v.encode();
        let back = NameValue::parse(&bytes).unwrap();
        assert_eq!(back.name, v.name);
        assert_eq!(
            (back.parent, back.times, back.real),
            (v.parent, v.times, 12)
        );
        assert_eq!(bytes.len(), 0x42 + 10);
    }
}
