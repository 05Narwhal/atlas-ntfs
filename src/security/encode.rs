// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The inverse of the parser: a [`Descriptor`] back to a self-relative
//! descriptor, and the canonical order of an ACL.
//!
//! The layout is the one Windows writes: the 20-byte header, then the SACL,
//! the DACL, the owner and the group. Everything the parser keeps (ACE bytes
//! it does not understand, object ACE GUIDs, callback data) is written back
//! as it was, so a parsed descriptor encodes to the bytes it came from.

use super::{
    ACL, ACL_HEADER, Ace, Acl, AclSlot, DESCRIPTOR, Descriptor, HEADER, MAX_ACES, MAX_DESCRIPTOR,
    REVISION, ace_type, control, is_object, is_plain,
};
use crate::le::{invalid, limit, other};
use atlas_fs_core::error::{Location, Result};

/// The largest ACL, and the largest ACE: both sizes are 16-bit fields.
const MAX_ACL: usize = 0xFFFF;

impl Ace {
    /// A plain ACE (allow, deny, audit, alarm) for one trustee.
    pub fn new(ty: u8, flags: u8, mask: u32, sid: super::Sid) -> Self {
        Self {
            ty,
            flags,
            mask,
            sid: Some(sid),
            object_flags: None,
            object_types: Vec::new(),
            extra: Vec::new(),
        }
    }

    /// True for the ACE types that refuse access (plain, object and callback
    /// forms).
    pub fn is_deny(&self) -> bool {
        matches!(self.ty, ace_type::DENIED | 0x06 | 0x0A | 0x0C)
    }

    /// True for an object ACE type (its mask is about directory-service
    /// rights, which the file generic mapping does not touch).
    pub fn is_object_type(&self) -> bool {
        is_object(self.ty)
    }

    /// The ACE as bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let loc = Location::Unspecified;
        let mut out = vec![self.ty, self.flags, 0, 0];
        if is_plain(self.ty) || is_object(self.ty) {
            let Some(sid) = &self.sid else {
                return Err(other(ACL, loc, "an ACE of a known type has no trustee"));
            };
            out.extend_from_slice(&self.mask.to_le_bytes());
            if is_object(self.ty) {
                let flags = self.object_flags.unwrap_or(0);
                if (flags & 3).count_ones() as usize != self.object_types.len() {
                    return Err(other(ACL, loc, "object ACE GUIDs do not match its flags"));
                }
                out.extend_from_slice(&flags.to_le_bytes());
                for guid in &self.object_types {
                    out.extend_from_slice(guid);
                }
            }
            out.extend_from_slice(&sid.to_bytes());
        }
        out.extend_from_slice(&self.extra);
        if out.len() % 4 != 0 || out.len() > MAX_ACL {
            return Err(invalid(ACL, loc, "ACE size", out.len() as u64));
        }
        let size = u16::try_from(out.len()).unwrap_or(u16::MAX);
        if let Some(field) = out.get_mut(2..4) {
            field.copy_from_slice(&size.to_le_bytes());
        }
        Ok(out)
    }
}

impl Acl {
    /// A list of `aces`: revision 4 when one is an object ACE, else 2.
    pub fn new(aces: Vec<Ace>) -> Self {
        let revision = if aces.iter().any(Ace::is_object_type) {
            4
        } else {
            2
        };
        Self { revision, aces }
    }

    /// The list as bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let loc = Location::Unspecified;
        if self.aces.len() > MAX_ACES {
            return Err(limit(ACL, loc, "ACEs in one ACL", MAX_ACES as u64));
        }
        let mut body = Vec::new();
        for ace in &self.aces {
            body.extend_from_slice(&ace.to_bytes()?);
        }
        let size = ACL_HEADER.saturating_add(body.len());
        if size > MAX_ACL {
            return Err(limit(ACL, loc, "ACL bytes", MAX_ACL as u64));
        }
        let mut out = vec![self.revision, 0];
        out.extend_from_slice(&u16::try_from(size).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(
            &u16::try_from(self.aces.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// True when the ACEs are in the order Windows' Security tab wants: the
    /// explicit ones first, denies before the other explicit ones, then the
    /// inherited ones as they came from the parent.
    pub fn is_canonical(&self) -> bool {
        let class = |a: &Ace| -> u8 {
            if a.inherited() {
                2
            } else if a.is_deny() {
                0
            } else {
                1
            }
        };
        self.aces.windows(2).all(|w| match w {
            [a, b] => class(a) <= class(b),
            _ => true,
        })
    }

    /// Puts the ACEs in canonical order (a stable sort: ACEs of one class
    /// keep their order, and so do the inherited ones).
    pub fn canonicalise(&mut self) {
        self.aces.sort_by_key(|a| {
            if a.inherited() {
                2u8
            } else if a.is_deny() {
                0
            } else {
                1
            }
        });
    }
}

impl AclSlot {
    /// The bytes of the list and whether the descriptor has one (`None`: no
    /// offset is stored).
    fn encoded(&self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Absent | Self::Null => Ok(None),
            Self::Acl(a) => a.to_bytes().map(Some),
        }
    }
}

impl Descriptor {
    /// The self-relative descriptor. The control word keeps its other bits
    /// and always has `SELF_RELATIVE`; the two "present" bits follow the ACL
    /// slots.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut ctl = (self.control | control::SELF_RELATIVE)
            & !(control::DACL_PRESENT | control::SACL_PRESENT);
        if self.dacl != AclSlot::Absent {
            ctl |= control::DACL_PRESENT;
        }
        if self.sacl != AclSlot::Absent {
            ctl |= control::SACL_PRESENT;
        }
        let mut body: Vec<u8> = Vec::new();
        let mut place = |bytes: Option<Vec<u8>>| -> Result<u32> {
            let Some(bytes) = bytes else { return Ok(0) };
            let at = HEADER.saturating_add(body.len());
            body.extend_from_slice(&bytes);
            while !body.len().is_multiple_of(4) {
                body.push(0);
            }
            u32::try_from(at).map_err(|_| {
                limit(
                    DESCRIPTOR,
                    Location::Unspecified,
                    "descriptor bytes",
                    u32::MAX.into(),
                )
            })
        };
        let sacl = place(self.sacl.encoded()?)?;
        let dacl = place(self.dacl.encoded()?)?;
        let owner = place(self.owner.as_ref().map(super::Sid::to_bytes))?;
        let group = place(self.group.as_ref().map(super::Sid::to_bytes))?;
        let mut out = vec![REVISION, 0];
        out.extend_from_slice(&ctl.to_le_bytes());
        for off in [owner, group, sacl, dacl] {
            out.extend_from_slice(&off.to_le_bytes());
        }
        out.extend_from_slice(&body);
        if out.len() > MAX_DESCRIPTOR {
            return Err(limit(
                DESCRIPTOR,
                Location::Unspecified,
                "descriptor bytes",
                MAX_DESCRIPTOR as u64,
            ));
        }
        Ok(out)
    }
}
