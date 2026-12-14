// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Security descriptors and the `$Secure` file that stores them.
//!
//! A file's `$STANDARD_INFORMATION` holds a security id. `$Secure` maps the
//! id to a self-relative security descriptor: `$SII` (a view index of ids)
//! gives the position of the descriptor in `$SDS` (a stream that holds every
//! descriptor, each 256 KiB block of it stored twice). This module reads
//! that chain, checks each link of it, and parses a descriptor into
//! [`Descriptor`].
//!
//! Every length, offset and count comes from the disk: nothing is trusted
//! before it has been checked against the buffer it points into, the count
//! of ACEs is capped at [`MAX_ACES`], and a SID has at most
//! [`MAX_SUB_AUTHORITIES`] sub-authorities.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use super::index::{self, COLLATION_ULONG, Tree};
use super::le::{self, invalid, limit, other, u8_at, u16_at, u32_at, u64_at};
use super::node::{Data, Node};
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::io::block::BlockSource;

pub mod below;
#[cfg(test)]
mod below_tests;
pub mod edit;
mod encode;
pub mod inherit;
#[cfg(test)]
mod measure;
#[cfg(test)]
mod queue_tests;
#[cfg(test)]
mod s2_tests;
pub mod store;
pub(crate) mod write;
#[cfg(test)]
mod write_tests;

const DESCRIPTOR: &str = "NTFS security descriptor";
const ACL: &str = "NTFS access control list";
const SECURE: &str = "NTFS $Secure";

/// The MFT record of `$Secure`.
pub const SECURE_RECORD: u64 = 9;
/// The only security descriptor revision.
pub const REVISION: u8 = 1;
/// Most ACEs one ACL may hold (an ACL is at most 64 KiB; the smallest ACE is
/// 36 bytes).
pub const MAX_ACES: usize = 1820;
/// Most sub-authorities a SID may have.
pub const MAX_SUB_AUTHORITIES: usize = 15;
/// Largest descriptor read: an `$SDS` entry never crosses a 256 KiB block.
pub const MAX_DESCRIPTOR: usize = 0x4_0000;
/// Distance from an `$SDS` entry to its mirror copy.
pub const SDS_MIRROR: u64 = 0x4_0000;
/// Bytes of an `$SDS` entry before its descriptor.
const SDS_HEADER: usize = 20;
/// Bytes of the data of an `$SII` entry.
const SII_DATA: usize = 20;
/// Bytes of the fixed part of a descriptor.
const HEADER: usize = 20;
/// Bytes of an ACL header.
const ACL_HEADER: usize = 8;
/// Most descriptors kept in memory by [`Ntfs::security`](crate::Ntfs).
const CACHE: usize = 1024;

/// The bits of a descriptor's control field.
pub mod control {
    /// The owner was supplied by a default mechanism.
    pub const OWNER_DEFAULTED: u16 = 0x0001;
    /// The group was supplied by a default mechanism.
    pub const GROUP_DEFAULTED: u16 = 0x0002;
    /// The descriptor has a DACL (possibly the NULL one).
    pub const DACL_PRESENT: u16 = 0x0004;
    /// The DACL was supplied by a default mechanism.
    pub const DACL_DEFAULTED: u16 = 0x0008;
    /// The descriptor has a SACL.
    pub const SACL_PRESENT: u16 = 0x0010;
    /// The SACL was supplied by a default mechanism.
    pub const SACL_DEFAULTED: u16 = 0x0020;
    /// The DACL's ACEs may be inherited by children.
    pub const DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
    /// The SACL's ACEs may be inherited by children.
    pub const SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
    /// The DACL was set by inheritance.
    pub const DACL_AUTO_INHERITED: u16 = 0x0400;
    /// The SACL was set by inheritance.
    pub const SACL_AUTO_INHERITED: u16 = 0x0800;
    /// The DACL takes no inherited ACEs.
    pub const DACL_PROTECTED: u16 = 0x1000;
    /// The SACL takes no inherited ACEs.
    pub const SACL_PROTECTED: u16 = 0x2000;
    /// The resource manager control bits are valid.
    pub const RM_CONTROL_VALID: u16 = 0x4000;
    /// The descriptor stores offsets, not pointers.
    pub const SELF_RELATIVE: u16 = 0x8000;
}

/// The flags of an ACE.
pub mod ace_flags {
    /// Files below the folder inherit the ACE.
    pub const OBJECT_INHERIT: u8 = 0x01;
    /// Folders below the folder inherit the ACE.
    pub const CONTAINER_INHERIT: u8 = 0x02;
    /// Inheritance stops after one level.
    pub const NO_PROPAGATE_INHERIT: u8 = 0x04;
    /// The ACE applies to the children only, not to the item itself.
    pub const INHERIT_ONLY: u8 = 0x08;
    /// The ACE was inherited from the parent.
    pub const INHERITED: u8 = 0x10;
}

/// The ACE types this module knows the layout of.
pub mod ace_type {
    /// `ACCESS_ALLOWED_ACE_TYPE`.
    pub const ALLOWED: u8 = 0;
    /// `ACCESS_DENIED_ACE_TYPE`.
    pub const DENIED: u8 = 1;
    /// `SYSTEM_AUDIT_ACE_TYPE`.
    pub const AUDIT: u8 = 2;
    /// `SYSTEM_ALARM_ACE_TYPE`.
    pub const ALARM: u8 = 3;
}

/// Access mask bits and the named sets Windows' Security tab shows.
pub mod rights {
    /// `FILE_GENERIC_READ`-style generic bit: read.
    pub const GENERIC_READ: u32 = 0x8000_0000;
    /// Generic write.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// Generic execute.
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    /// Generic all.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// Full control.
    pub const FULL_CONTROL: u32 = 0x001F_01FF;
    /// Modify.
    pub const MODIFY: u32 = 0x0013_01BF;
    /// Read & execute (List folder contents on a folder).
    pub const READ_EXECUTE: u32 = 0x0012_00A9;
    /// Read.
    pub const READ: u32 = 0x0012_0089;
    /// Write, as the Security tab's basic permission sets it.
    pub const WRITE: u32 = 0x0010_0116;
    /// `FILE_GENERIC_WRITE`: what the generic write bit maps to (the basic
    /// Write set plus `READ_CONTROL`).
    pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

    /// The file rights the documented generic mapping gives each generic
    /// bit, with the generic bits themselves removed.
    pub fn map_generic(mask: u32) -> u32 {
        let mut out = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
        if mask & GENERIC_READ != 0 {
            out |= READ;
        }
        if mask & GENERIC_WRITE != 0 {
            out |= FILE_GENERIC_WRITE;
        }
        if mask & GENERIC_EXECUTE != 0 {
            out |= 0x0012_00A0;
        }
        if mask & GENERIC_ALL != 0 {
            out |= FULL_CONTROL;
        }
        out
    }

    /// The simple permissions an access mask grants, as the Security tab
    /// ticks them: each one is on when every bit of its set is in the mask.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Simple {
        /// Full control.
        pub full_control: bool,
        /// Modify.
        pub modify: bool,
        /// Read & execute.
        pub read_execute: bool,
        /// Read.
        pub read: bool,
        /// Write.
        pub write: bool,
        /// The mask holds bits none of the ticked sets explain.
        pub special: bool,
    }

    impl Simple {
        /// The simple permissions of `mask` (generic bits mapped first).
        pub fn of(mask: u32) -> Self {
            let m = map_generic(mask);
            let has = |set: u32| m & set == set;
            let full_control = has(FULL_CONTROL);
            let modify = has(MODIFY);
            let read_execute = has(READ_EXECUTE);
            let read = has(READ);
            let write = has(WRITE);
            let mut explained = 0;
            for (on, set) in [
                (full_control, FULL_CONTROL),
                (modify, MODIFY),
                (read_execute, READ_EXECUTE),
                (read, READ),
                (write, WRITE),
            ] {
                if on {
                    explained |= set;
                }
            }
            Self {
                full_control,
                modify,
                read_execute,
                read,
                write,
                special: m & !explained != 0,
            }
        }

        /// The name of the highest set the mask holds, if any.
        pub fn label(&self) -> Option<&'static str> {
            if self.full_control {
                Some("Full control")
            } else if self.modify {
                Some("Modify")
            } else if self.read_execute {
                Some("Read & execute")
            } else if self.read && self.write {
                Some("Read and write")
            } else if self.read {
                Some("Read")
            } else if self.write {
                Some("Write")
            } else {
                None
            }
        }
    }
}

/// A security identifier. The revision is always 1.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    /// The 48-bit identifier authority.
    pub authority: u64,
    /// The sub-authorities, at most [`MAX_SUB_AUTHORITIES`].
    pub sub: Vec<u32>,
}

impl Sid {
    /// Reads a SID at the start of `buf`; returns it and the bytes it took.
    pub fn parse(buf: &[u8]) -> Result<(Self, usize)> {
        let loc = Location::Unspecified;
        let revision = u8_at(buf, 0)?;
        if revision != REVISION {
            return Err(invalid(
                DESCRIPTOR,
                loc,
                "SID revision",
                u64::from(revision),
            ));
        }
        let count = usize::from(u8_at(buf, 1)?);
        if count > MAX_SUB_AUTHORITIES {
            return Err(invalid(
                DESCRIPTOR,
                loc,
                "SID sub-authorities",
                count as u64,
            ));
        }
        let authority = le::bytes(buf, 2, 6)?
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        let mut sub = Vec::with_capacity(count);
        let mut at = 8usize;
        for _ in 0..count {
            sub.push(u32_at(buf, at)?);
            at = at.saturating_add(4);
        }
        Ok((Self { authority, sub }, at))
    }

    /// The SID as bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![REVISION, u8::try_from(self.sub.len()).unwrap_or(0)];
        out.extend_from_slice(&self.authority.to_be_bytes()[2..]);
        for s in &self.sub {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// Reads the `S-1-...` text form.
    pub fn parse_str(text: &str) -> Option<Self> {
        let rest = text
            .trim()
            .strip_prefix("S-1-")
            .or_else(|| text.trim().strip_prefix("s-1-"))?;
        let mut parts = rest.split('-');
        let first = parts.next()?;
        let authority = match first
            .strip_prefix("0x")
            .or_else(|| first.strip_prefix("0X"))
        {
            Some(hex) => u64::from_str_radix(hex, 16).ok()?,
            None => first.parse::<u64>().ok()?,
        };
        if authority >> 48 != 0 {
            return None;
        }
        let sub = parts
            .map(|p| p.parse::<u32>().ok())
            .collect::<Option<Vec<u32>>>()?;
        (sub.len() <= MAX_SUB_AUTHORITIES).then_some(Self { authority, sub })
    }

    /// The name Windows gives this SID everywhere, from Microsoft's list of
    /// well-known SIDs. `None` for any other SID (accounts of a machine or a
    /// domain, which only that machine can name).
    pub fn well_known_name(&self) -> Option<&'static str> {
        let text = self.to_string();
        WELL_KNOWN
            .iter()
            .find(|(sid, _)| *sid == text)
            .map(|&(_, name)| name)
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.authority >> 32 == 0 {
            write!(f, "S-1-{}", self.authority)?;
        } else {
            write!(f, "S-1-0x{:012X}", self.authority)?;
        }
        for s in &self.sub {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

/// Well-known SIDs and the names Windows shows for them.
const WELL_KNOWN: &[(&str, &str)] = &[
    ("S-1-0-0", "Nobody"),
    ("S-1-1-0", "Everyone"),
    ("S-1-2-0", "LOCAL"),
    ("S-1-2-1", "CONSOLE LOGON"),
    ("S-1-3-0", "CREATOR OWNER"),
    ("S-1-3-1", "CREATOR GROUP"),
    ("S-1-3-4", "OWNER RIGHTS"),
    ("S-1-5-1", "DIALUP"),
    ("S-1-5-2", "NETWORK"),
    ("S-1-5-3", "BATCH"),
    ("S-1-5-4", "INTERACTIVE"),
    ("S-1-5-6", "SERVICE"),
    ("S-1-5-7", "ANONYMOUS LOGON"),
    ("S-1-5-9", "ENTERPRISE DOMAIN CONTROLLERS"),
    ("S-1-5-10", "SELF"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-12", "RESTRICTED"),
    ("S-1-5-13", "TERMINAL SERVER USER"),
    ("S-1-5-14", "REMOTE INTERACTIVE LOGON"),
    ("S-1-5-15", "This Organization"),
    ("S-1-5-18", "SYSTEM"),
    ("S-1-5-19", "LOCAL SERVICE"),
    ("S-1-5-20", "NETWORK SERVICE"),
    ("S-1-5-32-544", "Administrators"),
    ("S-1-5-32-545", "Users"),
    ("S-1-5-32-546", "Guests"),
    ("S-1-5-32-547", "Power Users"),
    ("S-1-5-32-548", "Account Operators"),
    ("S-1-5-32-549", "Server Operators"),
    ("S-1-5-32-550", "Print Operators"),
    ("S-1-5-32-551", "Backup Operators"),
    ("S-1-5-32-552", "Replicator"),
    ("S-1-5-32-554", "Pre-Windows 2000 Compatible Access"),
    ("S-1-5-32-555", "Remote Desktop Users"),
    ("S-1-5-32-556", "Network Configuration Operators"),
    ("S-1-5-32-558", "Performance Monitor Users"),
    ("S-1-5-32-559", "Performance Log Users"),
    ("S-1-5-32-562", "Distributed COM Users"),
    ("S-1-5-32-568", "IIS_IUSRS"),
    ("S-1-5-32-569", "Cryptographic Operators"),
    ("S-1-5-32-573", "Event Log Readers"),
    ("S-1-5-32-574", "Certificate Service DCOM Access"),
    ("S-1-5-32-578", "Hyper-V Administrators"),
    ("S-1-5-32-580", "Remote Management Users"),
    (
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        "TrustedInstaller",
    ),
    ("S-1-15-2-1", "ALL APPLICATION PACKAGES"),
    ("S-1-15-2-2", "ALL RESTRICTED APPLICATION PACKAGES"),
    ("S-1-16-4096", "Low Mandatory Level"),
    ("S-1-16-8192", "Medium Mandatory Level"),
    ("S-1-16-12288", "High Mandatory Level"),
    ("S-1-16-16384", "System Mandatory Level"),
];

/// What an ACE does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    /// Grants the rights.
    Allow,
    /// Refuses the rights.
    Deny,
    /// Audits use of the rights.
    Audit,
    /// Raises an alarm on use of the rights.
    Alarm,
    /// Any other type (object, callback, compound, label, unknown): read,
    /// kept as it is, and shown as "special".
    Special,
}

/// One access control entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    /// The ACE type byte.
    pub ty: u8,
    /// The ACE flags ([`ace_flags`], and the audit bits 0x40 and 0x80).
    pub flags: u8,
    /// The access mask (0 for a type whose layout is not known).
    pub mask: u32,
    /// The trustee. `None` for a type whose layout is not known.
    pub sid: Option<Sid>,
    /// Object ACEs: the object flags (bit 0: object type present, bit 1:
    /// inherited object type present).
    pub object_flags: Option<u32>,
    /// Object ACEs: the GUIDs that are present, object type first.
    pub object_types: Vec<[u8; 16]>,
    /// The bytes after the SID (callback data), or the whole body of a type
    /// whose layout is not known.
    pub extra: Vec<u8>,
}

impl Ace {
    /// What the ACE does.
    pub fn kind(&self) -> AceKind {
        match self.ty {
            ace_type::ALLOWED => AceKind::Allow,
            ace_type::DENIED => AceKind::Deny,
            ace_type::AUDIT => AceKind::Audit,
            ace_type::ALARM => AceKind::Alarm,
            _ => AceKind::Special,
        }
    }

    /// True for an ACE that came from the parent.
    pub fn inherited(&self) -> bool {
        self.flags & ace_flags::INHERITED != 0
    }
}

/// An access control list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acl {
    /// The ACL revision (2, or 4 when it holds object ACEs).
    pub revision: u8,
    /// The entries, in the order Windows evaluates them.
    pub aces: Vec<Ace>,
}

/// A DACL or SACL slot of a descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclSlot {
    /// The descriptor has none (a DACL-less descriptor grants everything
    /// no differently from a NULL one, but the two are different on disk).
    Absent,
    /// A NULL DACL: present, with no list. Everyone has full access.
    Null,
    /// A list.
    Acl(Acl),
}

impl AclSlot {
    /// The list, when there is one.
    pub fn acl(&self) -> Option<&Acl> {
        match self {
            Self::Acl(a) => Some(a),
            _ => None,
        }
    }
}

/// A parsed self-relative security descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// The control bits ([`control`]).
    pub control: u16,
    /// The owner.
    pub owner: Option<Sid>,
    /// The primary group.
    pub group: Option<Sid>,
    /// The discretionary ACL.
    pub dacl: AclSlot,
    /// The system ACL.
    pub sacl: AclSlot,
}

impl Descriptor {
    /// Parses a self-relative descriptor.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let loc = Location::Unspecified;
        if buf.len() > MAX_DESCRIPTOR {
            return Err(limit(
                DESCRIPTOR,
                loc,
                "descriptor bytes",
                MAX_DESCRIPTOR as u64,
            ));
        }
        let revision = u8_at(buf, 0)?;
        if revision != REVISION {
            return Err(invalid(DESCRIPTOR, loc, "revision", u64::from(revision)));
        }
        let ctl = u16_at(buf, 2)?;
        if ctl & control::SELF_RELATIVE == 0 {
            return Err(other(DESCRIPTOR, loc, "descriptor is not self-relative"));
        }
        if buf.len() < HEADER {
            return Err(other(
                DESCRIPTOR,
                loc,
                "descriptor is shorter than its header",
            ));
        }
        let offset = |at: usize| -> Result<Option<usize>> {
            let raw = u32_at(buf, at)?;
            if raw == 0 {
                return Ok(None);
            }
            let off = le::to_usize(u64::from(raw), DESCRIPTOR, "offset")?;
            if off < HEADER || off >= buf.len() {
                return Err(invalid(DESCRIPTOR, loc, "offset", u64::from(raw)));
            }
            Ok(Some(off))
        };
        let sid_at = |off: Option<usize>| -> Result<Option<Sid>> {
            let Some(off) = off else { return Ok(None) };
            let tail = buf.get(off..).unwrap_or(&[]);
            Ok(Some(Sid::parse(tail)?.0))
        };
        let owner = sid_at(offset(4)?)?;
        let group = sid_at(offset(8)?)?;
        let slot = |present: u16, at: usize| -> Result<AclSlot> {
            if ctl & present == 0 {
                return Ok(AclSlot::Absent);
            }
            match offset(at)? {
                None => Ok(AclSlot::Null),
                Some(off) => Ok(AclSlot::Acl(parse_acl(buf, off)?)),
            }
        };
        Ok(Self {
            control: ctl,
            owner,
            group,
            sacl: slot(control::SACL_PRESENT, 12)?,
            dacl: slot(control::DACL_PRESENT, 16)?,
        })
    }
}

fn parse_acl(buf: &[u8], off: usize) -> Result<Acl> {
    let loc = Location::Unspecified;
    let revision = u8_at(buf, off)?;
    if !(2..=4).contains(&revision) {
        return Err(invalid(ACL, loc, "ACL revision", u64::from(revision)));
    }
    let size = usize::from(u16_at(buf, off.saturating_add(2))?);
    let count = usize::from(u16_at(buf, off.saturating_add(4))?);
    if size < ACL_HEADER {
        return Err(invalid(ACL, loc, "ACL size", size as u64));
    }
    if count > MAX_ACES {
        return Err(limit(ACL, loc, "ACEs in one ACL", MAX_ACES as u64));
    }
    let acl = le::bytes(buf, off, size)?;
    let mut aces = Vec::with_capacity(count);
    let mut pos = ACL_HEADER;
    for _ in 0..count {
        let ace_size = usize::from(u16_at(acl, pos.saturating_add(2))?);
        if ace_size < 4 || ace_size % 4 != 0 {
            return Err(invalid(ACL, loc, "ACE size", ace_size as u64));
        }
        aces.push(parse_ace(le::bytes(acl, pos, ace_size)?)?);
        pos = pos.saturating_add(ace_size);
    }
    Ok(Acl { revision, aces })
}

/// Types laid out as header, mask, SID, then (callbacks) data.
fn is_plain(ty: u8) -> bool {
    matches!(ty, 0..=3 | 0x09 | 0x0A | 0x0D | 0x0E | 0x11 | 0x12 | 0x13)
}

/// Types laid out as header, mask, flags, up to two GUIDs, SID, then data.
fn is_object(ty: u8) -> bool {
    matches!(ty, 0x05..=0x08 | 0x0B | 0x0C | 0x0F | 0x10)
}

fn parse_ace(a: &[u8]) -> Result<Ace> {
    let ty = u8_at(a, 0)?;
    let flags = u8_at(a, 1)?;
    let mut ace = Ace {
        ty,
        flags,
        mask: 0,
        sid: None,
        object_flags: None,
        object_types: Vec::new(),
        extra: Vec::new(),
    };
    let mut pos = 8usize;
    if is_plain(ty) {
        ace.mask = u32_at(a, 4)?;
    } else if is_object(ty) {
        ace.mask = u32_at(a, 4)?;
        let oflags = u32_at(a, 8)?;
        ace.object_flags = Some(oflags);
        pos = 12;
        for bit in [1u32, 2] {
            if oflags & bit != 0 {
                let mut guid = [0u8; 16];
                guid.copy_from_slice(le::bytes(a, pos, 16)?);
                ace.object_types.push(guid);
                pos = pos.saturating_add(16);
            }
        }
    } else {
        ace.extra = a.get(4..).unwrap_or(&[]).to_vec();
        return Ok(ace);
    }
    let (sid, used) = Sid::parse(a.get(pos..).unwrap_or(&[]))?;
    ace.sid = Some(sid);
    ace.extra = a.get(pos.saturating_add(used)..).unwrap_or(&[]).to_vec();
    Ok(ace)
}

/// The hash `$SDS` and `$SDH` store of a descriptor: for each little-endian
/// 32-bit word, `hash = hash.rotate_left(3) + word` (a short last word is
/// padded with zeros).
pub fn hash(descriptor: &[u8]) -> u32 {
    let mut h = 0u32;
    let (words, rest) = descriptor.as_chunks::<4>();
    for w in words {
        h = h.rotate_left(3).wrapping_add(u32::from_le_bytes(*w));
    }
    if !rest.is_empty() {
        let mut last = [0u8; 4];
        for (dst, src) in last.iter_mut().zip(rest) {
            *dst = *src;
        }
        h = h.rotate_left(3).wrapping_add(u32::from_le_bytes(last));
    }
    h
}

/// An `$SII` entry: where the descriptor of one security id is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiiEntry {
    /// The descriptor's hash.
    pub hash: u32,
    /// The security id.
    pub id: u32,
    /// Offset of the entry in `$SDS`.
    pub offset: u64,
    /// Length of the entry, its header included.
    pub length: u32,
}

/// What a check of one id found in `$SDS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyCheck {
    /// The first copy is a valid entry for the id.
    pub primary_valid: bool,
    /// The copy 256 KiB later is a valid entry for the id.
    pub mirror_valid: bool,
    /// The two copies hold the same bytes.
    pub identical: bool,
}

/// `$Secure`: the way from a security id to its descriptor.
pub struct Secure {
    sds: Arc<dyn BlockSource>,
    sii: Tree,
    sdh: Option<Tree>,
}

impl Secure {
    /// Builds the reader from the node of `$Secure` (record 9).
    pub fn new(node: Node) -> Result<Self> {
        let loc = Location::Object(SECURE_RECORD);
        let root = node
            .sii_root
            .ok_or_else(|| other(SECURE, loc, "$Secure has no $SII index"))?;
        let sii = Tree::new(root, node.sii_alloc, SECURE_RECORD)?;
        if sii.collation() != COLLATION_ULONG {
            return Err(invalid(
                SECURE,
                loc,
                "$SII collation",
                u64::from(sii.collation()),
            ));
        }
        // `$SDH` only serves lookups by hash; a damaged one costs duplicates, not reads.
        let sdh = node
            .sdh_root
            .and_then(|root| Tree::new(root, node.sdh_alloc, SECURE_RECORD).ok());
        let sds = node
            .streams
            .into_iter()
            .find(|(name, _)| name == "$SDS")
            .map(|(_, data)| data)
            .ok_or_else(|| other(SECURE, loc, "$Secure has no $SDS stream"))?;
        Ok(Self {
            sds: match sds {
                Data::Resident(v) => Arc::new(super::runs::Resident(v)),
                Data::NonResident { file, .. } => file,
            },
            sii,
            sdh,
        })
    }

    /// The `$SII` entry of `id`.
    pub fn locate(&self, id: u32) -> Result<Option<SiiEntry>> {
        let loc = Location::Object(SECURE_RECORD);
        let mut cmp = |key: &[u8]| -> Result<Ordering> {
            if key.len() != 4 {
                return Err(invalid(SECURE, loc, "$SII key length", key.len() as u64));
            }
            Ok(id.cmp(&u32_at(key, 0)?))
        };
        let Some(data) = index::lookup_view(&self.sii, &mut cmp)? else {
            return Ok(None);
        };
        if data.len() < SII_DATA {
            return Err(invalid(SECURE, loc, "$SII data length", data.len() as u64));
        }
        let entry = SiiEntry {
            hash: u32_at(&data, 0)?,
            id: u32_at(&data, 4)?,
            offset: u64_at(&data, 8)?,
            length: u32_at(&data, 16)?,
        };
        if entry.id != id {
            return Err(invalid(SECURE, loc, "$SII entry id", u64::from(entry.id)));
        }
        Ok(Some(entry))
    }

    /// The descriptor bytes of one copy of an `$SDS` entry, checked against
    /// the `$SII` entry that points at it.
    fn read_copy(&self, entry: &SiiEntry, mirror: bool) -> Result<Vec<u8>> {
        let loc = Location::Object(SECURE_RECORD);
        let length = le::to_usize(u64::from(entry.length), SECURE, "descriptor length")?;
        let total = SDS_HEADER.saturating_add(HEADER);
        if length < total || length > MAX_DESCRIPTOR.saturating_add(SDS_HEADER) {
            return Err(invalid(
                SECURE,
                loc,
                "$SDS entry length",
                u64::from(entry.length),
            ));
        }
        let at = if mirror {
            entry.offset.checked_add(SDS_MIRROR)
        } else {
            Some(entry.offset)
        }
        .filter(|&a| {
            a.checked_add(u64::from(entry.length))
                .is_some_and(|e| e <= self.sds.len())
        })
        .ok_or_else(|| invalid(SECURE, loc, "$SDS entry offset", entry.offset))?;
        let mut buf = vec![0u8; length];
        self.sds.read_at(at, &mut buf)?;
        if u32_at(&buf, 0)? != entry.hash
            || u32_at(&buf, 4)? != entry.id
            || u64_at(&buf, 8)? != entry.offset
            || le::to_usize(u64::from(u32_at(&buf, 16)?), SECURE, "length")? != length
        {
            return Err(other(SECURE, loc, "$SDS entry does not match $SII"));
        }
        let body = buf.split_off(SDS_HEADER);
        if hash(&body) != entry.hash {
            return Err(other(SECURE, loc, "$SDS descriptor hash is wrong"));
        }
        Descriptor::parse(&body)?;
        Ok(body)
    }

    /// The raw descriptor of `id`: the first copy that is valid. `Ok(None)`
    /// when `$SII` has no such id.
    pub fn descriptor(&self, id: u32) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.locate(id)? else {
            return Ok(None);
        };
        match self.read_copy(&entry, false) {
            Ok(v) => Ok(Some(v)),
            Err(first) => self
                .read_copy(&entry, true)
                .map(Some)
                // Neither copy is usable: say why the first one was not.
                .map_err(|_| first),
        }
    }

    /// Compares the two copies of `id`'s entry. `Ok(None)` when `$SII` has
    /// no such id.
    pub fn check(&self, id: u32) -> Result<Option<CopyCheck>> {
        let Some(entry) = self.locate(id)? else {
            return Ok(None);
        };
        let first = self.read_copy(&entry, false);
        let second = self.read_copy(&entry, true);
        Ok(Some(CopyCheck {
            primary_valid: first.is_ok(),
            mirror_valid: second.is_ok(),
            identical: matches!((&first, &second), (Ok(a), Ok(b)) if a == b),
        }))
    }
}

/// The descriptors read so far, by security id.
#[derive(Default)]
pub(crate) struct Cache {
    pub(crate) secure: Option<Arc<Secure>>,
    descriptors: HashMap<u32, Arc<[u8]>>,
}

impl Cache {
    pub(crate) fn get(&self, id: u32) -> Option<Arc<[u8]>> {
        self.descriptors.get(&id).cloned()
    }

    pub(crate) fn put(&mut self, id: u32, d: Arc<[u8]>) {
        if self.descriptors.len() >= CACHE {
            self.descriptors.clear();
        }
        self.descriptors.insert(id, d);
    }
}

/// A damaged `$Secure` as the error `FileSystem::security` returns.
pub(crate) fn missing_secure() -> Error {
    other(
        SECURE,
        Location::Object(SECURE_RECORD),
        "a file has a security id but the volume has no usable $Secure",
    )
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A SID from its text form.
    pub fn sid(text: &str) -> Sid {
        Sid::parse_str(text).unwrap()
    }

    /// One ACE as bytes: `ty`, `flags`, `mask`, trustee.
    pub fn ace(ty: u8, flags: u8, mask: u32, who: &Sid) -> Vec<u8> {
        let s = who.to_bytes();
        let mut v = vec![ty, flags];
        v.extend_from_slice(&u16::try_from(8 + s.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&mask.to_le_bytes());
        v.extend_from_slice(&s);
        v
    }

    /// An ACL from ACE bytes.
    pub fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut v = vec![2, 0];
        v.extend_from_slice(&u16::try_from(8 + body.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&u16::try_from(aces.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&body);
        v
    }

    /// A self-relative descriptor. `dacl`: `None` is absent, `Some(None)` is
    /// the NULL DACL, `Some(Some(bytes))` a list.
    pub fn descriptor(
        owner: Option<&Sid>,
        group: Option<&Sid>,
        dacl: Option<Option<&[u8]>>,
        extra_control: u16,
    ) -> Vec<u8> {
        let mut ctl = control::SELF_RELATIVE | extra_control;
        let mut body = Vec::new();
        let mut put = |bytes: &[u8]| {
            let at = 20 + body.len();
            body.extend_from_slice(bytes);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            u32::try_from(at).unwrap()
        };
        let o = owner.map_or(0, |s| put(&s.to_bytes()));
        let g = group.map_or(0, |s| put(&s.to_bytes()));
        let d = match dacl {
            None => 0,
            Some(None) => {
                ctl |= control::DACL_PRESENT;
                0
            }
            Some(Some(list)) => {
                ctl |= control::DACL_PRESENT;
                put(list)
            }
        };
        let mut v = vec![REVISION, 0];
        v.extend_from_slice(&ctl.to_le_bytes());
        for off in [o, g, 0, d] {
            v.extend_from_slice(&off.to_le_bytes());
        }
        v.extend_from_slice(&body);
        v
    }

    /// The descriptors of the test volume's `$Secure`, by security id.
    pub fn volume_descriptors() -> Vec<(u32, Vec<u8>)> {
        let system = sid("S-1-5-18");
        let admins = sid("S-1-5-32-544");
        let users = sid("S-1-5-32-545");
        let everyone = sid("S-1-1-0");
        let user = sid("S-1-5-21-1004336348-1177238915-682003330-1001");
        let oi_ci = ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT;
        let a = acl(&[
            ace(ace_type::ALLOWED, oi_ci, rights::FULL_CONTROL, &admins),
            ace(ace_type::ALLOWED, oi_ci, rights::FULL_CONTROL, &system),
            ace(ace_type::ALLOWED, oi_ci, rights::READ_EXECUTE, &users),
        ]);
        let b = acl(&[
            ace(ace_type::DENIED, 0, 0x0000_0002, &everyone),
            ace(
                ace_type::ALLOWED,
                oi_ci | ace_flags::INHERITED,
                rights::MODIFY,
                &user,
            ),
            ace(
                ace_type::ALLOWED,
                ace_flags::INHERITED | ace_flags::INHERIT_ONLY,
                rights::GENERIC_READ,
                &everyone,
            ),
        ]);
        vec![
            (
                0x100,
                descriptor(
                    Some(&admins),
                    Some(&system),
                    Some(Some(&a)),
                    control::DACL_AUTO_INHERITED,
                ),
            ),
            (
                0x101,
                descriptor(
                    Some(&user),
                    Some(&users),
                    Some(Some(&b)),
                    control::DACL_AUTO_INHERITED | control::DACL_PROTECTED,
                ),
            ),
            (0x102, descriptor(Some(&system), None, Some(None), 0)),
        ]
    }

    #[test]
    fn sid_text_round_trips() {
        for text in [
            "S-1-0-0",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-1004336348-1177238915-682003330-1001",
        ] {
            let s = sid(text);
            assert_eq!(s.to_string(), text);
            let (parsed, used) = Sid::parse(&s.to_bytes()).unwrap();
            assert_eq!(parsed, s);
            assert_eq!(used, s.to_bytes().len());
        }
        assert_eq!(
            sid("S-1-5-32-544").well_known_name(),
            Some("Administrators")
        );
        assert_eq!(sid("S-1-5-21-1-2-3-1000").well_known_name(), None);
        assert!(Sid::parse_str("S-2-5-18").is_none());
        assert!(Sid::parse_str("S-1-5-x").is_none());
    }

    #[test]
    fn descriptor_parses() {
        let (_, bytes) = volume_descriptors().remove(0);
        let d = Descriptor::parse(&bytes).unwrap();
        assert_eq!(d.owner, Some(sid("S-1-5-32-544")));
        assert_eq!(d.group, Some(sid("S-1-5-18")));
        let acl = d.dacl.acl().unwrap();
        assert_eq!(acl.aces.len(), 3);
        assert_eq!(acl.aces[0].kind(), AceKind::Allow);
        assert_eq!(acl.aces[2].mask, rights::READ_EXECUTE);
        assert_eq!(d.sacl, AclSlot::Absent);
    }

    #[test]
    fn null_dacl_is_not_an_absent_one() {
        let all = volume_descriptors();
        let null = Descriptor::parse(&all[2].1).unwrap();
        assert_eq!(null.dacl, AclSlot::Null);
        let none = Descriptor::parse(&descriptor(None, None, None, 0)).unwrap();
        assert_eq!(none.dacl, AclSlot::Absent);
        assert_eq!(none.owner, None);
    }

    #[test]
    fn inherited_and_protected_bits_read_back() {
        let all = volume_descriptors();
        let d = Descriptor::parse(&all[1].1).unwrap();
        assert!(d.control & control::DACL_PROTECTED != 0);
        let aces = &d.dacl.acl().unwrap().aces;
        assert!(!aces[0].inherited());
        assert!(aces[1].inherited());
        assert_eq!(aces[0].kind(), AceKind::Deny);
    }

    #[test]
    fn object_and_unknown_aces_are_kept_as_special() {
        let who = sid("S-1-1-0");
        let s = who.to_bytes();
        // An object ACE with an object type GUID.
        let mut obj = vec![0x05, 0];
        obj.extend_from_slice(&u16::try_from(8 + 4 + 16 + s.len()).unwrap().to_le_bytes());
        obj.extend_from_slice(&0x20u32.to_le_bytes());
        obj.extend_from_slice(&1u32.to_le_bytes());
        obj.extend_from_slice(&[7u8; 16]);
        obj.extend_from_slice(&s);
        // A type nobody knows.
        let unknown = vec![0x7F, 0, 8, 0, 1, 2, 3, 4];
        let list = acl(&[obj, unknown]);
        let d = Descriptor::parse(&descriptor(None, None, Some(Some(&list)), 0)).unwrap();
        let aces = &d.dacl.acl().unwrap().aces;
        assert_eq!(aces[0].kind(), AceKind::Special);
        assert_eq!(aces[0].object_types, vec![[7u8; 16]]);
        assert_eq!(aces[0].sid, Some(who));
        assert_eq!(aces[1].extra, vec![1, 2, 3, 4]);
        assert_eq!(aces[1].sid, None);
    }

    #[test]
    fn simple_rights_follow_the_security_tab() {
        let full = rights::Simple::of(rights::FULL_CONTROL);
        assert!(full.full_control && full.modify && full.read && full.write && !full.special);
        assert_eq!(full.label(), Some("Full control"));
        let m = rights::Simple::of(rights::MODIFY);
        assert!(!m.full_control && m.modify && m.read_execute && !m.special);
        assert_eq!(m.label(), Some("Modify"));
        let rx = rights::Simple::of(rights::GENERIC_READ | rights::GENERIC_EXECUTE);
        assert!(rx.read_execute && !rx.write);
        assert_eq!(rx.label(), Some("Read & execute"));
        // A mask with a bit no set explains is special.
        let odd = rights::Simple::of(rights::READ | 0x0000_0004);
        assert!(odd.read && odd.special);
        let none = rights::Simple::of(0);
        assert_eq!(none.label(), None);
    }

    #[test]
    fn hash_is_the_documented_rotate_and_add() {
        assert_eq!(hash(&[]), 0);
        assert_eq!(hash(&1u32.to_le_bytes()), 1);
        let two: Vec<u8> = [1u32, 2].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(hash(&two), 1u32.rotate_left(3).wrapping_add(2));
    }

    // Malformed and hostile descriptors: every one is an error, none panics.

    #[test]
    fn wrong_revision_or_not_self_relative_is_refused() {
        let good = volume_descriptors().remove(0).1;
        let mut bad = good.clone();
        bad[0] = 2;
        assert!(Descriptor::parse(&bad).is_err());
        let mut bad = good.clone();
        bad[3] &= 0x7F; // clears SELF_RELATIVE
        assert!(Descriptor::parse(&bad).is_err());
        assert!(Descriptor::parse(&good[..10]).is_err());
        assert!(Descriptor::parse(&[]).is_err());
    }

    #[test]
    fn offsets_outside_the_descriptor_are_refused() {
        let good = volume_descriptors().remove(0).1;
        for field in [4usize, 8, 16] {
            for value in [1u32, 19, u32::try_from(good.len()).unwrap(), 0xFFFF_FFFF] {
                let mut bad = good.clone();
                bad[field..field + 4].copy_from_slice(&value.to_le_bytes());
                assert!(Descriptor::parse(&bad).is_err(), "{field} {value}");
            }
        }
    }

    #[test]
    fn a_truncated_descriptor_is_refused_at_every_length() {
        for (_, good) in volume_descriptors() {
            for cut in 0..good.len() {
                // No cut may panic; a cut that removes data is an error.
                let r = Descriptor::parse(&good[..cut]);
                if cut < good.len() - 4 {
                    assert!(r.is_err(), "cut {cut}");
                }
            }
        }
    }

    #[test]
    fn hostile_acl_fields_are_refused() {
        let who = sid("S-1-1-0");
        let one = ace(ace_type::ALLOWED, 0, 1, &who);
        let build = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut list = acl(std::slice::from_ref(&one));
            mutate(&mut list);
            descriptor(None, None, Some(Some(&list)), 0)
        };
        // ACL revision 0, 9; size smaller than the header; size past the buffer.
        assert!(Descriptor::parse(&build(&|l| l[0] = 0)).is_err());
        assert!(Descriptor::parse(&build(&|l| l[0] = 9)).is_err());
        assert!(
            Descriptor::parse(&build(&|l| l[2..4].copy_from_slice(&4u16.to_le_bytes()))).is_err()
        );
        assert!(
            Descriptor::parse(&build(
                &|l| l[2..4].copy_from_slice(&0xFFF0u16.to_le_bytes())
            ))
            .is_err()
        );
        // More ACEs than the list can hold, and more than the cap.
        assert!(
            Descriptor::parse(&build(&|l| l[4..6].copy_from_slice(&2u16.to_le_bytes()))).is_err()
        );
        assert!(
            Descriptor::parse(&build(
                &|l| l[4..6].copy_from_slice(&0xFFFFu16.to_le_bytes())
            ))
            .is_err()
        );
        // ACE size 0, 3, not a multiple of 4, and past the ACL.
        for size in [0u16, 3, 6, 0x4000] {
            assert!(
                Descriptor::parse(&build(&|l| l[10..12].copy_from_slice(&size.to_le_bytes())))
                    .is_err(),
                "ace size {size}"
            );
        }
        // A SID with 16 sub-authorities, and with revision 2.
        assert!(Descriptor::parse(&build(&|l| l[17] = 16)).is_err());
        assert!(Descriptor::parse(&build(&|l| l[16] = 2)).is_err());
    }

    #[test]
    fn no_single_byte_change_panics() {
        for (_, good) in volume_descriptors() {
            for at in 0..good.len() {
                for value in [0u8, 1, 0x7F, 0xFF] {
                    let mut bad = good.clone();
                    bad[at] = value;
                    let _ = Descriptor::parse(&bad);
                }
            }
        }
    }

    #[test]
    fn an_oversized_descriptor_is_refused() {
        assert!(Descriptor::parse(&vec![0u8; MAX_DESCRIPTOR + 1]).is_err());
    }
}

#[cfg(test)]
mod volume_tests {
    use super::tests::{sid, volume_descriptors};
    use super::*;
    use crate::test_volume as tv;
    use crate::test_volume::secured as sv;
    use crate::{Ntfs, mount};
    use atlas_fs_core::fs::{FileSystem, NodeId};
    use atlas_fs_core::io::block::MemSource;

    fn open(image: Vec<u8>) -> Ntfs {
        mount(Arc::new(MemSource::new(image))).unwrap()
    }

    fn node(n: u64) -> NodeId {
        NodeId(n)
    }

    #[test]
    fn a_file_reads_back_its_descriptor() {
        let fs = open(sv::secured().image);
        let all = volume_descriptors();
        for (record, which) in [(tv::R_HELLO, 0), (tv::R_DOCS, 1), (tv::R_ZED, 2)] {
            let raw = fs.security(node(record)).unwrap().unwrap();
            assert_eq!(&*raw, &all[which].1[..], "record {record}");
        }
        let hello = Descriptor::parse(&fs.security(node(tv::R_HELLO)).unwrap().unwrap()).unwrap();
        assert_eq!(hello.owner, Some(sid("S-1-5-32-544")));
        let zed = Descriptor::parse(&fs.security(node(tv::R_ZED)).unwrap().unwrap()).unwrap();
        assert_eq!(zed.dacl, AclSlot::Null);
        // The second read comes from the cache and is the same.
        let again = fs.security(node(tv::R_HELLO)).unwrap().unwrap();
        assert_eq!(&*again, &all[0].1[..]);
    }

    #[test]
    fn nodes_without_a_usable_id_have_none() {
        let fs = open(sv::secured().image);
        // An old-form $STANDARD_INFORMATION, and an id $SII does not have.
        assert!(fs.security(node(tv::R_BIG)).unwrap().is_none());
        assert!(fs.security(node(tv::R_ALPHA)).unwrap().is_none());
        // A volume with no $Secure at all.
        let plain = open(tv::standard().image);
        assert!(plain.security(node(tv::R_HELLO)).unwrap().is_none());
        // A record that does not exist.
        assert!(plain.security(node(9999)).is_err());
    }

    /// The old form Windows' `format` gives the root: a 48-byte
    /// `$STANDARD_INFORMATION` and a `$SECURITY_DESCRIPTOR` attribute in the record.
    #[test]
    fn a_node_with_its_own_security_descriptor_attribute_reads_it_back() {
        let mut image = sv::secured().image;
        let valid = volume_descriptors().remove(0).1;
        let mut damaged = valid.clone();
        // The owner offset points far outside the descriptor.
        damaged[4..8].copy_from_slice(&0x7FFF_FFF0u32.to_le_bytes());
        let hostile = vec![0xFFu8; 64];
        let mut set = |n: usize, attr: Vec<u8>| {
            let rec = tv::record(
                u32::try_from(n).unwrap(),
                1,
                0,
                &[tv::std_info(0x20), attr, tv::resident(0x80, "", b"x", 9)],
            );
            tv::put(&mut image, tv::MFT_LCN * tv::CLUSTER + n * tv::RECORD, &rec);
        };
        set(20, tv::resident(0x50, "", &valid, 3));
        set(25, tv::resident(0x50, "", &damaged, 3));
        set(19, tv::resident(0x50, "", &hostile, 3));
        let big = tv::NonRes {
            start_vcn: 0,
            last_vcn: 0,
            allocated: 1024,
            real: u64::try_from(valid.len()).unwrap(),
            init: u64::try_from(valid.len()).unwrap(),
            flags: 0,
        };
        set(
            24,
            tv::nonresident(0x50, "", big, &tv::mapping_pairs(&[(1, Some(60))]), 3),
        );
        let fs = open(image);
        // A valid resident descriptor is returned as it is.
        let raw = fs.security(node(20)).unwrap().unwrap();
        assert_eq!(&*raw, &valid[..]);
        // A damaged or hostile one is an error, never a panic and never raw bytes.
        assert!(fs.security(node(25)).is_err());
        assert!(fs.security(node(19)).is_err());
        // A non-resident one (mkntfs) is read from its clusters when asked
        // for: these hold no descriptor, so it is an error.
        assert!(fs.security(node(24)).is_err());
    }

    #[test]
    fn a_security_id_without_a_secure_file_is_an_error() {
        let mut image = sv::secured().image;
        // Record 9 is no longer in use (its flags, at 0x16, say so).
        let rec = tv::MFT_LCN * tv::CLUSTER + 9 * tv::RECORD;
        image[rec + 0x16] = 0;
        let fs = open(image);
        assert!(fs.security(node(tv::R_HELLO)).is_err());
    }

    #[test]
    fn the_index_finds_every_id_through_its_blocks() {
        let fs = open(sv::secured().image);
        let secure = fs.secure().unwrap();
        for id in [sv::SEC_ADMINS, sv::SEC_PROTECTED, sv::SEC_NULL_DACL] {
            assert_eq!(secure.locate(id).unwrap().unwrap().id, id);
        }
        for id in [0, 0x99, 0x105, 0x200, u32::MAX] {
            assert!(secure.locate(id).unwrap().is_none(), "{id:#x}");
        }
    }

    #[test]
    fn a_damaged_first_copy_falls_back_to_the_mirror() {
        let mut image = sv::secured().image;
        // A byte of the first entry's descriptor in the first copy.
        image[sv::SDS_LCN * tv::CLUSTER + 40] ^= 0xFF;
        let fs = open(image);
        let all = volume_descriptors();
        let raw = fs.security(node(tv::R_HELLO)).unwrap().unwrap();
        assert_eq!(&*raw, &all[0].1[..]);
        let check = fs.secure().unwrap().check(sv::SEC_ADMINS).unwrap().unwrap();
        assert!(!check.primary_valid && check.mirror_valid && !check.identical);
        // The untouched entries still agree.
        let ok = fs
            .secure()
            .unwrap()
            .check(sv::SEC_PROTECTED)
            .unwrap()
            .unwrap();
        assert!(ok.primary_valid && ok.mirror_valid && ok.identical);
    }

    #[test]
    fn both_copies_damaged_is_an_error_not_a_guess() {
        let mut image = sv::secured().image;
        image[sv::SDS_LCN * tv::CLUSTER + 40] ^= 0xFF;
        image[sv::SDS_MIRROR_LCN * tv::CLUSTER + 41] ^= 0xFF;
        let fs = open(image);
        assert!(fs.security(node(tv::R_HELLO)).is_err());
        // Other ids are not affected.
        assert!(fs.security(node(tv::R_DOCS)).unwrap().is_some());
    }

    #[test]
    fn index_entries_that_lie_are_refused() {
        let fs = open(sv::secured().image);
        // Offset past the end of $SDS.
        assert!(fs.security(node(tv::R_INIT)).is_err());
        // The entry holds another id than its key.
        assert!(fs.security(node(tv::R_SECRET)).is_err());
    }

    #[test]
    fn a_header_that_disagrees_with_the_index_is_refused() {
        // The entry's own id changed in both copies: $SII still says the original.
        let mut image = sv::secured().image;
        image[sv::SDS_LCN * tv::CLUSTER + 4] ^= 0x01;
        image[sv::SDS_MIRROR_LCN * tv::CLUSTER + 4] ^= 0x01;
        let fs = open(image);
        assert!(fs.security(node(tv::R_HELLO)).is_err());
    }

    #[test]
    fn an_index_that_is_not_ordered_as_integers_is_refused() {
        let mut image = sv::secured().image;
        // $SII's $INDEX_ROOT value starts with the collation rule at +4.
        let rec = tv::MFT_LCN * tv::CLUSTER + 9 * tv::RECORD;
        let spot = image[rec..rec + tv::RECORD]
            .windows(8)
            .position(|w| w[..4] == 0x30u32.to_le_bytes() && w[4..] == 0x10u32.to_le_bytes())
            .unwrap();
        image[rec + spot + 4] = 1;
        let fs = open(image);
        assert!(fs.security(node(tv::R_HELLO)).is_err());
    }

    #[test]
    fn a_missing_sds_stream_is_refused() {
        let mut image = sv::secured().image;
        // Rename the stream: its name is UTF-16 "$SDS" in record 9.
        let rec = tv::MFT_LCN * tv::CLUSTER + 9 * tv::RECORD;
        let name: Vec<u8> = "$SDS".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let spot = image[rec..rec + tv::RECORD]
            .windows(name.len())
            .position(|w| w == name)
            .unwrap();
        image[rec + spot + 2] = b'X';
        let fs = open(image);
        assert!(fs.security(node(tv::R_HELLO)).is_err());
    }

    #[test]
    fn a_view_index_that_points_back_at_itself_ends_in_an_error() {
        // Block 1 (VCN 2): its last entry gets a sub-node pointer to VCN 2.
        let mut image = sv::secured().image;
        let blk = (sv::SII_LCN + 2) * tv::CLUSTER;
        // Entries start at 0x40; two key entries of 0x28 bytes, then the last.
        let last = blk + 0x40 + 2 * 0x28;
        image[last + 8] = 0x18; // entry length 0x10 -> 0x18
        image[last + 12] = 3; // HAS_SUB | LAST
        image[last + 0x10..last + 0x18].copy_from_slice(&2u64.to_le_bytes());
        let used = u32::from_le_bytes(image[blk + 0x1C..blk + 0x20].try_into().unwrap()) + 8;
        image[blk + 0x1C..blk + 0x20].copy_from_slice(&used.to_le_bytes());
        let fs = open(image);
        let secure = fs.secure().unwrap();
        // An id above every key goes root -> block 1 -> block 1 -> ...
        assert!(secure.locate(0x500).is_err());
        // Ids that never reach the loop are unaffected.
        assert!(secure.locate(sv::SEC_ADMINS).unwrap().is_some());
        assert!(secure.locate(sv::SEC_WRONG_ID).is_err()); // its entry lies, not the loop
    }
}

/// Reads `$Secure` on a Windows-made volume. Needs an image on disk, so it is
/// ignored: run it with `ATLAS_NTFS_WINDOWS_IMAGE=<fixed VHD or raw NTFS image>`
/// and `cargo test --lib windows_made -- --ignored --nocapture`. Read-only.
#[cfg(test)]
mod windows_made {
    use super::*;
    use crate::mount;
    use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
    use atlas_fs_core::io::block::MemSource;

    #[test]
    #[ignore = "needs a Windows-made NTFS image (ATLAS_NTFS_WINDOWS_IMAGE)"]
    #[allow(clippy::print_stdout)]
    fn every_node_of_a_windows_made_volume_reads_back_a_valid_descriptor() {
        let Some(path) = std::env::var_os("ATLAS_NTFS_WINDOWS_IMAGE") else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        // The NTFS boot sector is on a sector boundary: the first one with the OEM id.
        let at = (0..bytes.len() / 512)
            .map(|s| s * 512)
            .find(|&o| bytes.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
            .expect("no NTFS boot sector");
        let fs = mount(Arc::new(MemSource::new(bytes[at..].to_vec()))).unwrap();
        let (mut seen, mut with, mut dirs) = (0usize, 0usize, 0usize);
        let mut queue = vec![fs.root()];
        while let Some(dir) = queue.pop() {
            let mut stream = fs.read_dir(dir).unwrap();
            let mut batch = DirBatch::new();
            loop {
                batch.clear();
                let progress = stream.next_batch(&mut batch, 256).unwrap();
                for e in batch.iter() {
                    seen += 1;
                    let raw = fs
                        .security(e.node)
                        .unwrap_or_else(|err| panic!("{}: {err}", e.name));
                    if let Some(raw) = raw {
                        with += 1;
                        let d = Descriptor::parse(&raw)
                            .unwrap_or_else(|err| panic!("{}: {err}", e.name));
                        println!(
                            "{:<24} owner {:?} dacl {:?}",
                            e.name,
                            d.owner.as_ref().map(ToString::to_string),
                            d.dacl.acl().map(|a| a.aces.len())
                        );
                    }
                    if e.is_browsable() {
                        dirs += 1;
                        queue.push(e.node);
                    }
                }
                if matches!(progress, DirProgress::Done) {
                    break;
                }
            }
        }
        let secure = fs.secure().unwrap();
        let mut checked = 0;
        for id in 0x100..0x140u32 {
            if let Some(c) = secure.check(id).unwrap() {
                assert!(c.primary_valid, "{id:#x}");
                assert!(c.identical, "{id:#x}: {c:?}");
                checked += 1;
            }
        }
        println!("nodes {seen} (folders {dirs}), with a descriptor {with}, ids checked {checked}");
        assert!(with > 0 && checked > 0);
    }

    /// The measurement of design §7.3: what our inheritance computes for a
    /// child against what Windows wrote for it, and that our encoder gives back
    /// the bytes Windows wrote. Read-only.
    #[test]
    #[ignore = "needs a Windows-made NTFS image with folders (ATLAS_NTFS_WINDOWS_IMAGE)"]
    #[allow(clippy::print_stdout)]
    fn inheritance_matches_what_windows_wrote() {
        use crate::security::inherit::inherit;
        let Some(path) = std::env::var_os("ATLAS_NTFS_WINDOWS_IMAGE") else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let at = (0..bytes.len() / 512)
            .map(|s| s * 512)
            .find(|&o| bytes.get(o + 3..o + 11) == Some(b"NTFS    ".as_slice()))
            .expect("no NTFS boot sector");
        let fs = mount(Arc::new(MemSource::new(bytes[at..].to_vec()))).unwrap();
        let root_raw = fs
            .security(fs.root())
            .unwrap()
            .expect("root has a descriptor");
        let root = Descriptor::parse(&root_raw).unwrap();
        assert_eq!(
            root.to_bytes().unwrap(),
            root_raw.to_vec(),
            "root round trip"
        );
        let (mut compared, mut matched, mut round, mut skipped) = (0, 0, 0, 0);
        let mut queue = vec![(fs.root(), root, String::new())];
        while let Some((dir, parent, path)) = queue.pop() {
            let mut stream = fs.read_dir(dir).unwrap();
            let mut batch = DirBatch::new();
            loop {
                batch.clear();
                let progress = stream.next_batch(&mut batch, 256).unwrap();
                for e in batch.iter() {
                    let Some(raw) = fs.security(e.node).unwrap() else {
                        continue;
                    };
                    let d = Descriptor::parse(&raw).unwrap();
                    let again = d.to_bytes().unwrap();
                    if again == raw.to_vec() {
                        round += 1;
                    } else {
                        println!("ROUND TRIP DIFFERS {path}/{}", e.name);
                    }
                    let folder = e.is_browsable();
                    // The inherited part of the DACL (explicit entries come first).
                    let inherited_of = |d: &Descriptor| -> Vec<Ace> {
                        d.dacl
                            .acl()
                            .map(|a| a.aces.iter().filter(|x| x.inherited()).cloned().collect())
                            .unwrap_or_default()
                    };
                    let want = inherited_of(&d);
                    if !want.is_empty() {
                        compared += 1;
                        let got = inherit(&parent, folder)
                            .map(|o| inherited_of(&o))
                            .unwrap_or_default();
                        if got == want {
                            matched += 1;
                        } else {
                            println!("MISMATCH {path}/{} (folder {folder})", e.name);
                            println!("  windows: {want:?}");
                            println!("  ours:    {got:?}");
                        }
                    } else {
                        skipped += 1;
                    }
                    if folder {
                        queue.push((e.node, d, format!("{path}/{}", e.name)));
                    }
                }
                if matches!(progress, DirProgress::Done) {
                    break;
                }
            }
        }
        println!(
            "round trips {round}; inherited children compared {compared}, matched {matched}, other {skipped}"
        );
        assert_eq!(compared, matched, "inheritance differs from Windows");
    }
}
