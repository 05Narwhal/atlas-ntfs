// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Editing a descriptor the way the Security tab does: the rows grouped by
//! principal, set a principal's rights, remove a principal, change the owner,
//! turn inheritance off (keeping the inherited entries as explicit ones, or
//! dropping them) and on again.
//!
//! These are pure transforms over [`Descriptor`]. Every result keeps the ACL
//! in canonical order (explicit denies, explicit allows, then the inherited
//! entries as they were), which Windows' Security tab requires: a list in any
//! other order is reported there as "incorrectly ordered".

use super::inherit::{inherit_ace, reinherit};
use super::{Ace, Acl, AclSlot, Descriptor, Sid, ace_flags, ace_type, control, rights};

/// The flag bits that say where an ACE applies (`Row::scope` holds them).
pub const SCOPE_BITS: u8 = ace_flags::OBJECT_INHERIT
    | ace_flags::CONTAINER_INHERIT
    | ace_flags::NO_PROPAGATE_INHERIT
    | ace_flags::INHERIT_ONLY;

/// Where an ACE applies, in the words of the Security tab's "Applies to".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// This folder only.
    ThisFolder,
    /// This folder, its subfolders and its files.
    ThisFolderSubfoldersFiles,
    /// This folder and its subfolders.
    ThisFolderSubfolders,
    /// This folder and its files.
    ThisFolderFiles,
    /// Subfolders and files only.
    SubfoldersFiles,
    /// Subfolders only.
    Subfolders,
    /// Files only.
    Files,
}

impl Applies {
    /// The ACE flags that give this scope.
    pub fn flags(self) -> u8 {
        use ace_flags::{CONTAINER_INHERIT as CI, INHERIT_ONLY as IO, OBJECT_INHERIT as OI};
        match self {
            Self::ThisFolder => 0,
            Self::ThisFolderSubfoldersFiles => OI | CI,
            Self::ThisFolderSubfolders => CI,
            Self::ThisFolderFiles => OI,
            Self::SubfoldersFiles => OI | CI | IO,
            Self::Subfolders => CI | IO,
            Self::Files => OI | IO,
        }
    }

    /// The scope of an ACE's flags, when it is one of the seven the tab
    /// names (`NO_PROPAGATE_INHERIT` is not one of them).
    pub fn of(flags: u8) -> Option<Self> {
        use ace_flags::{CONTAINER_INHERIT as CI, INHERIT_ONLY as IO, OBJECT_INHERIT as OI};
        match flags & SCOPE_BITS {
            0 => Some(Self::ThisFolder),
            x if x == OI | CI => Some(Self::ThisFolderSubfoldersFiles),
            x if x == CI => Some(Self::ThisFolderSubfolders),
            x if x == OI => Some(Self::ThisFolderFiles),
            x if x == OI | CI | IO => Some(Self::SubfoldersFiles),
            x if x == CI | IO => Some(Self::Subfolders),
            x if x == OI | IO => Some(Self::Files),
            _ => None,
        }
    }

    /// The tab's wording.
    pub fn label(self) -> &'static str {
        match self {
            Self::ThisFolder => "This folder only",
            Self::ThisFolderSubfoldersFiles => "This folder, subfolders and files",
            Self::ThisFolderSubfolders => "This folder and subfolders",
            Self::ThisFolderFiles => "This folder and files",
            Self::SubfoldersFiles => "Subfolders and files only",
            Self::Subfolders => "Subfolders only",
            Self::Files => "Files only",
        }
    }
}

/// One row of the Security tab: a principal, what it is allowed and denied,
/// and where that applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The trustee.
    pub sid: Sid,
    /// The entries come from the parent.
    pub inherited: bool,
    /// The scope flags of the entries ([`Applies::of`] names them).
    pub scope: u8,
    /// The rights the entries allow (generic bits mapped).
    pub allow: u32,
    /// The rights the entries deny (generic bits mapped).
    pub deny: u32,
}

/// The rows of a DACL: the allow and deny entries of one principal with the
/// same origin and scope are one row. Entries that are not plain allow or
/// deny entries (audit, object and callback types) are not rows; the
/// Advanced view shows them.
pub fn rows(acl: &Acl) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    for ace in &acl.aces {
        let Some(sid) = &ace.sid else { continue };
        let allow = ace.ty == ace_type::ALLOWED;
        if !allow && ace.ty != ace_type::DENIED {
            continue;
        }
        let scope = ace.flags & SCOPE_BITS;
        let mask = rights::map_generic(ace.mask);
        let at = out
            .iter()
            .position(|r| r.sid == *sid && r.inherited == ace.inherited() && r.scope == scope);
        let index = match at {
            Some(i) => i,
            None => {
                out.push(Row {
                    sid: sid.clone(),
                    inherited: ace.inherited(),
                    scope,
                    allow: 0,
                    deny: 0,
                });
                out.len().saturating_sub(1)
            }
        };
        let Some(row) = out.get_mut(index) else {
            continue;
        };
        if allow {
            row.allow |= mask;
        } else {
            row.deny |= mask;
        }
    }
    out
}

/// The access mask a set of ticked simple permissions stands for.
pub fn mask_of(simple: &rights::Simple) -> u32 {
    if simple.full_control {
        return rights::FULL_CONTROL;
    }
    let mut mask = 0;
    for (on, set) in [
        (simple.modify, rights::MODIFY),
        (simple.read_execute, rights::READ_EXECUTE),
        (simple.read, rights::READ),
        (simple.write, rights::WRITE),
    ] {
        if on {
            mask |= set;
        }
    }
    mask
}

/// Whether an ACE of `child` can have come from the explicit entries of the
/// nearest ancestor that has one: the index into `ancestors` (the parent
/// first) of the folder to name in "Inherited from".
pub fn inherited_from(ace: &Ace, ancestors: &[&Descriptor], is_folder: bool) -> Option<usize> {
    for (i, ancestor) in ancestors.iter().enumerate() {
        let Some(acl) = ancestor.dacl.acl().or_else(|| ancestor.sacl.acl()) else {
            continue;
        };
        let owner_group = (ancestor.owner.as_ref(), ancestor.group.as_ref());
        for source in acl.aces.iter().filter(|a| !a.inherited()) {
            // Walk the entry down through the folders between the ancestor and the child.
            let mut level = vec![source.clone()];
            for _ in 0..i {
                level = level
                    .iter()
                    .flat_map(|a| inherit_ace(a, true, owner_group.0, owner_group.1))
                    .collect();
            }
            let last: Vec<Ace> = level
                .iter()
                .flat_map(|a| inherit_ace(a, is_folder, owner_group.0, owner_group.1))
                .collect();
            let creator = source.sid.as_ref().is_some_and(super::inherit::is_creator);
            if last.iter().any(|a| {
                a.ty == ace.ty
                    && a.flags == ace.flags
                    && a.mask == ace.mask
                    && (creator || a.sid == ace.sid)
            }) {
                return Some(i);
            }
        }
    }
    None
}

fn dacl_mut(d: &mut Descriptor) -> &mut Acl {
    if !matches!(d.dacl, AclSlot::Acl(_)) {
        d.dacl = AclSlot::Acl(Acl::new(Vec::new()));
    }
    d.control |= control::DACL_PRESENT;
    let slot = &mut d.dacl;
    // The slot was made a list above; the loop makes the match total without a panic.
    loop {
        match slot {
            AclSlot::Acl(a) => return a,
            AclSlot::Absent | AclSlot::Null => *slot = AclSlot::Acl(Acl::new(Vec::new())),
        }
    }
}

impl Descriptor {
    /// Sets what `sid` is allowed (`allow`) or denied (`deny`) with `scope`:
    /// the explicit entry for that principal, kind and scope is replaced (or
    /// removed when the mask is 0). A NULL DACL becomes a list first.
    pub fn set_rights(&mut self, sid: &Sid, allow: bool, mask: u32, scope: u8) {
        let ty = if allow {
            ace_type::ALLOWED
        } else {
            ace_type::DENIED
        };
        let acl = dacl_mut(self);
        acl.aces.retain(|a| {
            !(a.ty == ty
                && !a.inherited()
                && a.sid.as_ref() == Some(sid)
                && a.flags & SCOPE_BITS == scope & SCOPE_BITS)
        });
        if mask != 0 {
            acl.aces
                .push(Ace::new(ty, scope & SCOPE_BITS, mask, sid.clone()));
        }
        acl.canonicalise();
    }

    /// Removes every explicit entry of `sid` from the DACL.
    pub fn remove_principal(&mut self, sid: &Sid) {
        if let AclSlot::Acl(acl) = &mut self.dacl {
            acl.aces
                .retain(|a| a.inherited() || a.sid.as_ref() != Some(sid));
        }
    }

    /// Changes the owner.
    pub fn set_owner(&mut self, sid: Sid) {
        self.owner = Some(sid);
        self.control &= !control::OWNER_DEFAULTED;
    }

    /// Turns inheritance off: the DACL stops receiving entries from the
    /// parent. With `keep` the inherited entries stay as explicit ones
    /// ("Convert inherited permissions into explicit permissions"), else they
    /// are removed.
    pub fn disable_inheritance(&mut self, keep: bool) {
        self.control |= control::DACL_PROTECTED;
        if let AclSlot::Acl(acl) = &mut self.dacl {
            if keep {
                for a in acl.aces.iter_mut().filter(|a| a.inherited()) {
                    a.flags &= !ace_flags::INHERITED;
                }
            } else {
                acl.aces.retain(|a| !a.inherited());
            }
            acl.canonicalise();
        }
    }

    /// Turns inheritance on: the DACL takes the parent's inheritable entries
    /// again, in place of any inherited ones it had.
    pub fn enable_inheritance(&mut self, parent: &Descriptor, is_folder: bool) {
        self.control &= !control::DACL_PROTECTED;
        *self = reinherit(self, parent, is_folder);
    }
}
