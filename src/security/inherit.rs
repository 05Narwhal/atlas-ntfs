// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ACE inheritance: the descriptor a new file or folder gets from its
//! parent, and the descriptor an existing child gets when its parent's
//! permissions change.
//!
//! The rules are Microsoft's documented ones (the ACE inheritance rules of
//! "How Security Descriptors and ACLs Work"):
//!
//! - A file takes the parent's ACEs that have `OBJECT_INHERIT`. A folder
//!   takes the ones with `CONTAINER_INHERIT`, and passes on the ones that
//!   only have `OBJECT_INHERIT` as inherit-only ACEs for its own files.
//! - Every inherited ACE is marked `INHERITED_ACE`. `NO_PROPAGATE_INHERIT`
//!   makes the child's copy a plain effective ACE with no inheritance flags.
//! - An ACE for CREATOR OWNER or CREATOR GROUP applies to the new item's
//!   owner or group. On a folder that passes the ACE on, it becomes two ACEs:
//!   an effective one for the owner or group, and an inherit-only one that
//!   keeps the original trustee and flags for the folders and files below.
//!   The same split applies to an ACE whose mask still has generic bits.
//! - Generic rights are mapped to file rights in the effective ACE.
//!
//! Owner and group are the parent's: there is no logged-on Windows user on
//! the machine that writes (design §7.3).

use super::{
    Ace, Acl, AclSlot, Descriptor, Sid, ace_flags, control,
    rights::{self, map_generic},
};

/// The audit bits of an ACE's flags (successful and failed access).
const AUDIT_BITS: u8 = 0xC0;
/// Generic bits of an access mask.
const GENERIC: u32 =
    rights::GENERIC_READ | rights::GENERIC_WRITE | rights::GENERIC_EXECUTE | rights::GENERIC_ALL;

/// Who the creator SIDs stand for.
struct Creator<'a> {
    owner: Option<&'a Sid>,
    group: Option<&'a Sid>,
}

impl Creator<'_> {
    /// The owner or group a CREATOR SID stands for.
    fn stands_for(&self, sid: &Sid) -> Option<&Sid> {
        match (sid.authority, sid.sub.as_slice()) {
            (3, [0]) => self.owner,
            (3, [1]) => self.group,
            _ => None,
        }
    }
}

/// True for CREATOR OWNER and CREATOR GROUP.
pub(super) fn is_creator(sid: &Sid) -> bool {
    matches!((sid.authority, sid.sub.as_slice()), (3, [0 | 1]))
}

/// The ACE a child gets for itself: trustee substituted, generic bits
/// mapped, `flags` as given.
fn effective(ace: &Ace, flags: u8, who: &Creator<'_>) -> Ace {
    let mut out = ace.clone();
    out.flags = flags;
    if let Some(sid) = &ace.sid
        && let Some(actual) = who.stands_for(sid)
    {
        out.sid = Some(actual.clone());
    }
    if !ace.is_object_type() && out.sid.is_some() {
        out.mask = map_generic(ace.mask);
    }
    out
}

/// The ACEs one parent ACE gives a new child whose creator owner and group
/// are `owner` and `group`.
pub(super) fn inherit_ace(
    ace: &Ace,
    is_folder: bool,
    owner: Option<&Sid>,
    group: Option<&Sid>,
) -> Vec<Ace> {
    inherit_with(ace, is_folder, &Creator { owner, group })
}

fn inherit_with(ace: &Ace, is_folder: bool, who: &Creator<'_>) -> Vec<Ace> {
    let f = ace.flags;
    let audit = f & AUDIT_BITS;
    let inheritable = f & (ace_flags::OBJECT_INHERIT | ace_flags::CONTAINER_INHERIT);
    let no_propagate = f & ace_flags::NO_PROPAGATE_INHERIT != 0;
    let plain_flags = ace_flags::INHERITED | audit;
    if !is_folder {
        // A file: only ACEs for objects, and the copy is effective only.
        return if f & ace_flags::OBJECT_INHERIT != 0 {
            vec![effective(ace, plain_flags, who)]
        } else {
            Vec::new()
        };
    }
    if f & ace_flags::CONTAINER_INHERIT != 0 {
        if no_propagate {
            return vec![effective(ace, plain_flags, who)];
        }
        let needs_split = ace.mask & GENERIC != 0
            || ace.sid.as_ref().is_some_and(is_creator) && !ace.is_object_type();
        if needs_split {
            let mut passed = ace.clone();
            passed.flags = inheritable | ace_flags::INHERIT_ONLY | plain_flags;
            return vec![effective(ace, plain_flags, who), passed];
        }
        let mut copy = ace.clone();
        copy.flags = inheritable | plain_flags;
        return vec![copy];
    }
    if f & ace_flags::OBJECT_INHERIT != 0 && !no_propagate {
        // Not for the folder itself; kept for the files inside it.
        let mut copy = ace.clone();
        copy.flags = ace_flags::OBJECT_INHERIT | ace_flags::INHERIT_ONLY | plain_flags;
        return vec![copy];
    }
    Vec::new()
}

/// The ACEs of a parent's list that a new child inherits, in the parent's
/// order.
fn inherit_list(parent: &AclSlot, is_folder: bool, who: &Creator<'_>) -> Vec<Ace> {
    parent
        .acl()
        .map(|acl| {
            acl.aces
                .iter()
                .flat_map(|a| inherit_with(a, is_folder, who))
                .collect()
        })
        .unwrap_or_default()
}

/// The descriptor of a new file (`is_folder` false) or folder below
/// `parent`. `None` when the parent passes no ACE of its DACL on: the
/// caller then keeps the parent's security id (an empty DACL would shut the
/// owner's users out, and there is no creator token to take a default from).
pub fn inherit(parent: &Descriptor, is_folder: bool) -> Option<Descriptor> {
    let who = Creator {
        owner: parent.owner.as_ref(),
        group: parent.group.as_ref(),
    };
    let dacl = inherit_list(&parent.dacl, is_folder, &who);
    if dacl.is_empty() {
        return None;
    }
    let sacl = inherit_list(&parent.sacl, is_folder, &who);
    let mut ctl = control::SELF_RELATIVE | control::DACL_PRESENT | control::DACL_AUTO_INHERITED;
    let sacl = if sacl.is_empty() {
        AclSlot::Absent
    } else {
        ctl |= control::SACL_PRESENT | control::SACL_AUTO_INHERITED;
        AclSlot::Acl(Acl::new(sacl))
    };
    Some(Descriptor {
        control: ctl,
        owner: parent.owner.clone(),
        group: parent.group.clone(),
        dacl: AclSlot::Acl(Acl::new(dacl)),
        sacl,
    })
}

/// A child's list with its inherited ACEs replaced by what its parent now
/// passes on; its own explicit ACEs stay first.
fn reinherit_slot(
    child: &AclSlot,
    parent: &AclSlot,
    is_folder: bool,
    who: &Creator<'_>,
) -> AclSlot {
    let mut aces: Vec<Ace> = child
        .acl()
        .map(|a| a.aces.iter().filter(|e| !e.inherited()).cloned().collect())
        .unwrap_or_default();
    aces.extend(inherit_list(parent, is_folder, who));
    if aces.is_empty() && !matches!(child, AclSlot::Acl(_)) {
        return child.clone();
    }
    let mut acl = Acl::new(aces);
    acl.canonicalise();
    AclSlot::Acl(acl)
}

/// The descriptor of an existing child after its parent's permissions
/// changed: the child's explicit ACEs kept, the inherited ones recomputed
/// from `parent`. A child whose DACL is protected is returned as it is, and
/// so is a child whose parent passes nothing on and that has no inherited
/// ACE to drop.
pub fn reinherit(child: &Descriptor, parent: &Descriptor, is_folder: bool) -> Descriptor {
    let who = Creator {
        owner: child.owner.as_ref(),
        group: child.group.as_ref(),
    };
    let mut out = child.clone();
    if child.control & control::DACL_PROTECTED == 0 {
        out.dacl = reinherit_slot(&child.dacl, &parent.dacl, is_folder, &who);
        if matches!(out.dacl, AclSlot::Acl(_)) {
            out.control |= control::DACL_PRESENT | control::DACL_AUTO_INHERITED;
        }
    }
    if child.control & control::SACL_PROTECTED == 0 {
        out.sacl = reinherit_slot(&child.sacl, &parent.sacl, is_folder, &who);
        if out.sacl.acl().is_some_and(|a| a.aces.is_empty()) {
            out.sacl = AclSlot::Absent;
        }
        if matches!(out.sacl, AclSlot::Acl(_)) {
            out.control |= control::SACL_PRESENT | control::SACL_AUTO_INHERITED;
        }
    }
    out
}
