// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the encoder, inheritance, the editor model and the `$SDS` store
//! plan: valid, malformed and hostile input for each.

use super::edit::{self, Applies};
use super::inherit::{inherit, reinherit};
use super::store::{FIRST_ID, StorePlan, StoreState, place_entry, plan_store};
use super::tests::{sid, volume_descriptors};
use super::*;
use ace_flags::{
    CONTAINER_INHERIT as CI, INHERIT_ONLY as IO, INHERITED as INH, NO_PROPAGATE_INHERIT as NP,
    OBJECT_INHERIT as OI,
};

fn allow(flags: u8, mask: u32, who: &str) -> Ace {
    Ace::new(ace_type::ALLOWED, flags, mask, sid(who))
}

fn deny(flags: u8, mask: u32, who: &str) -> Ace {
    Ace::new(ace_type::DENIED, flags, mask, sid(who))
}

fn dacl_of(d: &Descriptor) -> &[Ace] {
    &d.dacl.acl().unwrap().aces
}

fn parent(aces: Vec<Ace>) -> Descriptor {
    Descriptor {
        control: control::SELF_RELATIVE | control::DACL_PRESENT,
        owner: Some(sid("S-1-5-21-1-2-3-1001")),
        group: Some(sid("S-1-5-21-1-2-3-513")),
        dacl: AclSlot::Acl(Acl::new(aces)),
        sacl: AclSlot::Absent,
    }
}

// The encoder.

#[test]
fn every_test_descriptor_encodes_back_to_the_same_model() {
    for (_, bytes) in volume_descriptors() {
        let d = Descriptor::parse(&bytes).unwrap();
        let again = d.to_bytes().unwrap();
        assert_eq!(Descriptor::parse(&again).unwrap(), d);
        // A second round is byte-identical: the layout is fixed.
        assert_eq!(
            Descriptor::parse(&again).unwrap().to_bytes().unwrap(),
            again
        );
    }
}

#[test]
fn object_and_unknown_aces_survive_encoding() {
    let who = sid("S-1-1-0");
    let s = who.to_bytes();
    let mut obj = vec![0x05, 0];
    obj.extend_from_slice(&u16::try_from(8 + 4 + 16 + s.len()).unwrap().to_le_bytes());
    obj.extend_from_slice(&0x20u32.to_le_bytes());
    obj.extend_from_slice(&1u32.to_le_bytes());
    obj.extend_from_slice(&[7u8; 16]);
    obj.extend_from_slice(&s);
    let unknown = vec![0x7F, 0x13, 8, 0, 1, 2, 3, 4];
    let list = super::tests::acl(&[obj, unknown]);
    let bytes = super::tests::descriptor(None, None, Some(Some(&list)), 0);
    let d = Descriptor::parse(&bytes).unwrap();
    let back = Descriptor::parse(&d.to_bytes().unwrap()).unwrap();
    assert_eq!(back, d);
    let aces = &back.dacl.acl().unwrap().aces;
    assert_eq!(aces[0].object_types, vec![[7u8; 16]]);
    assert_eq!(aces[1].extra, vec![1, 2, 3, 4]);
    // An object ACE makes the list revision 4.
    assert_eq!(Acl::new(aces.clone()).revision, 4);
    assert_eq!(Acl::new(vec![allow(0, 1, "S-1-1-0")]).revision, 2);
}

#[test]
fn null_and_absent_acls_keep_their_difference() {
    for (slot, present) in [(AclSlot::Null, true), (AclSlot::Absent, false)] {
        let d = Descriptor {
            control: control::SELF_RELATIVE,
            owner: None,
            group: None,
            dacl: slot.clone(),
            sacl: AclSlot::Absent,
        };
        let bytes = d.to_bytes().unwrap();
        let back = Descriptor::parse(&bytes).unwrap();
        assert_eq!(back.dacl, slot);
        assert_eq!(back.control & control::DACL_PRESENT != 0, present);
    }
}

#[test]
fn the_present_bits_follow_the_slots_not_the_control_word() {
    let mut d = Descriptor::parse(&volume_descriptors()[0].1).unwrap();
    d.control |= control::SACL_PRESENT; // no SACL: the bit must go
    d.control &= !control::SELF_RELATIVE; // always set on output
    let back = Descriptor::parse(&d.to_bytes().unwrap()).unwrap();
    assert_eq!(back.sacl, AclSlot::Absent);
    assert!(back.control & control::SELF_RELATIVE != 0);
}

#[test]
fn an_ace_that_cannot_be_encoded_is_an_error() {
    let mut a = allow(0, 1, "S-1-1-0");
    a.sid = None;
    assert!(a.to_bytes().is_err());
    let mut a = allow(0, 1, "S-1-1-0");
    a.ty = 5; // an object ACE with a flag that promises a GUID it lacks
    a.object_flags = Some(1);
    assert!(a.to_bytes().is_err());
    let mut a = allow(0, 1, "S-1-1-0");
    a.extra = vec![1, 2, 3]; // not a multiple of 4 in total
    assert!(a.to_bytes().is_err());
    let mut a = allow(0, 1, "S-1-1-0");
    a.extra = vec![0; 70_000];
    assert!(a.to_bytes().is_err());
}

#[test]
fn an_acl_past_its_limits_is_an_error() {
    let many = vec![allow(0, 1, "S-1-1-0"); MAX_ACES + 1];
    assert!(Acl::new(many).to_bytes().is_err());
    // 1,820 ACEs of 20 bytes fit; the same with 36-byte ACEs do not.
    let mut big = allow(0, 1, "S-1-5-21-1-2-3-4-5-6-7-8-9-10-11");
    big.extra = vec![0; 8];
    assert!(Acl::new(vec![big; MAX_ACES]).to_bytes().is_err());
}

#[test]
fn canonical_order_puts_explicit_denies_first_and_keeps_inherited_in_place() {
    let mut acl = Acl::new(vec![
        allow(INH, 1, "S-1-5-18"),
        allow(0, 2, "S-1-1-0"),
        deny(INH, 4, "S-1-1-0"),
        deny(0, 8, "S-1-5-11"),
        allow(INH, 16, "S-1-5-32-544"),
    ]);
    assert!(!acl.is_canonical());
    acl.canonicalise();
    assert!(acl.is_canonical());
    let masks: Vec<u32> = acl.aces.iter().map(|a| a.mask).collect();
    assert_eq!(masks, [8, 2, 1, 4, 16]);
    // Already canonical lists are not changed.
    let before = acl.clone();
    acl.canonicalise();
    assert_eq!(acl, before);
}

// Inheritance.

#[test]
fn a_file_takes_the_object_inherit_entries_with_no_inheritance_flags() {
    let p = parent(vec![
        allow(OI | CI, rights::FULL_CONTROL, "S-1-5-18"),
        allow(CI, rights::READ, "S-1-5-32-545"),
        allow(0, rights::READ, "S-1-1-0"),
        allow(OI | IO, rights::MODIFY, "S-1-5-11"),
    ]);
    let c = inherit(&p, false).unwrap();
    let got = dacl_of(&c);
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].flags, got[0].mask), (INH, rights::FULL_CONTROL));
    assert_eq!(got[1].sid, Some(sid("S-1-5-11")));
    assert_eq!(got[1].flags, INH);
    assert!(c.control & control::DACL_AUTO_INHERITED != 0);
    assert_eq!(c.owner, p.owner);
    assert_eq!(c.group, p.group);
}

#[test]
fn a_folder_takes_container_entries_and_passes_object_only_ones_on_inherit_only() {
    let p = parent(vec![
        allow(OI | CI, rights::FULL_CONTROL, "S-1-5-18"),
        allow(CI, rights::READ, "S-1-5-32-545"),
        allow(OI, rights::MODIFY, "S-1-5-11"),
        allow(0, rights::READ, "S-1-1-0"),
        allow(OI | CI | IO, rights::READ_EXECUTE, "S-1-5-32-544"),
    ]);
    let c = inherit(&p, true).unwrap();
    let got: Vec<(u8, u32)> = dacl_of(&c).iter().map(|a| (a.flags, a.mask)).collect();
    assert_eq!(
        got,
        [
            (OI | CI | INH, rights::FULL_CONTROL),
            (CI | INH, rights::READ),
            (OI | IO | INH, rights::MODIFY),
            // "Subfolders and files only" on the parent applies to this folder too.
            (OI | CI | INH, rights::READ_EXECUTE),
        ]
    );
}

#[test]
fn no_propagate_stops_after_one_level() {
    let p = parent(vec![
        allow(OI | CI | NP, rights::MODIFY, "S-1-5-18"),
        allow(OI | NP, rights::READ, "S-1-5-11"),
    ]);
    let folder = inherit(&p, true).unwrap();
    // The folder gets an effective entry and nothing to pass on; the OI-only one
    // is for files in this folder and would stop here, so it is dropped.
    assert_eq!(dacl_of(&folder).len(), 1);
    assert_eq!(dacl_of(&folder)[0].flags, INH);
    let file = inherit(&p, false).unwrap();
    assert_eq!(dacl_of(&file).len(), 2);
    assert!(dacl_of(&file).iter().all(|a| a.flags == INH));
}

#[test]
fn creator_owner_and_group_become_the_owner_and_group() {
    let p = parent(vec![
        allow(OI | CI | IO, rights::FULL_CONTROL, "S-1-3-0"),
        allow(OI | CI | IO, rights::READ, "S-1-3-1"),
        allow(OI | CI, rights::READ, "S-1-5-18"),
    ]);
    // On a file: one entry each, for the owner and the group of the parent.
    let file = inherit(&p, false).unwrap();
    let f = dacl_of(&file);
    assert_eq!(f[0].sid, p.owner);
    assert_eq!(f[1].sid, p.group);
    assert_eq!((f[0].flags, f[0].mask), (INH, rights::FULL_CONTROL));
    // On a folder: the effective one, then the inherit-only one with the original trustee.
    let folder = inherit(&p, true).unwrap();
    let g = dacl_of(&folder);
    assert_eq!(g.len(), 5);
    assert_eq!((g[0].sid.clone(), g[0].flags), (p.owner.clone(), INH));
    assert_eq!(
        (g[1].sid.clone(), g[1].flags),
        (Some(sid("S-1-3-0")), OI | CI | IO | INH)
    );
    assert_eq!((g[2].sid.clone(), g[2].flags), (p.group.clone(), INH));
    assert_eq!(g[4].sid, Some(sid("S-1-5-18")));
    assert_eq!(g[4].flags, OI | CI | INH);
}

#[test]
fn generic_bits_are_mapped_in_the_effective_entry_and_kept_in_the_inherit_only_one() {
    let p = parent(vec![allow(OI | CI, rights::GENERIC_ALL, "S-1-5-18")]);
    let folder = inherit(&p, true).unwrap();
    let g = dacl_of(&folder);
    assert_eq!(g.len(), 2);
    assert_eq!((g[0].mask, g[0].flags), (rights::FULL_CONTROL, INH));
    assert_eq!(
        (g[1].mask, g[1].flags),
        (rights::GENERIC_ALL, OI | CI | IO | INH)
    );
    let file = inherit(&p, false).unwrap();
    assert_eq!(dacl_of(&file)[0].mask, rights::FULL_CONTROL);
}

#[test]
fn deny_entries_and_audit_bits_are_inherited_like_allows() {
    let mut d = deny(OI | CI, 2, "S-1-1-0");
    d.flags |= 0x80;
    let p = parent(vec![d]);
    let c = inherit(&p, false).unwrap();
    assert_eq!(dacl_of(&c)[0].ty, ace_type::DENIED);
    assert_eq!(dacl_of(&c)[0].flags, INH | 0x80);
}

#[test]
fn the_sacl_is_inherited_with_its_own_control_bits() {
    let mut p = parent(vec![allow(OI | CI, 1, "S-1-5-18")]);
    p.control |= control::SACL_PRESENT;
    p.sacl = AclSlot::Acl(Acl::new(vec![Ace::new(
        ace_type::AUDIT,
        OI | CI | 0x40,
        rights::FULL_CONTROL,
        sid("S-1-1-0"),
    )]));
    let c = inherit(&p, true).unwrap();
    let s = c.sacl.acl().unwrap();
    assert_eq!(s.aces[0].flags, OI | CI | INH | 0x40);
    assert!(c.control & control::SACL_AUTO_INHERITED != 0);
    // A parent with no SACL gives none.
    assert_eq!(
        inherit(&parent(vec![allow(OI, 1, "S-1-1-0")]), false)
            .unwrap()
            .sacl,
        AclSlot::Absent
    );
}

#[test]
fn a_protected_parent_still_passes_its_entries_on() {
    let mut p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    p.control |= control::DACL_PROTECTED;
    let c = inherit(&p, false).unwrap();
    assert_eq!(dacl_of(&c).len(), 1);
    assert!(c.control & control::DACL_PROTECTED == 0);
}

#[test]
fn inherited_entries_of_the_parent_travel_after_its_explicit_ones() {
    let p = parent(vec![
        allow(OI | CI, rights::FULL_CONTROL, "S-1-5-18"),
        allow(OI | CI | INH, rights::READ, "S-1-1-0"),
    ]);
    let c = inherit(&p, true).unwrap();
    let masks: Vec<u32> = dacl_of(&c).iter().map(|a| a.mask).collect();
    assert_eq!(masks, [rights::FULL_CONTROL, rights::READ]);
    assert!(dacl_of(&c).iter().all(Ace::inherited));
}

#[test]
fn nothing_inheritable_gives_none_not_an_empty_dacl() {
    assert!(inherit(&parent(vec![allow(0, 1, "S-1-1-0")]), false).is_none());
    assert!(inherit(&parent(vec![allow(CI, 1, "S-1-1-0")]), false).is_none());
    let mut p = parent(Vec::new());
    p.dacl = AclSlot::Null;
    assert!(inherit(&p, true).is_none());
    p.dacl = AclSlot::Absent;
    assert!(inherit(&p, true).is_none());
}

#[test]
fn inheritance_gives_descriptors_that_encode_and_parse() {
    let p = parent(vec![
        allow(OI | CI | IO, rights::FULL_CONTROL, "S-1-3-0"),
        allow(OI | CI, rights::GENERIC_READ, "S-1-5-18"),
        deny(OI | CI, 2, "S-1-1-0"),
    ]);
    for folder in [false, true] {
        let c = inherit(&p, folder).unwrap();
        let back = Descriptor::parse(&c.to_bytes().unwrap()).unwrap();
        assert_eq!(back.dacl, c.dacl);
    }
}

#[test]
fn reinheriting_replaces_inherited_entries_and_keeps_explicit_ones() {
    let p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let mut child = inherit(&p, true).unwrap();
    child.set_rights(&sid("S-1-5-21-9-9-9-1000"), true, rights::READ, 0);
    // The parent changes: the child's inherited entry follows it, the explicit one stays.
    let p2 = parent(vec![allow(OI | CI, rights::READ_EXECUTE, "S-1-5-32-545")]);
    let out = reinherit(&child, &p2, true);
    let got = dacl_of(&out);
    assert_eq!(got.len(), 2);
    assert!(!got[0].inherited());
    assert_eq!(got[0].sid, Some(sid("S-1-5-21-9-9-9-1000")));
    assert_eq!(got[1].sid, Some(sid("S-1-5-32-545")));
    assert!(got[1].inherited());
    assert!(out.dacl.acl().unwrap().is_canonical());
}

#[test]
fn a_protected_child_is_not_reinherited() {
    let p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let mut child = inherit(&p, true).unwrap();
    child.control |= control::DACL_PROTECTED;
    let p2 = parent(vec![allow(OI | CI, rights::READ, "S-1-1-0")]);
    assert_eq!(reinherit(&child, &p2, true), child);
}

#[test]
fn a_parent_that_passes_nothing_removes_the_inherited_entries() {
    let p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let child = inherit(&p, false).unwrap();
    let out = reinherit(&child, &parent(vec![allow(0, 1, "S-1-1-0")]), false);
    assert!(dacl_of(&out).is_empty());
}

#[test]
fn a_copy_keeps_owner_and_explicit_entries_and_takes_the_new_parents_inherited_ones() {
    // N2: the descriptor a file copied to another folder (or volume) gets is its own,
    // reinherited from the destination parent.
    let old_parent = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let mut source = inherit(&old_parent, false).unwrap();
    source.owner = Some(sid("S-1-5-21-7-7-7-1005"));
    source.set_rights(&sid("S-1-5-21-9-9-9-1000"), true, rights::READ, 0);
    let new_parent = parent(vec![allow(OI | CI, rights::READ_EXECUTE, "S-1-5-32-545")]);
    let out = reinherit(&source, &new_parent, false);
    assert_eq!(out.owner, Some(sid("S-1-5-21-7-7-7-1005")));
    let got = dacl_of(&out);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].sid, Some(sid("S-1-5-21-9-9-9-1000")));
    assert!(!got[0].inherited());
    assert_eq!(got[1].sid, Some(sid("S-1-5-32-545")));
    assert!(got[1].inherited());
    // What came from the old parent is gone, and the result round-trips.
    assert!(got.iter().all(|a| a.sid != Some(sid("S-1-5-18"))));
    assert_eq!(
        Descriptor::parse(&out.to_bytes().unwrap()).unwrap().dacl,
        out.dacl
    );
}

// The editor.

#[test]
fn rows_group_entries_by_principal_origin_and_scope() {
    let acl = Acl::new(vec![
        deny(0, 2, "S-1-1-0"),
        allow(0, rights::GENERIC_READ, "S-1-1-0"),
        allow(OI | CI, rights::MODIFY, "S-1-1-0"),
        allow(INH, rights::READ, "S-1-1-0"),
        Ace::new(ace_type::AUDIT, 0, 1, sid("S-1-1-0")),
    ]);
    let rows = edit::rows(&acl);
    assert_eq!(rows.len(), 3);
    assert_eq!((rows[0].deny, rows[0].allow), (2, rights::READ));
    assert_eq!(rows[1].allow, rights::MODIFY);
    assert_eq!(
        Applies::of(rows[1].scope),
        Some(Applies::ThisFolderSubfoldersFiles)
    );
    assert!(rows[2].inherited);
}

#[test]
fn applies_to_round_trips_and_np_is_not_a_named_scope() {
    for a in [
        Applies::ThisFolder,
        Applies::ThisFolderSubfoldersFiles,
        Applies::ThisFolderSubfolders,
        Applies::ThisFolderFiles,
        Applies::SubfoldersFiles,
        Applies::Subfolders,
        Applies::Files,
    ] {
        assert_eq!(Applies::of(a.flags()), Some(a));
        assert!(!a.label().is_empty());
    }
    assert_eq!(Applies::of(NP | CI), None);
    // INHERITED alone does not change the scope.
    assert_eq!(Applies::of(INH), Some(Applies::ThisFolder));
}

#[test]
fn simple_permissions_turn_into_masks_the_tab_reads_back() {
    for m in [
        rights::FULL_CONTROL,
        rights::MODIFY,
        rights::READ_EXECUTE,
        rights::READ,
    ] {
        let simple = rights::Simple::of(m);
        assert_eq!(rights::Simple::of(edit::mask_of(&simple)), simple, "{m:#x}");
    }
    let rw = rights::Simple {
        full_control: false,
        modify: false,
        read_execute: false,
        read: true,
        write: true,
        special: false,
    };
    assert_eq!(edit::mask_of(&rw), rights::READ | rights::WRITE);
}

#[test]
fn setting_rights_replaces_the_entry_and_keeps_the_order() {
    let mut d = parent(vec![allow(INH, rights::READ, "S-1-5-18")]);
    let who = sid("S-1-5-21-9-9-9-1000");
    d.set_rights(&who, true, rights::MODIFY, 0);
    d.set_rights(&who, false, 2, 0);
    d.set_rights(&who, true, rights::FULL_CONTROL, 0); // replaces the allow
    let got = dacl_of(&d);
    assert_eq!(got.len(), 3);
    assert!(got[0].is_deny() && !got[0].inherited());
    assert_eq!(got[1].mask, rights::FULL_CONTROL);
    assert!(got[2].inherited());
    assert!(d.dacl.acl().unwrap().is_canonical());
    d.set_rights(&who, true, 0, 0); // mask 0 removes it
    assert_eq!(dacl_of(&d).len(), 2);
    d.remove_principal(&who);
    assert_eq!(dacl_of(&d).len(), 1);
    assert!(dacl_of(&d)[0].inherited()); // inherited entries are never removed by principal
    d.remove_principal(&sid("S-1-5-18"));
    assert_eq!(dacl_of(&d).len(), 1);
}

#[test]
fn a_null_dacl_becomes_a_list_when_an_entry_is_added() {
    let mut d = Descriptor::parse(&volume_descriptors()[2].1).unwrap();
    assert_eq!(d.dacl, AclSlot::Null);
    d.set_rights(&sid("S-1-1-0"), true, rights::READ, 0);
    assert_eq!(dacl_of(&d).len(), 1);
    assert!(d.control & control::DACL_PRESENT != 0);
}

#[test]
fn the_owner_can_change() {
    let mut d = parent(Vec::new());
    d.control |= control::OWNER_DEFAULTED;
    d.set_owner(sid("S-1-5-32-544"));
    assert_eq!(d.owner, Some(sid("S-1-5-32-544")));
    assert!(d.control & control::OWNER_DEFAULTED == 0);
}

#[test]
fn turning_inheritance_off_keeps_or_drops_the_inherited_entries() {
    let p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let mut keep = inherit(&p, true).unwrap();
    let mut drop = keep.clone();
    keep.disable_inheritance(true);
    assert!(keep.control & control::DACL_PROTECTED != 0);
    assert_eq!(dacl_of(&keep).len(), 1);
    assert!(!dacl_of(&keep)[0].inherited());
    assert_eq!(dacl_of(&keep)[0].flags, OI | CI);
    drop.disable_inheritance(false);
    assert!(dacl_of(&drop).is_empty());
}

#[test]
fn turning_inheritance_on_takes_the_parents_entries_again() {
    let p = parent(vec![allow(OI | CI, rights::MODIFY, "S-1-5-18")]);
    let mut c = inherit(&p, true).unwrap();
    c.set_rights(&sid("S-1-5-21-9-9-9-1000"), true, rights::READ, 0);
    c.disable_inheritance(false);
    assert_eq!(dacl_of(&c).len(), 1);
    c.enable_inheritance(&p, true);
    assert!(c.control & control::DACL_PROTECTED == 0);
    assert_eq!(dacl_of(&c).len(), 2);
    assert!(dacl_of(&c)[1].inherited());
}

#[test]
fn the_source_of_an_inherited_entry_is_the_nearest_explicit_one() {
    let grand = parent(vec![allow(OI | CI, rights::FULL_CONTROL, "S-1-5-18")]);
    let mut mid = inherit(&grand, true).unwrap();
    mid.set_rights(
        &sid("S-1-5-32-545"),
        true,
        rights::READ,
        ace_flags::OBJECT_INHERIT | CI,
    );
    let child = inherit(&mid, false).unwrap();
    let chain = [&mid, &grand];
    let from: Vec<Option<usize>> = dacl_of(&child)
        .iter()
        .map(|a| edit::inherited_from(a, &chain, false))
        .collect();
    // The Users entry is explicit on the parent (0); SYSTEM's is explicit on the grandparent (1).
    assert_eq!(from, [Some(0), Some(1)]);
    // An entry that nothing explains has no source.
    let stray = allow(INH, 7, "S-1-5-80-1");
    assert_eq!(edit::inherited_from(&stray, &chain, false), None);
}

// The `$SDS` store plan.

#[test]
fn an_entry_goes_after_the_last_one_aligned_to_16() {
    assert_eq!(place_entry(0, 100), Some(0));
    assert_eq!(place_entry(100, 100), Some(112));
    assert_eq!(place_entry(112, 16), Some(112));
}

#[test]
fn an_entry_that_would_cross_its_block_starts_the_next_one_512k_on() {
    let block = 0x4_0000u64;
    // Fits to the last byte of the block's first copy: stays.
    assert_eq!(place_entry(block - 116, 100), Some(block - 112));
    // One alignment step later it would cross: the next pair.
    assert_eq!(place_entry(block - 100, 100), Some(2 * block));
    assert_eq!(place_entry(block - 90, 100), Some(2 * block));
    // Exactly at the end of the block's first copy: the next pair.
    assert_eq!(place_entry(block, 40), Some(2 * block));
    // Inside a later pair.
    assert_eq!(place_entry(2 * block + 10, 40), Some(2 * block + 16));
    assert_eq!(place_entry(3 * block - 8, 40), Some(4 * block));
}

#[test]
fn an_entry_longer_than_a_block_has_no_place() {
    assert_eq!(place_entry(0, 0x4_0001), None);
    assert_eq!(place_entry(u64::MAX - 2, 40), None);
}

#[test]
fn the_plan_for_a_new_descriptor_has_every_field_the_indexes_need() {
    let bytes = volume_descriptors().remove(0).1;
    let state = StoreState {
        next_id: 0x103,
        end: 1000,
    };
    let StorePlan::New(n) = plan_store(&bytes, None, state).unwrap() else {
        panic!("expected a new entry");
    };
    assert_eq!(n.id, 0x103);
    assert_eq!(n.offset, 1008);
    assert_eq!(n.hash, hash(&bytes));
    assert_eq!(&n.entry[..4], &n.hash.to_le_bytes());
    assert_eq!(&n.entry[4..8], &0x103u32.to_le_bytes());
    assert_eq!(&n.entry[8..16], &1008u64.to_le_bytes());
    assert_eq!(
        u32::from_le_bytes(n.entry[16..20].try_into().unwrap()) as usize,
        n.entry.len()
    );
    assert_eq!(&n.entry[20..], &bytes[..]);
    assert_eq!(n.sii_key, 0x103u32.to_le_bytes());
    assert_eq!(&n.sii_data[..], &n.entry[..20]);
    assert_eq!(&n.sdh_key[..4], &n.hash.to_le_bytes());
    assert_eq!(&n.sdh_key[4..], &0x103u32.to_le_bytes());
    assert_eq!(&n.sdh_data[..20], &n.entry[..20]);
    assert_eq!(&n.sdh_data[20..], &[0x49, 0, 0x49, 0]);
    assert_eq!(n.next.next_id, 0x104);
    assert_eq!(n.next.end, 1008 + n.entry.len() as u64);
    // The mirror copy must fit.
    assert!(n.min_sds_len >= n.offset + 0x4_0000 + n.entry.len() as u64);
    assert_eq!(n.min_sds_len % 16, 0);
}

#[test]
fn a_stored_descriptor_is_reused_and_a_bad_one_is_never_stored() {
    let bytes = volume_descriptors().remove(0).1;
    assert_eq!(
        plan_store(&bytes, Some(0x101), StoreState::EMPTY).unwrap(),
        StorePlan::Existing(0x101)
    );
    assert!(plan_store(&bytes[..10], None, StoreState::EMPTY).is_err());
    assert!(plan_store(&[], None, StoreState::EMPTY).is_err());
    let mut bad = bytes.clone();
    bad[4] = 0xFF; // owner offset outside the buffer
    bad[5] = 0xFF;
    assert!(plan_store(&bad, Some(0x101), StoreState::EMPTY).is_err());
}

#[test]
fn ids_start_at_0x100_and_run_out_cleanly() {
    let bytes = volume_descriptors().remove(0).1;
    let StorePlan::New(n) = plan_store(&bytes, None, StoreState { next_id: 0, end: 0 }).unwrap()
    else {
        panic!("new");
    };
    assert_eq!(n.id, FIRST_ID);
    let last = StoreState {
        next_id: u32::MAX,
        end: 0,
    };
    assert!(plan_store(&bytes, None, last).is_err());
}

#[test]
fn the_scan_of_a_volume_finds_the_largest_id_and_the_end() {
    use crate::test_volume::secured as sv;
    let fs = crate::mount(Arc::new(atlas_fs_core::io::block::MemSource::new(
        sv::secured().image,
    )))
    .unwrap();
    let secure = fs.secure().unwrap();
    let scan = secure.scan_sds().unwrap();
    let all = volume_descriptors();
    assert!(scan.entries >= all.len());
    assert!(scan.max_id >= 0x102);
    let state = secure.store_state().unwrap();
    assert_eq!(state.next_id, scan.max_id + 1);
    // No `$SDH` on the test volume: nothing is found, which only costs a duplicate.
    assert_eq!(secure.find(&all[0].1).unwrap(), None);
    assert!(secure.locate_sdh(hash(&all[0].1), 0x100).unwrap().is_none());
}

#[test]
fn a_scan_of_garbage_ends_without_panicking() {
    use crate::test_volume::secured as sv;
    let mut image = sv::secured().image;
    // Fill the first copy of `$SDS` with noise.
    let at = sv::SDS_LCN * crate::test_volume::CLUSTER;
    for (i, b) in image[at..at + 4096].iter_mut().enumerate() {
        *b = u8::try_from(i * 31 % 251).unwrap();
    }
    let fs = crate::mount(Arc::new(atlas_fs_core::io::block::MemSource::new(image))).unwrap();
    let secure = fs.secure().unwrap();
    let scan = secure.scan_sds().unwrap();
    assert_eq!(scan.entries, 0);
    assert_eq!(secure.store_state().unwrap(), StoreState::EMPTY);
}

#[test]
fn a_parent_whose_inheritance_doubles_past_the_acl_limit_is_an_error_not_a_wrap() {
    // 1,000 CREATOR OWNER entries that pass to folders: each becomes two on a
    // folder (the effective one and the inherit-only one), 2,000 in all, which no
    // 64 KiB list can hold. The encoder must say so.
    let aces: Vec<Ace> = (0..1_000u32)
        .map(|i| allow(OI | CI, 0x1F01FF ^ (i & 1), "S-1-3-0"))
        .collect();
    let d = inherit(&parent(aces), true).unwrap();
    assert!(dacl_of(&d).len() > MAX_ACES);
    assert!(d.to_bytes().is_err());
    // The same parent for a file passes each entry once and fits.
    let f = inherit(
        &parent(vec![allow(OI | CI, 0x1F01FF, "S-1-3-0"); 1_000]),
        false,
    )
    .unwrap();
    assert_eq!(dacl_of(&f).len(), 1_000);
    assert!(f.to_bytes().is_ok());
}
