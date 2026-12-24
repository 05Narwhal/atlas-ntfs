// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Our checker (design §10.1): reads a volume and reports what is wrong with
//! its records, folder indexes, space maps and mirrors. It reads only.
//!
//! Problems come in three kinds. [`Kind::Corrupt`] is damage a crash must
//! never leave (two files on one cluster, a broken index, a bitmap that says
//! free for something in use). [`Kind::Leak`] and [`Kind::Orphan`] are what
//! a crash may leave and Windows' chkdsk repairs (design §4.3).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use crate::attr;
use crate::le::other;
use crate::mount_raw;
use crate::record::{IN_USE, IS_DIR, REF_MASK};
use crate::security::SECURE_RECORD;
use crate::write::dos;
use crate::write::logfile::{self, LogState};
use crate::write::names::NameValue;
use crate::write::ops::{open_index, open_index_within, secure_root_limit};
use crate::write::record::{self, Rec, Value};
use crate::write::stream;
use atlas_fs_core::error::{Location, Result};
use atlas_fs_core::io::block::BlockSource;

/// Problems kept in a report.
const MAX_PROBLEMS: usize = 100;

/// How bad a problem is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Damage no crash may leave.
    Corrupt,
    /// Clusters or records marked used that nothing uses, a dirty flag, a
    /// mirror out of step: a crash may leave these.
    Leak,
    /// A name without a file, a file without a name, a link count that
    /// disagrees: a crash may leave these.
    Orphan,
}

/// One problem found.
#[derive(Debug, Clone)]
pub struct Problem {
    /// How bad.
    pub kind: Kind,
    /// What.
    pub text: String,
}

/// What [`check`] found.
#[derive(Debug, Default, Clone)]
pub struct CheckReport {
    /// At most 100 problems.
    pub problems: Vec<Problem>,
    /// More problems were found than are listed.
    pub truncated: bool,
}

impl CheckReport {
    fn add(&mut self, kind: Kind, text: impl Into<String>) {
        if self.problems.len() >= MAX_PROBLEMS {
            self.truncated = true;
        } else {
            self.problems.push(Problem {
                kind,
                text: text.into(),
            });
        }
    }

    /// Nothing is wrong at all.
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }

    /// Nothing is wrong that a crash must never leave.
    pub fn is_crash_safe(&self) -> bool {
        !self.problems.iter().any(|p| p.kind == Kind::Corrupt)
    }
}

struct File {
    rec: Rec,
    /// Clusters of every non-resident attribute, with the attribute's name
    /// for the report.
    runs: Vec<(u32, Vec<(u64, u64)>)>,
}

/// Checks the NTFS volume in `source` as it is on the disk: an unclean `$LogFile` is not
/// replayed first.
pub fn check(source: Arc<dyn BlockSource>) -> CheckReport {
    check_with(source, false)
}

/// [`check`] for the decrypted view of a BitLocker volume: its all-`0x57`
/// backup boot sector is not a problem.
pub fn check_under_bitlocker(source: Arc<dyn BlockSource>) -> CheckReport {
    check_with(source, true)
}

fn check_with(source: Arc<dyn BlockSource>, under_bitlocker: bool) -> CheckReport {
    run(source, under_bitlocker, Scope::All)
}

/// What a run of the check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    All,
    /// Everything but the two space maps, which the repair inside a write reads itself
    /// ([`crate::write`]), and with every non-resident attribute's runs held to its size.
    BesideSpaceMaps,
}

fn run(source: Arc<dyn BlockSource>, under_bitlocker: bool, scope: Scope) -> CheckReport {
    let mut r = CheckReport::default();
    if let Err(e) = check_inner(source, under_bitlocker, scope, &mut r) {
        r.add(Kind::Corrupt, format!("the check could not go on: {e}"));
    }
    r
}

/// The first thing wrong with the volume that is not a fault of `$Bitmap` or `$MFT:$BITMAP`,
/// for a writer that would mend those: with anything else wrong, a cluster or record the
/// check cannot account for might be held by what is damaged.
pub(crate) fn other_problems(
    source: Arc<dyn BlockSource>,
    under_bitlocker: bool,
) -> Option<String> {
    let report = run(source, under_bitlocker, Scope::BesideSpaceMaps);
    report.problems.into_iter().next().map(|p| p.text)
}

fn raw_record(mft: &dyn BlockSource, rs: usize, n: u64) -> Result<Vec<u8>> {
    let mut b = vec![0u8; rs];
    mft.read_at(n.saturating_mul(rs as u64), &mut b)?;
    Ok(b)
}

/// File `n` with its extension records merged, and the clusters of its
/// attribute list (which the merged record no longer holds).
fn load(
    mft: &dyn BlockSource,
    source: &dyn BlockSource,
    rs: usize,
    cs: u64,
    n: u64,
) -> Result<(Rec, Vec<(u64, u64)>)> {
    let mut raw = raw_record(mft, rs, n)?;
    let base = Rec::parse(&mut raw, n)?;
    let mut exts = Vec::new();
    let mut list_runs = Vec::new();
    if let Some(la) = base.attrs.iter().find(|a| a.ty == attr::ATTRIBUTE_LIST) {
        let list = match &la.value {
            Value::Resident { data, .. } => data.clone(),
            Value::NonResident(nr) => {
                let len = usize::try_from(nr.real).unwrap_or(0).min(16 << 20);
                let mut buf = vec![0u8; len];
                stream::read(source, &nr.runs, cs, 0, &mut buf)?;
                list_runs.extend(nr.runs.iter().filter_map(|x| x.lcn.map(|l| (l, x.len))));
                buf
            }
        };
        let mut seen = BTreeSet::new();
        for e in record::parse_list(&list)? {
            let m = e.file_ref & REF_MASK;
            if m != n && seen.insert(m) {
                let mut raw = raw_record(mft, rs, m)?;
                let ext = Rec::parse(&mut raw, m)?;
                if ext.flags & IN_USE == 0 || ext.base & REF_MASK != n {
                    return Err(other(
                        "NTFS check",
                        Location::Object(m),
                        "a listed extension record does not belong to the file",
                    ));
                }
                exts.push(ext);
            }
        }
    }
    Ok((record::flatten(base, exts)?, list_runs))
}

/// `$Extend\$Reparse:$R` against the reparse points and `$ObjId:$O` against
/// the object ids: every entry leads to a record that has that tag or id, and
/// every such record has its entry. A crash may leave either side alone.
fn check_views(
    fs: &crate::Ntfs,
    source: &Arc<dyn BlockSource>,
    files: &BTreeMap<u64, File>,
    r: &mut CheckReport,
) -> Result<()> {
    let sizes = (
        u64::from(fs.geo.cluster_size),
        fs.geo.record_size as usize,
        u64::from(fs.geo.index_block_size),
    );
    for (child, name) in [("$Reparse", "$R"), ("$ObjId", "$O")] {
        let Some((_, n)) = crate::write::extend_children(fs)?
            .into_iter()
            .find(|(have, _)| have.eq_ignore_ascii_case(child))
        else {
            continue;
        };
        let Some(index) = files.get(&n) else {
            continue;
        };
        let units: Vec<u16> = name.encode_utf16().collect();
        if index.rec.find(attr::INDEX_ROOT, &units).is_none() {
            continue;
        }
        let (mut w, _) = open_index_within(
            &index.rec,
            n,
            source.clone(),
            sizes,
            fs.upcase.clone(),
            name,
            sizes.1,
        )?;
        for t in w.check()? {
            r.add(Kind::Corrupt, format!("{child}:{name}: {t}"));
        }
        // What the entries say: the record, and the tag or id.
        let mut listed: BTreeSet<(u64, Vec<u8>)> = BTreeSet::new();
        for e in w.entries(usize::MAX)? {
            let found = if name == "$R" {
                crate::le::u64_at(&e.key, 4)
                    .ok()
                    .zip(e.key.get(..4))
                    .map(|(file, tag)| (file, tag.to_vec()))
            } else {
                crate::le::u64_at(&e.data, 0)
                    .ok()
                    .map(|file| (file, e.key.to_vec()))
            };
            match found {
                Some(x) => {
                    listed.insert(x);
                }
                None => r.add(Kind::Corrupt, format!("{child}:{name} has a short entry")),
            }
        }
        let mut have: BTreeSet<(u64, Vec<u8>)> = BTreeSet::new();
        for (m, f) in files {
            let value = if name == "$R" {
                reparse_head(&f.rec, source, sizes.0)
            } else {
                crate::write::links::object_id(&f.rec).map(|id| id.to_vec())
            };
            if let Some(v) = value
                && *m >= 24
            {
                have.insert((crate::write::record::file_ref(*m, f.rec.seq), v));
            }
        }
        for (file, _) in listed.difference(&have) {
            r.add(
                Kind::Orphan,
                format!(
                    "{child}:{name} names record {}, which has no such attribute",
                    file & REF_MASK
                ),
            );
        }
        for (file, _) in have.difference(&listed) {
            r.add(
                Kind::Orphan,
                format!("record {} is not in {child}:{name}", file & REF_MASK),
            );
        }
    }
    Ok(())
}

/// The tag bytes of a record's `$REPARSE_POINT`.
fn reparse_head(rec: &Rec, source: &Arc<dyn BlockSource>, cs: u64) -> Option<Vec<u8>> {
    let a = rec.find(attr::REPARSE_POINT, &[])?;
    match &a.value {
        Value::Resident { data, .. } => data.get(..4).map(<[u8]>::to_vec),
        Value::NonResident(nr) => {
            let mut b = vec![0u8; 4];
            stream::read(&**source, &nr.runs, cs, 0, &mut b).ok()?;
            Some(b)
        }
    }
}

/// `$Secure` (design §10.1): both `$SDS` copies, `$SII` and `$SDH` against
/// each other, and every security id in use. A volume whose `$Secure` has no
/// `$SII` (the writer takes no descriptor there) is not checked.
fn check_secure(
    fs: &crate::Ntfs,
    source: &Arc<dyn BlockSource>,
    files: &BTreeMap<u64, File>,
    r: &mut CheckReport,
) -> Result<()> {
    let Some(record) = files.get(&SECURE_RECORD) else {
        return Ok(());
    };
    let has_sii =
        record.rec.attrs.iter().any(|a| {
            a.ty == attr::INDEX_ROOT && a.name == "$SII".encode_utf16().collect::<Vec<_>>()
        });
    if !has_sii {
        return Ok(());
    }
    let sizes = (
        u64::from(fs.geo.cluster_size),
        fs.geo.record_size as usize,
        u64::from(fs.geo.index_block_size),
    );
    let mut maps: Vec<BTreeMap<u32, Vec<u8>>> = Vec::new();
    for name in ["$SII", "$SDH"] {
        let (mut w, _) = open_index_within(
            &record.rec,
            SECURE_RECORD,
            source.clone(),
            sizes,
            fs.upcase.clone(),
            name,
            secure_root_limit(sizes.1),
        )?;
        for t in w.check()? {
            r.add(Kind::Corrupt, format!("$Secure:{name}: {t}"));
        }
        let mut map = BTreeMap::new();
        for e in w.entries(usize::MAX)? {
            let at = if name == "$SII" { 0 } else { 4 };
            let id = crate::le::u32_at(&e.key, at)?;
            map.insert(id, e.data);
        }
        maps.push(map);
    }
    let (Some(sii), Some(sdh)) = (maps.first(), maps.get(1)) else {
        return Ok(());
    };
    for (id, data) in sii {
        if sdh.get(id) != Some(data) {
            r.add(
                Kind::Orphan,
                format!("security id {id} differs between $SII and $SDH"),
            );
        }
    }
    for id in sdh.keys() {
        if !sii.contains_key(id) {
            r.add(
                Kind::Orphan,
                format!("security id {id} is in $SDH and not in $SII"),
            );
        }
    }
    let secure = crate::security::Secure::new(fs.ctx().load(SECURE_RECORD)?)?;
    for id in sii.keys() {
        match secure.check(*id)? {
            Some(c) if c.primary_valid && c.mirror_valid && c.identical => {}
            Some(c) if c.primary_valid || c.mirror_valid => r.add(
                Kind::Corrupt,
                format!("the two $SDS copies of security id {id} differ"),
            ),
            _ => r.add(
                Kind::Corrupt,
                format!("security id {id} has no whole descriptor in $SDS"),
            ),
        }
    }
    for (n, f) in files {
        let value = f
            .rec
            .find(attr::STANDARD_INFORMATION, &[])
            .map(|a| &a.value);
        if let Some(Value::Resident { data, .. }) = value
            && let Ok(id) = crate::le::u32_at(data, 0x34)
            && id != 0
            && !sii.contains_key(&id)
        {
            r.add(
                Kind::Corrupt,
                format!("record {n} has security id {id}, which $Secure does not hold"),
            );
        }
    }
    Ok(())
}

fn check_inner(
    source: Arc<dyn BlockSource>,
    under_bitlocker: bool,
    scope: Scope,
    r: &mut CheckReport,
) -> Result<()> {
    let fs = mount_raw(source.clone())?;
    let (rs, cs) = (fs.geo.record_size as usize, u64::from(fs.geo.cluster_size));
    let mft: Arc<dyn BlockSource> = fs.mft.clone();
    let records = mft.len().checked_div(rs as u64).unwrap_or(0);
    // Every record in use.
    let mut files: BTreeMap<u64, File> = BTreeMap::new();
    // Extension records in use, and the base record each names.
    let mut extensions: BTreeMap<u64, u64> = BTreeMap::new();
    for n in 0..records {
        let raw = match raw_record(&*mft, rs, n) {
            Ok(b) => b,
            Err(e) => {
                r.add(Kind::Corrupt, format!("record {n} cannot be read: {e}"));
                continue;
            }
        };
        let flags = raw
            .get(0x16..0x18)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map_or(0, u16::from_le_bytes);
        let base = raw
            .get(0x20..0x28)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map_or(0, u64::from_le_bytes);
        if raw.get(..4) == Some(b"FILE".as_slice()) && flags & IN_USE != 0 && base != 0 {
            // An extension record: it belongs to the file it names.
            extensions.insert(n, base & REF_MASK);
            continue;
        }
        if raw.get(..4) != Some(b"FILE".as_slice()) || flags & IN_USE == 0 || base != 0 {
            continue;
        }
        match load(&*mft, &*source, rs, cs, n) {
            Ok((rec, list_runs)) => {
                let mut runs = Vec::new();
                if !list_runs.is_empty() {
                    runs.push((attr::ATTRIBUTE_LIST, list_runs));
                }
                for a in &rec.attrs {
                    if let Value::NonResident(nr) = &a.value {
                        runs.push((
                            a.ty,
                            nr.runs
                                .iter()
                                .filter_map(|x| x.lcn.map(|l| (l, x.len)))
                                .collect(),
                        ));
                    }
                }
                files.insert(n, File { rec, runs });
            }
            Err(e) => r.add(Kind::Corrupt, format!("record {n} does not parse: {e}")),
        }
    }
    // Space: every cluster used once, bitmap in step.
    let total = fs.geo.cluster_count;
    let mut owner: HashMap<u64, u64> = HashMap::new();
    let mut note = |r: &mut CheckReport, n: u64, lcn: u64, len: u64| {
        for c in lcn..lcn.saturating_add(len).min(total) {
            if let Some(prev) = owner.insert(c, n) {
                r.add(
                    Kind::Corrupt,
                    format!("cluster {c} belongs to records {prev} and {n}"),
                );
                return;
            }
        }
    };
    for (n, f) in &files {
        for (_, runs) in &f.runs {
            for (lcn, len) in runs {
                note(r, *n, *lcn, *len);
            }
        }
    }
    let bitmap_node = fs.ctx().load(6)?;
    if scope == Scope::All
        && let Some(data) = bitmap_node.data
    {
        let src = data.source();
        let bytes = usize::try_from(total.div_ceil(8)).unwrap_or(0);
        let mut bm = vec![0u8; bytes];
        src.read_at(0, &mut bm)?;
        for c in 0..total {
            let set = bm
                .get(usize::try_from(c / 8).unwrap_or(usize::MAX))
                .is_some_and(|b| b >> (c % 8) & 1 != 0);
            match (set, owner.contains_key(&c)) {
                (false, true) => r.add(
                    Kind::Corrupt,
                    format!("cluster {c} is in use but free in $Bitmap"),
                ),
                (true, false) => r.add(
                    Kind::Leak,
                    format!("cluster {c} is marked used but nothing uses it"),
                ),
                _ => {}
            }
        }
    }
    // The MFT bitmap against the records in use.
    let mbm = fs.ctx().attributes(0)?;
    if scope == Scope::All
        && let Some(a) = mbm
            .iter()
            .find(|a| a.ty == attr::BITMAP && a.name.is_empty())
    {
        let bytes = match &a.body {
            crate::node::RawBody::Resident(b) => b.to_vec(),
            crate::node::RawBody::NonResident(fd) => {
                let mut b = vec![0u8; usize::try_from(fd.len()).unwrap_or(0).min(16 << 20)];
                fd.read_at(0, &mut b)?;
                b
            }
        };
        for n in 0..records {
            let set = bytes
                .get((n / 8) as usize)
                .is_some_and(|b| b >> (n % 8) & 1 != 0);
            let used = files.contains_key(&n) || extensions.contains_key(&n);
            if used && !set {
                r.add(
                    Kind::Corrupt,
                    format!("record {n} is in use but free in $MFT:$BITMAP"),
                );
            } else if set && !used && n >= 24 {
                r.add(
                    Kind::Leak,
                    format!("record {n} is marked used but is not in use"),
                );
            }
        }
    }
    for (ext, base) in &extensions {
        if !files.contains_key(base) {
            r.add(
                Kind::Orphan,
                format!("extension record {ext} belongs to record {base}, which is not in use"),
            );
        }
    }
    check_secure(&fs, &source, &files, r)?;
    check_views(&fs, &source, &files, r)?;
    // Link counts and folder indexes.
    let mut named: HashMap<(u64, u64), Vec<NameValue>> = HashMap::new();
    for (n, f) in &files {
        if *n < 16 {
            continue;
        }
        if let Ok(c) = crate::write::links::link_count(&f.rec)
            && usize::from(f.rec.links) != c
        {
            r.add(
                Kind::Orphan,
                format!("record {n} says {} links but has {c} names", f.rec.links),
            );
        }
    }
    for (n, f) in &files {
        if f.rec.flags & IS_DIR == 0 {
            continue;
        }
        let opened = open_index(
            &f.rec,
            *n,
            source.clone(),
            (cs, rs, u64::from(fs.geo.index_block_size)),
            fs.upcase.clone(),
        );
        let (mut w, _) = match opened {
            Ok(x) => x,
            Err(e) => {
                r.add(Kind::Corrupt, format!("folder {n}: {e}"));
                continue;
            }
        };
        match w.check() {
            Ok(p) => {
                for t in p {
                    r.add(Kind::Corrupt, format!("folder {n}: {t}"));
                }
            }
            Err(e) => {
                r.add(Kind::Corrupt, format!("folder {n}: {e}"));
                continue;
            }
        }
        match w.entries(usize::MAX) {
            Ok(es) => {
                for e in es {
                    let target = e.head & REF_MASK;
                    let Ok(nv) = NameValue::parse(&e.key) else {
                        r.add(Kind::Corrupt, format!("folder {n} has an unreadable name"));
                        continue;
                    };
                    named.entry((*n, target)).or_default().push(nv);
                }
            }
            Err(e) => r.add(Kind::Corrupt, format!("folder {n}: {e}")),
        }
    }
    for ((dir, target), values) in &named {
        if *target < 24 {
            continue;
        }
        let Some(f) = files.get(target) else {
            r.add(
                Kind::Orphan,
                format!("folder {dir} names record {target}, which is not in use"),
            );
            continue;
        };
        let have = crate::write::links::names_of(&f.rec).unwrap_or_default();
        for v in values {
            let ok = have.iter().any(|(_, h)| {
                h.parent & REF_MASK == *dir && h.namespace == v.namespace && h.name == v.name
            });
            if !ok {
                r.add(
                    Kind::Orphan,
                    format!("folder {dir} has a name record {target} does not"),
                );
            }
        }
    }
    for (n, f) in &files {
        if *n < 24 {
            continue;
        }
        let mut short_names = 0usize;
        for (_, h) in crate::write::links::names_of(&f.rec).unwrap_or_default() {
            let dir = h.parent & REF_MASK;
            let ok = named.get(&(dir, *n)).is_some_and(|vs| {
                vs.iter()
                    .any(|v| v.namespace == h.namespace && v.name == h.name)
            });
            if !ok {
                r.add(
                    Kind::Orphan,
                    format!("record {n} has a name its folder {dir} lacks"),
                );
            }
            short_names = short_names.saturating_add(usize::from(h.namespace == dos::DOS));
        }
        // Windows gives a file one 8.3 name, however many links it has; `chkdsk` reports more.
        if short_names > 1 {
            r.add(
                Kind::Corrupt,
                format!("record {n} has {short_names} short names"),
            );
        }
    }
    // The data attributes: sizes, units, and the flags the names repeat.
    for (n, f) in &files {
        check_data(r, *n, &f.rec, cs);
        check_twice(r, *n, &f.rec, &fs.upcase);
        if scope == Scope::BesideSpaceMaps {
            check_whole(r, *n, &f.rec, cs);
        }
    }
    // The volume: flags, log, mirror, backup boot sector.
    if let Err(e) = crate::write::volume::mirror_matches(&fs) {
        r.add(Kind::Leak, format!("$MFTMirr is out of step: {e}"));
    }
    if let Err(e) = crate::write::volume::backup_boot_sector_matches(&fs, under_bitlocker) {
        r.add(Kind::Corrupt, format!("the backup boot sector: {e}"));
    }
    for f in files.values() {
        if f.rec
            .find(
                crate::attr::DATA,
                &"$Max".encode_utf16().collect::<Vec<_>>(),
            )
            .is_some()
        {
            for p in crate::write::usn::check_journal(&f.rec, &*source, cs) {
                r.add(Kind::Corrupt, p);
            }
        }
    }
    if let Ok(state) = fs.volume_state()
        && state.flags & 1 != 0
    {
        r.add(Kind::Leak, "the volume is marked dirty");
    }
    if let Ok(log) = fs.ctx().load(2)
        && let Some(d) = log.data
        && !matches!(
            logfile::check(&*d.source()),
            Ok(LogState::Reset | LogState::Clean)
        )
    {
        r.add(
            Kind::Corrupt,
            "$LogFile is neither clean nor in the reset form",
        );
    }
    Ok(())
}

/// Every non-resident attribute's extents, joined, cover its allocated size without a gap:
/// an extent that went missing would leave its clusters looking as if nothing held them.
fn check_whole(r: &mut CheckReport, n: u64, rec: &Rec, cs: u64) {
    let mut groups: BTreeMap<(u32, &[u16]), Vec<&record::NonRes>> = BTreeMap::new();
    for a in &rec.attrs {
        if let Value::NonResident(nr) = &a.value {
            groups.entry((a.ty, &a.name)).or_default().push(nr);
        }
    }
    for ((ty, _), mut extents) in groups {
        extents.sort_by_key(|nr| nr.start_vcn);
        let allocated = extents.first().map_or(0, |nr| nr.allocated);
        let mut next = 0u64;
        let whole = extents.iter().all(|nr| {
            nr.start_vcn == next
                && nr.runs.iter().all(|x| {
                    let follows = x.vcn == next;
                    next = next.saturating_add(x.len);
                    follows
                })
        });
        if !whole || next.saturating_mul(cs) != allocated {
            r.add(
                Kind::Corrupt,
                format!("record {n} attribute {ty:#x}: its runs do not cover its size"),
            );
        }
    }
}

/// One attribute of a type and name (names folded), `$FILE_NAME` aside: a
/// stream that is there twice is two files' worth of data under one name.
fn check_twice(r: &mut CheckReport, n: u64, rec: &Rec, up: &crate::upcase::Upcase) {
    let mut seen: BTreeSet<(u32, Vec<u16>)> = BTreeSet::new();
    for a in &rec.attrs {
        let starts = match &a.value {
            Value::Resident { .. } => true,
            Value::NonResident(nr) => nr.start_vcn == 0,
        };
        if a.ty == attr::FILE_NAME || !starts {
            continue;
        }
        let name = a.name.iter().map(|&u| up.fold(u)).collect();
        if !seen.insert((a.ty, name)) {
            r.add(
                Kind::Corrupt,
                format!("record {n} has attribute {:#x} of one name twice", a.ty),
            );
        }
    }
}

/// The compressed and sparse invariants of one record's attributes (design
/// §6.4, §6.5): the sizes the runs imply, whole units, the shape of every
/// compressed unit, and the flags the record and its names repeat.
/// One extent of a non-resident attribute: the attribute and its body.
type Extent<'a> = (&'a record::Attr, &'a record::NonRes);

fn check_data(r: &mut CheckReport, n: u64, rec: &Rec, cs: u64) {
    let unit_flags = attr::FLAG_COMPRESSED | 0x8000;
    // One attribute is its extents joined in VCN order.
    let mut groups: BTreeMap<(u32, Vec<u16>), Vec<Extent<'_>>> = BTreeMap::new();
    for a in &rec.attrs {
        if let Value::NonResident(nr) = &a.value {
            groups
                .entry((a.ty, a.name.clone()))
                .or_default()
                .push((a, nr));
        }
    }
    for ((ty, _), mut extents) in groups {
        extents.sort_by_key(|(_, nr)| nr.start_vcn);
        let Some(&(a, nr)) = extents.first() else {
            continue;
        };
        let what = format!("record {n} attribute {ty:#x}");
        if nr.start_vcn != 0 {
            r.add(Kind::Corrupt, format!("{what}: no extent starts at VCN 0"));
            continue;
        }
        let runs: Vec<crate::runs::Run> = extents
            .iter()
            .flat_map(|(_, x)| x.runs.iter().cloned())
            .collect();
        let clusters = runs.iter().fold(0u64, |t, x| t.saturating_add(x.len));
        let covered = clusters.saturating_mul(cs);
        let kept: u64 = runs
            .iter()
            .filter(|x| x.lcn.is_some())
            .fold(0u64, |t, x| t.saturating_add(x.len))
            .saturating_mul(cs);
        if nr.init > nr.real {
            r.add(
                Kind::Corrupt,
                format!("{what}: initialized size is past the data size"),
            );
        }
        if a.flags & unit_flags == 0 {
            if nr.compressed.is_some_and(|c| c != 0) {
                r.add(
                    Kind::Orphan,
                    format!("{what}: has a compressed size but no flag"),
                );
            }
            continue;
        }
        // A sparse stream on clusters bigger than 4 KiB has exponent 0 (one
        // cluster), as Windows writes it.
        if nr.unit_shift == 0 && a.flags & attr::FLAG_COMPRESSED != 0 {
            r.add(
                Kind::Corrupt,
                format!("{what}: compressed or sparse without a unit"),
            );
            continue;
        }
        let unit = 1u64.checked_shl(u32::from(nr.unit_shift)).unwrap_or(0);
        if unit == 0 || clusters.checked_rem(unit) != Some(0) {
            r.add(
                Kind::Corrupt,
                format!("{what}: the runs do not cover whole units"),
            );
        }
        if nr.allocated != covered {
            r.add(
                Kind::Corrupt,
                format!(
                    "{what}: allocated size {} but the runs cover {covered}",
                    nr.allocated
                ),
            );
        }
        if nr.compressed != Some(kept) {
            r.add(
                Kind::Corrupt,
                format!(
                    "{what}: compressed size {:?} but {kept} bytes have clusters",
                    nr.compressed
                ),
            );
        }
        if nr.real > covered {
            r.add(Kind::Corrupt, format!("{what}: data size is past the runs"));
        }
        if a.flags & attr::FLAG_COMPRESSED != 0 && unit > 0 {
            // Per unit: the clusters that have a location come first.
            let mut vcn = 0u64;
            let mut seen_hole = false;
            for x in &runs {
                let mut at = x.vcn;
                let end = x.vcn.saturating_add(x.len);
                if x.vcn != vcn {
                    r.add(
                        Kind::Corrupt,
                        format!("{what}: the runs are not contiguous"),
                    );
                    break;
                }
                while at < end {
                    if at.checked_rem(unit) == Some(0) {
                        seen_hole = false;
                    }
                    let next = at
                        .checked_div(unit)
                        .unwrap_or(0)
                        .saturating_add(1)
                        .saturating_mul(unit)
                        .min(end);
                    if x.lcn.is_none() {
                        seen_hole = true;
                    } else if seen_hole {
                        r.add(
                            Kind::Corrupt,
                            format!("{what}: clusters follow a hole inside a compression unit"),
                        );
                        return;
                    }
                    at = next;
                }
                vcn = end;
            }
        }
    }
    // The flags of the record and of its names agree with the data.
    let si = crate::write::ops::si_attributes(rec);
    let names = crate::write::links::names_of(rec).unwrap_or_default();
    let unnamed = rec
        .attrs
        .iter()
        .find(|a| a.ty == attr::DATA && a.name.is_empty());
    if let (Some(si), Some(d)) = (si, unnamed) {
        if d.flags & attr::FLAG_COMPRESSED != 0 && si & 0x800 == 0 {
            r.add(
                Kind::Orphan,
                format!("record {n} has compressed data but no compressed attribute"),
            );
        }
        if d.flags & 0x8000 != 0 && si & 0x200 == 0 {
            r.add(
                Kind::Orphan,
                format!("record {n} has sparse data but no sparse attribute"),
            );
        }
        for (_, v) in &names {
            if v.attrs & 0x800 != si & 0x800 || v.attrs & 0x200 != si & 0x200 {
                r.add(
                    Kind::Orphan,
                    format!("record {n}: a name's attributes differ from the record's"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runs::Run;
    use crate::write::record::{Attr, NonRes};

    const CS: u64 = 1024;

    fn run(vcn: u64, len: u64, lcn: Option<u64>) -> Run {
        Run { vcn, len, lcn }
    }

    /// A record with one compressed `$DATA`.
    fn rec(flags: u16, runs: Vec<Run>, allocated: u64, compressed: Option<u64>) -> Rec {
        let mut body = NonRes::new(runs, allocated, 100, 100);
        body.compressed = compressed;
        body.unit_shift = 4;
        let mut a = Attr::non_resident(attr::DATA, "", body);
        a.flags = flags;
        let mut r = Rec::new(30, 1, 0);
        r.add(a).unwrap();
        r
    }

    fn problems(rec: &Rec) -> Vec<String> {
        let mut r = CheckReport::default();
        check_data(&mut r, 30, rec, CS);
        r.problems.into_iter().map(|p| p.text).collect()
    }

    #[test]
    fn a_well_formed_compressed_stream_is_clean() {
        // Unit 0 packed into 3 clusters, unit 1 a hole, unit 2 raw.
        let runs = vec![
            run(0, 3, Some(100)),
            run(3, 13, None),
            run(16, 16, None),
            run(32, 16, Some(200)),
        ];
        let ok = rec(attr::FLAG_COMPRESSED, runs, 48 * CS, Some(19 * CS));
        assert_eq!(problems(&ok), Vec::<String>::new());
    }

    #[test]
    fn each_broken_invariant_is_reported() {
        let runs = || {
            vec![
                run(0, 3, Some(100)),
                run(3, 13, None),
                run(16, 16, Some(200)),
            ]
        };
        let good = |a: u64, c: u64| rec(attr::FLAG_COMPRESSED, runs(), a, Some(c));
        assert!(problems(&good(32 * CS, 19 * CS)).is_empty());
        assert!(problems(&good(16 * CS, 19 * CS))[0].contains("allocated size"));
        assert!(problems(&good(32 * CS, 3 * CS))[0].contains("compressed size"));
        // A unit that is not whole.
        let short = rec(
            attr::FLAG_COMPRESSED,
            vec![run(0, 3, Some(100)), run(3, 10, None)],
            13 * CS,
            Some(3 * CS),
        );
        assert!(problems(&short).iter().any(|p| p.contains("whole units")));
        // Clusters after a hole inside a unit.
        let bad = rec(
            attr::FLAG_COMPRESSED,
            vec![run(0, 2, Some(100)), run(2, 2, None), run(4, 12, Some(300))],
            16 * CS,
            Some(14 * CS),
        );
        assert!(
            problems(&bad).iter().any(|p| p.contains("follow a hole")),
            "{:?}",
            problems(&bad)
        );
        // No unit exponent.
        let mut none = good(32 * CS, 19 * CS);
        for a in &mut none.attrs {
            if let Value::NonResident(n) = &mut a.value {
                n.unit_shift = 0;
            }
        }
        assert!(problems(&none)[0].contains("without a unit"));
        // A compressed size on a plain attribute.
        let plain = rec(0, vec![run(0, 4, Some(9))], 4 * CS, Some(4 * CS));
        assert!(problems(&plain)[0].contains("no flag"));
    }
}
