// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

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
use crate::mount;
use crate::record::{IN_USE, IS_DIR, REF_MASK};
use crate::write::dos;
use crate::write::logfile::{self, LogState};
use crate::write::names::NameValue;
use crate::write::ops::open_index;
use crate::write::record::{self, Rec, Value};
use crate::write::stream;
use atlas_fs_core::error::Result;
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

/// Checks the NTFS volume in `source`.
pub fn check(source: Arc<dyn BlockSource>) -> CheckReport {
    check_with(source, false)
}

/// [`check`] for the decrypted view of a BitLocker volume: its all-`0x57`
/// backup boot sector is not a problem.
pub fn check_under_bitlocker(source: Arc<dyn BlockSource>) -> CheckReport {
    check_with(source, true)
}

fn check_with(source: Arc<dyn BlockSource>, under_bitlocker: bool) -> CheckReport {
    let mut r = CheckReport::default();
    if let Err(e) = check_inner(source, under_bitlocker, &mut r) {
        r.add(Kind::Corrupt, format!("the check could not go on: {e}"));
    }
    r
}

fn raw_record(mft: &dyn BlockSource, rs: usize, n: u64) -> Result<Vec<u8>> {
    let mut b = vec![0u8; rs];
    mft.read_at(n.saturating_mul(rs as u64), &mut b)?;
    Ok(b)
}

fn load(
    mft: &dyn BlockSource,
    source: &dyn BlockSource,
    rs: usize,
    cs: u64,
    n: u64,
) -> Result<Rec> {
    let mut raw = raw_record(mft, rs, n)?;
    let base = Rec::parse(&mut raw, n)?;
    let mut exts = Vec::new();
    if let Some(la) = base.attrs.iter().find(|a| a.ty == attr::ATTRIBUTE_LIST) {
        let list = match &la.value {
            Value::Resident { data, .. } => data.clone(),
            Value::NonResident(nr) => {
                let len = usize::try_from(nr.real).unwrap_or(0).min(16 << 20);
                let mut buf = vec![0u8; len];
                stream::read(source, &nr.runs, cs, 0, &mut buf)?;
                buf
            }
        };
        let mut seen = BTreeSet::new();
        for e in record::parse_list(&list)? {
            let m = e.file_ref & REF_MASK;
            if m != n && seen.insert(m) {
                let mut raw = raw_record(mft, rs, m)?;
                exts.push(Rec::parse(&mut raw, m)?);
            }
        }
    }
    record::flatten(base, exts)
}

fn check_inner(
    source: Arc<dyn BlockSource>,
    under_bitlocker: bool,
    r: &mut CheckReport,
) -> Result<()> {
    let fs = mount(source.clone())?;
    let (rs, cs) = (fs.geo.record_size as usize, u64::from(fs.geo.cluster_size));
    let mft: Arc<dyn BlockSource> = fs.mft.clone();
    let records = mft.len().checked_div(rs as u64).unwrap_or(0);
    // Every record in use.
    let mut files: BTreeMap<u64, File> = BTreeMap::new();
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
        if raw.get(..4) != Some(b"FILE".as_slice()) || flags & IN_USE == 0 || base != 0 {
            continue;
        }
        match load(&*mft, &*source, rs, cs, n) {
            Ok(rec) => {
                let mut runs = Vec::new();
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
        // A non-resident attribute list is in clusters too.
        if let Some(a) = f.rec.attrs.iter().find(|a| a.ty == attr::ATTRIBUTE_LIST)
            && let Value::NonResident(nr) = &a.value
        {
            for x in &nr.runs {
                if let Some(l) = x.lcn {
                    note(r, *n, l, x.len);
                }
            }
        }
    }
    let bitmap_node = fs.ctx().load(6)?;
    if let Some(data) = bitmap_node.data {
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
    if let Some(a) = mbm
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
            let used = files.contains_key(&n);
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
        }
        let _ = dos::DOS;
    }
    // The volume: flags, log, mirror, backup boot sector.
    if let Err(e) = crate::write::volume::mirror_matches(&fs) {
        r.add(Kind::Leak, format!("$MFTMirr is out of step: {e}"));
    }
    if let Err(e) = crate::write::volume::backup_boot_sector_matches(&fs, under_bitlocker) {
        r.add(Kind::Corrupt, format!("the backup boot sector: {e}"));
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
