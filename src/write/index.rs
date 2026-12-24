// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The index B+ tree writer (design §5.4): one writer for `$I30`, `$SII`,
//! `$SDH`, `$R` and `$O`, generic over the collation.
//!
//! The tree is built in memory and nothing here writes a byte. An
//! [`IndexWriter`] holds the root node and the `INDX` blocks it has touched
//! (loaded lazily through an [`IndexStore`] and checked by the same code the
//! reader uses); [`IndexWriter::finish`] returns what the caller must write:
//! the encoded blocks (children before parents, fresh fixups), the root
//! value, and the index's `$BITMAP`. The caller owns the clusters:
//! [`Changes::blocks_total`] says how many blocks `$INDEX_ALLOCATION` must
//! cover, and the write order is **blocks first, the root last** (a pushed
//! down root points at blocks that must be on disk before the pointer is).
//!
//! Shape rules, which [`IndexWriter::check`] verifies and the model test in
//! `index_tests` holds across random inserts and deletes:
//!
//! * every entry of an interior node, the end entry included, has a
//!   sub-node, and every leaf is at the same depth;
//! * a block that is not the root is never empty: an emptied leaf is freed
//!   with its separator entry, which goes back into the tree through the
//!   normal insert path (so no interior entry ever lacks a sub-node);
//! * deleting an interior entry replaces it by its predecessor, which can
//!   make the node larger: a node that no longer fits splits (the root
//!   pushes down), exactly as for an insert;
//! * a root with only an end entry whose single block fits the root again
//!   collapses back into the record.
//!
//! A crash must never leave a half-changed tree. A batch that moves entries
//! between nodes (a split, a merge, a predecessor moving up) therefore changes
//! **no block the tree on disk reaches**: every changed block that was already
//! there gets a new VCN, up to the root, so that writing the record switches
//! from the old tree to the new one in one step ([`Changes::aside`]). A batch
//! that only edits leaves in place keeps their VCNs.
//!
//! A writer that returned an error is poisoned: its tree may be half
//! changed in memory, so every later call says `ReadOnly` and the caller
//! drops it and reloads from disk (nothing was written).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::record::{align8, next_usn};
use crate::attr::FileName;
use crate::index::{
    BLOCK, ENTRY_HEADER, HAS_SUB, LAST, ROOT, check_block, parse_entry, parse_root,
};
use crate::le::{self, invalid, limit, other, u16_at, u32_at, units};
use crate::upcase::Upcase;
use crate::{MAX_DIR_BLOCKS, MAX_INDEX_BLOCK, MAX_INDEX_DEPTH};
use atlas_fs_core::error::{Error, Location, Result};

/// Bytes of an `$INDEX_ROOT` value before its entries.
const ROOT_HEADER: usize = 0x20;
/// Bytes of an end entry without and with a sub-node pointer.
const END_LEN: usize = ENTRY_HEADER;
const END_LEN_SUB: usize = ENTRY_HEADER + 8;
/// Where the update sequence array of an `INDX` block starts.
const USA_AT: usize = 0x28;

/// How the keys of an index are ordered (design §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collation {
    /// `COLLATION_FILE_NAME` (1): `$I30`.
    FileName,
    /// `NTOFS_ULONG` (0x10): `$SII`.
    ULong,
    /// `NTOFS_SECURITY_HASH` (0x12): `$SDH`.
    SecurityHash,
    /// `NTOFS_ULONGS` (0x13): `$R` and `$O`.
    ULongs,
}

impl Collation {
    /// The collation rule `code` names, if the writer supports it.
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::FileName),
            0x10 => Some(Self::ULong),
            0x12 => Some(Self::SecurityHash),
            0x13 => Some(Self::ULongs),
            _ => None,
        }
    }

    /// The code stored in the `$INDEX_ROOT`.
    pub fn code(self) -> u32 {
        match self {
            Self::FileName => 1,
            Self::ULong => 0x10,
            Self::SecurityHash => 0x12,
            Self::ULongs => 0x13,
        }
    }

    fn is_view(self) -> bool {
        self != Self::FileName
    }
}

/// Orders keys. The file name order folds by the volume's `$UpCase` and then
/// compares the binary units (design §5.4), so two names that fold equal
/// (ntfs-3g can store `a` and `A` side by side in a POSIX folder) have a
/// fixed order and lie next to each other. Exact operations (`get`,
/// `remove`, `replace`) match the exact name; [`IndexWriter::find_folded`]
/// matches by folding alone; an insert reports a different name that folds
/// equal as [`Insert::FoldCollision`].
struct Cmp {
    collation: Collation,
    up: Arc<Upcase>,
}

fn word(key: &[u8], at: usize) -> Result<u32> {
    u32_at(key, at)
}

fn words(key: &[u8]) -> Result<impl Iterator<Item = u32> + '_> {
    if key.is_empty() || !key.len().is_multiple_of(4) {
        return Err(invalid(
            BLOCK,
            Location::Unspecified,
            "index key length",
            key.len() as u64,
        ));
    }
    Ok(key
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c)))
}

impl Cmp {
    fn order(&self, a: &[u8], b: &[u8]) -> Result<Ordering> {
        Ok(match self.collation {
            Collation::FileName => {
                let (x, y) = (FileName::parse(a)?, FileName::parse(b)?);
                self.up
                    .compare(units(x.name), units(y.name))
                    .then_with(|| units(x.name).cmp(units(y.name)))
            }
            Collation::ULong => word(a, 0)?.cmp(&word(b, 0)?),
            Collation::SecurityHash => word(a, 0)?
                .cmp(&word(b, 0)?)
                .then_with(|| word(a, 4).unwrap_or(0).cmp(&word(b, 4).unwrap_or(0))),
            Collation::ULongs => words(a)?.cmp(words(b)?),
        })
    }

    /// Orders names by folding alone: equal means "the same name in some case".
    fn fold_order(&self, a: &[u8], b: &[u8]) -> Result<Ordering> {
        if self.collation != Collation::FileName {
            return self.order(a, b);
        }
        let (x, y) = (FileName::parse(a)?, FileName::parse(b)?);
        Ok(self.up.compare(units(x.name), units(y.name)))
    }

    /// True when two different names fold to the same name.
    fn fold_equal(&self, a: &[u8], b: &[u8]) -> Result<bool> {
        Ok(self.collation == Collation::FileName
            && self.fold_order(a, b)? == Ordering::Equal
            && self.order(a, b)? != Ordering::Equal)
    }

    /// Checks a key the caller wants to insert.
    fn validate(&self, key: &[u8]) -> Result<()> {
        let ok = match self.collation {
            Collation::FileName => FileName::parse(key).is_ok_and(|n| !n.name.is_empty()),
            Collation::ULong => key.len() == 4,
            Collation::SecurityHash => key.len() == 8,
            Collation::ULongs => !key.is_empty() && key.len().is_multiple_of(4),
        };
        if ok {
            Ok(())
        } else {
            Err(invalid(
                BLOCK,
                Location::Unspecified,
                "index key",
                key.len() as u64,
            ))
        }
    }
}

/// One index entry. The sub-node pointer belongs to the tree and is not
/// visible: entries you get back have none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `$I30`: the file reference. A view index entry without data keeps
    /// its raw first eight bytes here; with data they are recomputed.
    pub head: u64,
    /// The key: a `$FILE_NAME` value for `$I30`.
    pub key: Vec<u8>,
    /// View indexes: the data after the key.
    pub data: Vec<u8>,
    /// View indexes: bytes after the data that belong to the entry (the
    /// `II` that `$SDH` entries carry), without trailing zeros.
    pub tail: Vec<u8>,
    sub: Option<u64>,
}

impl Entry {
    /// A `$I30` entry: `file_ref` (record and sequence number) and the
    /// `$FILE_NAME` value that is the key.
    pub fn file_name(file_ref: u64, key: Vec<u8>) -> Self {
        Self {
            head: file_ref,
            key,
            data: Vec::new(),
            tail: Vec::new(),
            sub: None,
        }
    }

    /// A view index entry (`$SII`, `$SDH`, `$R`, `$O`).
    pub fn view(key: Vec<u8>, data: Vec<u8>) -> Self {
        // An entry without data (`$R`) still gives the data offset: the end of
        // the key, with a length of 0 (measured on a Windows 11 `$R`, N4).
        let head = if data.is_empty() {
            u64::try_from(ENTRY_HEADER.saturating_add(key.len())).unwrap_or(0)
        } else {
            0
        };
        Self {
            head,
            key,
            data,
            tail: Vec::new(),
            sub: None,
        }
    }

    /// The same entry with `tail` after its data.
    pub fn with_tail(mut self, tail: Vec<u8>) -> Self {
        self.tail = tail;
        self
    }

    /// Bytes the entry takes in its node.
    fn len(&self) -> usize {
        let body = align8(
            ENTRY_HEADER
                .saturating_add(self.key.len())
                .saturating_add(self.data.len())
                .saturating_add(self.tail.len()),
        );
        body.saturating_add(if self.sub.is_some() { 8 } else { 0 })
    }

    fn stripped(mut self) -> Self {
        self.sub = None;
        self
    }
}

/// Reads blocks of `$INDEX_ALLOCATION` for the writer. `offset` is a byte
/// offset into the attribute; the buffer is one block.
pub trait IndexStore {
    /// Fills `buf` with the block at byte `offset` of `$INDEX_ALLOCATION`.
    fn read_block(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// What [`IndexWriter::insert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// The entry is in the index.
    Added,
    /// An entry with exactly this key is there already; nothing changed.
    Exists,
    /// A different name that folds to the same name is there; nothing
    /// changed (the caller refuses the name, design §6.6).
    FoldCollision,
}

/// One encoded `INDX` block to write.
#[derive(Debug, Clone)]
pub struct BlockWrite {
    /// The block's VCN as the entries point at it.
    pub vcn: u64,
    /// Byte offset into `$INDEX_ALLOCATION`.
    pub offset: u64,
    /// The block, with fixups.
    pub bytes: Vec<u8>,
}

/// What a finished batch of changes needs on disk.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// The new `$INDEX_ROOT` value, when it changed. Written last.
    pub root: Option<Vec<u8>>,
    /// Changed blocks, children before parents. Written before the root.
    pub blocks: Vec<BlockWrite>,
    /// The new index `$BITMAP`, when it changed.
    pub bitmap: Option<Vec<u8>>,
    /// Blocks `$INDEX_ALLOCATION` must cover (never less than before).
    pub blocks_total: u64,
    /// VCNs freed by this batch (their bits are clear in `bitmap`).
    pub freed: Vec<u64>,
    /// True when the root points at blocks (the "large index" flag), so the
    /// folder needs `$INDEX_ALLOCATION` and `$BITMAP`.
    pub large: bool,
    /// True when none of `blocks` is reached by the tree on disk: the caller
    /// writes them before the record, and writes the index `$BITMAP` where the
    /// old record does not reach it either.
    pub aside: bool,
}

#[derive(Debug, Clone)]
struct Node {
    entries: Vec<Entry>,
    end_sub: Option<u64>,
    usn: u16,
    dirty: bool,
    /// Made by this batch: the tree on disk does not reach it.
    fresh: bool,
}

impl Node {
    fn leaf() -> Self {
        Self {
            entries: Vec::new(),
            end_sub: None,
            usn: 0,
            dirty: true,
            fresh: true,
        }
    }

    /// Bytes of the entries and the end entry.
    fn bytes(&self) -> usize {
        let end = if self.end_sub.is_some() {
            END_LEN_SUB
        } else {
            END_LEN
        };
        self.entries
            .iter()
            .fold(end, |n, e| n.saturating_add(e.len()))
    }

    fn is_empty_leaf(&self) -> bool {
        self.entries.is_empty() && self.end_sub.is_none()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum At {
    Root,
    Block(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Insert,
    Replace,
}

struct Ctx {
    outcome: Insert,
    hit: bool,
}

#[derive(Default)]
struct Out {
    removed: Option<Entry>,
    emptied: bool,
    split: Option<Entry>,
}

/// Points `node`'s entries at where their sub-nodes now are.
fn repoint(node: &mut Node, moved: &HashMap<u64, u64>) {
    for sub in node
        .entries
        .iter_mut()
        .filter_map(|e| e.sub.as_mut())
        .chain(node.end_sub.as_mut())
    {
        if let Some(&new) = moved.get(sub) {
            *sub = new;
            node.dirty = true;
        }
    }
}

/// The writer of one index.
pub struct IndexWriter<S: IndexStore> {
    store: S,
    cmp: Arc<Cmp>,
    indexed_type: u32,
    clusters_per_block: u8,
    block_size: usize,
    /// Bytes one VCN counts (the cluster size, or 512 for a block smaller
    /// than a cluster), as the reader does.
    unit: u64,
    record: u64,
    root: Node,
    root_limit: usize,
    cache: HashMap<u64, Node>,
    bits: Vec<u8>,
    bits_dirty: bool,
    blocks_total: u64,
    withheld: HashSet<u64>,
    freed: Vec<u64>,
    failed: bool,
    /// Where the entry that may overflow the node being settled went in
    /// (at the end or the start: keep the old part full, as appending to a
    /// folder in name order would otherwise leave every block half empty).
    hint: Option<usize>,
    /// Entries have moved between nodes since the last `finish`.
    structural: bool,
    /// Write the next changes in place even if they are structural (the volume
    /// has no room for a second copy).
    in_place: bool,
}

// Which rare paths ran (test builds count them so the model tests can
// prove they exercise predecessor replacement, emptied blocks, a delete
// that overflows a node, and the collapse of the root).
#[cfg(test)]
thread_local! {
    pub(crate) static HITS: std::cell::RefCell<[u32; 5]> = const { std::cell::RefCell::new([0; 5]) };
}

#[cfg(test)]
fn hit(i: usize) {
    HITS.with(|h| h.borrow_mut()[i] += 1);
}

#[cfg(not(test))]
fn hit(_: usize) {}

fn corrupt_msg(what: &'static str) -> Error {
    other(BLOCK, Location::Unspecified, what)
}

impl<S: IndexStore> IndexWriter<S> {
    /// A new, empty index (a folder being created). `unit` is the bytes one
    /// VCN counts: the cluster size, or 512 when the block is smaller than a
    /// cluster. `root_limit` is the most bytes the `$INDEX_ROOT` value may
    /// take in its record.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        store: S,
        collation: Collation,
        indexed_type: u32,
        block_size: usize,
        unit: u64,
        up: Arc<Upcase>,
        root_limit: usize,
        record: u64,
    ) -> Result<Self> {
        Self::new_inner(
            store,
            collation,
            indexed_type,
            block_size,
            unit,
            up,
            root_limit,
            record,
            Node::leaf(),
            Vec::new(),
            0,
        )
    }

    /// Opens the index of an existing `$INDEX_ROOT` value, with the index's
    /// `$BITMAP` and the number of blocks `$INDEX_ALLOCATION` covers
    /// (`0` when the folder has none). Reads and checks the root only.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        store: S,
        root: &[u8],
        bitmap: Vec<u8>,
        blocks_total: u64,
        unit: u64,
        up: Arc<Upcase>,
        root_limit: usize,
        record: u64,
    ) -> Result<Self> {
        let info = parse_root(root, record)?;
        let collation = Collation::from_code(info.collation).ok_or_else(|| {
            Error::Unsupported(format!("index collation {:#x}", info.collation).into())
        })?;
        let indexed_type = u32_at(root, 0)?;
        let mut w = Self::new_inner(
            store,
            collation,
            indexed_type,
            info.block_size,
            unit,
            up,
            root_limit,
            record,
            Node::leaf(),
            bitmap,
            blocks_total,
        )?;
        w.clusters_per_block = le::u8_at(root, 0xC)?;
        let node = w.parse_node(root, info.start, info.end)?;
        w.root = Node {
            dirty: false,
            ..node
        };
        Ok(w)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        store: S,
        collation: Collation,
        indexed_type: u32,
        block_size: usize,
        unit: u64,
        up: Arc<Upcase>,
        root_limit: usize,
        record: u64,
        root: Node,
        bits: Vec<u8>,
        blocks_total: u64,
    ) -> Result<Self> {
        let loc = Location::Object(record);
        if !(512..=MAX_INDEX_BLOCK as usize).contains(&block_size)
            || !block_size.is_multiple_of(512)
        {
            return Err(invalid(ROOT, loc, "index block size", block_size as u64));
        }
        if !unit.is_power_of_two() || unit < 512 || unit > block_size as u64 {
            return Err(invalid(ROOT, loc, "index VCN unit", unit));
        }
        if collation == Collation::FileName && !up.is_volume_table() {
            return Err(Error::Unsupported(
                "ordering file names needs the volume's $UpCase table".into(),
            ));
        }
        if root_limit < ROOT_HEADER + END_LEN_SUB {
            return Err(invalid(ROOT, loc, "index root room", root_limit as u64));
        }
        if blocks_total > MAX_DIR_BLOCKS {
            return Err(limit(BLOCK, loc, "index blocks", MAX_DIR_BLOCKS));
        }
        let need = usize::try_from(blocks_total.div_ceil(8)).unwrap_or(usize::MAX);
        if bits.len() < need {
            return Err(invalid(
                BLOCK,
                loc,
                "index bitmap is shorter than the allocation",
                bits.len() as u64,
            ));
        }
        let cpb = u8::try_from((block_size as u64).div_ceil(unit)).unwrap_or(1);
        Ok(Self {
            store,
            cmp: Arc::new(Cmp { collation, up }),
            indexed_type,
            clusters_per_block: cpb,
            block_size,
            unit,
            record,
            root,
            root_limit,
            cache: HashMap::new(),
            bits,
            bits_dirty: false,
            blocks_total,
            withheld: HashSet::new(),
            freed: Vec::new(),
            failed: false,
            hint: None,
            structural: false,
            in_place: false,
        })
    }

    /// The collation of this index.
    pub fn collation(&self) -> Collation {
        self.cmp.collation
    }

    fn loc(&self) -> Location {
        Location::Object(self.record)
    }

    /// Where the entries of a block start. Windows starts them at 0x58 in a
    /// 4 KiB block (measured on its own volumes, design "Changes during
    /// build"); smaller blocks start right after the update sequence array.
    fn entries_abs(&self) -> usize {
        let count = (self.block_size / 512).saturating_add(1);
        let after_usa = align8(USA_AT.saturating_add(count.saturating_mul(2)));
        if self.block_size >= 4096 {
            after_usa.max(0x58)
        } else {
            after_usa
        }
    }

    fn capacity(&self) -> usize {
        self.block_size.saturating_sub(self.entries_abs())
    }

    /// The largest entry (with a sub-node pointer) this index accepts: four
    /// of them always fit a block, so a node that overflows can split in two.
    pub fn max_entry_len(&self) -> usize {
        (self.capacity().saturating_sub(END_LEN_SUB) / 4).saturating_sub(8) & !7
    }

    fn root_len(&self) -> usize {
        ROOT_HEADER.saturating_add(self.root.bytes())
    }

    fn block_of(&self, vcn: u64) -> Result<u64> {
        let bytes = vcn
            .checked_mul(self.unit)
            .ok_or_else(|| invalid(BLOCK, self.loc(), "sub-node VCN", vcn))?;
        if !bytes.is_multiple_of(self.block_size as u64) {
            return Err(invalid(BLOCK, self.loc(), "sub-node VCN", vcn));
        }
        Ok(bytes.checked_div(self.block_size as u64).unwrap_or(0))
    }

    fn vcn_of(&self, block: u64) -> u64 {
        block
            .saturating_mul(self.block_size as u64)
            .checked_div(self.unit)
            .unwrap_or(0)
    }

    fn bit(&self, block: u64) -> bool {
        let byte = usize::try_from(block / 8).unwrap_or(usize::MAX);
        self.bits
            .get(byte)
            .is_some_and(|b| b & (1 << (block % 8)) != 0)
    }

    fn set_bit(&mut self, block: u64, on: bool) -> Result<()> {
        let byte = usize::try_from(block / 8).unwrap_or(usize::MAX);
        if u64::try_from(byte).unwrap_or(u64::MAX) >= (MAX_DIR_BLOCKS / 8).saturating_add(8) {
            return Err(limit(BLOCK, self.loc(), "index blocks", MAX_DIR_BLOCKS));
        }
        if self.bits.len() <= byte {
            self.bits.resize(byte.saturating_add(1), 0);
        }
        if let Some(b) = self.bits.get_mut(byte) {
            if on {
                *b |= 1 << (block % 8);
            } else {
                *b &= !(1 << (block % 8));
            }
        }
        self.bits_dirty = true;
        Ok(())
    }

    /// A block for a new node: the first clear bit not freed in this batch,
    /// else one past the allocation (the caller grows `$INDEX_ALLOCATION`).
    fn alloc_block(&mut self) -> Result<u64> {
        let mut block = None;
        for b in 0..self.blocks_total {
            if !self.bit(b) && !self.withheld.contains(&b) {
                block = Some(b);
                break;
            }
        }
        let block = match block {
            Some(b) => b,
            None => {
                if self.blocks_total >= MAX_DIR_BLOCKS {
                    return Err(Error::NoSpace {
                        needed: 1,
                        free: 0,
                        what: "index full",
                    });
                }
                let b = self.blocks_total;
                if self.bit(b) {
                    return Err(corrupt_msg(
                        "index bitmap marks a block past the allocation",
                    ));
                }
                self.blocks_total = b.saturating_add(1);
                b
            }
        };
        self.set_bit(block, true)?;
        self.structural = true;
        Ok(self.vcn_of(block))
    }

    fn free_block(&mut self, vcn: u64) -> Result<()> {
        let block = self.block_of(vcn)?;
        self.set_bit(block, false)?;
        self.cache.remove(&vcn);
        self.withheld.insert(block);
        self.freed.push(vcn);
        self.structural = true;
        Ok(())
    }

    fn poisoned(&self) -> Result<()> {
        if self.failed {
            Err(Error::ReadOnly {
                reason: "the index writer failed earlier; reload the folder".into(),
            })
        } else {
            Ok(())
        }
    }

    // ---- loading ----

    /// Parses the entries in `buf[start..end]` into a node.
    fn parse_node(&self, buf: &[u8], start: usize, end: usize) -> Result<Node> {
        let loc = self.loc();
        let view = self.cmp.collation.is_view();
        let mut entries = Vec::new();
        let mut pos = start;
        let mut end_sub = None;
        let mut saw_end = false;
        while pos < end {
            let pe = parse_entry(buf, pos, end, BLOCK, loc)?;
            let next = pos.saturating_add(pe.len);
            if pe.last {
                if next != end {
                    return Err(other(BLOCK, loc, "bytes after the end entry"));
                }
                end_sub = pe.sub;
                saw_end = true;
                break;
            }
            if entries.len() > buf.len() / ENTRY_HEADER {
                return Err(limit(BLOCK, loc, "entries in a node", entries.len() as u64));
            }
            let body_end = if pe.sub.is_some() {
                next.saturating_sub(8)
            } else {
                next
            };
            let key_end = pos
                .saturating_add(ENTRY_HEADER)
                .saturating_add(pe.key.len());
            let (head, data, tail) = if view {
                let off = usize::from(u16_at(buf, pos)?);
                let dlen = usize::from(u16_at(buf, pos.saturating_add(2))?);
                let (data, data_end) = if dlen == 0 {
                    (Vec::new(), key_end)
                } else {
                    let from = pos.saturating_add(off);
                    let to = from.saturating_add(dlen);
                    if off < ENTRY_HEADER.saturating_add(pe.key.len()) || to > body_end {
                        return Err(other(BLOCK, loc, "view entry data is outside its entry"));
                    }
                    (le::bytes(buf, from, dlen)?.to_vec(), to)
                };
                let mut tail =
                    le::bytes(buf, data_end, body_end.saturating_sub(data_end))?.to_vec();
                while tail.last() == Some(&0) {
                    tail.pop();
                }
                (if dlen == 0 { pe.file_ref } else { 0 }, data, tail)
            } else {
                (pe.file_ref, Vec::new(), Vec::new())
            };
            entries.push(Entry {
                head,
                key: pe.key.to_vec(),
                data,
                tail,
                sub: pe.sub,
            });
            pos = next;
        }
        if !saw_end {
            return Err(other(BLOCK, loc, "node has no end entry"));
        }
        // A node is a leaf or interior as a whole.
        let interior = end_sub.is_some();
        if entries.iter().any(|e| e.sub.is_some() != interior) {
            return Err(Error::Unsupported(
                "an index node mixes entries with and without sub-nodes".into(),
            ));
        }
        for sub in entries.iter().filter_map(|e| e.sub).chain(end_sub) {
            self.block_of(sub)?;
        }
        Ok(Node {
            entries,
            end_sub,
            usn: 0,
            dirty: false,
            fresh: false,
        })
    }

    fn load_at(&mut self, at: At) -> Result<()> {
        let At::Block(vcn) = at else {
            return Ok(());
        };
        if self.cache.contains_key(&vcn) {
            return Ok(());
        }
        let block = self.block_of(vcn)?;
        if block >= self.blocks_total {
            return Err(invalid(
                BLOCK,
                self.loc(),
                "sub-node outside the allocation",
                vcn,
            ));
        }
        if !self.bit(block) {
            return Err(other(
                BLOCK,
                self.loc(),
                "a block in the tree is free in the index bitmap",
            ));
        }
        let offset = vcn.saturating_mul(self.unit);
        let mut buf = vec![0u8; self.block_size];
        self.store.read_block(offset, &mut buf)?;
        let usa = usize::from(u16_at(&buf, 4)?);
        let usn = u16_at(&buf, usa)?;
        let (start, end) = check_block(&mut buf, vcn, offset)?;
        let mut node = self.parse_node(&buf, start, end)?;
        node.usn = usn;
        self.cache.insert(vcn, node);
        Ok(())
    }

    fn node(&self, at: At) -> &Node {
        match at {
            At::Root => &self.root,
            At::Block(v) => self.cache.get(&v).unwrap_or(&self.root),
        }
    }

    fn node_mut(&mut self, at: At) -> &mut Node {
        match at {
            At::Root => &mut self.root,
            At::Block(v) => match self.cache.get_mut(&v) {
                Some(n) => n,
                None => &mut self.root,
            },
        }
    }

    fn find(&self, at: At, key: &[u8]) -> Result<(usize, bool)> {
        self.find_by(at, key, false)
    }

    fn find_by(&self, at: At, key: &[u8], fold_only: bool) -> Result<(usize, bool)> {
        let entries = &self.node(at).entries;
        let (mut lo, mut hi) = (0usize, entries.len());
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let Some(e) = entries.get(mid) else { break };
            let ord = if fold_only {
                self.cmp.fold_order(key, &e.key)?
            } else {
                self.cmp.order(key, &e.key)?
            };
            match ord {
                Ordering::Equal => return Ok((mid, true)),
                Ordering::Less => hi = mid,
                Ordering::Greater => lo = mid.saturating_add(1),
            }
        }
        Ok((lo, false))
    }

    fn child_at(&self, at: At, pos: usize) -> Result<u64> {
        let node = self.node(at);
        node.entries
            .get(pos)
            .map_or(node.end_sub, |e| e.sub)
            .ok_or_else(|| corrupt_msg("an interior entry has no sub-node"))
    }

    // ---- insert and replace ----

    fn check_entry(&self, e: &Entry) -> Result<()> {
        self.cmp.validate(&e.key)?;
        if e.len().saturating_add(8) > self.max_entry_len() {
            return Err(Error::NoSpace {
                needed: e.len() as u64,
                free: self.max_entry_len() as u64,
                what: "index entry too large",
            });
        }
        if e.data.len() > usize::from(u16::MAX) {
            return Err(invalid(
                BLOCK,
                self.loc(),
                "entry data",
                e.data.len() as u64,
            ));
        }
        Ok(())
    }

    fn put(&mut self, entry: Entry, mode: Mode) -> Result<Ctx> {
        self.check_entry(&entry)?;
        let mut ctx = Ctx {
            outcome: Insert::Added,
            hit: false,
        };
        let cmp = Arc::clone(&self.cmp);
        self.put_rec(At::Root, entry.stripped(), mode, 0, &mut ctx, &cmp)?;
        Ok(ctx)
    }

    fn put_rec(
        &mut self,
        at: At,
        entry: Entry,
        mode: Mode,
        depth: usize,
        ctx: &mut Ctx,
        cmp: &Cmp,
    ) -> Result<Option<Entry>> {
        if depth > MAX_INDEX_DEPTH {
            return Err(limit(
                BLOCK,
                self.loc(),
                "index depth",
                MAX_INDEX_DEPTH as u64,
            ));
        }
        self.load_at(at)?;
        let (pos, found) = self.find(at, &entry.key)?;
        if found {
            return match mode {
                Mode::Insert => {
                    ctx.outcome = Insert::Exists;
                    Ok(None)
                }
                Mode::Replace => {
                    let n = self.node_mut(at);
                    let sub = n.entries.get(pos).and_then(|e| e.sub);
                    if let Some(slot) = n.entries.get_mut(pos) {
                        *slot = Entry { sub, ..entry };
                    }
                    n.dirty = true;
                    ctx.hit = true;
                    self.settle(at)
                }
            };
        }
        if mode == Mode::Insert {
            // Names that fold equal lie next to each other, so the entries
            // on both sides of the place, at every level, are the ones to ask.
            let n = self.node(at);
            let near = pos
                .checked_sub(1)
                .and_then(|p| n.entries.get(p))
                .into_iter();
            for e in near.chain(n.entries.get(pos)) {
                if cmp.fold_equal(&entry.key, &e.key)? {
                    ctx.outcome = Insert::FoldCollision;
                    return Ok(None);
                }
            }
        }
        if self.node(at).end_sub.is_none() {
            if mode == Mode::Replace {
                return Ok(None);
            }
            let n = self.node_mut(at);
            n.entries.insert(pos, entry);
            n.dirty = true;
            ctx.hit = true;
            self.hint = Some(pos);
            return self.settle(at);
        }
        let child = self.child_at(at, pos)?;
        let split = self.put_rec(
            At::Block(child),
            entry,
            mode,
            depth.saturating_add(1),
            ctx,
            cmp,
        )?;
        if let Some(median) = split {
            let n = self.node_mut(at);
            n.entries.insert(pos, median);
            n.dirty = true;
            self.hint = Some(pos);
            return self.settle(at);
        }
        Ok(None)
    }

    /// Makes a node that grew fit: a block splits (the median goes up, and
    /// the caller inserts it), the root pushes its entries down into a block.
    fn settle(&mut self, at: At) -> Result<Option<Entry>> {
        let hint = self.hint.take();
        match at {
            At::Root => {
                if self.root_len() <= self.root_limit {
                    return Ok(None);
                }
                let x = self.push_down()?;
                if let Some(median) = self.settle(At::Block(x))? {
                    self.root.entries.insert(0, median);
                }
                if self.root_len() > self.root_limit {
                    return Err(Error::NoSpace {
                        needed: self.root_len() as u64,
                        free: self.root_limit as u64,
                        what: "index root",
                    });
                }
                Ok(None)
            }
            At::Block(_) => {
                if self.node(at).bytes() <= self.capacity() {
                    return Ok(None);
                }
                let left_vcn = self.alloc_block()?;
                let total = self.node(at).bytes();
                let n = self.node_mut(at);
                if n.entries.len() < 3 {
                    return Err(corrupt_msg(
                        "a node too full to split has fewer than 3 entries",
                    ));
                }
                // The first entry at which the left part reaches half; an
                // entry added at the very end (or start) splits off just
                // the end (or start) instead.
                let mut acc = 0usize;
                let last = n.entries.len().saturating_sub(2);
                let mut m = last;
                for (i, e) in n.entries.iter().enumerate() {
                    acc = acc.saturating_add(e.len());
                    if acc.saturating_mul(2) >= total {
                        m = i;
                        break;
                    }
                }
                if hint == Some(n.entries.len().saturating_sub(1)) {
                    m = last;
                } else if hint == Some(0) {
                    m = 1;
                }
                let m = m.clamp(1, last);
                let right = n.entries.split_off(m.saturating_add(1));
                let Some(mut median) = n.entries.pop() else {
                    return Err(corrupt_msg("split of an empty node"));
                };
                let left_entries = std::mem::replace(&mut n.entries, right);
                n.dirty = true;
                let left = Node {
                    entries: left_entries,
                    end_sub: median.sub,
                    usn: 0,
                    dirty: true,
                    fresh: true,
                };
                median.sub = Some(left_vcn);
                self.cache.insert(left_vcn, left);
                Ok(Some(median))
            }
        }
    }

    /// Moves every entry of the root into a new block; the root keeps one
    /// end entry that points at it.
    fn push_down(&mut self) -> Result<u64> {
        let x = self.alloc_block()?;
        let node = Node {
            entries: std::mem::take(&mut self.root.entries),
            end_sub: self.root.end_sub.take(),
            usn: 0,
            dirty: true,
            fresh: true,
        };
        self.cache.insert(x, node);
        self.root.end_sub = Some(x);
        self.root.dirty = true;
        Ok(x)
    }

    // ---- remove ----

    fn after_child(&mut self, at: At, pos: usize, r: Out, pending: &mut Vec<Entry>) -> Result<Out> {
        if r.removed.is_none() {
            return Ok(Out::default());
        }
        let mut out = Out {
            removed: r.removed,
            ..Out::default()
        };
        if let Some(median) = r.split {
            let n = self.node_mut(at);
            n.entries.insert(pos, median);
            n.dirty = true;
            out.split = self.settle(at)?;
        } else if r.emptied {
            let gone = self.drop_empty_child(at, pos, pending)?;
            out.emptied = gone && at != At::Root;
        }
        Ok(out)
    }

    /// The child at `pos` of `at` (`pos` past the entries is the end entry's)
    /// is empty: free it, and take its separator out of the node. The
    /// separator is put in `pending` to go back through the insert path.
    /// Returns true when the node is now an empty leaf.
    fn drop_empty_child(&mut self, at: At, pos: usize, pending: &mut Vec<Entry>) -> Result<bool> {
        let child = self.child_at(at, pos)?;
        hit(4);
        let n = self.node_mut(at);
        n.dirty = true;
        if pos < n.entries.len() {
            let e = n.entries.remove(pos);
            pending.push(e.stripped());
        } else if let Some(e) = n.entries.pop() {
            n.end_sub = e.sub;
            pending.push(e.stripped());
        } else {
            n.end_sub = None;
        }
        let empty = n.is_empty_leaf();
        self.free_block(child)?;
        Ok(empty)
    }

    fn remove_rec(
        &mut self,
        at: At,
        key: &[u8],
        depth: usize,
        pending: &mut Vec<Entry>,
    ) -> Result<Out> {
        if depth > MAX_INDEX_DEPTH {
            return Err(limit(
                BLOCK,
                self.loc(),
                "index depth",
                MAX_INDEX_DEPTH as u64,
            ));
        }
        self.load_at(at)?;
        let (pos, found) = self.find(at, key)?;
        if self.node(at).end_sub.is_none() {
            if !found {
                return Ok(Out::default());
            }
            let n = self.node_mut(at);
            let e = n.entries.remove(pos);
            n.dirty = true;
            return Ok(Out {
                removed: Some(e.stripped()),
                emptied: n.entries.is_empty(),
                split: None,
            });
        }
        if !found {
            let child = self.child_at(at, pos)?;
            let r = self.remove_rec(At::Block(child), key, depth.saturating_add(1), pending)?;
            return self.after_child(at, pos, r, pending);
        }
        // An interior entry: its predecessor takes its place.
        let child = self.child_at(at, pos)?;
        let (pred, emptied) = self.pop_last(At::Block(child), depth.saturating_add(1), pending)?;
        // The predecessor leaves a leaf and arrives here.
        self.structural = true;
        let n = self.node_mut(at);
        n.dirty = true;
        let removed = match (pred, emptied) {
            (Some(p), false) => {
                hit(0);
                let sub = n.entries.get(pos).and_then(|e| e.sub);
                let old = n
                    .entries
                    .get_mut(pos)
                    .map(|slot| std::mem::replace(slot, Entry { sub, ..p }));
                old.ok_or_else(|| corrupt_msg("entry vanished"))?
            }
            (pred, _) => {
                hit(1);
                let old = n.entries.remove(pos);
                if let Some(p) = pred {
                    pending.push(p);
                }
                self.free_block(child)?;
                old
            }
        };
        let split = self.settle(at)?;
        if split.is_some() {
            hit(2);
        }
        Ok(Out {
            removed: Some(removed.stripped()),
            emptied: false,
            split,
        })
    }

    /// Takes the largest entry out of the subtree at `at`. The flag says the
    /// subtree's root is now an empty leaf (its parent frees it).
    fn pop_last(
        &mut self,
        at: At,
        depth: usize,
        pending: &mut Vec<Entry>,
    ) -> Result<(Option<Entry>, bool)> {
        if depth > MAX_INDEX_DEPTH {
            return Err(limit(
                BLOCK,
                self.loc(),
                "index depth",
                MAX_INDEX_DEPTH as u64,
            ));
        }
        self.load_at(at)?;
        if self.node(at).end_sub.is_none() {
            let n = self.node_mut(at);
            let e = n.entries.pop();
            n.dirty = true;
            return Ok((e.map(Entry::stripped), n.entries.is_empty()));
        }
        let end = self.node(at).entries.len();
        let child = self.child_at(at, end)?;
        let (r, child_empty) = self.pop_last(At::Block(child), depth.saturating_add(1), pending)?;
        match r {
            Some(e) => {
                if child_empty {
                    let gone = self.drop_empty_child(at, end, pending)?;
                    return Ok((Some(e), gone));
                }
                Ok((Some(e), false))
            }
            None => {
                // The last child held nothing: the node's own last entry is
                // the largest.
                let n = self.node_mut(at);
                n.dirty = true;
                let last = n.entries.pop();
                n.end_sub = last.as_ref().and_then(|e| e.sub);
                let gone = n.is_empty_leaf();
                self.free_block(child)?;
                Ok((last.map(Entry::stripped), gone))
            }
        }
    }

    /// A root that is only an end entry over one block whose entries fit the
    /// root takes them back.
    fn collapse_root(&mut self) -> Result<()> {
        for _ in 0..=MAX_INDEX_DEPTH {
            if !self.root.entries.is_empty() {
                return Ok(());
            }
            let Some(x) = self.root.end_sub else {
                return Ok(());
            };
            self.load_at(At::Block(x))?;
            let fits =
                ROOT_HEADER.saturating_add(self.node(At::Block(x)).bytes()) <= self.root_limit;
            if !fits {
                return Ok(());
            }
            if let Some(node) = self.cache.get(&x) {
                self.root.entries = node.entries.clone();
                self.root.end_sub = node.end_sub;
            }
            self.root.dirty = true;
            hit(3);
            self.free_block(x)?;
        }
        Err(limit(
            BLOCK,
            self.loc(),
            "index depth",
            MAX_INDEX_DEPTH as u64,
        ))
    }

    // ---- the public operations ----

    fn guard<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.poisoned()?;
        let r = f(self);
        if r.is_err() {
            self.failed = true;
        }
        r
    }

    /// Adds `entry`. Refuses (as an outcome, not an error) a key that is
    /// there and, for names, one that folds equal to another name.
    pub fn insert(&mut self, entry: Entry) -> Result<Insert> {
        self.guard(|w| Ok(w.put(entry, Mode::Insert)?.outcome))
    }

    /// Replaces the entry whose key is `entry.key` (the same key, new head,
    /// data or tail). Returns false when no such entry exists. The entry may
    /// grow, which splits a full node like an insert.
    pub fn replace(&mut self, entry: Entry) -> Result<bool> {
        self.guard(|w| Ok(w.put(entry, Mode::Replace)?.hit))
    }

    /// Removes the entry with `key`; returns it.
    pub fn remove(&mut self, key: &[u8]) -> Result<Option<Entry>> {
        self.guard(|w| {
            w.cmp.validate(key)?;
            let mut pending = Vec::new();
            let out = w.remove_rec(At::Root, key, 0, &mut pending)?;
            for e in pending {
                let ctx = w.put(e, Mode::Insert)?;
                if ctx.outcome != Insert::Added {
                    return Err(corrupt_msg("a moved entry collided with another"));
                }
            }
            if out.removed.is_some() {
                w.collapse_root()?;
            }
            Ok(out.removed)
        })
    }

    /// The entry with `key`.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Entry>> {
        self.guard(|w| {
            w.cmp.validate(key)?;
            let mut at = At::Root;
            for _ in 0..=MAX_INDEX_DEPTH {
                w.load_at(at)?;
                let (pos, found) = w.find(at, key)?;
                if found {
                    return Ok(w.node(at).entries.get(pos).cloned().map(Entry::stripped));
                }
                if w.node(at).end_sub.is_none() {
                    return Ok(None);
                }
                at = At::Block(w.child_at(at, pos)?);
            }
            Err(limit(BLOCK, w.loc(), "index depth", MAX_INDEX_DEPTH as u64))
        })
    }

    /// The entry whose name is `key` in any case (folding by `$UpCase` alone).
    /// When several stored names fold equal (ntfs-3g POSIX names), one of
    /// them. N3 uses it to turn the name a user typed into the exact stored
    /// name, then removes by that.
    pub fn find_folded(&mut self, key: &[u8]) -> Result<Option<Entry>> {
        self.guard(|w| {
            w.cmp.validate(key)?;
            let mut at = At::Root;
            for _ in 0..=MAX_INDEX_DEPTH {
                w.load_at(at)?;
                let (pos, found) = w.find_by(at, key, true)?;
                if found {
                    return Ok(w.node(at).entries.get(pos).cloned().map(Entry::stripped));
                }
                if w.node(at).end_sub.is_none() {
                    return Ok(None);
                }
                at = At::Block(w.child_at(at, pos)?);
            }
            Err(limit(BLOCK, w.loc(), "index depth", MAX_INDEX_DEPTH as u64))
        })
    }

    /// Every entry in index order, at most `max`.
    pub fn entries(&mut self, max: usize) -> Result<Vec<Entry>> {
        self.guard(|w| {
            let mut out = Vec::new();
            w.walk(At::Root, 0, max, &mut out)?;
            Ok(out)
        })
    }

    fn walk(&mut self, at: At, depth: usize, max: usize, out: &mut Vec<Entry>) -> Result<()> {
        if depth > MAX_INDEX_DEPTH {
            return Err(limit(
                BLOCK,
                self.loc(),
                "index depth",
                MAX_INDEX_DEPTH as u64,
            ));
        }
        self.load_at(at)?;
        let n = self.node(at).entries.len();
        for i in 0..=n {
            let node = self.node(at);
            let sub = node.entries.get(i).map_or(node.end_sub, |e| e.sub);
            if let Some(v) = sub {
                self.walk(At::Block(v), depth.saturating_add(1), max, out)?;
            }
            if let Some(e) = self.node(at).entries.get(i) {
                if out.len() >= max {
                    return Err(limit(BLOCK, self.loc(), "entries listed", max as u64));
                }
                out.push(e.clone().stripped());
            }
        }
        Ok(())
    }

    /// Makes the root fit `limit` bytes (the record changed around it).
    pub fn fit_root(&mut self, limit: usize) -> Result<()> {
        self.guard(|w| {
            w.root_limit = limit;
            w.settle(At::Root).map(|_| ())
        })
    }

    /// Checks the whole tree against the rules in the module's header and
    /// returns what is wrong, empty when nothing is. Reads every block.
    pub fn check(&mut self) -> Result<Vec<String>> {
        self.guard(|w| {
            let mut problems = Vec::new();
            let mut seen = HashSet::new();
            let mut leaf_depth = None;
            let mut last: Option<Vec<u8>> = None;
            w.check_node(
                At::Root,
                0,
                &mut seen,
                &mut leaf_depth,
                &mut last,
                &mut problems,
            )?;
            for block in 0..w.blocks_total {
                if w.bit(block) && !seen.contains(&block) {
                    problems.push(format!(
                        "block {block} is marked used but no entry reaches it"
                    ));
                }
            }
            Ok(problems)
        })
    }

    fn check_node(
        &mut self,
        at: At,
        depth: usize,
        seen: &mut HashSet<u64>,
        leaf_depth: &mut Option<usize>,
        last: &mut Option<Vec<u8>>,
        problems: &mut Vec<String>,
    ) -> Result<()> {
        if depth > MAX_INDEX_DEPTH {
            return Err(limit(
                BLOCK,
                self.loc(),
                "index depth",
                MAX_INDEX_DEPTH as u64,
            ));
        }
        if let At::Block(v) = at {
            let block = self.block_of(v)?;
            if !seen.insert(block) {
                problems.push(format!("block {block} is reached twice"));
                return Ok(());
            }
        }
        self.load_at(at)?;
        let (n, interior, empty) = {
            let node = self.node(at);
            (
                node.entries.len(),
                node.end_sub.is_some(),
                node.entries.is_empty(),
            )
        };
        if at != At::Root && empty && !interior {
            problems.push("a block other than the root has no entries".into());
        }
        if !interior {
            match leaf_depth {
                None => *leaf_depth = Some(depth),
                Some(d) if *d != depth => problems.push("leaves are at different depths".into()),
                Some(_) => {}
            }
        }
        for i in 0..=n {
            let (sub, key) = {
                let node = self.node(at);
                match node.entries.get(i) {
                    Some(e) => (e.sub, Some(e.key.clone())),
                    None => (node.end_sub, None),
                }
            };
            if interior && sub.is_none() {
                problems.push("an interior entry has no sub-node".into());
            }
            if let Some(v) = sub {
                self.check_node(
                    At::Block(v),
                    depth.saturating_add(1),
                    seen,
                    leaf_depth,
                    last,
                    problems,
                )?;
            }
            if let Some(k) = key {
                if let Some(prev) = last.as_ref()
                    && self.cmp.order(prev, &k)? != Ordering::Less
                {
                    problems.push("entries are not in strictly increasing order".into());
                }
                *last = Some(k);
            }
        }
        Ok(())
    }

    // ---- finishing ----

    /// Encodes everything that changed since the last call and clears the
    /// changes. Frees stay withheld from reuse until now.
    pub fn finish(&mut self) -> Result<Changes> {
        self.guard(|w| w.finish_inner())
    }

    /// The loaded blocks, children before parents.
    fn cached_order(&self) -> Result<Vec<u64>> {
        let mut order = Vec::new();
        let mut stack = vec![(At::Root, 0usize, false)];
        while let Some((at, depth, visited)) = stack.pop() {
            if depth > MAX_INDEX_DEPTH {
                return Err(limit(
                    BLOCK,
                    self.loc(),
                    "index depth",
                    MAX_INDEX_DEPTH as u64,
                ));
            }
            if visited {
                if let At::Block(v) = at {
                    order.push(v);
                }
                continue;
            }
            stack.push((at, depth, true));
            let node = self.node(at);
            for sub in node
                .entries
                .iter()
                .filter_map(|e| e.sub)
                .chain(node.end_sub)
            {
                if self.cache.contains_key(&sub) {
                    stack.push((At::Block(sub), depth.saturating_add(1), false));
                }
            }
        }
        Ok(order)
    }

    /// Blocks the next `finish` would append past the allocation to write the
    /// changed tree aside (0 when the changes are not structural).
    pub fn aside_blocks(&self) -> Result<u64> {
        if !self.structural {
            return Ok(0);
        }
        let mut moving: HashSet<u64> = HashSet::new();
        for vcn in self.cached_order()? {
            let Some(n) = self.cache.get(&vcn) else {
                continue;
            };
            let children = n.entries.iter().filter_map(|e| e.sub).chain(n.end_sub);
            if !n.fresh && (n.dirty || children.into_iter().any(|c| moving.contains(&c))) {
                moving.insert(vcn);
            }
        }
        let free = (0..self.blocks_total)
            .filter(|&b| !self.bit(b) && !self.withheld.contains(&b))
            .count() as u64;
        Ok((moving.len() as u64).saturating_sub(free))
    }

    /// The byte offsets in `$INDEX_ALLOCATION` of the changed blocks.
    pub fn changed_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.cache
            .iter()
            .filter(|(_, n)| n.dirty)
            .map(|(&vcn, _)| vcn.saturating_mul(self.unit))
    }

    /// Makes the next `finish` write the changed tree aside even though no
    /// entry moved: for a block that cannot be overwritten in one write.
    pub fn write_aside(&mut self) {
        self.structural = true;
    }

    /// Makes the next `finish` overwrite blocks where they are, as a volume
    /// too full for a second copy needs. A crash in that commit can damage the
    /// index.
    pub fn keep_in_place(&mut self) {
        self.in_place = true;
    }

    /// Gives every changed block the tree on disk reaches a new VCN, and so on
    /// up to the root.
    fn move_aside(&mut self) -> Result<()> {
        let mut moved: HashMap<u64, u64> = HashMap::new();
        for vcn in self.cached_order()? {
            let Some(mut node) = self.cache.remove(&vcn) else {
                continue;
            };
            repoint(&mut node, &moved);
            if !node.dirty || node.fresh {
                self.cache.insert(vcn, node);
                continue;
            }
            // Allocated while the old block is still marked, so never itself.
            let new = self.alloc_block()?;
            self.free_block(vcn)?;
            node.fresh = true;
            self.cache.insert(new, node);
            moved.insert(vcn, new);
        }
        repoint(&mut self.root, &moved);
        Ok(())
    }

    fn finish_inner(&mut self) -> Result<Changes> {
        let aside = self.structural && !self.in_place;
        if aside {
            self.move_aside()?;
        }
        let order = self.cached_order()?;
        let mut changes = Changes {
            aside,
            ..Changes::default()
        };
        for vcn in order {
            let dirty = self.cache.get(&vcn).is_some_and(|n| n.dirty);
            if !dirty {
                continue;
            }
            let bytes = self.encode_block(vcn)?;
            if let Some(n) = self.cache.get_mut(&vcn) {
                n.usn = next_usn(n.usn);
                n.dirty = false;
            }
            changes.blocks.push(BlockWrite {
                vcn,
                offset: vcn.saturating_mul(self.unit),
                bytes,
            });
        }
        if self.root.dirty {
            changes.root = Some(self.encode_root()?);
            self.root.dirty = false;
        }
        if self.bits_dirty {
            let need = usize::try_from(self.blocks_total.div_ceil(8)).unwrap_or(0);
            let len = align8(need.max(self.bits.len())).max(8);
            self.bits.resize(len, 0);
            changes.bitmap = Some(self.bits.clone());
            self.bits_dirty = false;
        }
        changes.blocks_total = self.blocks_total;
        changes.freed = std::mem::take(&mut self.freed);
        changes.large = self.root.end_sub.is_some();
        self.withheld.clear();
        self.structural = false;
        self.in_place = false;
        for n in self.cache.values_mut() {
            n.fresh = false;
        }
        Ok(changes)
    }

    fn put_entry(&self, buf: &mut [u8], pos: usize, e: &Entry) -> Result<usize> {
        let len = e.len();
        let view = self.cmp.collation.is_view();
        let head = if view && !e.data.is_empty() {
            u64::from(u16::try_from(ENTRY_HEADER.saturating_add(e.key.len())).unwrap_or(0))
                | u64::from(u16::try_from(e.data.len()).unwrap_or(0)) << 16
        } else {
            e.head
        };
        let body_end = pos.saturating_add(len);
        let slot = buf
            .get_mut(pos..body_end)
            .ok_or_else(|| corrupt_msg("entry does not fit its node"))?;
        slot.fill(0);
        let mut put = |at: usize, bytes: &[u8]| {
            if let Some(dst) = slot.get_mut(at..at.saturating_add(bytes.len())) {
                dst.copy_from_slice(bytes);
            }
        };
        put(0, &head.to_le_bytes());
        put(8, &u16::try_from(len).unwrap_or(0).to_le_bytes());
        put(10, &u16::try_from(e.key.len()).unwrap_or(0).to_le_bytes());
        put(
            12,
            &(if e.sub.is_some() { HAS_SUB } else { 0 }).to_le_bytes(),
        );
        put(ENTRY_HEADER, &e.key);
        let data_at = ENTRY_HEADER.saturating_add(e.key.len());
        put(data_at, &e.data);
        put(data_at.saturating_add(e.data.len()), &e.tail);
        if let Some(sub) = e.sub {
            put(len.saturating_sub(8), &sub.to_le_bytes());
        }
        Ok(len)
    }

    fn put_node(&self, buf: &mut [u8], mut pos: usize, node: &Node) -> Result<usize> {
        for e in &node.entries {
            pos = pos.saturating_add(self.put_entry(buf, pos, e)?);
        }
        let end_len = if node.end_sub.is_some() {
            END_LEN_SUB
        } else {
            END_LEN
        };
        let slot = buf
            .get_mut(pos..pos.saturating_add(end_len))
            .ok_or_else(|| corrupt_msg("end entry does not fit its node"))?;
        slot.fill(0);
        let flags = LAST | if node.end_sub.is_some() { HAS_SUB } else { 0 };
        if let Some(d) = slot.get_mut(8..10) {
            d.copy_from_slice(&u16::try_from(end_len).unwrap_or(0).to_le_bytes());
        }
        if let Some(d) = slot.get_mut(12..14) {
            d.copy_from_slice(&flags.to_le_bytes());
        }
        if let (Some(sub), Some(d)) = (node.end_sub, slot.get_mut(16..24)) {
            d.copy_from_slice(&sub.to_le_bytes());
        }
        Ok(pos.saturating_add(end_len))
    }

    fn encode_root(&self) -> Result<Vec<u8>> {
        let used = self.root.bytes();
        let len = ROOT_HEADER.saturating_add(used);
        if len > self.root_limit {
            return Err(Error::NoSpace {
                needed: len as u64,
                free: self.root_limit as u64,
                what: "index root",
            });
        }
        let mut buf = vec![0u8; len];
        let mut put = |at: usize, bytes: &[u8]| {
            if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
                dst.copy_from_slice(bytes);
            }
        };
        put(0, &self.indexed_type.to_le_bytes());
        put(4, &self.cmp.collation.code().to_le_bytes());
        put(
            8,
            &u32::try_from(self.block_size).unwrap_or(0).to_le_bytes(),
        );
        put(0xC, &[self.clusters_per_block]);
        put(0x10, &0x10u32.to_le_bytes());
        let index_len = u32::try_from(used.saturating_add(0x10)).unwrap_or(0);
        put(0x14, &index_len.to_le_bytes());
        put(0x18, &index_len.to_le_bytes());
        let has_children = self.root.end_sub.is_some();
        put(0x1C, &u32::from(has_children).to_le_bytes());
        self.put_node(&mut buf, ROOT_HEADER, &self.root)?;
        Ok(buf)
    }

    fn encode_block(&self, vcn: u64) -> Result<Vec<u8>> {
        let node = self
            .cache
            .get(&vcn)
            .ok_or_else(|| corrupt_msg("a block to encode is not loaded"))?;
        let strides = self.block_size / 512;
        let first = self.entries_abs();
        let used = node.bytes();
        if first.saturating_add(used) > self.block_size {
            return Err(corrupt_msg("a node does not fit its block"));
        }
        let mut buf = vec![0u8; self.block_size];
        let usn = next_usn(node.usn);
        {
            let mut put = |at: usize, bytes: &[u8]| {
                if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
                    dst.copy_from_slice(bytes);
                }
            };
            put(0, b"INDX");
            put(4, &u16::try_from(USA_AT).unwrap_or(0).to_le_bytes());
            put(
                6,
                &u16::try_from(strides.saturating_add(1))
                    .unwrap_or(0)
                    .to_le_bytes(),
            );
            put(0x10, &vcn.to_le_bytes());
            put(
                0x18,
                &u32::try_from(first.saturating_sub(0x18))
                    .unwrap_or(0)
                    .to_le_bytes(),
            );
            put(
                0x1C,
                &u32::try_from(first.saturating_sub(0x18).saturating_add(used))
                    .unwrap_or(0)
                    .to_le_bytes(),
            );
            put(
                0x20,
                &u32::try_from(self.block_size.saturating_sub(0x18))
                    .unwrap_or(0)
                    .to_le_bytes(),
            );
            put(0x24, &u32::from(node.end_sub.is_some()).to_le_bytes());
        }
        self.put_node(&mut buf, first, node)?;
        if let Some(d) = buf.get_mut(USA_AT..USA_AT + 2) {
            d.copy_from_slice(&usn.to_le_bytes());
        }
        for i in 1..=strides {
            let at = i.saturating_mul(512).saturating_sub(2);
            let saved = [
                buf.get(at).copied().unwrap_or(0),
                buf.get(at.saturating_add(1)).copied().unwrap_or(0),
            ];
            if let Some(d) = buf.get_mut(
                USA_AT.saturating_add(i.saturating_mul(2))
                    ..USA_AT.saturating_add(i.saturating_mul(2)).saturating_add(2),
            ) {
                d.copy_from_slice(&saved);
            }
            if let Some(d) = buf.get_mut(at..at.saturating_add(2)) {
                d.copy_from_slice(&usn.to_le_bytes());
            }
        }
        Ok(buf)
    }
}
