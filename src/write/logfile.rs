// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `$LogFile`: is the log clean?
//!
//! The writer only reads it. It adds no log records, so a clean log stays
//! exactly as Windows left it. Windows rejects the other forms of an emptied
//! log (measured, Disk Atlas unit N7): filled with `0xFF` it hides every file
//! on a read-only mount, and with the restart pages kept and the rest `0xFF`
//! it reports a corruption on the next read-write mount.
//!
//! The log starts with two restart pages (`RSTR`, or `CHKD` after a
//! `chkdsk`), the first at offset 0 and the second one system page later.
//! Each holds a restart area with the log's current LSN, the list of clients
//! that have the log open and some flags. The log is **clean** when the
//! newer valid restart area says "volume is clean" or names no client in
//! use, or when the whole log is the reset form (every byte `0xFF`, which is
//! what `mkntfs` and `ntfsfix -l` write). Anything else, and any damage, is
//! not clean: Windows did not shut the volume down and its log still holds
//! work that only Windows may replay.
//!
//! Every field is checked before use; a damaged page is a "not clean"
//! answer, never a panic. Only a failed read is an error.

use super::super::le::{u16_at, u32_at, u64_at};
use super::super::record::apply_fixups;
use atlas_fs_core::error::{Location, Result};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "NTFS $LogFile";

/// The restart area flag "the volume is clean".
pub const RESTART_VOLUME_IS_CLEAN: u16 = 0x0002;
/// `client_in_use_list` value for "no client in use".
pub const NO_CLIENT: u16 = 0xFFFF;
/// Smallest and largest system page size a restart page may declare.
const MIN_PAGE: u32 = 4096;
const MAX_PAGE: u32 = 65536;
/// Bytes of the log read at once while looking for the reset form.
const PIECE: usize = 1 << 20;

/// What the log says about the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogState {
    /// Every byte is `0xFF`: the reset form, which Windows initialises on
    /// the next mount.
    Reset,
    /// The newer valid restart area says the volume is clean.
    Clean,
    /// Not clean, and why.
    NotClean(&'static str),
}

impl LogState {
    /// True for [`Self::Reset`] and [`Self::Clean`].
    pub fn is_clean(&self) -> bool {
        !matches!(self, Self::NotClean(_))
    }
}

/// The part of one restart area the check uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Restart {
    current_lsn: u64,
    in_use: u16,
    flags: u16,
}

impl Restart {
    fn clean(&self) -> bool {
        self.flags & RESTART_VOLUME_IS_CLEAN != 0 || self.in_use == NO_CLIENT
    }
}

/// Why a restart page was refused.
type Refusal = &'static str;

/// Reads the system page size the first page declares.
fn page_size(first: &[u8]) -> Option<u32> {
    let sps = u32_at(first, 0x10).ok()?;
    (sps.is_power_of_two() && (MIN_PAGE..=MAX_PAGE).contains(&sps)).then_some(sps)
}

/// Parses one restart page (`page` is the whole page, fixups not yet
/// applied).
fn parse_page(page: &mut [u8], sps: u32) -> std::result::Result<Restart, Refusal> {
    let magic = page.get(..4).ok_or("restart page is truncated")?;
    if magic != b"RSTR" && magic != b"CHKD" {
        return Err("restart page has no RSTR or CHKD signature");
    }
    apply_fixups(page, 0x1E, STRUCTURE, Location::Byte(0))
        .map_err(|_| "restart page fails its update sequence check")?;
    if u32_at(page, 0x10).ok() != Some(sps) {
        return Err("restart pages disagree on the system page size");
    }
    let minor = u16_at(page, 0x1A).map_err(|_| "restart page is truncated")?;
    let major = u16_at(page, 0x1C).map_err(|_| "restart page is truncated")?;
    if !matches!((major, minor), (1, 1) | (2, 0)) {
        return Err("log file version is not 1.1 or 2.0");
    }
    let at = usize::from(u16_at(page, 0x18).map_err(|_| "restart page is truncated")?);
    // The restart area header is 0x18 bytes and lies inside the page.
    if at < 0x1E || at.checked_add(0x18).is_none_or(|end| end > page.len()) {
        return Err("restart area is outside the page");
    }
    let field = |off: usize| at.saturating_add(off);
    let truncated = |_| "restart area is truncated";
    Ok(Restart {
        current_lsn: u64_at(page, field(0)).map_err(truncated)?,
        in_use: u16_at(page, field(0x0C)).map_err(truncated)?,
        flags: u16_at(page, field(0x0E)).map_err(truncated)?,
    })
}

/// True when every byte of the log is `0xFF`.
fn all_ff(log: &dyn BlockSource) -> Result<bool> {
    let len = log.len();
    let mut buf = vec![0u8; PIECE];
    let mut at = 0u64;
    while at < len {
        let left = len.saturating_sub(at);
        let take = usize::try_from(left).map_or(PIECE, |n| n.min(PIECE));
        let Some(dst) = buf.get_mut(..take) else {
            break;
        };
        log.read_at(at, dst)?;
        if dst.iter().any(|&b| b != 0xFF) {
            return Ok(false);
        }
        at = at.saturating_add(u64::try_from(take).unwrap_or(1));
    }
    Ok(len > 0)
}

/// Checks the log in `log` (the unnamed `$DATA` of `$LogFile`).
pub fn check(log: &dyn BlockSource) -> Result<LogState> {
    let len = log.len();
    let mut head = [0u8; MIN_PAGE as usize];
    if len < u64::from(MIN_PAGE) {
        return Ok(LogState::NotClean("log file is too small"));
    }
    log.read_at(0, &mut head)?;
    if head.starts_with(&[0xFF; 4]) {
        return Ok(if all_ff(log)? {
            LogState::Reset
        } else {
            LogState::NotClean("log file is partly reset")
        });
    }
    let Some(sps) = page_size(&head) else {
        return Ok(LogState::NotClean("restart page has no valid page size"));
    };
    let page_len = usize::try_from(sps).unwrap_or(usize::MAX);
    if len < u64::from(sps).saturating_mul(2) {
        return Ok(LogState::NotClean("log file is too small"));
    }
    let mut pages = Vec::with_capacity(2);
    let mut why = "both restart pages are damaged";
    for i in 0..2u64 {
        let mut page = vec![0u8; page_len];
        log.read_at(u64::from(sps).saturating_mul(i), &mut page)?;
        match parse_page(&mut page, sps) {
            Ok(r) => pages.push(r),
            Err(reason) => why = reason,
        }
    }
    // The newer restart area (highest LSN; the first page on a tie) decides.
    let newest = pages
        .iter()
        .copied()
        .reduce(|a, b| if b.current_lsn > a.current_lsn { b } else { a });
    Ok(match newest {
        Some(r) if r.clean() => LogState::Clean,
        Some(_) => LogState::NotClean("a client still has the log open"),
        None => LogState::NotClean(why),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::runs::Resident;

    /// A restart page with the fields the check reads, fixups applied.
    pub(crate) fn page(magic: &[u8; 4], lsn: u64, in_use: u16, flags: u16) -> Vec<u8> {
        page_with(magic, lsn, in_use, flags, (1, 1))
    }

    pub(crate) fn page_with(
        magic: &[u8; 4],
        lsn: u64,
        in_use: u16,
        flags: u16,
        version: (u16, u16),
    ) -> Vec<u8> {
        let mut p = vec![0u8; 4096];
        p[..4].copy_from_slice(magic);
        p[4..6].copy_from_slice(&0x1Eu16.to_le_bytes()); // update sequence array offset
        p[6..8].copy_from_slice(&9u16.to_le_bytes()); // 1 + 4096 / 512
        p[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
        p[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
        p[0x18..0x1A].copy_from_slice(&0x30u16.to_le_bytes());
        p[0x1A..0x1C].copy_from_slice(&version.1.to_le_bytes());
        p[0x1C..0x1E].copy_from_slice(&version.0.to_le_bytes());
        p[0x30..0x38].copy_from_slice(&lsn.to_le_bytes());
        p[0x3C..0x3E].copy_from_slice(&in_use.to_le_bytes());
        p[0x3E..0x40].copy_from_slice(&flags.to_le_bytes());
        // Fixups: array at 0x1E, number 0x0005.
        let usn = 5u16.to_le_bytes();
        p[0x1E..0x20].copy_from_slice(&usn);
        for i in 1..9usize {
            let at = i * 512 - 2;
            let saved = [p[at], p[at + 1]];
            p[0x1E + 2 * i..0x20 + 2 * i].copy_from_slice(&saved);
            p[at..at + 2].copy_from_slice(&usn);
        }
        p
    }

    /// A log of `pages` restart pages followed by `0xFF`-filled space.
    pub(crate) fn log(first: Vec<u8>, second: Vec<u8>) -> Resident {
        let mut v = first;
        v.extend_from_slice(&second);
        v.resize(4096 * 6, 0xFF);
        Resident(v)
    }

    fn run(r: &Resident) -> LogState {
        check(r).unwrap()
    }

    #[test]
    fn clean_flag_clean() {
        let l = log(page(b"RSTR", 10, 0, 2), page(b"RSTR", 9, 0, 2));
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn no_client_in_use_is_clean() {
        let l = log(page(b"RSTR", 10, 0xFFFF, 0), page(b"RSTR", 9, 0xFFFF, 0));
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn chkdsk_pages_are_read_like_restart_pages() {
        let l = log(page(b"CHKD", 10, 0xFFFF, 0), page(b"CHKD", 10, 0xFFFF, 0));
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn version_two_is_accepted() {
        let l = log(
            page_with(b"RSTR", 3, 0, 2, (2, 0)),
            page_with(b"RSTR", 2, 0, 2, (2, 0)),
        );
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn a_client_in_use_is_not_clean() {
        let l = log(page(b"RSTR", 10, 0, 0), page(b"RSTR", 9, 0, 0));
        assert!(matches!(run(&l), LogState::NotClean(_)));
    }

    #[test]
    fn the_newer_page_decides() {
        // The older page is clean, the newer is not: not clean. And back.
        let l = log(page(b"RSTR", 5, 0, 2), page(b"RSTR", 9, 0, 0));
        assert!(matches!(run(&l), LogState::NotClean(_)));
        let l = log(page(b"RSTR", 9, 0, 0), page(b"RSTR", 5, 0, 2));
        assert!(matches!(run(&l), LogState::NotClean(_)));
        let l = log(page(b"RSTR", 9, 0, 2), page(b"RSTR", 5, 0, 0));
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn one_damaged_page_leaves_the_other_to_decide() {
        let mut bad = page(b"RSTR", 10, 0, 2);
        bad[510] ^= 0xFF; // breaks the update sequence check
        let l = log(bad, page(b"RSTR", 9, 0, 2));
        assert_eq!(run(&l), LogState::Clean);
    }

    #[test]
    fn two_damaged_pages_are_not_clean() {
        let l = log(vec![0u8; 4096], vec![0u8; 4096]);
        assert!(matches!(run(&l), LogState::NotClean(_)));
        let mut bad = page(b"RSTR", 10, 0, 2);
        bad[0] = b'X';
        let l = log(bad.clone(), bad);
        assert!(matches!(run(&l), LogState::NotClean(_)));
    }

    #[test]
    fn unknown_versions_are_not_clean() {
        let l = log(
            page_with(b"RSTR", 3, 0, 2, (3, 7)),
            page_with(b"RSTR", 2, 0, 2, (3, 7)),
        );
        assert!(matches!(run(&l), LogState::NotClean(_)));
    }

    #[test]
    fn the_reset_form_is_clean() {
        assert_eq!(run(&Resident(vec![0xFF; 4096 * 8])), LogState::Reset);
        assert!(LogState::Reset.is_clean());
    }

    #[test]
    fn a_log_that_is_almost_reset_is_not() {
        let mut v = vec![0xFF; 4096 * 8];
        v[4096 * 8 - 1] = 0;
        assert!(matches!(run(&Resident(v)), LogState::NotClean(_)));
    }

    #[test]
    fn hostile_logs_never_panic() {
        // Tiny, empty, all zero, a hostile page size and a restart area
        // offset that points outside the page.
        for len in [0usize, 1, 100, 4095, 4096, 8191, 8192] {
            let _ = check(&Resident(vec![0u8; len]));
            let _ = check(&Resident(vec![0xFF; len]));
        }
        let mut p = page(b"RSTR", 1, 0, 2);
        p[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(run(&log(p.clone(), p)), LogState::NotClean(_)));
        for off in [0u16, 0x1D, 0xFFE, 0xFFFF] {
            let mut p = page(b"RSTR", 1, 0, 2);
            p[0x18..0x1A].copy_from_slice(&off.to_le_bytes());
            assert!(matches!(run(&log(p.clone(), p)), LogState::NotClean(_)));
        }
        // Every single-byte flip of a good header decides without panicking.
        let good = log(page(b"RSTR", 10, 0, 2), page(b"RSTR", 9, 0, 2));
        for i in 0..0x80 {
            let mut v = good.0.clone();
            v[i] ^= 0xFF;
            let _ = check(&Resident(v));
        }
    }
}
