// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mapping-pairs encoder: the exact inverse of [`RunList::extend`].
//!
//! Per run: a header byte (offset bytes in the high nibble, length bytes in
//! the low one), the length, and the **signed delta** of the first cluster
//! from the previous real run in the fewest bytes. A sparse run has no
//! offset (zero offset bytes) and does not move the running cluster. A list
//! ends with a zero byte. **Every extent's list starts from cluster 0**: the
//! reader resets its running cluster per call, so a run list that continues
//! in another record is encoded on its own.
//!
//! A real run whose delta is 0 still has one offset byte: zero offset bytes
//! means sparse.

use crate::le::{invalid, other};
use crate::runs::{Run, RunList};
use atlas_fs_core::error::{Location, Result};

const STRUCTURE: &str = "NTFS data runs";

/// Fewest bytes (1 to 8) that hold `v` as an unsigned integer.
fn unsigned_len(v: u64) -> usize {
    let bits = 64u32.saturating_sub(v.leading_zeros());
    usize::try_from(bits.div_ceil(8)).unwrap_or(8).max(1)
}

/// Bytes of a run length: the fewest that hold it, and one more when the top
/// bit of the last would be set: ntfs-3g and Windows read the length as a
/// signed number, so 240 is `F0 00`, not `F0` (found by `ntfsfix` on a grown
/// `$MFT` whose `$DATA` was 240 clusters).
fn length_len(v: u64) -> usize {
    let n = unsigned_len(v);
    let top_set = n < 8 && v >> n.saturating_mul(8).saturating_sub(1) & 1 == 1;
    if top_set { n.saturating_add(1) } else { n }
}

/// Fewest bytes (1 to 8) that hold `v` as a two's complement integer.
fn signed_len(v: i64) -> usize {
    // Bits needed: the magnitude's bits plus a sign bit.
    let magnitude_bits = if v < 0 {
        64u32.saturating_sub((!v).leading_zeros())
    } else {
        64u32.saturating_sub(v.leading_zeros())
    };
    usize::try_from(magnitude_bits.saturating_add(1).div_ceil(8))
        .unwrap_or(8)
        .clamp(1, 8)
}

/// Bytes of one encoded run given the running cluster `prev`; also returns
/// the new running cluster.
fn run_len(run: &Run, prev: u64) -> Result<(usize, u64)> {
    let len_bytes = length_len(run.len);
    match run.lcn {
        None => Ok((1usize.saturating_add(len_bytes), prev)),
        Some(lcn) => {
            let delta = delta(lcn, prev)?;
            Ok((
                1usize
                    .saturating_add(len_bytes)
                    .saturating_add(signed_len(delta)),
                lcn,
            ))
        }
    }
}

/// `lcn - prev` as a signed number, or an error when it does not fit.
fn delta(lcn: u64, prev: u64) -> Result<i64> {
    let d = i128::from(lcn).saturating_sub(i128::from(prev));
    i64::try_from(d).map_err(|_| other(STRUCTURE, Location::Unspecified, "run offset is too far"))
}

/// Bytes the encoding of `runs` takes, the terminating zero included.
pub fn encoded_len(runs: &[Run]) -> Result<usize> {
    let mut prev = 0u64;
    let mut total = 1usize;
    for run in runs {
        let (n, next) = run_len(run, prev)?;
        total = total.saturating_add(n);
        prev = next;
    }
    Ok(total)
}

/// How many of the leading runs of `runs` fit in `max_bytes` once encoded
/// with the terminating zero. Used to split a run list across extents.
pub fn fit(runs: &[Run], max_bytes: usize) -> Result<usize> {
    let mut prev = 0u64;
    let mut total = 1usize;
    let mut count = 0usize;
    for run in runs {
        let (n, next) = run_len(run, prev)?;
        total = total.saturating_add(n);
        if total > max_bytes {
            break;
        }
        prev = next;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Encodes `runs` (contiguous in VCN order, each at least one cluster) as
/// mapping pairs with the terminating zero. The list starts from cluster 0.
pub fn encode(runs: &[Run]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded_len(runs)?);
    let mut prev = 0u64;
    let mut next_vcn = runs.first().map_or(0, |r| r.vcn);
    for run in runs {
        if run.len == 0 {
            return Err(invalid(STRUCTURE, Location::Unspecified, "run length", 0));
        }
        if run.vcn != next_vcn {
            return Err(invalid(
                STRUCTURE,
                Location::Unspecified,
                "runs are not contiguous at VCN",
                run.vcn,
            ));
        }
        next_vcn = run.vcn.checked_add(run.len).ok_or_else(|| {
            invalid(
                STRUCTURE,
                Location::Unspecified,
                "run end VCN overflows",
                run.vcn,
            )
        })?;
        let len_bytes = length_len(run.len);
        let off_bytes = match run.lcn {
            None => 0,
            Some(lcn) => signed_len(delta(lcn, prev)?),
        };
        let header = u8::try_from(off_bytes << 4 | len_bytes).unwrap_or(0);
        out.push(header);
        out.extend_from_slice(run.len.to_le_bytes().get(..len_bytes).unwrap_or(&[]));
        if let Some(lcn) = run.lcn {
            let d = delta(lcn, prev)?;
            out.extend_from_slice(d.to_le_bytes().get(..off_bytes).unwrap_or(&[]));
            prev = lcn;
        }
    }
    out.push(0);
    Ok(out)
}

/// The runs of `list` from the one holding `vcn` on, cut so that the first
/// begins exactly at `vcn` (used to continue a list in an extension record).
pub fn from_vcn(list: &RunList, vcn: u64) -> Vec<Run> {
    let mut out = Vec::new();
    for run in list.runs() {
        let end = run.vcn.saturating_add(run.len);
        if end <= vcn {
            continue;
        }
        let skip = vcn.saturating_sub(run.vcn);
        out.push(Run {
            vcn: run.vcn.saturating_add(skip),
            len: run.len.saturating_sub(skip),
            lcn: run.lcn.map(|l| l.saturating_add(skip)),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(pairs: &[u8], clusters: u64) -> Vec<Run> {
        let mut list = RunList::new();
        list.extend(0, pairs, clusters, 512, 1).unwrap();
        list.runs().to_vec()
    }

    fn real(vcn: u64, len: u64, lcn: u64) -> Run {
        Run {
            vcn,
            len,
            lcn: Some(lcn),
        }
    }

    fn hole(vcn: u64, len: u64) -> Run {
        Run {
            vcn,
            len,
            lcn: None,
        }
    }

    #[test]
    fn the_reader_example_encodes_to_its_bytes() {
        let runs = [real(0, 3, 0x10), hole(3, 2), real(5, 1, 0x0E)];
        assert_eq!(
            encode(&runs).unwrap(),
            [0x11, 3, 0x10, 0x01, 2, 0x11, 1, 0xFE, 0]
        );
        assert_eq!(encoded_len(&runs).unwrap(), 9);
    }

    #[test]
    fn a_zero_delta_still_has_an_offset_byte() {
        // A real run at cluster 0 (the first run), and two runs that follow each other.
        let runs = [real(0, 4, 0), real(4, 4, 4)];
        let bytes = encode(&runs).unwrap();
        assert_eq!(bytes, [0x11, 4, 0, 0x11, 4, 4, 0]);
        assert_eq!(decode(&bytes, 100), runs);
        // The same lcn twice (delta 0 after the first run).
        let runs = [real(0, 1, 7), real(1, 1, 7)];
        let bytes = encode(&runs).unwrap();
        assert_eq!(bytes, [0x11, 1, 7, 0x11, 1, 0, 0]);
        assert_eq!(decode(&bytes, 100), runs);
    }

    #[test]
    fn signed_offsets_take_the_fewest_bytes() {
        assert_eq!(signed_len(0), 1);
        assert_eq!(signed_len(127), 1);
        assert_eq!(signed_len(128), 2);
        assert_eq!(signed_len(-1), 1);
        assert_eq!(signed_len(-128), 1);
        assert_eq!(signed_len(-129), 2);
        assert_eq!(signed_len(32767), 2);
        assert_eq!(signed_len(32768), 3);
        assert_eq!(signed_len(i64::MAX), 8);
        assert_eq!(signed_len(i64::MIN), 8);
        assert_eq!(unsigned_len(0), 1);
        assert_eq!(unsigned_len(255), 1);
        assert_eq!(unsigned_len(256), 2);
        assert_eq!(unsigned_len(u64::MAX), 8);
        // +0x80 and -129 round trip through the reader.
        let runs = [real(0, 1, 0x80)];
        assert_eq!(encode(&runs).unwrap(), [0x21, 1, 0x80, 0x00, 0]);
        assert_eq!(decode(&encode(&runs).unwrap(), 1000), runs);
        let runs = [real(0, 1, 500), real(1, 1, 500 - 129)];
        let bytes = encode(&runs).unwrap();
        assert_eq!(decode(&bytes, 1000), runs);
    }

    #[test]
    fn lengths_with_the_top_bit_set_round_trip() {
        for len in [127u64, 128, 255, 256, 32768, 65535, 65536, 1 << 31, 1 << 40] {
            let runs = [real(0, len, 1)];
            let bytes = encode(&runs).unwrap();
            let mut list = RunList::new();
            list.extend(0, &bytes, 1 << 41, 1, 1).unwrap();
            assert_eq!(list.runs(), &runs, "length {len}");
        }
    }

    #[test]
    fn sparse_runs_do_not_move_the_running_cluster() {
        let runs = [real(0, 2, 100), hole(2, 50), real(52, 2, 104)];
        let bytes = encode(&runs).unwrap();
        // The third run's delta is +4 from 100, not from anything the hole did.
        assert_eq!(bytes, [0x11, 2, 100, 0x01, 50, 0x11, 2, 4, 0]);
        assert_eq!(decode(&bytes, 1000), runs);
    }

    #[test]
    fn every_extent_starts_from_cluster_zero() {
        let runs = [real(0, 2, 100), real(2, 2, 300), real(4, 2, 50)];
        let first = encode(&runs[..1]).unwrap();
        let rest = encode(&runs[1..]).unwrap();
        // The continuation does not use 100 as its base.
        assert_eq!(rest[..3], [0x21, 2, 0x2C]);
        assert_eq!(rest[3], 0x01);
        let mut list = RunList::new();
        list.extend(0, &first, 1000, 512, 1).unwrap();
        list.extend(2, &rest, 1000, 512, 1).unwrap();
        assert_eq!(list.runs(), &runs);
    }

    #[test]
    fn fit_counts_the_runs_that_leave_room_for_the_terminator() {
        let runs = [real(0, 3, 0x10), hole(3, 2), real(5, 1, 0x0E)];
        assert_eq!(fit(&runs, 9).unwrap(), 3);
        assert_eq!(fit(&runs, 8).unwrap(), 2);
        assert_eq!(fit(&runs, 4).unwrap(), 1);
        assert_eq!(fit(&runs, 3).unwrap(), 0);
        assert_eq!(fit(&runs, 0).unwrap(), 0);
    }

    #[test]
    fn from_vcn_cuts_a_run_in_the_middle() {
        let mut list = RunList::new();
        list.extend(0, &[0x11, 4, 10, 0x01, 2, 0x11, 3, 4, 0], 100, 512, 1)
            .unwrap();
        let tail = from_vcn(&list, 2);
        assert_eq!(tail, [real(2, 2, 12), hole(4, 2), real(6, 3, 14)]);
        assert_eq!(from_vcn(&list, 9), []);
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert!(encode(&[real(0, 0, 5)]).is_err());
        assert!(encode(&[real(0, 2, 5), real(3, 1, 9)]).is_err());
        assert!(encode(&[real(u64::MAX, 2, 5)]).is_err());
        assert!(encode(&[]).unwrap() == [0]);
    }

    #[test]
    fn random_lists_round_trip() {
        // A small xorshift: no dependency, a fixed seed.
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..300 {
            let n = 1 + (next() % 40) as usize;
            let mut runs = Vec::new();
            let mut vcn = 0u64;
            for _ in 0..n {
                let len = 1 + next() % (1 << (next() % 20));
                let lcn = if next() % 5 == 0 {
                    None
                } else {
                    Some(next() % (1 << 30))
                };
                runs.push(Run { vcn, len, lcn });
                vcn += len;
            }
            let bytes = encode(&runs).unwrap();
            assert_eq!(bytes.len(), encoded_len(&runs).unwrap());
            assert_eq!(decode(&bytes, 1 << 31), runs);
            // Splitting at every cut keeps both halves valid.
            let cut = fit(&runs, bytes.len() / 2 + 1).unwrap();
            if cut > 0 && cut < runs.len() {
                let a = encode(&runs[..cut]).unwrap();
                let b = encode(&runs[cut..]).unwrap();
                let mut list = RunList::new();
                list.extend(0, &a, 1 << 31, 1, 1).unwrap();
                list.extend(runs[cut].vcn, &b, 1 << 31, 1, 1).unwrap();
                assert_eq!(list.runs(), &runs);
            }
        }
    }
}

#[cfg(test)]
mod length_tests {
    use super::*;

    #[test]
    fn a_length_with_its_top_bit_set_gets_a_padding_byte() {
        for (len, bytes) in [
            (127u64, 1usize),
            (128, 2),
            (240, 2),
            (255, 2),
            (256, 2),
            (32768, 3),
            (65535, 3),
            (0x7FFF, 2),
        ] {
            assert_eq!(length_len(len), bytes, "{len}");
        }
        let runs = [Run {
            vcn: 0,
            len: 240,
            lcn: Some(10912),
        }];
        let enc = encode(&runs).unwrap();
        assert_eq!(&enc[..4], &[0x22, 0xF0, 0x00, 0xA0], "{enc:02x?}");
        let mut list = RunList::new();
        list.extend(0, &enc, 1 << 20, 4096, 0).unwrap();
        assert_eq!(list.runs().first().map(|r| r.len), Some(240));
    }
}
