// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The LZNT1 compressor (design §6.4): the inverse of
//! [`crate::lznt1::decompress_chunks`], built from the format description
//! there (and Microsoft's public MS-XCA description of LZNT1).
//!
//! A unit is cut into chunks of at most 4,096 bytes. Each chunk becomes either
//! a compressed chunk (flag-byte groups of literals and back-references) or,
//! when that is not smaller, a stored chunk. A back-reference is 16 bits split
//! into a displacement and a length: the displacement gets as many bits as
//! the position inside the chunk needs (at least 4, at most 12), the length
//! the rest.
//!
//! The match finder is a hash of three bytes with a chain bounded per
//! position (`MAX_CHAIN`), all of it inside the chunk, so a [`Compressor`] is
//! two 8 KiB tables that one thread reuses for every chunk.

/// Largest chunk of decompressed bytes.
pub const CHUNK: usize = 4096;
/// The stored form of a chunk header: signature 3, not compressed, size 4096.
const STORED: u16 = 0x3FFF;
/// The compressed form's header bits: signature 3 and the compressed flag.
const COMPRESSED: u16 = 0xB000;
/// Hash table size (a power of two).
const HASH: usize = 4096;
/// Positions tried per search.
const MAX_CHAIN: u32 = 12;
/// A match this long is taken without looking further.
const GOOD: usize = 64;

/// Reusable match-finder tables.
pub struct Compressor {
    head: Box<[u16; HASH]>,
    prev: Box<[u16; CHUNK]>,
}

impl Default for Compressor {
    fn default() -> Self {
        Self::new()
    }
}

fn hash3(a: u8, b: u8, c: u8) -> usize {
    let v = u32::from(a) | u32::from(b) << 8 | u32::from(c) << 16;
    // The top 12 bits of a multiplicative hash.
    usize::try_from(v.wrapping_mul(0x9E37_79B1) >> 20).unwrap_or(0) & (HASH - 1)
}

/// Bits of displacement a back-reference may use at output position `o`.
fn disp_bits(o: usize) -> u32 {
    let need = usize::BITS.saturating_sub(o.saturating_sub(1).leading_zeros());
    need.clamp(4, 12)
}

/// The length of the common run of `data[a..]` and `data[b..]`, at most `max`
/// (`a < b`).
fn common(data: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut n = 0usize;
    // Eight bytes at a time while they are equal.
    while n.saturating_add(8) <= max {
        let (Some(x), Some(y)) = (
            data.get(a.saturating_add(n)..a.saturating_add(n).saturating_add(8)),
            data.get(b.saturating_add(n)..b.saturating_add(n).saturating_add(8)),
        ) else {
            break;
        };
        let (x, y) = (
            u64::from_le_bytes(<[u8; 8]>::try_from(x).unwrap_or([0; 8])),
            u64::from_le_bytes(<[u8; 8]>::try_from(y).unwrap_or([0; 8])),
        );
        let d = x ^ y;
        if d != 0 {
            return n.saturating_add((d.trailing_zeros() / 8) as usize);
        }
        n = n.saturating_add(8);
    }
    while n < max && data.get(a.saturating_add(n)) == data.get(b.saturating_add(n)) {
        n = n.saturating_add(1);
    }
    n.min(max)
}

impl Compressor {
    /// New tables.
    pub fn new() -> Self {
        Self {
            head: Box::new([0; HASH]),
            prev: Box::new([0; CHUNK]),
        }
    }

    /// Appends the chunks of `input` (any length) to `out`.
    pub fn compress(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for chunk in input.chunks(CHUNK) {
            self.compress_chunk(chunk, out);
        }
    }

    /// Appends one chunk (header included) for `input`, which is at most 4,096
    /// bytes. A chunk that does not compress is stored, zero-padded to 4,096
    /// bytes (every decoder reads a stored chunk as 4,096 bytes).
    pub fn compress_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let input = input.get(..CHUNK).unwrap_or(input);
        if input.is_empty() {
            return;
        }
        let header_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        if self.tokens(input, out, start) {
            let size = out.len().saturating_sub(start);
            // 1 to 4,095 bytes of data (a header holds the size minus one).
            let h = COMPRESSED | u16::try_from(size.saturating_sub(1)).unwrap_or(0x0FFF);
            if let Some(slot) = out.get_mut(header_at..header_at.saturating_add(2)) {
                slot.copy_from_slice(&h.to_le_bytes());
            }
            return;
        }
        out.truncate(start);
        if let Some(slot) = out.get_mut(header_at..header_at.saturating_add(2)) {
            slot.copy_from_slice(&STORED.to_le_bytes());
        }
        out.extend_from_slice(input);
        out.resize(start.saturating_add(CHUNK), 0);
    }

    /// Writes the tokens of `input` after `start` in `out`. False when the
    /// result would take 4,096 bytes or more (the caller stores the chunk).
    fn tokens(&mut self, input: &[u8], out: &mut Vec<u8>, start: usize) -> bool {
        self.head.fill(0);
        let n = input.len();
        let limit = start.saturating_add(CHUNK - 1);
        let mut flag_at = usize::MAX;
        let mut bit = 8u32;
        let mut i = 0usize;
        while i < n {
            let mut best = 0usize;
            let mut best_disp = 0usize;
            let can_hash = i.saturating_add(3) <= n;
            let mut h = 0usize;
            if can_hash {
                let (Some(&a), Some(&b), Some(&c)) = (
                    input.get(i),
                    input.get(i.saturating_add(1)),
                    input.get(i.saturating_add(2)),
                ) else {
                    return false;
                };
                h = hash3(a, b, c);
                let bits = disp_bits(i);
                let max = n
                    .saturating_sub(i)
                    .min((1usize << 16u32.saturating_sub(bits)).saturating_add(2));
                let mut cand = usize::from(self.head.get(h).copied().unwrap_or(0));
                let mut chain = MAX_CHAIN;
                while cand != 0 && chain > 0 && max >= 3 {
                    let p = cand.saturating_sub(1);
                    let l = common(input, p, i, max);
                    if l > best {
                        best = l;
                        best_disp = i.saturating_sub(p);
                        if l >= GOOD || l == max {
                            break;
                        }
                    }
                    cand = usize::from(self.prev.get(p).copied().unwrap_or(0));
                    chain = chain.saturating_sub(1);
                }
            }
            if bit == 8 {
                flag_at = out.len();
                out.push(0);
                bit = 0;
            }
            if best >= 3 {
                let bits = disp_bits(i);
                let len_bits = 16u32.saturating_sub(bits);
                let token = u16::try_from(
                    (best_disp.saturating_sub(1) << len_bits) | (best.saturating_sub(3)),
                )
                .unwrap_or(0);
                out.extend_from_slice(&token.to_le_bytes());
                if let Some(f) = out.get_mut(flag_at) {
                    *f |= 1u8.checked_shl(bit).unwrap_or(0);
                }
            } else {
                out.push(input.get(i).copied().unwrap_or(0));
            }
            bit = bit.saturating_add(1);
            if out.len() > limit {
                return false;
            }
            let step = best.max(1);
            // Every position of the step goes into the chains.
            for k in 0..step {
                let at = i.saturating_add(k);
                if at.saturating_add(3) > n {
                    break;
                }
                if let (Some(&a), Some(&b), Some(&c)) = (
                    input.get(at),
                    input.get(at.saturating_add(1)),
                    input.get(at.saturating_add(2)),
                ) {
                    let hk = if k == 0 && can_hash {
                        h
                    } else {
                        hash3(a, b, c)
                    };
                    if let (Some(hd), Some(pv)) = (self.head.get_mut(hk), self.prev.get_mut(at)) {
                        *pv = *hd;
                        *hd = u16::try_from(at.saturating_add(1)).unwrap_or(0);
                    }
                }
            }
            i = i.saturating_add(step);
        }
        out.len() <= limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lznt1::decompress_chunks;

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut s = seed | 1;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    fn round(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Compressor::new().compress(data, &mut out);
        let mut back = vec![0u8; data.len().div_ceil(CHUNK) * CHUNK];
        let n = decompress_chunks(&out, &mut back).expect("decompresses");
        back.truncate(n);
        assert!(back.len() >= data.len(), "{} < {}", back.len(), data.len());
        assert!(&back[..data.len()] == data, "round trip differs");
        // Only a stored last chunk may come back longer (zero padding).
        assert!(back[data.len()..].iter().all(|&b| b == 0));
        out
    }

    #[test]
    fn zeros_shrink_to_almost_nothing() {
        let out = round(&vec![0u8; 65536]);
        assert!(out.len() < 16 * 8, "{}", out.len());
    }

    #[test]
    fn text_shrinks_and_random_is_stored() {
        let text: Vec<u8> = b"The quick brown fox jumps over the lazy dog. "
            .iter()
            .cycle()
            .take(20_000)
            .copied()
            .collect();
        assert!(round(&text).len() < 2_000);
        let mut r = rng(7);
        let noise: Vec<u8> = (0..10_000).map(|_| r() as u8).collect();
        let out = round(&noise);
        // Two stored chunks and a partial one, each with its 2-byte header.
        assert!(out.len() <= 3 * (CHUNK + 2), "{}", out.len());
        // A stored chunk's header is 0x3fff.
        assert_eq!(&out[..2], &STORED.to_le_bytes());
    }

    #[test]
    fn every_length_around_the_chunk_edges_round_trips() {
        let mut r = rng(11);
        let base: Vec<u8> = (0..9000)
            .map(|i| ((i / 7) as u8) ^ (r() as u8 & 3))
            .collect();
        for len in (0..80).chain(4090..4100).chain(8186..8200) {
            round(&base[..len]);
        }
    }

    #[test]
    fn matches_at_every_displacement_width_round_trip() {
        // A random block of `l` bytes followed by itself: the second copy is
        // a reference of displacement `l` made at position `l` (the widest
        // allowed there).
        let mut r = rng(3);
        for l in [
            1usize,
            2,
            3,
            4,
            15,
            16,
            17,
            31,
            32,
            33,
            63,
            64,
            65,
            127,
            128,
            129,
            255,
            256,
            257,
            511,
            512,
            513,
            1023,
            1024,
            1025,
            2047,
            2048,
            2049,
            2050,
            2047 + 64,
        ] {
            let block: Vec<u8> = (0..l).map(|_| (r() % 251) as u8).collect();
            let mut data = block.clone();
            data.extend_from_slice(&block);
            data.truncate(CHUNK);
            round(&data);
        }
    }

    #[test]
    fn random_structured_data_round_trips() {
        let mut r = rng(99);
        for round_no in 0..300u64 {
            let len = (r() % 20_000) as usize;
            let mut data = Vec::with_capacity(len);
            while data.len() < len {
                match r() % 4 {
                    0 => data.extend((0..(r() % 300)).map(|_| (r() % 5) as u8)),
                    1 => data.extend((0..(r() % 40)).map(|_| r() as u8)),
                    2 if !data.is_empty() => {
                        let from = (r() as usize) % data.len();
                        let n = (r() % 500) as usize;
                        for k in 0..n {
                            let b = data[from + k % (data.len() - from)];
                            data.push(b);
                        }
                    }
                    _ => data.extend(std::iter::repeat_n((r() % 256) as u8, (r() % 100) as usize)),
                }
            }
            data.truncate(len);
            round(&data);
            let _ = round_no;
        }
    }

    #[test]
    fn a_chunk_is_never_larger_than_its_stored_form() {
        let mut r = rng(5);
        for _ in 0..200 {
            let n = 1 + (r() % 4096) as usize;
            let d: Vec<u8> = (0..n).map(|_| (r() % 3) as u8 * 80).collect();
            let mut out = Vec::new();
            Compressor::new().compress_chunk(&d, &mut out);
            assert!(out.len() <= CHUNK + 2);
            let head = u16::from_le_bytes([out[0], out[1]]);
            assert_eq!((head >> 12) & 7, 3);
            assert_eq!(usize::from(head & 0x0FFF) + 3, out.len());
        }
    }

    #[test]
    fn empty_input_writes_nothing() {
        let mut out = Vec::new();
        Compressor::new().compress(&[], &mut out);
        assert!(out.is_empty());
    }

    /// Release-mode throughput; run with
    /// `cargo test --release --lib lznt1_speed -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement"]
    #[allow(clippy::print_stdout)]
    fn lznt1_speed() {
        let mut r = rng(1);
        // Text-like data: words from a small vocabulary.
        let words: Vec<Vec<u8>> = (0..400)
            .map(|_| {
                (0..(2 + r() % 9))
                    .map(|_| b'a' + (r() % 26) as u8)
                    .collect()
            })
            .collect();
        let mut text = Vec::new();
        while text.len() < 64 << 20 {
            text.extend_from_slice(&words[(r() % 400) as usize]);
            text.push(b' ');
        }
        let noise: Vec<u8> = (0..(64 << 20)).map(|_| r() as u8).collect();
        let zeros = vec![0u8; 64 << 20];
        for (name, data) in [("text", &text), ("random", &noise), ("zeros", &zeros)] {
            let mut c = Compressor::new();
            let mut out = Vec::with_capacity(data.len());
            let t = std::time::Instant::now();
            for unit in data.chunks(65536) {
                out.clear();
                c.compress(unit, &mut out);
            }
            let s = t.elapsed().as_secs_f64();
            println!(
                "{name}: {:.0} MB/s (last unit {} -> {} bytes)",
                data.len() as f64 / s / 1e6,
                65536,
                out.len()
            );
        }
    }
}
