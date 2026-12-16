// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! EFS (the Encrypting File System), read only.
//!
//! An encrypted file keeps a `$LOGGED_UTILITY_STREAM` named `$EFS` in its record. It lists
//! the certificates that can open the file (the data decryption field) and, for each one, the
//! file key wrapped with that certificate's RSA public key. The file's data is encrypted in
//! 512-byte sectors with that file key. Everything here was measured on volumes Windows
//! made (Y5 N2b, `efs_measure.rs`), not copied from another implementation:
//!
//! * [`parse`] reads the `$EFS` value. Every offset and length is checked.
//! * A [`KeyProvider`] opens one wrapped key with a private key it keeps to itself (a `.pfx`
//!   file, the Windows certificate store). The crate never sees a private key.
//! * With the unwrapped key, [`FileKey`] decrypts the data ([`EfsStream`], feature `efs`).
//!
//! Only AES-256 files are read (what Windows has written since Windows XP SP1). Files made
//! by older systems with DESX or 3DES say so and stay unreadable.
//!
//! Decrypted bytes are only ever produced into the buffer the caller passes to `read_at`:
//! nothing here caches or stores plaintext, and a key is overwritten when it is dropped.

use std::fmt;

use crate::le::{bytes, limit, other, to_usize, u32_at};
use atlas_fs_core::error::{Error, Location, Result};

const STRUCTURE: &str = "NTFS $EFS";

/// Longest `$EFS` stream read (a real one is under a kilobyte per key).
pub const MAX_STREAM: usize = 256 * 1024;
/// What every refusal to read an EFS file for want of a key starts with.
pub const KEY_ERROR_PREFIX: &str = "encrypted with EFS: ";
/// What `open` says when no key provider has been set.
pub const NO_PROVIDER: &str = "encrypted with EFS: no certificate has been chosen";
/// What `open` says when the provider holds none of the file's keys (the file's certificate
/// follows in brackets).
pub const NO_KEY: &str = "encrypted with EFS: none of the chosen certificates opens this file";

/// True when `error` is a refusal to read an EFS file for want of a key: the app then asks
/// for a certificate instead of reporting a failure.
pub fn is_key_error(error: &Error) -> bool {
    matches!(error, Error::Unsupported(s) if s.starts_with(KEY_ERROR_PREFIX))
}

impl EfsInfo {
    /// The certificates the file wants, as `name (hash)` for a message.
    pub fn wanted(&self) -> String {
        self.entries()
            .map(|e| {
                format!(
                    "{} ({})",
                    e.name,
                    hex(e.thumbprint.get(..4).unwrap_or_default())
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The only `$EFS` version read (Windows 2000 and later write 2).
pub const VERSION: u32 = 2;
/// Most key entries read from one list.
pub const MAX_KEYS: usize = 64;
/// Longest certificate hash accepted (a SHA-1 hash is 20 bytes).
const MAX_HASH: usize = 64;
/// Longest wrapped key accepted (an 8192-bit RSA key is 1024 bytes).
const MAX_WRAPPED: usize = 1024;
/// Longest name read from an entry.
const MAX_NAME_CHARS: usize = 512;
/// The credential type of a certificate hash entry.
const CREDENTIAL_CERTIFICATE: u32 = 3;
/// Header size: the data decryption field starts after it.
const HEADER: usize = 0x54;

/// One way into an encrypted file: a certificate and the file key wrapped for it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The certificate's SHA-1 hash, as the certificate store names it.
    pub thumbprint: Vec<u8>,
    /// The name the file records for the key's owner, such as `Julian(Julian@PC)`.
    pub name: String,
    /// The file key wrapped with the certificate's RSA key, as stored: little-endian, the
    /// byte order of the Windows CSP that wrote it.
    pub wrapped: Vec<u8>,
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEntry")
            .field("thumbprint", &hex(&self.thumbprint))
            .field("name", &self.name)
            .field("wrapped_len", &self.wrapped.len())
            .finish()
    }
}

/// Whether an encrypted file can be opened with what the key provider holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// What the file's `$EFS` stream says.
    pub info: EfsInfo,
    /// A key provider has been set.
    pub provider_set: bool,
    /// The provider says it has a key for one of the file's certificates.
    pub key_held: bool,
}

/// What a file's `$EFS` value says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfsInfo {
    /// The users whose certificates can open the file (the data decryption field).
    pub users: Vec<KeyEntry>,
    /// The recovery agents' keys (the data recovery field); usually none.
    pub recovery: Vec<KeyEntry>,
}

impl EfsInfo {
    /// Every key entry, users first.
    pub fn entries(&self) -> impl Iterator<Item = &KeyEntry> {
        self.users.iter().chain(self.recovery.iter())
    }
}

/// Lower-case hex of `b`.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unsupported_algorithm(id: u32) -> Error {
    Error::Unsupported(format!("EFS file encrypted with algorithm {id:#06x}").into())
}

/// Reads the value of a `$EFS` stream.
///
/// Fails on damage and on a version other than 2. An entry that is not a certificate
/// (another kind of credential) is skipped, not an error.
pub fn parse(value: &[u8]) -> Result<EfsInfo> {
    let loc = Location::Unspecified;
    let total = to_usize(u64::from(u32_at(value, 0)?), STRUCTURE, "length")?;
    let value = value
        .get(..total)
        .filter(|_| total >= HEADER)
        .ok_or_else(|| other(STRUCTURE, loc, "the stream is shorter than its header says"))?;
    let version = u32_at(value, 8)?;
    if version != VERSION {
        return Err(Error::Unsupported(
            format!("EFS stream version {version}").into(),
        ));
    }
    let users = list(
        value,
        to_usize(u64::from(u32_at(value, 0x40)?), STRUCTURE, "DDF")?,
    )?;
    let recovery = list(
        value,
        to_usize(u64::from(u32_at(value, 0x44)?), STRUCTURE, "DRF")?,
    )?;
    Ok(EfsInfo { users, recovery })
}

/// One field's key list: a count, then that many entries one after another, each starting
/// with its own length. An offset of 0 is an empty list.
fn list(value: &[u8], at: usize) -> Result<Vec<KeyEntry>> {
    if at == 0 {
        return Ok(Vec::new());
    }
    if at < HEADER {
        return Err(other(
            STRUCTURE,
            Location::Unspecified,
            "a key list inside the header",
        ));
    }
    let count = to_usize(u64::from(u32_at(value, at)?), STRUCTURE, "key count")?;
    if count > MAX_KEYS {
        return Err(limit(
            STRUCTURE,
            Location::Unspecified,
            "keys in a list",
            MAX_KEYS as u64,
        ));
    }
    let mut pos = at
        .checked_add(4)
        .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "key list offset"))?;
    let mut out = Vec::new();
    for _ in 0..count {
        let len = to_usize(u64::from(u32_at(value, pos)?), STRUCTURE, "entry length")?;
        if len < 0x14 {
            return Err(other(
                STRUCTURE,
                Location::Unspecified,
                "a key entry shorter than its header",
            ));
        }
        let entry = bytes(value, pos, len)?;
        if let Some(e) = parse_entry(entry)? {
            out.push(e);
        }
        pos = pos
            .checked_add(len)
            .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "key entry offset"))?;
    }
    Ok(out)
}

/// One entry: `[length][credentials offset][wrapped key length][wrapped key offset]`, then
/// the credentials and the wrapped key at those offsets (from the entry's start). The
/// credentials hold `[length][SID offset][type][certificate length][certificate offset]`
/// and, at the certificate offset (from the credentials' start), `[hash offset][hash
/// length][container name][provider name][user name]` (offsets from that structure's start).
fn parse_entry(entry: &[u8]) -> Result<Option<KeyEntry>> {
    let loc = Location::Unspecified;
    let field = |at: usize, what: &'static str| -> Result<usize> {
        to_usize(u64::from(u32_at(entry, at)?), STRUCTURE, what)
    };
    let creds_off = field(4, "credentials offset")?;
    let key_len = field(8, "wrapped key length")?;
    let key_off = field(12, "wrapped key offset")?;
    if key_len == 0 || key_len > MAX_WRAPPED {
        return Err(other(STRUCTURE, loc, "wrapped key length"));
    }
    let wrapped = bytes(entry, key_off, key_len)?.to_vec();
    let creds = entry
        .get(creds_off..)
        .ok_or_else(|| other(STRUCTURE, loc, "credentials offset"))?;
    let creds_len = to_usize(
        u64::from(u32_at(creds, 0)?),
        STRUCTURE,
        "credentials length",
    )?;
    let creds = creds
        .get(..creds_len)
        .ok_or_else(|| other(STRUCTURE, loc, "credentials length"))?;
    if u32_at(creds, 8)? != CREDENTIAL_CERTIFICATE {
        return Ok(None);
    }
    let cert_len = to_usize(
        u64::from(u32_at(creds, 12)?),
        STRUCTURE,
        "certificate length",
    )?;
    let cert_off = to_usize(
        u64::from(u32_at(creds, 16)?),
        STRUCTURE,
        "certificate offset",
    )?;
    let cert = bytes(creds, cert_off, cert_len)?;
    let hash_off = to_usize(u64::from(u32_at(cert, 0)?), STRUCTURE, "hash offset")?;
    let hash_len = to_usize(u64::from(u32_at(cert, 4)?), STRUCTURE, "hash length")?;
    if hash_len == 0 || hash_len > MAX_HASH {
        return Err(other(STRUCTURE, loc, "certificate hash length"));
    }
    let thumbprint = bytes(cert, hash_off, hash_len)?.to_vec();
    let user_off = to_usize(u64::from(u32_at(cert, 16)?), STRUCTURE, "name offset")?;
    Ok(Some(KeyEntry {
        thumbprint,
        name: utf16(cert, user_off),
        wrapped,
    }))
}

/// The NUL-terminated UTF-16LE string at `at` in `b` (at most [`MAX_NAME_CHARS`] units;
/// empty when `at` is outside `b`).
fn utf16(b: &[u8], at: usize) -> String {
    let units = b
        .get(at..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .take(MAX_NAME_CHARS);
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Opens wrapped file keys with private keys the provider keeps to itself.
///
/// An implementation unwraps with the private key of the certificate whose SHA-1 hash is
/// `thumbprint` and returns the payload: the file key blob ([`FileKey::from_blob`]). It
/// returns `Ok(None)` when it holds no key for that certificate, and never returns or
/// exports the private key. `wrapped` is the RSA ciphertext **big-endian**, as RSA
/// libraries and Windows CNG take it (the file stores it little-endian; the crate
/// reverses it first). The padding is PKCS #1 v1.5.
pub trait KeyProvider: Send + Sync {
    /// Unwraps one file key, or says this provider has no key for the certificate.
    fn unwrap_key(&self, thumbprint: &[u8], wrapped: &[u8]) -> Result<Option<Vec<u8>>>;

    /// True when the provider has a key for the certificate. The default asks nothing of
    /// the key: providers that can say it cheaply override it so that the app can show
    /// "you have a key for this file" without decrypting anything.
    fn has_key(&self, _thumbprint: &[u8]) -> bool {
        true
    }
}

/// The algorithm of an unwrapped file key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// AES with a 256-bit key (`CALG_AES_256`, 0x6610).
    Aes256,
}

/// A file key. Its bytes are overwritten when it is dropped.
#[derive(Clone)]
pub struct FileKey {
    algorithm: Algorithm,
    key: Vec<u8>,
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Drop for FileKey {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

impl FileKey {
    /// Reads the payload a provider returns: `[key length][key length again][algorithm
    /// id][0]` and the key.
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let len = to_usize(u64::from(u32_at(blob, 0)?), STRUCTURE, "key length")?;
        let alg = u32_at(blob, 8)?;
        let key = bytes(blob, 16, len)?;
        let algorithm = match (alg, len) {
            (0x6610, 32) => Algorithm::Aes256,
            (0x6610, _) => {
                return Err(other(
                    STRUCTURE,
                    Location::Unspecified,
                    "AES-256 key length",
                ));
            }
            (id, _) => return Err(unsupported_algorithm(id)),
        };
        Ok(Self {
            algorithm,
            key: key.to_vec(),
        })
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The raw key bytes (for the cipher; do not keep or log them).
    #[cfg(any(feature = "efs", test))]
    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }
}

/// Finds a file key: for each key entry (users first) the provider holds a key for, unwrap
/// it and read the result. `Ok(None)`: the provider has none of the file's keys.
pub fn open_key(info: &EfsInfo, provider: &dyn KeyProvider) -> Result<Option<FileKey>> {
    let mut last_error = None;
    for entry in info.entries() {
        let mut wrapped = entry.wrapped.clone();
        wrapped.reverse();
        match provider.unwrap_key(&entry.thumbprint, &wrapped) {
            Ok(Some(blob)) => match FileKey::from_blob(&blob) {
                Ok(key) => return Ok(Some(key)),
                Err(e) => last_error = Some(e),
            },
            Ok(None) => {}
            Err(e) => last_error = Some(e),
        }
    }
    match last_error {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

#[cfg(feature = "efs")]
pub use stream::EfsStream;

#[cfg(feature = "efs")]
mod stream {
    use std::sync::Arc;

    use aes::Aes256;
    use aes::cipher::{BlockCipherDecrypt, KeyInit};

    use super::{FileKey, STRUCTURE};
    use crate::le::other;
    use crate::runs::FileData;
    use atlas_fs_core::error::{Location, Result};
    use atlas_fs_core::io::block::{BlockSource, check_range};

    /// The size of the unit EFS encrypts: one sector.
    const SECTOR: usize = 512;
    const SECTOR_BYTES: u64 = 512;
    const SECTOR_MASK: u64 = !511;
    /// Sectors read from the disk at a time.
    const BATCH: usize = 128;
    /// The IV of the sector at offset 0, measured on Windows-made volumes (the same for
    /// every file and key). The IV of the sector at byte offset `o` is this value with `o`
    /// added to each of its two little-endian 64-bit halves.
    pub(super) const IV0: [u8; 16] = [
        0x12, 0x13, 0x16, 0xe9, 0x7b, 0x65, 0x16, 0x58, 0x61, 0x89, 0x91, 0x44, 0xbe, 0xad, 0x89,
        0x19,
    ];

    /// The plaintext of an encrypted stream, decrypted as it is read.
    pub struct EfsStream {
        cipher: Aes256,
        data: Arc<FileData>,
        size: u64,
    }

    impl EfsStream {
        /// `data` is the stream as stored; its real size is the plaintext size.
        pub fn new(data: Arc<FileData>, key: &FileKey) -> Result<Self> {
            let cipher = Aes256::new_from_slice(key.key())
                .map_err(|_| other(STRUCTURE, Location::Unspecified, "AES-256 key length"))?;
            let size = data.len();
            Ok(Self { cipher, data, size })
        }

        fn iv(offset: u64) -> [u8; 16] {
            let mut iv = IV0;
            for half in iv.as_chunks_mut::<8>().0 {
                *half = u64::from_le_bytes(*half).wrapping_add(offset).to_le_bytes();
            }
            iv
        }

        /// Decrypts one sector in place; `offset` is where it starts in the stream.
        fn sector(&self, offset: u64, sector: &mut [u8]) {
            let mut previous = Self::iv(offset);
            for block in sector.as_chunks_mut::<16>().0 {
                let cipher_text = *block;
                let mut b = aes::Block::from(cipher_text);
                self.cipher.decrypt_block(&mut b);
                for ((out, d), p) in block.iter_mut().zip(b.iter()).zip(previous.iter()) {
                    *out = d ^ p;
                }
                previous = cipher_text;
            }
        }
    }

    impl BlockSource for EfsStream {
        fn len(&self) -> u64 {
            self.size
        }

        fn sector_size(&self) -> u32 {
            512
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            check_range(offset, buf.len(), self.size)?;
            let mut done = 0usize;
            let mut raw = vec![0u8; SECTOR * BATCH];
            while done < buf.len() {
                let pos = offset.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
                let first = pos & SECTOR_MASK;
                let want = buf.len().saturating_sub(done);
                let within = usize::try_from(pos.saturating_sub(first)).unwrap_or(0);
                let sectors = within.saturating_add(want).div_ceil(SECTOR).clamp(1, BATCH);
                let chunk = raw
                    .get_mut(..sectors.saturating_mul(SECTOR))
                    .ok_or_else(|| other(STRUCTURE, Location::Byte(pos), "read size"))?;
                self.data.read_mapped(first, chunk)?;
                let mut at = first;
                for s in chunk.as_chunks_mut::<SECTOR>().0 {
                    // Past the initialized size and in a hole, a stream reads as zeros: that
                    // is not cipher text, and decrypting it would give noise.
                    if at >= self.data.initialized() || self.data.is_hole(at) {
                        s.fill(0);
                    } else {
                        self.sector(at, s);
                    }
                    at = at.saturating_add(SECTOR_BYTES);
                }
                let avail = chunk.get(within..).unwrap_or_default();
                let n = avail.len().min(want);
                let (dst, _) = buf
                    .get_mut(done..)
                    .unwrap_or_default()
                    .split_at_mut_checked(n)
                    .unwrap_or_default();
                dst.copy_from_slice(avail.get(..n).unwrap_or_default());
                done = done.saturating_add(n);
                if n == 0 {
                    return Err(other(STRUCTURE, Location::Byte(pos), "no progress reading"));
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A `$EFS` value as Windows writes it, with the cipher text and names replaced: one
    /// user, one certificate.
    pub(crate) fn sample(key_len: usize) -> Vec<u8> {
        let name: Vec<u8> = "Test(T@PC)\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let sid = [
            1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0xe9, 3,
            0, 0,
        ];
        let mut cert = Vec::new();
        for v in [0x14u32, 20, 0x28, 0x28, 0x28] {
            cert.extend(v.to_le_bytes());
        }
        cert.extend([0xabu8; 20]);
        cert.extend(&name);
        let user_off = 0x14 + 20;
        cert[16..20].copy_from_slice(&(user_off as u32).to_le_bytes());
        let mut creds = Vec::new();
        let cert_off = 0x1c + sid.len();
        for v in [0u32, 0x1c, 3, cert.len() as u32, cert_off as u32, 0, 0] {
            creds.extend(v.to_le_bytes());
        }
        creds.extend(sid);
        creds.extend(&cert);
        let creds_len = creds.len() as u32;
        creds[0..4].copy_from_slice(&creds_len.to_le_bytes());
        let mut entry = Vec::new();
        let creds_off = 0x14u32;
        let key_off = creds_off + creds_len;
        for v in [0u32, creds_off, key_len as u32, key_off, 0] {
            entry.extend(v.to_le_bytes());
        }
        entry.extend(&creds);
        entry.extend(vec![0x5au8; key_len]);
        let elen = entry.len() as u32;
        entry[0..4].copy_from_slice(&elen.to_le_bytes());
        let mut v = vec![0u8; HEADER];
        v[8..12].copy_from_slice(&2u32.to_le_bytes());
        v[0x40..0x44].copy_from_slice(&(HEADER as u32).to_le_bytes());
        v.extend(1u32.to_le_bytes());
        v.extend(entry);
        let total = v.len() as u32;
        v[0..4].copy_from_slice(&total.to_le_bytes());
        v
    }

    /// Seeds for the `efs_parse` fuzz target: the synthetic stream at two key sizes, a file
    /// key blob, and (when `Y5_N2B_EFS` names the Windows-made image folder) a real value.
    pub(crate) fn seeds() -> Vec<(String, Vec<u8>)> {
        let mut blob = Vec::new();
        for v in [32u32, 32, 0x6610, 0] {
            blob.extend(v.to_le_bytes());
        }
        blob.extend([7u8; 32]);
        let mut out = vec![
            ("efs-sample-256".to_string(), sample(256)),
            ("efs-sample-1024".to_string(), sample(1024)),
            ("efs-key-blob".to_string(), blob),
        ];
        if let Some(dir) = std::env::var_os("Y5_N2B_EFS")
            && let Some(real) = crate::efs_measure::real_value(std::path::Path::new(&dir))
        {
            out.push(("efs-windows-made".to_string(), real));
        }
        out
    }

    #[test]
    fn a_sample_stream_parses() {
        let info = parse(&sample(256)).unwrap();
        assert_eq!(info.users.len(), 1);
        assert!(info.recovery.is_empty());
        assert_eq!(info.users[0].thumbprint, vec![0xab; 20]);
        assert_eq!(info.users[0].name, "Test(T@PC)");
        assert_eq!(info.users[0].wrapped, vec![0x5a; 256]);
    }

    #[test]
    fn every_cut_and_every_flipped_byte_is_an_error_or_a_parse_never_a_panic() {
        let good = sample(256);
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
        }
        for i in 0..good.len() {
            for flip in [0x00u8, 0xff, 0x80, 0x01] {
                let mut bad = good.clone();
                bad[i] = flip;
                let _ = parse(&bad);
            }
        }
    }

    #[test]
    fn hostile_counts_and_lengths_are_refused() {
        let mut v = sample(256);
        v[HEADER..HEADER + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&v).is_err());
        let mut v = sample(256);
        // The entry's wrapped key length.
        v[HEADER + 4 + 8..HEADER + 4 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&v).is_err());
        let mut v = sample(256);
        v[8..12].copy_from_slice(&3u32.to_le_bytes());
        assert!(matches!(parse(&v), Err(Error::Unsupported(_))));
        // A key list that points back into the header.
        let mut v = sample(256);
        v[0x40..0x44].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse(&v).is_err());
    }

    #[test]
    fn a_file_key_blob_is_read_and_a_foreign_algorithm_is_named() {
        let mut blob = Vec::new();
        for v in [32u32, 32, 0x6610, 0] {
            blob.extend(v.to_le_bytes());
        }
        blob.extend([7u8; 32]);
        let k = FileKey::from_blob(&blob).unwrap();
        assert_eq!(k.algorithm(), Algorithm::Aes256);
        assert_eq!(k.key(), &[7u8; 32]);
        blob[8..12].copy_from_slice(&0x6603u32.to_le_bytes());
        let e = FileKey::from_blob(&blob).unwrap_err();
        assert!(e.to_string().contains("0x6603"), "{e}");
        assert!(FileKey::from_blob(&blob[..20]).is_err());
    }

    struct Fixed(Option<Vec<u8>>);
    impl KeyProvider for Fixed {
        fn unwrap_key(&self, _: &[u8], _: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn open_key_tries_the_entries_and_reports_a_provider_with_no_key_as_none() {
        let info = parse(&sample(256)).unwrap();
        assert!(open_key(&info, &Fixed(None)).unwrap().is_none());
        let mut blob = Vec::new();
        for v in [32u32, 32, 0x6610, 0] {
            blob.extend(v.to_le_bytes());
        }
        blob.extend([1u8; 32]);
        assert!(open_key(&info, &Fixed(Some(blob))).unwrap().is_some());
        // Garbage that a provider with implicit padding rejection can return is an error.
        assert!(open_key(&info, &Fixed(Some(vec![0u8; 93]))).is_err());
    }

    /// The stream keeps its zeros: a hole of the run list and the bytes past the initialized
    /// size read as zeros, not as decrypted noise, and a stream whose run list is short fails.
    #[cfg(feature = "efs")]
    #[test]
    fn a_hole_and_the_bytes_past_the_initialized_size_read_as_zeros() {
        use crate::runs::{FileData, RunList};
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use atlas_fs_core::io::block::{BlockSource, MemSource};
        use std::sync::Arc;

        let key_bytes = [9u8; 32];
        let cipher = aes::Aes256::new_from_slice(&key_bytes).unwrap();
        // Plain text of the four clusters (1024 bytes each): data, data, a hole, data.
        let plain: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8 | 1).collect();
        let (size, init) = (3500u64, 3300u64);
        let mut clear = plain.clone();
        clear[2048..3072].fill(0);
        clear[3300..].fill(0);
        let encrypt = |off: u64, sector: &[u8]| -> Vec<u8> {
            let mut prev = [0u8; 16];
            prev.copy_from_slice(&{
                let mut iv = super::stream::IV0;
                for half in iv.as_chunks_mut::<8>().0 {
                    *half = u64::from_le_bytes(*half).wrapping_add(off).to_le_bytes();
                }
                iv
            });
            let mut out = Vec::new();
            for block in sector.as_chunks::<16>().0 {
                let mut x = [0u8; 16];
                for ((o, b), p) in x.iter_mut().zip(block).zip(prev) {
                    *o = b ^ p;
                }
                let mut b = aes::Block::from(x);
                cipher.encrypt_block(&mut b);
                prev.copy_from_slice(&b);
                out.extend_from_slice(&b);
            }
            out
        };
        // The disk: clusters 0 and 1 are the first two clusters, 2 and 3 hold the last one
        // (the hole has none).
        let mut disk = Vec::new();
        for (i, sector) in clear.chunks(512).enumerate() {
            if (2048..3072).contains(&(i * 512)) {
                continue;
            }
            disk.extend(encrypt(i as u64 * 512, sector));
        }
        let mut runs = RunList::new();
        // 2 clusters at lcn 0, 1 sparse, 1 at lcn 2.
        runs.extend(
            0,
            &[0x11, 0x02, 0x00, 0x01, 0x01, 0x11, 0x01, 0x02, 0x00],
            16,
            1024,
            99,
        )
        .unwrap();
        let data = Arc::new(FileData::new(
            Arc::new(MemSource::new(&disk[..])),
            runs,
            1024,
            size,
            init,
        ));
        let key = {
            let mut blob = Vec::new();
            for v in [32u32, 32, 0x6610, 0] {
                blob.extend(v.to_le_bytes());
            }
            blob.extend(key_bytes);
            FileKey::from_blob(&blob).unwrap()
        };
        let stream = EfsStream::new(Arc::clone(&data), &key).unwrap();
        let mut got = vec![0u8; 3500];
        stream.read_at(0, &mut got).unwrap();
        assert_eq!(got, &clear[..3500]);
        // A small read across the hole edge and one that ends at the size.
        let mut part = vec![0u8; 1100];
        stream.read_at(1500, &mut part).unwrap();
        assert_eq!(part, &clear[1500..2600]);
        let mut tail = vec![0u8; 20];
        stream.read_at(3480, &mut tail).unwrap();
        assert_eq!(tail, &clear[3480..3500]);
        // A stream longer than its run list fails, it does not panic or invent bytes.
        let short = Arc::new(FileData::new(
            Arc::new(MemSource::new(&disk[..])),
            {
                let mut r = RunList::new();
                r.extend(0, &[0x11, 0x01, 0x00, 0x00], 16, 1024, 99)
                    .unwrap();
                r
            },
            1024,
            3000,
            3000,
        ));
        assert!(
            EfsStream::new(short, &key)
                .unwrap()
                .read_at(0, &mut [0u8; 3000])
                .is_err()
        );
    }
}
