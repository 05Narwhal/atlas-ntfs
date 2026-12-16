// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A [`KeyProvider`] that opens the keys in a `.pfx` (PKCS #12) file: what `cipher /x` and
//! the certificate manager's export write.
//!
//! The password is used once to open the file and is never kept or logged. The private
//! keys stay in this object, are only used to unwrap file keys, and are never returned.

use std::fmt;

use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rsa::pkcs8::DecodePrivateKey;
use sha1::{Digest, Sha1};

use crate::efs::{KeyProvider, hex};
use atlas_fs_core::error::{Error, Result};

/// Keys from one `.pfx` file, found by the SHA-1 hash of their certificate.
pub struct PfxKeys {
    keys: Vec<(Vec<u8>, rsa::PrivateKey)>,
}

impl fmt::Debug for PfxKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|(t, _)| hex(t)))
            .finish()
    }
}

impl PfxKeys {
    /// Opens the file's bytes with `password`. A wrong password is
    /// [`Error::WrongPassword`]; a file with no RSA key in it is `Unsupported`.
    pub fn from_pkcs12(data: &[u8], password: &str) -> Result<Self> {
        let store = KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Strict).map_err(
            |e| match e {
                p12_keystore::error::Error::MacError(_)
                | p12_keystore::error::Error::UnpadError => Error::WrongPassword,
                other => {
                    Error::Unsupported(format!("this .pfx file cannot be read: {other}").into())
                }
            },
        )?;
        let mut keys = Vec::new();
        for (_, entry) in store.entries() {
            let KeyStoreEntry::PrivateKeyChain(chain) = entry else {
                continue;
            };
            let Some(leaf) = chain.certs().first() else {
                continue;
            };
            let Ok(key) = rsa::PrivateKey::from_pkcs8_der(chain.key().as_der()) else {
                continue;
            };
            keys.push((Sha1::digest(leaf.as_der()).to_vec(), key));
        }
        if keys.is_empty() {
            return Err(Error::Unsupported(
                "this .pfx file holds no RSA key with a certificate".into(),
            ));
        }
        Ok(Self { keys })
    }

    /// The SHA-1 hashes of the certificates whose keys are held.
    pub fn thumbprints(&self) -> impl Iterator<Item = &[u8]> {
        self.keys.iter().map(|(t, _)| t.as_slice())
    }
}

impl KeyProvider for PfxKeys {
    fn unwrap_key(&self, thumbprint: &[u8], wrapped: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some((_, key)) = self.keys.iter().find(|(t, _)| t == thumbprint) else {
            return Ok(None);
        };
        key.decrypt(rsa::Pkcs1v15Encrypt, wrapped)
            .map(Some)
            .map_err(|_| Error::Unsupported("the EFS key could not be unwrapped".into()))
    }

    fn has_key(&self, thumbprint: &[u8]) -> bool {
        self.keys.iter().any(|(t, _)| t == thumbprint)
    }
}
