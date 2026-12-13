//! Profile-tagged views of signer and verifier keys.
//!
//! Formats that exist in more than one profile (the ledger, the baseline)
//! take these instead of a concrete key type. The profile travels with the
//! key, so an artifact can only ever be built or verified with keys of its
//! own profile.

use crate::cnsa::{CnsaKeys, CnsaPublicKey};
use crate::error::{Error, Result};
use crate::profile::Profile;
use crate::signature::{SuiteKeys, SuitePublicKeys};
use crate::wire::{SignatureBlock, Signatures};

/// Private keys of one profile, borrowed.
#[derive(Clone, Copy, Debug)]
pub enum SignerRef<'a> {
    /// Triple-suite keys (schema 1).
    V1(&'a SuiteKeys),
    /// ML-DSA-87 key (schema 2).
    Cnsa2(&'a CnsaKeys),
}

/// Pinned public keys of one profile, borrowed.
#[derive(Clone, Copy, Debug)]
pub enum PinnedRef<'a> {
    /// Triple-suite public keys (schema 1).
    V1(&'a SuitePublicKeys),
    /// ML-DSA-87 public key (schema 2).
    Cnsa2(&'a CnsaPublicKey),
}

impl<'a> From<&'a SuiteKeys> for SignerRef<'a> {
    fn from(k: &'a SuiteKeys) -> Self {
        SignerRef::V1(k)
    }
}

impl<'a> From<&'a CnsaKeys> for SignerRef<'a> {
    fn from(k: &'a CnsaKeys) -> Self {
        SignerRef::Cnsa2(k)
    }
}

impl<'a> From<&'a SuitePublicKeys> for PinnedRef<'a> {
    fn from(k: &'a SuitePublicKeys) -> Self {
        PinnedRef::V1(k)
    }
}

impl<'a> From<&'a CnsaPublicKey> for PinnedRef<'a> {
    fn from(k: &'a CnsaPublicKey) -> Self {
        PinnedRef::Cnsa2(k)
    }
}

impl SignerRef<'_> {
    /// The profile these keys sign for.
    pub fn profile(&self) -> Profile {
        match self {
            SignerRef::V1(_) => Profile::V1,
            SignerRef::Cnsa2(_) => Profile::Cnsa2,
        }
    }

    /// The signer fingerprint (hex) for this profile.
    pub fn fingerprint(&self) -> Result<String> {
        Ok(match self {
            SignerRef::V1(k) => k.public_keys()?.fingerprint(),
            SignerRef::Cnsa2(k) => k.public_key().fingerprint(),
        })
    }

    /// Sign `msg` with every suite of the profile.
    pub fn sign(&self, msg: &[u8]) -> Result<SignatureBlock> {
        Ok(match self {
            SignerRef::V1(k) => SignatureBlock::V1(Signatures::from_raw(&k.sign(msg)?)),
            SignerRef::Cnsa2(k) => SignatureBlock::Cnsa2(k.sign(msg)?),
        })
    }
}

impl PinnedRef<'_> {
    /// The profile these keys verify.
    pub fn profile(&self) -> Profile {
        match self {
            PinnedRef::V1(_) => Profile::V1,
            PinnedRef::Cnsa2(_) => Profile::Cnsa2,
        }
    }

    /// The signer fingerprint (hex) these keys derive.
    pub fn fingerprint(&self) -> String {
        match self {
            PinnedRef::V1(k) => k.fingerprint(),
            PinnedRef::Cnsa2(k) => k.fingerprint(),
        }
    }

    /// Verify a signature block over `msg`. The block's suites must belong to
    /// the keys' profile.
    pub fn verify(&self, msg: &[u8], sigs: &SignatureBlock) -> Result<()> {
        match (self, sigs) {
            (PinnedRef::V1(k), SignatureBlock::V1(s)) => k.verify(msg, &s.to_raw()?),
            (PinnedRef::Cnsa2(k), SignatureBlock::Cnsa2(s)) => k.verify(msg, s),
            (keys, block) => Err(Error::Signature(format!(
                "signature block is profile {}, pinned keys are profile {}",
                block.profile(),
                keys.profile()
            ))),
        }
    }
}
