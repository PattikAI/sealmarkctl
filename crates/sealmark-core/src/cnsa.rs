//! The CNSA 2.0 signature suite: ML-DSA-87 alone.
//!
//! NSA's CNSA 2.0 approves ML-DSA-87 (FIPS 204, security category 5) for every
//! signing use case and asks National Security Systems not to use hybrid
//! constructions, so the schema 2 formats carry exactly one signature.
//!
//! * Signing is deterministic (`try_sign`, empty context), like v1.
//! * The signer fingerprint is the SHA-384 of the encoded public key.
//! * The private key is stored as the 32-byte FIPS 204 seed `ξ`.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ml_dsa::{
    Generate as _, Keypair as _, MlDsa87, SigningKey as MlSigningKey,
    VerifyingKey as MlVerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hash;
use crate::signature::decode_signature_b64;

/// ML-DSA-87 seed length (FIPS 204 `ξ`).
pub const ML_DSA_87_SEED_LEN: usize = 32;
/// ML-DSA-87 encoded public key length.
pub const ML_DSA_87_PK_LEN: usize = 2592;
/// ML-DSA-87 encoded signature length.
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Wire name of the suite, used in signature blocks and key files.
pub const ML_DSA_87: &str = "ml-dsa-87";

/// CNSA 2.0 private key material.
#[derive(Clone, PartialEq, Eq)]
pub struct CnsaKeys {
    /// ML-DSA-87 seed (32 bytes).
    pub ml_dsa_87_seed: [u8; ML_DSA_87_SEED_LEN],
}

impl std::fmt::Debug for CnsaKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CnsaKeys { .. }")
    }
}

/// CNSA 2.0 public key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnsaPublicKey {
    /// ML-DSA-87 encoded verifying key (2592 bytes).
    pub ml_dsa_87_pk: Vec<u8>,
}

/// The JSON signature block of a schema 2 artifact.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CnsaSignatures {
    /// ML-DSA-87 signature, base64 (4627 bytes).
    #[serde(rename = "ml-dsa-87")]
    pub ml_dsa_87: String,
}

impl CnsaKeys {
    /// Generate a fresh key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let sk = MlSigningKey::<MlDsa87>::try_generate().map_err(|e| Error::Rng(e.to_string()))?;
        Ok(Self {
            ml_dsa_87_seed: sk.to_seed().into(),
        })
    }

    fn signing_key(&self) -> MlSigningKey<MlDsa87> {
        MlSigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(self.ml_dsa_87_seed))
    }

    /// Derive the public key.
    pub fn public_key(&self) -> CnsaPublicKey {
        CnsaPublicKey {
            ml_dsa_87_pk: self
                .signing_key()
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec(),
        }
    }

    /// Sign `msg` with ML-DSA-87 (deterministic, empty context).
    pub fn sign(&self, msg: &[u8]) -> Result<CnsaSignatures> {
        use ml_dsa::signature::Signer as _;
        let sig = self
            .signing_key()
            .try_sign(msg)
            .map_err(|e| Error::Signature(format!("{ML_DSA_87} signing: {e}")))?;
        Ok(CnsaSignatures {
            ml_dsa_87: B64.encode(sig.encode().as_slice()),
        })
    }
}

impl CnsaPublicKey {
    /// Build a public key from raw bytes, checking the length.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != ML_DSA_87_PK_LEN {
            return Err(Error::KeyMaterial(format!(
                "{ML_DSA_87} public key: expected {ML_DSA_87_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self {
            ml_dsa_87_pk: bytes,
        })
    }

    /// Verify a signature block over `msg`.
    pub fn verify(&self, msg: &[u8], sigs: &CnsaSignatures) -> Result<()> {
        use ml_dsa::signature::Verifier as _;
        let pk: [u8; ML_DSA_87_PK_LEN] = self.ml_dsa_87_pk.as_slice().try_into().map_err(|_| {
            Error::KeyMaterial(format!(
                "{ML_DSA_87} public key: expected {ML_DSA_87_PK_LEN} bytes"
            ))
        })?;
        let vk =
            MlVerifyingKey::<MlDsa87>::decode(&ml_dsa::EncodedVerifyingKey::<MlDsa87>::from(pk));
        let raw = decode_signature_b64(&sigs.ml_dsa_87, ML_DSA_87_SIG_LEN, ML_DSA_87)?;
        let sig = ml_dsa::Signature::<MlDsa87>::try_from(raw.as_slice())
            .map_err(|_| Error::Signature(format!("{ML_DSA_87} signature: malformed encoding")))?;
        vk.verify(msg, &sig)
            .map_err(|e| Error::Signature(format!("{ML_DSA_87}: {e}")))
    }

    /// The signer fingerprint: SHA-384 of the encoded public key, lowercase hex.
    pub fn fingerprint(&self) -> String {
        hash::sha384_hex(&self.ml_dsa_87_pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> &'static CnsaKeys {
        crate::testutil::shared_cnsa_keys()
    }

    #[test]
    fn sign_verify_roundtrip() {
        let pk = keys().public_key();
        assert_eq!(pk.ml_dsa_87_pk.len(), ML_DSA_87_PK_LEN);
        let sigs = keys().sign(b"root").unwrap();
        pk.verify(b"root", &sigs).unwrap();
    }

    #[test]
    fn signing_is_deterministic() {
        assert_eq!(keys().sign(b"m").unwrap(), keys().sign(b"m").unwrap());
    }

    #[test]
    fn tampered_message_or_signature_fails() {
        let pk = keys().public_key();
        let sigs = keys().sign(b"root").unwrap();
        assert!(pk.verify(b"roou", &sigs).is_err());

        let mut raw = B64.decode(&sigs.ml_dsa_87).unwrap();
        raw[10] ^= 1;
        let bad = CnsaSignatures {
            ml_dsa_87: B64.encode(raw),
        };
        assert!(pk.verify(b"root", &bad).is_err());
    }

    #[test]
    fn wrong_length_signature_is_a_decode_error() {
        let pk = keys().public_key();
        let bad = CnsaSignatures {
            ml_dsa_87: B64.encode([0u8; 10]),
        };
        assert!(matches!(pk.verify(b"m", &bad), Err(Error::Decoding(_))));
    }

    #[test]
    fn fingerprint_is_sha384_of_the_key() {
        let pk = keys().public_key();
        let fp = pk.fingerprint();
        assert_eq!(fp.len(), 96);
        assert_eq!(fp, hash::sha384_hex(&pk.ml_dsa_87_pk));
    }

    #[test]
    fn public_key_length_is_checked() {
        assert!(CnsaPublicKey::from_bytes(vec![0; 10]).is_err());
        CnsaPublicKey::from_bytes(vec![0; ML_DSA_87_PK_LEN]).unwrap();
    }

    #[test]
    fn debug_never_prints_the_seed() {
        assert_eq!(format!("{:?}", keys()), "CnsaKeys { .. }");
    }
}
