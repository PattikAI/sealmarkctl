//! Triple-suite signatures: Ed25519 + ML-DSA-65 + SLH-DSA-128s.
//!
//! Every long-lived artifact in SealMark (baseline manifests, ledger checkpoints)
//! is signed under exactly three suites:
//!
//! * **Ed25519** (RFC 8032) — classical, interoperable.
//! * **ML-DSA-65** (FIPS 204, lattice family) — the primary post-quantum suite.
//! * **SLH-DSA-128s** (FIPS 205, hash-based family) — family diversity against
//!   lattice-family failures.
//!
//! Verification **requires all three to verify**; nothing is trusted from a
//! single suite. The three public keys together identify the signer; the
//! fingerprint is the SHA-256 of their concatenation, and is the identity every
//! manifest and ledger record carries. Signing never depends on the network,
//! the filesystem, or the async runtime.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{
    Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier,
    VerifyingKey as EdVerifyingKey,
};
use fips205::{
    slh_dsa_shake_128s,
    traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
};
use ml_dsa::{
    Generate as MlGenerate, Keypair as MlKeypair, MlDsa65, Signer as MlSigner,
    SigningKey as MlSigningKey, Verifier as MlVerifier, VerifyingKey as MlVerifyingKey,
};

use crate::error::{Error, Result};
use crate::hash;

/// Ed25519 (RFC 8032): seed == secret key == 32 bytes; public key 32 bytes; signature 64 bytes.
pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

/// ML-DSA-65 (FIPS 204): seed 32 bytes; public key 1952 bytes; signature 3309 bytes.
pub const ML_DSA_SEED_LEN: usize = 32;
pub const ML_DSA_PK_LEN: usize = 1952;
pub const ML_DSA_SIG_LEN: usize = 3309;

/// SLH-DSA-128s (FIPS 205): public key 32 bytes; private key 64 bytes; signature 7856 bytes.
pub const SLH_DSA_PK_LEN: usize = 32;
pub const SLH_DSA_SK_LEN: usize = 64;
pub const SLH_DSA_SIG_LEN: usize = 7856;

/// The three-suite private key material, as raw bytes.
///
/// The core has no IO: serialization for on-disk storage is the CLI's job.
/// The wire/JSON encoding is deliberately simple — one base64 blob per suite,
/// wrapped in a small JSON object the CLI writes and reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteKeys {
    /// Ed25519 seed (32 bytes, also the secret key).
    pub ed25519_seed: [u8; ED25519_SEED_LEN],
    /// ML-DSA-65 seed (32 bytes).
    pub ml_dsa_seed: [u8; ML_DSA_SEED_LEN],
    /// SLH-DSA-128s private key bytes (64 bytes: sk_seed ‖ sk_prf ‖ pk_seed ‖ pk_root).
    pub slh_dsa_sk: [u8; SLH_DSA_SK_LEN],
}

/// The three-suite public key material, as raw bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuitePublicKeys {
    /// Ed25519 public key (32 bytes).
    pub ed25519_pk: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 public key (1952 bytes, `EncodedVerifyingKey`).
    pub ml_dsa_pk: Vec<u8>,
    /// SLH-DSA-128s public key (32 bytes).
    pub slh_dsa_pk: [u8; SLH_DSA_PK_LEN],
}

/// The three-suite signatures over a single message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteSignatures {
    /// Ed25519 signature (64 bytes).
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// ML-DSA-65 signature (3309 bytes).
    pub ml_dsa: Vec<u8>,
    /// SLH-DSA-128s signature (7856 bytes).
    pub slh_dsa: [u8; SLH_DSA_SIG_LEN],
}

impl SuiteKeys {
    /// Generate a fresh set of keys from the OS CSPRNG.
    ///
    /// The ML-DSA-65 and SLH-DSA-128s suites draw their own OS randomness
    /// internally (`try_generate`/`try_keygen`); Ed25519 draws a single 32-byte
    /// seed through `getrandom` directly.
    pub fn generate() -> Result<Self> {
        let mut ed25519_seed = [0u8; ED25519_SEED_LEN];
        getrandom::fill(&mut ed25519_seed).map_err(|e| Error::Rng(e.to_string()))?;

        let ml_sk =
            MlSigningKey::<MlDsa65>::try_generate().map_err(|e| Error::Rng(e.to_string()))?;
        let ml_dsa_seed: [u8; ML_DSA_SEED_LEN] = ml_sk.to_seed().into();

        let (_slh_pk, slh_sk) =
            slh_dsa_shake_128s::try_keygen().map_err(|e| Error::Rng(e.to_string()))?;
        let slh_dsa_sk: [u8; SLH_DSA_SK_LEN] = slh_sk.into_bytes();

        Ok(Self {
            ed25519_seed,
            ml_dsa_seed,
            slh_dsa_sk,
        })
    }

    /// Recompute the public key material from these private seeds.
    pub fn public_keys(&self) -> Result<SuitePublicKeys> {
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed25519_pk = ed_sk.verifying_key().to_bytes();

        let ml_seed = ml_dsa::Seed::from(self.ml_dsa_seed);
        let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_dsa_pk = ml_sk.verifying_key().encode().as_slice().to_vec();

        let slh_sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(self.slh_dsa_sk)
            .map_err(|e| Error::KeyMaterial(format!("slh-dsa-128s private key: {e}")))?;
        let slh_dsa_pk = slh_sk.get_public_key().into_bytes();

        Ok(SuitePublicKeys {
            ed25519_pk,
            ml_dsa_pk,
            slh_dsa_pk,
        })
    }

    /// Sign a message under all three suites.
    pub fn sign(&self, msg: &[u8]) -> Result<SuiteSignatures> {
        // Ed25519.
        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed25519 = ed_sk
            .try_sign(msg)
            .map_err(|e| Error::Signature(format!("ed25519 signing: {e}")))?
            .to_bytes();

        // ML-DSA-65.
        let ml_seed = ml_dsa::Seed::from(self.ml_dsa_seed);
        let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_sig = ml_sk
            .try_sign(msg)
            .map_err(|e| Error::Signature(format!("ml-dsa-65 signing: {e}")))?;
        let ml_dsa = ml_sig.encode().as_slice().to_vec();

        // SLH-DSA-128s.
        let slh_sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(self.slh_dsa_sk)
            .map_err(|e| Error::KeyMaterial(format!("slh-dsa-128s private key: {e}")))?;
        let slh_dsa = slh_sk
            .try_sign(msg, b"", false)
            .map_err(|e| Error::Signature(format!("slh-dsa-128s signing: {e}")))?;

        Ok(SuiteSignatures {
            ed25519,
            ml_dsa,
            slh_dsa,
        })
    }
}

impl SuitePublicKeys {
    /// Verify a signature bundle over a message.
    ///
    /// Returns `Ok(())` iff all three suites verify against the public keys
    /// held here. The caller is responsible for pinning these keys out-of-band
    /// (see `docs/specs/baseline-v1.md`).
    pub fn verify(&self, msg: &[u8], sigs: &SuiteSignatures) -> Result<()> {
        // Ed25519.
        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|e| Error::KeyMaterial(format!("ed25519 public key: {e}")))?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(&sigs.ed25519);
        ed_vk
            .verify(msg, &ed_sig)
            .map_err(|e| Error::Signature(format!("ed25519: {e}")))?;

        // ML-DSA-65.
        let ml_pk: [u8; ML_DSA_PK_LEN] = <[u8; ML_DSA_PK_LEN]>::try_from(self.ml_dsa_pk.as_slice())
            .map_err(|_| Error::KeyMaterial("ml-dsa-65 public key: expected 1952 bytes".into()))?;
        let ml_enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::from(ml_pk);
        let ml_vk = MlVerifyingKey::<MlDsa65>::decode(&ml_enc);
        let ml_sig = ml_dsa::Signature::<MlDsa65>::try_from(sigs.ml_dsa.as_slice())
            .map_err(|_| Error::Signature("ml-dsa-65 signature: malformed encoding".into()))?;
        ml_vk
            .verify(msg, &ml_sig)
            .map_err(|e| Error::Signature(format!("ml-dsa-65: {e}")))?;

        // SLH-DSA-128s.
        let slh_pk = slh_dsa_shake_128s::PublicKey::try_from_bytes(self.slh_dsa_pk)
            .map_err(|e| Error::KeyMaterial(format!("slh-dsa-128s public key: {e}")))?;
        if !slh_pk.verify(msg, &sigs.slh_dsa, b"") {
            return Err(Error::Signature("slh-dsa-128s: verification failed".into()));
        }

        Ok(())
    }

    /// The signer fingerprint: SHA-256 of the concatenated public keys.
    pub fn fingerprint(&self) -> String {
        let mut hasher_input = Vec::with_capacity(
            self.ed25519_pk.len() + self.ml_dsa_pk.len() + self.slh_dsa_pk.len(),
        );
        hasher_input.extend_from_slice(&self.ed25519_pk);
        hasher_input.extend_from_slice(&self.ml_dsa_pk);
        hasher_input.extend_from_slice(&self.slh_dsa_pk);
        hash::sha256_hex(&hasher_input)
    }
}

/// Public-key file encoding (JSON, base64), shared by the CLI.
pub fn encode_public_key_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// Base64-decode a stored public key, checking the expected length.
pub fn decode_public_key_b64(encoded: &str, expected_len: usize, name: &str) -> Result<Vec<u8>> {
    let bytes = B64
        .decode(encoded)
        .map_err(|e| Error::Decoding(format!("{name} public key: {e}")))?;
    if bytes.len() != expected_len {
        return Err(Error::KeyMaterial(format!(
            "{name} public key: expected {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Private-key file encoding (JSON, base64).
pub fn encode_private_key_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// Base64-decode a stored private key, checking the expected length.
pub fn decode_private_key_b64(encoded: &str, expected_len: usize, name: &str) -> Result<Vec<u8>> {
    let bytes = B64
        .decode(encoded)
        .map_err(|e| Error::Decoding(format!("{name} private key: {e}")))?;
    if bytes.len() != expected_len {
        return Err(Error::KeyMaterial(format!(
            "{name} private key: expected {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Signature file encoding (JSON, base64).
pub fn encode_signature_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// Base64-decode a stored signature, checking the expected length.
pub fn decode_signature_b64(encoded: &str, expected_len: usize, name: &str) -> Result<Vec<u8>> {
    let bytes = B64
        .decode(encoded)
        .map_err(|e| Error::Decoding(format!("{name} signature: {e}")))?;
    if bytes.len() != expected_len {
        return Err(Error::Decoding(format!(
            "{name} signature: expected {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_sign_verify_roundtrip() {
        let keys = crate::testutil::shared_keys();
        let pubkeys = keys.public_keys().unwrap();
        let msg = b"sealmark-test-root-32-bytes-00000000000000";
        assert!(msg.len() >= 32);

        let sigs = keys.sign(msg).unwrap();
        assert_eq!(sigs.ed25519.len(), ED25519_SIG_LEN);
        assert_eq!(sigs.ml_dsa.len(), ML_DSA_SIG_LEN);
        assert_eq!(sigs.slh_dsa.len(), SLH_DSA_SIG_LEN);

        pubkeys.verify(msg, &sigs).unwrap();
    }

    #[test]
    fn tampered_signature_fails() {
        let keys = crate::testutil::shared_keys();
        let pubkeys = keys.public_keys().unwrap();
        let msg = b"sealmark-test-root-32-bytes-00000000000000";

        let mut sigs = keys.sign(msg).unwrap();
        sigs.ml_dsa[0] ^= 0x01;
        let err = pubkeys.verify(msg, &sigs).unwrap_err();
        assert!(format!("{err}").contains("ml-dsa-65"));
    }

    #[test]
    fn tampered_message_fails() {
        let keys = crate::testutil::shared_keys();
        let pubkeys = keys.public_keys().unwrap();
        let msg = b"sealmark-test-root-32-bytes-00000000000000";
        let sigs = keys.sign(msg).unwrap();

        let mut bad = msg.to_vec();
        bad[0] ^= 0x01;
        assert!(pubkeys.verify(&bad, &sigs).is_err());
    }

    #[test]
    fn fingerprint_is_stable_and_order_sensitive() {
        let keys = crate::testutil::shared_keys();
        let pk = keys.public_keys().unwrap();
        let fp1 = pk.fingerprint();
        assert_eq!(fp1, pk.fingerprint());
        assert_eq!(fp1.len(), 64);

        // Change any public key byte -> fingerprint changes.
        let mut bad = pk.clone();
        bad.ed25519_pk[0] ^= 0x01;
        assert_ne!(bad.fingerprint(), fp1);

        let mut bad2 = pk.clone();
        bad2.ml_dsa_pk[0] ^= 0x01;
        assert_ne!(bad2.fingerprint(), fp1);

        let mut bad3 = pk.clone();
        bad3.slh_dsa_pk[0] ^= 0x01;
        assert_ne!(bad3.fingerprint(), fp1);
    }

    #[test]
    fn public_key_length_is_exactly_expected() {
        let keys = crate::testutil::shared_keys();
        let pk = keys.public_keys().unwrap();
        assert_eq!(pk.ml_dsa_pk.len(), ML_DSA_PK_LEN);
        assert_eq!(pk.ed25519_pk.len(), ED25519_PK_LEN);
        assert_eq!(pk.slh_dsa_pk.len(), SLH_DSA_PK_LEN);
    }
}
