//! JSON wire helpers shared by the manifest and ledger formats.
//!
//! All persistent artifacts share the same signature block — three base64
//! fields, one per suite — so one type models it. The core stays free of any
//! IO: files are written by the CLI layer, which uses these helpers to
//! (de)serialize the block.

use crate::cnsa::CnsaSignatures;
use crate::profile::Profile;
use crate::signature::{
    ED25519_SIG_LEN, ML_DSA_SIG_LEN, SLH_DSA_SIG_LEN, SuiteSignatures, decode_signature_b64,
    encode_signature_b64,
};

/// The JSON-serializable signature block stored on manifests and ledger
/// checkpoint records.
///
/// Every suite is required: a missing or blank suite fails strict parsing, and
/// verification requires all three to verify. Field names use kebab-case to
/// match the published format spec.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    /// Ed25519 signature, base64.
    pub ed25519: String,
    /// ML-DSA-65 signature, base64.
    #[serde(rename = "ml-dsa-65")]
    pub ml_dsa_65: String,
    /// SLH-DSA-128s signature, base64.
    #[serde(rename = "slh-dsa-128s")]
    pub slh_dsa_128s: String,
}

impl Signatures {
    /// Serialize raw signatures into the wire block.
    pub fn from_raw(sigs: &SuiteSignatures) -> Self {
        Self {
            ed25519: encode_signature_b64(&sigs.ed25519),
            ml_dsa_65: encode_signature_b64(&sigs.ml_dsa),
            slh_dsa_128s: encode_signature_b64(&sigs.slh_dsa),
        }
    }

    /// Decode the wire block back into raw signatures.
    ///
    /// Every field is required and length-checked.
    pub fn to_raw(&self) -> crate::error::Result<SuiteSignatures> {
        let ed25519 = decode_signature_b64(&self.ed25519, ED25519_SIG_LEN, "ed25519")?;
        let ml_dsa = decode_signature_b64(&self.ml_dsa_65, ML_DSA_SIG_LEN, "ml-dsa-65")?;
        let slh_dsa = decode_signature_b64(&self.slh_dsa_128s, SLH_DSA_SIG_LEN, "slh-dsa-128s")?;

        let mut ed25519_arr = [0u8; ED25519_SIG_LEN];
        ed25519_arr.copy_from_slice(&ed25519);
        let mut slh_dsa_arr = [0u8; SLH_DSA_SIG_LEN];
        slh_dsa_arr.copy_from_slice(&slh_dsa);

        Ok(SuiteSignatures {
            ed25519: ed25519_arr,
            ml_dsa,
            slh_dsa: slh_dsa_arr,
        })
    }
}

/// A signature block of either profile, as it appears on ledger records.
///
/// The two shapes share no field names and each rejects unknown fields, so
/// exactly one can match a given JSON object. Which one is allowed is decided
/// by the record's `schema`, and checked again at verification.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SignatureBlock {
    /// `{"ed25519", "ml-dsa-65", "slh-dsa-128s"}` (schema 1).
    V1(Signatures),
    /// `{"ml-dsa-87"}` (schema 2).
    Cnsa2(CnsaSignatures),
}

impl SignatureBlock {
    /// The profile whose suites this block holds.
    pub fn profile(&self) -> Profile {
        match self {
            SignatureBlock::V1(_) => Profile::V1,
            SignatureBlock::Cnsa2(_) => Profile::Cnsa2,
        }
    }
}
