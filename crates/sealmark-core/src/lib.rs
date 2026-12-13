//! # sealmark-core
//!
//! Verification core for SealMark: signed, content-addressed baselines and
//! hash-chained audit ledgers.
//!
//! The crate is deliberately small and dependency-disciplined:
//!
//! * **No network.** Verification must work fully offline against pinned public keys.
//! * **No filesystem.** The core never touches the disk; the CLI layer (in the
//!   `sealmark-cli` crate) does all IO, walks scopes, and reads/writes files.
//! * **No async.**
//! * **No `unsafe`.** `#![forbid(unsafe_code)]` — the whole point of a
//!   verification core is that the audit path is exactly the code shipped.
//!
//! Data formats are versioned in the wire specs (see `docs/specs/`). The core
//! enforces strict parsing everywhere: unknown fields are rejected, so a
//! downgrade of the schema is detected rather than silently ignored.

#![forbid(unsafe_code)]

#[cfg(test)]
mod fuzz;

pub mod baseline;
pub mod canon;
pub mod cnsa;
mod drift;
pub mod error;
pub mod hash;
pub mod keyset;
pub mod ledger;
pub mod manifest;
pub mod manifest_v2;
pub mod openpgp;
pub mod profile;
pub mod signature;
pub mod time;
mod validate;

#[doc(hidden)]
pub mod testkit;

pub mod wire;

pub use baseline::Baseline;
pub use canon::{canonical, sort_entries_by_path, to_canonical_string, to_canonical_vec};
pub use cnsa::{
    CnsaKeys, CnsaPublicKey, CnsaSignatures, ML_DSA_87, ML_DSA_87_PK_LEN, ML_DSA_87_SEED_LEN,
    ML_DSA_87_SIG_LEN,
};
pub use drift::{Drift, DriftReport, MeasuredEntry, diff_entries};
pub use error::{Error, Result};
pub use hash::{
    SHA384_LEN, blake3, blake3_hex, sha3_512, sha3_512_hex, sha256, sha256_hex, sha384, sha384_hex,
};
pub use keyset::{PinnedRef, SignerRef};
pub use ledger::{
    GENESIS_PREV, LedgerKind, LedgerRecord, SCHEMA as LEDGER_SCHEMA, to_jsonl, verify_chain,
};
pub use manifest::{FileEntry, Manifest, SCHEMA as MANIFEST_SCHEMA, Scope, ScopeKind};
pub use manifest_v2::{FileEntryV2, ManifestV2, SCHEMA as MANIFEST_V2_SCHEMA};
pub use openpgp::{
    ALGO_ECDSA, ALGO_SHA256, DecodedArtifacts, OID_BRAINPOOL_P256R1, PACKET_PUBLIC_KEY,
    PACKET_SIGNATURE, Packet, PublicKey, SEC1_UNCOMPRESSED_LEN, SIG_TYPE_BINARY,
    SUBPKT_CREATION_TIME, SUBPKT_ISSUER_FINGERPRINT, SUBPKT_ISSUER_KEY_ID, SignatureInfo,
    Subpacket, V4_FINGERPRINT_LEN, VerifiedOne, armor_decode, decode_artifacts,
    decode_packet_input, full_verify, load_public_keys, load_signatures, matching_key,
    parse_packets, parse_public_key, parse_signature, parse_subpackets, quick_check,
    v4_fingerprint, verify_all,
};
pub use profile::Profile;
pub use signature::{
    ED25519_PK_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, ML_DSA_PK_LEN, ML_DSA_SEED_LEN,
    ML_DSA_SIG_LEN, SLH_DSA_PK_LEN, SLH_DSA_SIG_LEN, SLH_DSA_SK_LEN, SuiteKeys, SuitePublicKeys,
    SuiteSignatures, decode_private_key_b64, decode_public_key_b64, decode_signature_b64,
    encode_private_key_b64, encode_public_key_b64, encode_signature_b64,
};
pub use time::{now_utc_rfc3339, unix_to_rfc3339};
pub use wire::{SignatureBlock, Signatures};

#[cfg(test)]
mod testutil;
