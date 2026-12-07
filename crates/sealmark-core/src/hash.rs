//! Hashing primitives.
//!
//! SealMark uses a dual hash per file and per record:
//!
//! * SHA-256 (FIPS-acceptable, Standard profile) — the cryptographic baseline.
//! * BLAKE3 (speed + algorithmic diversity) — the content-addressing hash.
//!
//! Government mode swaps BLAKE3 for SHA3-512 (FIPS 202, Gov profile).

use sha2::{Digest as Sha2Digest, Sha256};
use sha3::{Digest as Sha3Digest, Sha3_512};

/// 32-byte SHA-256 of the given bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// 32-byte BLAKE3 of the given bytes. Used for the manifest content address.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// 64-byte SHA3-512 of the given bytes — the Gov-profile content-addressing hash.
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize().into()
}

/// Hex-encoded SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Hex-encoded BLAKE3.
pub fn blake3_hex(data: &[u8]) -> String {
    hex::encode(blake3(data))
}

/// Hex-encoded SHA3-512.
pub fn sha3_512_hex(data: &[u8]) -> String {
    hex::encode(sha3_512(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_string_matches_nist_vector() {
        // Well-known SHA-256 of the empty string.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn blake3_and_sha3_512_roundtrip_hex() {
        let data = b"sealmark-test-vector";
        assert_eq!(hex::decode(blake3_hex(data)).unwrap(), blake3(data));
        assert_eq!(hex::decode(sha3_512_hex(data)).unwrap(), sha3_512(data));
    }
}
