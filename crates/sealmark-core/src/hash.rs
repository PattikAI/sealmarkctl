//! Hashing primitives.
//!
//! SealMark uses a dual hash per file and per record:
//!
//! * SHA-256 (FIPS-acceptable, Standard profile) — the cryptographic baseline.
//! * BLAKE3 (speed + algorithmic diversity) — the content-addressing hash.
//!
//! The CNSA 2.0 profile (schema 2) uses SHA-384 (FIPS 180-4) for every hash:
//! file digests, content roots, record hashes and signer fingerprints. NSA's
//! CNSA 2.0 FAQ approves SHA-384 and SHA-512 and does not approve SHA-3 for
//! general hashing, so SHA3-512 is kept only as an unused helper.

use sha2::{Digest, Sha256, Sha384};

/// Output length of SHA-384 in bytes.
pub const SHA384_LEN: usize = 48;
use sha3::Sha3_512;

/// 32-byte SHA-256 of the given bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// 48-byte SHA-384 of the given bytes (CNSA 2.0 profile).
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize().into()
}

/// Hex-encoded SHA-384.
pub fn sha384_hex(data: &[u8]) -> String {
    hex::encode(sha384(data))
}

/// 32-byte BLAKE3 of the given bytes. Used for the manifest content address.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// 64-byte SHA3-512 of the given bytes. Not used by any format: SHA-3 is not a
/// CNSA 2.0 general-purpose hash.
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
    fn sha384_matches_fips_180_vectors() {
        // FIPS 180-2 Appendix D.1 ("abc") and the empty string.
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha384_hex(b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
             274edebfe76f65fbd51ad2f14898b95b"
        );
    }

    #[test]
    fn blake3_and_sha3_512_roundtrip_hex() {
        let data = b"sealmark-test-vector";
        assert_eq!(hex::decode(blake3_hex(data)).unwrap(), blake3(data));
        assert_eq!(hex::decode(sha3_512_hex(data)).unwrap(), sha3_512(data));
    }
}
