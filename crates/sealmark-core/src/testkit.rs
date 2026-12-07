//! Hidden fixture helpers shared by cross-crate integration tests.
//!
//! Not part of the supported API surface: the shapes here are fixed by the
//! CLI integration tests, not by the published wire format. Constructing a
//! fixture from a deterministic secret keeps runs reproducible.
//!
//! Everything produced here is offline and deterministic: a fixed 32-byte
//! secret key, fixed creation times, and RFC 6979 deterministic signing.

use ecdsa::SigningKey;
use ecdsa::elliptic_curve::FieldBytes;
use sha2::{Digest as Sha2Digest, Sha256};

use crate::openpgp::{
    ALGO_ECDSA, ALGO_SHA256, OID_BRAINPOOL_P256R1, PACKET_PUBLIC_KEY, PACKET_SIGNATURE,
    SIG_TYPE_BINARY, SUBPKT_CREATION_TIME, SUBPKT_ISSUER_FINGERPRINT, SUBPKT_ISSUER_KEY_ID,
    V4_FINGERPRINT_LEN, v4_fingerprint,
};

type Curve = bp256::r1::BrainpoolP256r1;

/// Deterministic 32-byte secret used for the fixture key.
pub const TEST_SECRET: [u8; 32] = [0x01u8; 32];

/// Default creation timestamp stamped into the fixture key
/// (2023-11-14T22:13:20Z).
pub const TEST_CREATED: u32 = 1_700_000_000;

/// A fully built deterministic fixture: raw (un-armored) V4 packets plus the
/// document they cover.
///
/// The same construction the core test suite uses internally, exposed so
/// integration tests in other crates can exercise the real verification path
/// without shelling out to an auxiliary tool.
pub struct Fixture {
    /// The document bytes (in-memory; tests write them to disk).
    pub doc: Vec<u8>,
    /// Raw modern-header V4 public-key packet bytes.
    pub key_packet: Vec<u8>,
    /// Raw modern-header V4 binary-document signature packet bytes.
    pub sig_packet: Vec<u8>,
    /// V4 fingerprint of the fixture key (SHA-1 over the key body).
    pub fingerprint: [u8; V4_FINGERPRINT_LEN],
    /// Creation time stamped in the key.
    pub created: u32,
}

/// Build a fixture over `doc` with the default creation time.
pub fn fixture(doc: &[u8]) -> Fixture {
    fixture_with(doc, TEST_CREATED)
}

/// Build a fixture over `doc` with a tunable key creation time.
pub fn fixture_with(doc: &[u8], created: u32) -> Fixture {
    fixture_with_secret(doc, created, TEST_SECRET)
}

/// Build a fixture over `doc` with a tunable key creation time and a custom
/// secret key (used to construct foreign-issuer fixtures).
pub fn fixture_with_secret(doc: &[u8], created: u32, secret: [u8; 32]) -> Fixture {
    let signing = SigningKey::<Curve>::from_slice(&secret).expect("deterministic secret key");

    // ---- V4 public-key body --------------------------------------------
    let sec1 = signing
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();

    let mut key_body = Vec::new();
    key_body.push(4); // version
    key_body.extend_from_slice(&created.to_be_bytes());
    key_body.push(ALGO_ECDSA);
    key_body.push(OID_BRAINPOOL_P256R1.len() as u8);
    key_body.extend_from_slice(&OID_BRAINPOOL_P256R1);
    let bitlen = (sec1.len() as u16) * 8;
    key_body.extend_from_slice(&bitlen.to_be_bytes());
    key_body.extend_from_slice(&sec1);

    let fingerprint = v4_fingerprint(&key_body);

    // ---- V4 signature body ----------------------------------------------
    let mut fp_payload = vec![4u8]; // Issuer Fingerprint subpacket carries the version
    fp_payload.extend_from_slice(&fingerprint);

    let mut hashed = Vec::new();
    hashed.extend_from_slice(&subpacket(SUBPKT_ISSUER_FINGERPRINT, &fp_payload));
    hashed.extend_from_slice(&subpacket(SUBPKT_CREATION_TIME, &created.to_be_bytes()));

    let mut unhashed = Vec::new();
    unhashed.extend_from_slice(&subpacket(SUBPKT_ISSUER_KEY_ID, &fingerprint[12..20]));

    let hashed_len = hashed.len() as u16;
    let unhashed_len = unhashed.len() as u16;

    let mut hashed_region = vec![4, SIG_TYPE_BINARY, ALGO_ECDSA, ALGO_SHA256];
    hashed_region.extend_from_slice(&hashed_len.to_be_bytes());
    hashed_region.extend_from_slice(&hashed);

    // RFC 9580 5.2.4: SHA-256(doc || hashed_region || 0x04 || 0xFF || len).
    let prehash = {
        let mut h = Sha256::new();
        h.update(doc);
        h.update(&hashed_region);
        h.update([0x04, 0xFF]);
        h.update((hashed_region.len() as u32).to_be_bytes());
        h.finalize()
    };

    let (ecdsa_sig, _recovery_id) = ecdsa::hazmat::sign_prehashed_rfc6979::<Curve, Sha256>(
        signing.as_nonzero_scalar(),
        prehash.as_slice(),
        b"",
    );

    let (r, s) = ecdsa_sig.split_scalars();
    let r_bytes: FieldBytes<Curve> = r.into();
    let s_bytes: FieldBytes<Curve> = s.into();

    let mut sig_body = hashed_region.clone();
    sig_body.extend_from_slice(&unhashed_len.to_be_bytes());
    sig_body.extend_from_slice(&unhashed);
    sig_body.extend_from_slice(&prehash[..2]);
    sig_body.extend_from_slice(&mpi(r_bytes.as_slice()));
    sig_body.extend_from_slice(&mpi(s_bytes.as_slice()));

    Fixture {
        doc: doc.to_vec(),
        key_packet: packet(PACKET_PUBLIC_KEY, &key_body),
        sig_packet: packet(PACKET_SIGNATURE, &sig_body),
        fingerprint,
        created,
    }
}

/// Minimal 1-octet-prefixed subpacket encoder (fixture lengths stay < 192).
fn subpacket(type_id: u8, data: &[u8]) -> Vec<u8> {
    let len = 1 + data.len();
    assert!(len < 192, "fixture subpacket too large for 1-octet prefix");
    let mut out = vec![len as u8, type_id];
    out.extend_from_slice(data);
    out
}

fn mpi(payload: &[u8]) -> Vec<u8> {
    let bitlen = (payload.len() as u16) * 8;
    let mut out = bitlen.to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// Wrap a body in a modern-header 1-octet-length packet (lengths < 192).
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() < 192);
    let mut out = Vec::new();
    out.push(0xC0 | tag);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}
