//! OpenPGP (RFC 9580) verification for binary-document signatures.
//!
//! This module exists so SealMark can verify vendor-signed release artifacts
//! fully offline - for example the `.sig` published alongside a release
//! archive, made by a GnuPG.org 2021 release signing key (brainpoolP256r1).
//! It implements the minimal coherent subset of the OpenPGP format needed to
//! check a V4 binary-document signature made by a V4 ECDSA key on
//! brainpoolP256r1:
//!
//! - Armor decoding (`-----BEGIN/END PGP PUBLIC KEY BLOCK-----`), and raw
//!   packet-stream parsing (legacy + modern packet headers).
//! - ECDSA public-key parsing and the V4 fingerprint
//!   (`SHA-1(0x99 || 2-octet body length || body)`, 20 bytes).
//! - Quick-check (first 2 bytes of `SHA-256(doc || version..end of hashed
//!   subpackets || 0x04 0xFF || 4-octet length)` against the 2-octet hash field).
//! - Full ECDSA verification of the SHA-256 prehash with the `ecdsa` crate
//!   (`VerifyingKey::verify_prehash`).  Quick-check alone would accept the
//!   1-in-65,536 false-accept; the full ECDSA check is the real verdict.
//!
//! Everything here is pure and offline: no IO, no time, no async. Malformed
//! input is reported through [`Error`]. Only binary-document (type 0x00)
//! signatures are accepted; text signatures and encryption keys are out of
//! scope.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

// ---- packet tags and signature/key constants ------------------------------

/// Packet tag: V4 public key.
pub const PACKET_PUBLIC_KEY: u8 = 6;
/// Packet tag: V4 signature.
pub const PACKET_SIGNATURE: u8 = 2;

/// Signature type for binary documents.
pub const SIG_TYPE_BINARY: u8 = 0x00;

/// Public-key algorithm IDs.
pub const ALGO_ECDSA: u8 = 19;

/// Hash algorithm IDs.
pub const ALGO_SHA256: u8 = 0x08;

/// Subpacket type IDs we extract by name.
pub const SUBPKT_CREATION_TIME: u8 = 2;
pub const SUBPKT_ISSUER_KEY_ID: u8 = 16;
pub const SUBPKT_ISSUER_FINGERPRINT: u8 = 33;

/// The curve OID we verify (brainpoolP256r1 = 1.3.36.3.3.2.8.1.1.7).
pub const OID_BRAINPOOL_P256R1: [u8; 9] = [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];

/// V4 fingerprint length in bytes.
pub const V4_FINGERPRINT_LEN: usize = 20;
/// SEC1 uncompressed point length for brainpoolP256r1 (0x04 || x(32) || y(32)).
pub const SEC1_UNCOMPRESSED_LEN: usize = 65;

// ---- armor -------------------------------------------------------------------

/// Decode a full OpenPGP ASCII-armored block to its binary payload.
///
/// Accepts the standard wrapper (`-----BEGIN <TYPE>-----` / `-----END <TYPE>-----`),
/// armor headers (`Key: value` lines), blank lines, and the optional CRC-24
/// integrity-check footer line (`=` + base64). Anything else is rejected.
pub fn armor_decode(data: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::Decoding("armor payload is not UTF-8".to_string()))?;
    let lines: Vec<&str> = text.lines().collect();

    let begin_idx = lines
        .iter()
        .position(|l| l.trim().starts_with("-----BEGIN "))
        .ok_or_else(|| Error::Decoding("armor: no BEGIN line found".to_string()))?;
    let begin_line = lines[begin_idx].trim();
    let begin_type = begin_line
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or_else(|| Error::Decoding("armor: malformed BEGIN line".to_string()))?;

    let tail = &lines[begin_idx + 1..];
    let end_idx = tail
        .iter()
        .position(|l| l.trim().starts_with("-----END "))
        .map(|j| begin_idx + 1 + j)
        .ok_or_else(|| Error::Decoding("armor: no END line found".to_string()))?;
    let end_line = lines[end_idx].trim();
    let end_type = end_line
        .strip_prefix("-----END ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or_else(|| Error::Decoding("armor: malformed END line".to_string()))?;
    if begin_type != end_type {
        return Err(Error::Decoding(format!(
            "armor: BEGIN type {begin_type:?} does not match END type {end_type:?}"
        )));
    }

    let mut b64 = String::new();
    for line in &lines[begin_idx + 1..end_idx] {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('=') {
            continue; // CRC-24 integrity-check footer: skipped, not verified
        }
        if l.contains(':') {
            continue; // armor headers (Version:, Comment:, ...)
        }
        b64.push_str(l);
    }
    // Defensive: keep only the alphabet and padding (defensive decode).
    let b64: String = b64
        .chars()
        .filter(|&c| matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' | '='))
        .collect();
    if b64.is_empty() {
        return Err(Error::Decoding("armor: no base64 payload".to_string()));
    }
    B64.decode(b64.as_bytes())
        .map_err(|e| Error::Decoding(format!("armor: base64: {e}")))
}

/// Decode either an ASCII-armored block or a raw packet stream into the
/// packet bytes. Detection is structural: input beginning with a `-----BEGIN`
/// line is treated as armor.
pub fn decode_packet_input(data: &[u8]) -> Result<Vec<u8>> {
    let trimmed = trim_start_whitespace(data);
    if trimmed.starts_with(b"-----BEGIN") {
        return armor_decode(data);
    }
    Ok(data.to_vec())
}

fn trim_start_whitespace(data: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < data.len()
        && (data[i] == b' ' || data[i] == b'\t' || data[i] == b'\r' || data[i] == b'\n')
    {
        i += 1;
    }
    &data[i..]
}

// ---- packet walking ----------------------------------------------------------

/// A packet's tag and body (borrowed as owned bytes, so the parser is simple).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// Parse a packet stream into its packets. Rejects indeterminate-length
/// headers, unsupported formats, and trailing or truncated data.
pub fn parse_packets(data: &[u8]) -> Result<Vec<Packet>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (tag, header_len, body_len) = parse_packet_header(data, pos)?;
        let end = pos
            .checked_add(header_len)
            .and_then(|p| p.checked_add(body_len))
            .ok_or_else(|| Error::Structure("packet stream: offset overflow".to_string()))?;
        if end > data.len() {
            return Err(Error::Structure(format!(
                "packet stream: body extends past end of input ({end} > {})",
                data.len()
            )));
        }
        out.push(Packet {
            tag,
            body: data[pos + header_len..end].to_vec(),
        });
        pos = end;
    }
    if out.is_empty() {
        return Err(Error::Structure("input contains no packets".to_string()));
    }
    Ok(out)
}

/// Returns (tag, header_len, body_len) for the packet starting at `pos`.
fn parse_packet_header(data: &[u8], pos: usize) -> Result<(u8, usize, usize)> {
    if data.len() <= pos {
        return Err(Error::Structure(
            "packet stream: truncated header".to_string(),
        ));
    }
    let b = data[pos];
    if b & 0x40 != 0 {
        // Modern OpenPGP format: bit 6 set. Tag = bits 5-0.
        let tag = b & 0x3F;
        if data.len() <= pos + 1 {
            return Err(Error::Structure(
                "packet stream: truncated length".to_string(),
            ));
        }
        let l1 = data[pos + 1];
        if l1 < 192 {
            // 1-octet length
            Ok((tag, 2, l1 as usize))
        } else if l1 < 224 {
            if data.len() <= pos + 2 {
                return Err(Error::Structure(
                    "packet stream: truncated length".to_string(),
                ));
            }
            let len = ((l1 as usize - 192) << 8) + data[pos + 2] as usize + 192;
            Ok((tag, 3, len))
        } else if l1 == 255 {
            if data.len() <= pos + 5 {
                return Err(Error::Structure(
                    "packet stream: truncated 4-octet length".to_string(),
                ));
            }
            let len = ((data[pos + 2] as usize) << 24)
                | ((data[pos + 3] as usize) << 16)
                | ((data[pos + 4] as usize) << 8)
                | data[pos + 5] as usize;
            Ok((tag, 6, len))
        } else {
            Err(Error::Structure(
                "packet stream: indeterminate/partial length not supported".to_string(),
            ))
        }
    } else {
        // Legacy format: bit 6 clear. Tag = bits 5-2; length type = bits 1-0.
        let tag = (b & 0x3C) >> 2;
        match b & 0x03 {
            0 => {
                if data.len() <= pos + 1 {
                    return Err(Error::Structure(
                        "packet stream: truncated length".to_string(),
                    ));
                }
                Ok((tag, 2, data[pos + 1] as usize))
            }
            1 => {
                if data.len() <= pos + 2 {
                    return Err(Error::Structure(
                        "packet stream: truncated length".to_string(),
                    ));
                }
                Ok((
                    tag,
                    3,
                    u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize,
                ))
            }
            2 => {
                if data.len() <= pos + 4 {
                    return Err(Error::Structure(
                        "packet stream: truncated length".to_string(),
                    ));
                }
                Ok((
                    tag,
                    5,
                    u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
                        as usize,
                ))
            }
            3 => Err(Error::Structure(
                "packet stream: indeterminate-length packet not supported".to_string(),
            )),
            _ => unreachable!(),
        }
    }
}

// ---- subpackets ----------------------------------------------------------------

/// A parsed subpacket (hashed or unhashed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subpacket {
    pub type_id: u8,
    pub critical: bool,
    pub data: Vec<u8>,
}

impl Subpacket {
    pub fn find(subpackets: &[Subpacket], type_id: u8) -> Option<&Subpacket> {
        subpackets.iter().find(|s| s.type_id == type_id)
    }
}

/// Walk a subpacket data set. `data` is exactly the bytes between the
/// 2-octet (v4) scalar count and the following 2-octet scalar count.
pub fn parse_subpackets(data: &[u8]) -> Result<Vec<Subpacket>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (len, prefix_len) = read_subpacket_length(data, pos)?;
        // The length covers the type octet, so zero is malformed.
        if len == 0 {
            return Err(Error::Structure("zero-length subpacket".to_string()));
        }
        let header_start = pos + prefix_len;
        let body_start = header_start + 1; // skip type octet
        let end = header_start.saturating_add(len);
        if end > data.len() {
            return Err(Error::Structure(
                "subpacket body extends past end of data".to_string(),
            ));
        }
        let type_byte = data[header_start];
        let critical = (type_byte & 0x80) != 0;
        let type_id = type_byte & 0x7F;
        out.push(Subpacket {
            type_id,
            critical,
            data: data[body_start..end].to_vec(),
        });
        pos = end;
    }
    Ok(out)
}

/// Read the subpacket length prefix. Returns (length_of_type_and_data, prefix_len).
fn read_subpacket_length(data: &[u8], pos: usize) -> Result<(usize, usize)> {
    if data.len() <= pos {
        return Err(Error::Structure("truncated subpacket length".to_string()));
    }
    let b = data[pos];
    if b < 192 {
        Ok((b as usize, 1))
    } else if b < 255 {
        if data.len() <= pos + 1 {
            return Err(Error::Structure("truncated subpacket length".to_string()));
        }
        Ok((((b as usize - 192) << 8) + data[pos + 1] as usize + 192, 2))
    } else {
        if data.len() <= pos + 4 {
            return Err(Error::Structure("truncated subpacket length".to_string()));
        }
        let len = ((data[pos + 1] as usize) << 24)
            | ((data[pos + 2] as usize) << 16)
            | ((data[pos + 3] as usize) << 8)
            | data[pos + 4] as usize;
        Ok((len, 5))
    }
}

// ---- V4 fingerprint ----------------------------------------------------------

/// Compute the V4 public-key fingerprint: SHA-1 over `0x99 || 2-octet BE
/// body length || body`. The 20-byte digest is the full fingerprint
/// (160 bits, the lower 160 bits of `0x99 || 2-octet length || body`).
pub fn v4_fingerprint(body: &[u8]) -> [u8; V4_FINGERPRINT_LEN] {
    let mut h = Sha1::new();
    h.update([0x99]);
    h.update((body.len() as u16).to_be_bytes());
    h.update(body);
    let digest = h.finalize();
    let mut fp = [0u8; V4_FINGERPRINT_LEN];
    fp.copy_from_slice(&digest);
    fp
}

// ---- public key --------------------------------------------------------------

/// A parsed V4 public key (tag 6) holding the subset we need for verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Version (must be 4).
    pub version: u8,
    /// Creation time, seconds since 1970-01-01T00:00:00Z (RFC 9580 5.5.2.2).
    pub created: u64,
    /// Public-key algorithm (must be 19 = ECDSA).
    pub algo: u8,
    /// Curve OID (must be brainpoolP256r1).
    pub oid: Vec<u8>,
    /// SEC1 uncompressed point, the 65-byte `0x04 || x || y` encoding.
    pub sec1: Vec<u8>,
    /// Computed V4 fingerprint (hex-free).
    pub fingerprint: [u8; V4_FINGERPRINT_LEN],
    /// Full packet body, retained so the caller can re-verify the fingerprint.
    pub body: Vec<u8>,
}

impl PublicKey {
    /// Hex-encoded fingerprint, grouped like `02F38DFF 731FF97C B039A1DA ...`.
    pub fn fingerprint_hex(&self) -> String {
        let hex = hex::encode(self.fingerprint);
        hex.to_uppercase()
    }
}

/// Parse a V4 public key packet body. Only ECDSA keys on brainpoolP256r1 are
/// accepted; anything else is a clear error.
pub fn parse_public_key(packet_body: &[u8]) -> Result<PublicKey> {
    if packet_body.len() < 6 {
        return Err(Error::KeyMaterial("public key body too short".to_string()));
    }
    let version = packet_body[0];
    if version != 4 {
        return Err(Error::KeyMaterial(format!(
            "unsupported public key version {version} (expected 4)"
        )));
    }
    let created = u32::from_be_bytes([
        packet_body[1],
        packet_body[2],
        packet_body[3],
        packet_body[4],
    ]) as u64;
    let algo = packet_body[5];
    if algo != ALGO_ECDSA {
        return Err(Error::KeyMaterial(format!(
            "unsupported public key algorithm {algo} (expected 19, ECDSA)"
        )));
    }
    // ECDSA key material: OID-size octet + OID + MPI(SEC1 point).
    let mut pos = 6;
    if pos >= packet_body.len() {
        return Err(Error::KeyMaterial(
            "public key: missing OID size".to_string(),
        ));
    }
    let oid_size = packet_body[pos] as usize;
    if oid_size == 0 || oid_size == 0xFF {
        return Err(Error::KeyMaterial(format!(
            "public key: unsupported OID size {oid_size}"
        )));
    }
    pos += 1;
    if pos + oid_size > packet_body.len() {
        return Err(Error::KeyMaterial(
            "public key: OID overruns body".to_string(),
        ));
    }
    let oid = packet_body[pos..pos + oid_size].to_vec();
    if oid != OID_BRAINPOOL_P256R1 {
        return Err(Error::KeyMaterial(format!(
            "unsupported curve OID {oid:02x?} (expected brainpoolP256r1)"
        )));
    }
    pos += oid_size;

    // MPI of the SEC1 point.
    if pos + 2 > packet_body.len() {
        return Err(Error::KeyMaterial(
            "public key: missing MPI scalar".to_string(),
        ));
    }
    let point_bits = u16::from_be_bytes([packet_body[pos], packet_body[pos + 1]]) as usize;
    pos += 2;
    let point_len_bytes = point_bits / 8 + usize::from(!point_bits.is_multiple_of(8));
    if pos + point_len_bytes > packet_body.len() {
        return Err(Error::KeyMaterial(
            "public key: SEC1 point overruns body".to_string(),
        ));
    }
    let sec1 = packet_body[pos..pos + point_len_bytes].to_vec();
    pos += point_len_bytes;
    if pos != packet_body.len() {
        return Err(Error::KeyMaterial(format!(
            "public key: {} trailing bytes after SEC1 point",
            packet_body.len() - pos
        )));
    }
    if sec1.len() != SEC1_UNCOMPRESSED_LEN || sec1[0] != 0x04 {
        return Err(Error::KeyMaterial(format!(
            "public key: unsupported SEC1 point layout ({} bytes)",
            sec1.len()
        )));
    }

    let fingerprint = v4_fingerprint(packet_body);

    Ok(PublicKey {
        version,
        created,
        algo,
        oid,
        sec1,
        fingerprint,
        body: packet_body.to_vec(),
    })
}

/// Load every V4 public key (tag 6) from a raw or armored key file.
/// Keys outside our verification scope (version != 4, algo != 19, curve !=
/// brainpoolP256r1) are skipped silently - they are inert in a mixed keyring.
/// A V4 ECDSA key outside that scope but well-formed still fails inside
/// [`parse_public_key`] only when it is malformed, which is kept loud.
pub fn load_public_keys(input: &[u8]) -> Result<Vec<PublicKey>> {
    let raw = decode_packet_input(input)?;
    let packets = parse_packets(&raw)?;
    let mut keys = Vec::new();
    for pkt in &packets {
        if pkt.tag != PACKET_PUBLIC_KEY {
            continue;
        }
        let body = &pkt.body;
        // Cheap scope filter. A body too short to even identify (< 7 bytes)
        // cannot be a V4 key we care about; skip it rather than guess.
        if body.len() < 7 {
            continue;
        }
        // Version != 4 or algo != 19: an out-of-scope V4 key, skip.
        if body[0] != 4 || body[5] != ALGO_ECDSA {
            continue;
        }
        // V4 ECDSA key: the OID must be exactly brainpoolP256r1, else skip.
        let oid_size = body[6] as usize;
        if oid_size != OID_BRAINPOOL_P256R1.len() {
            continue;
        }
        if body.len() < 7 + OID_BRAINPOOL_P256R1.len() {
            return Err(Error::KeyMaterial(
                "public key: V4 ECDSA key too short for OID".to_string(),
            ));
        }
        if body[7..7 + OID_BRAINPOOL_P256R1.len()] != OID_BRAINPOOL_P256R1 {
            continue; // different curve: out of scope
        }
        keys.push(parse_public_key(body)?);
    }
    if keys.is_empty() {
        return Err(Error::KeyMaterial(
            "no V4 ECDSA public key found in key input".to_string(),
        ));
    }
    Ok(keys)
}

// ---- signature -----------------------------------------------------------------

/// A parsed V4 signature packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub version: u8,
    pub type_id: u8,
    pub algo: u8,
    pub hash_algo: u8,
    /// Parsed hashed subpackets (in order).
    pub hashed: Vec<Subpacket>,
    /// Parsed unhashed subpackets (in order).
    pub unhashed: Vec<Subpacket>,
    /// Left 16 bits of the signed hash value.
    pub hash_field: [u8; 2],
    /// ECDSA r and s (big-endian MPI payloads, leading zeros stripped).
    pub r: Vec<u8>,
    pub s: Vec<u8>,
    /// The full packet body (retained so the quick-check can re-hash it).
    pub body: Vec<u8>,
    /// Offset within `body` where hashed subpacket data ends (exclusive).
    pub hashed_end: usize,
}

impl SignatureInfo {
    /// The hashed region: `body[0..hashed_end]`. This is exactly what the
    /// quick-check and the V4 signature procedure hash.
    pub fn hashed_region(&self) -> &[u8] {
        &self.body[..self.hashed_end]
    }

    /// Issuer fingerprint subpacket (33, hashed), if present.
    pub fn issuer_fingerprint(&self) -> Option<[u8; V4_FINGERPRINT_LEN]> {
        let sub = Subpacket::find(&self.hashed, SUBPKT_ISSUER_FINGERPRINT)?;
        if sub.data.len() != 1 + V4_FINGERPRINT_LEN || sub.data[0] != self.version {
            return None;
        }
        let mut fp = [0u8; V4_FINGERPRINT_LEN];
        fp.copy_from_slice(&sub.data[1..]);
        Some(fp)
    }

    /// Issuer key ID subpacket (16, unhashed), if present.
    pub fn issuer_key_id(&self) -> Option<[u8; 8]> {
        let sub = Subpacket::find(&self.unhashed, SUBPKT_ISSUER_KEY_ID)?;
        if sub.data.len() != 8 {
            return None;
        }
        let mut kid = [0u8; 8];
        kid.copy_from_slice(&sub.data);
        Some(kid)
    }

    /// Signature creation time (subpacket 2, hashed), if present.
    pub fn creation_time(&self) -> Option<u32> {
        let sub = Subpacket::find(&self.hashed, SUBPKT_CREATION_TIME)?;
        if sub.data.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            sub.data[0],
            sub.data[1],
            sub.data[2],
            sub.data[3],
        ]))
    }
}

/// Parse a V4 signature packet body. Version 4, binary-document type (0x00),
/// ECDSA (19), SHA-256 (0x08) are required; anything else is rejected.
pub fn parse_signature(packet_body: &[u8]) -> Result<SignatureInfo> {
    if packet_body.len() < 6 {
        return Err(Error::Structure("signature body too short".to_string()));
    }
    let version = packet_body[0];
    if version != 4 {
        return Err(Error::Structure(format!(
            "unsupported signature version {version} (expected 4)"
        )));
    }
    let type_id = packet_body[1];
    if type_id != SIG_TYPE_BINARY {
        return Err(Error::Structure(format!(
            "unsupported signature type {type_id:#04x} (expected 0x00, binary document)"
        )));
    }
    let algo = packet_body[2];
    if algo != ALGO_ECDSA {
        return Err(Error::Structure(format!(
            "unsupported signature algorithm {algo} (expected 19, ECDSA)"
        )));
    }
    let hash_algo = packet_body[3];
    if hash_algo != ALGO_SHA256 {
        return Err(Error::Structure(format!(
            "unsupported hash algorithm {hash_algo} (expected 0x08, SHA-256)"
        )));
    }

    let hashed_len = u16::from_be_bytes([packet_body[4], packet_body[5]]) as usize;
    let hashed_start = 6;
    let hashed_end = hashed_start + hashed_len;
    if hashed_end > packet_body.len() {
        return Err(Error::Structure(format!(
            "hashed subpacket length {hashed_len} overruns body ({} bytes)",
            packet_body.len()
        )));
    }
    let hashed_data = &packet_body[hashed_start..hashed_end];
    let hashed = parse_subpackets(hashed_data)?;

    let mut pos = hashed_end;
    if pos + 2 > packet_body.len() {
        return Err(Error::Structure(
            "missing unhashed length field".to_string(),
        ));
    }
    let unhashed_len = u16::from_be_bytes([packet_body[pos], packet_body[pos + 1]]) as usize;
    pos += 2;
    if pos + unhashed_len > packet_body.len() {
        return Err(Error::Structure(
            "unhashed subpacket length overruns body".to_string(),
        ));
    }
    let unhashed = parse_subpackets(&packet_body[pos..pos + unhashed_len])?;
    pos += unhashed_len;

    if pos + 2 > packet_body.len() {
        return Err(Error::Structure("missing 16-bit hash field".to_string()));
    }
    let hash_field = [packet_body[pos], packet_body[pos + 1]];
    pos += 2;

    let r = decode_mpi(packet_body, &mut pos)?;
    let s = decode_mpi(packet_body, &mut pos)?;
    if pos != packet_body.len() {
        return Err(Error::Structure(format!(
            "{} trailing bytes after signature MPIs",
            packet_body.len() - pos
        )));
    }

    Ok(SignatureInfo {
        version,
        type_id,
        algo,
        hash_algo,
        hashed,
        unhashed,
        hash_field,
        r,
        s,
        body: packet_body.to_vec(),
        hashed_end,
    })
}

/// Load every V4 signature packet from a raw or armored signature file.
pub fn load_signatures(input: &[u8]) -> Result<Vec<SignatureInfo>> {
    let raw = decode_packet_input(input)?;
    let packets = parse_packets(&raw)?;
    let mut sigs = Vec::new();
    for pkt in &packets {
        if pkt.tag == PACKET_SIGNATURE {
            sigs.push(parse_signature(&pkt.body)?);
        }
    }
    if sigs.is_empty() {
        return Err(Error::Structure(
            "no V4 ECDSA signatures found in signature input".to_string(),
        ));
    }
    Ok(sigs)
}

/// Decode one OpenPGP MPI: 2-octet bit count (BE), then the big-endian payload.
/// The payload is left-padded with zeros; we strip leading zeros but keep
/// at least one octet (an all-zeros payload is encoded as a single 0x00).
fn decode_mpi(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    if data.len() <= *pos + 1 {
        return Err(Error::Structure("truncated MPI scalar".to_string()));
    }
    let bitlen = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
    *pos += 2;
    let byte_len = bitlen / 8 + usize::from(!bitlen.is_multiple_of(8));
    if data.len() < *pos + byte_len {
        return Err(Error::Structure("truncated MPI payload".to_string()));
    }
    let payload = &data[*pos..*pos + byte_len];
    *pos += byte_len;
    let first_nonzero = payload.iter().position(|&b| b != 0);
    Ok(match first_nonzero {
        Some(i) => payload[i..].to_vec(),
        None => vec![0x00],
    })
}

/// Find the V4 public key whose fingerprint equals the signature's issuer
/// fingerprint. The unhashed Issuer Key ID subpacket, when present, must be
/// the low-order 8 bytes of the fingerprint (RFC 9580 5.2.3.35).
pub fn matching_key<'a>(keys: &'a [PublicKey], sig: &SignatureInfo) -> Result<&'a PublicKey> {
    let issuer = sig.issuer_fingerprint().ok_or_else(|| {
        Error::Structure("signature has no Issuer Fingerprint subpacket".to_string())
    })?;
    let key = keys
        .iter()
        .find(|k| k.fingerprint == issuer)
        .ok_or_else(|| {
            Error::KeyMaterial(format!(
                "no pinned key has issuer fingerprint {:02x?}",
                hex::encode(issuer)
            ))
        })?;
    if let Some(kid) = sig.issuer_key_id() {
        let low8 = &issuer[12..20];
        if kid != low8 {
            return Err(Error::Signature(format!(
                "unhashed Issuer Key ID {:02x?} != low 8 bytes of Issuer Fingerprint {:02x?}",
                hex::encode(kid),
                hex::encode(low8)
            )));
        }
    }
    Ok(key)
}

// ---- verification -------------------------------------------------------------

/// Compute the V4 binary-document prehash: SHA-256 over `doc || hashed_region || 0x04 || 0xFF || 4-octet big-endian length`.
/// This is the single source of truth for the recipe; both quick-check and full ECDSA verification use it.
fn v4_prehash(document: &[u8], sig: &SignatureInfo) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(document);
    h.update(sig.hashed_region());
    h.update([0x04, 0xFF]);
    h.update((sig.hashed_region().len() as u32).to_be_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}
/// Quick-check: is the first 2 bytes of `SHA-256(doc || sig_body[version..end of
/// hashed subpackets] || 0x04 0xFF || 4-octet big-endian length)` equal to the
/// signature's stored 2-octet hash field? This binds the signature to the
/// article's bytes without the full ECDSA check — a cheap screen, not a
/// substitute (1-in-65,536 false-accept).
pub fn quick_check(document: &[u8], sig: &SignatureInfo) -> bool {
    let digest = v4_prehash(document, sig);
    digest[..2] == sig.hash_field
}

/// Full ECDSA verification: SHA-256 the document, decode the two MPIs into
/// 32-byte field scalars, and ask `ecdsa::VerifyingKey::verify_prehash`
/// whether the signature is authentic. Only brainpoolP256r1 keys are
/// supported (the curve of the GnuPG.org release signing keys).
pub fn full_verify(document: &[u8], sig: &SignatureInfo, key: &PublicKey) -> Result<bool> {
    use ecdsa::signature::hazmat::PrehashVerifier;
    use ecdsa::{Signature as EcdsaSignature, VerifyingKey};

    let prehash = v4_prehash(document, sig);

    if sig.r.is_empty() || sig.s.is_empty() {
        return Err(Error::Signature("r and s must be non-zero".to_string()));
    }
    if sig.r.iter().all(|&b| b == 0) || sig.s.iter().all(|&b| b == 0) {
        return Err(Error::Signature("r and s must be non-zero".to_string()));
    }
    if sig.r.len() > 32 || sig.s.len() > 32 {
        return Err(Error::Signature(
            "r/s exceeds 32-byte field size".to_string(),
        ));
    }

    let key_for_verifier = VerifyingKey::<bp256::r1::BrainpoolP256r1>::from_sec1_bytes(&key.sec1)
        .map_err(|e| Error::KeyMaterial(format!("build verifying key: {e}")))?;

    let mut r_arr = [0u8; 32];
    r_arr[32 - sig.r.len()..].copy_from_slice(&sig.r);
    let mut s_arr = [0u8; 32];
    s_arr[32 - sig.s.len()..].copy_from_slice(&sig.s);

    let ecdsa_sig = EcdsaSignature::<bp256::r1::BrainpoolP256r1>::from_scalars(r_arr, s_arr)
        .map_err(|e| Error::Signature(format!("build signature: {e}")))?;

    Ok(key_for_verifier
        .verify_prehash(&prehash, &ecdsa_sig)
        .is_ok())
}

/// Everything one successful verification of one signature reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOne {
    pub issuer_fingerprint: [u8; V4_FINGERPRINT_LEN],
    pub key_created: u64,
    pub creation_time: Option<u32>,
    pub sig_version: u8,
    pub sig_type_id: u8,
    pub sig_algo: u8,
    pub sig_hash_algo: u8,
    pub hashed_subpackets: usize,
    pub unhashed_subpackets: usize,
    pub issuer_key_id: Option<[u8; 8]>,
    pub quick_ok: bool,
    pub ecdsa_ok: bool,
}

/// Keys and signatures decoded from the (possibly armored) inputs.
#[derive(Debug, Clone)]
pub struct DecodedArtifacts {
    pub keys: Vec<PublicKey>,
    pub signatures: Vec<SignatureInfo>,
}

/// Decode the key input and the signature input. The key input may be either
/// a V4 key (armor or raw); the signature input may be a V4 signature packet
/// (armor or raw).
pub fn decode_artifacts(key_input: &[u8], sig_input: &[u8]) -> Result<DecodedArtifacts> {
    Ok(DecodedArtifacts {
        keys: load_public_keys(key_input)?,
        signatures: load_signatures(sig_input)?,
    })
}

/// Verify every signature against the key set. Returns one
/// [`VerifiedOne`] per signature, in input order. Errors on:
///
/// - no pinned key matching the issuer fingerprint,
/// - the issuer key-ID mismatch,
/// - a quick-check failure,
/// - an ECDSA verification failure.
pub fn verify_all(document: &[u8], artifacts: &DecodedArtifacts) -> Result<Vec<VerifiedOne>> {
    let mut out = Vec::new();
    for sig in &artifacts.signatures {
        let key = matching_key(&artifacts.keys, sig)?;

        let quick_ok = quick_check(document, sig);
        if !quick_ok {
            return Err(Error::Signature("quick-check failed".to_string()));
        }

        let ecdsa_ok = full_verify(document, sig, key)?;
        if !ecdsa_ok {
            return Err(Error::Signature("ECDSA verification failed".to_string()));
        }

        // Also record the coarse checks purely for reporting.
        out.push(VerifiedOne {
            issuer_fingerprint: sig.issuer_fingerprint().expect("issuer verified above"),
            key_created: key.created,
            creation_time: sig.creation_time(),
            sig_version: sig.version,
            sig_type_id: sig.type_id,
            sig_algo: sig.algo,
            sig_hash_algo: sig.hash_algo,
            hashed_subpackets: sig.hashed.len(),
            unhashed_subpackets: sig.unhashed.len(),
            issuer_key_id: sig.issuer_key_id(),
            quick_ok,
            ecdsa_ok,
        });
    }
    Ok(out)
}

// ==========================================================================
// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {

    use super::*;
    use ecdsa::SigningKey;
    use ecdsa::elliptic_curve::FieldBytes;
    use sha2::{Digest, Sha256};

    const TEST_SECRET: [u8; 32] = [0x01u8; 32];
    const TEST_DOC: &[u8] = b"gpg4win-5.1.2.tar.xz";
    const TEST_CREATED: u32 = 1_700_000_000;

    type Curve = bp256::r1::BrainpoolP256r1;

    // ---- deterministic key / signature construction -----------------------

    fn signing_key() -> SigningKey<Curve> {
        SigningKey::<Curve>::from_slice(&TEST_SECRET).expect("deterministic secret key")
    }

    /// The 65-byte SEC1 uncompressed point of the deterministic test key.
    fn test_sec1() -> Vec<u8> {
        signing_key()
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// A V4 ECDSA public-key body (version 4, brainpoolP256r1).
    fn test_key_body() -> Vec<u8> {
        let payload = test_sec1();
        let mut body = Vec::new();
        body.push(4);
        body.extend_from_slice(&TEST_CREATED.to_be_bytes());
        body.push(ALGO_ECDSA);
        body.push(OID_BRAINPOOL_P256R1.len() as u8);
        body.extend_from_slice(&OID_BRAINPOOL_P256R1);
        let bitlen = (payload.len() as u16) * 8;
        body.extend_from_slice(&bitlen.to_be_bytes());
        body.extend_from_slice(&payload);
        body
    }

    /// Minimal 1-octet-prefixed subpacket encoder (test mutators stay < 192 bytes).
    fn subpacket(type_id: u8, data: &[u8]) -> Vec<u8> {
        let len = 1 + data.len();
        assert!(len < 192, "test subpacket too large for 1-octet prefix");
        let mut out = vec![len as u8];
        out.push(type_id);
        out.extend_from_slice(data);
        out
    }

    fn mpi(payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= 65535 / 8);
        let bitlen = (payload.len() as u16) * 8;
        let mut out = bitlen.to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    /// An in-memory V4 key + V4 binary-document signature pair, built
    /// exactly the way a conforming GnuPG signing run would build it.
    struct Fixture {
        doc: Vec<u8>,
        key_body: Vec<u8>,
        sig_body: Vec<u8>,
        fingerprint: [u8; V4_FINGERPRINT_LEN],
    }

    fn fixture() -> Fixture {
        let doc = TEST_DOC.to_vec();
        let signing = signing_key();
        let key_body = test_key_body();
        let fingerprint = v4_fingerprint(&key_body);

        let mut hashed = Vec::new();
        let mut fp_payload = vec![4u8]; // issuer fingerprint carries the key version
        fp_payload.extend_from_slice(&fingerprint);
        hashed.extend_from_slice(&subpacket(SUBPKT_ISSUER_FINGERPRINT, &fp_payload));
        hashed.extend_from_slice(&subpacket(
            SUBPKT_CREATION_TIME,
            &TEST_CREATED.to_be_bytes(),
        ));

        let mut unhashed = Vec::new();
        unhashed.extend_from_slice(&subpacket(SUBPKT_ISSUER_KEY_ID, &fingerprint[12..20]));

        let hashed_len = hashed.len() as u16;
        let unhashed_len = unhashed.len() as u16;
        let mut hashed_region = vec![4, SIG_TYPE_BINARY, ALGO_ECDSA, ALGO_SHA256];
        hashed_region.extend_from_slice(&hashed_len.to_be_bytes());
        hashed_region.extend_from_slice(&hashed);

        let prehash = {
            let mut h = Sha256::new();
            h.update(&doc);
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

        let mut sig_body = Vec::new();
        sig_body.extend_from_slice(&hashed_region);
        sig_body.extend_from_slice(&unhashed_len.to_be_bytes());
        sig_body.extend_from_slice(&unhashed);
        sig_body.extend_from_slice(&prehash[..2]);
        sig_body.extend_from_slice(&mpi(r_bytes.as_slice()));
        sig_body.extend_from_slice(&mpi(s_bytes.as_slice()));

        Fixture {
            doc,
            key_body,
            sig_body,
            fingerprint,
        }
    }

    fn sig_packet_bytes(sig_body: &[u8]) -> Vec<u8> {
        // Modern 1-octet-length packet header (tag 2, body < 192 bytes).
        assert!(sig_body.len() < 192);
        // 0xC2: bit7=1, bit6=1, tag = 0xC2 & 0x3F = 2 (signature)
        let mut out = vec![0xC2, sig_body.len() as u8];
        out.extend_from_slice(sig_body);
        out
    }

    fn key_packet_bytes(key_body: &[u8]) -> Vec<u8> {
        assert!(key_body.len() < 192);
        // 0xC6: bit7=1, bit6=1, tag = 0xC6 & 0x3F = 6 (public key)
        let mut out = vec![0xC6, key_body.len() as u8];
        out.extend_from_slice(key_body);
        out
    }

    /// Re-encode a packet body as legacy (bit6=0) single-octet-length packet bytes.
    fn legacy_sig_packet_bytes(sig_body: &[u8]) -> Vec<u8> {
        assert!(sig_body.len() < 256);
        let mut out = vec![0x88, sig_body.len() as u8]; // tag 2 legacy, 1-octet length
        out.extend_from_slice(sig_body);
        out
    }

    fn armor_encode(block_type: &str, body: &[u8]) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(body);
        let mut out = String::new();
        out.push_str("-----BEGIN ");
        out.push_str(block_type);
        out.push_str("-----\n");
        out.push_str("Version: GnuPG v6\n");
        out.push('\n');
        for i in (0..b64.len()).step_by(64) {
            out.push_str(&b64[i..(i + 64).min(b64.len())]);
            out.push('\n');
        }
        out.push_str("=/vKN\n");
        out.push_str("-----END ");
        out.push_str(block_type);
        out.push_str("-----\n");
        out.into_bytes()
    }

    // ---- armor -------------------------------------------------------------

    #[test]
    fn armor_decode_roundtrip() {
        let body = b"hello armor payload";
        let armored = armor_encode("PGP PUBLIC KEY BLOCK", body);
        assert_eq!(armor_decode(&armored).expect("decode"), body);
    }

    #[test]
    fn armor_roundtrip_with_long_body_and_headers() {
        // Real-world shape: 100-line 100-byte-base64 body with a CRC-24 footer.
        let body: Vec<u8> = (0..100u8).collect();
        let armored = armor_encode("PGP PUBLIC KEY BLOCK", &body);
        assert_eq!(armor_decode(&armored).expect("decode"), body);
    }

    #[test]
    fn armor_decode_skips_crc_footer_and_headers() {
        let body = b"abc";
        let mut text = String::from("-----BEGIN PGP MESSAGE-----\n");
        text.push_str("Version: GnuPG v1\n");
        text.push_str("Comment: test fixture\n");
        text.push('\n');
        let b64 = base64::engine::general_purpose::STANDARD.encode(body);
        text.push_str(&b64);
        text.push('\n');
        text.push_str("=/vKN\n");
        text.push_str("-----END PGP MESSAGE-----\n");
        let got = armor_decode(text.as_bytes()).expect("decode");
        assert_eq!(got, body);
    }

    #[test]
    fn armor_rejects_begin_end_mismatch() {
        let mut text = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n");
        text.push_str(&base64::engine::general_purpose::STANDARD.encode(b"x"));
        text.push_str("\n-----END PGP MESSAGE-----\n");
        assert!(armor_decode(text.as_bytes()).is_err());
    }

    #[test]
    fn armor_rejects_missing_begin() {
        assert!(armor_decode(b"not armor at all").is_err());
    }

    #[test]
    fn armor_rejects_bad_base64() {
        let mut text = String::from("-----BEGIN PGP MESSAGE-----\n");
        text.push_str("!!!@@@###\n");
        text.push_str("-----END PGP MESSAGE-----\n");
        assert!(armor_decode(text.as_bytes()).is_err());
    }

    #[test]
    fn decode_packet_input_detects_armor_vs_raw() {
        let raw = vec![0xCE, 0x05, 1, 2, 3, 4, 5];
        // raw passes through unchanged
        assert_eq!(decode_packet_input(&raw).expect("raw"), raw);
        // armor is decoded
        let armored = armor_encode("PGP PUBLIC KEY BLOCK", &[0xCE, 0x05, 1, 2, 3, 4, 5]);
        assert_eq!(decode_packet_input(&armored).expect("armored"), raw);
    }

    // ---- packet walking --------------------------------------------------------

    #[test]
    fn legacy_single_packet_parses() {
        // The exact shape of the real vendor .sig: tag 2, bit6=0, 1-octet length.
        let body = vec![0x04, 0x00, 0x01];
        let bytes = legacy_sig_packet_bytes(&body);
        let packets = parse_packets(&bytes).expect("parse");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].tag, PACKET_SIGNATURE);
        assert_eq!(packets[0].body, body);
    }

    #[test]
    fn modern_single_packet_parses() {
        // tag 6, 1-octet length.
        let body = vec![0x04, 0x01, 0x02, 0x03];
        let bytes = key_packet_bytes(&body);
        let packets = parse_packets(&bytes).expect("parse");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].tag, PACKET_PUBLIC_KEY);
        assert_eq!(packets[0].body, body);
    }

    #[test]
    fn multi_packet_stream_parses() {
        let body = vec![0x04; 10];
        let mut bytes = vec![];
        bytes.extend_from_slice(&key_packet_bytes(&body));
        bytes.extend_from_slice(&legacy_sig_packet_bytes(&body));
        let packets = parse_packets(&bytes).expect("parse");
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].tag, PACKET_PUBLIC_KEY);
        assert_eq!(packets[1].tag, PACKET_SIGNATURE);
    }

    #[test]
    fn truncated_stream_rejected() {
        let body = vec![0x04; 30];
        let mut bytes = key_packet_bytes(&body);
        bytes.truncate(bytes.len() - 5);
        assert!(parse_packets(&bytes).is_err());
    }

    #[test]
    fn indeterminate_length_rejected() {
        // Modern packet header with first octet 224..=254: 2-octet length header
        // would encode an indeterminate length -> reject.
        let bytes = vec![0xC8, 0xE0];
        assert!(parse_packets(&bytes).is_err());
        // Legacy 0x03 length-type -> reject.
        let bytes = vec![0x8B, 0x00];
        assert!(parse_packets(&bytes).is_err());
    }

    // ---- v4 fingerprint --------------------------------------------------------

    #[test]
    fn v4_fingerprint_known_answer() {
        let fingerprint = v4_fingerprint(&[0x04, 0x00, 0xFF]);
        assert_eq!(
            hex::encode(fingerprint).to_uppercase(),
            "7372466669D07254F7088B96804E839DB392C738"
        );
    }

    #[test]
    fn v4_fingerprint_is_20_bytes() {
        let fingerprint = v4_fingerprint(&[0xaa; 16]);
        assert_eq!(fingerprint.len(), V4_FINGERPRINT_LEN);
    }

    // ---- public key parsing --------------------------------------------------------

    #[test]
    fn key_parse_synthetic_roundtrip() {
        let body = test_key_body();
        let key = parse_public_key(&body).expect("parse");
        assert_eq!(key.version, 4);
        assert_eq!(key.created, TEST_CREATED as u64);
        assert_eq!(key.algo, ALGO_ECDSA);
        assert_eq!(key.oid, OID_BRAINPOOL_P256R1);
        assert_eq!(key.sec1, test_sec1());
        assert_eq!(key.fingerprint, v4_fingerprint(&body));
        assert_eq!(key.body, body);
    }

    #[test]
    fn key_parse_rejects_version_3() {
        let mut body = test_key_body();
        body[0] = 3;
        assert!(parse_public_key(&body).is_err());
    }

    #[test]
    fn key_parse_rejects_unsupported_algo() {
        let mut body = test_key_body();
        body[5] = 18; // P-256 ECDSA
        assert!(parse_public_key(&body).is_err());
    }

    #[test]
    fn key_parse_rejects_wrong_oid() {
        let mut body = test_key_body();
        body[7..16].copy_from_slice(&[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x02]);
        assert!(parse_public_key(&body).is_err());
    }

    #[test]
    fn key_parse_rejects_compressed_point() {
        let body = test_key_body();
        // rebuild a compressed point payload (33 bytes: 0x03 + x)
        assert_eq!(u16::from_be_bytes([body[16], body[17]]), (65 * 8) as u16);
        let mut payload = vec![0x03];
        payload.extend_from_slice(&test_sec1()[5..37]); // 1 + 32 bytes
        let mut new_body = body[..16].to_vec();
        new_body.extend_from_slice(&((payload.len() as u16) * 8).to_be_bytes());
        new_body.extend_from_slice(&payload);
        assert!(parse_public_key(&new_body).is_err());
    }

    #[test]
    fn key_parse_rejects_truncated_body() {
        let body = test_key_body();
        let truncated = &body[..10];
        assert!(parse_public_key(truncated).is_err());
    }

    #[test]
    fn key_parse_rejects_trailing_bytes() {
        let mut body = test_key_body();
        body.push(0x01);
        assert!(parse_public_key(&body).is_err());
    }

    #[test]
    fn key_parse_rejects_missing_mpi() {
        let mut body = test_key_body();
        body.truncate(18); // strips the MPI scalar + payload
        assert!(parse_public_key(&body).is_err());
    }

    // ---- signature parsing ---------------------------------------------------------

    #[test]
    fn sig_parse_synthetic_roundtrip() {
        let fixture = fixture();
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        assert_eq!(sig.version, 4);
        assert_eq!(sig.type_id, SIG_TYPE_BINARY);
        assert_eq!(sig.algo, ALGO_ECDSA);
        assert_eq!(sig.hash_algo, ALGO_SHA256);
        assert_eq!(sig.hashed.len(), 2);
        assert_eq!(sig.unhashed.len(), 1);
        assert!(sig.hashed_end > 6 && sig.hashed_end < fixture.sig_body.len());
        assert_eq!(sig.hash_field.len(), 2);
        assert!(!sig.r.is_empty() && !sig.s.is_empty());
    }

    #[test]
    fn sig_parse_rejects_version_3() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        bad[0] = 3;
        assert!(parse_signature(&bad).is_err());
    }

    #[test]
    fn sig_parse_rejects_text_document() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        bad[1] = 0x01;
        assert!(parse_signature(&bad).is_err());
    }

    #[test]
    fn sig_parse_rejects_unsupported_algo() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        bad[2] = 18; // P-256 ECDSA
        assert!(parse_signature(&bad).is_err());
    }

    #[test]
    fn sig_parse_rejects_unsupported_hash() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        bad[3] = 0x07; // RIPEMD/160? only SHA-256 in scope
        assert!(parse_signature(&bad).is_err());
    }

    #[test]
    fn sig_parse_rejects_hashed_overrun() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        // claim a hashed region larger than the body can hold
        bad[5] = 0xFF;
        bad[4] = 0xFF;
        assert!(parse_signature(&bad).is_err());
    }

    #[test]
    fn issuer_fingerprint_extracted() {
        let fixture = fixture();
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        assert_eq!(sig.issuer_fingerprint(), Some(fixture.fingerprint));
        assert_eq!(
            sig.issuer_key_id(),
            Some(fixture.fingerprint[12..20].try_into().unwrap())
        );
        assert_eq!(sig.creation_time(), Some(TEST_CREATED));
    }

    // ---- subpackets / MPI ---------------------------------------------------------

    #[test]
    fn parse_subpackets_roundtrip() {
        let mut data = Vec::new();
        data.extend_from_slice(&subpacket(SUBPKT_CREATION_TIME, &[0x01, 0x02, 0x03, 0x04]));
        data.extend_from_slice(&subpacket(SUBPKT_ISSUER_KEY_ID, &[0xAA; 8]));
        let parsed = parse_subpackets(&data).expect("parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].type_id, SUBPKT_CREATION_TIME);
        assert_eq!(parsed[0].data, vec![0x01, 0x02, 0x03, 0x04]);
        assert_eq!(parsed[1].type_id, SUBPKT_ISSUER_KEY_ID);
        assert_eq!(parsed[1].data, vec![0xAA; 8]);
    }

    #[test]
    fn parse_subpackets_rejects_truncation() {
        let mut data = subpacket(2, &[0x01, 0x02]);
        data.truncate(1); // length prefix claims more than remains
        assert!(parse_subpackets(&data).is_err());
    }

    // Found by the openpgp fuzz target: a zero length used to slice past the
    // type octet and panic.
    #[test]
    fn parse_subpackets_rejects_zero_length() {
        assert!(parse_subpackets(&[0x00]).is_err());
        assert!(parse_subpackets(&[0x00, 0x02, 0x01]).is_err());
        let mut data = subpacket(2, &[0x01]);
        data.push(0x00);
        assert!(parse_subpackets(&data).is_err());
    }

    #[test]
    fn parse_subpackets_rejects_huge_length() {
        assert!(parse_subpackets(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x02]).is_err());
    }

    #[test]
    fn decode_mpi_strips_leading_zeros() {
        let mut data = vec![0x00, 0x18]; // bitlen 24
        data.extend_from_slice(&[0x00, 0x01, 0x02]);
        let mut pos = 0usize;
        let got = decode_mpi(&data, &mut pos).expect("decode");
        assert_eq!(got, vec![0x01, 0x02]);
        assert_eq!(pos, data.len());
    }

    #[test]
    fn decode_mpi_rejects_truncation() {
        let mut data = vec![0x00, 0x40]; // bitlen 64
        data.extend_from_slice(&[0x01, 0x02]); // only 2 of 8 payload bytes
        let mut pos = 0usize;
        assert!(decode_mpi(&data, &mut pos).is_err());
    }

    // ---- quick-check --------------------------------------------------------------

    #[test]
    fn quick_check_passes_for_fixture() {
        let fixture = fixture();
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        assert!(quick_check(&fixture.doc, &sig));
    }

    #[test]
    fn quick_check_fails_for_doc_tamper() {
        let fixture = fixture();
        let mut bad = fixture.doc.clone();
        bad[0] ^= 0x01;
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        assert!(!quick_check(&bad, &sig));
    }

    #[test]
    fn quick_check_fails_for_hash_field_tamper() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        // the hash field sits at the boundary between the unhashed region and
        // the MPIs; parse the untouched body first to learn its offset
        let sig = parse_signature(&bad).expect("parse");
        let unhashed_len = u16::from_be_bytes([bad[sig.hashed_end], bad[sig.hashed_end + 1]]);
        let hash_field_idx = sig.hashed_end + 2 + unhashed_len as usize;
        bad[hash_field_idx] ^= 0xFF;
        let sig2 = parse_signature(&bad).expect("parse");
        assert!(!quick_check(&fixture.doc, &sig2));
    }

    // ---- full verification ---------------------------------------------------------

    #[test]
    fn full_verify_passes_for_fixture() {
        let fixture = fixture();
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        let key = parse_public_key(&fixture.key_body).expect("parse");
        assert!(full_verify(&fixture.doc, &sig, &key).expect("verify"));
    }

    #[test]
    fn full_verify_fails_for_doc_tamper() {
        let fixture = fixture();
        let mut bad = fixture.doc.clone();
        bad[0] ^= 0x01;
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        let key = parse_public_key(&fixture.key_body).expect("parse");
        assert!(!full_verify(&bad, &sig, &key).expect("verify"));
    }

    #[test]
    fn full_verify_fails_for_r_tamper() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        // flip one byte inside the r MPI payload (right before the final s MPI)
        // locate r MPI start: after hash field, inside MPI encoding it's easy to
        // overwrite the last two bytes of the r payload by nudging the whole body
        let sig0 = parse_signature(&bad).expect("parse");
        let unhashed_len = u16::from_be_bytes([bad[sig0.hashed_end], bad[sig0.hashed_end + 1]]);
        let hash_field_start = sig0.hashed_end + 2 + unhashed_len as usize;
        let mpi_start = hash_field_start + 2;
        let r_bitlen = u16::from_be_bytes([bad[mpi_start], bad[mpi_start + 1]]);
        // flip the last byte of the r payload (deterministically derived from bitlen)
        let r_payload_end =
            mpi_start + 2 + (r_bitlen as usize / 8 + usize::from(!r_bitlen.is_multiple_of(8)));
        bad[r_payload_end - 1] ^= 0xFF;
        let sig = parse_signature(&bad).expect("parse");
        let key = parse_public_key(&fixture.key_body).expect("parse");
        assert!(!full_verify(&fixture.doc, &sig, &key).expect("verify"));
    }

    #[test]
    fn full_verify_fails_for_wrong_key() {
        let fixture = fixture();
        // second, different key
        let other = SigningKey::<Curve>::from_slice(&[0x02u8; 32]).unwrap();
        let sec1 = other
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let mut other_body = vec![4u8];
        other_body.extend_from_slice(&TEST_CREATED.to_be_bytes());
        other_body.push(ALGO_ECDSA);
        other_body.push(OID_BRAINPOOL_P256R1.len() as u8);
        other_body.extend_from_slice(&OID_BRAINPOOL_P256R1);
        other_body.extend_from_slice(&((sec1.len() as u16) * 8).to_be_bytes());
        other_body.extend_from_slice(&sec1);
        let other_key = parse_public_key(&other_body).expect("parse");

        let sig = parse_signature(&fixture.sig_body).expect("parse");
        assert!(!full_verify(&fixture.doc, &sig, &other_key).expect("verify"));
    }

    // ---- issuer matching ------------------------------------------------------------

    #[test]
    fn matching_key_ok() {
        let fixture = fixture();
        let key = parse_public_key(&fixture.key_body).expect("parse");
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        let keys = vec![key.clone()];
        let found = matching_key(&keys, &sig).expect("match");
        assert_eq!(found.fingerprint, sig.issuer_fingerprint().unwrap());
    }

    #[test]
    fn matching_key_fails_for_unmatched_issuer() {
        let fixture = fixture();
        // different key set that cannot match the signature: flip one byte of
        // the SEC1 payload (offset 18..), keeping the key parseable
        let mut other_body = test_key_body();
        other_body[18 + 5] ^= 0xFF;
        let other = parse_public_key(&other_body)
            .expect("flipped-key must still parse (different key, same layout)");
        let keys = vec![other];
        let sig = parse_signature(&fixture.sig_body).expect("parse");
        let err = matching_key(&keys, &sig).unwrap_err();
        assert!(err.to_string().contains("no pinned key"));
    }

    #[test]
    fn matching_key_rejects_issuer_key_id_mismatch() {
        let fixture = fixture();
        // re-build signature with a corrupted unhashed key ID, keeping the hashed
        // region valid (the hashed region does not cover unhashed bytes)
        let sig0 = parse_signature(&fixture.sig_body).expect("parse");
        let unhashed_start = sig0.hashed_end + 2;
        let mut bad = fixture.sig_body.clone();
        // the subpacket layout is [len][type][data...]; flip a key-ID payload octet
        bad[unhashed_start + 2] ^= 0xFF;
        let sig = parse_signature(&bad).expect("parse");
        let key = parse_public_key(&fixture.key_body).expect("parse");
        let err = matching_key(&[key], &sig).unwrap_err();
        assert!(err.to_string().contains("Issuer Key ID"));
    }

    // ---- decode_artifacts / verify_all ------------------------------------------------

    #[test]
    fn decode_and_verify_all_roundtrip() {
        let fixture = fixture();
        let artifacts = decode_artifacts(
            &armor_encode("PGP PUBLIC KEY BLOCK", &key_packet_bytes(&fixture.key_body)),
            &sig_packet_bytes(&fixture.sig_body),
        )
        .expect("decode");
        assert_eq!(artifacts.keys.len(), 1);
        assert_eq!(artifacts.signatures.len(), 1);
        let report = verify_all(&fixture.doc, &artifacts).expect("verify");
        assert_eq!(report.len(), 1);
        assert!(report[0].quick_ok);
        assert!(report[0].ecdsa_ok);
        assert_eq!(report[0].issuer_fingerprint, fixture.fingerprint);
        assert_eq!(
            report[0].issuer_key_id,
            Some(fixture.fingerprint[12..20].try_into().unwrap())
        );
        assert_eq!(report[0].creation_time, Some(TEST_CREATED));
        assert_eq!(report[0].hashed_subpackets, 2);
        assert_eq!(report[0].unhashed_subpackets, 1);
    }

    #[test]
    fn verify_all_fails_for_doc_tamper() {
        let fixture = fixture();
        let mut bad = fixture.doc.clone();
        bad[0] ^= 0x01;
        let artifacts = decode_artifacts(
            &armor_encode("PGP PUBLIC KEY BLOCK", &key_packet_bytes(&fixture.key_body)),
            &sig_packet_bytes(&fixture.sig_body),
        )
        .expect("decode");
        let err = verify_all(&bad, &artifacts).unwrap_err();
        assert!(err.to_string().contains("quick-check"));
    }

    #[test]
    fn verify_all_fails_for_ecdsa_tamper() {
        let fixture = fixture();
        let mut bad = fixture.sig_body.clone();
        let sig0 = parse_signature(&bad).expect("parse");
        let unhashed_len = u16::from_be_bytes([bad[sig0.hashed_end], bad[sig0.hashed_end + 1]]);
        let hash_field_start = sig0.hashed_end + 2 + unhashed_len as usize;
        let mpi_start = hash_field_start + 2;
        let r_bitlen = u16::from_be_bytes([bad[mpi_start], bad[mpi_start + 1]]);
        let r_payload_end =
            mpi_start + 2 + (r_bitlen as usize / 8 + usize::from(!r_bitlen.is_multiple_of(8)));
        bad[r_payload_end - 1] ^= 0xFF;
        let artifacts = decode_artifacts(
            &armor_encode("PGP PUBLIC KEY BLOCK", &key_packet_bytes(&fixture.key_body)),
            &sig_packet_bytes(&bad),
        )
        .expect("decode");
        let err = verify_all(&fixture.doc, &artifacts).unwrap_err();
        assert!(err.to_string().contains("ECDSA"));
    }

    #[test]
    fn verify_all_fails_for_unmatched_issuer() {
        let fixture = fixture();
        // different pinned key that cannot match the signature
        let other_body = {
            let other = SigningKey::<Curve>::from_slice(&[0x02u8; 32]).unwrap();
            let sec1 = other
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            let mut body = vec![4u8];
            body.extend_from_slice(&TEST_CREATED.to_be_bytes());
            body.push(ALGO_ECDSA);
            body.push(OID_BRAINPOOL_P256R1.len() as u8);
            body.extend_from_slice(&OID_BRAINPOOL_P256R1);
            body.extend_from_slice(&((sec1.len() as u16) * 8).to_be_bytes());
            body.extend_from_slice(&sec1);
            body
        };
        let artifacts = decode_artifacts(
            &armor_encode("PGP PUBLIC KEY BLOCK", &key_packet_bytes(&other_body)),
            &sig_packet_bytes(&fixture.sig_body),
        )
        .expect("decode");
        assert!(verify_all(&fixture.doc, &artifacts).is_err());
    }

    #[test]
    fn verify_all_rejects_unmatched_key_data_set() {
        let fixture = fixture();
        // key + sig from two independent fixture runs: fingerprints differ
        let other_key_body = {
            let other = SigningKey::<Curve>::from_slice(&[0x02u8; 32]).unwrap();
            let sec1 = other
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            let mut body = vec![4u8];
            body.extend_from_slice(&TEST_CREATED.to_be_bytes());
            body.push(ALGO_ECDSA);
            body.push(OID_BRAINPOOL_P256R1.len() as u8);
            body.extend_from_slice(&OID_BRAINPOOL_P256R1);
            body.extend_from_slice(&((sec1.len() as u16) * 8).to_be_bytes());
            body.extend_from_slice(&sec1);
            body
        };
        let artifacts = decode_artifacts(
            &armor_encode("PGP PUBLIC KEY BLOCK", &key_packet_bytes(&other_key_body)),
            &legacy_sig_packet_bytes(&fixture.sig_body),
        )
        .expect("decode");
        assert!(verify_all(&fixture.doc, &artifacts).is_err());
    }

    // ---- armor + raw integration -------------------------------------------------

    #[test]
    fn raw_key_and_armored_key_both_load() {
        let fixture = fixture();
        let raw_key_bytes = key_packet_bytes(&fixture.key_body);
        let armored_key = armor_encode("PGP PUBLIC KEY BLOCK", &raw_key_bytes);

        let raw = load_public_keys(&raw_key_bytes).expect("raw load");
        let armored = load_public_keys(&armored_key).expect("armored load");
        assert_eq!(raw.len(), 1);
        assert_eq!(armored.len(), 1);
        assert_eq!(raw[0].fingerprint, armored[0].fingerprint);
    }

    #[test]
    fn empty_input_rejected() {
        assert!(load_public_keys(b"").is_err());
        assert!(load_signatures(b"").is_err());
        assert!(parse_packets(b"").is_err());
    }

    #[test]
    fn trailing_packet_missing_body_rejected() {
        // tag 6, 2-octet length header encoding a 200-byte body, but only 10 bytes present
        let mut bytes = vec![0xC6, 0xC0, 0x08];
        bytes.extend_from_slice(&[0x00; 10]);
        assert!(parse_packets(&bytes).is_err());
    }

    #[test]
    fn modern_packet_header_2_octet_length_parses() {
        // tag 6, 2-octet length header encoding 200-byte body
        let body = vec![0xAB; 200];
        let mut bytes = vec![0xC6, 192u8, 8u8];
        bytes.extend_from_slice(&body);
        let packets = parse_packets(&bytes).expect("parse");
        assert_eq!(packets[0].body, body);
    }

    #[test]
    fn modern_packet_header_5_octet_length_parses() {
        let body = vec![0xAB; 300];
        let mut bytes = vec![0xC6, 0xFF];
        bytes.extend_from_slice(&(300u32).to_be_bytes());
        bytes.extend_from_slice(&body);
        let packets = parse_packets(&bytes).expect("parse");
        assert_eq!(packets[0].body, body);
    }

    #[test]
    fn key_fingerprint_matches_sig_fingerprint_after_load() {
        let key_body = test_key_body();
        let sig = parse_signature(&fixture().sig_body).expect("parse");
        let key = parse_public_key(&key_body).expect("parse");
        // same key body -> same fingerprint
        assert_eq!(key.fingerprint, sig.issuer_fingerprint().unwrap());
    }

    #[test]
    fn sec1_point_is_65_bytes() {
        assert_eq!(test_sec1().len(), 65);
        assert_eq!(test_sec1()[0], 0x04);
    }
}
