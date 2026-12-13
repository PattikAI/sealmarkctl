//! Hash-chained, append-only audit ledger.
//!
//! The ledger is a JSONL file (one record per line, `.ledger` extension in the
//! filesystem layout used by the CLI). Each line is a self-contained record:
//!
//! ```json
//! {
//!   "schema": 1,
//!   "type": "ledger",
//!   "seq": 0,
//!   "time": "2027-01-01T00:00:00Z",
//!   "kind": "genesis",
//!   "payload": { "ledger_id": "example", "signer_fingerprint": "..." },
//!   "prev": "000…000",                      // 64 zeros for seq 0
//!   "hash": "<sha256 hex of canonical record-minus-hash>",
//!   "signatures": { "ed25519": "...", "ml-dsa-65": "...", "slh-dsa-128s": "..." }
//! }
//! ```
//!
//! Record kinds:
//!
//! * `genesis` — exactly one per ledger (seq 0, zero-padded `prev`). Carries a
//!   triple-suite signature anchored at the chain root.
//! * `event` — unsigned operational entry. Cheap to append; tamper-EVIDENT
//!   through the chain linkage (any edit to an earlier record breaks the
//!   `prev`/`hash` link of every later record).
//! * `checkpoint` — triple-suite signed at configurable intervals and on every
//!   baseline change (FR-0302). Carries a `baseline_root` when the checkpoint
//!   records a baseline change.
//!
//! The hash commits to the record content (schema, type, seq, time, kind,
//! payload, prev) but NOT to `hash` or `signatures` — the signatures are
//! evidence over the stored hash, not part of the chain.
//!
//! The `schema` number picks the [`Profile`] for the whole chain:
//!
//! * schema 1: SHA-256 record hashes, triple-suite signatures
//!   (`docs/specs/ledger-v1.md`).
//! * schema 2 (CNSA 2.0): SHA-384 record hashes, ML-DSA-87 signatures, and
//!   48-byte fingerprints and baseline roots (`docs/specs/ledger-v2.md`).
//!
//! A chain never mixes profiles: every record must carry the genesis schema.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canon::canonical;
use crate::error::{Error, Result};
use crate::hash;
use crate::keyset::{PinnedRef, SignerRef};
use crate::profile::Profile;
use crate::validate;
use crate::wire::SignatureBlock;

/// Schema number of the v1 ledger format. Schema 2 is [`Profile::Cnsa2`].
pub const SCHEMA: u32 = 1;

/// Ledger JSON `type` value.
pub const TYPE: &str = "ledger";

/// The 64-zero-padded `prev` of a v1 genesis record (see [`genesis_prev`]).
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Byte length of record hashes, fingerprints and baseline roots in a profile.
pub fn digest_len(profile: Profile) -> usize {
    match profile {
        Profile::V1 => 32,
        Profile::Cnsa2 => hash::SHA384_LEN,
    }
}

/// The all-zero `prev` of a genesis record in a profile.
pub fn genesis_prev(profile: Profile) -> String {
    "0".repeat(digest_len(profile) * 2)
}

/// Hash canonical record content with the profile's record hash.
fn record_digest(profile: Profile, content: &[u8]) -> Vec<u8> {
    match profile {
        Profile::V1 => hash::sha256(content).to_vec(),
        Profile::Cnsa2 => hash::sha384(content).to_vec(),
    }
}

/// Ledger record `kind` values.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LedgerKind {
    Genesis,
    Event,
    Checkpoint,
}

impl LedgerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            LedgerKind::Genesis => "genesis",
            LedgerKind::Event => "event",
            LedgerKind::Checkpoint => "checkpoint",
        }
    }
}

/// One record in the ledger.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LedgerRecord {
    /// Schema version: 1 (v1) or 2 (CNSA 2.0).
    pub schema: u32,
    /// Record type (must be `"ledger"`).
    #[serde(rename = "type")]
    pub r#type: String,
    /// Monotone sequence number (0-based; genesis = 0).
    pub seq: u64,
    /// Record time, RFC 3339 UTC.
    pub time: String,
    /// Record kind.
    pub kind: LedgerKind,
    /// Per-kind payload. Shapes:
    /// * genesis: `{ledger_id, signer_fingerprint}` (both required)
    /// * event:   `{subject, detail}` (both required)
    /// * checkpoint: `{subject, detail, baseline_root}` (`baseline_root` is
    ///   `null` or a 64-hex string)
    pub payload: Value,
    /// The previous record's stored hash (all zeros for seq 0).
    pub prev: String,
    /// Hash of the canonical record content (minus `hash` and `signatures`),
    /// lowercase hex: SHA-256 in schema 1, SHA-384 in schema 2.
    pub hash: String,
    /// Signatures over the raw stored hash bytes, in the profile's suites.
    ///
    /// Present on genesis and checkpoint records; absent on events.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signatures: Option<SignatureBlock>,
}

/// The record content as a canonical JSON value (everything except `hash`
/// and `signatures`).
fn content_value(record: &LedgerRecord) -> Value {
    canonical(vec![
        ("schema", Value::from(record.schema)),
        ("type", Value::from(record.r#type.as_str())),
        ("seq", Value::from(record.seq)),
        ("time", Value::from(record.time.as_str())),
        ("kind", Value::from(record.kind.as_str())),
        ("payload", record.payload.clone()),
        ("prev", Value::from(record.prev.as_str())),
    ])
}

/// Hash (raw bytes) of the canonical record content, in the record's profile.
fn content_hash(record: &LedgerRecord) -> Result<Vec<u8>> {
    use crate::canon::to_canonical_vec;
    let profile = Profile::from_schema(record.schema)?;
    let content = content_value(record);
    Ok(record_digest(profile, &to_canonical_vec(&content)))
}

/// Validate the payload against its declared kind.
fn validate_payload(record: &LedgerRecord, profile: Profile) -> Result<()> {
    let len = digest_len(profile);
    let obj = record
        .payload
        .as_object()
        .ok_or_else(|| Error::Structure("payload: must be an object".into()))?;

    let get_str = |key: &str| -> Result<&str> {
        match obj.get(key) {
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(Error::Structure(format!("payload.{key}: must be a string"))),
            None => Err(Error::Structure(format!("payload.{key}: missing"))),
        }
    };

    match record.kind {
        LedgerKind::Genesis => {
            let allowed = ["ledger_id", "signer_fingerprint"];
            // Unknown keys are rejected; required keys must be present.
            for key in obj.keys() {
                if !allowed.contains(&key.as_str()) {
                    return Err(Error::Structure(format!(
                        "payload: unexpected key {key:?} for genesis record"
                    )));
                }
            }
            let ledger_id = get_str("ledger_id")?;
            if ledger_id.is_empty() {
                return Err(Error::Structure("payload.ledger_id: empty".into()));
            }
            let fp = get_str("signer_fingerprint")?;
            validate::lower_hex(fp, len, "payload.signer_fingerprint")?;
        }
        LedgerKind::Event => {
            let allowed = ["subject", "detail"];
            for key in obj.keys() {
                if !allowed.contains(&key.as_str()) {
                    return Err(Error::Structure(format!(
                        "payload: unexpected key {key:?} for event record"
                    )));
                }
            }
            let subject = get_str("subject")?;
            if subject.is_empty() {
                return Err(Error::Structure("payload.subject: empty".into()));
            }
            get_str("detail")?;
        }
        LedgerKind::Checkpoint => {
            let allowed = ["subject", "detail", "baseline_root"];
            for key in obj.keys() {
                if !allowed.contains(&key.as_str()) {
                    return Err(Error::Structure(format!(
                        "payload: unexpected key {key:?} for checkpoint record"
                    )));
                }
            }
            let subject = get_str("subject")?;
            if subject.is_empty() {
                return Err(Error::Structure("payload.subject: empty".into()));
            }
            get_str("detail")?;
            match obj.get("baseline_root") {
                Some(Value::Null) => {}
                Some(Value::String(s)) => validate::lower_hex(s, len, "payload.baseline_root")?,
                Some(_) => {
                    return Err(Error::Structure(
                        "payload.baseline_root: must be null or a hex string".into(),
                    ));
                }
                None => {
                    return Err(Error::Structure(
                        "payload.baseline_root: missing (must be null or a hex string)".into(),
                    ));
                }
            }
        }
    }

    Ok(())
}

impl LedgerRecord {
    /// Build the genesis record (seq 0).
    ///
    /// The keys pick the chain's profile: v1 keys start a schema 1 ledger,
    /// CNSA 2.0 keys a schema 2 ledger.
    pub fn genesis<'a>(
        ledger_id: &str,
        time: &str,
        keys: impl Into<SignerRef<'a>>,
    ) -> Result<Self> {
        let keys = keys.into();
        let profile = keys.profile();
        validate::label(ledger_id, "ledger_id")?;
        validate::rfc3339_utc(time, "time")?;

        let fingerprint = keys.fingerprint()?;
        let payload = serde_json::json!({
            "ledger_id": ledger_id,
            "signer_fingerprint": fingerprint,
        });

        let mut record = Self {
            schema: profile.schema(),
            r#type: TYPE.to_string(),
            seq: 0,
            time: time.to_string(),
            kind: LedgerKind::Genesis,
            payload,
            prev: genesis_prev(profile),
            hash: String::new(),
            signatures: None,
        };

        let hash_bytes = content_hash(&record)?;
        record.hash = hex::encode(&hash_bytes);

        // Sign the raw stored hash bytes (the same bytes all signed records cover).
        record.signatures = Some(keys.sign(&hash_bytes)?);

        Ok(record)
    }

    /// Build an event record linked to `prev` (whose chain must already verify).
    pub fn event(prev: &LedgerRecord, time: &str, subject: &str, detail: &str) -> Result<Self> {
        if subject.is_empty() {
            return Err(Error::Structure("subject: empty".into()));
        }
        validate::rfc3339_utc(time, "time")?;

        let seq = next_seq(prev)?;
        let payload = serde_json::json!({
            "subject": subject,
            "detail": detail,
        });

        let mut record = Self {
            schema: prev.schema,
            r#type: TYPE.to_string(),
            seq,
            time: time.to_string(),
            kind: LedgerKind::Event,
            payload,
            prev: prev.hash.clone(),
            hash: String::new(),
            signatures: None,
        };

        record.hash = hex::encode(content_hash(&record)?);

        Ok(record)
    }

    /// Build a signed checkpoint record linked to `prev`.
    ///
    /// The keys must be of the chain's profile, and `baseline_root` (when
    /// given) must be a root of that profile's width.
    pub fn checkpoint<'a>(
        prev: &LedgerRecord,
        time: &str,
        subject: &str,
        detail: &str,
        baseline_root: Option<&str>,
        keys: impl Into<SignerRef<'a>>,
    ) -> Result<Self> {
        let keys = keys.into();
        let profile = Profile::from_schema(prev.schema)?;
        keys.profile().expect(profile, "ledger")?;
        if subject.is_empty() {
            return Err(Error::Structure("subject: empty".into()));
        }
        validate::rfc3339_utc(time, "time")?;
        if let Some(root) = baseline_root {
            validate::lower_hex(root, digest_len(profile), "baseline_root")?;
        }

        let seq = next_seq(prev)?;
        let payload = serde_json::json!({
            "subject": subject,
            "detail": detail,
            "baseline_root": baseline_root,
        });

        let mut record = Self {
            schema: prev.schema,
            r#type: TYPE.to_string(),
            seq,
            time: time.to_string(),
            kind: LedgerKind::Checkpoint,
            payload,
            prev: prev.hash.clone(),
            hash: String::new(),
            signatures: None,
        };

        let hash_bytes = content_hash(&record)?;
        record.hash = hex::encode(&hash_bytes);
        record.signatures = Some(keys.sign(&hash_bytes)?);

        Ok(record)
    }

    /// The record's stored hash as raw bytes.
    pub fn stored_hash_bytes(&self) -> Result<Vec<u8>> {
        let len = digest_len(self.profile()?);
        let bytes = hex::decode(&self.hash).map_err(|e| Error::Decoding(format!("hash: {e}")))?;
        if bytes.len() != len {
            return Err(Error::Structure(format!(
                "hash: expected {len} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// The profile named by this record's `schema`.
    pub fn profile(&self) -> Result<Profile> {
        Profile::from_schema(self.schema)
    }

    /// Verify this record's internal integrity: schema/type, payload shape,
    /// time, root linkage to previous record (given), hash recomputation.
    pub fn verify_record(&self, prev: Option<&LedgerRecord>) -> Result<()> {
        let profile = self.profile()?;
        if let Some(p) = prev
            && p.schema != self.schema
        {
            return Err(Error::Ledger(format!(
                "seq {}: schema {} differs from the chain's schema {}",
                self.seq, self.schema, p.schema
            )));
        }
        if self.r#type != TYPE {
            return Err(Error::Structure(format!(
                "type: expected {TYPE:?}, got {:?}",
                self.r#type
            )));
        }
        validate::rfc3339_utc(&self.time, "time")?;
        validate::lower_hex(&self.prev, digest_len(profile), "prev")?;
        validate::lower_hex(&self.hash, digest_len(profile), "hash")?;
        if let Some(sigs) = &self.signatures
            && sigs.profile() != profile
        {
            return Err(Error::Structure(format!(
                "signatures: profile {} block on a schema {} record",
                sigs.profile(),
                self.schema
            )));
        }

        // kind/seq invariants.
        match self.kind {
            LedgerKind::Genesis => {
                if self.seq != 0 {
                    return Err(Error::Structure(format!(
                        "genesis record must have seq 0, got {}",
                        self.seq
                    )));
                }
                if self.prev != genesis_prev(profile) {
                    return Err(Error::Structure(
                        "genesis record must have an all-zero prev".into(),
                    ));
                }
                if self.signatures.is_none() {
                    return Err(Error::Structure(
                        "genesis record must carry signatures".into(),
                    ));
                }
            }
            LedgerKind::Event => {
                if self.seq == 0 {
                    return Err(Error::Structure("event record must not have seq 0".into()));
                }
                if self.signatures.is_some() {
                    return Err(Error::Structure(
                        "event record must not carry signatures".into(),
                    ));
                }
            }
            LedgerKind::Checkpoint => {
                if self.seq == 0 {
                    return Err(Error::Structure(
                        "checkpoint record must not have seq 0".into(),
                    ));
                }
                if self.signatures.is_none() {
                    return Err(Error::Structure(
                        "checkpoint record must carry signatures".into(),
                    ));
                }
            }
        }

        // Payload validation.
        validate_payload(self, profile)?;

        // Linkage.
        match (self.seq, prev) {
            (0, None) => {}
            (n, Some(p)) if n == p.seq.saturating_add(1) => {
                if self.prev != p.hash {
                    return Err(Error::Ledger(format!(
                        "seq {}: prev mismatch (stored {:?}, expected previous hash {:?})",
                        self.seq, self.prev, p.hash
                    )));
                }
            }
            (0, Some(_)) => {
                return Err(Error::Ledger(
                    "seq 0 genesis must be the first record (no previous)".into(),
                ));
            }
            (_, None) => {
                return Err(Error::Ledger(
                    "non-genesis record must have a previous record".into(),
                ));
            }
            (n, Some(_p)) => {
                return Err(Error::Ledger(format!(
                    "seq {}: expected predecessor at seq {}",
                    n,
                    n.saturating_sub(1)
                )));
            }
        }

        // Hash recomputation.
        let recomputed = content_hash(self)?;
        let recomputed_hex = hex::encode(recomputed);
        if recomputed_hex != self.hash {
            return Err(Error::HashMismatch {
                stored: self.hash.clone(),
                recomputed: recomputed_hex,
            });
        }

        // Signature verification happens at the chain level, where the pinned
        // keys are available (see verify_chain). This method is also used for
        // structural checks during append.
        Ok(())
    }
}

fn next_seq(prev: &LedgerRecord) -> Result<u64> {
    prev.seq
        .checked_add(1)
        .ok_or_else(|| Error::Ledger(format!("sequence overflow at seq {}", prev.seq)))
}

/// Verify the entire chain from a JSONL text. Returns the parsed records on
/// success, so callers can report counts and last-checkpoint anchors.
///
/// The pinned keys are the only trust anchor; the chain is fully verifiable by
/// any party. An empty file yields an error.
///
/// The keys' profile must match the genesis schema; a v1 chain needs v1
/// keys and a CNSA 2.0 chain needs a CNSA 2.0 key.
pub fn verify_chain<'a>(text: &str, keys: impl Into<PinnedRef<'a>>) -> Result<Vec<LedgerRecord>> {
    let keys = keys.into();
    let mut records: Vec<LedgerRecord> = Vec::new();

    for (line_no, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: LedgerRecord = serde_json::from_str(line)
            .map_err(|e| Error::Ledger(format!("line {}: parse: {e}", line_no + 1)))?;
        records.push(record);
    }

    if records.is_empty() {
        return Err(Error::Ledger("ledger: empty".into()));
    }

    // Walk the chain.
    let genesis = &records[0];
    genesis.verify_record(None)?;
    // Genesis: kind must be genesis.
    if genesis.kind != LedgerKind::Genesis {
        return Err(Error::Ledger("first record must be genesis".into()));
    }
    keys.profile().expect(genesis.profile()?, "ledger")?;
    // Genesis signatures + fingerprint.
    verify_signed_record(genesis, keys)?;
    let genesis_fp = genesis
        .payload
        .get("signer_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::Ledger("genesis payload missing signer_fingerprint".into()))?
        .to_string();
    if genesis_fp != keys.fingerprint() {
        return Err(Error::Ledger(format!(
            "genesis fingerprint mismatch: payload claims {:?}, pinned keys derive {:?}",
            genesis_fp,
            keys.fingerprint()
        )));
    }

    for i in 1..records.len() {
        let prev = &records[i - 1];
        let rec = &records[i];
        rec.verify_record(Some(prev))?;
        // Signer-anchored records must verify against pinned keys.
        if rec.signatures.is_some() {
            verify_signed_record(rec, keys)?;
        }
    }

    Ok(records)
}

/// Verify the signatures of a signed record against pinned keys.
fn verify_signed_record(record: &LedgerRecord, keys: PinnedRef<'_>) -> Result<()> {
    let sigs = record
        .signatures
        .as_ref()
        .ok_or_else(|| Error::Ledger("record must be signed".into()))?;
    let hash_bytes = record.stored_hash_bytes()?;
    keys.verify(&hash_bytes, sigs)
}

/// Serialize a slice of records as JSONL text (one record per line).
pub fn to_jsonl(records: &[LedgerRecord]) -> Result<String> {
    let mut out = String::new();
    for record in records {
        let line = serde_json::to_string(record)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::SuiteKeys;

    const TIME: &str = "2027-01-01T00:00:00Z";
    const TIME2: &str = "2027-01-01T00:00:01Z";

    fn genesis() -> (&'static SuiteKeys, LedgerRecord) {
        let keys = crate::testutil::shared_keys();
        let g = LedgerRecord::genesis("test-ledger", TIME, keys).unwrap();
        (keys, g)
    }

    fn two_records() -> (&'static SuiteKeys, LedgerRecord, LedgerRecord) {
        let (keys, g) = genesis();
        let e = LedgerRecord::event(&g, TIME2, "scan", "full scan completed").unwrap();
        (keys, g, e)
    }

    #[test]
    fn genesis_is_signed_and_verifies() {
        let (keys, g) = genesis();
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(std::slice::from_ref(&g)).unwrap();
        let records = verify_chain(&text, &pubkeys).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0], g);
    }

    #[test]
    fn event_chain_verifies() {
        let (keys, g, e) = two_records();
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(&[g, e]).unwrap();
        let records = verify_chain(&text, &pubkeys).unwrap();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn forged_event_fails_hash_and_linkage() {
        let (keys, g, e) = two_records();
        let pubkeys = keys.public_keys().unwrap();
        // Tamper with the event's detail and re-serialize.
        let mut tampered = e.clone();
        tampered.payload["detail"] = Value::from("altered");
        let text = to_jsonl(&[g.clone(), tampered]).unwrap();
        let err = verify_chain(&text, &pubkeys).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("hash mismatch") || msg.contains("prev mismatch"),
            "got: {msg}"
        );
    }

    #[test]
    fn checkpoint_signs_and_verifies_with_baseline_root() {
        let (keys, g, e) = two_records();
        let root = "ab".repeat(32);
        let cp = LedgerRecord::checkpoint(
            &e,
            TIME2,
            "baseline change",
            "new signed baseline",
            Some(&root),
            keys,
        )
        .unwrap();
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(&[g, e, cp.clone()]).unwrap();
        let records = verify_chain(&text, &pubkeys).unwrap();
        assert_eq!(records.len(), 3);
        let cp_stored = &records[2];
        assert_eq!(
            cp_stored.payload["baseline_root"],
            Value::from(root.as_str())
        );
    }

    #[test]
    fn checkpoint_without_baseline_root_serializes_null() {
        let (keys, g, e) = two_records();
        let cp =
            LedgerRecord::checkpoint(&e, TIME2, "interval", "scheduled checkpoint", None, keys)
                .unwrap();
        assert_eq!(cp.payload["baseline_root"], Value::Null);
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(&[g, e, cp]).unwrap();
        verify_chain(&text, &pubkeys).unwrap();
    }

    #[test]
    fn gap_in_seq_is_rejected() {
        let (keys, g, e) = two_records();
        let pubkeys = keys.public_keys().unwrap();
        let mut forged = e.clone();
        forged.seq = 5; // skip
        // Recompute? No — leave stale hash; verify must catch it.
        let text = to_jsonl(&[g, forged]).unwrap();
        let err = verify_chain(&text, &pubkeys).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("seq") || msg.contains("prev mismatch") || msg.contains("hash mismatch"),
            "got: {msg}"
        );
    }

    #[test]
    fn wrong_pin_keys_fail_genesis_fingerprint() {
        let (keys, g) = genesis();
        let other = SuiteKeys::generate().unwrap();
        let other_pubkeys = other.public_keys().unwrap();
        let text = to_jsonl(&[g]).unwrap();
        let err = verify_chain(&text, &other_pubkeys).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("fingerprint") || msg.contains("signature"),
            "got: {msg}"
        );
        let _ = keys;
    }

    #[test]
    fn empty_ledger_rejected() {
        let keys = crate::testutil::shared_keys();
        let pubkeys = keys.public_keys().unwrap();
        assert!(verify_chain("", &pubkeys).is_err());
        assert!(verify_chain("\n\n  \n", &pubkeys).is_err());
    }

    #[test]
    fn bad_roundtrip_parse_rejected() {
        let (keys, g) = genesis();
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(&[g]).unwrap();
        // Splice in an unknown top-level field.
        let tampered = text.replace("\"seq\":0", "\"seq\":0,\"mystery\":1");
        assert!(!tampered.is_empty());
        let err = verify_chain(&tampered, &pubkeys).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("unknown") || msg.contains("parse"),
            "got: {msg}"
        );
    }

    #[test]
    fn tamper_with_genesis_signature_fails() {
        let (keys, g) = genesis();
        let pubkeys = keys.public_keys().unwrap();
        let text = to_jsonl(&[g]).unwrap();
        // Flip one byte in the genesis signature by editing the base64 payload.
        // Simplest robust flip: replace the first character of ed25519 b64.
        let idx = text.find("\"ed25519\":\"").unwrap();
        let start = idx + "\"ed25519\":\"".len();
        let replacement = if text.as_bytes()[start] == b'A' {
            'B'
        } else {
            'A'
        };
        let tampered = format!("{}{}{}", &text[..start], replacement, &text[start + 1..]);
        assert!(verify_chain(&tampered, &pubkeys).is_err());
        let _ = keys;
    }

    // ---- schema 2 (CNSA 2.0) ------------------------------------------------

    fn cnsa_chain() -> (&'static crate::cnsa::CnsaKeys, Vec<LedgerRecord>) {
        let keys = crate::testutil::shared_cnsa_keys();
        let g = LedgerRecord::genesis("cnsa-ledger", TIME, keys).unwrap();
        let e = LedgerRecord::event(&g, TIME2, "boot", "ok").unwrap();
        let root = "ab".repeat(48);
        let c = LedgerRecord::checkpoint(&e, TIME2, "baseline", "", Some(&root), keys).unwrap();
        (keys, vec![g, e, c])
    }

    #[test]
    fn cnsa_chain_uses_schema_2_sha384_and_ml_dsa_87() {
        let (keys, chain) = cnsa_chain();
        let g = &chain[0];
        assert_eq!(g.schema, 2);
        assert_eq!(g.prev, genesis_prev(Profile::Cnsa2));
        assert_eq!(g.prev.len(), 96);
        assert_eq!(g.hash.len(), 96);
        assert!(matches!(g.signatures, Some(SignatureBlock::Cnsa2(_))));
        assert!(chain[1].signatures.is_none());
        assert_eq!(chain[2].schema, 2);

        let text = to_jsonl(&chain).unwrap();
        assert!(!text.contains("ed25519"));
        let verified = verify_chain(&text, &keys.public_key()).unwrap();
        assert_eq!(verified.len(), 3);
    }

    #[test]
    fn cnsa_record_hash_is_sha384_of_canonical_content() {
        let (_, chain) = cnsa_chain();
        let e = &chain[1];
        let content = crate::canon::to_canonical_vec(&content_value(e));
        assert_eq!(e.hash, hash::sha384_hex(&content));
    }

    #[test]
    fn profiles_never_cross_verify() {
        let (cnsa, chain) = cnsa_chain();
        let text = to_jsonl(&chain).unwrap();
        let v1 = crate::testutil::shared_keys().public_keys().unwrap();
        let err = verify_chain(&text, &v1).unwrap_err();
        assert!(format!("{err}").contains("profile"), "got: {err}");

        let (_, g) = genesis();
        let text = to_jsonl(&[g]).unwrap();
        assert!(verify_chain(&text, &cnsa.public_key()).is_err());
    }

    #[test]
    fn checkpoint_keys_must_match_chain_profile() {
        let (_, chain) = cnsa_chain();
        let v1 = crate::testutil::shared_keys();
        assert!(LedgerRecord::checkpoint(&chain[1], TIME2, "s", "", None, v1).is_err());
    }

    #[test]
    fn cnsa_checkpoint_rejects_a_v1_width_baseline_root() {
        let (keys, chain) = cnsa_chain();
        let short = "ab".repeat(32);
        assert!(LedgerRecord::checkpoint(&chain[1], TIME2, "s", "", Some(&short), keys).is_err());
    }

    #[test]
    fn mixed_schema_chain_is_rejected() {
        let (keys, mut chain) = cnsa_chain();
        chain[1].schema = 1;
        let text = to_jsonl(&chain).unwrap();
        assert!(verify_chain(&text, &keys.public_key()).is_err());
    }

    #[test]
    fn v1_signature_block_on_schema_2_record_is_rejected() {
        let (keys, mut chain) = cnsa_chain();
        let (_, g1) = genesis();
        chain[0].signatures = g1.signatures;
        let text = to_jsonl(&chain).unwrap();
        let err = verify_chain(&text, &keys.public_key()).unwrap_err();
        assert!(format!("{err}").contains("profile"), "got: {err}");
    }

    #[test]
    fn unknown_schema_is_rejected() {
        let (keys, mut chain) = cnsa_chain();
        chain[0].schema = 3;
        let text = to_jsonl(&chain).unwrap();
        assert!(verify_chain(&text, &keys.public_key()).is_err());
    }
}
