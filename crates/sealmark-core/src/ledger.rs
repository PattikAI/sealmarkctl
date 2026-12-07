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

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canon::canonical;
use crate::error::{Error, Result};
use crate::hash;
use crate::signature::{SuiteKeys, SuitePublicKeys};
use crate::wire::Signatures;

/// Ledger schema version understood by this crate.
pub const SCHEMA: u32 = 1;

/// Ledger JSON `type` value.
pub const TYPE: &str = "ledger";

/// The 64-zero-padded `prev` of the genesis record.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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
    /// Schema version (must be 1).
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
    /// SHA-256 of the previous record's stored hash (64 zeros for seq 0).
    pub prev: String,
    /// SHA-256 of the canonical record content (minus `hash` and `signatures`),
    /// lowercase hex (64 chars).
    pub hash: String,
    /// Triple-suite signatures over the raw 32-byte stored hash.
    ///
    /// Present on genesis and checkpoint records; absent on events.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signatures: Option<Signatures>,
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

/// Compute the SHA-256 (raw bytes) of the canonical record content.
fn content_hash(record: &LedgerRecord) -> [u8; 32] {
    use crate::canon::to_canonical_vec;
    let content = content_value(record);
    hash::sha256(&to_canonical_vec(&content))
}

/// Validate the payload against its declared kind.
fn validate_payload(record: &LedgerRecord) -> Result<()> {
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
            validate_hex(fp, 32, "payload.signer_fingerprint")?;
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
                Some(Value::String(s)) => validate_hex(s, 32, "payload.baseline_root")?,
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

/// Validate a lowercase hex string of `expected_len` bytes.
fn validate_hex(s: &str, expected_len: usize, field: &str) -> Result<()> {
    if s.len() != expected_len * 2 {
        return Err(Error::Structure(format!(
            "{field}: expected {} hex chars, got {}",
            expected_len * 2,
            s.len()
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::Structure(format!(
            "{field}: expected lowercase hex, got {s:?}"
        )));
    }
    Ok(())
}

impl LedgerRecord {
    /// Build the genesis record (seq 0).
    pub fn genesis(ledger_id: &str, time: &str, keys: &SuiteKeys) -> Result<Self> {
        if ledger_id.is_empty() {
            return Err(Error::Structure("ledger_id: empty".into()));
        }
        if ledger_id.len() > 255 {
            return Err(Error::Structure(format!(
                "ledger_id: too long ({} chars, max 255)",
                ledger_id.len()
            )));
        }
        validate_rfc3339(time, "time")?;

        let fingerprint = keys.public_keys()?.fingerprint();
        let payload = serde_json::json!({
            "ledger_id": ledger_id,
            "signer_fingerprint": fingerprint,
        });

        let mut record = Self {
            schema: SCHEMA,
            r#type: TYPE.to_string(),
            seq: 0,
            time: time.to_string(),
            kind: LedgerKind::Genesis,
            payload,
            prev: GENESIS_PREV.to_string(),
            hash: String::new(),
            signatures: None,
        };

        let hash_bytes = content_hash(&record);
        record.hash = hex::encode(hash_bytes);

        // Sign the raw stored hash bytes (the same bytes all signed records cover).
        let sigs = keys.sign(&hash_bytes)?;
        record.signatures = Some(Signatures::from_raw(&sigs));

        Ok(record)
    }

    /// Build an event record linked to `prev` (whose chain must already verify).
    pub fn event(prev: &LedgerRecord, time: &str, subject: &str, detail: &str) -> Result<Self> {
        if subject.is_empty() {
            return Err(Error::Structure("subject: empty".into()));
        }
        validate_rfc3339(time, "time")?;

        let seq = next_seq(prev)?;
        let payload = serde_json::json!({
            "subject": subject,
            "detail": detail,
        });

        let mut record = Self {
            schema: SCHEMA,
            r#type: TYPE.to_string(),
            seq,
            time: time.to_string(),
            kind: LedgerKind::Event,
            payload,
            prev: prev.hash.clone(),
            hash: String::new(),
            signatures: None,
        };

        let hash_bytes = content_hash(&record);
        record.hash = hex::encode(hash_bytes);

        Ok(record)
    }

    /// Build a signed checkpoint record linked to `prev`.
    pub fn checkpoint(
        prev: &LedgerRecord,
        time: &str,
        subject: &str,
        detail: &str,
        baseline_root: Option<&str>,
        keys: &SuiteKeys,
    ) -> Result<Self> {
        if subject.is_empty() {
            return Err(Error::Structure("subject: empty".into()));
        }
        validate_rfc3339(time, "time")?;
        if let Some(root) = baseline_root {
            validate_hex(root, 32, "baseline_root")?;
        }

        let seq = next_seq(prev)?;
        let payload = serde_json::json!({
            "subject": subject,
            "detail": detail,
            "baseline_root": baseline_root,
        });

        let mut record = Self {
            schema: SCHEMA,
            r#type: TYPE.to_string(),
            seq,
            time: time.to_string(),
            kind: LedgerKind::Checkpoint,
            payload,
            prev: prev.hash.clone(),
            hash: String::new(),
            signatures: None,
        };

        let hash_bytes = content_hash(&record);
        record.hash = hex::encode(hash_bytes);

        let sigs = keys.sign(&hash_bytes)?;
        record.signatures = Some(Signatures::from_raw(&sigs));

        Ok(record)
    }

    /// The record's stored hash as raw bytes.
    pub fn stored_hash_bytes(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(&self.hash).map_err(|e| Error::Decoding(format!("hash: {e}")))?;
        let mut arr = [0u8; 32];
        if bytes.len() != 32 {
            return Err(Error::Structure(format!(
                "hash: expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Verify this record's internal integrity: schema/type, payload shape,
    /// time, root linkage to previous record (given), hash recomputation.
    pub fn verify_record(&self, prev: Option<&LedgerRecord>) -> Result<()> {
        if self.schema != SCHEMA {
            return Err(Error::Structure(format!(
                "schema: expected {}, got {}",
                SCHEMA, self.schema
            )));
        }
        if self.r#type != TYPE {
            return Err(Error::Structure(format!(
                "type: expected {TYPE:?}, got {:?}",
                self.r#type
            )));
        }
        validate_rfc3339(&self.time, "time")?;
        validate_hex(&self.prev, 32, "prev")?;
        validate_hex(&self.hash, 32, "hash")?;

        // kind/seq invariants.
        match self.kind {
            LedgerKind::Genesis => {
                if self.seq != 0 {
                    return Err(Error::Structure(format!(
                        "genesis record must have seq 0, got {}",
                        self.seq
                    )));
                }
                if self.prev != GENESIS_PREV {
                    return Err(Error::Structure(
                        "genesis record must have 64-zero prev".into(),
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
        validate_payload(self)?;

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
        let recomputed = content_hash(self);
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

fn validate_rfc3339(s: &str, field: &str) -> Result<()> {
    use time::format_description::well_known::Rfc3339;
    let parsed = time::OffsetDateTime::parse(s, &Rfc3339)
        .map_err(|e| Error::Structure(format!("{field}: bad RFC 3339 time {s:?}: {e}")))?;
    if parsed.offset() != time::UtcOffset::UTC {
        return Err(Error::Structure(format!(
            "{field}: not UTC: {s:?} (offset {})",
            parsed.offset()
        )));
    }
    Ok(())
}

/// Verify the entire chain from a JSONL text. Returns the parsed records on
/// success, so callers can report counts and last-checkpoint anchors.
///
/// The pinned keys are the only trust anchor; the chain is fully verifiable by
/// any party. An empty file yields an error.
pub fn verify_chain(text: &str, keys: &SuitePublicKeys) -> Result<Vec<LedgerRecord>> {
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
fn verify_signed_record(record: &LedgerRecord, keys: &SuitePublicKeys) -> Result<()> {
    let sigs = record
        .signatures
        .as_ref()
        .ok_or_else(|| Error::Ledger("record must be signed".into()))?;
    let raw = sigs.to_raw()?;
    let hash_bytes = record.stored_hash_bytes()?;
    keys.verify(&hash_bytes, &raw)?;
    Ok(())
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
}
