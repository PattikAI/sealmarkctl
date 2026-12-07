//! Immutable, content-addressed baseline manifests.
//!
//! A manifest is the signed, self-contained statement of "an approved state
//! of this machine, at this moment, by this signer". It is the root of trust
//! for everything the scanner and the ledger verify later.
//!
//! Security properties (see `docs/specs/baseline-v1.md`):
//!
//! * **Content addressing.** `root = BLAKE3(canonical JSON of the signed
//!   content)`. The content — schema, type, host, scope, created, counterstamp,
//!   and the full ordered entry list — is committed by the signature.
//! * **Immutability.** A manifest, once signed, is never modified. Any
//!   change to the scope requires a fresh manifest.
//! * **Non-repudiation with triple-suite freshness.** Signatures are computed
//!   over the 32 raw root bytes under three suites: Ed25519 (interoperability),
//!   ML-DSA-65 (FIPS 204, lattice family), SLH-DSA-128s (FIPS 205, hash-based).
//!   Verification requires all three.
//! * **Signer binding.** The manifest stores the signer fingerprint — SHA-256
//!   of the concatenated public keys — computed from the pinned key material.
//!   The verifier re-derives it from pinned keys and compares.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canon::canonical;
use crate::error::{Error, Result};
use crate::hash;
use crate::signature::{SuiteKeys, SuitePublicKeys};
use crate::wire::Signatures;

/// Manifest schema version understood by this crate.
pub const SCHEMA: u32 = 1;

/// Manifest JSON `type` value.
pub const TYPE: &str = "baseline";

/// The scope the manifest covers. V1 supports exactly one scope kind: a single
/// directory.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Scope kind. Always `"directory"` in v1.
    pub kind: ScopeKind,
    /// The root path as given by the caller (NOT normalized for display).
    pub root: String,
}

/// Known scope kinds. Unknown kinds are rejected — forward compatibility is a
/// deliberate schema-bump, not a silent drop.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScopeKind {
    Directory,
}

/// One measured file in the manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Path relative to the scope root, forward-slash separated, never absolute.
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// SHA-256 of file contents, lowercase hex (64 chars).
    pub sha256: String,
    /// BLAKE3 of file contents, lowercase hex (64 chars).
    pub blake3: String,
    /// Last-modification time in seconds since 1970-01-01T00:00:00Z.
    pub mtime_unix: u64,
}

/// The fully-assembled, signed baseline manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Schema version (must be 1).
    pub schema: u32,
    /// Manifest type (must be `"baseline"`).
    #[serde(rename = "type")]
    pub r#type: String,
    /// Host identity, as reported by the caller.
    pub host: String,
    /// The scope covered by this manifest.
    pub scope: Scope,
    /// Creation time, RFC 3339 UTC.
    pub created: String,
    /// Optional RFC 3161 counterstamp (null until supported).
    pub counterstamp: Option<String>,
    /// Signer fingerprint: SHA-256 of the concatenated public keys, hex.
    pub fingerprint: String,
    /// BLAKE3 root of the signed content, hex (32 bytes).
    pub root: String,
    /// Ordered, unique, path-sorted file entries.
    pub entries: Vec<FileEntry>,
    /// Triple-suite signatures over the 32 raw root bytes.
    pub signatures: Signatures,
}

/// Parse and validate an RFC 3339 UTC timestamp string. Rejects any other
/// format or non-UTC offset.
pub(crate) fn validate_rfc3339_utc(s: &str, field: &str) -> Result<()> {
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

/// Validate a single entry's path syntax.
fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::Structure("entry path: empty".into()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: must be relative"
        )));
    }
    if path.ends_with('/') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: trailing slash not allowed"
        )));
    }
    if path.contains('\\') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: backslash not allowed (use '/')"
        )));
    }
    // No empty segments ("."), no ".." segments.
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(Error::Structure(format!(
                "entry path {path:?}: empty segment"
            )));
        }
        if segment == "." {
            return Err(Error::Structure(format!(
                "entry path {path:?}: bare '.' segment"
            )));
        }
        if segment == ".." {
            return Err(Error::Structure(format!(
                "entry path {path:?}: '..' segment"
            )));
        }
    }
    Ok(())
}

/// Validate a hex-encoded lowercase-hex hash.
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

impl Manifest {
    /// Build a signed manifest from a validated, sorted list of entries.
    ///
    /// Entries are sorted byte-wise by path (duplicates rejected), hashes are
    /// checked, and the root is computed and signed.
    ///
    /// `counterstamp` is reserved for the future RFC 3161 counterstamp and is
    /// stored as-is when provided (null in v1).
    pub fn build(
        host: &str,
        scope: Scope,
        created: &str,
        counterstamp: Option<String>,
        mut entries: Vec<FileEntry>,
        keys: &SuiteKeys,
    ) -> Result<Self> {
        if host.is_empty() {
            return Err(Error::Structure("host: empty".into()));
        }
        if host.len() > 255 {
            return Err(Error::Structure(format!(
                "host: too long ({} chars, max 255)",
                host.len()
            )));
        }
        validate_rfc3339_utc(created, "created")?;
        if let Some(cs) = &counterstamp {
            validate_rfc3339_utc(cs, "counterstamp")?;
        }

        // Sort + dedup.
        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        for w in entries.windows(2) {
            if w[0].path == w[1].path {
                return Err(Error::Structure(format!(
                    "entries: duplicate path {:?}",
                    w[0].path
                )));
            }
        }

        // Validate each entry.
        for e in &entries {
            validate_path(&e.path)?;
            validate_hex(&e.sha256, 32, "entry.sha256")?;
            validate_hex(&e.blake3, 32, "entry.blake3")?;
        }

        // Compute root over the signed content.
        let content = build_content(host, &scope, created, counterstamp.as_deref(), &entries);
        let root_bytes = hash::blake3(&content);
        let root = hex::encode(root_bytes);

        // Validate scope.
        // (scope.kind is typed so cannot be anything else; root string could be empty.)
        if scope.root.is_empty() {
            return Err(Error::Structure("scope.root: empty".into()));
        }

        // Fingerprint + signatures.
        let pubkeys = keys.public_keys()?;
        let fingerprint = pubkeys.fingerprint();
        let sigs = keys.sign(&root_bytes)?;
        let signatures = Signatures::from_raw(&sigs);
        Ok(Self {
            schema: SCHEMA,
            r#type: TYPE.to_string(),
            host: host.to_string(),
            scope,
            created: created.to_string(),
            counterstamp,
            fingerprint,
            root,
            entries,
            signatures,
        })
    }

    /// Verify this manifest against pinned public keys.
    ///
    /// Checks, in order:
    /// 1. Structural validation (parse must have already succeeded).
    /// 2. Strict schema/type checks.
    /// 3. Re-computed root vs stored root.
    /// 4. Strict entry validation (paths sorted/unique, hashes well-formed).
    /// 5. Triple-suite signature verification over the raw root bytes.
    /// 6. Fingerprint re-derived from pinned keys vs stored fingerprint.
    pub fn verify(&self, pinned_keys: &SuitePublicKeys) -> Result<()> {
        self.validate_structure()?;

        // Schema/type checks.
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

        // Recompute root.
        let content = build_content(
            &self.host,
            &self.scope,
            &self.created,
            self.counterstamp.as_deref(),
            &self.entries,
        );
        let recomputed = hash::blake3(&content);
        let recomputed_hex = hex::encode(recomputed);
        if recomputed_hex != self.root {
            return Err(Error::RootMismatch {
                expected: self.root.clone(),
                actual: recomputed_hex,
            });
        }

        // Verify signatures.
        let sigs = self.signatures.to_raw()?;
        pinned_keys.verify(&recomputed, &sigs)?;

        // Re-derive fingerprint and compare.
        let derived = pinned_keys.fingerprint();
        if derived != self.fingerprint {
            return Err(Error::Structure(format!(
                "fingerprint mismatch: manifest claims {:?}, pinned keys derive {:?}",
                self.fingerprint, derived
            )));
        }

        Ok(())
    }

    /// Shared structural validation (host, scope, timestamps, entries).
    pub(crate) fn validate_structure(&self) -> Result<()> {
        if self.host.is_empty() {
            return Err(Error::Structure("host: empty".into()));
        }
        if self.scope.root.is_empty() {
            return Err(Error::Structure("scope.root: empty".into()));
        }
        validate_rfc3339_utc(&self.created, "created")?;
        if let Some(cs) = &self.counterstamp {
            validate_rfc3339_utc(cs, "counterstamp")?;
        }

        // Entries sorted byte-wise and unique.
        for (i, w) in self.entries.windows(2).enumerate() {
            if w[0].path == w[1].path {
                return Err(Error::Structure(format!(
                    "entries: duplicate path {:?}",
                    w[0].path
                )));
            }
            if w[0].path.as_bytes() > w[1].path.as_bytes() {
                return Err(Error::Structure(format!(
                    "entries: out of order at index {} ({:?} > {:?})",
                    i + 1,
                    w[0].path,
                    w[1].path
                )));
            }
        }

        for e in &self.entries {
            validate_path(&e.path)?;
            validate_hex(&e.sha256, 32, "entry.sha256")?;
            validate_hex(&e.blake3, 32, "entry.blake3")?;
        }

        Ok(())
    }

    /// The signed content: everything except fingerprint, root, signatures.
    ///
    /// This is exactly what `root` commits to. Returns the canonical byte string.
    fn signed_content(&self) -> Result<Vec<u8>> {
        Ok(build_content(
            &self.host,
            &self.scope,
            &self.created,
            self.counterstamp.as_deref(),
            &self.entries,
        ))
    }

    /// The raw 32-byte root of this manifest.
    pub fn root_bytes(&self) -> Result<[u8; 32]> {
        let content = self.signed_content()?;
        Ok(hash::blake3(&content))
    }

    /// Verify the root directly (no signature), useful for cheap checks.
    pub fn verify_root(&self) -> Result<()> {
        let computed = self.root_bytes()?;
        let computed_hex = hex::encode(computed);
        if computed_hex != self.root {
            return Err(Error::RootMismatch {
                expected: self.root.clone(),
                actual: computed_hex,
            });
        }
        Ok(())
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` iff the manifest has zero entries. Empty manifests are legal
    /// (a scan with nothing to record), but note they verify trivially.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Build the signed-content canonical value.
fn build_content(
    host: &str,
    scope: &Scope,
    created: &str,
    counterstamp: Option<&str>,
    entries: &[FileEntry],
) -> Vec<u8> {
    use crate::canon::to_canonical_vec;
    let entries_val: Vec<Value> = entries
        .iter()
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect();
    let content = canonical(vec![
        ("schema", Value::from(SCHEMA)),
        ("type", Value::from(TYPE)),
        ("host", Value::from(host)),
        ("scope", serde_json::to_value(scope).unwrap_or(Value::Null)),
        ("created", Value::from(created)),
        (
            "counterstamp",
            match counterstamp {
                Some(s) => Value::from(s),
                None => Value::Null,
            },
        ),
        ("entries", Value::Array(entries_val)),
    ]);
    to_canonical_vec(&content)
}

/// Parse a manifest from JSON, with strict unknown-field rejection.
impl Manifest {
    pub fn from_json(json: &str) -> Result<Self> {
        let manifest: Self = serde_json::from_str(json)?;
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::SuiteKeys;

    fn test_scope() -> Scope {
        Scope {
            kind: ScopeKind::Directory,
            root: "C:\\Users\\j\\project".to_string(),
        }
    }

    fn test_entry(path: &str, size: u64, mtime: u64) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            size,
            sha256: "a".repeat(64),
            blake3: "b".repeat(64),
            mtime_unix: mtime,
        }
    }

    fn build_test_manifest(keys: &SuiteKeys, paths: &[(&str, u64)]) -> Manifest {
        let entries: Vec<FileEntry> = paths
            .iter()
            .map(|(p, sz)| test_entry(p, *sz, 1_700_000_000))
            .collect();
        Manifest::build(
            "test-host",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            entries,
            keys,
        )
        .unwrap()
    }

    #[test]
    fn build_verify_roundtrip() {
        let keys = crate::testutil::shared_keys();
        let m = build_test_manifest(
            keys,
            &[
                ("src/main.rs", 100),
                ("README.md", 42),
                ("src/core/manifest.rs", 500),
            ],
        );
        let pubkeys = keys.public_keys().unwrap();
        m.verify(&pubkeys).unwrap();
        assert_eq!(m.entries.len(), 3);
        // Entries are sorted: README.md < src/core/manifest.rs < src/main.rs.
        assert_eq!(m.entries[0].path, "README.md");
        assert_eq!(m.entries[1].path, "src/core/manifest.rs");
        assert_eq!(m.entries[2].path, "src/main.rs");
    }

    #[test]
    fn tampering_with_entries_fails() {
        let keys = crate::testutil::shared_keys();
        let mut m = build_test_manifest(keys, &[("a.txt", 10)]);
        // Flip a byte in the hash after the fact.
        m.entries[0].sha256 = "c".repeat(64);
        let pubkeys = keys.public_keys().unwrap();
        let err = m.verify(&pubkeys).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("root mismatch") || msg.contains("structure"),
            "got: {msg}"
        );
    }

    #[test]
    fn tampering_with_root_fails() {
        let keys = crate::testutil::shared_keys();
        let mut m = build_test_manifest(keys, &[("a.txt", 10)]);
        m.root = "0".repeat(64);
        let pubkeys = keys.public_keys().unwrap();
        assert!(matches!(
            m.verify(&pubkeys),
            Err(Error::RootMismatch { .. })
        ));
    }

    #[test]
    fn wrong_key_fails_fingerprint_check() {
        let keys = crate::testutil::shared_keys();
        let mut m = build_test_manifest(keys, &[("a.txt", 10)]);
        // Swap the fingerprint to something else.
        m.fingerprint = "0".repeat(64);
        let pubkeys = keys.public_keys().unwrap();
        let err = m.verify(&pubkeys).unwrap_err();
        assert!(format!("{err}").contains("fingerprint"));
    }

    #[test]
    fn duplicate_paths_rejected() {
        let keys = crate::testutil::shared_keys();
        let entries = vec![test_entry("dup.txt", 1, 0), test_entry("dup.txt", 2, 0)];
        let err = Manifest::build(
            "h",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            entries,
            keys,
        )
        .unwrap_err();
        assert!(format!("{err}").contains("duplicate"));
    }

    #[test]
    fn out_of_order_sorts_on_build_but_rejects_on_verify() {
        let keys = crate::testutil::shared_keys();
        let mut m = build_test_manifest(keys, &[("b.txt", 1), ("a.txt", 2)]);
        // build sorted them; verify passes.
        let pubkeys = keys.public_keys().unwrap();
        m.verify(&pubkeys).unwrap();
        // Reverse the order manually -> verify must fail.
        m.entries.swap(0, 1);
        assert!(m.verify(&pubkeys).is_err());
    }

    #[test]
    fn unsorted_input_is_sorted_by_build() {
        let keys = crate::testutil::shared_keys();
        let entries = vec![test_entry("b.txt", 2, 0), test_entry("a.txt", 1, 0)];
        let m = Manifest::build(
            "h",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            entries,
            keys,
        )
        .unwrap();
        assert_eq!(m.entries[0].path, "a.txt");
        assert_eq!(m.entries[1].path, "b.txt");
    }

    #[test]
    fn bad_path_rejected() {
        for bad in [
            "",
            "/abs.txt",
            "a/b/../c.txt",
            "a/./b.txt",
            "a//b.txt",
            "a\\b.txt",
            "trailing/",
        ] {
            let keys = crate::testutil::shared_keys();
            let entries = vec![test_entry(bad, 1, 0)];
            let res = Manifest::build(
                "h",
                test_scope(),
                "2027-01-01T00:00:00Z",
                None,
                entries,
                keys,
            );
            assert!(res.is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn bad_hash_rejected() {
        let keys = crate::testutil::shared_keys();
        let mut e = test_entry("a.txt", 1, 0);
        e.sha256 = "zz".repeat(32);
        let res = Manifest::build(
            "h",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            vec![e],
            keys,
        );
        assert!(res.is_err());

        let mut e = test_entry("a.txt", 1, 0);
        e.blake3 = "a".repeat(63); // wrong length
        let res = Manifest::build(
            "h",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            vec![e],
            keys,
        );
        assert!(res.is_err());
    }

    #[test]
    fn bad_created_rejected() {
        let keys = crate::testutil::shared_keys();
        let entries = vec![test_entry("a.txt", 1, 0)];
        let res = Manifest::build("h", test_scope(), "not-a-timestamp", None, entries, keys);
        assert!(res.is_err());
    }

    #[test]
    fn empty_entries_are_legal() {
        let keys = crate::testutil::shared_keys();
        let m = Manifest::build(
            "h",
            test_scope(),
            "2027-01-01T00:00:00Z",
            None,
            vec![],
            keys,
        )
        .unwrap();
        let pk = keys.public_keys().unwrap();
        m.verify(&pk).unwrap();
        assert!(m.is_empty());
        assert_eq!(m.len(), 0);
    }

    #[test]
    fn from_json_roundtrip() {
        let keys = crate::testutil::shared_keys();
        let m = build_test_manifest(keys, &[("a.txt", 1)]);
        let json = serde_json::to_string(&m).unwrap();
        let parsed = Manifest::from_json(&json).unwrap();
        assert_eq!(m, parsed);
        let pk = keys.public_keys().unwrap();
        parsed.verify(&pk).unwrap();
    }

    #[test]
    fn unknown_field_rejected_strictly() {
        let keys = crate::testutil::shared_keys();
        let m = build_test_manifest(keys, &[("a.txt", 1)]);
        let mut json = serde_json::to_value(&m).unwrap();
        json["sneaky"] = Value::from("x");
        let err = Manifest::from_json(&serde_json::to_string(&json).unwrap()).unwrap_err();
        let msg = format!("{err}");
        // serde reports unknown-field errors; we don't care about the exact wording.
        assert!(
            msg.contains("unknown") || msg.contains("Invalid") || msg.contains("missing"),
            "got: {msg}"
        );
    }
}
