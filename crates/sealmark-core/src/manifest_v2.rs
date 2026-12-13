//! Baseline manifests, format v2: the CNSA 2.0 profile.
//!
//! The shape and rules match v1 (`manifest.rs`) except for the algorithms,
//! which follow NSA's CNSA 2.0 suite:
//!
//! * every file is measured with **SHA-384** (one digest, no BLAKE3);
//! * `root = SHA-384(canonical JSON of the signed content)`, 48 bytes;
//! * the raw 48-byte root is signed with **ML-DSA-87** only;
//! * `fingerprint = SHA-384(ml-dsa-87 public key)`.
//!
//! The published wire format is `docs/specs/baseline-v2.md`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canon::{canonical, to_canonical_vec};
use crate::cnsa::{CnsaKeys, CnsaPublicKey, CnsaSignatures};
use crate::drift::MeasuredEntry;
use crate::error::{Error, Result};
use crate::hash::{self, SHA384_LEN};
use crate::manifest::{Scope, ScopeKind, TYPE};
use crate::validate;

/// Schema number of baseline format v2.
pub const SCHEMA: u32 = 2;

/// One measured file in a v2 manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileEntryV2 {
    /// Path relative to the scope root, forward-slash separated, never absolute.
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// SHA-384 of file contents, lowercase hex (96 chars).
    pub sha384: String,
    /// Last-modification time in seconds since 1970-01-01T00:00:00Z.
    pub mtime_unix: u64,
}

impl FileEntryV2 {
    /// Measure a file from its contents. The caller (the CLI) supplies the
    /// metadata; all hashing stays in the core.
    pub fn measure(path: String, size: u64, mtime_unix: u64, contents: &[u8]) -> Self {
        Self {
            path,
            size,
            sha384: hash::sha384_hex(contents),
            mtime_unix,
        }
    }

    fn validate(&self) -> Result<()> {
        validate::entry_path(&self.path)?;
        validate::lower_hex(&self.sha384, SHA384_LEN, "entry.sha384")
    }
}

impl MeasuredEntry for FileEntryV2 {
    fn path(&self) -> &str {
        &self.path
    }

    fn changes(&self, live: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        if self.size != live.size {
            diffs.push(format!("size {} -> {}", self.size, live.size));
        }
        if self.sha384 != live.sha384 {
            diffs.push("sha384 changed".to_string());
        }
        if self.mtime_unix != live.mtime_unix {
            diffs.push(format!("mtime {} -> {}", self.mtime_unix, live.mtime_unix));
        }
        diffs
    }
}

/// A signed v2 (CNSA 2.0) baseline manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManifestV2 {
    /// Schema version (must be 2).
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
    /// Reserved RFC 3161 counterstamp (null until supported).
    pub counterstamp: Option<String>,
    /// Signer fingerprint: SHA-384 of the ML-DSA-87 public key, hex (96 chars).
    pub fingerprint: String,
    /// SHA-384 root of the signed content, hex (96 chars).
    pub root: String,
    /// Ordered, unique, path-sorted file entries.
    pub entries: Vec<FileEntryV2>,
    /// ML-DSA-87 signature over the 48 raw root bytes.
    pub signatures: CnsaSignatures,
}

impl ManifestV2 {
    /// Build and sign a manifest. Entries are sorted byte-wise by path;
    /// duplicates and malformed entries are rejected.
    pub fn build(
        host: &str,
        scope: Scope,
        created: &str,
        counterstamp: Option<String>,
        mut entries: Vec<FileEntryV2>,
        keys: &CnsaKeys,
    ) -> Result<Self> {
        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let mut manifest = Self {
            schema: SCHEMA,
            r#type: TYPE.to_string(),
            host: host.to_string(),
            scope,
            created: created.to_string(),
            counterstamp,
            fingerprint: keys.public_key().fingerprint(),
            root: String::new(),
            entries,
            signatures: CnsaSignatures {
                ml_dsa_87: String::new(),
            },
        };
        manifest.validate_structure()?;
        let root = manifest.compute_root();
        manifest.root = hex::encode(root);
        manifest.signatures = keys.sign(&root)?;
        Ok(manifest)
    }

    /// Verify against a pinned ML-DSA-87 key.
    ///
    /// Checks, in order: schema and type, structure, the recomputed root,
    /// the signature over the raw root, and the fingerprint re-derived from
    /// the pinned key.
    pub fn verify(&self, pinned: &CnsaPublicKey) -> Result<()> {
        self.validate_structure()?;
        let root = self.verify_root()?;
        pinned.verify(&root, &self.signatures)?;
        let derived = pinned.fingerprint();
        if derived != self.fingerprint {
            return Err(Error::Structure(format!(
                "fingerprint mismatch: manifest claims {:?}, pinned keys derive {:?}",
                self.fingerprint, derived
            )));
        }
        Ok(())
    }

    /// Recompute the root and require it to equal the stored one. Returns the
    /// raw root bytes. Does not check the signature.
    pub fn verify_root(&self) -> Result<[u8; SHA384_LEN]> {
        let computed = self.compute_root();
        let computed_hex = hex::encode(computed);
        if computed_hex != self.root {
            return Err(Error::RootMismatch {
                expected: self.root.clone(),
                actual: computed_hex,
            });
        }
        Ok(computed)
    }

    /// Parse a v2 manifest from JSON, rejecting unknown fields.
    pub fn from_json(json: &str) -> Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` iff the manifest has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn validate_structure(&self) -> Result<()> {
        if self.schema != SCHEMA {
            return Err(Error::Structure(format!(
                "schema: expected {SCHEMA}, got {}",
                self.schema
            )));
        }
        if self.r#type != TYPE {
            return Err(Error::Structure(format!(
                "type: expected {TYPE:?}, got {:?}",
                self.r#type
            )));
        }
        validate::label(&self.host, "host")?;
        if self.scope.root.is_empty() {
            return Err(Error::Structure("scope.root: empty".into()));
        }
        validate::rfc3339_utc(&self.created, "created")?;
        if let Some(cs) = &self.counterstamp {
            validate::rfc3339_utc(cs, "counterstamp")?;
        }
        validate::sorted_unique_paths(self.entries.iter().map(|e| e.path.as_str()))?;
        self.entries.iter().try_for_each(FileEntryV2::validate)
    }

    /// SHA-384 over the canonical signed content: everything except
    /// `fingerprint`, `root` and `signatures`.
    fn compute_root(&self) -> [u8; SHA384_LEN] {
        let entries: Vec<Value> = self
            .entries
            .iter()
            .map(|e| {
                canonical(vec![
                    ("path", Value::from(e.path.as_str())),
                    ("size", Value::from(e.size)),
                    ("sha384", Value::from(e.sha384.as_str())),
                    ("mtime_unix", Value::from(e.mtime_unix)),
                ])
            })
            .collect();
        let content = canonical(vec![
            ("schema", Value::from(SCHEMA)),
            ("type", Value::from(TYPE)),
            ("host", Value::from(self.host.as_str())),
            (
                "scope",
                canonical(vec![
                    (
                        "kind",
                        Value::from(match self.scope.kind {
                            ScopeKind::Directory => "directory",
                        }),
                    ),
                    ("root", Value::from(self.scope.root.as_str())),
                ]),
            ),
            ("created", Value::from(self.created.as_str())),
            (
                "counterstamp",
                self.counterstamp
                    .as_deref()
                    .map_or(Value::Null, Value::from),
            ),
            ("entries", Value::Array(entries)),
        ]);
        hash::sha384(&to_canonical_vec(&content))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREATED: &str = "2027-01-01T00:00:00Z";

    fn keys() -> &'static CnsaKeys {
        crate::testutil::shared_cnsa_keys()
    }

    fn scope() -> Scope {
        Scope {
            kind: ScopeKind::Directory,
            root: "/srv/app".to_string(),
        }
    }

    fn entry(path: &str, contents: &[u8]) -> FileEntryV2 {
        FileEntryV2::measure(
            path.to_string(),
            contents.len() as u64,
            1_700_000_000,
            contents,
        )
    }

    fn build(entries: Vec<FileEntryV2>) -> Result<ManifestV2> {
        ManifestV2::build("host-1", scope(), CREATED, None, entries, keys())
    }

    #[test]
    fn build_verify_roundtrip() {
        let m = build(vec![
            entry("src/main.rs", b"fn main(){}"),
            entry("README.md", b"hi"),
        ])
        .unwrap();
        assert_eq!(m.schema, 2);
        assert_eq!(m.root.len(), 96);
        assert_eq!(m.fingerprint.len(), 96);
        assert_eq!(m.entries[0].path, "README.md");
        assert_eq!(m.entries[0].sha384, hash::sha384_hex(b"hi"));
        m.verify(&keys().public_key()).unwrap();
    }

    #[test]
    fn json_has_only_cnsa_algorithms() {
        let m = build(vec![entry("a", b"x")]).unwrap();
        let json = serde_json::to_string(&m).unwrap();
        for banned in ["sha256", "blake3", "ed25519", "ml-dsa-65", "slh-dsa"] {
            assert!(!json.contains(banned), "found {banned} in {json}");
        }
        assert!(json.contains("\"ml-dsa-87\""));
        assert_eq!(ManifestV2::from_json(&json).unwrap(), m);
    }

    #[test]
    fn root_is_sha384_of_canonical_content() {
        let m = build(vec![entry("a", b"x")]).unwrap();
        let expected = format!(
            concat!(
                r#"{{"counterstamp":null,"created":"{}","entries":[{{"mtime_unix":1700000000,"#,
                r#""path":"a","sha384":"{}","size":1}}],"host":"host-1","schema":2,"#,
                r#""scope":{{"kind":"directory","root":"/srv/app"}},"type":"baseline"}}"#
            ),
            CREATED,
            hash::sha384_hex(b"x")
        );
        assert_eq!(m.root, hash::sha384_hex(expected.as_bytes()));
    }

    #[test]
    fn tampering_is_detected() {
        let pk = keys().public_key();
        let base = build(vec![entry("a", b"x"), entry("b", b"y")]).unwrap();

        let mut m = base.clone();
        m.entries[0].sha384 = hash::sha384_hex(b"z");
        assert!(matches!(m.verify(&pk), Err(Error::RootMismatch { .. })));

        let mut m = base.clone();
        m.host = "other".into();
        assert!(m.verify(&pk).is_err());

        let mut m = base.clone();
        m.root = "0".repeat(96);
        assert!(m.verify(&pk).is_err());

        let mut m = base.clone();
        m.fingerprint = "0".repeat(96);
        assert!(format!("{}", m.verify(&pk).unwrap_err()).contains("fingerprint"));

        let mut m = base;
        m.entries.swap(0, 1);
        assert!(m.verify(&pk).is_err());
    }

    #[test]
    fn foreign_key_fails() {
        let m = build(vec![entry("a", b"x")]).unwrap();
        let other = CnsaKeys::generate().unwrap().public_key();
        assert!(m.verify(&other).is_err());
    }

    #[test]
    fn bad_entries_and_fields_are_rejected() {
        assert!(build(vec![entry("a", b"1"), entry("a", b"2")]).is_err());
        for bad in ["", "/abs", "a/../b", "a//b", "a\\b", "dir/"] {
            assert!(build(vec![entry(bad, b"x")]).is_err(), "{bad:?}");
        }
        let mut e = entry("a", b"x");
        e.sha384 = "ab".repeat(32);
        assert!(build(vec![e]).is_err());
        assert!(ManifestV2::build("", scope(), CREATED, None, vec![], keys()).is_err());
        assert!(ManifestV2::build("h", scope(), "soon", None, vec![], keys()).is_err());
    }

    #[test]
    fn schema_and_unknown_fields_are_strict() {
        let m = build(vec![]).unwrap();
        let mut v = serde_json::to_value(&m).unwrap();
        v["schema"] = Value::from(1);
        let parsed = ManifestV2::from_json(&v.to_string()).unwrap();
        assert!(parsed.verify(&keys().public_key()).is_err());

        let mut v = serde_json::to_value(&m).unwrap();
        v["entries"] = serde_json::json!([{
            "path": "a", "size": 1, "sha384": "ab".repeat(48), "mtime_unix": 0, "blake3": "x"
        }]);
        assert!(ManifestV2::from_json(&v.to_string()).is_err());

        let mut v = serde_json::to_value(&m).unwrap();
        v["signatures"]["ed25519"] = Value::from("AAAA");
        assert!(ManifestV2::from_json(&v.to_string()).is_err());
    }

    #[test]
    fn drift_reports_sha384_changes() {
        let before = [entry("a", b"x")];
        let after = [entry("a", b"y")];
        let report = crate::drift::diff_entries(&before, &after);
        assert_eq!(report.changed.len(), 1);
        assert!(report.changed[0].detail.contains("sha384 changed"));
    }
}
