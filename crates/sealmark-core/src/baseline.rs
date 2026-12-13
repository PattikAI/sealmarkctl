//! A baseline manifest of either format, chosen by its `schema`.
//!
//! The CLI reads manifests through [`Baseline`] so that one code path
//! handles both formats: v1 artifacts keep verifying, and v2 (CNSA 2.0)
//! artifacts are recognised by their schema number.

use serde::Deserialize;

use crate::error::Result;
use crate::keyset::PinnedRef;
use crate::manifest::{Manifest, Scope};
use crate::manifest_v2::ManifestV2;
use crate::profile::Profile;

/// A parsed baseline manifest of a known format.
#[derive(Clone, Debug, PartialEq)]
pub enum Baseline {
    /// Format v1 (schema 1).
    V1(Manifest),
    /// Format v2, CNSA 2.0 (schema 2).
    Cnsa2(ManifestV2),
}

/// Reads only `schema`, so the strict parser for that format can run next.
#[derive(Deserialize)]
struct SchemaPeek {
    schema: u32,
}

impl Baseline {
    /// Parse a manifest, picking the strict parser by its `schema` field.
    pub fn from_json(json: &str) -> Result<Self> {
        let peek: SchemaPeek = serde_json::from_str(json)?;
        match Profile::from_schema(peek.schema)? {
            Profile::V1 => Ok(Baseline::V1(Manifest::from_json(json)?)),
            Profile::Cnsa2 => Ok(Baseline::Cnsa2(ManifestV2::from_json(json)?)),
        }
    }

    /// Verify against pinned keys. The keys must be of the manifest's
    /// profile.
    pub fn verify<'a>(&self, pinned: impl Into<PinnedRef<'a>>) -> Result<()> {
        match (self, pinned.into()) {
            (Baseline::V1(m), PinnedRef::V1(k)) => m.verify(k),
            (Baseline::Cnsa2(m), PinnedRef::Cnsa2(k)) => m.verify(k),
            (m, k) => k.profile().expect(m.profile(), "manifest"),
        }
    }

    /// Recompute the root and compare it with the stored one (no signature
    /// check).
    pub fn verify_root(&self) -> Result<()> {
        match self {
            Baseline::V1(m) => m.verify_root(),
            Baseline::Cnsa2(m) => m.verify_root().map(|_| ()),
        }
    }

    /// The manifest's profile.
    pub fn profile(&self) -> Profile {
        match self {
            Baseline::V1(_) => Profile::V1,
            Baseline::Cnsa2(_) => Profile::Cnsa2,
        }
    }

    /// Host identity.
    pub fn host(&self) -> &str {
        match self {
            Baseline::V1(m) => &m.host,
            Baseline::Cnsa2(m) => &m.host,
        }
    }

    /// Covered scope.
    pub fn scope(&self) -> &Scope {
        match self {
            Baseline::V1(m) => &m.scope,
            Baseline::Cnsa2(m) => &m.scope,
        }
    }

    /// Creation time (RFC 3339 UTC).
    pub fn created(&self) -> &str {
        match self {
            Baseline::V1(m) => &m.created,
            Baseline::Cnsa2(m) => &m.created,
        }
    }

    /// Reserved counterstamp.
    pub fn counterstamp(&self) -> Option<&str> {
        match self {
            Baseline::V1(m) => m.counterstamp.as_deref(),
            Baseline::Cnsa2(m) => m.counterstamp.as_deref(),
        }
    }

    /// Signer fingerprint (hex).
    pub fn fingerprint(&self) -> &str {
        match self {
            Baseline::V1(m) => &m.fingerprint,
            Baseline::Cnsa2(m) => &m.fingerprint,
        }
    }

    /// Content root (hex).
    pub fn root(&self) -> &str {
        match self {
            Baseline::V1(m) => &m.root,
            Baseline::Cnsa2(m) => &m.root,
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        match self {
            Baseline::V1(m) => m.len(),
            Baseline::Cnsa2(m) => m.len(),
        }
    }

    /// `true` iff there are no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pretty JSON, as written to disk.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(match self {
            Baseline::V1(m) => serde_json::to_string_pretty(m)?,
            Baseline::Cnsa2(m) => serde_json::to_string_pretty(m)?,
        })
    }
}

impl From<Manifest> for Baseline {
    fn from(m: Manifest) -> Self {
        Baseline::V1(m)
    }
}

impl From<ManifestV2> for Baseline {
    fn from(m: ManifestV2) -> Self {
        Baseline::Cnsa2(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ScopeKind;
    use crate::manifest_v2::FileEntryV2;

    fn scope() -> Scope {
        Scope {
            kind: ScopeKind::Directory,
            root: "/srv".into(),
        }
    }

    fn v1() -> Manifest {
        let e = crate::manifest::FileEntry::measure("a".into(), 1, 0, b"x");
        let keys = crate::testutil::shared_keys();
        Manifest::build("h", scope(), "2027-01-01T00:00:00Z", None, vec![e], keys).unwrap()
    }

    fn v2() -> ManifestV2 {
        let e = FileEntryV2::measure("a".into(), 1, 0, b"x");
        let keys = crate::testutil::shared_cnsa_keys();
        ManifestV2::build("h", scope(), "2027-01-01T00:00:00Z", None, vec![e], keys).unwrap()
    }

    #[test]
    fn dispatches_by_schema_and_both_formats_verify() {
        let v1_keys = crate::testutil::shared_keys().public_keys().unwrap();
        let v2_key = crate::testutil::shared_cnsa_keys().public_key();

        let b1 = Baseline::from_json(&serde_json::to_string(&v1()).unwrap()).unwrap();
        assert_eq!(b1.profile(), Profile::V1);
        b1.verify(&v1_keys).unwrap();

        let b2 = Baseline::from_json(&serde_json::to_string(&v2()).unwrap()).unwrap();
        assert_eq!(b2.profile(), Profile::Cnsa2);
        b2.verify(&v2_key).unwrap();

        let err = b1.verify(&v2_key).unwrap_err();
        assert!(format!("{err}").contains("profile"), "{err}");
        assert!(b2.verify(&v1_keys).is_err());
    }

    #[test]
    fn a_v2_body_labelled_schema_1_does_not_parse() {
        let mut v = serde_json::to_value(v2()).unwrap();
        v["schema"] = 1.into();
        assert!(Baseline::from_json(&v.to_string()).is_err());
    }

    #[test]
    fn unknown_or_missing_schema_is_rejected() {
        assert!(Baseline::from_json(r#"{"schema":3}"#).is_err());
        assert!(Baseline::from_json(r#"{"type":"baseline"}"#).is_err());
        assert!(Baseline::from_json("[]").is_err());
    }
}
