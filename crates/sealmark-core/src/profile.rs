//! Format profiles: which algorithms an artifact uses.
//!
//! Every artifact names its profile through its `schema` number, and the
//! profile alone fixes the signature suite and the hash function. There is
//! no per-field algorithm choice, so a verifier never has to negotiate.
//!
//! | Profile | Schema | Signatures | Hashes |
//! | ------- | ------ | ---------- | ------ |
//! | [`Profile::V1`] | 1 | Ed25519 + ML-DSA-65 + SLH-DSA-128s | SHA-256, BLAKE3 |
//! | [`Profile::Cnsa2`] | 2 | ML-DSA-87 | SHA-384 |

use crate::error::{Error, Result};

/// The algorithm profile of an artifact or a key set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// The original triple-suite profile (schema 1).
    V1,
    /// The NSA CNSA 2.0 profile (schema 2): ML-DSA-87 and SHA-384 only.
    Cnsa2,
}

impl Profile {
    /// Every profile this build understands, oldest first.
    pub const ALL: [Profile; 2] = [Profile::V1, Profile::Cnsa2];

    /// The profile new key sets use unless the caller asks otherwise.
    pub const DEFAULT: Profile = Profile::Cnsa2;

    /// The `schema` number artifacts of this profile carry.
    pub const fn schema(self) -> u32 {
        match self {
            Profile::V1 => 1,
            Profile::Cnsa2 => 2,
        }
    }

    /// The short name used on the command line and in error messages.
    pub const fn name(self) -> &'static str {
        match self {
            Profile::V1 => "v1",
            Profile::Cnsa2 => "cnsa2",
        }
    }

    /// Look a profile up by its `schema` number.
    pub fn from_schema(schema: u32) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.schema() == schema)
            .ok_or_else(|| Error::Structure(format!("schema: unsupported version {schema}")))
    }

    /// Look a profile up by its short name.
    pub fn from_name(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| Error::Structure(format!("profile: unknown {name:?} (use v1 or cnsa2)")))
    }

    /// Require two profiles to match, naming both in the error.
    pub fn expect(self, actual: Profile, what: &str) -> Result<()> {
        if self == actual {
            Ok(())
        } else {
            Err(Error::Structure(format!(
                "{what} uses profile {} (schema {}), but the keys are profile {} (schema {})",
                actual.name(),
                actual.schema(),
                self.name(),
                self.schema()
            )))
        }
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_and_name_round_trip() {
        for p in Profile::ALL {
            assert_eq!(Profile::from_schema(p.schema()).unwrap(), p);
            assert_eq!(Profile::from_name(p.name()).unwrap(), p);
        }
        assert!(Profile::from_schema(0).is_err());
        assert!(Profile::from_schema(3).is_err());
        assert!(Profile::from_name("gov").is_err());
    }

    #[test]
    fn default_is_cnsa2() {
        assert_eq!(Profile::DEFAULT, Profile::Cnsa2);
    }
}
