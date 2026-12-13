//! Filesystem layout for the signer's key material.
//!
//! Keys live under a single directory owned by the signer. A directory holds
//! exactly one profile; `MANIFEST.json` names it through its `schema`.
//!
//! ```text
//! keys/                              (profile cnsa2, schema 2: the default)
//!   ml-dsa-87.key    {"schema":2,"algorithm":"ml-dsa-87","kind":"private","bytes":"<b64 seed>"}
//!   ml-dsa-87.pub    {...,"kind":"public","bytes":"<b64 public key>"}
//!   MANIFEST.json    {"schema":2,"fingerprint":"<sha384 hex>","created":"<rfc3339>","tool":{...}}
//!
//! keys/                              (profile v1, schema 1)
//!   ed25519.key      {"schema":1,"algorithm":"ed25519","kind":"private","bytes":"<b64 seed>"}
//!   ed25519.pub      {...,"kind":"public","bytes":"<b64 public key>"}
//!   ml-dsa.key       {"schema":1,"algorithm":"ml-dsa-65",...}
//!   ml-dsa.pub
//!   slh-dsa.key      {"schema":1,"algorithm":"slh-dsa-128s",...}
//!   slh-dsa.pub
//!   MANIFEST.json    {"schema":1,"fingerprint":"<sha256 hex>",...}
//! ```
//!
//! The public keys are the pinned trust anchor; the fingerprint is the
//! identity that manifests and ledger genesis records carry. Private key files
//! are never copied to a verifier host.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail};
use serde::{Deserialize, Serialize};

use sealmark_core::{
    CnsaKeys, CnsaPublicKey, ML_DSA_87, ML_DSA_87_PK_LEN, ML_DSA_87_SEED_LEN, PinnedRef, Profile,
    SignerRef, SuiteKeys, SuitePublicKeys, signature,
};

/// Private key material for one profile, with its derived public keys.
#[derive(Debug, Clone)]
pub enum KeySet {
    V1 {
        keys: SuiteKeys,
        pubkeys: SuitePublicKeys,
    },
    Cnsa2 {
        keys: CnsaKeys,
        pubkey: CnsaPublicKey,
    },
}

/// Pinned public keys for one profile (the verifier-side load).
#[derive(Debug, Clone, PartialEq)]
pub enum PublicKeySet {
    V1(SuitePublicKeys),
    Cnsa2(CnsaPublicKey),
}

impl KeySet {
    pub fn profile(&self) -> Profile {
        match self {
            KeySet::V1 { .. } => Profile::V1,
            KeySet::Cnsa2 { .. } => Profile::Cnsa2,
        }
    }

    /// The signing view the core takes.
    pub fn signer(&self) -> SignerRef<'_> {
        match self {
            KeySet::V1 { keys, .. } => keys.into(),
            KeySet::Cnsa2 { keys, .. } => keys.into(),
        }
    }

    /// The verifying view the core takes.
    pub fn pinned(&self) -> PinnedRef<'_> {
        match self {
            KeySet::V1 { pubkeys, .. } => pubkeys.into(),
            KeySet::Cnsa2 { pubkey, .. } => pubkey.into(),
        }
    }
}

impl PublicKeySet {
    pub fn profile(&self) -> Profile {
        self.pinned().profile()
    }

    /// The verifying view the core takes.
    pub fn pinned(&self) -> PinnedRef<'_> {
        match self {
            PublicKeySet::V1(k) => k.into(),
            PublicKeySet::Cnsa2(k) => k.into(),
        }
    }

    pub fn fingerprint(&self) -> String {
        self.pinned().fingerprint()
    }
}

/// One key file of a profile: where it lives, what it holds, how long it is.
struct KeyFile {
    stem: &'static str,
    algorithm: &'static str,
    private_len: usize,
    public_len: usize,
}

const V1_FILES: [KeyFile; 3] = [
    KeyFile {
        stem: "ed25519",
        algorithm: "ed25519",
        private_len: signature::ED25519_SEED_LEN,
        public_len: signature::ED25519_PK_LEN,
    },
    KeyFile {
        stem: "ml-dsa",
        algorithm: "ml-dsa-65",
        private_len: signature::ML_DSA_SEED_LEN,
        public_len: signature::ML_DSA_PK_LEN,
    },
    KeyFile {
        stem: "slh-dsa",
        algorithm: "slh-dsa-128s",
        private_len: signature::SLH_DSA_SK_LEN,
        public_len: signature::SLH_DSA_PK_LEN,
    },
];

const CNSA2_FILES: [KeyFile; 1] = [KeyFile {
    stem: "ml-dsa-87",
    algorithm: ML_DSA_87,
    private_len: ML_DSA_87_SEED_LEN,
    public_len: ML_DSA_87_PK_LEN,
}];

fn files(profile: Profile) -> &'static [KeyFile] {
    match profile {
        Profile::V1 => &V1_FILES,
        Profile::Cnsa2 => &CNSA2_FILES,
    }
}

impl KeyFile {
    fn private_path(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.key", self.stem))
    }

    fn public_path(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.pub", self.stem))
    }
}

/// Key-file envelope, shared by private and public files. `schema` is the
/// profile's schema number; `kind` is `"private"` or `"public"`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileEnvelope {
    schema: u32,
    algorithm: String,
    kind: String,
    bytes: String,
}

/// The fingerprint MANIFEST.json written alongside the key files.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeysManifest {
    pub schema: u32,
    pub fingerprint: String,
    pub created: String,
    pub tool: Tool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    pub version: String,
}

/// Work out which profile a keys directory holds. `MANIFEST.json` decides
/// when present; otherwise the public key files do, and a directory holding
/// files of both profiles is refused.
pub fn detect_profile(dir: &Path) -> Result<Profile, anyhow::Error> {
    let manifest_path = dir.join("MANIFEST.json");
    if manifest_path.is_file() {
        let manifest = read_keys_manifest(&manifest_path)?;
        return Profile::from_schema(manifest.schema).map_err(|e| anyhow!("MANIFEST.json: {e}"));
    }
    let present: Vec<Profile> = Profile::ALL
        .into_iter()
        .filter(|p| files(*p).iter().any(|f| f.public_path(dir).is_file()))
        .collect();
    match present.as_slice() {
        [one] => Ok(*one),
        [] => bail!("{}: no public key files found", dir.display()),
        _ => bail!(
            "{}: holds key files of more than one profile; keep one profile per directory",
            dir.display()
        ),
    }
}

/// Whether the directory holds the private key files of its profile.
pub fn has_private(dir: &Path, profile: Profile) -> bool {
    files(profile).iter().all(|f| f.private_path(dir).is_file())
}

/// Load the full key set (private + public) from a directory.
pub fn load_full(dir: &Path) -> Result<KeySet, anyhow::Error> {
    let profile = detect_profile(dir)?;
    let secrets: Vec<Vec<u8>> = files(profile)
        .iter()
        .map(|f| load_private(f, dir, profile))
        .collect::<Result<_, _>>()?;

    let set = match profile {
        Profile::V1 => {
            let mut keys = SuiteKeys {
                ed25519_seed: [0u8; signature::ED25519_SEED_LEN],
                ml_dsa_seed: [0u8; signature::ML_DSA_SEED_LEN],
                slh_dsa_sk: [0u8; signature::SLH_DSA_SK_LEN],
            };
            keys.ed25519_seed.copy_from_slice(&secrets[0]);
            keys.ml_dsa_seed.copy_from_slice(&secrets[1]);
            keys.slh_dsa_sk.copy_from_slice(&secrets[2]);
            let pubkeys = keys
                .public_keys()
                .map_err(|e| anyhow!("derive public keys from private seeds: {e}"))?;
            KeySet::V1 { keys, pubkeys }
        }
        Profile::Cnsa2 => {
            let mut seed = [0u8; ML_DSA_87_SEED_LEN];
            seed.copy_from_slice(&secrets[0]);
            let keys = CnsaKeys {
                ml_dsa_87_seed: seed,
            };
            let pubkey = keys.public_key();
            KeySet::Cnsa2 { keys, pubkey }
        }
    };
    Ok(set)
}

/// Load the public-key set from a directory (no private material: the
/// verifier-side load).
pub fn load_public(dir: &Path) -> Result<PublicKeySet, anyhow::Error> {
    let profile = detect_profile(dir)?;
    let publics: Vec<Vec<u8>> = files(profile)
        .iter()
        .map(|f| load_public_file(f, dir, profile))
        .collect::<Result<_, _>>()?;

    let set = match profile {
        Profile::V1 => {
            let mut ed25519_pk = [0u8; signature::ED25519_PK_LEN];
            ed25519_pk.copy_from_slice(&publics[0]);
            let mut slh_dsa_pk = [0u8; signature::SLH_DSA_PK_LEN];
            slh_dsa_pk.copy_from_slice(&publics[2]);
            PublicKeySet::V1(SuitePublicKeys {
                ed25519_pk,
                ml_dsa_pk: publics[1].clone(),
                slh_dsa_pk,
            })
        }
        Profile::Cnsa2 => PublicKeySet::Cnsa2(CnsaPublicKey::from_bytes(publics[0].clone())?),
    };

    // Consistency: MANIFEST.json, if present, must agree with the files.
    let manifest_path = dir.join("MANIFEST.json");
    if manifest_path.is_file() {
        let manifest = read_keys_manifest(&manifest_path)?;
        let derived = set.fingerprint();
        if manifest.fingerprint != derived {
            bail!(
                "MANIFEST.json fingerprint mismatch: stored {:?}, re-derived {:?}",
                manifest.fingerprint,
                derived
            );
        }
    }

    Ok(set)
}

/// Generate a fresh key set of `profile` and write it into `dir`. Refuses a
/// directory that already holds keys, so a keygen never overwrites a signer.
pub fn generate(
    dir: &Path,
    profile: Profile,
    tool_name: &str,
    tool_version: &str,
) -> Result<KeySet, anyhow::Error> {
    if dir.join("MANIFEST.json").exists()
        || Profile::ALL
            .into_iter()
            .flat_map(|p| files(p).iter())
            .any(|f| f.private_path(dir).exists() || f.public_path(dir).exists())
    {
        bail!(
            "{}: already holds keys; choose an empty directory",
            dir.display()
        );
    }

    let set = match profile {
        Profile::V1 => {
            let keys = SuiteKeys::generate()?;
            let pubkeys = keys.public_keys()?;
            KeySet::V1 { keys, pubkeys }
        }
        Profile::Cnsa2 => {
            let keys = CnsaKeys::generate()?;
            let pubkey = keys.public_key();
            KeySet::Cnsa2 { keys, pubkey }
        }
    };

    let (secrets, publics): (Vec<&[u8]>, Vec<&[u8]>) = match &set {
        KeySet::V1 { keys, pubkeys } => (
            vec![&keys.ed25519_seed, &keys.ml_dsa_seed, &keys.slh_dsa_sk],
            vec![&pubkeys.ed25519_pk, &pubkeys.ml_dsa_pk, &pubkeys.slh_dsa_pk],
        ),
        KeySet::Cnsa2 { keys, pubkey } => (vec![&keys.ml_dsa_87_seed], vec![&pubkey.ml_dsa_87_pk]),
    };

    std::fs::create_dir_all(dir)?;
    for ((file, secret), public) in files(profile).iter().zip(secrets).zip(publics) {
        write_envelope(&file.private_path(dir), profile, file, "private", secret)?;
        write_envelope(&file.public_path(dir), profile, file, "public", public)?;
    }

    let manifest = KeysManifest {
        schema: profile.schema(),
        fingerprint: set.pinned().fingerprint(),
        created: sealmark_core::now_utc_rfc3339()?,
        tool: Tool {
            name: tool_name.to_string(),
            version: tool_version.to_string(),
        },
    };
    std::fs::write(
        dir.join("MANIFEST.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;

    Ok(set)
}

/// The file names a profile writes, for messages.
pub fn file_names(profile: Profile) -> Vec<String> {
    files(profile)
        .iter()
        .map(|f| format!("{}.{{key,pub}}", f.stem))
        .chain(std::iter::once("MANIFEST.json".to_string()))
        .collect()
}

// ---- private helpers ------------------------------------------------------

fn read_keys_manifest(path: &Path) -> Result<KeysManifest, anyhow::Error> {
    let raw = std::fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|e| anyhow!("MANIFEST.json: parse: {e}"))
}

fn read_envelope(
    path: &Path,
    profile: Profile,
    file: &KeyFile,
    kind: &str,
) -> Result<KeyFileEnvelope, anyhow::Error> {
    let raw = std::fs::read_to_string(path).map_err(|e| anyhow!("read {}: {e}", path.display()))?;
    let env: KeyFileEnvelope =
        serde_json::from_str(&raw).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
    let schema = profile.schema();
    if env.schema != schema {
        bail!(
            "{}: schema: expected {schema}, got {}",
            path.display(),
            env.schema
        );
    }
    if env.algorithm != file.algorithm {
        bail!(
            "{}: algorithm: expected {:?}, got {:?}",
            path.display(),
            file.algorithm,
            env.algorithm
        );
    }
    if env.kind != kind {
        bail!(
            "{}: kind: expected {kind:?}, got {:?}",
            path.display(),
            env.kind
        );
    }
    Ok(env)
}

fn load_private(file: &KeyFile, dir: &Path, profile: Profile) -> Result<Vec<u8>, anyhow::Error> {
    let path = file.private_path(dir);
    let env = read_envelope(&path, profile, file, "private")?;
    sealmark_core::decode_private_key_b64(&env.bytes, file.private_len, file.algorithm)
        .map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn load_public_file(
    file: &KeyFile,
    dir: &Path,
    profile: Profile,
) -> Result<Vec<u8>, anyhow::Error> {
    let path = file.public_path(dir);
    let env = read_envelope(&path, profile, file, "public")?;
    sealmark_core::decode_public_key_b64(&env.bytes, file.public_len, file.algorithm)
        .map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn write_envelope(
    path: &Path,
    profile: Profile,
    file: &KeyFile,
    kind: &str,
    bytes: &[u8],
) -> Result<(), anyhow::Error> {
    let env = KeyFileEnvelope {
        schema: profile.schema(),
        algorithm: file.algorithm.to_string(),
        kind: kind.to_string(),
        bytes: if kind == "private" {
            sealmark_core::encode_private_key_b64(bytes)
        } else {
            sealmark_core::encode_public_key_b64(bytes)
        },
    };
    std::fs::write(path, serde_json::to_string_pretty(&env)?)?;
    Ok(())
}

/// Writes a file to `path`, creating parent directories as needed.
pub fn atomic_write(path: &Path, contents: &str) -> Result<(), anyhow::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
