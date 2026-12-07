//! Filesystem layout for the signer's key material.
//!
//! Keys live under a single directory owned by the signer:
//!
//! ```text
//! keys/
//!   ed25519.key      {"schema":1,"algorithm":"ed25519","kind":"private","bytes":"<b64 seed>"}
//!   ed25519.pub      {...,"kind":"public","bytes":"<b64 public key>"}
//!   ml-dsa.key       {"schema":1,"algorithm":"ml-dsa-65","kind":"private","bytes":"<b64 seed>"}
//!   ml-dsa.pub       {...,"kind":"public","bytes":"<b64 public key>"}
//!   slh-dsa.key      {"schema":1,"algorithm":"slh-dsa-128s","kind":"private","bytes":"<b64 seed>"}
//!   slh-dsa.pub      {...,"kind":"public","bytes":"<b64 public key>"}
//!   MANIFEST.json    {"schema":1,"fingerprint":"<hex>","created":"<rfc3339>","tool":{...}}
//! ```
//!
//! The three public keys are the pinned trust anchor; the fingerprint is the
//! identity that manifests and ledger genesis records carry. Private key files
//! are never copied to a verifier host.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail};
use serde::{Deserialize, Serialize};

use sealmark_core::signature;
use sealmark_core::{SuiteKeys, SuitePublicKeys};

const SCHEMA: u32 = 1;

/// The three-suite key material loaded from a directory.
#[derive(Debug, Clone)]
pub struct KeySet {
    pub keys: SuiteKeys,
    pub pubkeys: SuitePublicKeys,
}

/// Private-key file envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateKeyFile {
    schema: u32,
    algorithm: String,
    kind: String,
    bytes: String,
}

/// Public-key file envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    schema: u32,
    algorithm: String,
    kind: String,
    bytes: String,
}

/// Size constants live in the core so the two layers cannot drift.
const ED25519_SEED_LEN: usize = signature::ED25519_SEED_LEN;
const ED25519_PK_LEN: usize = signature::ED25519_PK_LEN;
const ML_DSA_SEED_LEN: usize = signature::ML_DSA_SEED_LEN;
const ML_DSA_PK_LEN: usize = signature::ML_DSA_PK_LEN;
const SLH_DSA_SK_LEN: usize = signature::SLH_DSA_SK_LEN;
const SLH_DSA_PK_LEN: usize = signature::SLH_DSA_PK_LEN;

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

/// Load the full key set (private + public) from a directory.
pub fn load_full(dir: &Path) -> Result<KeySet, anyhow::Error> {
    let ed25519_seed = load_private(dir.join("ed25519.key"), "ed25519", ED25519_SEED_LEN)?;
    let ml_dsa_seed = load_private(dir.join("ml-dsa.key"), "ml-dsa-65", ML_DSA_SEED_LEN)?;
    let slh_dsa_sk = load_private(dir.join("slh-dsa.key"), "slh-dsa-128s", SLH_DSA_SK_LEN)?;

    let mut keys = SuiteKeys {
        ed25519_seed: [0u8; signature::ED25519_SEED_LEN],
        ml_dsa_seed: [0u8; signature::ML_DSA_SEED_LEN],
        slh_dsa_sk: [0u8; signature::SLH_DSA_SK_LEN],
    };
    keys.ed25519_seed.copy_from_slice(&ed25519_seed);
    keys.ml_dsa_seed.copy_from_slice(&ml_dsa_seed);
    keys.slh_dsa_sk.copy_from_slice(&slh_dsa_sk);

    let pubkeys = keys
        .public_keys()
        .map_err(|e| anyhow!("derive public keys from private seeds: {e}"))?;

    Ok(KeySet { keys, pubkeys })
}

/// Load the public-key set from a directory (no private material — the
/// verifier-side load).
pub fn load_public(dir: &Path) -> Result<SuitePublicKeys, anyhow::Error> {
    let ed25519_pk = load_public_b64(dir.join("ed25519.pub"), "ed25519", ED25519_PK_LEN)?;
    let ml_dsa_pk = load_public_b64(dir.join("ml-dsa.pub"), "ml-dsa-65", ML_DSA_PK_LEN)?;
    let slh_dsa_pk = load_public_b64(dir.join("slh-dsa.pub"), "slh-dsa-128s", SLH_DSA_PK_LEN)?;

    let mut ed25519_arr = [0u8; signature::ED25519_PK_LEN];
    ed25519_arr.copy_from_slice(&ed25519_pk);
    let mut slh_dsa_arr = [0u8; signature::SLH_DSA_PK_LEN];
    slh_dsa_arr.copy_from_slice(&slh_dsa_pk);

    let pubkeys = SuitePublicKeys {
        ed25519_pk: ed25519_arr,
        ml_dsa_pk,
        slh_dsa_pk: slh_dsa_arr,
    };

    // Consistency: MANIFEST.json, if present, must agree with the files.
    let manifest_path = dir.join("MANIFEST.json");
    if manifest_path.is_file() {
        let raw = std::fs::read_to_string(&manifest_path)?;
        let manifest: KeysManifest =
            serde_json::from_str(&raw).map_err(|e| anyhow!("MANIFEST.json: parse: {e}"))?;
        if manifest.schema != SCHEMA {
            bail!(
                "MANIFEST.json: schema: expected {SCHEMA}, got {}",
                manifest.schema
            );
        }
        let derived = pubkeys.fingerprint();
        if manifest.fingerprint != derived {
            bail!(
                "MANIFEST.json fingerprint mismatch: stored {:?}, re-derived {:?}",
                manifest.fingerprint,
                derived
            );
        }
    }

    Ok(pubkeys)
}

/// Generate a fresh key set and write it into `dir`.
pub fn generate(dir: &Path, tool_name: &str, tool_version: &str) -> Result<KeySet, anyhow::Error> {
    let keys = SuiteKeys::generate()?;
    let pubkeys = keys.public_keys()?;

    std::fs::create_dir_all(dir)?;

    write_private(
        &dir.join("ed25519.key"),
        "ed25519",
        &keys.ed25519_seed,
        ED25519_SEED_LEN,
    )?;
    write_public(
        &dir.join("ed25519.pub"),
        "ed25519",
        &pubkeys.ed25519_pk,
        ED25519_PK_LEN,
    )?;

    write_private(
        &dir.join("ml-dsa.key"),
        "ml-dsa-65",
        &keys.ml_dsa_seed,
        ML_DSA_SEED_LEN,
    )?;
    write_public(
        &dir.join("ml-dsa.pub"),
        "ml-dsa-65",
        &pubkeys.ml_dsa_pk,
        ML_DSA_PK_LEN,
    )?;

    write_private(
        &dir.join("slh-dsa.key"),
        "slh-dsa-128s",
        &keys.slh_dsa_sk,
        SLH_DSA_SK_LEN,
    )?;
    write_public(
        &dir.join("slh-dsa.pub"),
        "slh-dsa-128s",
        &pubkeys.slh_dsa_pk,
        SLH_DSA_PK_LEN,
    )?;

    let manifest = KeysManifest {
        schema: SCHEMA,
        fingerprint: pubkeys.fingerprint(),
        created: sealmark_core::now_utc_rfc3339()?,
        tool: Tool {
            name: tool_name.to_string(),
            version: tool_version.to_string(),
        },
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(dir.join("MANIFEST.json"), manifest_json)?;

    Ok(KeySet { keys, pubkeys })
}

// ---- private helpers ------------------------------------------------------

fn load_private(
    path: PathBuf,
    algorithm: &str,
    expected_len: usize,
) -> Result<Vec<u8>, anyhow::Error> {
    let raw =
        std::fs::read_to_string(&path).map_err(|e| anyhow!("read {}: {e}", path.display()))?;
    let file: PrivateKeyFile =
        serde_json::from_str(&raw).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
    if file.schema != SCHEMA {
        bail!(
            "{}: schema: expected {SCHEMA}, got {}",
            path.display(),
            file.schema
        );
    }
    if file.algorithm != algorithm {
        bail!(
            "{}: algorithm: expected {algorithm:?}, got {:?}",
            path.display(),
            file.algorithm
        );
    }
    if file.kind != "private" {
        bail!(
            "{}: kind: expected \"private\", got {:?}",
            path.display(),
            file.kind
        );
    }
    let bytes = sealmark_core::decode_private_key_b64(&file.bytes, expected_len, algorithm)
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    Ok(bytes)
}

fn load_public_b64(
    path: PathBuf,
    algorithm: &str,
    expected_len: usize,
) -> Result<Vec<u8>, anyhow::Error> {
    let raw =
        std::fs::read_to_string(&path).map_err(|e| anyhow!("read {}: {e}", path.display()))?;
    let file: PublicKeyFile =
        serde_json::from_str(&raw).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
    if file.schema != SCHEMA {
        bail!(
            "{}: schema: expected {SCHEMA}, got {}",
            path.display(),
            file.schema
        );
    }
    if file.algorithm != algorithm {
        bail!(
            "{}: algorithm: expected {algorithm:?}, got {:?}",
            path.display(),
            file.algorithm
        );
    }
    if file.kind != "public" {
        bail!(
            "{}: kind: expected \"public\", got {:?}",
            path.display(),
            file.kind
        );
    }
    let bytes = sealmark_core::decode_public_key_b64(&file.bytes, expected_len, algorithm)
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    Ok(bytes)
}

fn write_private(
    path: &Path,
    algorithm: &str,
    bytes: &[u8],
    _expected_len: usize,
) -> Result<(), anyhow::Error> {
    let file = PrivateKeyFile {
        schema: SCHEMA,
        algorithm: algorithm.to_string(),
        kind: "private".to_string(),
        bytes: sealmark_core::encode_private_key_b64(bytes),
    };
    std::fs::write(path, serde_json::to_string_pretty(&file)?)?;
    Ok(())
}

fn write_public(
    path: &Path,
    algorithm: &str,
    bytes: &[u8],
    _expected_len: usize,
) -> Result<(), anyhow::Error> {
    let file = PublicKeyFile {
        schema: SCHEMA,
        algorithm: algorithm.to_string(),
        kind: "public".to_string(),
        bytes: sealmark_core::encode_public_key_b64(bytes),
    };
    std::fs::write(path, serde_json::to_string_pretty(&file)?)?;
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
