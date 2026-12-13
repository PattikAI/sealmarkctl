//! `sealmarkctl` — CLI for SealMark.
//!
//! The CLI is the IO layer: it walks scopes, reads/writes manifests and
//! ledgers, and loads/generates keys. All verification logic lives in
//! `sealmark-core`.
//!
//! Exit codes (documented in README):
//! * `0` — success
//! * `2` — usage error (clap, standard)
//! * `5` — local failure (IO, verification, environment)

use std::path::PathBuf;

use clap::{Parser, Subcommand};

mod commands;
mod keys;
mod output;
mod walk;

use commands::*;
use output::Outcome;

#[derive(Parser)]
#[command(
    name = "sealmarkctl",
    version,
    about = "SealMark — signed, content-addressed baselines and hash-chained audit ledgers",
    long_about = "sealmarkctl builds and verifies signed baseline manifests and append-only hash-chained audit ledgers.\n\nAll verification is offline and works against pinned public keys in a keys directory."
)]
struct Cli {
    /// Emit machine-readable JSON output (see --help).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a fresh keypair (CNSA 2.0 ML-DSA-87 by default).
    Keygen {
        /// Directory to write keys into (created if missing; must not hold keys).
        #[arg(long, default_value = "keys")]
        keys: PathBuf,
        /// Key profile: `cnsa2` (ML-DSA-87 + SHA-384, schema 2) or `v1`
        /// (Ed25519 + ML-DSA-65 + SLH-DSA-128s, schema 1).
        #[arg(long, default_value = "cnsa2", value_parser = parse_profile)]
        profile: sealmark_core::Profile,
    },
    /// Manage baseline manifests.
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCommand,
    },
    /// Manage the hash-chained audit ledger.
    Ledger {
        #[command(subcommand)]
        cmd: LedgerCommand,
    },
    /// Verify a binary-document OpenPGP (RFC 9580) signature.
    Openpgp {
        #[command(subcommand)]
        cmd: OpenpgpCommand,
    },
    /// Diagnose the artifacts: keyset integrity, manifest verify, ledger
    /// chain, and checkpoint-vs-manifest binding.
    Doctor {
        /// Keys directory (pinned public keys; private keys optional).
        #[arg(long)]
        keys: PathBuf,
        /// Manifest file to verify against the pinned keys.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Ledger file to verify the chain over.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Re-walk this scope and check drift against the manifest.
        /// Requires --manifest.
        #[arg(long, requires = "manifest")]
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum OpenpgpCommand {
    /// Verify a detached binary-document OpenPGP signature against a pinned V4 public key.
    Verify {
        /// File to verify.
        #[arg(long)]
        r#file: PathBuf,
        /// Detached OpenPGP signature (armor or raw).
        #[arg(long)]
        sig: PathBuf,
        /// OpenPGP V4 public key (armor or raw) - the pinned trust anchor.
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
enum BaselineCommand {
    /// Walk a directory, compute entries, build + sign the manifest.
    Build {
        /// Directory scope to scan.
        #[arg(long)]
        path: PathBuf,
        /// Keys directory (private keys required for signing).
        #[arg(long)]
        keys: PathBuf,
        /// Where to write the signed manifest (JSON).
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed manifest against pinned public keys.
    Verify {
        /// Manifest file to verify.
        #[arg(long)]
        r#in: PathBuf,
        /// Keys directory (public keys required).
        #[arg(long)]
        keys: PathBuf,
        /// Re-walk this scope and check that the live files still match the
        /// manifest (drift detection). Exits 5 on drift.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Print the signer fingerprint for a keys directory.
    Fingerprint {
        /// Keys directory (public keys required).
        #[arg(long)]
        keys: PathBuf,
    },
}

#[derive(Subcommand)]
enum LedgerCommand {
    /// Create a new ledger (genesis record, signed).
    Init {
        /// The ledger file to create.
        #[arg(long)]
        ledger: PathBuf,
        /// Keys directory (private keys required).
        #[arg(long)]
        keys: PathBuf,
        /// Human-readable ledger id.
        #[arg(long)]
        id: String,
    },
    /// Verify the whole ledger chain against pinned public keys.
    Verify {
        /// Ledger file to verify.
        #[arg(long)]
        ledger: PathBuf,
        /// Keys directory (public keys required).
        #[arg(long)]
        keys: PathBuf,
    },
    /// Append a signed-hash event record (chain must verify).
    Append {
        /// Ledger file to extend.
        #[arg(long)]
        ledger: PathBuf,
        /// Keys directory (private keys required for appends).
        #[arg(long)]
        keys: PathBuf,
        /// Short subject line for the event.
        #[arg(long)]
        subject: String,
        /// Optional detail for the event.
        #[arg(long, default_value = "")]
        detail: String,
    },
    /// Append a signed checkpoint record (chain must verify).
    Checkpoint {
        /// Ledger file to extend.
        #[arg(long)]
        ledger: PathBuf,
        /// Keys directory (private keys required).
        #[arg(long)]
        keys: PathBuf,
        /// Short subject line for the checkpoint.
        #[arg(long)]
        subject: String,
        /// Optional detail.
        #[arg(long, default_value = "")]
        detail: String,
        /// Optional baseline root hex this checkpoint binds (64 hex chars for v1,
        /// 96 for cnsa2).
        #[arg(long)]
        baseline_root: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();

    let outcome = Outcome {
        json: cli.json,
        command: command_name(&cli.command),
    };

    let result = run(&cli.command);

    match result {
        Ok(data) => {
            let clean = data.get("clean").and_then(|v| v.as_bool()).unwrap_or(true);
            if clean {
                outcome.success(data);
            } else {
                let summary = data
                    .get("summary")
                    .and_then(|v| v.as_str())
                    .unwrap_or("doctor: faults found")
                    .to_string();
                outcome.fault_exit(data, &summary);
            }
        }
        Err(err) => outcome.failure_exit(&format!("{err:#}")),
    }
}

fn parse_profile(name: &str) -> Result<sealmark_core::Profile, String> {
    sealmark_core::Profile::from_name(name).map_err(|e| e.to_string())
}

fn command_name(cmd: &Command) -> &'static str {
    match cmd {
        Command::Keygen { .. } => "keygen",
        Command::Baseline { cmd } => match cmd {
            BaselineCommand::Build { .. } => "baseline build",
            BaselineCommand::Verify { .. } => "baseline verify",
            BaselineCommand::Fingerprint { .. } => "baseline fingerprint",
        },
        Command::Ledger { cmd } => match cmd {
            LedgerCommand::Init { .. } => "ledger init",
            LedgerCommand::Verify { .. } => "ledger verify",
            LedgerCommand::Append { .. } => "ledger append",
            LedgerCommand::Checkpoint { .. } => "ledger checkpoint",
        },
        Command::Openpgp { cmd } => match cmd {
            OpenpgpCommand::Verify { .. } => "openpgp verify",
        },
        Command::Doctor { .. } => "doctor",
    }
}

fn run(cmd: &Command) -> anyhow::Result<serde_json::Value> {
    match cmd {
        Command::Keygen { keys, profile } => cmd_keygen(keys.clone(), *profile),
        Command::Baseline { cmd } => match cmd {
            BaselineCommand::Build { path, keys, out } => {
                cmd_baseline_build(path.clone(), keys.clone(), out.clone())
            }
            BaselineCommand::Verify { r#in, keys, path } => {
                cmd_baseline_verify(r#in.clone(), keys.clone(), path.clone())
            }
            BaselineCommand::Fingerprint { keys } => cmd_baseline_fingerprint(keys.clone()),
        },
        Command::Ledger { cmd } => match cmd {
            LedgerCommand::Init { ledger, keys, id } => {
                cmd_ledger_init(ledger.clone(), keys.clone(), id.clone())
            }
            LedgerCommand::Verify { ledger, keys } => {
                cmd_ledger_verify(ledger.clone(), keys.clone())
            }
            LedgerCommand::Append {
                ledger,
                keys,
                subject,
                detail,
            } => cmd_ledger_append(
                ledger.clone(),
                keys.clone(),
                subject.clone(),
                detail.clone(),
            ),
            LedgerCommand::Checkpoint {
                ledger,
                keys,
                subject,
                detail,
                baseline_root,
            } => cmd_ledger_checkpoint(
                ledger.clone(),
                keys.clone(),
                subject.clone(),
                detail.clone(),
                baseline_root.clone(),
            ),
        },
        Command::Openpgp { cmd } => match cmd {
            OpenpgpCommand::Verify { file, sig, key } => {
                cmd_openpgp_verify(file.clone(), sig.clone(), key.clone())
            }
        },
        Command::Doctor {
            keys,
            manifest,
            ledger,
            path,
        } => cmd_doctor(keys.clone(), manifest.clone(), ledger.clone(), path.clone()),
    }
}
