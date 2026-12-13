//! Subcommand implementations. Each function does the work, prints the
//! human-readable summary, and returns the `data` object (JSON) to emit in
//! `--json` mode. Errors propagate as `anyhow::Error`; the caller reports
//! exit code 5 on failure.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde_json::{Value, json};

use sealmark_core::ledger::{LedgerKind, to_jsonl, verify_chain};
use sealmark_core::manifest::{Manifest, Scope, ScopeKind};
use sealmark_core::{
    Baseline, DriftReport, FileEntry, FileEntryV2, ManifestV2, Profile, diff_entries,
    now_utc_rfc3339,
};

use crate::keys::{self, KeySet, load_full, load_public};
use crate::walk::{WalkOutcome, walk_scope};

// ---- keygen ----------------------------------------------------------------

pub fn cmd_keygen(dir: PathBuf, profile: Profile) -> anyhow::Result<Value> {
    let set = keys::generate(
        &dir,
        profile,
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
    )?;
    let fingerprint = set.pinned().fingerprint();
    println!("keypair generated: {}", dir.display());
    println!("  profile:     {}", profile_label(profile));
    println!("  files:       {}", keys::file_names(profile).join(", "));
    println!("  fingerprint: {fingerprint}");
    Ok(json!({
        "keys": dir.to_string_lossy().to_string(),
        "profile": profile.name(),
        "schema": profile.schema(),
        "fingerprint": fingerprint,
    }))
}

// ---- baseline --------------------------------------------------------------

pub fn cmd_baseline_build(
    path: PathBuf,
    keys_dir: PathBuf,
    out_file: PathBuf,
) -> anyhow::Result<Value> {
    let set = load_full(&keys_dir)?;

    let host = detect_hostname();
    let created = now_utc_rfc3339()?;
    let scope = Scope {
        kind: ScopeKind::Directory,
        root: path.to_string_lossy().to_string(),
    };

    // The keys' profile picks the format: the walker measures with the
    // profile's hashes and the core signs with the profile's suites.
    let (baseline, stats): (Baseline, WalkStats) = match &set {
        KeySet::V1 { keys, .. } => {
            let walk = walk_scope(&path, FileEntry::measure)?;
            let stats = WalkStats::of(&walk);
            let m = Manifest::build(&host, scope, &created, None, walk.entries, keys)?;
            (m.into(), stats)
        }
        KeySet::Cnsa2 { keys, .. } => {
            let walk = walk_scope(&path, FileEntryV2::measure)?;
            let stats = WalkStats::of(&walk);
            let m = ManifestV2::build(&host, scope, &created, None, walk.entries, keys)?;
            (m.into(), stats)
        }
    };

    keys::atomic_write(&out_file, &baseline.to_json_pretty()?)?;

    println!("baseline built: {} entries", baseline.len());
    println!("  profile:      {}", profile_label(baseline.profile()));
    println!("  host:         {}", baseline.host());
    println!("  scope:        {}", baseline.scope().root);
    println!("  root:         {}", baseline.root());
    println!("  fingerprint:  {}", baseline.fingerprint());
    stats.print();
    println!("written: {}", out_file.display());

    Ok(json!({
        "profile": baseline.profile().name(),
        "schema": baseline.profile().schema(),
        "entries": baseline.len(),
        "root": baseline.root(),
        "fingerprint": baseline.fingerprint(),
        "out": out_file.to_string_lossy().to_string(),
    }))
}

pub fn cmd_baseline_verify(
    input: PathBuf,
    keys_dir: PathBuf,
    scope: Option<PathBuf>,
) -> anyhow::Result<Value> {
    let pubkeys = load_public(&keys_dir)?;
    let baseline = read_baseline(&input)?;
    baseline.verify(pubkeys.pinned())?;

    println!("manifest verifies: {} entries", baseline.len());
    println!("  profile:      {}", profile_label(baseline.profile()));
    println!("  host:         {}", baseline.host());
    println!("  scope:        {}", baseline.scope().root);
    println!("  fingerprint:  {}", baseline.fingerprint());
    println!("  root:         {}", baseline.root());
    println!("  created:      {}", baseline.created());
    if let Some(cs) = baseline.counterstamp() {
        println!("  counterstamp: {cs}");
    }

    let mut data = json!({
        "valid": true,
        "profile": baseline.profile().name(),
        "schema": baseline.profile().schema(),
        "entries": baseline.len(),
        "root": baseline.root(),
        "fingerprint": baseline.fingerprint(),
    });

    if let Some(scope_dir) = scope {
        let (report, stats) = live_drift(&baseline, &scope_dir)?;

        if scope_dir.to_string_lossy() != baseline.scope().root {
            println!(
                "  scope note:   live path {} differs from recorded scope {}",
                scope_dir.display(),
                baseline.scope().root
            );
        }

        for d in &report.changed {
            println!("  changed:      {} ({})", d.path, d.detail);
        }
        for m in &report.missing {
            println!("  missing:      {m}");
        }
        for a in &report.added {
            println!("  added:        {a}");
        }
        stats.print();

        if !report.clean() {
            let summary = drift_summary(&report);
            println!("  check:        FAILED - {}", summary);
            return Err(anyhow::anyhow!(summary));
        }

        println!(
            "  check:        OK - {} matched, 0 changed, 0 missing, 0 added",
            report.matched
        );
        data["check"] = json!({
            "checked": report.expected_count(),
            "matched": report.matched,
            "changed": 0,
            "missing": 0,
            "added": 0,
        });
    }

    Ok(data)
}

pub fn cmd_baseline_fingerprint(keys_dir: PathBuf) -> anyhow::Result<Value> {
    let pubkeys = load_public(&keys_dir)?;
    let fp = pubkeys.fingerprint();
    println!("fingerprint: {fp}");
    println!("  profile:   {}", profile_label(pubkeys.profile()));
    Ok(json!({
        "fingerprint": fp,
        "profile": pubkeys.profile().name(),
        "schema": pubkeys.profile().schema(),
    }))
}

// ---- ledger ----------------------------------------------------------------

pub fn cmd_ledger_init(ledger: PathBuf, keys_dir: PathBuf, id: String) -> anyhow::Result<Value> {
    let set = load_full(&keys_dir)?;
    if ledger.exists() {
        bail!("ledger already exists: {}", ledger.display());
    }
    let time = now_utc_rfc3339()?;
    let genesis = sealmark_core::LedgerRecord::genesis(&id, &time, set.signer())?;
    let body = to_jsonl(std::slice::from_ref(&genesis))?;
    keys::atomic_write(&ledger, &body)?;

    println!("ledger initialized: {}", ledger.display());
    println!("  profile: {}", profile_label(set.profile()));
    println!("  id:   {id}");
    println!("  seq:  0 (genesis)");
    println!("  root: {}", genesis.hash);

    Ok(json!({
        "ledger": ledger.to_string_lossy().to_string(),
        "id": id,
        "profile": set.profile().name(),
        "schema": set.profile().schema(),
        "hash": genesis.hash,
    }))
}

pub fn cmd_ledger_append(
    ledger: PathBuf,
    keys_dir: PathBuf,
    subject: String,
    detail: String,
) -> anyhow::Result<Value> {
    let set = load_full(&keys_dir)?;
    let body =
        std::fs::read_to_string(&ledger).with_context(|| format!("read ledger {ledger:?}"))?;
    let records = verify_chain(&body, set.pinned())?;

    let prev = records.last().expect("chain is non-empty");
    let time = now_utc_rfc3339()?;
    let record = sealmark_core::LedgerRecord::event(prev, &time, &subject, &detail)?;

    let mut all = records.clone();
    all.push(record.clone());
    let new_body = to_jsonl(&all)?;
    keys::atomic_write(&ledger, &new_body)?;

    println!("appended event: seq {} @ {}", record.seq, record.time);
    println!("  subject: {subject}");
    println!("  hash:    {}", record.hash);

    Ok(json!({
        "ledger": ledger.to_string_lossy().to_string(),
        "kind": "event",
        "seq": record.seq,
        "hash": record.hash,
    }))
}

pub fn cmd_ledger_checkpoint(
    ledger: PathBuf,
    keys_dir: PathBuf,
    subject: String,
    detail: String,
    baseline_root: Option<String>,
) -> anyhow::Result<Value> {
    let set = load_full(&keys_dir)?;
    let body =
        std::fs::read_to_string(&ledger).with_context(|| format!("read ledger {ledger:?}"))?;
    let records = verify_chain(&body, set.pinned())?;

    let prev = records.last().expect("chain is non-empty");
    let time = now_utc_rfc3339()?;
    let record = sealmark_core::LedgerRecord::checkpoint(
        prev,
        &time,
        &subject,
        &detail,
        baseline_root.as_deref(),
        set.signer(),
    )?;

    let mut all = records.clone();
    all.push(record.clone());
    let new_body = to_jsonl(&all)?;
    keys::atomic_write(&ledger, &new_body)?;

    println!("appended checkpoint: seq {} @ {}", record.seq, record.time);
    println!("  subject: {subject}");
    if let Some(root) = &baseline_root {
        println!("  baseline_root: {root}");
    }

    Ok(json!({
        "ledger": ledger.to_string_lossy().to_string(),
        "kind": "checkpoint",
        "seq": record.seq,
        "hash": record.hash,
        "baseline_root": baseline_root,
    }))
}

pub fn cmd_ledger_verify(ledger: PathBuf, keys_dir: PathBuf) -> anyhow::Result<Value> {
    let pubkeys = load_public(&keys_dir)?;
    let body =
        std::fs::read_to_string(&ledger).with_context(|| format!("read ledger {ledger:?}"))?;
    let records = verify_chain(&body, pubkeys.pinned())?;

    let genesis = &records[0];
    let profile = genesis.profile()?;
    let genesis_id = genesis
        .payload
        .get("ledger_id")
        .and_then(|v| v.as_str())
        .unwrap_or("<unknown>");
    let last = records.last().expect("chain is non-empty");

    println!("ledger verifies: {} records", records.len());
    println!("  profile: {}", profile_label(profile));
    println!("  id:      {genesis_id}");
    println!("  genesis: seq 0 (kind {})", genesis.kind.as_str());
    println!("  last:    seq {} (kind {})", last.seq, last.kind.as_str());
    if last.signatures.is_some() {
        println!("  last record: signed");
    }

    Ok(json!({
        "ledger": ledger.to_string_lossy().to_string(),
        "records": records.len(),
        "profile": profile.name(),
        "schema": profile.schema(),
        "id": genesis_id,
        "genesis": genesis.seq,
        "last_seq": last.seq,
        "last_kind": last.kind.as_str(),
    }))
}

// ---- openpgp ---------------------------------------------------------------

pub fn cmd_openpgp_verify(
    file: PathBuf,
    sig_path: PathBuf,
    key_path: PathBuf,
) -> anyhow::Result<Value> {
    let doc = std::fs::read(&file).with_context(|| format!("read file {file:?}"))?;
    let sig_bytes =
        std::fs::read(&sig_path).with_context(|| format!("read signature {sig_path:?}"))?;
    let key_bytes = std::fs::read(&key_path).with_context(|| format!("read key {key_path:?}"))?;

    let artifacts = sealmark_core::decode_artifacts(&key_bytes, &sig_bytes)
        .with_context(|| format!("decode key {key_path:?} and signature {sig_path:?}"))?;

    let report = sealmark_core::verify_all(&doc, &artifacts)?;

    println!("OpenPGP signature verifies: {} signature(s)", report.len());
    for v in &report {
        println!(
            "  issuer:         {}",
            hex::encode(v.issuer_fingerprint).to_uppercase()
        );
        if let Ok(t) = sealmark_core::unix_to_rfc3339(v.key_created) {
            println!("  key created:    {t} (unix {})", v.key_created);
        } else {
            println!("  key created:    unix {}", v.key_created);
        }
        if let Some(ct) = v.creation_time {
            let t = sealmark_core::unix_to_rfc3339(u64::from(ct))
                .unwrap_or_else(|_| "<unknown>".to_string());
            println!("  signature created: {t} (unix {ct})");
        }
        if let Some(kid) = v.issuer_key_id {
            println!("  issuer key ID:  {}", hex::encode(kid).to_uppercase());
        }
        println!("  hashed subpackets:   {}", v.hashed_subpackets);
        println!("  unhashed subpackets: {}", v.unhashed_subpackets);
        println!(
            "  quick-check:    {}",
            if v.quick_ok { "OK" } else { "FAILED" }
        );
        println!(
            "  ECDSA:          {}",
            if v.ecdsa_ok { "OK" } else { "FAILED" }
        );
    }
    println!("  file:           {} ({} bytes)", file.display(), doc.len());

    Ok(json!({
        "file": file.to_string_lossy().to_string(),
        "bytes": doc.len(),
        "signatures": report.len(),
        "verifications": report.iter().map(|v| json!({
            "issuer_fingerprint": hex::encode(v.issuer_fingerprint).to_uppercase(),
            "key_created": v.key_created,
            "key_created_rfc3339": sealmark_core::unix_to_rfc3339(v.key_created).ok(),
            "creation_time": v.creation_time,
            "creation_time_rfc3339": v.creation_time.and_then(|t| sealmark_core::unix_to_rfc3339(u64::from(t)).ok()),
            "issuer_key_id": v.issuer_key_id.map(|kid| hex::encode(kid).to_uppercase()),
            "hashed_subpackets": v.hashed_subpackets,
            "unhashed_subpackets": v.unhashed_subpackets,
            "quick_ok": v.quick_ok,
            "ecdsa_ok": v.ecdsa_ok,
        })).collect::<Vec<_>>(),
    }))
}

// ---- doctor ----------------------------------------------------------------

/// One check result in the doctor report.
struct Check {
    id: &'static str,
    /// `"ok"`, `"fail"`, or `"skip"` (not attempted, e.g. a dependency failed).
    status: &'static str,
    detail: String,
}

impl Check {
    fn ok(id: &'static str, detail: impl Into<String>) -> Self {
        Check {
            id,
            status: "ok",
            detail: detail.into(),
        }
    }

    fn fail(id: &'static str, detail: impl Into<String>) -> Self {
        Check {
            id,
            status: "fail",
            detail: detail.into(),
        }
    }

    fn skip(id: &'static str, detail: impl Into<String>) -> Self {
        Check {
            id,
            status: "skip",
            detail: detail.into(),
        }
    }
}

/// Diagnose the artifacts: keyset integrity, optional manifest verification
/// (signatures, root check, optional live drift), ledger chain verification,
/// and checkpoint-vs-manifest root binding. Runs every check it can even if
/// one fails, and reports each independently. Exits 5 with a per-check
/// report when any check fails (or any dependency is missing).
pub fn cmd_doctor(
    keys_dir: PathBuf,
    manifest_path: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    scope: Option<PathBuf>,
) -> anyhow::Result<Value> {
    let mut checks: Vec<Check> = Vec::new();
    let mut manifest_root: Option<String> = None;

    // ---- keyset integrity ---------------------------------------------
    let pubkeys = match load_public(&keys_dir) {
        Ok(keys) => keys,
        Err(e) => {
            checks.push(Check::fail("keyset", format!("{e:#}")));
            // Everything else needs the pinned keys; report explicit skips.
            if manifest_path.is_some() {
                checks.push(Check::skip("manifest", "keyset failed; not attempted"));
                if scope.is_some() {
                    checks.push(Check::skip("scope", "keyset failed; not attempted"));
                }
            }
            if ledger_path.is_some() {
                checks.push(Check::skip("ledger", "keyset failed; not attempted"));
                if manifest_path.is_some() {
                    checks.push(Check::skip("binding", "keyset failed; not attempted"));
                }
            }
            return finish_doctor(checks);
        }
    };

    // Public set loaded - also exercise the private set when it is present.
    let profile = pubkeys.profile();
    if keys::has_private(&keys_dir, profile) {
        match load_full(&keys_dir) {
            Ok(full) => {
                let private_fp = full.pinned().fingerprint();
                let pinned_fp = pubkeys.fingerprint();
                if private_fp == pinned_fp {
                    checks.push(Check::ok(
                        "keyset",
                        format!(
                            "profile {}; public + private keys load; fingerprints agree ({pinned_fp})",
                            profile.name()
                        ),
                    ));
                } else {
                    checks.push(Check::fail(
                        "keyset",
                        format!(
                            "private keys derive {private_fp} but pinned public set is {pinned_fp}"
                        ),
                    ));
                }
            }
            Err(e) => {
                checks.push(Check::fail(
                    "keyset",
                    format!("private key files unreadable: {e}"),
                ));
            }
        }
    } else {
        checks.push(Check::ok(
            "keyset",
            format!(
                "profile {}; public keys load (verifier-side); fingerprint {}",
                profile.name(),
                pubkeys.fingerprint()
            ),
        ));
    }

    // ---- manifest -------------------------------------------------------
    if let Some(path) = &manifest_path {
        match read_baseline(path).and_then(|m| {
            m.verify(pubkeys.pinned())
                .map(|()| m)
                .map_err(anyhow::Error::from)
        }) {
            Ok(m) => {
                let mut detail = format!(
                    "profile {}; parses, root check passes, signatures verify ({} entries)",
                    m.profile().name(),
                    m.len()
                );
                let mut scope_checks: Vec<Check> = Vec::new();
                if let Some(scope) = &scope {
                    // Live drift check - same logic as `baseline verify --path`.
                    match live_drift(&m, scope) {
                        Ok((report, _stats)) => {
                            if report.clean() {
                                detail.push_str(&format!(
                                    "; check OK - {} matched, 0 changed, 0 missing, 0 added",
                                    report.matched
                                ));
                            } else {
                                scope_checks.push(Check::fail("scope", drift_summary(&report)));
                            }
                        }
                        Err(e) => {
                            scope_checks.push(Check::fail("scope", format!("{e:#}")));
                        }
                    }
                }
                manifest_root = Some(m.root().to_string());
                checks.push(Check::ok("manifest", detail));
                checks.append(&mut scope_checks);
            }
            Err(e) => {
                checks.push(Check::fail("manifest", format!("{e:#}")));
                if scope.is_some() {
                    checks.push(Check::skip("scope", "manifest failed; not attempted"));
                }
                if ledger_path.is_some() {
                    checks.push(Check::skip("binding", "manifest failed; not attempted"));
                }
            }
        }
    }

    // ---- ledger ----------------------------------------------------------
    if let Some(path) = &ledger_path {
        let body =
            std::fs::read_to_string(path).with_context(|| format!("read ledger {path:?}"))?;
        match verify_chain(&body, pubkeys.pinned()) {
            Ok(records) => {
                checks.push(Check::ok(
                    "ledger",
                    format!("chain verifies: {} records", records.len()),
                ));

                // Checkpoint-vs-manifest root binding: every checkpoint that
                // binds a baseline root must name the pinned manifest's root.
                if let Some(root) = &manifest_root {
                    let mismatches: Vec<_> = records
                        .iter()
                        .filter(|r| r.kind == LedgerKind::Checkpoint)
                        .filter_map(|r| {
                            r.payload
                                .get("baseline_root")
                                .and_then(|v| v.as_str())
                                .map(|bound| (r.seq, bound.to_string()))
                        })
                        .filter(|(_, bound)| bound != root)
                        .collect();
                    if mismatches.is_empty() {
                        let bound_count = records
                            .iter()
                            .filter(|r| r.kind == LedgerKind::Checkpoint)
                            .filter(|r| {
                                r.payload
                                    .get("baseline_root")
                                    .and_then(|v| v.as_str())
                                    .is_some()
                            })
                            .count();
                        let detail = if bound_count == 0 {
                            "no checkpoints bind a baseline root".to_string()
                        } else {
                            format!(
                                "every bound checkpoint matches the manifest root ({bound_count} bound)"
                            )
                        };
                        checks.push(Check::ok("binding", detail));
                    } else {
                        let detail = mismatches
                            .iter()
                            .map(|(seq, bound)| format!("seq {seq} binds {bound}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        checks.push(Check::fail(
                            "binding",
                            format!("{detail} (manifest root is {root})"),
                        ));
                    }
                }
            }
            Err(e) => checks.push(Check::fail("ledger", format!("{e:#}"))),
        }
    }

    finish_doctor(checks)
}

/// Print the human report and build the JSON data payload; the caller decides
/// between exit 0 (clean) and 5 (faults found).
fn finish_doctor(checks: Vec<Check>) -> anyhow::Result<Value> {
    let total = checks.len();
    let faults = checks.iter().filter(|c| c.status == "fail").count();
    let skipped = checks.iter().filter(|c| c.status == "skip").count();

    for c in &checks {
        let tag = match c.status {
            "ok" => "ok  ",
            "skip" => "skip",
            _ => "FAIL",
        };
        println!("  [{tag}] {:<12} {}", c.id, c.detail);
    }

    let fault_names: Vec<_> = checks
        .iter()
        .filter(|c| c.status == "fail")
        .map(|c| c.id)
        .collect();
    let summary = if faults == 0 {
        if skipped > 0 {
            format!("doctor: {total} checks ({skipped} skipped) - clean")
        } else {
            format!("doctor: clean - {total}/{total} checks passed")
        }
    } else {
        format!(
            "doctor: {faults} of {total} checks failed ({})",
            fault_names.join(", ")
        )
    };
    println!("{summary}");

    Ok(json!({
        "clean": faults == 0,
        "summary": summary,
        "checks": checks.iter().map(|c| json!({
            "id": c.id,
            "status": c.status,
            "detail": c.detail,
        })).collect::<Vec<_>>(),
    }))
}

// ---- helpers ----------------------------------------------------------------

/// Read a manifest of either schema and check its root before anything else.
fn read_baseline(path: &Path) -> anyhow::Result<Baseline> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("read manifest {path:?}"))?;
    let baseline = Baseline::from_json(&raw).with_context(|| format!("parse manifest {path:?}"))?;
    baseline
        .verify_root()
        .with_context(|| format!("root check failed for {path:?}"))?;
    Ok(baseline)
}

/// Re-walk `scope` with the baseline's own measurement and diff it.
fn live_drift(baseline: &Baseline, scope: &Path) -> anyhow::Result<(DriftReport, WalkStats)> {
    Ok(match baseline {
        Baseline::V1(m) => {
            let walk = walk_scope(scope, FileEntry::measure)?;
            (
                diff_entries(&m.entries, &walk.entries),
                WalkStats::of(&walk),
            )
        }
        Baseline::Cnsa2(m) => {
            let walk = walk_scope(scope, FileEntryV2::measure)?;
            (
                diff_entries(&m.entries, &walk.entries),
                WalkStats::of(&walk),
            )
        }
    })
}

fn drift_summary(report: &DriftReport) -> String {
    format!(
        "drift: {} changed, {} missing, {} added ({} matched)",
        report.changed.len(),
        report.missing.len(),
        report.added.len(),
        report.matched
    )
}

/// What a walk skipped, independent of the entry type.
struct WalkStats {
    skipped: usize,
    symlinked_dirs: usize,
}

impl WalkStats {
    fn of<E>(walk: &WalkOutcome<E>) -> Self {
        WalkStats {
            skipped: walk.skipped,
            symlinked_dirs: walk.symlinked_dirs.len(),
        }
    }

    fn print(&self) {
        if self.symlinked_dirs > 0 {
            println!(
                "  skipped dirs: {} symlinked directories not traversed",
                self.symlinked_dirs
            );
        }
        if self.skipped > 0 {
            println!(
                "  skipped files: {} (symlinks/special/unreadable)",
                self.skipped
            );
        }
    }
}

/// `cnsa2 (schema 2, CNSA 2.0)` / `v1 (schema 1)` for human output.
fn profile_label(profile: Profile) -> String {
    match profile {
        Profile::V1 => format!("{} (schema {})", profile.name(), profile.schema()),
        Profile::Cnsa2 => format!(
            "{} (schema {}, CNSA 2.0: ML-DSA-87, SHA-384)",
            profile.name(),
            profile.schema()
        ),
    }
}

/// Best-effort hostname: process-local env vars, no extra dependency.
fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}
