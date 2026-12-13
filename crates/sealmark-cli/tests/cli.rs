//! CLI integration tests: run the real `sealmarkctl` binary against temporary
//! directories, exercising the whole lifecycle (keygen -> build -> verify ->
//! ledger -> verify) and the failure modes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_sealmarkctl");

// ---- helpers ----------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "sealmark-cli-test-{}-{}-{}",
            prefix,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RunOutput {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> RunOutput {
    let output = Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn sealmarkctl");
    RunOutput {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn success(tag: &str, out: &RunOutput) {
    assert!(
        out.status.success(),
        "{tag}: expected success (exit {:?})\nstdout: {}\nstderr: {}",
        out.status.code(),
        out.stdout,
        out.stderr
    );
}

fn failure(tag: &str, out: &RunOutput) {
    assert!(
        !out.status.success(),
        "{tag}: expected failure\nstdout: {}",
        out.stdout
    );
}

/// Write a tiny source tree to be used as a baseline scope.
fn make_scope(dir: &Path) -> PathBuf {
    let scope = dir.join("scope");
    fs::create_dir_all(scope.join("src")).unwrap();
    fs::write(scope.join("README.md"), b"# hello sealmark\n").unwrap();
    fs::write(scope.join("src").join("main.rs"), b"fn main() {}\n").unwrap();
    fs::write(scope.join("notes.txt"), b"alpha\nbeta\n").unwrap();
    scope
}

/// Keygen a v1 keyset into `<tmp>/keys`; returns the keys path. Most tests
/// below pin the v1 wire format, so they ask for it explicitly.
fn make_keys(tmp: &Path) -> PathBuf {
    make_keys_profile(tmp, "keys", "v1")
}

/// Keygen a keyset of `profile` into `<tmp>/<name>`; returns the keys path.
fn make_keys_profile(tmp: &Path, name: &str, profile: &str) -> PathBuf {
    let keys = tmp.join(name);
    success(
        "keygen",
        &run(&[
            "keygen",
            "--keys",
            keys.to_str().unwrap(),
            "--profile",
            profile,
        ]),
    );
    keys
}

// ---- tests -------------------------------------------------------------------

#[test]
fn keygen_writes_all_files() {
    let tmp = TmpDir::new("keygen");
    let keys = make_keys(&tmp.0);

    for file in [
        "ed25519.key",
        "ed25519.pub",
        "ml-dsa.key",
        "ml-dsa.pub",
        "slh-dsa.key",
        "slh-dsa.pub",
        "MANIFEST.json",
    ] {
        assert!(keys.join(file).is_file(), "missing {file}");
    }

    // Manifest content is well-formed JSON with the right shape.
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(keys.join("MANIFEST.json")).unwrap()).unwrap();
    assert_eq!(manifest["schema"], 1);
    let fp = manifest["fingerprint"]
        .as_str()
        .expect("fingerprint present");
    assert_eq!(fp.len(), 64);
    assert!(
        fp.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

#[test]
fn baseline_build_then_verify_then_fingerprint() {
    let tmp = TmpDir::new("baseline-flow");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    // Manifest exists, is a signed triple-suite record, and verifies.
    let body = fs::read_to_string(&manifest).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["type"], "baseline");
    assert_eq!(parsed["entries"].as_array().unwrap().len(), 3);
    assert!(parsed["signatures"]["ml-dsa-65"].is_string());
    assert!(parsed["signatures"]["slh-dsa-128s"].is_string());
    assert!(parsed["signatures"]["ed25519"].is_string());

    success(
        "baseline verify",
        &run(&[
            "baseline",
            "verify",
            "--in",
            manifest.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
        ]),
    );

    let out = run(&["baseline", "fingerprint", "--keys", keys.to_str().unwrap()]);
    success("baseline fingerprint", &out);
    let displayed = out
        .stdout
        .lines()
        .find(|l| l.starts_with("fingerprint: "))
        .expect("fingerprint line");
    assert_eq!(
        &displayed["fingerprint: ".len()..],
        parsed["fingerprint"].as_str().unwrap()
    );
}

#[test]
fn tampered_manifest_fails_verification() {
    let tmp = TmpDir::new("baseline-tamper");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    // Tamper: rewrite one entry's stored sha256 so the stored root no longer
    // matches the recomputed content.
    let body = fs::read_to_string(&manifest).unwrap();
    let mut parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let new_hash = "0".repeat(64);
    parsed["entries"][0]["sha256"] = serde_json::json!(new_hash);
    fs::write(&manifest, serde_json::to_string(&parsed).unwrap()).unwrap();

    let out = run(&[
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ]);
    failure("tampered manifest must fail verify", &out);
    assert!(
        out.stderr.contains("root mismatch") || out.stderr.contains("structure"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn out_of_order_scope_is_not_reproducible() {
    // Sanity check: files are measured from the filesystem, not from a manifest.
    let tmp = TmpDir::new("baseline-determinism");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build #1",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );
    let first: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();

    // Rebuild the same scope with the same keys: root must be identical
    // (same host, same created timestamp is NOT guaranteed — created changes
    // per build — so compare entries + fingerprint, not root).
    let manifest2 = tmp.0.join("manifest2.json");
    success(
        "baseline build #2",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest2.to_str().unwrap(),
        ]),
    );
    let second: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest2).unwrap()).unwrap();

    assert_eq!(first["entries"], second["entries"]);
    assert_eq!(first["fingerprint"], second["fingerprint"]);
}

#[test]
fn baseline_verify_with_live_scope_checks_clean_tree() {
    let tmp = TmpDir::new("verify-clean");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    let out = run(&[
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    success("baseline verify --path (clean)", &out);
    assert!(
        out.stdout.contains("check:        OK"),
        "stdout: {}",
        out.stdout
    );
    assert!(out.stdout.contains("3 matched"), "stdout: {}", out.stdout);
}

#[test]
fn baseline_verify_with_live_scope_catches_drift() {
    let tmp = TmpDir::new("verify-drift");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    // Three kinds of drift in one shot:
    //  - changed: overwrite one file with different content
    //  - missing: delete a file
    //  - added: create a brand-new file
    fs::write(scope.join("README.md"), b"# hello sealmark v2\n").unwrap();
    fs::remove_file(scope.join("notes.txt")).unwrap();
    fs::write(scope.join("new.txt"), b"just arrived\n").unwrap();

    let out = run(&[
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    failure("drifted manifest must fail verify", &out);
    assert_eq!(out.status.code(), Some(5));
    assert!(
        out.stdout.contains("changed:      README.md"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("missing:      notes.txt"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("added:        new.txt"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("check:        FAILED"),
        "stdout: {}",
        out.stdout
    );
    assert!(out.stderr.contains("drift:"), "stderr: {}", out.stderr);
}

#[test]
fn baseline_verify_json_includes_check_data_in_json_mode() {
    let tmp = TmpDir::new("verify-json");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("manifest.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    let out = run(&[
        "--json",
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    success("json verify (clean)", &out);
    let line = out
        .stdout
        .lines()
        .rfind(|l| l.trim_start().starts_with('{'))
        .expect("JSON envelope line");
    let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "baseline verify");
    assert_eq!(parsed["data"]["valid"], true);
    assert_eq!(parsed["data"]["check"]["matched"], 3);
    assert_eq!(parsed["data"]["check"]["changed"], 0);
    assert_eq!(parsed["data"]["check"]["missing"], 0);
    assert_eq!(parsed["data"]["check"]["added"], 0);
}

#[test]
fn ledger_lifecycle_init_append_checkpoint_verify() {
    let tmp = TmpDir::new("ledger-lifecycle");
    let keys = make_keys(&tmp.0);
    let ledger = tmp.0.join("ledger.jsonl");

    success(
        "ledger init",
        &run(&[
            "ledger",
            "init",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--id",
            "integration-test-ledger",
        ]),
    );

    success(
        "ledger append",
        &run(&[
            "ledger",
            "append",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "baseline scan",
            "--detail",
            "full walk completed",
        ]),
    );

    let baseline_root = "ab".repeat(32);
    success(
        "ledger checkpoint",
        &run(&[
            "ledger",
            "checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "baseline change",
            "--detail",
            "new signed baseline",
            "--baseline-root",
            &baseline_root,
        ]),
    );

    let out = run(&[
        "ledger",
        "verify",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ]);
    success("ledger verify", &out);
    assert!(
        out.stdout.contains("ledger verifies"),
        "stdout: {}",
        out.stdout
    );
    assert!(out.stdout.contains("3 records"), "stdout: {}", out.stdout);

    // inspect the JSONL: genesis + event + checkpoint
    let body = fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 3);
    let checkpoint: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(checkpoint["kind"], "checkpoint");
    assert_eq!(checkpoint["payload"]["baseline_root"], baseline_root);
    assert!(checkpoint["signatures"]["ed25519"].is_string());
}

#[test]
fn ledger_init_refuses_existing_file() {
    let tmp = TmpDir::new("ledger-refusal");
    let keys = make_keys(&tmp.0);
    let ledger = tmp.0.join("ledger.jsonl");

    success(
        "ledger init",
        &run(&[
            "ledger",
            "init",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--id",
            "id",
        ]),
    );

    failure(
        "second ledger init must fail",
        &run(&[
            "ledger",
            "init",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--id",
            "id",
        ]),
    );
}

#[test]
fn tampered_ledger_fails_verification() {
    let tmp = TmpDir::new("ledger-tamper");
    let keys = make_keys(&tmp.0);
    let ledger = tmp.0.join("ledger.jsonl");

    success(
        "ledger init",
        &run(&[
            "ledger",
            "init",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--id",
            "tamper-test",
        ]),
    );
    success(
        "ledger append",
        &run(&[
            "ledger",
            "append",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "scan complete",
            "--detail",
            "all good",
        ]),
    );

    // Tamper with a record's detail.
    let body = fs::read_to_string(&ledger).unwrap();
    let tampered = body.replacen("all good", "all bad", 1);
    assert_ne!(body, tampered);
    fs::write(&ledger, &tampered).unwrap();

    let out = run(&[
        "ledger",
        "verify",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ]);
    failure("tampered ledger must fail verify", &out);
}

#[test]
fn json_envelope_on_success() {
    let tmp = TmpDir::new("json-envelope");
    let keys = make_keys(&tmp.0);

    let out = run(&[
        "--json",
        "baseline",
        "fingerprint",
        "--keys",
        keys.to_str().unwrap(),
    ]);
    success("--json fingerprint", &out);

    // Find the JSON envelope line (the last line of stdout).
    let line = out
        .stdout
        .lines()
        .rfind(|l| l.trim_start().starts_with('{'))
        .expect("JSON envelope line");
    let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "baseline fingerprint");
    let fp = parsed["data"]["fingerprint"]
        .as_str()
        .expect("fingerprint in data");
    assert_eq!(fp.len(), 64);
}

#[test]
fn usage_error_exits_with_code_2() {
    // Missing required --keys.
    let out = run(&[
        "baseline",
        "build",
        "--path",
        "some/path",
        "--out",
        "out.json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 (usage), stdout: {}",
        out.stdout
    );
}

#[test]
fn missing_ledger_file_is_a_local_failure() {
    let tmp = TmpDir::new("missing-ledger");
    let keys = make_keys(&tmp.0);
    let ledger = tmp.0.join("does-not-exist.jsonl");

    let out = run(&[
        "ledger",
        "verify",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ]);
    failure("missing ledger must fail", &out);
    // Exit 5 (local failure), not 2 (usage).
    assert_eq!(
        out.status.code(),
        Some(5),
        "exit code: {:?}",
        out.status.code()
    );
}

// ---- openpgp --------------------------------------------------------------

fn fixture_paths(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let fixture = sealmark_core::testkit::fixture(b"hermetic-test-document\n");
    let file = tmp.join("doc.bin");
    let sig = tmp.join("doc.sig");
    let key = tmp.join("key.gpg");
    fs::write(&file, &fixture.doc).unwrap();
    fs::write(&sig, &fixture.sig_packet).unwrap();
    fs::write(&key, &fixture.key_packet).unwrap();
    (file, sig, key)
}

#[test]
fn openpgp_verify_roundtrip_success() {
    let tmp = TmpDir::new("openpgp-roundtrip");
    let (file, sig, key) = fixture_paths(&tmp.0);

    let out = run(&[
        "openpgp",
        "verify",
        "--file",
        file.to_str().unwrap(),
        "--sig",
        sig.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ]);
    success("openpgp verify", &out);
    let fixture = sealmark_core::testkit::fixture(b"hermetic-test-document\n");
    let fp_hex = hex::encode(fixture.fingerprint).to_uppercase();
    assert!(
        out.stdout.contains(&fp_hex),
        "expected fixture fingerprint {fp_hex} in stdout:\n{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("ECDSA:          OK") || out.stdout.contains("ECDSA:"),
        "expected ECDSA result in stdout:\n{}",
        out.stdout
    );
}

#[test]
fn openpgp_verify_fails_on_tampered_file() {
    let tmp = TmpDir::new("openpgp-tamper");
    let (file, sig, key) = fixture_paths(&tmp.0);

    // Flip a byte in the middle of the document.
    let mut doc = fs::read(&file).unwrap();
    let mid = doc.len() / 2;
    doc[mid] ^= 0xFF;
    fs::write(&file, &doc).unwrap();

    let out = run(&[
        "openpgp",
        "verify",
        "--file",
        file.to_str().unwrap(),
        "--sig",
        sig.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ]);
    failure("tampered file must fail", &out);
    assert_eq!(
        out.status.code(),
        Some(5),
        "expected exit 5 (local failure), stdout: {}",
        out.stdout
    );
}

#[test]
fn openpgp_verify_fails_on_unknown_issuer() {
    let tmp = TmpDir::new("openpgp-unknown-issuer");
    let (file, sig, _key) = fixture_paths(&tmp.0);

    // Re-key the fixture: same doc, different key -> issuer mismatch.
    let foreign = sealmark_core::testkit::fixture_with_secret(
        b"foreign-doc-bytes\\n",
        1_700_000_001,
        [0x02u8; 32],
    );
    let wrong_key = tmp.0.join("wrong.gpg");
    fs::write(&wrong_key, &foreign.key_packet).unwrap();

    let out = run(&[
        "openpgp",
        "verify",
        "--file",
        file.to_str().unwrap(),
        "--sig",
        sig.to_str().unwrap(),
        "--key",
        wrong_key.to_str().unwrap(),
    ]);
    failure("foreign issuer must fail", &out);
    assert_eq!(
        out.status.code(),
        Some(5),
        "expected exit 5, stdout: {}",
        out.stdout
    );
}

/// One-time, read-only smoke test against the real gpg4win release artifacts.
/// Runs only when `SEALMARK_REAL_OPENPGP_FIXTURE` points at a directory
/// containing the gpg4win release files (not committed to the repo).
#[test]
fn openpgp_verify_real_gpg4win_fixture() {
    let Ok(dir) = std::env::var("SEALMARK_REAL_OPENPGP_FIXTURE") else {
        return; // skipped
    };
    let key = PathBuf::from(&dir).join("gpg-signature-key.bin");
    let sig = PathBuf::from(&dir).join("gpg4win-5.1.2.tar.xz.sig");
    let file = PathBuf::from(&dir).join("gpg4win-5.1.2.tar.xz");

    let out = run(&[
        "openpgp",
        "verify",
        "--file",
        file.to_str().unwrap(),
        "--sig",
        sig.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ]);
    success("real gpg4win fixture", &out);
    // The pinned gpg4win release-signing key fingerprint (GnuPG.org keyring).
    assert!(
        out.stdout
            .contains("02F38DFF731FF97CB039A1DA549E695E905BA208"),
        "expected release key fingerprint in stdout:\n{}",
        out.stdout
    );
}
// ---- doctor -----------------------------------------------------------------

/// Build a full hermetic fixture: keys + signed manifest + ledger whose
/// checkpoint binds the manifest root. Returns (keys, scope, manifest, ledger).
fn build_full_fixture(tmp: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    build_full_fixture_profile(tmp, "v1")
}

fn build_full_fixture_profile(tmp: &Path, profile: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let keys = make_keys_profile(tmp, "keys", profile);
    let scope = make_scope(tmp);
    let manifest = tmp.join("baseline.json");

    success(
        "baseline build",
        &run(&[
            "baseline",
            "build",
            "--path",
            scope.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--out",
            manifest.to_str().unwrap(),
        ]),
    );

    let ledger = tmp.join("audit.ledger");
    success(
        "ledger init",
        &run(&[
            "ledger",
            "init",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--id",
            "doctor-test",
        ]),
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    let root = parsed["root"].as_str().unwrap().to_string();

    success(
        "ledger checkpoint",
        &run(&[
            "ledger",
            "checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "signed baseline",
            "--detail",
            "approved scope",
            "--baseline-root",
            &root,
        ]),
    );

    (keys, scope, manifest, ledger)
}

fn doctor_args(
    keys: &Path,
    manifest: Option<&Path>,
    ledger: Option<&Path>,
    scope: Option<&Path>,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "doctor".to_string(),
        "--keys".to_string(),
        keys.to_string_lossy().to_string(),
    ];
    if let Some(m) = manifest {
        args.push("--manifest".to_string());
        args.push(m.to_string_lossy().to_string());
    }
    if let Some(l) = ledger {
        args.push("--ledger".to_string());
        args.push(l.to_string_lossy().to_string());
    }
    if let Some(s) = scope {
        args.push("--path".to_string());
        args.push(s.to_string_lossy().to_string());
    }
    args
}

#[test]
fn doctor_clean_fixture_passes() {
    let tmp = TmpDir::new("doctor-clean");
    let (keys, scope, manifest, ledger) = build_full_fixture(&tmp.0);

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), Some(&scope));
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    success("doctor clean", &out);
    assert!(out.stdout.contains("clean"), "stdout:\n{}", out.stdout);
    assert!(
        out.stdout.contains("fingerprints agree"),
        "stdout:\n{}",
        out.stdout
    );
    assert!(out.stdout.contains("binding"), "stdout:\n{}", out.stdout);
}

#[test]
fn doctor_reports_keyset_fault() {
    let tmp = TmpDir::new("doctor-keyset");
    let (keys, _scope, manifest, ledger) = build_full_fixture(&tmp.0);

    // Corrupt a pinned public key: schema now wrong (2 vs 1).
    fs::write(
        keys.join("ed25519.pub"),
        r#"{"schema":2,"algorithm":"ed25519","kind":"public","bytes":"AAAA"}"#,
    )
    .unwrap();

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    failure("corrupted keyset must fail", &out);
    assert_eq!(out.status.code(), Some(5), "exit: {:?}", out.status.code());
    assert!(out.stdout.contains("keyset"), "stdout:\n{}", out.stdout);
    assert!(out.stdout.contains("skip"), "stdout:\n{}", out.stdout);
}

#[test]
fn doctor_reports_scope_drift() {
    let tmp = TmpDir::new("doctor-drift");
    let (keys, scope, manifest, ledger) = build_full_fixture(&tmp.0);

    // Flip a file in the scope.
    fs::write(scope.join("notes.txt"), b"alpha\nbeta\nDELTA\n").unwrap();

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), Some(&scope));
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    failure("drifted scope must fail", &out);
    assert!(out.stdout.contains("scope"), "stdout:\n{}", out.stdout);
    assert!(out.stdout.contains("drift"), "stdout:\n{}", out.stdout);
}

#[test]
fn doctor_reports_binding_mismatch() {
    let tmp = TmpDir::new("doctor-binding");
    let (keys, _scope, manifest, ledger) = build_full_fixture(&tmp.0);

    // Append a second checkpoint bound to a DIFFERENT root.
    let wrong_root = "11".repeat(32);
    success(
        "ledger checkpoint (mismatch)",
        &run(&[
            "ledger",
            "checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "wrong binding",
            "--detail",
            "",
            "--baseline-root",
            &wrong_root,
        ]),
    );

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    failure("binding mismatch must fail", &out);
    assert!(out.stdout.contains("binding"), "stdout:\n{}", out.stdout);
    assert!(out.stdout.contains(&wrong_root), "stdout:\n{}", out.stdout);
}

#[test]
fn doctor_reports_ledger_fault() {
    let tmp = TmpDir::new("doctor-ledger");
    let (keys, _scope, manifest, ledger) = build_full_fixture(&tmp.0);

    // Append a bogus line to the ledger -> chain breaks.
    let mut body = fs::read_to_string(&ledger).unwrap();
    body.push_str("{\"schema\":1,\"type\":\"ledger\",\"kind\":\"event\",\"seq\":99}\n");
    fs::write(&ledger, body).unwrap();

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    failure("tampered ledger must fail", &out);
    assert!(out.stdout.contains("ledger"), "stdout:\n{}", out.stdout);
}

#[test]
fn doctor_verifier_side_passes_without_private_keys() {
    let tmp = TmpDir::new("doctor-verifier");
    let (keys, _scope, manifest, ledger) = build_full_fixture(&tmp.0);

    // Copy only the verifier-side files (public keys + MANIFEST.json).
    let verifier = tmp.0.join("verifier-keys");
    fs::create_dir_all(&verifier).unwrap();
    for name in ["ed25519.pub", "ml-dsa.pub", "slh-dsa.pub", "MANIFEST.json"] {
        fs::copy(keys.join(name), verifier.join(name)).unwrap();
    }

    let args = doctor_args(&verifier, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    success("verifier-side doctor", &out);
    assert!(
        out.stdout.contains("verifier-side"),
        "stdout:\n{}",
        out.stdout
    );
}

#[test]
fn usage_error_path_without_manifest_exits_with_2() {
    let tmp = TmpDir::new("doctor-usage");
    let keys = make_keys(&tmp.0);
    let scope = make_scope(&tmp.0);

    let out = run(&[
        "doctor",
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 (usage), stdout: {}",
        out.stdout
    );
}

// ---- CNSA 2.0 profile (schema 2) --------------------------------------------

/// The `--json` envelope: the last JSON line on stdout.
fn envelope(out: &RunOutput) -> serde_json::Value {
    let line = out
        .stdout
        .lines()
        .rfind(|l| l.trim_start().starts_with('{'))
        .expect("JSON envelope line");
    serde_json::from_str(line).unwrap()
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn build_baseline(scope: &Path, keys: &Path, out: &Path) -> RunOutput {
    run(&[
        "baseline",
        "build",
        "--path",
        scope.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ])
}

fn verify_baseline(manifest: &Path, keys: &Path) -> RunOutput {
    run(&[
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ])
}

fn verify_ledger(ledger: &Path, keys: &Path) -> RunOutput {
    run(&[
        "ledger",
        "verify",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ])
}

#[test]
fn keygen_defaults_to_cnsa2() {
    let tmp = TmpDir::new("keygen-cnsa2");
    let keys = tmp.0.join("keys");
    success(
        "keygen",
        &run(&["keygen", "--keys", keys.to_str().unwrap()]),
    );

    for file in ["ml-dsa-87.key", "ml-dsa-87.pub", "MANIFEST.json"] {
        assert!(keys.join(file).is_file(), "missing {file}");
    }
    for file in ["ed25519.key", "ml-dsa.key", "slh-dsa.key"] {
        assert!(!keys.join(file).exists(), "unexpected {file}");
    }

    let manifest = read_json(&keys.join("MANIFEST.json"));
    assert_eq!(manifest["schema"], 2);
    assert!(is_lower_hex(manifest["fingerprint"].as_str().unwrap(), 96));

    let pubfile = read_json(&keys.join("ml-dsa-87.pub"));
    assert_eq!(pubfile["schema"], 2);
    assert_eq!(pubfile["algorithm"], "ml-dsa-87");
}

#[test]
fn keygen_refuses_a_directory_that_holds_keys() {
    let tmp = TmpDir::new("keygen-refuse");
    let keys = make_keys_profile(&tmp.0, "keys", "cnsa2");
    let before = fs::read_to_string(keys.join("ml-dsa-87.key")).unwrap();

    for profile in ["cnsa2", "v1"] {
        let out = run(&[
            "keygen",
            "--keys",
            keys.to_str().unwrap(),
            "--profile",
            profile,
        ]);
        failure("keygen over existing keys", &out);
        assert!(out.stderr.contains("already holds keys"), "{}", out.stderr);
    }
    assert_eq!(
        before,
        fs::read_to_string(keys.join("ml-dsa-87.key")).unwrap()
    );
}

#[test]
fn keygen_rejects_an_unknown_profile() {
    let tmp = TmpDir::new("keygen-unknown");
    let keys = tmp.0.join("keys");
    let out = run(&[
        "keygen",
        "--keys",
        keys.to_str().unwrap(),
        "--profile",
        "cnsa3",
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", out.stderr);
    assert!(!keys.exists());
}

#[test]
fn cnsa2_baseline_uses_sha384_and_ml_dsa_87() {
    let tmp = TmpDir::new("cnsa2-baseline");
    let keys = make_keys_profile(&tmp.0, "keys", "cnsa2");
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("baseline.json");

    let out = build_baseline(&scope, &keys, &manifest);
    success("cnsa2 baseline build", &out);
    assert!(out.stdout.contains("cnsa2"), "stdout:\n{}", out.stdout);

    let parsed = read_json(&manifest);
    assert_eq!(parsed["schema"], 2);
    assert!(is_lower_hex(parsed["root"].as_str().unwrap(), 96));
    assert!(is_lower_hex(parsed["fingerprint"].as_str().unwrap(), 96));
    assert!(parsed["signatures"]["ml-dsa-87"].is_string());
    assert_eq!(parsed["signatures"].as_object().unwrap().len(), 1);
    for entry in parsed["entries"].as_array().unwrap() {
        assert!(is_lower_hex(entry["sha384"].as_str().unwrap(), 96));
        assert!(entry.get("sha256").is_none());
        assert!(entry.get("blake3").is_none());
    }

    let out = verify_baseline(&manifest, &keys);
    success("cnsa2 baseline verify", &out);

    let out = run(&[
        "--json",
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    success("cnsa2 baseline verify --path", &out);
    let env = envelope(&out);
    assert_eq!(env["data"]["profile"], "cnsa2");
    assert_eq!(env["data"]["schema"], 2);
    assert_eq!(env["data"]["check"]["matched"], 3);
}

#[test]
fn cnsa2_baseline_catches_tampering_and_drift() {
    let tmp = TmpDir::new("cnsa2-tamper");
    let keys = make_keys_profile(&tmp.0, "keys", "cnsa2");
    let scope = make_scope(&tmp.0);
    let manifest = tmp.0.join("baseline.json");
    success(
        "cnsa2 baseline build",
        &build_baseline(&scope, &keys, &manifest),
    );

    // Drift: change a file in the scope.
    fs::write(scope.join("notes.txt"), b"alpha\nbeta\ngamma\n").unwrap();
    let out = run(&[
        "baseline",
        "verify",
        "--in",
        manifest.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--path",
        scope.to_str().unwrap(),
    ]);
    failure("cnsa2 drift", &out);
    assert!(out.stdout.contains("sha384 changed"), "{}", out.stdout);

    // Tamper: rewrite a stored hash so the root no longer matches.
    let mut parsed = read_json(&manifest);
    parsed["entries"][0]["sha384"] = serde_json::json!("00".repeat(48));
    let tampered = tmp.0.join("tampered.json");
    fs::write(&tampered, serde_json::to_string_pretty(&parsed).unwrap()).unwrap();
    failure(
        "cnsa2 tampered manifest",
        &verify_baseline(&tampered, &keys),
    );

    // A second CNSA keyset must not verify it.
    let other = make_keys_profile(&tmp.0, "other-keys", "cnsa2");
    failure("cnsa2 unrelated keys", &verify_baseline(&manifest, &other));
}

#[test]
fn cnsa2_ledger_lifecycle() {
    let tmp = TmpDir::new("cnsa2-ledger");
    let keys = make_keys_profile(&tmp.0, "keys", "cnsa2");
    let ledger = tmp.0.join("audit.ledger");

    let out = run(&[
        "ledger",
        "init",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--id",
        "cnsa2-test",
    ]);
    success("cnsa2 ledger init", &out);

    success(
        "cnsa2 ledger append",
        &run(&[
            "ledger",
            "append",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "deploy",
        ]),
    );

    // A v1-width (64 hex) baseline root does not fit a CNSA chain.
    let out = run(&[
        "ledger",
        "checkpoint",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
        "--subject",
        "short root",
        "--baseline-root",
        &"ab".repeat(32),
    ]);
    failure("cnsa2 checkpoint with a 32-byte root", &out);

    success(
        "cnsa2 ledger checkpoint",
        &run(&[
            "ledger",
            "checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "approved",
            "--baseline-root",
            &"ab".repeat(48),
        ]),
    );

    let body = fs::read_to_string(&ledger).unwrap();
    let records: Vec<serde_json::Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(records.len(), 3);
    for r in &records {
        assert_eq!(r["schema"], 2);
        assert!(is_lower_hex(r["hash"].as_str().unwrap(), 96));
        assert!(is_lower_hex(r["prev"].as_str().unwrap(), 96));
    }
    assert!(records[2]["signatures"]["ml-dsa-87"].is_string());

    let out = run(&[
        "--json",
        "ledger",
        "verify",
        "--ledger",
        ledger.to_str().unwrap(),
        "--keys",
        keys.to_str().unwrap(),
    ]);
    success("cnsa2 ledger verify", &out);
    let env = envelope(&out);
    assert_eq!(env["data"]["records"], 3);
    assert_eq!(env["data"]["profile"], "cnsa2");
}

#[test]
fn profiles_never_cross_verify() {
    let tmp = TmpDir::new("cross-profile");
    let v1 = make_keys_profile(&tmp.0, "v1-keys", "v1");
    let cnsa = make_keys_profile(&tmp.0, "cnsa-keys", "cnsa2");
    let scope = make_scope(&tmp.0);

    let v1_manifest = tmp.0.join("v1.json");
    let cnsa_manifest = tmp.0.join("cnsa.json");
    success("v1 build", &build_baseline(&scope, &v1, &v1_manifest));
    success("cnsa build", &build_baseline(&scope, &cnsa, &cnsa_manifest));

    let out = verify_baseline(&v1_manifest, &cnsa);
    failure("v1 manifest, cnsa keys", &out);
    assert!(out.stderr.contains("profile"), "stderr: {}", out.stderr);
    let out = verify_baseline(&cnsa_manifest, &v1);
    failure("cnsa manifest, v1 keys", &out);
    assert!(out.stderr.contains("profile"), "stderr: {}", out.stderr);

    for (name, keys, other) in [("v1", &v1, &cnsa), ("cnsa", &cnsa, &v1)] {
        let ledger = tmp.0.join(format!("{name}.ledger"));
        success(
            "ledger init",
            &run(&[
                "ledger",
                "init",
                "--ledger",
                ledger.to_str().unwrap(),
                "--keys",
                keys.to_str().unwrap(),
                "--id",
                name,
            ]),
        );
        let out = verify_ledger(&ledger, other);
        failure("ledger with the other profile's keys", &out);
        assert!(out.stderr.contains("profile"), "stderr: {}", out.stderr);
    }
}

#[test]
fn keys_dir_with_two_profiles_is_refused() {
    let tmp = TmpDir::new("mixed-keys");
    let v1 = make_keys_profile(&tmp.0, "v1-keys", "v1");
    let cnsa = make_keys_profile(&tmp.0, "cnsa-keys", "cnsa2");

    let mixed = tmp.0.join("mixed");
    fs::create_dir_all(&mixed).unwrap();
    for name in ["ed25519.pub", "ml-dsa.pub", "slh-dsa.pub"] {
        fs::copy(v1.join(name), mixed.join(name)).unwrap();
    }
    fs::copy(cnsa.join("ml-dsa-87.pub"), mixed.join("ml-dsa-87.pub")).unwrap();

    let out = run(&["baseline", "fingerprint", "--keys", mixed.to_str().unwrap()]);
    failure("mixed keys dir", &out);
    assert!(
        out.stderr.contains("more than one profile"),
        "stderr: {}",
        out.stderr
    );
}

#[test]
fn doctor_cnsa2_fixture_passes_and_catches_binding_mismatch() {
    let tmp = TmpDir::new("doctor-cnsa2");
    let (keys, scope, manifest, ledger) = build_full_fixture_profile(&tmp.0, "cnsa2");

    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), Some(&scope));
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    success("doctor cnsa2", &out);
    assert!(
        out.stdout.contains("fingerprints agree"),
        "stdout:\n{}",
        out.stdout
    );
    assert!(out.stdout.contains("profile cnsa2"), "{}", out.stdout);

    // Verifier side: public key + MANIFEST.json only.
    let verifier = tmp.0.join("verifier-keys");
    fs::create_dir_all(&verifier).unwrap();
    for name in ["ml-dsa-87.pub", "MANIFEST.json"] {
        fs::copy(keys.join(name), verifier.join(name)).unwrap();
    }
    let args = doctor_args(&verifier, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    success("doctor cnsa2 verifier-side", &out);
    assert!(out.stdout.contains("verifier-side"), "{}", out.stdout);

    let wrong_root = "11".repeat(48);
    success(
        "cnsa2 checkpoint (mismatch)",
        &run(&[
            "ledger",
            "checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--keys",
            keys.to_str().unwrap(),
            "--subject",
            "wrong binding",
            "--baseline-root",
            &wrong_root,
        ]),
    );
    let args = doctor_args(&keys, Some(&manifest), Some(&ledger), None);
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    failure("cnsa2 binding mismatch", &out);
    assert!(out.stdout.contains(&wrong_root), "{}", out.stdout);
}

// ---- v1 compatibility -------------------------------------------------------

/// Public keys, a signed manifest and a three-record ledger written by
/// sealmarkctl 0.1.0 before the CNSA 2.0 profile existed. They must keep
/// verifying, byte for byte, in every later release.
fn golden_v1() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1-golden")
}

#[test]
fn golden_v1_artifacts_still_verify() {
    let dir = golden_v1();
    let keys = dir.join("keys");

    let out = verify_baseline(&dir.join("baseline.json"), &keys);
    success("golden v1 manifest", &out);
    assert!(out.stdout.contains("v1 (schema 1)"), "{}", out.stdout);

    let out = verify_ledger(&dir.join("audit.ledger"), &keys);
    success("golden v1 ledger", &out);
    assert!(out.stdout.contains("3 records"), "{}", out.stdout);

    let args = doctor_args(
        &keys,
        Some(&dir.join("baseline.json")),
        Some(&dir.join("audit.ledger")),
        None,
    );
    let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run(&args);
    success("golden v1 doctor", &out);
    assert!(
        out.stdout.contains("every bound checkpoint matches"),
        "{}",
        out.stdout
    );
}

#[test]
fn golden_v1_artifacts_do_not_verify_under_cnsa2_keys() {
    let tmp = TmpDir::new("golden-cross");
    let cnsa = make_keys_profile(&tmp.0, "keys", "cnsa2");
    let dir = golden_v1();
    let out = verify_baseline(&dir.join("baseline.json"), &cnsa);
    failure("golden manifest, cnsa keys", &out);
    assert!(
        out.stderr.contains("manifest uses profile v1"),
        "{}",
        out.stderr
    );
    let out = verify_ledger(&dir.join("audit.ledger"), &cnsa);
    failure("golden ledger, cnsa keys", &out);
    assert!(
        out.stderr.contains("ledger uses profile v1"),
        "{}",
        out.stderr
    );
}
