//! Deterministic mutation fuzz-lite for the signed wire formats.
//!
//! Not a coverage-guided fuzzer — a seeded, deterministic "never panic / never
//! silently pass" check over the manifest and ledger JSON. For both formats,
//! random byte-level mutations of a known-good document are applied and the
//! parse + verify path is exercised. Invariants:
//!
//! * Parse and verify **never panic**, whatever the bytes.
//! * If the mutation parses to a struct that differs from the original,
//!   verification **must fail** (a corrupt document that verifies would
//!   silently pass corrupted content).
//! * If the mutation parses to a struct **identical** to the original,
//!   verification **must succeed** (in particular: format-only mutations,
//!   which the strict parser never normalizes away, are unverified no-ops).
//!
//! [`crate::testutil::shared_keys`] is reused; keys are generated once.
//! Every check runs for both formats: v1 (schema 1) and CNSA 2.0 (schema 2).
//! The last test replays the cargo-fuzz corpus seeds through the same
//! invariants the fuzz targets assert, so a stable `cargo test` keeps the
//! targets' assumptions honest even where nightly is not installed.

use super::SuitePublicKeys;
use super::ledger::{self, LedgerRecord};
use super::manifest::{FileEntry, Manifest, Scope, ScopeKind};

// ---------------------------------------------------------------------------
// Tiny seeded PRNG (xorshift64*). Deterministic across platforms.

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        assert!(seed != 0, "nonzero seed required");
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        let mut s = self.0;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.0 = s;
        // Odd 64-bit multiplier: decorrelates well for our purposes.
        s.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform-ish index in `0..n` (n >= 1).
    fn below(&mut self, n: usize) -> usize {
        assert!(n >= 1, "below needs n >= 1");
        self.next() as usize % n
    }

    /// N random bytes.
    fn random_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push((self.next() & 0xFF) as u8);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Mutation operators. Operate on raw bytes (not on parsed JSON) so the
// parser is stress-tested in the way on-disk corruption actually presents.

fn mutate(bytes: &[u8], rng: &mut XorShift64) -> Vec<u8> {
    let mut v = bytes.to_vec();
    if v.is_empty() {
        v.extend_from_slice(b"{}");
        return v;
    }
    let op = rng.below(5);
    match op {
        // Overwrite one byte with a random byte.
        0 => {
            let pos = rng.below(v.len());
            v[pos] = (rng.next() & 0xFF) as u8;
        }
        // Delete a small window.
        1 => {
            let pos = rng.below(v.len());
            let max = (v.len() - pos).min(8);
            if max == 0 {
                return v;
            }
            let k = 1 + rng.below(max);
            let end = (pos + k).min(v.len());
            v.drain(pos..end);
        }
        // Insert random bytes at a random position.
        2 => {
            let pos = rng.below(v.len() + 1);
            let len = 1 + rng.below(8);
            let insert = rng.random_bytes(len);
            v.splice(pos..pos, insert);
        }
        // Truncate to a random prefix.
        3 => {
            let keep = rng.below(v.len());
            v.truncate(keep.max(1));
        }
        // Duplicate a small window at a random position.
        _ => {
            let pos = rng.below(v.len());
            let max = (v.len() - pos).min(64);
            if max == 0 {
                return v;
            }
            let w = 1 + rng.below(max);
            let end = pos + w;
            let dup = v[pos..end].to_vec();
            let at = rng.below(v.len() + 1);
            v.splice(at..at, dup);
        }
    }
    v
}

// ---------------------------------------------------------------------------
// Fixtures.

fn test_scope() -> Scope {
    Scope {
        kind: ScopeKind::Directory,
        root: "C:\\fixture\\root".to_string(),
    }
}

fn fixture_entries() -> Vec<FileEntry> {
    vec![
        FileEntry {
            path: "README.md".to_string(),
            size: 42,
            sha256: "a".repeat(64),
            blake3: "b".repeat(64),
            mtime_unix: 1_700_000_000,
        },
        FileEntry {
            path: "src/main.rs".to_string(),
            size: 100,
            sha256: "c".repeat(64),
            blake3: "d".repeat(64),
            mtime_unix: 1_700_000_001,
        },
        FileEntry {
            path: "src/core/manifest.rs".to_string(),
            size: 500,
            sha256: "e".repeat(64),
            blake3: "f".repeat(64),
            mtime_unix: 1_700_000_002,
        },
    ]
}

fn fixture_manifest() -> Manifest {
    let keys = crate::testutil::shared_keys();
    Manifest::build(
        "fixture-host",
        test_scope(),
        "2027-01-01T00:00:00Z",
        None,
        fixture_entries(),
        keys,
    )
    .unwrap()
}

fn fixture_ledger() -> Vec<LedgerRecord> {
    let keys = crate::testutil::shared_keys();
    let genesis = LedgerRecord::genesis("fixture-ledger", "2027-01-01T00:00:00Z", keys).unwrap();
    let event = LedgerRecord::event(
        &genesis,
        "2027-01-01T00:00:01Z",
        "baseline scan",
        "full scan completed",
    )
    .unwrap();
    let checkpoint = LedgerRecord::checkpoint(
        &event,
        "2027-01-01T00:00:02Z",
        "baseline change",
        "new signed baseline",
        Some(&"ab".repeat(32)),
        keys,
    )
    .unwrap();
    vec![genesis, event, checkpoint]
}

// ---------------------------------------------------------------------------
// Manifest fuzz.

#[test]
fn mutated_manifest_never_panics_and_never_silently_verifies() {
    let keys = crate::testutil::shared_keys();
    let pubkeys: SuitePublicKeys = keys.public_keys().unwrap();
    let original = fixture_manifest();
    let original_json = serde_json::to_string_pretty(&original).unwrap();
    let mut rng = XorShift64::new(0x5EED_5EED_5EED_5EED);

    let mut parse_ok = 0usize;
    let mut parsed_differs = 0usize;
    let mut parsed_identical = 0usize;

    for i in 0..250 {
        let mutated = mutate(original_json.as_bytes(), &mut rng);
        let text = String::from_utf8_lossy(&mutated);

        // Parse must never panic.
        if let Ok(parsed) = Manifest::from_json(&text) {
            parse_ok += 1;
            if parsed == original {
                parsed_identical += 1;
                // Byte-level no-op (or whitespace-equivalent edit): the
                // still-valid document must verify.
                parsed.verify(&pubkeys).unwrap();
            } else {
                parsed_differs += 1;
                // Struct differs: verification MUST fail. A corrupt manifest
                // that verifies would silently pass corrupted content.
                assert!(
                    parsed.verify(&pubkeys).is_err(),
                    "iteration {i}: mutated manifest unexpectedly verified\n  mutated: {text}\n  original: {original_json}"
                );
            }
        }
    }

    eprintln!(
        "manifest fuzz: 250 iterations, parse_ok={parse_ok}, differs={parsed_differs}, identical={parsed_identical}"
    );
    // Non-vacuous: a healthy fuzzer must see both parse-ok/identical and
    // parse-ok/differs cases.
    assert!(parse_ok > 0, "fuzzer never produced an Ok parse");
    assert!(
        parsed_differs > 0,
        "fuzzer never produced a differing parse"
    );
}

// ---------------------------------------------------------------------------
// Ledger fuzz.

#[test]
fn mutated_ledger_never_panics_and_never_silently_verifies() {
    let keys = crate::testutil::shared_keys();
    let pubkeys: SuitePublicKeys = keys.public_keys().unwrap();
    let original_records = fixture_ledger();
    let original_text = ledger::to_jsonl(&original_records).unwrap();
    let mut rng = XorShift64::new(0xC0FF_EE11_DEAD_BEEF);

    // The fixture content depends on shared keys, which are regenerated per
    // test-binary invocation - so the count verified/rejected per run varies.
    // The stable invariants:
    //   * never panics;
    //   * if it verifies, the chain is exactly the original;
    //   * corruptions are rejected (the generator never comes up empty-handed).
    let mut verified = 0usize;
    let mut rejected = 0usize;

    for i in 0..250 {
        let mutated = mutate(original_text.as_bytes(), &mut rng);
        let text = String::from_utf8_lossy(&mutated);

        // Verify must never panic.
        if let Ok(records) = ledger::verify_chain(&text, &pubkeys) {
            verified += 1;
            // If it verifies, the chain must be exactly the original
            // (mutations cannot re-sign).
            assert_eq!(
                records, original_records,
                "iteration {i}: mutated ledger verified but differs\n  mutated:\n{}",
                text,
            );
        } else {
            rejected += 1;
        }
    }

    eprintln!("ledger fuzz: 250 iterations, verified={verified}, rejected={rejected}");
    assert!(
        rejected > 0,
        "fuzzer never produced a corrupt document - mutation generator broken"
    );
}

// ---------------------------------------------------------------------------
// Ledger: targeted record-level mutations. Byte-level fuzzing rarely lands
// a within-JSON mutation, so explicit record-field corruptions are exercised
// too and each MUST fail verification.

#[test]
fn ledger_record_mutations_fail_verification() {
    let keys = crate::testutil::shared_keys();
    let pubkeys = keys.public_keys().unwrap();
    let original = fixture_ledger();
    let original_text = ledger::to_jsonl(&original).unwrap();

    // Sanity: the fixture verifies.
    assert!(ledger::verify_chain(&original_text, &pubkeys).is_ok());

    // Mutate the event's detail; re-serialize; must fail.
    let mut tampered = original.clone();
    tampered[1].payload["detail"] = serde_json::Value::from("tampered detail");
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Mutate the event's subject; must fail.
    let mut tampered = original.clone();
    tampered[1].payload["subject"] = serde_json::Value::from("tampered subject");
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Mutate the genesis's ledger_id; must fail (genesis is signed).
    let mut tampered = original.clone();
    tampered[0].payload["ledger_id"] = serde_json::Value::from("evil-ledger");
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Mutate a signature char in the checkpoint (sig must fail).
    let mut tampered = original.clone();
    if let Some(crate::wire::SignatureBlock::V1(s)) = &mut tampered[2].signatures {
        let mut chars: Vec<char> = s.ed25519.chars().collect();
        if let Some(c) = chars.last_mut() {
            *c = if *c == 'A' { 'B' } else { 'A' };
        }
        s.ed25519 = chars.into_iter().collect();
    }
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Mutate the prev-hash linkage (must fail prev mismatch).
    let mut tampered = original.clone();
    tampered[1].prev = "ff".repeat(32);
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Mutate the checkpoint's baseline_root; must fail.
    let mut tampered = original.clone();
    tampered[2].payload["baseline_root"] = serde_json::Value::from("cc".repeat(32));
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());

    // Remove a record entirely (breaks the chain).
    let mut tampered = original.clone();
    tampered.remove(1);
    let text = ledger::to_jsonl(&tampered).unwrap();
    assert!(ledger::verify_chain(&text, &pubkeys).is_err());
}

// ---------------------------------------------------------------------------
// Sanity: fixtures are self-contained and verify.

#[test]
fn fixture_is_self_contained_and_consistent() {
    let keys = crate::testutil::shared_keys();
    let pubkeys = keys.public_keys().unwrap();

    let m = fixture_manifest();
    m.verify(&pubkeys).unwrap();

    let records = fixture_ledger();
    let text = ledger::to_jsonl(&records).unwrap();
    let verified = ledger::verify_chain(&text, &pubkeys).unwrap();
    assert_eq!(verified, records);
}

#[test]
fn xorshift_is_deterministic() {
    let mut a = XorShift64::new(7);
    let mut b = XorShift64::new(7);
    for _ in 0..100 {
        assert_eq!(a.next(), b.next());
    }
}

// ---------------------------------------------------------------------------
// CNSA 2.0 (schema 2): the same invariants over the v2 formats.

fn fixture_manifest_v2() -> crate::ManifestV2 {
    let entries = fixture_entries()
        .into_iter()
        .map(|e| crate::FileEntryV2 {
            path: e.path,
            size: e.size,
            sha384: "a".repeat(96),
            mtime_unix: e.mtime_unix,
        })
        .collect();
    crate::ManifestV2::build(
        "fixture-host",
        test_scope(),
        "2027-01-01T00:00:00Z",
        None,
        entries,
        crate::testutil::shared_cnsa_keys(),
    )
    .unwrap()
}

fn fixture_ledger_v2() -> Vec<LedgerRecord> {
    let keys = crate::testutil::shared_cnsa_keys();
    let genesis = LedgerRecord::genesis("fixture-ledger", "2027-01-01T00:00:00Z", keys).unwrap();
    let event = LedgerRecord::event(&genesis, "2027-01-01T00:00:01Z", "scan", "done").unwrap();
    let checkpoint = LedgerRecord::checkpoint(
        &event,
        "2027-01-01T00:00:02Z",
        "baseline change",
        "new signed baseline",
        Some(&"ab".repeat(48)),
        keys,
    )
    .unwrap();
    vec![genesis, event, checkpoint]
}

#[test]
fn mutated_cnsa2_manifest_never_panics_and_never_silently_verifies() {
    let pubkey = crate::testutil::shared_cnsa_keys().public_key();
    let original = crate::Baseline::from(fixture_manifest_v2());
    let original_json = original.to_json_pretty().unwrap();
    let mut rng = XorShift64::new(0xC5A2_5EED_0000_0002);

    let mut parse_ok = 0usize;
    let mut parsed_differs = 0usize;
    for i in 0..250 {
        let mutated = mutate(original_json.as_bytes(), &mut rng);
        let text = String::from_utf8_lossy(&mutated);
        if let Ok(parsed) = crate::Baseline::from_json(&text) {
            parse_ok += 1;
            if parsed == original {
                parsed.verify(&pubkey).unwrap();
            } else {
                parsed_differs += 1;
                assert!(
                    parsed.verify(&pubkey).is_err(),
                    "iteration {i}: mutated v2 manifest unexpectedly verified\n  mutated: {text}"
                );
            }
        }
    }
    eprintln!("cnsa2 manifest fuzz: parse_ok={parse_ok}, differs={parsed_differs}");
    assert!(parse_ok > 0, "fuzzer never produced an Ok parse");
    assert!(
        parsed_differs > 0,
        "fuzzer never produced a differing parse"
    );
}

#[test]
fn mutated_cnsa2_ledger_never_panics_and_never_silently_verifies() {
    let pubkey = crate::testutil::shared_cnsa_keys().public_key();
    let original_records = fixture_ledger_v2();
    let original_text = ledger::to_jsonl(&original_records).unwrap();
    let mut rng = XorShift64::new(0xC5A2_1ED6_E000_0002);

    let mut rejected = 0usize;
    for i in 0..250 {
        let mutated = mutate(original_text.as_bytes(), &mut rng);
        let text = String::from_utf8_lossy(&mutated);
        // A hash chain cannot see its own tail being cut off: a whole-line
        // truncation leaves a shorter chain that still verifies. So anything
        // that verifies must be a prefix of the original, never a change.
        // Detecting truncation needs the latest hash anchored elsewhere (see
        // docs/specs/ledger-v2.md).
        match ledger::verify_chain(&text, &pubkey) {
            Ok(records) => assert!(
                original_records.starts_with(&records),
                "iteration {i}: mutated v2 ledger verified but is not a prefix\n{text}"
            ),
            Err(_) => rejected += 1,
        }
    }
    assert!(
        rejected > 0,
        "mutation generator never corrupted the ledger"
    );
}

// ---------------------------------------------------------------------------
// Corpus replay: the seeds under fuzz/corpus must satisfy the fuzz targets'
// invariants (parse, round-trip canonically, never verify under unrelated
// keys of either profile).

fn corpus_files(target: &str) -> Vec<std::path::PathBuf> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {dir:?}: {e}"))
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    files
}

#[test]
fn corpus_seeds_hold_the_fuzz_target_invariants() {
    use crate::{Baseline, CnsaKeys, PinnedRef, Profile, SuiteKeys};

    let v1 = SuiteKeys::generate().unwrap().public_keys().unwrap();
    let cnsa = CnsaKeys::generate().unwrap().public_key();
    let unrelated = [PinnedRef::from(&v1), PinnedRef::from(&cnsa)];

    let mut profiles = Vec::new();
    for path in corpus_files("manifest") {
        let text = std::fs::read_to_string(&path).unwrap();
        let baseline =
            Baseline::from_json(&text).unwrap_or_else(|e| panic!("{path:?}: seed must parse: {e}"));
        baseline
            .verify_root()
            .unwrap_or_else(|e| panic!("{path:?}: seed root: {e}"));
        for keys in unrelated {
            assert!(baseline.verify(keys).is_err(), "{path:?} verified");
        }
        let value: serde_json::Value =
            serde_json::from_str(&baseline.to_json_pretty().unwrap()).unwrap();
        let reparsed = Baseline::from_json(&crate::to_canonical_string(&value)).unwrap();
        assert_eq!(baseline, reparsed, "{path:?}: canonical round trip");
        profiles.push(baseline.profile());
    }
    assert!(profiles.contains(&Profile::V1), "no v1 manifest seed");
    assert!(profiles.contains(&Profile::Cnsa2), "no cnsa2 manifest seed");

    let mut ledger_profiles = Vec::new();
    for path in corpus_files("ledger") {
        let text = std::fs::read_to_string(&path).unwrap();
        for keys in unrelated {
            assert!(
                ledger::verify_chain(&text, keys).is_err(),
                "{path:?} verified"
            );
        }
        let first: LedgerRecord = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        ledger_profiles.push(first.profile().unwrap());
    }
    assert!(ledger_profiles.contains(&Profile::V1), "no v1 ledger seed");
    assert!(
        ledger_profiles.contains(&Profile::Cnsa2),
        "no cnsa2 ledger seed"
    );
}
