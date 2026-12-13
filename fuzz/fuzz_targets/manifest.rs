#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sealmark_core::{
    Baseline, CnsaKeys, CnsaPublicKey, PinnedRef, SuiteKeys, SuitePublicKeys, to_canonical_string,
};

// Keys generated fresh for this process have never signed anything, so no
// input can legitimately verify against them. Any manifest that does is a
// forgery. Both profiles are tried, so a schema 1 manifest is also checked
// against CNSA keys and the other way round.
fn unrelated_v1() -> &'static SuitePublicKeys {
    static KEYS: OnceLock<SuitePublicKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        SuiteKeys::generate()
            .and_then(|k| k.public_keys())
            .expect("keygen")
    })
}

fn unrelated_cnsa2() -> &'static CnsaPublicKey {
    static KEYS: OnceLock<CnsaPublicKey> = OnceLock::new();
    KEYS.get_or_init(|| CnsaKeys::generate().expect("keygen").public_key())
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(baseline) = Baseline::from_json(text) else {
        return;
    };

    let _ = baseline.verify_root();
    for keys in [
        PinnedRef::from(unrelated_v1()),
        PinnedRef::from(unrelated_cnsa2()),
    ] {
        assert!(
            baseline.verify(keys).is_err(),
            "manifest verified against keys that never signed it"
        );
    }

    let json = baseline
        .to_json_pretty()
        .expect("parsed manifest must serialize");
    let value: serde_json::Value = serde_json::from_str(&json).expect("serialized JSON must parse");
    let reencoded = to_canonical_string(&value);
    let reparsed = Baseline::from_json(&reencoded).expect("canonical form must parse");
    assert_eq!(
        baseline, reparsed,
        "canonical round trip changed the manifest"
    );
});
