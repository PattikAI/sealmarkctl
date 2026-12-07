#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sealmark_core::{Manifest, SuiteKeys, SuitePublicKeys, to_canonical_string};

// Keys generated fresh for this process have never signed anything, so no
// input can legitimately verify against them. Any manifest that does is a
// forgery.
fn unrelated_keys() -> &'static SuitePublicKeys {
    static KEYS: OnceLock<SuitePublicKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        SuiteKeys::generate()
            .and_then(|k| k.public_keys())
            .expect("keygen")
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(manifest) = Manifest::from_json(text) else {
        return;
    };

    let _ = manifest.verify_root();
    assert!(
        manifest.verify(unrelated_keys()).is_err(),
        "manifest verified against keys that never signed it"
    );

    let value = serde_json::to_value(&manifest).expect("parsed manifest must serialize");
    let reencoded = to_canonical_string(&value);
    let reparsed = Manifest::from_json(&reencoded).expect("canonical form must parse");
    assert_eq!(
        manifest, reparsed,
        "canonical round trip changed the manifest"
    );
});
