#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sealmark_core::{SuiteKeys, SuitePublicKeys, verify_chain};

// Every chain starts with a signed genesis record, and these keys have never
// signed one, so verification must always fail.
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
    assert!(
        verify_chain(text, unrelated_keys()).is_err(),
        "ledger verified against keys that never signed it"
    );
});
