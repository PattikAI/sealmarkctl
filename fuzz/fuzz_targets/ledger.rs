#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sealmark_core::{CnsaKeys, CnsaPublicKey, PinnedRef, SuiteKeys, SuitePublicKeys, verify_chain};

// Every chain starts with a signed genesis record, and these keys have never
// signed one, so verification must always fail, whichever profile the chain
// claims.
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
    for keys in [
        PinnedRef::from(unrelated_v1()),
        PinnedRef::from(unrelated_cnsa2()),
    ] {
        assert!(
            verify_chain(text, keys).is_err(),
            "ledger verified against keys that never signed it"
        );
    }
});
