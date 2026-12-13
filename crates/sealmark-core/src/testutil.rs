//! Test-only helpers shared across core test modules.

use ::std::sync::OnceLock;

/// One shared keyset for read-only tests. Generation is the dominant cost, so
/// this is created once per test binary instead of once per test.
pub(crate) fn shared_keys() -> &'static crate::signature::SuiteKeys {
    static KEYS: OnceLock<crate::signature::SuiteKeys> = OnceLock::new();
    KEYS.get_or_init(|| crate::signature::SuiteKeys::generate().expect("test keygen must succeed"))
}

/// One shared CNSA 2.0 key for read-only tests.
pub(crate) fn shared_cnsa_keys() -> &'static crate::cnsa::CnsaKeys {
    static KEYS: OnceLock<crate::cnsa::CnsaKeys> = OnceLock::new();
    KEYS.get_or_init(|| crate::cnsa::CnsaKeys::generate().expect("test keygen must succeed"))
}
