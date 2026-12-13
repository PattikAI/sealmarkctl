#![no_main]

use libfuzzer_sys::fuzz_target;
use sealmark_core::{
    ED25519_PK_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SEED_LEN,
    ML_DSA_87_SIG_LEN, ML_DSA_PK_LEN, ML_DSA_SEED_LEN, ML_DSA_SIG_LEN, SLH_DSA_PK_LEN,
    SLH_DSA_SIG_LEN, SLH_DSA_SK_LEN, decode_private_key_b64, decode_public_key_b64,
    decode_signature_b64,
};

// Decoders must either fail or return exactly the expected number of bytes.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for len in [
        ED25519_PK_LEN,
        ML_DSA_PK_LEN,
        SLH_DSA_PK_LEN,
        ML_DSA_87_PK_LEN,
    ] {
        if let Ok(bytes) = decode_public_key_b64(text, len, "fuzz") {
            assert_eq!(bytes.len(), len);
        }
    }
    for len in [
        ED25519_SEED_LEN,
        ML_DSA_SEED_LEN,
        SLH_DSA_SK_LEN,
        ML_DSA_87_SEED_LEN,
    ] {
        if let Ok(bytes) = decode_private_key_b64(text, len, "fuzz") {
            assert_eq!(bytes.len(), len);
        }
    }
    for len in [
        ED25519_SIG_LEN,
        ML_DSA_SIG_LEN,
        SLH_DSA_SIG_LEN,
        ML_DSA_87_SIG_LEN,
    ] {
        if let Ok(bytes) = decode_signature_b64(text, len, "fuzz") {
            assert_eq!(bytes.len(), len);
        }
    }
});
