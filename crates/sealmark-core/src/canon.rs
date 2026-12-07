//! Canonical JSON serialization for fingerprint/root computation.
//!
//! All hashes in SealMark are computed over a canonical serialization of a
//! structure:
//!
//! * Object keys sorted lexicographically (byte-wise).
//! * No insignificant whitespace.
//! * Integers only (no floats, no scientific notation).
//! * All fields always serialized, including nulls.
//!
//! `serde_json` with default features (without `preserve_order`, which stores
//! maps in a `BTreeMap`) gives exactly this ordering for any `Value` /
//! `Map` we build, and `Value::to_vec()` gives compact output.

use serde_json::{Map, Value};

/// Serialize a [`Value`] to canonical bytes.
pub fn to_canonical_vec(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("canonical serialization cannot fail")
}

/// Serialize a [`Value`] to canonical UTF-8 text.
pub fn to_canonical_string(value: &Value) -> String {
    String::from_utf8(to_canonical_vec(value)).expect("canonical serialization cannot fail")
}

/// Build a canonical [`Value`] from an ordered-ish map.
///
/// Keys are stored in a [`BTreeMap`](std::collections::BTreeMap) under the
/// hood, so insertion order is normalized — this is the normal form.
pub fn canonical(entries: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    Value::Object(map)
}

/// Sort an array of entries by their `"path"` field (byte-wise on the path
/// string). Returns the sorted vector.
pub fn sort_entries_by_path<T, F>(entries: &[T], path_of: F) -> Vec<T>
where
    T: Clone,
    F: Fn(&T) -> String,
{
    let mut indexed: Vec<(T, String)> = entries.iter().map(|e| (e.clone(), path_of(e))).collect();
    indexed.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    indexed.into_iter().map(|(e, _)| e).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_is_compact_and_keys_are_sorted() {
        let v = canonical(vec![
            ("b", Value::from(2)),
            ("a", Value::from(1)),
            ("c", Value::String("x".to_string())),
        ]);
        let bytes = to_canonical_vec(&v);
        // Key order is a < b < c, no whitespace.
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            r#"{"a":1,"b":2,"c":"x"}"#
        );
    }

    #[test]
    fn null_fields_are_always_present() {
        let v = serde_json::json!({ "k": null, "j": 1 });
        let s = to_canonical_string(&v);
        assert_eq!(s, r#"{"j":1,"k":null}"#);
    }
}
