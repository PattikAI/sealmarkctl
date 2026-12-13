//! Field validators shared by every wire format.
//!
//! Each published format (baseline v1/v2, ledger v1/v2) enforces the same
//! rules for timestamps, hex digests, host names and entry paths. They live
//! here once so the formats cannot drift apart.

use crate::error::{Error, Result};

/// Longest accepted host name or ledger id, in UTF-8 bytes.
pub(crate) const MAX_LABEL_LEN: usize = 255;

/// Require an RFC 3339 timestamp with an explicit UTC (`Z`) offset.
pub(crate) fn rfc3339_utc(s: &str, field: &str) -> Result<()> {
    use time::format_description::well_known::Rfc3339;
    let parsed = time::OffsetDateTime::parse(s, &Rfc3339)
        .map_err(|e| Error::Structure(format!("{field}: bad RFC 3339 time {s:?}: {e}")))?;
    if parsed.offset() != time::UtcOffset::UTC {
        return Err(Error::Structure(format!(
            "{field}: not UTC: {s:?} (offset {})",
            parsed.offset()
        )));
    }
    Ok(())
}

/// Require exactly `byte_len` bytes encoded as lowercase hex.
pub(crate) fn lower_hex(s: &str, byte_len: usize, field: &str) -> Result<()> {
    if s.len() != byte_len * 2 {
        return Err(Error::Structure(format!(
            "{field}: expected {} hex chars, got {}",
            byte_len * 2,
            s.len()
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::Structure(format!(
            "{field}: expected lowercase hex, got {s:?}"
        )));
    }
    Ok(())
}

/// Require a non-empty label of at most [`MAX_LABEL_LEN`] bytes.
pub(crate) fn label(s: &str, field: &str) -> Result<()> {
    if s.is_empty() {
        return Err(Error::Structure(format!("{field}: empty")));
    }
    if s.len() > MAX_LABEL_LEN {
        return Err(Error::Structure(format!(
            "{field}: too long ({} chars, max {MAX_LABEL_LEN})",
            s.len()
        )));
    }
    Ok(())
}

/// Require a relative, `/`-separated entry path with no empty, `.` or `..`
/// segment.
pub(crate) fn entry_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::Structure("entry path: empty".into()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: must be relative"
        )));
    }
    if path.ends_with('/') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: trailing slash not allowed"
        )));
    }
    if path.contains('\\') {
        return Err(Error::Structure(format!(
            "entry path {path:?}: backslash not allowed (use '/')"
        )));
    }
    for segment in path.split('/') {
        match segment {
            "" => {
                return Err(Error::Structure(format!(
                    "entry path {path:?}: empty segment"
                )));
            }
            "." => {
                return Err(Error::Structure(format!(
                    "entry path {path:?}: bare '.' segment"
                )));
            }
            ".." => {
                return Err(Error::Structure(format!(
                    "entry path {path:?}: '..' segment"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Require entries to be strictly ascending, byte-wise, by path.
pub(crate) fn sorted_unique_paths<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut prev: Option<&str> = None;
    for (i, path) in paths.enumerate() {
        if let Some(p) = prev {
            if p == path {
                return Err(Error::Structure(format!("entries: duplicate path {p:?}")));
            }
            if p.as_bytes() > path.as_bytes() {
                return Err(Error::Structure(format!(
                    "entries: out of order at index {i} ({p:?} > {path:?})"
                )));
            }
        }
        prev = Some(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_requires_utc() {
        rfc3339_utc("2027-01-01T00:00:00Z", "t").unwrap();
        assert!(rfc3339_utc("2027-01-01T00:00:00+01:00", "t").is_err());
        assert!(rfc3339_utc("yesterday", "t").is_err());
    }

    #[test]
    fn lower_hex_checks_length_and_case() {
        lower_hex(&"ab".repeat(48), 48, "h").unwrap();
        assert!(lower_hex(&"ab".repeat(32), 48, "h").is_err());
        assert!(lower_hex(&"AB".repeat(48), 48, "h").is_err());
        assert!(lower_hex(&"zz".repeat(48), 48, "h").is_err());
    }

    #[test]
    fn label_bounds() {
        label("host", "host").unwrap();
        assert!(label("", "host").is_err());
        assert!(label(&"x".repeat(256), "host").is_err());
    }

    #[test]
    fn sorted_unique_rejects_dupes_and_disorder() {
        sorted_unique_paths(["a", "b"].into_iter()).unwrap();
        assert!(sorted_unique_paths(["a", "a"].into_iter()).is_err());
        assert!(sorted_unique_paths(["b", "a"].into_iter()).is_err());
    }
}
