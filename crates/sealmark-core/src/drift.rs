//! Pure drift computation between a signed manifest and the live filesystem.
//!
//! The core never walks the filesystem — that's the CLI's job. This module
//! takes two lists of entries of one format (expected from the manifest,
//! actual from a walk) and reports exactly what changed:
//!
//! * **changed** — same path, different content/metadata
//! * **missing** — expected entry no longer present
//! * **added** — live entry not in the manifest (scope gained files)
//!
//! Everything is by path; mtime changes count as drift. The report is
//! deterministic: items are emitted in byte-wise path order.

use std::collections::BTreeMap;

use crate::manifest::FileEntry;

/// A measured file in some manifest format, as drift detection sees it.
pub trait MeasuredEntry {
    /// Path relative to the scope root.
    fn path(&self) -> &str;
    /// Human-readable list of fields that differ between the recorded entry
    /// (`self`) and the live one. Empty when they match.
    fn changes(&self, live: &Self) -> Vec<String>;
}

/// One drift item: a path plus the structured detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    /// Path relative to the scope root (as stored in the manifest).
    pub path: String,
    /// Per-field detail, e.g. `"size 100 -> 200"`.
    pub detail: String,
}

/// A complete diff between the manifest's entries and a live walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftReport {
    /// Paths with identical content and metadata.
    pub matched: usize,
    /// Same path, but at least one field differs.
    pub changed: Vec<Drift>,
    /// Expected paths absent from the live scope.
    pub missing: Vec<String>,
    /// Live paths absent from the manifest (new files).
    pub added: Vec<String>,
}

impl DriftReport {
    /// True when nothing differs.
    pub fn clean(&self) -> bool {
        self.changed.is_empty() && self.missing.is_empty() && self.added.is_empty()
    }

    /// Total number of drift items (changed + missing + added).
    pub fn drift_count(&self) -> usize {
        self.changed.len() + self.missing.len() + self.added.len()
    }

    /// Total entries examined (matched + changed + missing).
    pub fn expected_count(&self) -> usize {
        self.matched + self.changed.len() + self.missing.len()
    }

    /// Total live entries (matched + changed + added).
    pub fn actual_count(&self) -> usize {
        self.matched + self.changed.len() + self.added.len()
    }
}

/// Compute the drift between an expected (manifest) and actual (live) entry
/// list. Either may be unsorted; both are taken by path, duplicates in
/// `actual` collapse (identical-or-not) and duplicates in `expected` are
/// rejected by the manifest's own strict validation.
pub fn diff_entries<E: MeasuredEntry>(expected: &[E], actual: &[E]) -> DriftReport {
    let expected_map: BTreeMap<&str, &E> = expected.iter().map(|e| (e.path(), e)).collect();
    let actual_map: BTreeMap<&str, &E> = actual.iter().map(|e| (e.path(), e)).collect();

    let mut report = DriftReport::default();

    for (path, expected_entry) in &expected_map {
        match actual_map.get(path) {
            None => report.missing.push(path.to_string()),
            Some(actual_entry) => {
                let diffs = expected_entry.changes(actual_entry);
                if diffs.is_empty() {
                    report.matched += 1;
                } else {
                    report.changed.push(Drift {
                        path: path.to_string(),
                        detail: diffs.join(", "),
                    });
                }
            }
        }
    }

    for path in actual_map.keys() {
        if !expected_map.contains_key(path) {
            report.added.push(path.to_string());
        }
    }

    // BTreeMap iteration is already byte-wise sorted, so nothing to sort.
    report
}

impl MeasuredEntry for FileEntry {
    fn path(&self) -> &str {
        &self.path
    }

    fn changes(&self, live: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        if self.size != live.size {
            diffs.push(format!("size {} -> {}", self.size, live.size));
        }
        if self.sha256 != live.sha256 {
            diffs.push("sha256 changed".to_string());
        }
        if self.blake3 != live.blake3 {
            diffs.push("blake3 changed".to_string());
        }
        if self.mtime_unix != live.mtime_unix {
            diffs.push(format!("mtime {} -> {}", self.mtime_unix, live.mtime_unix));
        }
        diffs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, size: u64, sha256: [u8; 32], blake3: [u8; 32], mtime: u64) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            size,
            sha256: hex::encode(sha256),
            blake3: hex::encode(blake3),
            mtime_unix: mtime,
        }
    }

    #[test]
    fn identical_entries_are_clean() {
        let e = entry("a.txt", 10, [1u8; 32], [2u8; 32], 100);
        let report = diff_entries(std::slice::from_ref(&e), std::slice::from_ref(&e));
        assert!(report.clean());
        assert_eq!(report.matched, 1);
        assert_eq!(report.expected_count(), 1);
        assert_eq!(report.actual_count(), 1);
    }

    #[test]
    fn size_change_is_reported() {
        let expected = entry("a.txt", 10, [1u8; 32], [2u8; 32], 100);
        let actual = entry("a.txt", 20, [1u8; 32], [2u8; 32], 100);
        let report = diff_entries(
            std::slice::from_ref(&expected),
            std::slice::from_ref(&actual),
        );
        assert!(!report.clean());
        assert_eq!(report.changed.len(), 1);
        assert!(report.changed[0].detail.contains("size 10 -> 20"));
        assert_eq!(report.matched, 0);
    }

    #[test]
    fn mtime_change_alone_is_drift() {
        let expected = entry("a.txt", 10, [1u8; 32], [2u8; 32], 100);
        let actual = entry("a.txt", 10, [1u8; 32], [2u8; 32], 200);
        let report = diff_entries(
            std::slice::from_ref(&expected),
            std::slice::from_ref(&actual),
        );
        assert!(!report.clean());
        assert!(report.changed[0].detail.contains("mtime 100 -> 200"));
    }

    #[test]
    fn missing_entries_are_reported() {
        let expected = vec![
            entry("a.txt", 10, [1u8; 32], [2u8; 32], 100),
            entry("b.txt", 10, [1u8; 32], [2u8; 32], 100),
        ];
        let actual = vec![entry("a.txt", 10, [1u8; 32], [2u8; 32], 100)];
        let report = diff_entries(&expected, &actual);
        assert!(!report.clean());
        assert_eq!(report.missing, vec!["b.txt".to_string()]);
        assert_eq!(report.matched, 1);
    }

    #[test]
    fn added_entries_are_reported() {
        let expected = vec![entry("a.txt", 10, [1u8; 32], [2u8; 32], 100)];
        let actual = vec![
            entry("a.txt", 10, [1u8; 32], [2u8; 32], 100),
            entry("new.txt", 5, [3u8; 32], [4u8; 32], 100),
        ];
        let report = diff_entries(&expected, &actual);
        assert!(!report.clean());
        assert_eq!(report.added, vec!["new.txt".to_string()]);
        assert_eq!(report.matched, 1);
    }

    #[test]
    fn ordering_is_sorted_byte_wise() {
        let expected = vec![
            entry("b.txt", 10, [1u8; 32], [2u8; 32], 100),
            entry("a.txt", 10, [1u8; 32], [2u8; 32], 100),
            entry("c.txt", 10, [1u8; 32], [2u8; 32], 100),
        ];
        let actual: Vec<FileEntry> = expected
            .iter()
            .rev()
            .map(|e| FileEntry {
                size: e.size + 1,
                ..e.clone()
            })
            .collect();
        let report = diff_entries(&expected, &actual);
        let changed_paths: Vec<&str> = report.changed.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(changed_paths, vec!["a.txt", "b.txt", "c.txt"]);
    }
}
