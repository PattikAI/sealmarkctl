//! Filesystem walker that computes baseline entries.
//!
//! This is the only place in the CLI that walks the filesystem. Policy:
//!
//! * Scope root must be a directory.
//! * Regular files are measured by the caller's `measure` function, which the
//!   core supplies per profile (`FileEntry::measure` for v1,
//!   `FileEntryV2::measure` for CNSA 2.0); the walker never picks a hash.
//! * Symlinks are skipped (never followed) and counted — a baseline must not
//!   silently depend on a link target's contents.
//! * Directories that are symlinks are not traversed (and are reported so
//!   the caller can warn).
//! * Other file types (char/block devices, named pipes, ...) are skipped.
//! * Entry paths are relative to the scope root, forward-slash separated.
//!
//! V1 reads whole files into memory — fine for source trees and config roots;
//! very large binary payloads are better handled by a future streaming path.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

/// What the walk produced.
#[derive(Debug)]
pub struct WalkOutcome<E> {
    /// Entries, unsorted (the core sorts and validates them).
    pub entries: Vec<E>,
    /// Files or special entries skipped during the walk.
    pub skipped: usize,
    /// Directories visited.
    pub directories: usize,
    /// Symlinked directories not traversed.
    pub symlinked_dirs: Vec<PathBuf>,
}

/// How the core turns one file into an entry: `(path, size, mtime_unix, contents)`.
pub type Measure<E> = fn(String, u64, u64, &[u8]) -> E;

/// Walk a scope root and compute entries for every regular file.
pub fn walk_scope<E>(root: &Path, measure: Measure<E>) -> Result<WalkOutcome<E>, anyhow::Error> {
    let abs = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };

    let meta = fs::metadata(&abs).with_context(|| format!("stat scope root {abs:?}"))?;
    if !meta.is_dir() {
        bail!("scope root {abs:?} is not a directory");
    }

    let mut outcome = WalkOutcome {
        entries: Vec::new(),
        skipped: 0,
        directories: 0,
        symlinked_dirs: Vec::new(),
    };
    walk_dir(&abs, PathBuf::from(""), measure, &mut outcome)?;
    Ok(outcome)
}

fn walk_dir<E>(
    root: &Path,
    rel: PathBuf,
    measure: Measure<E>,
    outcome: &mut WalkOutcome<E>,
) -> Result<(), anyhow::Error> {
    let abs_dir = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(&rel)
    };

    let mut dir_entries: Vec<_> = fs::read_dir(&abs_dir)
        .with_context(|| format!("read dir {abs_dir:?}"))?
        .collect::<Result<Vec<_>, _>>()?;

    // Deterministic traversal order (the core re-sorts by path anyway).
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let name = entry.file_name();
        let rel_path = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let abs_path = root.join(&rel_path);

        let file_type = entry
            .file_type()
            .with_context(|| format!("stat {abs_path:?}"))?;

        if file_type.is_symlink() {
            let target = fs::read_link(&abs_path).unwrap_or_default();
            let abs_target = if target.is_absolute() {
                target
            } else {
                abs_path.parent().unwrap_or(root).join(target)
            };
            if abs_target.is_dir() {
                outcome.symlinked_dirs.push(rel_path);
            }
            outcome.skipped += 1;
            continue;
        }

        if file_type.is_dir() {
            outcome.directories += 1;
            walk_dir(root, rel_path, measure, outcome)?;
            continue;
        }

        if !file_type.is_file() {
            outcome.skipped += 1;
            continue;
        }

        match measure_file(&abs_path, &rel_path, measure) {
            Ok(entry) => outcome.entries.push(entry),
            Err(_) => outcome.skipped += 1,
        }
    }

    Ok(())
}

/// Compute the baseline entry for a single file. Reads the file into memory
/// (see module docs).
fn measure_file<E>(
    abs_path: &Path,
    rel_path: &Path,
    measure: Measure<E>,
) -> Result<E, anyhow::Error> {
    let meta = fs::metadata(abs_path)?;
    let contents = fs::read(abs_path)?;
    let mtime_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(measure(
        to_forward_slash(rel_path),
        meta.len(),
        mtime_unix,
        &contents,
    ))
}

/// Convert a filesystem path (relative, possibly platform-mixed) to the
/// canonical forward-slash form stored in the manifest.
fn to_forward_slash(path: &Path) -> String {
    let mut out = String::new();
    let mut first = true;
    for component in path.components() {
        if !first {
            out.push('/');
        }
        first = false;
        out.push_str(&component.as_os_str().to_string_lossy());
    }
    out
}
