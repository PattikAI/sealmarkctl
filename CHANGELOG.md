# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). The on-disk
formats are versioned separately in [`docs/specs/`](docs/specs/).

## [Unreleased]

## [0.2.0] - 2026-12-13

### Added

- CNSA 2.0 profile (`cnsa2`): ML-DSA-87 signatures and SHA-384 for every
  hash, in new on-disk formats [baseline-v2](docs/specs/baseline-v2.md) and
  [ledger-v2](docs/specs/ledger-v2.md) (`schema: 2`).
- `keygen --profile cnsa2|v1`. Every other command follows the profile of
  the keys directory, and prints it (`profile` and `schema` in `--json`).
- Fuzz targets, corpus seeds and deterministic mutation tests for schema 2.
  A stable test replays every corpus seed through the targets' invariants.
- A golden v1 fixture written by 0.1.0, which every release must verify.

### Changed

- **Breaking:** `keygen` writes CNSA 2.0 keys by default. Pass
  `--profile v1` for the previous triple-suite keys. Existing v1 keys,
  manifests and ledgers keep verifying unchanged.
- **Breaking:** `keygen` refuses a directory that already holds keys, so a
  keys directory always holds exactly one profile.
- **Breaking (library):** `LedgerRecord::genesis`, `checkpoint` and
  `verify_chain` take `impl Into<SignerRef>` / `impl Into<PinnedRef>`
  (existing `&SuiteKeys` / `&SuitePublicKeys` arguments still compile);
  `LedgerRecord::signatures` is a `SignatureBlock`; `content_hash` and
  `stored_hash_bytes` return `Vec<u8>`; `diff_entries` is generic over
  `MeasuredEntry`.
- docs/STANDARDS.md describes the CNSA 2.0 alignment, and corrects an
  earlier statement: SHA3-512 is not a CNSA 2.0 general-purpose hash.

### Documented

- A hash-chained ledger cannot detect whole records cut from its end; the
  ledger-v2 spec says how to anchor the latest record elsewhere.

## [0.1.0] - 2026-12-07

First public release.

### Added

- `keygen`: triple-suite keypair (Ed25519, ML-DSA-65, SLH-DSA-SHAKE-128s).
- `baseline build` and `baseline verify`: signed, content-addressed manifests
  with per-file SHA-256 and BLAKE3, verified offline against pinned keys.
- `baseline verify --path`: live drift check reporting changed, missing and
  added files.
- `baseline fingerprint`: prints the signer fingerprint.
- `ledger init`, `append`, `checkpoint` and `verify`: append-only,
  hash-chained JSONL audit ledger with signed genesis and checkpoint records.
- `openpgp verify`: detached OpenPGP (RFC 9580) V4 ECDSA signatures on
  brainpoolP256r1.
- `doctor`: runs keyset, manifest, scope, ledger and binding checks together.
- `--json` output on every command.
- Published v1 formats: [baseline-v1](docs/specs/baseline-v1.md) and
  [ledger-v1](docs/specs/ledger-v1.md).
- cargo-fuzz targets for the manifest, ledger, OpenPGP and key-encoding
  parsers.
- Release binaries for Linux x86_64, Windows x86_64 and ARM64, and macOS
  ARM64, with SHA-256 checksums and build provenance attestations.

### Security

- `openpgp verify` rejects zero-length signature subpackets. Before release,
  fuzzing found that one made the parser panic, which aborts the process in
  release builds.
- Minimum `serde_json` is 1.0.157, which fixes RUSTSEC-2026-0649 and a stack
  overflow when parsing untrusted input.

[Unreleased]: https://github.com/PattikAI/sealmarkctl/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/PattikAI/sealmarkctl/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/PattikAI/sealmarkctl/releases/tag/v0.1.0
