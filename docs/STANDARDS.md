# Standards alignment

This page states where sealmarkctl stands against the cryptographic and
secure-development guidance most often asked about, in particular NIST's
post-quantum standards and NSA's CNSA 2.0. It describes v0.1.x and the v1
formats.

## Summary

| Guidance | Status |
| -------- | ------ |
| NIST FIPS 204 (ML-DSA) | Implemented: ML-DSA-65 |
| NIST FIPS 205 (SLH-DSA) | Implemented: SLH-DSA-SHAKE-128s |
| NIST FIPS 202 (SHA-3) | SHA3-512 available in the core, not yet used by a format |
| NSA CNSA 2.0 | **Not compliant** (see below) |
| FIPS 140-3 module validation | **No.** None of the crypto crates is a validated module |
| NSA/CISA memory-safety guidance | Aligned: Rust, `#![forbid(unsafe_code)]` in the core |
| Supply-chain hygiene (SSDF-style) | Aligned in practice; see below |

## NIST post-quantum signatures

Every long-lived artifact is signed three times, and all three must verify:

| Suite | Standard | Family | NIST security category |
| ----- | -------- | ------ | ---------------------- |
| Ed25519 | RFC 8032 | Elliptic curve (classical) | n/a, not quantum-resistant |
| ML-DSA-65 | FIPS 204 | Module lattice | 3 |
| SLH-DSA-SHAKE-128s | FIPS 205 | Stateless hash-based | 1 |

The two post-quantum suites rest on unrelated hardness assumptions, so a
break of lattice cryptography alone does not let anyone forge a signature.
Ed25519 is there for interoperability, and it can only add to the security of
the bundle, never weaken it, because all three signatures are required.

## NSA CNSA 2.0

CNSA 2.0 is NSA's required algorithm suite for National Security Systems. For
signatures it allows ML-DSA-87, or LMS/XMSS (NIST SP 800-208) for software and
firmware signing, and it requires SHA-384 or SHA-512 for hashing. Per NSA's
timeline, software and firmware signing should support and prefer CNSA 2.0
now, new NSS acquisitions must comply from 1 January 2027, and software
signing must use CNSA 2.0 exclusively by 2030.

The v1 formats do not meet it:

| CNSA 2.0 requirement | v1 uses | Gap |
| -------------------- | ------- | --- |
| ML-DSA-87 (category 5) | ML-DSA-65 (category 3) | Parameter set too small |
| LMS/XMSS for code signing | SLH-DSA-128s | SLH-DSA is not a CNSA 2.0 algorithm |
| SHA-384 / SHA-512 | SHA-256 for fingerprints, BLAKE3 for roots and file hashes | Hash functions not approved |

Closing this gap needs a new, versioned format (a "CNSA profile") using
ML-DSA-87 and SHA-384/512 or SHA3-512. That would be a new format version;
v1 artifacts would keep verifying. It is tracked as future work. Until it
ships, do not use sealmarkctl where CNSA 2.0 compliance is required.

## Memory safety

NSA's and CISA's guidance on memory-safe languages recommends them for new
security software. sealmarkctl is written in Rust. The verification core is
`#![forbid(unsafe_code)]` and has no file, network, process or async code, so
every input it sees is handed to it by the CLI.

## Secure development and supply chain

- Every dependency comes from crates.io, is pinned in `Cargo.lock`, and is
  checked by `cargo deny` (license allowlist, sources, RustSec advisories) and
  `cargo audit` on every change.
- Dependabot opens updates for crates and GitHub Actions weekly.
- CodeQL scans the Rust code and the workflows. zizmor and actionlint check
  the workflows for injection, over-broad permissions and unpinned actions.
- Every third-party action is pinned to a full commit SHA, and workflows run
  with read-only tokens unless a job needs more.
- Parsers are fuzzed with cargo-fuzz (libFuzzer); see [`fuzz/`](../fuzz).
- Release binaries are built in GitHub Actions and carry build provenance
  attestations, which you can check with `gh attestation verify`.

## What this project does not claim

- No FIPS 140-3 validation, no Common Criteria evaluation, no CNSA 2.0
  compliance.
- The ledger is tamper-evident, not tamper-proof (see [SECURITY.md](../SECURITY.md)).

## References

- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NSA CNSA 2.0 algorithms advisory](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- [NIST SP 800-208: stateful hash-based signatures](https://csrc.nist.gov/pubs/sp/800/208/final)
