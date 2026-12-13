# Standards alignment

This page states where sealmarkctl stands against the cryptographic and
secure-development guidance most often asked about, in particular NIST's
post-quantum standards and NSA's CNSA 2.0. It covers both on-disk profiles:
`cnsa2` (format v2, the default from 0.2.0) and `v1` (format v1).

## Summary

| Guidance | Status |
| -------- | ------ |
| NIST FIPS 204 (ML-DSA) | Implemented: ML-DSA-87 (`cnsa2`), ML-DSA-65 (`v1`) |
| NIST FIPS 205 (SLH-DSA) | Implemented: SLH-DSA-SHAKE-128s (`v1` only) |
| NIST FIPS 180-4 (SHA-2) | SHA-384 for every hash in `cnsa2`; SHA-256 in `v1` |
| NSA CNSA 2.0 | **Algorithm-aligned** for signing and hashing in the `cnsa2` profile; not a certification (see below) |
| FIPS 140-3 module validation | **No.** None of the crypto crates is a validated module |
| NSA/CISA memory-safety guidance | Aligned: Rust, `#![forbid(unsafe_code)]` in the core |
| Supply-chain hygiene (SSDF-style) | Aligned in practice; see below |

## NSA CNSA 2.0 (profile `cnsa2`, format v2)

CNSA 2.0 is NSA's algorithm suite for National Security Systems. For
software signing it allows ML-DSA-87, or LMS/XMSS (NIST SP 800-208), and for
hashing SHA-384 or SHA-512. NSA's timeline asks that software and firmware
signing support and prefer CNSA 2.0 now, that new NSS acquisitions comply
from 1 January 2027, and that software signing use CNSA 2.0 exclusively by
2030.

The `cnsa2` profile uses only CNSA 2.0 algorithms:

| Use | Algorithm | CNSA 2.0 |
| --- | --------- | -------- |
| Manifest and checkpoint signatures | ML-DSA-87 (FIPS 204, category 5), pure, empty context | Approved for all signing |
| File hashes, manifest root, ledger record hash | SHA-384 | Approved |
| Signer fingerprint | SHA-384 of the ML-DSA-87 public key | Approved |

Choices and limits, stated plainly:

- **No hybrid.** NSA's CNSA 2.0 FAQ advises against hybrid signatures on NSS,
  so `cnsa2` signs with ML-DSA-87 alone. The `v1` profile remains for anyone
  who wants a hybrid of classical and post-quantum signatures.
- **No LMS/XMSS yet.** They are stateful: reusing a one-time key breaks them.
  A command-line tool that runs on many machines cannot guarantee that state
  is never copied or rolled back, so they are not offered. ML-DSA-87 covers
  every signing use in CNSA 2.0.
- **SHA-3 is not used.** CNSA 2.0 approves SHA-384 and SHA-512 as general
  hashes; SHA-3 and SHAKE are allowed only inside some hardware. The core
  still exposes SHA3-512 as a primitive, but no format uses it.
- **Third-party OpenPGP verification is outside the profile.** `openpgp
  verify` checks a vendor's existing ECDSA brainpoolP256r1 signature, which
  is the vendor's choice of algorithm. It does not sign anything.
- **Algorithms are not the whole of compliance.** No crate here is a FIPS
  140-3 validated module, and nothing has been evaluated by NSA. Use
  `cnsa2` where the CNSA 2.0 algorithms are what is required; where a
  validated module or an accreditation is also required, sealmarkctl does
  not meet that on its own.

## Profile `v1` (format v1)

Every v1 artifact is signed three times, and all three must verify:

| Suite | Standard | Family | NIST security category |
| ----- | -------- | ------ | ---------------------- |
| Ed25519 | RFC 8032 | Elliptic curve (classical) | n/a, not quantum-resistant |
| ML-DSA-65 | FIPS 204 | Module lattice | 3 |
| SLH-DSA-SHAKE-128s | FIPS 205 | Stateless hash-based | 1 |

The two post-quantum suites rest on unrelated hardness assumptions, so a
break of lattice cryptography alone does not let anyone forge a signature.
Ed25519 adds interoperability and cannot weaken the bundle, because all three
signatures are required.

v1 is **not** CNSA 2.0: ML-DSA-65 is below category 5, SLH-DSA is not a CNSA
2.0 algorithm, and SHA-256 and BLAKE3 are not approved hashes. v1 artifacts
keep verifying in every release, and `keygen --profile v1` still writes v1
keys.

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

- No FIPS 140-3 validation, no Common Criteria evaluation, and no NSA
  certification. The `cnsa2` profile uses CNSA 2.0 algorithms; that is the
  extent of the claim.
- The ledger is tamper-evident, not tamper-proof (see [SECURITY.md](../SECURITY.md)).

## References

- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [NIST FIPS 180-4: SHA-2](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [NSA CNSA 2.0 algorithms advisory](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- [NIST SP 800-208: stateful hash-based signatures](https://csrc.nist.gov/pubs/sp/800/208/final)
