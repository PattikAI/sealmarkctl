# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a vulnerability

**Do not report security vulnerabilities in public issues.**

Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/PattikAI/sealmarkctl/security/advisories/new).

Please include:

- the `sealmarkctl --version` output and your platform
- the command you ran and its full output (`--json` output helps)
- the smallest set of files that reproduces the problem
- what you expected and what happened instead

We aim to acknowledge a report within 3 business days and to give a first
assessment within 10. We will keep you updated while we work on a fix and
credit you in the advisory unless you prefer otherwise.

## Scope

In scope: anything that lets a manifest, ledger or OpenPGP signature verify
when it should not, makes verification depend on something other than the
pinned keys, leaks private key material, or crashes the verifier on crafted
input.

Out of scope: attacks that need the signer's private keys, and the documented
limits below.

## What sealmarkctl guarantees

- **Offline verification.** Verification never touches the network. The
  pinned public keys are the only trust anchor.
- **Signatures per profile.** With `cnsa2` keys (the default), manifests and
  ledger genesis/checkpoint records are signed with ML-DSA-87 over SHA-384.
  With `v1` keys they are signed with Ed25519, ML-DSA-65 and SLH-DSA-128s,
  and all three must verify. An artifact never verifies against keys of the
  other profile.
- **Strict parsing.** Unknown fields and non-UTC timestamps are rejected.
- **Pinned identity.** The verifier re-derives the signer fingerprint from the
  pinned keys, so a record from another key set is rejected even if its
  signatures are valid.
- **Tamper-evident ledger.** Editing, deleting or replaying a record breaks
  the hash chain for every later record.

## Documented limits

- The ledger is tamper-evident, not tamper-proof. Someone who can rewrite the
  entire file, including every hash and signature, can forge a consistent one.
- The fingerprint proves key identity, not who held the key.
- Baselines are taken on demand; there is no continuous monitoring.
- The cryptographic crates are not FIPS 140-3 validated, and the v1 formats
  are not CNSA 2.0 compliant. See [docs/STANDARDS.md](docs/STANDARDS.md).

## Key handling

- Private keys (`*.key`) stay on the signing machine. Only the `.pub` files and
  `MANIFEST.json` go to verifiers.
- Store pinned public keys read-only and check them against the fingerprint
  in `MANIFEST.json`.

## Supply chain

- `Cargo.lock` is committed and CI builds with `--locked`.
- `cargo deny` enforces a permissive license allowlist, crates.io-only
  sources, and the RustSec advisory database. Any ignored advisory is
  documented in `deny.toml` with its reason.
- `cargo audit`, CodeQL, zizmor and Dependabot run on this repository.
- The manifest, ledger, OpenPGP and key-encoding parsers are fuzzed with
  cargo-fuzz on every change and for 30 minutes per target every week.
- Release binaries carry GitHub build provenance attestations.
