# Sealmark Architecture

This is the internal architecture of the repository. The user-facing quickstart
lives in [`README.md`](../README.md); the published data formats live in
[`docs/specs/`](specs/).

## Design principles

- **Offline everything.** Verification never needs the network, never needs a
  SealMark server, and never depends on a cloud control plane. The pinned
  public keys are the only trust anchor.
- **No network, no filesystem writes, no async, no `unsafe` in the core.**
  `sealmark-core` is a dependency-disciplined library crate whose entire
  runtime surface is `#![forbid(unsafe_code)]` and pure computation
  (parse, validate, hash, record-sign, verify). Its only IO is what callers
  inject.
- **Immutable, content-addressed evidence.** Baselines and ledger records are
  never edited in place; a changed state means a fresh artifact.
- **Honest claims.** We detect, we don't prove. The ledger is tamper-**evident**
  not tamper-proof; the fingerprint proves key identity, not physical
  possession; `counterstamp` marks a reserved hook and is never faked.

## Crate layout

```text
sealmark-core   verification core (offline, pure, auditable)
sealmark-cli    sealmarkctl binary (the IO layer)
```

The two crates are kept deliberately separate:

- **`sealmark-core`** - no `std::fs`, no `std::net`, no `std::process`. All
  hashing lives behind `hash()`; all signed artifacts go through
  `Manifest` / `LedgerRecord`. Target: auditable in a day. No
  `#![forbid(unsafe_code)]` exceptions.
- **`sealmark-cli`** - the only crate allowed to touch the filesystem, stderr,
  stdout, and the clock. It contains the CLI (clap), the filesystem walker,
  the keyfile layout, atomic file writes, and exit-code handling. All
  verification logic delegates to the core.

The CLI is therefore kept small enough to be auditable in an afternoon, and
the core carries almost all the security-critical logic. That keeps the trust
boundary crisp: anything outside the core is untrusted-but-fast, anything
inside is trusted-but-bounded.

## Data flow

### Signing flow (baseline build)

```text
  sealmarkctl baseline build
    ↓
  load key material (<keys>/{ed25519,ml-dsa,slh-dsa}.{key,pub} + MANIFEST.json)
    ↓
  walk scope directory (CLI only; symlinks skipped & reported; whole files read)
    ↓
  Manifest::build(host, scope, created, counterstamp, entries, keys)
    ↓
    ├─ sort + dedup entries (byte-wise by path)
    ├─ validate entries (paths, hashes, host, timestamps, scope)
    ├─ root = BLAKE3(canonical signed content)
    ├─ fingerprint = SHA-256(ed25519_pk ‖ ml-dsa-65_pk ‖ slh-dsa-128s_pk)
    └─ sign raw 32-byte root: ed25519 + ML-DSA-65 + SLH-DSA-128s
    ↓
  atomic write <out> (tmp file → rename)
```

### Verification flow (baseline verify)

```text
  sealmarkctl baseline verify --in <manifest> --keys <pubdir> [--path <scope>]
    ↓
  load pinned public keys (strict shape checks + MANIFEST.json fingerprint match)
    ↓
  read + parse manifest (strict: unknown fields rejected)
    ├─ re-validate structure (host, scope, entries, ordering)
    ├─ recompute root from stored content; require equality with stored root
    ├─ re-decode signatures; verify all three against pinned keys
    └─ re-derive fingerprint; require equality with stored fingerprint
    ↓
  [--path given]  re-walk the scope, re-hash, and diff against the stored
    ↓             entries via the pure `drift` module (matched/changed/
    ↓             missing/added, byte-wise path order); any drift → human
    ↓             report + exit 5
    ↓
  exit 0 (human summary / JSON envelope) or exit 5 (error)
```

The drift check is a pure comparison in the core (`drift.rs`) - the core
never touches the disk; the CLI re-walks the scope (same symlink-safe,
whole-file policy as `build`) and hands the live entries to
`diff_entries(stored, live)`. Path spelling is not checked; a `scope note:`
line is printed when the live path text differs from the recorded root. The
offline, signature-only check (`verify` without `--path`) remains the default;
`--path` opts into the live-filesystem check.

Ledger append is structurally identical, except that:

- `ledger append` adds a single **unsigned** `event` record; the chain must
  already verify, and the new record links `prev = last hash`.
- `ledger checkpoint` adds a **signed** `checkpoint` record that may carry a
  `baseline_root` - the hook that binds a checkpoint to a specific baseline.
- `ledger verify` walks and re-verifies everything, including signatures and
  the genesis fingerprint re-derivation.

### `doctor`

`doctor` composes the same primitives the other commands use - keyset load,
manifest verify, ledger verify, drift - into one per-check report. Every check
runs even after one fails, and each reports `ok` / `fail` / `skip` with an
honest detail string. It exists to surface the faults that single-command
checks would split across separate runs: a pinned keyset that is internally
consistent but not what the signer holds, a manifest that parses but fails
its root check, a ledger chain that verifies but whose checkpoints bind a
stale baseline root. Exit 0 when clean, exit 5 with the fault summary on
stderr when any check fails.

### OpenPGP verification (`openpgp verify`)

`openpgp verify` parses and verifies an RFC 9580 V4 ECDSA signature over a
binary document (e.g. a vendor-signed release) against a pinned V4 public key
on brainpoolP256r1 - the curve of the gpg4win release-signing key.

- Packet parsing is bounded and strict: modern-header packets only, tag 6
  (public key) and tag 2 (signature), length types 1/2/255 (indeterminate and
  192-223 ranges are rejected at the signature layer only as far as the tests
  exercise, never silently mis-parsed).
- Key validation: version 4, algorithm 19 (ECDSA), OID must equal
  brainpoolP256r1 (`2b24 0303 0208 0101 07`), EC point must be 65-byte SEC1
  uncompressed, strict trailing check.
- Signature validation: version 4, type 0x00 (binary document), algo 19, hash
  SHA-256 (0x08); the hashed region layout is parsed strictly (hashed
  subpacket length, unhashed subpacket length, 2-octet hash field, MPI r, MPI
  s) with signature-trailing bytes rejected.
- Verification re-derives the prehash exactly as RFC 9580 §5.2.4 prescribes
  (`SHA-256(doc ‖ hashed_region ‖ 0x04 ‖ 0xFF ‖ 4-octet BE length)`), checks
  the stored 2-octet hash field against that prehash, and then runs the
  ECDSA `verify_prehash` over the same prehash. The V4 fingerprint
  (`SHA-1(0x99 ‖ 2-octet BE body length ‖ body)`) is re-derived from the key
  body and matched against the unhashed `Issuer Key ID` / `Issuer
  Fingerprint` subpackets.
- Pinned-key loading skips V4 keys outside the supported scope (version ≠ 4,
  algo ≠ 19, other OID) without failing the load; malformed in-scope V4 keys
  fail loudly.

## Cryptographic details

| Suite | Primitive | Context | Family |
| --- | --- | --- | --- |
| Ed25519 | RFC 8032, deterministic | empty `b""` | classical |
| ML-DSA-65 | FIPS 204, `try_sign`, deterministic | empty `b""` | lattice |
| SLH-DSA-128s | FIPS 205, `try_sign(msg, b"", false)`, non-hedged | empty `b""` | hash |

Every signed artifact (manifests, ledger genesis/checkpoints) signs the
**raw 32-byte root** - never file digests, never entries. The signed message
is exactly the root; the context string is empty for all three suites.

**Fingerprint** is the SHA-256 of the concatenated three public keys
(`ed25519_pk ‖ ml-dsa-65_pk ‖ slh-dsa-128s_pk`), lowercase hex. It is the
signer's identity; every manifest and ledger genesis carries it, and verifiers
re-derive it from the pinned keys.

## Hashing and canonicalization

| Hash | Width | Role |
| --- | --- | --- |
| SHA-256 | 32 bytes | baseline per-file identity and ledger record hash |
| BLAKE3 | 32 bytes | baseline/content-addressing hash; `root` over the canonical manifest content |
| SHA3-512 | 64 bytes | Gov-profile content-addressing hook (`hash.rs`); not yet wired into v1 |

Canonical JSON is the single most security-critical serialization rule in the
repo: object keys sorted byte-wise, compact, integers only, all fields
present (including nulls). The reference implementation uses `serde_json` with
default features, and every stored hash is computed over that canonical
form (see the two format specs in `docs/specs/`).

CLI time handling: all timestamps are UTC RFC 3339 (`Z` offset, no others).
`time.rs` produces them from the platform clock; the persisted value, never
the clock value itself, is what gets signed.

## Error handling

- The core never panics on malformed input: every fallible step returns
  `Result<T, Error>`. CLI `expect`/`unwrap` are reserved for CLI-internal
  invariants that provably cannot fail (key files written by this tool).
- The CLI collapses every local failure (IO, validation, verification,
  environment) into exit code 5 with a single `error: <msg>` line on stderr.
- Usage errors (missing/unknown arguments) are clap's job and exit with code 2.
- Success is exit code 0.

`Error::Rng` covers keygen/OS-randomness failures. The `#[non_exhaustive]`
enum is marked forward-compatible so new failure kinds can be added without a
hard breaking change.

## Testing strategy

- **Core unit tests** (~100): roundtrip build/verify, tamper detection,
  strict-parse rejection, ordering checks, fingerprint identity,
  ledger-chain walk (gap/replay/forgery), plus the OpenPGP packet-parsing
  and ECDSA verification suite. `testutil::shared_keys()` amortizes the
  ~0.3 s SLH-DSA keygen across tests.
- **CLI integration tests** (~24): real-binary runs across temp directories -
  keygen files, full baseline roundtrip, tamper detection, ledger
  init/append/checkpoint/verify, doctor's per-check outcomes, exit-code
  contracts, `--json` envelope shape, no-overwrite and chain-refusal
  semantics.
- **CI** (Ubuntu + Windows): `cargo fmt --check`, `cargo clippy --locked
  -- -D warnings`, `cargo test --locked`, plus `cargo-deny` and `cargo-audit`
  jobs.

No `unsafe`, no network, no filesystem dependencies beyond tempdirs - the
test suite is fully offline and CI-able.

## Extension points

- `docs/specs/baseline-v1.md` and `docs/specs/ledger-v1.md` are the
  published formats; anything beyond v1 must bump the format schema.
- `sealmark-core` is the home for any future format work - the CLI must not
  reimplement canonicalization or signature checks.
- The `sha3_512` Gov-profile wire-in: add a scope/policy toggle and swap the
  v1 BLAKE3 root path; the signed-content plumbing does not change.
