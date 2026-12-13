# sealmarkctl

[![CI](https://github.com/PattikAI/sealmarkctl/actions/workflows/ci.yml/badge.svg)](https://github.com/PattikAI/sealmarkctl/actions/workflows/ci.yml)
[![Checks](https://github.com/PattikAI/sealmarkctl/actions/workflows/check.yml/badge.svg)](https://github.com/PattikAI/sealmarkctl/actions/workflows/check.yml)
[![Fuzz](https://github.com/PattikAI/sealmarkctl/actions/workflows/fuzz.yml/badge.svg)](https://github.com/PattikAI/sealmarkctl/actions/workflows/fuzz.yml)
[![CodeQL](https://github.com/PattikAI/sealmarkctl/actions/workflows/codeql.yml/badge.svg)](https://github.com/PattikAI/sealmarkctl/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Signed, content-addressed baselines and hash-chained audit ledgers. Offline,
post-quantum-ready, and small enough to audit in an afternoon.

`sealmarkctl` records what a directory looks like today, signs that record,
and lets you prove later that nothing changed. New keys use the CNSA 2.0
profile (ML-DSA-87 and SHA-384); the original triple-suite profile is still
available and its artifacts keep verifying. Verification works offline against pinned public keys. It
needs no server, account or network access.

```text
keygen → baseline build → baseline verify → ledger init → append → checkpoint → verify
```

## Contents

- [Supported features](#supported-features)
- [Install](#install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Failure taxonomy](#failure-taxonomy)
- [Architecture](#architecture)
- [Third-party components](#third-party-components)
- [Contributing, support and security](#contributing-support-and-security)
- [License](#license)

## Supported features

| Area | Feature |
| ---- | ------- |
| Profiles | `cnsa2` (default): ML-DSA-87 (FIPS 204) and SHA-384, aligned with NSA CNSA 2.0. `v1`: Ed25519 + ML-DSA-65 + SLH-DSA-128s, SHA-256 and BLAKE3. See [docs/STANDARDS.md](docs/STANDARDS.md) |
| Baselines | Per-file hash, size and mtime; a root over canonical JSON signed by the profile's suites ([v2](docs/specs/baseline-v2.md), [v1](docs/specs/baseline-v1.md)) |
| Drift | `baseline verify --path` re-walks the scope and reports changed, missing and added files |
| Ledgers | Append-only JSONL hash chain; signed genesis and checkpoint records; unsigned event records ([v2](docs/specs/ledger-v2.md), [v1](docs/specs/ledger-v1.md)) |
| Binding | Checkpoints can bind a baseline root; `doctor` checks the binding |
| OpenPGP | Detached binary-document V4 ECDSA signatures on brainpoolP256r1 (RFC 9580) |
| Diagnostics | `doctor` runs every check independently and reports each one |
| Output | Human-readable by default; `--json` for a single machine-readable result line |
| Platforms | Windows (primary), Linux, macOS |

The core library has no network, filesystem or async code and is
`#![forbid(unsafe_code)]`.

| Command | What it does |
| ------- | ------------ |
| `sealmarkctl keygen` | Generate a fresh keypair (`--profile cnsa2` by default, or `v1`) |
| `sealmarkctl baseline build` | Walk a directory, hash every file, sign the manifest |
| `sealmarkctl baseline verify` | Verify a manifest against pinned keys; `--path` adds a live drift check |
| `sealmarkctl baseline fingerprint` | Print the signer fingerprint for a keys directory |
| `sealmarkctl ledger init` | Create a ledger with a signed genesis record |
| `sealmarkctl ledger append` | Append an unsigned event (the chain must verify first) |
| `sealmarkctl ledger checkpoint` | Append a signed checkpoint, optionally bound to a baseline root |
| `sealmarkctl ledger verify` | Verify the whole chain against pinned keys |
| `sealmarkctl openpgp verify` | Verify a detached OpenPGP signature against a pinned V4 key |
| `sealmarkctl doctor` | Check keyset, manifest, ledger and checkpoint binding in one pass |

## Install

### Prebuilt binaries

Download the archive for your platform from the
[latest release](https://github.com/PattikAI/sealmarkctl/releases/latest).
Each release ships a `SHA256SUMS` file and GitHub build provenance
attestations:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify sealmarkctl-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo PattikAI/sealmarkctl
```

### From source

Requires Rust 1.88 or newer.

```sh
cargo install --locked --git https://github.com/PattikAI/sealmarkctl sealmark-cli
```

or from a checkout:

```sh
cargo build --release --locked
# target/release/sealmarkctl(.exe)
```

## Usage

### Generate a signer keypair

```sh
sealmarkctl keygen --keys keys/
# keypair generated: keys/
#   profile:     cnsa2 (schema 2, CNSA 2.0: ML-DSA-87, SHA-384)
#   files:       ml-dsa-87.{key,pub}, MANIFEST.json
#   fingerprint: 5c1e...
```

A keys directory holds one profile, and every other command follows it:
baselines and ledgers signed with CNSA keys are format v2, those signed with
v1 keys are format v1. `keygen` refuses a directory that already holds keys.

```text
keys/                          (cnsa2, the default)
  ml-dsa-87.key   {"schema":2,"algorithm":"ml-dsa-87","kind":"private","bytes":"<b64 seed>"}
  ml-dsa-87.pub   {"schema":2,"algorithm":"ml-dsa-87","kind":"public","bytes":"<b64 public key>"}
  MANIFEST.json   {"schema":2,"fingerprint":"<96 hex>","created":"<rfc3339>","tool":{...}}
```

For the original triple-suite keys, pass `--profile v1`:

```text
keys-v1/                       (sealmarkctl keygen --keys keys-v1/ --profile v1)
  ed25519.key     {"schema":1,"algorithm":"ed25519","kind":"private","bytes":"<b64 seed>"}
  ed25519.pub     {"schema":1,"algorithm":"ed25519","kind":"public","bytes":"<b64 public key>"}
  ml-dsa.key      {"schema":1,"algorithm":"ml-dsa-65",...}
  ml-dsa.pub
  slh-dsa.key     {"schema":1,"algorithm":"slh-dsa-128s",...}
  slh-dsa.pub
  MANIFEST.json   {"schema":1,"fingerprint":"<64 hex>",...}
```

Private key files are never copied to a verifier host. The public keys are
the trust anchor; `MANIFEST.json`'s `fingerprint` is the signer identity
that every manifest and ledger genesis record carries. Artifacts of one
profile never verify against keys of the other.

### Build a signed baseline of a directory

```sh
sealmarkctl baseline build --path ./src --keys keys/ --out baseline.json
# baseline built: 3 entries
#   host:         WORKSTATION-01
#   scope:        ./src
#   root:         483a...
#   fingerprint:  76be...
# written: baseline.json
```

The manifest is a single signed, immutable, content-addressed JSON record. It
sorts entries byte-wise by path, binds every file's size, hash and mtime into
a root over the canonical content, and signs that raw root. With CNSA keys
the file hashes and root are SHA-384 and the signature is ML-DSA-87
([`baseline-v2.md`](docs/specs/baseline-v2.md)); with v1 keys they are
SHA-256 + BLAKE3, a BLAKE3 root and three signatures
([`baseline-v1.md`](docs/specs/baseline-v1.md)).

Notes on the walk (v1):

- Regular files are measured; whole files are read into memory (no streaming
  in v1).
- Symlinked files are skipped and counted; symlinked directories are **not**
  traversed and are reported by name.
- Non-regular files (devices, sockets, named pipes) are skipped.
- Entries are reported sorted and deduplicated by path.

### Verify a manifest against pinned public keys

```sh
sealmarkctl baseline verify --in baseline.json --keys keys/
# manifest verifies: 3 entries
#   host:         WORKSTATION-01
#   scope:        ./src
#   fingerprint:  76be...
#   root:         483a...
#   created:      2027-01-01T00:00:00Z
```

Exit 0 on success, exit 5 on any verification failure. The verifier re-derives
the fingerprint from the pinned public keys, so a manifest from a key set
other than the pinned one is rejected even if the signatures happen to verify.

### Live scope check (`--path`)

`baseline verify --path <scope>` re-walks the recorded scope and compares the
live entries against the signed manifest:

```sh
sealmarkctl baseline verify --in baseline.json --keys keys/ --path ./src
# manifest verifies: 3 entries
#   host:         WORKSTATION-01
#   scope:        ./src
#   fingerprint:  76be...
#   root:         483a...
#   created:      2027-01-01T00:00:00Z
#   check:        OK - 3 matched, 0 changed, 0 missing, 0 added
```

The check is byte-wise on the stored entries (path, size, the profile's file
hashes, **mtime**) - any drift is reported and fails verification with exit 5.
A v1 manifest looks like this (a v2 one reports `sha384 changed`):

```text
  changed:      notes.md (sha256 changed, blake3 changed, mtime 1700000000 -> 1700000123)
  missing:      src/old.txt
  added:        build/out/new.bin
  check:        FAILED - drift: 1 changed, 1 missing, 1 added (1 matched)
```

Path spelling is not part of the check - `--path` may point at the same
directory written differently (e.g. with a different relative spelling); a
`scope note:` line is printed when the live path text differs from the
recorded root, but content is what is compared. The offline, signature-only
check (`verify` without `--path`) is unchanged and is what verifiers should
prefer when the host is air-gapped.

### Inspect the signer identity

```sh
sealmarkctl baseline fingerprint --keys keys/
# fingerprint: 76be93fb1c57ab7b9873e9501c9c2b3f49ad8015756d378922ec8e68cb739706
```

For `cnsa2` keys the fingerprint is SHA-384 of the ML-DSA-87 public key (96
hex chars). For `v1` keys it is SHA-256 of the concatenated three public keys
(`ed25519_pk ‖ ml-dsa-65_pk ‖ slh-dsa-128s_pk`), 64 hex chars.

### Create and extend an audit ledger

```sh
sealmarkctl ledger init --ledger audit.ledger --keys keys/ --id release-ceremony
# ledger initialized: audit.ledger
#   id:   release-ceremony
#   seq:  0 (genesis)
#   root: <hex>

sealmarkctl ledger append --ledger audit.ledger --keys keys/ \
  --subject "baseline scan" --detail "full walk completed"
# appended event: seq 1 @ 2027-01-01T00:00:00Z

sealmarkctl ledger checkpoint --ledger audit.ledger --keys keys/ \
  --subject "signed baseline" --detail "approved scope" --baseline-root <root hex>
# appended checkpoint: seq 2 @ ...
#   subject: signed baseline
#   baseline_root: <hex>

sealmarkctl ledger verify --ledger audit.ledger --keys keys/
# ledger verifies: 3 records
#   id:      release-ceremony
#   genesis: seq 0 (kind genesis)
#   last:    seq 2 (kind checkpoint)
#   last record: signed
```

Appends and checkpoints re-verify the existing chain **before** extending it -
append never layers new history on a broken one. Genesis and checkpoints are
signed over the stored record hash (ML-DSA-87 over SHA-384 for `cnsa2`, three
suites over SHA-256 for `v1`); events are unsigned. A checkpoint's
`--baseline-root` must be a root of the same profile. Details:
[`ledger-v2.md`](docs/specs/ledger-v2.md), [`ledger-v1.md`](docs/specs/ledger-v1.md).

### Diagnose the artifacts (`doctor`)

`sealmarkctl doctor` runs every check it can and reports each independently -
even after one check fails. This is the in-app fault detector, not a separate
tool: it exercises the same verification paths as `baseline verify` and
`ledger verify`, and catches the mismatches that per-command checks alone
would miss.

```sh
sealmarkctl doctor --keys keys/ --manifest baseline.json --ledger audit.ledger --path ./src
#   [ok  ] keyset       public + private keys load; fingerprints agree (acdc...)
#   [ok  ] manifest     parses, root check passes, signatures verify (3 entries); check OK - 3 matched, 0 changed, 0 missing, 0 added
#   [ok  ] ledger       chain verifies: 2 records
#   [ok  ] binding      every bound checkpoint matches the manifest root (1 bound)
# doctor: clean - 4/4 checks passed
```

Checks:

- **keyset** - the pinned public keys parse, and (when private files are
  present) the private keys derive the same fingerprint the public set pins.
- **manifest** - parses, root check passes, signatures verify against the
  pinned keys. Optional `--path` adds the live drift check (reported as its
  own `scope` check, so a drift failure does not mask a clean signature pass).
- **ledger** - the chain verifies end-to-end.
- **binding** - every checkpoint that binds a `baseline_root` names the
  manifest's root.

Exit 0 when clean, exit 5 when any check fails, with each failing step
reported inline. A `--path` always requires `--manifest` (a scope drift check
needs the signed manifest to compare against); `--path` alone is a usage
error (exit 2). With `--json`, the per-check details are carried in the
stderr envelope's `data` object.

### Verify an OpenPGP signature

`sealmarkctl openpgp verify` checks a detached, binary-document OpenPGP
(RFC 9580) signature against a pinned V4 ECDSA public key on
brainpoolP256r1 - e.g. a signed release artifact.

```sh
sealmarkctl openpgp verify --file release.tar.xz --sig release.tar.xz.sig --key release-key.bin
# OpenPGP signature verifies: 1 signature(s)
#   issuer:         02F38DFF731FF97CB039A1DA549E695E905BA208
#   key created:    2021-10-15T09:32:19Z (unix 1634290339)
#   signature created: 2026-11-20T14:01:57Z (unix 1795183317)
#   issuer key ID:  549E695E905BA208
#   hashed subpackets:   3
#   unhashed subpackets: 1
#   quick-check:    OK
#   ECDSA:          OK
#   file:           release.tar.xz (270359156 bytes)
```

The pinned key is a V4 public-key packet (tag 6, algo 19, curve OID
`2b24...0107` = brainpoolP256r1). V4 keys of other versions, other algorithms,
or other curves are skipped during loading; malformed in-scope keys fail
loudly. Exit 0 on success, exit 5 on any parse, match, quick-check, or ECDSA
failure.

### Machine-readable output

Pass `--json` (global) and the single final stdout line becomes:

```json
{"command":"baseline fingerprint","data":{"fingerprint":"<hex>"},"ok":true,"schema":1}
```

On failure the error line is emitted on stderr with exit 5:

```json
{"command":"baseline verify","error":"<message>","ok":false,"schema":1}
```

For `doctor`, the structured per-check details are carried in the failure
envelope's `data` object (`{"schema":1,"ok":false,"command":"doctor","data":{"checks":[...],"clean":false,"summary":"..."},"error":"..."}`).

The human-readable summary lines still print in `--json` mode; the JSON line
is the last line of stdout, so consumers can rely on that.

## Configuration

`sealmarkctl` has no config file. Every input is a command-line flag, so a
command line fully describes a run. The one environment lookup is the host
name recorded in a baseline, read from `COMPUTERNAME` (Windows) or `HOSTNAME`.

| Flag | Applies to | Meaning |
| ---- | ---------- | ------- |
| `--keys <dir>` | all but `openpgp` | Keys directory (default `keys` for `keygen`). Signing needs the `.key` files; verifying needs only the `.pub` files and `MANIFEST.json` |
| `--path <dir>` | `baseline build`, `baseline verify`, `doctor` | Scope directory to walk |
| `--out <file>` / `--in <file>` | `baseline build` / `baseline verify` | Manifest to write or read |
| `--ledger <file>` | `ledger *`, `doctor` | Ledger file (JSONL) |
| `--id <name>` | `ledger init` | Human-readable ledger id |
| `--subject`, `--detail` | `ledger append`, `ledger checkpoint` | Event text |
| `--baseline-root <hex>` | `ledger checkpoint` | Bind the checkpoint to a manifest root |
| `--manifest <file>` | `doctor` | Manifest to check |
| `--file`, `--sig`, `--key` | `openpgp verify` | Signed file, detached signature, pinned public key (armored or raw) |
| `--json` | global | Emit a single JSON result line |

Run `sealmarkctl <command> --help` for the full list.

Outputs are written atomically (temp file, then rename), so an interrupted
run never leaves a half-written manifest or ledger.

## Failure taxonomy

Exit codes:

| Code | Class | Meaning |
| ---- | ----- | ------- |
| 0 | Success | Every requested check passed |
| 2 | Usage | Bad flags, missing arguments, or an invalid flag combination (for example `doctor --path` without `--manifest`) |
| 5 | Failure | IO, parse, or verification failure. With `--json`, the reason is in the `error` field |

What can fail under exit 5:

| Failure | Typical cause | Where it is caught |
| ------- | ------------- | ------------------ |
| IO | Missing file, permission denied, unreadable scope | CLI |
| Key load | Malformed key file, wrong algorithm tag, public/private mismatch | Key loader, `doctor` keyset check |
| Fingerprint mismatch | Manifest or ledger was signed by a different key set than the one pinned | `baseline verify`, `ledger verify` |
| Strict parse | Unknown field, non-UTC timestamp, unsorted or duplicate entries | Core parsers |
| Profile mismatch | The artifact's schema is not the pinned keys' profile (for example a v1 manifest checked with CNSA keys) | `baseline verify`, `ledger verify`, `doctor` |
| Root mismatch | Entries were edited after signing | `baseline verify` |
| Signature | A signature fails (any one of the three suites for `v1`) | `baseline verify`, `ledger verify` |
| Drift | Live files differ from the manifest (changed, missing, added) | `baseline verify --path`, `doctor` |
| Chain break | A ledger record was edited, deleted, reordered or replayed | `ledger verify`, and before every `append` and `checkpoint` |
| Binding | A checkpoint's `baseline_root` does not match the manifest | `doctor` |
| OpenPGP | Unsupported key or curve, issuer mismatch, quick-check or ECDSA failure | `openpgp verify` |

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for what to do about each one.

## Architecture

```mermaid
flowchart LR
    user([Operator]) --> args

    subgraph cli["sealmark-cli (sealmarkctl): IO layer"]
        direction TB
        args[clap argument parsing]
        walk[Scope walker]
        keys[Key files]
        out[Atomic writes, exit codes, JSON envelope]
    end

    subgraph core["sealmark-core: pure, no IO, forbid(unsafe_code)"]
        direction TB
        manifest[Manifest build and verify]
        ledger[Ledger chain]
        drift[Drift detection]
        canon[Canonical JSON]
        hash[SHA-384 / SHA-256 / BLAKE3]
        sig[ML-DSA-87 or Ed25519 + ML-DSA-65 + SLH-DSA-128s]
        pgp[OpenPGP RFC 9580]
    end

    fs[(Filesystem: scope, keys, manifest, ledger)]

    args --> manifest
    args --> ledger
    args --> pgp
    walk --> drift
    walk --> fs
    keys --> fs
    out --> fs
    manifest --> canon --> hash
    manifest --> sig
    ledger --> canon
    ledger --> sig
    drift --> manifest
```

The core is the trust boundary: it parses, validates, hashes, signs and
verifies, and touches nothing outside memory. The CLI is the only crate that
touches the filesystem, the clock and the terminal.

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The on-disk
formats are specified in [docs/specs/](docs/specs/): baseline
[v2](docs/specs/baseline-v2.md) and [v1](docs/specs/baseline-v1.md), ledger
[v2](docs/specs/ledger-v2.md) and [v1](docs/specs/ledger-v1.md).

```text
crates/sealmark-core/   verification core
crates/sealmark-cli/    sealmarkctl binary
docs/                   architecture, format specs, standards alignment
fuzz/                   cargo-fuzz targets and seed corpus
deny.toml               dependency policy (licenses, advisories, sources)
```

### Known limitations

- Files are read whole into memory before hashing. Very large files need a
  future streaming path.
- Baselines are built on demand. This is not a live file monitor.
- The `cnsa2` profile uses CNSA 2.0 algorithms, but no crate is a FIPS
  140-3 validated module and LMS/XMSS are not offered. The `v1` profile is
  not CNSA 2.0. See [docs/STANDARDS.md](docs/STANDARDS.md).
- A ledger cannot detect records cut from its end on its own; anchor the
  latest hash elsewhere ([ledger-v2](docs/specs/ledger-v2.md#what-the-chain-cannot-detect-alone)).
- The ledger is tamper-evident, not tamper-proof. Someone who can rewrite the
  whole file, including every hash and signature, can forge a consistent
  ledger. External anchoring is not built yet.

## Third-party components

Direct dependencies, all from crates.io. The full transitive set is pinned in
[`Cargo.lock`](Cargo.lock), and `cargo deny check` enforces a permissive
license allowlist ([`deny.toml`](deny.toml)).

| Crate | Used for | License |
| ----- | -------- | ------- |
| [`sha2`](https://crates.io/crates/sha2) | SHA-384 and SHA-256 | MIT OR Apache-2.0 |
| [`sha3`](https://crates.io/crates/sha3) | SHA-3 / SHAKE | MIT OR Apache-2.0 |
| [`sha1`](https://crates.io/crates/sha1) | OpenPGP V4 fingerprints | MIT OR Apache-2.0 |
| [`blake3`](https://crates.io/crates/blake3) | BLAKE3 file hashes and roots | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) | Ed25519 signatures | BSD-3-Clause |
| [`ml-dsa`](https://crates.io/crates/ml-dsa) | ML-DSA-87 and ML-DSA-65 (FIPS 204) | MIT OR Apache-2.0 |
| [`fips205`](https://crates.io/crates/fips205) | SLH-DSA-128s (FIPS 205) | MIT OR Apache-2.0 |
| [`ecdsa`](https://crates.io/crates/ecdsa), [`bp256`](https://crates.io/crates/bp256) | OpenPGP ECDSA on brainpoolP256r1 | MIT OR Apache-2.0 |
| [`getrandom`](https://crates.io/crates/getrandom) | OS randomness for key generation | MIT OR Apache-2.0 |
| [`serde`](https://crates.io/crates/serde), [`serde_json`](https://crates.io/crates/serde_json) | JSON | MIT OR Apache-2.0 |
| [`time`](https://crates.io/crates/time) | RFC 3339 timestamps | MIT OR Apache-2.0 |
| [`hex`](https://crates.io/crates/hex), [`base64`](https://crates.io/crates/base64) | Encodings | MIT OR Apache-2.0 |
| [`thiserror`](https://crates.io/crates/thiserror), [`anyhow`](https://crates.io/crates/anyhow) | Error handling | MIT OR Apache-2.0 |
| [`clap`](https://crates.io/crates/clap) | Command-line parsing | MIT OR Apache-2.0 |
| [`tempfile`](https://crates.io/crates/tempfile) | Tests only | MIT OR Apache-2.0 |

None of the cryptographic crates is FIPS 140-3 validated, and the v1 formats
are not NSA CNSA 2.0 compliant. [docs/STANDARDS.md](docs/STANDARDS.md) lists
exactly where the project stands against NIST and NSA guidance.

The fuzz harnesses in [`fuzz/`](fuzz/) also use
[`libfuzzer-sys`](https://crates.io/crates/libfuzzer-sys) ((MIT OR Apache-2.0) AND
NCSA). It is not part of the shipped binary.

## Contributing, support and security

- [CHANGELOG.md](CHANGELOG.md): release history
- [docs/STANDARDS.md](docs/STANDARDS.md): NIST post-quantum, CNSA 2.0 and memory-safety status
- [CONTRIBUTING.md](CONTRIBUTING.md): how to build, test and send changes
- [SUPPORT.md](SUPPORT.md): where to ask questions
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md): common failures and fixes
- [SECURITY.md](SECURITY.md): report vulnerabilities privately, not in issues
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): this project follows the Microsoft Open Source Code of Conduct

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
