# SealMark Baseline Manifest — Format v1

One signed, immutable, content-addressed record per approved state of a
machine. This document is the **published wire format** for `baseline` —
any party with the pinned public keys can recompute and verify it.

Three suites are required:

- **Ed25519** (RFC 8032) — classical, interoperable.
- **ML-DSA-65** (FIPS 204) — lattice family; primary post-quantum suite.
- **SLH-DSA-128s** (FIPS 205) — hash-based family; diversity against lattice failure.

A manifest is only valid if **all three** signatures verify. Nothing is trusted
from a single suite.

## File layout

A baseline manifest is a single UTF-8 JSON file. Pretty-printing is conventional
but not required; parsers must accept any valid JSON. Unknown top-level fields
**must be rejected** (strict parsing) so a schema downgrade is detected.

```json
{
  "schema": 1,
  "type": "baseline",
  "host": "WORKSTATION-01",
  "scope": { "kind": "directory", "root": "C:\\path\\to\\scope" },
  "created": "2027-01-01T00:00:00Z",
  "counterstamp": null,
  "fingerprint": "<64 lowercase hex>",
  "root": "<64 lowercase hex>",
  "entries": [
    {
      "path": "src/main.rs",
      "size": 100,
      "sha256": "<64 lowercase hex>",
      "blake3": "<64 lowercase hex>",
      "mtime_unix": 1700000000
    }
  ],
  "signatures": {
    "ed25519": "<base64, 64 bytes>",
    "ml-dsa-65": "<base64, 3309 bytes>",
    "slh-dsa-128s": "<base64, 7856 bytes>"
  }
}
```

## Field reference

| Field | Type | Rules |
| --- | --- | --- |
| `schema` | integer | must equal `1` |
| `type` | string | must equal `"baseline"` |
| `host` | string | non-empty, ≤ 255 chars (UTF-8 byte length) |
| `scope` | object | required; exactly the fields below (no extras) |
| `scope.kind` | string | must equal `"directory"` in v1 (unknown kinds rejected) |
| `scope.root` | string | non-empty; the caller-supplied root path (NOT normalized) |
| `created` | string | RFC 3339 with an **explicit zero `Z` offset** — no other offsets accepted |
| `counterstamp` | string \| null | RFC 3339 UTC if present, else `null`; reserved for the future RFC 3161 counterstamp and must be `null` from this implementation |
| `fingerprint` | string | 64 lowercase hex chars; see **Signer fingerprint** below |
| `root` | string | 64 lowercase hex chars; see **Content root** below |
| `entries` | array | sorted byte-wise by `path`, no duplicates; see **Entry validation** below |
| `signatures` | object | required; all three suites present (see **Signatures** below) |

Unknown top-level fields and unknown fields in `scope` / `entries[]` are
rejected at parse time.

### Entry validation

| Field | Type | Rules |
| --- | --- | --- |
| `path` | string | non-empty; relative (never starts with `/` or `\`); no backslash anywhere; must not end with `/`; no empty segment, no `.`, no `..` segment; `/`-separated |
| `size` | integer | file size in bytes (`0` is legal) |
| `sha256` | string | 64 lowercase hex chars (32 bytes) |
| `blake3` | string | 64 lowercase hex chars (32 bytes) |
| `mtime_unix` | integer | last-modification time in seconds since 1970-01-01T00:00:00Z |

Entries are required to be in strict ascending byte-wise order of `path`
(`"a.txt"` before `"b.txt"`, `"src/main.rs"` after `"README.md"`), with no
duplicate `path`. Build-side code sorts and rejects duplicates; verify-side code
re-checks the ordering.

## Canonical JSON

All hashes are computed over a canonical serialization of a structure:

- Object keys sorted lexicographically (byte-wise).
- No insignificant whitespace (compact form).
- Integers only (no floats, no scientific notation).
- All fields always serialized, including nulls.

The reference implementation uses `serde_json` with default features and builds
the content as a `Map` backed by a sorted map, then serializes with
`serde_json::to_vec`. Any other implementation that produces byte-identical
output is acceptable and interoperable.

## Content root

```text
signed_content   = canonical JSON of the object below
root             = BLAKE3(signed_content)          // 32 bytes
root (stored)    = lowercase hex of `root`          // 64 chars
```

```json
{
  "schema": 1,
  "type": "baseline",
  "host": "<host>",
  "scope": { "kind": "directory", "root": "<scope root>" },
  "created": "<created>",
  "counterstamp": null,
  "entries": [ <entry objects, in stored order> ]
}
```

`fingerprint`, `root`, and `signatures` are **excluded** from the signed content
(the root commits to everything else; the signatures authenticate the root).
`counterstamp` is included even when `null` — the bytes are committed either way.

## Signatures

All three suites sign **the raw 32-byte root** — never the file digests, never
`entries`. The signed message is exactly:

```text
message = root (32 raw bytes)
context = empty string (0 bytes)   for all three suites
```

- **Ed25519** (RFC 8032), deterministic.
- **ML-DSA-65** (FIPS 204), deterministic signing via `try_sign` with an empty
  context string (`[]`).
- **SLH-DSA-128s** (FIPS 205), deterministic (non-hedged) signing:
  `try_sign(message, b"", false)`.

Signature sizes/public keys:

| Suite | Public key | Signature |
| --- | --- | --- |
| Ed25519 | 32 bytes | 64 bytes |
| ML-DSA-65 | 1952 bytes | 3309 bytes |
| SLH-DSA-128s | 32 bytes | 7856 bytes |

Verification **requires all three** to verify the same 32-byte root under the
pinned public keys.

## Signer fingerprint

```text
fingerprint = SHA-256(ed25519_pk ‖ ml-dsa-65_pk ‖ slh-dsa-128s_pk)
fingerprint (stored) = lowercase hex of that digest   // 64 chars
```

The fingerprint is the signer's identity. The manifest stores it at build time;
the verifier **re-derives it from the pinned public keys** and requires equality
— a manifest from a key set other than the pinned keys is rejected regardless
of which signatures verify.

## Verification procedure

1. Parse the file as strict JSON (reject unknown fields at every level).
2. Reject unless `schema == 1`, `type == "baseline"`, `scope.kind == "directory"`.
3. Validate host length, UTC timestamps, scope-root non-emptiness, and every
   entry's path/hash format. Reject out-of-order or duplicate entries.
4. Recompute the canonical signed content and the BLAKE3 root. Reject unless it
   equals the stored `root` (hard-coded comparison - any content change fails).
5. Re-introduce the three signatures and verify them against the **pinned
   public keys** over the raw 32 root bytes.
6. Recompute the signer fingerprint from the pinned public keys and require
   equality with the stored `fingerprint`.

Any failure aborts verification with an error. A manifest that passes is bound
(instance 1-6) to exactly `(host, scope, created, entries, fingerprint)` - any
later modification of a file, the host, or the scope requires a fresh
manifest. (A real file-change on the host does **not** require a fresh
manifest - it is what the **live drift check** below is for.)

### Optional live drift check (`baseline verify --path <scope>`)

Given a scope, the verifier performs an **additional** step after the
signature checks: it re-walks the scope (same rules as build: regular files
only, symlinks skipped and counted, unreadable files skipped), re-computes
size/SHA-256/BLAKE3/mtime for each file, and computes the drift report
(`matched` / `changed` with a per-field detail string / `missing` / `added`,
everything in byte-wise path order).

- **Clean** (zero drift): prints `check: OK - N matched, 0 changed, 0 missing,
  0 added` and attaches a `check` block to the JSON envelope
  (`{checked, matched, changed, missing, added}`). Exit 0.
- **Any drift**: prints one `changed:` / `missing:` / `added:` line per item
  and a `check: FAILED - drift: ...` line; the CLI exits 5. The offline
  signature-only pass is NOT re-checked on drift - the drift report is the
  primary failure surface.
- Path spelling is not normalized; if the `--path` argument's text differs
  from `scope.root`, a `scope note:` line is printed but content is still
  compared and the check applies equally.

The drift check is entirely local and deterministic; it reads the live
filesystem but never the network or remote services.

## Querying

- `baseline verify`: runs the full procedure against a pinned key directory;
  prints the verified content on success (exit 0) or fails with exit 5. With
  `--path <scope>`, additionally performs the live drift check (see above).
- `baseline fingerprint`: prints the derived fingerprint for the pinned keys.
- `baseline build`: walks the scope, computes every entry, binds them into a
  manifest, signs it, and writes it atomically.

## Why the manifest is immutable

A verified manifest is evidence of a past state, not a claim about a future one.
Editing an entry without re-signing makes the stored `root` stale, so any
trivial edit is caught by step 4 above. A change in any file — size, hash,
mtime, path, or scope — requires a fresh manifest with a fresh root.
