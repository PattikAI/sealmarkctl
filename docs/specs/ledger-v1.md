# SealMark Audit Ledger — Format v1

An append-only, hash-chained, JSONL (one record per line) audit log. Each record
in the chain commits to the previous one, so any edit or deletion of an earlier
record breaks the linkage of every later record — tamper-**evident**, not
proof of history.

The chain is **self-contained**: it carries no external state, no server
dependency, and no clock dependency beyond the stored RFC 3339 UTC timestamps.
Anyone holding the pinned public keys can re-verify the whole chain offline.

## File layout

One record per line (NDJSON / JSONL). The reference implementation uses the
`.ledger` file extension in the filesystem layout used by the CLI. Blank lines
are skipped. Records are verified strictly in file order; the file must be
non-empty.

## Record anatomy

```json
{
  "schema": 1,
  "type": "ledger",
  "seq": 0,
  "time": "2027-01-01T00:00:00Z",
  "kind": "genesis",
  "payload": { "ledger_id": "example", "signer_fingerprint": "<64 lowercase hex>" },
  "prev": "0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "<64 lowercase hex>",
  "signatures": {
    "ed25519": "<base64, 64 bytes>",
    "ml-dsa-65": "<base64, 3309 bytes>",
    "slh-dsa-128s": "<base64, 7856 bytes>"
  }
}
```

| Field | Type | Rules |
| --- | --- | --- |
| `schema` | integer | must equal `1` |
| `type` | string | must equal `"ledger"` |
| `seq` | integer | monotone, 0-based; genesis is always `0` |
| `time` | string | RFC 3339 with an explicit `Z` offset — no other offset accepted |
| `kind` | string | `"genesis"` \| `"event"` \| `"checkpoint"` |
| `payload` | object | shape depends on `kind` (below); strict — unknown keys rejected, required keys must be present |
| `prev` | string | 64 lowercase hex chars; the stored `hash` of the previous record; 64 zeros for the genesis record |
| `hash` | string | 64 lowercase hex chars; see **Record hash** below |
| `signatures` | object \| omitted | present on genesis and checkpoint; absent on events; all three suites required when present (see **Signatures** below) |

### Record kinds and payloads

| Kind | `seq` | Signed | Payload shape |
| --- | --- | --- | --- |
| `genesis` | `0` | **signed** (all three suites) | `{ "ledger_id": string, "signer_fingerprint": "<64 lowercase hex>" }` |
| `event` | ≥ 1 | not signed | `{ "subject": string, "detail": string }` |
| `checkpoint` | ≥ 1 | **signed** (all three suites) | `{ "subject": string, "detail": string, "baseline_root": null \| "<64 lowercase hex>" }` |

Validation details:

- **genesis**: `ledger_id` non-empty and ≤ 255 chars; `signer_fingerprint` is a
  64-hex lowercase string. Strictly one genesis record per ledger, always at
  `seq` 0 with a 64-zero `prev`.
- **event**: `subject` non-empty; `detail` may be empty. `signatures` must be
  absent.
- **checkpoint**: `subject` non-empty; `detail` may be empty; `baseline_root`
  must be `null` or a 64-hex lowercase string over the stored baseline root.

Unknown payload keys are rejected for every kind.

## Record hash

```text
content = canonical JSON of the object below
hash    = SHA-256(content)                     // 32 bytes
(stored) = lowercase hex of `hash`             // 64 chars
```

```json
{
  "schema": <schema>,
  "type": "ledger",
  "seq": <seq>,
  "time": "<time>",
  "kind": "<kind>",
  "payload": { … },
  "prev": "<prev>"
}
```

`hash` and `signatures` are **excluded** from the content — they commit to
the record, not to each other. The signatures are evidence *over* the stored
hash, not a part of it.

## Signatures

Genesis and checkpoint records carry the same triple-suite signature block as
the baseline (Ed25519 + ML-DSA-65 + SLH-DSA-128s), computed over **the raw
32-byte stored hash** of that record — never the JSON body, never the payload.
Empty context string everywhere; deterministic signing in all three suites.

Verification requires all three suites over the same 32-byte stored hash.

## Verification procedure

Given a pinned `SuitePublicKeys`, `verify_chain` performs, in order:

1. Parse every line as strict JSON (unknown top-level and payload fields
   rejected).
2. Reject the file if it contains no records.
3. Validate the first record is `genesis` at `seq == 0`, `prev == 64 zeros`,
   with all three suites present.
4. Validate each record in order:
   - `schema == 1`, `type == "ledger"`, RFC 3339 UTC time, hex formats.
   - `seq` is exactly `(previous record's seq) + 1`; `prev` equals the
     previous record's stored `hash`. Fail otherwise.
   - The payload must validate for its declared kind.
   - Recompute the canonical content and SHA-256. Reject unless it equals the
     stored `hash`.
   - For genesis/checkpoints: re-decode the three signatures and verify them
     against the pinned public keys over the raw 32-byte stored hash.
5. For the genesis record specifically: re-derive the signer fingerprint from
   the pinned public keys and require it to equal the `signer_fingerprint`
   stored in the genesis payload. A ledger pinned to the wrong key set is
   rejected even if the signatures happen to verify.

The CLI additionally refuses to extend the chain (`append`/`checkpoint`) if the
existing chain does not verify — so appending never layers new history on a
broken one.

## Why the chain is tamper-**evident**, not proof of history

An attacker who can rewrite the *whole* file (all previous hashes and all
signatures) can produce a valid, internally consistent — but fabricated —
ledger. The chain detects *partial* tampering: any edit, deletion, or
replay of an earlier record invalidates the `prev`/`hash` linkage of every
later record, including the signatures over those later hashes. Binding the
ledger to a real-world checkpoint (e.g. signing a baseline root into a
checkpoint, or anchoring the digest externally) is what turns that into
proof of history — the `baseline_root` field is the hook for that.

## Querying

- `ledger init`: creates the file with a signed genesis record (refuses to
  overwrite an existing file).
- `ledger append`: verifies the chain, then appends a single **unsigned**
  event record.
- `ledger checkpoint`: verifies the chain, then appends a signed checkpoint
  record, optionally carrying a `baseline_root`.
- `ledger verify`: runs the full verification procedure and reports counts and
  kinds.

Exit codes are identical to the baseline commands: `0` success, `5` local
failure (IO/verification), `2` usage error (clap).
