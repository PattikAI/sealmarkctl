# SealMark Audit Ledger: Format v2 (CNSA 2.0)

Format v2 is the CNSA 2.0 profile of the audit ledger. Record layout, kinds,
payloads, canonical content and the verification order are those of
[format v1](ledger-v1.md). Only the algorithms and the hex widths change:

| | v1 (`schema: 1`) | v2 (`schema: 2`, profile `cnsa2`) |
| --- | --- | --- |
| Record hash | SHA-256, 64 hex | **SHA-384**, 96 hex |
| `prev` of genesis | 64 zeros | 96 zeros |
| Signatures (genesis, checkpoint) | Ed25519 + ML-DSA-65 + SLH-DSA-128s | **ML-DSA-87** alone, `{"ml-dsa-87": "<base64>"}` |
| `signer_fingerprint` | 64 hex | 96 hex (SHA-384 of the ML-DSA-87 public key) |
| `baseline_root` | `null` or 64 hex | `null` or 96 hex (a v2 baseline root) |

## Record

```json
{
  "schema": 2,
  "type": "ledger",
  "seq": 0,
  "time": "2027-01-01T00:00:00Z",
  "kind": "genesis",
  "payload": { "ledger_id": "example", "signer_fingerprint": "<96 lowercase hex>" },
  "prev": "<96 zeros>",
  "hash": "<96 lowercase hex>",
  "signatures": { "ml-dsa-87": "<base64, 4627 bytes>" }
}
```

## Rules that differ from v1

- `schema` must equal `2` on **every** record. A chain never mixes schemas: a
  record whose schema differs from the previous record's is rejected, and the
  genesis record's schema fixes the profile of the whole chain.
- `hash = SHA-384(canonical content)`, with the same content fields as v1.
- Genesis and checkpoint signatures are ML-DSA-87 (pure, empty context,
  deterministic) over the **raw 48-byte stored hash**. A v1 signature block
  on a v2 record is rejected, and so is the reverse.
- A checkpoint's `baseline_root` must be 96 hex characters, the root of a v2
  baseline. A 64-character (v1) root is rejected.
- The pinned keys must be profile `cnsa2`; verifying a v2 ledger with v1 keys
  fails before any signature is checked.

## What the chain cannot detect alone

A hash chain commits each record to the one before it, never to the ones
after it. Cutting whole records off the **end** of the file leaves a shorter
chain that still verifies (v1 has the same property). To detect that,
record the latest `seq` and `hash` somewhere the ledger's writer cannot
change, such as a checkpoint mirrored to another system or a ticket. The
deterministic mutation tests in `sealmark-core` assert exactly this: any
mutated ledger that verifies is a prefix of the original.
