# SealMark Baseline Manifest: Format v2 (CNSA 2.0)

Format v2 is the CNSA 2.0 profile of the baseline manifest. It keeps the
shape, the canonical JSON rules and the verification order of
[format v1](baseline-v1.md), and changes only the algorithms:

| | v1 (`schema: 1`) | v2 (`schema: 2`, profile `cnsa2`) |
| --- | --- | --- |
| Signature | Ed25519 + ML-DSA-65 + SLH-DSA-128s, all required | **ML-DSA-87** (FIPS 204, category 5), alone |
| File hash | SHA-256 and BLAKE3 | **SHA-384** (FIPS 180-4) |
| Content root | SHA-256 | **SHA-384** |
| Signer fingerprint | SHA-256 of the three public keys | **SHA-384** of the ML-DSA-87 public key |

The `schema` number selects every algorithm. Nothing is negotiated per field,
so a v2 manifest can never carry a v1 hash or a v1 signature, and the other way
round. A verifier checks the manifest's schema against the profile of its
pinned keys before anything else and rejects a mismatch.

v2 does not combine ML-DSA-87 with a classical signature. NSA's CNSA 2.0 FAQ
advises against hybrid signatures on National Security Systems, and v1 stays
available where a hybrid is wanted.

## File layout

```json
{
  "schema": 2,
  "type": "baseline",
  "host": "WORKSTATION-01",
  "scope": { "kind": "directory", "root": "C:\\path\\to\\scope" },
  "created": "2027-01-01T00:00:00Z",
  "counterstamp": null,
  "fingerprint": "<96 lowercase hex>",
  "root": "<96 lowercase hex>",
  "entries": [
    {
      "path": "src/main.rs",
      "size": 100,
      "sha384": "<96 lowercase hex>",
      "mtime_unix": 1700000000
    }
  ],
  "signatures": {
    "ml-dsa-87": "<base64, 4627 bytes>"
  }
}
```

Unknown fields are rejected everywhere, as in v1.

## Field reference

Fields not listed here follow [v1's field reference](baseline-v1.md#field-reference)
unchanged (`type`, `host`, `scope`, `created`, `counterstamp`).

| Field | Type | Rules |
| --- | --- | --- |
| `schema` | integer | must equal `2` |
| `fingerprint` | string | 96 lowercase hex chars; see **Signer fingerprint** |
| `root` | string | 96 lowercase hex chars; see **Content root** |
| `entries` | array | sorted byte-wise by `path`, no duplicates (same rules as v1) |
| `signatures` | object | exactly one key, `"ml-dsa-87"` |

### Entry fields

| Field | Type | Rules |
| --- | --- | --- |
| `path` | string | same path rules as v1 |
| `size` | integer | file size in bytes |
| `sha384` | string | 96 lowercase hex chars, SHA-384 of the file contents |
| `mtime_unix` | integer | seconds since the Unix epoch |

## Content root

```text
content = canonical JSON of the object below      (v1's canonical JSON rules)
root    = SHA-384(content)                        // 48 bytes
(stored) = lowercase hex of root                   // 96 chars
```

```json
{
  "schema": 2,
  "type": "baseline",
  "host": "<host>",
  "scope": { "kind": "<kind>", "root": "<root>" },
  "created": "<created>",
  "counterstamp": null,
  "entries": [ { "path": …, "size": …, "sha384": …, "mtime_unix": … }, … ]
}
```

`fingerprint`, `root` and `signatures` are excluded, exactly as in v1.

## Signatures

One ML-DSA-87 signature (FIPS 204, pure mode, empty context string,
deterministic signing) over **the raw 48-byte root**, never over the JSON. The
encoded signature is 4627 bytes and the encoded public key 2592 bytes.

## Signer fingerprint

```text
fingerprint = lowercase hex of SHA-384(encoded ML-DSA-87 public key)   // 96 chars
```

## Verification procedure

Given a pinned ML-DSA-87 public key:

1. Read `schema` and dispatch: `1` to the v1 procedure, `2` to this one, any
   other value is rejected.
2. Require the pinned keys to be profile `cnsa2`. A v1 keyset never verifies
   a v2 manifest.
3. Parse strictly, then validate the structure (same rules as v1, with 96-hex
   hashes).
4. Recompute the SHA-384 root and require it to equal `root`.
5. Verify the ML-DSA-87 signature over the 48 raw root bytes.
6. Re-derive the fingerprint from the pinned key and require it to equal
   `fingerprint`.

The live drift check (`baseline verify --path`) re-measures the scope with
SHA-384 and reports `sha384 changed`, `size a -> b` and `mtime a -> b`.

## Compatibility

v1 manifests keep verifying with v1 keys in every release that reads v2. The
repository pins this with a golden v1 fixture written by sealmarkctl 0.1.0
(`crates/sealmark-cli/tests/fixtures/v1-golden`).
