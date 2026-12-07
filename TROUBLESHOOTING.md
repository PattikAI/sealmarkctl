# Troubleshooting

Start with `sealmarkctl doctor`. It runs every check independently and tells
you which one fails:

```sh
sealmarkctl doctor --keys keys/ --manifest baseline.json --ledger audit.ledger --path ./src
```

Add `--json` to get the per-check details as structured data.

## Exit code 2

The command line is wrong, and clap prints which flag is missing or invalid.
A common one: `doctor --path` needs `--manifest` too, because a drift check
compares against a signed manifest.

## Key errors

**Cannot read a key file.** The keys directory is wrong or incomplete.
Signing commands (`baseline build`, `ledger init`, `append`, `checkpoint`)
need the `.key` files. Verifying needs the three `.pub` files and
`MANIFEST.json`.

**Private and public fingerprints disagree.** Files from two different
`keygen` runs were mixed in one directory. Restore the directory from a single
backup, or run `keygen` again and re-sign.

## Manifest fails to verify

**Fingerprint does not match the pinned keys.** The manifest was signed by
another key set. Check that `--keys` points at the signer's public keys, and
compare `sealmarkctl baseline fingerprint --keys keys/` with the manifest's
`fingerprint` field.

**Root mismatch.** The manifest's entries were changed after signing. Rebuild
the baseline from a known-good state. Never edit a manifest by hand.

**Parse errors (unknown field, bad timestamp).** The file is not a v1
manifest, was produced by another tool, or was reformatted. Timestamps must be
UTC (`...Z`).

## Drift reported by `--path`

The live files differ from the baseline. The report lists every changed,
missing and added path with the fields that differ.

- Only `mtime` changed: the file was touched or copied without preserving
  timestamps, which is common after `git checkout` or extracting an archive.
  If the content hashes match and the change is expected, build a new
  baseline.
- `sha256` and `blake3` changed: the content changed. Investigate before
  rebuilding.
- A `scope note:` line is informational. The path you passed is spelled
  differently from the recorded one; contents are still compared.

## Ledger fails to verify

**Chain break at seq N.** Record N, or one before it, was edited, deleted,
reordered or replayed. Restore the ledger from a backup. Fixing it by hand
cannot restore the signatures.

**`append` or `checkpoint` refuses to run.** Both verify the chain first and
will not write onto a broken ledger. Fix the chain, then retry.

## Binding check fails in `doctor`

A checkpoint's `baseline_root` names a different manifest from the one passed
to `--manifest`. Pass the manifest the checkpoint was made for, or append a
new checkpoint bound to the current manifest's root.

## OpenPGP verification

- **No usable key.** Only V4 ECDSA keys on brainpoolP256r1 are supported.
  Other keys in the keyring are skipped.
- **Issuer mismatch.** The signature was made by a different key from the
  one you pinned.
- **Quick-check or ECDSA failure.** The file does not match the signature.
  Download it again and compare against the vendor's published hash.

## Slow signing

SLH-DSA-128s signing takes seconds rather than milliseconds. That is
expected; verification is fast.

## Large files

Files are read whole into memory before hashing, so very large files in the
scope can use a lot of memory. Narrow `--path` to leave them out.

Still stuck? See [SUPPORT.md](SUPPORT.md).
