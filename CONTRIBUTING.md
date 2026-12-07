# Contributing

Thanks for taking the time to help. Bug reports, fixes, docs and new tests are
all welcome.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on
  the approach before you spend time on it.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Setup

You need stable Rust. `rust-toolchain.toml` pins the channel and pulls in
`rustfmt` and `clippy`. Optionally install the supply-chain tools:

```sh
cargo install --locked cargo-deny cargo-audit
```

The core, CLI and tests build on Windows, Linux and macOS.

## Making a change

1. Fork the repository and branch from `main`.
2. Keep the change focused: one bug, one feature, or one docs fix per PR.
3. Add or update tests. Every behavior change needs a test that fails without it.
4. Run the same gates CI runs:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   cargo deny check
   ```

5. If you touched a parser, fuzz it for a few minutes (see below).
6. Open a pull request and fill in the template.

## Fuzzing

Fuzz targets live in [`fuzz/`](fuzz/) and use
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which needs a nightly
toolchain and runs best on Linux or macOS:

```sh
cargo install cargo-fuzz --locked
cargo +nightly fuzz list
cargo +nightly fuzz run manifest fuzz/corpus/manifest -- -max_total_time=300
```

Targets: `manifest`, `ledger`, `openpgp`, `key_encoding`. A crash is saved
under `fuzz/artifacts/<target>/`; replay it with
`cargo +nightly fuzz run <target> <file>`, then add a regression test in the
core crate before fixing it.

## Ground rules for the code

- `sealmark-core` stays pure: no `std::fs`, `std::net`, `std::process`,
  async, or `unsafe`. IO belongs in `sealmark-cli`.
- Parsers stay strict. Unknown fields are rejected, not ignored.
- Changes to the on-disk formats need a matching update to `docs/specs/` and
  a new format version. Existing v1 artifacts must keep verifying.
- New dependencies must come from crates.io, be permissively licensed, and
  pass `cargo deny check`. Say in the PR why the dependency is worth it.
- Update `Cargo.lock` with `cargo update -p <crate>`; never edit it by hand.

## Commits

Write commit messages in the imperative ("Fix drift report for empty scope")
and reference the issue number when there is one.

## License

By submitting a contribution you agree that it is licensed under the
[Apache License 2.0](LICENSE), the same license as the project.
