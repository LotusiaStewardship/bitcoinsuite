# AGENTS.md

Last verified: 2026-12-15

Bitcoin Suite: a public Rust workspace of Bitcoin-family (BCH, XEC, XPI,
XRG) libraries plus a TypeScript chronik client. Structure and rules:
[REPO.md](REPO.md).

## Commands

Local gate (full suite, needs the test binaries below):

```sh
cargo test --workspace
```

`rust-toolchain.toml` pins the toolchain; `CC=gcc-13` is a host
prerequisite (system package, not a toolchain component). Cap build
parallelism with `CARGO_BUILD_JOBS=2`; the 14-crate build is heavy.

The TypeScript member, inside `chronik-client/`: `npm install`, then
`npm test`. Its live-data tests currently fail upstream (see CI gate).

## Test fixture binaries

Node-dependent tests read `BITCOINSUITE_BIN_DIR` and look under
`downloads/` (gitignored). Without the env var they fail, not skip.

- `downloads/bitcoin-abc/bin/` and `downloads/bitcoin-cash-node/bin/`
  from the public release tarballs named in
  `bitcoinsuite-bitcoind/ensure-bitcoind.sh`.
- `downloads/lotusd/bin/` for the two lotusd tests. The pinned 4.3.3
  tarball is unavailable (403); any recent lotusd release works for the
  local gate.

## CI gate

`.github/workflows/verify.yml` runs the reproducible subset on a bare
runner: it fetches the bitcoin-abc and bitcoin-cash-node tarballs and runs
`cargo test --workspace`, excluding only `rpc_interface::tests::test_rpc`
and `pub_interface::tests::test_pub` (lotusd-dependent). The TypeScript
member is not verified in CI yet: its live-data tests hit a third-party
endpoint whose TLS certificate expired (2026-10-18), and a fresh install
breaks the member's TypeScript 4.5 under Node 24.

## Boundaries

- Always: full local gate before done; test changed behaviour;
  conventional commits.
- Ask first: workspace member changes in the root `Cargo.toml`, dependency
  bumps, CI workflow changes.
- Never: push to `master`, merge without review, publish crates or the npm
  package.

## AgentiveStack workflow

Inside this repository: `spec` then `domain` before building, `tdd` to
implement, `qa` to file bugs. The shared model lives in
`docs/CONTEXT_MAP.md` and `docs/UBIQUITOUS_LANGUAGE.md`; each context keeps
`docs/contexts/<context>/CONTEXT.md`. Update them with code changes per
`docs/CONSTITUTION.md`.
