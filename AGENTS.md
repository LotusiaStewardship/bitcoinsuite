# AGENTS.md

Last verified: 2026-12-17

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

The TypeScript member, inside `chronik-client/`: `npm install` (or
`npm ci` from the committed lockfile), then `npm run build` for the
typecheck and `npm test` for the live-data tests (which fail upstream;
see CI gate).

## Test fixture binaries

Node-dependent tests read `BITCOINSUITE_BIN_DIR` and look under
`downloads/` (gitignored). Without the env var they fail, not skip,
except the lotusd-dependent tests, which skip cleanly with a printed
reason when `BITCOINSUITE_BIN_DIR` is unset or the binaries are absent.

- `downloads/bitcoin-abc/bin/` and `downloads/bitcoin-cash-node/bin/`
  from the public release tarballs named in
  `bitcoinsuite-bitcoind/ensure-bitcoind.sh`.
- `downloads/lotusd/bin/` for the two lotusd tests. The pinned 4.3.3
  tarball is unavailable (HTTP 403, re-checked 2026-12-17); any recent
  lotusd release works for the local gate. The dev host exposes the
  installed v12.2.2 pair here via symlinks.

## CI gate

`.github/workflows/verify.yml` runs the reproducible subset on a bare
runner: it fetches the bitcoin-abc and bitcoin-cash-node tarballs, then
runs `cargo test --workspace` excluding only `test_setup_bch_chain`
(bitcoinsuite-test-utils-blockchain), which times out starting the
fetched bitcoin-cash-node v24.0.0 binary on CI runners; the readiness
budget was raised to 20s and the test passes locally in under 1s, but
the runner timeout could not be reproduced, so the exclusion stays. The
lotusd-dependent tests are not excluded: lotusd is not fetched, so they
skip cleanly with a printed reason.

The TypeScript member gate is `npm ci` plus `npm run build` under Node
24: the committed lockfile pins `@types/node` (18.0.0) because the
unpinned transitive resolution broke the member's TypeScript 4.5
compiler on a fresh install. `npm test` is not in CI: its live-data
tests hit a third-party endpoint whose TLS certificate expired
(2026-10-18).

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
