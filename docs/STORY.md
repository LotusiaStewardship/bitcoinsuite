# bitcoinsuite: the human story

> A shared Rust workspace of Bitcoin-family libraries plus a TypeScript Chronik client, consumed by the node, indexer, pool, and miner repositories (source: README.md; AGENTS.md).

## Purpose

Bitcoin Suite is a collection of libraries, packages, and tools to interact with Bitcoin-like blockchains such as Bitcoin Cash (BCH), eCash (XEC), Lotus (XPI), and Ergon (XRG) (source: README.md). The workspace carries shared primitives, error handling, ECC backends, SLP, node interfaces, and test utilities, plus the TypeScript `chronik-client` (source: AGENTS.md; docs/CONTEXT_MAP.md).

## Who it serves

- Applications and repositories that consume its Rust crates and the `chronik-client` package (source: README.md; docs/CONTEXT_MAP.md).
- Applications using the shared types for BCH, XEC, XPI, and XRG (source: README.md; docs/UBIQUITOUS_LANGUAGE.md).
- Consumers of the `chronik-client` TypeScript client (source: AGENTS.md; docs/contexts/chronik-client/CONTEXT.md).

## Non-negotiables

- `BitcoinCode` is the trait for Bitcoin wire-format serialization, distinct from `serde` (source: docs/UBIQUITOUS_LANGUAGE.md; docs/adrs/002-bitcoin-code-serialization.md).
- Elliptic-curve cryptography goes through the `Ecc` trait abstraction with multiple backends (source: docs/adrs/001-ecc-trait-abstraction.md).
- Structured errors use the `ErrorMeta` trait and its derive and warp crates (source: docs/adrs/003-error-meta-system.md).
- Inter-process RPC and pub-sub use FlatBuffers over NNG (source: docs/adrs/004-flatbuffers-nng-interface.md).
- Lotus merkle leaves use the Lotus-specific variant, not Bitcoin's (source: docs/adrs/005-lotus-merkle-variant.md).
- `bitcoinsuite-bitcoind-stratum` implements Stratum V1 with the Lotus header and extensions (source: docs/adrs/006-stratum-v1-lotus-extensions.md).
- Workspace member changes in the root `Cargo.toml` are asked-first edits (source: AGENTS.md).
- The repository carries the MIT license with the Logos Foundation notice; forked trees keep their upstream license (source: LICENSE; D-018).

## Scope

In scope: the workspace crates for core primitives, ECC, error handling, SLP, bitcoind and NNG/Stratum interfaces, chronik client, and test utilities, plus the TypeScript client under `chronik-client/` (source: AGENTS.md; docs/CONTEXT_MAP.md).

Out of scope: the indexer, pool, miner, wallet, and application repositories that consume these libraries (source: README.md; AGENTS.md).

## Why, and where its record lives

- The suite exists so Bitcoin-family chains share one set of libraries and tools (source: README.md; AGENTS.md).
- Specific architecture decisions are recorded in `docs/adrs/001` through `006` (source: docs/adrs/001-ecc-trait-abstraction.md; docs/adrs/002-bitcoin-code-serialization.md; docs/adrs/003-error-meta-system.md; docs/adrs/004-flatbuffers-nng-interface.md; docs/adrs/005-lotus-merkle-variant.md; docs/adrs/006-stratum-v1-lotus-extensions.md).
- `TODO(owner): What is the recorded reason for serving BCH, XEC, XPI, and XRG from one workspace rather than per-chain libraries?`
