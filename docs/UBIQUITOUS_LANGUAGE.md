# Bitcoin Suite — Ubiquitous Language

One term, one meaning, across all contexts. The bounded context map is in
`docs/CONTEXT_MAP.md`; each context's contracts are in
`docs/contexts/<context>/CONTEXT.md`.

## Core primitives

- **BitcoinCode** — trait for Bitcoin wire-format serialization
  (`ser_to()` / `deser()`), distinct from `serde` (JSON only).
- **Hashed** — trait every hash type implements: `digest()`, `as_slice()`,
  `from_array()`.
- **Sha256d** — 32-byte double SHA-256 hash; the standard txid/blockhash
  type.
- **Bytes / BytesMut** — byte-buffer wrappers with hex and split helpers.
- **ByteArray&lt;N&gt;** — fixed-length byte sequence.
- **VarInt / CompactSize** — Bitcoin's variable-length integer encoding.
- **Network / Net** — chain (BCH, XEC, XPI, XRG) and net type (mainnet,
  testnet, regtest). `Net` alone never identifies a chain.
- **Script / ScriptVariant** — bytecode plus its parsed classification
  (p2pk, p2pkh, p2sh, p2tr, ...).
- **OutPoint, TxInput, TxOutput, Tx, UnhashedTx** — transaction graph
  types; `UnhashedTx` has no cached hash.
- **BitcoinHeader / LotusHeader** — 80-byte Bitcoin header vs the 131-byte
  Lotus header (merkle root after epoch hash).
- **CashAddress / LotusAddress** — address encodings. A LotusAddress
  (XAddress type 0) carries the full scriptPubKey: 25-byte P2PKH or
  23-byte P2SH. Bare-hash forms are node-invalid.

## Signing and consensus

- **SigHashType** — signature hash mode; carries the **fork id** value
  (`CHAIN_FORK_ID`, the bytes "LOT") while replay protection is active.
- **Chain anchor** — the 32-byte block hash of the validating chain
  appended to a Lotus sighash preimage. Only
  `chain_anchor_rule_allowed()` sighash types may use it.
- **Split marker output** — the final transaction output with value
  -2 satoshis and a fixed 25-byte P2PKH scriptPubKey whose payload is
  HASH160 of the chain's split block marker string.
- **MerkleMode** — Bitcoin vs Lotus leaf hashing. A Lotus merkle leaf is
  `SHA256d(txid || lotus_txid)`.
- **Ecc** — abstract elliptic-curve trait (`sign`, `verify`, key
  derivation); `DummyEcc` is test-only, `EccSecp256k1` is the real
  implementation over the `secp256k1_abc` fork.
- **Signatory / SignData / SignField / TxBuilder / UnsignedTx** — the
  signing pipeline: who signs, what is signed, and the transaction under
  construction.

## Errors

- **ErrorMeta** — trait carrying severity, error code, and tags.
- **ErrorSeverity** — `Unknown`, `NotFound`, `InvalidUserInput`,
  `InvalidClientInput`, `Warning`, `Bug`, `Critical`.
- **ErrorDetails / report_to_details()** — structured error output for API
  responses.
- **install()** — one-time global error-handler setup (idempotent).

## SLP

- **TokenId** — newtype over `Sha256d`, the hash of the GENESIS txid.
- **SlpToken** — `Fungible` (0x01), `NFT1Group` (0x81), `NFT1Child`
  (0x41).
- **SlpTxType** — `GENESIS`, `MINT`, `SEND`, `BURN` (BURN is a Lotus
  extension).
- **SlpAmount** — decimal-aware token amount.
- **RichTx / RichUtxo** — transaction/UTXO with parsed SLP data attached.
- **validate_slp_tx()** — the single entry point for token validation.

## Node interface

- **BitcoindInstance / BitcoindConf / BitcoindChain** — node lifecycle,
  config, and chain flavor (XEC, BCH, XPI).
- **RpcInterface / PubInterface** — NNG request/reply client and
  pub/sub listener over the `nng_interface.fbs` flatbuffer schema.
- **BlockIdentifier** — block lookup key: `Height(u64)` or `Hash(Sha256d)`.
- **MiningTemplate** — the mining job template; carries the coinbase
  transaction, merkle branches, target, and stratum fields.
- **CoinbaseIdentity** — optional miner/pool identifier in template
  requests (raw, hex, or base64).

## Stratum

- **StratumJob** — a stratum V1 job: job id, previous hash, coinbase1/2,
  merkle branches, nbits, ntime, version, height.
- **target_to_difficulty()** — hex target to `U256` difficulty.

## Chronik

- **ChronikClient** — HTTP plus WebSocket client for the Chronik indexer
  (Rust and TypeScript implementations of one API).
- **ScriptType** — script endpoint selector (`other`, `p2pk`, `p2pkh`,
  `p2sh`, `p2tr_commitment`, `p2tr_state`).
- **ScriptUtxo** — a UTXO as returned by the script endpoint.
- **Plugin endpoint** — per-plugin query surface under
  `/v1/chronik/plugin/<name>`.
