//! DEV-458 regtest acceptance: a transaction built and signed with the
//! crate under the lotusd ADR 004 rules — the chain anchor in every preimage
//! (rule 2) and the split marker appended last (rule 1) — is accepted by a
//! regtest node with the rules active from genesis, while the identical
//! spend without the marker is rejected `bad-txns-split-marker-missing`.
//!
//! This test is `#[ignore]`d so it never runs in the default `cargo test`.
//! Run it with the prebuilt lotusd:
//!
//! ```sh
//! RUSTUP_TOOLCHAIN=1.99.0 CC=gcc-14 CXX=g++-14 CXXFLAGS="-include cstdint" \
//!     cargo test -j 1 -p bitcoinsuite-core \
//!     --test test_chain_anchor_regtest -- --ignored --nocapture
//! ```
//!
//! Env overrides:
//! - `LOTUSD_BIN`: lotusd binary (required; the test skips with a message
//!   when unset — e.g. `/home/matthew/Documents/Code/lotusia/lotusd-dev-456/build-gcc14/src/lotusd`)
//! - `LOTUSD_RPC_PORT`: RPC port (default: 40300 + pid % 2000)

use bitcoinsuite_core::{
    ecc::{Ecc, PubKey, SecKey},
    is_split_marker_output, BitcoinCode, Hashed, LotusAddress, Net, OutPoint, P2PKHSignatory,
    Script, SequenceNo, Sha256d, ShaRmd160, SigHashType, SignData, SignField, TxBuilder,
    TxBuilderInput, TxBuilderOutput, TxInput, TxOutput, CHAIN_FORK_ID, SPLIT_MARKER_VALUE,
};
use bitcoinsuite_ecc_secp256k1::EccSecp256k1;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const RPC_USER: &str = "regtest";
const RPC_PASSWORD: &str = "regtest-password";
const FEE_SATS: i64 = 1_000;

/// Locate the lotusd binary from the environment. Returns `None` (after
/// printing a skip message) when `LOTUSD_BIN` is unset; no default path is
/// embedded, so the test stays machine-agnostic. The binary should be an
/// lotusd ADR 004 build (split marker + chain anchor rules), e.g.
/// `build-gcc14/src/lotusd` inside a lotusd checkout.
fn lotusd_bin() -> Option<String> {
    match std::env::var("LOTUSD_BIN") {
        Ok(path) => Some(path),
        Err(_) => {
            eprintln!(
                "skipping: set LOTUSD_BIN to a split-marker / chain-anchor \
                 lotusd binary (e.g. <lotusd checkout>/build-gcc14/src/lotusd)"
            );
            None
        }
    }
}

/// Kills the node and removes the scratch datadir even when assertions fail.
struct NodeGuard {
    child: Child,
    datadir: PathBuf,
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn rpc(port: u16, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({
        "jsonrpc": "1.0",
        "id": "regtest",
        "method": method,
        "params": params,
    })
    .to_string();
    let auth = base64(format!("{RPC_USER}:{RPC_PASSWORD}").as_bytes());
    let request = format!(
        "POST / HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Basic {auth}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|err| format!("RPC {method}: connect failed: {err}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|err| format!("RPC {method}: set_read_timeout: {err}"))?;
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("RPC {method}: write failed: {err}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|err| format!("RPC {method}: read failed: {err}"))?;
    let text = String::from_utf8(raw).map_err(|err| format!("RPC {method}: non-utf8: {err}"))?;
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| format!("RPC {method}: no HTTP body in {text:?}"))?;
    let value: Value =
        serde_json::from_str(body).map_err(|err| format!("RPC {method}: bad json: {err}"))?;
    if let Some(error) = value.get("error") {
        if !error.is_null() {
            return Err(format!("RPC {method} error: {error}"));
        }
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| format!("RPC {method}: missing result"))
}

/// Build and sign a spend of one P2PKH coinbase output. `with_marker`
/// appends the lotusd ADR 004 split marker as the LAST output; all outputs are
/// paid from `value_sat` minus the fee (the marker carries -2 and is
/// excluded from every sum).
fn build_spend(
    outpoint: OutPoint,
    value_sat: i64,
    p2pkh_script: &Script,
    seckey: &SecKey,
    pubkey: PubKey,
    sig_hash_type: SigHashType,
    with_marker: bool,
) -> TxBuilder {
    let mut tx_builder = TxBuilder {
        version: 2,
        inputs: vec![],
        outputs: vec![],
        lock_time: 0,
    };
    tx_builder.inputs.push(TxBuilderInput::new(
        TxInput {
            prev_out: outpoint,
            script: Script::default(),
            sequence: SequenceNo::finalized(),
            sign_data: Some(SignData::new(vec![
                SignField::Value(value_sat),
                SignField::OutputScript(p2pkh_script.clone()),
            ])),
        },
        Box::new(P2PKHSignatory {
            seckey: seckey.clone(),
            pubkey,
            sig_hash_type,
        }),
    ));
    tx_builder.outputs.push(TxBuilderOutput::Fixed(TxOutput {
        value: value_sat - FEE_SATS,
        script: p2pkh_script.clone(),
    }));
    if with_marker {
        tx_builder.outputs.push(TxBuilderOutput::SplitMarker);
    }
    tx_builder
}

#[test]
#[ignore]
fn test_chain_anchor_regtest_acceptance() -> Result<(), Box<dyn std::error::Error>> {
    let Some(lotusd_bin) = lotusd_bin() else {
        return Ok(());
    };
    let rpc_port: u16 = std::env::var("LOTUSD_RPC_PORT")
        .ok()
        .and_then(|port| port.parse().ok())
        .unwrap_or(40300 + (std::process::id() % 2000) as u16);
    let p2p_port = rpc_port + 1;
    let datadir =
        std::env::temp_dir().join(format!("chain-anchor-regtest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&datadir);
    std::fs::create_dir_all(&datadir)?;

    let child = Command::new(&lotusd_bin)
        .args([
            "-regtest",
            &format!("-datadir={}", datadir.display()),
            // lotusd ADR 004 rules active from genesis: split marker required on
            // every non-coinbase tx, chain anchor committed to every
            // signature, replay protection (fork id) active.
            "-splitmarkeractivationtime=0",
            "-replayprotectionactivationtime=0",
            "-server",
            &format!("-rpcuser={RPC_USER}"),
            &format!("-rpcpassword={RPC_PASSWORD}"),
            &format!("-rpcport={rpc_port}"),
            &format!("-port={p2p_port}"),
            "-nolisten",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _node = NodeGuard {
        child,
        datadir: datadir.clone(),
    };

    // Wait for the RPC interface
    let start = Instant::now();
    loop {
        match rpc(rpc_port, "getblockcount", json!([])) {
            Ok(height) => {
                println!(
                    "node up ({}s): blockcount {}",
                    start.elapsed().as_secs(),
                    height
                );
                break;
            }
            Err(_) if start.elapsed() < Duration::from_secs(120) => {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(err) => panic!("node RPC did not come up within 120s: {err}"),
        }
    }

    // The regtest chain anchor (lotusd ADR 004, rule 2): the genesis block
    // (DEV-451: testnet and regtest anchor at the genesis block). Internal
    // byte order is what the preimage appends.
    let genesis_hash = rpc(rpc_port, "getblockhash", json!([0]))?
        .as_str()
        .unwrap()
        .to_string();
    println!("regtest chain anchor (genesis): {genesis_hash}");
    let anchor_bytes: [u8; 32] = {
        let genesis = Sha256d::from_hex_be(&genesis_hash)?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(genesis.byte_array());
        bytes
    };

    // P2PKH keypair from a known secret; fund it with 101 mined blocks so
    // block 1's coinbase matures.
    let ecc = EccSecp256k1::default();
    let seckey = ecc.seckey_from_array([42; 32])?;
    let pubkey = ecc.derive_pubkey(&seckey);
    let pubkey_hash = ShaRmd160::digest(pubkey.array().into());
    let p2pkh_script = Script::p2pkh(&pubkey_hash);
    let address = LotusAddress::from_script("lotus", Net::Regtest, &p2pkh_script)?
        .as_str()
        .to_string();
    println!("funded address: {address}");
    let generated = rpc(rpc_port, "generatetoaddress", json!([101, &address]))?;
    assert_eq!(generated.as_array().map(Vec::len), Some(101));

    // Fetch block 1's coinbase and its first spendable vout.
    let block1_hash = rpc(rpc_port, "getblockhash", json!([1]))?
        .as_str()
        .unwrap()
        .to_string();
    let block = rpc(rpc_port, "getblock", json!([block1_hash, 2]))?;
    let coinbase = &block["tx"][0];
    let coinbase_txid = coinbase["txid"].as_str().unwrap().to_string();
    let vouts = coinbase["vout"].as_array().ok_or("coinbase has no vout")?;
    let (vout_idx, value_sat, script_hex) = vouts
        .iter()
        .enumerate()
        .find(|(_idx, vout)| {
            vout["scriptPubKey"]["type"].as_str() != Some("nulldata")
                && vout["value"].as_f64().unwrap_or(0.0) > 0.0
        })
        .map(|(idx, vout)| {
            (
                idx as u32,
                // The RPC `value` field is in LOTUS units (6 decimals).
                (vout["value"].as_f64().unwrap() * 1e6).round() as i64,
                vout["scriptPubKey"]["hex"].as_str().unwrap().to_string(),
            )
        })
        .ok_or("no spendable coinbase vout")?;
    assert_eq!(
        script_hex,
        p2pkh_script.bytecode().hex(),
        "coinbase vout must pay to our P2PKH script"
    );
    println!(
        "coinbase outpoint: {}:{} ({} sats)",
        coinbase_txid, vout_idx, value_sat
    );
    let outpoint = OutPoint {
        txid: Sha256d::from_hex_be(&coinbase_txid)?,
        out_idx: vout_idx,
    };
    let sig_hash_type = SigHashType::ALL_BIP143.with_fork_value(CHAIN_FORK_ID);

    // 1) The unmarked variant must be rejected: with the split marker rules
    //    active, every non-coinbase transaction must END with the marker
    //    (bad-txns-split-marker-missing). Submitted first, while the
    //    outpoint is still unspent, so the rejection is about the marker.
    let unmarked = build_spend(
        outpoint.clone(),
        value_sat,
        &p2pkh_script,
        &seckey,
        pubkey,
        sig_hash_type,
        false,
    )
    .sign_with_chain_anchor(&ecc, 1000, 546, anchor_bytes)?;
    let unmarked_rejection = match rpc(
        rpc_port,
        "sendrawtransaction",
        json!([unmarked.ser().hex()]),
    ) {
        Ok(result) => panic!("unmarked spend unexpectedly accepted: {result}"),
        Err(err) => err,
    };
    println!("unmarked rejection: {unmarked_rejection}");
    assert!(
        unmarked_rejection.contains("bad-txns-split-marker-missing"),
        "expected bad-txns-split-marker-missing, got: {unmarked_rejection}"
    );

    // 2) The marker + anchored spend, built and signed with the crate
    //    (TxBuilder::sign_with_chain_anchor, marker last), must be accepted.
    let marked = build_spend(
        outpoint,
        value_sat,
        &p2pkh_script,
        &seckey,
        pubkey,
        sig_hash_type,
        true,
    )
    .sign_with_chain_anchor(&ecc, 1000, 546, anchor_bytes)?;
    // Shape assertions on the built transaction.
    assert_eq!(marked.version, 2);
    assert_eq!(marked.outputs.last().unwrap().value, SPLIT_MARKER_VALUE);
    assert!(is_split_marker_output(marked.outputs.last().unwrap()));
    let txid = rpc(rpc_port, "sendrawtransaction", json!([marked.ser().hex()]))?;
    println!("accepted txid: {txid}");
    let mempool = rpc(rpc_port, "getrawmempool", json!([]))?;
    assert!(
        mempool
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.as_str() == Some(txid.as_str().unwrap())),
        "accepted txid not in mempool"
    );

    // 3) Mine it in and prove acceptance on-chain. The txid must appear in
    //    the mined block, and a block-hash-qualified getrawtransaction
    //    (no -txindex needed) reports its confirmations.
    let tip_before = rpc(rpc_port, "getblockcount", json!([]))?.as_i64().unwrap();
    let mined = rpc(rpc_port, "generatetoaddress", json!([1, &address]))?;
    assert_eq!(mined.as_array().map(Vec::len), Some(1));
    let tip_after = rpc(rpc_port, "getblockcount", json!([]))?.as_i64().unwrap();
    assert_eq!(tip_after, tip_before + 1);
    let mined_block_hash = rpc(rpc_port, "getblockhash", json!([tip_after]))?
        .as_str()
        .unwrap()
        .to_string();
    let mined_block = rpc(rpc_port, "getblock", json!([&mined_block_hash, 1]))?;
    assert!(
        mined_block["tx"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.as_str() == Some(txid.as_str().unwrap())),
        "accepted txid not in mined block: {mined_block}"
    );
    let mined_tx = rpc(
        rpc_port,
        "getrawtransaction",
        json!([txid.as_str().unwrap(), true, &mined_block_hash]),
    )?;
    let confirmations = mined_tx["confirmations"].as_i64().unwrap_or(0);
    assert!(
        confirmations >= 1,
        "marked transaction not confirmed: {mined_tx}"
    );
    println!(
        "marked tx confirmed in block {mined_block_hash} at height {tip_after} \
         ({} confirmation(s))",
        confirmations
    );

    Ok(())
}
