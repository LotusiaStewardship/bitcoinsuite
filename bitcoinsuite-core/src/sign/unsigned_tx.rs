use crate::{
    BitcoinCode, BitcoinSuiteError, Bytes, BytesMut, Hashed, Script, Sha256d, SigHashType,
    SigHashTypeInputs, SigHashTypeOutputs, SigHashTypeVariant, SignData, SignError, UnhashedTx,
};

use crate::sign::error::Result;

pub struct UnsignedTx {
    prevouts_hash: Sha256d,
    sequences_hash: Sha256d,
    outputs_hash: Sha256d,
    tx: UnhashedTx,
}

pub struct UnsignedTxInput<'tx> {
    idx: usize,
    unsigned_tx: &'tx mut UnsignedTx,
}

#[derive(Debug, Clone)]
pub struct SighashPreimage {
    pub bytes: Bytes,
    pub script_code: Script,
    pub redeem_script: Script,
}

impl UnsignedTx {
    pub fn new(tx: UnhashedTx) -> Self {
        UnsignedTx {
            prevouts_hash: calc_prevouts_hash(&tx),
            sequences_hash: calc_sequences_hash(&tx),
            outputs_hash: calc_outputs_hash(&tx),
            tx,
        }
    }

    pub fn new_dummy(tx: UnhashedTx) -> Self {
        UnsignedTx {
            prevouts_hash: Sha256d::default(),
            sequences_hash: Sha256d::default(),
            outputs_hash: Sha256d::default(),
            tx,
        }
    }

    pub fn tx(&self) -> &UnhashedTx {
        &self.tx
    }

    pub fn into_tx(self) -> UnhashedTx {
        self.tx
    }

    pub fn input_at(&mut self, input_idx: usize) -> UnsignedTxInput<'_> {
        UnsignedTxInput {
            idx: input_idx,
            unsigned_tx: self,
        }
    }
}

impl<'tx> UnsignedTxInput<'tx> {
    pub fn input_script_mut(&mut self) -> &mut Script {
        &mut self.unsigned_tx.tx.inputs[self.idx].script
    }

    pub fn input_sign_data_mut(&mut self) -> &mut Option<SignData> {
        &mut self.unsigned_tx.tx.inputs[self.idx].sign_data
    }

    pub fn unsigned_tx(&self) -> &UnsignedTx {
        self.unsigned_tx
    }

    pub fn input_idx(&self) -> usize {
        self.idx
    }

    pub fn sighash_preimage(
        &self,
        sig_hash_type: SigHashType,
        codesep_idx: Option<usize>,
    ) -> Result<SighashPreimage> {
        self.sighash_preimage_impl(sig_hash_type, codesep_idx, None)
    }

    /// BIP143 preimage under the lotusd ADR 004 chain anchor rules.
    ///
    /// The 32-byte `chain_anchor` (the validating chain's block hash at the
    /// anchor height, raw bytes, internal byte order) is appended to the very
    /// end of the preimage, after the sighash type, mirroring lotusd's
    /// `SignatureHashBIP143`. With a non-null anchor, base sighash types
    /// NONE and SINGLE (with or without ANYONECANPAY) are refused with
    /// [`SignError::ChainAnchorRuleRefusedSigHashType`] (lotusd ADR 004, rule 3).
    pub fn sighash_preimage_chain_anchor(
        &self,
        sig_hash_type: SigHashType,
        codesep_idx: Option<usize>,
        chain_anchor: [u8; 32],
    ) -> Result<SighashPreimage> {
        if !sig_hash_type.chain_anchor_rule_allowed() {
            return Err(SignError::ChainAnchorRuleRefusedSigHashType(sig_hash_type));
        }
        self.sighash_preimage_impl(sig_hash_type, codesep_idx, Some(chain_anchor))
    }

    fn sighash_preimage_impl(
        &self,
        sig_hash_type: SigHashType,
        codesep_idx: Option<usize>,
        chain_anchor: Option<[u8; 32]>,
    ) -> Result<SighashPreimage> {
        if sig_hash_type.variant != SigHashTypeVariant::Bip143 {
            return Err(SignError::InvalidSigHashType(sig_hash_type));
        }
        let tx = &self.unsigned_tx.tx;
        let input = &tx.inputs[self.idx];
        let sign_data = match &input.sign_data {
            Some(sign_data) => sign_data,
            None => return Err(SignError::NoSignData),
        };
        let redeem_script = sign_data.find_script_code()?;
        let script_code = redeem_script
            .cut_out_codesep(codesep_idx)
            .map_err(|err| match err {
                BitcoinSuiteError::Bytes(_) => SignError::InvalidScriptEncoding,
                BitcoinSuiteError::CodesepNotFound(idx) => SignError::CodesepNotFound(idx),
                _ => unreachable!(),
            })?;
        let mut preimage = BytesMut::new();
        preimage.put_bytes(tx.version.ser());
        preimage.put_byte_array(if sig_hash_type.input_type == SigHashTypeInputs::Fixed {
            self.unsigned_tx.prevouts_hash.byte_array().clone()
        } else {
            [0; 32].into()
        });
        preimage.put_byte_array(
            if sig_hash_type.input_type == SigHashTypeInputs::Fixed
                && sig_hash_type.output_type == SigHashTypeOutputs::All
            {
                self.unsigned_tx.sequences_hash.byte_array().clone()
            } else {
                [0; 32].into()
            },
        );
        preimage.put_bytes(input.prev_out.ser());
        preimage.put_bytes(script_code.ser());
        preimage.put_bytes(sign_data.find_value()?.ser());
        preimage.put_bytes(input.sequence.ser());
        preimage.put_byte_array(match sig_hash_type.output_type {
            SigHashTypeOutputs::All => self.unsigned_tx.outputs_hash.byte_array().clone(),
            SigHashTypeOutputs::Single if self.idx < tx.outputs.len() => {
                Sha256d::digest(tx.outputs[self.idx].ser())
                    .byte_array()
                    .clone()
            }
            _ => [0; 32].into(),
        });
        preimage.put_bytes(tx.lock_time.ser());
        preimage.put_bytes(sig_hash_type.to_u32().ser());
        // lotusd ADR 004, rule 2: the preimage ends with the validating chain's
        // anchor block hash in internal byte order. A null anchor (None)
        // leaves the lotusd ADR 003 preimage untouched.
        if let Some(chain_anchor) = chain_anchor {
            preimage.put_slice(&chain_anchor);
        }
        Ok(SighashPreimage {
            bytes: preimage.freeze(),
            script_code,
            redeem_script,
        })
    }
}

fn calc_prevouts_hash(tx: &UnhashedTx) -> Sha256d {
    let mut hashes = BytesMut::new();
    for input in &tx.inputs {
        hashes.put_bytes(input.prev_out.ser());
    }
    Sha256d::digest(hashes.freeze())
}

fn calc_sequences_hash(tx: &UnhashedTx) -> Sha256d {
    let mut hashes = BytesMut::new();
    for input in &tx.inputs {
        hashes.put_bytes(input.sequence.ser());
    }
    Sha256d::digest(hashes.freeze())
}

fn calc_outputs_hash(tx: &UnhashedTx) -> Sha256d {
    let mut hashes = BytesMut::new();
    for output in &tx.outputs {
        hashes.put_bytes(output.ser());
    }
    Sha256d::digest(hashes.freeze())
}

#[cfg(test)]
mod tests {
    use crate::{
        Hashed, OutPoint, Script, SequenceNo, Sha256d, ShaRmd160, SigHashType, SignData, SignError,
        SignField, TxInput, TxOutput, UnhashedTx, UnsignedTx, CHAIN_FORK_ID,
    };

    #[test]
    fn test_unsigned_tx_ctor() -> Result<(), Box<dyn std::error::Error>> {
        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::RedeemScript(Script::from_slice(&[0x51])),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        let unsigned_tx = UnsignedTx::new(tx);
        assert_eq!(
            unsigned_tx.prevouts_hash,
            Sha256d::from_hex_be(
                "e15426c0d1fbb5b78943c8425a9232fdfc1670d77f987707292a77ec6dce5aca"
            )?
        );
        assert_eq!(
            unsigned_tx.sequences_hash,
            Sha256d::from_hex_be(
                "445066705e799022b7095f7ceca255149f43acfc47e7f59e551f7bce2930b13b"
            )?
        );
        assert_eq!(
            unsigned_tx.outputs_hash,
            Sha256d::from_hex_be(
                "f9adfde059810f37b3d0686d67f6b29034e0c669537df7e59b40c14a0508b9ed"
            )?
        );
        Ok(())
    }

    #[test]
    fn test_sighash_preimage() -> Result<(), Box<dyn std::error::Error>> {
        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint {
                    txid: Sha256d::new([0xae; 32]),
                    out_idx: 0x12345678,
                },
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::RedeemScript(Script::from_slice(&[0x51])),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        let mut unsigned_tx = UnsignedTx::new(tx);
        let input = unsigned_tx.input_at(0);
        {
            let preimage = input.sighash_preimage(SigHashType::ALL_BIP143, None)?.bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::NONE_BIP143, None)?
                .bytes;
            println!("{}", preimage.hex());
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                0000000000000000000000000000000000000000000000000000000000000000\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                0000000000000000000000000000000000000000000000000000000000000000\
                00000000\
                42000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::SINGLE_BIP143, None)?
                .bytes;
            println!("{}", preimage.hex());
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                0000000000000000000000000000000000000000000000000000000000000000\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                43000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::ALL_BIP143_ANYONECANPAY, None)?
                .bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                c1000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::NONE_BIP143_ANYONECANPAY, None)?
                .bytes;
            println!("{}", preimage.hex());
            assert_eq!(
                preimage.hex(),
                "01000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                0000000000000000000000000000000000000000000000000000000000000000\
                00000000\
                c2000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::SINGLE_BIP143_ANYONECANPAY, None)?
                .bytes;
            println!("{}", preimage.hex());
            assert_eq!(
                preimage.hex(),
                "01000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                0000000000000000000000000000000000000000000000000000000000000000\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                c3000000"
            );
        }

        Ok(())
    }

    #[test]
    fn test_sighash_preimage_codesep() -> Result<(), Box<dyn std::error::Error>> {
        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint {
                    txid: Sha256d::new([0xae; 32]),
                    out_idx: 0x12345678,
                },
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::RedeemScript(Script::from_slice(&[0x51, 0xab, 0xac, 0xab, 0x87])),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        let mut unsigned_tx = UnsignedTx::new(tx);
        let input = unsigned_tx.input_at(0);
        {
            let preimage = input.sighash_preimage(SigHashType::ALL_BIP143, None)?.bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0551abacab87\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::ALL_BIP143, Some(0))?
                .bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                03acab87\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41000000"
            );
        }
        {
            let preimage = input
                .sighash_preimage(SigHashType::ALL_BIP143, Some(1))?
                .bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0187\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41000000"
            );
        }
        {
            match input.sighash_preimage(SigHashType::ALL_BIP143, Some(2)) {
                Err(SignError::CodesepNotFound(2)) => {}
                result => panic!("Unexpected: {result:?}"),
            }
        }
        Ok(())
    }

    /// Golden vectors for the fork value in the BIP143 preimage.
    ///
    /// Generated with lotusd's Python reference `SignatureHashForkId`
    /// (lotusd/test/functional/test_framework/script.py) for exactly the
    /// fixed transaction from `test_sighash_preimage` above (version 1,
    /// one input with prevout txid ae*32 / n 0x12345678, sequence
    /// 0xffffffff, script_code 0x51, amount 12345, one empty output of
    /// value 0, lock time 0), once at fork value 0 and once at
    /// CHAIN_FORK_ID (0x4c4f54, hashtype 0x4c4f5441).
    ///
    /// Generator snippet (run with the lotusd checkout):
    /// ```text
    /// import sys
    /// sys.path.insert(0, "<lotusd>/test/functional")
    /// from test_framework.messages import CTransaction, CTxIn, CTxOut, COutPoint, hash256
    /// from test_framework.script import CScript, CScriptOp, SignatureHashForkId
    ///
    /// tx = CTransaction()
    /// tx.nVersion = 1
    /// tx.vin = [CTxIn(outpoint=COutPoint(hash=int.from_bytes(b"\xae" * 32, "little"),
    ///                                    n=0x12345678),
    ///                 scriptSig=CScript(), nSequence=0xFFFFFFFF)]
    /// tx.vout = [CTxOut(nValue=0, scriptPubKey=CScript())]
    /// tx.nLockTime = 0
    /// script_code = CScript([CScriptOp(0x51)])
    /// for hashtype in (0x41, 0x4C4F5441):
    ///     sighash = SignatureHashForkId(script_code, tx, 0, hashtype, 12345)
    ///     print(f"{hashtype:#x} sighash={sighash.hex()}")
    /// ```
    #[test]
    fn test_sighash_preimage_fork_id_golden() -> Result<(), Box<dyn std::error::Error>> {
        use crate::CHAIN_FORK_ID;

        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint {
                    txid: Sha256d::new([0xae; 32]),
                    out_idx: 0x12345678,
                },
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::RedeemScript(Script::from_slice(&[0x51])),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        let mut unsigned_tx = UnsignedTx::new(tx);
        let input = unsigned_tx.input_at(0);

        // Fork value 0: byte-for-byte the preimage from test_sighash_preimage
        {
            let preimage = input.sighash_preimage(SigHashType::ALL_BIP143, None)?.bytes;
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41000000"
            );
            assert_eq!(
                Sha256d::digest(preimage).as_slice(),
                &hex::decode("a4140b14d52e977545274a1fbace142391c4227e5ca3cf3e1b3d4ed58eae5c51")?,
            );
        }

        // CHAIN_FORK_ID: only the trailing 4 sighash-type bytes differ
        // (0x4c4f5441 serialized little-endian: 41 54 4f 4c)
        let sighash_type = SigHashType::ALL_BIP143.with_fork_value(CHAIN_FORK_ID);
        {
            let preimage = input.sighash_preimage(sighash_type, None)?.bytes;
            assert_eq!(&preimage[preimage.len() - 4..], &[0x41, 0x54, 0x4f, 0x4c]);
            assert_eq!(
                preimage.hex(),
                "01000000\
                2c084ff03a1103581b512a25262f9a7d7e17565de0d4a4bb5d45cabb9b1f2ffb\
                3bb13029ce7b1f559ef5e747fcac439f1455a2ec7c5f09b72290795e70665044\
                aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae78563412\
                0151\
                3930000000000000\
                ffffffff\
                edb908054ac1409be5f77d5369c6e03490b2f6676d68d0b3370f8159e0fdadf9\
                00000000\
                41544f4c"
            );
            assert_eq!(
                Sha256d::digest(preimage).as_slice(),
                &hex::decode("dee2f4bfa867e5c3494126942c9bff1b543567e5d0192a4a9902f8bca3805fe6")?,
            );
        }

        Ok(())
    }

    /// The Lotusia mainnet chain anchor (lotusd ADR 004, rule 2): the block at
    /// height 1,428,771, in display (RPC) order. Internal byte order — the
    /// order appended to the preimage — is the reverse.
    const CHAIN_ANCHOR_HEX: &str =
        "00000000004111e12901565a58cf742179df60679dba1c47696ba0cff0f6927c";

    /// The DEV-451 digest-vector fixture: version 2, one P2PKH input worth
    /// 100000000 satoshis (prevout script P2PKH of twenty 0x01 bytes), two
    /// normal outputs (50000000 -> P2PKH of twenty 0x02 bytes, 40000000 ->
    /// P2PKH of twenty 0x03 bytes), and the lotusd ADR 004 split marker (-2
    /// satoshis) last. Published by DEV-451 in lotusd's
    /// `src/test/chain_anchor_tests.cpp`.
    fn chain_anchor_vector_tx() -> UnhashedTx {
        UnhashedTx {
            version: 2,
            inputs: vec![TxInput {
                prev_out: OutPoint {
                    txid: Sha256d::from_hex_be(
                        "0102030405060708090a0b0c0d0e0f1011121314151617181\
                         91a1b1c1d1e1f20",
                    )
                    .unwrap(),
                    out_idx: 0,
                },
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(100_000_000),
                    SignField::OutputScript(Script::p2pkh(&ShaRmd160::new([0x01; 20]))),
                ])),
            }],
            outputs: vec![
                TxOutput {
                    value: 50_000_000,
                    script: Script::p2pkh(&ShaRmd160::new([0x02; 20])),
                },
                TxOutput {
                    value: 40_000_000,
                    script: Script::p2pkh(&ShaRmd160::new([0x03; 20])),
                },
                // The split marker (lotusd ADR 004, rule 1), appended last.
                TxOutput {
                    value: crate::sign::tx_builder::SPLIT_MARKER_VALUE,
                    script: crate::sign::tx_builder::split_marker_script(),
                },
            ],
            lock_time: 0,
        }
    }

    /// DEV-451 BIP143 digest vectors, reproduced exactly. The without-anchor
    /// digests are the lotusd ADR 003 digests for the same fixture; the with-anchor
    /// digests append the mainnet anchor after the sighash type. Expected
    /// digests are in display order; `Sha256d::digest(..).to_hex_be()` also
    /// returns display order.
    #[test]
    fn test_chain_anchor_bip143_digest_vectors() -> Result<(), Box<dyn std::error::Error>> {
        use crate::sign::tx_builder::{split_marker_script, SPLIT_MARKER_VALUE};

        let anchor = Sha256d::from_hex_be(CHAIN_ANCHOR_HEX)?;
        let mut anchor_bytes = [0u8; 32];
        anchor_bytes.copy_from_slice(anchor.byte_array());

        // The anchor enters the preimage raw, internal byte order (display
        // hex reversed).
        assert_eq!(
            &anchor_bytes[..],
            &hex::decode(
                "7c92f6f0cfa06b69471cba9d6760df79\
                 2174cf585a560129e111410000000000"
            )?,
        );
        // The marker script is the fixed 25-byte P2PKH script.
        assert_eq!(
            split_marker_script().hex(),
            "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
        );
        assert_eq!(SPLIT_MARKER_VALUE, -2);

        let sighash_types = [
            (
                SigHashType::ALL_BIP143.with_fork_value(CHAIN_FORK_ID),
                "d6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6",
                "78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c",
            ),
            (
                SigHashType::ALL_BIP143_ANYONECANPAY.with_fork_value(CHAIN_FORK_ID),
                "311438a003b3a4755667226cd1768e60385ee6be9a0013b1fb729564d630839b",
                "0234c1b52c522fb1d6de324265b1eae89352c4e64f925c7702feae15d0cb9bca",
            ),
        ];
        for (sighash_type, expected_unanchored, expected_anchored) in sighash_types {
            let mut unsigned_tx = UnsignedTx::new(chain_anchor_vector_tx());
            let input = unsigned_tx.input_at(0);

            // lotusd ADR 003 (no anchor): byte-identical to the pre-anchor rules.
            let preimage = input.sighash_preimage(sighash_type, None)?.bytes;
            assert_eq!(
                Sha256d::digest(preimage.clone()).to_hex_be(),
                expected_unanchored,
            );
            // Trailing sighash type, serialized little-endian over the full
            // 32-bit value (fork value 0x4c4f54 in the top 24 bits).
            assert_eq!(
                &preimage[preimage.len() - 4..],
                sighash_type.to_u32().to_le_bytes().as_slice(),
            );

            // lotusd ADR 004: the anchor is the final 32 bytes, after the sighash
            // type.
            let preimage_anchored = input
                .sighash_preimage_chain_anchor(sighash_type, None, anchor_bytes)?
                .bytes;
            assert_eq!(preimage_anchored.len(), preimage.len() + 32);
            assert_eq!(
                &preimage_anchored[..preimage.len()],
                &preimage[..],
                "the anchored preimage must extend the unanchored preimage"
            );
            assert_eq!(
                &preimage_anchored[preimage_anchored.len() - 32..],
                &anchor_bytes[..]
            );
            assert_eq!(
                Sha256d::digest(preimage_anchored).to_hex_be(),
                expected_anchored,
            );
        }

        Ok(())
    }

    /// The LOTUS and legacy serializers are not implemented in this crate
    /// yet (SIGHASH_LOTUS preimages are owned by DEV-354), so the remaining
    /// DEV-451 digest vectors — LOTUS ALL|LOTUS ± ACP, the LOTUS taproot
    /// exec-data pair, and legacy ALL ± anchor (`lotusd
    /// src/test/chain_anchor_tests.cpp`) — have nothing to compare against
    /// here. This pins the honest surface in the meantime: both entry
    /// points refuse those variants with [`SignError::InvalidSigHashType`]
    /// instead of silently emitting a BIP143 preimage for a LOTUS or legacy
    /// sighash type, so no wrong lotusd ADR 004 digest can pass unnoticed.
    #[test]
    fn test_chain_anchor_lotus_and_legacy_serializers_are_not_implemented() {
        use crate::{SigHashTypeInputs, SigHashTypeOutputs, SigHashTypeVariant};

        let anchor = [0xab; 32];
        let mut unsigned_tx = UnsignedTx::new(chain_anchor_vector_tx());
        let input = unsigned_tx.input_at(0);

        let unsupported_types = [
            // ALL|LOTUS with the chain fork id, plain and ACP.
            SigHashType {
                variant: SigHashTypeVariant::Lotus,
                input_type: SigHashTypeInputs::Fixed,
                output_type: SigHashTypeOutputs::All,
                fork_value: CHAIN_FORK_ID,
            },
            SigHashType {
                variant: SigHashTypeVariant::Lotus,
                input_type: SigHashTypeInputs::AnyoneCanPay,
                output_type: SigHashTypeOutputs::All,
                fork_value: CHAIN_FORK_ID,
            },
            // Legacy ALL without a fork id, as the DEV-451 legacy vectors
            // use it.
            SigHashType {
                variant: SigHashTypeVariant::Legacy,
                input_type: SigHashTypeInputs::Fixed,
                output_type: SigHashTypeOutputs::All,
                fork_value: 0,
            },
        ];
        for sighash_type in unsupported_types {
            match input.sighash_preimage(sighash_type, None) {
                Err(SignError::InvalidSigHashType(refused)) => {
                    assert_eq!(refused, sighash_type)
                }
                result => panic!("Unexpected: {result:?}"),
            }
            // Refused under the anchor rules too.
            match input.sighash_preimage_chain_anchor(sighash_type, None, anchor) {
                Err(SignError::InvalidSigHashType(refused)) => {
                    assert_eq!(refused, sighash_type)
                }
                result => panic!("Unexpected: {result:?}"),
            }
        }
    }

    /// lotusd ADR 004, rule 3: while the anchor rules are active, base sighash
    /// types NONE and SINGLE (with or without ANYONECANPAY) are refused,
    /// naming the rule; ALL and ALL|ANYONECANPAY keep working.
    #[test]
    fn test_chain_anchor_refuses_none_and_single() {
        use crate::{SigHashTypeInputs, SigHashTypeOutputs, SigHashTypeVariant};

        let anchor = [0xab; 32];
        let mut unsigned_tx = UnsignedTx::new(chain_anchor_vector_tx());
        let input = unsigned_tx.input_at(0);

        for (output_type, input_type) in [
            (SigHashTypeOutputs::None, SigHashTypeInputs::Fixed),
            (SigHashTypeOutputs::Single, SigHashTypeInputs::Fixed),
            (SigHashTypeOutputs::None, SigHashTypeInputs::AnyoneCanPay),
            (SigHashTypeOutputs::Single, SigHashTypeInputs::AnyoneCanPay),
        ] {
            let sighash_type = SigHashType {
                variant: SigHashTypeVariant::Bip143,
                input_type,
                output_type,
                fork_value: CHAIN_FORK_ID,
            };
            match input.sighash_preimage_chain_anchor(sighash_type, None, anchor) {
                Err(SignError::ChainAnchorRuleRefusedSigHashType(refused)) => {
                    assert_eq!(refused, sighash_type);
                    // The error names the rule.
                    assert!(SignError::ChainAnchorRuleRefusedSigHashType(sighash_type)
                        .to_string()
                        .contains("chain anchor rule"));
                }
                result => panic!("Unexpected: {result:?}"),
            }
        }

        // Without the anchor (lotusd ADR 003 mode), NONE/SINGLE still build a
        // preimage — the refusal is opt-in, matching the chain gate.
        assert!(input
            .sighash_preimage(SigHashType::NONE_BIP143, None)
            .is_ok());

        // ALL and ALL|ANYONECANPAY with CHAIN_FORK_ID keep working under
        // the anchor rules (covered by the digest vectors; one sanity check
        // here for the error-free call).
        assert!(input
            .sighash_preimage_chain_anchor(
                SigHashType::ALL_BIP143.with_fork_value(CHAIN_FORK_ID),
                None,
                anchor
            )
            .is_ok());
    }

    /// The vendored conformance vector file: this crate vendors the
    /// canonical file published in the private monorepo
    /// (`docs/conformance/split-marker-chain-anchor-vectors.json`)
    /// verbatim under `tests/vectors/`, pins its monorepo-published
    /// SHA-256, and cross-checks the four BIP143 vectors this crate
    /// implements against the same constants pinned by
    /// `test_chain_anchor_bip143_digest_vectors`.
    #[test]
    fn test_chain_anchor_conformance_vector_file() -> Result<(), Box<dyn std::error::Error>> {
        use crate::sign::tx_builder::{
            split_marker_script, SPLIT_MARKER_PAYLOAD_HEX, SPLIT_MARKER_VALUE,
        };
        use digest::Digest;

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/split-marker-chain-anchor-vectors.json");
        let bytes = std::fs::read(&path)?;

        // The monorepo-published hash; a canonical-file change must be
        // re-vendored and re-pinned here.
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&bytes)),
            "ed230402df4ea48cbda891b64ce7c98a77cff8f01f66e44330a03469d848b575",
        );

        let vectors: serde_json::Value = serde_json::from_slice(&bytes)?;

        // The file's fixture is the fixture this crate already pins.
        let fixture = &vectors["fixture"];
        assert_eq!(fixture["version"], 2);
        assert_eq!(
            fixture["inputs"][0]["prevout_txid"],
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        );
        assert_eq!(fixture["inputs"][0]["prevout_index"], 0);
        assert_eq!(
            fixture["inputs"][0]["prevout_script_hex"],
            Script::p2pkh(&ShaRmd160::new([0x01; 20])).hex(),
        );
        assert_eq!(fixture["inputs"][0]["amount_sats"], 100_000_000);
        assert_eq!(fixture["inputs"][0]["sequence"], "0xffffffff");
        assert_eq!(fixture["outputs"][2]["value_sats"], SPLIT_MARKER_VALUE);
        assert_eq!(
            fixture["outputs"][2]["script_hex"],
            split_marker_script().hex(),
        );
        assert_eq!(fixture["locktime"], 0);

        // Anchors: the mainnet anchor this crate pins is the file's
        // mainnet anchor; testnet and regtest anchor at their genesis.
        assert_eq!(vectors["anchors"]["mainnet"]["height"], 1_428_771);
        assert_eq!(
            vectors["anchors"]["mainnet"]["hex_display"],
            CHAIN_ANCHOR_HEX
        );
        assert_eq!(vectors["anchors"]["testnet"]["height"], 0);
        assert_eq!(vectors["anchors"]["regtest"]["height"], 0);

        // The marker template matches the crate's constants.
        assert_eq!(
            vectors["marker"]["script_hex"],
            "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
        );
        assert_eq!(vectors["marker"]["value_sats"], SPLIT_MARKER_VALUE);
        assert_eq!(vectors["marker"]["position"], "last");
        assert_eq!(vectors["marker"]["payload_hex"], SPLIT_MARKER_PAYLOAD_HEX);

        // The four implemented BIP143 digests must equal the constants
        // pinned by test_chain_anchor_bip143_digest_vectors.
        let expected: &[(&str, &str)] = &[
            (
                "bip143-all-forkid-without-anchor",
                "d6393db8a867e934da37aa56bb5bc587f6e83c704ecec8f756ef70447f014de6",
            ),
            (
                "bip143-all-forkid-with-anchor",
                "78344d898c9ea04c5ca6d7f6bd5d97578cc648cb47d43632e36ad6236944396c",
            ),
            (
                "bip143-all-forkid-acp-without-anchor",
                "311438a003b3a4755667226cd1768e60385ee6be9a0013b1fb729564d630839b",
            ),
            (
                "bip143-all-forkid-acp-with-anchor",
                "0234c1b52c522fb1d6de324265b1eae89352c4e64f925c7702feae15d0cb9bca",
            ),
        ];
        assert_eq!(vectors["vectors"].as_array().map(Vec::len), Some(12));
        for (id, digest_display) in expected {
            let entry = vectors["vectors"]
                .as_array()
                .expect("vectors array")
                .iter()
                .find(|entry| entry["id"] == *id)
                .unwrap_or_else(|| panic!("vector {id} missing from the file"));
            assert_eq!(
                entry["digest_display"], *digest_display,
                "vector {id} disagrees with the pinned constant"
            );
        }

        Ok(())
    }
}
