use crate::{
    ecc::{Ecc, PubKey, SecKey},
    BytesMut, Hashed, Result, Script, Sha256d, SigHashType, SignError, UnsignedTxInput,
};

pub trait Signatory {
    fn sign_input<'tx>(&self, ecc: &dyn Ecc, input: UnsignedTxInput<'tx>) -> Result<()>;

    /// lotusd ADR 004 signing: `chain_anchor` is the validating chain's block hash
    /// at the anchor height, raw bytes, internal byte order. It is appended
    /// to every preimage (rule 2) and base sighash types NONE / SINGLE are
    /// refused (rule 3).
    ///
    /// The default refuses: a signatory that ignores the anchor would sign
    /// lotusd ADR 003 preimages while the chain enforces lotusd ADR 004, silently
    /// producing an invalid (and replayable) transaction.
    fn sign_input_chain_anchor<'tx>(
        &self,
        ecc: &dyn Ecc,
        input: UnsignedTxInput<'tx>,
        chain_anchor: [u8; 32],
    ) -> Result<()> {
        let _ = (ecc, input, chain_anchor);
        Err(SignError::ChainAnchorRuleUnsupportedSignatory.into())
    }
}

fn _assert_obj_safe(_: &dyn Signatory) {}

pub struct P2PKHSignatory {
    pub seckey: SecKey,
    pub pubkey: PubKey,
    pub sig_hash_type: SigHashType,
}

impl Signatory for P2PKHSignatory {
    fn sign_input<'tx>(&self, ecc: &dyn Ecc, mut input: UnsignedTxInput<'tx>) -> Result<()> {
        let preimage = input.sighash_preimage(self.sig_hash_type, None)?;
        let sighash = Sha256d::digest(preimage.bytes).byte_array().clone();
        let sig = ecc.schnorr_sign(&self.seckey, sighash);
        let mut sig_flagged = BytesMut::new();
        sig_flagged.put_bytes(sig);
        sig_flagged.put_slice(&[self.sig_hash_type.to_u32() as u8]);
        *input.input_script_mut() = Script::p2pkh_spend(&self.pubkey, sig_flagged.freeze());
        Ok(())
    }

    fn sign_input_chain_anchor<'tx>(
        &self,
        ecc: &dyn Ecc,
        mut input: UnsignedTxInput<'tx>,
        chain_anchor: [u8; 32],
    ) -> Result<()> {
        let preimage =
            input.sighash_preimage_chain_anchor(self.sig_hash_type, None, chain_anchor)?;
        let sighash = Sha256d::digest(preimage.bytes).byte_array().clone();
        let sig = ecc.schnorr_sign(&self.seckey, sighash);
        let mut sig_flagged = BytesMut::new();
        sig_flagged.put_bytes(sig);
        sig_flagged.put_slice(&[self.sig_hash_type.to_u32() as u8]);
        *input.input_script_mut() = Script::p2pkh_spend(&self.pubkey, sig_flagged.freeze());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        ecc::{DummyEcc, Ecc, PubKey, SecKey},
        BitcoinSuiteError, Hashed, OutPoint, P2PKHSignatory, Script, SequenceNo, ShaRmd160,
        SigHashType, SignData, SignError, SignField, Signatory, TxInput, TxOutput, UnhashedTx,
        UnsignedTx, UnsignedTxInput,
    };

    #[test]
    fn test_p2pkh_signatory() -> Result<(), Box<dyn std::error::Error>> {
        let outpoint = OutPoint::default();

        let ecc = DummyEcc;
        let seckey = SecKey::new_unchecked([1; 32]);
        let pubkey = PubKey::new_unchecked([2; 33]);
        let p2pkh_script = Script::p2pkh(&ShaRmd160::digest(pubkey.array().into()));

        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: outpoint,
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::OutputScript(p2pkh_script),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        let sig_hash_types = vec![
            SigHashType::ALL_BIP143,
            SigHashType::NONE_BIP143,
            SigHashType::SINGLE_BIP143,
            SigHashType::ALL_BIP143_ANYONECANPAY,
            SigHashType::NONE_BIP143_ANYONECANPAY,
            SigHashType::SINGLE_BIP143_ANYONECANPAY,
        ];
        for sig_hash_type in sig_hash_types {
            let signatory = P2PKHSignatory {
                seckey: seckey.clone(),
                pubkey,
                sig_hash_type,
            };
            let mut unsigned_tx = UnsignedTx::new_dummy(tx.clone());
            signatory.sign_input(&ecc, unsigned_tx.input_at(0)).unwrap();
            let input = &unsigned_tx.tx().inputs[0];
            let expected_script = Script::from_slice(
                &[
                    [65].as_ref(),
                    &[0; 64],
                    &[sig_hash_type.to_u32() as u8],
                    &[33],
                    &[2; 33],
                ]
                .concat(),
            );
            assert_eq!(input.script, expected_script)
        }
        Ok(())
    }

    /// A signatory that does not opt into lotusd ADR 004 keeps refusing it: the
    /// default trait method must not silently drop the anchor.
    struct NoChainAnchorSignatory;

    impl Signatory for NoChainAnchorSignatory {
        fn sign_input<'tx>(
            &self,
            _: &dyn Ecc,
            mut input: UnsignedTxInput<'tx>,
        ) -> crate::Result<()> {
            *input.input_script_mut() = Script::from_slice(&[0x51]);
            Ok(())
        }
    }

    /// lotusd ADR 004, rule 3 via the signatory: NONE and SINGLE are refused with
    /// the rule-naming error; ALL signs as usual (same script shape, just
    /// anchored preimages).
    #[test]
    fn test_p2pkh_signatory_chain_anchor() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{SignData, SignField, TxInput, TxOutput, UnhashedTx, UnsignedTx};

        let ecc = DummyEcc;
        let seckey = SecKey::new_unchecked([1; 32]);
        let pubkey = PubKey::new_unchecked([2; 33]);
        let anchor = [0xcd; 32];

        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![
                    SignField::Value(12345),
                    SignField::OutputScript(Script::from_slice(&[0x51])),
                ])),
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };

        // Refusals, with and without ANYONECANPAY.
        for sig_hash_type in [
            SigHashType::NONE_BIP143,
            SigHashType::SINGLE_BIP143,
            SigHashType::NONE_BIP143_ANYONECANPAY,
            SigHashType::SINGLE_BIP143_ANYONECANPAY,
        ] {
            let signatory = P2PKHSignatory {
                seckey: seckey.clone(),
                pubkey,
                sig_hash_type,
            };
            let mut unsigned_tx = UnsignedTx::new(tx.clone());
            match signatory.sign_input_chain_anchor(&ecc, unsigned_tx.input_at(0), anchor) {
                Err(BitcoinSuiteError::Sign(SignError::ChainAnchorRuleRefusedSigHashType(
                    refused,
                ))) => {
                    assert_eq!(refused, sig_hash_type);
                }
                result => panic!("Unexpected: {result:?}"),
            }
        }

        // ALL signs under the anchor with the usual P2PKH spend shape.
        let signatory = P2PKHSignatory {
            seckey: seckey.clone(),
            pubkey,
            sig_hash_type: SigHashType::ALL_BIP143.with_fork_value(crate::CHAIN_FORK_ID),
        };
        let mut unsigned_tx = UnsignedTx::new(tx.clone());
        signatory
            .sign_input_chain_anchor(&ecc, unsigned_tx.input_at(0), anchor)
            .unwrap();
        let input = &unsigned_tx.tx().inputs[0];
        let expected_script =
            Script::from_slice(&[[65].as_ref(), &[0; 64], &[0x41], &[33], &[2; 33]].concat());
        assert_eq!(input.script, expected_script);

        // The default trait method refuses for signatories without lotusd ADR 004
        // support.
        let mut unsigned_tx = UnsignedTx::new(tx);
        match NoChainAnchorSignatory.sign_input_chain_anchor(&ecc, unsigned_tx.input_at(0), anchor)
        {
            Err(BitcoinSuiteError::Sign(SignError::ChainAnchorRuleUnsupportedSignatory)) => {}
            result => panic!("Unexpected: {result:?}"),
        }
        Ok(())
    }
}
