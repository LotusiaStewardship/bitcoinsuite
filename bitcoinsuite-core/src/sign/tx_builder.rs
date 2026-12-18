use crate::{
    ecc::{DummyEcc, Ecc},
    BitcoinCode, BitcoinSuiteError, Hashed, Script, ShaRmd160, SignError, Signatory, TxInput,
    TxOutput, UnhashedTx, UnsignedTx,
};

use crate::sign::error::Result;

/// The split marker output value: -2 satoshis (lotusd ADR 004, rule 1; matches
/// `SPLIT_MARKER_VALUE` in lotusd's `src/consensus/split_marker.h`). The
/// value is -2 and not -1 because null TxOut values are -1. It is excluded
/// from all output and fee value sums, matching lotusd's `GetValueOut`.
pub const SPLIT_MARKER_VALUE: i64 = -2;

/// The split marker scriptPubKey: the fixed 25-byte P2PKH script
/// `OP_DUP OP_HASH160 <payload> OP_EQUALVERIFY OP_CHECKSIG`, where the
/// payload is HASH160 of the chain's split block marker string (lotusd ADR 004).
pub const SPLIT_MARKER_SCRIPT_HEX: &str = "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac";

/// The HASH160 payload carried by the split marker scriptPubKey.
pub const SPLIT_MARKER_PAYLOAD_HEX: &str = "3cef0aa1e78a891f8aa34e08831605e085fbc674";

static SPLIT_MARKER_SCRIPT: once_cell::sync::Lazy<Script> = once_cell::sync::Lazy::new(|| {
    Script::p2pkh(&ShaRmd160::from_hex(SPLIT_MARKER_PAYLOAD_HEX).expect("valid marker payload"))
});

/// The fixed split marker scriptPubKey (lotusd ADR 004, rule 1).
pub fn split_marker_script() -> Script {
    SPLIT_MARKER_SCRIPT.clone()
}

/// Whether `script` is the split marker scriptPubKey. The marker script may
/// only appear as the last output of a transaction, carrying exactly
/// [`SPLIT_MARKER_VALUE`].
pub fn is_split_marker_script(script: &Script) -> bool {
    script == &*SPLIT_MARKER_SCRIPT
}

/// Whether `output` is a split marker output: the marker script with exactly
/// [`SPLIT_MARKER_VALUE`] satoshis. Marker outputs are excluded from value
/// sums (matching lotusd's `GetValueOut` skip) and are never coins.
pub fn is_split_marker_output(output: &TxOutput) -> bool {
    is_split_marker_script(&output.script) && output.value == SPLIT_MARKER_VALUE
}

#[derive(Default)]
pub struct TxBuilder {
    pub version: i32,
    pub inputs: Vec<TxBuilderInput>,
    pub outputs: Vec<TxBuilderOutput>,
    pub lock_time: u32,
}

pub struct TxBuilderInput {
    input: TxInput,
    signatory: Option<Box<dyn Signatory>>,
}

pub enum TxBuilderOutput {
    Fixed(TxOutput),
    Leftover(Script),
    /// lotusd ADR 004, rule 1: the split marker (value [`SPLIT_MARKER_VALUE`],
    /// script [`split_marker_script`]). Appended as the LAST output; a
    /// marker anywhere else is refused with [`SignError::SplitMarkerInvalid`]
    /// (matching lotusd's `bad-txns-split-marker` shape rule). Excluded from
    /// output and fee value sums.
    SplitMarker,
}

impl TxBuilderOutput {
    /// The lotusd ADR 004 split marker output, appended as the LAST output.
    pub fn split_marker() -> Self {
        TxBuilderOutput::SplitMarker
    }
}

impl TxBuilder {
    pub fn from_tx(tx: UnhashedTx) -> Self {
        TxBuilder {
            version: tx.version,
            inputs: tx
                .inputs
                .into_iter()
                .map(TxBuilderInput::from_input)
                .collect(),
            outputs: tx.outputs.into_iter().map(TxBuilderOutput::Fixed).collect(),
            lock_time: tx.lock_time,
        }
    }

    fn input_sum(&self) -> Option<i64> {
        let mut input_sum = 0;
        for builder_input in &self.inputs {
            match &builder_input.input.sign_data {
                Some(sign_data) => match sign_data.find_value() {
                    Ok(value) => input_sum += value,
                    Err(SignError::MissingValue) => return None,
                    _ => unreachable!(),
                },
                None => return None,
            }
        }
        Some(input_sum)
    }

    fn prepare_outputs(
        builder_outputs: Vec<TxBuilderOutput>,
    ) -> Result<(i64, Option<usize>, Vec<TxOutput>)> {
        let mut fixed_output_sum = 0;
        let mut leftover_idx = None;
        let mut outputs = Vec::with_capacity(builder_outputs.len());
        for (output_idx, builder_output) in builder_outputs.into_iter().enumerate() {
            match builder_output {
                TxBuilderOutput::Fixed(output) => {
                    // A negative value is outside the money range: lotusd's
                    // CheckTransactionCommon refuses every negative output
                    // whose script is not the marker script
                    // (`bad-txns-vout-negative`). The marker itself is the
                    // only negative output accepted here; a marker script
                    // with any other value falls through to the shape rules
                    // below, which refuse it with SplitMarkerInvalid.
                    if output.value < 0 && !is_split_marker_script(&output.script) {
                        return Err(SignError::NegativeOutputValue(output.value));
                    }
                    // The split marker (lotusd ADR 004, rule 1) carries -2
                    // satoshis, outside the money range: it is excluded from
                    // the value sum, matching lotusd's GetValueOut skip.
                    if !is_split_marker_output(&output) {
                        fixed_output_sum += output.value;
                    }
                    outputs.push(output);
                }
                TxBuilderOutput::Leftover(script) => {
                    if leftover_idx.is_some() {
                        return Err(SignError::MultipleLeftover);
                    }
                    leftover_idx = Some(output_idx);
                    outputs.push(TxOutput { value: 0, script })
                }
                TxBuilderOutput::SplitMarker => {
                    outputs.push(TxOutput {
                        value: SPLIT_MARKER_VALUE,
                        script: split_marker_script(),
                    });
                }
            }
        }
        // lotusd ADR 004, rule 1 shape rules (lotusd's CheckTransactionCommon):
        // the marker script may appear only as the last output, carrying
        // exactly SPLIT_MARKER_VALUE.
        if let Some(marker_idx) = outputs
            .iter()
            .rposition(|output| is_split_marker_script(&output.script))
        {
            if marker_idx != outputs.len() - 1 || !is_split_marker_output(&outputs[marker_idx]) {
                return Err(SignError::SplitMarkerInvalid);
            }
            // No second marker anywhere before the last output.
            if outputs[..marker_idx]
                .iter()
                .any(|output| is_split_marker_script(&output.script))
            {
                return Err(SignError::SplitMarkerInvalid);
            }
        }
        Ok((fixed_output_sum, leftover_idx, outputs))
    }

    /// Sign without the lotusd ADR 004 chain anchor rules (lotusd ADR 003 behavior).
    pub fn sign(
        self,
        ecc: &dyn Ecc,
        fee_per_kb: i64,
        dust_limit: i64,
    ) -> std::result::Result<UnhashedTx, BitcoinSuiteError> {
        self.sign_impl(ecc, fee_per_kb, dust_limit, None)
    }

    /// Sign under the lotusd ADR 004 chain anchor rules: `chain_anchor` (the
    /// validating chain's block hash at the anchor height, raw bytes,
    /// internal byte order) is appended to every preimage (rule 2) and base
    /// sighash types NONE / SINGLE are refused (rule 3). Every signatory in
    /// the builder must support lotusd ADR 004, or signing fails with
    /// [`SignError::ChainAnchorRuleUnsupportedSignatory`] — the anchor is never
    /// silently dropped.
    pub fn sign_with_chain_anchor(
        self,
        ecc: &dyn Ecc,
        fee_per_kb: i64,
        dust_limit: i64,
        chain_anchor: [u8; 32],
    ) -> std::result::Result<UnhashedTx, BitcoinSuiteError> {
        self.sign_impl(ecc, fee_per_kb, dust_limit, Some(chain_anchor))
    }

    fn sign_input_at(
        signatory: &Option<Box<dyn Signatory>>,
        ecc: &dyn Ecc,
        unsigned_tx: &mut UnsignedTx,
        input_idx: usize,
        chain_anchor: Option<[u8; 32]>,
    ) -> std::result::Result<(), BitcoinSuiteError> {
        match (signatory, chain_anchor) {
            (Some(signatory), Some(chain_anchor)) => signatory.sign_input_chain_anchor(
                ecc,
                unsigned_tx.input_at(input_idx),
                chain_anchor,
            ),
            (Some(signatory), None) => signatory.sign_input(ecc, unsigned_tx.input_at(input_idx)),
            (None, _) => Ok(()),
        }
    }

    fn sign_impl(
        self,
        ecc: &dyn Ecc,
        fee_per_kb: i64,
        dust_limit: i64,
        chain_anchor: Option<[u8; 32]>,
    ) -> std::result::Result<UnhashedTx, BitcoinSuiteError> {
        let input_sum = self.input_sum();
        let (inputs, signatories): (Vec<_>, Vec<_>) = self
            .inputs
            .into_iter()
            .map(|input| (input.input, input.signatory))
            .unzip();
        let (fixed_output_sum, leftover_idx, mut outputs) = Self::prepare_outputs(self.outputs)?;
        // If we have a leftover output, we need to measure the tx size and adjust the outputs
        if let Some(leftover_idx) = leftover_idx {
            let input_sum = match input_sum {
                Some(input_sum) => input_sum,
                None => return Err(SignError::MissingValue.into()),
            };
            let mut dummy_unsigned_tx = UnsignedTx::new_dummy(UnhashedTx {
                version: self.version,
                inputs: inputs.clone(),
                outputs,
                lock_time: self.lock_time,
            });
            for (input_idx, signatory) in signatories.iter().enumerate() {
                Self::sign_input_at(
                    signatory,
                    &DummyEcc,
                    &mut dummy_unsigned_tx,
                    input_idx,
                    chain_anchor,
                )?;
            }
            let mut tx_size = dummy_unsigned_tx.tx().ser().len();
            let mut tx_fee = tx_size as i64 * fee_per_kb / 1000;
            let mut new_outputs = dummy_unsigned_tx.into_tx().outputs;
            // inputs cannot pay for a dust leftover -> remove
            let leftover_value = input_sum - (fixed_output_sum + tx_fee);
            if leftover_value < dust_limit {
                let output = new_outputs.remove(leftover_idx);
                tx_size -= output.ser().len();
                tx_fee = tx_size as i64 * fee_per_kb / 1000;
            } else {
                new_outputs[leftover_idx].value = leftover_value;
            }
            if input_sum < fixed_output_sum + tx_fee {
                return Err(SignError::InsufficientInputsForFee {
                    input_sum,
                    max_fee: input_sum - fixed_output_sum,
                    required_fee: tx_fee,
                }
                .into());
            }
            outputs = new_outputs;
        }
        let mut unsigned_tx = UnsignedTx::new(UnhashedTx {
            version: self.version,
            inputs,
            outputs,
            lock_time: self.lock_time,
        });
        for (input_idx, signatory) in signatories.iter().enumerate() {
            Self::sign_input_at(signatory, ecc, &mut unsigned_tx, input_idx, chain_anchor)?;
        }
        Ok(unsigned_tx.into_tx())
    }
}

impl TxBuilderInput {
    pub fn new(input: TxInput, signatory: Box<dyn Signatory>) -> Self {
        TxBuilderInput {
            input,
            signatory: Some(signatory),
        }
    }

    pub fn from_input(input: TxInput) -> Self {
        TxBuilderInput {
            input,
            signatory: None,
        }
    }

    pub fn signatory(&self) -> &Option<Box<dyn Signatory>> {
        &self.signatory
    }

    pub fn signatory_mut(&mut self) -> &mut Option<Box<dyn Signatory>> {
        &mut self.signatory
    }

    pub fn input(&self) -> &TxInput {
        &self.input
    }

    pub fn input_mut(&mut self) -> &mut TxInput {
        &mut self.input
    }
}

#[cfg(test)]
mod tests {
    use crate::sign::tx_builder::{
        is_split_marker_output, split_marker_script, SPLIT_MARKER_SCRIPT_HEX, SPLIT_MARKER_VALUE,
    };
    use crate::{
        ecc::{DummyEcc, Ecc},
        BitcoinCode, BitcoinSuiteError, OutPoint, P2PKHSignatory, Result, Script, SequenceNo,
        ShaRmd160, SigHashType, SignData, SignError, SignField, Signatory, TxBuilder,
        TxBuilderInput, TxBuilderOutput, TxInput, TxOutput, UnhashedTx, UnsignedTxInput,
    };

    pub struct ConstSignatory(Script);
    impl Signatory for ConstSignatory {
        fn sign_input<'tx>(&self, _: &dyn Ecc, mut input: UnsignedTxInput<'tx>) -> Result<()> {
            *input.input_script_mut() = self.0.clone();
            Ok(())
        }
    }

    #[test]
    fn test_sign() -> Result<()> {
        let tx = UnhashedTx {
            version: 1,
            inputs: vec![TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: None,
            }],
            outputs: vec![TxOutput::default()],
            lock_time: 0,
        };
        {
            // No leftover
            let mut tx_builder = TxBuilder::from_tx(tx.clone());
            let script = Script::from_slice(&[0x01, 0x51]);
            *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
            let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
            assert_eq!(signed_tx.inputs[0].script, script);
            assert_eq!(signed_tx.outputs, vec![TxOutput::default()]);
        }
        {
            // Leftover
            let mut tx = tx.clone();
            tx.inputs[0].sign_data = Some(SignData::new(vec![SignField::Value(10000)]));
            tx.outputs[0].value = 2000;
            let mut tx_builder = TxBuilder::from_tx(tx);
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script.clone()));
            let script = Script::from_slice(&[0; 8]);
            *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
            let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
            let tx_size = signed_tx.ser().len();
            assert_eq!(tx_size, 100);
            assert_eq!(signed_tx.inputs[0].script, script);
            assert_eq!(
                signed_tx.outputs,
                vec![
                    TxOutput {
                        value: 2000,
                        script: Script::from_slice(&[]),
                    },
                    TxOutput {
                        value: 8000 - tx_size as i64,
                        script: leftover_script,
                    },
                ]
            );
        }
        {
            // Leftover = dust
            let mut tx = tx.clone();
            tx.inputs[0].sign_data = Some(SignData::new(vec![SignField::Value(10000)]));
            tx.outputs[0].value = 9400;
            let mut tx_builder = TxBuilder::from_tx(tx);
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script.clone()));
            let script = Script::from_slice(&[0; 8]);
            *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
            let signed_tx = tx_builder.sign(&DummyEcc, 1000, 500)?;
            let tx_size = signed_tx.ser().len();
            assert_eq!(tx_size, 100);
            assert_eq!(signed_tx.inputs[0].script, script);
            assert_eq!(
                signed_tx.outputs,
                vec![
                    TxOutput {
                        value: 9400,
                        script: Script::from_slice(&[]),
                    },
                    TxOutput {
                        value: 500,
                        script: leftover_script,
                    },
                ]
            );
        }
        {
            // Leftover < dust
            let mut tx = tx.clone();
            tx.inputs[0].sign_data = Some(SignData::new(vec![SignField::Value(10000)]));
            tx.outputs[0].value = 9401;
            let mut tx_builder = TxBuilder::from_tx(tx);
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script));
            let script = Script::from_slice(&[0; 8]);
            *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
            let signed_tx = tx_builder.sign(&DummyEcc, 1000, 500)?;
            let tx_size = signed_tx.ser().len();
            assert_eq!(tx_size, 68);
            assert_eq!(signed_tx.inputs[0].script, script);
            assert_eq!(
                signed_tx.outputs,
                vec![TxOutput {
                    value: 9401,
                    script: Script::from_slice(&[]),
                },]
            );
        }
        {
            // Error: missing value
            let mut tx_builder = TxBuilder::from_tx(tx.clone());
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script));
            match tx_builder.sign(&DummyEcc, 1000, 546) {
                Err(BitcoinSuiteError::Sign(SignError::MissingValue)) => {}
                result => panic!("Unexpected: {result:?}"),
            }
        }
        {
            // Error: insufficient inputs for fee
            let mut tx = tx.clone();
            tx.inputs[0].sign_data = Some(SignData::new(vec![SignField::Value(1000)]));
            tx.outputs[0].value = 999;
            let mut tx_builder = TxBuilder::from_tx(tx);
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script));
            let script = Script::from_slice(&[0; 8]);
            *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script)));
            match tx_builder.sign(&DummyEcc, 1000, 500) {
                Err(BitcoinSuiteError::Sign(SignError::InsufficientInputsForFee {
                    input_sum: 1000,
                    required_fee: 68,
                    max_fee: 1,
                })) => {}
                result => panic!("Unexpected: {result:?}"),
            }
        }
        {
            // Error: multiple leftover
            let mut tx = tx;
            tx.inputs[0].sign_data = Some(SignData::new(vec![SignField::Value(10000)]));
            tx.outputs[0].value = 2000;
            let mut tx_builder = TxBuilder::from_tx(tx);
            let leftover_script = Script::from_slice(&[52]).to_p2sh();
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script.clone()));
            tx_builder
                .outputs
                .push(TxBuilderOutput::Leftover(leftover_script));
            match tx_builder.sign(&DummyEcc, 1000, 546) {
                Err(BitcoinSuiteError::Sign(SignError::MultipleLeftover)) => {}
                result => panic!("Unexpected: {result:?}"),
            }
        }
        Ok(())
    }

    /// lotusd ADR 004, rule 1: the builder appends the split marker (-2 satoshis,
    /// fixed script) as the LAST output, excludes it from output and fee
    /// value sums (matching lotusd's GetValueOut skip), and refuses a marker
    /// anywhere but last.
    #[test]
    fn test_sign_split_marker() -> Result<()> {
        // Marker last, excluded from the leftover math: input 10000,
        // fixed 2000, leftover, marker (-2, not counted);
        // leftover = 10000 - 2000 - fee.
        let mut tx_builder = TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![SignField::Value(10000)])),
            })],
            outputs: vec![
                TxBuilderOutput::Fixed(TxOutput {
                    value: 2000,
                    script: Script::from_slice(&[0x51]),
                }),
                TxBuilderOutput::Leftover(Script::from_slice(&[52]).to_p2sh()),
                TxBuilderOutput::SplitMarker,
            ],
            lock_time: 0,
        };
        let script = Script::from_slice(&[0; 8]);
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
        let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
        let tx_size = signed_tx.ser().len();
        let leftover_value = 10000 - 2000 - (tx_size as i64 * 1000 / 1000);
        assert_eq!(signed_tx.outputs.len(), 3);
        assert_eq!(signed_tx.outputs[0].value, 2000);
        assert_eq!(signed_tx.outputs[1].value, leftover_value);
        // The marker is the last output, never a leftover target and not in
        // any sum.
        assert_eq!(signed_tx.outputs[2].value, SPLIT_MARKER_VALUE);
        assert!(is_split_marker_output(&signed_tx.outputs[2]));
        assert_eq!(signed_tx.outputs[2].script.hex(), SPLIT_MARKER_SCRIPT_HEX);
        assert_ne!(signed_tx.outputs[1].value, SPLIT_MARKER_VALUE);

        // A marker-shaped Fixed output is skipped from the sum too.
        let mut tx_builder = TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![SignField::Value(10000)])),
            })],
            outputs: vec![
                TxBuilderOutput::Fixed(TxOutput {
                    value: 2000,
                    script: Script::from_slice(&[0x51]),
                }),
                TxBuilderOutput::Fixed(TxOutput {
                    value: SPLIT_MARKER_VALUE,
                    script: split_marker_script(),
                }),
            ],
            lock_time: 0,
        };
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
        let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
        assert_eq!(signed_tx.outputs[1].value, SPLIT_MARKER_VALUE);
        assert!(is_split_marker_output(&signed_tx.outputs[1]));

        Ok(())
    }

    /// lotusd ADR 004, rule 1: a marker anywhere but last is refused (lotusd's
    /// `bad-txns-split-marker` shape rule), as is a marker script with a
    /// value other than -2.
    #[test]
    fn test_sign_split_marker_invalid() -> Result<()> {
        let input = TxInput {
            prev_out: OutPoint::default(),
            script: Script::default(),
            sequence: SequenceNo::finalized(),
            sign_data: Some(SignData::new(vec![SignField::Value(10000)])),
        };
        let mk_builder = |outputs: Vec<TxBuilderOutput>| TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(input.clone())],
            outputs,
            lock_time: 0,
        };

        // Marker before a fixed output.
        match mk_builder(vec![
            TxBuilderOutput::SplitMarker,
            TxBuilderOutput::Fixed(TxOutput {
                value: 2000,
                script: Script::from_slice(&[0x51]),
            }),
        ])
        .sign(&DummyEcc, 1000, 546)
        {
            Err(BitcoinSuiteError::Sign(SignError::SplitMarkerInvalid)) => {}
            result => panic!("Unexpected: {result:?}"),
        }

        // Marker before a leftover output.
        match mk_builder(vec![
            TxBuilderOutput::Fixed(TxOutput {
                value: 2000,
                script: Script::from_slice(&[0x51]),
            }),
            TxBuilderOutput::SplitMarker,
            TxBuilderOutput::Leftover(Script::from_slice(&[52]).to_p2sh()),
        ])
        .sign(&DummyEcc, 1000, 546)
        {
            Err(BitcoinSuiteError::Sign(SignError::SplitMarkerInvalid)) => {}
            result => panic!("Unexpected: {result:?}"),
        }

        // Marker script with a value other than -2, even at the last spot.
        match mk_builder(vec![TxBuilderOutput::Fixed(TxOutput {
            value: -1,
            script: split_marker_script(),
        })])
        .sign(&DummyEcc, 1000, 546)
        {
            Err(BitcoinSuiteError::Sign(SignError::SplitMarkerInvalid)) => {}
            result => panic!("Unexpected: {result:?}"),
        }

        // Two markers: the first cannot be last.
        match mk_builder(vec![
            TxBuilderOutput::SplitMarker,
            TxBuilderOutput::SplitMarker,
        ])
        .sign(&DummyEcc, 1000, 546)
        {
            Err(BitcoinSuiteError::Sign(SignError::SplitMarkerInvalid)) => {}
            result => panic!("Unexpected: {result:?}"),
        }
        Ok(())
    }

    /// A const signatory that supports lotusd ADR 004 (same script either way).
    struct ConstChainAnchorSignatory(Script);
    impl Signatory for ConstChainAnchorSignatory {
        fn sign_input<'tx>(&self, _: &dyn Ecc, mut input: UnsignedTxInput<'tx>) -> Result<()> {
            *input.input_script_mut() = self.0.clone();
            Ok(())
        }
        fn sign_input_chain_anchor<'tx>(
            &self,
            _: &dyn Ecc,
            mut input: UnsignedTxInput<'tx>,
            _: [u8; 32],
        ) -> Result<()> {
            *input.input_script_mut() = self.0.clone();
            Ok(())
        }
    }

    fn chain_anchor_builder() -> TxBuilder {
        TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(TxInput {
                prev_out: OutPoint::default(),
                script: Script::default(),
                sequence: SequenceNo::finalized(),
                sign_data: Some(SignData::new(vec![SignField::Value(10000)])),
            })],
            outputs: vec![
                TxBuilderOutput::Fixed(TxOutput {
                    value: 2000,
                    script: Script::from_slice(&[0x51]),
                }),
                TxBuilderOutput::SplitMarker,
            ],
            lock_time: 0,
        }
    }

    /// sign_with_chain_anchor signs the anchored transaction (marker stays last, sums
    /// unchanged); a signatory without lotusd ADR 004 support refuses rather than
    /// silently dropping the anchor.
    #[test]
    fn test_sign_with_chain_anchor() -> Result<()> {
        // lotusd ADR 004-capable signatory: signs, marker last.
        let mut tx_builder = chain_anchor_builder();
        let script = Script::from_slice(&[0; 8]);
        *tx_builder.inputs[0].signatory_mut() =
            Some(Box::new(ConstChainAnchorSignatory(script.clone())));
        let signed_tx = tx_builder.sign_with_chain_anchor(&DummyEcc, 1000, 546, [0xab; 32])?;
        assert_eq!(signed_tx.inputs[0].script, script);
        assert_eq!(signed_tx.outputs.len(), 2);
        assert_eq!(signed_tx.outputs[1].value, SPLIT_MARKER_VALUE);
        assert!(is_split_marker_output(&signed_tx.outputs[1]));

        // Signatory without lotusd ADR 004 support: refused, not silently signed
        // without the anchor.
        let mut tx_builder = chain_anchor_builder();
        *tx_builder.inputs[0].signatory_mut() =
            Some(Box::new(ConstSignatory(Script::from_slice(&[0; 8]))));
        match tx_builder.sign_with_chain_anchor(&DummyEcc, 1000, 546, [0xab; 32]) {
            Err(BitcoinSuiteError::Sign(SignError::ChainAnchorRuleUnsupportedSignatory)) => {}
            result => panic!("Unexpected: {result:?}"),
        }

        // NONE/SINGLE signatories are refused under lotusd ADR 004 (rule 3).
        let mut tx_builder = chain_anchor_builder();
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(P2PKHSignatory {
            seckey: crate::ecc::SecKey::new_unchecked([1; 32]),
            pubkey: crate::ecc::PubKey::new_unchecked([2; 33]),
            sig_hash_type: crate::SigHashType::NONE_BIP143,
        }));
        match tx_builder.sign_with_chain_anchor(&DummyEcc, 1000, 546, [0xab; 32]) {
            Err(BitcoinSuiteError::Sign(SignError::ChainAnchorRuleRefusedSigHashType(refused))) => {
                assert_eq!(refused, crate::SigHashType::NONE_BIP143);
            }
            result => panic!("Unexpected: {result:?}"),
        }

        // The plain sign() path is unchanged: an lotusd ADR 004-capable signatory
        // still signs without the anchor, and the marker stays last.
        let mut tx_builder = chain_anchor_builder();
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstChainAnchorSignatory(
            Script::from_slice(&[0; 8]),
        )));
        let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
        assert_eq!(signed_tx.outputs.len(), 2);
        assert_eq!(signed_tx.outputs[1].value, SPLIT_MARKER_VALUE);
        Ok(())
    }

    /// The builder refuses a negative value on any output whose script is
    /// not the marker script (lotusd's `bad-txns-vout-negative`), and keeps
    /// accepting the split marker (-2 on the exact marker script, last).
    #[test]
    fn test_sign_refuses_negative_output_value() -> Result<()> {
        let input = TxInput {
            prev_out: OutPoint::default(),
            script: Script::default(),
            sequence: SequenceNo::finalized(),
            sign_data: Some(SignData::new(vec![SignField::Value(10000)])),
        };
        let script = Script::from_slice(&[0; 8]);

        // A -1000 satoshi P2PKH output is refused at build time.
        let mut tx_builder = TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(input.clone())],
            outputs: vec![TxBuilderOutput::Fixed(TxOutput {
                value: -1000,
                script: Script::p2pkh(&ShaRmd160::new([0x04; 20])),
            })],
            lock_time: 0,
        };
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script.clone())));
        match tx_builder.sign(&DummyEcc, 1000, 546) {
            Err(BitcoinSuiteError::Sign(SignError::NegativeOutputValue(-1000))) => {}
            result => panic!("Unexpected: {result:?}"),
        }

        // The marker (-2, exact marker script, last) is accepted.
        let mut tx_builder = TxBuilder {
            version: 1,
            inputs: vec![TxBuilderInput::from_input(input)],
            outputs: vec![
                TxBuilderOutput::Fixed(TxOutput {
                    value: 2000,
                    script: Script::from_slice(&[0x51]),
                }),
                TxBuilderOutput::SplitMarker,
            ],
            lock_time: 0,
        };
        *tx_builder.inputs[0].signatory_mut() = Some(Box::new(ConstSignatory(script)));
        let signed_tx = tx_builder.sign(&DummyEcc, 1000, 546)?;
        assert_eq!(signed_tx.outputs.len(), 2);
        assert!(is_split_marker_output(&signed_tx.outputs[1]));
        Ok(())
    }
}
