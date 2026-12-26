use std::collections::BTreeSet;

use bitcoin::{
    Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime, sighash::SighashCache, transaction::Version,
};

use super::{
    LtcError, LtcVariant, P2WPKH_WITNESS_WEIGHT, SignInput, SignerKey, dust_limit,
    sign::segwit_sighash, vsize_bound,
};

/// Builds the transaction that sweeps treasury outputs to the cold address, and returns the
/// digests to sign with the treasury key.
///
/// `inputs` are treasury outpoints with their verified values, each paying `treasury`. The one
/// output pays `cold` their total less the fee rate over the transaction's largest possible size.
pub fn build_withdrawal(
    inputs: &[(OutPoint, u64)],
    treasury: &Script,
    cold: &Script,
    feerate_kvb: u64,
) -> Result<(Transaction, LtcVariant), LtcError> {
    let distinct: BTreeSet<&OutPoint> = inputs.iter().map(|(outpoint, _)| outpoint).collect();
    if inputs.is_empty() || distinct.len() != inputs.len() {
        return Err(LtcError::Inputs);
    }
    let total = inputs
        .iter()
        .try_fold(0u64, |total, (_, value)| total.checked_add(*value))
        .ok_or(LtcError::ValueOverflow)?;
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|(outpoint, _)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: cold.to_owned(),
        }],
    };
    let vsize = vsize_bound(&tx, &vec![P2WPKH_WITNESS_WEIGHT; inputs.len()]);
    let by_rate = (u128::from(vsize) * u128::from(feerate_kvb)).div_ceil(1000);
    let miner_fee = u64::try_from(by_rate).unwrap_or(u64::MAX);
    let value = total
        .checked_sub(miner_fee)
        .filter(|value| *value >= dust_limit(cold))
        .ok_or(LtcError::Dust(0))?;
    tx.output[0].value = Amount::from_sat(value);

    let mut cache = SighashCache::new(&tx);
    let signed_inputs = inputs
        .iter()
        .enumerate()
        .map(|(index, (_, value))| {
            Ok(SignInput {
                index,
                sighash: segwit_sighash(&mut cache, index, treasury, *value)?,
                key: SignerKey::Treasury,
            })
        })
        .collect::<Result<_, LtcError>>()?;
    let variant = LtcVariant {
        txid: tx.compute_txid(),
        miner_fee,
        vsize_bound: vsize,
        scroll_inputs: Vec::new(),
        signed_inputs,
    };
    Ok((tx, variant))
}

#[cfg(test)]
mod tests {
    use bitcoin::{PubkeyHash, Txid, WScriptHash, hashes::Hash};

    use super::*;
    use crate::ltc::{fixtures, p2wpkh_script, p2wpkh_sighash, set_p2wpkh_witness};

    const FEERATE_KVB: u64 = 10_000;

    fn treasury() -> ScriptBuf {
        p2wpkh_script(&fixtures::public_key(&fixtures::TREASURY_KEY))
    }

    fn cold() -> ScriptBuf {
        ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([0xc0; 32]))
    }

    fn outpoint(seed: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([seed; 32]),
            vout,
        }
    }

    fn sample() -> Vec<(OutPoint, u64)> {
        vec![
            (outpoint(0xe1, 1), 60_000_000),
            (outpoint(0xe2, 0), 1_000_000),
        ]
    }

    fn build(
        inputs: &[(OutPoint, u64)],
        cold: &Script,
    ) -> Result<(Transaction, LtcVariant), LtcError> {
        build_withdrawal(inputs, &treasury(), cold, FEERATE_KVB)
    }

    #[test]
    fn sweeps_the_inputs_to_cold_less_the_fee_rate() {
        let inputs = sample();
        let (tx, variant) = build(&inputs, &cold()).expect("sample withdrawal");

        assert_eq!(tx.version, Version::TWO);
        assert_eq!(tx.lock_time, LockTime::ZERO);
        let spent: Vec<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
        assert_eq!(spent, [inputs[0].0, inputs[1].0]);
        for input in &tx.input {
            assert_eq!(input.sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
            assert!(input.script_sig.is_empty() && input.witness.is_empty());
        }
        // 135 base bytes, the segwit marker and flag, and two 108 WU witnesses.
        assert_eq!(variant.vsize_bound, 190);
        assert_eq!(variant.miner_fee, 1_900);
        assert_eq!(
            tx.output,
            [TxOut {
                value: Amount::from_sat(61_000_000 - 1_900),
                script_pubkey: cold(),
            }]
        );
        let pubkey = fixtures::public_key(&fixtures::TREASURY_KEY);
        let sign = |index: usize| SignInput {
            index,
            sighash: p2wpkh_sighash(&tx, index, &pubkey, inputs[index].1).expect("input exists"),
            key: SignerKey::Treasury,
        };
        assert_eq!(
            variant,
            LtcVariant {
                txid: tx.compute_txid(),
                miner_fee: 1_900,
                vsize_bound: 190,
                scroll_inputs: Vec::new(),
                signed_inputs: vec![sign(0), sign(1)],
            }
        );
    }

    #[test]
    fn rounds_the_fee_up() {
        let (_, variant) =
            build_withdrawal(&sample(), &treasury(), &cold(), 1_001).expect("withdrawal");
        assert_eq!(variant.miner_fee, 191);
    }

    #[test]
    fn signatures_over_the_returned_digests_verify_and_fit_the_bound() {
        let inputs = sample();
        let (mut tx, variant) = build(&inputs, &cold()).expect("sample withdrawal");
        let pubkey = fixtures::public_key(&fixtures::TREASURY_KEY);
        for input in &variant.signed_inputs {
            let sig = fixtures::sign(&fixtures::TREASURY_KEY, &input.sighash);
            set_p2wpkh_witness(&mut tx, input.index, &sig, &pubkey).expect("input exists");
        }
        for (index, (_, value)) in inputs.iter().enumerate() {
            let prevout = TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: treasury(),
            };
            fixtures::verify_p2wpkh_input(&tx, index, &prevout).expect("treasury signature");
        }
        assert_eq!(tx.compute_txid(), variant.txid);
        assert!(tx.vsize() as u64 <= variant.vsize_bound);
    }

    #[test]
    fn rejects_no_inputs() {
        assert_eq!(build(&[], &cold()), Err(LtcError::Inputs));
    }

    #[test]
    fn rejects_a_repeated_input() {
        let inputs = [sample()[0], sample()[0]];
        assert_eq!(build(&inputs, &cold()), Err(LtcError::Inputs));
    }

    #[test]
    fn rejects_inputs_whose_total_overflows() {
        let inputs = [(outpoint(0xe1, 0), u64::MAX), (outpoint(0xe2, 0), 1)];
        assert_eq!(build(&inputs, &cold()), Err(LtcError::ValueOverflow));
    }

    #[test]
    fn rejects_an_output_below_the_dust_for_its_script() {
        let p2pkh = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0xc1; 20]));
        for (cold, dust) in [(cold(), 3_300), (p2pkh, 5_460)] {
            let (_, variant) = build(&[(outpoint(0xe1, 0), 1_000_000)], &cold).expect("withdrawal");
            let at_dust = [(outpoint(0xe1, 0), variant.miner_fee + dust)];
            let (tx, _) = build(&at_dust, &cold).expect("output at dust");
            assert_eq!(tx.output[0].value, Amount::from_sat(dust));
            let below = [(outpoint(0xe1, 0), variant.miner_fee + dust - 1)];
            assert_eq!(build(&below, &cold), Err(LtcError::Dust(0)));
        }
    }

    #[test]
    fn rejects_a_fee_above_the_inputs() {
        assert_eq!(
            build_withdrawal(&sample(), &treasury(), &cold(), u64::MAX),
            Err(LtcError::Dust(0))
        );
    }

    #[test]
    fn rejects_a_treasury_that_is_not_p2wpkh() {
        assert_eq!(
            build_withdrawal(&sample(), &cold(), &cold(), FEERATE_KVB),
            Err(LtcError::NotP2wpkh)
        );
    }
}
