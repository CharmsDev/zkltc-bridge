use std::collections::BTreeSet;

use bitcoin::{
    Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime, sighash::SighashCache, transaction::Version,
};

use super::{
    LtcError, LtcVariant, P2WPKH_WITNESS_WEIGHT, SignInput, SignerKey, dust_limit,
    sign::segwit_sighash, vsize_bound,
};

/// Builds the transaction that spends surviving deposit outputs back to the same deposit
/// script, and returns the digests to sign with the route's deposit key.
///
/// `inputs` are deposit outpoints with their verified values, each paying `deposit`. The one
/// output pays `deposit` their total less the fee rate over the transaction's largest possible
/// size. The spend conflicts with every signed lock that listed those inputs, so once this
/// transaction is final the old lock cannot confirm.
pub fn build_recovery(
    inputs: &[(OutPoint, u64)],
    deposit: &Script,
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
    let tx = Transaction {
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
            script_pubkey: deposit.to_owned(),
        }],
    };
    let vsize = vsize_bound(&tx, &vec![P2WPKH_WITNESS_WEIGHT; inputs.len()]);
    let by_rate = (u128::from(vsize) * u128::from(feerate_kvb)).div_ceil(1000);
    let miner_fee = u64::try_from(by_rate).unwrap_or(u64::MAX);
    finish_recovery(tx, inputs, deposit, miner_fee, total, vsize)
}

/// Rebuilds a recorded recovery sweep that pays `miner_fee`.
pub fn rebuild_recovery(
    inputs: &[(OutPoint, u64)],
    deposit: &Script,
    miner_fee: u64,
) -> Result<(Transaction, LtcVariant), LtcError> {
    let distinct: BTreeSet<&OutPoint> = inputs.iter().map(|(outpoint, _)| outpoint).collect();
    if inputs.is_empty() || distinct.len() != inputs.len() {
        return Err(LtcError::Inputs);
    }
    let total = inputs
        .iter()
        .try_fold(0u64, |total, (_, value)| total.checked_add(*value))
        .ok_or(LtcError::ValueOverflow)?;
    let tx = Transaction {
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
            script_pubkey: deposit.to_owned(),
        }],
    };
    let vsize = vsize_bound(&tx, &vec![P2WPKH_WITNESS_WEIGHT; inputs.len()]);
    finish_recovery(tx, inputs, deposit, miner_fee, total, vsize)
}

fn finish_recovery(
    mut tx: Transaction,
    inputs: &[(OutPoint, u64)],
    deposit: &Script,
    miner_fee: u64,
    total: u64,
    vsize: u64,
) -> Result<(Transaction, LtcVariant), LtcError> {
    let value = total
        .checked_sub(miner_fee)
        .filter(|value| *value >= dust_limit(deposit))
        .ok_or(LtcError::Dust(0))?;
    tx.output[0].value = Amount::from_sat(value);

    let mut cache = SighashCache::new(&tx);
    let signed_inputs = inputs
        .iter()
        .enumerate()
        .map(|(index, (_, value))| {
            Ok(SignInput {
                index,
                sighash: segwit_sighash(&mut cache, index, deposit, *value)?,
                key: SignerKey::Deposit,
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

/// Whether `tx` is a recovery sweep of `inputs` that pays `deposit` and nothing else.
pub fn check_recovery(
    inputs: &[(OutPoint, u64)],
    deposit: &Script,
    tx: &Transaction,
) -> Result<u64, LtcError> {
    if tx.version != Version::TWO {
        return Err(LtcError::TxVersion);
    }
    if tx.lock_time != LockTime::ZERO {
        return Err(LtcError::LockTime);
    }
    let distinct: BTreeSet<OutPoint> = inputs.iter().map(|(outpoint, _)| *outpoint).collect();
    if inputs.is_empty() || distinct.len() != inputs.len() {
        return Err(LtcError::Inputs);
    }
    let spent: BTreeSet<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
    if spent != distinct || tx.input.len() != inputs.len() {
        return Err(LtcError::Inputs);
    }
    for (index, input) in tx.input.iter().enumerate() {
        if input.sequence != Sequence::ENABLE_RBF_NO_LOCKTIME {
            return Err(LtcError::Sequence(index));
        }
        if !input.script_sig.is_empty() {
            return Err(LtcError::ScriptSig(index));
        }
    }
    let [output] = tx.output.as_slice() else {
        return Err(LtcError::OutputCount(tx.output.len()));
    };
    if output.script_pubkey != *deposit {
        return Err(LtcError::Output(0));
    }
    if output.value.to_sat() < dust_limit(deposit) {
        return Err(LtcError::Dust(0));
    }
    let total = inputs
        .iter()
        .try_fold(0u64, |total, (_, value)| total.checked_add(*value))
        .ok_or(LtcError::ValueOverflow)?;
    total
        .checked_sub(output.value.to_sat())
        .ok_or(LtcError::OutputsExceedInputs)
}

#[cfg(test)]
mod tests {
    use bitcoin::{OutPoint, Txid, hashes::Hash};

    use super::*;
    use crate::ltc::p2wpkh_script;

    fn deposit() -> ScriptBuf {
        p2wpkh_script(&[0x02; 33])
    }

    fn inputs() -> Vec<(OutPoint, u64)> {
        vec![
            (
                OutPoint::new(Txid::from_byte_array([0xd1; 32]), 0),
                60_000_000,
            ),
            (
                OutPoint::new(Txid::from_byte_array([0xd2; 32]), 1),
                45_000_000,
            ),
        ]
    }

    #[test]
    fn recovery_pays_the_deposit_script_and_conflicts_with_its_inputs() {
        let (tx, variant) = build_recovery(&inputs(), &deposit(), 10_000).unwrap();
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].script_pubkey, deposit());
        let fee = check_recovery(&inputs(), &deposit(), &tx).unwrap();
        assert_eq!(fee, variant.miner_fee);
        assert_eq!(
            tx.output[0].value.to_sat() + fee,
            inputs().iter().map(|(_, value)| value).sum::<u64>()
        );
        assert!(
            variant
                .signed_inputs
                .iter()
                .all(|input| input.key == SignerKey::Deposit)
        );
    }

    #[test]
    fn recovery_refuses_an_empty_or_duplicate_input_set() {
        assert_eq!(
            build_recovery(&[], &deposit(), 10_000).unwrap_err(),
            LtcError::Inputs
        );
        let dup = vec![inputs()[0], inputs()[0]];
        assert_eq!(
            build_recovery(&dup, &deposit(), 10_000).unwrap_err(),
            LtcError::Inputs
        );
    }
}
