use std::{
    collections::{BTreeMap, BTreeSet},
    iter,
};

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, absolute::LockTime,
    sighash::SighashCache, transaction::Version,
};
use charms_client::{
    NormalizedCharms, NormalizedSpell, Proof, V16, scrolls::SCROLLS_WITNESS_WEIGHT_UNITS,
    utxo_id_hash, utxo_tx::spell_commitment_op_return,
};
use charms_data::{Data, UtxoId, util};

use super::{
    LtcError, LtcVariant, P2WPKH_WITNESS_WEIGHT, SignInput, SignerKey, SpellPins, ZkltcApps,
    decode_tx, dust_limit, sign::segwit_sighash, tx::verified_spell, vsize_bound,
};

/// Positions of the zkLTC apps in a spell's sorted app list, which charm maps index by.
pub(super) const SCROLL_INDEX: u32 = 0;
pub(super) const TOKEN_INDEX: u32 = 1;

/// What the order allows a lock transaction to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockRules {
    /// The order's deposits: outpoint, verified value, and the P2WPKH script it pays.
    pub deposits: Vec<(OutPoint, u64, ScriptBuf)>,
    pub treasury: ScriptBuf,
    pub net: u64,
    pub fee: u64,
    /// The value of the treasury output whose charms beam to Ethereum.
    pub dust: u64,
    /// The order's fee not yet spent, before this lock's dust and miner fee.
    pub fee_remaining: u64,
    pub feerate_kvb: u64,
    /// The Ethereum placeholder the zkLTC beams to.
    pub placeholder: UtxoId,
    pub apps: ZkltcApps,
}

/// Checks a lock transaction and its off-chain spell against `rules`, and returns the digests
/// to sign with the order's deposit key.
///
/// The transaction spends exactly the deposits and pays, in order, `dust` to the treasury (the
/// zkLTC beams from it), `net` to a scroll, the rest of the fee less the miner fee to the
/// treasury, and the spell commitment. Neither `net` nor the rest is dust.
pub fn check_lock(
    rules: &LockRules,
    tx: &Transaction,
    spell: &[u8],
    pins: &SpellPins,
) -> Result<LtcVariant, LtcError> {
    check_header(tx)?;
    let deposits: BTreeMap<OutPoint, (u64, &ScriptBuf)> = rules
        .deposits
        .iter()
        .map(|(outpoint, value, script)| (*outpoint, (*value, script)))
        .collect();
    let mut inputs: Vec<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
    inputs.sort();
    if inputs.is_empty() || !inputs.iter().eq(deposits.keys()) {
        return Err(LtcError::Inputs);
    }

    let [first, scroll, rest, commitment] = tx.output.as_slice() else {
        return Err(LtcError::OutputCount(tx.output.len()));
    };
    if *first != pay(rules.dust, &rules.treasury) {
        return Err(LtcError::Output(0));
    }
    if !scroll.script_pubkey.is_p2tr() || scroll.value.to_sat() != rules.net {
        return Err(LtcError::Output(1));
    }
    if rules.net < dust_limit(&scroll.script_pubkey) {
        return Err(LtcError::Dust(1));
    }
    check_commitment(commitment, spell)?;

    let input_total = deposits.values().map(|(value, _)| u128::from(*value)).sum();
    let miner_fee = miner_fee(input_total, tx)?;
    let vsize = vsize_bound(tx, &vec![P2WPKH_WITNESS_WEIGHT; tx.input.len()]);
    let budget = rules.fee_remaining.saturating_sub(rules.dust);
    let miner_fee = capped_miner_fee(miner_fee, budget, vsize, rules.feerate_kvb)?;
    let fee_left = rules
        .fee
        .checked_sub(rules.dust)
        .and_then(|fee| fee.checked_sub(miner_fee));
    if rest.script_pubkey != rules.treasury || Some(rest.value.to_sat()) != fee_left {
        return Err(LtcError::Output(2));
    }
    if rest.value.to_sat() < dust_limit(&rules.treasury) {
        return Err(LtcError::Dust(2));
    }

    let carried = carried_spell(spell)?;
    check_apps(&carried, &rules.apps)?;
    let outs = vec![
        NormalizedCharms::from([(TOKEN_INDEX, Data::from(&rules.net))]),
        NormalizedCharms::from([(SCROLL_INDEX, Data::empty())]),
    ];
    if carried.tx.outs != outs {
        return Err(LtcError::SpellOuts);
    }
    if carried.tx.beamed_outs != Some(BTreeMap::from([(0, utxo_id_hash(&rules.placeholder))])) {
        return Err(LtcError::SpellBeams);
    }
    if carried.tx.scrolls != Some(BTreeSet::from([1])) {
        return Err(LtcError::SpellScrolls);
    }
    verified_spell(tx, Some(spell), pins)?;

    let mut cache = SighashCache::new(tx);
    let signed_inputs = tx
        .input
        .iter()
        .enumerate()
        .map(|(index, input)| {
            let (value, script) = deposits
                .get(&input.previous_output)
                .ok_or(LtcError::Inputs)?;
            Ok(SignInput {
                index,
                sighash: segwit_sighash(&mut cache, index, script, *value)?,
                key: SignerKey::Deposit,
            })
        })
        .collect::<Result<_, LtcError>>()?;
    Ok(LtcVariant {
        txid: tx.compute_txid(),
        miner_fee,
        vsize_bound: vsize,
        scroll_inputs: Vec::new(),
        signed_inputs,
    })
}

/// What the order allows an unlock transaction to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockRules {
    /// The treasury outpoint the order's zkLTC beamed to, and its verified value.
    pub anchor: (OutPoint, u64),
    pub treasury: ScriptBuf,
    /// The route's destination script.
    pub dest: ScriptBuf,
    pub gross: u64,
    pub net: u64,
    pub fee: u64,
    /// The order's fee not yet spent, before this unlock's miner fee.
    pub fee_remaining: u64,
    pub feerate_kvb: u64,
    pub apps: ZkltcApps,
    pub max_scroll_inputs: usize,
}

/// Checks an unlock transaction and its off-chain spell against `rules`, and returns the digest
/// to sign with the treasury key. `scroll_txs` holds the transaction that created each scroll
/// input, each once.
///
/// The transaction spends the anchor and then scrolls, and pays, in order, `net` to `dest`, the
/// anchor plus the fee less the miner fee to the treasury, optionally the scrolls' surplus to a
/// new scroll, and the spell commitment. Neither the payout nor the new scroll is dust. The spell
/// burns the zkLTC on the anchor.
pub fn check_unlock(
    rules: &UnlockRules,
    tx: &Transaction,
    spell: &[u8],
    scroll_txs: &[Vec<u8>],
    pins: &SpellPins,
) -> Result<LtcVariant, LtcError> {
    check_header(tx)?;
    let (anchor, anchor_value) = rules.anchor;
    let Some((first, scrolls)) = tx.input.split_first() else {
        return Err(LtcError::Inputs);
    };
    if first.previous_output != anchor {
        return Err(LtcError::Inputs);
    }
    if scrolls.is_empty() || scrolls.len() > rules.max_scroll_inputs {
        return Err(LtcError::ScrollInputCount(scrolls.len()));
    }
    let distinct: BTreeSet<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
    if distinct.len() != tx.input.len() {
        return Err(LtcError::Inputs);
    }
    let scroll_inputs: Vec<OutPoint> = scrolls.iter().map(|input| input.previous_output).collect();
    let scroll_total = scroll_total(&scroll_inputs, scroll_txs)?;

    let (payout, treasury, rest, commitment) = match tx.output.as_slice() {
        [payout, treasury, commitment] => (payout, treasury, None, commitment),
        [payout, treasury, rest, commitment] => (payout, treasury, Some(rest), commitment),
        outputs => return Err(LtcError::OutputCount(outputs.len())),
    };
    if *payout != pay(rules.net, &rules.dest) {
        return Err(LtcError::Output(0));
    }
    if rules.net < dust_limit(&rules.dest) {
        return Err(LtcError::Dust(0));
    }
    if treasury.script_pubkey != rules.treasury {
        return Err(LtcError::Output(1));
    }
    if let Some(rest) = rest {
        if !rest.script_pubkey.is_p2tr() {
            return Err(LtcError::Output(2));
        }
        if rest.value.to_sat() < dust_limit(&rest.script_pubkey) {
            return Err(LtcError::Dust(2));
        }
    }
    check_commitment(commitment, spell)?;

    let rest_value = rest.map_or(0, |rest| u128::from(rest.value.to_sat()));
    if scroll_total.checked_sub(rest_value) != Some(u128::from(rules.gross)) {
        return Err(LtcError::UnlockAmount);
    }
    let miner_fee = miner_fee(u128::from(anchor_value) + scroll_total, tx)?;
    let weights: Vec<u64> = iter::once(P2WPKH_WITNESS_WEIGHT)
        .chain(iter::repeat_n(SCROLLS_WITNESS_WEIGHT_UNITS, scrolls.len()))
        .collect();
    let vsize = vsize_bound(tx, &weights);
    let miner_fee = capped_miner_fee(miner_fee, rules.fee_remaining, vsize, rules.feerate_kvb)?;
    let treasury_value = anchor_value
        .checked_add(rules.fee)
        .and_then(|value| value.checked_sub(miner_fee));
    if Some(treasury.value.to_sat()) != treasury_value {
        return Err(LtcError::Output(1));
    }

    let carried = carried_spell(spell)?;
    check_apps(&carried, &rules.apps)?;
    let rest_index = rest.map(|_| 2);
    let scroll_charm = NormalizedCharms::from([(SCROLL_INDEX, Data::empty())]);
    let burned = (0u32..).zip(&carried.tx.outs).all(|(index, charms)| {
        if Some(index) == rest_index {
            *charms == scroll_charm
        } else {
            charms.is_empty()
        }
    });
    let rest_charmed = rest.is_none() || carried.tx.outs.len() > 2;
    if !burned || !rest_charmed {
        return Err(LtcError::SpellOuts);
    }
    if carried
        .tx
        .beamed_outs
        .as_ref()
        .is_some_and(|beams| !beams.is_empty())
    {
        return Err(LtcError::SpellBeams);
    }
    if carried.tx.scrolls.unwrap_or_default() != BTreeSet::from_iter(rest_index) {
        return Err(LtcError::SpellScrolls);
    }
    verified_spell(tx, Some(spell), pins)?;

    let sighash = segwit_sighash(&mut SighashCache::new(tx), 0, &rules.treasury, anchor_value)?;
    Ok(LtcVariant {
        txid: tx.compute_txid(),
        miner_fee,
        vsize_bound: vsize,
        scroll_inputs,
        signed_inputs: vec![SignInput {
            index: 0,
            sighash,
            key: SignerKey::Treasury,
        }],
    })
}

/// The total value of the P2TR outputs `scroll_inputs` spend, read from `scroll_txs`, which must
/// hold each creating transaction exactly once and nothing else.
fn scroll_total(scroll_inputs: &[OutPoint], scroll_txs: &[Vec<u8>]) -> Result<u128, LtcError> {
    let mut creating = BTreeMap::new();
    for bytes in scroll_txs {
        let tx = decode_tx(bytes)?;
        if creating.insert(tx.compute_txid(), tx).is_some() {
            return Err(LtcError::ScrollTxs);
        }
    }
    let mut used = BTreeSet::new();
    let mut total = 0u128;
    for (index, outpoint) in (1..).zip(scroll_inputs) {
        let tx = creating.get(&outpoint.txid).ok_or(LtcError::ScrollTxs)?;
        used.insert(outpoint.txid);
        let output = usize::try_from(outpoint.vout)
            .ok()
            .and_then(|vout| tx.output.get(vout))
            .ok_or(LtcError::MissingOutput(*outpoint))?;
        if !output.script_pubkey.is_p2tr() {
            return Err(LtcError::ScrollInput(index));
        }
        total += u128::from(output.value.to_sat());
    }
    if used.len() != creating.len() {
        return Err(LtcError::ScrollTxs);
    }
    Ok(total)
}

fn pay(value: u64, script: &ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script.clone(),
    }
}

fn check_header(tx: &Transaction) -> Result<(), LtcError> {
    if tx.version != Version::TWO {
        return Err(LtcError::TxVersion);
    }
    if tx.lock_time != LockTime::ZERO {
        return Err(LtcError::LockTime);
    }
    for (index, input) in tx.input.iter().enumerate() {
        if input.sequence != Sequence::ENABLE_RBF_NO_LOCKTIME {
            return Err(LtcError::Sequence(index));
        }
        if !input.script_sig.is_empty() {
            return Err(LtcError::ScriptSig(index));
        }
    }
    Ok(())
}

fn check_commitment(output: &TxOut, spell: &[u8]) -> Result<(), LtcError> {
    if output.value != Amount::ZERO || output.script_pubkey != spell_commitment_op_return(spell) {
        return Err(LtcError::Commitment);
    }
    Ok(())
}

fn miner_fee(input_total: u128, tx: &Transaction) -> Result<u128, LtcError> {
    let output_total: u128 = tx
        .output
        .iter()
        .map(|out| u128::from(out.value.to_sat()))
        .sum();
    input_total
        .checked_sub(output_total)
        .ok_or(LtcError::OutputsExceedInputs)
}

/// `miner_fee` if it fits both the order's remaining `budget` and the clamped fee rate over the
/// transaction's largest possible size.
fn capped_miner_fee(
    miner_fee: u128,
    budget: u64,
    vsize: u64,
    feerate_kvb: u64,
) -> Result<u64, LtcError> {
    let by_rate = (u128::from(vsize) * u128::from(feerate_kvb)).div_ceil(1000);
    let cap = u64::try_from(by_rate).unwrap_or(u64::MAX).min(budget);
    u64::try_from(miner_fee)
        .ok()
        .filter(|fee| *fee <= cap)
        .ok_or(LtcError::MinerFee { miner_fee, cap })
}

/// The spell as the relayer carries it, before its proof is checked.
fn carried_spell(spell: &[u8]) -> Result<NormalizedSpell, LtcError> {
    let (spell, _): (NormalizedSpell, Proof) =
        util::read_exact(spell).map_err(|err| LtcError::Spell(format!("{err:#}")))?;
    if spell.version != V16 {
        return Err(LtcError::SpellVersion(spell.version));
    }
    Ok(spell)
}

/// The spell names exactly zkLTC and its scrolls, with no public inputs, no versioned module
/// bindings, and no reference inputs.
fn check_apps(spell: &NormalizedSpell, apps: &ZkltcApps) -> Result<(), LtcError> {
    let expected = BTreeMap::from([
        (apps.scroll().clone(), Data::empty()),
        (apps.token().clone(), Data::empty()),
    ]);
    if spell.app_public_inputs != expected || !spell.versioned_apps.is_empty() {
        return Err(LtcError::SpellApps);
    }
    if spell.tx.refs.as_ref().is_some_and(|refs| !refs.is_empty()) {
        return Err(LtcError::SpellRefs);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{Txid, WScriptHash, consensus::serialize, hashes::Hash};
    use charms_data::{App, B32, SCROLL, TOKEN, TxId, VersionedApp};

    use super::*;
    use crate::ltc::{
        fixtures::{self, LOCK_MINER_FEE, LockFixture, UNLOCK_MINER_FEE, UnlockFixture},
        p2wpkh_script, p2wpkh_sighash, set_p2wpkh_witness,
    };

    fn check(rules: &LockRules, tx: &Transaction, spell: &[u8]) -> Result<LtcVariant, LtcError> {
        check_lock(rules, tx, spell, &fixtures::pins())
    }

    /// The sample lock after `edit`, resealed so the proof covers whatever the edit changed.
    fn edited(
        edit: impl FnOnce(&mut LockRules, &mut Transaction, &mut NormalizedSpell),
    ) -> (LockRules, Transaction, Vec<u8>) {
        let LockFixture {
            mut rules, mut tx, ..
        } = fixtures::lock();
        let mut spell = fixtures::lock_spell(&rules);
        edit(&mut rules, &mut tx, &mut spell);
        let bytes = fixtures::seal(&mut tx, &spell);
        (rules, tx, bytes)
    }

    fn lock_with(
        edit: impl FnOnce(&mut LockRules, &mut Transaction, &mut NormalizedSpell),
    ) -> Result<LtcVariant, LtcError> {
        let (rules, tx, spell) = edited(edit);
        check(&rules, &tx, &spell)
    }

    fn other_script() -> ScriptBuf {
        p2wpkh_script(&fixtures::public_key(&[0x44; 32]))
    }

    fn assert_spell_error(result: Result<LtcVariant, LtcError>) {
        assert!(
            matches!(result, Err(LtcError::Spell(_))),
            "want a spell error, got {result:?}"
        );
    }

    #[test]
    fn app_indices_follow_the_sorted_app_list() {
        let apps = fixtures::apps();
        let inputs = BTreeMap::from([
            (apps.token().clone(), Data::empty()),
            (apps.scroll().clone(), Data::empty()),
        ]);
        let tags: Vec<char> = inputs.keys().map(|app| app.tag).collect();
        assert_eq!(tags[SCROLL_INDEX as usize], SCROLL);
        assert_eq!(tags[TOKEN_INDEX as usize], TOKEN);
    }

    #[test]
    fn accepts_the_sample_lock() {
        let LockFixture { rules, tx, spell } = fixtures::lock();
        let key = fixtures::public_key(&fixtures::DEPOSIT_KEY);
        let sign = |index, value| SignInput {
            index,
            sighash: p2wpkh_sighash(&tx, index, &key, value).unwrap(),
            key: SignerKey::Deposit,
        };
        assert_eq!(
            check(&rules, &tx, &spell),
            Ok(LtcVariant {
                txid: tx.compute_txid(),
                miner_fee: LOCK_MINER_FEE,
                vsize_bound: 300,
                scroll_inputs: Vec::new(),
                signed_inputs: vec![sign(0, 60_000_000), sign(1, 45_000_000)],
            })
        );
    }

    #[test]
    fn signatures_over_the_returned_digests_verify() {
        let LockFixture {
            rules,
            mut tx,
            spell,
        } = fixtures::lock();
        let variant = check(&rules, &tx, &spell).unwrap();
        let key = fixtures::public_key(&fixtures::DEPOSIT_KEY);
        for input in &variant.signed_inputs {
            let sig = fixtures::sign(&fixtures::DEPOSIT_KEY, &input.sighash);
            set_p2wpkh_witness(&mut tx, input.index, &sig, &key).unwrap();
        }
        for (index, (_, value, script)) in rules.deposits.iter().enumerate() {
            let prevout = pay(*value, script);
            assert_eq!(fixtures::verify_p2wpkh_input(&tx, index, &prevout), Ok(()));
        }
        assert_eq!(tx.compute_txid(), variant.txid);
        assert!(tx.vsize() as u64 <= variant.vsize_bound);
    }

    #[test]
    fn accepts_deposits_in_any_order() {
        let (rules, tx, spell) = edited(|_, tx, _| tx.input.reverse());
        let variant = check(&rules, &tx, &spell).unwrap();
        let key = fixtures::public_key(&fixtures::DEPOSIT_KEY);
        assert_eq!(
            variant.signed_inputs[0].sighash,
            p2wpkh_sighash(&tx, 0, &key, 45_000_000).unwrap()
        );
    }

    #[test]
    fn rejects_another_version() {
        assert_eq!(
            lock_with(|_, tx, _| tx.version = Version::ONE),
            Err(LtcError::TxVersion)
        );
    }

    #[test]
    fn rejects_a_locktime() {
        assert_eq!(
            lock_with(|_, tx, _| tx.lock_time = LockTime::from_consensus(1)),
            Err(LtcError::LockTime)
        );
    }

    #[test]
    fn rejects_other_sequences() {
        for sequence in [
            Sequence::MAX,
            Sequence::ENABLE_LOCKTIME_NO_RBF,
            Sequence::ZERO,
        ] {
            assert_eq!(
                lock_with(|_, tx, _| tx.input[1].sequence = sequence),
                Err(LtcError::Sequence(1))
            );
        }
    }

    #[test]
    fn rejects_a_script_sig() {
        assert_eq!(
            lock_with(|_, tx, _| tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51])),
            Err(LtcError::ScriptSig(0))
        );
    }

    #[test]
    fn rejects_a_missing_deposit() {
        assert_eq!(
            lock_with(|_, tx, _| {
                tx.input.pop();
            }),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_an_input_that_is_not_a_deposit() {
        let foreign = OutPoint::new(Txid::from_byte_array([0xee; 32]), 0);
        assert_eq!(
            lock_with(|_, tx, _| tx.input[0].previous_output = foreign),
            Err(LtcError::Inputs)
        );
        assert_eq!(
            lock_with(|_, tx, _| tx.input.push(fixtures::unsigned_input(foreign))),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_a_lock_without_inputs() {
        assert_eq!(
            lock_with(|rules, tx, _| {
                rules.deposits.clear();
                tx.input.clear();
            }),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_a_repeated_deposit() {
        assert_eq!(
            lock_with(|_, tx, _| tx.input[1] = tx.input[0].clone()),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_other_output_counts() {
        assert_eq!(
            lock_with(|rules, tx, _| tx.output.insert(3, pay(1_000, &rules.treasury))),
            Err(LtcError::OutputCount(5))
        );
        assert_eq!(
            lock_with(|_, tx, _| {
                tx.output.remove(2);
            }),
            Err(LtcError::OutputCount(3))
        );
    }

    #[test]
    fn rejects_dust_to_another_script() {
        assert_eq!(
            lock_with(|_, tx, _| tx.output[0].script_pubkey = other_script()),
            Err(LtcError::Output(0))
        );
    }

    #[test]
    fn rejects_another_dust_value() {
        assert_eq!(
            lock_with(|_, tx, _| {
                tx.output[0].value += Amount::from_sat(1);
                tx.output[2].value -= Amount::from_sat(1);
            }),
            Err(LtcError::Output(0))
        );
    }

    #[test]
    fn rejects_a_scroll_that_is_not_taproot() {
        let p2wsh = ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([7; 32]));
        assert_eq!(
            lock_with(|_, tx, _| tx.output[1].script_pubkey = p2wsh),
            Err(LtcError::Output(1))
        );
    }

    #[test]
    fn rejects_another_locked_amount() {
        assert_eq!(
            lock_with(|_, tx, _| {
                tx.output[1].value -= Amount::from_sat(1);
                tx.output[2].value += Amount::from_sat(1);
            }),
            Err(LtcError::Output(1))
        );
    }

    #[test]
    fn rejects_a_commitment_that_carries_value() {
        let LockFixture {
            rules,
            mut tx,
            spell,
        } = fixtures::lock();
        tx.output[3].value = Amount::from_sat(1);
        tx.output[2].value -= Amount::from_sat(1);
        assert_eq!(check(&rules, &tx, &spell), Err(LtcError::Commitment));
    }

    #[test]
    fn rejects_a_commitment_to_other_bytes() {
        let LockFixture {
            rules,
            mut tx,
            spell,
        } = fixtures::lock();
        tx.output[3].script_pubkey = spell_commitment_op_return(b"other");
        assert_eq!(check(&rules, &tx, &spell), Err(LtcError::Commitment));
    }

    #[test]
    fn rejects_spell_bytes_that_do_not_decode() {
        let LockFixture { rules, mut tx, .. } = fixtures::lock();
        tx.output[3].script_pubkey = spell_commitment_op_return(b"junk");
        assert_spell_error(check(&rules, &tx, b"junk"));
    }

    #[test]
    fn rejects_outputs_above_inputs() {
        assert_eq!(
            lock_with(|rules, tx, _| tx.output[2].value = Amount::from_sat(rules.fee)),
            Err(LtcError::OutputsExceedInputs)
        );
    }

    #[test]
    fn caps_the_miner_fee_at_the_fee_rate() {
        let LockFixture { rules, .. } = fixtures::lock();
        let (tx, spell) = fixtures::lock_tx(&rules, LOCK_MINER_FEE + 1);
        assert_eq!(
            check(&rules, &tx, &spell),
            Err(LtcError::MinerFee {
                miner_fee: 3_001,
                cap: 3_000,
            })
        );
    }

    #[test]
    fn caps_the_miner_fee_at_the_fee_left_after_dust() {
        let LockFixture {
            mut rules,
            tx,
            spell,
        } = fixtures::lock();
        rules.fee_remaining = rules.dust + LOCK_MINER_FEE;
        assert!(check(&rules, &tx, &spell).is_ok());
        rules.fee_remaining -= 1;
        assert_eq!(
            check(&rules, &tx, &spell),
            Err(LtcError::MinerFee {
                miner_fee: 3_000,
                cap: 2_999,
            })
        );
    }

    #[test]
    fn rejects_change_to_another_script() {
        assert_eq!(
            lock_with(|_, tx, _| tx.output[2].script_pubkey = other_script()),
            Err(LtcError::Output(2))
        );
    }

    #[test]
    fn rejects_change_short_of_the_fee() {
        let LockFixture { mut rules, .. } = fixtures::lock();
        let (tx, spell) = fixtures::lock_tx(&rules, LOCK_MINER_FEE);
        rules.deposits[0].1 += 1_000;
        rules.feerate_kvb *= 2;
        assert_eq!(check(&rules, &tx, &spell), Err(LtcError::Output(2)));
    }

    #[test]
    fn rejects_change_below_dust() {
        let LockFixture { mut rules, .. } = fixtures::lock();
        let gross = rules.net + rules.fee;
        for (change, want) in [(2_940, Ok(())), (2_939, Err(LtcError::Dust(2)))] {
            rules.fee = rules.dust + LOCK_MINER_FEE + change;
            rules.net = gross - rules.fee;
            rules.fee_remaining = rules.fee;
            let (tx, spell) = fixtures::lock_tx(&rules, LOCK_MINER_FEE);
            assert_eq!(check(&rules, &tx, &spell).map(|_| ()), want);
        }
    }

    #[test]
    fn rejects_a_scroll_below_dust() {
        let LockFixture { mut rules, .. } = fixtures::lock();
        let gross = rules.net + rules.fee;
        for (net, want) in [(3_300, Ok(())), (3_299, Err(LtcError::Dust(1)))] {
            rules.net = net;
            rules.fee = gross - net;
            rules.fee_remaining = rules.fee;
            let (tx, spell) = fixtures::lock_tx(&rules, LOCK_MINER_FEE);
            assert_eq!(check(&rules, &tx, &spell).map(|_| ()), want);
        }
    }

    #[test]
    fn rejects_a_pre_v16_spell() {
        assert_eq!(
            lock_with(|_, _, spell| spell.version = 15),
            Err(LtcError::SpellVersion(15))
        );
    }

    #[test]
    fn rejects_another_app() {
        let other = App {
            tag: TOKEN,
            identity: B32([0x99; 32]),
            vk: B32([0x3b; 32]),
        };
        assert_eq!(
            lock_with(|_, _, spell| {
                spell.app_public_inputs.insert(other, Data::empty());
            }),
            Err(LtcError::SpellApps)
        );
    }

    #[test]
    fn rejects_a_missing_scroll_app() {
        assert_eq!(
            lock_with(|rules, _, spell| {
                spell.app_public_inputs.remove(rules.apps.scroll());
            }),
            Err(LtcError::SpellApps)
        );
    }

    #[test]
    fn rejects_app_public_inputs() {
        assert_eq!(
            lock_with(|rules, _, spell| {
                spell
                    .app_public_inputs
                    .insert(rules.apps.token().clone(), Data::from(&1u8));
            }),
            Err(LtcError::SpellApps)
        );
    }

    #[test]
    fn rejects_versioned_app_bindings() {
        let binding = VersionedApp {
            version: 2,
            wasm_hash: B32([5; 32]),
        };
        assert_eq!(
            lock_with(|_, _, spell| {
                spell
                    .versioned_apps
                    .insert(B32(fixtures::ZKLTC_VK), binding);
            }),
            Err(LtcError::SpellApps)
        );
    }

    #[test]
    fn rejects_reference_inputs() {
        assert!(lock_with(|_, _, spell| spell.tx.refs = Some(Vec::new())).is_ok());
        assert_eq!(
            lock_with(|_, _, spell| spell.tx.refs = Some(vec![UtxoId(TxId([1; 32]), 0)])),
            Err(LtcError::SpellRefs)
        );
    }

    #[test]
    fn rejects_another_minted_amount() {
        assert_eq!(
            lock_with(|rules, _, spell| {
                spell.tx.outs[0] =
                    NormalizedCharms::from([(TOKEN_INDEX, Data::from(&(rules.net + 1)))]);
            }),
            Err(LtcError::SpellOuts)
        );
    }

    #[test]
    fn rejects_zkltc_on_the_scroll() {
        assert_eq!(
            lock_with(|_, _, spell| {
                spell.tx.outs[1].insert(TOKEN_INDEX, Data::from(&1u64));
            }),
            Err(LtcError::SpellOuts)
        );
    }

    #[test]
    fn rejects_charms_on_the_change() {
        assert_eq!(
            lock_with(|_, _, spell| {
                spell
                    .tx
                    .outs
                    .push(NormalizedCharms::from([(TOKEN_INDEX, Data::from(&1u64))]));
            }),
            Err(LtcError::SpellOuts)
        );
    }

    #[test]
    fn rejects_a_beam_to_another_placeholder() {
        let other = utxo_id_hash(&UtxoId(TxId([0x78; 32]), 0));
        assert_eq!(
            lock_with(|_, _, spell| spell.tx.beamed_outs = Some(BTreeMap::from([(0, other)]))),
            Err(LtcError::SpellBeams)
        );
        assert_eq!(
            lock_with(|_, _, spell| spell.tx.beamed_outs = None),
            Err(LtcError::SpellBeams)
        );
    }

    #[test]
    fn rejects_beaming_the_scroll() {
        assert_eq!(
            lock_with(|rules, _, spell| {
                let beams = spell.tx.beamed_outs.as_mut().unwrap();
                beams.insert(1, utxo_id_hash(&rules.placeholder));
            }),
            Err(LtcError::SpellBeams)
        );
    }

    #[test]
    fn rejects_other_scroll_outputs() {
        for scrolls in [
            None,
            Some(BTreeSet::from([0])),
            Some(BTreeSet::from([1, 2])),
        ] {
            assert_eq!(
                lock_with(|_, _, spell| spell.tx.scrolls = scrolls),
                Err(LtcError::SpellScrolls)
            );
        }
    }

    #[test]
    fn rejects_a_forged_proof() {
        let LockFixture {
            rules,
            mut tx,
            spell,
        } = fixtures::lock();
        let (carried, mut proof): (NormalizedSpell, Proof) = util::read_exact(&spell).unwrap();
        proof[42] ^= 1;
        let forged = util::write(&(carried, proof)).unwrap();
        tx.output[3].script_pubkey = spell_commitment_op_return(&forged);
        assert_spell_error(check(&rules, &tx, &forged));
    }

    #[test]
    fn rejects_proofs_under_other_pins() {
        let LockFixture { rules, tx, spell } = fixtures::lock();
        let mut pins = fixtures::pins();
        pins.falcon_pubkey[1] ^= 1;
        assert_spell_error(check_lock(&rules, &tx, &spell, &pins));
        let pins = SpellPins {
            spell_vk: [0x17; 32],
            ..fixtures::pins()
        };
        assert_spell_error(check_lock(&rules, &tx, &spell, &pins));
    }

    #[test]
    fn rejects_a_scroll_key_the_proof_does_not_cover() {
        let LockFixture {
            rules,
            mut tx,
            spell,
        } = fixtures::lock();
        tx.output[1].script_pubkey = fixtures::scroll_script(0x5d);
        assert_spell_error(check(&rules, &tx, &spell));
    }

    #[test]
    fn rejects_a_deposit_that_is_not_p2wpkh() {
        let LockFixture {
            mut rules,
            tx,
            spell,
        } = fixtures::lock();
        rules.deposits[1].2 = fixtures::scroll_script(1);
        assert_eq!(check(&rules, &tx, &spell), Err(LtcError::NotP2wpkh));
    }

    fn check_fixture(fixture: &UnlockFixture) -> Result<LtcVariant, LtcError> {
        check_unlock(
            &fixture.rules,
            &fixture.tx,
            &fixture.spell,
            &fixture.scroll_txs,
            &fixtures::pins(),
        )
    }

    /// The sample unlock after `edit`, resealed so the proof covers whatever the edit changed.
    fn unlock_with(
        edit: impl FnOnce(&mut UnlockFixture, &mut NormalizedSpell),
    ) -> Result<LtcVariant, LtcError> {
        let mut fixture = fixtures::unlock();
        let mut spell = fixtures::unlock_spell(&fixture.rules, true);
        edit(&mut fixture, &mut spell);
        fixture.spell = fixtures::seal(&mut fixture.tx, &spell);
        check_fixture(&fixture)
    }

    /// An unlock of `rules` spending one scroll per value, each from its own creating
    /// transaction.
    fn unlock_of(rules: UnlockRules, values: &[u64], miner_fee: u64) -> UnlockFixture {
        let (scrolls, scroll_txs): (Vec<_>, Vec<_>) = (0u8..)
            .zip(values)
            .map(|(seed, value)| {
                let tx = fixtures::payment(
                    0xb0 + seed,
                    vec![pay(*value, &fixtures::scroll_script(seed + 1))],
                );
                (
                    (OutPoint::new(tx.compute_txid(), 0), *value),
                    serialize(&tx),
                )
            })
            .unzip();
        let (tx, spell) = fixtures::unlock_tx(&rules, &scrolls, miner_fee);
        UnlockFixture {
            rules,
            tx,
            spell,
            scroll_txs,
        }
    }

    #[test]
    fn accepts_the_sample_unlock() {
        let fixture = fixtures::unlock();
        let tx = &fixture.tx;
        let treasury = fixtures::public_key(&fixtures::TREASURY_KEY);
        assert_eq!(
            check_fixture(&fixture),
            Ok(LtcVariant {
                txid: tx.compute_txid(),
                miner_fee: UNLOCK_MINER_FEE,
                vsize_bound: 381,
                scroll_inputs: vec![tx.input[1].previous_output, tx.input[2].previous_output],
                signed_inputs: vec![SignInput {
                    index: 0,
                    sighash: p2wpkh_sighash(tx, 0, &treasury, 10_000).unwrap(),
                    key: SignerKey::Treasury,
                }],
            })
        );
    }

    #[test]
    fn unlock_signature_verifies_and_the_spend_fits_the_bound() {
        let mut fixture = fixtures::unlock();
        let variant = check_fixture(&fixture).unwrap();
        let tx = &mut fixture.tx;
        let [input] = variant.signed_inputs.as_slice() else {
            panic!("an unlock signs only the anchor");
        };
        let sig = fixtures::sign(&fixtures::TREASURY_KEY, &input.sighash);
        let key = fixtures::public_key(&fixtures::TREASURY_KEY);
        set_p2wpkh_witness(tx, input.index, &sig, &key).unwrap();
        tx.input[1].witness = fixtures::scroll_witness(1);
        tx.input[2].witness = fixtures::scroll_witness(2);
        let anchor = pay(fixture.rules.anchor.1, &fixture.rules.treasury);
        assert_eq!(fixtures::verify_p2wpkh_input(tx, 0, &anchor), Ok(()));
        assert_eq!(tx.compute_txid(), variant.txid);
        assert!(tx.vsize() as u64 <= variant.vsize_bound);
    }

    #[test]
    fn accepts_an_unlock_without_a_rest_scroll() {
        let rules = fixtures::unlock().rules;
        let fixture = unlock_of(rules, &[60_000_000, 40_000_000], 2_000);
        assert_eq!(fixture.tx.output.len(), 3);
        let variant = check_fixture(&fixture).unwrap();
        assert_eq!(variant.miner_fee, 2_000);
        assert_eq!(variant.scroll_inputs.len(), 2);
    }

    #[test]
    fn rejects_an_unlock_of_another_version() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.version = Version::ONE),
            Err(LtcError::TxVersion)
        );
    }

    #[test]
    fn rejects_an_unlock_that_does_not_spend_the_anchor_first() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input.swap(0, 1)),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_an_unlock_without_scrolls() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input.truncate(1)),
            Err(LtcError::ScrollInputCount(0))
        );
    }

    #[test]
    fn rejects_more_scrolls_than_allowed() {
        assert!(unlock_with(|fixture, _| fixture.rules.max_scroll_inputs = 2).is_ok());
        assert_eq!(
            unlock_with(|fixture, _| fixture.rules.max_scroll_inputs = 1),
            Err(LtcError::ScrollInputCount(2))
        );
    }

    #[test]
    fn rejects_a_repeated_scroll_or_anchor() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input[2] = fixture.tx.input[1].clone()),
            Err(LtcError::Inputs)
        );
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input[2] = fixture.tx.input[0].clone()),
            Err(LtcError::Inputs)
        );
    }

    #[test]
    fn rejects_a_missing_scroll_tx() {
        assert_eq!(
            unlock_with(|fixture, _| {
                fixture.scroll_txs.pop();
            }),
            Err(LtcError::ScrollTxs)
        );
    }

    #[test]
    fn rejects_an_unused_or_repeated_scroll_tx() {
        let unused = serialize(&fixtures::payment(
            0xa3,
            vec![pay(1, &fixtures::scroll_script(3))],
        ));
        assert_eq!(
            unlock_with(|fixture, _| fixture.scroll_txs.push(unused)),
            Err(LtcError::ScrollTxs)
        );
        assert_eq!(
            unlock_with(|fixture, _| fixture.scroll_txs.push(fixture.scroll_txs[0].clone())),
            Err(LtcError::ScrollTxs)
        );
    }

    #[test]
    fn rejects_a_tampered_scroll_tx() {
        assert_eq!(
            unlock_with(|fixture, _| {
                let mut creating = decode_tx(&fixture.scroll_txs[0]).unwrap();
                creating.output[0].value += Amount::from_sat(1_000);
                fixture.scroll_txs[0] = serialize(&creating);
            }),
            Err(LtcError::ScrollTxs)
        );
    }

    #[test]
    fn rejects_an_undecodable_scroll_tx() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.scroll_txs[0] = vec![1, 2, 3]),
            Err(LtcError::TxDecode)
        );
    }

    #[test]
    fn rejects_a_scroll_input_past_the_creating_outputs() {
        let missing = OutPoint {
            vout: 5,
            ..fixtures::unlock().tx.input[1].previous_output
        };
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input[1].previous_output = missing),
            Err(LtcError::MissingOutput(missing))
        );
    }

    #[test]
    fn rejects_a_scroll_input_that_is_not_taproot() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.input[2].previous_output.vout = 0),
            Err(LtcError::ScrollInput(2))
        );
    }

    #[test]
    fn rejects_other_unlock_output_counts() {
        assert_eq!(
            unlock_with(|fixture, _| {
                let extra = pay(1_000, &fixture.rules.treasury);
                fixture.tx.output.insert(3, extra);
            }),
            Err(LtcError::OutputCount(5))
        );
        assert_eq!(
            unlock_with(|fixture, spell| {
                fixture.tx.output.drain(1..3);
                spell.tx.outs.truncate(1);
            }),
            Err(LtcError::OutputCount(2))
        );
    }

    #[test]
    fn rejects_a_payout_to_another_destination() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.output[0].script_pubkey = other_script()),
            Err(LtcError::Output(0))
        );
        assert_eq!(
            unlock_with(|fixture, _| {
                fixture.tx.output[0].value -= Amount::from_sat(1);
                fixture.tx.output[1].value += Amount::from_sat(1);
            }),
            Err(LtcError::Output(0))
        );
    }

    #[test]
    fn rejects_unlock_change_to_another_script() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.output[1].script_pubkey = other_script()),
            Err(LtcError::Output(1))
        );
    }

    #[test]
    fn rejects_a_rest_that_is_not_taproot() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.output[2].script_pubkey = other_script()),
            Err(LtcError::Output(2))
        );
    }

    #[test]
    fn rejects_a_rest_below_dust() {
        let rules = fixtures::unlock().rules;
        let ok = unlock_of(rules.clone(), &[60_000_000, 40_003_300], UNLOCK_MINER_FEE);
        assert!(check_fixture(&ok).is_ok());
        let dust = unlock_of(rules, &[60_000_000, 40_003_299], UNLOCK_MINER_FEE);
        assert_eq!(check_fixture(&dust), Err(LtcError::Dust(2)));
    }

    #[test]
    fn rejects_a_payout_below_dust() {
        let mut rules = fixtures::unlock().rules;
        for (net, want) in [(2_940, Ok(())), (2_939, Err(LtcError::Dust(0)))] {
            rules.net = net;
            rules.fee = rules.gross - net;
            let fixture = unlock_of(rules.clone(), &[60_000_000, 40_003_300], UNLOCK_MINER_FEE);
            assert_eq!(check_fixture(&fixture).map(|_| ()), want);
        }
    }

    #[test]
    fn rejects_an_unlock_commitment_that_carries_value() {
        let mut fixture = fixtures::unlock();
        fixture.tx.output[3].value = Amount::from_sat(1);
        fixture.tx.output[1].value -= Amount::from_sat(1);
        assert_eq!(check_fixture(&fixture), Err(LtcError::Commitment));
    }

    #[test]
    fn rejects_scrolls_that_do_not_release_gross() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.rules.gross += 1),
            Err(LtcError::UnlockAmount)
        );
        assert_eq!(
            unlock_with(|fixture, _| {
                fixture.tx.output[2].value += Amount::from_sat(1);
                fixture.tx.output[1].value -= Amount::from_sat(1);
            }),
            Err(LtcError::UnlockAmount)
        );
    }

    #[test]
    fn rejects_unlock_outputs_above_inputs() {
        assert_eq!(
            unlock_with(|fixture, _| fixture.tx.output[1].value = Amount::from_sat(1_000_000)),
            Err(LtcError::OutputsExceedInputs)
        );
    }

    #[test]
    fn caps_the_unlock_miner_fee_at_the_fee_rate() {
        let UnlockFixture {
            rules,
            tx,
            scroll_txs,
            ..
        } = fixtures::unlock();
        let scrolls: Vec<(OutPoint, u64)> = vec![
            (tx.input[1].previous_output, 60_000_000),
            (tx.input[2].previous_output, 50_000_000),
        ];
        let (tx, spell) = fixtures::unlock_tx(&rules, &scrolls, UNLOCK_MINER_FEE + 1);
        let fixture = UnlockFixture {
            rules,
            tx,
            spell,
            scroll_txs,
        };
        assert_eq!(
            check_fixture(&fixture),
            Err(LtcError::MinerFee {
                miner_fee: 3_811,
                cap: 3_810,
            })
        );
    }

    #[test]
    fn caps_the_unlock_miner_fee_at_the_remaining_fee() {
        let mut fixture = fixtures::unlock();
        fixture.rules.fee_remaining = UNLOCK_MINER_FEE;
        assert!(check_fixture(&fixture).is_ok());
        fixture.rules.fee_remaining -= 1;
        assert_eq!(
            check_fixture(&fixture),
            Err(LtcError::MinerFee {
                miner_fee: 3_810,
                cap: 3_809,
            })
        );
    }

    #[test]
    fn rejects_unlock_change_short_of_the_fee() {
        let mut rules = fixtures::unlock().rules;
        rules.gross += 1_000;
        rules.feerate_kvb *= 2;
        let fixture = unlock_of(rules, &[60_001_000, 50_000_000], UNLOCK_MINER_FEE);
        assert_eq!(check_fixture(&fixture), Err(LtcError::Output(1)));
    }

    #[test]
    fn rejects_a_pre_v16_unlock_spell() {
        assert_eq!(
            unlock_with(|_, spell| spell.version = 15),
            Err(LtcError::SpellVersion(15))
        );
    }

    #[test]
    fn rejects_another_app_in_an_unlock() {
        assert_eq!(
            unlock_with(|_, spell| {
                spell.app_public_inputs.pop_first();
            }),
            Err(LtcError::SpellApps)
        );
    }

    #[test]
    fn rejects_zkltc_left_on_an_output() {
        assert_eq!(
            unlock_with(|_, spell| {
                spell.tx.outs[0] = NormalizedCharms::from([(TOKEN_INDEX, Data::from(&1u64))]);
            }),
            Err(LtcError::SpellOuts)
        );
        assert_eq!(
            unlock_with(|_, spell| {
                spell.tx.outs[2].insert(TOKEN_INDEX, Data::from(&1u64));
            }),
            Err(LtcError::SpellOuts)
        );
    }

    #[test]
    fn rejects_a_rest_without_its_scroll_charm() {
        assert_eq!(
            unlock_with(|_, spell| spell.tx.outs.truncate(2)),
            Err(LtcError::SpellOuts)
        );
        assert_eq!(
            unlock_with(|_, spell| spell.tx.outs[2] = NormalizedCharms::new()),
            Err(LtcError::SpellOuts)
        );
    }

    #[test]
    fn rejects_beams_out_of_an_unlock() {
        assert!(unlock_with(|_, spell| spell.tx.beamed_outs = Some(BTreeMap::new())).is_ok());
        let beam = BTreeMap::from([(0, utxo_id_hash(&UtxoId(TxId([0x78; 32]), 0)))]);
        assert_eq!(
            unlock_with(|_, spell| spell.tx.beamed_outs = Some(beam)),
            Err(LtcError::SpellBeams)
        );
    }

    #[test]
    fn rejects_other_unlock_scroll_outputs() {
        for scrolls in [
            None,
            Some(BTreeSet::from([1, 2])),
            Some(BTreeSet::from([1])),
        ] {
            assert_eq!(
                unlock_with(|_, spell| spell.tx.scrolls = scrolls),
                Err(LtcError::SpellScrolls)
            );
        }
        let rules = fixtures::unlock().rules;
        let mut fixture = unlock_of(rules, &[60_000_000, 40_000_000], 2_000);
        let mut spell = fixtures::unlock_spell(&fixture.rules, false);
        spell.tx.scrolls = Some(BTreeSet::from([2]));
        fixture.spell = fixtures::seal(&mut fixture.tx, &spell);
        assert_eq!(check_fixture(&fixture), Err(LtcError::SpellScrolls));
    }

    #[test]
    fn rejects_a_forged_unlock_proof() {
        let mut fixture = fixtures::unlock();
        let (carried, mut proof): (NormalizedSpell, Proof) =
            util::read_exact(&fixture.spell).unwrap();
        proof[7] ^= 1;
        fixture.spell = util::write(&(carried, proof)).unwrap();
        fixture.tx.output[3].script_pubkey = spell_commitment_op_return(&fixture.spell);
        assert_spell_error(check_fixture(&fixture));
    }

    #[test]
    fn rejects_scroll_inputs_the_proof_does_not_cover() {
        let mut fixture = fixtures::unlock();
        fixture.tx.input.swap(1, 2);
        assert_spell_error(check_fixture(&fixture));
    }

    #[test]
    fn rejects_a_treasury_that_is_not_p2wpkh() {
        let mut rules = fixtures::unlock().rules;
        rules.treasury = fixtures::scroll_script(9);
        let fixture = unlock_of(rules, &[60_000_000, 50_000_000], UNLOCK_MINER_FEE);
        assert_eq!(check_fixture(&fixture), Err(LtcError::NotP2wpkh));
    }
}
