//! Which Litecoin transactions a tick hands to `credit_ltc`, following the canister's credit
//! rules so it neither credits early nor asks again for what the canister already holds.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Transaction, opcodes::all::OP_RETURN, script::Instruction};
use charms_client::{
    NormalizedSpell,
    utxo_tx::{LEGACY_SPELL_MARKER, SPELL_MARKER, spell_commitment_hash},
};
use charms_data::util;

use crate::{bridge::types::LtcOutPoint, finality, litecoin::ScriptUtxo};

/// What a watched script belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payee {
    Deposit,
    Treasury,
}

/// What the canister already holds, from its deposit, order, and treasury listings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    deposits: BTreeSet<LtcOutPoint>,
    treasury: BTreeSet<LtcOutPoint>,
    /// Signed variants of live lock and unlock steps, whose treasury output `prove_ltc_final`
    /// credits.
    variants: BTreeSet<[u8; 32]>,
}

impl Known {
    pub fn new(
        deposits: impl IntoIterator<Item = LtcOutPoint>,
        treasury: impl IntoIterator<Item = LtcOutPoint>,
        variants: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            deposits: deposits.into_iter().collect(),
            treasury: treasury.into_iter().collect(),
            variants: variants.into_iter().collect(),
        }
    }

    /// Whether `credit_ltc` would add nothing for `outpoint`. `prove_ltc_final` credits the one
    /// plain treasury output of a live lock or unlock variant. `credit_ltc` records every
    /// creditable treasury output of a transaction in one call, so once one is known, the
    /// transaction's other treasury outputs are charmed or known. A deposit counts only by its own
    /// outpoint, since `credit_ltc` skips an output to a route it has not stored, and the route
    /// can be stored later.
    fn covers(&self, payee: Payee, outpoint: &LtcOutPoint) -> bool {
        self.variants.contains(&outpoint.txid)
            || match payee {
                Payee::Deposit => self.deposits.contains(outpoint),
                Payee::Treasury => self
                    .treasury
                    .range(tx_range(&outpoint.txid))
                    .next()
                    .is_some(),
            }
    }
}

/// The outputs worth a `credit_ltc` call, by transaction: a deposit after one confirmation, a
/// treasury output after finality, and not covered by what the canister holds.
pub fn candidates(
    utxos: &[(Payee, ScriptUtxo)],
    known: &Known,
    tip: u64,
) -> BTreeMap<[u8; 32], BTreeSet<u32>> {
    let mut by_tx: BTreeMap<[u8; 32], BTreeSet<u32>> = BTreeMap::new();
    for (payee, utxo) in utxos {
        let ready = utxo.height.is_some_and(|height| match payee {
            Payee::Deposit => finality::is_confirmed(height, tip),
            Payee::Treasury => finality::is_final(height, tip),
        });
        if ready && !known.covers(*payee, &utxo.outpoint) {
            by_tx
                .entry(utxo.outpoint.txid)
                .or_default()
                .insert(utxo.outpoint.vout);
        }
    }
    by_tx
}

/// How a transaction carries a spell, which decides what `credit_ltc` needs with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// No spell marker: every output is plain.
    Plain,
    /// The last output commits to the off-chain spell with this hash.
    Committed([u8; 32]),
    /// A spell marker without a v16 commitment, which the canister cannot verify.
    Unsupported,
}

/// `scan_outputs`' marker test, then the v16 commitment.
pub fn carrier(tx: &Transaction) -> Carrier {
    let marked = tx.output.iter().any(|out| {
        let mut instructions = out.script_pubkey.instructions();
        matches!(instructions.next(), Some(Ok(Instruction::Op(OP_RETURN))))
            && matches!(
                instructions.next(),
                Some(Ok(Instruction::PushBytes(push)))
                    if matches!(push.as_bytes(), SPELL_MARKER | LEGACY_SPELL_MARKER)
            )
    });
    match (marked, spell_commitment_hash(tx)) {
        (_, Some(hash)) => Carrier::Committed(hash),
        (false, None) => Carrier::Plain,
        (true, None) => Carrier::Unsupported,
    }
}

/// The outputs `spell` puts charms on, which `credit_ltc` never credits.
pub fn charmed_outputs(spell: &[u8]) -> anyhow::Result<BTreeSet<u32>> {
    let (spell, _proof): (NormalizedSpell, Vec<u8>) = util::read_exact(spell)?;
    Ok((0u32..)
        .zip(&spell.tx.outs)
        .filter(|(_, charms)| !charms.is_empty())
        .map(|(vout, _)| vout)
        .collect())
}

fn tx_range(txid: &[u8; 32]) -> std::ops::RangeInclusive<LtcOutPoint> {
    LtcOutPoint {
        txid: *txid,
        vout: 0,
    }..=LtcOutPoint {
        txid: *txid,
        vout: u32::MAX,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, TxOut, absolute::LockTime, script::Builder, transaction::Version,
    };
    use charms_client::{NormalizedCharms, utxo_tx::spell_commitment_op_return};
    use charms_data::Data;

    use super::*;

    const TIP: u64 = 1_000;
    const CONFIRMED: Option<u64> = Some(TIP);
    const FINAL: Option<u64> = Some(TIP - 24);
    const MEMPOOL: Option<u64> = None;

    fn outpoint(n: u8, vout: u32) -> LtcOutPoint {
        LtcOutPoint {
            txid: [n; 32],
            vout,
        }
    }

    fn utxo(payee: Payee, n: u8, vout: u32, height: Option<u64>) -> (Payee, ScriptUtxo) {
        (
            payee,
            ScriptUtxo {
                outpoint: outpoint(n, vout),
                value: 10_000,
                height,
            },
        )
    }

    #[test]
    fn only_confirmed_uncovered_outputs_are_candidates() {
        use Payee::*;
        let known = Known::new([outpoint(2, 0)], [outpoint(3, 2)], [[4; 32]]);
        let utxos = [
            utxo(Deposit, 1, 0, CONFIRMED),
            utxo(Deposit, 1, 3, CONFIRMED),
            utxo(Treasury, 1, 1, FINAL),
            utxo(Deposit, 5, 0, MEMPOOL),
            utxo(Deposit, 6, 0, None),
            // Another deposit of tx 2 is known, but this one may pay a route stored since.
            utxo(Deposit, 2, 1, CONFIRMED),
            // Tx 2 has no treasury entry, so its treasury output is still a candidate.
            utxo(Treasury, 2, 2, FINAL),
            // The lock's charmed dust output pays the treasury next to its credited rest.
            utxo(Treasury, 3, 0, FINAL),
            // An unlock paying a route's deposit address next to its credited treasury output.
            utxo(Deposit, 3, 1, CONFIRMED),
            // A live variant: `prove_ltc_final` credits it.
            utxo(Treasury, 4, 2, FINAL),
            utxo(Deposit, 4, 0, CONFIRMED),
        ];
        let expected = BTreeMap::from([
            ([1; 32], BTreeSet::from([0, 1, 3])),
            ([2; 32], BTreeSet::from([1, 2])),
            ([3; 32], BTreeSet::from([1])),
        ]);
        assert_eq!(candidates(&utxos, &known, TIP), expected);
    }

    fn tx(outputs: Vec<ScriptBuf>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: outputs
                .into_iter()
                .map(|script_pubkey| TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey,
                })
                .collect(),
        }
    }

    fn spell(outs: Vec<NormalizedCharms>) -> Vec<u8> {
        let mut spell = NormalizedSpell::default();
        spell.tx.outs = outs;
        util::write(&(spell, vec![1u8, 2, 3])).unwrap()
    }

    #[test]
    fn tells_plain_committed_and_unsupported_spells_apart() {
        let plain = ScriptBuf::new_op_return([1, 2, 3]);
        let payment = ScriptBuf::from_bytes(vec![0x00, 0x14].into_iter().chain([7; 20]).collect());
        assert_eq!(carrier(&tx(vec![payment.clone(), plain])), Carrier::Plain);
        let spell = spell(vec![]);
        let committed = tx(vec![payment.clone(), spell_commitment_op_return(&spell)]);
        let hash = spell_commitment_hash(&committed).unwrap();
        assert_eq!(carrier(&committed), Carrier::Committed(hash));
        let legacy = Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice(<&bitcoin::script::PushBytes>::try_from(LEGACY_SPELL_MARKER).unwrap())
            .push_slice([9; 40])
            .into_script();
        assert_eq!(carrier(&tx(vec![payment, legacy])), Carrier::Unsupported);
    }

    #[test]
    fn reads_the_charmed_outputs_of_a_spell() {
        let charm = NormalizedCharms::from([(0, Data::from(&5u64))]);
        let spell = spell(vec![
            NormalizedCharms::new(),
            charm.clone(),
            NormalizedCharms::new(),
            charm,
        ]);
        assert_eq!(charmed_outputs(&spell).unwrap(), BTreeSet::from([1, 3]));
        assert!(charmed_outputs(b"not a spell").is_err());
    }
}
