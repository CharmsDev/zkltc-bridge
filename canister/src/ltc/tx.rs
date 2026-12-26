use std::collections::BTreeSet;

use bitcoin::{
    OutPoint, ScriptBuf, Transaction, TxOut, consensus, opcodes::all::OP_RETURN,
    script::Instruction,
};
use charms_client::{
    NormalizedSpell, VerificationPins,
    utxo_tx::{LEGACY_SPELL_MARKER, Litecoin, LitecoinTx, SPELL_MARKER, UtxoChain},
};

use super::{LtcError, SpellPins};

const _: () = assert!(
    !<Litecoin as UtxoChain>::ALLOW_WITNESS_FALLBACK,
    "the scan looks for spells only in OP_RETURN outputs"
);

/// A consensus-encoded transaction with no trailing bytes. MWEB-flagged encodings do not decode.
pub fn decode_tx(bytes: &[u8]) -> Result<Transaction, LtcError> {
    consensus::deserialize(bytes).map_err(|_| LtcError::TxDecode)
}

/// Output `outpoint.vout` of `creating_tx`, which must be the transaction `outpoint.txid` names.
pub fn prev_output(creating_tx: &[u8], outpoint: OutPoint) -> Result<TxOut, LtcError> {
    let tx = decode_tx(creating_tx)?;
    let actual = tx.compute_txid();
    if actual != outpoint.txid {
        return Err(LtcError::TxidMismatch {
            expected: outpoint.txid,
            actual,
        });
    }
    usize::try_from(outpoint.vout)
        .ok()
        .and_then(|vout| tx.output.into_iter().nth(vout))
        .ok_or(LtcError::MissingOutput(outpoint))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedOutput {
    pub vout: u32,
    pub value: u64,
    pub script: ScriptBuf,
    /// The output holds charms, so crediting it as plain LTC would take them.
    pub charmed: bool,
}

/// Every output of `tx`, each marked charmed if a verified spell puts charms on it.
///
/// A spell marker makes the result depend on the spell: without pins, or with a spell that does
/// not parse or verify, the scan fails rather than guess which outputs are plain.
pub fn scan_outputs(
    tx: &Transaction,
    spell: Option<&[u8]>,
    pins: Option<&SpellPins>,
) -> Result<Vec<ScannedOutput>, LtcError> {
    let charmed: BTreeSet<u32> = if carries_spell_marker(tx) {
        let pins = pins.ok_or(LtcError::SpellUnpinned)?;
        let spell = verified_spell(tx, spell, pins)?;
        (0u32..)
            .zip(&spell.tx.outs)
            .filter(|(_, charms)| !charms.is_empty())
            .map(|(vout, _)| vout)
            .collect()
    } else {
        BTreeSet::new()
    };
    Ok((0u32..)
        .zip(&tx.output)
        .map(|(vout, out)| ScannedOutput {
            vout,
            value: out.value.to_sat(),
            script: out.script_pubkey.clone(),
            charmed: charmed.contains(&vout),
        })
        .collect())
}

/// Whether any output is an `OP_RETURN` whose first push is a spell marker. Upstream requires a
/// minimal push; accepting any push only makes the scan fail in more cases.
fn carries_spell_marker(tx: &Transaction) -> bool {
    tx.output.iter().any(|out| {
        let mut instructions = out.script_pubkey.instructions();
        matches!(instructions.next(), Some(Ok(Instruction::Op(OP_RETURN))))
            && matches!(
                instructions.next(),
                Some(Ok(Instruction::PushBytes(push)))
                    if matches!(push.as_bytes(), SPELL_MARKER | LEGACY_SPELL_MARKER)
            )
    })
}

/// The spell `tx` carries, with its inputs and coins filled from `tx`, once its v16 proof
/// verifies under `pins` as a Litecoin-hosted spell.
pub(super) fn verified_spell(
    tx: &Transaction,
    spell: Option<&[u8]>,
    pins: &SpellPins,
) -> Result<NormalizedSpell, LtcError> {
    let verification = VerificationPins {
        v16_falcon_pubkey: Some(pins.falcon_pubkey.clone()),
        ..VerificationPins::default()
    };
    LitecoinTx::extended(tx.clone(), spell.map(<[u8]>::to_vec), None)
        .extract_and_verify_op_return_spell_with_pins(&pins.spell_vk, &verification)
        .map_err(|err| LtcError::Spell(format!("{err:#}")))
}

#[cfg(test)]
mod tests {
    use bitcoin::{Amount, Txid, consensus::serialize, hashes::Hash, script::Builder};
    use charms_client::{NormalizedCharms, NormalizedSpell};
    use charms_data::Data;

    use super::*;
    use crate::ltc::{fixtures, p2wpkh_script};

    fn output(value: u64, key: u8) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: p2wpkh_script(&[2; 33].map(|b| b ^ key)),
        }
    }

    fn commitment_slot() -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        }
    }

    /// A payment whose spell puts 5 zkLTC on output 1 and nothing on output 0.
    fn charmed_payment() -> (Transaction, Vec<u8>) {
        let mut spell = NormalizedSpell::default();
        let token = fixtures::apps().token().clone();
        spell.app_public_inputs.insert(token, Data::empty());
        spell.tx.outs = vec![
            NormalizedCharms::new(),
            NormalizedCharms::from([(0, Data::from(&5u64))]),
        ];
        let mut tx = fixtures::payment(
            9,
            vec![output(40_000, 1), output(3_000, 2), commitment_slot()],
        );
        let spell = fixtures::seal(&mut tx, &spell);
        (tx, spell)
    }

    fn charmed(scan: &[ScannedOutput]) -> Vec<u32> {
        scan.iter()
            .filter(|out| out.charmed)
            .map(|out| out.vout)
            .collect()
    }

    fn assert_spell_error<T: std::fmt::Debug>(result: Result<T, LtcError>) {
        assert!(
            matches!(result, Err(LtcError::Spell(_))),
            "want a spell error, got {result:?}"
        );
    }

    #[test]
    fn decode_round_trips_and_rejects_trailing_bytes() {
        let tx = fixtures::payment(1, vec![output(10_000, 1)]);
        let mut bytes = serialize(&tx);
        assert_eq!(decode_tx(&bytes), Ok(tx));
        bytes.push(0);
        assert_eq!(decode_tx(&bytes), Err(LtcError::TxDecode));
        assert_eq!(decode_tx(&[]), Err(LtcError::TxDecode));
    }

    #[test]
    fn decode_rejects_mweb_flagged_transactions() {
        let mut tx = fixtures::payment(1, vec![output(10_000, 1)]);
        tx.input[0].witness.push([1]);
        let mut bytes = serialize(&tx);
        assert_eq!(bytes[4..6], [0x00, 0x01]);
        assert!(decode_tx(&bytes).is_ok());
        bytes[5] = 0x08;
        assert_eq!(decode_tx(&bytes), Err(LtcError::TxDecode));
        bytes[5] = 0x09;
        assert_eq!(decode_tx(&bytes), Err(LtcError::TxDecode));
    }

    #[test]
    fn prev_output_reads_the_named_output() {
        let tx = fixtures::payment(1, vec![output(10_000, 1), output(20_000, 2)]);
        let outpoint = OutPoint::new(tx.compute_txid(), 1);
        assert_eq!(
            prev_output(&serialize(&tx), outpoint),
            Ok(output(20_000, 2))
        );
    }

    #[test]
    fn prev_output_rejects_another_transaction() {
        let tx = fixtures::payment(1, vec![output(10_000, 1)]);
        let other = Txid::from_byte_array([5; 32]);
        assert_eq!(
            prev_output(&serialize(&tx), OutPoint::new(other, 0)),
            Err(LtcError::TxidMismatch {
                expected: other,
                actual: tx.compute_txid(),
            })
        );
    }

    #[test]
    fn prev_output_rejects_a_missing_vout() {
        let tx = fixtures::payment(1, vec![output(10_000, 1)]);
        let outpoint = OutPoint::new(tx.compute_txid(), 1);
        assert_eq!(
            prev_output(&serialize(&tx), outpoint),
            Err(LtcError::MissingOutput(outpoint))
        );
    }

    #[test]
    fn prev_output_rejects_garbage() {
        let outpoint = OutPoint::new(Txid::from_byte_array([5; 32]), 0);
        assert_eq!(prev_output(&[1, 2, 3], outpoint), Err(LtcError::TxDecode));
    }

    #[test]
    fn scan_without_a_marker_reports_every_output_plain() {
        let tx = fixtures::payment(1, vec![output(10_000, 1), output(20_000, 2)]);
        let want = vec![
            ScannedOutput {
                vout: 0,
                value: 10_000,
                script: output(0, 1).script_pubkey,
                charmed: false,
            },
            ScannedOutput {
                vout: 1,
                value: 20_000,
                script: output(0, 2).script_pubkey,
                charmed: false,
            },
        ];
        assert_eq!(scan_outputs(&tx, None, None), Ok(want.clone()));
        assert_eq!(scan_outputs(&tx, Some(b"junk"), None), Ok(want));
    }

    #[test]
    fn scan_ignores_op_returns_without_a_spell_marker() {
        let tx = fixtures::payment(
            1,
            vec![
                output(10_000, 1),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(b"spelx"),
                },
            ],
        );
        assert_eq!(charmed(&scan_outputs(&tx, None, None).unwrap()), [0u32; 0]);
    }

    #[test]
    fn scan_ignores_a_marker_outside_op_return() {
        let witness_v1_marker = [&[0x51, 0x04][..], SPELL_MARKER].concat();
        let tx = fixtures::payment(
            1,
            vec![
                output(10_000, 1),
                TxOut {
                    value: Amount::from_sat(3_300),
                    script_pubkey: ScriptBuf::from_bytes(witness_v1_marker),
                },
            ],
        );
        assert_eq!(charmed(&scan_outputs(&tx, None, None).unwrap()), [0u32; 0]);
    }

    #[test]
    fn scan_marks_exactly_the_outputs_a_verified_spell_charms() {
        let (tx, spell) = charmed_payment();
        let scan = scan_outputs(&tx, Some(&spell), Some(&fixtures::pins())).unwrap();
        assert_eq!(scan.len(), 3);
        assert_eq!(charmed(&scan), [1]);
    }

    #[test]
    fn scan_fails_on_a_spell_while_unpinned() {
        let (tx, spell) = charmed_payment();
        assert_eq!(
            scan_outputs(&tx, Some(&spell), None),
            Err(LtcError::SpellUnpinned)
        );
    }

    #[test]
    fn scan_fails_without_the_committed_spell_bytes() {
        let (tx, _) = charmed_payment();
        assert_spell_error(scan_outputs(&tx, None, Some(&fixtures::pins())));
    }

    #[test]
    fn scan_fails_on_spell_bytes_that_miss_the_commitment() {
        let (tx, mut spell) = charmed_payment();
        let last = spell.len() - 1;
        spell[last] ^= 1;
        assert_spell_error(scan_outputs(&tx, Some(&spell), Some(&fixtures::pins())));
    }

    #[test]
    fn scan_fails_under_other_pins() {
        let (tx, spell) = charmed_payment();
        let other_vk = SpellPins {
            spell_vk: [0x17; 32],
            ..fixtures::pins()
        };
        assert_spell_error(scan_outputs(&tx, Some(&spell), Some(&other_vk)));
        let mut other_key = fixtures::pins();
        other_key.falcon_pubkey[1] ^= 1;
        assert_spell_error(scan_outputs(&tx, Some(&spell), Some(&other_key)));
    }

    #[test]
    fn scan_fails_when_the_proof_misses_an_output() {
        let (mut tx, spell) = charmed_payment();
        tx.output[1].value = Amount::from_sat(3_001);
        assert_spell_error(scan_outputs(&tx, Some(&spell), Some(&fixtures::pins())));
    }

    #[test]
    fn scan_fails_on_an_unparseable_legacy_spell() {
        let mut tx = fixtures::payment(1, vec![output(10_000, 1)]);
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: Builder::new()
                .push_opcode(OP_RETURN)
                .push_slice(b"spell")
                .push_slice([0xff; 40])
                .into_script(),
        });
        assert_spell_error(scan_outputs(&tx, None, Some(&fixtures::pins())));
    }

    #[test]
    fn scan_treats_a_non_minimal_marker_push_as_a_spell() {
        let (mut tx, spell) = charmed_payment();
        let commitment = tx.output[2].script_pubkey.as_bytes();
        assert_eq!(commitment[1], 0x04);
        let non_minimal = [&[0x6a, 0x4c, 0x04][..], &commitment[2..]].concat();
        tx.output[2].script_pubkey = ScriptBuf::from_bytes(non_minimal);
        assert_spell_error(scan_outputs(&tx, Some(&spell), Some(&fixtures::pins())));
    }
}
