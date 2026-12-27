//! The canister's fixed lock, unlock, placeholder, and claim shapes, built without I/O. A Litecoin
//! builder returns the unsigned transaction, whose last output is an empty slot for the spell
//! commitment, and the spell with the inputs and coins its proof covers.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, iter,
};

use anyhow::Context;
use bitcoin::{
    Amount, FeeRate, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    absolute::LockTime, hashes::Hash, transaction::Version,
};
use charms::spell::prove::clear_inputs_and_coins;
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, NormalizedTransaction, utxo_id_hash,
    utxo_tx::spell_commitment_op_return,
};
use charms_data::{App, B32, Data, NativeOutput, SCROLL, TOKEN, TxId, UtxoId, util};
use sha2::{Digest, Sha256};

use super::{LockPlan, UnlockPlan};
use crate::bridge::types::{EthAddress, EthUtxoRef, LtcOutPoint, OrderId};

/// The scroll's index among a zkLTC spell's apps, which sort by tag.
pub const SCROLL_INDEX: u32 = 0;
pub const TOKEN_INDEX: u32 = 1;
/// The lock output whose zkLTC beams to the placeholder.
pub const LOCK_BEAM: u32 = 0;
/// The lock output that holds the scroll.
pub const LOCK_SCROLL: u32 = 1;
/// The unlock output that keeps the scrolls' rest.
pub const UNLOCK_REST: u32 = 2;

/// Litecoin Core's dust relay fee, which the canister's dust limits use.
const DUST_RELAY_FEE: FeeRate = FeeRate::from_sat_per_vb_u32(30);

/// The zkLTC app. Its token and its scroll share one identity and one binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zkltc {
    pub identity: B32,
    pub vk: B32,
}

impl Zkltc {
    pub fn token(&self) -> App {
        self.app(TOKEN)
    }

    pub fn scroll(&self) -> App {
        self.app(SCROLL)
    }

    fn app(&self, tag: char) -> App {
        App {
            tag,
            identity: self.identity.clone(),
            vk: self.vk.clone(),
        }
    }
}

/// A transaction whose last output awaits the spell commitment, and the spell to prove for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Unproven {
    pub tx: Transaction,
    pub spell: NormalizedSpell,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The plan spends no deposits, or no scrolls.
    NoInputs,
    DuplicateInput(LtcOutPoint),
    /// A lock's inputs, or an unlock's `gross`, come to `held`, but the plan pays out `owed`,
    /// its net plus its fee.
    Unbalanced {
        held: u64,
        owed: u64,
    },
    /// The fee does not cover the lock's dust and miner fee, or the unlock's anchor and miner
    /// fee.
    InsufficientFee,
    Dust {
        output: usize,
        value: u64,
        limit: u64,
    },
    ScrollsShort {
        held: u64,
        gross: u64,
    },
    /// The scrolls hold more than `gross`, and no scroll script was given for the rest.
    NoRestScroll,
    Overflow,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInputs => write!(f, "the plan spends nothing"),
            Self::DuplicateInput(outpoint) => write!(
                f,
                "the plan spends {}:{} twice",
                Txid::from_byte_array(outpoint.txid),
                outpoint.vout
            ),
            Self::Unbalanced { held, owed } => {
                write!(f, "the plan holds {held} but net plus fee is {owed}")
            }
            Self::InsufficientFee => write!(f, "the fee does not cover the dust and miner fee"),
            Self::Dust {
                output,
                value,
                limit,
            } => write!(
                f,
                "output {output} pays {value}, under its dust limit {limit}"
            ),
            Self::ScrollsShort { held, gross } => {
                write!(f, "the scrolls hold {held}, less than the gross {gross}")
            }
            Self::NoRestScroll => write!(f, "the scrolls leave a rest but no scroll holds it"),
            Self::Overflow => write!(f, "an amount overflows"),
        }
    }
}

impl std::error::Error for BuildError {}

/// The lock: the deposits in plan order; `dust` to the treasury, which the spell beams `net`
/// zkLTC from to the placeholder; `net` to `scroll`; the fee less dust and miner fee to the
/// treasury; and the commitment slot.
pub fn lock(plan: &LockPlan, zkltc: &Zkltc, scroll: &Script) -> Result<Unproven, BuildError> {
    if plan.deposits.is_empty() {
        return Err(BuildError::NoInputs);
    }
    let outpoints: Vec<LtcOutPoint> = plan
        .deposits
        .iter()
        .map(|(outpoint, _)| *outpoint)
        .collect();
    distinct(&outpoints)?;
    let held = total(plan.deposits.iter().map(|(_, value)| *value))?;
    let owed = plan.net.checked_add(plan.fee).ok_or(BuildError::Overflow)?;
    if held != owed {
        return Err(BuildError::Unbalanced { held, owed });
    }
    let treasury = Script::from_bytes(&plan.treasury_script);
    let change = (plan.fee.checked_sub(plan.dust))
        .and_then(|rest| rest.checked_sub(plan.miner_fee))
        .ok_or(BuildError::InsufficientFee)?;
    not_dust(0, plan.dust, treasury)?;
    not_dust(1, plan.net, scroll)?;
    not_dust(2, change, treasury)?;
    let tx = unsigned(
        &outpoints,
        vec![
            pay(plan.dust, treasury),
            pay(plan.net, scroll),
            pay(change, treasury),
        ],
    );
    let spell = zkltc_spell(
        zkltc,
        &tx,
        NormalizedTransaction {
            outs: vec![
                NormalizedCharms::from([(TOKEN_INDEX, Data::from(&plan.net))]),
                NormalizedCharms::from([(SCROLL_INDEX, Data::empty())]),
            ],
            beamed_outs: Some(BTreeMap::from([(
                LOCK_BEAM,
                utxo_id_hash(&eth_utxo_id(&plan.placeholder)),
            )])),
            scrolls: Some(BTreeSet::from([LOCK_SCROLL])),
            ..NormalizedTransaction::default()
        },
    );
    Ok(Unproven { tx, spell })
}

/// What the unlock's scrolls hold beyond `gross`.
pub fn unlock_rest(plan: &UnlockPlan) -> Result<u64, BuildError> {
    let held = total(plan.scrolls.iter().map(|scroll| scroll.value))?;
    held.checked_sub(plan.gross)
        .ok_or(BuildError::ScrollsShort {
            held,
            gross: plan.gross,
        })
}

/// The unlock: the anchor, then the scrolls in plan order; `net` to the destination; the anchor
/// plus the fee less the miner fee to the treasury; the scrolls' rest, if any, to `rest_scroll`;
/// and the commitment slot. The spell burns the zkLTC the anchor receives by beam.
pub fn unlock(
    plan: &UnlockPlan,
    zkltc: &Zkltc,
    rest_scroll: Option<&Script>,
) -> Result<Unproven, BuildError> {
    if plan.scrolls.is_empty() {
        return Err(BuildError::NoInputs);
    }
    let outpoints: Vec<LtcOutPoint> = iter::once(plan.anchor)
        .chain(plan.scrolls.iter().map(|scroll| scroll.outpoint))
        .collect();
    distinct(&outpoints)?;
    let owed = plan.net.checked_add(plan.fee).ok_or(BuildError::Overflow)?;
    if plan.gross != owed {
        return Err(BuildError::Unbalanced {
            held: plan.gross,
            owed,
        });
    }
    let rest = unlock_rest(plan)?;
    let dest = Script::from_bytes(&plan.dest_script);
    let treasury = Script::from_bytes(&plan.treasury_script);
    let refund = (plan.anchor_value.checked_add(plan.fee))
        .ok_or(BuildError::Overflow)?
        .checked_sub(plan.miner_fee)
        .ok_or(BuildError::InsufficientFee)?;
    not_dust(0, plan.net, dest)?;
    not_dust(1, refund, treasury)?;
    let mut outputs = vec![pay(plan.net, dest), pay(refund, treasury)];
    let mut charms = NormalizedTransaction {
        outs: vec![NormalizedCharms::new()],
        ..NormalizedTransaction::default()
    };
    if rest > 0 {
        let scroll = rest_scroll.ok_or(BuildError::NoRestScroll)?;
        not_dust(2, rest, scroll)?;
        outputs.push(pay(rest, scroll));
        charms.outs = vec![
            NormalizedCharms::new(),
            NormalizedCharms::new(),
            NormalizedCharms::from([(SCROLL_INDEX, Data::empty())]),
        ];
        charms.scrolls = Some(BTreeSet::from([UNLOCK_REST]));
    }
    let tx = unsigned(&outpoints, outputs);
    let spell = zkltc_spell(zkltc, &tx, charms);
    Ok(Unproven { tx, spell })
}

/// The transaction with its commitment filled in, and the spell bytes it commits to: the spell,
/// less the inputs and coins the chain supplies, with its proof.
pub fn seal(unproven: Unproven, proof: Vec<u8>) -> anyhow::Result<(Transaction, Vec<u8>)> {
    let Unproven { mut tx, spell } = unproven;
    let spell = util::write(&(clear_inputs_and_coins(spell), proof))?;
    let slot = (tx.output.last_mut()).context("the transaction has no commitment slot")?;
    *slot = TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(&spell),
    };
    Ok((tx, spell))
}

/// The salt the canister gives order `order`'s placeholder.
pub fn placeholder_salt(order: OrderId) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"zkltc-bridge/v1/placeholder")
        .chain_update(order.to_be_bytes())
        .finalize()
        .into()
}

/// The placeholder: one empty output owned by the gas wallet. Its `ins` is empty, not absent, as
/// the contract encodes it.
pub fn placeholder_spell(gas_wallet: &EthAddress) -> NormalizedSpell {
    NormalizedSpell {
        version: CURRENT_VERSION,
        tx: NormalizedTransaction {
            ins: Some(vec![]),
            outs: vec![NormalizedCharms::new()],
            coins: Some(vec![eth_coin(gas_wallet)]),
            ..NormalizedTransaction::default()
        },
        ..NormalizedSpell::default()
    }
}

/// The claim: spends the placeholder and pays `net` zkLTC to `dest`.
pub fn claim_spell(
    zkltc: &Zkltc,
    placeholder: &EthUtxoRef,
    dest: &EthAddress,
    net: u64,
) -> NormalizedSpell {
    NormalizedSpell {
        version: CURRENT_VERSION,
        tx: NormalizedTransaction {
            ins: Some(vec![eth_utxo_id(placeholder)]),
            outs: vec![NormalizedCharms::from([(0, Data::from(&net))])],
            coins: Some(vec![eth_coin(dest)]),
            ..NormalizedTransaction::default()
        },
        app_public_inputs: BTreeMap::from([(zkltc.token(), Data::empty())]),
        ..NormalizedSpell::default()
    }
}

/// The verification key Charms gives an immutable app: the SHA-256 of its Wasm binary.
pub fn app_vk(binary: &[u8]) -> B32 {
    B32(Sha256::digest(binary).into())
}

pub fn ltc_utxo_id(outpoint: &LtcOutPoint) -> UtxoId {
    UtxoId(TxId(outpoint.txid), outpoint.vout)
}

/// Other chains name an Ethereum output by its `ethTxId` reversed.
pub fn eth_utxo_id(utxo: &EthUtxoRef) -> UtxoId {
    let mut tx_id = utxo.tx_id;
    tx_id.reverse();
    UtxoId(TxId(tx_id), utxo.index)
}

/// Litecoin Core's dust threshold for an output paying `script`.
pub fn dust_limit(script: &Script) -> u64 {
    script.minimal_non_dust_custom(DUST_RELAY_FEE).to_sat()
}

fn zkltc_spell(zkltc: &Zkltc, tx: &Transaction, charms: NormalizedTransaction) -> NormalizedSpell {
    let ins = (tx.input.iter())
        .map(|input| {
            let outpoint = input.previous_output;
            UtxoId(TxId(outpoint.txid.to_byte_array()), outpoint.vout)
        })
        .collect();
    let coins = (tx.output.iter().take(charms.outs.len()))
        .map(|output| NativeOutput {
            amount: output.value.to_sat(),
            dest: output.script_pubkey.to_bytes(),
            content: None,
        })
        .collect();
    NormalizedSpell {
        version: CURRENT_VERSION,
        tx: NormalizedTransaction {
            ins: Some(ins),
            coins: Some(coins),
            ..charms
        },
        app_public_inputs: BTreeMap::from([
            (zkltc.scroll(), Data::empty()),
            (zkltc.token(), Data::empty()),
        ]),
        ..NormalizedSpell::default()
    }
}

fn unsigned(inputs: &[LtcOutPoint], mut outputs: Vec<TxOut>) -> Transaction {
    outputs.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new(),
    });
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (inputs.iter())
            .map(|outpoint| TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(outpoint.txid), outpoint.vout),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            })
            .collect(),
        output: outputs,
    }
}

fn pay(value: u64, script: &Script) -> TxOut {
    TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script.to_owned(),
    }
}

fn eth_coin(owner: &EthAddress) -> NativeOutput {
    NativeOutput {
        amount: 0,
        dest: owner.0.to_vec(),
        content: None,
    }
}

fn distinct(outpoints: &[LtcOutPoint]) -> Result<(), BuildError> {
    let mut seen = BTreeSet::new();
    match outpoints.iter().find(|outpoint| !seen.insert(**outpoint)) {
        Some(outpoint) => Err(BuildError::DuplicateInput(*outpoint)),
        None => Ok(()),
    }
}

fn total(mut values: impl Iterator<Item = u64>) -> Result<u64, BuildError> {
    values.try_fold(0u64, |sum, value| {
        sum.checked_add(value).ok_or(BuildError::Overflow)
    })
}

fn not_dust(output: usize, value: u64, script: &Script) -> Result<(), BuildError> {
    let limit = dust_limit(script);
    match value < limit {
        true => Err(BuildError::Dust {
            output,
            value,
            limit,
        }),
        false => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use charms_client::utxo_tx::spell_ins_for_spell;
    use zkltc_bridge::{
        eth::{self as canister, ZkltcToken},
        ltc::{LockRules, UnlockRules, fixtures},
        orders,
    };

    use super::*;
    use crate::prover::{EthRecord, LtcTx, Scroll};

    const TREASURY_DUST: u64 = 2_940;
    const SCROLL_DUST: u64 = 3_300;

    /// A named edit to a valid plan, and the error the edited plan builds to.
    type Case<Plan> = (&'static str, fn(&mut Plan), BuildError);

    fn zkltc() -> Zkltc {
        Zkltc {
            identity: B32(fixtures::ZKLTC_IDENTITY),
            vk: B32(fixtures::ZKLTC_VK),
        }
    }

    fn outpoint(outpoint: OutPoint) -> LtcOutPoint {
        LtcOutPoint {
            txid: outpoint.txid.to_byte_array(),
            vout: outpoint.vout,
        }
    }

    fn slot() -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        }
    }

    fn coins(tx: &Transaction, count: usize) -> Option<Vec<NativeOutput>> {
        Some(
            (tx.output.iter().take(count))
                .map(|output| NativeOutput {
                    amount: output.value.to_sat(),
                    dest: output.script_pubkey.to_bytes(),
                    content: None,
                })
                .collect(),
        )
    }

    /// The canister's sample lock as a plan.
    fn lock_plan() -> (LockPlan, LockRules) {
        let rules = fixtures::lock().rules;
        let plan = LockPlan {
            order: 7,
            deposits: (rules.deposits.iter())
                .map(|(deposit, value, _)| (outpoint(*deposit), *value))
                .collect(),
            deposit_txs: vec![],
            deposit_script: rules.deposits[0].2.to_bytes(),
            treasury_script: rules.treasury.to_bytes(),
            net: rules.net,
            fee: rules.fee,
            dust: rules.dust,
            miner_fee: fixtures::LOCK_MINER_FEE,
            placeholder: EthUtxoRef {
                tx_id: rules.placeholder.0.0,
                index: rules.placeholder.1,
            },
        };
        (plan, rules)
    }

    /// The canister's sample unlock, two scrolls and a rest, as a plan.
    fn unlock_plan() -> (UnlockPlan, UnlockRules) {
        let fixture = fixtures::unlock();
        let rules = fixture.rules;
        let scrolls = (fixture.tx.input[1..].iter())
            .zip([60_000_000, 50_000_000])
            .map(|(input, value)| Scroll {
                outpoint: outpoint(input.previous_output),
                value,
                creating_tx: LtcTx {
                    raw: vec![],
                    spell: None,
                },
            })
            .collect();
        let empty = EthRecord {
            anchor: [0; 32],
            spell: vec![],
        };
        let plan = UnlockPlan {
            order: 7,
            anchor: outpoint(rules.anchor.0),
            anchor_value: rules.anchor.1,
            anchor_tx: LtcTx {
                raw: vec![],
                spell: None,
            },
            beam_tx_id: [0; 32],
            beam_signature: vec![],
            beam_out: empty,
            beam_inputs: vec![],
            treasury_script: rules.treasury.to_bytes(),
            dest_script: rules.dest.to_bytes(),
            gross: rules.gross,
            net: rules.net,
            fee: rules.fee,
            miner_fee: fixtures::UNLOCK_MINER_FEE,
            scrolls,
        };
        (plan, rules)
    }

    #[test]
    fn lock_is_the_canister_sample_lock() {
        let (plan, rules) = lock_plan();
        let sample = fixtures::lock().tx;
        let Unproven { tx, spell } = lock(&plan, &zkltc(), &fixtures::scroll_script(0x5c)).unwrap();

        assert_eq!(
            (tx.version, tx.lock_time),
            (sample.version, sample.lock_time)
        );
        assert_eq!(tx.input, sample.input);
        assert_eq!(tx.output[..3], sample.output[..3]);
        assert_eq!(tx.output[3], slot());
        assert_eq!(tx.output[2].value.to_sat(), 525_000 - 2_940 - 3_000);
        assert_eq!(spell.tx.ins, Some(spell_ins_for_spell(&tx).unwrap()));
        assert_eq!(spell.tx.coins, coins(&tx, 2));
        assert_eq!(clear_inputs_and_coins(spell), fixtures::lock_spell(&rules));
    }

    #[test]
    fn lock_rejects_plans_the_canister_refuses() {
        let (plan, _) = lock_plan();
        let first = plan.deposits[0].0;
        let cases: [Case<LockPlan>; 8] = [
            (
                "no deposits",
                |plan| plan.deposits.clear(),
                BuildError::NoInputs,
            ),
            (
                "a deposit twice",
                |plan| plan.deposits[1] = plan.deposits[0],
                BuildError::DuplicateInput(first),
            ),
            (
                "deposits short of net plus fee",
                |plan| plan.net += 1,
                BuildError::Unbalanced {
                    held: 105_000_000,
                    owed: 105_000_001,
                },
            ),
            (
                "a fee short of dust and miner fee",
                |plan| plan.miner_fee = plan.fee - plan.dust + 1,
                BuildError::InsufficientFee,
            ),
            (
                "dust to the treasury",
                |plan| plan.dust = TREASURY_DUST - 1,
                BuildError::Dust {
                    output: 0,
                    value: TREASURY_DUST - 1,
                    limit: TREASURY_DUST,
                },
            ),
            (
                "a dust scroll",
                |plan| {
                    plan.deposits.truncate(1);
                    plan.net = SCROLL_DUST - 1;
                    plan.deposits[0].1 = plan.net + plan.fee;
                },
                BuildError::Dust {
                    output: 1,
                    value: SCROLL_DUST - 1,
                    limit: SCROLL_DUST,
                },
            ),
            (
                "dust change",
                |plan| plan.miner_fee = plan.fee - plan.dust - (TREASURY_DUST - 1),
                BuildError::Dust {
                    output: 2,
                    value: TREASURY_DUST - 1,
                    limit: TREASURY_DUST,
                },
            ),
            (
                "deposits overflowing",
                |plan| plan.deposits[0].1 = u64::MAX,
                BuildError::Overflow,
            ),
        ];
        for (name, edit, error) in cases {
            let mut plan = plan.clone();
            edit(&mut plan);
            assert_eq!(
                lock(&plan, &zkltc(), &fixtures::scroll_script(0x5c)),
                Err(error),
                "{name}"
            );
        }
    }

    #[test]
    fn unlock_is_the_canister_sample_unlock() {
        let (plan, rules) = unlock_plan();
        let sample = fixtures::unlock().tx;
        let rest = fixtures::scroll_script(0x5e);
        let Unproven { tx, spell } = unlock(&plan, &zkltc(), Some(&rest)).unwrap();

        assert_eq!(unlock_rest(&plan), Ok(10_000_000));
        assert_eq!(
            (tx.version, tx.lock_time),
            (sample.version, sample.lock_time)
        );
        assert_eq!(tx.input, sample.input);
        assert_eq!(tx.output[..3], sample.output[..3]);
        assert_eq!(tx.output[3], slot());
        assert_eq!(spell.tx.ins, Some(spell_ins_for_spell(&tx).unwrap()));
        assert_eq!(spell.tx.coins, coins(&tx, 3));
        assert_eq!(
            clear_inputs_and_coins(spell),
            fixtures::unlock_spell(&rules, true)
        );
    }

    #[test]
    fn unlock_without_rest_pays_no_scroll() {
        let (mut plan, rules) = unlock_plan();
        plan.gross = 110_000_000;
        plan.net = 109_450_000;
        plan.fee = 550_000;
        let Unproven { tx, spell } = unlock(&plan, &zkltc(), None).unwrap();

        assert_eq!(unlock_rest(&plan), Ok(0));
        assert_eq!(
            tx.output,
            [
                pay(109_450_000, &rules.dest),
                pay(
                    10_000 + 550_000 - fixtures::UNLOCK_MINER_FEE,
                    &rules.treasury
                ),
                slot(),
            ]
        );
        assert_eq!(spell.tx.coins, coins(&tx, 1));
        assert_eq!(
            clear_inputs_and_coins(spell),
            fixtures::unlock_spell(&rules, false)
        );
    }

    #[test]
    fn unlock_rejects_plans_the_canister_refuses() {
        let (plan, _) = unlock_plan();
        let (anchor, first) = (plan.anchor, plan.scrolls[0].outpoint);
        let cases: [Case<UnlockPlan>; 9] = [
            (
                "no scrolls",
                |plan| plan.scrolls.clear(),
                BuildError::NoInputs,
            ),
            (
                "a scroll twice",
                |plan| plan.scrolls[1] = plan.scrolls[0].clone(),
                BuildError::DuplicateInput(first),
            ),
            (
                "the anchor as a scroll",
                |plan| plan.scrolls[1].outpoint = plan.anchor,
                BuildError::DuplicateInput(anchor),
            ),
            (
                "gross other than net plus fee",
                |plan| plan.net -= 1,
                BuildError::Unbalanced {
                    held: 100_000_000,
                    owed: 99_999_999,
                },
            ),
            (
                "scrolls short of gross",
                |plan| plan.scrolls.truncate(1),
                BuildError::ScrollsShort {
                    held: 60_000_000,
                    gross: 100_000_000,
                },
            ),
            (
                "a miner fee over the anchor and fee",
                |plan| plan.miner_fee = plan.anchor_value + plan.fee + 1,
                BuildError::InsufficientFee,
            ),
            (
                "a dust payout",
                |plan| {
                    plan.net = TREASURY_DUST - 1;
                    plan.gross = plan.net + plan.fee;
                },
                BuildError::Dust {
                    output: 0,
                    value: TREASURY_DUST - 1,
                    limit: TREASURY_DUST,
                },
            ),
            (
                "a dust refund",
                |plan| plan.miner_fee = plan.anchor_value + plan.fee - (TREASURY_DUST - 1),
                BuildError::Dust {
                    output: 1,
                    value: TREASURY_DUST - 1,
                    limit: TREASURY_DUST,
                },
            ),
            (
                "a dust rest",
                |plan| plan.scrolls[1].value = 40_000_000 + SCROLL_DUST - 1,
                BuildError::Dust {
                    output: 2,
                    value: SCROLL_DUST - 1,
                    limit: SCROLL_DUST,
                },
            ),
        ];
        let rest = fixtures::scroll_script(0x5e);
        for (name, edit, error) in cases {
            let mut plan = plan.clone();
            edit(&mut plan);
            assert_eq!(unlock(&plan, &zkltc(), Some(&rest)), Err(error), "{name}");
        }
        assert_eq!(unlock(&plan, &zkltc(), None), Err(BuildError::NoRestScroll));
    }

    #[test]
    fn seal_commits_to_the_spell_without_inputs_or_coins() {
        let (plan, _) = lock_plan();
        let unproven = lock(&plan, &zkltc(), &fixtures::scroll_script(0x5c)).unwrap();
        let carried = clear_inputs_and_coins(unproven.spell.clone());
        let (tx, spell) = seal(unproven.clone(), vec![7; 1_280]).unwrap();

        assert_eq!(tx.input, unproven.tx.input);
        assert_eq!(tx.output[..3], unproven.tx.output[..3]);
        assert_eq!(tx.output[3], pay(0, &spell_commitment_op_return(&spell)));
        let decoded: (NormalizedSpell, Vec<u8>) = util::read(spell.as_slice()).unwrap();
        assert_eq!(decoded, (carried, vec![7; 1_280]));
    }

    #[test]
    fn placeholder_salt_is_the_canister_salt() {
        for order in [0, 1, 7, u64::MAX] {
            assert_eq!(placeholder_salt(order), orders::salt(order), "{order}");
        }
    }

    #[test]
    fn placeholder_and_claim_are_the_canister_spells() {
        let (gas_wallet, dest) = ([0x9a; 20], [0xde; 20]);
        let placeholder = EthUtxoRef {
            tx_id: core::array::from_fn(|i| i as u8),
            index: 0,
        };
        let token = ZkltcToken {
            identity: fixtures::ZKLTC_IDENTITY,
            vk: fixtures::ZKLTC_VK,
        };
        let address = |bytes| canister::EthAddress::new(bytes).unwrap();

        assert_eq!(
            util::write(&placeholder_spell(&EthAddress(gas_wallet))).unwrap(),
            canister::placeholder_spell(address(gas_wallet)).cbor()
        );
        let claim = claim_spell(&zkltc(), &placeholder, &EthAddress(dest), 99_500_000);
        let expected = canister::claim_spell(
            &token,
            canister::EthUtxoRef {
                tx_id: placeholder.tx_id,
                index: placeholder.index,
            },
            address(dest),
            99_500_000,
        );
        assert_eq!(util::write(&claim).unwrap(), expected.cbor());
    }

    #[test]
    fn eth_utxo_id_reverses_the_eth_tx_id() {
        let utxo = EthUtxoRef {
            tx_id: core::array::from_fn(|i| i as u8),
            index: 3,
        };
        let expected = canister::EthUtxoRef {
            tx_id: utxo.tx_id,
            index: utxo.index,
        };
        assert_eq!(eth_utxo_id(&utxo), expected.utxo_id());
    }

    #[test]
    fn app_vk_is_the_sha256_of_the_binary() {
        let cases: [(&[u8], &str); 2] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
        ];
        for (binary, vk) in cases {
            assert_eq!(hex::encode(app_vk(binary).0), vk);
        }
    }
}
