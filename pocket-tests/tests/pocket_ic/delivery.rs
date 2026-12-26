use bitcoin::OutPoint;
use zkltc_bridge::{
    api::{DepositEntry, TreasuryEntry, TreasuryView},
    eth::{self, EthUtxoRef},
    fees::BEAM_DUST,
    ltc::fixtures as ltc_fx,
    model::{
        DepositId, DepositState, FeeTotals, LtcFinal, LtcOutPoint, LtcUtxo, Step, ToEthStep,
        ToLtcStep, UtxoState,
    },
    orders as engine,
    selection::MAX_ORDER_DEPOSITS,
};

use crate::{
    relay::{Bridge, LTC_FINAL_HEIGHT},
    steps::{CHAIN_ID, ToEth, ToLtc},
    verify,
};

fn outpoint(tx: &bitcoin::Transaction, vout: u32) -> LtcOutPoint {
    LtcOutPoint::from(OutPoint::new(tx.compute_txid(), vout))
}

fn available(outpoint: LtcOutPoint, value: u64) -> TreasuryEntry {
    TreasuryEntry {
        outpoint,
        utxo: LtcUtxo {
            value,
            state: UtxoState::Available,
        },
    }
}

fn deposit_states(b: &Bridge, id: u64) -> Vec<DepositState> {
    b.order(id)
        .deposits
        .into_iter()
        .map(|DepositEntry { deposit, .. }| deposit.state)
        .collect()
}

#[test]
fn ltc_to_zkltc_order_runs_to_delivery() {
    let mut b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[45_000_000, 60_000_000]);
    let order = flow.order(&b);
    assert_eq!(
        (order.gross, order.fee, order.net),
        (105_000_000, 525_000, 104_475_000),
        "half a percent of the gross, above five times the cost"
    );
    assert_eq!(
        order.deposits,
        [
            DepositId::Ltc(outpoint(&flow.deposit, 1)),
            DepositId::Ltc(outpoint(&flow.deposit, 0)),
        ]
    );
    assert_eq!(
        deposit_states(&b, flow.id),
        [DepositState::Committed(flow.id); 2]
    );

    let placeholder = flow.sign_placeholder(&b);
    assert_eq!(placeholder.nonce, 0);
    let (utxo, _) = flow.placeholder(&b);
    let anchor = eth::placeholder_anchor(b.gas_wallet, &engine::salt(flow.id));
    assert_eq!(
        utxo.tx_id,
        eth::placeholder_spell(b.gas_wallet).tx_id(CHAIN_ID, b.proxy, Some(anchor))
    );

    let order = flow.land_placeholder(&mut b);
    assert_eq!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            placeholder: utxo,
            proven_at: b.chain.block(),
            variants: vec![],
        })
    );

    let lock = flow.lock(&mut b, 2_500);
    let order = flow.finalize_lock(&b, &lock).expect("the lock is final");
    assert!(
        matches!(
            order.step,
            Step::ToEth(ToEthStep::Claim { placeholder, lock: LtcFinal { txid, block_height, .. }, .. })
                if placeholder == utxo
                    && txid == verify::txid(&lock)
                    && block_height == LTC_FINAL_HEIGHT
        ),
        "{order:?}"
    );
    assert_eq!(
        deposit_states(&b, flow.id),
        [DepositState::Settled(flow.id); 2]
    );
    let treasury_cut = 525_000 - BEAM_DUST - 2_500;
    assert_eq!(
        b.treasury(),
        TreasuryView {
            balance: treasury_cut,
            utxos: vec![available(outpoint(&lock, 2), treasury_cut)],
        }
    );

    let claim = flow.sign_claim(&b);
    assert_eq!(claim.nonce, 1);
    let (_, claim_spell) = flow.claim_spell(&b);
    let order = flow.deliver(&mut b, claim.nonce);
    assert_eq!(
        order.step,
        Step::ToEth(ToEthStep::Delivered {
            claim: EthUtxoRef {
                tx_id: claim_spell.tx_id(CHAIN_ID, b.proxy, None),
                index: 0,
            },
            spent_at: b.chain.block(),
        })
    );
    assert_eq!(
        b.fee_state().totals,
        FeeTotals {
            fees: 525_000,
            ltc_miner: 2_500,
            dust: BEAM_DUST,
            eth_gas: 4_500 + 9_000,
            cancel_gas: 0,
        }
    );
}

/// The key's signing queue holds 20 requests, and a lock signs `SIGN_BATCH` inputs at a time.
#[test]
fn an_order_of_32_deposits_locks() {
    let mut b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[30_000_000; MAX_ORDER_DEPOSITS]);
    assert_eq!(b.order(flow.id).deposits.len(), MAX_ORDER_DEPOSITS);
    flow.sign_placeholder(&b);
    flow.land_placeholder(&mut b);
    let lock = flow.lock(&mut b, 2_500);
    assert_eq!(lock.input.len(), MAX_ORDER_DEPOSITS);
}

#[test]
fn zkltc_to_ltc_order_runs_to_delivery() {
    let mut b = Bridge::start();
    let flow = ToLtc::open(&mut b, 0xe1, 100_000_000, 10_000);
    let order = flow.order(&b);
    assert_eq!(
        (order.gross, order.fee, order.net),
        (100_000_000, 500_000, 99_500_000)
    );
    assert_eq!(order.deposits, [DepositId::Eth(flow.deposit)]);
    assert_eq!(
        b.treasury().utxos,
        [TreasuryEntry {
            outpoint: flow.anchor,
            utxo: LtcUtxo {
                value: 10_000,
                state: UtxoState::Reserved(flow.id),
            },
        }]
    );
    assert_eq!(
        flow.beam_out(&b),
        (flow.spell().tx_id(CHAIN_ID, b.proxy, None), None)
    );

    let beam_out = flow.sign_beam_out(&mut b);
    assert_eq!(beam_out.nonce, 0);
    assert!(matches!(flow.certify(&b), Err(engine::Error::Waiting(_))));
    flow.land_beam_out(&mut b);
    let order = flow.certify(&b).expect("the beam-out is final");
    assert!(
        matches!(
            &order.step,
            Step::ToLtc(ToLtcStep::Unlock { anchor, variants, .. })
                if *anchor == flow.anchor && variants.is_empty()
        ),
        "{order:?}"
    );
    assert_eq!(
        deposit_states(&b, flow.id),
        [DepositState::Settled(flow.id)]
    );

    let unlock = flow.unlock(&b, &[60_000_000, 50_000_000]);
    let order = flow
        .finalize_unlock(&b, &unlock)
        .expect("the unlock is final");
    let txid = verify::txid(&unlock);
    assert!(
        matches!(
            order.step,
            Step::ToLtc(ToLtcStep::Delivered { unlock: LtcFinal { txid: final_txid, block_height, .. } })
                if final_txid == txid && block_height == LTC_FINAL_HEIGHT
        ),
        "{order:?}"
    );
    let treasury_cut = 10_000 + 500_000 - ltc_fx::UNLOCK_MINER_FEE;
    assert_eq!(
        b.treasury(),
        TreasuryView {
            balance: treasury_cut,
            utxos: {
                let mut utxos = vec![
                    TreasuryEntry {
                        outpoint: flow.anchor,
                        utxo: LtcUtxo {
                            value: 10_000,
                            state: UtxoState::Spent(txid),
                        },
                    },
                    available(outpoint(&unlock, 1), treasury_cut),
                ];
                utxos.sort_by_key(|entry| entry.outpoint);
                utxos
            },
        }
    );
    assert_eq!(
        b.fee_state().totals,
        FeeTotals {
            fees: 500_000,
            ltc_miner: ltc_fx::UNLOCK_MINER_FEE,
            dust: 0,
            eth_gas: 7_500,
            cancel_gas: 0,
        }
    );
}
