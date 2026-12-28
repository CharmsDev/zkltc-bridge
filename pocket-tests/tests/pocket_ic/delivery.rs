use bitcoin::{OutPoint, hashes::Hash};
use zkltc_bridge::{
    api::{DepositEntry, TreasuryEntry, TreasuryView},
    eth::{self, EthUtxoRef},
    fees::BEAM_DUST,
    ltc::fixtures as ltc_fx,
    model::{
        DepositId, DepositState, FeeTotals, LtcFinal, LtcOutPoint, LtcUtxo, Order, Step, ToEthStep,
        ToLtcStep, UtxoState,
    },
    orders as engine,
    selection::MAX_ORDER_DEPOSITS,
};

use crate::{
    relay::{self, Bridge, LTC_FINAL_HEIGHT},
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
        (105_000_000, 384_700, 104_615_300),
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
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            placeholder,
            proven_at: Some(proven_at),
            ref variants,
            lock: None,
            ..
        }) if placeholder == utxo && proven_at == b.chain.block() && variants.is_empty()
    ));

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
    let treasury_cut = 384_700 - BEAM_DUST - 2_500;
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
    let order = flow.deliver(&mut b, &claim);
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Delivered {
            claim: EthUtxoRef { tx_id, index: 0 },
            settled_at: Some(block),
            ..
        }) if tx_id == claim_spell.tx_id(CHAIN_ID, b.proxy, None) && block == b.chain.block()
    ));
    assert_eq!(
        b.fee_state().totals,
        FeeTotals {
            fees: 384_700,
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
    let lock = flow.lock(&mut b, 2_000);
    assert_eq!(lock.input.len(), MAX_ORDER_DEPOSITS);
    flow.sign_placeholder(&b);
    flow.land_placeholder(&mut b);
}

#[test]
fn lock_runs_before_placeholder_finality_and_claim_waits_for_the_proof() {
    let mut b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[60_000_000]);
    assert!(matches!(
        flow.order(&b).step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            ..
        })
    ));
    let lock = flow.lock(&mut b, 2_000);
    flow.sign_placeholder(&b);
    let order = flow.finalize_lock(&b, &lock).expect("the lock is final");
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            proven_at: None,
            lock: Some(_),
            ..
        })
    ));
    let order = flow.land_placeholder(&mut b);
    assert!(matches!(order.step, Step::ToEth(ToEthStep::Claim { .. })));
}

#[test]
fn placeholder_retries_after_a_dropped_nonce_while_the_lock_is_open() {
    let mut b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[60_000_000]);
    let first = flow.sign_placeholder(&b);
    assert_eq!(first.nonce, 0);
    let lock = flow.lock(&mut b, 2_000);
    b.chain.set_gas_nonce(1);
    b.finalize();
    let (utxo, _) = flow.placeholder(&b);
    let order = flow.prove(&b, &utxo).expect("the dropped nonce clears");
    assert!(matches!(
        order.step,
        Step::ToEth(ToEthStep::Lock {
            nonce: None,
            proven_at: None,
            ..
        })
    ));
    b.env.advance_secs(600);
    b.post_fee_inputs(relay::fee_inputs());
    let again = flow.sign_placeholder(&b);
    assert_eq!(again.nonce, 1);
    assert_eq!(flow.placeholder(&b).0.tx_id, utxo.tx_id);
    let _ = lock;
}

#[test]
fn drop_ltc_credit_abandons_an_unsigned_to_eth_lock() {
    let b = Bridge::start();
    let flow = ToEth::open(&b, 0xd1, &[60_000_000]);
    flow.sign_placeholder(&b);
    let dropped: Result<zkltc_bridge::orders::Dropped, zkltc_bridge::orders::Error> = b.call(
        "drop_ltc_credit",
        (flow.deposit.compute_txid().to_byte_array(),),
    );
    let dropped = dropped.expect("the unsigned lock abandons");
    assert_eq!(dropped.orders, [flow.id]);
    assert!(matches!(
        flow.order(&b).step,
        Step::ToEth(ToEthStep::Abandoned { nonce: Some(0) })
    ));
}

#[test]
fn zkltc_to_ltc_order_runs_to_delivery() {
    let mut b = Bridge::start();
    let flow = ToLtc::open(&mut b, 0xe1, 100_000_000, 10_000);
    let order = flow.order(&b);
    assert_eq!(
        (order.gross, order.fee, order.net),
        (100_000_000, 332_150, 99_667_850)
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
    let txid = verify::txid(&unlock);
    let order: Order = b
        .call::<Result<Order, zkltc_bridge::orders::Error>>(
            "report_delivered",
            (flow.id, txid.to_vec()),
        )
        .expect("the unlock reports delivered");
    assert!(
        matches!(
            &order.step,
            Step::ToLtc(ToLtcStep::Delivered {
                unlock: reported,
                settled: None,
                ..
            }) if *reported == txid
        ),
        "{order:?}"
    );
    let order = flow
        .finalize_unlock(&b, &unlock)
        .expect("the unlock is final");
    assert!(
        matches!(
            order.step,
            Step::ToLtc(ToLtcStep::Delivered {
                unlock: reported,
                settled: Some(LtcFinal { txid: final_txid, block_height, .. }),
                ..
            }) if reported == txid && final_txid == txid && block_height == LTC_FINAL_HEIGHT
        ),
        "{order:?}"
    );
    let treasury_cut = 10_000 + 332_150 - ltc_fx::UNLOCK_MINER_FEE;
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
            fees: 332_150,
            ltc_miner: ltc_fx::UNLOCK_MINER_FEE,
            dust: 0,
            eth_gas: 7_500,
            cancel_gas: 0,
        }
    );
}
